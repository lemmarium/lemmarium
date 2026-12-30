//! Subcommand execution handlers for `lemmarium-cli` (`SPEC-05`, hardened for `P3C-01`, `P3C-07`,
//! `R2C-01`, `R2C-04`, `R2C-05`, `R2C-06`, `R2C-10`, `R3C-03`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use lemmarium_crypto::{
    AuthKeypair, AuthSig, BlsSecretKey, Hash32, SIG_ALG_ED25519, SIG_ALG_ML_DSA_44, sha256,
};
use lemmarium_node::admin::{verify_restricted_file_permissions, zeroize_bytes};
use lemmarium_node::archive::{
    CLI_SUBMIT_ZSTD_DEFAULT_LEVEL, CLI_SUBMIT_ZSTD_ESCALATION_LEVELS, encode_wire_zstd_with_level,
};
use lemmarium_node::rpc::codec::{
    network_to_str, parse_block_header, parse_network, parse_node_register_spec, parse_smt_proof,
    parse_stub_leaf, parse_tx_header,
};
use lemmarium_node::rpc::strict_json::{
    encode_base64_standard, parse_hash32_hex, parse_hash32_str, parse_u64_dec_str,
};
use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::bundles::{
    FreshnessStatus, LightStubResponse, PreconfirmAnchor, StubStateStatus, check_header_freshness,
    scan_static_escapes, verify_light_stub_response,
};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::economics::{
    calc_decompose_sincerity, calc_required_challenge_bond, calc_required_commit_deposit,
    calc_storage_rate_per_kib,
};
use lemmarium_protocol::lean_canon::canonicalize_lean_source;
use lemmarium_protocol::merkle::{chunk_root, jmt_verify_inclusion, jmt_verify_non_existence};
use lemmarium_protocol::params::{
    MIN_BASE_RATE_LEMMA, MIN_EARNED_BOND_FLOOR_LEMMA, ProtocolParams,
};
use lemmarium_protocol::state_leaves::{
    Hash32Leaf, PREFIX_DECL_LOCK, PREFIX_MODULE_LOCK, key_str,
};
use lemmarium_protocol::types::{
    BlockHeader, ContentBlobRef, DOMAIN_BLS_POP_V1, DOMAIN_NODE_REG_V1, GoalCloseSpec,
    MAX_BLOB_RAW_BYTES, MAX_CHALLENGE_TOTAL_RAW_BYTES, Network, NodeRegisterSpec, SubgoalHeadSpec,
    TxEnvelope, TxExecutionRecord, TxHeader, TxPayloadHead, calc_goal_commit_hash, sign_digest,
};
use serde_json::{Value, json};

use crate::catalog::{CatalogSyncOptions, load_catalog_trust_context, run_catalog_sync};
use crate::rpc_client::RpcClient;
use crate::verify_helpers::{
    parse_finality_cert, parse_network_flag, parse_trusted_checkpoint, parse_tx_execution_record,
    validate_chain_pin, validate_loopback_admin_url, verify_finality_cert_quorum,
    verify_finality_cert_structure,
};
use crate::wallet::{WalletKeystore, allocate_next_seq, build_signed_tx_header, zeroize_string};
use crate::{AdminAction, Commands, WalletAction};

/// Default safety ceiling on signed transaction fees (`5 QED = 5_000_000_000 lemma`, `P3C-07`).
pub(crate) const DEFAULT_MAX_FEE_CAP_QED: u64 = 5;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StubQueryKey {
    TxCid(Hash32),
    ModuleName(String),
    DeclFqn(String),
}

struct SubmitContext {
    network: Network,
    genesis_hash: Hash32,
    chain_context_hash: Hash32,
    block_ref: u64,
    seq: u64,
    pubkey_cached: bool,
    transfer_fee: u64,
    base_rate: u64,
    ema_base_rate: u64,
    foundations: Vec<String>,
}

const CLI_SUBMIT_ESCALATION_THRESHOLD_BYTES: usize = 65_536; // 64 KiB (`SPEC-01 §0.2 #5`, `TODO §6`)

/// Compress a CLI proof submission blob using tiered Zstd (`SPEC-01 §0.2 #5`, `TODO §6`):
/// - Starts at `CLI_SUBMIT_ZSTD_DEFAULT_LEVEL` (`level = 6`, single-frame, no-dict, `window_log = 19`).
/// - If the compressed frame exceeds `64 KiB` (`65_536 B`), automatically retries at `level = 15`
///   and `level = 19`, returning the smallest valid single-frame output and the level that produced it.
pub(crate) fn compress_cli_wire_zstd(raw: &[u8]) -> Result<(Vec<u8>, i32), String> {
    let mut best = encode_wire_zstd_with_level(raw, CLI_SUBMIT_ZSTD_DEFAULT_LEVEL)
        .map_err(|e| e.to_string())?;
    let mut best_level = CLI_SUBMIT_ZSTD_DEFAULT_LEVEL;
    if best.len() <= CLI_SUBMIT_ESCALATION_THRESHOLD_BYTES {
        return Ok((best, best_level));
    }
    for level in CLI_SUBMIT_ZSTD_ESCALATION_LEVELS {
        let cand = encode_wire_zstd_with_level(raw, level).map_err(|e| e.to_string())?;
        if cand.len() < best.len() {
            best = cand;
            best_level = level;
        }
        if best.len() <= CLI_SUBMIT_ESCALATION_THRESHOLD_BYTES {
            break;
        }
    }
    Ok((best, best_level))
}

fn parse_optional_chain_pins(
    network_opt: Option<&str>,
    genesis_hash_opt: Option<&str>,
) -> Result<(Option<Network>, Option<Hash32>), String> {
    let exp_net = network_opt.map(parse_network_flag).transpose()?;
    let exp_gh = genesis_hash_opt
        .map(|s| parse_hash32_str(s.trim(), "genesis_hash"))
        .transpose()?;
    Ok((exp_net, exp_gh))
}

/// Enforce bounded transfer fee cap (`P3C-07`) so an untrusted RPC cannot trick the wallet
/// into signing an exorbitant `2 * transfer_fee`.
pub(crate) fn compute_bounded_transfer_max_fee(
    rpc_transfer_fee: u64,
    explicit_max_fee_lemma: Option<u64>,
    max_fee_qed: Option<u64>,
) -> Result<u64, String> {
    let cap_qed = max_fee_qed.unwrap_or(DEFAULT_MAX_FEE_CAP_QED);
    let cap_lemma = cap_qed.saturating_mul(LEMMA_PER_QED);
    if rpc_transfer_fee > cap_lemma {
        return Err(format!(
            "SECURITY VIOLATION: RPC reported transfer_fee {rpc_transfer_fee} lemma exceeds --max-fee-qed safety cap ({cap_qed} QED = {cap_lemma} lemma); pass --max-fee-qed <N> to override"
        ));
    }
    if let Some(user_max) = explicit_max_fee_lemma {
        if user_max > cap_lemma {
            return Err(format!(
                "SECURITY VIOLATION: --max-fee {user_max} lemma exceeds --max-fee-qed safety cap ({cap_qed} QED = {cap_lemma} lemma); pass --max-fee-qed <N> to override"
            ));
        }
        if rpc_transfer_fee > user_max {
            return Err(format!(
                "RPC reported transfer_fee {rpc_transfer_fee} lemma exceeds --max-fee {user_max} lemma"
            ));
        }
        Ok(user_max)
    } else {
        Ok(rpc_transfer_fee.saturating_mul(2).min(cap_lemma))
    }
}

/// Enforce exact consensus compile debit safety ceiling in `u128` (`P3C-07`, `R2C-05`):
/// `cu * (base_rate + tip_lemma) + ceil(canon_bytes_len / 1024) * calc_storage_rate_per_kib(ema_base_rate, params)`.
pub(crate) fn enforce_compile_fee_cap(
    cu: u16,
    base_rate: u64,
    ema_base_rate: u64,
    tip_lemma: u64,
    canon_bytes_len: u64,
    params: &ProtocolParams,
    max_fee_qed: Option<u64>,
) -> Result<u128, String> {
    let cap_qed = max_fee_qed.unwrap_or(DEFAULT_MAX_FEE_CAP_QED);
    let cap_lemma = (cap_qed as u128) * (LEMMA_PER_QED as u128);
    let per_cu_rate = (base_rate as u128)
        .checked_add(tip_lemma as u128)
        .ok_or_else(|| "SECURITY VIOLATION: compile fee rate overflow".to_string())?;
    let compute_fee = (cu as u128)
        .checked_mul(per_cu_rate)
        .ok_or_else(|| "SECURITY VIOLATION: compile compute fee overflow".to_string())?;
    let stor_rate = calc_storage_rate_per_kib(ema_base_rate, params) as u128;
    let storage_fee = if canon_bytes_len == 0 {
        0u128
    } else {
        (canon_bytes_len.div_ceil(1024) as u128)
            .checked_mul(stor_rate)
            .ok_or_else(|| "SECURITY VIOLATION: compile storage fee overflow".to_string())?
    };
    let exact_fee = compute_fee
        .checked_add(storage_fee)
        .ok_or_else(|| "SECURITY VIOLATION: total compile fee overflow".to_string())?;
    if exact_fee > u64::MAX as u128 {
        return Err(format!(
            "SECURITY VIOLATION: exact consensus compile fee ({exact_fee} lemma) exceeds u64::MAX"
        ));
    }
    if exact_fee > cap_lemma {
        return Err(format!(
            "SECURITY VIOLATION: exact consensus compile fee ({exact_fee} lemma = compute {compute_fee} + storage {storage_fee}) exceeds --max-fee-qed safety cap ({cap_qed} QED = {cap_lemma} lemma); pass --max-fee-qed <N> to override"
        ));
    }
    Ok(exact_fee)
}

pub(crate) async fn execute(command: Commands) -> Result<Value, String> {
    match command {
        Commands::Wallet { action } => match action {
            WalletAction::Keygen {
                alg,
                out,
                mut seed_hex,
            } => {
                let seed_opt = match seed_hex.as_mut() {
                    Some(sh) => {
                        let parsed = parse_hash32_str(sh.trim(), "seed_hex");
                        zeroize_string(sh);
                        Some(parsed?)
                    }
                    None => None,
                };
                let (ks, _) = WalletKeystore::generate(&alg, seed_opt)?;
                ks.save_restricted(&out)?;
                Ok(json!({
                    "saved_to": out.display().to_string(),
                    "alg": ks.alg,
                    "alg_id": ks.alg_id,
                    "wallet_id": ks.wallet_id,
                }))
            }
            WalletAction::Show { key } => {
                let (ks, kp) = WalletKeystore::load(&key)?;
                Ok(json!({
                    "alg": ks.alg,
                    "alg_id": ks.alg_id,
                    "wallet_id": ks.wallet_id,
                    "node_id": hex::encode(kp.node_id()),
                    "pubkey_bytes": kp.public_key().pk_bytes.len(),
                }))
            }
        },
        Commands::Health { rpc } => {
            let client = RpcClient::new(&rpc);
            let (status, val) = client.get_health().await?;
            Ok(json!({ "http_status": status, "health": val }))
        }
        Commands::Status { rpc } => {
            let client = RpcClient::new(&rpc);
            client.call("lmr_getStatus", json!({})).await
        }
        Commands::Account { rpc, wallet_hex } => {
            let client = RpcClient::new(&rpc);
            client
                .call("lmr_getAccount", json!({ "wallet": wallet_hex }))
                .await
        }
        Commands::Airdrop {
            rpc,
            key,
            to,
            wait,
            network,
            genesis_hash,
        } => {
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(network.as_deref(), genesis_hash.as_deref())?;
            if let Some(n) = exp_net
                && n != Network::Devnet
            {
                return Err("SECURITY VIOLATION: 0xF0 DEVNET_AIRDROP is only valid on devnet".into());
            }
            let (_, kp) = WalletKeystore::load(&key)?;
            let client = RpcClient::new(&rpc);
            let recipient = match to {
                Some(h) => parse_hash32_str(&h, "to")?,
                None => kp.wallet_id(),
            };
            let ctx = fetch_submit_context(
                &client,
                &kp.wallet_id(),
                Some(Network::Devnet),
                exp_gh.as_ref(),
            )
            .await?;
            let hdr = build_signed_tx_header(
                &kp,
                ctx.network,
                ctx.chain_context_hash,
                ctx.seq,
                ctx.block_ref,
                ctx.pubkey_cached,
                TxPayloadHead::DevnetAirdrop { recipient },
            )?;
            let env = TxEnvelope {
                header: hdr,
                blobs: Vec::new(),
            };
            send_tx_and_optionally_wait(&client, &env, wait).await
        }
        Commands::Transfer {
            rpc,
            key,
            to,
            amount,
            max_fee,
            max_fee_qed,
            memo,
            wait,
            network,
            genesis_hash,
        } => {
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(network.as_deref(), genesis_hash.as_deref())?;
            let (_, kp) = WalletKeystore::load(&key)?;
            let client = RpcClient::new(&rpc);
            let to_wallet = parse_hash32_str(&to, "to")?;
            let ctx =
                fetch_submit_context(&client, &kp.wallet_id(), exp_net, exp_gh.as_ref()).await?;
            let bounded_max_fee =
                compute_bounded_transfer_max_fee(ctx.transfer_fee, max_fee, max_fee_qed)?;
            let hdr = build_signed_tx_header(
                &kp,
                ctx.network,
                ctx.chain_context_hash,
                ctx.seq,
                ctx.block_ref,
                ctx.pubkey_cached,
                TxPayloadHead::QedTransfer {
                    to_wallet,
                    amount_lemma: amount,
                    max_fee_lemma: bounded_max_fee,
                    memo_opt: memo,
                },
            )?;
            let env = TxEnvelope {
                header: hdr,
                blobs: Vec::new(),
            };
            send_tx_and_optionally_wait(&client, &env, wait).await
        }
        Commands::NodeBond {
            rpc,
            key,
            reg_spec,
            node_key,
            node_id,
            reward_wallet,
            archive,
            foundations,
            kernel_stack,
            amount,
            max_fee,
            max_fee_qed,
            wait,
            network,
            genesis_hash,
        } => {
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(network.as_deref(), genesis_hash.as_deref())?;
            let (_, kp) = WalletKeystore::load(&key)?;
            let client = RpcClient::new(&rpc);
            let ctx =
                fetch_submit_context(&client, &kp.wallet_id(), exp_net, exp_gh.as_ref()).await?;
            let bounded_max_fee =
                compute_bounded_transfer_max_fee(ctx.transfer_fee, max_fee, max_fee_qed)?;

            let (target_node_id, bond_amount, register_opt) = match (reg_spec, node_key, node_id) {
                (Some(reg_path), None, None) => {
                    let raw = fs::read_to_string(&reg_path).map_err(|e| {
                        format!("failed to read --reg-spec '{}': {e}", reg_path.display())
                    })?;
                    let doc: Value = serde_json::from_str(&raw)
                        .map_err(|e| format!("invalid --reg-spec JSON: {e}"))?;
                    let spec_val = doc.get("register_spec").unwrap_or(&doc);
                    let spec = parse_node_register_spec(spec_val).map_err(|e| e.message)?;
                    let derived_nid = spec.auth_pubkey.derive_node_id();
                    if let Some(nid_v) = doc.get("node_id") {
                        let declared_nid =
                            parse_hash32_hex(nid_v, "node_id").map_err(|e| e.message)?;
                        if declared_nid != derived_nid {
                            return Err("SECURITY VIOLATION: --reg-spec node_id mismatches auth_pubkey".into());
                        }
                    }
                    if let Some(fw_v) = doc.get("funder_wallet") {
                        let declared_fw =
                            parse_hash32_hex(fw_v, "funder_wallet").map_err(|e| e.message)?;
                        if declared_fw != kp.wallet_id() {
                            return Err(format!(
                                "SECURITY VIOLATION: --reg-spec funder_wallet {} != signing wallet {}",
                                hex::encode(declared_fw),
                                hex::encode(kp.wallet_id())
                            ));
                        }
                    }
                    let default_amt = doc
                        .get("required_bond_lemma")
                        .map(|v| parse_u64_dec_str(v, "required_bond_lemma").map_err(|e| e.message))
                        .transpose()?
                        .unwrap_or(MIN_EARNED_BOND_FLOOR_LEMMA);
                    (derived_nid, amount.unwrap_or(default_amt), Some(spec))
                }
                (None, Some(nk_path), None) => {
                    let rw_hex = reward_wallet.ok_or(
                        "--node-key onboarding requires --reward-wallet <64-hex>",
                    )?;
                    let rw = parse_hash32_str(&rw_hex, "reward_wallet")?;
                    let (node_auth, node_bls) = load_node_key_pair_restricted(&nk_path)?;
                    let nid = node_auth.public_key().derive_node_id();
                    let mut fnds = if foundations.is_empty() {
                        ctx.foundations.clone()
                    } else {
                        foundations
                    };
                    fnds.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
                    fnds.dedup();
                    if fnds.is_empty() || fnds.len() > 4 {
                        return Err("supported_foundations must contain 1..=4 entries".into());
                    }
                    let mut spec = NodeRegisterSpec {
                        auth_pubkey: node_auth.public_key(),
                        seed_pubkey: node_bls.public_key(),
                        seed_pop_sig: node_bls.sign_pop(&[0u8; 32]),
                        reward_wallet: rw,
                        is_archive: archive,
                        kernel_stack,
                        supported_foundations_sorted: fnds,
                        supported_features_sorted: Vec::new(),
                        node_sig: AuthSig {
                            alg_id: node_auth.alg_id(),
                            sig_bytes: Vec::new(),
                        },
                    };
                    let pop_dig = sign_digest(
                        DOMAIN_BLS_POP_V1,
                        ctx.network,
                        &ctx.chain_context_hash,
                        spec.bls_pop_unsigned_body(&nid),
                    );
                    spec.seed_pop_sig = node_bls.sign_pop(&pop_dig);
                    let reg_dig = sign_digest(
                        DOMAIN_NODE_REG_V1,
                        ctx.network,
                        &ctx.chain_context_hash,
                        spec.node_reg_unsigned_body(&kp.wallet_id(), &nid),
                    );
                    spec.node_sig = node_auth
                        .sign_deterministic(&reg_dig)
                        .map_err(|e| e.to_string())?;
                    (nid, amount.unwrap_or(MIN_EARNED_BOND_FLOOR_LEMMA), Some(spec))
                }
                (None, None, Some(nid_hex)) => {
                    let nid = parse_hash32_str(&nid_hex, "node_id")?;
                    let amt = amount.ok_or("in-seat --node-id top-up requires --amount <lemma>")?;
                    if amt == 0 {
                        return Err("in-seat bond top-up --amount must be > 0".into());
                    }
                    (nid, amt, None)
                }
                _ => {
                    return Err(
                        "node-bond requires exactly ONE of --reg-spec <FILE>, --node-key <FILE>, or --node-id <HEX>"
                            .into(),
                    );
                }
            };

            let hdr = build_signed_tx_header(
                &kp,
                ctx.network,
                ctx.chain_context_hash,
                ctx.seq,
                ctx.block_ref,
                ctx.pubkey_cached,
                TxPayloadHead::NodeBond {
                    node_id: target_node_id,
                    amount_lemma: bond_amount,
                    max_fee_lemma: bounded_max_fee,
                    register_opt,
                },
            )?;
            let env = TxEnvelope {
                header: hdr,
                blobs: Vec::new(),
            };
            let mut out = send_tx_and_optionally_wait(&client, &env, wait).await?;
            if let Some(obj) = out.as_object_mut() {
                obj.insert("node_id".into(), Value::String(hex::encode(target_node_id)));
                obj.insert("bond_amount_lemma".into(), Value::String(bond_amount.to_string()));
            }
            Ok(out)
        }
        Commands::GoalCreate {
            rpc,
            key,
            goal_id,
            title,
            file,
            escrow,
            foundation,
            cu,
            tip,
            max_fee_qed,
            deps,
            preflight_only,
            wait,
            network,
            genesis_hash,
            catalog,
            peer_rpc,
            allow_unanchored_devnet,
        } => {
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(network.as_deref(), genesis_hash.as_deref())?;
            let (_, kp) = WalletKeystore::load(&key)?;
            let mut deps_lock = BTreeMap::new();
            for entry in deps {
                let (m, cid_hex) = entry
                    .split_once('=')
                    .ok_or_else(|| format!("--dep must be '<MOD_NAME>=<TX_CID_HEX>', got '{entry}'"))?;
                let cid = parse_hash32_str(cid_hex, "--dep tx_cid")?;
                deps_lock.insert(m.to_string(), cid);
            }
            let raw_src = fs::read_to_string(&file)
                .map_err(|e| format!("failed to read '{}': {e}", file.display()))?;
            let canon = canonicalize_lean_source(&raw_src)
                .map_err(|e| format!("SPEC-02 §1 canonicalization failed: {e}"))?;
            let canon_bytes = canon.as_bytes();
            let (blob_zstd, _zstd_level) = compress_cli_wire_zstd(canon_bytes)?;
            let croot = chunk_root(canon_bytes).map_err(|e| e.to_string())?;
            let bref = ContentBlobRef {
                role: 2,
                cid: sha256(canon_bytes),
                raw_bytes: canon_bytes.len() as u32,
                chunk_root: croot,
            };

            let client = RpcClient::new(&rpc);
            let ctx =
                fetch_submit_context(&client, &kp.wallet_id(), exp_net, exp_gh.as_ref()).await?;
            verify_block_ref_fee_rates(
                &client,
                ctx.block_ref,
                ctx.network,
                &ctx.genesis_hash,
                &ctx.chain_context_hash,
                ctx.base_rate,
                ctx.ema_base_rate,
                catalog.as_deref(),
                peer_rpc.as_deref(),
                allow_unanchored_devnet,
            )
            .await?;
            let params = match ctx.network {
                Network::Mainnet | Network::Testnet => ProtocolParams::mainnet_v1(),
                Network::Devnet => ProtocolParams::devnet_v1(),
            };
            enforce_compile_fee_cap(
                cu,
                ctx.base_rate,
                ctx.ema_base_rate,
                tip,
                canon_bytes.len() as u64,
                &params,
                max_fee_qed,
            )?;
            let chosen_foundation = foundation
                .or_else(|| ctx.foundations.into_iter().next())
                .ok_or("no active foundation reported by node")?;

            let hdr = build_signed_tx_header(
                &kp,
                ctx.network,
                ctx.chain_context_hash,
                ctx.seq,
                ctx.block_ref,
                ctx.pubkey_cached,
                TxPayloadHead::GoalCreate {
                    goal_id: goal_id.clone(),
                    title,
                    foundation: chosen_foundation,
                    deps_lock,
                    compute_units: cu,
                    priority_tip_lemma: tip,
                    initial_escrow_lemma: escrow,
                    content_manifest: vec![bref],
                },
            )?;
            let env = TxEnvelope {
                header: hdr,
                blobs: vec![blob_zstd],
            };
            if preflight_only {
                let env_b64 = encode_base64_standard(&env.encode_canonical());
                return client
                    .call("lmr_preflightTx", json!({ "envelope_b64": env_b64 }))
                    .await;
            }
            let mut out = send_tx_and_optionally_wait(&client, &env, wait).await?;
            if let Some(obj) = out.as_object_mut() {
                obj.insert("goal_id".into(), Value::String(goal_id));
            }
            Ok(out)
        }
        Commands::GoalSponsor {
            rpc,
            key,
            goal_id,
            amount,
            max_fee,
            max_fee_qed,
            wait,
            network,
            genesis_hash,
        } => {
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(network.as_deref(), genesis_hash.as_deref())?;
            let (_, kp) = WalletKeystore::load(&key)?;
            let client = RpcClient::new(&rpc);
            let ctx =
                fetch_submit_context(&client, &kp.wallet_id(), exp_net, exp_gh.as_ref()).await?;
            let bounded_max_fee =
                compute_bounded_transfer_max_fee(ctx.transfer_fee, max_fee, max_fee_qed)?;
            let hdr = build_signed_tx_header(
                &kp,
                ctx.network,
                ctx.chain_context_hash,
                ctx.seq,
                ctx.block_ref,
                ctx.pubkey_cached,
                TxPayloadHead::GoalSponsor {
                    goal_id: goal_id.clone(),
                    amount_lemma: amount,
                    max_fee_lemma: bounded_max_fee,
                },
            )?;
            let env = TxEnvelope {
                header: hdr,
                blobs: Vec::new(),
            };
            let mut out = send_tx_and_optionally_wait(&client, &env, wait).await?;
            if let Some(obj) = out.as_object_mut() {
                obj.insert("goal_id".into(), Value::String(goal_id));
            }
            Ok(out)
        }
        Commands::GoalCommit {
            rpc,
            key,
            goal_id,
            file,
            window_blocks,
            salt,
            max_deposit,
            max_fee,
            max_fee_qed,
            wait,
            network,
            genesis_hash,
        } => {
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(network.as_deref(), genesis_hash.as_deref())?;
            let (_, kp) = WalletKeystore::load(&key)?;
            let raw_src = fs::read_to_string(&file)
                .map_err(|e| format!("failed to read '{}': {e}", file.display()))?;
            let canon = canonicalize_lean_source(&raw_src)
                .map_err(|e| format!("SPEC-02 §1 canonicalization failed: {e}"))?;
            let source_cid = sha256(canon.as_bytes());
            let commit_salt: Hash32 = match salt {
                Some(s) => parse_hash32_str(s.trim(), "salt")?,
                None => {
                    let mut buf = [0u8; 32];
                    getrandom::fill(&mut buf).map_err(|e| format!("OS CSPRNG failed: {e}"))?;
                    buf
                }
            };
            let client = RpcClient::new(&rpc);
            let ctx =
                fetch_submit_context(&client, &kp.wallet_id(), exp_net, exp_gh.as_ref()).await?;
            let bounded_max_fee =
                compute_bounded_transfer_max_fee(ctx.transfer_fee, max_fee, max_fee_qed)?;
            let ginfo = client
                .call("lmr_getGoal", json!({ "goal_id": goal_id }))
                .await?;
            let gleaf = ginfo
                .get("goal_leaf")
                .and_then(Value::as_object)
                .ok_or("lmr_getGoal missing goal_leaf")?;
            let reopen_epoch = gleaf
                .get("reopen_epoch")
                .and_then(Value::as_u64)
                .unwrap_or(0) as u32;
            let escrow_lemma = parse_u64_dec_str(
                gleaf.get("escrow_lemma").ok_or("missing escrow_lemma")?,
                "escrow_lemma",
            )
            .map_err(|e| e.message)?;
            let params = match ctx.network {
                Network::Mainnet | Network::Testnet => ProtocolParams::mainnet_v1(),
                Network::Devnet => ProtocolParams::devnet_v1(),
            };
            let (_, _, required_deposit) = calc_required_commit_deposit(
                escrow_lemma,
                ctx.ema_base_rate,
                window_blocks,
                &params,
            )
            .map_err(|e| format!("invalid commit window/escrow: {e}"))?;
            let max_deposit_lemma = max_deposit.unwrap_or(required_deposit);
            if max_deposit_lemma < required_deposit {
                return Err(format!(
                    "--max-deposit {max_deposit_lemma} < required commit deposit {required_deposit}"
                ));
            }
            let commit_hash = calc_goal_commit_hash(
                ctx.network,
                &ctx.genesis_hash,
                &kp.wallet_id(),
                &goal_id,
                reopen_epoch,
                &source_cid,
                &commit_salt,
            );
            let hdr = build_signed_tx_header(
                &kp,
                ctx.network,
                ctx.chain_context_hash,
                ctx.seq,
                ctx.block_ref,
                ctx.pubkey_cached,
                TxPayloadHead::GoalCommit {
                    goal_id: goal_id.clone(),
                    reopen_epoch,
                    commit_hash,
                    window_blocks,
                    max_deposit_lemma,
                    max_fee_lemma: bounded_max_fee,
                },
            )?;
            let env = TxEnvelope {
                header: hdr,
                blobs: Vec::new(),
            };
            let mut out = send_tx_and_optionally_wait(&client, &env, wait).await?;
            if let Some(obj) = out.as_object_mut() {
                obj.insert("goal_id".into(), Value::String(goal_id));
                obj.insert("reopen_epoch".into(), Value::from(reopen_epoch));
                obj.insert("source_cid".into(), Value::String(hex::encode(source_cid)));
                obj.insert("commit_salt_hex".into(), Value::String(hex::encode(commit_salt)));
                obj.insert("commit_hash".into(), Value::String(hex::encode(commit_hash)));
                obj.insert(
                    "required_deposit_lemma".into(),
                    Value::String(required_deposit.to_string()),
                );
            }
            Ok(out)
        }
        Commands::SubmitProof {
            rpc,
            key,
            module,
            file,
            foundation,
            cu,
            tip,
            max_fee_qed,
            deps,
            goal_id,
            target_decl,
            commit_salt,
            preflight_only,
            wait,
            network,
            genesis_hash,
            catalog,
            peer_rpc,
            allow_unanchored_devnet,
        } => {
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(network.as_deref(), genesis_hash.as_deref())?;
            let (_, kp) = WalletKeystore::load(&key)?;
            let mut deps_lock = BTreeMap::new();
            for entry in deps {
                let (m, cid_hex) = entry
                    .split_once('=')
                    .ok_or_else(|| format!("--dep must be '<MOD_NAME>=<TX_CID_HEX>', got '{entry}'"))?;
                let cid = parse_hash32_str(cid_hex, "--dep tx_cid")?;
                deps_lock.insert(m.to_string(), cid);
            }
            let goal_close_pair = match (goal_id, target_decl) {
                (Some(gid), Some(decl)) => Some((gid, decl)),
                (None, None) => None,
                _ => {
                    return Err(
                        "--goal-id and --target-decl must either both be provided or both omitted"
                            .into(),
                    );
                }
            };
            let raw_src = fs::read_to_string(&file)
                .map_err(|e| format!("failed to read '{}': {e}", file.display()))?;
            let canon = canonicalize_lean_source(&raw_src)
                .map_err(|e| format!("SPEC-02 §1 canonicalization failed: {e}"))?;
            let canon_bytes = canon.as_bytes();
            let (blob_zstd, _zstd_level) = compress_cli_wire_zstd(canon_bytes)?;
            let croot = chunk_root(canon_bytes).map_err(|e| e.to_string())?;
            let bref = ContentBlobRef {
                role: 1,
                cid: sha256(canon_bytes),
                raw_bytes: canon_bytes.len() as u32,
                chunk_root: croot,
            };

            let client = RpcClient::new(&rpc);
            let ctx =
                fetch_submit_context(&client, &kp.wallet_id(), exp_net, exp_gh.as_ref()).await?;
            verify_block_ref_fee_rates(
                &client,
                ctx.block_ref,
                ctx.network,
                &ctx.genesis_hash,
                &ctx.chain_context_hash,
                ctx.base_rate,
                ctx.ema_base_rate,
                catalog.as_deref(),
                peer_rpc.as_deref(),
                allow_unanchored_devnet,
            )
            .await?;
            let params = match ctx.network {
                Network::Mainnet | Network::Testnet => ProtocolParams::mainnet_v1(),
                Network::Devnet => ProtocolParams::devnet_v1(),
            };
            enforce_compile_fee_cap(
                cu,
                ctx.base_rate,
                ctx.ema_base_rate,
                tip,
                canon_bytes.len() as u64,
                &params,
                max_fee_qed,
            )?;

            let commit_salt_opt = commit_salt
                .as_deref()
                .map(|s| parse_hash32_str(s.trim(), "commit_salt"))
                .transpose()?;
            if commit_salt_opt.is_some() && goal_close_pair.is_none() {
                return Err("--commit-salt requires --goal-id and --target-decl".into());
            }
            let goal_close = match goal_close_pair {
                Some((gid, decl)) => {
                    let ginfo = client.call("lmr_getGoal", json!({ "goal_id": gid })).await?;
                    let reopen_epoch = ginfo["goal_leaf"]["reopen_epoch"]
                        .as_u64()
                        .unwrap_or(0) as u32;
                    Some(GoalCloseSpec {
                        goal_id: gid,
                        reopen_epoch,
                        target_decl: decl,
                        commit_salt_opt,
                    })
                }
                None => None,
            };
            let chosen_foundation = foundation
                .or_else(|| ctx.foundations.into_iter().next())
                .ok_or("no active foundation reported by node")?;

            let hdr = build_signed_tx_header(
                &kp,
                ctx.network,
                ctx.chain_context_hash,
                ctx.seq,
                ctx.block_ref,
                ctx.pubkey_cached,
                TxPayloadHead::ProofSubmit {
                    module_name: module,
                    foundation: chosen_foundation,
                    compute_units: cu,
                    priority_tip_lemma: tip,
                    deps_lock,
                    tags: Vec::new(),
                    goal_close,
                    content_manifest: vec![bref],
                },
            )?;
            let env = TxEnvelope {
                header: hdr,
                blobs: vec![blob_zstd],
            };
            if preflight_only {
                let env_b64 = encode_base64_standard(&env.encode_canonical());
                return client
                    .call("lmr_preflightTx", json!({ "envelope_b64": env_b64 }))
                    .await;
            }
            send_tx_and_optionally_wait(&client, &env, wait).await
        }
        Commands::SubmitPatch {
            rpc,
            key,
            target_tx_cid,
            file,
            foundation,
            cu,
            tip,
            max_fee_qed,
            deps,
            preflight_only,
            wait,
            network,
            genesis_hash,
            catalog,
            peer_rpc,
            allow_unanchored_devnet,
        } => {
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(network.as_deref(), genesis_hash.as_deref())?;
            let (_, kp) = WalletKeystore::load(&key)?;
            let target_cid = parse_hash32_str(target_tx_cid.trim(), "--target-tx-cid")?;
            let mut deps_lock = BTreeMap::new();
            for entry in deps {
                let (m, cid_hex) = entry
                    .split_once('=')
                    .ok_or_else(|| format!("--dep must be '<MOD_NAME>=<TX_CID_HEX>', got '{entry}'"))?;
                let cid = parse_hash32_str(cid_hex, "--dep tx_cid")?;
                if cid == target_cid {
                    return Err("0x03 PROOF_PATCH cannot self-depend on --target-tx-cid".into());
                }
                deps_lock.insert(m.to_string(), cid);
            }
            let raw_src = fs::read_to_string(&file)
                .map_err(|e| format!("failed to read '{}': {e}", file.display()))?;
            let canon = canonicalize_lean_source(&raw_src)
                .map_err(|e| format!("SPEC-02 §1 canonicalization failed: {e}"))?;
            scan_static_escapes(&canon)
                .map_err(|e| format!("SPEC-02 §2.1 static escape preflight failed: {e}"))?;
            let canon_bytes = canon.as_bytes();
            if canon_bytes.is_empty() || canon_bytes.len() > MAX_BLOB_RAW_BYTES as usize {
                return Err(format!(
                    "0x03 patch source size {} B outside 1..={MAX_BLOB_RAW_BYTES} B",
                    canon_bytes.len()
                ));
            }
            let (blob_zstd, _zstd_level) = compress_cli_wire_zstd(canon_bytes)?;
            let croot = chunk_root(canon_bytes).map_err(|e| e.to_string())?;
            let bref = ContentBlobRef {
                role: 6,
                cid: sha256(canon_bytes),
                raw_bytes: canon_bytes.len() as u32,
                chunk_root: croot,
            };

            let client = RpcClient::new(&rpc);
            let ctx =
                fetch_submit_context(&client, &kp.wallet_id(), exp_net, exp_gh.as_ref()).await?;
            verify_block_ref_fee_rates(
                &client,
                ctx.block_ref,
                ctx.network,
                &ctx.genesis_hash,
                &ctx.chain_context_hash,
                ctx.base_rate,
                ctx.ema_base_rate,
                catalog.as_deref(),
                peer_rpc.as_deref(),
                allow_unanchored_devnet,
            )
            .await?;
            let params = match ctx.network {
                Network::Mainnet | Network::Testnet => ProtocolParams::mainnet_v1(),
                Network::Devnet => ProtocolParams::devnet_v1(),
            };
            enforce_compile_fee_cap(
                cu,
                ctx.base_rate,
                ctx.ema_base_rate,
                tip,
                canon_bytes.len() as u64,
                &params,
                max_fee_qed,
            )?;
            let chosen_foundation = foundation
                .or_else(|| ctx.foundations.into_iter().next())
                .ok_or("no active foundation reported by node")?;

            let hdr = build_signed_tx_header(
                &kp,
                ctx.network,
                ctx.chain_context_hash,
                ctx.seq,
                ctx.block_ref,
                ctx.pubkey_cached,
                TxPayloadHead::ProofPatch {
                    target_tx_cid: target_cid,
                    foundation: chosen_foundation,
                    compute_units: cu,
                    priority_tip_lemma: tip,
                    deps_lock,
                    content_manifest: vec![bref],
                },
            )?;
            let env = TxEnvelope {
                header: hdr,
                blobs: vec![blob_zstd],
            };
            if preflight_only {
                let env_b64 = encode_base64_standard(&env.encode_canonical());
                return client
                    .call("lmr_preflightTx", json!({ "envelope_b64": env_b64 }))
                    .await;
            }
            let mut out = send_tx_and_optionally_wait(&client, &env, wait).await?;
            if let Some(obj) = out.as_object_mut() {
                obj.insert(
                    "target_tx_cid".into(),
                    Value::String(hex::encode(target_cid)),
                );
            }
            Ok(out)
        }
        Commands::GoalDecompose {
            rpc,
            key,
            parent_goal_id,
            bridge_file,
            bridge_weight_bps,
            subgoals,
            foundation,
            cu,
            tip,
            max_fee_qed,
            max_sincerity_qed,
            deps,
            preflight_only,
            wait,
            network,
            genesis_hash,
            catalog,
            peer_rpc,
            allow_unanchored_devnet,
        } => {
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(network.as_deref(), genesis_hash.as_deref())?;
            let (_, kp) = WalletKeystore::load(&key)?;
            if !(2..=32).contains(&subgoals.len()) {
                return Err(format!(
                    "0x22 GOAL_DECOMPOSE requires 2..=32 --subgoal entries, got {}",
                    subgoals.len()
                ));
            }
            let mut deps_lock = BTreeMap::new();
            for entry in deps {
                let (m, cid_hex) = entry
                    .split_once('=')
                    .ok_or_else(|| format!("--dep must be '<MOD_NAME>=<TX_CID_HEX>', got '{entry}'"))?;
                let cid = parse_hash32_str(cid_hex, "--dep tx_cid")?;
                deps_lock.insert(m.to_string(), cid);
            }

            // Canonicalize + statically screen bridge proof (blob 0, role = 3)
            let bridge_raw = fs::read_to_string(&bridge_file)
                .map_err(|e| format!("failed to read --bridge-file '{}': {e}", bridge_file.display()))?;
            let bridge_canon = canonicalize_lean_source(&bridge_raw)
                .map_err(|e| format!("bridge canonicalization failed: {e}"))?;
            scan_static_escapes(&bridge_canon)
                .map_err(|e| format!("bridge static escape preflight failed: {e}"))?;
            let bridge_bytes = bridge_canon.as_bytes();
            if bridge_bytes.is_empty() || bridge_bytes.len() > MAX_BLOB_RAW_BYTES as usize {
                return Err(format!(
                    "0x22 bridge blob size {} B outside 1..={MAX_BLOB_RAW_BYTES} B",
                    bridge_bytes.len()
                ));
            }
            let (bridge_zstd, _) = compress_cli_wire_zstd(bridge_bytes)?;
            let mut manifest = vec![ContentBlobRef {
                role: 3,
                cid: sha256(bridge_bytes),
                raw_bytes: bridge_bytes.len() as u32,
                chunk_root: chunk_root(bridge_bytes).map_err(|e| e.to_string())?,
            }];
            let mut blobs = vec![bridge_zstd];

            // Parse, canonicalize, and screen all 2..=32 subgoals (blobs 1..=m, role = 4)
            let mut subgoal_heads: Vec<SubgoalHeadSpec> = Vec::with_capacity(subgoals.len());
            let mut seen_sg_ids = std::collections::BTreeSet::new();
            let mut weight_sum: u32 = bridge_weight_bps as u32;
            let mut sub_raw_sum: u64 = 0;

            for entry in &subgoals {
                let (sg_id, sg_w, sg_path) = parse_subgoal_arg(entry)?;
                if sg_id == parent_goal_id {
                    return Err(format!("subgoal '{sg_id}' cannot equal --parent-goal-id"));
                }
                if !seen_sg_ids.insert(sg_id.clone()) {
                    return Err(format!("duplicate subgoal_id '{sg_id}'"));
                }
                weight_sum = weight_sum.saturating_add(sg_w as u32);
                let sg_raw = fs::read_to_string(&sg_path)
                    .map_err(|e| format!("failed to read subgoal file '{}': {e}", sg_path.display()))?;
                let sg_canon = canonicalize_lean_source(&sg_raw)
                    .map_err(|e| format!("subgoal '{sg_id}' canonicalization failed: {e}"))?;
                scan_static_escapes(&sg_canon)
                    .map_err(|e| format!("subgoal '{sg_id}' static escape preflight failed: {e}"))?;
                let sg_bytes = sg_canon.as_bytes();
                if sg_bytes.is_empty() || sg_bytes.len() > 32_768 {
                    return Err(format!(
                        "subgoal '{sg_id}' size {} B outside 1..=32768 B",
                        sg_bytes.len()
                    ));
                }
                sub_raw_sum = sub_raw_sum.saturating_add(sg_bytes.len() as u64);
                let (sg_zstd, _) = compress_cli_wire_zstd(sg_bytes)?;
                manifest.push(ContentBlobRef {
                    role: 4,
                    cid: sha256(sg_bytes),
                    raw_bytes: sg_bytes.len() as u32,
                    chunk_root: chunk_root(sg_bytes).map_err(|e| e.to_string())?,
                });
                blobs.push(sg_zstd);
                subgoal_heads.push(SubgoalHeadSpec {
                    goal_id: sg_id,
                    weight_bps: sg_w,
                });
            }

            if weight_sum != 10_000 {
                return Err(format!(
                    "0x22 weights must sum to exactly 10_000 bps (got {weight_sum} bps)"
                ));
            }
            let total_raw = (bridge_bytes.len() as u64).saturating_add(sub_raw_sum);
            if sub_raw_sum > 128 * 1024 || total_raw > 384 * 1024 {
                return Err(format!(
                    "0x22 subgoal sum ({sub_raw_sum} B, cap 131072 B) or total raw ({total_raw} B, cap 393216 B) exceeded"
                ));
            }

            let client = RpcClient::new(&rpc);
            let ctx =
                fetch_submit_context(&client, &kp.wallet_id(), exp_net, exp_gh.as_ref()).await?;
            verify_block_ref_fee_rates(
                &client,
                ctx.block_ref,
                ctx.network,
                &ctx.genesis_hash,
                &ctx.chain_context_hash,
                ctx.base_rate,
                ctx.ema_base_rate,
                catalog.as_deref(),
                peer_rpc.as_deref(),
                allow_unanchored_devnet,
            )
            .await?;
            let params = match ctx.network {
                Network::Mainnet | Network::Testnet => ProtocolParams::mainnet_v1(),
                Network::Devnet => ProtocolParams::devnet_v1(),
            };
            enforce_compile_fee_cap(
                cu,
                ctx.base_rate,
                ctx.ema_base_rate,
                tip,
                total_raw,
                &params,
                max_fee_qed,
            )?;
            let sincerity_deposit = calc_decompose_sincerity(ctx.ema_base_rate);
            let sincerity_cap_qed = max_sincerity_qed.unwrap_or(20);
            let sincerity_cap_lemma = sincerity_cap_qed.saturating_mul(LEMMA_PER_QED);
            if sincerity_deposit > sincerity_cap_lemma {
                return Err(format!(
                    "SECURITY VIOLATION: required sincerity_deposit {sincerity_deposit} lemma exceeds --max-sincerity-qed ({sincerity_cap_qed} QED); pass --max-sincerity-qed <N> to override"
                ));
            }
            let chosen_foundation = foundation
                .or_else(|| ctx.foundations.into_iter().next())
                .ok_or("no active foundation reported by node")?;

            let hdr = build_signed_tx_header(
                &kp,
                ctx.network,
                ctx.chain_context_hash,
                ctx.seq,
                ctx.block_ref,
                ctx.pubkey_cached,
                TxPayloadHead::GoalDecompose {
                    parent_goal_id: parent_goal_id.clone(),
                    foundation: chosen_foundation,
                    bridge_weight_bps,
                    subgoals: subgoal_heads,
                    sincerity_deposit_lemma: sincerity_deposit,
                    compute_units: cu,
                    priority_tip_lemma: tip,
                    deps_lock,
                    content_manifest: manifest,
                },
            )?;
            let env = TxEnvelope { header: hdr, blobs };
            if preflight_only {
                let env_b64 = encode_base64_standard(&env.encode_canonical());
                return client
                    .call("lmr_preflightTx", json!({ "envelope_b64": env_b64 }))
                    .await;
            }
            let mut out = send_tx_and_optionally_wait(&client, &env, wait).await?;
            if let Some(obj) = out.as_object_mut() {
                obj.insert("parent_goal_id".into(), Value::String(parent_goal_id));
                obj.insert(
                    "sincerity_deposit_lemma".into(),
                    Value::String(sincerity_deposit.to_string()),
                );
            }
            Ok(out)
        }
        Commands::ProofChallenge {
            rpc,
            key,
            kind,
            target_tx_cid,
            foundation,
            evidence_files,
            target_cu,
            max_bond,
            max_bond_qed,
            max_fee,
            max_fee_qed,
            wait,
            network,
            genesis_hash,
        } => {
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(network.as_deref(), genesis_hash.as_deref())?;
            let challenge_kind = parse_challenge_kind(&kind)?;
            let target_cid = parse_hash32_str(target_tx_cid.trim(), "--target-tx-cid")?;
            let (_, kp) = WalletKeystore::load(&key)?;

            // Validate evidence blob count by challenge_kind (`SPEC-01 §1.2`)
            match challenge_kind {
                1 | 2 if !evidence_files.is_empty() => {
                    return Err(format!(
                        "0x02 challenge_kind {challenge_kind} must NOT include --evidence files"
                    ));
                }
                3 | 4 if evidence_files.len() != 1 => {
                    return Err(format!(
                        "0x02 challenge_kind {challenge_kind} requires exactly 1 --evidence file, got {}",
                        evidence_files.len()
                    ));
                }
                5 if evidence_files.is_empty() || evidence_files.len() > 33 => {
                    return Err(format!(
                        "0x02 challenge_kind 5 requires 1..=33 --evidence files, got {}",
                        evidence_files.len()
                    ));
                }
                _ => {}
            }

            let mut manifest = Vec::with_capacity(evidence_files.len());
            let mut blobs = Vec::with_capacity(evidence_files.len());
            let mut total_raw: u64 = 0;
            for ev_path in &evidence_files {
                let raw = fs::read(ev_path)
                    .map_err(|e| format!("failed to read --evidence '{}': {e}", ev_path.display()))?;
                if raw.is_empty() || raw.len() > MAX_BLOB_RAW_BYTES as usize {
                    return Err(format!(
                        "evidence file '{}' size {} B outside 1..={MAX_BLOB_RAW_BYTES} B",
                        ev_path.display(),
                        raw.len()
                    ));
                }
                total_raw = total_raw.saturating_add(raw.len() as u64);
                let (zstd_bytes, _) = compress_cli_wire_zstd(&raw)?;
                manifest.push(ContentBlobRef {
                    role: 5,
                    cid: sha256(&raw),
                    raw_bytes: raw.len() as u32,
                    chunk_root: chunk_root(&raw).map_err(|e| e.to_string())?,
                });
                blobs.push(zstd_bytes);
            }
            if total_raw > MAX_CHALLENGE_TOTAL_RAW_BYTES {
                return Err(format!(
                    "0x02 total evidence size {total_raw} B exceeds {MAX_CHALLENGE_TOTAL_RAW_BYTES} B cap"
                ));
            }

            let client = RpcClient::new(&rpc);
            let ctx =
                fetch_submit_context(&client, &kp.wallet_id(), exp_net, exp_gh.as_ref()).await?;
            let bounded_max_fee =
                compute_bounded_transfer_max_fee(ctx.transfer_fee, max_fee, max_fee_qed)?;

            // Resolve target `cu_declared` and `foundation` from RPC state
            let (resolved_target_cu, target_foundation_opt) = if challenge_kind <= 4 {
                let stub_resp = client
                    .call(
                        "lmr_getStub",
                        json!({
                            "tx_cid": hex::encode(target_cid),
                            "include_stub": false,
                            "include_proof": false
                        }),
                    )
                    .await?;
                let leaf_val = stub_resp
                    .get("stub_leaf_opt")
                    .filter(|v| !v.is_null())
                    .ok_or_else(|| {
                        format!(
                            "target stub {} not found in 0x11 via lmr_getStub",
                            hex::encode(target_cid)
                        )
                    })?;
                let leaf = parse_stub_leaf(leaf_val).map_err(|e| e.message)?;
                (target_cu.unwrap_or(leaf.cu_declared), Some(leaf.foundation))
            } else {
                let tx_resp = client
                    .call("lmr_getTx", json!({ "tx_cid": hex::encode(target_cid) }))
                    .await?;
                let cu_from_tx = tx_resp
                    .pointer("/execution_record_opt/tx_header/payload_head/compute_units")
                    .and_then(Value::as_u64)
                    .and_then(|v| u16::try_from(v).ok());
                let cu_val = target_cu
                    .or(cu_from_tx)
                    .ok_or("could not infer target CU from lmr_getTx; pass --target-cu <N>")?;
                (cu_val, None)
            };

            let chosen_foundation = match challenge_kind {
                1 | 2 => {
                    let tf = target_foundation_opt
                        .ok_or("missing target stub foundation for challenge_kind 1/2")?;
                    if let Some(ref user_f) = foundation
                        && user_f != &tf
                    {
                        return Err(format!(
                            "challenge_kind {challenge_kind} foundation '{user_f}' must match target stub foundation '{tf}'"
                        ));
                    }
                    tf
                }
                _ => foundation
                    .or_else(|| ctx.foundations.into_iter().next())
                    .ok_or("no active foundation reported by node")?,
            };

            let params = match ctx.network {
                Network::Mainnet | Network::Testnet => ProtocolParams::mainnet_v1(),
                Network::Devnet => ProtocolParams::devnet_v1(),
            };
            let required_bond =
                calc_required_challenge_bond(resolved_target_cu, ctx.ema_base_rate, &params);
            let bond_cap_qed = max_bond_qed.unwrap_or(50);
            let bond_cap_lemma = bond_cap_qed.saturating_mul(LEMMA_PER_QED);
            let signed_max_bond = max_bond.unwrap_or(required_bond);
            if signed_max_bond < required_bond {
                return Err(format!(
                    "--max-bond {signed_max_bond} < required challenge bond {required_bond} lemma"
                ));
            }
            if signed_max_bond > bond_cap_lemma {
                return Err(format!(
                    "SECURITY VIOLATION: challenge bond {signed_max_bond} lemma exceeds --max-bond-qed ({bond_cap_qed} QED); pass --max-bond-qed <N> to override"
                ));
            }

            let hdr = build_signed_tx_header(
                &kp,
                ctx.network,
                ctx.chain_context_hash,
                ctx.seq,
                ctx.block_ref,
                ctx.pubkey_cached,
                TxPayloadHead::ProofChallenge {
                    challenge_kind,
                    target_tx_cid: target_cid,
                    foundation: chosen_foundation.clone(),
                    max_bond_lemma: signed_max_bond,
                    max_fee_lemma: bounded_max_fee,
                    content_manifest: manifest,
                },
            )?;
            let env = TxEnvelope { header: hdr, blobs };
            let mut out = send_tx_and_optionally_wait(&client, &env, wait).await?;
            if let Some(obj) = out.as_object_mut() {
                obj.insert("challenge_kind".into(), Value::from(challenge_kind));
                obj.insert(
                    "target_tx_cid".into(),
                    Value::String(hex::encode(target_cid)),
                );
                obj.insert("foundation".into(), Value::String(chosen_foundation));
                obj.insert(
                    "required_bond_lemma".into(),
                    Value::String(required_bond.to_string()),
                );
            }
            Ok(out)
        }
        Commands::Check(check_args) => crate::local_check::run_check_cli(*check_args).await,
        Commands::Shake(shake_args) => crate::shake::run_shake_cli(*shake_args).await,
        Commands::Tx { rpc, tx_cid } => {
            let client = RpcClient::new(&rpc);
            client.call("lmr_getTx", json!({ "tx_cid": tx_cid })).await
        }
        Commands::Goal { rpc, goal_id } => {
            let client = RpcClient::new(&rpc);
            client
                .call("lmr_getGoal", json!({ "goal_id": goal_id }))
                .await
        }
        Commands::Source {
            rpc,
            tx_cid,
            blob_index,
            out,
            expected_cid,
        } => {
            let tx_cid_hash = parse_hash32_str(&tx_cid, "tx_cid")?;
            let expected_cid_hash = expected_cid
                .as_deref()
                .map(|s| parse_hash32_str(s.trim(), "expected_cid"))
                .transpose()?;
            let client = RpcClient::new(&rpc);
            let res = client
                .call(
                    "lmr_getSource",
                    json!({ "tx_cid": tx_cid, "blob_index": blob_index }),
                )
                .await?;
            // R2C-04: Unconditionally verify non-evicted source blobs whether `--out` is set or NOT,
            // requiring at least one cryptographic content binding (`--expected-cid` or verified `TxHeader`)!
            if res.get("evicted").and_then(Value::as_bool) == Some(true) {
                if out.is_some() {
                    return Err("source blob was evicted on RPC node (cannot write --out)".into());
                }
                verify_evicted_source_identity(&tx_cid_hash, blob_index, &res)?;
                return Ok(res);
            }
            let manifest_bref_opt = resolve_manifest_blob_ref(
                &client,
                &tx_cid,
                &tx_cid_hash,
                blob_index,
                expected_cid_hash.is_some(),
            )
            .await?;
            let verified_src = verify_source_blob_integrity(
                &tx_cid_hash,
                blob_index,
                &res,
                expected_cid_hash.as_ref(),
                manifest_bref_opt.as_ref(),
            )?;
            if let Some(path) = out {
                fs::write(&path, verified_src.as_bytes()).map_err(|e| e.to_string())?;
            }
            Ok(res)
        }
        Commands::Stub {
            rpc,
            tx_cid,
            module,
            decl,
            verify,
            peer_rpc,
            no_stub,
            no_proof,
            network,
            genesis_hash,
            catalog,
            allow_unanchored_devnet,
        } => {
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(network.as_deref(), genesis_hash.as_deref())?;
            let client = RpcClient::new(&rpc);
            let mut params = serde_json::Map::new();
            if let Some(ref c) = tx_cid {
                params.insert("tx_cid".into(), Value::String(c.clone()));
            }
            if let Some(ref m) = module {
                params.insert("module_name".into(), Value::String(m.clone()));
            }
            if let Some(ref d) = decl {
                params.insert("decl_fqn".into(), Value::String(d.clone()));
            }
            params.insert("include_stub".into(), Value::Bool(!no_stub));
            params.insert("include_proof".into(), Value::Bool(!no_proof));

            let query_key_opt = if verify {
                Some(parse_stub_query_key(
                    tx_cid.as_deref(),
                    module.as_deref(),
                    decl.as_deref(),
                )?)
            } else {
                None
            };

            let mut resp = client.call("lmr_getStub", Value::Object(params)).await?;
            if let Some(query_key) = query_key_opt {
                let verification = run_light_stub_verification(
                    &client,
                    &query_key,
                    peer_rpc.as_deref(),
                    &resp,
                    !no_stub,
                    exp_net,
                    exp_gh.as_ref(),
                    catalog.as_deref(),
                    allow_unanchored_devnet,
                )
                .await?;
                resp["light_client_verification"] = verification;
            }
            Ok(resp)
        }
        Commands::SyncCatalog {
            rpc,
            out,
            watch,
            network,
            genesis_hash,
            genesis,
            genesis_goals,
            trusted_checkpoint,
        } => {
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(network.as_deref(), genesis_hash.as_deref())?;
            let cp_opt = trusted_checkpoint
                .as_deref()
                .map(parse_trusted_checkpoint)
                .transpose()?;
            let client = RpcClient::new(&rpc);
            let rep = run_catalog_sync(
                &client,
                &out,
                CatalogSyncOptions {
                    watch,
                    expected_network: exp_net,
                    expected_genesis_hash: exp_gh,
                    genesis_path: genesis,
                    genesis_goals_path: genesis_goals,
                    trusted_checkpoint: cp_opt,
                },
            )
            .await?;
            Ok(json!({
                "catalog_dir": out.display().to_string(),
                "cold_boot_height": rep.cold_boot_height.map(|h| h.to_string()),
                "goals_verified": rep.goals_verified,
                "stubs_verified": rep.stubs_verified,
                "blocks_applied": rep.blocks_applied.to_string(),
                "synced_height": rep.synced_height.to_string(),
            }))
        }
        Commands::Admin {
            admin_rpc,
            token_file,
            action,
        } => {
            // P3C-07 & R2C-10: Reject non-loopback URL and verify restricted file permissions BEFORE reading `webui.token`,
            // then immediately zeroize `token` in RAM after the call!
            validate_loopback_admin_url(&admin_rpc)?;
            verify_restricted_file_permissions(&token_file)?;
            let mut token = fs::read_to_string(&token_file)
                .map_err(|e| format!("failed to read token file '{}': {e}", token_file.display()))?;
            let client = RpcClient::new(&admin_rpc);
            let res = match action {
                AdminAction::Info => {
                    client
                        .admin_call(&token, "admin_getNodeInfo", json!({}))
                        .await
                }
                AdminAction::Peers => {
                    client.admin_call(&token, "admin_getPeers", json!({})).await
                }
                AdminAction::ExportBundle { kind } => {
                    client
                        .admin_call(&token, "admin_exportBundle", json!({ "kind": kind }))
                        .await
                }
                AdminAction::SealSectors => {
                    client
                        .admin_call(&token, "admin_sealSectors", json!({}))
                        .await
                }
                AdminAction::SignRegister {
                    funder,
                    reward_wallet,
                    archive,
                    kernel_stack,
                    foundations,
                    out,
                } => {
                    let mut p = serde_json::Map::new();
                    p.insert("funder_wallet".into(), Value::String(funder));
                    p.insert("reward_wallet".into(), Value::String(reward_wallet));
                    if let Some(a) = archive {
                        p.insert("is_archive".into(), Value::Bool(a));
                    }
                    if let Some(ks) = kernel_stack {
                        p.insert("kernel_stack".into(), Value::String(ks));
                    }
                    if !foundations.is_empty() {
                        p.insert(
                            "supported_foundations".into(),
                            Value::Array(foundations.into_iter().map(Value::String).collect()),
                        );
                    }
                    let resp = client
                        .admin_call(&token, "admin_signNodeRegister", Value::Object(p))
                        .await?;
                    if let Some(out_path) = out {
                        let pretty = serde_json::to_vec_pretty(&resp).map_err(|e| e.to_string())?;
                        fs::write(&out_path, pretty).map_err(|e| {
                            format!("failed to write reg-spec '{}': {e}", out_path.display())
                        })?;
                    }
                    Ok(resp)
                }
                AdminAction::Leave => {
                    client
                        .admin_call(&token, "admin_nodeLeave", json!({}))
                        .await
                }
                AdminAction::Heartbeat { archive } => {
                    let params = match archive {
                        Some(a) => json!({ "is_archive": a }),
                        None => json!({}),
                    };
                    client
                        .admin_call(&token, "admin_nodeHeartbeat", params)
                        .await
                }
            };
            zeroize_string(&mut token);
            res
        }
    }
}

/// Load a restricted `node.key.json` (`0600`, non-symlink) for local `node-bond --node-key`,
/// zeroizing all secret seed buffers immediately after deriving `(AuthKeypair, BlsSecretKey)`.
pub(crate) fn parse_challenge_kind(raw: &str) -> Result<u8, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "unsound-reverify" | "reverify" => Ok(1),
        "2" | "axiom-violation" | "axiom" => Ok(2),
        "3" | "counterexample" | "refute" => Ok(3),
        "4" | "soundness-witness" | "witness" => Ok(4),
        "5" | "wrongful-reject" | "appeal" => Ok(5),
        other => Err(format!(
            "invalid --kind '{other}' (expected 1|unsound-reverify, 2|axiom-violation, 3|counterexample, 4|soundness-witness, or 5|wrongful-reject)"
        )),
    }
}

pub(crate) fn parse_subgoal_arg(entry: &str) -> Result<(String, u16, std::path::PathBuf), String> {
    let mut parts = entry.splitn(3, '=');
    let sg_id = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            format!("--subgoal must be '<SUBGOAL_ID>=<WEIGHT_BPS>=<FILE.lean>', got '{entry}'")
        })?;
    let w_str = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            format!("--subgoal must be '<SUBGOAL_ID>=<WEIGHT_BPS>=<FILE.lean>', got '{entry}'")
        })?;
    let path_str = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            format!("--subgoal must be '<SUBGOAL_ID>=<WEIGHT_BPS>=<FILE.lean>', got '{entry}'")
        })?;
    let weight: u16 = w_str
        .parse()
        .map_err(|e| format!("invalid subgoal weight_bps '{w_str}' in '{entry}': {e}"))?;
    if weight > 10_000 {
        return Err(format!("subgoal '{sg_id}' weight_bps {weight} > 10_000"));
    }
    Ok((sg_id.to_string(), weight, std::path::PathBuf::from(path_str)))
}

fn load_node_key_pair_restricted(path: &Path) -> Result<(AuthKeypair, BlsSecretKey), String> {
    #[derive(serde::Deserialize)]
    struct NodeKeyJson {
        version: u8,
        alg: String,
        alg_id: u8,
        auth_seed_hex: String,
        bls_seed_hex: String,
        node_id: String,
    }
    verify_restricted_file_permissions(path)?;
    let mut raw = fs::read(path)
        .map_err(|e| format!("failed to read node key '{}': {e}", path.display()))?;
    let parsed_res: Result<NodeKeyJson, String> = serde_json::from_slice(&raw)
        .map_err(|e| format!("invalid node key JSON '{}': {e}", path.display()));
    zeroize_bytes(&mut raw);
    let mut nk = parsed_res?;
    if nk.version != 1 {
        zeroize_string(&mut nk.auth_seed_hex);
        zeroize_string(&mut nk.bls_seed_hex);
        return Err(format!("unsupported node key version {}", nk.version));
    }
    let expected_alg = match nk.alg_id {
        SIG_ALG_ML_DSA_44 => "mldsa44",
        SIG_ALG_ED25519 => "ed25519",
        other => {
            zeroize_string(&mut nk.auth_seed_hex);
            zeroize_string(&mut nk.bls_seed_hex);
            return Err(format!("unsupported node key alg_id {other}"));
        }
    };
    if nk.alg != expected_alg {
        zeroize_string(&mut nk.auth_seed_hex);
        zeroize_string(&mut nk.bls_seed_hex);
        return Err(format!(
            "corrupted node key '{}': alg '{}' does not match alg_id {}",
            path.display(),
            nk.alg,
            nk.alg_id
        ));
    }
    let auth_seed_res = parse_hash32_str(nk.auth_seed_hex.trim(), "auth_seed_hex");
    let bls_seed_res = parse_hash32_str(nk.bls_seed_hex.trim(), "bls_seed_hex");
    zeroize_string(&mut nk.auth_seed_hex);
    zeroize_string(&mut nk.bls_seed_hex);
    let mut auth_seed = auth_seed_res?;
    let mut bls_seed = match bls_seed_res {
        Ok(s) => s,
        Err(e) => {
            zeroize_bytes(&mut auth_seed);
            return Err(e);
        }
    };
    let auth_res = AuthKeypair::from_seed(nk.alg_id, &auth_seed).map_err(|e| e.to_string());
    let bls_res =
        BlsSecretKey::keygen_ietf(&bls_seed, b"lemmarium-node-bls").map_err(|e| e.to_string());
    zeroize_bytes(&mut auth_seed);
    zeroize_bytes(&mut bls_seed);
    let auth = auth_res?;
    let bls = bls_res?;
    if hex::encode(auth.public_key().derive_node_id()) != nk.node_id {
        return Err(format!("corrupted node key '{}': node_id mismatch", path.display()));
    }
    Ok((auth, bls))
}

fn parse_stub_query_key(
    tx_cid: Option<&str>,
    module: Option<&str>,
    decl: Option<&str>,
) -> Result<StubQueryKey, String> {
    match (tx_cid, module, decl) {
        (Some(c), None, None) => Ok(StubQueryKey::TxCid(parse_hash32_str(c, "tx_cid")?)),
        (None, Some(m), None) => Ok(StubQueryKey::ModuleName(m.to_string())),
        (None, None, Some(d)) => Ok(StubQueryKey::DeclFqn(d.to_string())),
        _ => Err(
            "stub --verify requires exactly ONE of --tx-cid, --module, or --decl".into(),
        ),
    }
}

fn extract_blob_ref_from_tx_header(
    tx_hdr: &TxHeader,
    expected_tx_cid: &Hash32,
    blob_index: u16,
) -> Result<ContentBlobRef, String> {
    let derived_cid = tx_hdr.tx_cid();
    if &derived_cid != expected_tx_cid {
        return Err(format!(
            "SECURITY VIOLATION: TxHeader tx_cid {} != requested {}",
            hex::encode(derived_cid),
            hex::encode(expected_tx_cid)
        ));
    }
    let manifest = tx_hdr.payload_head.content_manifest();
    let bref = manifest.get(blob_index as usize).ok_or_else(|| {
        format!(
            "SECURITY VIOLATION: blob_index {blob_index} out of bounds for tx {} content_manifest (len {})",
            hex::encode(expected_tx_cid),
            manifest.len()
        )
    })?;
    Ok(bref.clone())
}

/// Extract the signed `ContentBlobRef` at `blob_index` from `lmr_getTx`, verifying `tx_header.tx_cid() == tx_cid`.
fn extract_manifest_blob_ref(
    tx_resp: &Value,
    expected_tx_cid: &Hash32,
    blob_index: u16,
) -> Result<Option<ContentBlobRef>, String> {
    let Some(hdr_val) = tx_resp
        .get("execution_record_opt")
        .and_then(|r| r.get("tx_header"))
        .filter(|v| !v.is_null())
    else {
        return Ok(None);
    };
    let tx_hdr = parse_tx_header(hdr_val, false).map_err(|e| e.message)?;
    Ok(Some(extract_blob_ref_from_tx_header(
        &tx_hdr,
        expected_tx_cid,
        blob_index,
    )?))
}

/// Extract the signed `ContentBlobRef` at `blob_index` from `lmr_getBlocks(detail="body")`
/// (fallback for `0x02 PROOF_CHALLENGE` disputes where `execution_record_opt == null`, `R2C-04`).
pub(crate) fn extract_manifest_blob_ref_from_block_body(
    blocks_resp: &Value,
    expected_tx_cid: &Hash32,
    blob_index: u16,
) -> Result<Option<ContentBlobRef>, String> {
    let Some(body) = blocks_resp
        .get("blocks")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|b| b.get("body"))
    else {
        return Ok(None);
    };
    for field in ["filed_disputes", "ledger_txs"] {
        if let Some(arr) = body.get(field).and_then(Value::as_array) {
            for item in arr {
                let tx_hdr = parse_tx_header(item, false).map_err(|e| e.message)?;
                if &tx_hdr.tx_cid() == expected_tx_cid {
                    return Ok(Some(extract_blob_ref_from_tx_header(
                        &tx_hdr,
                        expected_tx_cid,
                        blob_index,
                    )?));
                }
            }
        }
    }
    Ok(None)
}

async fn resolve_manifest_blob_ref(
    client: &RpcClient,
    tx_cid_str: &str,
    tx_cid_hash: &Hash32,
    blob_index: u16,
    has_expected_cid: bool,
) -> Result<Option<ContentBlobRef>, String> {
    let tx_resp = match client
        .call("lmr_getTx", json!({ "tx_cid": tx_cid_str }))
        .await
    {
        Ok(v) => v,
        Err(e) => {
            if has_expected_cid {
                return Ok(None);
            }
            return Err(format!(
                "SECURITY VIOLATION: refusing unauthenticated source blob without --expected-cid because lmr_getTx failed: {e}"
            ));
        }
    };
    if let Some(bref) = extract_manifest_blob_ref(&tx_resp, tx_cid_hash, blob_index)? {
        return Ok(Some(bref));
    }
    // Fallback for `0x02 PROOF_CHALLENGE` disputes (where `execution_record_opt == null`):
    // fetch `lmr_getBlocks(from_height = included_block, count = 1, detail = "body")`!
    if let Some(inc_val) = tx_resp.get("included_block").filter(|v| !v.is_null()) {
        let included_block =
            parse_u64_dec_str(inc_val, "included_block").map_err(|e| e.message)?;
        match client
            .call(
                "lmr_getBlocks",
                json!({
                    "from_height": included_block.to_string(),
                    "count": 1,
                    "detail": "body"
                }),
            )
            .await
        {
            Ok(blocks_resp) => {
                if let Some(bref) = extract_manifest_blob_ref_from_block_body(
                    &blocks_resp,
                    tx_cid_hash,
                    blob_index,
                )? {
                    return Ok(Some(bref));
                }
            }
            Err(e) if !has_expected_cid => {
                return Err(format!(
                    "SECURITY VIOLATION: refusing unauthenticated source blob without --expected-cid because lmr_getBlocks(detail='body') at #{included_block} failed: {e}"
                ));
            }
            Err(_) => {}
        }
    }
    Ok(None)
}

fn verify_evicted_source_identity(
    expected_tx_cid: &Hash32,
    expected_blob_index: u16,
    res: &Value,
) -> Result<(), String> {
    let resp_cid = parse_hash32_hex(
        res.get("tx_cid").ok_or("lmr_getSource missing tx_cid")?,
        "tx_cid",
    )
    .map_err(|e| e.message)?;
    if &resp_cid != expected_tx_cid {
        return Err(format!(
            "SECURITY VIOLATION: lmr_getSource tx_cid {} != requested {}",
            hex::encode(resp_cid),
            hex::encode(expected_tx_cid)
        ));
    }
    let resp_idx = res
        .get("blob_index")
        .and_then(Value::as_u64)
        .ok_or("lmr_getSource missing blob_index")?;
    if resp_idx != expected_blob_index as u64 {
        return Err(format!(
            "SECURITY VIOLATION: lmr_getSource blob_index {resp_idx} != requested {expected_blob_index}"
        ));
    }
    Ok(())
}

/// Verify `SHA256(raw)` and `chunk_root(raw)` integrity of an `lmr_getSource` payload unconditionally,
/// failing closed unless at least one cryptographic content binding (`--expected-cid` or verified
/// `TxHeader.content_manifest[blob_index]`) succeeds (`P3C-07`, `R2C-04`).
pub(crate) fn verify_source_blob_integrity<'a>(
    expected_tx_cid: &Hash32,
    expected_blob_index: u16,
    res: &'a Value,
    expected_cid_opt: Option<&Hash32>,
    manifest_bref_opt: Option<&ContentBlobRef>,
) -> Result<&'a str, String> {
    if res.get("evicted").and_then(Value::as_bool) == Some(true) {
        return Err("source blob was evicted on RPC node (cannot write --out)".into());
    }
    if expected_cid_opt.is_none() && manifest_bref_opt.is_none() {
        return Err(
            "SECURITY VIOLATION: refusing unauthenticated source blob (neither --expected-cid nor a verified TxHeader content_manifest bound this blob)"
                .into(),
        );
    }
    verify_evicted_source_identity(expected_tx_cid, expected_blob_index, res)?;
    let src = res
        .get("source_utf8")
        .and_then(Value::as_str)
        .ok_or("lmr_getSource missing non-null source_utf8")?;
    let raw = src.as_bytes();
    let resp_raw_bytes = res
        .get("raw_bytes")
        .and_then(Value::as_u64)
        .ok_or("lmr_getSource missing raw_bytes")?;
    if raw.len() as u64 != resp_raw_bytes {
        return Err(format!(
            "SECURITY VIOLATION: lmr_getSource raw length {} != declared raw_bytes {resp_raw_bytes}",
            raw.len()
        ));
    }
    let resp_chunk_root = parse_hash32_hex(
        res.get("chunk_root")
            .ok_or("lmr_getSource missing chunk_root")?,
        "chunk_root",
    )
    .map_err(|e| e.message)?;
    let actual_chunk_root =
        chunk_root(raw).map_err(|e| format!("source chunk_root failed: {e}"))?;
    if actual_chunk_root != resp_chunk_root {
        return Err(format!(
            "SECURITY VIOLATION: chunk_root(source) {} != RPC chunk_root {}",
            hex::encode(actual_chunk_root),
            hex::encode(resp_chunk_root)
        ));
    }
    let actual_cid = sha256(raw);
    if let Some(exp_cid) = expected_cid_opt
        && &actual_cid != exp_cid
    {
        return Err(format!(
            "SECURITY VIOLATION: SHA256(source) {} != --expected-cid {}",
            hex::encode(actual_cid),
            hex::encode(exp_cid)
        ));
    }
    if let Some(bref) = manifest_bref_opt {
        if actual_cid != bref.cid {
            return Err(format!(
                "SECURITY VIOLATION: SHA256(source) {} != signed TxHeader content_manifest.cid {}",
                hex::encode(actual_cid),
                hex::encode(bref.cid)
            ));
        }
        if actual_chunk_root != bref.chunk_root {
            return Err(format!(
                "SECURITY VIOLATION: chunk_root(source) {} != signed TxHeader content_manifest.chunk_root {}",
                hex::encode(actual_chunk_root),
                hex::encode(bref.chunk_root)
            ));
        }
        if raw.len() as u32 != bref.raw_bytes {
            return Err(format!(
                "SECURITY VIOLATION: source length {} != signed TxHeader content_manifest.raw_bytes {}",
                raw.len(),
                bref.raw_bytes
            ));
        }
    }
    Ok(src)
}

async fn send_tx_and_optionally_wait(
    client: &RpcClient,
    env: &TxEnvelope,
    wait: bool,
) -> Result<Value, String> {
    let env_b64 = encode_base64_standard(&env.encode_canonical());
    let mut out = client
        .call("lmr_sendTx", json!({ "envelope_b64": env_b64 }))
        .await?;
    if wait && let Some(cid) = out.get("tx_cid").and_then(Value::as_str) {
        let term = client.wait_for_tx_terminal(cid).await?;
        out["terminal"] = term;
    }
    Ok(out)
}

async fn fetch_submit_context(
    client: &RpcClient,
    wallet_id: &Hash32,
    expected_network: Option<Network>,
    expected_genesis_hash: Option<&Hash32>,
) -> Result<SubmitContext, String> {
    let status = client.call("lmr_getStatus", json!({})).await?;
    let chain = status
        .get("chain")
        .and_then(Value::as_object)
        .ok_or("missing chain in lmr_getStatus")?;
    let fees = status
        .get("fees")
        .and_then(Value::as_object)
        .ok_or("missing fees in lmr_getStatus")?;
    let net = parse_network(chain.get("network").ok_or("network")?, "network")
        .map_err(|e| e.message)?;
    let genesis_hash =
        parse_hash32_hex(chain.get("genesis_hash").ok_or("genesis_hash")?, "genesis_hash")
            .map_err(|e| e.message)?;
    validate_chain_pin(net, &genesis_hash, expected_network, expected_genesis_hash)?;

    let ctx = parse_hash32_hex(
        chain
            .get("chain_context_hash")
            .ok_or("chain_context_hash")?,
        "chain_context_hash",
    )
    .map_err(|e| e.message)?;
    let block_ref = parse_u64_dec_str(
        chain
            .get("recommended_block_ref")
            .ok_or("recommended_block_ref")?,
        "recommended_block_ref",
    )
    .map_err(|e| e.message)?;
    let transfer_fee = parse_u64_dec_str(
        fees.get("transfer_fee").ok_or("transfer_fee")?,
        "transfer_fee",
    )
    .map_err(|e| e.message)?;
    let base_rate = parse_u64_dec_str(fees.get("base_rate").ok_or("base_rate")?, "base_rate")
        .map_err(|e| e.message)?;
    let ema_base_rate = parse_u64_dec_str(
        fees.get("ema_base_rate").ok_or("ema_base_rate")?,
        "ema_base_rate",
    )
    .map_err(|e| e.message)?;
    let foundations: Vec<String> = chain
        .get("active_foundations")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();

    let acc = client
        .call("lmr_getAccount", json!({ "wallet": hex::encode(wallet_id) }))
        .await?;
    let base_seq = parse_u64_dec_str(acc.get("base_seq").ok_or("base_seq")?, "base_seq")
        .map_err(|e| e.message)?;
    let bitmap = parse_u64_dec_str(
        acc.get("seq_bitmap_u64").ok_or("seq_bitmap_u64")?,
        "seq_bitmap_u64",
    )
    .map_err(|e| e.message)?;
    let pubkey_cached = acc
        .get("pubkey_cached")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let pending_seqs: Vec<u64> = acc
        .get("pending_seqs")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                .collect()
        })
        .unwrap_or_default();
    let seq = allocate_next_seq(base_seq, bitmap, &pending_seqs)?;
    Ok(SubmitContext {
        network: net,
        genesis_hash,
        chain_context_hash: ctx,
        block_ref,
        seq,
        pubkey_cached,
        transfer_fee,
        base_rate,
        ema_base_rate,
        foundations,
    })
}

/// Authenticate `lmr_getStatus` fee rates against `BlockHeader[block_ref]` with a mandatory
/// cryptographic trust anchor (`--catalog` and/or `--peer-rpc`, or Devnet-only
/// `--allow-unanchored-devnet`) BEFORE signing a fee-uncapped compile tx (`R2C-05`, `R3C-03`).
#[allow(clippy::too_many_arguments)]
async fn verify_block_ref_fee_rates(
    client: &RpcClient,
    block_ref: u64,
    network: Network,
    genesis_hash: &Hash32,
    chain_context_hash: &Hash32,
    status_base_rate: u64,
    status_ema_base_rate: u64,
    catalog_dir_opt: Option<&Path>,
    peer_rpc_opt: Option<&str>,
    allow_unanchored_devnet: bool,
) -> Result<(), String> {
    if block_ref == 0 {
        if status_base_rate != MIN_BASE_RATE_LEMMA || status_ema_base_rate != MIN_BASE_RATE_LEMMA {
            return Err(format!(
                "SECURITY VIOLATION: at block_ref=0 lmr_getStatus reported base_rate={status_base_rate}, ema_base_rate={status_ema_base_rate} (expected MIN_BASE_RATE_LEMMA={MIN_BASE_RATE_LEMMA})"
            ));
        }
        if let Some(dir) = catalog_dir_opt {
            let cat = load_catalog_trust_context(dir, 0, None)?;
            validate_chain_pin(network, genesis_hash, Some(cat.network), Some(&cat.genesis_hash))?;
        }
        if let Some(peer_url) = peer_rpc_opt {
            let pc = RpcClient::new(peer_url);
            let st = pc.call("lmr_getStatus", json!({})).await?;
            let pchain = st
                .get("chain")
                .and_then(Value::as_object)
                .ok_or("peer RPC missing chain in lmr_getStatus")?;
            let peer_net =
                parse_network(pchain.get("network").ok_or("peer network")?, "network")
                    .map_err(|e| e.message)?;
            let peer_gh = parse_hash32_hex(
                pchain.get("genesis_hash").ok_or("peer genesis_hash")?,
                "genesis_hash",
            )
            .map_err(|e| e.message)?;
            validate_chain_pin(peer_net, &peer_gh, Some(network), Some(genesis_hash))?;
        }
        return Ok(());
    }

    // R3C-03: Fail closed for `block_ref > 0` unless `--catalog` or `--peer-rpc` anchors
    // `BlockHeader[block_ref]` (or explicit Devnet-only `--allow-unanchored-devnet` override).
    if catalog_dir_opt.is_none() && peer_rpc_opt.is_none() {
        if allow_unanchored_devnet {
            if network != Network::Devnet {
                return Err(format!(
                    "SECURITY VIOLATION: --allow-unanchored-devnet is strictly forbidden on '{}'",
                    network_to_str(network)
                ));
            }
            eprintln!(
                "warning: verifying BlockHeader #{block_ref} fee rates without --catalog or --peer-rpc (--allow-unanchored-devnet on devnet)"
            );
        } else {
            return Err(format!(
                "SECURITY VIOLATION: BlockHeader #{block_ref} fee verification is NOT cryptographically anchored; supply --catalog <dir> (synced to #{block_ref} or #{}) or --peer-rpc <url> (or --allow-unanchored-devnet on devnet only)",
                block_ref.saturating_sub(1)
            ));
        }
    }

    let blocks_res = client
        .call(
            "lmr_getBlocks",
            json!({ "from_height": block_ref.to_string(), "count": 1, "detail": "headers" }),
        )
        .await?;
    let blk = blocks_res
        .get("blocks")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .ok_or_else(|| format!("BlockHeader #{block_ref} unavailable for fee verification"))?;
    let hdr_val = blk
        .get("header")
        .ok_or_else(|| format!("BlockHeader #{block_ref} missing header field"))?;
    let header = parse_block_header(hdr_val).map_err(|e| e.message)?;
    if header.block_height != block_ref {
        return Err(format!(
            "SECURITY VIOLATION: BlockHeader height {} != block_ref {block_ref}",
            header.block_height
        ));
    }
    if &header.genesis_hash != genesis_hash {
        return Err(format!(
            "SECURITY VIOLATION: BlockHeader #{block_ref} genesis_hash {} != pinned {}",
            hex::encode(header.genesis_hash),
            hex::encode(genesis_hash)
        ));
    }
    let hh = header.header_hash();
    if let Some(claimed_hh_val) = blk.get("header_hash") {
        let claimed_hh = parse_hash32_hex(claimed_hh_val, "header_hash").map_err(|e| e.message)?;
        if claimed_hh != hh {
            return Err(format!(
                "SECURITY VIOLATION: BlockHeader #{block_ref} header_hash mismatch"
            ));
        }
    }
    let fc_val = blk
        .get("finality_cert")
        .filter(|v| !v.is_null())
        .ok_or_else(|| format!("Block #{block_ref} missing finality_cert"))?;
    let fc = parse_finality_cert(fc_val)?;
    verify_finality_cert_structure(&header, &fc)?;

    if header.next_base_rate != status_base_rate || header.next_ema_base_rate != status_ema_base_rate
    {
        return Err(format!(
            "SECURITY VIOLATION: lmr_getStatus fee rates (base_rate={status_base_rate}, ema_base_rate={status_ema_base_rate}) mismatch BlockHeader #{block_ref} (next_base_rate={}, next_ema_base_rate={})",
            header.next_base_rate, header.next_ema_base_rate
        ));
    }

    if let Some(dir) = catalog_dir_opt {
        let cat = load_catalog_trust_context(dir, block_ref, None)?;
        validate_chain_pin(network, genesis_hash, Some(cat.network), Some(&cat.genesis_hash))?;
        let mut anchored = false;
        if let Some(local_hh) = cat.header_hash_at_target {
            if local_hh != hh {
                return Err(format!(
                    "SECURITY VIOLATION: BlockHeader #{block_ref} hash {} mismatches trusted --catalog header {}",
                    hex::encode(hh),
                    hex::encode(local_hh)
                ));
            }
            if let Some(ref local_hdr) = cat.header_at_target
                && (local_hdr.next_base_rate != status_base_rate
                    || local_hdr.next_ema_base_rate != status_ema_base_rate)
            {
                return Err(format!(
                    "SECURITY VIOLATION: BlockHeader #{block_ref} fee rates mismatch trusted --catalog header"
                ));
            }
            anchored = true;
        }
        if let (Some(prev_roster), Some(prev_seed)) =
            (&cat.prev_roster_for_target, cat.prev_seed_at_target)
        {
            let params = cat.effective_params(prev_roster.len());
            verify_finality_cert_quorum(
                network,
                chain_context_hash,
                &header,
                &fc,
                prev_roster,
                &prev_seed,
                &params,
            )?;
            anchored = true;
        }
        if !anchored {
            return Err(format!(
                "SECURITY VIOLATION: --catalog cannot verify BlockHeader #{block_ref} (sync catalog to >= #{})",
                block_ref.saturating_sub(1)
            ));
        }
    }

    if let Some(peer_url) = peer_rpc_opt {
        let pc = RpcClient::new(peer_url);
        let st = pc.call("lmr_getStatus", json!({})).await?;
        let pchain = st
            .get("chain")
            .and_then(Value::as_object)
            .ok_or("peer RPC missing chain in lmr_getStatus")?;
        let peer_net = parse_network(pchain.get("network").ok_or("peer network")?, "network")
            .map_err(|e| e.message)?;
        let peer_gh = parse_hash32_hex(
            pchain.get("genesis_hash").ok_or("peer genesis_hash")?,
            "genesis_hash",
        )
        .map_err(|e| e.message)?;
        validate_chain_pin(peer_net, &peer_gh, Some(network), Some(genesis_hash))?;

        let peer_blocks = pc
            .call(
                "lmr_getBlocks",
                json!({ "from_height": block_ref.to_string(), "count": 1, "detail": "headers" }),
            )
            .await?;
        let pblk = peer_blocks
            .get("blocks")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .ok_or_else(|| format!("--peer-rpc missing BlockHeader #{block_ref}"))?;
        let phdr = parse_block_header(
            pblk.get("header")
                .ok_or_else(|| format!("--peer-rpc BlockHeader #{block_ref} missing header"))?,
        )
        .map_err(|e| e.message)?;
        if phdr.block_height != block_ref
            || &phdr.genesis_hash != genesis_hash
            || phdr.header_hash() != hh
            || phdr.next_base_rate != header.next_base_rate
            || phdr.next_ema_base_rate != header.next_ema_base_rate
        {
            return Err(format!(
                "SECURITY VIOLATION: --peer-rpc BlockHeader #{block_ref} hash or fee rates mismatch primary RPC"
            ));
        }
    }

    Ok(())
}

fn preconfirm_record_matches_query(
    rec: &TxExecutionRecord,
    query: &StubQueryKey,
) -> Result<(), String> {
    match query {
        StubQueryKey::TxCid(expected_cid) => {
            if &rec.tx_header.tx_cid() != expected_cid {
                return Err("PRECONFIRMED record tx_cid mismatch with --tx-cid".into());
            }
        }
        StubQueryKey::ModuleName(expected_mod) => match &rec.tx_header.payload_head {
            TxPayloadHead::ProofSubmit { module_name, .. } if module_name == expected_mod => {}
            _ => {
                return Err(format!(
                    "PRECONFIRMED record does not match requested --module '{expected_mod}'"
                ));
            }
        },
        StubQueryKey::DeclFqn(expected_decl) => {
            if !rec
                .outcome_cert
                .outcome
                .exported_decls
                .iter()
                .any(|d| d.name == *expected_decl)
            {
                return Err(format!(
                    "PRECONFIRMED record does not export requested --decl '{expected_decl}'"
                ));
            }
        }
    }
    Ok(())
}

/// Pure zero-trust verifier for `lmr_getStub` payloads against a verified `BlockHeader` (`P3C-01`).
pub(crate) fn verify_stub_payload_zero_trust(
    query: &StubQueryKey,
    header: &BlockHeader,
    stub_resp: &Value,
    verify_body: bool,
    freshness: &FreshnessStatus,
    preconfirm_anchor: Option<&PreconfirmAnchor<'_>>,
) -> Result<Value, String> {
    let at_height = header.block_height;
    let is_stale = matches!(freshness, FreshnessStatus::StaleHeader { .. });
    let freshness_banner = match freshness {
        FreshnessStatus::Fresh => format!("Verified fresh at Block #{at_height}"),
        FreshnessStatus::StaleHeader { reason } => reason.clone(),
        FreshnessStatus::UnconfirmedFreshness { at_height: h } => {
            format!("Verified as of Block #{h} (freshness unconfirmed)")
        }
    };

    let claimed_str = stub_resp
        .get("state_status")
        .and_then(Value::as_str)
        .ok_or("missing state_status")?;
    let claimed_status = match claimed_str {
        "REVOKED" => StubStateStatus::Revoked,
        "TAINTED" => StubStateStatus::Tainted,
        "HEALED" => StubStateStatus::Healed,
        "FINALIZED" => StubStateStatus::Finalized,
        "PRECONFIRMED" => StubStateStatus::Preconfirmed,
        "UNKNOWN" | "NOT_FOUND" => StubStateStatus::Unknown,
        other => return Err(format!("unknown state_status '{other}'")),
    };

    let resp_tx_cid_opt = match stub_resp.get("tx_cid_opt") {
        Some(v) if !v.is_null() => Some(parse_hash32_hex(v, "tx_cid_opt").map_err(|e| e.message)?),
        _ => None,
    };
    let stub_leaf_opt = match stub_resp.get("stub_leaf_opt") {
        Some(v) if !v.is_null() => Some(parse_stub_leaf(v).map_err(|e| e.message)?),
        _ => None,
    };
    let patch_stub_leaf_opt = match stub_resp.get("patch_stub_leaf_opt") {
        Some(v) if !v.is_null() => Some(parse_stub_leaf(v).map_err(|e| e.message)?),
        _ => None,
    };
    let active_patch_cid_opt = match stub_resp.get("active_patch_cid_opt") {
        Some(v) if !v.is_null() => {
            Some(parse_hash32_hex(v, "active_patch_cid_opt").map_err(|e| e.message)?)
        }
        _ => None,
    };
    let da_confirmed_block_opt = match stub_resp.get("da_confirmed_block_opt") {
        Some(v) if !v.is_null() => {
            Some(parse_u64_dec_str(v, "da_confirmed_block_opt").map_err(|e| e.message)?)
        }
        _ => None,
    };
    let smt_proof_opt = match stub_resp.get("smt_proof_opt") {
        Some(v) if !v.is_null() => Some(parse_smt_proof(v).map_err(|e| e.message)?),
        _ => None,
    };
    let patch_smt_proof_opt = match stub_resp.get("patch_smt_proof_opt") {
        Some(v) if !v.is_null() => Some(parse_smt_proof(v).map_err(|e| e.message)?),
        _ => None,
    };
    let da_smt_proof_opt = match stub_resp.get("da_smt_proof_opt") {
        Some(v) if !v.is_null() => Some(parse_smt_proof(v).map_err(|e| e.message)?),
        _ => None,
    };
    let reject_smt_proof_opt = match stub_resp.get("reject_smt_proof_opt") {
        Some(v) if !v.is_null() => Some(parse_smt_proof(v).map_err(|e| e.message)?),
        _ => None,
    };
    let lock_smt_proof_opt = match stub_resp.get("lock_smt_proof_opt") {
        Some(v) if !v.is_null() => Some(parse_smt_proof(v).map_err(|e| e.message)?),
        _ => None,
    };
    let preconfirm_record_opt = match stub_resp.get("preconfirm_record_opt") {
        Some(v) if !v.is_null() => Some(parse_tx_execution_record(v)?),
        _ => None,
    };
    let stub_lean_bytes_opt = stub_resp
        .get("stub_lean_utf8_opt")
        .and_then(Value::as_str)
        .map(str::as_bytes);

    // Strictly bind query key -> tx_cid and verify `0x12`/`0x13` lock proofs when querying by module/decl!
    let (resolved_tx_cid, lock_verified) = match query {
        StubQueryKey::TxCid(expected_cid) => {
            if let Some(got_cid) = resp_tx_cid_opt
                && &got_cid != expected_cid
            {
                return Err(format!(
                    "SECURITY VIOLATION: RPC tx_cid_opt {} != requested --tx-cid {}",
                    hex::encode(got_cid),
                    hex::encode(expected_cid)
                ));
            }
            if let Some(ref rec) = preconfirm_record_opt {
                preconfirm_record_matches_query(rec, query)?;
            }
            (*expected_cid, false)
        }
        StubQueryKey::ModuleName(name) | StubQueryKey::DeclFqn(name) => {
            let (prefix, label) = match query {
                StubQueryKey::ModuleName(_) => (PREFIX_MODULE_LOCK, "0x12 module"),
                StubQueryKey::DeclFqn(_) => (PREFIX_DECL_LOCK, "0x13 decl"),
                StubQueryKey::TxCid(_) => unreachable!(),
            };
            let lock_key = key_str(prefix, name);
            match resp_tx_cid_opt {
                None => {
                    if claimed_status == StubStateStatus::Unknown {
                        let lock_proof = lock_smt_proof_opt
                            .as_ref()
                            .or(smt_proof_opt.as_ref())
                            .ok_or_else(|| {
                                format!(
                                    "SPEC-05 §5 missing lock_smt_proof_opt non-existence proof for {label} '{name}' when tx_cid_opt is null"
                                )
                            })?;
                        if !jmt_verify_non_existence(
                            &header.stubs_merkle_root,
                            &lock_key,
                            lock_proof,
                        ) {
                            return Err(format!(
                                "SPEC-05 §5 {label} lock non-existence proof FAILED"
                            ));
                        }
                        return Ok(json!({
                            "verified": !is_stale,
                            "stale_header": is_stale,
                            "status": claimed_str,
                            "at_height": at_height.to_string(),
                            "lock_verified": true,
                            "freshness_banner": freshness_banner,
                            "note": format!("verified {label} lock non-existence in stubs_merkle_root"),
                        }));
                    }
                    if claimed_status == StubStateStatus::Preconfirmed {
                        let rec = preconfirm_record_opt.as_ref().ok_or(
                            "SPEC-05 §5 PRECONFIRMED response missing preconfirm_record_opt",
                        )?;
                        preconfirm_record_matches_query(rec, query)?;
                        // R2C-06: Unconditionally require & verify 0x12/0x13 lock non-existence!
                        let lp = lock_smt_proof_opt.as_ref().ok_or_else(|| {
                            format!(
                                "SPEC-05 §5 PRECONFIRMED {label} query missing required lock_smt_proof_opt non-existence proof"
                            )
                        })?;
                        if !jmt_verify_non_existence(&header.stubs_merkle_root, &lock_key, lp) {
                            return Err(format!(
                                "SPEC-05 §5 {label} lock non-existence proof FAILED"
                            ));
                        }
                        (rec.tx_header.tx_cid(), true)
                    } else {
                        return Err(format!(
                            "SECURITY VIOLATION: RPC claimed '{claimed_str}' for {label} '{name}' with tx_cid_opt == null"
                        ));
                    }
                }
                Some(tx_cid) => {
                    if claimed_status == StubStateStatus::Preconfirmed {
                        let rec = preconfirm_record_opt.as_ref().ok_or(
                            "SPEC-05 §5 PRECONFIRMED response missing preconfirm_record_opt",
                        )?;
                        if rec.tx_header.tx_cid() != tx_cid {
                            return Err(
                                "SECURITY VIOLATION: preconfirm_record_opt tx_cid != tx_cid_opt"
                                    .into(),
                            );
                        }
                        preconfirm_record_matches_query(rec, query)?;
                        // R2C-06: Unconditionally require & verify 0x12/0x13 lock non-existence!
                        let lp = lock_smt_proof_opt.as_ref().ok_or_else(|| {
                            format!(
                                "SPEC-05 §5 PRECONFIRMED {label} query missing required lock_smt_proof_opt non-existence proof"
                            )
                        })?;
                        if !jmt_verify_non_existence(&header.stubs_merkle_root, &lock_key, lp) {
                            return Err(format!(
                                "SPEC-05 §5 {label} lock non-existence proof FAILED"
                            ));
                        }
                        (tx_cid, true)
                    } else {
                        let lock_proof = lock_smt_proof_opt.as_ref().ok_or_else(|| {
                            format!(
                                "SPEC-05 §5 missing lock_smt_proof_opt for {label} inclusion verification"
                            )
                        })?;
                        let lock_val = Hash32Leaf(tx_cid).encode_canonical();
                        if !jmt_verify_inclusion(
                            &header.stubs_merkle_root,
                            &lock_key,
                            &lock_val,
                            lock_proof,
                        ) {
                            return Err(format!(
                                "SPEC-05 §5 {label} lock inclusion proof FAILED"
                            ));
                        }
                        (tx_cid, true)
                    }
                }
            }
        }
    };

    let outcome = verify_light_stub_response(
        header,
        &LightStubResponse {
            tx_cid: resolved_tx_cid,
            claimed_status,
            stub_leaf_opt: stub_leaf_opt.as_ref(),
            stub_lean_utf8_opt: stub_lean_bytes_opt,
            active_patch_cid_opt,
            patch_stub_leaf_opt: patch_stub_leaf_opt.as_ref(),
            da_confirmed_block_opt,
            smt_proof_opt: smt_proof_opt.as_ref(),
            patch_smt_proof_opt: patch_smt_proof_opt.as_ref(),
            da_smt_proof_opt: da_smt_proof_opt.as_ref(),
            reject_smt_proof_opt: reject_smt_proof_opt.as_ref(),
            preconfirm_record_opt: preconfirm_record_opt.as_ref(),
        },
        verify_body,
        preconfirm_anchor,
    )
    .map_err(|e| format!("SPEC-05 §5 light-client JMT verification FAILED: {e}"))?;

    Ok(json!({
        "verified": !is_stale,
        "stale_header": is_stale,
        "status": outcome.status.as_str(),
        "tx_cid": hex::encode(outcome.tx_cid),
        "effective_cid": hex::encode(outcome.effective_cid),
        "at_height": outcome.at_height.to_string(),
        "da_confirmed_block_opt": outcome.da_confirmed_block_opt.map(|h| h.to_string()),
        "lock_verified": lock_verified,
        "freshness_banner": freshness_banner,
    }))
}

/// Enforce fail-closed cryptographic trust anchoring for `stub --verify` (`R2C-01`).
pub(crate) fn check_stub_trust_anchor(
    reported_net: Network,
    at_height: u64,
    finality_quorum_verified: bool,
    catalog_header_matched: bool,
    peer_header_matched: bool,
    allow_unanchored_devnet: bool,
) -> Result<&'static str, String> {
    if finality_quorum_verified {
        return Ok("catalog_finality_quorum");
    }
    if catalog_header_matched {
        return Ok("catalog_header_hash");
    }
    if peer_header_matched {
        return Ok("peer_rpc_header_crosscheck");
    }
    if allow_unanchored_devnet {
        if reported_net != Network::Devnet {
            return Err(format!(
                "SECURITY VIOLATION: --allow-unanchored-devnet is strictly forbidden on '{}'",
                network_to_str(reported_net)
            ));
        }
        return Ok("unanchored_devnet_override");
    }
    Err(format!(
        "SECURITY VIOLATION: BlockHeader #{at_height} is NOT cryptographically anchored; supply --catalog <dir> (synced to #{at_height} or #{}) or --peer-rpc <url> to verify header trust (or --allow-unanchored-devnet on devnet only)",
        at_height.saturating_sub(1)
    ))
}

#[allow(clippy::too_many_arguments)]
async fn run_light_stub_verification(
    client: &RpcClient,
    query: &StubQueryKey,
    peer_rpc_opt: Option<&str>,
    stub_resp: &Value,
    verify_body: bool,
    expected_network: Option<Network>,
    expected_genesis_hash: Option<&Hash32>,
    catalog_dir_opt: Option<&Path>,
    allow_unanchored_devnet: bool,
) -> Result<Value, String> {
    let at_height = parse_u64_dec_str(
        stub_resp.get("at_height").ok_or("missing at_height")?,
        "at_height",
    )
    .map_err(|e| e.message)?;
    if at_height == 0 {
        return Err("cannot run JMT header verification at height 0 (no finalized blocks yet)".into());
    }

    // Validate RPC chain identity against pinned CLI flags & optional local catalog!
    let status = client.call("lmr_getStatus", json!({})).await?;
    let chain = status
        .get("chain")
        .and_then(Value::as_object)
        .ok_or("missing chain in lmr_getStatus")?;
    let reported_net = parse_network(chain.get("network").ok_or("network")?, "network")
        .map_err(|e| e.message)?;
    let reported_genesis =
        parse_hash32_hex(chain.get("genesis_hash").ok_or("genesis_hash")?, "genesis_hash")
            .map_err(|e| e.message)?;
    let chain_context_hash = parse_hash32_hex(
        chain
            .get("chain_context_hash")
            .ok_or("chain_context_hash")?,
        "chain_context_hash",
    )
    .map_err(|e| e.message)?;
    validate_chain_pin(
        reported_net,
        &reported_genesis,
        expected_network,
        expected_genesis_hash,
    )?;

    let preconfirm_block_ref_opt = match stub_resp.get("preconfirm_record_opt") {
        Some(v) if !v.is_null() => Some(parse_tx_execution_record(v)?.tx_header.block_ref),
        _ => None,
    };
    let catalog_ctx_opt = match catalog_dir_opt {
        Some(dir) => {
            let ctx = load_catalog_trust_context(dir, at_height, preconfirm_block_ref_opt)?;
            validate_chain_pin(
                reported_net,
                &reported_genesis,
                Some(ctx.network),
                Some(&ctx.genesis_hash),
            )?;
            Some(ctx)
        }
        None => None,
    };

    let blocks_res = client
        .call(
            "lmr_getBlocks",
            json!({ "from_height": at_height.to_string(), "count": 1, "detail": "headers" }),
        )
        .await?;
    let blk = blocks_res
        .get("blocks")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .ok_or_else(|| format!("BlockHeader #{at_height} unavailable"))?;
    let hdr_val = blk
        .get("header")
        .ok_or_else(|| format!("BlockHeader #{at_height} missing header field"))?;
    let header = parse_block_header(hdr_val).map_err(|e| e.message)?;
    if header.block_height != at_height {
        return Err(format!(
            "SECURITY VIOLATION: BlockHeader height {} != stub at_height {at_height}",
            header.block_height
        ));
    }
    if header.genesis_hash != reported_genesis {
        return Err(format!(
            "SECURITY VIOLATION: BlockHeader #{at_height} genesis_hash {} != pinned {}",
            hex::encode(header.genesis_hash),
            hex::encode(reported_genesis)
        ));
    }
    let hh = header.header_hash();
    if let Some(claimed_hh_val) = blk.get("header_hash") {
        let claimed_hh = parse_hash32_hex(claimed_hh_val, "header_hash").map_err(|e| e.message)?;
        if claimed_hh != hh {
            return Err("SECURITY VIOLATION: BlockHeader header_hash mismatch".into());
        }
    }

    // Verify FinalityCert structure, plus full Q(W) quorum & local header hash when catalog context is available!
    let mut finality_quorum_verified = false;
    let mut catalog_header_matched = false;
    if let Some(fc_val) = blk.get("finality_cert").filter(|v| !v.is_null()) {
        let fc = parse_finality_cert(fc_val)?;
        verify_finality_cert_structure(&header, &fc)?;
        if let Some(ref cat) = catalog_ctx_opt
            && let (Some(prev_roster), Some(prev_seed)) =
                (&cat.prev_roster_for_target, cat.prev_seed_at_target)
        {
            let params = cat.effective_params(prev_roster.len());
            verify_finality_cert_quorum(
                reported_net,
                &chain_context_hash,
                &header,
                &fc,
                prev_roster,
                &prev_seed,
                &params,
            )?;
            finality_quorum_verified = true;
        }
    } else {
        return Err(format!("Block #{at_height} missing finality_cert"));
    }
    if let Some(ref cat) = catalog_ctx_opt
        && let Some(local_hh) = cat.header_hash_at_target
    {
        if local_hh != hh {
            return Err(format!(
                "SECURITY VIOLATION: RPC BlockHeader #{at_height} hash {} mismatches trusted local catalog header {}",
                hex::encode(hh),
                hex::encode(local_hh)
            ));
        }
        catalog_header_matched = true;
    }

    // R2C-01: When `--peer-rpc` is supplied, cross-check BOTH `latest_height` AND exact
    // `BlockHeader[at_height]` (`header_hash` + `stubs_merkle_root`)!
    let mut peer_header_matched = false;
    let peer_tip_opt = if let Some(peer_url) = peer_rpc_opt {
        let pc = RpcClient::new(peer_url);
        let st = pc.call("lmr_getStatus", json!({})).await?;
        let pchain = st
            .get("chain")
            .and_then(Value::as_object)
            .ok_or("peer RPC missing chain in lmr_getStatus")?;
        let peer_net =
            parse_network(pchain.get("network").ok_or("peer network")?, "network")
                .map_err(|e| e.message)?;
        let peer_gh = parse_hash32_hex(
            pchain.get("genesis_hash").ok_or("peer genesis_hash")?,
            "genesis_hash",
        )
        .map_err(|e| e.message)?;
        validate_chain_pin(peer_net, &peer_gh, Some(reported_net), Some(&reported_genesis))?;

        let peer_blocks = pc
            .call(
                "lmr_getBlocks",
                json!({ "from_height": at_height.to_string(), "count": 1, "detail": "headers" }),
            )
            .await?;
        let pblk = peer_blocks
            .get("blocks")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .ok_or_else(|| {
                format!("SECURITY VIOLATION: --peer-rpc does not have BlockHeader #{at_height}")
            })?;
        let phdr_val = pblk
            .get("header")
            .ok_or_else(|| format!("--peer-rpc BlockHeader #{at_height} missing header field"))?;
        let peer_header = parse_block_header(phdr_val).map_err(|e| e.message)?;
        let peer_hh = peer_header.header_hash();
        if let Some(p_claimed_hh_val) = pblk.get("header_hash") {
            let p_claimed_hh = parse_hash32_hex(p_claimed_hh_val, "peer.header_hash")
                .map_err(|e| e.message)?;
            if p_claimed_hh != peer_hh {
                return Err(
                    "SECURITY VIOLATION: --peer-rpc BlockHeader header_hash mismatch".into(),
                );
            }
        }
        if let Some(pfc_val) = pblk.get("finality_cert").filter(|v| !v.is_null()) {
            let pfc = parse_finality_cert(pfc_val)?;
            verify_finality_cert_structure(&peer_header, &pfc)?;
        } else {
            return Err(format!(
                "SECURITY VIOLATION: --peer-rpc Block #{at_height} missing finality_cert"
            ));
        }
        if peer_header.block_height != at_height
            || peer_header.genesis_hash != reported_genesis
            || peer_hh != hh
            || peer_header.stubs_merkle_root != header.stubs_merkle_root
        {
            return Err(format!(
                "SECURITY VIOLATION: --peer-rpc BlockHeader #{at_height} mismatch with primary RPC (primary hash={}, peer hash={}, primary stubs_root={}, peer stubs_root={})",
                hex::encode(hh),
                hex::encode(peer_hh),
                hex::encode(header.stubs_merkle_root),
                hex::encode(peer_header.stubs_merkle_root)
            ));
        }
        peer_header_matched = true;

        pchain
            .get("latest_height")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<u64>().ok())
    } else {
        None
    };

    // R2C-01: FAIL CLOSED unless `BlockHeader[at_height]` is cryptographically anchored!
    let trust_anchor = check_stub_trust_anchor(
        reported_net,
        at_height,
        finality_quorum_verified,
        catalog_header_matched,
        peer_header_matched,
        allow_unanchored_devnet,
    )?;

    let now_utc = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let freshness = check_header_freshness(&header, now_utc, 60, peer_tip_opt);

    // Optional PreconfirmAnchor built strictly from verified local catalog roster + seed at block_ref
    let preconfirm_owned = if let (Some(ref_h), Some(cat)) =
        (preconfirm_block_ref_opt, catalog_ctx_opt.as_ref())
        && let Some((roster_at_ref, seed_at_ref)) = cat.roster_and_seed_at_ref.as_ref()
    {
        let params_at_ref = cat.effective_params(roster_at_ref.len());
        Some((ref_h, roster_at_ref.clone(), *seed_at_ref, params_at_ref))
    } else {
        None
    };
    let anchor_opt = preconfirm_owned
        .as_ref()
        .map(|(block_ref, roster_at_ref, seed_at_ref, params_at_ref)| PreconfirmAnchor {
            network: reported_net,
            genesis_hash: reported_genesis,
            chain_context_hash,
            block_ref: *block_ref,
            roster_at_ref,
            seed_at_ref: *seed_at_ref,
            params_at_ref,
        });

    let mut out = verify_stub_payload_zero_trust(
        query,
        &header,
        stub_resp,
        verify_body,
        &freshness,
        anchor_opt.as_ref(),
    )?;
    if let Some(obj) = out.as_object_mut() {
        obj.insert("trust_anchor".into(), json!(trust_anchor));
        obj.insert(
            "finality_quorum_verified".into(),
            json!(finality_quorum_verified),
        );
        obj.insert(
            "catalog_header_matched".into(),
            json!(catalog_header_matched),
        );
        obj.insert("peer_header_matched".into(), json!(peer_header_matched));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lemmarium_crypto::{AuthKeypair, AuthSig, BlsSecretKey, SIG_ALG_ED25519};
    use lemmarium_node::rpc::codec::{
        block_header_to_json, finality_cert_to_json, smt_proof_to_json, stub_leaf_to_json,
        tx_execution_record_to_json, tx_header_to_json,
    };
    use lemmarium_protocol::executor::select_committee;
    use lemmarium_protocol::merkle::JmtTree;
    use lemmarium_protocol::state_leaves::{
        PREFIX_REJECT, PREFIX_STUB, RosterNodeLeaf, StubLeaf, key_hash32,
    };
    use lemmarium_protocol::types::{
        CommitteeAttestation, CommitteeOutcome, CommitteeOutcomeCert, ExportedDecl, FinalityCert,
        TAG_TX_PROOF_SUBMIT,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn test_header(h: u64, stubs_root: Hash32) -> BlockHeader {
        let bls = BlsSecretKey::keygen_ietf(&[0x33; 32], b"cmd-test").unwrap();
        BlockHeader {
            genesis_hash: sha256(b"cmd-gen"),
            block_height: h,
            prev_block_hash: sha256(b"prev"),
            orig_proposer_id: [0x11; 32],
            orig_round: 0,
            timestamp_utc: 1_700_000_000,
            body_hash: sha256(b"body"),
            proposer_bls_reveal: bls.sign_pop(&sha256(b"seed")),
            roster_merkle_root: sha256(b"r"),
            stubs_merkle_root: stubs_root,
            goals_state_merkle_root: sha256(b"g"),
            gas_state_merkle_root: sha256(b"gas"),
            next_block_seed: sha256(b"ns"),
            next_base_rate: 1_000_000,
            next_ema_base_rate: 1_000_000,
            next_transfer_fee_lemma: 2_000_000,
        }
    }

    #[test]
    fn signing_guards_reject_exorbitant_rpc_transfer_fee_and_compile_fee() {
        // Normal transfer fee (0.002 QED) -> 2x = 0.004 QED <= 5 QED cap
        assert_eq!(
            compute_bounded_transfer_max_fee(2_000_000, None, None).unwrap(),
            4_000_000
        );
        // Malicious RPC quoting 10 QED transfer fee MUST be rejected by default 5 QED safety cap!
        let err = compute_bounded_transfer_max_fee(10 * LEMMA_PER_QED, None, None).unwrap_err();
        assert!(err.contains("SECURITY VIOLATION"), "got: {err}");
        // Explicit override `--max-fee-qed 20` allows it when user opts in
        assert_eq!(
            compute_bounded_transfer_max_fee(10 * LEMMA_PER_QED, None, Some(20)).unwrap(),
            20 * LEMMA_PER_QED
        );
        // Compile fee cap uses exact consensus u128 formula (`R2C-05`):
        // `cu * (base_rate + tip) + ceil(canon_bytes / 1024) * calc_storage_rate_per_kib(ema, params)`
        let params = ProtocolParams::devnet_v1();
        assert!(
            enforce_compile_fee_cap(10, LEMMA_PER_QED, MIN_BASE_RATE_LEMMA, 0, 1024, &params, None)
                .is_err()
        );
        let ok_fee =
            enforce_compile_fee_cap(10, 1_000_000, MIN_BASE_RATE_LEMMA, 0, 1024, &params, None)
                .unwrap();
        assert_eq!(ok_fee, 10_500_000); // 10 * 1_000_000 + 1 KiB * 500_000

        // R2C-05: tip_lemma MUST be multiplied by `cu` AND storage fee MUST be included!
        // cu=10, base=100M, tip=400M -> compute = 10*(500M) = 5.0 QED;
        // canon_bytes=2049 (3 KiB), ema=1_000M -> stor_rate=500M -> storage = 1.5 QED;
        // exact total = 6.5 QED > 5 QED cap -> REJECTED!
        let err = enforce_compile_fee_cap(
            10,
            100_000_000,
            1_000_000_000,
            400_000_000,
            2_049,
            &params,
            None,
        )
        .unwrap_err();
        assert!(err.contains("SECURITY VIOLATION"), "got: {err}");
        // Passing --max-fee-qed 7 succeeds with exact 6_500_000_000 lemma!
        let exact = enforce_compile_fee_cap(
            10,
            100_000_000,
            1_000_000_000,
            400_000_000,
            2_049,
            &params,
            Some(7),
        )
        .unwrap();
        assert_eq!(exact, 6_500_000_000u128);
    }

    #[test]
    fn source_blob_integrity_rejects_tampered_chunk_root_or_sha256() {
        let tx_cid = sha256(b"src-tx");
        let src = "theorem ok : True := trivial\n";
        let raw = src.as_bytes();
        let croot = chunk_root(raw).unwrap();
        let cid = sha256(raw);
        let bref = ContentBlobRef {
            role: 1,
            cid,
            raw_bytes: raw.len() as u32,
            chunk_root: croot,
        };
        let valid_resp = json!({
            "tx_cid": hex::encode(tx_cid),
            "blob_index": 0,
            "content_role": 1,
            "raw_bytes": raw.len(),
            "chunk_root": hex::encode(croot),
            "source_utf8": src,
            "evicted": false,
        });
        assert_eq!(
            verify_source_blob_integrity(&tx_cid, 0, &valid_resp, Some(&cid), Some(&bref)).unwrap(),
            src
        );

        // Tampered source body -> chunk_root mismatch rejected!
        let mut tampered = valid_resp.clone();
        tampered["source_utf8"] = json!("theorem no : True := trivial\n");
        assert!(
            verify_source_blob_integrity(&tx_cid, 0, &tampered, Some(&cid), Some(&bref)).is_err()
        );

        // RPC lies about BOTH source_utf8 and chunk_root -> signed TxHeader ContentBlobRef catches it!
        let evil_src = "theorem evil : False := sorry";
        let mut lying_rpc = valid_resp.clone();
        lying_rpc["source_utf8"] = json!(evil_src);
        lying_rpc["raw_bytes"] = json!(evil_src.len());
        lying_rpc["chunk_root"] = json!(hex::encode(chunk_root(evil_src.as_bytes()).unwrap()));
        assert!(
            verify_source_blob_integrity(&tx_cid, 0, &lying_rpc, None, Some(&bref))
                .unwrap_err()
                .contains("content_manifest.cid")
        );

        // R2C-04: Neither --expected-cid nor signed TxHeader content_manifest -> MUST FAIL CLOSED!
        let err = verify_source_blob_integrity(&tx_cid, 0, &valid_resp, None, None).unwrap_err();
        assert!(
            err.contains("SECURITY VIOLATION") && err.contains("unauthenticated"),
            "expected fail-closed unauthenticated source error, got: {err}"
        );
    }

    #[test]
    fn stub_verify_rejects_null_tx_cid_without_proofs_enforces_lock_and_marks_stale_false() {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x44; 32]).unwrap();
        let tx_cid = sha256(b"stub-tx");
        let other_cid = sha256(b"other-tx");
        let stub_body = "-- stub\naxiom foo : Prop\n";
        let leaf = StubLeaf {
            tx_kind: TAG_TX_PROOF_SUBMIT,
            status: StubLeaf::STATUS_CONFIRMED,
            foundation: "mathlib-v4.36.0".into(),
            stub_cid_opt: Some(sha256(stub_body.as_bytes())),
            exported_decls_hash: sha256(b"d"),
            used_dep_cids_sorted: vec![],
            taint_reasons_sorted: vec![],
            active_patch_cid_opt: None,
            orig_revoked: false,
            sender: kp.wallet_id(),
            cu_declared: 1,
            signers_sorted: vec![[0x01; 32]],
        };

        let mut tree = JmtTree::new();
        tree.insert_raw(&key_hash32(PREFIX_STUB, &tx_cid), &leaf.encode_canonical());
        tree.insert_raw(
            &key_str(PREFIX_MODULE_LOCK, "Demo.Mod"),
            &Hash32Leaf(tx_cid).encode_canonical(),
        );
        let hdr = test_header(10, tree.root());
        let stub_proof = tree.prove(&key_hash32(PREFIX_STUB, &tx_cid));
        let lock_proof = tree.prove(&key_str(PREFIX_MODULE_LOCK, "Demo.Mod"));
        let absent_lock_proof = tree.prove(&key_str(PREFIX_MODULE_LOCK, "Demo.Missing"));

        // 1. `tx_cid_opt == null` WITHOUT non-existence proofs MUST FAIL-CLOSED (P3C-01)!
        let null_no_proof = json!({
            "found": false,
            "tx_cid_opt": null,
            "at_height": "10",
            "state_status": "UNKNOWN",
            "smt_proof_opt": null,
            "lock_smt_proof_opt": null,
        });
        assert!(
            verify_stub_payload_zero_trust(
                &StubQueryKey::ModuleName("Demo.Missing".into()),
                &hdr,
                &null_no_proof,
                false,
                &FreshnessStatus::Fresh,
                None,
            )
            .is_err()
        );
        assert!(
            verify_stub_payload_zero_trust(
                &StubQueryKey::TxCid(other_cid),
                &hdr,
                &null_no_proof,
                false,
                &FreshnessStatus::Fresh,
                None,
            )
            .is_err()
        );

        // 2. `tx_cid_opt == null` WITH valid 0x12 `lock_smt_proof_opt` non-existence proof SUCCEEDS!
        let null_with_lock_proof = json!({
            "found": false,
            "tx_cid_opt": null,
            "at_height": "10",
            "state_status": "UNKNOWN",
            "lock_smt_proof_opt": smt_proof_to_json(&absent_lock_proof),
        });
        let ok_absent = verify_stub_payload_zero_trust(
            &StubQueryKey::ModuleName("Demo.Missing".into()),
            &hdr,
            &null_with_lock_proof,
            false,
            &FreshnessStatus::Fresh,
            None,
        )
        .unwrap();
        assert_eq!(ok_absent["verified"], true);
        assert_eq!(ok_absent["lock_verified"], true);

        // 3. Query by `--tx-cid` with mismatched `tx_cid_opt` MUST FAIL-CLOSED!
        let full_resp = json!({
            "found": true,
            "tx_cid_opt": hex::encode(tx_cid),
            "at_height": "10",
            "state_status": "FINALIZED",
            "stub_leaf_opt": stub_leaf_to_json(&leaf),
            "stub_lean_utf8_opt": stub_body,
            "active_patch_cid_opt": null,
            "patch_stub_leaf_opt": null,
            "da_confirmed_block_opt": null,
            "smt_proof_opt": smt_proof_to_json(&stub_proof),
            "patch_smt_proof_opt": null,
            "da_smt_proof_opt": null,
            "reject_smt_proof_opt": null,
            "lock_smt_proof_opt": smt_proof_to_json(&lock_proof),
            "preconfirm_record_opt": null,
        });
        assert!(
            verify_stub_payload_zero_trust(
                &StubQueryKey::TxCid(other_cid),
                &hdr,
                &full_resp,
                true,
                &FreshnessStatus::Fresh,
                None,
            )
            .is_err()
        );

        // 4. Query by `--module` missing `lock_smt_proof_opt` MUST FAIL-CLOSED!
        let mut missing_lock = full_resp.clone();
        missing_lock["lock_smt_proof_opt"] = Value::Null;
        assert!(
            verify_stub_payload_zero_trust(
                &StubQueryKey::ModuleName("Demo.Mod".into()),
                &hdr,
                &missing_lock,
                true,
                &FreshnessStatus::Fresh,
                None,
            )
            .is_err()
        );

        // 5. `StaleHeader` MUST return `"verified": false` (NEVER `true`)!
        let stale_out = verify_stub_payload_zero_trust(
            &StubQueryKey::ModuleName("Demo.Mod".into()),
            &hdr,
            &full_resp,
            true,
            &FreshnessStatus::StaleHeader {
                reason: "STALE_HEADER: lags wall clock".into(),
            },
            None,
        )
        .unwrap();
        assert_eq!(stale_out["verified"], false);
        assert_eq!(stale_out["stale_header"], true);

        // Fresh header returns `"verified": true`!
        let fresh_out = verify_stub_payload_zero_trust(
            &StubQueryKey::ModuleName("Demo.Mod".into()),
            &hdr,
            &full_resp,
            true,
            &FreshnessStatus::Fresh,
            None,
        )
        .unwrap();
        assert_eq!(fresh_out["verified"], true);
        assert_eq!(fresh_out["stale_header"], false);
    }

    #[test]
    fn stub_verify_preconfirmed_requires_reject_non_existence_and_valid_anchor() {
        let mut roster = BTreeMap::new();
        let mut checker_kps = BTreeMap::new();
        for i in 0..7u8 {
            let mut s = [0u8; 32];
            s[0] = i + 20;
            let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &s).unwrap();
            let bls = BlsSecretKey::keygen_ietf(&s, b"pre-test").unwrap();
            let nid = kp.node_id();
            roster.insert(
                nid,
                RosterNodeLeaf {
                    auth_pubkey: kp.public_key(),
                    seed_pubkey: bls.public_key(),
                    reward_wallet: sha256(&[i + 50]),
                    is_archive: true,
                    joined_block: 0,
                    lease_until_block: 100,
                    kernel_stack: "lean-cpp-4.36.0".into(),
                    supported_foundations_sorted: vec!["mathlib-v4.36.0".into()],
                    supported_features_sorted: vec![],
                    leave_deferred: false,
                },
            );
            checker_kps.insert(nid, kp);
        }
        let sender_kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x77; 32]).unwrap();
        let gh = sha256(b"cmd-gen");
        let seed_ref = sha256(b"seed-ref");
        let params = ProtocolParams::devnet_v1();
        let src = b"theorem pre_ok : True := trivial\n";
        let bref = ContentBlobRef {
            role: 1,
            cid: sha256(src),
            raw_bytes: src.len() as u32,
            chunk_root: chunk_root(src).unwrap(),
        };
        let mut tx_hdr = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: gh,
            sender: sender_kp.wallet_id(),
            sender_pubkey_opt: Some(sender_kp.public_key()),
            seq_num: 1,
            block_ref: 10,
            payload_head: TxPayloadHead::ProofSubmit {
                module_name: "Demo.Pre".into(),
                foundation: "mathlib-v4.36.0".into(),
                compute_units: 1,
                priority_tip_lemma: 0,
                deps_lock: BTreeMap::new(),
                tags: vec![],
                goal_close: None,
                content_manifest: vec![bref],
            },
            sig: AuthSig {
                alg_id: SIG_ALG_ED25519,
                sig_bytes: vec![0u8; 64],
            },
        };
        let tx_cid = tx_hdr.tx_cid();
        tx_hdr.sig = sender_kp.sign_deterministic(&tx_cid).unwrap();

        let stub_body = "-- pre stub\naxiom pre_ok : Prop\n";
        let mut outcome = CommitteeOutcome {
            tx_cid,
            block_ref: 10,
            verdict_kind: CommitteeOutcome::VERDICT_PASS,
            reject_kind: CommitteeOutcome::REJECT_NONE,
            verdict_hash: [0u8; 32],
            stub_cid: Some(sha256(stub_body.as_bytes())),
            goal_match: CommitteeOutcome::GOAL_MATCH_NONE,
            matched_decl: None,
            used_dep_cids: vec![],
            transitive_axioms: vec![],
            exported_decls: vec![ExportedDecl {
                name: "pre_ok".into(),
                kind: 1,
                type_hash: sha256(b"pre_ok"),
            }],
        };
        outcome.verdict_hash = outcome.calc_verdict_hash(Network::Devnet, &gh, "mathlib-v4.36.0");
        let outcome_hash = outcome.outcome_hash();
        let (pool, req_k) = select_committee(
            &roster,
            &seed_ref,
            10,
            &sender_kp.wallet_id(),
            1,
            "mathlib-v4.36.0",
            0,
            Network::Devnet,
            &params,
        )
        .unwrap();
        let mut atts = Vec::new();
        for nid in pool.into_iter().take(req_k) {
            let mut att = CommitteeAttestation {
                checker_node_id: nid,
                nonce: sha256(&nid),
                heartbeats_raw: 1_000_000,
                sig: AuthSig {
                    alg_id: SIG_ALG_ED25519,
                    sig_bytes: vec![0u8; 64],
                },
            };
            let dig = att.reveal_digest(Network::Devnet, &gh, &tx_cid, 0, &outcome_hash);
            att.sig = checker_kps[&nid].sign_deterministic(&dig).unwrap();
            atts.push(att);
        }
        atts.sort_by_key(|a| a.checker_node_id);
        let rec = TxExecutionRecord {
            tx_header: tx_hdr,
            outcome_cert: CommitteeOutcomeCert {
                attempt: 0,
                outcome,
                attestations: atts,
            },
            stub_lean_zstd: Some(lemmarium_node::archive::encode_wire_zstd(stub_body.as_bytes()).unwrap()),
            goal_statements_zstd: vec![],
        };

        let tree = JmtTree::new();
        let hdr = test_header(10, tree.root());
        let stub_non_exist = tree.prove(&key_hash32(PREFIX_STUB, &tx_cid));
        let reject_non_exist = tree.prove(&key_hash32(PREFIX_REJECT, &tx_cid));

        let pre_resp = json!({
            "found": true,
            "tx_cid_opt": null,
            "at_height": "10",
            "state_status": "PRECONFIRMED",
            "stub_leaf_opt": null,
            "stub_lean_utf8_opt": stub_body,
            "smt_proof_opt": smt_proof_to_json(&stub_non_exist),
            "reject_smt_proof_opt": smt_proof_to_json(&reject_non_exist),
            "preconfirm_record_opt": tx_execution_record_to_json(&rec),
        });
        let anchor = PreconfirmAnchor {
            network: Network::Devnet,
            genesis_hash: gh,
            chain_context_hash: gh,
            block_ref: 10,
            roster_at_ref: &roster,
            seed_at_ref: seed_ref,
            params_at_ref: &params,
        };

        // Valid PRECONFIRMED with 0x11 + 0x15 non-existence + valid anchor SUCCEEDS!
        let ok = verify_stub_payload_zero_trust(
            &StubQueryKey::TxCid(tx_cid),
            &hdr,
            &pre_resp,
            true,
            &FreshnessStatus::Fresh,
            Some(&anchor),
        )
        .unwrap();
        assert_eq!(ok["verified"], true);
        assert_eq!(ok["status"], "PRECONFIRMED");

        // Missing `reject_smt_proof_opt` MUST FAIL-CLOSED!
        let mut no_rej = pre_resp.clone();
        no_rej["reject_smt_proof_opt"] = Value::Null;
        assert!(
            verify_stub_payload_zero_trust(
                &StubQueryKey::TxCid(tx_cid),
                &hdr,
                &no_rej,
                true,
                &FreshnessStatus::Fresh,
                Some(&anchor),
            )
            .is_err()
        );

        // Missing `PreconfirmAnchor` MUST FAIL-CLOSED!
        assert!(
            verify_stub_payload_zero_trust(
                &StubQueryKey::TxCid(tx_cid),
                &hdr,
                &pre_resp,
                true,
                &FreshnessStatus::Fresh,
                None,
            )
            .is_err()
        );

        // R2C-06: PRECONFIRMED queries by `--module` or `--decl` MUST unconditionally require `lock_smt_proof_opt`!
        let mod_absent_proof = tree.prove(&key_str(PREFIX_MODULE_LOCK, "Demo.Pre"));
        let decl_absent_proof = tree.prove(&key_str(PREFIX_DECL_LOCK, "pre_ok"));

        // Missing `lock_smt_proof_opt` on `--module` (tx_cid_opt == null AND tx_cid_opt == Some) MUST FAIL CLOSED!
        let err = verify_stub_payload_zero_trust(
            &StubQueryKey::ModuleName("Demo.Pre".into()),
            &hdr,
            &pre_resp,
            true,
            &FreshnessStatus::Fresh,
            Some(&anchor),
        )
        .unwrap_err();
        assert!(
            err.contains("lock_smt_proof_opt"),
            "expected missing lock proof rejection for PRECONFIRMED --module, got: {err}"
        );

        let mut pre_with_cid = pre_resp.clone();
        pre_with_cid["tx_cid_opt"] = json!(hex::encode(tx_cid));
        let err = verify_stub_payload_zero_trust(
            &StubQueryKey::DeclFqn("pre_ok".into()),
            &hdr,
            &pre_with_cid,
            true,
            &FreshnessStatus::Fresh,
            Some(&anchor),
        )
        .unwrap_err();
        assert!(
            err.contains("lock_smt_proof_opt"),
            "expected missing lock proof rejection for PRECONFIRMED --decl, got: {err}"
        );

        // With valid `lock_smt_proof_opt` non-existence proof, both `--module` and `--decl` SUCCEED!
        let mut pre_mod_ok = pre_resp.clone();
        pre_mod_ok["lock_smt_proof_opt"] = smt_proof_to_json(&mod_absent_proof);
        let ok_mod = verify_stub_payload_zero_trust(
            &StubQueryKey::ModuleName("Demo.Pre".into()),
            &hdr,
            &pre_mod_ok,
            true,
            &FreshnessStatus::Fresh,
            Some(&anchor),
        )
        .unwrap();
        assert_eq!(ok_mod["verified"], true);
        assert_eq!(ok_mod["lock_verified"], true);

        let mut pre_decl_ok = pre_with_cid;
        pre_decl_ok["lock_smt_proof_opt"] = smt_proof_to_json(&decl_absent_proof);
        let ok_decl = verify_stub_payload_zero_trust(
            &StubQueryKey::DeclFqn("pre_ok".into()),
            &hdr,
            &pre_decl_ok,
            true,
            &FreshnessStatus::Fresh,
            Some(&anchor),
        )
        .unwrap();
        assert_eq!(ok_decl["verified"], true);
        assert_eq!(ok_decl["lock_verified"], true);
    }

    #[tokio::test]
    async fn admin_command_rejects_non_loopback_before_reading_token_file() {
        let err = execute(Commands::Admin {
            admin_rpc: "http://evil.example:8546".into(),
            token_file: std::path::PathBuf::from("this_token_file_does_not_exist.token"),
            action: AdminAction::Info,
        })
        .await
        .unwrap_err();
        assert!(
            err.contains("SECURITY VIOLATION") && err.contains("non-loopback"),
            "expected loopback SECURITY VIOLATION before reading token_file, got: {err}"
        );
    }

    #[tokio::test]
    async fn r2c10_admin_command_enforces_token_file_permissions_before_calling_rpc() {
        let missing = std::env::temp_dir().join(format!(
            "lemmarium_cli_missing_tok_{}.token",
            std::process::id()
        ));
        let _ = fs::remove_file(&missing);
        let err = execute(Commands::Admin {
            admin_rpc: "http://127.0.0.1:1".into(),
            token_file: missing,
            action: AdminAction::Info,
        })
        .await
        .unwrap_err();
        assert!(
            err.contains("failed to inspect secret file"),
            "expected verify_restricted_file_permissions failure before RPC call, got: {err}"
        );

        let dir_err = execute(Commands::Admin {
            admin_rpc: "http://127.0.0.1:1".into(),
            token_file: std::env::temp_dir(),
            action: AdminAction::Info,
        })
        .await
        .unwrap_err();
        assert!(
            dir_err.contains("SECURITY VIOLATION") && dir_err.contains("not a regular file"),
            "expected non-regular-file rejection on webui.token, got: {dir_err}"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perm_tok = std::env::temp_dir().join(format!(
                "lemmarium_cli_world_tok_{}.token",
                std::process::id()
            ));
            fs::write(&perm_tok, "secret-admin-token").unwrap();
            fs::set_permissions(&perm_tok, fs::Permissions::from_mode(0o644)).unwrap();
            let err = execute(Commands::Admin {
                admin_rpc: "http://127.0.0.1:1".into(),
                token_file: perm_tok.clone(),
                action: AdminAction::Info,
            })
            .await
            .unwrap_err();
            assert!(
                err.contains("SECURITY VIOLATION") && err.contains("overly permissive"),
                "expected 0600 permission rejection on webui.token, got: {err}"
            );
            let _ = fs::remove_file(&perm_tok);
        }
    }

    #[tokio::test]
    async fn fetch_submit_context_refuses_cross_network_signing_trick() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let fake_gh = hex::encode(sha256(b"mainnet-gen"));
        let status_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "chain": {
                    "network": "mainnet",
                    "genesis_hash": fake_gh,
                    "chain_context_hash": fake_gh,
                    "recommended_block_ref": "10",
                    "active_foundations": ["mathlib-v4.36.0"],
                },
                "fees": {
                    "base_rate": "1000000",
                    "ema_base_rate": "1000000",
                    "transfer_fee": "2000000",
                }
            }
        })
        .to_string();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    status_body.len(),
                    status_body
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            }
        });

        let client = RpcClient::new(&format!("http://{addr}"));
        let err = fetch_submit_context(&client, &[0x11; 32], Some(Network::Devnet), None)
            .await
            .err()
            .expect("cross-network RPC MUST be refused before signing");
        assert!(
            err.contains("cross-network mismatch"),
            "expected cross-network mismatch error, got: {err}"
        );
    }

    #[test]
    fn r2c01_stub_trust_anchor_fails_closed_without_anchor_and_forbids_override_on_prod() {
        // Without any anchor and without override -> FAIL CLOSED on all networks
        assert!(check_stub_trust_anchor(Network::Mainnet, 10, false, false, false, false).is_err());
        assert!(check_stub_trust_anchor(Network::Testnet, 10, false, false, false, false).is_err());
        assert!(check_stub_trust_anchor(Network::Devnet, 10, false, false, false, false).is_err());

        // `--allow-unanchored-devnet` is STRICTLY FORBIDDEN on Mainnet and Testnet!
        assert!(check_stub_trust_anchor(Network::Mainnet, 10, false, false, false, true).is_err());
        assert!(check_stub_trust_anchor(Network::Testnet, 10, false, false, false, true).is_err());
        assert_eq!(
            check_stub_trust_anchor(Network::Devnet, 10, false, false, false, true).unwrap(),
            "unanchored_devnet_override"
        );

        // Any cryptographic trust anchor succeeds on Mainnet!
        assert_eq!(
            check_stub_trust_anchor(Network::Mainnet, 10, true, false, false, false).unwrap(),
            "catalog_finality_quorum"
        );
        assert_eq!(
            check_stub_trust_anchor(Network::Mainnet, 10, false, true, false, false).unwrap(),
            "catalog_header_hash"
        );
        assert_eq!(
            check_stub_trust_anchor(Network::Mainnet, 10, false, false, true, false).unwrap(),
            "peer_rpc_header_crosscheck"
        );
    }

    #[tokio::test]
    async fn r2c01_stub_verify_peer_rpc_crosschecks_header_hash_and_stubs_merkle_root() {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x45; 32]).unwrap();
        let tx_cid = sha256(b"peer-stub-tx");
        let stub_body = "-- peer stub\naxiom peer_ok : Prop\n";
        let leaf = StubLeaf {
            tx_kind: TAG_TX_PROOF_SUBMIT,
            status: StubLeaf::STATUS_CONFIRMED,
            foundation: "mathlib-v4.36.0".into(),
            stub_cid_opt: Some(sha256(stub_body.as_bytes())),
            exported_decls_hash: sha256(b"d"),
            used_dep_cids_sorted: vec![],
            taint_reasons_sorted: vec![],
            active_patch_cid_opt: None,
            orig_revoked: false,
            sender: kp.wallet_id(),
            cu_declared: 1,
            signers_sorted: vec![kp.node_id()],
        };
        let mut tree = JmtTree::new();
        tree.insert_raw(&key_hash32(PREFIX_STUB, &tx_cid), &leaf.encode_canonical());
        let stub_proof = tree.prove(&key_hash32(PREFIX_STUB, &tx_cid));

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut hdr = test_header(10, tree.root());
        hdr.timestamp_utc = now;
        let gh = hdr.genesis_hash;
        let fc = FinalityCert {
            round: 0,
            precommits: vec![(
                kp.node_id(),
                AuthSig {
                    alg_id: SIG_ALG_ED25519,
                    sig_bytes: vec![0x11; 64],
                },
            )],
        };
        let stub_resp = json!({
            "found": true,
            "tx_cid_opt": hex::encode(tx_cid),
            "at_height": "10",
            "state_status": "FINALIZED",
            "stub_leaf_opt": stub_leaf_to_json(&leaf),
            "stub_lean_utf8_opt": stub_body,
            "active_patch_cid_opt": null,
            "patch_stub_leaf_opt": null,
            "da_confirmed_block_opt": null,
            "smt_proof_opt": smt_proof_to_json(&stub_proof),
            "patch_smt_proof_opt": null,
            "da_smt_proof_opt": null,
            "reject_smt_proof_opt": null,
            "lock_smt_proof_opt": null,
            "preconfirm_record_opt": null,
        });

        async fn spawn_header_rpc(hdr: BlockHeader, fc: FinalityCert) -> String {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let gh_hex = hex::encode(hdr.genesis_hash);
            let hh_hex = hex::encode(hdr.header_hash());
            let hdr_j = block_header_to_json(&hdr);
            let fc_j = finality_cert_to_json(&fc);
            tokio::spawn(async move {
                loop {
                    let Ok((mut s, _)) = listener.accept().await else {
                        break;
                    };
                    let mut buf = vec![0u8; 8_192];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let txt = String::from_utf8_lossy(&buf[..n]);
                    if let Some((_, body_str)) = txt.split_once("\r\n\r\n") {
                        let req_v: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
                        let method = req_v.get("method").and_then(Value::as_str).unwrap_or("");
                        let result = match method {
                            "lmr_getStatus" => json!({
                                "chain": {
                                    "network": "devnet",
                                    "genesis_hash": gh_hex,
                                    "chain_context_hash": gh_hex,
                                    "latest_height": "10",
                                    "latest_header_hash": hh_hex,
                                }
                            }),
                            "lmr_getBlocks" => json!({
                                "blocks": [{
                                    "height": "10",
                                    "header_hash": hh_hex,
                                    "header": hdr_j,
                                    "finality_cert": fc_j,
                                }],
                                "next_height_opt": null,
                            }),
                            _ => Value::Null,
                        };
                        let resp_body =
                            json!({ "jsonrpc": "2.0", "id": 1, "result": result }).to_string();
                        let http = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        let _ = s.write_all(http.as_bytes()).await;
                    }
                    let _ = s.shutdown().await;
                }
            });
            format!("http://{addr}")
        }

        let primary_url = spawn_header_rpc(hdr.clone(), fc.clone()).await;
        let matching_peer_url = spawn_header_rpc(hdr.clone(), fc.clone()).await;
        let mut diverging_hdr = hdr;
        diverging_hdr.stubs_merkle_root = sha256(b"different-stubs-root");
        let diverging_peer_url = spawn_header_rpc(diverging_hdr, fc).await;

        let primary = RpcClient::new(&primary_url);

        // 1. No --catalog and no --peer-rpc MUST FAIL CLOSED!
        let err = run_light_stub_verification(
            &primary,
            &StubQueryKey::TxCid(tx_cid),
            None,
            &stub_resp,
            true,
            Some(Network::Devnet),
            Some(&gh),
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("NOT cryptographically anchored"),
            "expected unanchored rejection, got: {err}"
        );

        // 2. Diverging --peer-rpc header_hash / stubs_merkle_root MUST FAIL CLOSED!
        let err = run_light_stub_verification(
            &primary,
            &StubQueryKey::TxCid(tx_cid),
            Some(&diverging_peer_url),
            &stub_resp,
            true,
            Some(Network::Devnet),
            Some(&gh),
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("--peer-rpc BlockHeader #10 mismatch"),
            "expected peer header mismatch rejection, got: {err}"
        );

        // 3. Matching --peer-rpc SUCCEEDS with peer_header_matched=true!
        let ok = run_light_stub_verification(
            &primary,
            &StubQueryKey::TxCid(tx_cid),
            Some(&matching_peer_url),
            &stub_resp,
            true,
            Some(Network::Devnet),
            Some(&gh),
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(ok["verified"], true);
        assert_eq!(ok["peer_header_matched"], true);
        assert_eq!(ok["trust_anchor"], "peer_rpc_header_crosscheck");
    }

    #[tokio::test]
    async fn r2c04_source_command_verifies_without_out_and_supports_0x02_dispute_body_fallback() {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x61; 32]).unwrap();
        let evidence = "theorem counterexample : False := sorry\n";
        let raw = evidence.as_bytes();
        let croot = chunk_root(raw).unwrap();
        let bref = ContentBlobRef {
            role: 5,
            cid: sha256(raw),
            raw_bytes: raw.len() as u32,
            chunk_root: croot,
        };
        let mut dispute_hdr = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: sha256(b"disp-gen"),
            sender: kp.wallet_id(),
            sender_pubkey_opt: Some(kp.public_key()),
            seq_num: 1,
            block_ref: 4,
            payload_head: TxPayloadHead::ProofChallenge {
                challenge_kind: 1,
                target_tx_cid: sha256(b"target"),
                foundation: "mathlib-v4.36.0".into(),
                max_bond_lemma: 10 * LEMMA_PER_QED,
                max_fee_lemma: 10_000_000,
                content_manifest: vec![bref],
            },
            sig: AuthSig {
                alg_id: SIG_ALG_ED25519,
                sig_bytes: vec![0u8; 64],
            },
        };
        let disp_cid = dispute_hdr.tx_cid();
        dispute_hdr.sig = kp.sign_deterministic(&disp_cid).unwrap();
        let disp_cid_hex = hex::encode(disp_cid);
        let disp_hdr_json = tx_header_to_json(&dispute_hdr);

        // Helper server returning lmr_getSource + lmr_getTx (execution_record_opt=null) + lmr_getBlocks(body)
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let disp_cid_srv = disp_cid_hex.clone();
        let croot_hex = hex::encode(croot);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8_192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let txt = String::from_utf8_lossy(&buf[..n]);
                if let Some((_, body_str)) = txt.split_once("\r\n\r\n") {
                    let req_v: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
                    let method = req_v.get("method").and_then(Value::as_str).unwrap_or("");
                    let result = match method {
                        "lmr_getSource" => json!({
                            "tx_cid": disp_cid_srv,
                            "blob_index": 0,
                            "content_role": 5,
                            "raw_bytes": evidence.len(),
                            "chunk_root": croot_hex,
                            "source_utf8": evidence,
                            "evicted": false,
                        }),
                        "lmr_getTx" => json!({
                            "tx_cid": disp_cid_srv,
                            "status": "FINALIZED",
                            "included_block": "5",
                            "execution_record_opt": null,
                        }),
                        "lmr_getBlocks" => json!({
                            "blocks": [{
                                "height": "5",
                                "body": {
                                    "filed_disputes": [disp_hdr_json],
                                    "ledger_txs": [],
                                }
                            }],
                            "next_height_opt": null,
                        }),
                        _ => Value::Null,
                    };
                    let resp_body =
                        json!({ "jsonrpc": "2.0", "id": 1, "result": result }).to_string();
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = s.write_all(http.as_bytes()).await;
                }
                let _ = s.shutdown().await;
            }
        });

        // 1. Valid 0x02 dispute source verified WITHOUT `--out` via `lmr_getBlocks(detail="body")` fallback!
        let ok = execute(Commands::Source {
            rpc: format!("http://{addr}"),
            tx_cid: disp_cid_hex.clone(),
            blob_index: 0,
            out: None,
            expected_cid: None,
        })
        .await
        .unwrap();
        assert_eq!(ok["source_utf8"], evidence);

        // 2. When `lmr_getTx` errors and `--expected-cid` is absent, MUST FAIL CLOSED even WITHOUT `--out`!
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let disp_cid_srv2 = disp_cid_hex.clone();
        let croot_hex2 = hex::encode(croot);
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener2.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8_192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let txt = String::from_utf8_lossy(&buf[..n]);
                if let Some((_, body_str)) = txt.split_once("\r\n\r\n") {
                    let req_v: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
                    let method = req_v.get("method").and_then(Value::as_str).unwrap_or("");
                    let resp_body = if method == "lmr_getSource" {
                        json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": {
                                "tx_cid": disp_cid_srv2,
                                "blob_index": 0,
                                "content_role": 5,
                                "raw_bytes": evidence.len(),
                                "chunk_root": croot_hex2,
                                "source_utf8": evidence,
                                "evicted": false,
                            }
                        })
                        .to_string()
                    } else {
                        json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "error": { "code": -32004, "message": "tx not found" }
                        })
                        .to_string()
                    };
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = s.write_all(http.as_bytes()).await;
                }
                let _ = s.shutdown().await;
            }
        });
        let err = execute(Commands::Source {
            rpc: format!("http://{addr2}"),
            tx_cid: disp_cid_hex,
            blob_index: 0,
            out: None,
            expected_cid: None,
        })
        .await
        .unwrap_err();
        assert!(
            err.contains("SECURITY VIOLATION") && err.contains("lmr_getTx failed"),
            "expected fail-closed when lmr_getTx fails without --expected-cid, got: {err}"
        );
    }

    #[tokio::test]
    async fn r2c05_verify_block_ref_fee_rates_detects_lying_status_and_peer_mismatch() {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x72; 32]).unwrap();
        let mut hdr = test_header(10, sha256(b"s"));
        hdr.next_base_rate = 250_000_000;
        hdr.next_ema_base_rate = 120_000_000;
        let gh = hdr.genesis_hash;
        let fc = FinalityCert {
            round: 0,
            precommits: vec![(
                kp.node_id(),
                AuthSig {
                    alg_id: SIG_ALG_ED25519,
                    sig_bytes: vec![0x22; 64],
                },
            )],
        };

        async fn spawn_fee_rpc(hdr: BlockHeader, fc: FinalityCert) -> String {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let gh_hex = hex::encode(hdr.genesis_hash);
            let hh_hex = hex::encode(hdr.header_hash());
            let hdr_j = block_header_to_json(&hdr);
            let fc_j = finality_cert_to_json(&fc);
            tokio::spawn(async move {
                loop {
                    let Ok((mut s, _)) = listener.accept().await else {
                        break;
                    };
                    let mut buf = vec![0u8; 8_192];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let txt = String::from_utf8_lossy(&buf[..n]);
                    if let Some((_, body_str)) = txt.split_once("\r\n\r\n") {
                        let req_v: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
                        let method = req_v.get("method").and_then(Value::as_str).unwrap_or("");
                        let result = match method {
                            "lmr_getStatus" => json!({
                                "chain": {
                                    "network": "devnet",
                                    "genesis_hash": gh_hex,
                                    "chain_context_hash": gh_hex,
                                    "latest_height": "10",
                                }
                            }),
                            "lmr_getBlocks" => json!({
                                "blocks": [{
                                    "height": "10",
                                    "header_hash": hh_hex,
                                    "header": hdr_j,
                                    "finality_cert": fc_j,
                                }],
                                "next_height_opt": null,
                            }),
                            _ => Value::Null,
                        };
                        let resp_body =
                            json!({ "jsonrpc": "2.0", "id": 1, "result": result }).to_string();
                        let http = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        let _ = s.write_all(http.as_bytes()).await;
                    }
                    let _ = s.shutdown().await;
                }
            });
            format!("http://{addr}")
        }

        let primary_url = spawn_fee_rpc(hdr.clone(), fc.clone()).await;
        let matching_peer_url = spawn_fee_rpc(hdr.clone(), fc.clone()).await;
        let mut alt_hdr = hdr;
        alt_hdr.next_base_rate = 500_000_000;
        let lying_peer_url = spawn_fee_rpc(alt_hdr, fc).await;

        let primary = RpcClient::new(&primary_url);

        // 1. Lying status quoting lower base_rate (1M) vs BlockHeader (250M) MUST FAIL CLOSED!
        let err = verify_block_ref_fee_rates(
            &primary,
            10,
            Network::Devnet,
            &gh,
            &gh,
            1_000_000,
            120_000_000,
            None,
            None,
            true,
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("mismatch BlockHeader #10"),
            "expected BlockHeader fee rate mismatch, got: {err}"
        );

        // 2. Diverging --peer-rpc MUST FAIL CLOSED!
        let err = verify_block_ref_fee_rates(
            &primary,
            10,
            Network::Devnet,
            &gh,
            &gh,
            250_000_000,
            120_000_000,
            None,
            Some(&lying_peer_url),
            false,
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("--peer-rpc BlockHeader #10"),
            "expected peer BlockHeader fee mismatch, got: {err}"
        );

        // 3. Matching primary + matching peer SUCCEEDS!
        verify_block_ref_fee_rates(
            &primary,
            10,
            Network::Devnet,
            &gh,
            &gh,
            250_000_000,
            120_000_000,
            None,
            Some(&matching_peer_url),
            false,
        )
        .await
        .unwrap();

        // 4. R3C-03: `block_ref > 0` without `--catalog` or `--peer-rpc` MUST FAIL CLOSED
        //    on Mainnet, Testnet, AND Devnet unless Devnet-only `--allow-unanchored-devnet` is set!
        for net in [Network::Mainnet, Network::Testnet, Network::Devnet] {
            let err = verify_block_ref_fee_rates(
                &primary,
                10,
                net,
                &gh,
                &gh,
                250_000_000,
                120_000_000,
                None,
                None,
                false,
            )
            .await
            .unwrap_err();
            assert!(
                err.contains("SECURITY VIOLATION") && err.contains("NOT cryptographically anchored"),
                "expected unanchored fail-closed on {net:?}, got: {err}"
            );
        }

        // 5. R3C-03: `--allow-unanchored-devnet` is STRICTLY FORBIDDEN on Mainnet and Testnet!
        for prod_net in [Network::Mainnet, Network::Testnet] {
            let err = verify_block_ref_fee_rates(
                &primary,
                10,
                prod_net,
                &gh,
                &gh,
                250_000_000,
                120_000_000,
                None,
                None,
                true,
            )
            .await
            .unwrap_err();
            assert!(
                err.contains("SECURITY VIOLATION") && err.contains("strictly forbidden"),
                "expected --allow-unanchored-devnet rejection on {prod_net:?}, got: {err}"
            );
        }

        // 6. R3C-03: `--allow-unanchored-devnet` permits Devnet (still verifying BlockHeader rates)!
        verify_block_ref_fee_rates(
            &primary,
            10,
            Network::Devnet,
            &gh,
            &gh,
            250_000_000,
            120_000_000,
            None,
            None,
            true,
        )
        .await
        .unwrap();

        // 7. R3C-03: `block_ref == 0` is already anchored to `MIN_BASE_RATE_LEMMA` (succeeds without anchor)!
        verify_block_ref_fee_rates(
            &primary,
            0,
            Network::Mainnet,
            &gh,
            &gh,
            MIN_BASE_RATE_LEMMA,
            MIN_BASE_RATE_LEMMA,
            None,
            None,
            false,
        )
        .await
        .unwrap();
    }

    #[test]
    fn cli_submit_zstd_uses_level6_default_and_escalates_past_64kib_preserving_window_log() {
        use lemmarium_node::archive::{
            CLI_SUBMIT_ZSTD_DEFAULT_LEVEL, decode_wire_zstd, encode_wire_zstd_with_level,
        };

        // 1. Small proof compresses at default level = 6 and roundtrips via bounded single-frame decoder.
        let small = b"theorem demo : True := trivial\n";
        let (z_small, lvl_small) = super::compress_cli_wire_zstd(small).unwrap();
        assert_eq!(lvl_small, CLI_SUBMIT_ZSTD_DEFAULT_LEVEL);
        assert_eq!(decode_wire_zstd(&z_small, 65_536).unwrap(), small);

        // 2. Construct a deterministic ~180 KiB payload whose level-6 compressed frame exceeds
        //    64 KiB (65,536 B), so `compress_cli_wire_zstd` MUST auto-escalate (15 -> 19) and
        //    still produce a valid single-frame `window_log <= 19` stream.
        let mut raw = Vec::with_capacity(180 * 1024);
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut block = [0u8; 4096];
        for b in &mut block {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (state >> 24) as u8;
        }
        for chunk_idx in 0..44usize {
            let mut seg = block;
            for (j, byte) in seg.iter_mut().enumerate() {
                if (chunk_idx % 2 == 0) || j < 2200 {
                    state = state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    *byte = ((state >> 24) as u8) & 0x7F;
                }
            }
            raw.extend_from_slice(&seg);
        }
        assert!(raw.len() <= lemmarium_node::archive::MAX_RAW_BLOB_BYTES);

        let l6 = encode_wire_zstd_with_level(&raw, CLI_SUBMIT_ZSTD_DEFAULT_LEVEL).unwrap();
        assert!(
            l6.len() > super::CLI_SUBMIT_ESCALATION_THRESHOLD_BYTES,
            "test fixture must exceed 64 KiB at level 6 (got {} B)",
            l6.len()
        );
        let (escalated, used_level) = super::compress_cli_wire_zstd(&raw).unwrap();
        assert!(
            used_level > CLI_SUBMIT_ZSTD_DEFAULT_LEVEL,
            "expected escalation past level 6 when l6={} B > 64 KiB, got level={used_level}",
            l6.len()
        );
        assert!(
            escalated.len() <= l6.len(),
            "escalated frame ({}) must be <= level-6 frame ({})",
            escalated.len(),
            l6.len()
        );
        assert_eq!(
            decode_wire_zstd(&escalated, raw.len()).unwrap(),
            raw,
            "escalated single-frame window_log=19 Zstd must roundtrip losslessly"
        );
    }

    #[test]
    fn block2_cli_parsers_for_challenge_kind_subgoal_and_all_new_subcommands() {
        use clap::Parser;

        assert_eq!(super::parse_challenge_kind("1").unwrap(), 1);
        assert_eq!(super::parse_challenge_kind("unsound-reverify").unwrap(), 1);
        assert_eq!(super::parse_challenge_kind("axiom-violation").unwrap(), 2);
        assert_eq!(super::parse_challenge_kind("counterexample").unwrap(), 3);
        assert_eq!(super::parse_challenge_kind("soundness-witness").unwrap(), 4);
        assert_eq!(super::parse_challenge_kind("wrongful-reject").unwrap(), 5);
        assert!(super::parse_challenge_kind("99").is_err());

        let (gid, w, p) = super::parse_subgoal_arg("devnet/sub-a=4500=C:\\work\\sub_a.lean").unwrap();
        assert_eq!(gid, "devnet/sub-a");
        assert_eq!(w, 4500);
        assert_eq!(p, std::path::PathBuf::from("C:\\work\\sub_a.lean"));
        assert!(super::parse_subgoal_arg("bad=10001=x.lean").is_err());
        assert!(super::parse_subgoal_arg("missing_sep").is_err());

        // Verify all 5 new Block 2 CLI subcommands parse cleanly via clap
        assert!(crate::Cli::try_parse_from([
            "lemmarium-cli", "submit-patch", "--key", "w.json", "--target-tx-cid", &"aa".repeat(32), "--file", "p.lean", "--cu", "3"
        ]).is_ok());
        assert!(crate::Cli::try_parse_from([
            "lemmarium-cli", "goal-decompose", "--key", "w.json", "--parent-goal-id", "g/0",
            "--bridge-file", "b.lean", "--bridge-weight-bps", "1000",
            "--subgoal", "g/1=4500=s1.lean", "--subgoal", "g/2=4500=s2.lean"
        ]).is_ok());
        assert!(crate::Cli::try_parse_from([
            "lemmarium-cli", "proof-challenge", "--key", "w.json", "--kind", "unsound-reverify",
            "--target-tx-cid", &"bb".repeat(32)
        ]).is_ok());
        assert!(crate::Cli::try_parse_from([
            "lemmarium-cli", "check", "--file", "p.lean", "--local", "--strict"
        ]).is_ok());
        assert!(crate::Cli::try_parse_from([
            "lemmarium-cli", "shake", "--file", "raw.lean", "--local", "--out", "out.lean"
        ]).is_ok());
    }
}
