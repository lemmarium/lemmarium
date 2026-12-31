//! Wallet management, account/staking transactions (`0x00/0x10/0x30`), goal lifecycle
//! (`0x20/0x21/0x23`), and shared submission context / block-ref fee anchoring (`SPEC-05`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use lemmarium_crypto::{AuthSig, Hash32, sha256};
use lemmarium_common::rpc_codec::{
    network_to_str, parse_block_header, parse_network, parse_node_register_spec,
};
use lemmarium_common::strict_json::{
    encode_base64_standard, parse_hash32_hex, parse_hash32_str, parse_u64_dec_str,
};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::economics::calc_required_commit_deposit;
use lemmarium_protocol::lean_canon::canonicalize_lean_source;
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::params::{
    MIN_BASE_RATE_LEMMA, MIN_EARNED_BOND_FLOOR_LEMMA, ProtocolParams,
};
use lemmarium_protocol::types::{
    ContentBlobRef, DOMAIN_BLS_POP_V1, DOMAIN_NODE_REG_V1, Network, NodeRegisterSpec, TxEnvelope,
    TxPayloadHead, calc_goal_commit_hash, sign_digest,
};
use serde_json::{Value, json};

use crate::catalog::load_catalog_trust_context;
use crate::rpc_client::RpcClient;
use crate::verify_helpers::{
    parse_finality_cert, validate_chain_pin, verify_finality_cert_quorum,
    verify_finality_cert_structure,
};
use crate::wallet::{
    WalletKeystore, allocate_next_seq, build_signed_tx_header, resolve_wallet_path, zeroize_string,
};
use crate::{Commands, WalletAction};

use super::admin::{call_admin_sign_register, load_node_key_pair_restricted};
use super::{
    SubmitContext, compress_cli_wire_zstd, compute_bounded_transfer_max_fee,
    enforce_compile_fee_cap, parse_optional_chain_pins,
};

pub(super) async fn execute_ledger_command(command: Commands) -> Result<Value, String> {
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
                let out_path = resolve_wallet_path(out);
                let (ks, _) = WalletKeystore::generate(&alg, seed_opt)?;
                ks.save_restricted(&out_path)?;
                Ok(json!({
                    "saved_to": out_path.display().to_string(),
                    "alg": ks.alg,
                    "alg_id": ks.alg_id,
                    "wallet_id": ks.wallet_id,
                }))
            }
            WalletAction::Show { key } => {
                let key_path = resolve_wallet_path(key);
                let (ks, kp) = WalletKeystore::load(&key_path)?;
                Ok(json!({
                    "path": key_path.display().to_string(),
                    "alg": ks.alg,
                    "alg_id": ks.alg_id,
                    "wallet_id": ks.wallet_id,
                    "node_id": hex::encode(kp.node_id()),
                    "pubkey_bytes": kp.public_key().pk_bytes.len(),
                }))
            }
        },
        Commands::Airdrop {
            rpc,
            key,
            to,
            wait,
            network,
            genesis_hash,
        } => {
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(&rpc, network.as_deref(), genesis_hash.as_deref())?;
            if let Some(n) = exp_net
                && n != Network::Devnet
            {
                return Err("SECURITY VIOLATION: 0xF0 DEVNET_AIRDROP is only valid on devnet".into());
            }
            let key_path = resolve_wallet_path(key);
            let (_, kp) = WalletKeystore::load(&key_path)?;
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
            memo,
            wait,
            network,
            genesis_hash,
        } => {
            let defaults = crate::config::resolve_cli_defaults()?;
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(&rpc, network.as_deref(), genesis_hash.as_deref())?;
            let key_path = resolve_wallet_path(key);
            let (_, kp) = WalletKeystore::load(&key_path)?;
            let client = RpcClient::new(&rpc);
            let to_wallet = parse_hash32_str(&to, "to")?;
            let ctx =
                fetch_submit_context(&client, &kp.wallet_id(), exp_net, exp_gh.as_ref()).await?;
            let bounded_max_fee = compute_bounded_transfer_max_fee(
                ctx.transfer_fee,
                defaults.max_fee_lemma,
                Some(defaults.max_fee_qed),
            )?;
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
        Commands::Bond {
            rpc,
            admin_rpc,
            token_file,
            key,
            reward_wallet,
            archive,
            amount,
            no_wait,
            network,
            genesis_hash,
        } => {
            let defaults = crate::config::resolve_cli_defaults()?;
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(&rpc, network.as_deref(), genesis_hash.as_deref())?;
            let key_path = resolve_wallet_path(key);
            let (ks, kp) = WalletKeystore::load(&key_path)?;
            let rw_hex = match reward_wallet {
                Some(rw) => {
                    let _ = parse_hash32_str(rw.trim(), "--reward-wallet")?;
                    rw.trim().to_string()
                }
                None => ks.wallet_id.clone(),
            };
            let doc = call_admin_sign_register(
                &admin_rpc,
                token_file,
                ks.wallet_id.clone(),
                rw_hex,
                Some(archive),
            )
            .await?;
            let spec_val = doc.get("register_spec").unwrap_or(&doc);
            let spec = parse_node_register_spec(spec_val).map_err(|e| e.message)?;
            let target_node_id = spec.auth_pubkey.derive_node_id();
            if let Some(nid_v) = doc.get("node_id") {
                let declared_nid = parse_hash32_hex(nid_v, "node_id").map_err(|e| e.message)?;
                if declared_nid != target_node_id {
                    return Err("SECURITY VIOLATION: admin sign_register node_id mismatches auth_pubkey".into());
                }
            }
            let default_amt = doc
                .get("required_bond_lemma")
                .map(|v| parse_u64_dec_str(v, "required_bond_lemma").map_err(|e| e.message))
                .transpose()?
                .unwrap_or(MIN_EARNED_BOND_FLOOR_LEMMA);
            let bond_amount = amount.unwrap_or(default_amt);

            let client = RpcClient::new(&rpc);
            let ctx =
                fetch_submit_context(&client, &kp.wallet_id(), exp_net, exp_gh.as_ref()).await?;
            let bounded_max_fee = compute_bounded_transfer_max_fee(
                ctx.transfer_fee,
                defaults.max_fee_lemma,
                Some(defaults.max_fee_qed),
            )?;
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
                    register_opt: Some(spec),
                },
            )?;
            let env = TxEnvelope {
                header: hdr,
                blobs: Vec::new(),
            };
            let mut out = send_tx_and_optionally_wait(&client, &env, !no_wait).await?;
            if let Some(obj) = out.as_object_mut() {
                obj.insert("node_id".into(), Value::String(hex::encode(target_node_id)));
                obj.insert(
                    "bond_amount_lemma".into(),
                    Value::String(bond_amount.to_string()),
                );
                obj.insert("is_archive".into(), Value::Bool(archive));
            }
            Ok(out)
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
            wait,
            network,
            genesis_hash,
        } => {
            let defaults = crate::config::resolve_cli_defaults()?;
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(&rpc, network.as_deref(), genesis_hash.as_deref())?;
            let key_path = resolve_wallet_path(key);
            let (_, kp) = WalletKeystore::load(&key_path)?;
            let client = RpcClient::new(&rpc);
            let ctx =
                fetch_submit_context(&client, &kp.wallet_id(), exp_net, exp_gh.as_ref()).await?;
            let bounded_max_fee = compute_bounded_transfer_max_fee(
                ctx.transfer_fee,
                defaults.max_fee_lemma,
                Some(defaults.max_fee_qed),
            )?;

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
            deps,
            preflight_only,
            wait,
            network,
            genesis_hash,
            catalog,
            peer_rpc,
            allow_unanchored_devnet,
        } => {
            let defaults = crate::config::resolve_cli_defaults()?;
            let cu = cu.unwrap_or(defaults.cu.goal_create);
            let catalog = catalog.or_else(|| defaults.catalog.clone());
            let peer_rpc = peer_rpc.or_else(|| defaults.peer_rpc.clone());
            let foundation = foundation.or_else(|| defaults.foundation.clone());
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(&rpc, network.as_deref(), genesis_hash.as_deref())?;
            let key_path = resolve_wallet_path(key);
            let (_, kp) = WalletKeystore::load(&key_path)?;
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
                Some(defaults.max_fee_qed),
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
            wait,
            network,
            genesis_hash,
        } => {
            let defaults = crate::config::resolve_cli_defaults()?;
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(&rpc, network.as_deref(), genesis_hash.as_deref())?;
            let key_path = resolve_wallet_path(key);
            let (_, kp) = WalletKeystore::load(&key_path)?;
            let client = RpcClient::new(&rpc);
            let ctx =
                fetch_submit_context(&client, &kp.wallet_id(), exp_net, exp_gh.as_ref()).await?;
            let bounded_max_fee = compute_bounded_transfer_max_fee(
                ctx.transfer_fee,
                defaults.max_fee_lemma,
                Some(defaults.max_fee_qed),
            )?;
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
            salt,
            wait,
            network,
            genesis_hash,
        } => {
            let defaults = crate::config::resolve_cli_defaults()?;
            let window_blocks = defaults.commit_window_blocks;
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(&rpc, network.as_deref(), genesis_hash.as_deref())?;
            let key_path = resolve_wallet_path(key);
            let (_, kp) = WalletKeystore::load(&key_path)?;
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
            let bounded_max_fee = compute_bounded_transfer_max_fee(
                ctx.transfer_fee,
                defaults.max_fee_lemma,
                Some(defaults.max_fee_qed),
            )?;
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
            let max_deposit_lemma = defaults
                .max_commit_deposit_lemma
                .unwrap_or(required_deposit);
            if max_deposit_lemma < required_deposit {
                return Err(format!(
                    "defaults.max_commit_deposit_lemma {max_deposit_lemma} < required commit deposit {required_deposit}; run `lemmarium-cli config set max_commit_deposit_lemma <N>` or `null`"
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
        _ => unreachable!("dispatched by commands::execute"),
    }
}

pub(super) async fn send_tx_and_optionally_wait(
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

pub(super) async fn fetch_submit_context(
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
pub(super) async fn verify_block_ref_fee_rates(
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
