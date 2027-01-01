//! Proof & challenge submission commands (`0x01 submit-proof`, `0x02 proof-challenge`,
//! `0x03 submit-patch`, `0x22 goal-decompose`) (`SPEC-05`).

use std::collections::BTreeMap;
use std::fs;

use lemmarium_crypto::sha256;
use lemmarium_common::rpc_codec::parse_stub_leaf;
use lemmarium_common::strict_json::{encode_base64_standard, parse_hash32_str};
use lemmarium_protocol::LEMMA_PER_QED;
use lemmarium_protocol::bundles::scan_static_escapes;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::economics::{calc_decompose_sincerity, calc_required_challenge_bond};
use lemmarium_protocol::lean_canon::canonicalize_lean_source;
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::params::ProtocolParams;
use lemmarium_protocol::types::{
    ContentBlobRef, GoalCloseSpec, MAX_BLOB_RAW_BYTES, MAX_CHALLENGE_TOTAL_RAW_BYTES, Network,
    SubgoalHeadSpec, TxEnvelope, TxPayloadHead,
};
use serde_json::{Value, json};

use crate::rpc_client::RpcClient;
use crate::wallet::{WalletKeystore, build_signed_tx_header, resolve_wallet_path};
use crate::Commands;

use super::tx_ledger::{
    fetch_submit_context, send_tx_and_optionally_wait, verify_block_ref_fee_rates,
};
use super::{
    compress_cli_wire_zstd, compute_bounded_transfer_max_fee, enforce_compile_fee_cap,
    parse_optional_chain_pins,
};

pub(super) async fn execute_proof_command(command: Commands) -> Result<Value, String> {
    match command {
        Commands::SubmitProof {
            rpc,
            key,
            module,
            file,
            foundation,
            cu,
            tip,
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
            seq,
            block_ref,
        } => {
            let defaults = crate::config::resolve_cli_defaults()?;
            let cu = cu.unwrap_or(defaults.cu.submit_proof);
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
            scan_static_escapes(&canon)
                .map_err(|e| format!("SPEC-02 §2.1 static escape preflight failed: {e}"))?;
            let canon_bytes = canon.as_bytes();
            if canon_bytes.is_empty() || canon_bytes.len() > MAX_BLOB_RAW_BYTES as usize {
                return Err(format!(
                    "0x01 proof source size {} B outside 1..={MAX_BLOB_RAW_BYTES} B",
                    canon_bytes.len()
                ));
            }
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
            let chosen_block_ref = block_ref.unwrap_or(ctx.block_ref);
            let chosen_seq = seq.unwrap_or(ctx.seq);
            verify_block_ref_fee_rates(
                &client,
                chosen_block_ref,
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
                chosen_seq,
                chosen_block_ref,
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
            let cu = cu.unwrap_or(defaults.cu.submit_patch);
            let catalog = catalog.or_else(|| defaults.catalog.clone());
            let peer_rpc = peer_rpc.or_else(|| defaults.peer_rpc.clone());
            let foundation = foundation.or_else(|| defaults.foundation.clone());
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(&rpc, network.as_deref(), genesis_hash.as_deref())?;
            let key_path = resolve_wallet_path(key);
            let (_, kp) = WalletKeystore::load(&key_path)?;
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
            let cu = cu.unwrap_or(defaults.cu.goal_decompose);
            let catalog = catalog.or_else(|| defaults.catalog.clone());
            let peer_rpc = peer_rpc.or_else(|| defaults.peer_rpc.clone());
            let foundation = foundation.or_else(|| defaults.foundation.clone());
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(&rpc, network.as_deref(), genesis_hash.as_deref())?;
            let key_path = resolve_wallet_path(key);
            let (_, kp) = WalletKeystore::load(&key_path)?;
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
                Some(defaults.max_fee_qed),
            )?;
            let sincerity_deposit = calc_decompose_sincerity(ctx.ema_base_rate);
            let sincerity_cap_qed = defaults.max_sincerity_qed;
            let sincerity_cap_lemma = sincerity_cap_qed.saturating_mul(LEMMA_PER_QED);
            if sincerity_deposit > sincerity_cap_lemma {
                return Err(format!(
                    "SECURITY VIOLATION: required sincerity_deposit {sincerity_deposit} lemma exceeds defaults.max_sincerity_qed ({sincerity_cap_qed} QED); run `lemmarium-cli config set max_sincerity_qed <N>` to adjust"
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
            wait,
            network,
            genesis_hash,
        } => {
            let defaults = crate::config::resolve_cli_defaults()?;
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(&rpc, network.as_deref(), genesis_hash.as_deref())?;
            let challenge_kind = parse_challenge_kind(&kind)?;
            let target_cid = parse_hash32_str(target_tx_cid.trim(), "--target-tx-cid")?;
            let key_path = resolve_wallet_path(key);
            let (_, kp) = WalletKeystore::load(&key_path)?;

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
            let bounded_max_fee = compute_bounded_transfer_max_fee(
                ctx.transfer_fee,
                defaults.max_fee_lemma,
                Some(defaults.max_fee_qed),
            )?;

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
                    .or_else(|| defaults.foundation.clone())
                    .or_else(|| ctx.foundations.into_iter().next())
                    .ok_or("no active foundation reported by node")?,
            };

            let params = match ctx.network {
                Network::Mainnet | Network::Testnet => ProtocolParams::mainnet_v1(),
                Network::Devnet => ProtocolParams::devnet_v1(),
            };
            let required_bond =
                calc_required_challenge_bond(resolved_target_cu, ctx.ema_base_rate, &params);
            let bond_cap_qed = defaults.max_bond_qed;
            let bond_cap_lemma = bond_cap_qed.saturating_mul(LEMMA_PER_QED);
            let signed_max_bond = defaults
                .max_challenge_bond_lemma
                .unwrap_or(required_bond);
            if signed_max_bond < required_bond {
                return Err(format!(
                    "defaults.max_challenge_bond_lemma {signed_max_bond} < required challenge bond {required_bond} lemma; run `lemmarium-cli config set max_challenge_bond_lemma <N>` or `null`"
                ));
            }
            if signed_max_bond > bond_cap_lemma {
                return Err(format!(
                    "SECURITY VIOLATION: challenge bond {signed_max_bond} lemma exceeds defaults.max_bond_qed ({bond_cap_qed} QED); run `lemmarium-cli config set max_bond_qed <N>` to adjust"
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
        _ => unreachable!("dispatched by commands::execute"),
    }
}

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
