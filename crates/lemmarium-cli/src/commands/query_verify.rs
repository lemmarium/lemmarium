//! Read-only RPC queries, zero-trust `stub --verify` JMT/freshness verification, verified source
//! download (`source --verify`), and `sync-catalog` dispatch (`SPEC-05`).

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use lemmarium_crypto::{Hash32, SIG_ALG_ED25519, SIG_ALG_ML_DSA_44, sha256};
use lemmarium_common::rpc_codec::{
    network_to_str, parse_block_header, parse_network, parse_smt_proof, parse_stub_leaf,
    parse_tx_header,
};
use lemmarium_common::strict_json::{parse_hash32_hex, parse_hash32_str, parse_u64_dec_str};
use lemmarium_protocol::bundles::{
    FreshnessStatus, LightStubResponse, PreconfirmAnchor, StubStateStatus, check_header_freshness,
    verify_light_stub_response,
};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::merkle::{chunk_root, jmt_verify_inclusion, jmt_verify_non_existence};
use lemmarium_protocol::state_leaves::{
    Hash32Leaf, PREFIX_DECL_LOCK, PREFIX_MODULE_LOCK, key_str,
};
use lemmarium_protocol::types::{
    BlockHeader, ContentBlobRef, Network, TxExecutionRecord, TxHeader, TxPayloadHead,
};
use serde_json::{Value, json};

use crate::catalog::{CatalogSyncOptions, load_catalog_trust_context, run_catalog_sync};
use crate::display::format_lemma_as_qed_str;
use crate::rpc_client::RpcClient;
use crate::verify_helpers::{
    parse_finality_cert, parse_trusted_checkpoint, parse_tx_execution_record, validate_chain_pin,
    verify_finality_cert_quorum, verify_finality_cert_structure,
};
use crate::wallet::{WalletKeystore, resolve_wallet_path};
use crate::Commands;

use super::{StubQueryKey, parse_optional_chain_pins};

pub(super) fn format_account_output(mut val: Value, full: bool) -> Value {
    if let Some(obj) = val.as_object_mut() {
        if let Some(lemma) = obj
            .get("balance_lemma")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<u64>().ok())
        {
            obj.insert("balance_qed".into(), json!(format_lemma_as_qed_str(lemma)));
        }
        if !full {
            if let Some(pk) = obj.remove("auth_pubkey_opt")
                && let Some(pk_obj) = pk.as_object()
            {
                if let Some(alg_id) = pk_obj.get("alg_id").and_then(Value::as_u64) {
                    let alg_name = match alg_id as u8 {
                        SIG_ALG_ED25519 => "ed25519".to_string(),
                        SIG_ALG_ML_DSA_44 => "mldsa44".to_string(),
                        other => format!("alg-{other}"),
                    };
                    obj.insert("pubkey_alg".into(), json!(alg_name));
                }
                if let Some(hex_s) = pk_obj.get("bytes_hex").and_then(Value::as_str) {
                    obj.insert("pubkey_bytes".into(), json!(hex_s.len() / 2));
                }
            }
        }
    }
    val
}

pub(super) async fn execute_query_command(command: Commands) -> Result<Value, String> {
    match command {
        Commands::Health { rpc } => {
            let client = RpcClient::new(&rpc);
            let (status, val) = client.get_health().await?;
            Ok(json!({ "http_status": status, "health": val }))
        }
        Commands::Status { rpc } => {
            let client = RpcClient::new(&rpc);
            client.call("lmr_getStatus", json!({})).await
        }
        Commands::Balance {
            rpc,
            wallet_hex,
            key,
        } => {
            let addr = match wallet_hex {
                Some(h) => h,
                None => {
                    let key_path = resolve_wallet_path(key);
                    let (ks, _) = WalletKeystore::load(&key_path)?;
                    ks.wallet_id.clone()
                }
            };
            let client = RpcClient::new(&rpc);
            let raw = client
                .call("lmr_getAccount", json!({ "wallet": addr }))
                .await?;
            Ok(format_account_output(raw, false))
        }
        Commands::Account {
            rpc,
            wallet_hex,
            key,
            full,
        } => {
            let addr = match wallet_hex {
                Some(h) => h,
                None => {
                    let key_path = resolve_wallet_path(key);
                    let (ks, _) = WalletKeystore::load(&key_path)?;
                    ks.wallet_id.clone()
                }
            };
            let client = RpcClient::new(&rpc);
            let raw = client
                .call("lmr_getAccount", json!({ "wallet": addr }))
                .await?;
            Ok(format_account_output(raw, full))
        }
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
            let defaults = crate::config::resolve_cli_defaults()?;
            let catalog = catalog.or_else(|| defaults.catalog.clone());
            let peer_rpc = peer_rpc.or_else(|| defaults.peer_rpc.clone());
            let (exp_net, exp_gh) =
                parse_optional_chain_pins(&rpc, network.as_deref(), genesis_hash.as_deref())?;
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
                parse_optional_chain_pins(&rpc, network.as_deref(), genesis_hash.as_deref())?;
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
        _ => unreachable!("dispatched by commands::execute"),
    }
}

pub(super) fn parse_stub_query_key(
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

pub(super) fn extract_blob_ref_from_tx_header(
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
pub(super) fn extract_manifest_blob_ref(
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

pub(super) async fn resolve_manifest_blob_ref(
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

pub(super) fn verify_evicted_source_identity(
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

pub(super) fn preconfirm_record_matches_query(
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
        "UNKNOWN" => StubStateStatus::Unknown,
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

/// Enforce fail-closed cryptographic trust anchoring for `stub --verify` (`R2C-01`, `I8`).
///
/// Returns `(trust_anchor_label, cryptographically_anchored)`:
/// - `("catalog_finality_quorum", true)`: full BFT `Q(W)` witness quorum signatures verified against local `--catalog`.
/// - `("catalog_header_hash", true)`: header hash matched a verified local `--catalog` header.
/// - `("unanchored_devnet_override", false)`: explicit Devnet-only `--allow-unanchored-devnet` override.
/// - `("peer_rpc_unverified_crosscheck", false)`: `--peer-rpc` agreed on header hash & FinalityCert
///   structure ONLY without verifying finality quorum signatures; caller MUST NOT mark `verified: true`!
pub(crate) fn check_stub_trust_anchor(
    reported_net: Network,
    at_height: u64,
    finality_quorum_verified: bool,
    catalog_header_matched: bool,
    peer_header_matched: bool,
    allow_unanchored_devnet: bool,
) -> Result<(&'static str, bool), String> {
    if finality_quorum_verified {
        return Ok(("catalog_finality_quorum", true));
    }
    if catalog_header_matched {
        return Ok(("catalog_header_hash", true));
    }
    if allow_unanchored_devnet {
        if reported_net != Network::Devnet {
            return Err(format!(
                "SECURITY VIOLATION: --allow-unanchored-devnet is strictly forbidden on '{}'",
                network_to_str(reported_net)
            ));
        }
        return Ok(("unanchored_devnet_override", false));
    }
    if peer_header_matched {
        return Ok(("peer_rpc_unverified_crosscheck", false));
    }
    Err(format!(
        "SECURITY VIOLATION: BlockHeader #{at_height} is NOT cryptographically anchored; supply --catalog <dir> (synced to #{at_height} or #{}) to verify finality quorum / header trust (or --allow-unanchored-devnet on devnet only)",
        at_height.saturating_sub(1)
    ))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_light_stub_verification(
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
            if let Some(ref cat) = catalog_ctx_opt
                && let (Some(prev_roster), Some(prev_seed)) =
                    (&cat.prev_roster_for_target, cat.prev_seed_at_target)
            {
                let params = cat.effective_params(prev_roster.len());
                verify_finality_cert_quorum(
                    reported_net,
                    &chain_context_hash,
                    &peer_header,
                    &pfc,
                    prev_roster,
                    &prev_seed,
                    &params,
                )?;
            }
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

    // R2C-01 / I8: FAIL CLOSED unless `BlockHeader[at_height]` is anchored (or explicit Devnet override /
    // unverified peer cross-check, which MUST NEVER produce `verified: true`).
    let (trust_anchor, cryptographically_anchored) = check_stub_trust_anchor(
        reported_net,
        at_height,
        finality_quorum_verified,
        catalog_header_matched,
        peer_header_matched,
        allow_unanchored_devnet,
    )?;
    let peer_only_unverified = !cryptographically_anchored && !allow_unanchored_devnet;
    if peer_only_unverified {
        eprintln!(
            "warning: BlockHeader #{at_height} matched --peer-rpc without finality quorum verification; marking verified=false (pass --catalog <dir> synced to >= #{} for cryptographic verification)",
            at_height.saturating_sub(1)
        );
    }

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
        if peer_only_unverified {
            obj.insert("verified".into(), json!(false));
            obj.insert(
                "trust_warning".into(),
                json!(format!(
                    "UNVERIFIED: --peer-rpc matched BlockHeader #{at_height} header hash and FinalityCert structure only, without verifying cryptographic finality quorum signatures; supply --catalog <dir> (synced to >= #{}) for verified: true",
                    at_height.saturating_sub(1)
                )),
            );
        }
        obj.insert("trust_anchor".into(), json!(trust_anchor));
        obj.insert(
            "cryptographically_anchored".into(),
            json!(cryptographically_anchored),
        );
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
