//! All 11 Public `O(1)` / Bounded JSON-RPC 2.0 Methods (`SPEC-05 §3.1..§3.4`).

use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::types::{MAX_BLOB_RAW_BYTES, TxEnvelope, TxHeader};
use serde_json::{Map, Value, json};

use crate::archive::encode_wire_zstd;
use crate::bundles::BundleKind;
use crate::p2p::rpc_bridge::{
    BlockDetailMode, BlockPageItem, BlocksRangeSnapshot, DEFAULT_PUBLIC_PEERS_LIMIT,
    LiveNodeHandle, MAX_PUBLIC_PEERS_LIMIT, SourceInfoOutcome, StubLookupKey,
};
use crate::rpc::codec::{
    auth_pubkey_to_json, block_body_to_json, block_header_to_json, bundle_manifest_to_json,
    case_leaf_to_json, commit_leaf_to_json, finality_cert_to_json, goal_leaf_to_json, hex32,
    network_to_str, parse_tx_header, payout_plan_leaf_to_json, route_leaf_to_json,
    smt_proof_to_json, state_deltas_to_json, stub_leaf_to_json, tx_execution_record_to_json,
    u64_str,
};
use crate::rpc::error::{RpcError, sanitize_stderr_preview};
use crate::rpc::strict_json::{
    deny_unknown_keys, opt_bool, parse_base64_standard, parse_hash32_hex, parse_u16_int,
    parse_u64_dec_str, req_field, req_str,
};

use super::{
    BLOCKS_SOFT_JSON_CAP_BYTES, MAX_SINGLE_RESPONSE_BYTES, parse_rpc_envelope,
    serialize_json_bounded,
};

pub(super) async fn dispatch_single_http_rpc(node: &LiveNodeHandle, obj: Map<String, Value>) -> Value {
    let (id, method, params) = match parse_rpc_envelope(obj) {
        Ok(t) => t,
        Err((id, err)) => return err.to_rpc_envelope(id),
    };
    let res = match method.as_str() {
        "lmr_getStatus" => rpc_get_status(node, &params).await,
        "lmr_getPeers" => rpc_get_peers(node, &params).await,
        "lmr_preflightTx" => rpc_preflight_tx(node, &params).await,
        "lmr_sendTx" => rpc_send_tx(node, &params).await,
        "lmr_getTx" => rpc_get_tx(node, &params),
        "lmr_getAccount" => rpc_get_account(node, &params),
        "lmr_getGoal" => rpc_get_goal(node, &params).await,
        "lmr_getStub" => rpc_get_stub(node, &params),
        "lmr_getSource" => rpc_get_source(node, &params).await,
        "lmr_getBlocks" => rpc_get_blocks(node, &params).await,
        "lmr_getBundleManifest" => rpc_get_bundle_manifest(node, &params),
        other => Err(RpcError::method_not_found(other)),
    };
    match res {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err(err) => err.to_rpc_envelope(id),
    }
}

// ---------------------------------------------------------------------------
// All 11 Public `O(1)` / Bounded JSON-RPC 2.0 Methods (`SPEC-05 §3.1..§3.4`)
// ---------------------------------------------------------------------------

async fn rpc_get_status(
    node: &LiveNodeHandle,
    params: &Map<String, Value>,
) -> Result<Value, RpcError> {
    deny_unknown_keys(params, &[])?;
    let st = node.status_snapshot().await;
    Ok(json!({
        "node": {
            "ok": st.ok,
            "chain_halted": st.chain_halted,
            "is_archive": st.is_archive,
            "serve_snapshots": st.serve_snapshots,
            "serve_catalog": st.serve_catalog,
            "connected_peers": st.connected_peers,
            "supported_foundations": st.supported_foundations,
        },
        "chain": {
            "network": network_to_str(st.network),
            "genesis_hash": hex32(&st.genesis_hash),
            "chain_context_hash": hex32(&st.chain_context_hash),
            "latest_height": u64_str(st.latest_height),
            "latest_header_hash": hex32(&st.latest_header_hash),
            "recommended_block_ref": u64_str(st.recommended_block_ref),
            "tx_inclusion_window_blocks": u64_str(st.tx_inclusion_window_blocks),
            "active_roster_count": st.active_roster_count,
            "active_archive_count": st.active_archive_count,
            "enabled_sig_algs": st.enabled_sig_algs,
            "active_foundations": st.active_foundations,
        },
        "fees": {
            "base_rate": u64_str(st.base_rate),
            "ema_base_rate": u64_str(st.ema_base_rate),
            "transfer_fee": u64_str(st.transfer_fee),
        },
        "unknown_lip_alerts": st.unknown_lip_alerts.iter().map(|a| json!({
            "lip_id": a.lip_id,
            "stage": a.stage,
            "support_bps": a.support_bps,
            "activate_at_epoch_opt": a.activate_at_epoch_opt.map(u64_str),
            "blocks_remaining_opt": a.blocks_remaining_opt.map(u64_str),
        })).collect::<Vec<_>>(),
    }))
}

async fn rpc_get_peers(
    node: &LiveNodeHandle,
    params: &Map<String, Value>,
) -> Result<Value, RpcError> {
    deny_unknown_keys(params, &["roster_only", "limit"])?;
    let roster_only = opt_bool(params, "roster_only", false)?;
    let limit = match params.get("limit") {
        None | Some(Value::Null) => DEFAULT_PUBLIC_PEERS_LIMIT,
        Some(v) => {
            let raw_n = v
                .as_u64()
                .ok_or_else(|| RpcError::invalid_params("field 'limit' must be an integer"))?;
            let n = usize::try_from(raw_n)
                .map_err(|_| RpcError::invalid_params("field 'limit' out of range"))?;
            if n == 0 || n > MAX_PUBLIC_PEERS_LIMIT {
                return Err(RpcError::invalid_params(format!(
                    "limit must be 1..={MAX_PUBLIC_PEERS_LIMIT}"
                )));
            }
            n
        }
    };
    let peers = node.public_peers_snapshot(roster_only, limit).await;
    Ok(json!({
        "peers": peers.into_iter().map(|p| json!({
            "node_id": hex32(&p.node_id),
            "role": p.role,
            "software_version": p.software_version,
            "connected": p.connected,
            "last_seen_unix_ms": u64_str(p.last_seen_unix_ms),
        })).collect::<Vec<_>>(),
    }))
}

fn decode_tx_input(
    params: &Map<String, Value>,
    allow_draft_and_utf8: bool,
) -> Result<(TxHeader, Vec<Vec<u8>>, bool), RpcError> {
    if let Some(env_val) = params.get("envelope_b64") {
        deny_unknown_keys(params, &["envelope_b64"])?;
        if let Some(s) = env_val.as_str()
            && s.len() > 180_000
        {
            return Err(RpcError::payload_too_large(
                "envelope_b64 exceeds 128 KiB hard cap",
            ));
        }
        let raw = parse_base64_standard(env_val, "envelope_b64")?;
        if raw.len() > 131_072 {
            return Err(RpcError::payload_too_large(
                "decoded TxEnvelope exceeds 128 KiB hard cap",
            ));
        }
        let env = TxEnvelope::decode_canonical(&raw).map_err(|e| {
            RpcError::bad_tx_or_source(format!("invalid Canonical CBOR TxEnvelope: {e}"))
        })?;
        return Ok((env.header, env.blobs, false));
    }

    if allow_draft_and_utf8 {
        deny_unknown_keys(params, &["header", "blobs_b64", "blobs_utf8"])?;
    } else {
        deny_unknown_keys(params, &["header", "blobs_b64"])?;
    }
    let header_val = req_field(params, "header")?;
    let header = parse_tx_header(header_val, allow_draft_and_utf8)?;

    if params.contains_key("blobs_b64") && params.contains_key("blobs_utf8") {
        return Err(RpcError::invalid_params(
            "specify at most one of 'blobs_b64' or 'blobs_utf8'",
        ));
    }
    let blobs = if let Some(b64_val) = params.get("blobs_b64") {
        let arr = b64_val
            .as_array()
            .ok_or_else(|| RpcError::invalid_params("'blobs_b64' must be an array"))?;
        if arr.len() > 33 {
            return Err(RpcError::invalid_params(
                "'blobs_b64' exceeds maximum 33 blobs",
            ));
        }
        let mut out = Vec::with_capacity(arr.len());
        let mut total_decoded = 0usize;
        for (i, item) in arr.iter().enumerate() {
            if let Some(s) = item.as_str()
                && s.len() > 96_000
            {
                return Err(RpcError::payload_too_large(format!(
                    "blobs_b64[{i}] exceeds per-blob compressed cap"
                )));
            }
            let decoded = parse_base64_standard(item, &format!("blobs_b64[{i}]"))?;
            total_decoded = total_decoded.saturating_add(decoded.len());
            if total_decoded > 131_072 {
                return Err(RpcError::payload_too_large(
                    "aggregate decoded blobs_b64 exceeds 128 KiB cap",
                ));
            }
            out.push(decoded);
        }
        out
    } else if allow_draft_and_utf8 && let Some(utf8_val) = params.get("blobs_utf8") {
        let arr = utf8_val
            .as_array()
            .ok_or_else(|| RpcError::invalid_params("'blobs_utf8' must be an array"))?;
        if arr.len() > 33 {
            return Err(RpcError::invalid_params(
                "'blobs_utf8' exceeds maximum 33 blobs",
            ));
        }
        let mut out = Vec::with_capacity(arr.len());
        let mut total_raw = 0usize;
        for (i, item) in arr.iter().enumerate() {
            let s = item.as_str().ok_or_else(|| {
                RpcError::invalid_params(format!("blobs_utf8[{i}] must be string"))
            })?;
            if s.len() > MAX_BLOB_RAW_BYTES as usize {
                return Err(RpcError::payload_too_large(format!(
                    "blobs_utf8[{i}] exceeds 256 KiB raw cap"
                )));
            }
            total_raw = total_raw.saturating_add(s.len());
            if total_raw > 384 * 1024 {
                return Err(RpcError::payload_too_large(
                    "aggregate blobs_utf8 exceeds 384 KiB raw cap",
                ));
            }
            let z = encode_wire_zstd(s.as_bytes()).map_err(|e| {
                RpcError::bad_tx_or_source(format!("blobs_utf8[{i}] zstd encode failed: {e}"))
            })?;
            out.push(z);
        }
        out
    } else {
        Vec::new()
    };

    Ok((header, blobs, allow_draft_and_utf8))
}

async fn rpc_preflight_tx(
    node: &LiveNodeHandle,
    params: &Map<String, Value>,
) -> Result<Value, RpcError> {
    let (header, blobs, allow_draft) = decode_tx_input(params, true)?;
    let res = node.preflight_tx_async(header, blobs, allow_draft).await;
    let error_opt = res.error_opt.map(|e| RpcError::from(e).to_error_object());
    Ok(json!({
        "ok": res.ok,
        "estimated_fee_lemma": u64_str(res.estimated_fee_lemma),
        "tx_cid_opt": res.tx_cid_opt.as_ref().map(hex32),
        "warnings": res.warnings,
        "error_opt": error_opt,
        "stderr_preview": res.stderr_preview.as_deref().map(sanitize_stderr_preview),
    }))
}

async fn rpc_send_tx(
    node: &LiveNodeHandle,
    params: &Map<String, Value>,
) -> Result<Value, RpcError> {
    let (header, blobs, _) = decode_tx_input(params, false)?;
    let env = TxEnvelope { header, blobs };
    let (tx_cid, status) = node.submit_rpc_tx(env).await.map_err(RpcError::from)?;
    Ok(json!({
        "tx_cid": hex32(&tx_cid),
        "status": status,
    }))
}

fn rpc_get_tx(node: &LiveNodeHandle, params: &Map<String, Value>) -> Result<Value, RpcError> {
    deny_unknown_keys(params, &["tx_cid"])?;
    let tx_cid = parse_hash32_hex(req_field(params, "tx_cid")?, "tx_cid")?;
    let Some(info) = node
        .tx_info(&tx_cid)
        .map_err(RpcError::internal_error)?
    else {
        return Err(RpcError::not_found(format!(
            "transaction {} not found",
            hex32(&tx_cid)
        )));
    };
    Ok(json!({
        "tx_cid": hex32(&info.tx_cid),
        "status": info.status,
        "included_block": info.included_block.map(u64_str),
        "da_confirmed": info.da_confirmed,
        "da_confirmed_block": info.da_confirmed_block.map(u64_str),
        "execution_record_opt": info.execution_record_opt.as_ref().map(tx_execution_record_to_json),
        "stderr_preview": info.stderr_preview.as_deref().map(sanitize_stderr_preview),
    }))
}

fn rpc_get_account(
    node: &LiveNodeHandle,
    params: &Map<String, Value>,
) -> Result<Value, RpcError> {
    deny_unknown_keys(params, &["wallet"])?;
    let wallet = parse_hash32_hex(req_field(params, "wallet")?, "wallet")?;
    let acc = node.account_info(&wallet);
    Ok(json!({
        "wallet": hex32(&acc.wallet),
        "balance_lemma": u64_str(acc.balance_lemma),
        "base_seq": u64_str(acc.base_seq),
        "seq_bitmap_u64": u64_str(acc.seq_bitmap_u64),
        "pubkey_cached": acc.pubkey_cached,
        "auth_pubkey_opt": acc.auth_pubkey_opt.as_ref().map(auth_pubkey_to_json),
        "recommended_window_w": acc.recommended_window_w,
        "pending_seqs": acc.pending_seqs.into_iter().map(u64_str).collect::<Vec<_>>(),
    }))
}

async fn rpc_get_goal(
    node: &LiveNodeHandle,
    params: &Map<String, Value>,
) -> Result<Value, RpcError> {
    deny_unknown_keys(params, &["goal_id"])?;
    let goal_id = req_str(params, "goal_id")?;
    if goal_id.is_empty() || goal_id.len() > 256 {
        return Err(RpcError::invalid_params("goal_id must be 1..=256 bytes"));
    }
    let Some(g) = node
        .goal_info_async(goal_id.to_string())
        .await
        .map_err(RpcError::internal_error)?
    else {
        return Err(RpcError::not_found(format!("goal '{goal_id}' not found")));
    };
    Ok(json!({
        "goal_id": g.goal_id,
        "goal_leaf": goal_leaf_to_json(&g.goal_leaf),
        "statement_utf8_opt": g.statement_utf8_opt,
        "routes": g.routes.iter().map(|(id, r)| route_leaf_to_json(id, r)).collect::<Vec<_>>(),
        "active_commits": g.active_commits.iter().map(|(id, c)| commit_leaf_to_json(id, c)).collect::<Vec<_>>(),
        "blocking_cases": g.blocking_cases.iter().map(|(id, c)| case_leaf_to_json(id, c)).collect::<Vec<_>>(),
        "payout_plans": g.payout_plans.iter().map(|(id, p)| payout_plan_leaf_to_json(id, p)).collect::<Vec<_>>(),
    }))
}

fn rpc_get_stub(node: &LiveNodeHandle, params: &Map<String, Value>) -> Result<Value, RpcError> {
    deny_unknown_keys(
        params,
        &[
            "tx_cid",
            "module_name",
            "decl_fqn",
            "include_stub",
            "include_proof",
        ],
    )?;
    // Strict 3-way XOR on primary key (`SPEC-05 §3.3`)
    let has_cid = params.get("tx_cid").is_some_and(|v| !v.is_null());
    let has_mod = params.get("module_name").is_some_and(|v| !v.is_null());
    let has_decl = params.get("decl_fqn").is_some_and(|v| !v.is_null());
    let count_keys = (has_cid as u8) + (has_mod as u8) + (has_decl as u8);
    if count_keys != 1 {
        return Err(RpcError::invalid_params(
            "lmr_getStub requires exactly ONE of 'tx_cid', 'module_name', or 'decl_fqn'",
        ));
    }
    let key = if has_cid {
        StubLookupKey::TxCid(parse_hash32_hex(req_field(params, "tx_cid")?, "tx_cid")?)
    } else if has_mod {
        let m = req_str(params, "module_name")?;
        if m.is_empty() || m.len() > 256 {
            return Err(RpcError::invalid_params("invalid module_name length"));
        }
        StubLookupKey::ModuleName(m.to_string())
    } else {
        let d = req_str(params, "decl_fqn")?;
        if d.is_empty() || d.len() > 256 {
            return Err(RpcError::invalid_params("invalid decl_fqn length"));
        }
        StubLookupKey::DeclFqn(d.to_string())
    };
    let include_stub = opt_bool(params, "include_stub", true)?;
    let include_proof = opt_bool(params, "include_proof", true)?;

    let s = node
        .stub_info(key, include_stub, include_proof)
        .map_err(RpcError::internal_error)?;
    Ok(json!({
        "found": s.found,
        "tx_cid_opt": s.tx_cid_opt.as_ref().map(hex32),
        "at_height": u64_str(s.at_height),
        "state_status": s.state_status.as_str(),
        "stub_leaf_opt": s.stub_leaf_opt.as_ref().map(stub_leaf_to_json),
        "stub_lean_utf8_opt": s.stub_lean_utf8_opt,
        "active_patch_cid_opt": s.active_patch_cid_opt.as_ref().map(hex32),
        "patch_stub_leaf_opt": s.patch_stub_leaf_opt.as_ref().map(stub_leaf_to_json),
        "da_confirmed_block_opt": s.da_confirmed_block_opt.map(u64_str),
        "smt_proof_opt": s.smt_proof_opt.as_ref().map(smt_proof_to_json),
        "patch_smt_proof_opt": s.patch_smt_proof_opt.as_ref().map(smt_proof_to_json),
        "da_smt_proof_opt": s.da_smt_proof_opt.as_ref().map(smt_proof_to_json),
        "reject_smt_proof_opt": s.reject_smt_proof_opt.as_ref().map(smt_proof_to_json),
        "lock_smt_proof_opt": s.lock_smt_proof_opt.as_ref().map(smt_proof_to_json),
        "preconfirm_record_opt": s.preconfirm_record_opt.as_ref().map(tx_execution_record_to_json),
    }))
}

async fn rpc_get_source(
    node: &LiveNodeHandle,
    params: &Map<String, Value>,
) -> Result<Value, RpcError> {
    deny_unknown_keys(params, &["tx_cid", "blob_index"])?;
    let tx_cid = parse_hash32_hex(req_field(params, "tx_cid")?, "tx_cid")?;
    let blob_index = parse_u16_int(req_field(params, "blob_index")?, "blob_index")?;
    match node
        .source_info_async(tx_cid, blob_index)
        .await
        .map_err(RpcError::internal_error)?
    {
        SourceInfoOutcome::Hit {
            tx_cid,
            blob_index,
            content_role,
            raw_bytes,
            chunk_root,
            source_utf8,
        } => Ok(json!({
            "tx_cid": hex32(&tx_cid),
            "blob_index": blob_index,
            "content_role": content_role,
            "raw_bytes": raw_bytes,
            "chunk_root": hex32(&chunk_root),
            "source_utf8": source_utf8,
            "evicted": false,
        })),
        SourceInfoOutcome::Evicted {
            tx_cid,
            blob_index,
            content_role,
            raw_bytes,
            chunk_root,
        } => Ok(json!({
            "tx_cid": hex32(&tx_cid),
            "blob_index": blob_index,
            "content_role": content_role,
            "raw_bytes": raw_bytes,
            "chunk_root": hex32(&chunk_root),
            "source_utf8": Value::Null,
            "evicted": true,
        })),
        SourceInfoOutcome::NotFound => Err(RpcError::not_found(format!(
            "source ({}, blob_index={blob_index}) not found",
            hex32(&tx_cid)
        ))),
    }
}

pub(super) fn block_page_item_to_json(b: &BlockPageItem) -> Value {
    let mut m = Map::new();
    m.insert("height".into(), Value::String(u64_str(b.height)));
    m.insert("header_hash".into(), Value::String(hex32(&b.header_hash)));
    m.insert("header".into(), block_header_to_json(&b.header));
    m.insert(
        "finality_cert".into(),
        finality_cert_to_json(&b.finality_cert),
    );
    if let Some(body) = &b.body_opt {
        m.insert("body".into(), block_body_to_json(body));
    }
    if let Some(recs) = &b.executed_records_opt {
        m.insert(
            "executed_records".into(),
            Value::Array(recs.iter().map(tx_execution_record_to_json).collect()),
        );
    }
    if let Some(deltas) = &b.state_deltas_opt {
        m.insert("state_deltas".into(), state_deltas_to_json(deltas));
    }
    Value::Object(m)
}

/// Serialize a `BlocksRangeSnapshot` while enforcing exact cumulative JSON byte limits (`R2C-08`):
/// truncates multi-block pages cleanly at `soft_cap_bytes` (`4 MiB`) and adjusts `next_height_opt`
/// while guaranteeing at least 1 block up to `hard_single_cap_bytes` (`16 MiB`).
pub(super) fn encode_blocks_page_bounded(
    page: &BlocksRangeSnapshot,
    soft_cap_bytes: usize,
    hard_single_cap_bytes: usize,
) -> Result<Value, RpcError> {
    let mut blocks_json = Vec::with_capacity(page.blocks.len());
    let mut total_json_bytes: usize = 64; // outer {"blocks":[...],"next_height_opt":...}
    let mut next_height_opt = page.next_height_opt;

    for b in &page.blocks {
        let blk_val = block_page_item_to_json(b);
        if blocks_json.is_empty() {
            let Some(encoded) = serialize_json_bounded(
                &blk_val,
                hard_single_cap_bytes.saturating_sub(total_json_bytes),
            ) else {
                return Err(RpcError::payload_too_large(
                    "single block JSON response exceeds 16 MiB hard ceiling",
                ));
            };
            total_json_bytes = total_json_bytes.saturating_add(encoded.len());
            blocks_json.push(blk_val);
        } else {
            let remaining = soft_cap_bytes
                .saturating_sub(total_json_bytes)
                .saturating_sub(1);
            let Some(encoded) = serialize_json_bounded(&blk_val, remaining) else {
                next_height_opt = Some(b.height);
                break;
            };
            total_json_bytes = total_json_bytes
                .saturating_add(encoded.len())
                .saturating_add(1);
            blocks_json.push(blk_val);
        }
    }

    Ok(json!({
        "blocks": blocks_json,
        "next_height_opt": next_height_opt.map(u64_str),
    }))
}

async fn rpc_get_blocks(
    node: &LiveNodeHandle,
    params: &Map<String, Value>,
) -> Result<Value, RpcError> {
    deny_unknown_keys(params, &["from_height", "count", "detail"])?;
    let detail_str = match params.get("detail") {
        None | Some(Value::Null) => "headers",
        Some(v) => v
            .as_str()
            .ok_or_else(|| RpcError::invalid_params("field 'detail' must be a string"))?,
    };
    let detail = BlockDetailMode::parse(detail_str).ok_or_else(|| {
        RpcError::invalid_params("detail must be one of: headers | body | results | full")
    })?;

    let from_val = req_field(params, "from_height")?;
    let (from_height_opt, is_latest) = if from_val.as_str() == Some("latest") {
        (None, true)
    } else {
        (Some(parse_u64_dec_str(from_val, "from_height")?), false)
    };

    let max_count: usize = if detail == BlockDetailMode::Headers {
        128
    } else {
        64
    };
    let count = match params.get("count") {
        None | Some(Value::Null) => 1usize,
        Some(v) => {
            let raw_n = v
                .as_u64()
                .ok_or_else(|| RpcError::invalid_params("field 'count' must be an integer"))?;
            let n = usize::try_from(raw_n)
                .map_err(|_| RpcError::invalid_params("field 'count' out of range"))?;
            if n == 0 || n > max_count {
                return Err(RpcError::invalid_params(format!(
                    "count must be 1..={max_count} for detail='{detail_str}'"
                )));
            }
            n
        }
    };
    if is_latest && count != 1 {
        return Err(RpcError::invalid_params(
            "when from_height == \"latest\", count must be 1",
        ));
    }

    let page = node
        .blocks_range_async(from_height_opt, count, detail)
        .await
        .map_err(|e| {
            if e.contains("response ceiling") {
                RpcError::payload_too_large(e)
            } else {
                RpcError::internal_error(e)
            }
        })?;

    tokio::task::spawn_blocking(move || {
        encode_blocks_page_bounded(
            &page,
            BLOCKS_SOFT_JSON_CAP_BYTES,
            MAX_SINGLE_RESPONSE_BYTES.saturating_sub(1024),
        )
    })
    .await
    .map_err(|e| RpcError::internal_error(format!("blocks JSON encode task failed: {e}")))?
}

fn rpc_get_bundle_manifest(
    node: &LiveNodeHandle,
    params: &Map<String, Value>,
) -> Result<Value, RpcError> {
    deny_unknown_keys(params, &["kind", "height"])?;
    let kind_str = req_str(params, "kind")?;
    let kind = BundleKind::parse(kind_str).ok_or_else(|| {
        RpcError::invalid_params("field 'kind' must be one of: state | goals | stubs")
    })?;
    let height_opt = match params.get("height") {
        None | Some(Value::Null) => None,
        Some(v) if v.as_str() == Some("latest") => None,
        Some(v) => Some(parse_u64_dec_str(v, "height")?),
    };
    let manifest = node
        .get_bundle_manifest(kind, height_opt)
        .map_err(RpcError::from)?;
    Ok(bundle_manifest_to_json(&manifest))
}
