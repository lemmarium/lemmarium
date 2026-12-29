//! `SPEC-05` Public HTTP & WebSocket JSON-RPC 2.0 Server (`--rpc-listen`).
//!
//! Exposes EXACTLY 4 public routes (`SPEC-05 §2.1`):
//! 1. `POST /` — JSON-RPC 2.0 (single `<= 256 KiB` or batch `1..=20` `<= 1 MiB`), 10 `lmr_*` methods
//! 2. `GET /ws` — WebSocket JSON-RPC 2.0 (`<= 16 KiB` text frames), 3 subscription methods + push notifications
//! 3. `GET /health` — `{ ok, chain_halted, latest_height }` (`200 OK` / `503 Service Unavailable`)
//! 4. `GET /bundles/{kind}/{height}/chunk/{index}` — `application/octet-stream` static rolling checkpoint chunks
//!
//! **Security Invariant (`SPEC-05 §6`)**: Zero `admin_*` methods are EVER mounted on this listener!

pub mod codec;
pub mod error;
pub mod strict_json;

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::Router;
use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use futures_util::{SinkExt, StreamExt};
use lemmarium_crypto::Hash32;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::types::{TxEnvelope, TxHeader};
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::archive::encode_wire_zstd;
use crate::bundles::{BundleKind, BundleLookupError};
use crate::p2p::rpc_bridge::{
    BlockDetailMode, LiveNodeHandle, NodeEvent, StubLookupKey,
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
    deny_unknown_keys, opt_bool, parse_base64_standard, parse_hash32_hex, parse_strict_json,
    parse_u16_int, parse_u64_dec_str, req_field, req_str,
};

pub const MAX_SINGLE_RPC_BODY_BYTES: usize = 256 * 1024;
pub const MAX_BATCH_RPC_BODY_BYTES: usize = 1024 * 1024;
pub const MAX_BATCH_ITEMS: usize = 20;
pub const MAX_WS_TEXT_FRAME_BYTES: usize = 16 * 1024;
pub const MAX_WS_SUBS_PER_CONN: usize = 32;
pub const MAX_WS_HEADER_BACKFILL: u64 = 64;

#[derive(Clone)]
struct RpcAppState {
    node: LiveNodeHandle,
    next_sub_id: Arc<AtomicU64>,
}

/// Handle to a running public HTTP/WS RPC server.
pub struct RpcServerHandle {
    pub local_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl RpcServerHandle {
    pub fn base_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    pub fn ws_url(&self) -> String {
        format!("ws://{}/ws", self.local_addr)
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.task.await;
    }
}

/// Start the public 4-route JSON-RPC 2.0 / WebSocket / Health / Bundles server (`SPEC-05 §2.1`).
pub async fn start_public_rpc_server(
    bind_addr: SocketAddr,
    node: LiveNodeHandle,
) -> Result<RpcServerHandle, String> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("failed to bind public RPC on {bind_addr}: {e}"))?;
    let local_addr = listener.local_addr().map_err(|e| e.to_string())?;

    let state = RpcAppState {
        node,
        next_sub_id: Arc::new(AtomicU64::new(1)),
    };

    // EXACTLY 4 public routes (`SPEC-05 §2.1`), ZERO admin routes!
    let app = Router::new()
        .route(
            "/",
            post(handle_json_rpc_post).layer(DefaultBodyLimit::max(MAX_BATCH_RPC_BODY_BYTES)),
        )
        .route("/ws", get(handle_ws_upgrade))
        .route("/health", get(handle_health))
        .route(
            "/bundles/{kind}/{height}/chunk/{index}",
            get(handle_bundle_chunk),
        )
        .with_state(state);

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    Ok(RpcServerHandle {
        local_addr,
        shutdown_tx: Some(shutdown_tx),
        task,
    })
}

// ---------------------------------------------------------------------------
// Route 1: `GET /health`
// ---------------------------------------------------------------------------

async fn handle_health(State(state): State<RpcAppState>) -> Response {
    let st = state.node.status_snapshot().await;
    let code = if st.chain_halted {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    let body = json!({
        "ok": st.ok,
        "chain_halted": st.chain_halted,
        "latest_height": u64_str(st.latest_height),
    });
    (
        code,
        [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        body.to_string(),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Route 2: `GET /bundles/{kind}/{height}/chunk/{index}`
// ---------------------------------------------------------------------------

async fn handle_bundle_chunk(
    State(state): State<RpcAppState>,
    Path((kind_str, height_str, index_str)): Path<(String, String, String)>,
) -> Response {
    let Some(kind) = BundleKind::parse(&kind_str) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if height_str.is_empty()
        || !height_str.bytes().all(|b| b.is_ascii_digit())
        || (height_str.len() > 1 && height_str.starts_with('0'))
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Ok(height) = height_str.parse::<u64>() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(index) = index_str.parse::<usize>() else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    match state.node.get_bundle_chunk(kind, height, index) {
        Ok(bytes) => {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            headers.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=31536000, immutable"),
            );
            (StatusCode::OK, headers, bytes).into_response()
        }
        Err(BundleLookupError::FeatureDisabled) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        Err(BundleLookupError::NotFound) => StatusCode::NOT_FOUND.into_response(),
        Err(BundleLookupError::Io(_)) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

// ---------------------------------------------------------------------------
// Route 3: `POST /` (JSON-RPC 2.0 Single + Batch `1..=20`)
// ---------------------------------------------------------------------------

async fn handle_json_rpc_post(State(state): State<RpcAppState>, body: Bytes) -> Response {
    if body.len() > MAX_BATCH_RPC_BODY_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
            RpcError::payload_too_large("HTTP body exceeds 1 MiB hard cap")
                .to_rpc_envelope(Value::Null)
                .to_string(),
        )
            .into_response();
    }

    let parsed = match parse_strict_json(&body) {
        Ok(v) => v,
        Err(err) => {
            return json_ok_response(err.to_rpc_envelope(Value::Null));
        }
    };

    match parsed {
        Value::Object(req_obj) => {
            if body.len() > MAX_SINGLE_RPC_BODY_BYTES {
                let id = extract_valid_id(req_obj.get("id")).unwrap_or(Value::Null);
                return json_ok_response(
                    RpcError::payload_too_large("single JSON-RPC request exceeds 256 KiB cap")
                        .to_rpc_envelope(id),
                );
            }
            let resp = dispatch_single_http_rpc(&state.node, req_obj).await;
            json_ok_response(resp)
        }
        Value::Array(items) => {
            if items.is_empty() || items.len() > MAX_BATCH_ITEMS {
                return json_ok_response(
                    RpcError::invalid_request(format!(
                        "JSON-RPC batch size must be 1..={MAX_BATCH_ITEMS}"
                    ))
                    .to_rpc_envelope(Value::Null),
                );
            }
            let mut responses = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Object(req_obj) => {
                        let item_len = serde_json::to_vec(&req_obj).map(|v| v.len()).unwrap_or(0);
                        if item_len > MAX_SINGLE_RPC_BODY_BYTES {
                            let id = extract_valid_id(req_obj.get("id")).unwrap_or(Value::Null);
                            responses.push(
                                RpcError::payload_too_large(
                                    "batch item exceeds 256 KiB single-request cap",
                                )
                                .to_rpc_envelope(id),
                            );
                        } else {
                            responses.push(dispatch_single_http_rpc(&state.node, req_obj).await);
                        }
                    }
                    _ => {
                        responses.push(
                            RpcError::invalid_request("batch element must be a JSON object")
                                .to_rpc_envelope(Value::Null),
                        );
                    }
                }
            }
            json_ok_response(Value::Array(responses))
        }
        _ => json_ok_response(
            RpcError::invalid_request("JSON-RPC payload must be an object or non-empty batch array")
                .to_rpc_envelope(Value::Null),
        ),
    }
}

fn json_ok_response(val: Value) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        val.to_string(),
    )
        .into_response()
}

pub(crate) fn extract_valid_id(id_opt: Option<&Value>) -> Result<Value, RpcError> {
    match id_opt {
        None | Some(Value::Null) => Ok(Value::Null),
        Some(v @ (Value::String(_) | Value::Number(_))) => Ok(v.clone()),
        Some(_) => Err(RpcError::invalid_request(
            "JSON-RPC 'id' must be string, integer, or null",
        )),
    }
}

pub(crate) type ParsedRpcEnvelope = (Value, String, Map<String, Value>);

pub(crate) fn parse_rpc_envelope(
    obj: Map<String, Value>,
) -> Result<ParsedRpcEnvelope, (Value, RpcError)> {
    let id = match extract_valid_id(obj.get("id")) {
        Ok(v) => v,
        Err(e) => return Err((Value::Null, e)),
    };
    if let Err(e) = deny_unknown_keys(&obj, &["jsonrpc", "id", "method", "params"]) {
        return Err((id, RpcError::invalid_request(e.message)));
    }
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err((
            id,
            RpcError::invalid_request("field 'jsonrpc' must equal \"2.0\""),
        ));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Err((
            id,
            RpcError::invalid_request("field 'method' must be a string"),
        ));
    };
    let params = match obj.get("params") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        // SPEC-05 §2.2 #1: Strictly forbid positional array `params: [...]`!
        Some(Value::Array(_)) => {
            return Err((
                id,
                RpcError::invalid_request("positional array 'params' is strictly forbidden; use a named JSON object"),
            ));
        }
        Some(_) => {
            return Err((
                id,
                RpcError::invalid_request("field 'params' must be a JSON object"),
            ));
        }
    };
    Ok((id, method.to_string(), params))
}

async fn dispatch_single_http_rpc(node: &LiveNodeHandle, obj: Map<String, Value>) -> Value {
    let (id, method, params) = match parse_rpc_envelope(obj) {
        Ok(t) => t,
        Err((id, err)) => return err.to_rpc_envelope(id),
    };
    let res = match method.as_str() {
        "lmr_getStatus" => rpc_get_status(node, &params).await,
        "lmr_preflightTx" => rpc_preflight_tx(node, &params),
        "lmr_sendTx" => rpc_send_tx(node, &params).await,
        "lmr_getTx" => rpc_get_tx(node, &params),
        "lmr_getAccount" => rpc_get_account(node, &params),
        "lmr_getGoal" => rpc_get_goal(node, &params),
        "lmr_getStub" => rpc_get_stub(node, &params),
        "lmr_getSource" => rpc_get_source(node, &params),
        "lmr_getBlocks" => rpc_get_blocks(node, &params),
        "lmr_getBundleManifest" => rpc_get_bundle_manifest(node, &params),
        other => Err(RpcError::method_not_found(other)),
    };
    match res {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err(err) => err.to_rpc_envelope(id),
    }
}

// ---------------------------------------------------------------------------
// All 10 Public `O(1)` / Bounded JSON-RPC 2.0 Methods (`SPEC-05 §3.1..§3.4`)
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

fn decode_tx_input(
    params: &Map<String, Value>,
    allow_draft_and_utf8: bool,
) -> Result<(TxHeader, Vec<Vec<u8>>, bool), RpcError> {
    if let Some(env_val) = params.get("envelope_b64") {
        deny_unknown_keys(params, &["envelope_b64"])?;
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
        let mut out = Vec::with_capacity(arr.len());
        for (i, item) in arr.iter().enumerate() {
            out.push(parse_base64_standard(item, &format!("blobs_b64[{i}]"))?);
        }
        out
    } else if allow_draft_and_utf8 && let Some(utf8_val) = params.get("blobs_utf8") {
        let arr = utf8_val
            .as_array()
            .ok_or_else(|| RpcError::invalid_params("'blobs_utf8' must be an array"))?;
        let mut out = Vec::with_capacity(arr.len());
        for (i, item) in arr.iter().enumerate() {
            let s = item
                .as_str()
                .ok_or_else(|| RpcError::invalid_params(format!("blobs_utf8[{i}] must be string")))?;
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

fn rpc_preflight_tx(
    node: &LiveNodeHandle,
    params: &Map<String, Value>,
) -> Result<Value, RpcError> {
    let (header, blobs, allow_draft) = decode_tx_input(params, true)?;
    let res = node.preflight_tx(&header, &blobs, allow_draft);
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

fn rpc_get_goal(node: &LiveNodeHandle, params: &Map<String, Value>) -> Result<Value, RpcError> {
    deny_unknown_keys(params, &["goal_id"])?;
    let goal_id = req_str(params, "goal_id")?;
    if goal_id.is_empty() || goal_id.len() > 256 {
        return Err(RpcError::invalid_params("goal_id must be 1..=256 bytes"));
    }
    let Some(g) = node
        .goal_info(goal_id)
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
        "preconfirm_record_opt": s.preconfirm_record_opt.as_ref().map(tx_execution_record_to_json),
    }))
}

fn rpc_get_source(node: &LiveNodeHandle, params: &Map<String, Value>) -> Result<Value, RpcError> {
    deny_unknown_keys(params, &["tx_cid", "blob_index"])?;
    let tx_cid = parse_hash32_hex(req_field(params, "tx_cid")?, "tx_cid")?;
    let blob_index = parse_u16_int(req_field(params, "blob_index")?, "blob_index")?;
    match node
        .source_info(&tx_cid, blob_index)
        .map_err(RpcError::internal_error)?
    {
        crate::p2p::rpc_bridge::SourceInfoOutcome::Hit {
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
        crate::p2p::rpc_bridge::SourceInfoOutcome::Evicted {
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
        crate::p2p::rpc_bridge::SourceInfoOutcome::NotFound => Err(RpcError::not_found(format!(
            "source ({}, blob_index={blob_index}) not found",
            hex32(&tx_cid)
        ))),
    }
}

fn rpc_get_blocks(node: &LiveNodeHandle, params: &Map<String, Value>) -> Result<Value, RpcError> {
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
        100
    } else {
        64
    };
    let count = match params.get("count") {
        None | Some(Value::Null) => 1usize,
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| RpcError::invalid_params("field 'count' must be an integer"))?
                as usize;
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
        .blocks_range(from_height_opt, count, detail)
        .map_err(RpcError::internal_error)?;
    let blocks_json: Vec<Value> = page
        .blocks
        .iter()
        .map(|b| {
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
        })
        .collect();

    Ok(json!({
        "blocks": blocks_json,
        "next_height_opt": page.next_height_opt.map(u64_str),
    }))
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

// ---------------------------------------------------------------------------
// Route 4: `GET /ws` (WebSocket JSON-RPC 2.0 Real-Time Subscriptions, `SPEC-05 §3.5`)
// ---------------------------------------------------------------------------

async fn handle_ws_upgrade(ws: WebSocketUpgrade, State(state): State<RpcAppState>) -> Response {
    ws.max_message_size(MAX_WS_TEXT_FRAME_BYTES * 2)
        .on_upgrade(move |socket| run_ws_session(socket, state))
}

enum WsSub {
    Headers,
    Tx(Hash32),
}

fn is_terminal_tx_status(status: &str) -> bool {
    matches!(
        status,
        "FINALIZED" | "REJECTED" | "REJECTED_REVOKED" | "EXPIRED" | "REVOKED"
    )
}

async fn run_ws_session(socket: WebSocket, state: RpcAppState) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let mut events = state.node.subscribe_events();
    let mut subs: BTreeMap<String, WsSub> = BTreeMap::new();

    loop {
        tokio::select! {
            inbound = ws_rx.next() => {
                let Some(msg_res) = inbound else { break; };
                let Ok(msg) = msg_res else { break; };
                match msg {
                    Message::Text(txt) => {
                        if txt.len() > MAX_WS_TEXT_FRAME_BYTES {
                            let err = RpcError::payload_too_large("WebSocket text frame exceeds 16 KiB limit")
                                .to_rpc_envelope(Value::Null);
                            if ws_tx.send(Message::Text(err.to_string().into())).await.is_err() {
                                break;
                            }
                            continue;
                        }
                        let out_frames = handle_ws_text_frame(&state, &mut subs, txt.as_bytes());
                        for frame in out_frames {
                            if ws_tx.send(Message::Text(frame.to_string().into())).await.is_err() {
                                return;
                            }
                        }
                    }
                    Message::Ping(p) => {
                        if ws_tx.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Message::Close(_) => break,
                    Message::Binary(_) | Message::Pong(_) => {}
                }
            }
            ev = events.recv() => {
                let Ok(ev) = ev else {
                    match ev {
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        _ => break,
                    }
                };
                match ev {
                    NodeEvent::FinalizedHeader { height, header_hash, header, finality_cert } => {
                        let matching: Vec<String> = subs
                            .iter()
                            .filter(|(_, kind)| matches!(kind, WsSub::Headers))
                            .map(|(sid, _)| sid.clone())
                            .collect();
                        for sid in matching {
                            let notif = json!({
                                "jsonrpc": "2.0",
                                "method": "lmr_subscription",
                                "params": {
                                    "subscription_id": sid,
                                    "event": "header",
                                    "data": {
                                        "height": u64_str(height),
                                        "header_hash": hex32(&header_hash),
                                        "header": block_header_to_json(&header),
                                        "finality_cert": finality_cert_to_json(&finality_cert),
                                    }
                                }
                            });
                            if ws_tx.send(Message::Text(notif.to_string().into())).await.is_err() {
                                return;
                            }
                        }
                    }
                    NodeEvent::TxStatus { tx_cid, status, included_block, da_confirmed } => {
                        let matching: Vec<String> = subs
                            .iter()
                            .filter_map(|(sid, kind)| match kind {
                                WsSub::Tx(c) if *c == tx_cid => Some(sid.clone()),
                                _ => None,
                            })
                            .collect();
                        let terminal = is_terminal_tx_status(&status);
                        let mut to_remove = BTreeSet::new();
                        for sid in matching {
                            let notif = json!({
                                "jsonrpc": "2.0",
                                "method": "lmr_subscription",
                                "params": {
                                    "subscription_id": sid,
                                    "event": "tx_status",
                                    "data": {
                                        "tx_cid": hex32(&tx_cid),
                                        "status": status,
                                        "included_block": included_block.map(u64_str),
                                        "da_confirmed": da_confirmed,
                                    }
                                }
                            });
                            if ws_tx.send(Message::Text(notif.to_string().into())).await.is_err() {
                                return;
                            }
                            if terminal {
                                to_remove.insert(sid);
                            }
                        }
                        for sid in to_remove {
                            subs.remove(&sid);
                        }
                    }
                }
            }
        }
    }
}

fn handle_ws_text_frame(
    state: &RpcAppState,
    subs: &mut BTreeMap<String, WsSub>,
    bytes: &[u8],
) -> Vec<Value> {
    let parsed = match parse_strict_json(bytes) {
        Ok(Value::Object(m)) => m,
        Ok(_) => {
            return vec![
                RpcError::invalid_request("WS frame must be a JSON-RPC 2.0 object")
                    .to_rpc_envelope(Value::Null),
            ];
        }
        Err(e) => return vec![e.to_rpc_envelope(Value::Null)],
    };
    let (id, method, params) = match parse_rpc_envelope(parsed) {
        Ok(t) => t,
        Err((id, err)) => return vec![err.to_rpc_envelope(id)],
    };

    match method.as_str() {
        "lmr_subscribeHeaders" => {
            if let Err(e) = deny_unknown_keys(&params, &["from_height"]) {
                return vec![e.to_rpc_envelope(id)];
            }
            if subs.len() >= MAX_WS_SUBS_PER_CONN {
                return vec![
                    RpcError::rate_limited("WebSocket subscription cap (32) reached")
                        .to_rpc_envelope(id),
                ];
            }
            let from_h_opt = match params.get("from_height") {
                None | Some(Value::Null) => None,
                Some(v) => match parse_u64_dec_str(v, "from_height") {
                    Ok(h) => Some(h),
                    Err(e) => return vec![e.to_rpc_envelope(id)],
                },
            };
            let latest = state.node.latest_height();
            let mut backfills = Vec::new();
            if let Some(from_h) = from_h_opt
                && from_h > 0
                && from_h <= latest
            {
                let span = latest.saturating_sub(from_h).saturating_add(1);
                if span > MAX_WS_HEADER_BACKFILL {
                    return vec![
                        RpcError::invalid_params(format!(
                            "from_height backfill span {span} exceeds {MAX_WS_HEADER_BACKFILL}; call lmr_getBlocks instead"
                        ))
                        .to_rpc_envelope(id),
                    ];
                }
                for h in from_h..=latest {
                    if let Some((hdr, fc)) = state.node.get_header_and_cert(h) {
                        backfills.push((h, hdr, fc));
                    }
                }
            }
            let sid = format!(
                "sub_{}",
                state.next_sub_id.fetch_add(1, Ordering::Relaxed)
            );
            subs.insert(sid.clone(), WsSub::Headers);
            let mut frames = vec![json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "subscription_id": sid }
            })];
            for (h, hdr, fc) in backfills {
                frames.push(json!({
                    "jsonrpc": "2.0",
                    "method": "lmr_subscription",
                    "params": {
                        "subscription_id": sid,
                        "event": "header",
                        "data": {
                            "height": u64_str(h),
                            "header_hash": hex32(&hdr.header_hash()),
                            "header": block_header_to_json(&hdr),
                            "finality_cert": finality_cert_to_json(&fc),
                        }
                    }
                }));
            }
            frames
        }
        "lmr_subscribeTx" => {
            if let Err(e) = deny_unknown_keys(&params, &["tx_cid"]) {
                return vec![e.to_rpc_envelope(id)];
            }
            if subs.len() >= MAX_WS_SUBS_PER_CONN {
                return vec![
                    RpcError::rate_limited("WebSocket subscription cap (32) reached")
                        .to_rpc_envelope(id),
                ];
            }
            let tx_cid = match req_field(&params, "tx_cid")
                .and_then(|v| parse_hash32_hex(v, "tx_cid"))
            {
                Ok(c) => c,
                Err(e) => return vec![e.to_rpc_envelope(id)],
            };
            let sid = format!(
                "sub_{}",
                state.next_sub_id.fetch_add(1, Ordering::Relaxed)
            );
            let mut frames = vec![json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "subscription_id": sid }
            })];
            // If already known, emit immediate status notification and auto-unsubscribe if terminal!
            if let Ok(Some(info)) = state.node.tx_info(&tx_cid) {
                frames.push(json!({
                    "jsonrpc": "2.0",
                    "method": "lmr_subscription",
                    "params": {
                        "subscription_id": sid,
                        "event": "tx_status",
                        "data": {
                            "tx_cid": hex32(&info.tx_cid),
                            "status": info.status,
                            "included_block": info.included_block.map(u64_str),
                            "da_confirmed": info.da_confirmed,
                        }
                    }
                }));
                if !is_terminal_tx_status(&info.status) {
                    subs.insert(sid, WsSub::Tx(tx_cid));
                }
            } else {
                subs.insert(sid, WsSub::Tx(tx_cid));
            }
            frames
        }
        "lmr_unsubscribe" => {
            if let Err(e) = deny_unknown_keys(&params, &["subscription_id"]) {
                return vec![e.to_rpc_envelope(id)];
            }
            let sid = match req_str(&params, "subscription_id") {
                Ok(s) => s,
                Err(e) => return vec![e.to_rpc_envelope(id)],
            };
            let removed = subs.remove(sid).is_some();
            vec![json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "unsubscribed": removed }
            })]
        }
        other => vec![RpcError::method_not_found(other).to_rpc_envelope(id)],
    }
}
