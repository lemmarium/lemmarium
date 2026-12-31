//! JSON-RPC 2.0 request dispatch and local `admin_*` method handlers (`SPEC-05 §6`).

use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

use crate::bundles::BundleKind;
use crate::p2p::rpc_bridge::LiveNodeHandle;
use crate::rpc::codec::{
    bundle_manifest_to_json, hex32, network_to_str, node_register_spec_to_json,
    seal_commitment_to_json, u64_str,
};
use crate::rpc::error::RpcError;
use crate::rpc::strict_json::{
    deny_unknown_keys, parse_hash32_hex, parse_strict_json, parse_u32_int, req_field, req_str,
};
use crate::rpc::{
    MAX_JSON_DEPTH, MAX_JSON_NODES, json_ok_response, parse_rpc_envelope, prescreen_json_limits,
};

use super::AdminAppState;
use super::auth::{MAX_ADMIN_BODY_BYTES, validate_admin_request_headers};

pub(super) async fn handle_admin_rpc(
    State(state): State<AdminAppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err((code, msg)) =
        validate_admin_request_headers(&headers, state.local_port, &state.bearer_token_hash)
    {
        return (code, msg).into_response();
    }

    if let Err(err) =
        prescreen_json_limits(&body, MAX_ADMIN_BODY_BYTES, MAX_JSON_NODES, MAX_JSON_DEPTH)
    {
        return json_ok_response(err.to_rpc_envelope(Value::Null));
    }

    let parsed = match parse_strict_json(&body) {
        Ok(Value::Object(obj)) => obj,
        Ok(_) => {
            return json_ok_response(
                RpcError::invalid_request("admin RPC expects a single JSON-RPC 2.0 object")
                    .to_rpc_envelope(Value::Null),
            );
        }
        Err(e) => return json_ok_response(e.to_rpc_envelope(Value::Null)),
    };

    let (id, method, params) = match parse_rpc_envelope(parsed) {
        Ok(t) => t,
        Err((id, err)) => return json_ok_response(err.to_rpc_envelope(id)),
    };

    let res = match method.as_str() {
        "admin_getNodeInfo" => admin_get_node_info(&state.node, &params).await,
        "admin_getPeers" => admin_get_peers(&state.node, &params).await,
        "admin_exportBundle" => admin_export_bundle(&state.node, &params),
        "admin_sealSectors" => admin_seal_sectors(&state.node, &params).await,
        "admin_signNodeRegister" => admin_sign_node_register(&state.node, &params),
        "admin_nodeLeave" => admin_node_leave(&state.node, &params).await,
        "admin_nodeHeartbeat" => admin_node_heartbeat(&state.node, &params).await,
        other => Err(RpcError::method_not_found(other)),
    };

    match res {
        Ok(result) => json_ok_response(json!({ "jsonrpc": "2.0", "id": id, "result": result })),
        Err(err) => json_ok_response(err.to_rpc_envelope(id)),
    }
}

async fn admin_get_node_info(
    node: &LiveNodeHandle,
    params: &Map<String, Value>,
) -> Result<Value, RpcError> {
    deny_unknown_keys(params, &[])?;
    let info = node.admin_node_info().await;
    let retained_json: Map<String, Value> = info
        .retained_bundles
        .into_iter()
        .map(|(k, hs)| {
            (
                k.to_string(),
                Value::Array(hs.into_iter().map(|h| Value::String(u64_str(h))).collect()),
            )
        })
        .collect();
    Ok(json!({
        "node_id": hex32(&info.node_id),
        "endpoint_id": info.endpoint_id.to_string(),
        "network": network_to_str(info.network),
        "latest_height": u64_str(info.latest_height),
        "is_archive": info.is_archive,
        "serve_snapshots": info.serve_snapshots,
        "serve_catalog": info.serve_catalog,
        "bundle_interval": u64_str(info.bundle_interval),
        "connected_peers": info.connected_peers,
        "archive": {
            "sealed_sectors": u64_str(info.sealed_sectors),
            "pack_files": info.pack_files,
            "tail_zst_bytes": u64_str(info.tail_zst_bytes),
            "hot_cache_bytes": u64_str(info.hot_cache_bytes as u64),
            "staging_bytes": u64_str(info.staging_bytes as u64),
        },
        "roster": {
            "in_roster": info.in_roster,
            "leave_deferred": info.leave_deferred,
            "lease_until_block": info.lease_until_block.map(u64_str),
            "earned_bond_lemma": u64_str(info.earned_bond_lemma),
            "unbond_unlock_block": info.unbond_unlock_block.map(u64_str),
            "unbond_amount_lemma": info.unbond_amount_lemma.map(u64_str),
        },
        "retained_bundles": Value::Object(retained_json),
    }))
}

async fn admin_get_peers(
    node: &LiveNodeHandle,
    params: &Map<String, Value>,
) -> Result<Value, RpcError> {
    deny_unknown_keys(params, &[])?;
    let peers = node.admin_peers_info().await;
    let roster_peer_versions = node.roster_peer_versions();
    Ok(json!({
        "peers": peers.iter().map(|p| json!({
            "node_id": hex32(&p.node_id),
            "endpoint_id_opt": p.endpoint_id_opt.map(|e| e.to_string()),
            "rtt_ms_rounded": u64_str(p.rtt_ms.max(0.0).round() as u64),
            "is_archive": p.is_archive,
            "software_version_opt": p.software_version_opt,
        })).collect::<Vec<_>>(),
        "roster_peer_versions": roster_peer_versions,
    }))
}

fn admin_export_bundle(
    node: &LiveNodeHandle,
    params: &Map<String, Value>,
) -> Result<Value, RpcError> {
    deny_unknown_keys(params, &["kind"])?;
    let kind_str = req_str(params, "kind")?;
    let kind = BundleKind::parse(kind_str).ok_or_else(|| {
        RpcError::invalid_params("field 'kind' must be one of: state | goals | stubs")
    })?;
    let manifest = node
        .export_bundle_now(kind)
        .map_err(RpcError::internal_error)?;
    Ok(bundle_manifest_to_json(&manifest))
}

async fn admin_seal_sectors(
    node: &LiveNodeHandle,
    params: &Map<String, Value>,
) -> Result<Value, RpcError> {
    deny_unknown_keys(params, &[])?;
    let (newly_sealed, comm_opt) = node
        .seal_pending_sectors_now()
        .await
        .map_err(RpcError::bad_tx_or_source)?;
    Ok(json!({
        "newly_sealed_sectors": u64_str(newly_sealed),
        "seal_commitment_opt": comm_opt.as_ref().map(seal_commitment_to_json),
    }))
}

fn admin_sign_node_register(
    node: &LiveNodeHandle,
    params: &Map<String, Value>,
) -> Result<Value, RpcError> {
    deny_unknown_keys(
        params,
        &[
            "funder_wallet",
            "reward_wallet",
            "is_archive",
            "kernel_stack",
            "supported_foundations",
            "supported_features",
        ],
    )?;
    let funder_wallet = parse_hash32_hex(req_field(params, "funder_wallet")?, "funder_wallet")?;
    let reward_wallet = parse_hash32_hex(req_field(params, "reward_wallet")?, "reward_wallet")?;
    let is_archive_opt = match params.get("is_archive") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => return Err(RpcError::invalid_params("'is_archive' must be bool|null")),
    };
    let kernel_stack_opt = match params.get("kernel_stack") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(RpcError::invalid_params("'kernel_stack' must be string|null")),
    };
    let foundations_opt = match params.get("supported_foundations") {
        None | Some(Value::Null) => None,
        Some(Value::Array(arr)) => {
            if arr.len() > 4 {
                return Err(RpcError::invalid_params(
                    "'supported_foundations' exceeds max 4 entries",
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                let s = v.as_str().ok_or_else(|| {
                    RpcError::invalid_params("'supported_foundations' entries must be strings")
                })?;
                out.push(s.to_string());
            }
            Some(out)
        }
        Some(_) => {
            return Err(RpcError::invalid_params(
                "'supported_foundations' must be array|null",
            ));
        }
    };
    let features_opt = match params.get("supported_features") {
        None | Some(Value::Null) => None,
        Some(Value::Array(arr)) => {
            if arr.len() > 32 {
                return Err(RpcError::invalid_params(
                    "'supported_features' exceeds max 32 entries",
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                out.push(parse_u32_int(v, "supported_features")?);
            }
            Some(out)
        }
        Some(_) => {
            return Err(RpcError::invalid_params(
                "'supported_features' must be array|null",
            ));
        }
    };
    let (node_id, spec, required_bond) = node
        .admin_sign_node_register(
            funder_wallet,
            reward_wallet,
            is_archive_opt,
            kernel_stack_opt,
            foundations_opt,
            features_opt,
        )
        .map_err(RpcError::bad_tx_or_source)?;
    Ok(json!({
        "node_id": hex32(&node_id),
        "funder_wallet": hex32(&funder_wallet),
        "required_bond_lemma": u64_str(required_bond),
        "register_spec": node_register_spec_to_json(&spec),
    }))
}

async fn admin_node_leave(
    node: &LiveNodeHandle,
    params: &Map<String, Value>,
) -> Result<Value, RpcError> {
    deny_unknown_keys(params, &[])?;
    let (node_id, block_ref) = node
        .admin_node_leave()
        .await
        .map_err(RpcError::bad_tx_or_source)?;
    Ok(json!({
        "node_id": hex32(&node_id),
        "status": "LEAVE_BROADCAST",
        "block_ref": u64_str(block_ref),
    }))
}

async fn admin_node_heartbeat(
    node: &LiveNodeHandle,
    params: &Map<String, Value>,
) -> Result<Value, RpcError> {
    deny_unknown_keys(params, &["is_archive"])?;
    let is_archive_opt = match params.get("is_archive") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => return Err(RpcError::invalid_params("'is_archive' must be bool|null")),
    };
    let (node_id, block_ref, is_archive) = node
        .admin_node_heartbeat(is_archive_opt)
        .await
        .map_err(RpcError::bad_tx_or_source)?;
    Ok(json!({
        "node_id": hex32(&node_id),
        "status": "HEARTBEAT_BROADCAST",
        "block_ref": u64_str(block_ref),
        "is_archive": is_archive,
    }))
}
