//! `SPEC-05 §6`: Physically Isolated Local Admin JSON-RPC 2.0 Server (`--admin-listen`).
//!
//! Security triple-defense enforced on EVERY request:
//! 1. **Loopback-only bind**: Refuses non-loopback addresses (`!ip.is_loopback()`).
//! 2. **`Host` whitelist**: Only `127.0.0.1`, `localhost`, or `[::1]` (anti-DNS-rebinding).
//! 3. **Cross-site protection**: Validates `Origin` & `Sec-Fetch-Site` (`same-origin | none`, anti-CSRF).
//! 4. **Per-startup 256-bit CSPRNG `Bearer` token**: Written ONLY to restricted `<token_path>`
//!    (`webui.token`), NEVER printed to stdout/stderr/logs!
//!
//! Exposes 4 local admin JSON-RPC 2.0 methods:
//! - `admin_getNodeInfo`
//! - `admin_getPeers`
//! - `admin_exportBundle({ kind: "state" | "goals" | "stubs" })`
//! - `admin_sealSectors({})` (`rc17` DRG+Sloth-256 Pack Sector sealing; `admin_compactArchive` accepted as alias)

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::bundles::BundleKind;
use crate::p2p::rpc_bridge::LiveNodeHandle;
use crate::rpc::codec::{bundle_manifest_to_json, hex32, network_to_str, seal_commitment_to_json, u64_str};
use crate::rpc::error::RpcError;
use crate::rpc::{json_ok_response, parse_rpc_envelope};
use crate::rpc::strict_json::{deny_unknown_keys, parse_strict_json, req_str};

const MAX_ADMIN_BODY_BYTES: usize = 64 * 1024;

#[derive(Clone)]
struct AdminAppState {
    node: LiveNodeHandle,
    bearer_token: Arc<String>,
}

/// Handle to a running physically isolated local Admin RPC server.
pub struct AdminServerHandle {
    pub local_addr: SocketAddr,
    pub token_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl AdminServerHandle {
    pub fn base_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.task.await;
    }
}

/// Start the isolated local Admin RPC server (`SPEC-05 §6`).
///
/// Refuses non-loopback `bind_addr`, generates a fresh 256-bit CSPRNG token on startup,
/// writes it ONLY to `token_path` with owner-only permissions, and never logs the token.
pub async fn start_admin_rpc_server(
    bind_addr: SocketAddr,
    token_path: PathBuf,
    node: LiveNodeHandle,
) -> Result<AdminServerHandle, String> {
    if !bind_addr.ip().is_loopback() {
        return Err(format!(
            "SECURITY VIOLATION: admin-listen MUST bind a loopback address (127.0.0.1 / ::1), got {bind_addr}"
        ));
    }

    let token = generate_256bit_token_hex()?;
    write_restricted_file(&token_path, token.as_bytes())?;

    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("failed to bind admin RPC on {bind_addr}: {e}"))?;
    let local_addr = listener.local_addr().map_err(|e| e.to_string())?;

    let state = AdminAppState {
        node,
        bearer_token: Arc::new(token),
    };

    let app = Router::new()
        .route(
            "/",
            post(handle_admin_rpc).layer(DefaultBodyLimit::max(MAX_ADMIN_BODY_BYTES)),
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

    Ok(AdminServerHandle {
        local_addr,
        token_path,
        shutdown_tx: Some(shutdown_tx),
        task,
    })
}

fn generate_256bit_token_hex() -> Result<String, String> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| format!("OS CSPRNG failed: {e}"))?;
    Ok(hex::encode(raw))
}

/// Write sensitive material (bearer token, node/wallet key file) with owner-only permissions:
/// creates any non-empty parent directory (`0o700` on Unix), writes `bytes`, applies `0o600` on
/// Unix, and applies an owner-only DACL via `icacls` on Windows (zero `unsafe` code).
pub fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    fs::write(path, bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    #[cfg(windows)]
    {
        // Best-effort owner-only DACL via built-in icacls (zero unsafe code)
        if let Ok(user) = std::env::var("USERNAME") {
            let grant = format!("{user}:(R,W)");
            let _ = std::process::Command::new("icacls")
                .arg(path)
                .args(["/inheritance:r", "/grant:r", &grant])
                .output();
        }
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_loopback_host(host_header: &str) -> bool {
    let trimmed = host_header.trim();
    if let Some(rest) = trimmed.strip_prefix("[::1]") {
        return rest.is_empty()
            || (rest.starts_with(':') && rest[1..].bytes().all(|b| b.is_ascii_digit()));
    }
    let host_only = trimmed.split(':').next().unwrap_or("");
    matches!(host_only, "127.0.0.1" | "localhost")
}

fn is_loopback_origin(origin: &str) -> bool {
    let rest = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
        .unwrap_or("");
    if rest.is_empty() || rest.contains('/') {
        return false;
    }
    is_loopback_host(rest)
}

async fn handle_admin_rpc(
    State(state): State<AdminAppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // Defense 1: `Host` header whitelist (anti-DNS-Rebinding)
    let Some(host_val) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return (StatusCode::FORBIDDEN, "missing Host header").into_response();
    };
    if !is_loopback_host(host_val) {
        return (StatusCode::FORBIDDEN, "Host header rejected (non-loopback)").into_response();
    }

    // Defense 2: `Origin` / `Sec-Fetch-Site` anti-CSRF checks
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok())
        && !is_loopback_origin(origin)
    {
        return (StatusCode::FORBIDDEN, "cross-origin request forbidden").into_response();
    }
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && !matches!(sfs, "same-origin" | "none")
    {
        return (StatusCode::FORBIDDEN, "cross-site fetch forbidden").into_response();
    }

    // Defense 3: Constant-time 256-bit `Authorization: Bearer <token>` check
    let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return (StatusCode::UNAUTHORIZED, "missing Authorization Bearer token").into_response();
    };
    let Some(provided) = auth.strip_prefix("Bearer ") else {
        return (StatusCode::UNAUTHORIZED, "invalid Authorization scheme").into_response();
    };
    if !constant_time_eq(provided.as_bytes(), state.bearer_token.as_bytes()) {
        return (StatusCode::UNAUTHORIZED, "invalid Bearer token").into_response();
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
        "admin_sealSectors" | "admin_compactArchive" => {
            admin_seal_sectors(&state.node, &params).await
        }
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
            "hot_cache_bytes": info.hot_cache_bytes,
            "staging_bytes": info.staging_bytes,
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
    Ok(json!({
        "peers": peers.iter().map(|p| json!({
            "node_id": hex32(&p.node_id),
            "endpoint_id_opt": p.endpoint_id_opt.map(|e| e.to_string()),
            "rtt_ms_rounded": p.rtt_ms.round() as u64,
            "is_archive": p.is_archive,
        })).collect::<Vec<_>>(),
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
