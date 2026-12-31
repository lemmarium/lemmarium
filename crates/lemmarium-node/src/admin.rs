//! `SPEC-05 §6`: Physically Isolated Local Admin JSON-RPC 2.0 Server (`--admin-listen`).
//!
//! Security triple-defense enforced on EVERY request:
//! 1. **Loopback-only bind**: Refuses non-loopback addresses (`!ip.is_loopback()`).
//! 2. **Strict `Host` whitelist**: Exact `127.0.0.1:<port>`, `localhost:<port>`, or `[::1]:<port>`
//!    (anti-DNS-rebinding, rejects duplicates & non-ASCII).
//! 3. **Strict cross-site protection**: Fails CLOSED on non-ASCII/duplicate `Origin` & `Sec-Fetch-Site`,
//!    binds `Origin` to `http://` + loopback + exact bound port (`P3C-04`).
//! 4. **Per-startup 256-bit CSPRNG `Bearer` token**: Written atomically ONLY to restricted `<token_path>`
//!    (`webui.token`), hashed in RAM with fixed-32-byte constant-time `sha256` comparison, zeroized after
//!    write, unlinked on clean shutdown / drop, and NEVER printed to stdout/stderr/logs (`P3C-03`)!
//!
//! Exposes 7 local admin JSON-RPC 2.0 methods:
//! - `admin_getNodeInfo`
//! - `admin_getPeers`
//! - `admin_exportBundle({ kind: "state" | "goals" | "stubs" })`
//! - `admin_sealSectors({})` (`rc17` DRG+Sloth-256 Pack Sector sealing; `admin_compactArchive` accepted as alias)
//! - `admin_signNodeRegister({ funder_wallet, reward_wallet, ... })` (hot-cold `0x11 NODE_BOND` registration proof)
//! - `admin_nodeLeave({})` (broadcast local node-signed `0x31 NODE_LEAVE` graceful exit)
//! - `admin_nodeHeartbeat({ is_archive? })` (broadcast local node-signed `0x32 NODE_HEARTBEAT`)

use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderName, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use lemmarium_crypto::sha256;
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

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

const MAX_ADMIN_BODY_BYTES: usize = 64 * 1024;

#[derive(Clone)]
struct AdminAppState {
    node: LiveNodeHandle,
    bearer_token_hash: [u8; 32],
    local_port: u16,
}

/// Handle to a running physically isolated local Admin RPC server.
/// Automatically unlinks `webui.token` on shutdown or drop (`P3C-03`).
pub struct AdminServerHandle {
    pub local_addr: SocketAddr,
    pub token_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl AdminServerHandle {
    pub fn base_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        let _ = fs::remove_file(&self.token_path);
    }
}

impl Drop for AdminServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = fs::remove_file(&self.token_path);
    }
}

/// Start the isolated local Admin RPC server (`SPEC-05 §6`).
///
/// Refuses non-loopback `bind_addr`, generates a fresh 256-bit CSPRNG token on startup,
/// writes it atomically ONLY to `token_path` with owner-only permissions, retains only its
/// SHA-256 digest in RAM, and never logs the token.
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

    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("failed to bind admin RPC on {bind_addr}: {e}"))?;
    let local_addr = listener.local_addr().map_err(|e| e.to_string())?;

    let mut token_bytes = generate_256bit_token_hex_bytes()?;
    let bearer_token_hash = sha256(&token_bytes);
    let write_res = write_restricted_file(&token_path, &token_bytes);
    zeroize_bytes(&mut token_bytes);
    write_res?;

    let state = AdminAppState {
        node,
        bearer_token_hash,
        local_port: local_addr.port(),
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
        task: Some(task),
    })
}

/// Safe in-place zeroization of sensitive secret byte buffers (zero `unsafe` code, `P3C-03`).
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = core::hint::black_box(0u8);
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

fn generate_256bit_token_hex_bytes() -> Result<Vec<u8>, String> {
    let mut raw = [0u8; 32];
    if let Err(e) = getrandom::fill(&mut raw) {
        zeroize_bytes(&mut raw);
        return Err(format!("OS CSPRNG failed: {e}"));
    }
    let hex_bytes = hex::encode(raw).into_bytes();
    zeroize_bytes(&mut raw);
    Ok(hex_bytes)
}

/// Verify an existing secret file is NOT a symlink and (on Unix) has no group/world access bits
/// (`mode & 0o077 == 0`) before loading sensitive keys from disk (`P3C-03`).
pub fn verify_restricted_file_permissions(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to inspect secret file {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "SECURITY VIOLATION: refusing to load secret file through symlink {}",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "SECURITY VIOLATION: secret path {} is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "SECURITY VIOLATION: secret file {} has overly permissive mode {mode:04o} (expected 0600)",
                path.display()
            ));
        }
    }
    Ok(())
}

#[cfg(any(unix, windows))]
fn should_restrict_parent_dir(parent: &Path) -> bool {
    if parent.as_os_str().is_empty() || parent == Path::new(".") || parent.parent().is_none() {
        return false;
    }
    let tmp = std::env::temp_dir();
    if parent == tmp {
        return false;
    }
    if let (Ok(cp), Ok(ct)) = (fs::canonicalize(parent), fs::canonicalize(&tmp))
        && cp == ct
    {
        return false;
    }
    true
}

#[cfg(windows)]
fn windows_system32_exe(exe_name: &str) -> Result<PathBuf, String> {
    let sys_root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "SystemRoot environment variable is not set".to_string())?;
    let exe = PathBuf::from(sys_root).join("System32").join(exe_name);
    if !exe.is_file() {
        return Err(format!(
            "required Windows system binary missing: {}",
            exe.display()
        ));
    }
    Ok(exe)
}

#[cfg(windows)]
fn resolve_windows_current_user_sid() -> Result<String, String> {
    let whoami = windows_system32_exe("whoami.exe")?;
    let out = std::process::Command::new(&whoami)
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .map_err(|e| format!("failed to execute {}: {e}", whoami.display()))?;
    if !out.status.success() {
        return Err(format!(
            "whoami.exe exited with status {} while resolving current user SID",
            out.status
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| "whoami.exe returned empty output".to_string())?
        .trim();
    let (_, raw_sid) = line
        .rsplit_once(',')
        .ok_or_else(|| "unexpected whoami.exe CSV format".to_string())?;
    let sid = raw_sid.trim().trim_matches('"');
    if !sid.starts_with("S-1-")
        || sid.len() > 128
        || !sid[2..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
    {
        return Err("whoami.exe returned invalid Windows SID format".to_string());
    }
    Ok(sid.to_string())
}

#[cfg(windows)]
fn apply_windows_owner_only_acl(target: &Path, sid: &str, is_dir: bool) -> Result<(), String> {
    let icacls = windows_system32_exe("icacls.exe")?;
    let grant = if is_dir {
        format!("*{sid}:(OI)(CI)(F)")
    } else {
        format!("*{sid}:(F)")
    };
    let out = std::process::Command::new(&icacls)
        .arg(target)
        .args(["/inheritance:r", "/grant:r", &grant])
        .output()
        .map_err(|e| format!("failed to execute {}: {e}", icacls.display()))?;
    if !out.status.success() {
        return Err(format!(
            "icacls.exe ACL hardening failed for {} (status {})",
            target.display(),
            out.status
        ));
    }
    Ok(())
}

/// Atomically write sensitive material (bearer token, node/wallet key file) with owner-only
/// permissions and ZERO TOCTOU exposure (`P3C-03`, zero `unsafe` code):
/// - Rejects symlinks at target path.
/// - Hardens dedicated parent directory (`0o700` on Unix; owner-SID-only ACL via full-path
///   `%SystemRoot%\System32\icacls.exe` on Windows).
/// - Unix: creates sibling temp file with `create_new(true).mode(0o600)`, writes + `sync_all`,
///   then atomically renames into `path`.
/// - Windows: creates empty sibling temp file with `create_new(true)`, applies fail-closed
///   owner-SID-only ACL (`whoami.exe` SID + `icacls.exe`) BEFORE writing secrets, then atomically
///   renames into `path`.
pub fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "SECURITY VIOLATION: refusing to write secret file through symlink {}",
                path.display()
            ));
        }
        if meta.is_dir() {
            return Err(format!(
                "refusing to overwrite directory {} with secret file",
                path.display()
            ));
        }
    }

    #[cfg(windows)]
    let win_sid = resolve_windows_current_user_sid()?;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            if !parent.exists() {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)
                    .map_err(|e| {
                        format!("failed to create restricted dir {}: {e}", parent.display())
                    })?;
            }
            if should_restrict_parent_dir(parent) {
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|e| {
                    format!("failed to restrict dir {}: {e}", parent.display())
                })?;
            }
        }
        #[cfg(windows)]
        {
            if !parent.exists() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!("failed to create restricted dir {}: {e}", parent.display())
                })?;
            }
            if should_restrict_parent_dir(parent) {
                apply_windows_owner_only_acl(parent, &win_sid, true)?;
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }

    let mut rand_suffix = [0u8; 16];
    getrandom::fill(&mut rand_suffix).map_err(|e| format!("OS CSPRNG failed: {e}"))?;
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let tmp_name = format!(".{base_name}.{}.tmp", hex::encode(rand_suffix));
    let tmp_path = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| {
                format!(
                    "failed to create restricted temp file {}: {e}",
                    tmp_path.display()
                )
            })?;
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to write secret file {}: {e}", path.display()));
        }
        drop(file);
    }

    #[cfg(windows)]
    {
        // Create 0-byte temp file, harden ACL while empty (zero TOCTOU!), then write secret bytes
        let empty_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| {
                format!(
                    "failed to create restricted temp file {}: {e}",
                    tmp_path.display()
                )
            })?;
        drop(empty_file);

        if let Err(e) = apply_windows_owner_only_acl(&tmp_path, &win_sid, false) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        if let Ok(meta) = fs::symlink_metadata(&tmp_path)
            && meta.file_type().is_symlink()
        {
            let _ = fs::remove_file(&tmp_path);
            return Err("SECURITY VIOLATION: temp secret file became a symlink".into());
        }

        let mut file = match fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&tmp_path)
        {
            Ok(f) => f,
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "failed to reopen restricted temp file {}: {e}",
                    tmp_path.display()
                ));
            }
        };
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to write secret file {}: {e}", path.display()));
        }
        drop(file);
    }

    #[cfg(not(any(unix, windows)))]
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| e.to_string())?;
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(e.to_string());
        }
        drop(file);
    }

    // Re-check target is not a symlink immediately prior to atomic rename
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "SECURITY VIOLATION: refusing to overwrite symlink {}",
            path.display()
        ));
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to install restricted secret file {}: {e}",
            path.display()
        ));
    }

    Ok(())
}

/// Fixed-32-byte constant-time digest equality using `black_box` XOR accumulation (`P3C-04`).
fn constant_time_hash_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= core::hint::black_box(x ^ y);
    }
    core::hint::black_box(diff) == 0
}

fn constant_time_token_matches(provided: &[u8], expected_token_sha256: &[u8; 32]) -> bool {
    let provided_hash = sha256(provided);
    constant_time_hash_eq(&provided_hash, expected_token_sha256)
}

fn parse_strict_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    port_str.parse::<u16>().ok()
}

/// Strictly validate `Host` against loopback (`127.0.0.1` | `localhost` | `[::1]`) AND exact `expected_port` (`P3C-04`).
fn is_exact_loopback_host(host_header: &str, expected_port: u16) -> bool {
    if host_header.is_empty()
        || host_header != host_header.trim()
        || host_header
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b'@' | b'/' | b'?' | b'#'))
    {
        return false;
    }
    if let Some(rest) = host_header.strip_prefix("[::1]") {
        if rest.is_empty() {
            return expected_port == 80;
        }
        return rest
            .strip_prefix(':')
            .and_then(parse_strict_port)
            .is_some_and(|p| p == expected_port);
    }
    if let Some((host, port_str)) = host_header.split_once(':') {
        let host_ok = host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost");
        host_ok && parse_strict_port(port_str).is_some_and(|p| p == expected_port)
    } else {
        let host_ok = host_header == "127.0.0.1" || host_header.eq_ignore_ascii_case("localhost");
        host_ok && expected_port == 80
    }
}

/// Strictly bind `Origin` to `http://` scheme + loopback host + exact `expected_port` (`P3C-04`).
fn is_exact_loopback_origin(origin: &str, expected_port: u16) -> bool {
    let Some(rest) = origin.strip_prefix("http://") else {
        return false;
    };
    is_exact_loopback_host(rest, expected_port)
}

fn validate_admin_request_headers(
    headers: &HeaderMap,
    local_port: u16,
    expected_token_hash: &[u8; 32],
) -> Result<(), (StatusCode, &'static str)> {
    // Reject duplicate security-sensitive headers (`P3C-04`)
    for name in [
        header::HOST,
        header::ORIGIN,
        HeaderName::from_static("sec-fetch-site"),
        header::AUTHORIZATION,
    ] {
        if headers.get_all(&name).iter().count() > 1 {
            return Err((StatusCode::FORBIDDEN, "duplicate security header forbidden"));
        }
    }

    // Defense 1: Strict `Host` whitelist bound to loopback + exact local port (anti-DNS-Rebinding)
    let Some(raw_host) = headers.get(header::HOST) else {
        return Err((StatusCode::FORBIDDEN, "missing Host header"));
    };
    let Ok(host_val) = raw_host.to_str() else {
        return Err((StatusCode::FORBIDDEN, "non-ASCII Host header forbidden"));
    };
    if !is_exact_loopback_host(host_val, local_port) {
        return Err((
            StatusCode::FORBIDDEN,
            "Host header rejected (must match loopback and bound port)",
        ));
    }

    // Defense 2: Fail-closed `Origin` / `Sec-Fetch-Site` anti-CSRF checks
    if let Some(raw_origin) = headers.get(header::ORIGIN) {
        let Ok(origin) = raw_origin.to_str() else {
            return Err((StatusCode::FORBIDDEN, "non-ASCII Origin header forbidden"));
        };
        if !is_exact_loopback_origin(origin, local_port) {
            return Err((StatusCode::FORBIDDEN, "cross-origin request forbidden"));
        }
    }
    if let Some(raw_sfs) = headers.get("sec-fetch-site") {
        let Ok(sfs) = raw_sfs.to_str() else {
            return Err((
                StatusCode::FORBIDDEN,
                "non-ASCII Sec-Fetch-Site header forbidden",
            ));
        };
        if !matches!(sfs, "same-origin" | "none") {
            return Err((StatusCode::FORBIDDEN, "cross-site fetch forbidden"));
        }
    }

    // Defense 3: Constant-time fixed-32-byte `sha256` `Authorization: Bearer <token>` check
    let Some(raw_auth) = headers.get(header::AUTHORIZATION) else {
        return Err((StatusCode::UNAUTHORIZED, "missing Authorization Bearer token"));
    };
    let Ok(auth) = raw_auth.to_str() else {
        return Err((StatusCode::UNAUTHORIZED, "invalid Authorization header"));
    };
    let Some(provided) = auth.strip_prefix("Bearer ") else {
        return Err((StatusCode::UNAUTHORIZED, "invalid Authorization scheme"));
    };
    if !constant_time_token_matches(provided.as_bytes(), expected_token_hash) {
        return Err((StatusCode::UNAUTHORIZED, "invalid Bearer token"));
    }

    Ok(())
}

async fn handle_admin_rpc(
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
        "admin_sealSectors" | "admin_compactArchive" => {
            admin_seal_sectors(&state.node, &params).await
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    const TEST_PORT: u16 = 8546;

    fn valid_headers(token: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            header::HOST,
            HeaderValue::from_str(&format!("127.0.0.1:{TEST_PORT}")).unwrap(),
        );
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        h
    }

    #[test]
    fn csrf_rejects_non_ascii_origin_and_sec_fetch_site_fail_closed() {
        let tok = "a".repeat(64);
        let tok_hash = sha256(tok.as_bytes());

        // Non-ASCII Origin MUST fail closed with 403 Forbidden (never skipped!)
        let mut h = valid_headers(&tok);
        h.insert(
            header::ORIGIN,
            HeaderValue::from_bytes(b"http://127.0.0.1:8546\xff").unwrap(),
        );
        let err = validate_admin_request_headers(&h, TEST_PORT, &tok_hash).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);

        // Non-ASCII Sec-Fetch-Site MUST fail closed with 403 Forbidden!
        let mut h2 = valid_headers(&tok);
        h2.insert(
            HeaderName::from_static("sec-fetch-site"),
            HeaderValue::from_bytes(b"same-origin\x80").unwrap(),
        );
        let err2 = validate_admin_request_headers(&h2, TEST_PORT, &tok_hash).unwrap_err();
        assert_eq!(err2.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn csrf_rejects_duplicate_security_headers() {
        let tok = "b".repeat(64);
        let tok_hash = sha256(tok.as_bytes());

        for name in [
            header::HOST,
            header::ORIGIN,
            HeaderName::from_static("sec-fetch-site"),
            header::AUTHORIZATION,
        ] {
            let mut h = valid_headers(&tok);
            h.append(
                name.clone(),
                HeaderValue::from_static("same-origin"),
            );
            h.append(name, HeaderValue::from_static("same-origin"));
            let err = validate_admin_request_headers(&h, TEST_PORT, &tok_hash).unwrap_err();
            assert_eq!(err.0, StatusCode::FORBIDDEN);
        }
    }

    #[test]
    fn host_and_origin_enforce_exact_loopback_scheme_and_bound_port() {
        let tok = "c".repeat(64);
        let tok_hash = sha256(tok.as_bytes());

        // Valid Host & Origin forms
        for host in [
            format!("127.0.0.1:{TEST_PORT}"),
            format!("localhost:{TEST_PORT}"),
            format!("[::1]:{TEST_PORT}"),
        ] {
            let mut h = valid_headers(&tok);
            h.insert(header::HOST, HeaderValue::from_str(&host).unwrap());
            h.insert(
                header::ORIGIN,
                HeaderValue::from_str(&format!("http://{host}")).unwrap(),
            );
            h.insert(
                HeaderName::from_static("sec-fetch-site"),
                HeaderValue::from_static("same-origin"),
            );
            assert!(validate_admin_request_headers(&h, TEST_PORT, &tok_hash).is_ok());
        }

        // Malformed / wrong-port Host values MUST fail with 403
        for bad_host in [
            "localhost:evil",
            "127.0.0.1:80@evil.com",
            "[::1]:",
            "127.0.0.1",
            "127.0.0.1:8547",
            "localhost:08546",
            "127.0.0.1:8546/path",
            "evil.com:8546",
        ] {
            let mut h = valid_headers(&tok);
            h.insert(header::HOST, HeaderValue::from_str(bad_host).unwrap());
            let err = validate_admin_request_headers(&h, TEST_PORT, &tok_hash).unwrap_err();
            assert_eq!(err.0, StatusCode::FORBIDDEN, "host '{bad_host}' must be rejected");
        }

        // Wrong-scheme / wrong-port / trailing-path Origin values MUST fail with 403
        for bad_origin in [
            "https://127.0.0.1:8546",
            "http://127.0.0.1:9999",
            "http://localhost:evil",
            "http://127.0.0.1:8546/",
            "http://[::1]:",
            "null",
        ] {
            let mut h = valid_headers(&tok);
            h.insert(header::ORIGIN, HeaderValue::from_str(bad_origin).unwrap());
            let err = validate_admin_request_headers(&h, TEST_PORT, &tok_hash).unwrap_err();
            assert_eq!(
                err.0,
                StatusCode::FORBIDDEN,
                "origin '{bad_origin}' must be rejected"
            );
        }
    }

    #[test]
    fn constant_time_sha256_token_check_handles_arbitrary_lengths() {
        let tok = "d".repeat(64);
        let tok_hash = sha256(tok.as_bytes());
        assert!(constant_time_token_matches(tok.as_bytes(), &tok_hash));
        assert!(!constant_time_token_matches(b"", &tok_hash));
        assert!(!constant_time_token_matches(b"short", &tok_hash));
        assert!(!constant_time_token_matches(&"d".repeat(63).into_bytes(), &tok_hash));
        assert!(!constant_time_token_matches(&"e".repeat(64).into_bytes(), &tok_hash));
    }
}
