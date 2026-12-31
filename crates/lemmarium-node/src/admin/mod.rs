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
//! - `admin_sealSectors({})` (`1.0.0-rc.17` DRG+Sloth-256 Pack Sector sealing)
//! - `admin_signNodeRegister({ funder_wallet, reward_wallet, ... })` (hot-cold `0x11 NODE_BOND` registration proof)
//! - `admin_nodeLeave({})` (broadcast local node-signed `0x31 NODE_LEAVE` graceful exit)
//! - `admin_nodeHeartbeat({ is_archive? })` (broadcast local node-signed `0x32 NODE_HEARTBEAT`)

mod auth;
mod handlers;
#[cfg(test)]
mod tests;

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::post;
use lemmarium_crypto::sha256;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::p2p::rpc_bridge::LiveNodeHandle;

use auth::{MAX_ADMIN_BODY_BYTES, generate_256bit_token_hex_bytes};
use handlers::handle_admin_rpc;

pub use lemmarium_common::fs_utils::{
    verify_restricted_file_permissions, write_restricted_file, zeroize_bytes,
};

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
