//! `SPEC-05` Public HTTP & WebSocket JSON-RPC 2.0 Server (`--rpc-listen`).
//!
//! Exposes EXACTLY 4 public routes (`SPEC-05 §2.1`):
//! 1. `POST /` — JSON-RPC 2.0 (single `<= 256 KiB` or batch `1..=20` `<= 1 MiB`), 10 `lmr_*` methods
//! 2. `GET /ws` — WebSocket JSON-RPC 2.0 (`<= 16 KiB` text frames), 3 subscription methods + push notifications
//! 3. `GET /health` — `{ ok, chain_halted, latest_height }` (`200 OK` / `503 Service Unavailable`)
//! 4. `GET /bundles/{kind}/{height}/chunk/{index}` — `application/octet-stream` static rolling checkpoint chunks
//!
//! **Security Invariant (`SPEC-05 §6`)**: Zero `admin_*` methods are EVER mounted on this listener!

pub use lemmarium_common::is_terminal_tx_status;
pub use lemmarium_common::rpc_codec as codec;
pub use lemmarium_common::strict_json;
pub mod error;
mod ws;
pub mod metrics;
mod methods;
mod rate_limit;
#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tower::ServiceExt;

use crate::bundles::{BundleKind, BundleLookupError};
use crate::p2p::rpc_bridge::LiveNodeHandle;
use crate::rpc::codec::u64_str;
use crate::rpc::error::RpcError;
use crate::rpc::strict_json::{deny_unknown_keys, parse_strict_json, parse_strict_u64_str};

pub use self::metrics::{MetricsServerHandle, start_metrics_server};
use self::methods::dispatch_single_http_rpc;
pub(crate) use self::rate_limit::{
    IpRateLimiter, PeerConnInfo, prescreen_json_limits, resolve_client_ip,
};
use self::rate_limit::{
    BoundedTcpListener, ConnGuard, ConnTracker, MAX_HTTP_HEADER_BYTES, RATE_LIMIT_BURST,
    RATE_LIMIT_REFILL_PER_SEC, TCP_HEADER_DEADLINE,
};
use self::ws::handle_ws_upgrade;

pub const MAX_SINGLE_RPC_BODY_BYTES: usize = 256 * 1024;
pub const MAX_BATCH_RPC_BODY_BYTES: usize = 1024 * 1024;
pub const MAX_BATCH_ITEMS: usize = 20;
pub const MAX_SINGLE_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_BATCH_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
pub const BLOCKS_SOFT_JSON_CAP_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_WS_TEXT_FRAME_BYTES: usize = 16 * 1024;
pub const MAX_WS_SUBS_PER_CONN: usize = 32;
pub const MAX_WS_HEADER_BACKFILL: u64 = 64;
pub const MAX_JSON_NODES: usize = 8192;
pub const MAX_JSON_DEPTH: usize = 32;
pub const MAX_GLOBAL_RPC_CONNS: usize = 256;
pub const MAX_PER_IP_RPC_CONNS: usize = 16;
pub const RPC_HTTP_TIMEOUT: Duration = Duration::from_secs(15);


#[derive(Clone)]
struct RpcAppState {
    node: LiveNodeHandle,
    next_sub_id: Arc<AtomicU64>,
    rate_limiter: IpRateLimiter,
    client_conns: ConnTracker,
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

/// Drive accepted `(GuardedTcpStream, SocketAddr)` connections through Hyper HTTP/1.1 with an
/// explicit per-request `header_read_timeout` and `max_buf_size` (`R3C-04`, closing the keep-alive
/// Request #2 Slowloris bypass), while preserving `ConnectInfo<PeerConnInfo>` injection,
/// WebSocket upgrades (`.with_upgrades()`), `ConnGuard` RAII tracking, and graceful shutdown.
async fn serve_bounded_http1(
    mut bounded_listener: BoundedTcpListener,
    app: Router,
    header_read_timeout: Duration,
    max_buf_size: usize,
    shutdown_rx: oneshot::Receiver<()>,
) {
    let (signal_tx, signal_rx) = watch::channel(());
    tokio::spawn(async move {
        let _ = shutdown_rx.await;
        drop(signal_rx);
    });

    let (close_tx, close_rx) = watch::channel(());

    loop {
        let (stream, remote_addr) = tokio::select! {
            conn = bounded_listener.accept() => conn,
            _ = signal_tx.closed() => break,
        };

        let conn_app = app.clone();
        let conn_signal_tx = signal_tx.clone();
        let conn_close_rx = close_rx.clone();

        tokio::spawn(async move {
            let hyper_service = service_fn(move |mut req: hyper::Request<Incoming>| {
                let svc = conn_app.clone();
                async move {
                    req.extensions_mut()
                        .insert(ConnectInfo(PeerConnInfo(remote_addr)));
                    svc.oneshot(req.map(Body::new)).await
                }
            });

            let mut http1 = http1::Builder::new();
            http1
                .timer(TokioTimer::new())
                .header_read_timeout(header_read_timeout)
                .max_buf_size(max_buf_size)
                .max_header_size(max_buf_size);

            let mut conn = std::pin::pin!(
                http1
                    .serve_connection(TokioIo::new(stream), hyper_service)
                    .with_upgrades()
            );
            let mut shutting_down = false;

            loop {
                tokio::select! {
                    _ = conn.as_mut() => {
                        break;
                    }
                    _ = conn_signal_tx.closed(), if !shutting_down => {
                        shutting_down = true;
                        conn.as_mut().graceful_shutdown();
                    }
                }
            }

            drop(conn_close_rx);
        });
    }

    drop(close_rx);
    drop(bounded_listener);
    let _ = tokio::time::timeout(Duration::from_secs(5), close_tx.closed()).await;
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
        rate_limiter: IpRateLimiter::new(RATE_LIMIT_BURST, RATE_LIMIT_REFILL_PER_SEC),
        client_conns: ConnTracker::new(MAX_GLOBAL_RPC_CONNS, MAX_PER_IP_RPC_CONNS),
    };

    // EXACTLY 4 public routes (`SPEC-05 §2.1`), ZERO admin routes!
    let app = Router::new()
        .route("/", post(handle_json_rpc_post))
        .route("/ws", get(handle_ws_upgrade))
        .route("/health", get(handle_health))
        .route(
            "/bundles/{kind}/{height}/chunk/{index}",
            get(handle_bundle_chunk),
        )
        .with_state(state);

    let bounded_listener =
        BoundedTcpListener::new(listener, MAX_GLOBAL_RPC_CONNS, MAX_PER_IP_RPC_CONNS);

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(serve_bounded_http1(
        bounded_listener,
        app,
        TCP_HEADER_DEADLINE,
        MAX_HTTP_HEADER_BYTES,
        shutdown_rx,
    ));

    Ok(RpcServerHandle {
        local_addr,
        shutdown_tx: Some(shutdown_tx),
        task,
    })
}

// ---------------------------------------------------------------------------
// Route 1: `GET /health`
// ---------------------------------------------------------------------------

async fn handle_health(
    State(state): State<RpcAppState>,
    ConnectInfo(peer): ConnectInfo<PeerConnInfo>,
    headers: HeaderMap,
) -> Response {
    let client_ip = resolve_client_ip(peer.0.ip(), &headers);
    let Some(_conn_guard) = state.client_conns.try_acquire_per_client(client_ip) else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    if !state.rate_limiter.allow(client_ip, 1) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Ok(st) = tokio::time::timeout(RPC_HTTP_TIMEOUT, state.node.status_snapshot()).await else {
        return StatusCode::GATEWAY_TIMEOUT.into_response();
    };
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
    ConnectInfo(peer): ConnectInfo<PeerConnInfo>,
    headers: HeaderMap,
    Path((kind_str, height_str, index_str)): Path<(String, String, String)>,
) -> Response {
    let client_ip = resolve_client_ip(peer.0.ip(), &headers);
    let Some(_conn_guard) = state.client_conns.try_acquire_per_client(client_ip) else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    if !state.rate_limiter.allow(client_ip, 1) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Some(kind) = BundleKind::parse(&kind_str) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(height) = parse_strict_u64_str(&height_str, "height") else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(index) = index_str.parse::<usize>() else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    let Ok(chunk_res) = tokio::time::timeout(
        RPC_HTTP_TIMEOUT,
        state.node.get_bundle_chunk_async(kind, height, index),
    )
    .await
    else {
        return StatusCode::GATEWAY_TIMEOUT.into_response();
    };
    match chunk_res {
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

async fn handle_json_rpc_post(
    State(state): State<RpcAppState>,
    ConnectInfo(peer): ConnectInfo<PeerConnInfo>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let client_ip = resolve_client_ip(peer.0.ip(), &headers);
    let Some(_conn_guard) = state.client_conns.try_acquire_per_client(client_ip) else {
        return json_ok_response(
            RpcError::rate_limited("per-IP concurrent RPC limit exceeded")
                .to_rpc_envelope(Value::Null),
        );
    };
    if !state.rate_limiter.allow(client_ip, 1) {
        return json_ok_response(
            RpcError::rate_limited("RPC rate limit exceeded").to_rpc_envelope(Value::Null),
        );
    }

    let body = match tokio::time::timeout(
        RPC_HTTP_TIMEOUT,
        axum::body::to_bytes(body, MAX_BATCH_RPC_BODY_BYTES),
    )
    .await
    {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
                RpcError::payload_too_large("HTTP body exceeds 1 MiB hard cap")
                    .to_rpc_envelope(Value::Null)
                    .to_string(),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::REQUEST_TIMEOUT,
                [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
                RpcError::invalid_request("HTTP request body read timed out")
                    .to_rpc_envelope(Value::Null)
                    .to_string(),
            )
                .into_response();
        }
    };

    // Enforce single (256 KiB) vs batch (1 MiB) byte cap + node/depth caps BEFORE JSON parsing (`P3C-05`)!
    let first_non_ws = body.iter().copied().find(|b| !b.is_ascii_whitespace());
    let pre_parse_cap = match first_non_ws {
        Some(b'[') => MAX_BATCH_RPC_BODY_BYTES,
        _ => MAX_SINGLE_RPC_BODY_BYTES,
    };
    if let Err(err) = prescreen_json_limits(&body, pre_parse_cap, MAX_JSON_NODES, MAX_JSON_DEPTH) {
        return json_ok_response(err.to_rpc_envelope(Value::Null));
    }

    let parsed = match parse_strict_json(&body) {
        Ok(v) => v,
        Err(err) => {
            return json_ok_response(err.to_rpc_envelope(Value::Null));
        }
    };

    let fut = async {
        match parsed {
            Value::Object(req_obj) => {
                let resp = dispatch_single_http_rpc(&state.node, req_obj).await;
                let id = resp.get("id").cloned().unwrap_or(Value::Null);
                match serialize_json_bounded(&resp, MAX_SINGLE_RESPONSE_BYTES) {
                    Some(bytes) => json_bytes_ok_response(bytes),
                    None => json_ok_response(
                        RpcError::payload_too_large("RPC response exceeds 16 MiB hard cap")
                            .to_rpc_envelope(id),
                    ),
                }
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
                if items.len() > 1 && !state.rate_limiter.allow(client_ip, items.len() - 1) {
                    return json_ok_response(
                        RpcError::rate_limited("RPC batch rate limit exceeded")
                            .to_rpc_envelope(Value::Null),
                    );
                }
                let mut batch_buf = vec![b'['];
                for (idx, item) in items.into_iter().enumerate() {
                    let resp_val = match item {
                        Value::Object(req_obj) => {
                            let item_len =
                                serde_json::to_vec(&req_obj).map(|v| v.len()).unwrap_or(0);
                            if item_len > MAX_SINGLE_RPC_BODY_BYTES {
                                let id =
                                    extract_valid_id(req_obj.get("id")).unwrap_or(Value::Null);
                                RpcError::payload_too_large(
                                    "batch item exceeds 256 KiB single-request cap",
                                )
                                .to_rpc_envelope(id)
                            } else {
                                dispatch_single_http_rpc(&state.node, req_obj).await
                            }
                        }
                        _ => RpcError::invalid_request("batch element must be a JSON object")
                            .to_rpc_envelope(Value::Null),
                    };
                    let sep_len = usize::from(idx > 0);
                    let remaining = MAX_BATCH_RESPONSE_BYTES
                        .saturating_sub(batch_buf.len())
                        .saturating_sub(sep_len)
                        .saturating_sub(1);
                    let Some(item_bytes) = serialize_json_bounded(&resp_val, remaining) else {
                        return json_ok_response(
                            RpcError::payload_too_large("batch response exceeds 16 MiB hard cap")
                                .to_rpc_envelope(Value::Null),
                        );
                    };
                    if idx > 0 {
                        batch_buf.push(b',');
                    }
                    batch_buf.extend_from_slice(&item_bytes);
                }
                batch_buf.push(b']');
                json_bytes_ok_response(batch_buf)
            }
            _ => json_ok_response(
                RpcError::invalid_request(
                    "JSON-RPC payload must be an object or non-empty batch array",
                )
                .to_rpc_envelope(Value::Null),
            ),
        }
    };

    match tokio::time::timeout(RPC_HTTP_TIMEOUT, fut).await {
        Ok(resp) => resp,
        Err(_) => (
            StatusCode::REQUEST_TIMEOUT,
            [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
            RpcError::internal_error("RPC request timed out")
                .to_rpc_envelope(Value::Null)
                .to_string(),
        )
            .into_response(),
    }
}

struct BoundedJsonWriter {
    buf: Vec<u8>,
    max_bytes: usize,
}

impl std::io::Write for BoundedJsonWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.max_bytes {
            return Err(std::io::Error::other("JSON response exceeds size cap"));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(super) fn serialize_json_bounded(val: &Value, max_bytes: usize) -> Option<Vec<u8>> {
    let mut writer = BoundedJsonWriter {
        buf: Vec::new(),
        max_bytes,
    };
    serde_json::to_writer(&mut writer, val).ok()?;
    Some(writer.buf)
}

fn json_bytes_ok_response(bytes: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        bytes,
    )
        .into_response()
}

pub(crate) fn json_ok_response(val: Value) -> Response {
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

