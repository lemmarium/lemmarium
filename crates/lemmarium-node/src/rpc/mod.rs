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
mod ws;

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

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
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::types::{MAX_BLOB_RAW_BYTES, TxEnvelope, TxHeader};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tower::ServiceExt;

use crate::archive::encode_wire_zstd;
use crate::bundles::{BundleKind, BundleLookupError};
use crate::p2p::rpc_bridge::{
    BlockDetailMode, BlockPageItem, BlocksRangeSnapshot, LiveNodeHandle, SourceInfoOutcome,
    StubLookupKey,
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
    parse_strict_u64_str, parse_u16_int, parse_u64_dec_str, req_field, req_str,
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

const TCP_HEADER_DEADLINE: Duration = Duration::from_secs(10);
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const TCP_IDLE_READ_TIMEOUT: Duration = Duration::from_secs(60);
const RATE_LIMIT_BURST: f64 = 200.0;
const RATE_LIMIT_REFILL_PER_SEC: f64 = 100.0;
const MAX_TRACKED_RATE_LIMIT_IPS: usize = 4096;

#[derive(Clone, Copy, Debug)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

#[derive(Clone)]
pub(crate) struct IpRateLimiter {
    burst: f64,
    refill_per_sec: f64,
    buckets: Arc<StdMutex<HashMap<IpAddr, TokenBucket>>>,
}

impl IpRateLimiter {
    fn new(burst: f64, refill_per_sec: f64) -> Self {
        Self {
            burst,
            refill_per_sec,
            buckets: Arc::new(StdMutex::new(HashMap::new())),
        }
    }

    pub(crate) fn allow(&self, ip: IpAddr, cost: usize) -> bool {
        let cost_f = cost.max(1) as f64;
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if !map.contains_key(&ip) && map.len() >= MAX_TRACKED_RATE_LIMIT_IPS {
            map.retain(|_, b| {
                now.saturating_duration_since(b.last_refill) < Duration::from_secs(60)
            });
            if map.len() >= MAX_TRACKED_RATE_LIMIT_IPS
                && let Some(oldest_ip) = map
                    .iter()
                    .min_by_key(|(_, b)| b.last_refill)
                    .map(|(k, _)| *k)
            {
                map.remove(&oldest_ip);
            }
        }
        let bucket = map.entry(ip).or_insert(TokenBucket {
            tokens: self.burst,
            last_refill: now,
        });
        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.refill_per_sec).min(self.burst);
        bucket.last_refill = now;
        if bucket.tokens >= cost_f {
            bucket.tokens -= cost_f;
            true
        } else {
            false
        }
    }
}

#[derive(Default)]
struct ConnTrackerInner {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

#[derive(Clone)]
struct ConnTracker {
    max_global: usize,
    max_per_ip: usize,
    inner: Arc<StdMutex<ConnTrackerInner>>,
}

impl ConnTracker {
    fn new(max_global: usize, max_per_ip: usize) -> Self {
        Self {
            max_global,
            max_per_ip,
            inner: Arc::new(StdMutex::new(ConnTrackerInner::default())),
        }
    }

    fn try_acquire(&self, ip: IpAddr) -> Option<ConnGuard> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.total >= self.max_global {
            return None;
        }
        let per_ip = guard.per_ip.get(&ip).copied().unwrap_or(0);
        if per_ip >= self.max_per_ip {
            return None;
        }
        guard.total += 1;
        *guard.per_ip.entry(ip).or_insert(0) += 1;
        Some(ConnGuard {
            ip,
            tracker: self.clone(),
        })
    }
}

struct ConnGuard {
    ip: IpAddr,
    tracker: ConnTracker,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut guard = self.tracker.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.total = guard.total.saturating_sub(1);
        if let Some(cnt) = guard.per_ip.get_mut(&self.ip) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                guard.per_ip.remove(&self.ip);
            }
        }
    }
}

struct GuardedTcpStream {
    inner: TcpStream,
    _guard: ConnGuard,
    /// Strict, non-resetting deadline from TCP accept until the initial HTTP header terminator
    /// (`\r\n\r\n` or `\n\n`) is observed (`R2C-07`, defeats Slowloris header trickle).
    header_deadline: Pin<Box<tokio::time::Sleep>>,
    /// Rolling idle timeout active after `header_complete == true` (keeps `/ws` alive).
    read_deadline: Pin<Box<tokio::time::Sleep>>,
    idle_read_timeout: Duration,
    max_header_bytes: usize,
    last4: [u8; 4],
    header_bytes_seen: usize,
    header_complete: bool,
}

impl GuardedTcpStream {
    fn new(inner: TcpStream, guard: ConnGuard) -> Self {
        Self::with_limits(
            inner,
            guard,
            TCP_HEADER_DEADLINE,
            TCP_IDLE_READ_TIMEOUT,
            MAX_HTTP_HEADER_BYTES,
        )
    }

    fn with_limits(
        inner: TcpStream,
        guard: ConnGuard,
        header_deadline_dur: Duration,
        idle_read_timeout: Duration,
        max_header_bytes: usize,
    ) -> Self {
        Self {
            inner,
            _guard: guard,
            header_deadline: Box::pin(tokio::time::sleep(header_deadline_dur)),
            read_deadline: Box::pin(tokio::time::sleep(idle_read_timeout)),
            idle_read_timeout,
            max_header_bytes,
            last4: [0u8; 4],
            header_bytes_seen: 0,
            header_complete: false,
        }
    }
}

impl AsyncRead for GuardedTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // Enforce non-resetting initial HTTP header deadline BEFORE reading so even a continuous
        // 1-byte trickle cannot extend past `TCP_HEADER_DEADLINE` (`R2C-07`).
        if !self.header_complete && self.header_deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "http header read timeout / oversized header",
            )));
        }

        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    if !self.header_complete {
                        for &b in &buf.filled()[before..] {
                            self.header_bytes_seen = self.header_bytes_seen.saturating_add(1);
                            if self.header_bytes_seen > self.max_header_bytes {
                                return Poll::Ready(Err(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "http header read timeout / oversized header",
                                )));
                            }
                            self.last4.rotate_left(1);
                            self.last4[3] = b;
                            if (self.header_bytes_seen >= 4 && self.last4 == *b"\r\n\r\n")
                                || (self.header_bytes_seen >= 2
                                    && self.last4[2] == b'\n'
                                    && self.last4[3] == b'\n')
                            {
                                self.header_complete = true;
                                break;
                            }
                        }
                    }
                    let next_idle = tokio::time::Instant::now() + self.idle_read_timeout;
                    self.read_deadline.as_mut().reset(next_idle);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                if !self.header_complete {
                    if self.header_deadline.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "http header read timeout / oversized header",
                        )));
                    }
                } else if self.read_deadline.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "RPC TCP read timed out",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for GuardedTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct BoundedTcpListener {
    listener: TcpListener,
    tracker: ConnTracker,
}

impl BoundedTcpListener {
    fn new(listener: TcpListener, max_global: usize, max_per_ip: usize) -> Self {
        Self {
            listener,
            tracker: ConnTracker::new(max_global, max_per_ip),
        }
    }

    async fn accept(&mut self) -> (GuardedTcpStream, SocketAddr) {
        loop {
            match self.listener.accept().await {
                Ok((stream, addr)) => {
                    if let Some(guard) = self.tracker.try_acquire(addr.ip()) {
                        let _ = stream.set_nodelay(true);
                        return (GuardedTcpStream::new(stream, guard), addr);
                    }
                    drop(stream);
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct PeerConnInfo(pub(crate) SocketAddr);

/// Fast zero-allocation pre-parse JSON byte, node count & nesting depth limiter (`P3C-05`).
pub(crate) fn prescreen_json_limits(
    bytes: &[u8],
    max_bytes: usize,
    max_nodes: usize,
    max_depth: usize,
) -> Result<(), RpcError> {
    if bytes.len() > max_bytes {
        return Err(RpcError::payload_too_large(format!(
            "JSON payload {} B exceeds {} B limit",
            bytes.len(),
            max_bytes
        )));
    }
    let mut in_string = false;
    let mut escape = false;
    let mut in_prim = false;
    let mut depth = 0usize;
    let mut nodes = 0usize;

    for &b in bytes {
        if in_string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => {
                in_prim = false;
                in_string = true;
                nodes += 1;
                if nodes > max_nodes {
                    return Err(RpcError::invalid_request(format!(
                        "JSON node count exceeds {max_nodes} limit"
                    )));
                }
            }
            b'{' | b'[' => {
                in_prim = false;
                depth += 1;
                if depth > max_depth {
                    return Err(RpcError::invalid_request(format!(
                        "JSON nesting depth exceeds {max_depth} limit"
                    )));
                }
                nodes += 1;
                if nodes > max_nodes {
                    return Err(RpcError::invalid_request(format!(
                        "JSON node count exceeds {max_nodes} limit"
                    )));
                }
            }
            b'}' | b']' => {
                in_prim = false;
                depth = depth.saturating_sub(1);
            }
            b',' | b':' | b' ' | b'\t' | b'\r' | b'\n' => {
                in_prim = false;
            }
            _ => {
                if !in_prim {
                    in_prim = true;
                    nodes += 1;
                    if nodes > max_nodes {
                        return Err(RpcError::invalid_request(format!(
                            "JSON node count exceeds {max_nodes} limit"
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

#[derive(Clone)]
struct RpcAppState {
    node: LiveNodeHandle,
    next_sub_id: Arc<AtomicU64>,
    rate_limiter: IpRateLimiter,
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

pub fn is_terminal_tx_status(status: &str) -> bool {
    matches!(
        status,
        "FINALIZED"
            | "REJECTED"
            | "REJECTED_REVOKED"
            | "EXPIRED"
            | "REVOKED"
            | "SUPERSEDED"
    )
}

// ---------------------------------------------------------------------------
// Route 1: `GET /health`
// ---------------------------------------------------------------------------

async fn handle_health(
    State(state): State<RpcAppState>,
    ConnectInfo(peer): ConnectInfo<PeerConnInfo>,
) -> Response {
    if !state.rate_limiter.allow(peer.0.ip(), 1) {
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
    Path((kind_str, height_str, index_str)): Path<(String, String, String)>,
) -> Response {
    if !state.rate_limiter.allow(peer.0.ip(), 1) {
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
    body: Body,
) -> Response {
    let peer_ip = peer.0.ip();
    if !state.rate_limiter.allow(peer_ip, 1) {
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
                if items.len() > 1 && !state.rate_limiter.allow(peer_ip, items.len() - 1) {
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

fn serialize_json_bounded(val: &Value, max_bytes: usize) -> Option<Vec<u8>> {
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
        "reject_smt_proof_opt": s.reject_smt_proof_opt.as_ref().map(smt_proof_to_json),
        "lock_smt_proof_opt": s.lock_smt_proof_opt.as_ref().map(smt_proof_to_json),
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

fn block_page_item_to_json(b: &BlockPageItem) -> Value {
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
fn encode_blocks_page_bounded(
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use lemmarium_crypto::{BLS12_381_SIG_LEN, SEED_ALG_BLS12_381, SeedReveal};
    use lemmarium_protocol::types::{BlockHeader, FinalityCert};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::rpc::error::CODE_PAYLOAD_TOO_LARGE;

    async fn loopback_guarded_pair(
        header_deadline: Duration,
        idle_timeout: Duration,
        max_header_bytes: usize,
    ) -> (TcpStream, GuardedTcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tracker = ConnTracker::new(MAX_GLOBAL_RPC_CONNS, MAX_PER_IP_RPC_CONNS);
        let client_fut = TcpStream::connect(addr);
        let server_fut = listener.accept();
        let (client_res, server_res) = tokio::join!(client_fut, server_fut);
        let client = client_res.unwrap();
        let (server, peer) = server_res.unwrap();
        let guard = tracker.try_acquire(peer.ip()).unwrap();
        let guarded = GuardedTcpStream::with_limits(
            server,
            guard,
            header_deadline,
            idle_timeout,
            max_header_bytes,
        );
        (client, guarded)
    }

    #[tokio::test]
    async fn r2c_07_guarded_tcp_stream_kills_slowloris_trickle_and_preserves_valid_headers() {
        // 1. Slowloris trickle: 1 byte every 500ms without `\r\n\r\n` MUST be killed by the
        //    non-resetting header deadline (1.2s), NOT kept alive by the 60s idle timeout!
        let (mut client, mut guarded) = loopback_guarded_pair(
            Duration::from_millis(1_200),
            Duration::from_secs(60),
            MAX_HTTP_HEADER_BYTES,
        )
        .await;
        let trickle_task = tokio::spawn(async move {
            for &b in b"GET /health HTTP/1.1\r\nX-Slow: aaaaaaaaaa" {
                if client.write_all(&[b]).await.is_err() {
                    break;
                }
                let _ = client.flush().await;
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });
        let started = Instant::now();
        let mut buf = [0u8; 64];
        let err = loop {
            match guarded.read(&mut buf).await {
                Ok(0) => panic!("stream closed before header timeout"),
                Ok(_) => continue,
                Err(e) => break e,
            }
        };
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(!guarded.header_complete);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "Slowloris trickle was NOT killed promptly by non-resetting header deadline ({:?})",
            started.elapsed()
        );
        trickle_task.abort();

        // 2. Oversized header (> max_header_bytes without `\r\n\r\n`) is immediately terminated!
        let (mut client2, mut guarded2) =
            loopback_guarded_pair(Duration::from_secs(10), Duration::from_secs(60), 256).await;
        client2.write_all(&[b'X'; 300]).await.unwrap();
        client2.flush().await.unwrap();
        let mut buf2 = [0u8; 512];
        let err2 = loop {
            match guarded2.read(&mut buf2).await {
                Ok(0) => panic!("stream closed before oversized header rejection"),
                Ok(_) => continue,
                Err(e) => break e,
            }
        };
        assert_eq!(err2.kind(), std::io::ErrorKind::TimedOut);
        assert!(!guarded2.header_complete);

        // 3. Complete HTTP header (even split across `\r\n\r` and `\n`) transitions
        //    `header_complete = true` AND survives past the original header deadline (WS safe!).
        let (mut client3, mut guarded3) = loopback_guarded_pair(
            Duration::from_millis(200),
            Duration::from_secs(5),
            256,
        )
        .await;
        let part1 = b"GET /health HTTP/1.1\r\nHost: x\r\n\r";
        client3.write_all(part1).await.unwrap();
        client3.flush().await.unwrap();
        let mut hdr_part1 = vec![0u8; part1.len()];
        guarded3.read_exact(&mut hdr_part1).await.unwrap();
        assert_eq!(hdr_part1, part1);
        assert!(!guarded3.header_complete);

        client3.write_all(b"\n").await.unwrap();
        client3.flush().await.unwrap();
        let mut last_byte = [0u8; 1];
        guarded3.read_exact(&mut last_byte).await.unwrap();
        assert_eq!(&last_byte, b"\n");
        assert!(guarded3.header_complete);

        // Wait past original 200ms header deadline and verify post-upgrade WS payload still reads!
        tokio::time::sleep(Duration::from_millis(300)).await;
        client3.write_all(b"ws-frame").await.unwrap();
        client3.flush().await.unwrap();
        let mut ws_buf = [0u8; 8];
        guarded3.read_exact(&mut ws_buf).await.unwrap();
        assert_eq!(&ws_buf, b"ws-frame");

        // 4. Complete HTTP header followed by a body larger than `max_header_bytes` in ONE read
        //    transitions cleanly without counting body bytes as header bytes!
        let (mut client4, mut guarded4) =
            loopback_guarded_pair(Duration::from_secs(10), Duration::from_secs(60), 256).await;
        let mut payload = b"POST / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec();
        payload.extend_from_slice(&[b'B'; 512]);
        client4.write_all(&payload).await.unwrap();
        client4.shutdown().await.unwrap();
        let mut received = Vec::new();
        guarded4.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, payload);
        assert!(guarded4.header_complete);
    }

    #[test]
    fn r2c_11_is_terminal_tx_status_includes_superseded() {
        for terminal in [
            "FINALIZED",
            "REJECTED",
            "REJECTED_REVOKED",
            "EXPIRED",
            "REVOKED",
            "SUPERSEDED",
        ] {
            assert!(
                is_terminal_tx_status(terminal),
                "expected '{terminal}' to be terminal"
            );
        }
        for active in [
            "QUEUED_RPC",
            "IN_COMMITTEE",
            "PRECONFIRMED",
            "REJECTED_UNINCLUDED",
        ] {
            assert!(
                !is_terminal_tx_status(active),
                "expected '{active}' to be non-terminal"
            );
        }
    }

    #[test]
    fn r2c_08_bounded_single_response_and_blocks_page_truncation() {
        // Single Value::Object response exceeding cap returns None (mapped to -32013 in handler)
        let small = json!({ "jsonrpc": "2.0", "id": 1, "result": { "ok": true } });
        assert!(serialize_json_bounded(&small, 128).is_some());
        let big = json!({ "jsonrpc": "2.0", "id": 1, "result": { "blob": "x".repeat(4096) } });
        assert!(serialize_json_bounded(&big, 1024).is_none());

        // `encode_blocks_page_bounded` truncates cleanly at soft cap and updates `next_height_opt`
        let make_block = |height: u64| {
            let hdr = BlockHeader {
                genesis_hash: [1u8; 32],
                block_height: height,
                prev_block_hash: [2u8; 32],
                orig_proposer_id: [3u8; 32],
                orig_round: 0,
                timestamp_utc: 1_700_000_000 + height,
                body_hash: [4u8; 32],
                proposer_bls_reveal: SeedReveal {
                    seed_alg_id: SEED_ALG_BLS12_381,
                    sig_bytes: vec![0u8; BLS12_381_SIG_LEN],
                },
                roster_merkle_root: [5u8; 32],
                stubs_merkle_root: [6u8; 32],
                goals_state_merkle_root: [7u8; 32],
                gas_state_merkle_root: [8u8; 32],
                next_block_seed: [9u8; 32],
                next_base_rate: 1_000,
                next_ema_base_rate: 1_000,
                next_transfer_fee_lemma: 500,
            };
            BlockPageItem {
                height,
                header_hash: hdr.header_hash(),
                header: hdr,
                finality_cert: FinalityCert {
                    round: 0,
                    precommits: Vec::new(),
                },
                body_opt: None,
                executed_records_opt: None,
                state_deltas_opt: None,
            }
        };
        let page = BlocksRangeSnapshot {
            blocks: vec![make_block(1), make_block(2), make_block(3)],
            next_height_opt: None,
        };
        let one_block_len = serde_json::to_vec(&block_page_item_to_json(&page.blocks[0]))
            .unwrap()
            .len();

        // Soft cap fits 1 block (~one_block_len + 128) but not 2 -> returns 1 block, next_height_opt="2"
        let truncated =
            encode_blocks_page_bounded(&page, one_block_len + 128, MAX_SINGLE_RESPONSE_BYTES)
                .unwrap();
        assert_eq!(truncated["blocks"].as_array().unwrap().len(), 1);
        assert_eq!(truncated["blocks"][0]["height"], "1");
        assert_eq!(truncated["next_height_opt"], "2");

        // Hard single-block ceiling smaller than block 1 -> returns -32013 PAYLOAD_TOO_LARGE
        let Err(err) = encode_blocks_page_bounded(&page, 128, 128) else {
            panic!("block exceeding hard single-block ceiling must fail");
        };
        assert_eq!(err.code, CODE_PAYLOAD_TOO_LARGE);
    }

    async fn read_http1_response(stream: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        let header_end = loop {
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
                .await
                .expect("timed out reading HTTP response headers")
                .expect("read error on HTTP response headers");
            assert!(n > 0, "unexpected EOF while reading HTTP response headers");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let content_len = header_text
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
                .await
                .expect("timed out reading HTTP response body")
                .expect("read error on HTTP response body");
            assert!(n > 0, "unexpected EOF while reading HTTP response body");
            buf.extend_from_slice(&tmp[..n]);
        }
        String::from_utf8_lossy(&buf[..header_end + content_len]).into_owned()
    }

    #[tokio::test]
    async fn r3c_04_keepalive_request2_slowloris_header_killed_by_hyper_timeout() {
        async fn ping(ConnectInfo(peer): ConnectInfo<PeerConnInfo>) -> String {
            format!("pong:{}", peer.0.ip())
        }

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bounded =
            BoundedTcpListener::new(listener, MAX_GLOBAL_RPC_CONNS, MAX_PER_IP_RPC_CONNS);
        let app = Router::new().route("/ping", get(ping));

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(serve_bounded_http1(
            bounded,
            app,
            Duration::from_millis(400),
            MAX_HTTP_HEADER_BYTES,
            shutdown_rx,
        ));

        // 1. Valid Request #1 + Valid Request #2 over the SAME keep-alive TCP socket both succeed
        //    and preserve `ConnectInfo<PeerConnInfo>`.
        let mut ok_stream = TcpStream::connect(addr).await.unwrap();
        ok_stream
            .write_all(b"GET /x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        ok_stream.flush().await.unwrap();
        let resp1 = read_http1_response(&mut ok_stream).await;
        assert!(
            resp1.starts_with("HTTP/1.1 404"),
            "expected 404 on Request #1, got: {resp1:?}"
        );
        assert!(
            !resp1.to_ascii_lowercase().contains("connection: close"),
            "expected keep-alive socket to remain open after Request #1: {resp1:?}"
        );

        ok_stream
            .write_all(b"GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        ok_stream.flush().await.unwrap();
        let resp2 = read_http1_response(&mut ok_stream).await;
        assert!(
            resp2.starts_with("HTTP/1.1 200"),
            "expected 200 on keep-alive Request #2, got: {resp2:?}"
        );
        assert!(
            resp2.ends_with("pong:127.0.0.1"),
            "expected ConnectInfo<PeerConnInfo> body on Request #2, got: {resp2:?}"
        );
        drop(ok_stream);

        // 2. Keep-Alive Request #2 Slowloris trickle: Request #1 completes cleanly (tripping
        //    `GuardedTcpStream.header_complete = true`), then Request #2 trickles 1 byte every
        //    100ms without `\r\n\r\n` — hyper's `header_read_timeout` (400ms) MUST forcibly close
        //    the TCP connection within `<= 1.5s`!
        let mut slow_stream = TcpStream::connect(addr).await.unwrap();
        slow_stream
            .write_all(b"GET /x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        slow_stream.flush().await.unwrap();
        let slow_resp1 = read_http1_response(&mut slow_stream).await;
        assert!(
            slow_resp1.starts_with("HTTP/1.1 404"),
            "expected 404 on Slowloris socket Request #1, got: {slow_resp1:?}"
        );
        assert!(
            !slow_resp1.to_ascii_lowercase().contains("connection: close"),
            "expected keep-alive socket to remain open before Request #2 trickle: {slow_resp1:?}"
        );

        let (mut reader, mut writer) = slow_stream.into_split();
        let started = Instant::now();
        writer
            .write_all(b"GET /health HTTP/1.1\r\nX-Slow: ")
            .await
            .unwrap();
        writer.flush().await.unwrap();

        let trickle_task = tokio::spawn(async move {
            for _ in 0..30 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if writer.write_all(b"a").await.is_err() {
                    break;
                }
                let _ = writer.flush().await;
            }
        });

        let closed_res = tokio::time::timeout(Duration::from_millis(1_500), async {
            let mut buf = [0u8; 256];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
        })
        .await;
        let elapsed = started.elapsed();
        trickle_task.abort();

        assert!(
            closed_res.is_ok(),
            "Slowloris Request #2 over keep-alive was NOT forcibly closed within 1.5s ({elapsed:?})"
        );
        assert!(
            elapsed <= Duration::from_millis(1_500),
            "Slowloris Request #2 close exceeded 1.5s bound ({elapsed:?})"
        );

        // 3. Graceful shutdown exits cleanly and promptly.
        let _ = shutdown_tx.send(());
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server did not shut down within 2s")
            .expect("server task panicked");
    }
}
