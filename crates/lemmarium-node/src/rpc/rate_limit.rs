//! Per-IP token-bucket rate limiting, global/per-IP connection tracking, Slowloris header/idle
//! TCP stream guard, and zero-allocation JSON pre-screening (`P3C-05`).

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

use crate::rpc::error::RpcError;

pub(super) const TCP_HEADER_DEADLINE: Duration = Duration::from_secs(10);
pub(super) const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
pub(super) const TCP_IDLE_READ_TIMEOUT: Duration = Duration::from_secs(60);
pub(super) const RATE_LIMIT_BURST: f64 = 200.0;
pub(super) const RATE_LIMIT_REFILL_PER_SEC: f64 = 100.0;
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
    pub(super) fn new(burst: f64, refill_per_sec: f64) -> Self {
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
pub(super) struct ConnTracker {
    max_global: usize,
    max_per_ip: usize,
    inner: Arc<StdMutex<ConnTrackerInner>>,
}

impl ConnTracker {
    pub(super) fn new(max_global: usize, max_per_ip: usize) -> Self {
        Self {
            max_global,
            max_per_ip,
            inner: Arc::new(StdMutex::new(ConnTrackerInner::default())),
        }
    }

    /// TCP accept-layer connection limiter (`I3`):
    /// - Non-loopback TCP peers are strictly capped at `max_per_ip`.
    /// - Loopback TCP peers (trusted local reverse proxy such as Caddy) are capped at `max_global`
    ///   so proxied clients are never bottlenecked under a single 16-connection loopback bucket;
    ///   per-real-client-IP concurrency (`max_per_ip`) is enforced via [`Self::try_acquire_per_client`].
    pub(super) fn try_acquire(&self, ip: IpAddr) -> Option<ConnGuard> {
        let effective_per_ip = if is_loopback_ip(ip) {
            self.max_global
        } else {
            self.max_per_ip
        };
        self.try_acquire_with_cap(ip, effective_per_ip)
    }

    /// Strict per-real-client-IP concurrency limiter (`I3`), always enforcing `max_per_ip`
    /// regardless of whether the resolved client IP is loopback or public.
    pub(super) fn try_acquire_per_client(&self, ip: IpAddr) -> Option<ConnGuard> {
        self.try_acquire_with_cap(ip, self.max_per_ip)
    }

    fn try_acquire_with_cap(&self, ip: IpAddr, per_ip_cap: usize) -> Option<ConnGuard> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.total >= self.max_global {
            return None;
        }
        let per_ip = guard.per_ip.get(&ip).copied().unwrap_or(0);
        if per_ip >= per_ip_cap {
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

pub(super) struct ConnGuard {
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

pub(super) struct GuardedTcpStream {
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
    pub(super) header_complete: bool,
}

impl GuardedTcpStream {
    pub(super) fn new(inner: TcpStream, guard: ConnGuard) -> Self {
        Self::with_limits(
            inner,
            guard,
            TCP_HEADER_DEADLINE,
            TCP_IDLE_READ_TIMEOUT,
            MAX_HTTP_HEADER_BYTES,
        )
    }

    pub(super) fn with_limits(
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

pub(super) struct BoundedTcpListener {
    listener: TcpListener,
    tracker: ConnTracker,
}

impl BoundedTcpListener {
    pub(super) fn new(listener: TcpListener, max_global: usize, max_per_ip: usize) -> Self {
        Self {
            listener,
            tracker: ConnTracker::new(max_global, max_per_ip),
        }
    }

    pub(super) async fn accept(&mut self) -> (GuardedTcpStream, SocketAddr) {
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

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Derive the effective real client IP for rate-limiting and per-IP concurrency tracking (`I3`).
///
/// - When `tcp_peer_ip` is NOT loopback, reverse-proxy headers are completely ignored so direct
///   Internet clients can never spoof their IP.
/// - When `tcp_peer_ip` IS loopback (trusted local reverse proxy such as Caddy / Nginx):
///   1. Prefer `cf-connecting-ip` when present and a valid `IpAddr`.
///   2. Otherwise use the **rightmost** valid `IpAddr` across `x-forwarded-for` (appended by the
///      local reverse proxy, preventing client-injected leftmost header spoofing).
///   3. Fall back to `tcp_peer_ip` if neither header yields a valid `IpAddr`.
pub(crate) fn resolve_client_ip(tcp_peer_ip: IpAddr, headers: &HeaderMap) -> IpAddr {
    if !is_loopback_ip(tcp_peer_ip) {
        return tcp_peer_ip;
    }
    if let Some(cf_val) = headers.get("cf-connecting-ip").and_then(|v| v.to_str().ok())
        && let Ok(ip) = cf_val.trim().parse::<IpAddr>()
    {
        return ip;
    }
    let mut last_valid: Option<IpAddr> = None;
    for hv in headers.get_all("x-forwarded-for") {
        if let Ok(s) = hv.to_str() {
            for part in s.split(',') {
                if let Ok(ip) = part.trim().parse::<IpAddr>() {
                    last_valid = Some(ip);
                }
            }
        }
    }
    last_valid.unwrap_or(tcp_peer_ip)
}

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
