//! Async HTTP JSON-RPC 2.0, Binary Bundle Chunk, Admin RPC, and WebSocket Subscription Client
//! hardened against OOM / redirect / timeout / protocol-violation attacks (`P3C-07`, `R2C-09`, `R3C-05`).

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use lemmarium_node::rpc::is_terminal_tx_status;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use crate::verify_helpers::validate_loopback_admin_url;

/// Hard response body cap for JSON-RPC 2.0 responses (`16 MiB`, `P3C-07`).
pub const MAX_RPC_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Hard response body cap for `GET /health` (`64 KiB`).
pub const MAX_HEALTH_RESPONSE_BYTES: usize = 64 * 1024;
/// Hard response body cap for binary bundle chunks (`2 MiB`, protocol chunk max is `1 MiB`, `P3C-07`).
pub const MAX_BUNDLE_CHUNK_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
/// Hard WebSocket text frame & message cap (`2 MiB`, `P3C-07`, `R2C-09`).
pub const MAX_WS_TEXT_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// TCP connect timeout for HTTP requests (`10s`, `P3C-07`).
pub const HTTP_CONNECT_TIMEOUT_SECS: u64 = 10;
/// Total request timeout for HTTP requests (`30s`, `P3C-07`).
pub const HTTP_REQUEST_TIMEOUT_SECS: u64 = 30;
/// WebSocket connect + upgrade timeout (`15s`, `R2C-09`).
pub const WS_CONNECT_TIMEOUT_SECS: u64 = 15;
/// WebSocket send timeout (`10s`, `R2C-09`).
pub const WS_SEND_TIMEOUT_SECS: u64 = 10;
/// WebSocket per-frame read/idle timeout (`60s` — server pings every `30s`, `R2C-09`).
pub const WS_READ_TIMEOUT_SECS: u64 = 60;
/// Total deadline for `wait_for_tx_terminal` (`960s` = 16m, covering full Mainnet `300 CU`
/// `735s` dynamic wall-clock + `900s` inclusion window + finality buffer, `R2C-09`).
pub const WS_TX_WAIT_TOTAL_TIMEOUT_SECS: u64 = 960;

pub(crate) type HardenedWsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Build a hardened `WebSocketConfig` enforcing transport-layer message & frame caps (`R2C-09`).
pub(crate) fn build_hardened_ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_WS_TEXT_FRAME_BYTES))
        .max_frame_size(Some(MAX_WS_TEXT_FRAME_BYTES))
}

/// Connect to a WebSocket endpoint with strict connect timeout and bounded `WebSocketConfig` (`R2C-09`).
pub(crate) async fn connect_hardened_ws(
    ws_url: &str,
    connect_timeout: Duration,
) -> Result<HardenedWsStream, String> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cfg = build_hardened_ws_config();
    let (ws, _) = timeout(
        connect_timeout,
        tokio_tungstenite::connect_async_with_config(ws_url, Some(cfg), true),
    )
    .await
    .map_err(|_| {
        format!(
            "WS connect {ws_url} timed out after {}ms",
            connect_timeout.as_millis()
        )
    })?
    .map_err(|e| format!("WS connect {ws_url} failed: {e}"))?;
    Ok(ws)
}

/// Send a WebSocket text frame with an explicit timeout (`R2C-09`).
pub(crate) async fn send_ws_text_timeout(
    ws: &mut HardenedWsStream,
    text: String,
    send_timeout: Duration,
) -> Result<(), String> {
    timeout(send_timeout, ws.send(Message::Text(text.into())))
        .await
        .map_err(|_| format!("WS send timed out after {}ms", send_timeout.as_millis()))?
        .map_err(|e| format!("WS send failed: {e}"))
}

/// Read the next JSON-RPC text frame with explicit per-frame `read_timeout` and optional
/// `overall_deadline` enforced across `Ping`/`Pong` keepalive frames, rejecting unexpected
/// `Binary` frames, and propagating errors / closes (`R2C-09`, `R3C-05`).
pub(crate) async fn read_next_ws_json(
    ws: &mut HardenedWsStream,
    read_timeout: Duration,
    overall_deadline: Option<Instant>,
) -> Result<Value, String> {
    let pong_cap = Duration::from_secs(WS_SEND_TIMEOUT_SECS);
    loop {
        let (step_read_timeout, read_hit_deadline) = match overall_deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err("timed out waiting for terminal WebSocket tx event".into());
                }
                if remaining <= read_timeout {
                    (remaining, true)
                } else {
                    (read_timeout, false)
                }
            }
            None => (read_timeout, false),
        };
        let next_opt = timeout(step_read_timeout, ws.next()).await.map_err(|_| {
            if read_hit_deadline {
                "timed out waiting for terminal WebSocket tx event".to_string()
            } else {
                format!(
                    "WS read timed out after {}ms",
                    step_read_timeout.as_millis()
                )
            }
        })?;
        let Some(msg_res) = next_opt else {
            return Err("WS connection closed unexpectedly".into());
        };
        let msg = msg_res.map_err(|e| format!("WS recv error: {e}"))?;
        match msg {
            Message::Text(txt) => {
                if txt.len() > MAX_WS_TEXT_FRAME_BYTES {
                    return Err(format!(
                        "WS frame exceeds hard cap of {MAX_WS_TEXT_FRAME_BYTES} bytes"
                    ));
                }
                let val: Value =
                    serde_json::from_str(&txt).map_err(|e| format!("WS invalid JSON: {e}"))?;
                return Ok(val);
            }
            Message::Binary(_) => {
                return Err("WS protocol violation: unexpected binary frame".into());
            }
            Message::Ping(payload) => {
                let pong_limit = pong_cap.min(read_timeout);
                let (step_pong_timeout, pong_hit_deadline) = match overall_deadline {
                    Some(deadline) => {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            return Err("timed out waiting for terminal WebSocket tx event".into());
                        }
                        if remaining <= pong_limit {
                            (remaining, true)
                        } else {
                            (pong_limit, false)
                        }
                    }
                    None => (pong_cap, false),
                };
                timeout(step_pong_timeout, ws.send(Message::Pong(payload)))
                    .await
                    .map_err(|_| {
                        if pong_hit_deadline {
                            "timed out waiting for terminal WebSocket tx event".to_string()
                        } else {
                            "WS pong send timed out".to_string()
                        }
                    })?
                    .map_err(|e| format!("WS pong send error: {e}"))?;
            }
            Message::Pong(_) | Message::Frame(_) => {}
            Message::Close(frame) => {
                return Err(format!("WS closed by remote peer: {frame:?}"));
            }
        }
    }
}

/// Return `true` iff `url` is a valid `http://` or `https://` URL whose parsed host is strictly
/// local loopback (`127.0.0.0/8`, `[::1]`, IPv4-mapped `[::ffff:127.0.0.0/8]`, or case-insensitive
/// `localhost` with optional single trailing root dot).
///
/// Uses `reqwest::Url::parse` (the exact WHATWG URL parser used by `reqwest`) so userinfo tricks
/// (`http://127.0.0.1@evil.com`), lookalike domains (`http://localhost.evil.com`,
/// `http://127.0.0.1.evil.com`), unspecified addresses (`0.0.0.0`, `[::]`), and non-HTTP schemes
/// are never misclassified as loopback (`Audit #33`).
pub(crate) fn is_loopback_http_url(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url.trim()) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return v4.is_loopback();
    }
    if let Some(v6_str) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return v6_str.parse::<Ipv6Addr>().is_ok_and(|v6| {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        });
    }
    let trimmed_root_dot = host.strip_suffix('.').unwrap_or(host);
    trimmed_root_dot.eq_ignore_ascii_case("localhost")
}

fn build_hardened_http_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(HTTP_CONNECT_TIMEOUT_SECS))
        .timeout(Duration::from_secs(HTTP_REQUEST_TIMEOUT_SECS))
}

/// Build a hardened `reqwest::Client` with redirects disabled and strict connect/request timeouts,
/// preserving default environment proxy discovery for remote endpoints.
pub(crate) fn build_hardened_http_client() -> reqwest::Client {
    build_hardened_http_client_builder()
        .build()
        .expect("hardened reqwest client builder")
}

/// Build a hardened `reqwest::Client` tailored to `url` (`Audit #33`):
/// - Keeps redirect refusal and strict connect/request timeouts.
/// - Explicitly calls `.no_proxy()` for loopback endpoints (`127.0.0.0/8`, `[::1]`, `localhost`) so
///   environment `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` never break local RPC, Admin RPC,
///   health probes, or bundle downloads.
/// - Preserves default environment proxy discovery for non-loopback remote endpoints.
pub(crate) fn build_hardened_http_client_for_url(url: &str) -> reqwest::Client {
    if is_loopback_http_url(url) {
        build_hardened_http_client_builder()
            .no_proxy()
            .build()
            .expect("hardened loopback reqwest client builder")
    } else {
        build_hardened_http_client()
    }
}

/// Stream-read an HTTP response body enforcing a hard byte ceiling BEFORE buffering (`P3C-07`).
pub(crate) async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(format!(
            "{label} response Content-Length {cl} exceeds hard cap of {max_bytes} bytes"
        ));
    }
    let init_cap = resp
        .content_length()
        .map_or(0, |n| (n as usize).min(max_bytes).min(64 * 1024));
    let mut buf = Vec::with_capacity(init_cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("{label} read body failed: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "{label} response body exceeds hard cap of {max_bytes} bytes"
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

pub struct RpcClient {
    http: reqwest::Client,
    base_url: String,
}

impl RpcClient {
    pub fn new(base_url: &str) -> Self {
        let base_url = base_url.trim_end_matches('/').to_string();
        Self {
            http: build_hardened_http_client_for_url(&base_url),
            base_url,
        }
    }

    pub fn ws_url(&self) -> String {
        if let Some(rest) = self.base_url.strip_prefix("https://") {
            format!("wss://{rest}/ws")
        } else if let Some(rest) = self.base_url.strip_prefix("http://") {
            format!("ws://{rest}/ws")
        } else {
            format!("ws://{}/ws", self.base_url)
        }
    }

    pub async fn get_health(&self) -> Result<(u16, Value), String> {
        let url = format!("{}/health", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("GET {url} failed: {e}"))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(format!("GET {url} refused HTTP redirect ({status})"));
        }
        let code = status.as_u16();
        let bytes = read_bounded_body(resp, MAX_HEALTH_RESPONSE_BYTES, "GET /health").await?;
        let val: Value =
            serde_json::from_slice(&bytes).map_err(|e| format!("invalid health JSON: {e}"))?;
        Ok((code, val))
    }

    async fn post_rpc(
        &self,
        bearer: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        let label = if bearer.is_some() { "Admin RPC" } else { "RPC" };
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let mut builder = self
            .http
            .post(format!("{}/", self.base_url))
            .header("content-type", "application/json");
        if let Some(tok) = bearer {
            builder = builder.header("authorization", format!("Bearer {}", tok.trim()));
        }
        let resp = builder
            .body(req.to_string())
            .send()
            .await
            .map_err(|e| format!("{label} {method} transport failed: {e}"))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(format!(
                "{label} {method} refused HTTP redirect ({status})"
            ));
        }
        let bytes = read_bounded_body(resp, MAX_RPC_RESPONSE_BYTES, &format!("{label} {method}"))
            .await?;
        let text = String::from_utf8(bytes)
            .map_err(|e| format!("{label} {method} non-UTF8 response: {e}"))?;
        if !status.is_success() {
            return Err(format!("{label} {method} HTTP {status}: {text}"));
        }
        let body: Value = serde_json::from_str(&text)
            .map_err(|e| format!("{label} {method} invalid JSON response: {e}"))?;
        if let Some(err) = body.get("error") {
            let code = err.get("code").and_then(Value::as_i64).unwrap_or(0);
            let msg = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown error");
            let ecode = err
                .get("data")
                .and_then(|d| d.get("error_code"))
                .and_then(Value::as_str)
                .unwrap_or("ERROR");
            return Err(format!("{label} {method} failed [{code} {ecode}]: {msg}"));
        }
        body.get("result")
            .cloned()
            .ok_or_else(|| format!("{label} {method} missing 'result' field"))
    }

    pub async fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        self.post_rpc(None, method, params).await
    }

    pub async fn admin_call(
        &self,
        bearer_token: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        // Defense-in-depth loopback guard BEFORE transmitting bearer `webui.token`!
        validate_loopback_admin_url(&self.base_url)?;
        self.post_rpc(Some(bearer_token), method, params).await
    }

    pub async fn get_bundle_chunk(
        &self,
        kind: &str,
        height: u64,
        index: usize,
        max_chunk_bytes: usize,
    ) -> Result<Vec<u8>, String> {
        let cap = max_chunk_bytes.min(MAX_BUNDLE_CHUNK_RESPONSE_BYTES);
        let url = format!("{}/bundles/{kind}/{height}/chunk/{index}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("GET {url} failed: {e}"))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(format!("GET {url} refused HTTP redirect ({status})"));
        }
        if !status.is_success() {
            return Err(format!("GET {url} returned HTTP {status}"));
        }
        read_bounded_body(resp, cap, &format!("GET bundle chunk {kind}/{height}/{index}")).await
    }

    /// Wait via `GET /ws` `lmr_subscribeTx` until `tx_cid` reaches a terminal status (`R2C-09`).
    pub async fn wait_for_tx_terminal(&self, tx_cid_hex: &str) -> Result<Value, String> {
        self.wait_for_tx_terminal_with_timeouts(
            tx_cid_hex,
            Duration::from_secs(WS_CONNECT_TIMEOUT_SECS),
            Duration::from_secs(WS_READ_TIMEOUT_SECS),
            Duration::from_secs(WS_TX_WAIT_TOTAL_TIMEOUT_SECS),
        )
        .await
    }

    pub(crate) async fn wait_for_tx_terminal_with_timeouts(
        &self,
        tx_cid_hex: &str,
        connect_timeout: Duration,
        read_timeout: Duration,
        total_timeout: Duration,
    ) -> Result<Value, String> {
        let ws_url = self.ws_url();
        let mut ws = connect_hardened_ws(&ws_url, connect_timeout).await?;
        let sub_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "lmr_subscribeTx",
            "params": { "tx_cid": tx_cid_hex },
        });
        send_ws_text_timeout(
            &mut ws,
            sub_req.to_string(),
            Duration::from_secs(WS_SEND_TIMEOUT_SECS),
        )
        .await?;

        let deadline = Instant::now() + total_timeout;
        let mut sub_id: Option<String> = None;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(format!(
                    "timed out waiting for terminal WebSocket tx event after {}ms",
                    total_timeout.as_millis()
                ));
            }
            let val = read_next_ws_json(&mut ws, read_timeout, Some(deadline)).await?;
            if let Some(err) = val.get("error") {
                return Err(format!("WS lmr_subscribeTx error: {err}"));
            }
            if val.get("id").is_some() {
                let sid = val
                    .get("result")
                    .and_then(|r| r.get("subscription_id"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        "WS lmr_subscribeTx response missing result.subscription_id".to_string()
                    })?;
                sub_id = Some(sid.to_string());
                continue;
            }
            if val.get("method").and_then(Value::as_str) == Some("lmr_subscription")
                && let Some(p) = val.get("params")
                && (sub_id.is_none()
                    || p.get("subscription_id").and_then(Value::as_str) == sub_id.as_deref())
                && let Some(data) = p.get("data")
            {
                let status = data
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("UNKNOWN");
                if is_terminal_tx_status(status) {
                    let _ = ws.close(None).await;
                    return Ok(data.clone());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_raw_http_once(response: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = [0u8; 4096];
                let _ = stream.read(&mut req_buf).await;
                let _ = stream.write_all(&response).await;
                let _ = stream.shutdown().await;
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn hardened_http_client_refuses_redirects_and_oversized_bodies() {
        // 1. Redirect refusal (`Policy::none()`)
        let redir_url = spawn_raw_http_once(
            b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/steal\r\nContent-Length: 0\r\n\r\n"
                .to_vec(),
        )
        .await;
        let client = RpcClient::new(&redir_url);
        let err = client.get_health().await.unwrap_err();
        assert!(
            err.contains("redirect") || err.contains("302"),
            "expected redirect refusal, got: {err}"
        );

        // 2. Oversized bundle chunk rejected BEFORE buffering (`Content-Length` > cap)
        let big_hdr = b"HTTP/1.1 200 OK\r\nContent-Length: 5000000\r\n\r\n".to_vec();
        let big_cl_url = spawn_raw_http_once(big_hdr).await;
        let err = RpcClient::new(&big_cl_url)
            .get_bundle_chunk("goals", 1, 0, 1024)
            .await
            .unwrap_err();
        assert!(
            err.contains("exceeds hard cap"),
            "expected Content-Length cap rejection, got: {err}"
        );

        // 3. Oversized streaming response without `Content-Length` rejected incrementally!
        let mut chunked_resp =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n800\r\n".to_vec();
        chunked_resp.extend_from_slice(&vec![b'A'; 2048]);
        chunked_resp.extend_from_slice(b"\r\n0\r\n\r\n");
        let stream_url = spawn_raw_http_once(chunked_resp).await;
        let err = RpcClient::new(&stream_url)
            .get_bundle_chunk("goals", 1, 0, 1024)
            .await
            .unwrap_err();
        assert!(
            err.contains("exceeds hard cap"),
            "expected streaming body cap rejection, got: {err}"
        );
    }

    #[tokio::test]
    async fn admin_call_refuses_non_loopback_before_sending_token() {
        let client = RpcClient::new("http://198.51.100.10:8546");
        let err = client
            .admin_call("secret_token", "admin_getNodeInfo", json!({}))
            .await
            .unwrap_err();
        assert!(err.contains("SECURITY VIOLATION"));
        assert!(err.contains("non-loopback"));
    }

    #[tokio::test]
    async fn hardened_ws_client_enforces_config_rejects_binary_errors_and_timeouts() {
        let cfg = build_hardened_ws_config();
        assert_eq!(cfg.max_message_size, Some(MAX_WS_TEXT_FRAME_BYTES));
        assert_eq!(cfg.max_frame_size, Some(MAX_WS_TEXT_FRAME_BYTES));

        // 1. Reject unexpected Binary frame
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await
                && let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await
            {
                let _ = ws.next().await;
                let _ = ws.send(Message::Binary(vec![0xDE, 0xAD].into())).await;
            }
        });
        let err = RpcClient::new(&format!("http://{addr}"))
            .wait_for_tx_terminal_with_timeouts(
                &"aa".repeat(32),
                Duration::from_secs(2),
                Duration::from_secs(2),
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        assert!(
            err.contains("binary"),
            "expected binary frame rejection, got: {err}"
        );

        // 2. Propagate JSON-RPC subscription error
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await
                && let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await
            {
                let _ = ws.next().await;
                let err_msg = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "error": { "code": -32602, "message": "bad tx_cid" }
                });
                let _ = ws.send(Message::Text(err_msg.to_string().into())).await;
            }
        });
        let err = RpcClient::new(&format!("http://{addr}"))
            .wait_for_tx_terminal_with_timeouts(
                &"aa".repeat(32),
                Duration::from_secs(2),
                Duration::from_secs(2),
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        assert!(
            err.contains("lmr_subscribeTx error"),
            "expected JSON-RPC error propagation, got: {err}"
        );

        // 3. Enforce explicit read timeout against stalled server
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await
                && let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await
            {
                let _ = ws.next().await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let err = RpcClient::new(&format!("http://{addr}"))
            .wait_for_tx_terminal_with_timeouts(
                &"aa".repeat(32),
                Duration::from_secs(2),
                Duration::from_millis(120),
                Duration::from_millis(250),
            )
            .await
            .unwrap_err();
        assert!(
            err.contains("timed out"),
            "expected timeout rejection, got: {err}"
        );

        // 4. Reject oversized text frame at transport layer (> MAX_WS_TEXT_FRAME_BYTES)
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await
                && let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await
            {
                let _ = ws.next().await;
                let huge = "x".repeat(MAX_WS_TEXT_FRAME_BYTES + 1024);
                let _ = ws.send(Message::Text(huge.into())).await;
            }
        });
        let err = RpcClient::new(&format!("http://{addr}"))
            .wait_for_tx_terminal_with_timeouts(
                &"aa".repeat(32),
                Duration::from_secs(2),
                Duration::from_secs(2),
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        assert!(
            err.contains("WS recv error") || err.contains("exceeds hard cap"),
            "expected oversized WS frame rejection, got: {err}"
        );

        // 5. Valid Ping + subscription_id + FINALIZED terminal notification succeeds
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await
                && let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await
            {
                let _ = ws.next().await;
                let _ = ws.send(Message::Ping(vec![1, 2, 3].into())).await;
                let ack = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": { "subscription_id": "sub-7" }
                });
                let _ = ws.send(Message::Text(ack.to_string().into())).await;
                let notif = json!({
                    "jsonrpc": "2.0",
                    "method": "lmr_subscription",
                    "params": {
                        "subscription_id": "sub-7",
                        "event": "tx_status",
                        "data": { "status": "FINALIZED", "included_block": "42" }
                    }
                });
                let _ = ws.send(Message::Text(notif.to_string().into())).await;
            }
        });
        let ok = RpcClient::new(&format!("http://{addr}"))
            .wait_for_tx_terminal_with_timeouts(
                &"aa".repeat(32),
                Duration::from_secs(2),
                Duration::from_secs(2),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(ok["status"], "FINALIZED");
        assert_eq!(ok["included_block"], "42");
    }

    #[tokio::test]
    async fn r3c05_ws_ping_flood_respects_overall_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await
                && let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await
            {
                let _ = ws.next().await;
                for i in 0u8..50 {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    if ws.send(Message::Ping(vec![i].into())).await.is_err() {
                        break;
                    }
                }
            }
        });
        let started = Instant::now();
        let err = RpcClient::new(&format!("http://{addr}"))
            .wait_for_tx_terminal_with_timeouts(
                &"bb".repeat(32),
                Duration::from_secs(2),
                Duration::from_millis(200),
                Duration::from_millis(180),
            )
            .await
            .unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            err.contains("timed out waiting for terminal WebSocket tx event"),
            "expected overall deadline timeout error, got: {err}"
        );
        assert!(
            elapsed <= Duration::from_millis(400),
            "Ping keepalive loop MUST terminate within overall deadline (<= 400ms), took {elapsed:?}"
        );
    }

    #[test]
    fn audit33_is_loopback_http_url_classifies_hosts_strictly() {
        for url in [
            "http://127.0.0.1",
            "http://127.0.0.1:8545",
            "https://127.0.0.1:8545/health",
            "http://127.0.0.2:8545",
            "http://127.255.255.254:8546/",
            "http://localhost",
            "http://localhost:8545",
            "https://LOCALHOST.",
            "http://LocalHost.:8545/health",
            "http://[::1]:8545",
            "https://[::1]/",
            "http://[0:0:0:0:0:0:0:1]:8545",
            "http://[::ffff:127.0.0.1]:8545",
            "  HTTP://127.0.0.1:8545  ",
        ] {
            assert!(
                is_loopback_http_url(url),
                "expected loopback classification for '{url}'"
            );
        }

        for url in [
            "http://localhost.attacker.com",
            "http://localhost.evil.com:8545",
            "http://127.0.0.1.evil.com:8545",
            "http://sub.localhost:8545",
            "http://localhost..:8545",
            "http://127.0.0.1@evil.com:8545",
            "http://localhost@evil.com:8545",
            "https://rpc1.lemmarium.org",
            "http://192.168.1.10:8545",
            "http://10.0.0.1:8545",
            "http://0.0.0.0:8545",
            "http://[::]:8545",
            "ftp://127.0.0.1:8545",
            "ws://127.0.0.1:8545",
            "127.0.0.1:8545",
            "localhost:8545",
            "",
        ] {
            assert!(
                !is_loopback_http_url(url),
                "expected NON-loopback classification for '{url}'"
            );
        }
    }

    async fn spawn_tagged_http_server(
        bind_addr: &str,
        tag: &'static str,
    ) -> std::io::Result<String> {
        let listener = TcpListener::bind(bind_addr).await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 4096];
                    let _ = stream.read(&mut req_buf).await;
                    let body = json!({ "status": "ok", "via": tag }).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        let host_port = match addr {
            std::net::SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
            std::net::SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
        };
        Ok(format!("http://{host_port}"))
    }

    #[tokio::test]
    async fn audit33_loopback_bypasses_env_proxy_and_remote_honors_env_proxy() {
        const ENV_V4: &str = "LMR_AUDIT33_CHILD_V4_URL";
        const ENV_V6: &str = "LMR_AUDIT33_CHILD_V6_URL";

        // Child process mode: inherits HTTP_PROXY / HTTPS_PROXY / ALL_PROXY pointing to the local
        // mock proxy server (and NO_PROXY removed), without any `unsafe` env mutation.
        if let Ok(v4_url) = std::env::var(ENV_V4) {
            // Control check: default proxy-aware client (`build_hardened_http_client`) IS
            // intercepted by `HTTP_PROXY` (reproducing Audit #33 when `.no_proxy()` is omitted).
            let control_resp = build_hardened_http_client()
                .get(format!("{v4_url}/health"))
                .send()
                .await
                .expect("control request through mock HTTP_PROXY must succeed");
            let control_body: Value = control_resp.json().await.unwrap();
            assert_eq!(
                control_body["via"], "mock-proxy",
                "expected env HTTP_PROXY to intercept unguarded client, got: {control_body}"
            );

            // 1. IPv4 loopback (`127.0.0.1`) MUST bypass env proxy via `.no_proxy()`.
            let (code_v4, body_v4) = RpcClient::new(&v4_url).get_health().await.unwrap();
            assert_eq!(code_v4, 200);
            assert_eq!(
                body_v4["via"], "direct-v4",
                "IPv4 loopback RPC must bypass HTTP_PROXY, got: {body_v4}"
            );

            // 2. IPv6 loopback (`[::1]`) MUST bypass env proxy via `.no_proxy()`.
            if let Ok(v6_url) = std::env::var(ENV_V6) {
                let (code_v6, body_v6) = RpcClient::new(&v6_url).get_health().await.unwrap();
                assert_eq!(code_v6, 200);
                assert_eq!(
                    body_v6["via"], "direct-v6",
                    "IPv6 loopback RPC must bypass HTTP_PROXY, got: {body_v6}"
                );
            }

            // 3. Remote non-loopback endpoint MUST continue honoring `HTTP_PROXY`.
            let (code_remote, body_remote) =
                RpcClient::new("http://remote-audit33.invalid:8545")
                    .get_health()
                    .await
                    .unwrap();
            assert_eq!(code_remote, 200);
            assert_eq!(
                body_remote["via"], "mock-proxy",
                "remote RPC must still honor env HTTP_PROXY, got: {body_remote}"
            );
            return;
        }

        // Parent process mode: spin up live direct loopback servers + local mock proxy, then run
        // this exact test in an isolated child process with proxy env vars explicitly configured.
        let v4_url = spawn_tagged_http_server("127.0.0.1:0", "direct-v4")
            .await
            .unwrap();
        let v6_url_opt = spawn_tagged_http_server("[::1]:0", "direct-v6").await.ok();
        let proxy_url = spawn_tagged_http_server("127.0.0.1:0", "mock-proxy")
            .await
            .unwrap();

        let exe = std::env::current_exe().expect("locate test binary");
        let mut cmd = tokio::process::Command::new(exe);
        cmd.arg("--exact")
            .arg("rpc_client::tests::audit33_loopback_bypasses_env_proxy_and_remote_honors_env_proxy")
            .arg("--nocapture")
            .env("HTTP_PROXY", &proxy_url)
            .env("http_proxy", &proxy_url)
            .env("HTTPS_PROXY", &proxy_url)
            .env("https_proxy", &proxy_url)
            .env("ALL_PROXY", &proxy_url)
            .env("all_proxy", &proxy_url)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .env(ENV_V4, &v4_url);
        if let Some(v6_url) = v6_url_opt {
            cmd.env(ENV_V6, v6_url);
        } else {
            cmd.env_remove(ENV_V6);
        }

        let output = cmd.output().await.expect("spawn proxy isolation child test");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "proxy isolation child test failed (status={}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        );
        assert!(
            stdout.contains("1 passed"),
            "expected child test harness to execute exactly 1 test:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
}
