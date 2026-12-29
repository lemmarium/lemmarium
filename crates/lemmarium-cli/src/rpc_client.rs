//! Async HTTP JSON-RPC 2.0, Binary Bundle Chunk, Admin RPC, and WebSocket Subscription Client
//! hardened against OOM / redirect / timeout attacks (`P3C-07`).

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use lemmarium_node::rpc::is_terminal_tx_status;
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

use crate::verify_helpers::validate_loopback_admin_url;

/// Hard response body cap for JSON-RPC 2.0 responses (`16 MiB`, `P3C-07`).
pub const MAX_RPC_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Hard response body cap for `GET /health` (`64 KiB`).
pub const MAX_HEALTH_RESPONSE_BYTES: usize = 64 * 1024;
/// Hard response body cap for binary bundle chunks (`2 MiB`, protocol chunk max is `1 MiB`, `P3C-07`).
pub const MAX_BUNDLE_CHUNK_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
/// Hard WebSocket text frame cap (`2 MiB`).
pub const MAX_WS_TEXT_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// TCP connect timeout for HTTP requests (`10s`, `P3C-07`).
pub const HTTP_CONNECT_TIMEOUT_SECS: u64 = 10;
/// Total request timeout for HTTP requests (`30s`, `P3C-07`).
pub const HTTP_REQUEST_TIMEOUT_SECS: u64 = 30;

/// Build a hardened `reqwest::Client` with redirects disabled and strict connect/request timeouts.
pub(crate) fn build_hardened_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(HTTP_CONNECT_TIMEOUT_SECS))
        .timeout(Duration::from_secs(HTTP_REQUEST_TIMEOUT_SECS))
        .build()
        .expect("hardened reqwest client builder")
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
        Self {
            http: build_hardened_http_client(),
            base_url: base_url.trim_end_matches('/').to_string(),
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

    /// Wait via `GET /ws` `lmr_subscribeTx` until `tx_cid` reaches a terminal status.
    pub async fn wait_for_tx_terminal(&self, tx_cid_hex: &str) -> Result<Value, String> {
        let ws_url = self.ws_url();
        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .map_err(|e| format!("WS connect {ws_url} failed: {e}"))?;
        let sub_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "lmr_subscribeTx",
            "params": { "tx_cid": tx_cid_hex },
        });
        ws.send(Message::Text(sub_req.to_string().into()))
            .await
            .map_err(|e| format!("WS send failed: {e}"))?;

        let mut sub_id: Option<String> = None;
        while let Some(msg_res) = ws.next().await {
            let msg = msg_res.map_err(|e| format!("WS recv error: {e}"))?;
            let Message::Text(txt) = msg else { continue };
            if txt.len() > MAX_WS_TEXT_FRAME_BYTES {
                return Err(format!(
                    "WS frame exceeds hard cap of {MAX_WS_TEXT_FRAME_BYTES} bytes"
                ));
            }
            let val: Value =
                serde_json::from_str(&txt).map_err(|e| format!("WS invalid JSON: {e}"))?;
            if val.get("id").is_some() {
                if let Some(err) = val.get("error") {
                    return Err(format!("WS lmr_subscribeTx error: {err}"));
                }
                sub_id = val
                    .get("result")
                    .and_then(|r| r.get("subscription_id"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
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
        Err("WS closed before transaction reached terminal status".into())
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
}
