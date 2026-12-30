//! Hardened HTTP JSON-RPC 2.0, Bundle Chunk, and WebSocket `lmr_subscribeHeaders` client
//! talking strictly to the upstream `lemmarium-node` Archive DA RPC endpoint (`SPEC-05`).

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async_with_config};

const HTTP_TIMEOUT_SECS: u64 = 20;
const MAX_RPC_RESPONSE_BYTES: usize = 20 * 1024 * 1024;
const MAX_BUNDLE_CHUNK_BYTES: usize = 2 * 1024 * 1024;
const WS_CONNECT_TIMEOUT_SECS: u64 = 10;
const WS_MAX_FRAME_BYTES: usize = 128 * 1024;

#[derive(Clone)]
pub(crate) struct UpstreamRpcClient {
    base_url: String,
    http: reqwest::Client,
}

impl UpstreamRpcClient {
    pub(crate) fn new(base_url: &str) -> Result<Self, String> {
        let base_url = base_url.trim_end_matches('/').to_string();
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none());
        if is_loopback_url(&base_url) {
            builder = builder.no_proxy();
        }
        let http = builder
            .build()
            .map_err(|e| format!("build upstream HTTP client: {e}"))?;
        Ok(Self { base_url, http })
    }

    pub(crate) fn base_url(&self) -> &str {
        &self.base_url
    }

    pub(crate) fn ws_url(&self) -> String {
        if let Some(rest) = self.base_url.strip_prefix("https://") {
            format!("wss://{rest}/ws")
        } else if let Some(rest) = self.base_url.strip_prefix("http://") {
            format!("ws://{rest}/ws")
        } else {
            format!("ws://{}/ws", self.base_url)
        }
    }

    pub(crate) async fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let resp = self
            .http
            .post(format!("{}/", self.base_url))
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("upstream RPC {method} transport error: {e}"))?;
        let status = resp.status();
        let bytes = read_bounded_bytes(resp, MAX_RPC_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(format!(
                "upstream RPC {method} HTTP {status}: {}",
                String::from_utf8_lossy(&bytes)
            ));
        }
        let val: Value = serde_json::from_slice(&bytes)
            .map_err(|e| format!("upstream RPC {method} invalid JSON: {e}"))?;
        if let Some(err) = val.get("error") {
            return Err(format!("upstream RPC {method} error: {err}"));
        }
        val.get("result")
            .cloned()
            .ok_or_else(|| format!("upstream RPC {method} missing result field"))
    }

    pub(crate) async fn get_bundle_chunk(
        &self,
        kind: &str,
        height: u64,
        index: u32,
    ) -> Result<Vec<u8>, String> {
        let url = format!("{}/bundles/{kind}/{height}/chunk/{index}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("upstream bundle chunk {url}: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("upstream bundle chunk {url} HTTP {status}"));
        }
        read_bounded_bytes(resp, MAX_BUNDLE_CHUNK_BYTES).await
    }

    pub(crate) async fn subscribe_headers(
        &self,
    ) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, String> {
        let ws_url = self.ws_url();
        let mut cfg = WebSocketConfig::default();
        cfg.max_message_size = Some(WS_MAX_FRAME_BYTES);
        cfg.max_frame_size = Some(WS_MAX_FRAME_BYTES);
        let (mut ws, _) = tokio::time::timeout(
            Duration::from_secs(WS_CONNECT_TIMEOUT_SECS),
            connect_async_with_config(&ws_url, Some(cfg), true),
        )
        .await
        .map_err(|_| format!("WS connect timeout to {ws_url}"))?
        .map_err(|e| format!("WS connect to {ws_url}: {e}"))?;

        let sub = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "lmr_subscribeHeaders",
            "params": {},
        });
        ws.send(Message::Text(sub.to_string().into()))
            .await
            .map_err(|e| format!("WS subscribe send: {e}"))?;

        // Read subscription acknowledgement frame
        let ack_opt = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .map_err(|_| "WS subscribe ack timeout".to_string())?;
        let Some(Ok(Message::Text(txt))) = ack_opt else {
            return Err("WS subscribe closed before ack".to_string());
        };
        let ack: Value =
            serde_json::from_str(&txt).map_err(|e| format!("WS subscribe ack JSON: {e}"))?;
        if let Some(err) = ack.get("error") {
            return Err(format!("WS lmr_subscribeHeaders error: {err}"));
        }
        Ok(ws)
    }
}

async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(format!(
            "upstream response content-length {cl} exceeds limit {max_bytes}"
        ));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("read upstream chunk: {e}"))?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("upstream response exceeds byte limit {max_bytes}"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub(crate) fn is_loopback_url(url: &str) -> bool {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or(url);
    let authority = rest.split('/').next().unwrap_or("");
    let host = if let Some(h) = authority.strip_prefix('[') {
        h.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}
