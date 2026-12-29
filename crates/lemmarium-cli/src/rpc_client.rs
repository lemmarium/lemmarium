//! Async HTTP JSON-RPC 2.0, Binary Bundle Chunk, Admin RPC, and WebSocket Subscription Client.

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

pub struct RpcClient {
    http: reqwest::Client,
    base_url: String,
}

impl RpcClient {
    pub fn new(base_url: &str) -> Self {
        Self {
            http: reqwest::Client::new(),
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
        let status = resp.status().as_u16();
        let val: Value = resp
            .json()
            .await
            .map_err(|e| format!("invalid health JSON: {e}"))?;
        Ok((status, val))
    }

    pub async fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let resp = self
            .http
            .post(format!("{}/", self.base_url))
            .header("content-type", "application/json")
            .body(req.to_string())
            .send()
            .await
            .map_err(|e| format!("RPC {method} transport failed: {e}"))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| format!("RPC {method} read body failed: {e}"))?;
        if !status.is_success() {
            return Err(format!("RPC {method} HTTP {status}: {text}"));
        }
        let body: Value = serde_json::from_str(&text)
            .map_err(|e| format!("RPC {method} invalid JSON response: {e}"))?;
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
            return Err(format!("RPC {method} failed [{code} {ecode}]: {msg}"));
        }
        body.get("result")
            .cloned()
            .ok_or_else(|| format!("RPC {method} missing 'result' field"))
    }

    pub async fn admin_call(
        &self,
        bearer_token: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let resp = self
            .http
            .post(format!("{}/", self.base_url))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", bearer_token.trim()))
            .body(req.to_string())
            .send()
            .await
            .map_err(|e| format!("Admin RPC {method} failed: {e}"))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| format!("Admin RPC {method} read body failed: {e}"))?;
        if !status.is_success() {
            return Err(format!("Admin RPC {method} HTTP {status}: {text}"));
        }
        let body: Value = serde_json::from_str(&text)
            .map_err(|e| format!("Admin RPC {method} invalid JSON: {e}"))?;
        if let Some(err) = body.get("error") {
            return Err(format!("Admin RPC {method} error: {err}"));
        }
        body.get("result")
            .cloned()
            .ok_or_else(|| format!("Admin RPC {method} missing 'result'"))
    }

    pub async fn get_bundle_chunk(
        &self,
        kind: &str,
        height: u64,
        index: usize,
    ) -> Result<Vec<u8>, String> {
        let url = format!("{}/bundles/{kind}/{height}/chunk/{index}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("GET {url} failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("GET {url} returned HTTP {}", resp.status()));
        }
        resp.bytes()
            .await
            .map(|b| b.to_vec())
            .map_err(|e| format!("read chunk {index} failed: {e}"))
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
                if matches!(
                    status,
                    "FINALIZED" | "REJECTED" | "REJECTED_REVOKED" | "EXPIRED" | "REVOKED"
                ) {
                    let _ = ws.close(None).await;
                    return Ok(data.clone());
                }
            }
        }
        Err("WS closed before transaction reached terminal status".into())
    }
}
