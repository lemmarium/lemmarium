//! Route 4: `GET /ws` (WebSocket JSON-RPC 2.0 Real-Time Subscriptions, `SPEC-05 §3.5`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;

use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::Response;
use futures_util::{SinkExt, StreamExt};
use lemmarium_crypto::Hash32;
use serde_json::{Value, json};

use crate::p2p::rpc_bridge::NodeEvent;
use crate::rpc::codec::{block_header_to_json, finality_cert_to_json, hex32, u64_str};
use crate::rpc::error::RpcError;
use crate::rpc::strict_json::{
    deny_unknown_keys, parse_hash32_hex, parse_strict_json, parse_u64_dec_str, req_field, req_str,
};

use super::{
    MAX_WS_HEADER_BACKFILL, MAX_WS_SUBS_PER_CONN, MAX_WS_TEXT_FRAME_BYTES, RpcAppState,
    is_terminal_tx_status, parse_rpc_envelope,
};

pub(super) async fn handle_ws_upgrade(
    ws: WebSocketUpgrade,
    State(state): State<RpcAppState>,
) -> Response {
    ws.max_message_size(MAX_WS_TEXT_FRAME_BYTES * 2)
        .on_upgrade(move |socket| run_ws_session(socket, state))
}

enum WsSub {
    Headers,
    Tx(Hash32),
}

async fn run_ws_session(socket: WebSocket, state: RpcAppState) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let mut events = state.node.subscribe_events();
    let mut subs: BTreeMap<String, WsSub> = BTreeMap::new();

    loop {
        tokio::select! {
            inbound = ws_rx.next() => {
                let Some(msg_res) = inbound else { break; };
                let Ok(msg) = msg_res else { break; };
                match msg {
                    Message::Text(txt) => {
                        if txt.len() > MAX_WS_TEXT_FRAME_BYTES {
                            let err = RpcError::payload_too_large("WebSocket text frame exceeds 16 KiB limit")
                                .to_rpc_envelope(Value::Null);
                            if ws_tx.send(Message::Text(err.to_string().into())).await.is_err() {
                                break;
                            }
                            continue;
                        }
                        let out_frames = handle_ws_text_frame(&state, &mut subs, txt.as_bytes());
                        for frame in out_frames {
                            if ws_tx.send(Message::Text(frame.to_string().into())).await.is_err() {
                                return;
                            }
                        }
                    }
                    Message::Ping(p) => {
                        if ws_tx.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Message::Close(_) => break,
                    Message::Binary(_) | Message::Pong(_) => {}
                }
            }
            ev = events.recv() => {
                let ev = match ev {
                    Ok(ev) => ev,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                };
                match ev {
                    NodeEvent::FinalizedHeader { height, header_hash, header, finality_cert } => {
                        let matching: Vec<String> = subs
                            .iter()
                            .filter(|(_, kind)| matches!(kind, WsSub::Headers))
                            .map(|(sid, _)| sid.clone())
                            .collect();
                        for sid in matching {
                            let notif = json!({
                                "jsonrpc": "2.0",
                                "method": "lmr_subscription",
                                "params": {
                                    "subscription_id": sid,
                                    "event": "header",
                                    "data": {
                                        "height": u64_str(height),
                                        "header_hash": hex32(&header_hash),
                                        "header": block_header_to_json(&header),
                                        "finality_cert": finality_cert_to_json(&finality_cert),
                                    }
                                }
                            });
                            if ws_tx.send(Message::Text(notif.to_string().into())).await.is_err() {
                                return;
                            }
                        }
                    }
                    NodeEvent::TxStatus { tx_cid, status, included_block, da_confirmed } => {
                        let matching: Vec<String> = subs
                            .iter()
                            .filter_map(|(sid, kind)| match kind {
                                WsSub::Tx(c) if *c == tx_cid => Some(sid.clone()),
                                _ => None,
                            })
                            .collect();
                        let terminal = is_terminal_tx_status(&status);
                        let mut to_remove = BTreeSet::new();
                        for sid in matching {
                            let notif = json!({
                                "jsonrpc": "2.0",
                                "method": "lmr_subscription",
                                "params": {
                                    "subscription_id": sid,
                                    "event": "tx_status",
                                    "data": {
                                        "tx_cid": hex32(&tx_cid),
                                        "status": status,
                                        "included_block": included_block.map(u64_str),
                                        "da_confirmed": da_confirmed,
                                    }
                                }
                            });
                            if ws_tx.send(Message::Text(notif.to_string().into())).await.is_err() {
                                return;
                            }
                            if terminal {
                                to_remove.insert(sid);
                            }
                        }
                        for sid in to_remove {
                            subs.remove(&sid);
                        }
                    }
                }
            }
        }
    }
}

fn handle_ws_text_frame(
    state: &RpcAppState,
    subs: &mut BTreeMap<String, WsSub>,
    bytes: &[u8],
) -> Vec<Value> {
    let parsed = match parse_strict_json(bytes) {
        Ok(Value::Object(m)) => m,
        Ok(_) => {
            return vec![
                RpcError::invalid_request("WS frame must be a JSON-RPC 2.0 object")
                    .to_rpc_envelope(Value::Null),
            ];
        }
        Err(e) => return vec![e.to_rpc_envelope(Value::Null)],
    };
    let (id, method, params) = match parse_rpc_envelope(parsed) {
        Ok(t) => t,
        Err((id, err)) => return vec![err.to_rpc_envelope(id)],
    };

    match method.as_str() {
        "lmr_subscribeHeaders" => {
            if let Err(e) = deny_unknown_keys(&params, &["from_height"]) {
                return vec![e.to_rpc_envelope(id)];
            }
            if subs.len() >= MAX_WS_SUBS_PER_CONN {
                return vec![
                    RpcError::rate_limited("WebSocket subscription cap (32) reached")
                        .to_rpc_envelope(id),
                ];
            }
            let from_h_opt = match params.get("from_height") {
                None | Some(Value::Null) => None,
                Some(v) => match parse_u64_dec_str(v, "from_height") {
                    Ok(h) => Some(h),
                    Err(e) => return vec![e.to_rpc_envelope(id)],
                },
            };
            let latest = state.node.latest_height();
            let mut backfills = Vec::new();
            if let Some(from_h) = from_h_opt
                && from_h > 0
                && from_h <= latest
            {
                let span = latest.saturating_sub(from_h).saturating_add(1);
                if span > MAX_WS_HEADER_BACKFILL {
                    return vec![
                        RpcError::invalid_params(format!(
                            "from_height backfill span {span} exceeds {MAX_WS_HEADER_BACKFILL}; call lmr_getBlocks instead"
                        ))
                        .to_rpc_envelope(id),
                    ];
                }
                for h in from_h..=latest {
                    if let Some((hdr, fc)) = state.node.get_header_and_cert(h) {
                        backfills.push((h, hdr, fc));
                    }
                }
            }
            let sid = format!(
                "sub_{}",
                state.next_sub_id.fetch_add(1, Ordering::Relaxed)
            );
            subs.insert(sid.clone(), WsSub::Headers);
            let mut frames = vec![json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "subscription_id": sid }
            })];
            for (h, hdr, fc) in backfills {
                frames.push(json!({
                    "jsonrpc": "2.0",
                    "method": "lmr_subscription",
                    "params": {
                        "subscription_id": sid,
                        "event": "header",
                        "data": {
                            "height": u64_str(h),
                            "header_hash": hex32(&hdr.header_hash()),
                            "header": block_header_to_json(&hdr),
                            "finality_cert": finality_cert_to_json(&fc),
                        }
                    }
                }));
            }
            frames
        }
        "lmr_subscribeTx" => {
            if let Err(e) = deny_unknown_keys(&params, &["tx_cid"]) {
                return vec![e.to_rpc_envelope(id)];
            }
            if subs.len() >= MAX_WS_SUBS_PER_CONN {
                return vec![
                    RpcError::rate_limited("WebSocket subscription cap (32) reached")
                        .to_rpc_envelope(id),
                ];
            }
            let tx_cid = match req_field(&params, "tx_cid")
                .and_then(|v| parse_hash32_hex(v, "tx_cid"))
            {
                Ok(c) => c,
                Err(e) => return vec![e.to_rpc_envelope(id)],
            };
            let sid = format!(
                "sub_{}",
                state.next_sub_id.fetch_add(1, Ordering::Relaxed)
            );
            let mut frames = vec![json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "subscription_id": sid }
            })];
            // If already known, emit immediate status notification and auto-unsubscribe if terminal!
            if let Ok(Some(info)) = state.node.tx_info(&tx_cid) {
                frames.push(json!({
                    "jsonrpc": "2.0",
                    "method": "lmr_subscription",
                    "params": {
                        "subscription_id": sid,
                        "event": "tx_status",
                        "data": {
                            "tx_cid": hex32(&info.tx_cid),
                            "status": info.status,
                            "included_block": info.included_block.map(u64_str),
                            "da_confirmed": info.da_confirmed,
                        }
                    }
                }));
                if !is_terminal_tx_status(&info.status) {
                    subs.insert(sid, WsSub::Tx(tx_cid));
                }
            } else {
                subs.insert(sid, WsSub::Tx(tx_cid));
            }
            frames
        }
        "lmr_unsubscribe" => {
            if let Err(e) = deny_unknown_keys(&params, &["subscription_id"]) {
                return vec![e.to_rpc_envelope(id)];
            }
            let sid = match req_str(&params, "subscription_id") {
                Ok(s) => s,
                Err(e) => return vec![e.to_rpc_envelope(id)],
            };
            let removed = subs.remove(sid).is_some();
            vec![json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "unsubscribed": removed }
            })]
        }
        other => vec![RpcError::method_not_found(other).to_rpc_envelope(id)],
    }
}
