//! Route 4: `GET /ws` (WebSocket JSON-RPC 2.0 Real-Time Subscriptions, `SPEC-05 §3.5`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::extract::connect_info::ConnectInfo;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use lemmarium_crypto::Hash32;
use serde_json::{Value, json};
use tokio::sync::broadcast::error::RecvError;
use tokio::time::{Instant, MissedTickBehavior};

use crate::p2p::rpc_bridge::NodeEvent;
use crate::rpc::codec::{block_header_to_json, finality_cert_to_json, hex32, u64_str};
use crate::rpc::error::RpcError;
use crate::rpc::strict_json::{
    deny_unknown_keys, parse_hash32_hex, parse_strict_json, parse_u64_dec_str, req_field, req_str,
};

use super::{
    MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_WS_HEADER_BACKFILL, MAX_WS_SUBS_PER_CONN,
    MAX_WS_TEXT_FRAME_BYTES, PeerConnInfo, RpcAppState, is_terminal_tx_status, parse_rpc_envelope,
    prescreen_json_limits,
};

const WS_SEND_TIMEOUT: Duration = Duration::from_secs(5);
const WS_PING_INTERVAL: Duration = Duration::from_secs(30);
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub(super) async fn handle_ws_upgrade(
    ws: WebSocketUpgrade,
    State(state): State<RpcAppState>,
    ConnectInfo(peer): ConnectInfo<PeerConnInfo>,
) -> Response {
    let peer_ip = peer.0.ip();
    if !state.rate_limiter.allow(peer_ip, 1) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    // Enforce exact 16 KiB WebSocket frame & message cap at transport layer (`SPEC-05`, `P3C-05`)!
    ws.max_message_size(MAX_WS_TEXT_FRAME_BYTES)
        .max_frame_size(MAX_WS_TEXT_FRAME_BYTES)
        .on_upgrade(move |socket| run_ws_session(socket, state, peer_ip))
}

enum WsSub {
    Headers,
    Tx(Hash32),
}

async fn send_ws_with_timeout(ws_tx: &mut SplitSink<WebSocket, Message>, msg: Message) -> bool {
    matches!(
        tokio::time::timeout(WS_SEND_TIMEOUT, ws_tx.send(msg)).await,
        Ok(Ok(()))
    )
}

async fn send_ws_json(ws_tx: &mut SplitSink<WebSocket, Message>, val: &Value) -> bool {
    send_ws_with_timeout(ws_tx, Message::Text(val.to_string().into())).await
}

fn header_notification(
    sid: &str,
    height: u64,
    header_hash: &Hash32,
    header: &lemmarium_protocol::types::BlockHeader,
    finality_cert: &lemmarium_protocol::types::FinalityCert,
) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "lmr_subscription",
        "params": {
            "subscription_id": sid,
            "event": "header",
            "data": {
                "height": u64_str(height),
                "header_hash": hex32(header_hash),
                "header": block_header_to_json(header),
                "finality_cert": finality_cert_to_json(finality_cert),
            }
        }
    })
}

/// Reconcile a lagged header broadcast stream (`P3C-10`, `R2C-11`), including subscribers that
/// started at genesis height `0`, by backfilling up to `MAX_WS_HEADER_BACKFILL` headers or
/// emitting an explicit `event: "lagged"` notification.
fn reconcile_header_lag<F>(
    sid: &str,
    skipped: u64,
    last_sent_header_height: &mut u64,
    latest: u64,
    mut get_header_and_cert: F,
) -> Vec<Value>
where
    F: FnMut(u64) -> Option<(lemmarium_protocol::types::BlockHeader, lemmarium_protocol::types::FinalityCert)>,
{
    let mut frames = Vec::new();
    if latest > *last_sent_header_height {
        let gap = latest.saturating_sub(*last_sent_header_height);
        if gap <= MAX_WS_HEADER_BACKFILL {
            for h in last_sent_header_height.saturating_add(1)..=latest {
                if let Some((hdr, fc)) = get_header_and_cert(h) {
                    let hh = hdr.header_hash();
                    frames.push(header_notification(sid, h, &hh, &hdr, &fc));
                    *last_sent_header_height = h;
                }
            }
        } else {
            frames.push(json!({
                "jsonrpc": "2.0",
                "method": "lmr_subscription",
                "params": {
                    "subscription_id": sid,
                    "event": "lagged",
                    "data": {
                        "skipped": u64_str(skipped),
                        "from_height": u64_str(last_sent_header_height.saturating_add(1)),
                        "latest_height": u64_str(latest),
                    }
                }
            }));
            *last_sent_header_height = latest;
        }
    }
    frames
}

async fn run_ws_session(socket: WebSocket, state: RpcAppState, peer_ip: IpAddr) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    // Dedicated header broadcast channel (`P3C-10`) prevents tx-status bursts from starving header subs!
    let mut header_events = state.node.subscribe_header_events();
    let mut tx_events = state.node.subscribe_events();
    let mut subs: BTreeMap<String, WsSub> = BTreeMap::new();
    let mut last_sent_header_height: u64 = 0;

    let mut last_activity = Instant::now();
    let mut ping_tick = tokio::time::interval(WS_PING_INTERVAL);
    ping_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ping_tick.tick().await; // consume immediate first tick

    loop {
        tokio::select! {
            _ = ping_tick.tick() => {
                if last_activity.elapsed() >= WS_IDLE_TIMEOUT {
                    let _ = send_ws_with_timeout(&mut ws_tx, Message::Close(None)).await;
                    break;
                }
                if !send_ws_with_timeout(&mut ws_tx, Message::Ping(Bytes::new())).await {
                    break;
                }
            }
            inbound = ws_rx.next() => {
                let Some(msg_res) = inbound else { break; };
                let msg = match msg_res {
                    Ok(m) => m,
                    Err(err) => {
                        if err.to_string().to_ascii_lowercase().contains("too long") {
                            let err_env = RpcError::payload_too_large(
                                "WebSocket text frame exceeds 16 KiB limit",
                            )
                            .to_rpc_envelope(Value::Null);
                            let _ = send_ws_json(&mut ws_tx, &err_env).await;
                        }
                        break;
                    }
                };
                last_activity = Instant::now();
                match msg {
                    Message::Text(txt) => {
                        if txt.len() > MAX_WS_TEXT_FRAME_BYTES {
                            let err = RpcError::payload_too_large(
                                "WebSocket text frame exceeds 16 KiB limit",
                            )
                            .to_rpc_envelope(Value::Null);
                            if !send_ws_json(&mut ws_tx, &err).await {
                                break;
                            }
                            continue;
                        }
                        if !state.rate_limiter.allow(peer_ip, 1) {
                            let err = RpcError::rate_limited("WebSocket rate limit exceeded")
                                .to_rpc_envelope(Value::Null);
                            if !send_ws_json(&mut ws_tx, &err).await {
                                break;
                            }
                            continue;
                        }
                        let out_frames = handle_ws_text_frame(
                            &state,
                            &mut subs,
                            &mut last_sent_header_height,
                            txt.as_bytes(),
                        );
                        for frame in out_frames {
                            if !send_ws_json(&mut ws_tx, &frame).await {
                                return;
                            }
                        }
                    }
                    Message::Ping(p) => {
                        if !send_ws_with_timeout(&mut ws_tx, Message::Pong(p)).await {
                            break;
                        }
                    }
                    Message::Close(_) => break,
                    Message::Binary(_) | Message::Pong(_) => {}
                }
            }
            hev = header_events.recv() => {
                match hev {
                    Ok(NodeEvent::FinalizedHeader { height, header_hash, header, finality_cert }) => {
                        if let Some((sid, _)) = subs
                            .iter()
                            .find(|(_, kind)| matches!(kind, WsSub::Headers))
                            && height > last_sent_header_height
                        {
                            let sid = sid.clone();
                            let notif = header_notification(
                                &sid,
                                height,
                                &header_hash,
                                &header,
                                &finality_cert,
                            );
                            if !send_ws_json(&mut ws_tx, &notif).await {
                                return;
                            }
                            last_sent_header_height = height;
                        }
                    }
                    Ok(NodeEvent::TxStatus { .. }) => {}
                    Err(RecvError::Lagged(skipped)) => {
                        // Reconcile header lag cleanly from chain store or emit explicit lag notice (`P3C-10`, `R2C-11`)
                        let header_sid = subs
                            .iter()
                            .find(|(_, kind)| matches!(kind, WsSub::Headers))
                            .map(|(sid, _)| sid.clone());
                        if let Some(sid) = header_sid {
                            let latest = state.node.latest_height();
                            let frames = reconcile_header_lag(
                                &sid,
                                skipped,
                                &mut last_sent_header_height,
                                latest,
                                |h| state.node.get_header_and_cert(h),
                            );
                            for frame in frames {
                                if !send_ws_json(&mut ws_tx, &frame).await {
                                    return;
                                }
                            }
                        }
                    }
                    Err(RecvError::Closed) => break,
                }
            }
            tev = tx_events.recv() => {
                match tev {
                    Ok(NodeEvent::TxStatus { tx_cid, status, included_block, da_confirmed }) => {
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
                            if !send_ws_json(&mut ws_tx, &notif).await {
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
                    Ok(NodeEvent::FinalizedHeader { .. }) => {}
                    Err(RecvError::Lagged(_)) => {
                        // Reconcile subscribed txs against authoritative node state so terminal updates are never lost
                        let tx_subs: Vec<(String, Hash32)> = subs
                            .iter()
                            .filter_map(|(sid, kind)| match kind {
                                WsSub::Tx(c) => Some((sid.clone(), *c)),
                                WsSub::Headers => None,
                            })
                            .collect();
                        let mut to_remove = BTreeSet::new();
                        for (sid, cid) in tx_subs {
                            if let Ok(Some(info)) = state.node.tx_info(&cid) {
                                let notif = json!({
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
                                });
                                if !send_ws_json(&mut ws_tx, &notif).await {
                                    return;
                                }
                                if is_terminal_tx_status(&info.status) {
                                    to_remove.insert(sid);
                                }
                            }
                        }
                        for sid in to_remove {
                            subs.remove(&sid);
                        }
                    }
                    Err(RecvError::Closed) => break,
                }
            }
        }
    }
}

fn handle_ws_text_frame(
    state: &RpcAppState,
    subs: &mut BTreeMap<String, WsSub>,
    last_sent_header_height: &mut u64,
    bytes: &[u8],
) -> Vec<Value> {
    if let Err(err) = prescreen_json_limits(
        bytes,
        MAX_WS_TEXT_FRAME_BYTES,
        MAX_JSON_NODES,
        MAX_JSON_DEPTH,
    ) {
        return vec![err.to_rpc_envelope(Value::Null)];
    }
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
            // Deduplicate `WsSub::Headers`: at most 1 active Headers subscription per connection (`P3C-05`)
            if subs.values().any(|s| matches!(s, WsSub::Headers)) {
                return vec![
                    RpcError::rate_limited(
                        "at most 1 active lmr_subscribeHeaders subscription per connection",
                    )
                    .to_rpc_envelope(id),
                ];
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
                    Ok(0) => {
                        return vec![
                            RpcError::invalid_params("from_height must be >= 1")
                                .to_rpc_envelope(id),
                        ];
                    }
                    Ok(h) => Some(h),
                    Err(e) => return vec![e.to_rpc_envelope(id)],
                },
            };
            let latest = state.node.latest_height();
            let mut backfills = Vec::new();
            if let Some(from_h) = from_h_opt {
                if from_h <= latest {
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
                    *last_sent_header_height = latest;
                } else {
                    *last_sent_header_height = from_h.saturating_sub(1);
                }
            } else {
                *last_sent_header_height = latest;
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
                let hh = hdr.header_hash();
                frames.push(header_notification(&sid, h, &hh, &hdr, &fc));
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

#[cfg(test)]
mod tests {
    use super::*;
    use lemmarium_crypto::{BLS12_381_SIG_LEN, SEED_ALG_BLS12_381, SeedReveal};
    use lemmarium_protocol::types::{BlockHeader, FinalityCert};

    fn dummy_header_and_cert(height: u64) -> (BlockHeader, FinalityCert) {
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
        let fc = FinalityCert {
            round: 0,
            precommits: Vec::new(),
        };
        (hdr, fc)
    }

    #[test]
    fn r2c_11_height_zero_header_lag_backfills_and_emits_lagged() {
        // Case 1: Subscribed at genesis height 0, lagged within backfill cap -> backfills 1..=3
        let mut last_sent = 0u64;
        let frames = reconcile_header_lag("sub_1", 3, &mut last_sent, 3, |h| {
            Some(dummy_header_and_cert(h))
        });
        assert_eq!(frames.len(), 3);
        assert_eq!(last_sent, 3);
        assert_eq!(frames[0]["params"]["event"], "header");
        assert_eq!(frames[0]["params"]["data"]["height"], "1");
        assert_eq!(frames[2]["params"]["data"]["height"], "3");

        // Case 2: Subscribed at genesis height 0, lagged beyond MAX_WS_HEADER_BACKFILL -> emits "lagged"
        let mut last_sent_big = 0u64;
        let latest = MAX_WS_HEADER_BACKFILL + 25;
        let lagged = reconcile_header_lag("sub_2", latest, &mut last_sent_big, latest, |h| {
            Some(dummy_header_and_cert(h))
        });
        assert_eq!(lagged.len(), 1);
        assert_eq!(last_sent_big, latest);
        assert_eq!(lagged[0]["params"]["subscription_id"], "sub_2");
        assert_eq!(lagged[0]["params"]["event"], "lagged");
        assert_eq!(lagged[0]["params"]["data"]["from_height"], "1");
        assert_eq!(
            lagged[0]["params"]["data"]["latest_height"],
            latest.to_string()
        );
        assert_eq!(lagged[0]["params"]["data"]["skipped"], latest.to_string());

        // Case 3: No lag when latest == last_sent (including 0 == 0)
        let mut zero = 0u64;
        let none = reconcile_header_lag("sub_3", 0, &mut zero, 0, |_| None);
        assert!(none.is_empty());
        assert_eq!(zero, 0);
    }
}
