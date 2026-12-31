//! Outbound peer connection pool, session admission/eviction, and typed one-way wire senders.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use iroh::EndpointId;
use iroh::endpoint::Connection;
use lemmarium_crypto::NodeId;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::types::{StreamStatus, WIRE_ALPN};
use tokio::sync::{RwLock, Semaphore};

use crate::p2p::direct_path::ensure_direct_path_before_send;
use crate::p2p::handshake::{HandshakeError, perform_outbound_handshake_checked};
use crate::p2p::wire::{
    DEFAULT_STREAM_IO_TIMEOUT, ROSTER_PEER_INBOUND_BUDGET_KIB, UNBONDED_PEER_INBOUND_BUDGET_KIB,
    WireIoError, read_status, write_frame_timeout, write_typed_frame_timeout,
};

use super::inbound::run_authenticated_connection_loop;
use super::{
    AdmittedPeerLimits, MAX_ACTIVE_PEERS, MAX_STREAMS_PER_PEER, MAX_UNBONDED_PEERS,
    SIMULTANEOUS_DIAL_WINDOW, insert_known_endpoint_bounded, is_handshake_protocol_violation,
    is_node_revoked_local, is_on_chain_roster_peer, lookup_roster_pk, make_local_hello,
    refresh_session_byte_sem_on_replace, replay_wal_votes_to_peer,
    select_eviction_victim_for_arrival, snapshot_active_roster_ids,
};
use super::super::{LiveP2pNode, NodeInner, PeerSession, committee_disputes};

pub(super) async fn remove_peer_if_matching_in_map(
    peers: &RwLock<HashMap<NodeId, PeerSession>>,
    peer_nid: &NodeId,
    dead_conn_stable_id: usize,
) -> bool {
    let mut peers = peers.write().await;
    if let Some(sess) = peers.get(peer_nid)
        && (sess.conn.stable_id() == dead_conn_stable_id || sess.conn.close_reason().is_some())
    {
        peers.remove(peer_nid);
        return true;
    }
    false
}

/// Remove `peer_nid` from `node.peers` ONLY if the currently registered `PeerSession` still
/// holds `dead_conn_stable_id` (or is already closed), so a dying superseded connection can
/// never evict a freshly reconnected live `PeerSession` (`R3A-03`).
/// Records a soft `record_disconnect_or_dead` once when a live session unexpectedly dies.
pub(in crate::p2p::node) async fn remove_peer_if_matching(
    node: &NodeInner,
    peer_nid: &NodeId,
    dead_conn_stable_id: usize,
) {
    let removed =
        remove_peer_if_matching_in_map(&node.peers, peer_nid, dead_conn_stable_id).await;
    if removed && !node.stopped.load(Ordering::Acquire) {
        let is_roster = is_on_chain_roster_peer(node, peer_nid);
        let now_ms = committee_disputes::current_unix_ms();
        let mut core = node.core.lock().unwrap();
        core.peer_dir.touch_last_seen(peer_nid, now_ms);
        core.peer_scores
            .record_disconnect_or_dead(*peer_nid, is_roster, Instant::now());
    }
}

impl LiveP2pNode {
    /// Send an arbitrary raw frame (`msg_tag`, canonical CBOR bytes) over `/lemmarium/wire/1`
    /// and read back the single-byte `StreamStatus` (used by adversarial wire hardening tests).
    pub async fn send_raw_wire_frame_to_peer(
        &self,
        peer_node_id: NodeId,
        msg_tag: u8,
        cbor_payload: Vec<u8>,
    ) -> Result<StreamStatus, String> {
        let conn = get_or_connect_peer(self.inner.clone(), peer_node_id, None).await?;
        ensure_direct_path_before_send(&conn)?;
        let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
        write_frame_timeout(&mut send, msg_tag, cbor_payload, Duration::from_secs(5))
            .await
            .map_err(|e| e.to_string())?;
        send.finish().map_err(|e| e.to_string())?;
        read_status(&mut recv, Duration::from_secs(5))
            .await
            .map_err(|e| e.to_string())
    }

    /// Register a peer's `NodeId -> EndpointId` mapping without eagerly opening a QUIC connection
    /// (allows sparse `K`-peer overlays while letting dynamically VRF-elected witnesses dial each
    /// other on demand via `get_or_connect_peer`).
    pub async fn register_known_endpoint(&self, peer_node_id: NodeId, peer_ep: EndpointId) {
        insert_known_endpoint_bounded(&self.inner, peer_node_id, peer_ep).await;
    }

    /// Register a peer's `NodeId -> EndpointId` mapping and eagerly establish an authenticated
    /// Stream 0 `0x40 PEER_HELLO` `/lemmarium/wire/1` connection.
    pub async fn connect_peer(
        &self,
        peer_node_id: NodeId,
        peer_ep: EndpointId,
    ) -> Result<(), String> {
        insert_known_endpoint_bounded(&self.inner, peer_node_id, peer_ep).await;
        get_or_connect_peer(self.inner.clone(), peer_node_id, Some(peer_ep))
            .await
            .map(|_| ())
    }
}

pub(super) async fn admit_peer_connection(
    node: &NodeInner,
    peer_nid: NodeId,
    conn: Connection,
    is_inbound: bool,
) -> Option<AdmittedPeerLimits> {
    let roster_ids = snapshot_active_roster_ids(node);
    let is_roster = roster_ids.contains(&peer_nid);
    let peer_byte_cap_kib = if is_roster {
        ROSTER_PEER_INBOUND_BUDGET_KIB
    } else {
        UNBONDED_PEER_INBOUND_BUDGET_KIB
    };
    let mut peers = node.peers.write().await;
    let mut dead_swept: Vec<NodeId> = Vec::new();
    peers.retain(|id, sess| {
        if *id != peer_nid && sess.conn.close_reason().is_some() {
            dead_swept.push(*id);
            false
        } else {
            true
        }
    });
    if !dead_swept.is_empty() && !node.stopped.load(Ordering::Acquire) {
        let mut core = node.core.lock().unwrap();
        let now = Instant::now();
        for dead_id in dead_swept {
            core.peer_scores
                .record_disconnect_or_dead(dead_id, roster_ids.contains(&dead_id), now);
        }
    }

    if let Some(sess) = peers.get_mut(&peer_nid) {
        if sess.conn.close_reason().is_some() {
            sess.conn = conn;
            sess.connected_at = Instant::now();
            sess.is_inbound = is_inbound;
            refresh_session_byte_sem_on_replace(sess, is_roster);
            return Some(AdmittedPeerLimits {
                stream_sem: sess.stream_sem.clone(),
                byte_sem: sess.byte_sem.clone(),
                byte_sem_is_roster: sess.byte_sem_is_roster.clone(),
            });
        }
        // R2A-02: Strict `<= 1` live connection per `NodeId` ALWAYS!
        // 1. Within a brief simultaneous-dial window (`< 3s`) with opposing directions, apply a
        //    symmetric deterministic tie-break so both peers converge on the exact same connection.
        if sess.is_inbound != is_inbound
            && sess.connected_at.elapsed() < SIMULTANEOUS_DIAL_WINDOW
        {
            let new_wins = (node.node_id < peer_nid) == is_inbound;
            if new_wins {
                sess.conn.close(2u32.into(), b"duplicate_peer_conn");
                sess.conn = conn;
                sess.connected_at = Instant::now();
                sess.is_inbound = is_inbound;
                refresh_session_byte_sem_on_replace(sess, is_roster);
                return Some(AdmittedPeerLimits {
                    stream_sem: sess.stream_sem.clone(),
                    byte_sem: sess.byte_sem.clone(),
                    byte_sem_is_roster: sess.byte_sem_is_roster.clone(),
                });
            }
            conn.close(2u32.into(), b"duplicate_peer_conn");
            return None;
        }
        // 2. Outside the 3s churn cooldown, a freshly `0x40`-authenticated connection from the
        //    same `NodeId` supersedes a stale/half-open zombie connection (crash-restart, NAT
        //    rebinding, or WAN partition heal) while strictly keeping `<= 1` live connection and
        //    reusing/refreshing the per-`NodeId` `stream_sem` and `byte_sem`!
        if sess.connected_at.elapsed() >= SIMULTANEOUS_DIAL_WINDOW {
            sess.conn.close(2u32.into(), b"superseded_by_reconnect");
            sess.conn = conn;
            sess.connected_at = Instant::now();
            sess.is_inbound = is_inbound;
            refresh_session_byte_sem_on_replace(sess, is_roster);
            return Some(AdmittedPeerLimits {
                stream_sem: sess.stream_sem.clone(),
                byte_sem: sess.byte_sem.clone(),
                byte_sem_is_roster: sess.byte_sem_is_roster.clone(),
            });
        }
        // Duplicate-connection churn cooldown hit (same-direction reconnect within `< 3s`).
        drop(peers);
        if is_inbound {
            node.core
                .lock()
                .unwrap()
                .peer_scores
                .record_churn(peer_nid, is_roster, Instant::now());
        }
        conn.close(2u32.into(), b"duplicate_peer_conn");
        return None;
    }
    let is_protected_witness = {
        let core = node.core.lock().unwrap();
        committee_disputes::active_protected_witnesses(&core).contains(&peer_nid)
    };
    let is_privileged = is_roster || is_protected_witness;
    if !is_privileged {
        let unbonded = peers
            .keys()
            .filter(|id| !roster_ids.contains(*id))
            .count();
        if unbonded >= MAX_UNBONDED_PEERS || peers.len() >= MAX_ACTIVE_PEERS {
            conn.close(2u32.into(), b"peer_limit_reached");
            return None;
        }
    } else if peers.len() >= MAX_ACTIVE_PEERS {
        let connected_ids: Vec<NodeId> = peers.keys().copied().collect();
        let victim_opt = {
            let mut core = node.core.lock().unwrap();
            let protected_witnesses = committee_disputes::active_protected_witnesses(&core);
            select_eviction_victim_for_arrival(
                &mut core.peer_scores,
                &connected_ids,
                peer_nid,
                is_roster,
                &protected_witnesses,
                &roster_ids,
                Instant::now(),
            )
        };
        let Some(victim) = victim_opt else {
            conn.close(2u32.into(), b"peer_limit_reached");
            return None;
        };
        if let Some(removed) = peers.remove(&victim) {
            removed.conn.close(2u32.into(), b"peer_slot_reclaimed");
        }
    }
    let stream_sem = Arc::new(Semaphore::new(MAX_STREAMS_PER_PEER));
    let byte_sem = Arc::new(Semaphore::new(peer_byte_cap_kib));
    let byte_sem_is_roster = Arc::new(AtomicBool::new(is_roster));
    peers.insert(
        peer_nid,
        PeerSession {
            conn,
            connected_at: Instant::now(),
            is_inbound,
            stream_sem: stream_sem.clone(),
            byte_sem: byte_sem.clone(),
            byte_sem_is_roster: byte_sem_is_roster.clone(),
        },
    );
    Some(AdmittedPeerLimits {
        stream_sem,
        byte_sem,
        byte_sem_is_roster,
    })
}

pub(in crate::p2p::node) async fn get_or_connect_peer(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    explicit_ep: Option<EndpointId>,
) -> Result<Connection, String> {
    if peer_node_id == node.node_id {
        return Err("cannot connect to self".into());
    }
    if is_node_revoked_local(&node, &peer_node_id) {
        return Err("peer is revoked on-chain".into());
    }
    let live_connected_peers = {
        let guard = node.peers.read().await;
        if let Some(sess) = guard.get(&peer_node_id)
            && sess.conn.close_reason().is_none()
        {
            return Ok(sess.conn.clone());
        }
        guard
            .values()
            .filter(|sess| sess.conn.close_reason().is_none())
            .count()
    };
    let ep_id = match explicit_ep {
        Some(e) => e,
        None => *node
            .known_endpoints
            .read()
            .await
            .get(&peer_node_id)
            .ok_or_else(|| "unknown peer EndpointId".to_string())?,
    };
    // Skip automatic outbound dials to non-witness peers in active cooldown or hard ban;
    // NEVER block explicit operator `connect_peer` (`explicit_ep.is_some()`), active witnesses,
    // or soft-cooldown recovery when live connected peers dropped below the starvation floor (< 3)!
    if explicit_ep.is_none() {
        let blocked_by_score = {
            let core = node.core.lock().unwrap();
            let is_active_witness =
                committee_disputes::active_protected_witnesses(&core).contains(&peer_node_id);
            if is_active_witness {
                false
            } else {
                let now = Instant::now();
                core.peer_scores.should_block_outbound_dial(
                    &peer_node_id,
                    Some(&ep_id),
                    live_connected_peers,
                    now,
                )
            }
        };
        if blocked_by_score {
            return Err("peer in dial cooldown or hard-banned".into());
        }
    }
    let conn = match tokio::time::timeout(
        Duration::from_secs(8),
        node.endpoint.connect(ep_id, WIRE_ALPN),
    )
    .await
    {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => return Err(e.to_string()),
        Err(_) => {
            let is_roster = is_on_chain_roster_peer(&node, &peer_node_id);
            node.core
                .lock()
                .unwrap()
                .peer_scores
                .record_timeout(peer_node_id, is_roster, Instant::now());
            return Err("connect timeout".to_string());
        }
    };

    let local_hello = make_local_hello(&node);
    let enabled_algs = {
        let core = node.core.lock().unwrap();
        let h = core.store.latest_height() + 1;
        core.store.params_at(h).enabled_sig_algs
    };
    let verified = match perform_outbound_handshake_checked(
        &conn,
        &local_hello,
        node.network,
        &node.genesis_hash,
        &enabled_algs,
        |nid| lookup_roster_pk(&node, nid),
        |nid| is_node_revoked_local(&node, nid),
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            // R2A-02 simultaneous-dial convergence: if the remote closed our losing outbound
            // connection mid-handshake because its winning inbound connection is already live
            // in `node.peers`, reuse that winning connection cleanly without error or penalty!
            if matches!(e, HandshakeError::Io(_))
                && let Some(sess) = node.peers.read().await.get(&peer_node_id)
                && sess.conn.close_reason().is_none()
            {
                conn.close(2u32.into(), b"duplicate_peer_conn");
                return Ok(sess.conn.clone());
            }
            node.metrics
                .handshakes_rejected
                .fetch_add(1, Ordering::Relaxed);
            let is_roster = is_on_chain_roster_peer(&node, &peer_node_id);
            let now = Instant::now();
            if is_handshake_protocol_violation(&e) {
                node.core
                    .lock()
                    .unwrap()
                    .peer_scores
                    .record_protocol_violation(peer_node_id, Some(ep_id), is_roster, now);
            } else if matches!(e, HandshakeError::Io(WireIoError::Timeout)) {
                node.core
                    .lock()
                    .unwrap()
                    .peer_scores
                    .record_timeout(peer_node_id, is_roster, now);
            }
            conn.close(1u32.into(), b"outbound_hello_failed");
            return Err(e.to_string());
        }
    };

    if verified.node_id != peer_node_id {
        conn.close(1u32.into(), b"node_id_mismatch");
        return Err("peer NodeId mismatch after 0x40".into());
    }
    let Some(limits) = admit_peer_connection(&node, peer_node_id, conn.clone(), false).await
    else {
        // R2A-02: If a simultaneous dial lost tie-break to an inbound connection (or an inbound
        // winner is finishing its 0x40 handshake milliseconds later), seamlessly reuse it!
        for attempt in 0..5u8 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            if let Some(sess) = node.peers.read().await.get(&peer_node_id)
                && sess.conn.close_reason().is_none()
            {
                return Ok(sess.conn.clone());
            }
        }
        return Err("peer connection table full".into());
    };

    node.metrics.handshakes_ok.fetch_add(1, Ordering::Relaxed);
    let is_roster = is_on_chain_roster_peer(&node, &peer_node_id);
    {
        let mut core = node.core.lock().unwrap();
        let now = Instant::now();
        core.geo.record_rtt(peer_node_id, verified.initial_rtt);
        core.peer_scores.record_rtt_sample(
            peer_node_id,
            is_roster,
            verified.initial_rtt.as_secs_f64() * 1_000.0,
            now,
        );
        if is_roster {
            core.max_seen_peer_height = core.max_seen_peer_height.max(verified.latest_block);
        }
    }
    replay_wal_votes_to_peer(node.clone(), peer_node_id, conn.clone());
    // Trigger an immediate one-shot `/lemmarium/peerdir/1` sync with the newly connected peer
    // so star topologies built around a single public entrypoint learn peer records in < 1s.
    {
        let node_pd = node.clone();
        tokio::spawn(async move {
            committee_disputes::sync_peer_directory_with_single_peer(node_pd, ep_id).await;
        });
    }

    // Spawn inbound stream accept loop on this outbound connection as well (symmetric QUIC reuse!)
    let node_c = node.clone();
    let conn_c = conn.clone();
    tokio::spawn(async move {
        run_authenticated_connection_loop(
            node_c,
            peer_node_id,
            conn_c,
            limits.stream_sem,
            limits.byte_sem,
            limits.byte_sem_is_roster,
        )
        .await;
    });

    Ok(conn)
}

pub(in crate::p2p::node) async fn send_one_way_typed<T: CanonicalCbor>(
    conn: &Connection,
    msg_tag: u8,
    value: &T,
) -> Result<StreamStatus, String> {
    send_one_way_typed_timeout(conn, msg_tag, value, DEFAULT_STREAM_IO_TIMEOUT).await
}

pub(in crate::p2p::node) async fn send_one_way_typed_timeout<T: CanonicalCbor>(
    conn: &Connection,
    msg_tag: u8,
    value: &T,
    timeout: Duration,
) -> Result<StreamStatus, String> {
    ensure_direct_path_before_send(conn)?;
    tokio::time::timeout(timeout, async {
        let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
        write_typed_frame_timeout(&mut send, msg_tag, value, timeout)
            .await
            .map_err(|e| e.to_string())?;
        send.finish().map_err(|e| e.to_string())?;
        read_status(&mut recv, timeout)
            .await
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "Timeout".to_string())?
}
