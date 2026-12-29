//! `/lemmarium/wire/1` and `/lemmarium/peerdir/1` protocol handlers, inbound stream dispatcher,
//! authenticated outbound connection management, and dual-topic gossip receiver loops.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use iroh::EndpointId;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh_gossip::{Event, GossipReceiver};
use lemmarium_crypto::{AuthPubKey, NodeId};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::state_leaves::{
    PREFIX_REVOKED, PREFIX_ROSTER_NODE, RosterNodeLeaf, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    PeerHello, StreamStatus, TAG_ARCHIVE_AUDIT_PROOF, TAG_BLOCK_PRECOMMIT, TAG_BLOCK_PREVOTE,
    TAG_BLOCK_PROPOSE, TAG_BLOCK_SHARD_PUSH, TAG_BLOCK_SHARD_SYNC, TAG_COMMITTEE_COMMIT,
    TAG_COMMITTEE_PROPOSE, TAG_COMMITTEE_REVEAL, TAG_DA_PUSH_SOURCE, TAG_DA_RECEIPT,
    TAG_DOUBLE_SIGN_REPORT, TAG_GENESIS_READY, TAG_LEDGER_TX_FORWARD, TAG_NODE_HEARTBEAT,
    TAG_NODE_LEAVE, TAG_REVIEW_CERT, TAG_REVIEW_VOTE, TAG_WANT_BLOCK, TAG_WANT_PROPOSAL,
    TAG_WANT_SOURCE, TAG_WANT_TX_RECORD, WIRE_ALPN,
};
use tokio::sync::{Semaphore, mpsc};

use crate::bft::BftAction;
use crate::p2p::handshake::{
    build_peer_hello, perform_inbound_handshake_checked, perform_outbound_handshake_checked,
};
use crate::p2p::peer_dir::MAX_PEER_DIR_FRAME_BYTES;
use crate::p2p::wire::{
    DEFAULT_STREAM_IO_TIMEOUT, read_frame_budgeted, read_status, write_frame_timeout, write_status,
    write_typed_frame_timeout,
};

use super::{
    LiveP2pNode, NodeInner, PeerSession, archive_da, bft_driver, committee_disputes, s2d_sync,
};

/// Global cap on active authenticated peer connections (`F-06`), reserving `>= 48` slots for
/// on-chain `Roster` peers so unbonded Sybils can never eclipse validators/checkers/archives.
const MAX_ACTIVE_PEERS: usize = 64;
const MAX_UNBONDED_PEERS: usize = 16;
/// Maximum concurrent inbound bidirectional wire streams per authenticated peer (`F-06`).
/// Sized so rapid 45 B `0x7A(HAVE)` bursts on 1000ms WAN links never head-of-line block
/// `WantShard` or BFT votes, while `inbound_bytes_sem` (`128 MiB`) & upload semaphores bound RAM/BW.
const MAX_STREAMS_PER_PEER: usize = 16;
/// Hard bound on `known_endpoints` cache (`F-24`).
pub(super) const MAX_KNOWN_ENDPOINTS: usize = 4096;
/// Bounded decoupled gossip ingress queue capacity & worker concurrency (`F-16`).
const GOSSIP_QUEUE_CAP: usize = 2048;
const GOSSIP_WORKERS: usize = 4;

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

    /// Broadcast an `0x80` tx payload on `TopicId_tx` honoring Lane 0 preemption!
    pub async fn broadcast_tx_gossip(&self, raw_frame_bytes: Vec<u8>) -> Result<(), String> {
        let inflight = self.inner.core.lock().unwrap().s2d.has_active_inflight();
        if inflight {
            self.inner
                .metrics
                .tx_lane0_throttles
                .fetch_add(1, Ordering::Relaxed);
            // Yield bandwidth to Lane 0 active tip shard transfers (`SPEC-01 §0.4 / SPEC-03 §1`)
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        self.inner
            .gossip_tx_tx
            .broadcast(Bytes::from(raw_frame_bytes))
            .await
            .map_err(|e| e.to_string())
    }
}

// ---------------------------------------------------------------------------
// Internal `/lemmarium/wire/1` & `/lemmarium/peerdir/1` ProtocolHandlers
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub(super) struct LemmariumWireHandler {
    pub(super) node: Arc<NodeInner>,
}

impl std::fmt::Debug for LemmariumWireHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LemmariumWireHandler")
            .field("node_id", &hex::encode(&self.node.node_id[..4]))
            .finish()
    }
}

impl ProtocolHandler for LemmariumWireHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let node = self.node.clone();
        let local_hello = make_local_hello(&node);
        let enabled_algs = {
            let core = node.core.lock().unwrap();
            let h = core.store.latest_height() + 1;
            core.store.params_at(h).enabled_sig_algs
        };
        let verified = match perform_inbound_handshake_checked(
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
            Err(_) => {
                node.metrics
                    .handshakes_rejected
                    .fetch_add(1, Ordering::Relaxed);
                conn.close(1u32.into(), b"peer_hello_rejected");
                return Ok(());
            }
        };

        let peer_nid = verified.node_id;
        if !admit_peer_connection(&node, peer_nid, conn.clone()).await {
            node.metrics
                .handshakes_rejected
                .fetch_add(1, Ordering::Relaxed);
            conn.close(2u32.into(), b"peer_limit_reached");
            return Ok(());
        }

        node.metrics.handshakes_ok.fetch_add(1, Ordering::Relaxed);
        let is_roster = is_on_chain_roster_peer(&node, &peer_nid);
        {
            let mut core = node.core.lock().unwrap();
            core.geo.record_rtt(peer_nid, verified.initial_rtt);
            // F-16: Only trust `latest_block` hints from bonded on-chain `Roster` peers, and
            // NEVER populate `archive_peers` from self-asserted `0x40.is_archive`!
            if is_roster {
                core.max_seen_peer_height = core.max_seen_peer_height.max(verified.latest_block);
            }
        }
        insert_known_endpoint_bounded(&node, peer_nid, verified.endpoint_id).await;
        // F-22: Replay our current-round WAL votes to reconnecting current-height witnesses!
        replay_wal_votes_to_peer(node.clone(), peer_nid, conn.clone());

        run_authenticated_connection_loop(node, peer_nid, conn).await;
        Ok(())
    }
}

#[derive(Clone)]
pub(super) struct PeerDirHandler {
    pub(super) node: Arc<NodeInner>,
}

impl std::fmt::Debug for PeerDirHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerDirHandler")
            .field("node_id", &hex::encode(&self.node.node_id[..4]))
            .finish()
    }
}

impl ProtocolHandler for PeerDirHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let node = self.node.clone();
        // F-15: Bound concurrent PeerDir handlers and enforce a strict 3s accept_bi timeout.
        let Ok(_permit) = node.peer_dir_sem.clone().try_acquire_owned() else {
            conn.close(3u32.into(), b"peer_dir_busy");
            return Ok(());
        };
        if let Ok(Ok((mut send, mut recv))) =
            tokio::time::timeout(Duration::from_secs(3), conn.accept_bi()).await
        {
            if let Ok(Ok(raw)) = tokio::time::timeout(
                Duration::from_secs(3),
                recv.read_to_end(MAX_PEER_DIR_FRAME_BYTES),
            )
            .await
            {
                committee_disputes::ingest_peer_dir_batch(&node, &raw).await;
            }
            let roster_ids = snapshot_active_roster_ids(&node);
            let reply = node
                .core
                .lock()
                .unwrap()
                .peer_dir
                .encode_batch_prioritized(MAX_PEER_DIR_FRAME_BYTES, &roster_ids);
            let _ = tokio::time::timeout(Duration::from_secs(3), send.write_all(&reply)).await;
            let _ = send.finish();
        }
        Ok(())
    }
}

pub(super) async fn run_gossip_blk_loop(node: Arc<NodeInner>, mut rx: GossipReceiver) {
    // F-16: Decouple `rx.next()` from verification/sync via a bounded `mpsc(2048)` queue +
    // bounded worker semaphore so heavy sync never stalls gossip reception (`Event::Lagged`).
    let (q_tx, mut q_rx) = mpsc::channel::<Bytes>(GOSSIP_QUEUE_CAP);
    let worker_node = node.clone();
    let worker_task = tokio::spawn(async move {
        let sem = Arc::new(Semaphore::new(GOSSIP_WORKERS));
        while let Some(content) = q_rx.recv().await {
            if worker_node.stopped.load(Ordering::Acquire) {
                break;
            }
            let Ok(permit) = sem.clone().acquire_owned().await else {
                break;
            };
            let n_c = worker_node.clone();
            tokio::spawn(async move {
                let _permit = permit;
                s2d_sync::handle_block_announce_0x82(n_c, &content).await;
            });
        }
    });

    while !node.stopped.load(Ordering::Acquire) {
        let next = tokio::time::timeout(Duration::from_millis(200), rx.next()).await;
        match next {
            Ok(Some(Ok(Event::Received(msg)))) => {
                node.metrics
                    .gossip_blk_received
                    .fetch_add(1, Ordering::Relaxed);
                let _ = q_tx.try_send(msg.content);
            }
            Ok(Some(Ok(Event::Lagged))) => {
                node.metrics
                    .gossip_blk_lagged
                    .fetch_add(1, Ordering::Relaxed);
            }
            Ok(Some(Ok(_))) => {}
            Ok(Some(Err(_))) | Ok(None) => break,
            Err(_) => {}
        }
    }
    drop(q_tx);
    worker_task.abort();
}

pub(super) async fn run_gossip_tx_loop(node: Arc<NodeInner>, mut rx: GossipReceiver) {
    // F-16: Decouple `TopicId_tx` reception from heavy verification / DA promotion via bounded queue.
    let (q_tx, mut q_rx) = mpsc::channel::<Bytes>(GOSSIP_QUEUE_CAP);
    let worker_node = node.clone();
    let worker_task = tokio::spawn(async move {
        let sem = Arc::new(Semaphore::new(GOSSIP_WORKERS));
        while let Some(content) = q_rx.recv().await {
            if worker_node.stopped.load(Ordering::Acquire) {
                break;
            }
            let Ok(permit) = sem.clone().acquire_owned().await else {
                break;
            };
            let n_c = worker_node.clone();
            tokio::spawn(async move {
                let _permit = permit;
                archive_da::handle_gossip_tx_bytes(n_c, &content).await;
            });
        }
    });

    while !node.stopped.load(Ordering::Acquire) {
        let next = tokio::time::timeout(Duration::from_millis(200), rx.next()).await;
        match next {
            Ok(Some(Ok(Event::Received(msg)))) => {
                node.metrics
                    .gossip_tx_received
                    .fetch_add(1, Ordering::Relaxed);
                let _ = q_tx.try_send(msg.content);
            }
            Ok(Some(Ok(Event::Lagged))) => {
                node.metrics
                    .gossip_tx_lagged
                    .fetch_add(1, Ordering::Relaxed);
            }
            Ok(Some(Ok(_))) => {}
            Ok(Some(Err(_))) | Ok(None) => break,
            Err(_) => {}
        }
    }
    drop(q_tx);
    worker_task.abort();
}

fn run_authenticated_connection_loop(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    conn: Connection,
) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
        let peer_stream_sem = Arc::new(Semaphore::new(MAX_STREAMS_PER_PEER));
        let conn_id = conn.stable_id();
        while !node.stopped.load(Ordering::Acquire) {
            // F-06: Bound concurrent streams per authenticated peer (`<= 8`) via QUIC backpressure.
            let Ok(stream_permit) = peer_stream_sem.clone().acquire_owned().await else {
                break;
            };
            let Ok((send, recv)) = conn.accept_bi().await else {
                drop(stream_permit);
                break;
            };
            let node_c = node.clone();
            tokio::spawn(async move {
                let _stream_permit = stream_permit;
                handle_wire_stream(node_c, peer_node_id, send, recv).await;
            });
        }
        // F-06: Remove closed connection entry from `node.peers` on loop exit!
        let mut peers = node.peers.write().await;
        if let Some(sess) = peers.get(&peer_node_id)
            && (sess.conn.stable_id() == conn_id || sess.conn.close_reason().is_some())
        {
            peers.remove(&peer_node_id);
        }
    })
}

async fn handle_wire_stream(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    let (frame, val, _byte_guard) = match read_frame_budgeted(
        &mut recv,
        Duration::from_secs(25),
        &node.inbound_bytes_sem,
    )
    .await
    {
        Ok(x) => x,
        Err(_) => {
            let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            let _ = send.finish();
            return;
        }
    };

    match frame.msg_tag {
        TAG_BLOCK_PROPOSE => {
            bft_driver::handle_block_propose(node, peer_node_id, &val, send).await;
        }
        TAG_BLOCK_PREVOTE => {
            bft_driver::handle_bft_vote(node, &val, false, send).await;
        }
        TAG_BLOCK_PRECOMMIT => {
            bft_driver::handle_bft_vote(node, &val, true, send).await;
        }
        TAG_LEDGER_TX_FORWARD => {
            committee_disputes::handle_ledger_tx_forward(&node, &val, send).await;
        }
        TAG_NODE_HEARTBEAT | TAG_NODE_LEAVE => {
            committee_disputes::handle_node_control(&node, frame.msg_tag, &val, send).await;
        }
        TAG_COMMITTEE_PROPOSE => {
            committee_disputes::handle_committee_propose_stream(node, &val, send).await;
        }
        TAG_COMMITTEE_COMMIT => {
            committee_disputes::handle_committee_commit_stream(node, peer_node_id, &val, send)
                .await;
        }
        TAG_COMMITTEE_REVEAL => {
            committee_disputes::handle_committee_reveal_stream(node, peer_node_id, &val, send)
                .await;
        }
        TAG_REVIEW_VOTE => {
            committee_disputes::handle_review_vote_stream(node, &val, send).await;
        }
        TAG_REVIEW_CERT => {
            committee_disputes::handle_review_cert_stream(&node, &val, send).await;
        }
        TAG_GENESIS_READY => {
            committee_disputes::handle_genesis_ready_stream(&node, &val, send).await;
        }
        TAG_WANT_PROPOSAL => {
            bft_driver::handle_want_proposal(&node, peer_node_id, &val, send).await;
        }
        TAG_DOUBLE_SIGN_REPORT => {
            bft_driver::handle_double_sign_report(&node, &val, send).await;
        }
        TAG_WANT_TX_RECORD => {
            archive_da::handle_want_tx_record_0x70(&node, &val, send).await;
        }
        TAG_WANT_SOURCE => {
            archive_da::handle_want_source_0x72(&node, &val, send).await;
        }
        TAG_ARCHIVE_AUDIT_PROOF => {
            archive_da::handle_archive_audit_proof_0x76(&node, &val, send).await;
        }
        TAG_DA_PUSH_SOURCE => {
            archive_da::handle_da_push_0x77(node, &val, send).await;
        }
        TAG_DA_RECEIPT => {
            archive_da::handle_da_receipt_0x78(&node, &val, send).await;
        }
        TAG_WANT_BLOCK => {
            s2d_sync::handle_want_block_0x74(&node, peer_node_id, &val, send).await;
        }
        TAG_BLOCK_SHARD_PUSH => {
            s2d_sync::handle_shard_push_0x79(node, peer_node_id, &val, send).await;
        }
        TAG_BLOCK_SHARD_SYNC => {
            s2d_sync::handle_want_shard_0x7a(node, peer_node_id, &val, send).await;
        }
        _ => {
            let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            let _ = send.finish();
        }
    }
}

fn make_local_hello(node: &NodeInner) -> PeerHello {
    let (latest_block, latest_block_hash) = {
        let core = node.core.lock().unwrap();
        let h = core.store.latest_height();
        let meta = core.store.block_meta(h).expect("meta exists");
        (h, meta.header_hash)
    };
    let nonce = node.nonce_counter.fetch_add(1, Ordering::Relaxed);
    build_peer_hello(
        node.network,
        node.genesis_hash,
        latest_block,
        latest_block_hash,
        node.is_archive,
        &node.auth_keypair,
        node.endpoint_id,
        nonce,
    )
}

pub(super) fn is_node_revoked_local(node: &NodeInner, nid: &NodeId) -> bool {
    let core = node.core.lock().unwrap();
    core.store
        .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_REVOKED, nid))
        .is_some()
}

pub(super) fn snapshot_active_roster_ids(node: &NodeInner) -> BTreeSet<NodeId> {
    let core = node.core.lock().unwrap();
    let h_next = core.store.latest_height() + 1;
    bft_driver::resolve_effective_pre_roster(&core.store, h_next)
        .map(|r| r.into_keys().collect())
        .unwrap_or_default()
}

pub(super) fn is_on_chain_roster_peer(node: &NodeInner, nid: &NodeId) -> bool {
    let core = node.core.lock().unwrap();
    let h_next = core.store.latest_height() + 1;
    // Fast O(1) point lookup for the 99.9999% non-recovery path (avoids decoding entire
    // `historical_rosters` CBOR blob on every `WantShard` / `0x74` / `0x40`!).
    if core.store.recovery_for_block(h_next).is_none() {
        return core
            .store
            .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_ROSTER_NODE, nid))
            .is_some();
    }
    bft_driver::resolve_effective_pre_roster(&core.store, h_next)
        .is_some_and(|r| r.contains_key(nid))
}

pub(super) fn lookup_roster_pk(node: &NodeInner, nid: &NodeId) -> Option<AuthPubKey> {
    let core = node.core.lock().unwrap();
    let h_next = core.store.latest_height() + 1;
    if core.store.recovery_for_block(h_next).is_none() {
        let raw = core
            .store
            .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_ROSTER_NODE, nid))?;
        return RosterNodeLeaf::decode_canonical(&raw)
            .ok()
            .map(|leaf| leaf.auth_pubkey);
    }
    let roster = bft_driver::resolve_effective_pre_roster(&core.store, h_next)?;
    roster.get(nid).map(|leaf| leaf.auth_pubkey.clone())
}

pub(super) async fn insert_known_endpoint_bounded(
    node: &NodeInner,
    peer_nid: NodeId,
    ep_id: EndpointId,
) {
    let mut known = node.known_endpoints.write().await;
    if known.contains_key(&peer_nid) || known.len() < MAX_KNOWN_ENDPOINTS {
        known.insert(peer_nid, ep_id);
        return;
    }
    let roster_ids = snapshot_active_roster_ids(node);
    if !roster_ids.contains(&peer_nid) {
        return;
    }
    if let Some(victim) = known
        .keys()
        .find(|id| !roster_ids.contains(*id))
        .copied()
    {
        known.remove(&victim);
        known.insert(peer_nid, ep_id);
    }
}

async fn admit_peer_connection(node: &NodeInner, peer_nid: NodeId, conn: Connection) -> bool {
    let roster_ids = snapshot_active_roster_ids(node);
    let is_roster = roster_ids.contains(&peer_nid);
    let mut peers = node.peers.write().await;
    peers.retain(|_, sess| sess.conn.close_reason().is_none());

    if let Some(sess) = peers.get_mut(&peer_nid) {
        if sess.conn.close_reason().is_some() {
            sess.conn = conn;
        }
        return true;
    }
    if !is_roster {
        let unbonded = peers
            .keys()
            .filter(|id| !roster_ids.contains(*id))
            .count();
        if unbonded >= MAX_UNBONDED_PEERS || peers.len() >= MAX_ACTIVE_PEERS {
            return false;
        }
    } else if peers.len() >= MAX_ACTIVE_PEERS {
        let Some(victim) = peers
            .keys()
            .find(|id| !roster_ids.contains(*id))
            .copied()
        else {
            return false;
        };
        if let Some(removed) = peers.remove(&victim) {
            removed.conn.close(2u32.into(), b"peer_slot_reclaimed");
        }
    }
    peers.insert(peer_nid, PeerSession { conn });
    true
}

/// F-22: Replay current-round WAL prevote/precommit votes to a reconnecting witness peer at
/// the current BFT height so partitions/restarts recover quorum without waiting for timeout.
fn replay_wal_votes_to_peer(node: Arc<NodeInner>, peer_nid: NodeId, conn: Connection) {
    let votes: Vec<(u8, lemmarium_protocol::types::Vote)> = {
        let core = node.core.lock().unwrap();
        if !core.bft.cfg.witnesses.contains(&peer_nid) {
            return;
        }
        core.bft
            .replay_wal_votes_for_current_round(&core.wal)
            .into_iter()
            .filter_map(|act| match act {
                BftAction::BroadcastPrevote(v) => Some((TAG_BLOCK_PREVOTE, v)),
                BftAction::BroadcastPrecommit(v) => Some((TAG_BLOCK_PRECOMMIT, v)),
                _ => None,
            })
            .collect()
    };
    if votes.is_empty() {
        return;
    }
    tokio::spawn(async move {
        for (tag, v) in votes {
            let _ = send_one_way_typed_timeout(&conn, tag, &v, Duration::from_secs(3)).await;
        }
    });
}

pub(super) async fn get_or_connect_peer(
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
    if let Some(sess) = node.peers.read().await.get(&peer_node_id)
        && sess.conn.close_reason().is_none()
    {
        return Ok(sess.conn.clone());
    }
    let ep_id = match explicit_ep {
        Some(e) => e,
        None => *node
            .known_endpoints
            .read()
            .await
            .get(&peer_node_id)
            .ok_or_else(|| "unknown peer EndpointId".to_string())?,
    };
    let conn = tokio::time::timeout(
        Duration::from_secs(5),
        node.endpoint.connect(ep_id, WIRE_ALPN),
    )
    .await
    .map_err(|_| "connect timeout".to_string())?
    .map_err(|e| e.to_string())?;

    let local_hello = make_local_hello(&node);
    let enabled_algs = {
        let core = node.core.lock().unwrap();
        let h = core.store.latest_height() + 1;
        core.store.params_at(h).enabled_sig_algs
    };
    let verified = perform_outbound_handshake_checked(
        &conn,
        &local_hello,
        node.network,
        &node.genesis_hash,
        &enabled_algs,
        |nid| lookup_roster_pk(&node, nid),
        |nid| is_node_revoked_local(&node, nid),
    )
    .await
    .map_err(|e| {
        node.metrics
            .handshakes_rejected
            .fetch_add(1, Ordering::Relaxed);
        conn.close(1u32.into(), b"outbound_hello_failed");
        e.to_string()
    })?;

    if verified.node_id != peer_node_id {
        conn.close(1u32.into(), b"node_id_mismatch");
        return Err("peer NodeId mismatch after 0x40".into());
    }
    if !admit_peer_connection(&node, peer_node_id, conn.clone()).await {
        conn.close(2u32.into(), b"peer_limit_reached");
        return Err("peer connection table full".into());
    }

    node.metrics.handshakes_ok.fetch_add(1, Ordering::Relaxed);
    let is_roster = is_on_chain_roster_peer(&node, &peer_node_id);
    {
        let mut core = node.core.lock().unwrap();
        core.geo.record_rtt(peer_node_id, verified.initial_rtt);
        if is_roster {
            core.max_seen_peer_height = core.max_seen_peer_height.max(verified.latest_block);
        }
    }
    replay_wal_votes_to_peer(node.clone(), peer_node_id, conn.clone());

    // Spawn inbound stream accept loop on this outbound connection as well (symmetric QUIC reuse!)
    let node_c = node.clone();
    let conn_c = conn.clone();
    tokio::spawn(async move {
        run_authenticated_connection_loop(node_c, peer_node_id, conn_c).await;
    });

    Ok(conn)
}

pub(super) async fn send_one_way_typed<T: CanonicalCbor>(
    conn: &Connection,
    msg_tag: u8,
    value: &T,
) -> Result<StreamStatus, String> {
    send_one_way_typed_timeout(conn, msg_tag, value, DEFAULT_STREAM_IO_TIMEOUT).await
}

pub(super) async fn send_one_way_typed_timeout<T: CanonicalCbor>(
    conn: &Connection,
    msg_tag: u8,
    value: &T,
    timeout: Duration,
) -> Result<StreamStatus, String> {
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
