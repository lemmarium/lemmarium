//! `/lemmarium/wire/1` and `/lemmarium/peerdir/1` protocol handlers, inbound stream dispatcher,
//! authenticated outbound connection management, and dual-topic gossip receiver loops.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::StreamExt;
use iroh::EndpointId;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh_gossip::{Event, GossipReceiver};
use lemmarium_crypto::{AuthPubKey, Hash32, NodeId};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::state_leaves::{
    PREFIX_REVOKED, PREFIX_ROSTER_NODE, RosterNodeLeaf, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    BlockPropose, BlockShardPush, CommitteePropose, PeerHello, StreamStatus,
    TAG_ARCHIVE_AUDIT_PROOF, TAG_BLOCK_FINALIZED_ANNOUNCE, TAG_BLOCK_PRECOMMIT, TAG_BLOCK_PREVOTE,
    TAG_BLOCK_PROPOSE, TAG_BLOCK_RESPONSE, TAG_BLOCK_SHARD_PUSH, TAG_BLOCK_SHARD_SYNC,
    TAG_COMMITTEE_COMMIT, TAG_COMMITTEE_CONFIRM, TAG_COMMITTEE_PROPOSE, TAG_COMMITTEE_REJECT,
    TAG_COMMITTEE_REVEAL, TAG_DA_PUSH_SOURCE, TAG_DA_RECEIPT, TAG_DOUBLE_SIGN_REPORT,
    TAG_GENESIS_READY, TAG_LEDGER_TX_FORWARD, TAG_NODE_HEARTBEAT, TAG_NODE_LEAVE, TAG_PEER_HELLO,
    TAG_REVIEW_CERT, TAG_REVIEW_VOTE, TAG_SOURCE_RESPONSE, TAG_TX_RECORD_RESPONSE, TAG_WANT_BLOCK,
    TAG_WANT_PROPOSAL, TAG_WANT_SOURCE, TAG_WANT_TX_RECORD, WIRE_ALPN,
};
use tokio::sync::{RwLock, Semaphore, mpsc};

use crate::bft::BftAction;
use crate::p2p::handshake::{
    build_peer_hello, perform_inbound_handshake_checked_budgeted,
    perform_outbound_handshake_checked,
};
use crate::p2p::peer_dir::MAX_PEER_DIR_FRAME_BYTES;
use crate::p2p::wire::{
    DEFAULT_STREAM_IO_TIMEOUT, ROSTER_PEER_INBOUND_BUDGET_KIB, UNBONDED_PEER_INBOUND_BUDGET_KIB,
    WireIoError, read_frame_budgeted_checked, read_status, write_frame_timeout, write_status,
    write_typed_frame_timeout,
};

use super::{
    LiveP2pNode, NodeInner, PeerSession, archive_da, bft_driver, committee_disputes, s2d_sync,
};

/// Global cap on active authenticated peer connections (`F-06`), reserving `>= 48` slots for
/// on-chain `Roster` peers so unbonded Sybils can never eclipse validators/checkers/archives.
const MAX_ACTIVE_PEERS: usize = 64;
const MAX_UNBONDED_PEERS: usize = 16;
/// Maximum concurrent inbound bidirectional wire streams per authenticated peer (`F-06`, `R2A-02`).
/// Sized so rapid 45 B `0x7A(HAVE)` bursts on 1000ms WAN links never head-of-line block
/// `WantShard` or BFT votes, while isolated Roster/Unbonded byte budgets & upload semaphores bound RAM/BW.
const MAX_STREAMS_PER_PEER: usize = 16;
/// Tie-break window for simultaneous inbound+outbound dials between the same pair of peers (`R2A-02`).
const SIMULTANEOUS_DIAL_WINDOW: Duration = Duration::from_secs(3);
/// Maximum concurrent in-flight pre-authentication handshakes per QUIC `EndpointId` (`R3A-02`).
const MAX_CONCURRENT_HANDSHAKES_PER_EP: usize = 2;
/// Unbonded peer maximum inbound wire frame size (`320 KiB`, `R2A-03`).
const MAX_UNBONDED_INBOUND_FRAME_BYTES: usize = 320 * 1024;
/// Hard bound on `known_endpoints` cache (`F-24`).
pub(super) const MAX_KNOWN_ENDPOINTS: usize = 4096;
/// Bounded decoupled gossip ingress queue capacity & worker concurrency (`F-16`).
const GOSSIP_QUEUE_CAP: usize = 2048;
const GOSSIP_WORKERS: usize = 4;

/// RAII guard bounding concurrent in-flight pre-authentication handshakes per `EndpointId` (`R3A-02`).
struct EndpointHandshakeGuard<'a> {
    map: &'a StdMutex<BTreeMap<EndpointId, usize>>,
    ep: EndpointId,
}

impl Drop for EndpointHandshakeGuard<'_> {
    fn drop(&mut self) {
        let mut counts = self.map.lock().unwrap();
        if let Some(c) = counts.get_mut(&self.ep) {
            if *c <= 1 {
                counts.remove(&self.ep);
            } else {
                *c -= 1;
            }
        }
    }
}

fn acquire_endpoint_handshake_slot<'a>(
    map: &'a StdMutex<BTreeMap<EndpointId, usize>>,
    ep: EndpointId,
    max_concurrent: usize,
) -> Option<EndpointHandshakeGuard<'a>> {
    let mut counts = map.lock().unwrap();
    let cur = counts.entry(ep).or_insert(0);
    if *cur < max_concurrent {
        *cur += 1;
        Some(EndpointHandshakeGuard { map, ep })
    } else {
        None
    }
}

/// Per-peer limits returned when a connection is admitted into `node.peers`.
struct AdmittedPeerLimits {
    stream_sem: Arc<Semaphore>,
    byte_sem: Arc<Semaphore>,
    byte_sem_is_roster: Arc<AtomicBool>,
}

/// Dynamically upgrade an existing per-peer inbound byte semaphore from `2 MiB` (unbonded)
/// to `8 MiB` (Roster) exactly once when a peer is promoted onto the on-chain `Roster` (`R3A-04`).
fn maybe_upgrade_peer_byte_sem_for_roster(
    peer_byte_sem: &Semaphore,
    byte_sem_is_roster: &AtomicBool,
    is_roster: bool,
) -> bool {
    if is_roster
        && byte_sem_is_roster
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        peer_byte_sem
            .add_permits(ROSTER_PEER_INBOUND_BUDGET_KIB - UNBONDED_PEER_INBOUND_BUDGET_KIB);
        return true;
    }
    false
}

/// Refresh `sess.byte_sem` + `sess.byte_sem_is_roster` when replacing `sess.conn` (`R3A-04`):
/// - Promotion (`is_roster && !was_roster`): atomically add `+6144 KiB` permits (`2 MiB -> 8 MiB`).
/// - Demotion (`!is_roster && was_roster`): allocate a fresh `2 MiB` semaphore + `AtomicBool(false)`
///   so exited/slashed nodes never retain an `8 MiB` per-peer budget across reconnects.
fn refresh_session_byte_sem_on_replace(sess: &mut PeerSession, is_roster: bool) {
    if is_roster {
        maybe_upgrade_peer_byte_sem_for_roster(&sess.byte_sem, &sess.byte_sem_is_roster, true);
    } else if sess.byte_sem_is_roster.load(Ordering::Acquire) {
        sess.byte_sem = Arc::new(Semaphore::new(UNBONDED_PEER_INBOUND_BUDGET_KIB));
        sess.byte_sem_is_roster = Arc::new(AtomicBool::new(false));
    }
}

async fn remove_peer_if_matching_in_map(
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
pub(super) async fn remove_peer_if_matching(
    node: &NodeInner,
    peer_nid: &NodeId,
    dead_conn_stable_id: usize,
) {
    let _ = remove_peer_if_matching_in_map(&node.peers, peer_nid, dead_conn_stable_id).await;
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
        let remote_ep = conn.remote_id();
        // R3A-02: Enforce per-`EndpointId` concurrent handshake cap (`<= 2`) first!
        let Some(ep_handshake_guard) = acquire_endpoint_handshake_slot(
            &node.active_handshakes_by_ep,
            remote_ep,
            MAX_CONCURRENT_HANDSHAKES_PER_EP,
        ) else {
            node.metrics
                .handshakes_rejected
                .fetch_add(1, Ordering::Relaxed);
            conn.close(3u32.into(), b"handshake_busy");
            return Ok(());
        };
        // R3A-02: Isolate `handshake_sem(64)` between known on-chain Roster endpoints (`>= 48`)
        // and unbonded endpoints (`<= 16`), acquiring `unbonded_handshake_sem` BEFORE `handshake_sem`!
        let is_roster_ep = is_known_roster_endpoint(&node, &remote_ep).await;
        let unbonded_handshake_permit = if !is_roster_ep {
            match node.unbonded_handshake_sem.clone().try_acquire_owned() {
                Ok(p) => Some(p),
                Err(_) => {
                    drop(ep_handshake_guard);
                    node.metrics
                        .handshakes_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    conn.close(3u32.into(), b"handshake_busy");
                    return Ok(());
                }
            }
        } else {
            None
        };
        // R2A-02: Bound total pre-handshake accept concurrency before running Stream 0 `0x40`!
        let Ok(handshake_permit) = node.handshake_sem.clone().try_acquire_owned() else {
            drop(unbonded_handshake_permit);
            drop(ep_handshake_guard);
            node.metrics
                .handshakes_rejected
                .fetch_add(1, Ordering::Relaxed);
            conn.close(3u32.into(), b"handshake_busy");
            return Ok(());
        };
        let verified = {
            let _ep_handshake_guard = ep_handshake_guard;
            let _unbonded_handshake_permit = unbonded_handshake_permit;
            let _handshake_permit = handshake_permit;
            let local_hello = make_local_hello(&node);
            let enabled_algs = {
                let core = node.core.lock().unwrap();
                let h = core.store.latest_height() + 1;
                core.store.params_at(h).enabled_sig_algs
            };
            // R3A-01: Enforce 5-byte header `TAG_PEER_HELLO` check + upfront inbound byte budget
            // reservation (releasing the guard right after `PeerHello` decode).
            let handshake_budget_sem = if is_roster_ep {
                &node.inbound_bytes_sem
            } else {
                &node.unbonded_inbound_bytes_sem
            };
            match perform_inbound_handshake_checked_budgeted(
                &conn,
                &local_hello,
                node.network,
                &node.genesis_hash,
                &enabled_algs,
                |nid| lookup_roster_pk(&node, nid),
                |nid| is_node_revoked_local(&node, nid),
                handshake_budget_sem,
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
            }
        };

        let peer_nid = verified.node_id;
        let Some(limits) = admit_peer_connection(&node, peer_nid, conn.clone(), true).await else {
            node.metrics
                .handshakes_rejected
                .fetch_add(1, Ordering::Relaxed);
            return Ok(());
        };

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

        run_authenticated_connection_loop(
            node,
            peer_nid,
            conn,
            limits.stream_sem,
            limits.byte_sem,
            limits.byte_sem_is_roster,
        )
        .await;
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
        // R2A-07: Reserve `>= 6` of the `8` PeerDir slots exclusively for known on-chain Roster
        // endpoints so unbonded Sybils can never starve `/lemmarium/peerdir/1`!
        let remote_ep = conn.remote_id();
        let is_roster_ep = is_known_roster_endpoint(&node, &remote_ep).await;
        let _unbonded_permit = if !is_roster_ep {
            match node.unbonded_peer_dir_sem.clone().try_acquire_owned() {
                Ok(p) => Some(p),
                Err(_) => {
                    conn.close(3u32.into(), b"peer_dir_busy");
                    return Ok(());
                }
            }
        } else {
            None
        };
        // F-15: Bound concurrent PeerDir handlers and enforce a strict 3s accept_bi timeout.
        let Ok(_permit) = node.peer_dir_sem.clone().try_acquire_owned() else {
            conn.close(3u32.into(), b"peer_dir_busy");
            return Ok(());
        };
        if let Ok(Ok((mut send, mut recv))) =
            tokio::time::timeout(Duration::from_secs(3), conn.accept_bi()).await
        {
            let Ok(Ok(raw)) = tokio::time::timeout(
                Duration::from_secs(3),
                recv.read_to_end(MAX_PEER_DIR_FRAME_BYTES),
            )
            .await
            else {
                // R2A-07: Do NOT encode or write a 256 KiB batch if the peer failed/timed out!
                let _ = send.finish();
                return Ok(());
            };
            committee_disputes::ingest_peer_dir_batch(&node, &raw).await;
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
                if q_tx.try_send(msg.content).is_err() {
                    // R2A-11: Schedule catch-up sync if an `0x82` block announce was dropped!
                    node.sync_recheck_needed.store(true, Ordering::Release);
                }
            }
            Ok(Some(Ok(Event::Lagged))) => {
                node.metrics
                    .gossip_blk_lagged
                    .fetch_add(1, Ordering::Relaxed);
                // R2A-11: Trigger `0x74` catch-up check after `TopicId_blk` lag!
                node.sync_recheck_needed.store(true, Ordering::Release);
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
    peer_stream_sem: Arc<Semaphore>,
    peer_byte_sem: Arc<Semaphore>,
    peer_byte_sem_is_roster: Arc<AtomicBool>,
) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
        let conn_id = conn.stable_id();
        while !node.stopped.load(Ordering::Acquire) {
            // F-06 / R2A-02: Bound concurrent streams per authenticated `NodeId` via QUIC backpressure.
            let Ok(stream_permit) = peer_stream_sem.clone().acquire_owned().await else {
                break;
            };
            let Ok((send, recv)) = conn.accept_bi().await else {
                drop(stream_permit);
                break;
            };
            let node_c = node.clone();
            let byte_sem_c = peer_byte_sem.clone();
            let byte_sem_is_roster_c = peer_byte_sem_is_roster.clone();
            tokio::spawn(async move {
                let _stream_permit = stream_permit;
                handle_wire_stream(
                    node_c,
                    peer_node_id,
                    byte_sem_c,
                    byte_sem_is_roster_c,
                    send,
                    recv,
                )
                .await;
            });
        }
        // F-06 / R3A-03: Remove closed connection entry from `node.peers` only if it still matches `conn_id`!
        remove_peer_if_matching(&node, &peer_node_id, conn_id).await;
    })
}

async fn handle_wire_stream(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    peer_byte_sem: Arc<Semaphore>,
    peer_byte_sem_is_roster: Arc<AtomicBool>,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    // R2A-03: Resolve peer role ONCE before reading payload so Roster vs Unbonded pools stay
    // strictly isolated and response-only / unauthorized large frames are rejected on the 5-byte header!
    let (is_roster, is_current_witness) = {
        let core = node.core.lock().unwrap();
        let is_w = core.bft.cfg.witnesses.contains(&peer_node_id);
        let h_next = core.store.latest_height() + 1;
        let is_r = if is_w {
            true
        } else if core.store.recovery_for_block(h_next).is_none() {
            core.store
                .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_ROSTER_NODE, &peer_node_id))
                .is_some()
        } else {
            bft_driver::resolve_effective_pre_roster(&core.store, h_next)
                .is_some_and(|r| r.contains_key(&peer_node_id))
        };
        (is_r, is_w)
    };
    // R3A-04: If this peer connected before bonding and is now on-chain `Roster`, dynamically
    // upgrade its per-peer inbound byte semaphore from `2 MiB` to `8 MiB`!
    maybe_upgrade_peer_byte_sem_for_roster(&peer_byte_sem, &peer_byte_sem_is_roster, is_roster);
    let pool_sem = if is_roster {
        &node.inbound_bytes_sem
    } else {
        &node.unbonded_inbound_bytes_sem
    };

    let (frame, val, byte_guard) = match read_frame_budgeted_checked(
        &mut recv,
        Duration::from_secs(25),
        &peer_byte_sem,
        pool_sem,
        |msg_tag, body_len| {
            // Reject response-only, Stream-0-only, and gossip-only tags before payload read!
            if matches!(
                msg_tag,
                TAG_PEER_HELLO
                    | TAG_TX_RECORD_RESPONSE
                    | TAG_SOURCE_RESPONSE
                    | TAG_BLOCK_RESPONSE
                    | TAG_COMMITTEE_CONFIRM
                    | TAG_COMMITTEE_REJECT
                    | TAG_BLOCK_FINALIZED_ANNOUNCE
            ) {
                return Err(StreamStatus::InvalidMsg);
            }
            if msg_tag == TAG_BLOCK_PROPOSE && !is_current_witness {
                return Err(StreamStatus::InvalidMsg);
            }
            if !is_roster && body_len > MAX_UNBONDED_INBOUND_FRAME_BYTES {
                return Err(StreamStatus::InvalidMsg);
            }
            Ok(())
        },
    )
    .await
    {
        Ok(x) => x,
        Err(WireIoError::BudgetExhausted) => {
            let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
            let _ = send.finish();
            return;
        }
        Err(WireIoError::RejectedByHeader(status)) => {
            let _ = write_status(&mut send, status).await;
            let _ = send.finish();
            return;
        }
        Err(_) => {
            let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            let _ = send.finish();
            return;
        }
    };

    let msg_tag = frame.msg_tag;
    // Drop raw CBOR buffer immediately; decode large payloads and release `byte_guard` BEFORE
    // any async wait (`ensure_missing_tx_records`, `verifier.verify`, `confirm_notify`, uploads)!
    drop(frame);

    match msg_tag {
        TAG_BLOCK_PROPOSE => {
            let Ok(prop) = BlockPropose::from_cbor(&val) else {
                drop(val);
                drop(byte_guard);
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                let _ = send.finish();
                return;
            };
            drop(val);
            drop(byte_guard);
            bft_driver::handle_block_propose(node, peer_node_id, prop, send).await;
        }
        TAG_BLOCK_PREVOTE => {
            drop(byte_guard);
            bft_driver::handle_bft_vote(node, &val, false, send).await;
        }
        TAG_BLOCK_PRECOMMIT => {
            drop(byte_guard);
            bft_driver::handle_bft_vote(node, &val, true, send).await;
        }
        TAG_LEDGER_TX_FORWARD => {
            drop(byte_guard);
            committee_disputes::handle_ledger_tx_forward(&node, &val, send).await;
        }
        TAG_NODE_HEARTBEAT | TAG_NODE_LEAVE => {
            drop(byte_guard);
            committee_disputes::handle_node_control(&node, msg_tag, &val, send).await;
        }
        TAG_COMMITTEE_PROPOSE => {
            let Ok(prop) = CommitteePropose::from_cbor(&val) else {
                drop(val);
                drop(byte_guard);
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                let _ = send.finish();
                return;
            };
            drop(val);
            drop(byte_guard);
            committee_disputes::handle_committee_propose_stream(node, prop, send).await;
        }
        TAG_COMMITTEE_COMMIT => {
            drop(byte_guard);
            committee_disputes::handle_committee_commit_stream(node, peer_node_id, &val, send)
                .await;
        }
        TAG_COMMITTEE_REVEAL => {
            drop(byte_guard);
            committee_disputes::handle_committee_reveal_stream(node, peer_node_id, &val, send)
                .await;
        }
        TAG_REVIEW_VOTE => {
            drop(byte_guard);
            committee_disputes::handle_review_vote_stream(node, &val, send).await;
        }
        TAG_REVIEW_CERT => {
            drop(byte_guard);
            committee_disputes::handle_review_cert_stream(&node, &val, send).await;
        }
        TAG_GENESIS_READY => {
            drop(byte_guard);
            bft_driver::handle_genesis_ready(node, peer_node_id, &val, send).await;
        }
        TAG_WANT_PROPOSAL => {
            drop(byte_guard);
            bft_driver::handle_want_proposal(&node, peer_node_id, &val, send).await;
        }
        TAG_DOUBLE_SIGN_REPORT => {
            drop(byte_guard);
            bft_driver::handle_double_sign_report(&node, &val, send).await;
        }
        TAG_WANT_TX_RECORD => {
            drop(byte_guard);
            archive_da::handle_want_tx_record_0x70(&node, peer_node_id, &val, send).await;
        }
        TAG_WANT_SOURCE => {
            drop(byte_guard);
            archive_da::handle_want_source_0x72(&node, peer_node_id, &val, send).await;
        }
        TAG_ARCHIVE_AUDIT_PROOF => {
            drop(byte_guard);
            archive_da::handle_archive_audit_proof_0x76(&node, &val, send).await;
        }
        TAG_DA_PUSH_SOURCE => {
            drop(byte_guard);
            archive_da::handle_da_push_0x77(node, &val, send).await;
        }
        TAG_DA_RECEIPT => {
            drop(byte_guard);
            archive_da::handle_da_receipt_0x78(&node, &val, send).await;
        }
        TAG_WANT_BLOCK => {
            drop(byte_guard);
            s2d_sync::handle_want_block_0x74(&node, peer_node_id, &val, send).await;
        }
        TAG_BLOCK_SHARD_PUSH => {
            let Ok(push) = BlockShardPush::from_cbor(&val) else {
                drop(val);
                drop(byte_guard);
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                let _ = send.finish();
                return;
            };
            drop(val);
            drop(byte_guard);
            s2d_sync::handle_shard_push_0x79(node, peer_node_id, push, send).await;
        }
        TAG_BLOCK_SHARD_SYNC => {
            drop(byte_guard);
            s2d_sync::handle_want_shard_0x7a(node, peer_node_id, &val, send).await;
        }
        _ => {
            drop(byte_guard);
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

async fn is_known_roster_endpoint(node: &NodeInner, remote_ep: &EndpointId) -> bool {
    let roster_ids = snapshot_active_roster_ids(node);
    {
        let known = node.known_endpoints.read().await;
        if known
            .iter()
            .any(|(nid, ep)| ep == remote_ep && roster_ids.contains(nid))
        {
            return true;
        }
    }
    let core = node.core.lock().unwrap();
    core.peer_dir.contains_roster_endpoint(remote_ep, &roster_ids)
}

async fn admit_peer_connection(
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
    peers.retain(|id, sess| *id == peer_nid || sess.conn.close_reason().is_none());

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
        conn.close(2u32.into(), b"duplicate_peer_conn");
        return None;
    }
    if !is_roster {
        let unbonded = peers
            .keys()
            .filter(|id| !roster_ids.contains(*id))
            .count();
        if unbonded >= MAX_UNBONDED_PEERS || peers.len() >= MAX_ACTIVE_PEERS {
            conn.close(2u32.into(), b"peer_limit_reached");
            return None;
        }
    } else if peers.len() >= MAX_ACTIVE_PEERS {
        let Some(victim) = peers
            .keys()
            .find(|id| !roster_ids.contains(*id))
            .copied()
        else {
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

/// Maximum verified prevotes relayed per peer connect/reconnect (`#38`).
const MAX_RELAY_PREVOTES_ON_RECONNECT: usize = 32;

/// F-22 / #08 / #38: On authenticated `0x40` connect/reconnect:
/// 1. If we are an ignition/recovery seed (with our own `0x60` or persisted ignition) and
///    `peer_nid` is also a seed for that context, send our signed `0x60 GENESIS_READY` (`#08`).
/// 2. If `peer_nid` is a witness for the current BFT height, replay current-round WAL
///    prevote/precommit votes (`F-22`) plus up to 32 prioritized verified `PREVOTE`s across
///    current and prior rounds (`#38`) so partitions/restarts recover `PrevoteQC` and quorum.
fn replay_wal_votes_to_peer(node: Arc<NodeInner>, peer_nid: NodeId, conn: Connection) {
    let (genesis_ready_opt, votes) = {
        let core = node.core.lock().unwrap();
        let gr_opt = bft_driver::local_genesis_ready_for_peer(&node, &core, peer_nid);
        let votes = if core.bft.cfg.witnesses.contains(&peer_nid) {
            let mut out: Vec<(u8, lemmarium_protocol::types::Vote)> = core
                .bft
                .replay_wal_votes_for_current_round(&core.wal)
                .into_iter()
                .filter_map(|act| match act {
                    BftAction::BroadcastPrevote(v) => Some((TAG_BLOCK_PREVOTE, v)),
                    BftAction::BroadcastPrecommit(v) => Some((TAG_BLOCK_PRECOMMIT, v)),
                    _ => None,
                })
                .collect();
            let mut seen_prevotes: BTreeSet<(u32, Option<Hash32>, NodeId)> = out
                .iter()
                .filter(|(tag, _)| *tag == TAG_BLOCK_PREVOTE)
                .map(|(_, v)| (v.round, v.header_hash_opt, v.witness_id))
                .collect();
            for v in core
                .bft
                .verified_prevotes_for_relay(MAX_RELAY_PREVOTES_ON_RECONNECT)
            {
                if seen_prevotes.insert((v.round, v.header_hash_opt, v.witness_id)) {
                    out.push((TAG_BLOCK_PREVOTE, v));
                }
            }
            out
        } else {
            Vec::new()
        };
        (gr_opt, votes)
    };
    if genesis_ready_opt.is_none() && votes.is_empty() {
        return;
    }
    tokio::spawn(async move {
        if let Some(msg) = genesis_ready_opt {
            let _ = send_one_way_typed_timeout(
                &conn,
                TAG_GENESIS_READY,
                &msg,
                Duration::from_secs(3),
            )
            .await;
        }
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
    let Some(limits) = admit_peer_connection(&node, peer_node_id, conn.clone(), false).await
    else {
        // R2A-02: If a simultaneous dial lost tie-break to an already-live inbound connection,
        // seamlessly reuse the winning live connection!
        if let Some(sess) = node.peers.read().await.get(&peer_node_id)
            && sess.conn.close_reason().is_none()
        {
            return Ok(sess.conn.clone());
        }
        return Err("peer connection table full".into());
    };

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

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::Instant;

    use iroh::address_lookup::memory::MemoryLookup;
    use iroh::endpoint::{Connection, presets};
    use iroh::{Endpoint, RelayMode, SecretKey};
    use tokio::sync::{RwLock, Semaphore};

    use crate::p2p::wire::{ROSTER_PEER_INBOUND_BUDGET_KIB, UNBONDED_PEER_INBOUND_BUDGET_KIB};

    use super::{
        MAX_CONCURRENT_HANDSHAKES_PER_EP, MAX_STREAMS_PER_PEER, PeerSession,
        acquire_endpoint_handshake_slot, maybe_upgrade_peer_byte_sem_for_roster,
        refresh_session_byte_sem_on_replace, remove_peer_if_matching_in_map,
    };

    async fn open_two_loopback_conns(
        seed: u8,
    ) -> (Endpoint, Endpoint, Connection, Connection, Vec<Connection>) {
        let alpn = b"/lemmarium/test-r3a/1";
        let srv_sk = SecretKey::from_bytes(&[seed; 32]);
        let cli_sk = SecretKey::from_bytes(&[seed.wrapping_add(1); 32]);
        let srv_id = srv_sk.public();

        let srv = Endpoint::builder(presets::Minimal)
            .secret_key(srv_sk)
            .alpns(vec![alpn.to_vec()])
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .unwrap()
            .address_lookup(MemoryLookup::new())
            .bind()
            .await
            .unwrap();
        let srv_addr = srv.addr();

        let srv_clone = srv.clone();
        let accept_task = tokio::spawn(async move {
            let mut accepted = Vec::new();
            for _ in 0..2 {
                if let Some(inc) = srv_clone.accept().await
                    && let Ok(c) = inc.await
                {
                    accepted.push(c);
                }
            }
            accepted
        });

        let lookup = MemoryLookup::new();
        lookup.add_endpoint_info(srv_addr);
        let cli = Endpoint::builder(presets::Minimal)
            .secret_key(cli_sk)
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .unwrap()
            .address_lookup(lookup)
            .bind()
            .await
            .unwrap();

        let conn_old = cli.connect(srv_id, alpn).await.unwrap();
        let conn_new = cli.connect(srv_id, alpn).await.unwrap();
        let accepted = accept_task.await.unwrap();
        assert_eq!(accepted.len(), 2);
        assert_ne!(conn_old.stable_id(), conn_new.stable_id());
        (cli, srv, conn_old, conn_new, accepted)
    }

    #[test]
    fn r3a02_endpoint_handshake_slot_cap_and_raii_drop() {
        let map = StdMutex::new(BTreeMap::new());
        let ep_a = SecretKey::from_bytes(&[0x11; 32]).public();
        let ep_b = SecretKey::from_bytes(&[0x22; 32]).public();

        let g1 = acquire_endpoint_handshake_slot(&map, ep_a, MAX_CONCURRENT_HANDSHAKES_PER_EP)
            .expect("slot 1 for ep_a");
        let g2 = acquire_endpoint_handshake_slot(&map, ep_a, MAX_CONCURRENT_HANDSHAKES_PER_EP)
            .expect("slot 2 for ep_a");
        assert!(
            acquire_endpoint_handshake_slot(&map, ep_a, MAX_CONCURRENT_HANDSHAKES_PER_EP).is_none(),
            "3rd concurrent handshake for same EndpointId MUST be rejected"
        );
        let gb = acquire_endpoint_handshake_slot(&map, ep_b, MAX_CONCURRENT_HANDSHAKES_PER_EP)
            .expect("distinct EndpointId must still acquire slot");

        drop(g1);
        let g3 = acquire_endpoint_handshake_slot(&map, ep_a, MAX_CONCURRENT_HANDSHAKES_PER_EP)
            .expect("dropping guard must release per-EndpointId handshake slot");
        drop(g2);
        drop(g3);
        drop(gb);
        assert!(
            map.lock().unwrap().is_empty(),
            "active_handshakes_by_ep MUST remove zeroed entries on drop"
        );
    }

    #[tokio::test]
    async fn r3a03_remove_peer_if_matching_preserves_live_reconnected_session() {
        let (cli, srv, conn_old, conn_new, accepted) = open_two_loopback_conns(0x41).await;
        let peer_nid = [0xAA; 32];
        let old_id = conn_old.stable_id();
        let new_id = conn_new.stable_id();

        let peers = RwLock::new(HashMap::new());
        peers.write().await.insert(
            peer_nid,
            PeerSession {
                conn: conn_new.clone(),
                connected_at: Instant::now(),
                is_inbound: false,
                stream_sem: Arc::new(Semaphore::new(MAX_STREAMS_PER_PEER)),
                byte_sem: Arc::new(Semaphore::new(ROSTER_PEER_INBOUND_BUDGET_KIB)),
                byte_sem_is_roster: Arc::new(AtomicBool::new(true)),
            },
        );

        // Superseded connection dies and tries to clean up `peer_nid`: MUST NOT evict `conn_new`!
        conn_old.close(2u32.into(), b"superseded");
        assert!(conn_old.close_reason().is_some());
        assert!(conn_new.close_reason().is_none());
        assert!(
            !remove_peer_if_matching_in_map(&peers, &peer_nid, old_id).await,
            "stale dead connection MUST NOT remove freshly reconnected live PeerSession"
        );
        {
            let guard = peers.read().await;
            let sess = guard
                .get(&peer_nid)
                .expect("live reconnected session must remain registered");
            assert_eq!(sess.conn.stable_id(), new_id);
        }

        // Matching `stable_id` removes cleanly
        assert!(
            remove_peer_if_matching_in_map(&peers, &peer_nid, new_id).await,
            "matching stable_id must remove session"
        );
        assert!(peers.read().await.is_empty());

        // Already-closed registered session is also removed even if caller passes a different id
        peers.write().await.insert(
            peer_nid,
            PeerSession {
                conn: conn_old,
                connected_at: Instant::now(),
                is_inbound: false,
                stream_sem: Arc::new(Semaphore::new(MAX_STREAMS_PER_PEER)),
                byte_sem: Arc::new(Semaphore::new(UNBONDED_PEER_INBOUND_BUDGET_KIB)),
                byte_sem_is_roster: Arc::new(AtomicBool::new(false)),
            },
        );
        assert!(
            remove_peer_if_matching_in_map(&peers, &peer_nid, usize::MAX).await,
            "closed session must be pruned"
        );
        assert!(peers.read().await.is_empty());

        conn_new.close(0u32.into(), b"done");
        drop(accepted);
        cli.close().await;
        srv.close().await;
    }

    #[tokio::test]
    async fn r3a04_byte_sem_dynamic_upgrade_and_demotion_on_reconnect() {
        // 1. Dynamic one-shot upgrade from 2 MiB (unbonded) -> 8 MiB (Roster)
        let byte_sem = Arc::new(Semaphore::new(UNBONDED_PEER_INBOUND_BUDGET_KIB));
        let is_roster_flag = Arc::new(AtomicBool::new(false));
        assert_eq!(byte_sem.available_permits(), UNBONDED_PEER_INBOUND_BUDGET_KIB);

        assert!(!maybe_upgrade_peer_byte_sem_for_roster(
            &byte_sem,
            &is_roster_flag,
            false
        ));
        assert_eq!(byte_sem.available_permits(), UNBONDED_PEER_INBOUND_BUDGET_KIB);
        assert!(byte_sem.clone().try_acquire_many_owned(4096).is_err());

        // Peer joins Roster -> upgraded once by +6144 KiB to 8 MiB!
        assert!(maybe_upgrade_peer_byte_sem_for_roster(
            &byte_sem,
            &is_roster_flag,
            true
        ));
        assert!(is_roster_flag.load(Ordering::Acquire));
        assert_eq!(byte_sem.available_permits(), ROSTER_PEER_INBOUND_BUDGET_KIB);
        // Idempotent on subsequent streams (never double-adds permits!)
        assert!(!maybe_upgrade_peer_byte_sem_for_roster(
            &byte_sem,
            &is_roster_flag,
            true
        ));
        assert_eq!(byte_sem.available_permits(), ROSTER_PEER_INBOUND_BUDGET_KIB);
        let big_permit = byte_sem
            .clone()
            .try_acquire_many_owned(4096)
            .expect("promoted Roster peer must immediately be able to reserve > 2 MiB frames");
        drop(big_permit);

        // 2. Session replacement on reconnect handles BOTH promotion AND demotion cleanly
        let (cli, srv, conn_a, conn_b, accepted) = open_two_loopback_conns(0x51).await;
        let mut sess = PeerSession {
            conn: conn_a,
            connected_at: Instant::now(),
            is_inbound: true,
            stream_sem: Arc::new(Semaphore::new(MAX_STREAMS_PER_PEER)),
            byte_sem: Arc::new(Semaphore::new(UNBONDED_PEER_INBOUND_BUDGET_KIB)),
            byte_sem_is_roster: Arc::new(AtomicBool::new(false)),
        };

        // Reconnect after Roster promotion upgrades in-place to 8 MiB
        refresh_session_byte_sem_on_replace(&mut sess, true);
        assert!(sess.byte_sem_is_roster.load(Ordering::Acquire));
        assert_eq!(
            sess.byte_sem.available_permits(),
            ROSTER_PEER_INBOUND_BUDGET_KIB
        );
        let old_roster_sem = sess.byte_sem.clone();

        // Reconnect after Roster exit/slashing (demotion) allocates a fresh 2 MiB semaphore!
        sess.conn = conn_b;
        refresh_session_byte_sem_on_replace(&mut sess, false);
        assert!(!sess.byte_sem_is_roster.load(Ordering::Acquire));
        assert_eq!(
            sess.byte_sem.available_permits(),
            UNBONDED_PEER_INBOUND_BUDGET_KIB
        );
        assert!(
            !Arc::ptr_eq(&old_roster_sem, &sess.byte_sem),
            "demoted peer reconnect MUST allocate a fresh 2 MiB semaphore"
        );

        sess.conn.close(0u32.into(), b"done");
        drop(accepted);
        cli.close().await;
        srv.close().await;
    }
}
