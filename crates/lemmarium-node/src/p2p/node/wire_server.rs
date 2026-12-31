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
use iroh::{EndpointId, TransportAddr};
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
use crate::p2p::direct_path::{
    DIRECT_PATH_REQUIRED_ERR_CODE, ensure_direct_path_before_send, has_selected_direct_path,
};
use crate::p2p::handshake::{
    HandshakeError, build_peer_hello, perform_inbound_handshake_checked_budgeted,
    perform_outbound_handshake_checked,
};
use crate::p2p::peer_dir::MAX_PEER_DIR_FRAME_BYTES;
use crate::p2p::peer_score::PeerScoreTable;
use crate::p2p::wire::{
    DEFAULT_STREAM_IO_TIMEOUT, ROSTER_PEER_INBOUND_BUDGET_KIB, UNBONDED_PEER_INBOUND_BUDGET_KIB,
    WireIoError, read_frame_budgeted_checked, read_status, write_frame_timeout, write_status,
    write_typed_frame_timeout,
};

use super::{
    LiveP2pNode, NodeCore, NodeInner, PeerSession, archive_da, bft_driver, committee_disputes,
    s2d_sync,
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

/// Returns `true` iff a `0x40 PEER_HELLO` failure represents an explicit cryptographic,
/// framing, binding, or wrong-genesis protocol violation (as opposed to transient network
/// timeout, disconnect, or local budget exhaustion).
fn is_handshake_protocol_violation(err: &HandshakeError) -> bool {
    matches!(
        err,
        HandshakeError::WrongTag(_)
            | HandshakeError::ProtocolVersionMismatch { .. }
            | HandshakeError::NetworkOrGenesisMismatch
            | HandshakeError::EndpointIdBindingMismatch
            | HandshakeError::MissingOrMismatchedPubKey
            | HandshakeError::InvalidSignature
            | HandshakeError::Io(
                WireIoError::Frame(_)
                    | WireIoError::Cbor(_)
                    | WireIoError::UnexpectedTag { .. }
                    | WireIoError::RejectedByHeader(_)
                    | WireIoError::InvalidStatus(_)
            )
    )
}

/// Returns `true` iff an inbound stream read error represents malformed framing / CBOR or
/// illegal header policy violation (never timeout, stream EOF, or local budget exhaustion).
fn is_stream_read_protocol_violation(err: &WireIoError) -> bool {
    matches!(
        err,
        WireIoError::Frame(_)
            | WireIoError::Cbor(_)
            | WireIoError::UnexpectedTag { .. }
            | WireIoError::RejectedByHeader(_)
            | WireIoError::InvalidStatus(_)
    )
}

/// Enforce `PeerScoreTable` inbound hard-ban gate with the active-witness safety red line:
/// current/next-height active witnesses are NEVER hard-banned on inbound handshakes, and
/// soft `dial_cooldown_until` NEVER rejects inbound handshakes.
fn check_inbound_hard_ban(
    core: &NodeCore,
    peer_nid: &NodeId,
    remote_ep: &EndpointId,
    now: Instant,
) -> bool {
    let is_active_witness =
        committee_disputes::active_protected_witnesses(core).contains(peer_nid);
    core.peer_scores.is_hard_banned_for_inbound(
        Some(peer_nid),
        Some(remote_ep),
        is_active_witness,
        now,
    )
}

/// Score-aware connection slot eviction policy when `peers.len() >= MAX_ACTIVE_PEERS`:
/// - Active protected witnesses are NEVER evicted (`pick_eviction_victim` red line).
/// - An arriving active witness always reclaims a slot from the lowest-score non-witness peer
///   (preferring non-roster first, then lowest-score non-witness roster).
/// - An arriving Roster peer reclaims a slot from the lowest-score non-roster peer, or from a
///   non-witness Roster peer only if that victim is hard-banned or strictly lower-scored.
/// - Unbonded peers never evict existing connections.
fn select_eviction_victim_for_arrival(
    peer_scores: &mut PeerScoreTable,
    connected_ids: &[NodeId],
    arriving_nid: NodeId,
    is_arriving_roster: bool,
    protected_witnesses: &BTreeSet<NodeId>,
    roster_ids: &BTreeSet<NodeId>,
    now: Instant,
) -> Option<NodeId> {
    let is_arriving_witness = protected_witnesses.contains(&arriving_nid);
    if !is_arriving_roster && !is_arriving_witness {
        return None;
    }
    let victim =
        peer_scores.pick_eviction_victim(connected_ids, protected_witnesses, roster_ids, now)?;
    let victim_is_roster = roster_ids.contains(&victim);
    if !victim_is_roster
        || is_arriving_witness
        || peer_scores.is_hard_banned(Some(&victim), None, now)
        || peer_scores.score_of(&victim, true, now)
            < peer_scores.score_of(&arriving_nid, true, now)
    {
        Some(victim)
    } else {
        None
    }
}

/// Remove `peer_nid` from `node.peers` ONLY if the currently registered `PeerSession` still
/// holds `dead_conn_stable_id` (or is already closed), so a dying superseded connection can
/// never evict a freshly reconnected live `PeerSession` (`R3A-03`).
/// Records a soft `record_disconnect_or_dead` once when a live session unexpectedly dies.
pub(super) async fn remove_peer_if_matching(
    node: &NodeInner,
    peer_nid: &NodeId,
    dead_conn_stable_id: usize,
) {
    let removed =
        remove_peer_if_matching_in_map(&node.peers, peer_nid, dead_conn_stable_id).await;
    if removed && !node.stopped.load(Ordering::Acquire) {
        let is_roster = is_on_chain_roster_peer(node, peer_nid);
        node.core
            .lock()
            .unwrap()
            .peer_scores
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
                Err(err) => {
                    node.metrics
                        .handshakes_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    if is_handshake_protocol_violation(&err) {
                        node.core
                            .lock()
                            .unwrap()
                            .peer_scores
                            .record_endpoint_protocol_violation(remote_ep, Instant::now());
                    }
                    conn.close(1u32.into(), b"peer_hello_rejected");
                    return Ok(());
                }
            }
        };

        let peer_nid = verified.node_id;
        // PeerScoreTable inbound hard-ban gate (with active-witness red-line exemption;
        // soft `dial_cooldown_until` NEVER rejects inbound handshakes!).
        let is_hard_banned = {
            let core = node.core.lock().unwrap();
            check_inbound_hard_ban(&core, &peer_nid, &remote_ep, Instant::now())
        };
        if is_hard_banned {
            node.metrics
                .handshakes_rejected
                .fetch_add(1, Ordering::Relaxed);
            conn.close(1u32.into(), b"peer_hard_banned");
            return Ok(());
        }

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
            let now = Instant::now();
            core.geo.record_rtt(peer_nid, verified.initial_rtt);
            core.peer_scores.record_rtt_sample(
                peer_nid,
                is_roster,
                verified.initial_rtt.as_secs_f64() * 1_000.0,
                now,
            );
            // F-16: Only trust `latest_block` hints from bonded on-chain `Roster` peers, and
            // NEVER populate `archive_peers` from self-asserted `0x40.is_archive`!
            if is_roster {
                core.max_seen_peer_height = core.max_seen_peer_height.max(verified.latest_block);
            }
        }
        insert_known_endpoint_bounded(&node, peer_nid, verified.endpoint_id).await;
        if is_roster
            && let Some(observed_sa) = conn.paths().iter().find_map(|p| {
                if !p.is_selected() {
                    return None;
                }
                match p.remote_addr() {
                    TransportAddr::Ip(sa) => Some(*sa),
                    _ => None,
                }
            })
        {
            committee_disputes::record_observed_direct_addr(
                &node,
                verified.endpoint_id,
                observed_sa,
            );
        }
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
        if !has_selected_direct_path(&conn) {
            self.node
                .metrics
                .relay_only_rejected
                .fetch_add(1, Ordering::Relaxed);
            conn.close(DIRECT_PATH_REQUIRED_ERR_CODE.into(), b"direct_path_required");
            return Ok(());
        }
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
        let remote_ep = conn.remote_id();
        while !node.stopped.load(Ordering::Acquire) {
            // F-06 / R2A-02: Bound concurrent streams per authenticated `NodeId` via QUIC backpressure.
            let Ok(stream_permit) = peer_stream_sem.clone().acquire_owned().await else {
                break;
            };
            let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                drop(stream_permit);
                break;
            };
            if !has_selected_direct_path(&conn) {
                let _ = recv.stop(DIRECT_PATH_REQUIRED_ERR_CODE.into());
                let _ = send.reset(DIRECT_PATH_REQUIRED_ERR_CODE.into());
                drop(stream_permit);
                continue;
            }
            let node_c = node.clone();
            let byte_sem_c = peer_byte_sem.clone();
            let byte_sem_is_roster_c = peer_byte_sem_is_roster.clone();
            tokio::spawn(async move {
                let _stream_permit = stream_permit;
                handle_wire_stream(
                    node_c,
                    peer_node_id,
                    remote_ep,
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
    remote_ep: EndpointId,
    peer_byte_sem: Arc<Semaphore>,
    peer_byte_sem_is_roster: Arc<AtomicBool>,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    // R2A-03: Resolve peer role ONCE before reading payload so Roster vs Unbonded pools stay
    // strictly isolated and response-only / unauthorized large frames are rejected on the 5-byte header!
    let (is_roster, is_current_witness) = {
        let mut core = node.core.lock().unwrap();
        let is_w = core.bft.cfg.witnesses.contains(&peer_node_id);
        let is_r = is_w || core.active_roster_ids().contains(&peer_node_id);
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

    let mut header_violation = false;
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
                header_violation = true;
                return Err(StreamStatus::InvalidMsg);
            }
            if msg_tag == TAG_BLOCK_PROPOSE && !is_current_witness {
                // Benign height skew (`h-1`/`h+1`) is normal for bonded Roster peers whose
                // witness set differs from our local height; only hard-ban unbonded peers!
                if !is_roster {
                    header_violation = true;
                }
                return Err(StreamStatus::InvalidMsg);
            }
            if !is_roster && body_len > MAX_UNBONDED_INBOUND_FRAME_BYTES {
                header_violation = true;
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
            if header_violation {
                node.core
                    .lock()
                    .unwrap()
                    .peer_scores
                    .record_protocol_violation(
                        peer_node_id,
                        Some(remote_ep),
                        is_roster,
                        Instant::now(),
                    );
            }
            let _ = write_status(&mut send, status).await;
            let _ = send.finish();
            return;
        }
        Err(err) => {
            if is_stream_read_protocol_violation(&err) {
                node.core
                    .lock()
                    .unwrap()
                    .peer_scores
                    .record_protocol_violation(
                        peer_node_id,
                        Some(remote_ep),
                        is_roster,
                        Instant::now(),
                    );
            } else if matches!(err, WireIoError::Timeout) {
                node.core
                    .lock()
                    .unwrap()
                    .peer_scores
                    .record_timeout(peer_node_id, is_roster, Instant::now());
            }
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
                node.core
                    .lock()
                    .unwrap()
                    .peer_scores
                    .record_protocol_violation(
                        peer_node_id,
                        Some(remote_ep),
                        is_roster,
                        Instant::now(),
                    );
                let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                let _ = send.finish();
                return;
            };
            drop(val);
            drop(byte_guard);
            bft_driver::handle_block_propose(node, peer_node_id, remote_ep, prop, send).await;
        }
        TAG_BLOCK_PREVOTE => {
            drop(byte_guard);
            bft_driver::handle_bft_vote(node, peer_node_id, remote_ep, &val, false, send).await;
        }
        TAG_BLOCK_PRECOMMIT => {
            drop(byte_guard);
            bft_driver::handle_bft_vote(node, peer_node_id, remote_ep, &val, true, send).await;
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
                node.core
                    .lock()
                    .unwrap()
                    .peer_scores
                    .record_protocol_violation(
                        peer_node_id,
                        Some(remote_ep),
                        is_roster,
                        Instant::now(),
                    );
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
                node.core
                    .lock()
                    .unwrap()
                    .peer_scores
                    .record_protocol_violation(
                        peer_node_id,
                        Some(remote_ep),
                        is_roster,
                        Instant::now(),
                    );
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
            node.core
                .lock()
                .unwrap()
                .peer_scores
                .record_protocol_violation(
                    peer_node_id,
                    Some(remote_ep),
                    is_roster,
                    Instant::now(),
                );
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

pub(super) fn snapshot_active_roster_ids(node: &NodeInner) -> Arc<BTreeSet<NodeId>> {
    node.core.lock().unwrap().active_roster_ids()
}

pub(super) fn is_on_chain_roster_peer(node: &NodeInner, nid: &NodeId) -> bool {
    node.core.lock().unwrap().active_roster_ids().contains(nid)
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

/// Maximum verified prevotes relayed per peer connect/reconnect (`#38`).
const MAX_RELAY_PREVOTES_ON_RECONNECT: usize = 32;

/// F-22 / #08 / #38: On authenticated `0x40` connect/reconnect:
/// 1. If we are an ignition/recovery seed (with our own `0x60` or persisted ignition) and
///    `peer_nid` is also a seed for that context, send our signed `0x60 GENESIS_READY` (`#08`).
/// 2. If `peer_nid` is a witness for the current BFT height, replay current-round WAL
///    prevote/precommit votes (`F-22`) plus up to 32 prioritized verified `PREVOTE`s across
///    current and prior rounds (`#38`) so partitions/restarts recover `PrevoteQC` and quorum.
fn replay_wal_votes_to_peer(node: Arc<NodeInner>, peer_nid: NodeId, conn: Connection) {
    let (genesis_readies, votes) = {
        let core = node.core.lock().unwrap();
        let mut grs: Vec<lemmarium_protocol::types::GenesisReady> = Vec::new();
        let mut seen_seeds: BTreeSet<NodeId> = BTreeSet::new();
        if let Some(local_gr) = bft_driver::local_genesis_ready_for_peer(&node, &core, peer_nid) {
            let ctx = local_gr.chain_context_hash;
            if local_gr.seed_node_id != peer_nid && seen_seeds.insert(local_gr.seed_node_id) {
                grs.push(local_gr);
            }
            if let Some(collected) = core.genesis_ready_sigs.get(&ctx) {
                for (&sid, msg) in collected {
                    if sid != peer_nid && seen_seeds.insert(sid) {
                        grs.push(msg.clone());
                    }
                }
            }
        }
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
        (grs, votes)
    };
    if genesis_readies.is_empty() && votes.is_empty() {
        return;
    }
    tokio::spawn(async move {
        for msg in genesis_readies {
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

    #[test]
    fn peer_score_eviction_and_handshake_violation_classification() {
        use std::collections::BTreeSet;

        use lemmarium_crypto::sha256;
        use lemmarium_protocol::types::FrameError;

        use crate::p2p::handshake::HandshakeError;
        use crate::p2p::peer_score::PeerScoreTable;
        use crate::p2p::wire::WireIoError;

        use super::{is_handshake_protocol_violation, select_eviction_victim_for_arrival};

        // 1. Handshake error classification: explicit crypto/framing violations vs soft network errors
        assert!(is_handshake_protocol_violation(
            &HandshakeError::InvalidSignature
        ));
        assert!(is_handshake_protocol_violation(
            &HandshakeError::NetworkOrGenesisMismatch
        ));
        assert!(is_handshake_protocol_violation(&HandshakeError::WrongTag(
            0x74
        )));
        assert!(is_handshake_protocol_violation(
            &HandshakeError::EndpointIdBindingMismatch
        ));
        assert!(is_handshake_protocol_violation(&HandshakeError::Io(
            WireIoError::Frame(FrameError::EmptyBody)
        )));
        assert!(!is_handshake_protocol_violation(&HandshakeError::Io(
            WireIoError::Timeout
        )));
        assert!(!is_handshake_protocol_violation(&HandshakeError::Io(
            WireIoError::BudgetExhausted
        )));
        assert!(!is_handshake_protocol_violation(
            &HandshakeError::Connection("reset".into())
        ));
        assert!(!is_handshake_protocol_violation(
            &HandshakeError::SelfConnection
        ));

        // 2. Score-aware connection slot eviction with active-witness red-line protection
        let now = Instant::now();
        let wit_a = sha256(b"wit-a");
        let wit_b = sha256(b"wit-b");
        let roster_good = sha256(b"roster-good");
        let roster_flaky = sha256(b"roster-flaky");
        let roster_incoming = sha256(b"roster-incoming");
        let unbonded_good = sha256(b"unbonded-good");
        let unbonded_bad = sha256(b"unbonded-bad");
        let unbonded_incoming = sha256(b"unbonded-incoming");

        let mut protected = BTreeSet::new();
        protected.insert(wit_a);
        protected.insert(wit_b);

        let mut roster = BTreeSet::new();
        roster.insert(wit_a);
        roster.insert(wit_b);
        roster.insert(roster_good);
        roster.insert(roster_flaky);
        roster.insert(roster_incoming);

        let mut table = PeerScoreTable::new();
        // Degrade wit_a heavily -> MUST STILL NEVER be evicted!
        table.record_protocol_violation(wit_a, None, true, now);
        table.record_block_delivered(roster_good, true, Some(20.0), now);
        for _ in 0..4 {
            table.record_timeout(roster_flaky, true, now);
        }
        table.record_healthy_heartbeat(unbonded_good, false, now);
        table.record_timeout(unbonded_bad, false, now);

        // Arriving unbonded peer never evicts anyone
        let connected = vec![wit_a, roster_good, roster_flaky, unbonded_good, unbonded_bad];
        assert_eq!(
            select_eviction_victim_for_arrival(
                &mut table,
                &connected,
                unbonded_incoming,
                false,
                &protected,
                &roster,
                now,
            ),
            None
        );

        // Arriving roster peer evicts the lowest-score non-roster peer first
        assert_eq!(
            select_eviction_victim_for_arrival(
                &mut table,
                &connected,
                roster_incoming,
                true,
                &protected,
                &roster,
                now,
            ),
            Some(unbonded_bad)
        );

        // When only roster/witness peers are connected:
        // - Healthy arriving roster peer evicts degraded non-witness roster peer (never wit_a!)
        let connected_roster_only = vec![wit_a, roster_good, roster_flaky];
        assert_eq!(
            select_eviction_victim_for_arrival(
                &mut table,
                &connected_roster_only,
                roster_incoming,
                true,
                &protected,
                &roster,
                now,
            ),
            Some(roster_flaky)
        );

        // - Equal-score healthy arriving roster peer does NOT churn-evict healthy roster peer
        let connected_healthy_only = vec![wit_a, roster_good];
        assert_eq!(
            select_eviction_victim_for_arrival(
                &mut table,
                &connected_healthy_only,
                roster_incoming,
                true,
                &protected,
                &roster,
                now,
            ),
            None
        );

        // - Arriving active witness `wit_b` ALWAYS reclaims a non-witness roster slot (never `wit_a`)
        assert_eq!(
            select_eviction_victim_for_arrival(
                &mut table,
                &connected_healthy_only,
                wit_b,
                true,
                &protected,
                &roster,
                now,
            ),
            Some(roster_good)
        );
    }

    #[tokio::test]
    async fn peer_score_inbound_hard_ban_rejects_malicious_non_witness_and_exempts_active_witness()
    {
        use std::time::Duration;

        use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ED25519};
        use lemmarium_protocol::executor::LipRegistry;
        use lemmarium_protocol::merkle::merkle_root;
        use lemmarium_protocol::params::{GenesisConfig, GenesisSeed, ProtocolParams};
        use lemmarium_protocol::types::Network;

        use super::super::{ByzantineMode, LiveNodeConfig, LiveP2pNode, P2pTransportMode};

        let make_keys = |tag: u8| {
            let mut s_auth = [0u8; 32];
            s_auth[0] = tag;
            s_auth[1] = 0xD1;
            let mut s_bls = [0u8; 32];
            s_bls[0] = tag;
            s_bls[1] = 0xD2;
            let mut s_iroh = [0u8; 32];
            s_iroh[0] = tag;
            s_iroh[1] = 0xD3;
            (
                AuthKeypair::from_seed(SIG_ALG_ED25519, &s_auth).unwrap(),
                BlsSecretKey::keygen_ietf(&s_bls, b"wire-hard-ban-test").unwrap(),
                SecretKey::from_bytes(&s_iroh),
            )
        };

        // 4 genesis seeds => all 4 are active witnesses at h = 1 (`W = 4 <= 5`).
        let (srv_auth, srv_bls, srv_iroh) = make_keys(1);
        let (wit_auth, wit_bls, wit_iroh) = make_keys(2);
        let (s3_auth, s3_bls, _) = make_keys(3);
        let (s4_auth, s4_bls, _) = make_keys(4);
        // Two unbonded non-witness peers (`bad` = hard-banned; `soft` = soft dial cooldown only).
        let (bad_auth, bad_bls, bad_iroh) = make_keys(5);
        let (soft_auth, soft_bls, soft_iroh) = make_keys(6);

        let mut genesis_seeds = vec![
            GenesisSeed {
                auth_pubkey: srv_auth.public_key(),
                seed_pubkey: srv_bls.public_key(),
                reward_wallet: [1u8; 32],
                is_archive: false,
            },
            GenesisSeed {
                auth_pubkey: wit_auth.public_key(),
                seed_pubkey: wit_bls.public_key(),
                reward_wallet: [2u8; 32],
                is_archive: false,
            },
            GenesisSeed {
                auth_pubkey: s3_auth.public_key(),
                seed_pubkey: s3_bls.public_key(),
                reward_wallet: [3u8; 32],
                is_archive: false,
            },
            GenesisSeed {
                auth_pubkey: s4_auth.public_key(),
                seed_pubkey: s4_bls.public_key(),
                reward_wallet: [4u8; 32],
                is_archive: false,
            },
        ];
        genesis_seeds.sort_by_key(GenesisSeed::node_id);

        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: [0x2D; 32],
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: [0x77; 32],
            genesis_seeds,
            genesis_goals_merkle_root: merkle_root(&[]),
            devnet_overrides: None,
        };
        let params = ProtocolParams::devnet_v1();
        let lookup = MemoryLookup::new();

        let mk_cfg = |auth, bls, iroh_sk, lk| LiveNodeConfig {
            genesis: genesis.clone(),
            genesis_goals: vec![],
            params: params.clone(),
            lips: LipRegistry::new(),
            auth_keypair: auth,
            bls_secret: bls,
            iroh_secret: iroh_sk,
            is_archive: false,
            data_dir: None,
            round_timeout: Duration::from_secs(5),
            block_interval: Duration::from_secs(5),
            auto_produce_blocks: false,
            max_auto_height: 0,
            byzantine: ByzantineMode::Honest,
            transport: P2pTransportMode::Udp {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                static_lookup: lk,
            },
        };

        let srv = LiveP2pNode::start(mk_cfg(srv_auth, srv_bls, srv_iroh, lookup.clone()), vec![])
            .await
            .unwrap();
        let wit = LiveP2pNode::start(mk_cfg(wit_auth, wit_bls, wit_iroh, lookup.clone()), vec![])
            .await
            .unwrap();
        let bad = LiveP2pNode::start(mk_cfg(bad_auth, bad_bls, bad_iroh, lookup.clone()), vec![])
            .await
            .unwrap();
        let soft = LiveP2pNode::start(
            mk_cfg(soft_auth, soft_bls, soft_iroh, lookup.clone()),
            vec![],
        )
        .await
        .unwrap();

        lookup.add_endpoint_info(srv.endpoint_addr());
        lookup.add_endpoint_info(wit.endpoint_addr());
        lookup.add_endpoint_info(bad.endpoint_addr());
        lookup.add_endpoint_info(soft.endpoint_addr());

        // Hard-ban BOTH malicious non-witness `bad` AND active witness `wit`;
        // put `soft` into soft `dial_cooldown_until` (3 timeouts, NO hard ban).
        {
            let mut core = srv.inner.core.lock().unwrap();
            let now = Instant::now();
            core.peer_scores.record_protocol_violation(
                bad.node_id(),
                Some(bad.endpoint_id()),
                false,
                now,
            );
            core.peer_scores.record_protocol_violation(
                wit.node_id(),
                Some(wit.endpoint_id()),
                true,
                now,
            );
            let t_base = now.checked_sub(Duration::from_secs(6)).unwrap_or(now);
            for k in 0..3u64 {
                core.peer_scores
                    .record_timeout(soft.node_id(), false, t_base + Duration::from_secs(k * 3));
            }
            assert!(core.peer_scores.is_hard_banned(
                Some(&bad.node_id()),
                Some(&bad.endpoint_id()),
                now
            ));
            assert!(core.peer_scores.is_hard_banned(
                Some(&wit.node_id()),
                Some(&wit.endpoint_id()),
                now
            ));
            assert!(core.peer_scores.is_soft_isolated(&soft.node_id(), now));
        }

        // 1. Hard-banned non-witness `bad` MUST be rejected inbound and NEVER consume a session slot!
        let _ = bad.connect_peer(srv.node_id(), srv.endpoint_id()).await;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if srv.metrics_snapshot().await.handshakes_rejected >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            srv.metrics_snapshot().await.handshakes_rejected >= 1,
            "hard-banned non-witness inbound handshake MUST be rejected"
        );
        assert!(
            !srv.inner.peers.read().await.contains_key(&bad.node_id()),
            "hard-banned non-witness MUST NOT enter active peers map"
        );

        // 2. Soft-isolated peer `soft` MUST STILL be allowed inbound so recovered peers can heal!
        soft.connect_peer(srv.node_id(), srv.endpoint_id())
            .await
            .expect("soft dial cooldown must NEVER reject inbound handshakes");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if srv.inner.peers.read().await.contains_key(&soft.node_id()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            srv.inner.peers.read().await.contains_key(&soft.node_id()),
            "soft-isolated peer must be admitted inbound"
        );

        // 3. Active witness `wit` MUST be exempt from inbound hard-ban (witness red-line)!
        wit.connect_peer(srv.node_id(), srv.endpoint_id())
            .await
            .expect("active witness must be exempted from inbound hard-ban");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if srv.inner.peers.read().await.contains_key(&wit.node_id()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            srv.inner.peers.read().await.contains_key(&wit.node_id()),
            "active witness MUST be admitted inbound despite hard-ban record"
        );

        soft.shutdown().await;
        bad.shutdown().await;
        wit.shutdown().await;
        srv.shutdown().await;
    }
}
