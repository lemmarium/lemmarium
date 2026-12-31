//! `/lemmarium/wire/1` and `/lemmarium/peerdir/1` protocol handlers, inbound stream dispatcher,
//! authenticated outbound connection management, and dual-topic gossip receiver loops.

mod conn_pool;
mod gossip;
mod inbound;
#[cfg(test)]
mod tests;

pub(super) use conn_pool::{
    get_or_connect_peer, remove_peer_if_matching, send_one_way_typed, send_one_way_typed_timeout,
};
pub(super) use gossip::{run_gossip_blk_loop, run_gossip_tx_loop};
pub(super) use inbound::LemmariumWireHandler;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use iroh::EndpointId;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use lemmarium_crypto::{AuthPubKey, Hash32, NodeId};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::state_leaves::{
    PREFIX_REVOKED, PREFIX_ROSTER_NODE, RosterNodeLeaf, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    PeerHello, TAG_BLOCK_PRECOMMIT, TAG_BLOCK_PREVOTE, TAG_GENESIS_READY,
};
use tokio::sync::Semaphore;

use crate::bft::BftAction;
use crate::p2p::direct_path::{DIRECT_PATH_REQUIRED_ERR_CODE, has_selected_direct_path};
use crate::p2p::handshake::{HandshakeError, build_peer_hello};
use crate::p2p::peer_dir::MAX_PEER_DIR_FRAME_BYTES;
use crate::p2p::peer_score::PeerScoreTable;
use crate::p2p::wire::{
    ROSTER_PEER_INBOUND_BUDGET_KIB, UNBONDED_PEER_INBOUND_BUDGET_KIB, WireIoError,
};

use super::{NodeCore, NodeInner, PeerSession, bft_driver, committee_disputes};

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
/// Maximum verified prevotes relayed per peer connect/reconnect (`#38`).
const MAX_RELAY_PREVOTES_ON_RECONNECT: usize = 32;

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
            let (reply, _) =
                committee_disputes::encode_rotated_peer_dir_batch(&node, &roster_ids);
            let _ = tokio::time::timeout(Duration::from_secs(3), send.write_all(&reply)).await;
            let _ = send.finish();
        }
        Ok(())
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
