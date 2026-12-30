//! Tendermint-Lite BFT driver: height configuration, candidate block proposal construction,
//! proposal/vote/double-sign stream handlers, `BftAction` dispatch, and atomic block commit.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use iroh::EndpointId;
use iroh::endpoint::SendStream;
use lemmarium_crypto::{AuthPubKey, AuthSig, Hash32, NodeId, WalletId, sha256, verify_auth_sig};
use lemmarium_protocol::bundles::StubStateStatus;
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue};
use lemmarium_protocol::executor::{
    BlockApplyResult, BlockHistoryView, apply_block, bft_quorum_for_roster,
    bls_seed_reveal_digest, build_candidate_block, build_recovery_view,
    compute_archive_audit_slice, select_witnesses, verify_archive_audit_proof, verify_da_receipt,
    verify_double_sign_report_for_pool, verify_ledger_tx_header_for_pool,
    verify_node_control_envelope, verify_proof_challenge_for_pool, verify_propose_evidence,
    verify_review_cert_for_pool,
};
use lemmarium_protocol::state_leaves::{
    CaseLeaf, GasSingletonLeaf, PREFIX_CASE, PREFIX_DA_CONFIRMED, PREFIX_REJECT, PREFIX_STUB,
    RosterNodeLeaf, StubLeaf, key_gas_singleton, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    Block, BlockBody, BlockPropose, CommitteeOutcome, DoubleSignReport, GenesisReady, Network,
    ProposeEvidence, StreamStatus, TAG_BLOCK_PRECOMMIT, TAG_BLOCK_PREVOTE, TAG_BLOCK_PROPOSE,
    TAG_DOUBLE_SIGN_REPORT, TAG_GENESIS_READY, TAG_TX_GOAL_COMMIT, TAG_WANT_PROPOSAL,
    TxExecutionRecord, TxHeader, TxPayloadHead, Vote, WantProposal,
};
use tokio::sync::Semaphore;

use crate::bft::{
    BftAction, BftEngine, BftHeightConfig, BftStep, propose_timestamp_within_wall_clock,
};
use crate::p2p::rpc_bridge::{NodeEvent, prune_expired_rpc_tracked};
use crate::p2p::s2d::ShardBitmapNotify;
use crate::p2p::wire::{
    WireIoError, read_status_and_frame, write_status, write_status_and_frame_timeout,
    write_typed_frame,
};
use crate::storage::SqliteChainStore;
use crate::wal::{ConsensusWal, WalContext, WalError};

use super::archive_da::{
    ensure_missing_tx_records, lookup_manifest_hash, resolve_records_for_body,
    spawn_post_commit_archive_tasks,
};
use super::s2d_sync::{
    announce_and_seed_s2d, broadcast_have_bitmask, spawn_lagging_block_sync_if_idle,
};
use super::wire_server::{
    get_or_connect_peer, is_on_chain_roster_peer, remove_peer_if_matching, send_one_way_typed,
    send_one_way_typed_timeout,
};
use super::{ByzantineMode, NodeCore, NodeInner};

const MAX_PENDING_DOUBLE_SIGNS: usize = 256;
const MAX_DROPPED_NODES_PER_BLOCK: usize = 2_048;
/// SPEC-01 §3.3 fresh `0x61 BLOCK_PROPOSE` byte budget (`8 MiB - 16 KiB` repropose reserve).
const MAX_FRESH_PROPOSE_FRAME_BYTES: usize = 8_372_224;
const MAX_TX_MANIFEST_HASHES_CACHE: usize = 8_192;
const MAX_LOCAL_PROMOTED_RECEIPTS_CACHE: usize = 1_024;
const MAX_EMITTED_AUDIT_HEIGHTS_CACHE: usize = 256;
/// Maximum verified prior-round prevotes relayed to connected witnesses on round advance (`#38`).
const MAX_RELAY_PREVOTES_ON_ROUND_ADVANCE: usize = 32;
/// Retry interval for pending-finality `0x65` + `0x74` block pulls (`#36`, `#37`).
const PENDING_FINALITY_RETRY_INTERVAL: Duration = Duration::from_secs(2);

/// Fail-closed consensus WAL error handler (`F-04`, `#20`): NEVER `.unwrap_or_default()` on
/// `WalError`, and ALWAYS record the concrete diagnostic reason on `BftEngine`!
fn handle_bft_wal_result(bft: &mut BftEngine, res: Result<Vec<BftAction>, WalError>) -> Vec<BftAction> {
    match res {
        Ok(acts) => acts,
        Err(e) => {
            let reason = format!("consensus WAL failure: {e}");
            eprintln!(
                "[CRITICAL][SAFETY_HALT] height={} reason={reason}",
                bft.cfg.height
            );
            bft.set_safety_halt(reason);
            vec![BftAction::SafetyHalt("consensus WAL failure")]
        }
    }
}

/// Resolve the authoritative pre-block roster for `height` (`F-13`):
/// uses `build_recovery_view` whenever `store.recovery_for_block(height)` is active,
/// otherwise `store.roster_at(height - 1)`.
pub(super) fn resolve_effective_pre_roster(
    store: &SqliteChainStore,
    height: u64,
) -> Option<BTreeMap<NodeId, RosterNodeLeaf>> {
    if height == 0 {
        return store.roster_at(0);
    }
    let prev_roster = store.roster_at(height - 1)?;
    if let Some(recovery) = store.recovery_for_block(height) {
        if recovery.halt_block.saturating_add(1) != height {
            return None;
        }
        let prev_meta = store.block_meta(height - 1)?;
        if recovery.network != store.network()
            || recovery.halt_block_hash != prev_meta.header_hash
            || recovery.prev_chain_hash != store.active_chain_hash(recovery.halt_block)
        {
            return None;
        }
        let params_h = store.params_at(height);
        let active_foundations = store.active_foundations_at(recovery.halt_block);
        build_recovery_view(store, recovery, &prev_roster, &active_foundations, &params_h).ok()
    } else {
        Some(prev_roster)
    }
}

/// Returns `true` iff `h_next` is an ignition barrier height (`Block #1` or `Block #(halt_block + 1)`).
pub(super) fn is_ignition_height(store: &SqliteChainStore, h_next: u64) -> bool {
    h_next == 1 || store.recovery_for_block(h_next).is_some()
}

/// Resolve valid `0x60 GENESIS_READY` seed pubkeys for `h_next` (`F-23`):
/// - At a social-recovery height: strictly `recovery.recovery_seeds`.
/// - At genesis ignition (`h_next == 1`): `Roster[0]`.
/// - On `Devnet`, permits a brief bootstrap grace window (`h_next <= 6`) against `Roster[0]`
///   for automated multi-node tests where blocks auto-produce while `0x60` is broadcast.
/// - On `Mainnet | Testnet`, strictly rejects all non-ignition heights (`None`).
pub(super) fn ignition_seed_pubkeys(
    store: &SqliteChainStore,
    h_next: u64,
) -> Option<BTreeMap<NodeId, AuthPubKey>> {
    if let Some(recovery) = store.recovery_for_block(h_next) {
        let mut map = BTreeMap::new();
        for s in &recovery.recovery_seeds {
            map.insert(s.node_id(), s.auth_pubkey.clone());
        }
        return Some(map);
    }
    if h_next == 1 || (!store.network().is_production() && h_next <= 6) {
        let r0 = store.roster_at(0)?;
        return Some(
            r0.into_iter()
                .map(|(nid, leaf)| (nid, leaf.auth_pubkey))
                .collect(),
        );
    }
    None
}

/// Enforce `SPEC-01 §3.3` 100% (`N-of-N`) `0x60 GENESIS_READY` ignition barrier on production
/// networks (`Mainnet | Testnet`), persisting ignition state in SQLite so restarts never re-block (`R2A-10`, `#08`).
pub(super) fn ignition_barrier_satisfied(core: &NodeCore, height: u64) -> bool {
    if !core.store.network().is_production() || !is_ignition_height(&core.store, height) {
        return true;
    }
    let ctx = core.store.active_chain_hash(height);
    if core.store.is_ignition_persisted(&ctx) {
        return true;
    }
    let Some(seeds) = ignition_seed_pubkeys(&core.store, height) else {
        return false;
    };
    if seeds.is_empty() {
        return false;
    }
    let count = core
        .genesis_ready_sigs
        .get(&ctx)
        .map_or(0, |by_seed| by_seed.keys().filter(|id| seeds.contains_key(*id)).count());
    if count >= seeds.len() {
        if let Err(e) = core.store.persist_ignition(&ctx) {
            eprintln!(
                "[ERROR][IGNITION] failed to persist ignition for ctx={}: {e}",
                hex::encode(&ctx[..4])
            );
            return false;
        }
        true
    } else {
        false
    }
}

/// Sign and return our local `0x60 GENESIS_READY` when on a production network at an unpersisted
/// ignition or social-recovery height where our node is an authorized seed (`#08`, `#09`).
pub(super) fn build_self_genesis_ready_if_seed(
    network: Network,
    auth_keypair: &lemmarium_crypto::AuthKeypair,
    node_id: NodeId,
    store: &SqliteChainStore,
    next_h: u64,
) -> Result<Option<(Hash32, GenesisReady)>, String> {
    let active_ctx = store.active_chain_hash(next_h);
    if !network.is_production()
        || !is_ignition_height(store, next_h)
        || store.is_ignition_persisted(&active_ctx)
    {
        return Ok(None);
    }
    let Some(seeds) = ignition_seed_pubkeys(store, next_h) else {
        return Ok(None);
    };
    if !seeds.contains_key(&node_id) {
        return Ok(None);
    }
    let mut gr = GenesisReady {
        chain_context_hash: active_ctx,
        seed_node_id: node_id,
        sig: AuthSig {
            alg_id: auth_keypair.alg_id(),
            sig_bytes: Vec::new(),
        },
    };
    let dig = gr.sign_digest(network);
    gr.sig = auth_keypair
        .sign_deterministic(&dig)
        .map_err(|e| format!("failed to self-sign GenesisReady: {e}"))?;
    Ok(Some((active_ctx, gr)))
}

/// Check `ignition_barrier_satisfied` and reset `core.round_started_at = Instant::now()`
/// whenever ignition transitions from not-yet-persisted to newly satisfied (`#03`).
fn check_ignition_barrier_and_reset_clock(core: &mut NodeCore, height: u64) -> bool {
    let needs_barrier =
        core.store.network().is_production() && is_ignition_height(&core.store, height);
    let was_persisted = if needs_barrier {
        let ctx = core.store.active_chain_hash(height);
        core.store.is_ignition_persisted(&ctx)
    } else {
        true
    };
    let satisfied = ignition_barrier_satisfied(core, height);
    if !was_persisted && satisfied {
        core.round_started_at = Instant::now();
    }
    satisfied
}

/// Fetch or sign our local `0x60 GENESIS_READY` for `candidate_h` if both our node and `peer_nid`
/// are authorized seeds for `candidate_h` AND our node has already authorized/completed ignition
/// (either cached its own `GenesisReady` in `core.genesis_ready_sigs`, persisted ignition in SQLite,
/// or already committed past an ignition height) (`#08`).
fn build_local_genesis_ready_for_height(
    node: &NodeInner,
    core: &NodeCore,
    candidate_h: u64,
    peer_nid: NodeId,
) -> Option<GenesisReady> {
    if peer_nid == node.node_id {
        return None;
    }
    let seeds = ignition_seed_pubkeys(&core.store, candidate_h)?;
    if !seeds.contains_key(&node.node_id) || !seeds.contains_key(&peer_nid) {
        return None;
    }
    let ctx = core.store.active_chain_hash(candidate_h);
    if let Some(existing) = core
        .genesis_ready_sigs
        .get(&ctx)
        .and_then(|by_seed| by_seed.get(&node.node_id))
    {
        return Some(existing.clone());
    }
    let already_ignited = core.store.is_ignition_persisted(&ctx)
        || (core.store.network().is_production()
            && is_ignition_height(&core.store, candidate_h)
            && core.store.latest_height() >= candidate_h);
    if !already_ignited {
        return None;
    }
    let mut msg = GenesisReady {
        chain_context_hash: ctx,
        seed_node_id: node.node_id,
        sig: AuthSig {
            alg_id: node.auth_keypair.alg_id(),
            sig_bytes: Vec::new(),
        },
    };
    let dig = msg.sign_digest(node.network);
    msg.sig = node.auth_keypair.sign_deterministic(&dig).ok()?;
    Some(msg)
}

/// Resolve a signed local `0x60 GENESIS_READY` to send to a newly connected/reconnected seed peer
/// at the current ignition height `h_next` OR the immediately preceding ignition height `h_next - 1`
/// (e.g. `h_next == 2` or `halt_block + 2`) so lagging seeds can always complete ignition (`#08`).
pub(super) fn local_genesis_ready_for_peer(
    node: &NodeInner,
    core: &NodeCore,
    peer_nid: NodeId,
) -> Option<GenesisReady> {
    let h_next = core.store.latest_height() + 1;
    if let Some(msg) = build_local_genesis_ready_for_height(node, core, h_next, peer_nid) {
        return Some(msg);
    }
    if let Some(h_prev) = h_next.checked_sub(1)
        && h_prev >= 1
        && (h_next <= 2 || is_ignition_height(&core.store, h_prev))
    {
        return build_local_genesis_ready_for_height(node, core, h_prev, peer_nid);
    }
    None
}

/// Inbound `0x60 GENESIS_READY` wrapper (`#03`, `#08`):
/// - Delegates canonical validation, persistence, and `StreamStatus` reply to `committee_disputes`.
/// - Resets `core.round_started_at = Instant::now()` when ignition transitions from
///   not-yet-satisfied to satisfied so round 0 gets a full `round_timeout` after ignition (`#03`).
/// - If our node is an authorized seed for `ctx` and already has its own `GenesisReady` (or
///   persisted ignition) for `ctx`, sends a one-shot reciprocal `0x60` reply to a lagging peer (`#08`).
pub(super) async fn handle_genesis_ready(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    val: &CborValue,
    send: SendStream,
) {
    let parsed_gr = GenesisReady::from_cbor(val).ok();
    let (h_before, was_ignited, had_sender_sig) = {
        let core = node.core.lock().unwrap();
        let h = core.store.latest_height() + 1;
        let was_ig = ignition_barrier_satisfied(&core, h);
        let had_sig = parsed_gr.as_ref().is_some_and(|gr| {
            core.genesis_ready_sigs
                .get(&gr.chain_context_hash)
                .is_some_and(|by_seed| by_seed.contains_key(&gr.seed_node_id))
        });
        (h, was_ig, had_sig)
    };

    super::committee_disputes::handle_genesis_ready_stream(&node, val, send).await;

    let reply_msg = {
        let mut core = node.core.lock().unwrap();
        let h_now = core.store.latest_height() + 1;
        let now_ignited = ignition_barrier_satisfied(&core, h_now);
        if h_now == h_before && !was_ignited && now_ignited {
            core.round_started_at = Instant::now();
        }
        if let Some(gr) = parsed_gr
            && !had_sender_sig
            && gr.seed_node_id != node.node_id
        {
            if core
                .genesis_ready_sigs
                .get(&gr.chain_context_hash)
                .is_some_and(|by_seed| by_seed.contains_key(&gr.seed_node_id))
            {
                build_local_genesis_ready_for_height(&node, &core, h_now, peer_node_id)
                    .filter(|m| m.chain_context_hash == gr.chain_context_hash)
            } else if let Some(h_prev) = h_now.checked_sub(1)
                && h_prev >= 1
                && (h_now <= 2 || is_ignition_height(&core.store, h_prev))
                && gr.chain_context_hash == core.store.active_chain_hash(h_prev)
                && gr.seed_node_id == peer_node_id
                && let Some(seeds) = ignition_seed_pubkeys(&core.store, h_prev)
                && let Some(pk) = seeds.get(&gr.seed_node_id)
                && verify_auth_sig(
                    pk,
                    &gr.sign_digest(node.network),
                    &gr.sig,
                    &core.store.params_at(h_prev).enabled_sig_algs,
                )
                .is_ok()
            {
                build_local_genesis_ready_for_height(&node, &core, h_prev, peer_node_id)
                    .filter(|m| m.chain_context_hash == gr.chain_context_hash)
            } else {
                None
            }
        } else {
            None
        }
    };

    if let Some(msg) = reply_msg {
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node, peer_node_id, None).await {
                let _ = send_one_way_typed_timeout(
                    &conn,
                    TAG_GENESIS_READY,
                    &msg,
                    Duration::from_secs(3),
                )
                .await;
            }
        });
    }
}

/// Compute `(ready_for_height, timed_out)` for `(round, now)` (`#03`):
/// - For `round == 0`, round 0's timeout deadline starts no earlier than
///   `max(round_started_at, last_block_committed_at + block_interval)` so waiting `block_interval`
///   (e.g. 60s) between blocks NEVER consumes round 0's `round_timeout`!
/// - For `round > 0`, immediately ready and measured from `round_started_at` with SPEC-01 §3.2
///   exponential backoff `base * 1.5^r` capped at `60s`.
fn evaluate_round_clock(
    round: u32,
    now: Instant,
    last_block_committed_at: Instant,
    round_started_at: Instant,
    block_interval: Duration,
    round_timeout: Duration,
) -> (bool, bool) {
    let ready_for_height =
        now.saturating_duration_since(last_block_committed_at) >= block_interval || round > 0;
    // SPEC-01 §3.2: exponential round timeout backoff `base * 1.5^r` (capped at 60s)
    // so heavy 3-4 MiB proposals across 40 Mbps / 1000ms WAN always reach GST liveness!
    let r_exp = round.min(8) as i32;
    let mult = 1.5_f64.powi(r_exp);
    let cur_timeout = Duration::from_secs_f64((round_timeout.as_secs_f64() * mult).min(60.0));
    let round_elapsed = if round == 0 {
        let round0_start = match last_block_committed_at.checked_add(block_interval) {
            Some(ready_at) => round_started_at.max(ready_at),
            None => round_started_at,
        };
        now.saturating_duration_since(round0_start)
    } else {
        now.saturating_duration_since(round_started_at)
    };
    let timed_out = ready_for_height && round_elapsed >= cur_timeout;
    (ready_for_height, timed_out)
}

/// Collect bounded prior-round verified `PREVOTE`s (`v.round < bft.round`) not already in
/// `already_broadcast` for relay to connected witnesses on round advance (`#38`).
fn collect_prior_round_prevotes_for_relay(
    bft: &BftEngine,
    self_id: NodeId,
    already_broadcast: &[BftAction],
) -> (Vec<NodeId>, Vec<Vote>) {
    if bft.step == BftStep::Finalized || bft.step == BftStep::SafetyHalted {
        return (Vec::new(), Vec::new());
    }
    let cur_r = bft.round;
    let already_sent: BTreeSet<(u32, Option<Hash32>, NodeId)> = already_broadcast
        .iter()
        .filter_map(|act| match act {
            BftAction::BroadcastPrevote(v) => Some((v.round, v.header_hash_opt, v.witness_id)),
            _ => None,
        })
        .collect();
    let votes: Vec<Vote> = bft
        .verified_prevotes_for_relay(MAX_RELAY_PREVOTES_ON_ROUND_ADVANCE)
        .into_iter()
        .filter(|v| {
            v.round < cur_r && !already_sent.contains(&(v.round, v.header_hash_opt, v.witness_id))
        })
        .collect();
    if votes.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let targets: Vec<NodeId> = bft
        .cfg
        .witnesses
        .iter()
        .copied()
        .filter(|&w| w != self_id)
        .collect();
    (targets, votes)
}

/// Relay bounded prior-round verified prevotes to currently connected live witnesses (ordering the
/// new round's proposer first so it can immediately assemble `PrevoteQC`, `#38`).
fn spawn_relay_prevotes_to_connected_witnesses(
    node: Arc<NodeInner>,
    mut witness_targets: Vec<NodeId>,
    proposer_hint: Option<NodeId>,
    votes: Vec<Vote>,
) {
    if witness_targets.is_empty() || votes.is_empty() {
        return;
    }
    if let Some(prop) = proposer_hint {
        witness_targets.sort_by_key(|&w| w != prop);
    }
    tokio::spawn(async move {
        let conns: Vec<iroh::endpoint::Connection> = {
            let peers = node.peers.read().await;
            witness_targets
                .into_iter()
                .filter_map(|w| {
                    peers
                        .get(&w)
                        .filter(|sess| sess.conn.close_reason().is_none())
                        .map(|sess| sess.conn.clone())
                })
                .collect()
        };
        for conn in conns {
            let votes_c = votes.clone();
            tokio::spawn(async move {
                for v in votes_c {
                    let _ = send_one_way_typed_timeout(
                        &conn,
                        TAG_BLOCK_PREVOTE,
                        &v,
                        Duration::from_secs(3),
                    )
                    .await;
                }
            });
        }
    });
}

/// Rotate the consensus WAL domain on an authorized recovery transition height (`halt_block + 1 == next_h`)
/// whenever `core.wal.context()` belongs to the pre-recovery chain context (`#21`).
fn rotate_wal_for_recovery_if_needed(
    store: &SqliteChainStore,
    wal: &mut ConsensusWal,
    network: Network,
    genesis_hash: Hash32,
    node_id: NodeId,
    next_h: u64,
) -> Result<bool, WalError> {
    let next_ctx_hash = store.active_chain_hash(next_h);
    let is_recovery_transition = store
        .get_recoveries_sorted()
        .iter()
        .any(|r| r.halt_block.saturating_add(1) == next_h);
    if is_recovery_transition
        && wal
            .context()
            .is_some_and(|c| c.chain_context_hash != next_ctx_hash)
    {
        let new_ctx = WalContext {
            network,
            genesis_hash,
            chain_context_hash: next_ctx_hash,
            node_id,
        };
        wal.rotate_domain_for_recovery(new_ctx, next_h.saturating_sub(1))?;
        return Ok(true);
    }
    Ok(false)
}

/// Rebuild `core.bft` for `next_h`, rotating the WAL domain on authorized recovery transitions (`#21`).
pub(super) fn rebuild_bft_engine_for_height(node: &NodeInner, core: &mut NodeCore, next_h: u64) {
    let wal_rotate_err = {
        let NodeCore { store, wal, .. } = &mut *core;
        rotate_wal_for_recovery_if_needed(
            store,
            wal,
            node.network,
            node.genesis_hash,
            node.node_id,
            next_h,
        )
        .err()
    };
    if let Some(ref e) = wal_rotate_err {
        eprintln!(
            "[CRITICAL][WAL_ROTATE] failed to rotate WAL domain for recovery at h={next_h}: {e}"
        );
    }
    let next_cfg = make_bft_config_for_height(&core.store, next_h);
    core.bft = BftEngine::new(node.node_id, next_cfg, &core.wal);
    if let Some(e) = wal_rotate_err {
        core.bft.set_safety_halt(format!(
            "recovery WAL domain rotation failed at h={next_h}: {e}"
        ));
    }
}

/// Build `BftHeightConfig` for `height` using recovery-aware effective pre-roster and
/// `bft_quorum_for_roster` (`F-13`). NEVER panics on missing/empty/`< 4` production roster:
/// returns `quorum = 0` so `BftEngine::new` cleanly enters `BftStep::SafetyHalted`.
pub(super) fn make_bft_config_for_height(store: &SqliteChainStore, height: u64) -> BftHeightConfig {
    let params = store.params_at(height);
    let halted_cfg = BftHeightConfig {
        network: store.network(),
        chain_context_hash: store.active_chain_hash(height),
        height,
        witnesses: Vec::new(),
        witness_pubkeys: BTreeMap::new(),
        quorum: 0,
        enabled_sig_algs: params.enabled_sig_algs.clone(),
    };
    let Some(roster) = resolve_effective_pre_roster(store, height) else {
        return halted_cfg;
    };
    let Some(prev_meta) = height.checked_sub(1).and_then(|h_prev| store.block_meta(h_prev)) else {
        return halted_cfg;
    };
    let witnesses = select_witnesses(&roster, &prev_meta.next_block_seed, height, &params);
    let Some(quorum) = bft_quorum_for_roster(store.network(), &params, witnesses.len()) else {
        return halted_cfg;
    };
    let witness_pubkeys = witnesses
        .iter()
        .filter_map(|id| roster.get(id).map(|leaf| (*id, leaf.auth_pubkey.clone())))
        .collect();
    BftHeightConfig {
        network: store.network(),
        chain_context_hash: store.active_chain_hash(height),
        height,
        witnesses,
        witness_pubkeys,
        quorum,
        enabled_sig_algs: params.enabled_sig_algs,
    }
}

pub(super) async fn run_bft_auto_produce_tick(node: &Arc<NodeInner>) {
    if node.byzantine == ByzantineMode::Silent {
        return;
    }
    enum TickAction {
        None,
        PendingFinalityRetry(Option<Box<BftAction>>),
        Propose,
        Timeout(u32),
    }

    let action = {
        let mut core = node.core.lock().unwrap();
        let h = core.bft.cfg.height;
        let r = core.bft.round;
        if core.bft.step == BftStep::Finalized || core.bft.step == BftStep::SafetyHalted {
            TickAction::None
        } else if core.bft.is_awaiting_finality() {
            // #36 / #37: Never propose or sign `NIL` while awaiting a finalized block!
            // Instead retry `0x65 WANT_PROPOSAL` + `0x74 WANT_BLOCK` every 2 seconds.
            if core.round_started_at.elapsed() >= PENDING_FINALITY_RETRY_INTERVAL {
                core.round_started_at = Instant::now();
                TickAction::PendingFinalityRetry(
                    core.bft.retry_pending_finality_request().map(Box::new),
                )
            } else {
                TickAction::None
            }
        } else if !node.auto_produce_blocks
            || h > node.max_auto_height.load(Ordering::Acquire)
            || !check_ignition_barrier_and_reset_clock(&mut core, h)
        {
            TickAction::None
        } else {
            let (ready_for_height, timed_out) = evaluate_round_clock(
                r,
                Instant::now(),
                core.last_block_committed_at,
                core.round_started_at,
                node.block_interval,
                node.round_timeout,
            );
            let is_prop = core.bft.proposer_for_round_opt(r) == Some(node.node_id);
            let not_yet = !core.proposed_rounds.contains(&(h, r));
            if ready_for_height && is_prop && not_yet {
                TickAction::Propose
            } else if timed_out {
                TickAction::Timeout(r)
            } else {
                TickAction::None
            }
        }
    };

    match action {
        TickAction::None => {}
        TickAction::PendingFinalityRetry(retry_act) => {
            if let Some(act) = retry_act {
                dispatch_bft_actions(node.clone(), vec![*act]).await;
            }
            // Fallback to `0x74 WANT_BLOCK` tail sync in case peers already committed `h` and moved to `h + 1` (`#37`).
            node.sync_recheck_needed.store(true, Ordering::Release);
            spawn_lagging_block_sync_if_idle(node.clone());
        }
        TickAction::Propose => {
            let acts = try_propose_current_round(node);
            if !acts.is_empty() {
                dispatch_bft_actions(node.clone(), acts).await;
            }
        }
        TickAction::Timeout(cur_round) => {
            let (acts, relay_targets, relay_proposer, relay_votes) = {
                let mut core = node.core.lock().unwrap();
                if core.bft.round == cur_round
                    && core.bft.step != BftStep::Finalized
                    && core.bft.step != BftStep::SafetyHalted
                    && !core.bft.is_awaiting_finality()
                {
                    let prev_r = core.bft.round;
                    core.round_started_at = Instant::now();
                    let NodeCore { bft, wal, .. } = &mut *core;
                    let res = bft.on_round_timeout(cur_round, &node.auth_keypair, wal);
                    let acts = handle_bft_wal_result(bft, res);
                    if core.bft.round > prev_r {
                        let prop_hint = core.bft.proposer_for_round_opt(core.bft.round);
                        let (targets, votes) =
                            collect_prior_round_prevotes_for_relay(&core.bft, node.node_id, &acts);
                        (acts, targets, prop_hint, votes)
                    } else {
                        (acts, Vec::new(), None, Vec::new())
                    }
                } else {
                    (Vec::new(), Vec::new(), None, Vec::new())
                }
            };
            if !acts.is_empty() {
                dispatch_bft_actions(node.clone(), acts).await;
            }
            if !relay_votes.is_empty() {
                spawn_relay_prevotes_to_connected_witnesses(
                    node.clone(),
                    relay_targets,
                    relay_proposer,
                    relay_votes,
                );
            }
        }
    }
}

pub(super) async fn handle_block_propose(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    remote_ep: EndpointId,
    prop: BlockPropose,
    mut send: SendStream,
) {
    // R2A-10 + F-05 + R2A-01: Enforce 100% ignition barrier, wall-clock future-timestamp guard,
    // and cryptographic header/signature/quota precheck BEFORE triggering any `0x70` pulls!
    let precheck_status: Result<(), StreamStatus> = {
        let mut core = node.core.lock().unwrap();
        let h = core.bft.cfg.height;
        if !check_ignition_barrier_and_reset_clock(&mut core, h) {
            Err(StreamStatus::BusyOrFull)
        } else {
            let now_utc = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let hh = prop.header.header_hash();
            let ts_ok = core.bft.has_quorum_qc_backing(&hh)
                || propose_timestamp_within_wall_clock(node.network, &prop, now_utc);
            let params = core.store.params_at(h);
            let crypto_ok = core.bft.precheck_propose_before_pulls(
                &prop,
                params.max_executed_txs_per_block,
                params.max_block_body_bytes,
            );
            if ts_ok && crypto_ok {
                Ok(())
            } else {
                // Record a protocol violation only for forged/invalid proposals targeting our
                // active height (never penalize harmless height-skew or wall-clock skew).
                if !crypto_ok
                    && prop.block_height == h
                    && !matches!(core.bft.step, BftStep::Finalized | BftStep::SafetyHalted)
                {
                    let is_roster = core.bft.cfg.witnesses.contains(&peer_node_id)
                        || resolve_effective_pre_roster(&core.store, h)
                            .is_some_and(|r| r.contains_key(&peer_node_id));
                    core.peer_scores.record_protocol_violation(
                        peer_node_id,
                        Some(remote_ep),
                        is_roster,
                        Instant::now(),
                    );
                }
                Err(StreamStatus::InvalidMsg)
            }
        }
    };
    if let Err(st) = precheck_status {
        let _ = write_status(&mut send, st).await;
        let _ = send.finish();
        return;
    }
    let _ = write_status(&mut send, StreamStatus::Ok).await;
    let _ = send.finish();

    // Lane 0 bounded `0x70 WANT_TX_RECORD` cold pull if this proposal cites any `executed_tx_refs`
    // not yet seen locally via `TopicId_tx` Gossip (`SPEC-03 §1.2`).
    if !prop.body.executed_tx_refs.is_empty() {
        ensure_missing_tx_records(
            node.clone(),
            &prop.body.executed_tx_refs,
            vec![peer_node_id],
        )
        .await;
    }

    let acts = verify_and_handle_propose(&node, prop);
    if !acts.is_empty() {
        dispatch_bft_actions(node, acts).await;
    }
}

pub(super) async fn handle_bft_vote(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    remote_ep: EndpointId,
    val: &CborValue,
    is_precommit: bool,
    mut send: SendStream,
) {
    let Ok(vote) = Vote::from_cbor(val) else {
        let is_roster = is_on_chain_roster_peer(&node, &peer_node_id);
        node.core
            .lock()
            .unwrap()
            .peer_scores
            .record_protocol_violation(peer_node_id, Some(remote_ep), is_roster, Instant::now());
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    };
    let _ = write_status(&mut send, StreamStatus::Ok).await;
    let _ = send.finish();

    let (acts, relay_targets, relay_proposer, relay_votes) = {
        let mut core = node.core.lock().unwrap();
        let h = core.bft.cfg.height;
        // PeerScoreTable vote accounting: reward valid witness votes with healthy heartbeat;
        // hard-penalize cryptographically forged BFT votes at our active height!
        if vote.block_height == h && core.bft.step != BftStep::SafetyHalted {
            let is_peer_witness = core.bft.cfg.witnesses.contains(&peer_node_id);
            let is_peer_roster = is_peer_witness
                || resolve_effective_pre_roster(&core.store, h)
                    .is_some_and(|r| r.contains_key(&peer_node_id));
            if core.bft.cfg.witnesses.contains(&vote.witness_id)
                && let Some(pk) = core.bft.cfg.witness_pubkeys.get(&vote.witness_id)
            {
                let digest = if is_precommit {
                    vote.precommit_digest(core.bft.cfg.network, &core.bft.cfg.chain_context_hash)
                } else {
                    vote.prevote_digest(core.bft.cfg.network, &core.bft.cfg.chain_context_hash)
                };
                let now = Instant::now();
                if verify_auth_sig(pk, &digest, &vote.sig, &core.bft.cfg.enabled_sig_algs).is_ok() {
                    if is_peer_witness {
                        core.peer_scores
                            .record_healthy_heartbeat(peer_node_id, true, now);
                    }
                } else {
                    core.peer_scores.record_protocol_violation(
                        peer_node_id,
                        Some(remote_ep),
                        is_peer_roster,
                        now,
                    );
                }
            }
        }
        // R2A-10: Ignore inbound `0x62`/`0x63` votes until the 100% ignition barrier is satisfied!
        if vote.block_height != h || !check_ignition_barrier_and_reset_clock(&mut core, h) {
            (Vec::new(), Vec::new(), None, Vec::new())
        } else {
            let prev_r = core.bft.round;
            let was_awaiting = core.bft.is_awaiting_finality();
            let NodeCore { bft, wal, .. } = &mut *core;
            let res = if is_precommit {
                bft.on_precommit(vote, &node.auth_keypair, wal)
            } else {
                bft.on_prevote(vote, &node.auth_keypair, wal)
            };
            let a = handle_bft_wal_result(bft, res);
            if core.bft.round > prev_r {
                core.round_started_at = Instant::now();
                let prop_hint = core.bft.proposer_for_round_opt(core.bft.round);
                let (targets, votes) =
                    collect_prior_round_prevotes_for_relay(&core.bft, node.node_id, &a);
                (a, targets, prop_hint, votes)
            } else {
                if !was_awaiting && core.bft.is_awaiting_finality() {
                    core.round_started_at = Instant::now();
                }
                (a, Vec::new(), None, Vec::new())
            }
        }
    };
    if !acts.is_empty() {
        dispatch_bft_actions(node.clone(), acts).await;
    }
    if !relay_votes.is_empty() {
        spawn_relay_prevotes_to_connected_witnesses(
            node,
            relay_targets,
            relay_proposer,
            relay_votes,
        );
    }
}

pub(super) async fn handle_want_proposal(
    node: &NodeInner,
    peer_node_id: NodeId,
    val: &CborValue,
    mut send: SendStream,
) {
    let Ok(req) = WantProposal::from_cbor(val) else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    };
    // R2A-08: Enforce witness-only `0x65 WANT_PROPOSAL` BEFORE acquiring upload slots or encoding!
    let is_witness = {
        let core = node.core.lock().unwrap();
        core.bft.cfg.witnesses.contains(&peer_node_id)
    };
    if !is_witness {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    }
    let Ok(_upload_permit) = node.proposal_upload_sem.clone().try_acquire_owned() else {
        let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
        let _ = send.finish();
        return;
    };
    let maybe_prop = {
        let core = node.core.lock().unwrap();
        core.bft.on_want_proposal(peer_node_id, &req)
    };
    if let Some(BftAction::RespondProposal { propose, .. }) = maybe_prop {
        if write_status_and_frame_timeout(
            &mut send,
            TAG_BLOCK_PROPOSE,
            propose.encode_canonical(),
            Duration::from_secs(25),
        )
        .await
        .is_ok()
        {
            let _ = send.finish();
            let _ = tokio::time::timeout(Duration::from_secs(5), send.stopped()).await;
            return;
        }
    } else {
        let _ = write_status(&mut send, StreamStatus::NotFound).await;
    }
    let _ = send.finish();
}

pub(super) async fn handle_double_sign_report(
    node: &NodeInner,
    val: &CborValue,
    mut send: SendStream,
) {
    if let Ok(ds) = DoubleSignReport::from_cbor(val) {
        let accepted = {
            let mut core = node.core.lock().unwrap();
            let h_next = core.store.latest_height() + 1;
            let dup = core.pending_double_signs.iter().any(|x| {
                x.witness_id == ds.witness_id
                    && x.block_height == ds.block_height
                    && x.round == ds.round
                    && x.step == ds.step
            });
            if dup {
                true
            } else if core.pending_double_signs.len() >= MAX_PENDING_DOUBLE_SIGNS {
                false
            } else if verify_double_sign_report_for_pool(&core.store, &core.store, &ds, h_next)
                .is_ok()
            {
                node.metrics
                    .double_signs_detected
                    .fetch_add(1, Ordering::Relaxed);
                if core.double_signs.len() >= MAX_PENDING_DOUBLE_SIGNS {
                    core.double_signs.remove(0);
                }
                core.double_signs.push(ds.clone());
                core.pending_double_signs.push(ds);
                true
            } else {
                node.metrics
                    .invalid_double_signs_rejected
                    .fetch_add(1, Ordering::Relaxed);
                false
            }
        };
        let _ = write_status(
            &mut send,
            if accepted {
                StreamStatus::Ok
            } else {
                StreamStatus::InvalidMsg
            },
        )
        .await;
    } else {
        node.metrics
            .invalid_double_signs_rejected
            .fetch_add(1, Ordering::Relaxed);
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
    }
    let _ = send.finish();
}

fn try_propose_current_round(node: &NodeInner) -> Vec<BftAction> {
    let mut core = node.core.lock().unwrap();
    if core.bft.step == BftStep::Finalized
        || core.bft.step == BftStep::SafetyHalted
        || core.bft.is_awaiting_finality()
    {
        return Vec::new();
    }
    let h = core.bft.cfg.height;
    let r = core.bft.round;
    if !core.proposed_rounds.insert((h, r)) {
        return Vec::new();
    }
    let Some(prev_meta) = h.checked_sub(1).and_then(|hp| core.store.block_meta(hp)) else {
        return Vec::new();
    };
    let ctx = core.store.active_chain_hash(h);
    let now_utc = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // R2A-01: Checked monotonic timestamp increment & i64::MAX guard!
    let Some(min_ts) = prev_meta.timestamp_utc.checked_add(1) else {
        return Vec::new();
    };
    if min_ts > i64::MAX as u64 {
        return Vec::new();
    }
    let ts = now_utc.max(min_ts);
    if ts > i64::MAX as u64 {
        return Vec::new();
    }
    let reveal = node.bls_secret.sign_pop(&bls_seed_reveal_digest(
        node.network,
        &ctx,
        h,
        &prev_meta.next_block_seed,
    ));

    let params_h = core.store.params_at(h);
    let max_body_bytes = params_h.max_block_body_bytes;
    let fresh_propose_budget = params_h
        .max_propose_frame_bytes
        .saturating_sub(params_h.repropose_reserve_bytes)
        .min(MAX_FRESH_PROPOSE_FRAME_BYTES);
    let fits_budgets = |b: &BlockBody, ev: &ProposeEvidence| -> bool {
        let bl = b.encode_canonical().len();
        let el = ev.encode_canonical().len();
        bl <= max_body_bytes && bl.saturating_add(el).saturating_add(4_096) <= fresh_propose_budget
    };

    let is_recovery = core.store.recovery_for_block(h).is_some();
    let body_was_queued = core.queued_bodies.contains_key(&h);
    let mut evidence = ProposeEvidence::default();
    let mut evict_ledger_cids: BTreeSet<Hash32> = BTreeSet::new();
    let mut evict_dispute_cids: BTreeSet<Hash32> = BTreeSet::new();
    let mut evict_review_cases: BTreeSet<Hash32> = BTreeSet::new();
    let mut evict_ds_keys: BTreeSet<(NodeId, u64, u32, u8)> = BTreeSet::new();
    let mut evict_leave_nodes: BTreeSet<NodeId> = BTreeSet::new();
    let mut evict_update_nodes: BTreeSet<NodeId> = BTreeSet::new();

    let mut body = if let Some(queued) = core.queued_bodies.get(&h).cloned() {
        queued
    } else if is_recovery {
        // SPEC-01 §6.2: social-recovery block h = halt_block + 1 must carry empty user payloads!
        BlockBody::default()
    } else {
        let mut b = BlockBody::default();
        let mut seen_sender_seq: BTreeSet<(WalletId, u64)> = BTreeSet::new();

        // 1. Pack verified `0x66 DOUBLE_SIGN_REPORT` slashes (`<= max_disputes_per_block`)
        let mut slash_seen = BTreeSet::new();
        for ds in &core.pending_double_signs {
            let k = (ds.witness_id, ds.block_height, ds.round, ds.step);
            if !slash_seen.insert(k) {
                continue;
            }
            if verify_double_sign_report_for_pool(&core.store, &core.store, ds, h).is_err() {
                evict_ds_keys.insert(k);
                continue;
            }
            if b.double_sign_slashes.len() >= params_h.max_disputes_per_block {
                continue;
            }
            b.double_sign_slashes.push(ds.clone());
            if !fits_budgets(&b, &evidence) {
                b.double_sign_slashes.pop();
                break;
            }
        }

        // 2. Pack verified `0x56 REVIEW_CERT` resolutions (`<= max_disputes_per_block`, sorted by case_id)
        for (&case_id, cert) in &core.pending_review_certs {
            if verify_review_cert_for_pool(&core.store, &core.store, cert, h).is_err() {
                evict_review_cases.insert(case_id);
                continue;
            }
            if b.resolved_disputes.len() >= params_h.max_disputes_per_block {
                continue;
            }
            b.resolved_disputes.push(cert.clone());
            if !fits_budgets(&b, &evidence) {
                b.resolved_disputes.pop();
                break;
            }
        }
        b.resolved_disputes.sort_by_key(|c| c.ruling.case_id);

        // 3. Pack verified `0x02 PROOF_CHALLENGE` disputes (`<= max_disputes_per_block`, sorted by tx_cid)
        let mut seen_dispute_targets = BTreeSet::new();
        for tx in &core.pending_disputes {
            let cid = tx.tx_cid();
            if verify_proof_challenge_for_pool(&core.store, &core.store, tx, h).is_err() {
                evict_dispute_cids.insert(cid);
                continue;
            }
            if b.filed_disputes.len() >= params_h.max_disputes_per_block
                || seen_sender_seq.contains(&(tx.sender, tx.seq_num))
            {
                continue;
            }
            if let TxPayloadHead::ProofChallenge { target_tx_cid, .. } = &tx.payload_head
                && seen_dispute_targets.insert(*target_tx_cid)
            {
                b.filed_disputes.push(tx.clone());
                if fits_budgets(&b, &evidence) {
                    seen_sender_seq.insert((tx.sender, tx.seq_num));
                } else {
                    b.filed_disputes.pop();
                    seen_dispute_targets.remove(target_tx_cid);
                    break;
                }
            }
        }
        b.filed_disputes.sort_by_key(TxHeader::tx_cid);

        // 4. Pack verified `ledger_txs` (`<= max_ledger_txs_per_block`, `<= max_joins_per_block`,
        //    at most 1 DevnetAirdrop per recipient per block without evicting future airdrops!)
        let mut front = Vec::new();
        let mut commits = Vec::new();
        let mut join_count = 0usize;
        let mut seen_join_nodes = BTreeSet::new();
        let mut seen_join_seeds = BTreeSet::new();
        let mut seen_airdrop_recips = BTreeSet::new();
        let mut seen_commit_goals = BTreeSet::new();
        for tx in &core.pending_ledger_txs {
            let cid = tx.tx_cid();
            if verify_ledger_tx_header_for_pool(&core.store, &core.store, tx, h).is_err() {
                evict_ledger_cids.insert(cid);
                continue;
            }
            if front.len() + commits.len() >= params_h.max_ledger_txs_per_block
                || seen_sender_seq.contains(&(tx.sender, tx.seq_num))
            {
                continue;
            }
            match &tx.payload_head {
                TxPayloadHead::DevnetAirdrop { recipient } => {
                    if !seen_airdrop_recips.insert(*recipient) {
                        // Valid for a future block — do NOT evict!
                        continue;
                    }
                }
                TxPayloadHead::NodeBond {
                    node_id,
                    register_opt: Some(spec),
                    ..
                } => {
                    if join_count >= params_h.max_joins_per_block
                        || seen_join_nodes.contains(node_id)
                        || seen_join_seeds.contains(&spec.seed_pubkey)
                    {
                        continue;
                    }
                    join_count += 1;
                    seen_join_nodes.insert(*node_id);
                    seen_join_seeds.insert(spec.seed_pubkey.clone());
                }
                TxPayloadHead::GoalCommit { goal_id, .. }
                    if !seen_commit_goals.insert((tx.sender, goal_id.clone())) =>
                {
                    continue;
                }
                _ => {}
            }
            seen_sender_seq.insert((tx.sender, tx.seq_num));
            if tx.payload_head.tag() == TAG_TX_GOAL_COMMIT {
                commits.push(tx.clone());
            } else {
                front.push(tx.clone());
            }
        }
        // Pack into `b.ledger_txs` honoring CBOR byte budget (`front` first, then `commits`)
        for tx in front.into_iter().chain(commits) {
            b.ledger_txs.push(tx);
            if !fits_budgets(&b, &evidence) {
                b.ledger_txs.pop();
                break;
            }
        }
        b
    };

    // Apply mempool evictions of permanently invalid/stale entries discovered above (`F-01`)
    if !evict_ledger_cids.is_empty() {
        core.pending_ledger_txs
            .retain(|tx| !evict_ledger_cids.contains(&tx.tx_cid()));
    }
    if !evict_dispute_cids.is_empty() {
        core.pending_disputes
            .retain(|tx| !evict_dispute_cids.contains(&tx.tx_cid()));
    }
    for cid in evict_review_cases {
        core.pending_review_certs.remove(&cid);
    }
    if !evict_ds_keys.is_empty() {
        core.pending_double_signs.retain(|ds| {
            !evict_ds_keys.contains(&(ds.witness_id, ds.block_height, ds.round, ds.step))
        });
    }

    let mut slashed_phase2: BTreeSet<NodeId> = BTreeSet::new();
    for ds in &body.double_sign_slashes {
        slashed_phase2.insert(ds.witness_id);
    }
    for cert in &body.resolved_disputes {
        if cert.ruling.verdict == 1 {
            slashed_phase2.extend(cert.ruling.offending_nodes.iter().copied());
        }
    }

    if !is_recovery {
        // 5. Pack ready confirmed `TxExecutionRecord`s into `body.executed_tx_refs` (strictly ascending, in-window)
        if body.executed_tx_refs.is_empty() && !core.pending_records.is_empty() {
            let mut refs: Vec<(Hash32, Hash32)> = Vec::new();
            for (&tx_cid, rec) in &core.pending_records {
                let already_stub = core
                    .store
                    .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, &tx_cid))
                    .is_some();
                let already_rej = core
                    .store
                    .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, &tx_cid))
                    .is_some();
                if already_stub || already_rej {
                    continue;
                }
                if rec.tx_header.block_ref >= h
                    || h > rec
                        .tx_header
                        .block_ref
                        .saturating_add(params_h.tx_inclusion_window_blocks)
                {
                    continue;
                }
                refs.push((tx_cid, rec.outcome_cert.cert_hash()));
            }
            refs.sort_by_key(|a| a.0);
            refs.truncate(params_h.max_executed_txs_per_block);
            for item in refs {
                body.executed_tx_refs.push(item);
                if !body_was_queued && !fits_budgets(&body, &evidence) {
                    body.executed_tx_refs.pop();
                    break;
                }
            }
        }

        // 6. Pack ready `da_confirmed_txs` + supporting `evidence.da_receipts` (`SPEC-01 §6.1 / SPEC-03 §2.2`)
        if body.da_confirmed_txs.is_empty() && !core.pending_da_receipts.is_empty() {
            let valid_archives: BTreeSet<NodeId> = core
                .store
                .get_leaf(StateTreeId::Gas, &key_gas_singleton())
                .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok())
                .map(|g| {
                    g.active_archives_sorted
                        .into_iter()
                        .filter(|nid| !slashed_phase2.contains(nid))
                        .collect()
                })
                .unwrap_or_default();
            if !valid_archives.is_empty() {
                let req_copies = params_h.da_required_copies.min(valid_archives.len()).max(1);
                let max_first = params_h.max_da_receipts_per_block / req_copies;
                let same_block_pass: BTreeSet<Hash32> = body
                    .executed_tx_refs
                    .iter()
                    .filter_map(|(cid, _)| {
                        core.pending_records.get(cid).and_then(|r| {
                            (r.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS)
                                .then_some(*cid)
                        })
                    })
                    .collect();
                for (&tx_cid, by_arch) in &core.pending_da_receipts {
                    if body.da_confirmed_txs.len() >= max_first
                        || evidence.da_receipts.len().saturating_add(req_copies) > 512
                    {
                        break;
                    }
                    let in_stubs = same_block_pass.contains(&tx_cid)
                        || core
                            .store
                            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, &tx_cid))
                            .is_some();
                    let already_da = core
                        .store
                        .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_DA_CONFIRMED, &tx_cid))
                        .is_some();
                    if !in_stubs || already_da {
                        continue;
                    }
                    let Some(exp_mh) = lookup_manifest_hash(
                        &core.store,
                        &core.pending_records,
                        &core.tx_manifest_hashes,
                        &tx_cid,
                    ) else {
                        continue;
                    };
                    let mut valid_rcpts = Vec::new();
                    for (arch_id, rcpt) in by_arch {
                        if valid_archives.contains(arch_id)
                            && verify_da_receipt(
                                &core.store,
                                &core.store,
                                rcpt,
                                h,
                                &exp_mh,
                                &valid_archives,
                            )
                            .is_ok()
                        {
                            valid_rcpts.push(rcpt.clone());
                        }
                    }
                    if valid_rcpts.len() >= req_copies {
                        let added: Vec<_> = valid_rcpts.into_iter().take(req_copies).collect();
                        let prev_ev_len = evidence.da_receipts.len();
                        body.da_confirmed_txs.push(tx_cid);
                        evidence.da_receipts.extend(added);
                        if !body_was_queued && !fits_budgets(&body, &evidence) {
                            body.da_confirmed_txs.pop();
                            evidence.da_receipts.truncate(prev_ev_len);
                            break;
                        }
                    }
                }
                body.da_confirmed_txs.sort();
            }
        }
    }

    // 7 (was Step 8, moved BEFORE LEASE_EXPIRED and OUTSIDE `!is_recovery`, `R2A-04`):
    // SPEC-01 §6.1 Phase 6a: archive audit slice (`h % archive_audit_interval_blocks == 0`).
    // Must populate `passed_archive_nodes = slice` on BOTH normal AND recovery blocks when
    // `archivable_list_len(h - 1) == 0` so recovery at audit heights never deadlocks!
    if h.is_multiple_of(params_h.archive_audit_interval_blocks)
        && body.passed_archive_nodes.is_empty()
    {
        let slice = compute_archive_audit_slice(&core.store, &core.store, h, &slashed_phase2);
        if !slice.is_empty() {
            if core.store.archivable_list_len(h - 1) == 0 {
                body.passed_archive_nodes = slice;
            } else if !is_recovery
                && let Some(proofs_for_h) = core.pending_archive_audits.get(&h)
            {
                for &nid in &slice {
                    if evidence.archive_audits.len() >= params_h.max_archive_audits_per_block {
                        break;
                    }
                    if let Some(proof) = proofs_for_h.get(&nid)
                        && verify_archive_audit_proof(&core.store, &core.store, proof, h, &slice)
                            .is_ok()
                    {
                        body.passed_archive_nodes.push(nid);
                        evidence.archive_audits.push(proof.clone());
                        if !body_was_queued && !fits_budgets(&body, &evidence) {
                            body.passed_archive_nodes.pop();
                            evidence.archive_audits.pop();
                            break;
                        }
                    }
                }
                body.passed_archive_nodes.sort();
            }
        }
    }

    if !is_recovery {
        // 8. Pack verified `0x31 NODE_LEAVE` + `0x32 NODE_HEARTBEAT` (`NODE_LEAVE > NODE_HEARTBEAT`),
        //    then validate & pack `reason = 2 (LEASE_EXPIRED)` ONLY for non-renewed expired nodes (`F-01`, `R2A-04`)!
        if body.dropped_nodes.is_empty() && !core.pending_node_leaves.is_empty() {
            for (&nid, env) in &core.pending_node_leaves {
                if slashed_phase2.contains(&nid) {
                    continue;
                }
                if verify_node_control_envelope(&core.store, &core.store, env, h).is_err() {
                    evict_leave_nodes.insert(nid);
                    continue;
                }
                if body.dropped_nodes.len() >= MAX_DROPPED_NODES_PER_BLOCK
                    || evidence.node_controls.len() >= 512
                {
                    break;
                }
                body.dropped_nodes.push((nid, 1u8)); // 1 = GRACEFUL_LEAVE
                evidence.node_controls.push(env.clone());
                if !body_was_queued && !fits_budgets(&body, &evidence) {
                    body.dropped_nodes.pop();
                    evidence.node_controls.pop();
                    break;
                }
            }
        }
        let leaving_ids: BTreeSet<NodeId> = body.dropped_nodes.iter().map(|(id, _)| *id).collect();
        if body.node_updates.is_empty() && !core.pending_node_updates.is_empty() {
            for (&nid, (env, upd)) in &core.pending_node_updates {
                if slashed_phase2.contains(&nid) || leaving_ids.contains(&nid) {
                    continue;
                }
                if verify_node_control_envelope(&core.store, &core.store, env, h).is_err() {
                    evict_update_nodes.insert(nid);
                    continue;
                }
                if body.node_updates.len() >= params_h.max_node_updates_per_block
                    || evidence.node_controls.len() >= 512
                {
                    break;
                }
                body.node_updates.push(upd.clone());
                evidence.node_controls.push(env.clone());
                if !body_was_queued && !fits_budgets(&body, &evidence) {
                    body.node_updates.pop();
                    evidence.node_controls.pop();
                    break;
                }
            }
            body.node_updates.sort_by_key(|u| u.node_id);
        }
        // F-01 / R2A-04: Emit `reason = 2 (LEASE_EXPIRED)` ONLY AFTER accounting for ALL Phase 6b
        // automatic & explicit lease renewals (`orig_proposer_id`, Phase 4 checkers,
        // `passed_archive_nodes`, and `node_updates`)!
        if !body_was_queued
            && let Some(pre_roster) = resolve_effective_pre_roster(&core.store, h)
        {
            let mut renewed_ids: BTreeSet<NodeId> =
                body.node_updates.iter().map(|u| u.node_id).collect();
            renewed_ids.insert(node.node_id);
            renewed_ids.extend(body.passed_archive_nodes.iter().copied());
            for (tx_cid, cert_hash) in &body.executed_tx_refs {
                if let Some(rec) = core
                    .records_by_cert
                    .get(&(*tx_cid, *cert_hash))
                    .or_else(|| core.pending_records.get(tx_cid))
                {
                    for att in &rec.outcome_cert.attestations {
                        renewed_ids.insert(att.checker_node_id);
                    }
                }
            }
            for (&nid, leaf) in &pre_roster {
                if body.dropped_nodes.len() >= MAX_DROPPED_NODES_PER_BLOCK {
                    break;
                }
                if slashed_phase2.contains(&nid)
                    || leaving_ids.contains(&nid)
                    || renewed_ids.contains(&nid)
                {
                    continue;
                }
                if leaf.lease_until_block < h {
                    body.dropped_nodes.push((nid, 2u8)); // 2 = LEASE_EXPIRED
                    if !fits_budgets(&body, &evidence) {
                        body.dropped_nodes.pop();
                        break;
                    }
                }
            }
        }
        body.dropped_nodes.sort_by_key(|x| x.0);
        body.dropped_nodes.dedup_by_key(|x| x.0);
    }

    for nid in evict_leave_nodes {
        core.pending_node_leaves.remove(&nid);
    }
    for nid in evict_update_nodes {
        core.pending_node_updates.remove(&nid);
    }

    let NodeCore {
        lips,
        store,
        wal,
        bft,
        pending_records,
        pending_ledger_txs,
        ..
    } = &mut *core;

    let res = bft.try_propose(&node.auth_keypair, wal, |round| {
        // Fast path: full assembled candidate body succeeds cleanly in O(1).
        if let Ok((hdr, body_built, _)) = build_candidate_block(
            store,
            store,
            lips,
            h,
            node.node_id,
            round,
            ts,
            reveal.clone(),
            body.clone(),
            pending_records,
            !body_was_queued,
        ) {
            // Keep `evidence.da_receipts` trimmed to `body_built.da_confirmed_txs`
            let da_set: BTreeSet<Hash32> = body_built.da_confirmed_txs.iter().copied().collect();
            evidence.da_receipts.retain(|r| da_set.contains(&r.tx_cid));
            return Some((hdr, body_built, evidence));
        }
        if body_was_queued {
            return None;
        }

        // F-01 / R2A-04 Zero-Halt Incremental Dry-Run Fallback: one conflicting/poisoned mempool entry
        // MUST NEVER halt block production! Pre-populate mandatory `passed_archive_nodes` on audit
        // heights with empty `ArchivableList[h-1]` so dry-run trials and safety net always succeed!
        let empty_archivable_audit = h.is_multiple_of(params_h.archive_audit_interval_blocks)
            && store.archivable_list_len(h - 1) == 0;
        let base_empty_body = |slashed: &BTreeSet<NodeId>| -> BlockBody {
            let mut b = BlockBody::default();
            if empty_archivable_audit {
                b.passed_archive_nodes = compute_archive_audit_slice(store, store, h, slashed);
            }
            b
        };
        let phase2_slashed_of = |b: &BlockBody| -> BTreeSet<NodeId> {
            let mut s = BTreeSet::new();
            for ds in &b.double_sign_slashes {
                s.insert(ds.witness_id);
            }
            for cert in &b.resolved_disputes {
                if cert.ruling.verdict == 1 {
                    s.extend(cert.ruling.offending_nodes.iter().copied());
                }
            }
            s
        };
        let mut safe_body = base_empty_body(&BTreeSet::new());
        let mut safe_ev = ProposeEvidence::default();
        let mut bad_ledger_cids = BTreeSet::new();

        for ds in &body.double_sign_slashes {
            let mut trial = safe_body.clone();
            trial.double_sign_slashes.push(ds.clone());
            if empty_archivable_audit {
                trial.passed_archive_nodes =
                    compute_archive_audit_slice(store, store, h, &phase2_slashed_of(&trial));
            }
            if fits_budgets(&trial, &safe_ev)
                && build_candidate_block(
                    store,
                    store,
                    lips,
                    h,
                    node.node_id,
                    round,
                    ts,
                    reveal.clone(),
                    trial.clone(),
                    pending_records,
                    false,
                )
                .is_ok()
            {
                safe_body = trial;
            }
        }
        for cert in &body.resolved_disputes {
            let mut trial = safe_body.clone();
            trial.resolved_disputes.push(cert.clone());
            trial.resolved_disputes.sort_by_key(|c| c.ruling.case_id);
            if empty_archivable_audit {
                trial.passed_archive_nodes =
                    compute_archive_audit_slice(store, store, h, &phase2_slashed_of(&trial));
            }
            if fits_budgets(&trial, &safe_ev)
                && build_candidate_block(
                    store,
                    store,
                    lips,
                    h,
                    node.node_id,
                    round,
                    ts,
                    reveal.clone(),
                    trial.clone(),
                    pending_records,
                    false,
                )
                .is_ok()
            {
                safe_body = trial;
            }
        }
        for tx in &body.filed_disputes {
            let mut trial = safe_body.clone();
            trial.filed_disputes.push(tx.clone());
            trial.filed_disputes.sort_by_key(TxHeader::tx_cid);
            if fits_budgets(&trial, &safe_ev)
                && build_candidate_block(
                    store,
                    store,
                    lips,
                    h,
                    node.node_id,
                    round,
                    ts,
                    reveal.clone(),
                    trial.clone(),
                    pending_records,
                    false,
                )
                .is_ok()
            {
                safe_body = trial;
            }
        }
        if !body.executed_tx_refs.is_empty() {
            let mut trial = safe_body.clone();
            trial.executed_tx_refs = body.executed_tx_refs.clone();
            if let Ok((_, built, _)) = build_candidate_block(
                store,
                store,
                lips,
                h,
                node.node_id,
                round,
                ts,
                reveal.clone(),
                trial,
                pending_records,
                true,
            ) && fits_budgets(&built, &safe_ev)
            {
                safe_body.executed_tx_refs = built.executed_tx_refs;
            }
        }
        for &cid in &body.da_confirmed_txs {
            let mut trial = safe_body.clone();
            trial.da_confirmed_txs.push(cid);
            trial.da_confirmed_txs.sort();
            let mut trial_ev = safe_ev.clone();
            trial_ev.da_receipts.extend(
                evidence
                    .da_receipts
                    .iter()
                    .filter(|r| r.tx_cid == cid)
                    .cloned(),
            );
            if fits_budgets(&trial, &trial_ev)
                && build_candidate_block(
                    store,
                    store,
                    lips,
                    h,
                    node.node_id,
                    round,
                    ts,
                    reveal.clone(),
                    trial.clone(),
                    pending_records,
                    false,
                )
                .is_ok()
            {
                safe_body = trial;
                safe_ev = trial_ev;
            }
        }
        for tx in &body.ledger_txs {
            let mut trial = safe_body.clone();
            trial.ledger_txs.push(tx.clone());
            if fits_budgets(&trial, &safe_ev)
                && build_candidate_block(
                    store,
                    store,
                    lips,
                    h,
                    node.node_id,
                    round,
                    ts,
                    reveal.clone(),
                    trial.clone(),
                    pending_records,
                    false,
                )
                .is_ok()
            {
                safe_body = trial;
            } else if verify_ledger_tx_header_for_pool(store, store, tx, h).is_err() {
                bad_ledger_cids.insert(tx.tx_cid());
            }
        }
        if !bad_ledger_cids.is_empty() {
            pending_ledger_txs.retain(|tx| !bad_ledger_cids.contains(&tx.tx_cid()));
        }
        for upd in &body.node_updates {
            let mut trial = safe_body.clone();
            trial.node_updates.push(upd.clone());
            trial.node_updates.sort_by_key(|u| u.node_id);
            let mut trial_ev = safe_ev.clone();
            if let Some(env) = evidence
                .node_controls
                .iter()
                .find(|e| e.node_id == upd.node_id)
            {
                trial_ev.node_controls.push(env.clone());
            }
            if fits_budgets(&trial, &trial_ev)
                && build_candidate_block(
                    store,
                    store,
                    lips,
                    h,
                    node.node_id,
                    round,
                    ts,
                    reveal.clone(),
                    trial.clone(),
                    pending_records,
                    false,
                )
                .is_ok()
            {
                safe_body = trial;
                safe_ev = trial_ev;
            }
        }
        for &(nid, reason) in &body.dropped_nodes {
            let mut trial = safe_body.clone();
            trial.dropped_nodes.push((nid, reason));
            trial.dropped_nodes.sort_by_key(|x| x.0);
            let mut trial_ev = safe_ev.clone();
            if reason == 1
                && let Some(env) = evidence.node_controls.iter().find(|e| e.node_id == nid)
            {
                trial_ev.node_controls.push(env.clone());
            }
            if fits_budgets(&trial, &trial_ev)
                && build_candidate_block(
                    store,
                    store,
                    lips,
                    h,
                    node.node_id,
                    round,
                    ts,
                    reveal.clone(),
                    trial.clone(),
                    pending_records,
                    false,
                )
                .is_ok()
            {
                safe_body = trial;
                safe_ev = trial_ev;
            }
        }
        if !empty_archivable_audit && !body.passed_archive_nodes.is_empty() {
            for &nid in &body.passed_archive_nodes {
                let mut trial = safe_body.clone();
                trial.passed_archive_nodes.push(nid);
                trial.passed_archive_nodes.sort();
                trial.passed_archive_nodes.dedup();
                let mut trial_ev = safe_ev.clone();
                if let Some(proof) = evidence
                    .archive_audits
                    .iter()
                    .find(|p| p.archive_node_id == nid)
                {
                    trial_ev.archive_audits.push(proof.clone());
                }
                if fits_budgets(&trial, &trial_ev)
                    && build_candidate_block(
                        store,
                        store,
                        lips,
                        h,
                        node.node_id,
                        round,
                        ts,
                        reveal.clone(),
                        trial.clone(),
                        pending_records,
                        false,
                    )
                    .is_ok()
                {
                    safe_body = trial;
                    safe_ev = trial_ev;
                }
            }
        }

        if let Ok((hdr, body_built, _)) = build_candidate_block(
            store,
            store,
            lips,
            h,
            node.node_id,
            round,
            ts,
            reveal.clone(),
            safe_body,
            pending_records,
            false,
        ) {
            return Some((hdr, body_built, safe_ev));
        }

        // Ultimate safety net: empty valid block (with mandatory empty-list audit slice if audit height!)
        let (hdr, body_built, _) = build_candidate_block(
            store,
            store,
            lips,
            h,
            node.node_id,
            round,
            ts,
            reveal,
            base_empty_body(&BTreeSet::new()),
            pending_records,
            false,
        )
        .ok()?;
        Some((hdr, body_built, ProposeEvidence::default()))
    });
    handle_bft_wal_result(bft, res)
}

fn verify_and_handle_propose(node: &NodeInner, prop: BlockPropose) -> Vec<BftAction> {
    let mut core = node.core.lock().unwrap();
    let h = core.bft.cfg.height;
    if prop.block_height != h || !check_ignition_barrier_and_reset_clock(&mut core, h) {
        return Vec::new();
    }
    // R2A-01: Enforce `SPEC-01 §4.2` witness future-timestamp guard for fresh proposals before voting!
    let now_utc = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let hh = prop.header.header_hash();
    if !core.bft.has_quorum_qc_backing(&hh)
        && !propose_timestamp_within_wall_clock(node.network, &prop, now_utc)
    {
        return Vec::new();
    }
    let is_fresh = prop.locked_qc.is_none();
    let evidence = prop.evidence.clone();
    let NodeCore {
        lips,
        store,
        wal,
        bft,
        pending_records,
        records_by_cert,
        tx_manifest_hashes,
        ..
    } = &mut *core;
    let res = bft.on_propose(prop, &node.auth_keypair, wal, |hdr, body| {
        let block_recs = resolve_records_for_body(store, pending_records, records_by_cert, body);
        if apply_block(store, store, lips, hdr, body, &block_recs).is_err() {
            return false;
        }
        if is_fresh
            && verify_propose_evidence(store, store, hdr, body, &evidence, |cid| {
                lookup_manifest_hash(store, pending_records, tx_manifest_hashes, cid)
            })
            .is_err()
        {
            return false;
        }
        true
    });
    handle_bft_wal_result(bft, res)
}

pub(super) fn dispatch_bft_actions(
    node: Arc<NodeInner>,
    actions: Vec<BftAction>,
) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
        for act in actions {
            match act {
                BftAction::BroadcastPropose(prop) => {
                    let targets: Vec<NodeId> = {
                        let core = node.core.lock().unwrap();
                        let mut ts: Vec<NodeId> = core
                            .bft
                            .cfg
                            .witnesses
                            .iter()
                            .copied()
                            .filter(|&t| t != node.node_id)
                            .collect();
                        // Send to lowest-RTT witnesses first so they prevote fast and immediately
                        // serve `0x65 WANT_PROPOSAL` relay to distant continents!
                        ts.sort_by(|a, b| {
                            core.geo
                                .rtt_ms(a)
                                .total_cmp(&core.geo.rtt_ms(b))
                                .then_with(|| a.cmp(b))
                        });
                        ts
                    };
                    // Pace heavy (`> 256 KiB`) proposals at concurrency=2 so 4 × 3-4 MiB BBRv3 flows
                    // never burst-overflow a single 40 Mbps home broadband uplink (`tc tbf`) into RTO!
                    let is_heavy =
                        prop.body.ledger_txs.len() > 32 || prop.body.executed_tx_refs.len() > 32;
                    let max_conc = if is_heavy { 2 } else { targets.len().max(1) };
                    let prop_sem = Arc::new(Semaphore::new(max_conc));
                    let node_outer = node.clone();
                    tokio::spawn(async move {
                        for t in targets {
                            let Ok(permit) = prop_sem.clone().acquire_owned().await else {
                                break;
                            };
                            let node_c = node_outer.clone();
                            let p_c = prop.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                if let Ok(conn) = get_or_connect_peer(node_c.clone(), t, None).await
                                {
                                    let res = send_one_way_typed_timeout(
                                        &conn,
                                        TAG_BLOCK_PROPOSE,
                                        &p_c,
                                        Duration::from_secs(25),
                                    )
                                    .await;
                                    if res.is_err() && conn.close_reason().is_some() {
                                        remove_peer_if_matching(&node_c, &t, conn.stable_id())
                                            .await;
                                    }
                                }
                            });
                        }
                    });
                }
                BftAction::BroadcastPrevote(vote) => {
                    let targets = {
                        let core = node.core.lock().unwrap();
                        core.bft.cfg.witnesses.clone()
                    };
                    // Byzantine equivocation mode: ALSO broadcast a conflicting vote for a fake hash!
                    let mut extra_votes = vec![vote.clone()];
                    if node.byzantine == ByzantineMode::EquivocateVotes {
                        let ctx = {
                            let core = node.core.lock().unwrap();
                            core.store.active_chain_hash(vote.block_height)
                        };
                        let fake_h =
                            sha256(&[b"byz-equiv-".as_slice(), &vote.round.to_be_bytes()].concat());
                        let mut v2 = Vote {
                            block_height: vote.block_height,
                            round: vote.round,
                            header_hash_opt: Some(fake_h),
                            witness_id: node.node_id,
                            sig: AuthSig {
                                alg_id: node.auth_keypair.alg_id(),
                                sig_bytes: Vec::new(),
                            },
                        };
                        let d = v2.prevote_digest(node.network, &ctx);
                        v2.sig = node.auth_keypair.sign_deterministic(&d).unwrap();
                        extra_votes.push(v2);
                    }
                    for v_send in extra_votes {
                        for &t in &targets {
                            if t == node.node_id {
                                continue;
                            }
                            let node_c = node.clone();
                            let vc = v_send.clone();
                            tokio::spawn(async move {
                                if let Ok(conn) = get_or_connect_peer(node_c, t, None).await {
                                    let _ =
                                        send_one_way_typed(&conn, TAG_BLOCK_PREVOTE, &vc).await;
                                }
                            });
                        }
                    }
                }
                BftAction::BroadcastPrecommit(vote) => {
                    let targets = {
                        let core = node.core.lock().unwrap();
                        core.bft.cfg.witnesses.clone()
                    };
                    for t in targets {
                        if t == node.node_id {
                            continue;
                        }
                        let node_c = node.clone();
                        let vc = vote.clone();
                        tokio::spawn(async move {
                            if let Ok(conn) = get_or_connect_peer(node_c, t, None).await {
                                let _ = send_one_way_typed(&conn, TAG_BLOCK_PRECOMMIT, &vc).await;
                            }
                        });
                    }
                }
                BftAction::RequestProposal {
                    target_witnesses,
                    request,
                } => {
                    // Rank `0x65 WANT_PROPOSAL` targets via `PeerScoreTable` so healthy low-RTT
                    // witnesses are queried first instead of hitting flaky/offline witnesses first!
                    let ranked_targets = {
                        let mut core = node.core.lock().unwrap();
                        let h_next = core.store.latest_height() + 1;
                        let roster: BTreeSet<NodeId> =
                            resolve_effective_pre_roster(&core.store, h_next)
                                .map(|r| r.into_keys().collect())
                                .unwrap_or_default();
                        let mut ranked = core.peer_scores.rank_peers_for_pull(
                            &target_witnesses,
                            &roster,
                            Instant::now(),
                        );
                        // Active-witness liveness safety net: append any remaining witnesses as
                        // last-resort fallback so consensus can never self-lock on missing proposals.
                        for &w in &target_witnesses {
                            if !ranked.contains(&w) {
                                ranked.push(w);
                            }
                        }
                        ranked
                    };
                    let node_c = node.clone();
                    tokio::spawn(async move {
                        for t in ranked_targets {
                            if t == node_c.node_id {
                                continue;
                            }
                            let is_roster = is_on_chain_roster_peer(&node_c, &t);
                            let req_started = Instant::now();
                            let conn = match get_or_connect_peer(node_c.clone(), t, None).await {
                                Ok(c) => c,
                                Err(err) => {
                                    // `get_or_connect_peer` already records timeout on `"connect timeout"`.
                                    if !err.contains("timeout")
                                        && !err.contains("cooldown")
                                        && !err.contains("hard-banned")
                                    {
                                        node_c.core.lock().unwrap().peer_scores.record_timeout(
                                            t,
                                            is_roster,
                                            Instant::now(),
                                        );
                                    }
                                    continue;
                                }
                            };
                            let remote_ep = conn.remote_id();
                            let Ok((mut send, mut recv)) = conn.open_bi().await else {
                                if conn.close_reason().is_some() {
                                    remove_peer_if_matching(&node_c, &t, conn.stable_id()).await;
                                } else {
                                    node_c.core.lock().unwrap().peer_scores.record_timeout(
                                        t,
                                        is_roster,
                                        Instant::now(),
                                    );
                                }
                                continue;
                            };
                            if write_typed_frame(&mut send, TAG_WANT_PROPOSAL, &request)
                                .await
                                .is_err()
                            {
                                if conn.close_reason().is_some() {
                                    remove_peer_if_matching(&node_c, &t, conn.stable_id()).await;
                                } else {
                                    node_c.core.lock().unwrap().peer_scores.record_timeout(
                                        t,
                                        is_roster,
                                        Instant::now(),
                                    );
                                }
                                continue;
                            }
                            let _ = send.finish();
                            match read_status_and_frame(
                                &mut recv,
                                TAG_BLOCK_PROPOSE,
                                Duration::from_secs(25),
                            )
                            .await
                            {
                                Ok(Ok((_, val))) => {
                                    let elapsed = req_started.elapsed();
                                    let rtt_ms = elapsed.as_secs_f64() * 1_000.0;
                                    let Ok(prop) = BlockPropose::from_cbor(&val) else {
                                        node_c
                                            .core
                                            .lock()
                                            .unwrap()
                                            .peer_scores
                                            .record_protocol_violation(
                                                t,
                                                Some(remote_ep),
                                                is_roster,
                                                Instant::now(),
                                            );
                                        continue;
                                    };
                                    // F-05 + R2A-01: Pre-check pulled `0x65` proposal signature/hash/timestamp/quota BEFORE `0x70` pulls!
                                    let (pre_ok, is_forged) = {
                                        let core = node_c.core.lock().unwrap();
                                        let now_utc = SystemTime::now()
                                            .duration_since(UNIX_EPOCH)
                                            .unwrap_or_default()
                                            .as_secs();
                                        let params = core.store.params_at(core.bft.cfg.height);
                                        let same_height =
                                            core.bft.cfg.height == request.block_height;
                                        let ts_ok = core
                                            .bft
                                            .has_quorum_qc_backing(&request.header_hash)
                                            || propose_timestamp_within_wall_clock(
                                                node_c.network,
                                                &prop,
                                                now_utc,
                                            );
                                        let hash_ok =
                                            prop.header.header_hash() == request.header_hash;
                                        let precheck_ok = core.bft.precheck_propose_before_pulls(
                                            &prop,
                                            params.max_executed_txs_per_block,
                                            params.max_block_body_bytes,
                                        );
                                        let ok = ts_ok && hash_ok && precheck_ok;
                                        let forged = same_height
                                            && !matches!(
                                                core.bft.step,
                                                BftStep::Finalized | BftStep::SafetyHalted
                                            )
                                            && (!hash_ok || !precheck_ok);
                                        (ok, forged)
                                    };
                                    if !pre_ok {
                                        if is_forged {
                                            node_c
                                                .core
                                                .lock()
                                                .unwrap()
                                                .peer_scores
                                                .record_protocol_violation(
                                                    t,
                                                    Some(remote_ep),
                                                    is_roster,
                                                    Instant::now(),
                                                );
                                        }
                                        continue;
                                    }
                                    if !prop.body.executed_tx_refs.is_empty() {
                                        ensure_missing_tx_records(
                                            node_c.clone(),
                                            &prop.body.executed_tx_refs,
                                            vec![t],
                                        )
                                        .await;
                                    }
                                    let acts = verify_and_handle_propose(&node_c, prop);
                                    if !acts.is_empty() {
                                        dispatch_bft_actions(node_c.clone(), acts).await;
                                    }
                                    // R2A-09: Only stop pulling once `request.header_hash` was actually
                                    // accepted (or height/step moved on), so a Byzantine witness stripping
                                    // unsigned `ProposeEvidence` cannot abort fallback to honest witnesses!
                                    let accepted_or_done = {
                                        let mut core = node_c.core.lock().unwrap();
                                        let done = core
                                            .bft
                                            .proposals
                                            .contains_key(&request.header_hash)
                                            || core.bft.cfg.height != request.block_height
                                            || matches!(
                                                core.bft.step,
                                                BftStep::Finalized | BftStep::SafetyHalted
                                            );
                                        if done {
                                            core.geo.record_rtt(t, elapsed);
                                            core.peer_scores.record_proposal_delivered(
                                                t,
                                                is_roster,
                                                Some(rtt_ms),
                                                Instant::now(),
                                            );
                                        }
                                        done
                                    };
                                    if accepted_or_done {
                                        break;
                                    }
                                }
                                Ok(Err(_)) => {}
                                Err(wire_err) => {
                                    if matches!(
                                        wire_err,
                                        WireIoError::Frame(_)
                                            | WireIoError::Cbor(_)
                                            | WireIoError::UnexpectedTag { .. }
                                            | WireIoError::InvalidStatus(_)
                                    ) {
                                        node_c
                                            .core
                                            .lock()
                                            .unwrap()
                                            .peer_scores
                                            .record_protocol_violation(
                                                t,
                                                Some(remote_ep),
                                                is_roster,
                                                Instant::now(),
                                            );
                                    } else if conn.close_reason().is_some() {
                                        remove_peer_if_matching(&node_c, &t, conn.stable_id())
                                            .await;
                                    } else {
                                        node_c.core.lock().unwrap().peer_scores.record_timeout(
                                            t,
                                            is_roster,
                                            Instant::now(),
                                        );
                                    }
                                }
                            }
                        }
                    });
                }
                BftAction::RespondProposal { .. } => {}
                BftAction::EmitDoubleSign(ds) => {
                    node.metrics
                        .double_signs_detected
                        .fetch_add(1, Ordering::Relaxed);
                    let should_broadcast = {
                        let mut core = node.core.lock().unwrap();
                        if core.double_signs.len() >= MAX_PENDING_DOUBLE_SIGNS {
                            core.double_signs.remove(0);
                        }
                        core.double_signs.push(ds.clone());
                        let dup = core.pending_double_signs.iter().any(|x| {
                            x.witness_id == ds.witness_id
                                && x.block_height == ds.block_height
                                && x.round == ds.round
                                && x.step == ds.step
                        });
                        if !dup && core.pending_double_signs.len() < MAX_PENDING_DOUBLE_SIGNS {
                            core.pending_double_signs.push(ds.clone());
                        }
                        // F-12: Deduplicate outbound `0x66` broadcasts per `(witness_id, height)`.
                        core.broadcast_double_signs
                            .insert((ds.witness_id, ds.block_height))
                    };
                    if should_broadcast {
                        let peers: Vec<NodeId> = node.peers.read().await.keys().copied().collect();
                        for t in peers {
                            let node_c = node.clone();
                            let dsc = ds.clone();
                            tokio::spawn(async move {
                                if let Ok(conn) = get_or_connect_peer(node_c, t, None).await {
                                    let _ = send_one_way_typed(&conn, TAG_DOUBLE_SIGN_REPORT, &dsc)
                                        .await;
                                }
                            });
                        }
                    }
                }
                BftAction::FinalizeBlock(block) => {
                    let next_h = block.header.block_height + 1;
                    if commit_finalized_block(&node, &block) {
                        spawn_post_commit_archive_tasks(&node, next_h);
                        announce_and_seed_s2d(node.clone(), block).await;
                    }
                }
                BftAction::SafetyHalt(reason) => {
                    let (h, logged_reason) = {
                        let mut core = node.core.lock().unwrap();
                        let h = core.bft.cfg.height;
                        let existing = core.bft.safety_halt_reason().map(str::to_string);
                        match existing {
                            Some(detail) if !detail.is_empty() => {
                                core.bft.set_safety_halt(detail.clone());
                                (h, detail)
                            }
                            _ => {
                                core.bft.set_safety_halt(reason);
                                (h, reason.to_string())
                            }
                        }
                    };
                    eprintln!("[CRITICAL][SAFETY_HALT] height={h} reason={logged_reason}");
                }
            }
        }
    })
}

/// Post-commit actions run strictly AFTER releasing `node.core`:
/// - `#13`: Immediately refresh `MemoryLookup` from `PeerDirectory` for the newly committed/recovery Roster.
/// - `#18`: Broadcast `0x7A(HAVE)` to connected peers if an in-flight S2d assembly was upgraded to
///   completed servable shards right before pruning!
fn post_commit_after_core_unlock(
    node: &Arc<NodeInner>,
    s2d_have_notify: Option<ShardBitmapNotify>,
) {
    super::committee_disputes::refresh_roster_lookup_from_directory(node);
    if let Some(notify) = s2d_have_notify
        && let Ok(handle) = tokio::runtime::Handle::try_current()
    {
        let node_c = node.clone();
        handle.spawn(async move {
            let peers: Vec<NodeId> = {
                let guard = node_c.peers.read().await;
                guard
                    .iter()
                    .filter(|(_, sess)| sess.conn.close_reason().is_none())
                    .map(|(id, _)| *id)
                    .collect()
            };
            if peers.is_empty() {
                return;
            }
            broadcast_have_bitmask(
                node_c,
                &peers,
                notify.block_height,
                notify.header_hash,
                notify.have_bitmask,
            )
            .await;
        });
    }
}

/// F-02 + F-03: Single-pass finalized-block verification & commit (`apply_block` runs ONCE!).
/// Routes inline `0x82`, S2d-reconstructed blocks, and `0x74/0x75` strictly through
/// `BftEngine::on_finalized_block` before committing, rolling back `BftStep::Finalized` if
/// SQLite commit fails so a node can never brick at `Finalized`.
pub(super) fn finalize_and_commit_block(node: &Arc<NodeInner>, block: &Block) -> bool {
    let commit_outcome = {
        let mut core = node.core.lock().unwrap();
        if core.bft.step == BftStep::SafetyHalted {
            return false;
        }
        let h = block.header.block_height;
        if h != core.store.latest_height() + 1 || h != core.bft.cfg.height {
            return false;
        }
        let mut cached: Option<(BTreeMap<Hash32, TxExecutionRecord>, BlockApplyResult)> = None;
        let acts = {
            let NodeCore {
                store,
                lips,
                bft,
                pending_records,
                records_by_cert,
                ..
            } = &mut *core;
            bft.on_finalized_block(block.clone(), |hdr, body| {
                let block_recs =
                    resolve_records_for_body(store, pending_records, records_by_cert, body);
                if block_recs.len() != body.executed_tx_refs.len() {
                    return false;
                }
                match apply_block(store, store, lips, hdr, body, &block_recs) {
                    Ok(res) => {
                        cached = Some((block_recs, res));
                        true
                    }
                    Err(_) => false,
                }
            })
        };
        if let Some(BftAction::SafetyHalt(reason)) = acts
            .iter()
            .find(|a| matches!(a, BftAction::SafetyHalt(_)))
        {
            let logged_reason = core
                .bft
                .safety_halt_reason()
                .unwrap_or(reason)
                .to_string();
            core.bft.set_safety_halt(logged_reason.clone());
            eprintln!("[CRITICAL][SAFETY_HALT] height={h} reason={logged_reason}");
            return false;
        }
        if !matches!(acts.as_slice(), [BftAction::FinalizeBlock(_)]) {
            return false;
        }
        let Some((block_recs, res)) = cached else {
            core.bft.reset_uncommitted_finalization();
            return false;
        };
        commit_precomputed_block(node, &mut core, block, &block_recs, &res)
    };
    let Some(s2d_have_notify) = commit_outcome else {
        return false;
    };
    post_commit_after_core_unlock(node, s2d_have_notify);
    true
}

pub(super) fn commit_finalized_block(node: &Arc<NodeInner>, block: &Block) -> bool {
    let commit_outcome = {
        let mut core = node.core.lock().unwrap();
        // F-02: Never commit any block once `BftEngine` has entered `SafetyHalted`!
        if core.bft.step == BftStep::SafetyHalted {
            return false;
        }
        let h = block.header.block_height;
        let cur_h = core.store.latest_height();
        if h != cur_h + 1 {
            return false;
        }
        let block_recs = resolve_records_for_body(
            &core.store,
            &core.pending_records,
            &core.records_by_cert,
            &block.body,
        );
        let res = match apply_block(
            &core.store,
            &core.store,
            &core.lips,
            &block.header,
            &block.body,
            &block_recs,
        ) {
            Ok(r) => r,
            Err(_) => {
                core.bft.reset_uncommitted_finalization();
                return false;
            }
        };
        commit_precomputed_block(node, &mut core, block, &block_recs, &res)
    };
    let Some(s2d_have_notify) = commit_outcome else {
        return false;
    };
    post_commit_after_core_unlock(node, s2d_have_notify);
    true
}

fn commit_precomputed_block(
    node: &NodeInner,
    core: &mut NodeCore,
    block: &Block,
    block_recs: &BTreeMap<Hash32, TxExecutionRecord>,
    res: &BlockApplyResult,
) -> Option<Option<ShardBitmapNotify>> {
    let h = block.header.block_height;
    // F-04 / F-14 / #16: Split SQLite atomic commit from post-commit WAL cleanup so once SQLite
    // commits (`Ok(outcome)`), we ALWAYS advance memory caches and BftEngine height; if WAL
    // truncation failed, log critically and transition the new height's BftEngine to SafetyHalted!
    let commit_res = {
        let NodeCore { store, wal, .. } = &mut *core;
        store.commit_block_then_clean_wal(wal, block, block_recs, res)
    };
    let outcome = match commit_res {
        Ok(outcome) => outcome,
        Err(_) => {
            core.bft.reset_uncommitted_finalization();
            return None;
        }
    };

    core.queued_bodies.remove(&h);
    // Remove included & expired entries across all bounded mempools!
    let params_h = core.store.params_at(h);
    let included_cids: BTreeSet<Hash32> = block
        .body
        .ledger_txs
        .iter()
        .map(TxHeader::tx_cid)
        .collect();
    // P3C-06: Track ALL finalized `(sender, seq_num)` pairs so competing RPC sequence locks are cleared!
    let mut finalized_sender_seqs: BTreeSet<(WalletId, u64)> = BTreeSet::new();
    for tx in &block.body.ledger_txs {
        finalized_sender_seqs.insert((tx.sender, tx.seq_num));
    }
    for tx in &block.body.filed_disputes {
        finalized_sender_seqs.insert((tx.sender, tx.seq_num));
    }
    for (tx_cid, _) in &block.body.executed_tx_refs {
        if let Some(rec) = block_recs.get(tx_cid) {
            finalized_sender_seqs.insert((rec.tx_header.sender, rec.tx_header.seq_num));
        }
    }

    core.pending_ledger_txs.retain(|tx| {
        !included_cids.contains(&tx.tx_cid())
            && !finalized_sender_seqs.contains(&(tx.sender, tx.seq_num))
            && h < tx
                .block_ref
                .saturating_add(params_h.tx_inclusion_window_blocks)
    });
    for (tx_cid, _) in &block.body.executed_tx_refs {
        core.archive.mark_confirmed(*tx_cid);
        core.committee.mark_tx_sealed(*tx_cid);
        core.committee_escalations.remove(tx_cid);
        core.pending_records.remove(tx_cid);
        core.records_by_cert.retain(|(cid, _), _| cid != tx_cid);
    }
    // R2C-11: Evict superseded compile txs sharing a finalized `(sender, seq_num)` as well as expired ones!
    core.committee_escalations.retain(|_, (env, _, _)| {
        !finalized_sender_seqs.contains(&(env.header.sender, env.header.seq_num))
            && h < env
                .header
                .block_ref
                .saturating_add(params_h.tx_inclusion_window_blocks)
    });
    for cert in &block.body.resolved_disputes {
        let cid = cert.ruling.case_id;
        core.pending_review_certs.remove(&cid);
        core.pending_review_votes
            .retain(|(k_cid, _, _, _), _| *k_cid != cid);
    }
    // F-20: Prune stale-epoch `pending_review_certs` and `pending_review_votes` against on-chain `CaseLeaf`!
    {
        let NodeCore {
            store,
            pending_review_certs,
            pending_review_votes,
            ..
        } = &mut *core;
        pending_review_certs.retain(|case_id, cert| {
            store
                .get_leaf(StateTreeId::Goals, &key_hash32(PREFIX_CASE, case_id))
                .and_then(|raw| CaseLeaf::decode_canonical(&raw).ok())
                .is_some_and(|c| {
                    c.status == CaseLeaf::STATUS_IN_REVIEW
                        && c.panel_height == cert.ruling.panel_height
                        && c.panel_epoch == cert.ruling.panel_epoch
                })
        });
        pending_review_votes.retain(|(case_id, ph, pe, _), _| {
            store
                .get_leaf(StateTreeId::Goals, &key_hash32(PREFIX_CASE, case_id))
                .and_then(|raw| CaseLeaf::decode_canonical(&raw).ok())
                .is_some_and(|c| {
                    c.status == CaseLeaf::STATUS_IN_REVIEW
                        && c.panel_height == *ph
                        && c.panel_epoch == *pe
                })
        });
    }
    core.pending_records.retain(|_, rec| {
        h < rec
            .tx_header
            .block_ref
            .saturating_add(params_h.tx_inclusion_window_blocks)
    });
    core.records_by_cert.retain(|_, rec| {
        h < rec
            .tx_header
            .block_ref
            .saturating_add(params_h.tx_inclusion_window_blocks)
    });
    for da_cid in &block.body.da_confirmed_txs {
        core.pending_da_receipts.remove(da_cid);
    }
    for ds in &block.body.double_sign_slashes {
        core.pending_double_signs.retain(|p| {
            !(p.witness_id == ds.witness_id
                && p.block_height == ds.block_height
                && p.round == ds.round
                && p.step == ds.step)
        });
    }
    // F-19: Track last executed `block_ref` per node_id to block `[h-2]` control envelope replays!
    let fallback_ctrl_ref = h.saturating_sub(1);
    for upd in &block.body.node_updates {
        let executed_ref = core
            .pending_node_updates
            .remove(&upd.node_id)
            .map(|(env, _)| env.block_ref)
            .unwrap_or(fallback_ctrl_ref);
        core.last_committed_control_ref
            .entry(upd.node_id)
            .and_modify(|prev| *prev = (*prev).max(executed_ref))
            .or_insert(executed_ref);
    }
    for &(nid, reason) in &block.body.dropped_nodes {
        let removed_ref = core
            .pending_node_leaves
            .remove(&nid)
            .map(|env| env.block_ref);
        core.pending_node_updates.remove(&nid);
        if reason == 1 {
            let executed_ref = removed_ref.unwrap_or(fallback_ctrl_ref);
            core.last_committed_control_ref
                .entry(nid)
                .and_modify(|prev| *prev = (*prev).max(executed_ref))
                .or_insert(executed_ref);
        }
    }
    core.last_committed_control_ref
        .retain(|_, ref_h| ref_h.saturating_add(2) >= h);
    core.pending_node_updates
        .retain(|_, (env, _)| h < env.block_ref.saturating_add(2));
    core.pending_node_leaves
        .retain(|_, env| h < env.block_ref.saturating_add(2));

    core.committee
        .prune_finalized_sender_seqs(&finalized_sender_seqs);
    core.committee
        .prune_expired(h, params_h.tx_inclusion_window_blocks);
    core.pending_archive_audits.retain(|&ah, _| ah > h);
    // #18: STRICTLY BEFORE pruning committed heights, upgrade any tracked incomplete S2d
    // assembly for `(h, header_hash)` to completed servable shards so downstream relays can
    // still pull missing shards (including after `0x74 WANT_BLOCK` fallback!).
    let hh = block.header.header_hash();
    let s2d_have_notify = core.s2d.mark_completed_before_prune(h, hh, block);
    // F-10 / #18: Prune incomplete S2d entries while preserving recent completed servable blocks.
    core.s2d.prune_committed_through(h);
    // #09: Activate any planned social recovery (`--recovery` / `--recovery-bundle`) anchored at
    // this newly committed `halt_block == h`, clearing old-domain mempool state so `Block #(h + 1)`
    // cleanly transitions under `recovery_hash` & `recovery_view(h)` (`SPEC-01:396-402`).
    let mut planned_recovery_err: Option<String> = None;
    if let Some(planned_rec) = core.planned_recoveries.remove(&h) {
        match core.store.register_recovery(planned_rec) {
            Ok(()) => {
                core.cached_roster_key = None;
                core.pending_ledger_txs.clear();
                core.pending_records.clear();
                core.records_by_cert.clear();
                core.pending_disputes.clear();
                core.pending_node_updates.clear();
                core.pending_node_leaves.clear();
                core.committee_escalations.clear();
                core.pending_local_hb = None;
                if let Ok(Some((ctx, gr))) = build_self_genesis_ready_if_seed(
                    node.network,
                    &node.auth_keypair,
                    node.node_id,
                    &core.store,
                    h + 1,
                ) {
                    core.genesis_ready_sigs
                        .entry(ctx)
                        .or_default()
                        .insert(node.node_id, gr);
                }
            }
            Err(e) => {
                let msg = format!("planned recovery at halt_block={h} failed validation: {e}");
                eprintln!("[CRITICAL][RECOVERY] {msg}");
                planned_recovery_err = Some(msg);
            }
        }
    }

    // F-16 & #09: Refresh `archive_peers` & `PeerScoreTable` from authoritative effective pre-roster for `h + 1`!
    if let Some(eff_roster) = resolve_effective_pre_roster(&core.store, h + 1) {
        core.archive_peers = eff_roster
            .iter()
            .filter_map(|(&nid, leaf)| leaf.is_archive.then_some(nid))
            .collect();
        let roster_ids: BTreeSet<NodeId> = eff_roster.keys().copied().collect();
        core.peer_scores.sync_roster(&roster_ids);
    } else if let Some(roster_h) = core.store.roster_at(h) {
        core.archive_peers = roster_h
            .into_iter()
            .filter_map(|(nid, leaf)| leaf.is_archive.then_some(nid))
            .collect();
    }
    core.peer_scores.prune_expired(Instant::now());
    // F-24: Bound/prune auxiliary maps so long-running nodes have strictly bounded RAM.
    core.proposed_rounds.retain(|&(ph, _)| ph > h);
    core.broadcast_double_signs
        .retain(|&(_, dh)| dh.saturating_add(64) >= h);
    core.emitted_audit_heights
        .retain(|&ah| ah.saturating_add(MAX_EMITTED_AUDIT_HEIGHTS_CACHE as u64) >= h);
    while core.tx_manifest_hashes.len() > MAX_TX_MANIFEST_HASHES_CACHE {
        if let Some(first) = core.tx_manifest_hashes.keys().next().copied() {
            core.tx_manifest_hashes.remove(&first);
        } else {
            break;
        }
    }
    while core.local_promoted_receipts.len() > MAX_LOCAL_PROMOTED_RECEIPTS_CACHE {
        if let Some(first) = core.local_promoted_receipts.keys().next().copied() {
            core.local_promoted_receipts.remove(&first);
        } else {
            break;
        }
    }
    let next_ctx = core.store.active_chain_hash(h + 1);
    if core.genesis_ready_sigs.len() > 4 {
        core.genesis_ready_sigs.retain(|ctx, _| *ctx == next_ctx);
    }

    let filed_dispute_cids: Vec<Hash32> = block
        .body
        .filed_disputes
        .iter()
        .map(TxHeader::tx_cid)
        .collect();
    let filed_set: BTreeSet<Hash32> = filed_dispute_cids.iter().copied().collect();
    core.pending_disputes.retain(|tx| {
        !filed_set.contains(&tx.tx_cid())
            && !finalized_sender_seqs.contains(&(tx.sender, tx.seq_num))
            && h < tx
                .block_ref
                .saturating_add(params_h.tx_inclusion_window_blocks)
    });
    let _ = core.archive.on_block_committed(
        h,
        params_h.tx_inclusion_window_blocks,
        &filed_dispute_cids,
    );

    // Trigger rolling checkpoint auto-export when enabled (`SPEC-05 §2.1 & §4.2`)
    {
        let NodeCore {
            bundles,
            store,
            archive,
            ..
        } = &mut *core;
        bundles.maybe_auto_export(h, store, Some(archive));
    }

    // Emit WS `FinalizedHeader` to BOTH `event_tx` AND isolated `header_event_tx` (`P3C-10`)!
    let hdr_event = NodeEvent::FinalizedHeader {
        height: h,
        header_hash: hh,
        header: Box::new(block.header.clone()),
        finality_cert: block.finality_cert.clone(),
    };
    let _ = node.event_tx.send(hdr_event.clone());
    let _ = node.header_event_tx.send(hdr_event);

    // P3C-06: Clear `rpc_seq_locks` for ALL competing `tx_cid`s matching any finalized `(sender, seq_num)`!
    let mut finalized_cids_all: BTreeSet<Hash32> = included_cids
        .iter()
        .chain(filed_set.iter())
        .copied()
        .collect();
    for (tx_cid, _) in &block.body.executed_tx_refs {
        finalized_cids_all.insert(*tx_cid);
    }
    for sk in &finalized_sender_seqs {
        core.rpc_seq_locks.remove(sk);
    }
    let mut superseded_cids: Vec<Hash32> = Vec::new();
    for (cid, tr) in core.rpc_tracked.iter_mut() {
        if finalized_sender_seqs.contains(&(tr.sender, tr.seq_num))
            && !finalized_cids_all.contains(cid)
            && tr.status != "SUPERSEDED"
        {
            tr.in_flight_compile = false;
            tr.status = "SUPERSEDED".to_string();
            superseded_cids.push(*cid);
        }
    }
    // R2C-11: Emit WS `TxStatus("SUPERSEDED")` so clients tracking superseded txs stop polling!
    for tx_cid in superseded_cids {
        let _ = node.event_tx.send(NodeEvent::TxStatus {
            tx_cid,
            status: "SUPERSEDED".to_string(),
            included_block: None,
            da_confirmed: false,
        });
    }

    for cid in included_cids.iter().chain(filed_set.iter()) {
        if let Some(tr) = core.rpc_tracked.get_mut(cid) {
            tr.in_flight_compile = false;
            tr.status = "FINALIZED".to_string();
        }
        let _ = node.event_tx.send(NodeEvent::TxStatus {
            tx_cid: *cid,
            status: "FINALIZED".to_string(),
            included_block: Some(h),
            da_confirmed: false,
        });
    }
    for (tx_cid, _) in &block.body.executed_tx_refs {
        let final_status = if let Some(raw) = core
            .store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, tx_cid))
            && let Ok(leaf) = StubLeaf::decode_canonical(&raw)
        {
            StubStateStatus::from_stub_leaf(&leaf).as_str().to_string()
        } else if core
            .store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, tx_cid))
            .is_some()
        {
            "REJECTED".to_string()
        } else {
            "FINALIZED".to_string()
        };
        let da_ok = core
            .store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_DA_CONFIRMED, tx_cid))
            .is_some();
        if let Some(tr) = core.rpc_tracked.get_mut(tx_cid) {
            tr.in_flight_compile = false;
            tr.status = final_status.clone();
        }
        let _ = node.event_tx.send(NodeEvent::TxStatus {
            tx_cid: *tx_cid,
            status: final_status,
            included_block: Some(h),
            da_confirmed: da_ok,
        });
    }
    for da_cid in &block.body.da_confirmed_txs {
        let inc_h = core
            .store
            .get_tx_index(da_cid)
            .ok()
            .flatten()
            .map(|(ih, _)| ih);
        let st = core
            .store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, da_cid))
            .and_then(|raw| StubLeaf::decode_canonical(&raw).ok())
            .map(|l| StubStateStatus::from_stub_leaf(&l).as_str().to_string())
            .unwrap_or_else(|| "FINALIZED".to_string());
        let _ = node.event_tx.send(NodeEvent::TxStatus {
            tx_cid: *da_cid,
            status: st,
            included_block: inc_h,
            da_confirmed: true,
        });
    }
    prune_expired_rpc_tracked(core, &node.event_tx);

    // Advance BftEngine to height `h + 1` (with `#21` authorized recovery WAL rotation if needed)
    rebuild_bft_engine_for_height(node, core, h + 1);
    if let Some(rec_err) = planned_recovery_err {
        core.bft.set_safety_halt(rec_err);
    }
    if let Some(wal_err) = outcome.wal_cleanup_err {
        eprintln!(
            "[CRITICAL][WAL_CLEANUP] SQLite committed h={} but WAL truncate failed: {wal_err}",
            outcome.committed_height
        );
        core.bft.set_safety_halt(format!(
            "post-commit WAL truncation failed at h={}: {wal_err}",
            outcome.committed_height
        ));
    }
    core.last_block_committed_at = Instant::now();
    core.round_started_at = Instant::now();
    node.metrics
        .blocks_committed
        .fetch_add(1, Ordering::Relaxed);
    Some(s2d_have_notify)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};

    use lemmarium_crypto::{AuthKeypair, AuthSig, BlsSecretKey, SIG_ALG_ED25519};
    use lemmarium_protocol::executor::{BlockHistoryView, LipRegistry};
    use lemmarium_protocol::merkle::merkle_root;
    use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams};
    use lemmarium_protocol::types::{Network, RecoveryTuple, Vote};

    use crate::bft::{BftAction, BftEngine, BftHeightConfig, BftStep};
    use crate::storage::SqliteChainStore;
    use crate::wal::{ConsensusWal, WalContext, WalError};

    use super::{
        collect_prior_round_prevotes_for_relay, evaluate_round_clock, handle_bft_wal_result,
        rotate_wal_for_recovery_if_needed,
    };

    #[test]
    fn round0_timeout_boundaries_respect_block_interval_and_ignition_reset() {
        let block_interval = Duration::from_secs(60);
        let round_timeout = Duration::from_secs(8);
        let t0 = Instant::now();

        // t = 59s: not yet ready for height, MUST NOT time out
        assert_eq!(
            evaluate_round_clock(
                0,
                t0 + Duration::from_secs(59),
                t0,
                t0,
                block_interval,
                round_timeout,
            ),
            (false, false)
        );
        // t = 60s: height becomes ready for proposal; round-0 clock starts NOW, MUST NOT time out!
        assert_eq!(
            evaluate_round_clock(
                0,
                t0 + Duration::from_secs(60),
                t0,
                t0,
                block_interval,
                round_timeout,
            ),
            (true, false)
        );
        // t = 60s + RTT (300ms): non-proposers receiving proposal across WAN MUST NOT time out!
        assert_eq!(
            evaluate_round_clock(
                0,
                t0 + Duration::from_millis(60_300),
                t0,
                t0,
                block_interval,
                round_timeout,
            ),
            (true, false)
        );
        // t = 67.9s: still inside 8s round-0 timeout window
        assert_eq!(
            evaluate_round_clock(
                0,
                t0 + Duration::from_millis(67_900),
                t0,
                t0,
                block_interval,
                round_timeout,
            ),
            (true, false)
        );
        // t = 68.1s: past 60s + 8s round-0 deadline -> MUST time out
        assert_eq!(
            evaluate_round_clock(
                0,
                t0 + Duration::from_millis(68_100),
                t0,
                t0,
                block_interval,
                round_timeout,
            ),
            (true, true)
        );

        // Ignition completed late at t = 90s (resetting `round_started_at = t0 + 90s`):
        // round 0 MUST receive a full 8s window AFTER ignition completes!
        let ignition_done = t0 + Duration::from_secs(90);
        assert_eq!(
            evaluate_round_clock(
                0,
                ignition_done + Duration::from_millis(7_900),
                t0,
                ignition_done,
                block_interval,
                round_timeout,
            ),
            (true, false)
        );
        assert_eq!(
            evaluate_round_clock(
                0,
                ignition_done + Duration::from_millis(8_100),
                t0,
                ignition_done,
                block_interval,
                round_timeout,
            ),
            (true, true)
        );

        // Round 1 (`r > 0`) uses exponential backoff `8s * 1.5 = 12s` directly from `round_started_at`
        let r1_start = t0 + Duration::from_secs(68);
        assert_eq!(
            evaluate_round_clock(
                1,
                r1_start + Duration::from_millis(11_900),
                t0,
                r1_start,
                block_interval,
                round_timeout,
            ),
            (true, false)
        );
        assert_eq!(
            evaluate_round_clock(
                1,
                r1_start + Duration::from_millis(12_100),
                t0,
                r1_start,
                block_interval,
                round_timeout,
            ),
            (true, true)
        );
    }

    #[test]
    fn prior_round_prevote_relay_filters_and_deduplicates_on_round_advance() {
        let kps: Vec<AuthKeypair> = (0u8..4)
            .map(|i| AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x40 + i; 32]).unwrap())
            .collect();
        let mut witnesses: Vec<[u8; 32]> = kps
            .iter()
            .map(|kp| kp.public_key().derive_node_id())
            .collect();
        witnesses.sort_unstable();
        let mut witness_pubkeys = BTreeMap::new();
        for kp in &kps {
            witness_pubkeys.insert(kp.public_key().derive_node_id(), kp.public_key());
        }
        let ctx = [0xAA; 32];
        let cfg = BftHeightConfig {
            network: Network::Devnet,
            chain_context_hash: ctx,
            height: 1,
            witnesses: witnesses.clone(),
            witness_pubkeys,
            quorum: 3,
            enabled_sig_algs: vec![SIG_ALG_ED25519],
        };
        let self_kp = kps
            .iter()
            .find(|kp| kp.public_key().derive_node_id() == witnesses[0])
            .unwrap();
        let mut wal = ConsensusWal::in_memory();
        let mut eng = BftEngine::new(witnesses[0], cfg, &wal);

        // Ingest two verified round-0 non-nil prevotes from peers before timing out to round 1
        let fake_hh = [0x77; 32];
        for peer_kp in kps.iter().filter(|kp| kp.public_key().derive_node_id() != witnesses[0]).take(2) {
            let mut v = Vote {
                block_height: 1,
                round: 0,
                header_hash_opt: Some(fake_hh),
                witness_id: peer_kp.public_key().derive_node_id(),
                sig: AuthSig {
                    alg_id: SIG_ALG_ED25519,
                    sig_bytes: Vec::new(),
                },
            };
            let dig = v.prevote_digest(Network::Devnet, &ctx);
            v.sig = peer_kp.sign_deterministic(&dig).unwrap();
            let _ = eng.on_prevote(v, self_kp, &mut wal).unwrap();
        }

        let acts = eng.on_round_timeout(0, self_kp, &mut wal).unwrap();
        assert_eq!(eng.round, 1);

        let (targets, relay_votes) =
            collect_prior_round_prevotes_for_relay(&eng, witnesses[0], &acts);
        assert_eq!(targets.len(), 3);
        assert!(!targets.contains(&witnesses[0]));
        assert_eq!(relay_votes.len(), 2, "must relay peer round-0 prevotes while deduplicating our own broadcast NIL prevote");
        assert!(relay_votes.iter().all(|v| v.round == 0 && v.header_hash_opt == Some(fake_hh)));
        assert!(acts.iter().any(|a| matches!(a, BftAction::BroadcastPrevote(v) if v.witness_id == witnesses[0])));
    }

    #[test]
    fn recovery_wal_rotation_only_rotates_on_registered_transition_height() {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x51; 32]).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&[0x52; 32], b"bft-driver-rot").unwrap();
        let nid = kp.public_key().derive_node_id();
        let mut params = ProtocolParams::devnet_v1();
        params.allow_single_node_bootstrap = true;

        let g_entry = GenesisGoalEntry {
            goal_id: "g0".into(),
            title: "Goal 0".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 1_000_000_000,
            statement_raw_bytes: b"def Goal0 : Prop := True\n".to_vec(),
        };
        let enc = lemmarium_protocol::cbor::CanonicalCbor::encode_canonical(&g_entry);
        let groot = merkle_root(&[(b"g0".as_slice(), enc.as_slice())]);
        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: [0x11; 32],
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: [0x33; 32],
            genesis_seeds: vec![GenesisSeed {
                auth_pubkey: kp.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: [0x44; 32],
                is_archive: true,
            }],
            genesis_goals_merkle_root: groot,
            devnet_overrides: None,
        };
        let genesis_hash = genesis.genesis_hash();
        let mut store =
            SqliteChainStore::open_in_memory(&genesis, &[g_entry], params, LipRegistry::new())
                .unwrap();

        let old_ctx = WalContext {
            network: Network::Devnet,
            genesis_hash,
            chain_context_hash: genesis_hash,
            node_id: nid,
        };
        let mut wal = ConsensusWal::in_memory_bound(old_ctx);

        // No recovery registered -> MUST NOT rotate
        assert!(
            !rotate_wal_for_recovery_if_needed(&store, &mut wal, Network::Devnet, genesis_hash, nid, 1)
                .unwrap()
        );
        assert_eq!(wal.context().unwrap().chain_context_hash, genesis_hash);

        // Register a valid 4-seed recovery (`SPEC-01:396`) at halt_block = 0 -> height 1 is a recovery transition!
        let halt_meta = store.block_meta(0).unwrap();
        let mut recovery_seeds = vec![GenesisSeed {
            auth_pubkey: kp.public_key(),
            seed_pubkey: bls.public_key(),
            reward_wallet: [0x44; 32],
            is_archive: true,
        }];
        for extra in 1u8..4 {
            let ekp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x70 + extra; 32]).unwrap();
            let ebls = BlsSecretKey::keygen_ietf(&[0x80 + extra; 32], b"wal-rot-extra").unwrap();
            recovery_seeds.push(GenesisSeed {
                auth_pubkey: ekp.public_key(),
                seed_pubkey: ebls.public_key(),
                reward_wallet: [0x44 + extra; 32],
                is_archive: true,
            });
        }
        recovery_seeds.sort_by_key(GenesisSeed::node_id);
        let rec = RecoveryTuple {
            version: 1,
            network: Network::Devnet,
            prev_chain_hash: genesis_hash,
            halt_block: 0,
            halt_block_hash: halt_meta.header_hash,
            recovery_seeds,
        };
        let expected_new_ctx = rec.recovery_hash();
        store.register_recovery(rec).unwrap();

        // Non-transition height 2 does not match `halt_block + 1`
        assert!(
            !rotate_wal_for_recovery_if_needed(&store, &mut wal, Network::Devnet, genesis_hash, nid, 2)
                .unwrap()
        );
        // Exact recovery transition height 1 rotates WAL context cleanly!
        assert!(
            rotate_wal_for_recovery_if_needed(&store, &mut wal, Network::Devnet, genesis_hash, nid, 1)
                .unwrap()
        );
        assert_eq!(wal.context().unwrap().chain_context_hash, expected_new_ctx);
    }

    #[test]
    fn handle_bft_wal_result_records_safety_halt_reason_fail_closed() {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x61; 32]).unwrap();
        let nid = kp.public_key().derive_node_id();
        let mut witness_pubkeys = BTreeMap::new();
        witness_pubkeys.insert(nid, kp.public_key());
        let cfg = BftHeightConfig {
            network: Network::Devnet,
            chain_context_hash: [0xBB; 32],
            height: 7,
            witnesses: vec![nid],
            witness_pubkeys,
            quorum: 1,
            enabled_sig_algs: vec![SIG_ALG_ED25519],
        };
        let wal = ConsensusWal::in_memory();
        let mut eng = BftEngine::new(nid, cfg, &wal);
        assert_ne!(eng.step, BftStep::SafetyHalted);
        assert!(eng.safety_halt_reason().is_none());

        let acts = handle_bft_wal_result(&mut eng, Err(WalError::Io("disk full".into())));
        assert_eq!(acts, vec![BftAction::SafetyHalt("consensus WAL failure")]);
        assert_eq!(eng.step, BftStep::SafetyHalted);
        let reason = eng
            .safety_halt_reason()
            .expect("safety_halt_reason MUST be recorded on WAL failure");
        assert!(
            reason.contains("disk full"),
            "expected concrete WAL error in reason, got: {reason}"
        );
    }

    #[tokio::test]
    async fn audit_18_pre_prune_upgrade_preserves_servable_shards_on_commit() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        use iroh::SecretKey;
        use iroh::address_lookup::memory::MemoryLookup;
        use lemmarium_crypto::{SIG_ALG_ML_DSA_44, sha256};
        use lemmarium_protocol::cbor::CanonicalCbor;
        use lemmarium_protocol::executor::{
            bls_seed_reveal_digest, build_candidate_block, select_witnesses,
        };
        use lemmarium_protocol::fec::s2d_fec_params;
        use lemmarium_protocol::types::{
            Block, BlockBody, BlockShardPush, FinalityCert, TxHeader, TxPayloadHead,
        };

        use crate::p2p::s2d::{ShardIngestOutcome, build_announce_and_shards};

        use super::super::{ByzantineMode, LiveNodeConfig, LiveP2pNode, P2pTransportMode};
        use super::finalize_and_commit_block;

        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x71; 32]).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&[0x72; 32], b"audit-18-test").unwrap();
        let iroh_sk = SecretKey::from_bytes(&[0x73; 32]);
        let nid = kp.public_key().derive_node_id();

        let mut params = ProtocolParams::devnet_v1();
        params.allow_single_node_bootstrap = true;
        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: [0x18; 32],
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: [0x44; 32],
            genesis_seeds: vec![GenesisSeed {
                auth_pubkey: kp.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: [0x18; 32],
                is_archive: true,
            }],
            genesis_goals_merkle_root: merkle_root(&[]),
            devnet_overrides: None,
        };
        let gh = genesis.genesis_hash();

        let node = LiveP2pNode::start(
            LiveNodeConfig {
                genesis,
                genesis_goals: vec![],
                params: params.clone(),
                lips: LipRegistry::new(),
                auth_keypair: AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x71; 32]).unwrap(),
                bls_secret: bls.clone(),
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
                    static_lookup: MemoryLookup::new(),
                },
            },
            vec![],
        )
        .await
        .expect("start single-node devnet");

        // Build > 256 KiB valid Block #1 (`75` ML-DSA-44 airdrops ≈ 290 KiB -> `fec_scheme = 1, k = 2, r = 1`, 3 shards).
        let mut ledger_txs = Vec::new();
        for j in 0..75u64 {
            let wkp =
                AuthKeypair::from_seed(SIG_ALG_ML_DSA_44, &sha256(&j.to_be_bytes())).unwrap();
            let wpk = wkp.public_key();
            let mut tx = TxHeader {
                version: 1,
                network: Network::Devnet,
                chain_context_hash: gh,
                sender: wpk.derive_wallet_id(),
                sender_pubkey_opt: Some(wpk),
                seq_num: 1,
                block_ref: 0,
                payload_head: TxPayloadHead::DevnetAirdrop {
                    recipient: sha256(&[b"r-".as_slice(), &j.to_be_bytes()].concat()),
                },
                sig: wkp.sign_deterministic(&[0u8; 32]).unwrap(),
            };
            let cid = tx.tx_cid();
            tx.sig = wkp.sign_deterministic(&cid).unwrap();
            ledger_txs.push(tx);
        }
        let body = BlockBody {
            ledger_txs,
            ..Default::default()
        };
        assert!(
            body.encode_canonical().len() > 262_144,
            "test block body must exceed 256 KiB multi-shard RS-FEC threshold"
        );

        let blk1 = {
            let core = node.inner.core.lock().unwrap();
            let prev_meta = core.store.block_meta(0).unwrap();
            let roster = core.store.roster_at(0).unwrap();
            let witnesses = select_witnesses(&roster, &prev_meta.next_block_seed, 1, &params);
            assert_eq!(witnesses, vec![nid]);
            let reveal = bls.sign_pop(&bls_seed_reveal_digest(
                Network::Devnet,
                &gh,
                1,
                &prev_meta.next_block_seed,
            ));
            let empty_recs = BTreeMap::new();
            let (hdr, built_body, _) = build_candidate_block(
                &core.store,
                &core.store,
                &core.lips,
                1,
                nid,
                0,
                1_700_000_060,
                reveal,
                body,
                &empty_recs,
                false,
            )
            .unwrap();
            let hh = hdr.header_hash();
            let mut v = Vote {
                block_height: 1,
                round: 0,
                header_hash_opt: Some(hh),
                witness_id: nid,
                sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
            };
            let dig = v.precommit_digest(Network::Devnet, &gh);
            v.sig = kp.sign_deterministic(&dig).unwrap();
            Block {
                header: hdr,
                body: built_body,
                finality_cert: FinalityCert {
                    round: 0,
                    precommits: vec![(nid, v.sig)],
                },
            }
        };
        let hh = blk1.header.header_hash();

        // Register verified `0x82` announce + ONLY shard 0 (1 of k=2 needed -> incomplete assembly,
        // simulating a relay that received partial shards before catching up via `0x74` fallback!).
        let (ann, expected_shards) =
            build_announce_and_shards(&blk1, nid, &kp, Network::Devnet, &gh).unwrap();
        assert!(ann.inline_body_opt.is_none());
        assert_eq!(expected_shards.len(), 3, "expected k=2, r=1 (3 shards)");
        let fec = s2d_fec_params(ann.body_cbor_len as usize).unwrap();
        {
            let mut core = node.inner.core.lock().unwrap();
            core.s2d.on_verified_announce(ann, fec).unwrap();
            let push0 = BlockShardPush {
                block_height: 1,
                header_hash: hh,
                shard_index: 0,
                shard_bytes: expected_shards[0].clone(),
                announce_opt: None,
            };
            let ingest = core.s2d.on_shard_push(nid, &push0).unwrap();
            assert!(matches!(ingest, ShardIngestOutcome::StoredNew { .. }));
            assert!(core.s2d.has_active_inflight());
            assert!(core.s2d.get_shard(1, &hh, 0).is_some());
            assert!(core.s2d.get_shard(1, &hh, 1).is_none());
            assert!(core.s2d.get_shard(1, &hh, 2).is_none());
        }

        // Commit via `finalize_and_commit_block` (the exact `0x74` fallback commit path):
        // `#18` MUST upgrade via `mark_completed_before_prune` BEFORE `prune_committed_through(1)`!
        assert!(
            finalize_and_commit_block(&node.inner, &blk1),
            "finalize_and_commit_block must commit Block #1"
        );
        assert_eq!(node.latest_height(), 1);

        {
            let core = node.inner.core.lock().unwrap();
            assert!(
                !core.s2d.has_active_inflight(),
                "committed height 1 must no longer be tracked as incomplete"
            );
            for (idx, expected) in expected_shards.iter().enumerate() {
                let got = core.s2d.get_shard(1, &hh, idx as u8);
                assert_eq!(
                    got.as_deref(),
                    Some(expected.as_slice()),
                    "shard {idx} MUST be upgraded and preserved servable after commit+prune (#18)"
                );
            }
        }

        node.shutdown().await;
    }
}
