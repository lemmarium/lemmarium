//! Tendermint-Lite BFT driver: height configuration, candidate block proposal construction,
//! proposal/vote/double-sign stream handlers, `BftAction` dispatch, and atomic block commit.

mod commit;
mod ignition;
mod propose;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use iroh::EndpointId;
use iroh::endpoint::SendStream;
use lemmarium_crypto::{AuthSig, Hash32, NodeId, sha256, verify_auth_sig};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue};
use lemmarium_protocol::executor::{
    BlockHistoryView, bft_quorum_for_roster, select_witnesses, verify_double_sign_report_for_pool,
};
use lemmarium_protocol::types::{
    BlockPropose, DoubleSignReport, Network, StreamStatus, TAG_BLOCK_PRECOMMIT, TAG_BLOCK_PREVOTE,
    TAG_BLOCK_PROPOSE, TAG_DOUBLE_SIGN_REPORT, TAG_WANT_PROPOSAL, Vote,
};
use tokio::sync::Semaphore;

use crate::bft::{
    BftAction, BftEngine, BftHeightConfig, BftStep, propose_timestamp_within_wall_clock,
};
use crate::p2p::wire::{WireIoError, read_status_and_frame, write_status, write_typed_frame};
use crate::storage::SqliteChainStore;
use crate::wal::{ConsensusWal, WalContext, WalError};

use super::archive_da::{ensure_missing_tx_records, spawn_post_commit_archive_tasks};
use super::committee_disputes;
use super::s2d_sync::{announce_and_seed_s2d, spawn_lagging_block_sync_if_idle};
use super::wire_server::{
    get_or_connect_peer, is_on_chain_roster_peer, remove_peer_if_matching, send_one_way_typed,
    send_one_way_typed_timeout,
};
use super::{ByzantineMode, NodeCore, NodeInner};

// Exact re-exports preserving the original `bft_driver` module surface:
pub(super) use self::commit::finalize_and_commit_block;
pub(super) use self::ignition::{
    build_self_genesis_ready_if_seed, handle_genesis_ready, ignition_barrier_satisfied,
    ignition_seed_pubkeys, is_ignition_height, local_genesis_ready_for_peer,
    resolve_effective_pre_roster,
};
pub(super) use self::propose::{handle_block_propose, handle_want_proposal};

use self::commit::commit_finalized_block;
use self::ignition::check_ignition_barrier_and_reset_clock;
use self::propose::{try_propose_current_round, verify_and_handle_propose};

pub(super) const MAX_PENDING_DOUBLE_SIGNS: usize = 256;
pub(super) const MAX_DROPPED_NODES_PER_BLOCK: usize = 2_048;
/// SPEC-01 §3.3 fresh `0x61 BLOCK_PROPOSE` byte budget (`8 MiB - 16 KiB` repropose reserve).
pub(super) const MAX_FRESH_PROPOSE_FRAME_BYTES: usize = 8_372_224;
pub(super) const MAX_TX_MANIFEST_HASHES_CACHE: usize = 8_192;
pub(super) const MAX_LOCAL_PROMOTED_RECEIPTS_CACHE: usize = 1_024;
pub(super) const MAX_EMITTED_AUDIT_HEIGHTS_CACHE: usize = 256;
/// Maximum verified prior-round prevotes relayed to connected witnesses on round advance (`#38`).
pub(super) const MAX_RELAY_PREVOTES_ON_ROUND_ADVANCE: usize = 32;
/// Retry interval for pending-finality `0x65` + `0x74` block pulls (`#36`, `#37`).
pub(super) const PENDING_FINALITY_RETRY_INTERVAL: Duration = Duration::from_secs(2);

/// Fail-closed consensus WAL error handler (`F-04`, `#20`): NEVER `.unwrap_or_default()` on
/// `WalError`, and ALWAYS record the concrete diagnostic reason on `BftEngine`!
pub(super) fn handle_bft_wal_result(bft: &mut BftEngine, res: Result<Vec<BftAction>, WalError>) -> Vec<BftAction> {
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

/// Compute `(ready_for_height, timed_out)` for `(round, now)` (`#03`):
/// - For `round == 0`, round 0's timeout deadline starts no earlier than
///   `max(round_started_at, last_block_committed_at + block_interval)` so waiting `block_interval`
///   (e.g. 60s) between blocks NEVER consumes round 0's `round_timeout`!
/// - For `round > 0`, immediately ready and measured from `round_started_at` with SPEC-01 §3.2
///   exponential backoff `base * 1.5^r` capped at `60s`.
pub(super) fn evaluate_round_clock(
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
pub(super) fn collect_prior_round_prevotes_for_relay(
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
pub(super) fn spawn_relay_prevotes_to_connected_witnesses(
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
pub(super) fn rotate_wal_for_recovery_if_needed(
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
                            if crate::p2p::direct_path::ensure_direct_path_before_send(&conn)
                                .is_err()
                            {
                                continue;
                            }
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
