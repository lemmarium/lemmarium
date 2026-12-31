//! Inbound `0x62 PREVOTE` / `0x63 PRECOMMIT` vote ingestion, `0x66 DOUBLE_SIGN_REPORT`
//! verification, round-clock & auto-produce tick, and prior-round prevote relay (`SPEC-01 §3.2`).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use iroh::EndpointId;
use iroh::endpoint::SendStream;
use lemmarium_crypto::{Hash32, NodeId, verify_auth_sig};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue};
use lemmarium_protocol::executor::verify_double_sign_report_for_pool;
use lemmarium_protocol::types::{DoubleSignReport, StreamStatus, TAG_BLOCK_PREVOTE, Vote};

use crate::bft::{BftAction, BftEngine, BftStep};
use crate::p2p::wire::write_status;

use super::super::s2d_sync::spawn_lagging_block_sync_if_idle;
use super::super::wire_server::{is_on_chain_roster_peer, send_one_way_typed_timeout};
use super::super::{ByzantineMode, NodeCore, NodeInner};
use super::dispatch::dispatch_bft_actions;
use super::ignition::{check_ignition_barrier_and_reset_clock, resolve_effective_pre_roster};
use super::propose::try_propose_current_round;
use super::{
    MAX_PENDING_DOUBLE_SIGNS, MAX_RELAY_PREVOTES_ON_ROUND_ADVANCE,
    PENDING_FINALITY_RETRY_INTERVAL, handle_bft_wal_result,
};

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

pub(in crate::p2p::node) async fn run_bft_auto_produce_tick(node: &Arc<NodeInner>) {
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

pub(in crate::p2p::node) async fn handle_bft_vote(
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

pub(in crate::p2p::node) async fn handle_double_sign_report(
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
