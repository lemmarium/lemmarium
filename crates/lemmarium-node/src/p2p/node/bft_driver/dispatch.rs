//! Outbound `BftAction` dispatch: broadcasting proposals/votes/double-sign reports,
//! `0x65 WANT_PROPOSAL` fetching, committing finalized blocks, and S2d seeding.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lemmarium_crypto::{AuthSig, NodeId, sha256};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::types::{
    BlockPropose, TAG_BLOCK_PRECOMMIT, TAG_BLOCK_PREVOTE, TAG_BLOCK_PROPOSE,
    TAG_DOUBLE_SIGN_REPORT, TAG_WANT_PROPOSAL, Vote,
};
use tokio::sync::Semaphore;

use crate::bft::{BftAction, BftStep, propose_timestamp_within_wall_clock};
use crate::p2p::wire::{WireIoError, read_status_and_frame, write_typed_frame};

use super::super::archive_da::{ensure_missing_tx_records, spawn_post_commit_archive_tasks};
use super::super::s2d_sync::announce_and_seed_s2d;
use super::super::wire_server::{
    get_or_connect_peer, is_on_chain_roster_peer, remove_peer_if_matching, send_one_way_typed,
    send_one_way_typed_timeout,
};
use super::super::{ByzantineMode, NodeInner};
use super::commit::commit_finalized_block;
use super::ignition::resolve_effective_pre_roster;
use super::propose::verify_and_handle_propose;
use super::MAX_PENDING_DOUBLE_SIGNS;

pub(in crate::p2p::node) fn dispatch_bft_actions(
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
