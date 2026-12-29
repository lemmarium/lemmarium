//! Tendermint-Lite BFT driver: height configuration, candidate block proposal construction,
//! proposal/vote/double-sign stream handlers, `BftAction` dispatch, and atomic block commit.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use iroh::endpoint::SendStream;
use lemmarium_crypto::{AuthSig, Hash32, NodeId, WalletId, sha256};
use lemmarium_protocol::bundles::StubStateStatus;
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue};
use lemmarium_protocol::executor::{
    BlockHistoryView, apply_block, bls_seed_reveal_digest, build_candidate_block,
    compute_archive_audit_slice, select_witnesses, verify_archive_audit_proof, verify_da_receipt,
    verify_double_sign_report_for_pool, verify_ledger_tx_header_for_pool,
    verify_node_control_envelope, verify_proof_challenge_for_pool, verify_propose_evidence,
    verify_review_cert_for_pool,
};
use lemmarium_protocol::state_leaves::{
    GasSingletonLeaf, PREFIX_DA_CONFIRMED, PREFIX_REJECT, PREFIX_STUB, StubLeaf, key_gas_singleton,
    key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    Block, BlockBody, BlockPropose, CommitteeOutcome, DoubleSignReport, ProposeEvidence,
    StreamStatus, TAG_BLOCK_PRECOMMIT, TAG_BLOCK_PREVOTE, TAG_BLOCK_PROPOSE,
    TAG_DOUBLE_SIGN_REPORT, TAG_TX_GOAL_COMMIT, TAG_WANT_PROPOSAL, TxHeader, TxPayloadHead, Vote,
    WantProposal,
};
use tokio::sync::Semaphore;

use crate::bft::{BftAction, BftEngine, BftHeightConfig, BftStep};
use crate::p2p::rpc_bridge::{NodeEvent, prune_expired_rpc_tracked};
use crate::p2p::wire::{
    read_status_and_frame, write_status, write_status_and_frame_timeout, write_typed_frame,
};
use crate::storage::SqliteChainStore;

use super::archive_da::{
    ensure_missing_tx_records, lookup_manifest_hash, resolve_records_for_body,
    spawn_post_commit_archive_tasks,
};
use super::s2d_sync::announce_and_seed_s2d;
use super::wire_server::{get_or_connect_peer, send_one_way_typed, send_one_way_typed_timeout};
use super::{ByzantineMode, NodeCore, NodeInner};

const MAX_PENDING_DOUBLE_SIGNS: usize = 256;

#[inline]
pub(super) fn bft_quorum_q(w: usize) -> usize {
    (2 * w) / 3 + 1
}

pub(super) fn make_bft_config_for_height(store: &SqliteChainStore, height: u64) -> BftHeightConfig {
    let roster = store.roster_at(height - 1).expect("roster exists");
    let prev_meta = store.block_meta(height - 1).expect("prev meta exists");
    let params = store.params_at(height);
    let witnesses = select_witnesses(&roster, &prev_meta.next_block_seed, height, &params);
    let quorum = bft_quorum_q(witnesses.len());
    let witness_pubkeys = witnesses
        .iter()
        .map(|id| (*id, roster[id].auth_pubkey.clone()))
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
    if !node.auto_produce_blocks || node.byzantine == ByzantineMode::Silent {
        return;
    }
    let (should_propose, should_timeout, cur_round) = {
        let core = node.core.lock().unwrap();
        let h = core.bft.cfg.height;
        let r = core.bft.round;
        if h > node.max_auto_height.load(Ordering::Acquire)
            || core.bft.step == BftStep::Finalized
            || core.bft.step == BftStep::SafetyHalted
        {
            (false, false, r)
        } else {
            let ready_for_height =
                core.last_block_committed_at.elapsed() >= node.block_interval || r > 0;
            let is_prop = core.bft.proposer_for_round(r) == node.node_id;
            let not_yet = !core.proposed_rounds.contains(&(h, r));
            // SPEC-01 §3.2: exponential round timeout backoff `base * 1.5^r` (capped at 60s)
            // so heavy 3-4 MiB proposals across 40 Mbps / 1000ms WAN always reach GST liveness!
            let r_exp = r.min(8) as i32;
            let mult = 1.5_f64.powi(r_exp);
            let cur_timeout =
                Duration::from_secs_f64((node.round_timeout.as_secs_f64() * mult).min(60.0));
            let timed_out = ready_for_height && core.round_started_at.elapsed() >= cur_timeout;
            (ready_for_height && is_prop && not_yet, timed_out, r)
        }
    };

    if should_propose {
        let acts = try_propose_current_round(node);
        if !acts.is_empty() {
            dispatch_bft_actions(node.clone(), acts).await;
        }
    } else if should_timeout {
        let acts = {
            let mut core = node.core.lock().unwrap();
            if core.bft.round == cur_round
                && core.bft.step != BftStep::Finalized
                && core.bft.step != BftStep::SafetyHalted
            {
                core.round_started_at = Instant::now();
                let NodeCore { bft, wal, .. } = &mut *core;
                bft.on_round_timeout(cur_round, &node.auth_keypair, wal)
                    .unwrap_or_default()
            } else {
                Vec::new()
            }
        };
        if !acts.is_empty() {
            dispatch_bft_actions(node.clone(), acts).await;
        }
    }
}

pub(super) async fn handle_block_propose(
    node: Arc<NodeInner>,
    peer_node_id: NodeId,
    val: &CborValue,
    mut send: SendStream,
) {
    let Ok(prop) = BlockPropose::from_cbor(val) else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    };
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
    val: &CborValue,
    is_precommit: bool,
    mut send: SendStream,
) {
    let Ok(vote) = Vote::from_cbor(val) else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    };
    let _ = write_status(&mut send, StreamStatus::Ok).await;
    let _ = send.finish();

    let acts = {
        let mut core = node.core.lock().unwrap();
        if vote.block_height != core.bft.cfg.height {
            Vec::new()
        } else {
            let prev_r = core.bft.round;
            let NodeCore { bft, wal, .. } = &mut *core;
            let a = if is_precommit {
                bft.on_precommit(vote, &node.auth_keypair, wal)
            } else {
                bft.on_prevote(vote, &node.auth_keypair, wal)
            }
            .unwrap_or_default();
            if core.bft.round > prev_r {
                core.round_started_at = Instant::now();
            }
            a
        }
    };
    if !acts.is_empty() {
        dispatch_bft_actions(node, acts).await;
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
    let maybe_prop = {
        let core = node.core.lock().unwrap();
        core.bft.on_want_proposal(peer_node_id, &req)
    };
    if let Some(BftAction::RespondProposal { propose, .. }) = maybe_prop {
        let _ = write_status_and_frame_timeout(
            &mut send,
            TAG_BLOCK_PROPOSE,
            propose.encode_canonical(),
            Duration::from_secs(25),
        )
        .await;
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
    let h = core.bft.cfg.height;
    let r = core.bft.round;
    if !core.proposed_rounds.insert((h, r)) {
        return Vec::new();
    }
    let prev_meta = core.store.block_meta(h - 1).expect("prev meta");
    let ctx = core.store.active_chain_hash(h);
    let now_utc = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let ts = now_utc.max(prev_meta.timestamp_utc + 1);
    let reveal = node.bls_secret.sign_pop(&bls_seed_reveal_digest(
        node.network,
        &ctx,
        h,
        &prev_meta.next_block_seed,
    ));

    let params_h = core.store.params_at(h);

    let body_was_queued = core.queued_bodies.contains_key(&h);
    let mut body = if let Some(queued) = core.queued_bodies.get(&h).cloned() {
        queued
    } else {
        // Pre-filter `pending_disputes` (`0x02`) & `pending_ledger_txs` sharing `(sender, seq_num)` tracking!
        let mut seen_sender_seq: BTreeSet<(WalletId, u64)> = BTreeSet::new();
        let mut resolved = Vec::new();
        for cert in core.pending_review_certs.values() {
            if resolved.len() >= params_h.max_disputes_per_block {
                break;
            }
            if verify_review_cert_for_pool(&core.store, &core.store, cert, h).is_ok() {
                resolved.push(cert.clone());
            }
        }
        resolved.sort_by_key(|c| c.ruling.case_id);

        let mut filed = Vec::new();
        let mut seen_dispute_targets = BTreeSet::new();
        for tx in &core.pending_disputes {
            if filed.len() >= params_h.max_disputes_per_block {
                break;
            }
            if seen_sender_seq.contains(&(tx.sender, tx.seq_num)) {
                continue;
            }
            if let TxPayloadHead::ProofChallenge { target_tx_cid, .. } = &tx.payload_head
                && !seen_dispute_targets.contains(target_tx_cid)
                && verify_proof_challenge_for_pool(&core.store, &core.store, tx, h).is_ok()
            {
                seen_dispute_targets.insert(*target_tx_cid);
                seen_sender_seq.insert((tx.sender, tx.seq_num));
                filed.push(tx.clone());
            }
        }
        filed.sort_by_key(TxHeader::tx_cid);

        let mut front = Vec::new();
        let mut commits = Vec::new();
        for tx in &core.pending_ledger_txs {
            if seen_sender_seq.contains(&(tx.sender, tx.seq_num)) {
                continue;
            }
            if verify_ledger_tx_header_for_pool(&core.store, &core.store, tx, h).is_ok() {
                seen_sender_seq.insert((tx.sender, tx.seq_num));
                if tx.payload_head.tag() == TAG_TX_GOAL_COMMIT {
                    commits.push(tx.clone());
                } else {
                    front.push(tx.clone());
                }
            }
        }
        front.extend(commits);
        // Pack valid pending `0x66 DOUBLE_SIGN_REPORT` slashes
        let mut slashes = Vec::new();
        let mut slash_seen = BTreeSet::new();
        for ds in &core.pending_double_signs {
            let k = (ds.witness_id, ds.block_height, ds.round, ds.step);
            if slash_seen.insert(k)
                && verify_double_sign_report_for_pool(&core.store, &core.store, ds, h).is_ok()
            {
                slashes.push(ds.clone());
            }
        }
        BlockBody {
            filed_disputes: filed,
            resolved_disputes: resolved,
            double_sign_slashes: slashes,
            ledger_txs: front,
            ..Default::default()
        }
    };

    // 1. Pack ready confirmed `TxExecutionRecord`s into `body.executed_tx_refs` (strictly ascending, in-window)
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
        body.executed_tx_refs = refs;
    }

    // 2. Pack ready `da_confirmed_txs` + supporting `evidence.da_receipts` (`SPEC-01 §6.1 / SPEC-03 §2.2`)
    let mut evidence = ProposeEvidence::default();
    let mut slashed_phase2: BTreeSet<NodeId> = BTreeSet::new();
    for ds in &body.double_sign_slashes {
        slashed_phase2.insert(ds.witness_id);
    }
    for cert in &body.resolved_disputes {
        if cert.ruling.verdict == 1 {
            slashed_phase2.extend(cert.ruling.offending_nodes.iter().copied());
        }
    }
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
            let mut confirmed = Vec::new();
            let mut supporting = Vec::new();
            for (&tx_cid, by_arch) in &core.pending_da_receipts {
                if confirmed.len() >= max_first {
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
                let exp_mh = lookup_manifest_hash(
                    &core.store,
                    &core.pending_records,
                    &core.tx_manifest_hashes,
                    &tx_cid,
                );
                let mut valid_rcpts = Vec::new();
                for (arch_id, rcpt) in by_arch {
                    if valid_archives.contains(arch_id)
                        && verify_da_receipt(&core.store, rcpt, h, exp_mh.as_ref(), &valid_archives)
                            .is_ok()
                    {
                        valid_rcpts.push(rcpt.clone());
                    }
                }
                if valid_rcpts.len() >= req_copies {
                    confirmed.push(tx_cid);
                    supporting.extend(valid_rcpts.into_iter().take(req_copies));
                }
            }
            confirmed.sort();
            body.da_confirmed_txs = confirmed;
            evidence.da_receipts = supporting;
        }
    }

    // 2b. Pack verified `0x32 NODE_HEARTBEAT` & `0x31 NODE_LEAVE` (`NODE_LEAVE > NODE_HEARTBEAT`)
    if body.dropped_nodes.is_empty() && !core.pending_node_leaves.is_empty() {
        let mut drops = Vec::new();
        for (&nid, env) in &core.pending_node_leaves {
            if !slashed_phase2.contains(&nid)
                && verify_node_control_envelope(&core.store, env, h).is_ok()
            {
                drops.push((nid, 1u8)); // 1 = GRACEFUL_LEAVE
                evidence.node_controls.push(env.clone());
            }
        }
        drops.sort_by_key(|x| x.0);
        body.dropped_nodes = drops;
    }
    if body.node_updates.is_empty() && !core.pending_node_updates.is_empty() {
        let leaving_ids: BTreeSet<NodeId> = body.dropped_nodes.iter().map(|(id, _)| *id).collect();
        let mut upds = Vec::new();
        for (&nid, (env, upd)) in &core.pending_node_updates {
            if !slashed_phase2.contains(&nid)
                && !leaving_ids.contains(&nid)
                && verify_node_control_envelope(&core.store, env, h).is_ok()
            {
                upds.push(upd.clone());
                evidence.node_controls.push(env.clone());
            }
        }
        upds.sort_by_key(|u| u.node_id);
        body.node_updates = upds;
    }

    // 3. SPEC-01 §6.1 Phase 6a: archive audit slice (`h % archive_audit_interval_blocks == 0`)
    if h.is_multiple_of(params_h.archive_audit_interval_blocks)
        && body.passed_archive_nodes.is_empty()
    {
        let slice = compute_archive_audit_slice(&core.store, &core.store, h, &slashed_phase2);
        if !slice.is_empty() {
            if core.store.archivable_list_len(h - 1) == 0 {
                // Empty `ArchivableList[h-1]`: all archives in `audit_slice` pass by default!
                body.passed_archive_nodes = slice;
            } else if let Some(proofs_for_h) = core.pending_archive_audits.get(&h) {
                let mut passed = Vec::new();
                let mut audit_ev = Vec::new();
                for &nid in &slice {
                    if let Some(proof) = proofs_for_h.get(&nid)
                        && verify_archive_audit_proof(&core.store, &core.store, proof, h, &slice)
                            .is_ok()
                    {
                        passed.push(nid);
                        audit_ev.push(proof.clone());
                    }
                }
                passed.sort();
                body.passed_archive_nodes = passed;
                evidence.archive_audits = audit_ev;
            }
        }
    }

    let NodeCore {
        lips,
        store,
        wal,
        bft,
        pending_records,
        ..
    } = &mut *core;

    bft.try_propose(&node.auth_keypair, wal, |round| {
        let (hdr, body_built, _) = build_candidate_block(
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
        )
        .ok()?;
        Some((hdr, body_built, evidence))
    })
    .unwrap_or_default()
}

fn verify_and_handle_propose(node: &NodeInner, prop: BlockPropose) -> Vec<BftAction> {
    let mut core = node.core.lock().unwrap();
    if prop.block_height != core.bft.cfg.height {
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
    bft.on_propose(prop, &node.auth_keypair, wal, |hdr, body| {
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
    })
    .unwrap_or_default()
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
                                        node_c.peers.write().await.remove(&t);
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
                    mut target_witnesses,
                    request,
                } => {
                    // Prefer lowest-RTT non-proposer witness that already prevoted `Some(hh)`!
                    {
                        let core = node.core.lock().unwrap();
                        let prop_id = core.bft.proposer_for_round(request.round);
                        target_witnesses.sort_by(|a, b| {
                            (*a == prop_id)
                                .cmp(&(*b == prop_id))
                                .then_with(|| core.geo.rtt_ms(a).total_cmp(&core.geo.rtt_ms(b)))
                                .then_with(|| a.cmp(b))
                        });
                    }
                    let node_c = node.clone();
                    tokio::spawn(async move {
                        for t in target_witnesses {
                            if t == node_c.node_id {
                                continue;
                            }
                            let Ok(conn) = get_or_connect_peer(node_c.clone(), t, None).await
                            else {
                                continue;
                            };
                            let Ok((mut send, mut recv)) = conn.open_bi().await else {
                                continue;
                            };
                            if write_typed_frame(&mut send, TAG_WANT_PROPOSAL, &request)
                                .await
                                .is_err()
                            {
                                continue;
                            }
                            let _ = send.finish();
                            if let Ok(Ok((_, val))) = read_status_and_frame(
                                &mut recv,
                                TAG_BLOCK_PROPOSE,
                                Duration::from_secs(25),
                            )
                            .await
                                && let Ok(prop) = BlockPropose::from_cbor(&val)
                            {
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
                                break;
                            }
                        }
                    });
                }
                BftAction::RespondProposal { .. } => {}
                BftAction::EmitDoubleSign(ds) => {
                    node.metrics
                        .double_signs_detected
                        .fetch_add(1, Ordering::Relaxed);
                    {
                        let mut core = node.core.lock().unwrap();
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
                    }
                    let peers: Vec<NodeId> = node.peers.read().await.keys().copied().collect();
                    for t in peers {
                        let node_c = node.clone();
                        let dsc = ds.clone();
                        tokio::spawn(async move {
                            if let Ok(conn) = get_or_connect_peer(node_c, t, None).await {
                                let _ =
                                    send_one_way_typed(&conn, TAG_DOUBLE_SIGN_REPORT, &dsc).await;
                            }
                        });
                    }
                }
                BftAction::FinalizeBlock(block) => {
                    let next_h = block.header.block_height + 1;
                    if commit_finalized_block(&node, &block) {
                        spawn_post_commit_archive_tasks(&node, next_h);
                        announce_and_seed_s2d(node.clone(), block).await;
                    }
                }
                BftAction::SafetyHalt(_reason) => {
                    // Halt this height cleanly (BftEngine is already in SafetyHalted)
                }
            }
        }
    })
}

pub(super) fn commit_finalized_block(node: &NodeInner, block: &Block) -> bool {
    let mut core = node.core.lock().unwrap();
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
        Err(_) => return false,
    };
    let NodeCore { store, wal, .. } = &mut *core;
    if store
        .commit_block_and_clean_wal(wal, block, &block_recs, &res)
        .is_err()
    {
        return false;
    }
    core.queued_bodies.remove(&h);
    // Remove included & expired entries across all bounded mempools!
    let params_h = core.store.params_at(h);
    let included_cids: BTreeSet<Hash32> = block
        .body
        .ledger_txs
        .iter()
        .map(TxHeader::tx_cid)
        .collect();
    core.pending_ledger_txs.retain(|tx| {
        !included_cids.contains(&tx.tx_cid())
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
    core.committee_escalations.retain(|_, (env, _, _)| {
        h < env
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
    core.pending_node_updates
        .retain(|_, (env, _)| h < env.block_ref.saturating_add(2));
    core.pending_node_leaves
        .retain(|_, env| h < env.block_ref.saturating_add(2));
    for upd in &block.body.node_updates {
        core.pending_node_updates.remove(&upd.node_id);
    }
    for (nid, _) in &block.body.dropped_nodes {
        core.pending_node_leaves.remove(nid);
    }
    core.committee
        .prune_expired(h, params_h.tx_inclusion_window_blocks);
    core.pending_archive_audits.retain(|&ah, _| ah > h);
    let filed_dispute_cids: Vec<Hash32> = block
        .body
        .filed_disputes
        .iter()
        .map(TxHeader::tx_cid)
        .collect();
    let filed_set: BTreeSet<Hash32> = filed_dispute_cids.iter().copied().collect();
    core.pending_disputes.retain(|tx| {
        !filed_set.contains(&tx.tx_cid())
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

    // Emit WS `FinalizedHeader` & `TxStatus` lifecycle notifications and release N07 seq locks!
    let hh = block.header.header_hash();
    let _ = node.event_tx.send(NodeEvent::FinalizedHeader {
        height: h,
        header_hash: hh,
        header: Box::new(block.header.clone()),
        finality_cert: block.finality_cert.clone(),
    });
    for cid in included_cids.iter().chain(filed_set.iter()) {
        if let Some(tr) = core.rpc_tracked.get_mut(cid) {
            tr.in_flight_compile = false;
            tr.status = "FINALIZED".to_string();
            let sk = (tr.sender, tr.seq_num);
            if core.rpc_seq_locks.get(&sk) == Some(cid) {
                core.rpc_seq_locks.remove(&sk);
            }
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
            let sk = (tr.sender, tr.seq_num);
            if core.rpc_seq_locks.get(&sk) == Some(tx_cid) {
                core.rpc_seq_locks.remove(&sk);
            }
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
    prune_expired_rpc_tracked(&mut core, &node.event_tx);

    // Advance BftEngine to height `h + 1`
    let next_cfg = make_bft_config_for_height(&core.store, h + 1);
    core.bft = BftEngine::new(node.node_id, next_cfg, &core.wal);
    core.last_block_committed_at = Instant::now();
    core.round_started_at = Instant::now();
    node.metrics
        .blocks_committed
        .fetch_add(1, Ordering::Relaxed);
    true
}
