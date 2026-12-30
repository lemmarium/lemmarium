//! Candidate block proposal construction (`try_propose_current_round`), inbound `0x61 BLOCK_PROPOSE`
//! verification, and `0x65 WANT_PROPOSAL` serving (`SPEC-01 §3.3`).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use iroh::EndpointId;
use iroh::endpoint::SendStream;
use lemmarium_crypto::{Hash32, NodeId, WalletId};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue};
use lemmarium_protocol::executor::{
    BlockHistoryView, apply_block, bls_seed_reveal_digest, build_candidate_block,
    compute_archive_audit_slice, verify_archive_audit_proof, verify_da_receipt,
    verify_double_sign_report_for_pool, verify_ledger_tx_header_for_pool,
    verify_node_control_envelope, verify_proof_challenge_for_pool, verify_propose_evidence,
    verify_review_cert_for_pool,
};
use lemmarium_protocol::state_leaves::{
    GasSingletonLeaf, PREFIX_DA_CONFIRMED, PREFIX_REJECT, PREFIX_STUB, key_gas_singleton,
    key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    BlockBody, BlockPropose, CommitteeOutcome, ProposeEvidence, StreamStatus, TAG_BLOCK_PROPOSE,
    TAG_TX_GOAL_COMMIT, TxHeader, TxPayloadHead, WantProposal,
};

use crate::bft::{BftAction, BftStep, propose_timestamp_within_wall_clock};
use crate::p2p::wire::{write_status, write_status_and_frame_timeout};

use super::super::archive_da::{
    ensure_missing_tx_records, lookup_manifest_hash, resolve_records_for_body,
};
use super::super::{NodeCore, NodeInner};
use super::ignition::{check_ignition_barrier_and_reset_clock, resolve_effective_pre_roster};
use super::{
    MAX_DROPPED_NODES_PER_BLOCK, MAX_FRESH_PROPOSE_FRAME_BYTES, dispatch_bft_actions,
    handle_bft_wal_result,
};

pub(in crate::p2p::node) async fn handle_block_propose(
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

pub(in crate::p2p::node) async fn handle_want_proposal(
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

pub(super) fn try_propose_current_round(node: &NodeInner) -> Vec<BftAction> {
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

pub(super) fn verify_and_handle_propose(node: &NodeInner, prop: BlockPropose) -> Vec<BftAction> {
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
