//! Mempool draining, dispute/ledger/executed-tx/DA/audit/control packing, stale entry
//! eviction, and `0x61 BLOCK_PROPOSE` body & frame byte-budget enforcement.

use std::collections::BTreeSet;

use lemmarium_crypto::{Hash32, NodeId, WalletId};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::{
    BlockHistoryView, compute_archive_audit_slice, verify_archive_audit_proof, verify_da_receipt,
    verify_double_sign_report_for_pool, verify_ledger_tx_header_for_pool,
    verify_node_control_envelope, verify_proof_challenge_for_pool, verify_review_cert_for_pool,
};
use lemmarium_protocol::params::ProtocolParams;
use lemmarium_protocol::state_leaves::{
    GasSingletonLeaf, PREFIX_DA_CONFIRMED, PREFIX_REJECT, PREFIX_STUB, key_gas_singleton,
    key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    BlockBody, CommitteeOutcome, ProposeEvidence, TAG_TX_GOAL_COMMIT, TxHeader, TxPayloadHead,
};

use super::super::super::archive_da::lookup_manifest_hash;
use super::super::super::{NodeCore, NodeInner};
use super::super::ignition::resolve_effective_pre_roster;
use super::super::MAX_DROPPED_NODES_PER_BLOCK;
use super::fits_propose_budgets;

pub(super) fn pack_candidate_body_and_evidence(
    node: &NodeInner,
    core: &mut NodeCore,
    h: u64,
    params_h: &ProtocolParams,
    max_body_bytes: usize,
    fresh_propose_budget: usize,
) -> (BlockBody, ProposeEvidence, bool) {
    let fits_budgets = |b: &BlockBody, ev: &ProposeEvidence| -> bool {
        fits_propose_budgets(b, ev, max_body_bytes, fresh_propose_budget)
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

    (body, evidence, body_was_queued)
}
