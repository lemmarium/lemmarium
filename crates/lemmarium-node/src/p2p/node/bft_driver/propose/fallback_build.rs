//! Fast-path candidate block construction, zero-halt incremental dry-run fallback,
//! and ultimate empty-block safety net (`F-01`, `R2A-04`).

use std::collections::{BTreeMap, BTreeSet};

use lemmarium_crypto::{Hash32, NodeId, SeedReveal};
use lemmarium_protocol::executor::{
    BlockHistoryView, LipRegistry, build_candidate_block, compute_archive_audit_slice,
    verify_ledger_tx_header_for_pool,
};
use lemmarium_protocol::params::ProtocolParams;
use lemmarium_protocol::types::{
    BlockBody, BlockHeader, ProposeEvidence, TxExecutionRecord, TxHeader,
};

use crate::storage::SqliteChainStore;

use super::fits_propose_budgets;

pub(super) struct CandidateBuildCtx<'a> {
    pub(super) store: &'a SqliteChainStore,
    pub(super) lips: &'a LipRegistry,
    pub(super) node_id: NodeId,
    pub(super) height: u64,
    pub(super) round: u32,
    pub(super) ts: u64,
    pub(super) reveal: SeedReveal,
    pub(super) body: BlockBody,
    pub(super) evidence: ProposeEvidence,
    pub(super) pending_records: &'a BTreeMap<Hash32, TxExecutionRecord>,
    pub(super) pending_ledger_txs: &'a mut Vec<TxHeader>,
    pub(super) body_was_queued: bool,
    pub(super) params_h: &'a ProtocolParams,
    pub(super) max_body_bytes: usize,
    pub(super) fresh_propose_budget: usize,
}

pub(super) fn build_candidate_with_fallback(
    ctx: CandidateBuildCtx<'_>,
) -> Option<(BlockHeader, BlockBody, ProposeEvidence)> {
    let CandidateBuildCtx {
        store,
        lips,
        node_id,
        height: h,
        round,
        ts,
        reveal,
        body,
        mut evidence,
        pending_records,
        pending_ledger_txs,
        body_was_queued,
        params_h,
        max_body_bytes,
        fresh_propose_budget,
    } = ctx;

    let fits_budgets = |b: &BlockBody, ev: &ProposeEvidence| -> bool {
        fits_propose_budgets(b, ev, max_body_bytes, fresh_propose_budget)
    };

    // Fast path: full assembled candidate body succeeds cleanly in O(1).
    if let Ok((hdr, body_built, _)) = build_candidate_block(
        store,
        store,
        lips,
        h,
        node_id,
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
                node_id,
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
                node_id,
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
                node_id,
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
            node_id,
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
                node_id,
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
                node_id,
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
                node_id,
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
                node_id,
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
                    node_id,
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
        node_id,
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
        node_id,
        round,
        ts,
        reveal,
        base_empty_body(&BTreeSet::new()),
        pending_records,
        false,
    )
    .ok()?;
    Some((hdr, body_built, ProposeEvidence::default()))
}
