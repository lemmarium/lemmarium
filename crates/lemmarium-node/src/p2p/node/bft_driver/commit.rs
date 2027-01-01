//! Atomic finalized block commit, WAL rotation, state pruning, and post-unlock hooks (`SPEC-01`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use lemmarium_crypto::{Hash32, NodeId, WalletId};
use lemmarium_protocol::bundles::StubStateStatus;
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::{BlockApplyResult, BlockHistoryView, apply_block};
use lemmarium_protocol::state_leaves::{
    CaseLeaf, PREFIX_CASE, PREFIX_DA_CONFIRMED, PREFIX_REJECT, PREFIX_STUB, StubLeaf, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{Block, TxExecutionRecord, TxHeader};

use crate::bft::{BftAction, BftStep};
use crate::p2p::rpc_bridge::{NodeEvent, prune_expired_rpc_tracked};
use crate::p2p::s2d::ShardBitmapNotify;
use crate::wal::WalError;

use super::super::archive_da::resolve_records_for_body;
use super::super::s2d_sync::broadcast_have_bitmask;
use super::super::{NodeCore, NodeInner};
use super::ignition::{build_self_genesis_ready_if_seed, resolve_effective_pre_roster};
use super::{
    MAX_EMITTED_AUDIT_HEIGHTS_CACHE, MAX_LOCAL_PROMOTED_RECEIPTS_CACHE,
    MAX_TX_MANIFEST_HASHES_CACHE, rebuild_bft_engine_for_height,
};

/// Post-commit actions run strictly AFTER releasing `node.core`:
/// - `#13`: Immediately refresh `MemoryLookup` from `PeerDirectory` for the newly committed/recovery Roster.
/// - `#18`: Broadcast `0x7A(HAVE)` to connected peers if an in-flight S2d assembly was upgraded to
///   completed servable shards right before pruning!
pub(in crate::p2p::node) fn post_commit_after_core_unlock_batch(
    node: &Arc<NodeInner>,
    notifies: Vec<ShardBitmapNotify>,
) {
    super::committee_disputes::refresh_roster_lookup_from_directory(node);
    if notifies.is_empty() {
        return;
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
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
            for notify in notifies {
                broadcast_have_bitmask(
                    node_c.clone(),
                    &peers,
                    notify.block_height,
                    notify.header_hash,
                    notify.have_bitmask,
                )
                .await;
            }
        });
    }
}

pub(super) fn post_commit_after_core_unlock(
    node: &Arc<NodeInner>,
    s2d_have_notify: Option<ShardBitmapNotify>,
) {
    post_commit_after_core_unlock_batch(node, s2d_have_notify.into_iter().collect());
}

/// F-02 + F-03: Single-pass finalized-block verification & commit (`apply_block` runs ONCE!).
/// Routes inline `0x82`, S2d-reconstructed blocks, and `0x74/0x75` strictly through
/// `BftEngine::on_finalized_block` before committing, rolling back `BftStep::Finalized` if
/// SQLite commit fails so a node can never brick at `Finalized`.
pub(in crate::p2p::node) fn finalize_and_commit_block(node: &Arc<NodeInner>, block: &Block) -> bool {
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

pub(in crate::p2p::node) fn commit_finalized_block(node: &Arc<NodeInner>, block: &Block) -> bool {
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

pub(super) fn commit_precomputed_block(
    node: &NodeInner,
    core: &mut NodeCore,
    block: &Block,
    block_recs: &BTreeMap<Hash32, TxExecutionRecord>,
    res: &BlockApplyResult,
) -> Option<Option<ShardBitmapNotify>> {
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

    let (s2d_have_notify, planned_recovery_err) =
        apply_post_commit_block_in_memory(node, core, block, block_recs, true);
    finalize_post_commit_tail(
        node,
        core,
        outcome.committed_height,
        planned_recovery_err,
        outcome.wal_cleanup_err,
    );
    Some(s2d_have_notify)
}

/// Apply all post-SQLite-commit in-memory state updates (mempools, S2d, archive notifications,
/// WS events, optional rolling bundles, metrics) for a single durably committed block.
/// When `is_final_in_batch` is `false`, O(N) roster/peer-score & RPC-tracker sweeps and
/// `bundles.maybe_auto_export` are deferred to the final block of the batch (note batches flush
/// immediately on any `would_auto_export(h)` or `planned_recoveries` height).
pub(in crate::p2p::node) fn apply_post_commit_block_in_memory(
    node: &NodeInner,
    core: &mut NodeCore,
    block: &Block,
    block_recs: &BTreeMap<Hash32, TxExecutionRecord>,
    is_final_in_batch: bool,
) -> (Option<ShardBitmapNotify>, Option<String>) {
    let h = block.header.block_height;
    let params_h = core.store.params_at(h);
    core.queued_bodies.remove(&h);
    // Remove included & expired entries across all bounded mempools!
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
    if is_final_in_batch {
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
    }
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
    if is_final_in_batch {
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
    if is_final_in_batch {
        prune_expired_rpc_tracked(core, &node.event_tx);
    }
    node.metrics
        .blocks_committed
        .fetch_add(1, Ordering::Relaxed);
    (s2d_have_notify, planned_recovery_err)
}

/// Finalize post-commit BFT engine rebuild, WAL error / recovery halt propagation, and commit clocks.
pub(in crate::p2p::node) fn finalize_post_commit_tail(
    node: &NodeInner,
    core: &mut NodeCore,
    committed_height: u64,
    planned_recovery_err: Option<String>,
    wal_cleanup_err: Option<WalError>,
) {
    // Advance BftEngine to height `committed_height + 1` (with `#21` authorized recovery WAL rotation if needed)
    rebuild_bft_engine_for_height(node, core, committed_height + 1);
    if let Some(rec_err) = planned_recovery_err {
        core.bft.set_safety_halt(rec_err);
    }
    if let Some(wal_err) = wal_cleanup_err {
        eprintln!(
            "[CRITICAL][WAL_CLEANUP] SQLite committed h={committed_height} but WAL truncate failed: {wal_err}",
        );
        core.bft.set_safety_halt(format!(
            "post-commit WAL truncation failed at h={committed_height}: {wal_err}",
        ));
    }
    core.last_block_committed_at = Instant::now();
    core.round_started_at = Instant::now();
}
