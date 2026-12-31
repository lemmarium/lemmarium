//! Candidate block proposal construction (`try_propose_current_round`), inbound `0x61 BLOCK_PROPOSE`
//! verification, and `0x65 WANT_PROPOSAL` serving (`SPEC-01 §3.3`).

mod fallback_build;
mod pack_body;

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use iroh::EndpointId;
use iroh::endpoint::SendStream;
use lemmarium_crypto::NodeId;
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue};
use lemmarium_protocol::executor::{
    BlockHistoryView, apply_block, bls_seed_reveal_digest, verify_propose_evidence,
};
use lemmarium_protocol::types::{
    BlockBody, BlockPropose, ProposeEvidence, StreamStatus, TAG_BLOCK_PROPOSE, WantProposal,
};

use crate::bft::{BftAction, BftStep, propose_timestamp_within_wall_clock};
use crate::p2p::wire::{write_status, write_status_and_frame_timeout};

use super::super::archive_da::{
    ensure_missing_tx_records, lookup_manifest_hash, resolve_records_for_body,
};
use super::super::{NodeCore, NodeInner};
use super::dispatch::dispatch_bft_actions;
use super::ignition::{check_ignition_barrier_and_reset_clock, resolve_effective_pre_roster};
use super::{MAX_FRESH_PROPOSE_FRAME_BYTES, handle_bft_wal_result};

use self::fallback_build::{CandidateBuildCtx, build_candidate_with_fallback};
use self::pack_body::pack_candidate_body_and_evidence;

fn fits_propose_budgets(
    b: &BlockBody,
    ev: &ProposeEvidence,
    max_body_bytes: usize,
    fresh_propose_budget: usize,
) -> bool {
    let bl = b.encode_canonical().len();
    let el = ev.encode_canonical().len();
    bl <= max_body_bytes && bl.saturating_add(el).saturating_add(4_096) <= fresh_propose_budget
}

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

    let (body, evidence, body_was_queued) = pack_candidate_body_and_evidence(
        node,
        &mut core,
        h,
        &params_h,
        max_body_bytes,
        fresh_propose_budget,
    );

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
        build_candidate_with_fallback(CandidateBuildCtx {
            store,
            lips,
            node_id: node.node_id,
            height: h,
            round,
            ts,
            reveal,
            body,
            evidence,
            pending_records,
            pending_ledger_txs,
            body_was_queued,
            params_h: &params_h,
            max_body_bytes,
            fresh_propose_budget,
        })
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
