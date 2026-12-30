//! Historical Archive backfill, DA convergence retry loop, and DRG/Sloth-256 sector sealing.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use lemmarium_crypto::{Hash32, NodeId};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue};
use lemmarium_protocol::executor::BlockHistoryView;
use lemmarium_protocol::types::{
    ArchivableItem, ArchiveSealCommitment, CommitteeOutcome, DaReceipt, TAG_DA_RECEIPT, WireFrame,
};

use crate::archive::{ArchiveDaStore, sign_da_receipt};
use crate::p2p::wire::WireIoError;

use super::super::{NodeCore, NodeInner};
use super::ingest_audit::{
    archive_candidate_peers, broadcast_da_receipt_to_witnesses, fetch_and_store_archivable_blob,
    lookup_manifest_hash, verify_and_store_da_receipt,
};
use super::AtomicFlagGuard;

// ---------------------------------------------------------------------------
// Historical Backfill, Archive DA Retry Loop, & Sector Sealing
// ---------------------------------------------------------------------------

pub(super) async fn sync_archive_backfill(node: &Arc<NodeInner>, peers: &[NodeId]) -> Result<usize, String> {
    let items = {
        let core = node.core.lock().unwrap();
        let h = core.store.latest_height();
        core.store
            .get_archivable_items_through(h)
            .map_err(|e| e.to_string())?
    };
    let mut fetched = 0usize;
    for item in items {
        let already_have = node
            .core
            .lock()
            .unwrap()
            .archive
            .has_archived_blob(&item.tx_cid, item.blob_index);
        if already_have {
            continue;
        }
        if !fetch_and_store_archivable_blob(node, peers, &item, None, None).await? {
            return Err(format!(
                "failed to backfill archivable item ({}, idx={}) from any peer",
                hex::encode(&item.tx_cid[..4]),
                item.blob_index
            ));
        }
        fetched += 1;
    }
    if node.is_archive {
        let _ = seal_pending_sectors_off_mutex(node, true).await;
        maybe_send_seal_heartbeat(node.clone()).await;
    }
    Ok(fetched)
}

pub(in crate::p2p::node) async fn run_archive_da_convergence_retry_tick(node: Arc<NodeInner>) {
    if !node.is_archive {
        return;
    }
    let unconfirmed_cids: Vec<Hash32> = {
        let core = node.core.lock().unwrap();
        let mut cids = core.store.get_unconfirmed_da_tx_cids(32);
        for (&cid, rec) in &core.pending_records {
            if rec.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS
                && !rec.tx_header.payload_head.content_manifest().is_empty()
                && !cids.contains(&cid)
            {
                cids.push(cid);
            }
        }
        cids
    };
    if unconfirmed_cids.is_empty() {
        return;
    }
    let candidate_peers = archive_candidate_peers(&node).await;

    for tx_cid in unconfirmed_cids {
        let (items, maybe_mh, expire_after_height) = {
            let core = node.core.lock().unwrap();
            let committed_items = core
                .store
                .get_archivable_items_for_tx(&tx_cid)
                .unwrap_or_default();
            let (items, expire_after_height) = if !committed_items.is_empty() {
                (committed_items, None)
            } else if let Some(rec) = core.pending_records.get(&tx_cid) {
                // R3D-04: Uncommitted `pending_records` MUST carry `expire_after_height` so
                // unincluded `0x80` blobs cannot bypass `R2D-09` tail orphan GC!
                let win = core
                    .store
                    .params_at(rec.tx_header.block_ref)
                    .tx_inclusion_window_blocks;
                let exp = rec.tx_header.block_ref.saturating_add(win);
                let pending_items = rec
                    .tx_header
                    .payload_head
                    .content_manifest()
                    .iter()
                    .enumerate()
                    .map(|(i, b)| ArchivableItem {
                        tx_cid,
                        blob_index: i as u16,
                        content_role: b.role,
                        raw_bytes: b.raw_bytes,
                        chunk_root: b.chunk_root,
                    })
                    .collect();
                (pending_items, Some(exp))
            } else {
                (Vec::new(), None)
            };
            let mh = lookup_manifest_hash(
                &core.store,
                &core.pending_records,
                &core.tx_manifest_hashes,
                &tx_cid,
            );
            (items, mh, expire_after_height)
        };
        if items.is_empty() {
            continue;
        }
        let mut all_present = true;
        for item in &items {
            let already = node
                .core
                .lock()
                .unwrap()
                .archive
                .has_archived_blob(&tx_cid, item.blob_index);
            if already {
                continue;
            }
            if !matches!(
                fetch_and_store_archivable_blob(
                    &node,
                    &candidate_peers,
                    item,
                    None,
                    expire_after_height,
                )
                .await,
                Ok(true)
            ) {
                all_present = false;
                break;
            }
        }
        if all_present && let Some(mh) = maybe_mh {
            let rcpt = {
                let core = node.core.lock().unwrap();
                let h_next = core.store.latest_height() + 1;
                let ctx = core.store.active_chain_hash(h_next);
                sign_da_receipt(
                    tx_cid,
                    mh,
                    node.node_id,
                    &node.auth_keypair,
                    node.network,
                    &ctx,
                )
            };
            let _ = verify_and_store_da_receipt(&node, rcpt.clone());
            broadcast_da_receipt_to_witnesses(node.clone(), rcpt).await;
        }
    }
}

pub(in crate::p2p) fn seal_pending_sectors_inner(
    node: &NodeInner,
) -> Result<(u64, Option<ArchiveSealCommitment>), String> {
    if !node.is_archive {
        return Ok((0, None));
    }
    if node
        .archive_seal_in_flight
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err("archive sector sealing already in flight".into());
    }
    let _seal_guard = AtomicFlagGuard(&node.archive_seal_in_flight);

    let mut core = node.core.lock().unwrap();
    let h = core.store.latest_height();
    let params = core.store.params_at(h.max(1));
    core.archive
        .set_chain_tip_params(h, params.tx_inclusion_window_blocks);
    let sector_chunks = params.seal_sector_chunks;
    if sector_chunks == 0 {
        return Ok((0, core.archive.seal_commitment()));
    }
    let total_chunks = core.store.archivable_total_chunks(h);
    let completed_sectors = total_chunks / (sector_chunks as u64);
    if completed_sectors <= core.archive.sealed_sector_count()
        && !core.archive.needs_tail_compaction_check()
        && !core.archive.has_expired_tail_orphans(h)
    {
        return Ok((0, core.archive.seal_commitment()));
    }
    let NodeCore { store, archive, .. } = &mut *core;
    archive
        .seal_available_sectors(
            node.node_id,
            sector_chunks,
            params.seal_sloth_rounds,
            completed_sectors,
            |gc| store.archivable_item_by_global_chunk(h, gc),
            |cid, bi| store.get_archivable_chunk_span(cid, bi),
        )
        .map_err(|e| e.to_string())
}

/// R2D-05: Split-lock async sector sealing & expired-orphan tail compaction (`R2D-09`):
/// 1. Acquires single-flight `node.archive_seal_in_flight` CAS guard.
/// 2. Briefly locks `node.core` ONLY to snapshot immutable inputs for the next unsealed sector.
/// 3. Drops `node.core` and runs heavy DRG + Sloth-256 sealing + Merkle tree + `pack_*.sealed`
///    disk write inside `tokio::task::spawn_blocking`.
/// 4. Re-locks `node.core` ONLY to commit sealed sector metadata into SQLite and compact tail.
pub(super) async fn seal_pending_sectors_off_mutex(
    node: &Arc<NodeInner>,
    wait_if_in_flight: bool,
) -> Result<(u64, Option<ArchiveSealCommitment>), String> {
    if !node.is_archive {
        return Ok((0, None));
    }
    loop {
        if node
            .archive_seal_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            break;
        }
        if !wait_if_in_flight {
            return Ok((0, None));
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let _seal_guard = AtomicFlagGuard(&node.archive_seal_in_flight);

    let mut sealed_now = 0u64;
    loop {
        let next_job_opt = {
            let core = node.core.lock().unwrap();
            let h = core.store.latest_height();
            let params = core.store.params_at(h.max(1));
            let sector_chunks = params.seal_sector_chunks;
            if sector_chunks == 0 {
                return Ok((sealed_now, core.archive.seal_commitment()));
            }
            let total_chunks = core.store.archivable_total_chunks(h);
            let completed_sectors = total_chunks / (sector_chunks as u64);
            if completed_sectors <= core.archive.sealed_sector_count() {
                None
            } else {
                core.archive
                    .prepare_next_sector_seal_job(
                        node.node_id,
                        sector_chunks,
                        params.seal_sloth_rounds,
                        completed_sectors,
                        |gc| core.store.archivable_item_by_global_chunk(h, gc),
                    )
                    .map_err(|e| e.to_string())?
            }
        };
        let Some(job) = next_job_opt else {
            break;
        };
        let completed = tokio::task::spawn_blocking(move || {
            ArchiveDaStore::execute_sector_seal_job(job)
        })
        .await
        .map_err(|e| format!("sector seal task join error: {e}"))?
        .map_err(|e| e.to_string())?;

        let mut core = node.core.lock().unwrap();
        core.archive
            .commit_completed_sector_seal(completed)
            .map_err(|e| e.to_string())?;
        sealed_now += 1;
    }

    let comm = {
        let mut core = node.core.lock().unwrap();
        let h = core.store.latest_height();
        let params = core.store.params_at(h.max(1));
        core.archive
            .set_chain_tip_params(h, params.tx_inclusion_window_blocks);
        let sealed_count = core.archive.sealed_sector_count();
        let should_compact = (sealed_count > 0
            && (sealed_now > 0
                || (core.archive.needs_tail_compaction_check() && core.archive.has_tail_blobs())))
            || core.archive.has_expired_tail_orphans(h);
        if should_compact {
            let sealed_frontier = sealed_count * (params.seal_sector_chunks as u64);
            let NodeCore { store, archive, .. } = &mut *core;
            archive
                .compact_tail_at_height(h, sealed_frontier, |cid, bi| {
                    store.get_archivable_chunk_span(cid, bi)
                })
                .map_err(|e| e.to_string())?;
        }
        core.archive.mark_tail_compaction_checked();
        core.archive.seal_commitment()
    };

    Ok((sealed_now, comm))
}

pub(super) async fn maybe_send_seal_heartbeat(node: Arc<NodeInner>) {
    super::committee_disputes::maybe_emit_auto_heartbeat(node).await;
}

/// Classify the trailing `0x78 DA_RECEIPT` read after an `0x00 OK` status on `0x77 DA_PUSH_SOURCE`:
/// - `Ok(Some(receipt))`: valid `TAG_DA_RECEIPT` frame from an Archive peer.
/// - `Ok(None)`: clean stream EOF immediately after single-byte `0x00` ack (non-archive peer).
/// - `Err(_)`: wrong 5-byte header tag (e.g. malicious `8 MiB` `0x61`/`0x75`), oversized frame,
///   corrupt CBOR, truncated body, or timeout (`R3A-01`).
pub(super) fn decode_0x77_receipt_read(
    res: Result<(WireFrame, CborValue), WireIoError>,
) -> Result<Option<DaReceipt>, String> {
    match res {
        Ok((frame, val)) => {
            if frame.msg_tag != TAG_DA_RECEIPT {
                return Err(format!(
                    "unexpected 0x77 response tag 0x{:02x}",
                    frame.msg_tag
                ));
            }
            let rcpt = DaReceipt::from_cbor(&val).map_err(|e| e.to_string())?;
            Ok(Some(rcpt))
        }
        Err(WireIoError::StreamRead(msg))
            if msg.contains("while reading wire frame header")
                || msg.contains("finished too early")
                || msg.contains("stream closed")
                || msg.contains("closed stream") =>
        {
            Ok(None)
        }
        Err(e) => Err(e.to_string()),
    }
}

pub(in crate::p2p) async fn maybe_seal_new_sectors_and_heartbeat(node: Arc<NodeInner>) {
    if !node.is_archive {
        return;
    }
    let _ = seal_pending_sectors_off_mutex(&node, false).await;
    maybe_send_seal_heartbeat(node).await;
}
