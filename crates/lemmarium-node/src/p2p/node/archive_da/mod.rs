//! Archive DA (`0x70..0x73`, `0x76..0x78`), `TopicId_tx` committee record ingestion,
//! DRG/Sloth-256 sector sealing, archive audit proofs, historical source backfill,
//! and checkpoint snapshot import/export helpers.

mod backfill_seal;
mod ingest_audit;
mod streams;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use lemmarium_crypto::{Hash32, NodeId};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::executor::{BlockHistoryView, required_sealed_sectors};
use lemmarium_protocol::snapshot::StateSnapshotManifest;
use lemmarium_protocol::state_leaves::{
    ArchiveSealLeaf, GasSingletonLeaf, PREFIX_ARCHIVE_SEAL, PREFIX_DA_CONFIRMED, U64Leaf,
    key_gas_singleton, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    ArchivableItem, ArchiveAuditProof, ArchiveSealCommitment, CommitteeOutcome, DaPushSource,
    DaReceipt, SourceResponse, StreamStatus, TAG_ARCHIVE_AUDIT_PROOF, TAG_COMMITTEE_CONFIRM,
    TAG_COMMITTEE_REJECT, TAG_DA_PUSH_SOURCE, TAG_DA_RECEIPT, TxExecutionRecord,
};

use crate::bft::BftEngine;
use crate::p2p::committee::CommitteeManager;
use crate::p2p::s2d::S2dAssembler;
use crate::p2p::wire::{read_frame_expected_tag, read_status, write_typed_frame_timeout};
use crate::snapshot::{export_checkpoint_snapshot, import_checkpoint_snapshot_with_floor};
use crate::wal::WalContext;

use super::bft_driver::make_bft_config_for_height;
use super::committee_disputes;
use super::wire_server::get_or_connect_peer;
use super::{LiveP2pNode, NodeCore};

// Exact re-exports preserving the original `archive_da` module surface:
pub(in crate::p2p) use self::backfill_seal::{
    maybe_seal_new_sectors_and_heartbeat, seal_pending_sectors_inner,
};
pub(super) use self::backfill_seal::run_archive_da_convergence_retry_tick;
pub(super) use self::ingest_audit::{
    broadcast_da_receipt_to_witnesses, ensure_missing_tx_records, handle_gossip_tx_bytes,
    ingest_committee_record, lookup_manifest_hash, maybe_emit_archive_audit_for_height,
    on_chain_sealed_sectors, resolve_records_for_body, spawn_post_commit_archive_tasks,
    verify_and_store_da_receipt,
};
pub(super) use self::streams::{
    handle_archive_audit_proof_0x76, handle_da_push_0x77, handle_da_receipt_0x78,
    handle_want_source_0x72, handle_want_tx_record_0x70,
};

use self::backfill_seal::{decode_0x77_receipt_read, sync_archive_backfill};
use self::ingest_audit::{build_local_audit_proof, send_want_source};

pub(super) const MAX_PENDING_RECORDS: usize = 4096;
pub(super) const MAX_PENDING_DA_RECEIPTS: usize = 4096;
pub(super) const MAX_TX_MANIFEST_HASHES: usize = MAX_PENDING_RECORDS * 2;
pub(super) const MAX_LOCAL_PROMOTED_RECEIPTS: usize = 1024;
pub(super) const MAX_EMITTED_AUDIT_HEIGHTS: usize = 256;
pub(super) const MAX_STUB_LEAN_RAW_BYTES: usize = 65_536;
pub(super) const MAX_TX_REC_UPLOAD_PER_ROSTER_PEER: usize = 2;
pub(super) const MAX_TX_REC_UPLOAD_PER_UNBONDED_PEER: usize = 1;
pub(super) const MAX_SOURCE_UPLOAD_PER_ROSTER_PEER: usize = 4;
pub(super) const MAX_SOURCE_UPLOAD_PER_UNBONDED_PEER: usize = 2;

pub(super) struct PeerUploadGuard<'a> {
    map: &'a StdMutex<BTreeMap<NodeId, usize>>,
    peer: NodeId,
}

impl Drop for PeerUploadGuard<'_> {
    fn drop(&mut self) {
        let mut counts = self.map.lock().unwrap();
        if let Some(c) = counts.get_mut(&self.peer) {
            if *c <= 1 {
                counts.remove(&self.peer);
            } else {
                *c -= 1;
            }
        }
    }
}

pub(super) fn acquire_peer_upload_slot<'a>(
    map: &'a StdMutex<BTreeMap<NodeId, usize>>,
    peer: NodeId,
    max_concurrent: usize,
) -> Option<PeerUploadGuard<'a>> {
    let mut counts = map.lock().unwrap();
    let cur = counts.entry(peer).or_insert(0);
    if *cur < max_concurrent {
        *cur += 1;
        Some(PeerUploadGuard { map, peer })
    } else {
        None
    }
}

pub(super) struct AtomicFlagGuard<'a>(&'a AtomicBool);

impl Drop for AtomicFlagGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl LiveP2pNode {
    /// Submit a verified `0x80 COMMITTEE_CONFIRM` / `0x81 COMMITTEE_REJECT` `TxExecutionRecord`:
    /// ingests locally (promoting any earlier out-of-order `0x77` staging entry!) and broadcasts
    /// on isolated `TopicId_tx`.
    pub async fn submit_confirmed_tx_record(&self, record: TxExecutionRecord) -> Result<(), String> {
        let tag = if record.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS {
            TAG_COMMITTEE_CONFIRM
        } else {
            TAG_COMMITTEE_REJECT
        };
        let mut raw = Vec::new();
        raw.push(tag);
        raw.extend_from_slice(&record.encode_canonical());
        ingest_committee_record(self.inner.clone(), record).await;
        self.broadcast_tx_gossip(raw).await
    }

    /// Push source blobs via `0x77 DA_PUSH_SOURCE` to `peer_node_id` over `/lemmarium/wire/1`.
    /// Returns:
    /// - `Ok(Ok(Some(receipt)))` when an Archive peer replied `0x00 || Frame(0x78 DA_RECEIPT)`
    /// - `Ok(Ok(None))` when a non-archive peer replied single-byte `0x00` (e.g. `0x02` challenge ack)
    /// - `Ok(Err(status))` when peer returned `0x01..0x04` (e.g. `0x01 NOT_FOUND` after 2s wait)
    pub async fn push_source_da_to_peer(
        &self,
        peer_node_id: NodeId,
        push: DaPushSource,
    ) -> Result<Result<Option<DaReceipt>, StreamStatus>, String> {
        let conn = get_or_connect_peer(self.inner.clone(), peer_node_id, None).await?;
        crate::p2p::direct_path::ensure_direct_path_before_send(&conn)?;
        let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
        write_typed_frame_timeout(&mut send, TAG_DA_PUSH_SOURCE, &push, Duration::from_secs(8))
            .await
            .map_err(|e| e.to_string())?;
        send.finish().map_err(|e| e.to_string())?;
        let status = read_status(&mut recv, Duration::from_secs(8))
            .await
            .map_err(|e| e.to_string())?;
        if status != StreamStatus::Ok {
            return Ok(Err(status));
        }
        // Single-reply stream: either EOF immediately (single-byte `0x00` ack) OR `Frame(0x78)`.
        // Enforce `TAG_DA_RECEIPT` on the 5-byte header BEFORE allocating/reading payload (`R3A-01`).
        let res = read_frame_expected_tag(&mut recv, TAG_DA_RECEIPT, Duration::from_secs(4)).await;
        decode_0x77_receipt_read(res).map(Ok)
    }

    /// Pull a single source blob via `0x72 WANT_SOURCE` -> `0x73 SOURCE_RESPONSE`.
    pub async fn request_source_from_peer(
        &self,
        peer_node_id: NodeId,
        tx_cid: Hash32,
        blob_index: u16,
    ) -> Result<Result<SourceResponse, StreamStatus>, String> {
        let conn = get_or_connect_peer(self.inner.clone(), peer_node_id, None).await?;
        send_want_source(&self.inner, &conn, tx_cid, blob_index).await
    }

    /// Late-joining Archive node full historical source backfill (`SPEC-03 §2.3 & §4.1 rc17`):
    /// walks `ArchivableList[latest_height]`, pulls every missing `(tx_cid, blob_index)` via
    /// `0x72/0x73` from `peers` (pivoting cleanly past `0x01 NOT_FOUND` and `blob_zstd = None`
    /// evicted hot nodes!), verifies `raw_bytes` + `chunk_root`, persists into `tail.zst`, and
    /// immediately seals all completed historical Sectors into single-copy `pack_*.sealed`!
    pub async fn backfill_archive_sources_from_peers(
        &self,
        peers: &[NodeId],
    ) -> Result<usize, String> {
        sync_archive_backfill(&self.inner, peers).await
    }

    /// Export a `SPEC-03 §4.1` checkpoint snapshot at this node's current tip `H_cp`.
    pub fn export_snapshot(
        &self,
        chunk_size_bytes: u32,
    ) -> Result<(StateSnapshotManifest, Vec<Vec<u8>>), String> {
        let core = self.inner.core.lock().unwrap();
        export_checkpoint_snapshot(&core.store, Some(&core.archive), chunk_size_bytes)
            .map_err(|e| e.to_string())
    }

    /// Strictly verify and atomically import a `SPEC-03 §4.1` checkpoint snapshot, enforcing
    /// a monotonic `max(latest_height, wal.max_signed_height)` floor (`#15`), advancing SQLite,
    /// JMT caches, WAL, and `BftEngine` to `H_cp + 1` while clearing ALL stale in-memory mempool,
    /// BFT, S2d, committee, and RPC state even if post-commit WAL cleanup fails (`P3D-18`, `#16`).
    pub fn import_snapshot(
        &self,
        manifest: &StateSnapshotManifest,
        expected_manifest_sha256: &Hash32,
        chunks: &[Vec<u8>],
    ) -> Result<(), String> {
        let wal_err_msg = {
            let mut core = self.inner.core.lock().unwrap();
            let h_before = core.store.latest_height();
            let min_floor = h_before.max(core.wal.max_signed_height());
            {
                let NodeCore { store, archive, .. } = &mut *core;
                import_checkpoint_snapshot_with_floor(
                    store,
                    Some(archive),
                    manifest,
                    expected_manifest_sha256,
                    chunks,
                    min_floor,
                )
                .map_err(|e| e.to_string())?;
            }
            let h_cp = core.store.latest_height();
            // #15: Idempotent equal-height snapshot import preserves full local block/tx state
            // without rewriting SQLite or clobbering active BFT/mempool/S2d caches.
            if h_cp == h_before {
                return Ok(());
            }

            let params_cp = core.store.params_at(h_cp.max(1));
            core.archive
                .set_chain_tip_params(h_cp, params_cp.tx_inclusion_window_blocks);

            // #16: NEVER return early with `?` on WAL cleanup after SQLite already committed `h_cp`!
            // Capture any WAL cleanup error, ALWAYS clear stale memory caches & rebuild `BftEngine`
            // at `h_cp + 1`, and enter `SafetyHalted` fail-closed if WAL cleanup failed.
            let next_ctx = core.store.active_chain_hash(h_cp + 1);
            let wal_err = if core
                .wal
                .context()
                .is_some_and(|c| c.chain_context_hash != next_ctx)
            {
                core.wal
                    .rotate_domain_for_recovery(
                        WalContext {
                            network: self.inner.network,
                            genesis_hash: self.inner.genesis_hash,
                            chain_context_hash: next_ctx,
                            node_id: self.inner.node_id,
                        },
                        h_cp,
                    )
                    .err()
            } else {
                core.wal.truncate_committed_through(h_cp).err()
            };

            // Purge ALL stale in-memory mempool / BFT / S2d / committee / RPC / DA caches (`P3D-18`)
            core.pending_ledger_txs.clear();
            core.pending_records.clear();
            core.records_by_cert.clear();
            core.tx_manifest_hashes.clear();
            core.pending_da_receipts.clear();
            core.local_promoted_receipts.clear();
            core.pending_archive_audits.clear();
            core.emitted_audit_heights.clear();
            core.pending_node_updates.clear();
            core.pending_node_leaves.clear();
            core.last_committed_control_ref.clear();
            core.pending_double_signs.clear();
            core.pending_disputes.clear();
            core.pending_review_votes.clear();
            core.pending_review_certs.clear();
            core.genesis_ready_sigs.clear();
            core.committee = CommitteeManager::new();
            core.committee_escalations.clear();
            core.s2d = S2dAssembler::new(64);
            core.rpc_tracked.clear();
            core.rpc_seq_locks.clear();
            core.proposed_rounds.clear();
            core.queued_bodies.retain(|&h, _| h > h_cp);
            core.planned_recoveries.retain(|&hb, _| hb > h_cp);
            core.cached_roster_key = None;
            core.pending_local_hb = None;
            core.max_seen_peer_height = core.max_seen_peer_height.max(h_cp);

            // R2D-08: Refresh `archive_peers` exclusively from the newly imported on-chain state
            // (`Roster[h_cp]` active Archive nodes, with `GasSingletonLeaf` fallback) so checkpoint-synced
            // nodes never retain stale pre-import archive peers!
            core.archive_peers = if let Some(roster_cp) = core.store.roster_at(h_cp) {
                roster_cp
                    .into_iter()
                    .filter_map(|(nid, leaf)| leaf.is_archive.then_some(nid))
                    .collect()
            } else {
                core.store
                    .get_leaf(StateTreeId::Gas, &key_gas_singleton())
                    .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok())
                    .map(|g| g.active_archives_sorted.into_iter().collect())
                    .unwrap_or_default()
            };

            let next_cfg = make_bft_config_for_height(&core.store, h_cp + 1);
            core.bft = BftEngine::new(self.inner.node_id, next_cfg, &core.wal);
            core.last_block_committed_at = Instant::now();
            core.round_started_at = Instant::now();

            if let Some(e) = wal_err {
                let reason = format!(
                    "snapshot committed h={h_cp} in SQLite but WAL cleanup failed: {e}"
                );
                eprintln!("[CRITICAL][SNAPSHOT_WAL] {reason}");
                core.bft.set_safety_halt(reason);
                Some(format!(
                    "snapshot committed h={h_cp} but WAL cleanup failed: {e}"
                ))
            } else {
                None
            }
        };

        // #13: Project any peer already cached in `peer_dir` belonging to the newly imported
        // snapshot's `Roster` into `MemoryLookup` so it is immediately dialable.
        super::committee_disputes::refresh_roster_lookup_from_directory(&self.inner);

        if let Some(err_msg) = wal_err_msg {
            return Err(err_msg);
        }
        Ok(())
    }

    pub fn archivable_items(&self) -> Vec<ArchivableItem> {
        let core = self.inner.core.lock().unwrap();
        let h = core.store.latest_height();
        core.store
            .get_archivable_items_through(h)
            .unwrap_or_default()
    }

    pub fn active_archives(&self) -> Vec<NodeId> {
        let core = self.inner.core.lock().unwrap();
        core.store
            .get_leaf(StateTreeId::Gas, &key_gas_singleton())
            .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok())
            .map(|g| g.active_archives_sorted)
            .unwrap_or_default()
    }

    /// Returns `Some(da_confirmed_height)` if `0x14 || tx_cid` has been written in Tree 1 (`Stubs`).
    pub fn is_da_confirmed(&self, tx_cid: &Hash32) -> Option<u64> {
        let core = self.inner.core.lock().unwrap();
        core.store
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_DA_CONFIRMED, tx_cid))
            .and_then(|raw| U64Leaf::decode_canonical(&raw).ok())
            .map(|u| u.0)
    }

    pub fn required_sealed_sectors_at(&self, audit_height: u64) -> u64 {
        let core = self.inner.core.lock().unwrap();
        required_sealed_sectors(&core.store, audit_height)
    }

    pub fn archived_blob_count(&self) -> usize {
        self.inner.core.lock().unwrap().archive.archived_blob_count()
    }

    pub fn has_archived_blob(&self, tx_cid: &Hash32, blob_index: u16) -> bool {
        self.inner
            .core
            .lock()
            .unwrap()
            .archive
            .has_archived_blob(tx_cid, blob_index)
    }

    pub fn staging_count(&self) -> usize {
        self.inner.core.lock().unwrap().archive.staging_count()
    }

    pub fn set_hot_cache_max_bytes(&self, max_bytes: usize) {
        let mut core = self.inner.core.lock().unwrap();
        core.archive.set_hot_cache_max_bytes(max_bytes);
        let _ = core
            .store
            .set_hot_storage_policy(self.inner.is_archive, max_bytes);
    }

    pub fn evictable_hot_storage_bytes(&self) -> u64 {
        self.inner
            .core
            .lock()
            .unwrap()
            .store
            .evictable_hot_bytes()
            .unwrap_or(0)
    }

    pub fn earliest_block_body_height(&self) -> Option<u64> {
        self.inner
            .core
            .lock()
            .unwrap()
            .store
            .earliest_block_body_height()
    }

    pub fn historical_roster_storage_stats(&self) -> (usize, usize, u64) {
        self.inner
            .core
            .lock()
            .unwrap()
            .store
            .historical_roster_storage_stats()
            .unwrap_or((0, 0, 0))
    }

    pub fn sealed_sector_count(&self) -> u64 {
        self.inner
            .core
            .lock()
            .unwrap()
            .archive
            .sealed_sector_count()
    }

    pub fn local_seal_commitment(&self) -> Option<ArchiveSealCommitment> {
        self.inner.core.lock().unwrap().archive.seal_commitment()
    }

    pub fn on_chain_seal_commitment(&self, nid: &NodeId) -> Option<ArchiveSealLeaf> {
        let core = self.inner.core.lock().unwrap();
        core.store
            .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_ARCHIVE_SEAL, nid))
            .and_then(|raw| ArchiveSealLeaf::decode_canonical(&raw).ok())
    }

    pub fn tail_zst_bytes(&self) -> u64 {
        self.inner.core.lock().unwrap().archive.tail_zst_bytes()
    }

    pub fn pack_file_count(&self) -> usize {
        self.inner.core.lock().unwrap().archive.pack_file_count()
    }

    /// Test-only real disk bit-rot injection across ALL sealed sectors on disk.
    pub fn corrupt_all_sealed_sectors_for_test(&self) -> Result<usize, String> {
        self.inner
            .core
            .lock()
            .unwrap()
            .archive
            .corrupt_all_sealed_sectors_for_test()
            .map_err(|e| e.to_string())
    }

    /// Test-only helper: build this Archive node's `0x76 ARCHIVE_AUDIT_PROOF` for `audit_height`
    /// without sending it (allows adversarial tamper / stolen-proof replay tests).
    pub fn build_audit_proof_for_test(
        &self,
        audit_height: u64,
    ) -> Result<Option<ArchiveAuditProof>, String> {
        let core = self.inner.core.lock().unwrap();
        build_local_audit_proof(&self.inner, &core, audit_height)
    }

    /// Test-only helper: send a raw `0x76 ARCHIVE_AUDIT_PROOF` over `/lemmarium/wire/1` to `peer_node_id`
    /// and return its exact `StreamStatus`.
    pub async fn send_archive_audit_proof_to_peer(
        &self,
        peer_node_id: NodeId,
        proof: ArchiveAuditProof,
    ) -> Result<StreamStatus, String> {
        self.send_raw_wire_frame_to_peer(
            peer_node_id,
            TAG_ARCHIVE_AUDIT_PROOF,
            proof.encode_canonical(),
        )
        .await
    }

    pub fn insert_hot_source_for_test(&self, tx_cid: Hash32, blob_index: u16, raw: Vec<u8>) {
        self.inner
            .core
            .lock()
            .unwrap()
            .archive
            .insert_hot_cache(tx_cid, blob_index, raw);
    }
}
