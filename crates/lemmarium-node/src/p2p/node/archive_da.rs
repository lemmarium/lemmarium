//! Archive DA (`0x70..0x73`, `0x76..0x78`), `TopicId_tx` committee record ingestion,
//! DRG/Sloth-256 sector sealing, archive audit proofs, historical source backfill,
//! and checkpoint snapshot import/export helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use iroh::endpoint::{Connection, SendStream};
use lemmarium_crypto::{Hash32, NodeId, sha256, verify_auth_sig};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, encode_cbor};
use lemmarium_protocol::consensus::resolve_wallet_pubkey;
use lemmarium_protocol::executor::{
    BlockHistoryView, compute_archive_audit_slice, required_sealed_sectors, select_committee,
    verify_archive_audit_proof, verify_da_receipt, verify_proof_challenge_for_pool,
    verify_tx_execution_record_for_pool,
};
use lemmarium_protocol::merkle::{CHUNK_SIZE_BYTES, chunk_root};
use lemmarium_protocol::snapshot::StateSnapshotManifest;
use lemmarium_protocol::state_leaves::{
    ArchiveSealLeaf, GasSingletonLeaf, PREFIX_ARCHIVE_SEAL, PREFIX_DA_CONFIRMED, PREFIX_WALLET,
    U64Leaf, WalletLeaf, key_gas_singleton, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    ArchivableItem, ArchiveAuditProof, ArchiveSealCommitment, BlockBody, CommitteeOutcome,
    ContentBlobRef, DaPushSource, DaReceipt, Network, SourceResponse, StreamStatus,
    TAG_ARCHIVE_AUDIT_PROOF, TAG_COMMITTEE_CONFIRM, TAG_COMMITTEE_REJECT, TAG_DA_PUSH_SOURCE,
    TAG_DA_RECEIPT, TAG_SOURCE_RESPONSE, TAG_TX_RECORD_RESPONSE, TAG_WANT_SOURCE,
    TAG_WANT_TX_RECORD, TxExecutionRecord, TxPayloadHead, TxRecordResponse, WantSource,
    WantTxRecord, WireFrame,
};

use crate::archive::{
    ArchiveDaStore, ArchiveError, DaPushOutcome, SourceLookupOutcome, SourceLookupPlan,
    decode_wire_zstd, sign_da_receipt,
};
use crate::bft::BftEngine;
use crate::p2p::committee::CommitteeManager;
use crate::p2p::rpc_bridge::NodeEvent;
use crate::p2p::s2d::S2dAssembler;
use crate::p2p::wire::{
    WireIoError, read_frame_expected_tag, read_status, read_status_and_frame, write_status,
    write_status_and_frame, write_status_and_frame_timeout, write_typed_frame,
    write_typed_frame_timeout,
};
use crate::snapshot::{export_checkpoint_snapshot, import_checkpoint_snapshot_with_floor};
use crate::storage::SqliteChainStore;
use crate::wal::WalContext;

use super::bft_driver::make_bft_config_for_height;
use super::committee_disputes::verify_tx_header_signature_only;
use super::wire_server::{
    get_or_connect_peer, is_on_chain_roster_peer, send_one_way_typed_timeout,
};
use super::{LiveP2pNode, NodeCore, NodeInner};

const MAX_PENDING_RECORDS: usize = 4096;
const MAX_PENDING_DA_RECEIPTS: usize = 4096;
const MAX_TX_MANIFEST_HASHES: usize = MAX_PENDING_RECORDS * 2;
const MAX_LOCAL_PROMOTED_RECEIPTS: usize = 1024;
const MAX_EMITTED_AUDIT_HEIGHTS: usize = 256;
const MAX_STUB_LEAN_RAW_BYTES: usize = 65_536;
const MAX_TX_REC_UPLOAD_PER_ROSTER_PEER: usize = 2;
const MAX_TX_REC_UPLOAD_PER_UNBONDED_PEER: usize = 1;
const MAX_SOURCE_UPLOAD_PER_ROSTER_PEER: usize = 4;
const MAX_SOURCE_UPLOAD_PER_UNBONDED_PEER: usize = 2;

struct PeerUploadGuard<'a> {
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

fn acquire_peer_upload_slot<'a>(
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

struct AtomicFlagGuard<'a>(&'a AtomicBool);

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

// ---------------------------------------------------------------------------
// Inbound Wire Stream Handlers (`0x70`, `0x72`, `0x76`, `0x77`, `0x78`)
// ---------------------------------------------------------------------------

pub(super) async fn handle_want_tx_record_0x70(
    node: &NodeInner,
    peer_node_id: NodeId,
    val: &CborValue,
    mut send: SendStream,
) {
    let Ok(req) = WantTxRecord::from_cbor(val) else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    };
    // R2A-08 + R2D-05: Isolate Roster vs unbonded `0x70` upload semaphores & per-peer caps!
    let is_roster = is_on_chain_roster_peer(node, &peer_node_id);
    let tier_sem = if is_roster {
        node.tx_rec_upload_roster_sem.clone()
    } else {
        node.tx_rec_upload_unbonded_sem.clone()
    };
    let Ok(_tier_permit) = tier_sem.try_acquire_owned() else {
        let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
        let _ = send.finish();
        return;
    };
    let per_peer_cap = if is_roster {
        MAX_TX_REC_UPLOAD_PER_ROSTER_PEER
    } else {
        MAX_TX_REC_UPLOAD_PER_UNBONDED_PEER
    };
    let Some(_peer_guard) =
        acquire_peer_upload_slot(&node.active_tx_rec_upload_peers, peer_node_id, per_peer_cap)
    else {
        let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
        let _ = send.finish();
        return;
    };

    // R2D-05: Fetch raw SQLite `record_cbor` / in-memory `TxExecutionRecord` under brief lock,
    // then drop `node.core` BEFORE CBOR encoding on a blocking worker!
    let fetched = snapshot_tx_records_for_0x70(node, &req);
    let Ok(payload_cbor) =
        tokio::task::spawn_blocking(move || encode_tx_record_response_off_mutex(fetched)).await
    else {
        let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
        let _ = send.finish();
        return;
    };
    let _ = write_status_and_frame_timeout(
        &mut send,
        TAG_TX_RECORD_RESPONSE,
        payload_cbor,
        Duration::from_secs(25),
    )
    .await;
    let _ = send.finish();
}

pub(super) async fn handle_want_source_0x72(
    node: &NodeInner,
    peer_node_id: NodeId,
    val: &CborValue,
    mut send: SendStream,
) {
    let Ok(req) = WantSource::from_cbor(val) else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    };
    // R2A-08 + R2D-05: Isolate Roster vs unbonded `0x72` upload semaphores & per-peer caps!
    let is_roster = is_on_chain_roster_peer(node, &peer_node_id);
    let tier_sem = if is_roster {
        node.source_upload_roster_sem.clone()
    } else {
        node.source_upload_unbonded_sem.clone()
    };
    let Ok(_tier_permit) = tier_sem.try_acquire_owned() else {
        let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
        let _ = send.finish();
        return;
    };
    let per_peer_cap = if is_roster {
        MAX_SOURCE_UPLOAD_PER_ROSTER_PEER
    } else {
        MAX_SOURCE_UPLOAD_PER_UNBONDED_PEER
    };
    let Some(_peer_guard) =
        acquire_peer_upload_slot(&node.active_source_upload_peers, peer_node_id, per_peer_cap)
    else {
        let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
        let _ = send.finish();
        return;
    };

    // R2D-05: Snapshot immutable sector/blob read plan under brief lock, drop `node.core`, and
    // run Sloth-256 decryption + SHA-256/Merkle verify + Zstd recompression inside `spawn_blocking`!
    let plan_res = {
        let core = node.core.lock().unwrap();
        let known = core
            .store
            .has_archivable_item(&req.tx_cid, req.blob_index)
            .unwrap_or(false);
        core.archive
            .prepare_source_lookup_plan(&req.tx_cid, req.blob_index, known)
    };
    let tx_cid = req.tx_cid;
    let blob_index = req.blob_index;
    match plan_res {
        Ok(SourceLookupPlan::NotFound) => {
            let _ = write_status(&mut send, StreamStatus::NotFound).await;
        }
        Ok(SourceLookupPlan::Evicted) => {
            let resp = SourceResponse {
                tx_cid,
                blob_index,
                blob_zstd: None,
            };
            let _ = write_status_and_frame_timeout(
                &mut send,
                TAG_SOURCE_RESPONSE,
                resp.encode_canonical(),
                Duration::from_secs(15),
            )
            .await;
        }
        Ok(plan @ SourceLookupPlan::Read(_)) => {
            let outcome = tokio::task::spawn_blocking(move || {
                ArchiveDaStore::execute_source_lookup_plan(tx_cid, blob_index, plan)
                    .map(|out| match out {
                        SourceLookupOutcome::Hit(resp) | SourceLookupOutcome::Evicted(resp) => {
                            Some(resp.encode_canonical())
                        }
                        SourceLookupOutcome::NotFound => None,
                    })
            })
            .await;
            match outcome {
                Ok(Ok(Some(encoded))) => {
                    let _ = write_status_and_frame_timeout(
                        &mut send,
                        TAG_SOURCE_RESPONSE,
                        encoded,
                        Duration::from_secs(15),
                    )
                    .await;
                }
                Ok(Ok(None)) => {
                    let _ = write_status(&mut send, StreamStatus::NotFound).await;
                }
                Ok(Err(_)) => {
                    let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
                }
                Err(_) => {
                    let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
                }
            }
        }
        Err(_) => {
            let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        }
    }
    let _ = send.finish();
}

pub(super) async fn handle_archive_audit_proof_0x76(
    node: &NodeInner,
    val: &CborValue,
    mut send: SendStream,
) {
    let Ok(proof) = ArchiveAuditProof::from_cbor(val) else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    };
    let accepted = verify_and_store_archive_audit(node, proof);
    let _ = write_status(
        &mut send,
        if accepted {
            StreamStatus::Ok
        } else {
            StreamStatus::InvalidMsg
        },
    )
    .await;
    let _ = send.finish();
}

pub(super) async fn handle_da_push_0x77(
    node: Arc<NodeInner>,
    val: &CborValue,
    mut send: SendStream,
) {
    let Ok(push) = DaPushSource::from_cbor(val) else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    };
    node.metrics
        .da_pushes_received
        .fetch_add(1, Ordering::Relaxed);
    if verify_tx_header_signature_only(&node, &push.tx_header).is_err() {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    }
    let tx_cid = push.tx_header.tx_cid();
    let is_challenge = matches!(
        push.tx_header.payload_head,
        TxPayloadHead::ProofChallenge { .. }
    );

    // P3D-13: For `0x02 PROOF_CHALLENGE`, strictly validate `block_ref` inclusion window,
    // `chain_context_hash`, target stub existence, challenger bond balance, and role=5 manifest
    // bounds BEFORE decompressing blobs, inserting into `challenge_pool`, or signing `0x78`!
    let checked_challenge_height = if is_challenge {
        let (latest_h, valid) = {
            let core = node.core.lock().unwrap();
            let latest_h = core.store.latest_height();
            let h_next = latest_h + 1;
            let params_h = core.store.params_at(h_next);
            let win = params_h.tx_inclusion_window_blocks;
            let expected_ctx = core.store.active_chain_hash(h_next);
            let valid = push.tx_header.block_ref >= latest_h.saturating_sub(win)
                && push.tx_header.block_ref <= latest_h
                && push.tx_header.chain_context_hash == expected_ctx
                && verify_proof_challenge_for_pool(
                    &core.store,
                    &core.store,
                    &push.tx_header,
                    h_next,
                )
                .is_ok();
            (latest_h, valid)
        };
        if !valid {
            let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            let _ = send.finish();
            return;
        }
        Some(latest_h)
    } else {
        None
    };

    // P3D-12: Run CPU-heavy Zstd decompression, SHA-256, and `chunk_root` Merkle hashing
    // strictly OUTSIDE the global `node.core` Mutex!
    let Ok(decoded) = ArchiveDaStore::validate_da_push_blobs(&push) else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    };

    let outcome = {
        let mut core = node.core.lock().unwrap();
        let latest_h = core.store.latest_height();
        let h_next = latest_h + 1;
        let ctx = core.store.active_chain_hash(h_next);
        let params_h = core.store.params_at(h_next);
        let win = params_h.tx_inclusion_window_blocks;
        core.archive.set_chain_tip_params(latest_h, win);
        let challenge_still_valid = if let Some(prev_h) = checked_challenge_height
            && prev_h != latest_h
        {
            push.tx_header.block_ref >= latest_h.saturating_sub(win)
                && push.tx_header.block_ref <= latest_h
                && push.tx_header.chain_context_hash == ctx
                && verify_proof_challenge_for_pool(
                    &core.store,
                    &core.store,
                    &push.tx_header,
                    h_next,
                )
                .is_ok()
        } else {
            true
        };
        if !challenge_still_valid {
            Err(ArchiveError::IntegrityMismatch(
                "0x02 challenge invalidated at new tip",
            ))
        } else {
            core.archive.ingest_prevalidated_da_push(
                &push.tx_header,
                decoded,
                node.network,
                &ctx,
                node.node_id,
                &node.auth_keypair,
                Instant::now(),
            )
        }
    };
    match outcome {
        Ok(DaPushOutcome::SignedReceipt(rcpt)) => {
            node.metrics
                .da_receipts_signed
                .fetch_add(1, Ordering::Relaxed);
            let _ = write_status_and_frame(&mut send, TAG_DA_RECEIPT, rcpt.encode_canonical())
                .await;
            let _ = send.finish();
            if !is_challenge {
                let _ = verify_and_store_da_receipt(&node, rcpt.clone());
                broadcast_da_receipt_to_witnesses(node, rcpt).await;
            }
        }
        Ok(DaPushOutcome::ChallengeAckOnly) | Ok(DaPushOutcome::CachedHotOnly) => {
            // Non-archive witness replies single byte `0x00` and NEVER forges `0x78` (`SPEC-03 §2.1 #2`).
            let _ = write_status(&mut send, StreamStatus::Ok).await;
            let _ = send.finish();
        }
        Ok(DaPushOutcome::StagedWaitingConfirm) => {
            // Out-of-order `0x77` arrived before `0x80`: wait up to `2 s` for `0x80` (`SPEC-03 §2.1 #3`),
            // replying strictly ONCE on this stream!
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut maybe_rcpt: Option<DaReceipt> = None;
            loop {
                let existing = {
                    let mut core = node.core.lock().unwrap();
                    core.local_promoted_receipts.remove(&tx_cid)
                };
                if let Some(r) = existing {
                    maybe_rcpt = Some(r);
                    break;
                }
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                let notified = node.confirm_notify.notified();
                if tokio::time::timeout(rem, notified).await.is_err() {
                    break;
                }
            }
            if let Some(rcpt) = maybe_rcpt {
                let _ = write_status_and_frame(&mut send, TAG_DA_RECEIPT, rcpt.encode_canonical())
                    .await;
            } else {
                // Single `0x01 NOT_FOUND` reply on timeout; staged blobs remain in bounded 32 MiB LRU
                // and will auto-promote + push `0x78` when `0x80` arrives later!
                let _ = write_status(&mut send, StreamStatus::NotFound).await;
            }
            let _ = send.finish();
        }
        Err(ArchiveError::ChallengePoolFull) => {
            let _ = write_status(&mut send, StreamStatus::BusyOrFull).await;
            let _ = send.finish();
        }
        Err(_) => {
            let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
            let _ = send.finish();
        }
    }
}

pub(super) async fn handle_da_receipt_0x78(
    node: &NodeInner,
    val: &CborValue,
    mut send: SendStream,
) {
    let Ok(rcpt) = DaReceipt::from_cbor(val) else {
        let _ = write_status(&mut send, StreamStatus::InvalidMsg).await;
        let _ = send.finish();
        return;
    };
    let ok = verify_and_store_da_receipt(node, rcpt);
    let _ = write_status(
        &mut send,
        if ok {
            StreamStatus::Ok
        } else {
            StreamStatus::InvalidMsg
        },
    )
    .await;
    let _ = send.finish();
}

// ---------------------------------------------------------------------------
// Archive DA, `0x80/0x81` Gossip Ingestion, Audit, & Sector Sealing Helpers
// ---------------------------------------------------------------------------

pub(super) fn spawn_post_commit_archive_tasks(node: &Arc<NodeInner>, next_height: u64) {
    if !node.is_archive {
        return;
    }
    let node_a = node.clone();
    tokio::spawn(async move {
        maybe_seal_new_sectors_and_heartbeat(node_a.clone()).await;
        maybe_emit_archive_audit_for_height(node_a, next_height).await;
    });
}

pub(super) async fn handle_gossip_tx_bytes(node: Arc<NodeInner>, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let tag = bytes[0];
    if tag != TAG_COMMITTEE_CONFIRM && tag != TAG_COMMITTEE_REJECT {
        return;
    }
    let Ok(record) = TxExecutionRecord::decode_canonical(&bytes[1..]) else {
        return;
    };
    ingest_committee_record(node, record).await;
}

pub(super) async fn ingest_committee_record(node: Arc<NodeInner>, record: TxExecutionRecord) {
    let tx_cid = record.tx_header.tx_cid();
    let manifest_hash = record.tx_header.manifest_hash();
    let tx_block_ref = record.tx_header.block_ref;
    let is_pass = record.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS;
    let manifest = record.tx_header.payload_head.content_manifest().to_vec();

    // Cryptographic admission gate BEFORE mutating `pending_records` or promoting `0x77` staging!
    if is_pass
        && let Some(expected_stub_cid) = record.outcome_cert.outcome.stub_cid
    {
        let Some(ref z) = record.stub_lean_zstd else {
            node.metrics
                .invalid_tx_records_rejected
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Ok(raw) = decode_wire_zstd(z, MAX_STUB_LEAN_RAW_BYTES) else {
            node.metrics
                .invalid_tx_records_rejected
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        if sha256(&raw) != expected_stub_cid {
            node.metrics
                .invalid_tx_records_rejected
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
    }

    let cert_hash = record.outcome_cert.cert_hash();
    let promoted_rcpt = {
        let mut core = node.core.lock().unwrap();
        let h_next = core.store.latest_height() + 1;
        if core.records_by_cert.contains_key(&(tx_cid, cert_hash)) {
            return;
        }
        if verify_tx_execution_record_for_pool(&core.store, &core.store, &record, h_next).is_err() {
            node.metrics
                .invalid_tx_records_rejected
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        if core.records_by_cert.len() < MAX_PENDING_RECORDS * 2 {
            core.records_by_cert
                .insert((tx_cid, cert_hash), record.clone());
        }
        // First-seen-immutable (`SPEC-01 §3.2`) for proposer default selection:
        // alternate valid quorum subsets stay cached in `records_by_cert` for BFT verification,
        // without replacing our first-seen record in `pending_records`!
        if core.pending_records.contains_key(&tx_cid) {
            return;
        }
        if core.pending_records.len() >= MAX_PENDING_RECORDS {
            return;
        }
        insert_tx_manifest_hash(&mut core, tx_cid, manifest_hash);
        core.pending_records.insert(tx_cid, record);
        core.committee.mark_tx_sealed(tx_cid);
        let pre_status = if is_pass {
            "PRECONFIRMED"
        } else {
            "REJECTED_UNINCLUDED"
        };
        if let Some(tr) = core.rpc_tracked.get_mut(&tx_cid) {
            // P3C-06: Keep `in_flight_compile = true` until block inclusion / rejection / expiry
            // (`bft_driver.rs` / `tx_submit.rs`) so wallet concurrency window `W(w)` cannot be bypassed!
            tr.status = pre_status.to_string();
        }
        let _ = node.event_tx.send(NodeEvent::TxStatus {
            tx_cid,
            status: pre_status.to_string(),
            included_block: None,
            da_confirmed: false,
        });
        if is_pass {
            let ctx = core.store.active_chain_hash(h_next);
            let win = core.store.params_at(h_next).tx_inclusion_window_blocks;
            core.archive
                .set_chain_tip_params(h_next.saturating_sub(1), win);
            let res = core.archive.on_committee_confirm_arrived(
                tx_cid,
                node.network,
                &ctx,
                node.node_id,
                &node.auth_keypair,
                Instant::now(),
            );
            match res {
                Ok(Some(rcpt)) => {
                    node.metrics
                        .da_receipts_signed
                        .fetch_add(1, Ordering::Relaxed);
                    while core.local_promoted_receipts.len() >= MAX_LOCAL_PROMOTED_RECEIPTS {
                        core.local_promoted_receipts.pop_first();
                    }
                    core.local_promoted_receipts.insert(tx_cid, rcpt.clone());
                    Some(rcpt)
                }
                _ => None,
            }
        } else {
            core.archive.discard_staging(&tx_cid);
            None
        }
    };

    // Wake any `0x77` stream currently waiting in its 2s out-of-order window!
    node.confirm_notify.notify_waiters();

    if let Some(rcpt) = promoted_rcpt {
        let _ = verify_and_store_da_receipt(&node, rcpt.clone());
        broadcast_da_receipt_to_witnesses(node.clone(), rcpt).await;
        return;
    }

    // If this node is an Archive node, received a `PASS` `0x80` via Gossip, and does NOT yet hold
    // the blobs locally (e.g. wasn't a direct `0x77` target), automatically pull via `0x72` from
    // peers and emit `0x78` (`SPEC-01 §3.4` automatic replica convergence)!
    if node.is_archive && is_pass && !manifest.is_empty() {
        let (missing, expire_after_height): (Vec<(u16, ContentBlobRef)>, Option<u64>) = {
            let core = node.core.lock().unwrap();
            let missing = manifest
                .iter()
                .enumerate()
                .filter(|(idx, _)| !core.archive.has_archived_blob(&tx_cid, *idx as u16))
                .map(|(idx, r)| (idx as u16, r.clone()))
                .collect();
            // R3D-04: Uncommitted `0x80` gossip-converged blobs MUST carry `expire_after_height`
            // so `compact_tail_at_height` reclaims them if the tx is never included in a block!
            let win = core.store.params_at(tx_block_ref).tx_inclusion_window_blocks;
            (missing, Some(tx_block_ref.saturating_add(win)))
        };
        if !missing.is_empty() {
            let node_c = node.clone();
            tokio::spawn(async move {
                let candidate_peers = archive_candidate_peers(&node_c).await;
                let mut all_ok = true;
                for (blob_idx, blob_ref) in missing {
                    let item = ArchivableItem {
                        tx_cid,
                        blob_index: blob_idx,
                        content_role: blob_ref.role,
                        raw_bytes: blob_ref.raw_bytes,
                        chunk_root: blob_ref.chunk_root,
                    };
                    if !matches!(
                        fetch_and_store_archivable_blob(
                            &node_c,
                            &candidate_peers,
                            &item,
                            Some(blob_ref.cid),
                            expire_after_height,
                        )
                        .await,
                        Ok(true)
                    ) {
                        all_ok = false;
                        break;
                    }
                }
                if all_ok {
                    let rcpt = {
                        let core = node_c.core.lock().unwrap();
                        let h_next = core.store.latest_height() + 1;
                        let ctx = core.store.active_chain_hash(h_next);
                        sign_da_receipt(
                            tx_cid,
                            manifest_hash,
                            node_c.node_id,
                            &node_c.auth_keypair,
                            node_c.network,
                            &ctx,
                        )
                    };
                    node_c
                        .metrics
                        .da_receipts_signed
                        .fetch_add(1, Ordering::Relaxed);
                    let _ = verify_and_store_da_receipt(&node_c, rcpt.clone());
                    broadcast_da_receipt_to_witnesses(node_c, rcpt).await;
                }
            });
        }
    }
}

pub(super) async fn broadcast_da_receipt_to_witnesses(node: Arc<NodeInner>, rcpt: DaReceipt) {
    let targets: Vec<NodeId> = {
        let core = node.core.lock().unwrap();
        core.bft.cfg.witnesses.clone()
    };
    for t in targets {
        if t == node.node_id {
            continue;
        }
        let node_c = node.clone();
        let rc = rcpt.clone();
        tokio::spawn(async move {
            if let Ok(conn) = get_or_connect_peer(node_c, t, None).await {
                let _ =
                    send_one_way_typed_timeout(&conn, TAG_DA_RECEIPT, &rc, Duration::from_secs(3))
                        .await;
            }
        });
    }
}

async fn archive_candidate_peers(node: &NodeInner) -> Vec<NodeId> {
    let mut candidate_peers: Vec<NodeId> = {
        let core = node.core.lock().unwrap();
        core.archive_peers.iter().copied().collect()
    };
    for p in node.peers.read().await.keys().copied() {
        if !candidate_peers.contains(&p) {
            candidate_peers.push(p);
        }
    }
    candidate_peers
}

/// Pull a single missing `ArchivableItem` blob via `0x72 WANT_SOURCE` from `peers` (pivoting cleanly
/// past `0x01 NOT_FOUND` and `blob_zstd = None` evicted hot nodes), verify `raw_bytes`, optional
/// `expected_cid`, and `chunk_root`, and persist into local `ArchiveDaStore` with `expire_after_height`
/// (`None` ONLY for committed `ArchivableList` items; `Some(block_ref + window)` for uncommitted `0x80`
/// gossip-converged items so unincluded orphans are GC'd by `compact_tail_at_height`, `R3D-04`).
async fn fetch_and_store_archivable_blob(
    node: &Arc<NodeInner>,
    peers: &[NodeId],
    item: &ArchivableItem,
    expected_cid: Option<Hash32>,
    expire_after_height: Option<u64>,
) -> Result<bool, String> {
    for &p in peers {
        let Ok(conn) = get_or_connect_peer(node.clone(), p, None).await else {
            continue;
        };
        if let Ok(Ok(SourceResponse {
            blob_zstd: Some(z), ..
        })) = send_want_source(node, &conn, item.tx_cid, item.blob_index).await
            && let Ok(raw) = decode_wire_zstd(&z, item.raw_bytes as usize)
            && raw.len() == item.raw_bytes as usize
            && expected_cid.is_none_or(|cid| sha256(&raw) == cid)
            && chunk_root(&raw).ok() == Some(item.chunk_root)
        {
            node.core
                .lock()
                .unwrap()
                .archive
                .store_verified_archivable_blob_with_expiry(item, &raw, expire_after_height)
                .map_err(|e| e.to_string())?;
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn on_chain_sealed_sectors(store: &SqliteChainStore, node_id: &NodeId) -> u64 {
    store
        .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_ARCHIVE_SEAL, node_id))
        .and_then(|raw| ArchiveSealLeaf::decode_canonical(&raw).ok())
        .map(|l| l.sealed_sectors)
        .unwrap_or(0)
}

fn build_local_audit_proof(
    node: &NodeInner,
    core: &NodeCore,
    audit_height: u64,
) -> Result<Option<ArchiveAuditProof>, String> {
    let prev_h = audit_height.saturating_sub(1);
    let params_h = core.store.params_at(audit_height);
    let arch_len = core.store.archivable_list_len(prev_h);
    let req_sectors = required_sealed_sectors(&core.store, audit_height);
    let committed_sealed_sectors = on_chain_sealed_sectors(&core.store, &node.node_id);
    let Some(prev_meta) = core.store.block_meta(prev_h) else {
        return Err("missing prev block meta".into());
    };
    let ctx = core.store.active_chain_hash(audit_height);
    core.archive
        .build_audit_proof(
            audit_height,
            &prev_meta.next_block_seed,
            arch_len,
            req_sectors,
            committed_sealed_sectors,
            params_h.seal_sector_chunks,
            |idx| core.store.archivable_item_at(prev_h, idx),
            |gc| core.store.archivable_item_by_global_chunk(prev_h, gc),
            node.network,
            &ctx,
            node.node_id,
            &node.auth_keypair,
        )
        .map_err(|e| e.to_string())
}

pub(super) async fn maybe_emit_archive_audit_for_height(node: Arc<NodeInner>, audit_height: u64) {
    if !node.is_archive || audit_height == 0 {
        return;
    }
    // R2D-05: Single-flight CAS guard so heavy 1M-leaf Merkle audit builds never pile up and
    // run strictly OUTSIDE `node.core` via `tokio::task::spawn_blocking`!
    if node
        .archive_audit_in_flight
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let _audit_guard = AtomicFlagGuard(&node.archive_audit_in_flight);

    let audit_job_opt = {
        let core = node.core.lock().unwrap();
        if core.emitted_audit_heights.contains(&audit_height) {
            return;
        }
        let latest_h = core.store.latest_height();
        if latest_h + 1 != audit_height {
            return;
        }
        let params_h = core.store.params_at(audit_height);
        if !audit_height.is_multiple_of(params_h.archive_audit_interval_blocks) {
            return;
        }
        let arch_len = core.store.archivable_list_len(audit_height - 1);
        if arch_len == 0 {
            return;
        }
        let empty_slashed = BTreeSet::new();
        let slice =
            compute_archive_audit_slice(&core.store, &core.store, audit_height, &empty_slashed);
        if !slice.contains(&node.node_id) {
            return;
        }
        let prev_h = audit_height.saturating_sub(1);
        let req_sectors = required_sealed_sectors(&core.store, audit_height);
        let committed_sealed_sectors = on_chain_sealed_sectors(&core.store, &node.node_id);
        let Some(prev_meta) = core.store.block_meta(prev_h) else {
            return;
        };
        let ctx = core.store.active_chain_hash(audit_height);
        core.archive
            .prepare_audit_proof_job(
                audit_height,
                &prev_meta.next_block_seed,
                arch_len,
                req_sectors,
                committed_sealed_sectors,
                params_h.seal_sector_chunks,
                |idx| core.store.archivable_item_at(prev_h, idx),
                |gc| core.store.archivable_item_by_global_chunk(prev_h, gc),
                node.network,
                &ctx,
                node.node_id,
            )
            .ok()
            .flatten()
    };

    let Some(audit_job) = audit_job_opt else {
        return;
    };

    let node_for_sign = node.clone();
    let proof_res = tokio::task::spawn_blocking(move || {
        ArchiveDaStore::execute_audit_proof_job(audit_job, &node_for_sign.auth_keypair)
    })
    .await;
    let Ok(Ok(proof)) = proof_res else {
        return;
    };

    let maybe_proof_and_targets = {
        let mut core = node.core.lock().unwrap();
        // P3D-14: Record `emitted_audit_heights` ONLY AFTER proof generation succeeds,
        // and only if the height is still current!
        if core.emitted_audit_heights.contains(&audit_height)
            || core.store.latest_height() + 1 != audit_height
        {
            None
        } else {
            while core.emitted_audit_heights.len() >= MAX_EMITTED_AUDIT_HEIGHTS {
                core.emitted_audit_heights.pop_first();
            }
            core.emitted_audit_heights.insert(audit_height);
            let targets = core.bft.cfg.witnesses.clone();
            core.pending_archive_audits
                .entry(audit_height)
                .or_default()
                .insert(node.node_id, proof.clone());
            Some((proof, targets))
        }
    };

    if let Some((proof, targets)) = maybe_proof_and_targets {
        node.metrics
            .archive_audits_sent
            .fetch_add(1, Ordering::Relaxed);
        for t in targets {
            if t == node.node_id {
                continue;
            }
            let node_c = node.clone();
            let pc = proof.clone();
            tokio::spawn(async move {
                if let Ok(conn) = get_or_connect_peer(node_c, t, None).await {
                    let _ = send_one_way_typed_timeout(
                        &conn,
                        TAG_ARCHIVE_AUDIT_PROOF,
                        &pc,
                        Duration::from_secs(5),
                    )
                    .await;
                }
            });
        }
    }
}

pub(super) fn verify_and_store_da_receipt(node: &NodeInner, rcpt: DaReceipt) -> bool {
    let mut core = node.core.lock().unwrap();
    let h_next = core.store.latest_height() + 1;
    let all_archives: BTreeSet<NodeId> = if let Some(rec) = core.store.recovery_for_block(h_next) {
        rec.recovery_seeds
            .iter()
            .filter(|s| s.is_archive)
            .map(|s| s.node_id())
            .collect()
    } else {
        let Some(roster_prev) = core.store.roster_at(h_next - 1) else {
            return false;
        };
        roster_prev
            .iter()
            .filter(|(_, v)| v.is_archive)
            .map(|(&nid, _)| nid)
            .collect()
    };
    let Some(exp_mh) = lookup_manifest_hash(
        &core.store,
        &core.pending_records,
        &core.tx_manifest_hashes,
        &rcpt.tx_cid,
    ) else {
        return false;
    };
    if verify_da_receipt(&core.store, &core.store, &rcpt, h_next, &exp_mh, &all_archives).is_err() {
        return false;
    }
    if !core.pending_da_receipts.contains_key(&rcpt.tx_cid)
        && core.pending_da_receipts.len() >= MAX_PENDING_DA_RECEIPTS
    {
        return false;
    }
    node.metrics
        .da_receipts_received
        .fetch_add(1, Ordering::Relaxed);
    core.pending_da_receipts
        .entry(rcpt.tx_cid)
        .or_default()
        .insert(rcpt.archive_node_id, rcpt);
    true
}

fn verify_and_store_archive_audit(node: &NodeInner, proof: ArchiveAuditProof) -> bool {
    let mut core = node.core.lock().unwrap();
    let latest_h = core.store.latest_height();
    let h_next = latest_h + 1;
    if proof.block_height == h_next {
        let empty_slashed = BTreeSet::new();
        let slice =
            compute_archive_audit_slice(&core.store, &core.store, h_next, &empty_slashed);
        if verify_archive_audit_proof(&core.store, &core.store, &proof, h_next, &slice).is_err() {
            return false;
        }
        node.metrics
            .archive_audits_verified
            .fetch_add(1, Ordering::Relaxed);
        core.pending_archive_audits
            .entry(proof.block_height)
            .or_default()
            .insert(proof.archive_node_id, proof);
        true
    } else if proof.block_height == h_next + 1 {
        // P3D-14: Authenticate slightly-ahead (`h_next + 1`) audit proofs against active Archive
        // roster & signature BEFORE buffering, cap to roster size, and never overwrite an
        // already-verified entry!
        if proof.chunk_bytes.is_empty() || proof.chunk_bytes.len() > CHUNK_SIZE_BYTES {
            return false;
        }
        let Some(roster) = core.store.roster_at(latest_h) else {
            return false;
        };
        let Some(arch_leaf) = roster.get(&proof.archive_node_id) else {
            return false;
        };
        if !arch_leaf.is_archive {
            return false;
        }
        let params_ahead = core.store.params_at(proof.block_height);
        if !proof
            .block_height
            .is_multiple_of(params_ahead.archive_audit_interval_blocks)
        {
            return false;
        }
        let ctx_ahead = core.store.active_chain_hash(proof.block_height);
        let digest = proof.sign_digest(node.network, &ctx_ahead);
        if verify_auth_sig(
            &arch_leaf.auth_pubkey,
            &digest,
            &proof.sig,
            &params_ahead.enabled_sig_algs,
        )
        .is_err()
        {
            return false;
        }
        let bucket = core
            .pending_archive_audits
            .entry(proof.block_height)
            .or_default();
        if bucket.contains_key(&proof.archive_node_id) {
            return true;
        }
        if bucket.len() >= roster.len() {
            return false;
        }
        bucket.insert(proof.archive_node_id, proof);
        true
    } else {
        false
    }
}

enum FetchedTxRecord {
    InMem(Box<TxExecutionRecord>),
    RawCbor(Vec<u8>),
    Missing,
}

struct FetchedTxRecordItem {
    tx_cid: Hash32,
    cert_hash_opt: Option<Hash32>,
    record: FetchedTxRecord,
}

fn snapshot_tx_records_for_0x70(
    node: &NodeInner,
    req: &WantTxRecord,
) -> Vec<FetchedTxRecordItem> {
    let core = node.core.lock().unwrap();
    let mut out = Vec::with_capacity(req.refs.len());
    for &(tx_cid, cert_hash_opt) in &req.refs {
        let record = if let Some(ch) = cert_hash_opt
            && let Some(rec) = core.records_by_cert.get(&(tx_cid, ch))
        {
            FetchedTxRecord::InMem(Box::new(rec.clone()))
        } else if let Some(rec) = core.pending_records.get(&tx_cid)
            && cert_hash_opt.is_none_or(|expected| rec.outcome_cert.cert_hash() == expected)
        {
            FetchedTxRecord::InMem(Box::new(rec.clone()))
        } else if let Ok(Some((stored_ch, raw_cbor))) = core.store.get_tx_record_raw_cbor(&tx_cid)
            && cert_hash_opt.is_none_or(|expected| stored_ch == expected)
        {
            FetchedTxRecord::RawCbor(raw_cbor)
        } else {
            FetchedTxRecord::Missing
        };
        out.push(FetchedTxRecordItem {
            tx_cid,
            cert_hash_opt,
            record,
        });
    }
    out
}

fn push_cbor_major_len(out: &mut Vec<u8>, major: u8, n: u64) {
    let tag = major << 5;
    if n < 24 {
        out.push(tag | (n as u8));
    } else if n <= u8::MAX as u64 {
        out.push(tag | 24);
        out.push(n as u8);
    } else if n <= u16::MAX as u64 {
        out.push(tag | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= u32::MAX as u64 {
        out.push(tag | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(tag | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

/// Encode a canonical `0x71 TX_RECORD_RESPONSE` completely OUTSIDE `node.core`, splicing already-canonical
/// SQLite `record_cbor` slices directly without decoding/re-encoding (`R2D-05`).
fn encode_tx_record_response_off_mutex(fetched: Vec<FetchedTxRecordItem>) -> Vec<u8> {
    let total_refs = fetched.len();
    let mut raw_records: Vec<Vec<u8>> = Vec::new();
    let mut missing: Vec<(Hash32, Option<Hash32>)> = Vec::new();
    let mut total_bytes = 0usize;
    let soft_budget = 7_500_000usize;
    let mut consumed = 0usize;

    for item in fetched {
        match item.record {
            FetchedTxRecord::InMem(rec) => {
                let raw = rec.encode_canonical();
                if consumed > 0 && total_bytes + raw.len() > soft_budget {
                    break;
                }
                total_bytes += raw.len();
                raw_records.push(raw);
                consumed += 1;
            }
            FetchedTxRecord::RawCbor(raw) => {
                if consumed > 0 && total_bytes + raw.len() > soft_budget {
                    break;
                }
                total_bytes += raw.len();
                raw_records.push(raw);
                consumed += 1;
            }
            FetchedTxRecord::Missing => {
                missing.push((item.tx_cid, item.cert_hash_opt));
                consumed += 1;
            }
        }
    }
    let has_more = consumed < total_refs;
    let missing_cbor = encode_cbor(&CborValue::Array(
        missing
            .iter()
            .map(|(cid, ch_opt)| {
                CborValue::Array(vec![
                    CborValue::hash32(cid),
                    CborValue::opt(*ch_opt, |h| CborValue::hash32(&h)),
                ])
            })
            .collect(),
    ));
    let consumed_cbor = encode_cbor(&CborValue::uint(consumed as u64));
    let has_more_cbor = encode_cbor(&CborValue::Bool(has_more));

    let mut out = Vec::with_capacity(
        total_bytes + missing_cbor.len() + consumed_cbor.len() + has_more_cbor.len() + 16,
    );
    push_cbor_major_len(&mut out, 4, 4);
    push_cbor_major_len(&mut out, 4, raw_records.len() as u64);
    for raw in raw_records {
        out.extend_from_slice(&raw);
    }
    out.extend_from_slice(&missing_cbor);
    out.extend_from_slice(&consumed_cbor);
    out.extend_from_slice(&has_more_cbor);
    out
}

async fn send_want_tx_records(
    node: &NodeInner,
    conn: &Connection,
    req: &WantTxRecord,
) -> Result<Result<TxRecordResponse, StreamStatus>, String> {
    node.metrics
        .tx_record_pulls_0x70
        .fetch_add(1, Ordering::Relaxed);
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
    write_typed_frame(&mut send, TAG_WANT_TX_RECORD, req)
        .await
        .map_err(|e| e.to_string())?;
    send.finish().map_err(|e| e.to_string())?;
    match read_status_and_frame(&mut recv, TAG_TX_RECORD_RESPONSE, Duration::from_secs(25))
        .await
        .map_err(|e| e.to_string())?
    {
        Ok((_, val)) => {
            let resp = TxRecordResponse::from_cbor(&val).map_err(|e| e.to_string())?;
            Ok(Ok(resp))
        }
        Err(st) => Ok(Err(st)),
    }
}

async fn send_want_source(
    node: &NodeInner,
    conn: &Connection,
    tx_cid: Hash32,
    blob_index: u16,
) -> Result<Result<SourceResponse, StreamStatus>, String> {
    node.metrics
        .source_pulls_0x72
        .fetch_add(1, Ordering::Relaxed);
    let req = WantSource { tx_cid, blob_index };
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
    write_typed_frame(&mut send, TAG_WANT_SOURCE, &req)
        .await
        .map_err(|e| e.to_string())?;
    send.finish().map_err(|e| e.to_string())?;
    match read_status_and_frame(&mut recv, TAG_SOURCE_RESPONSE, Duration::from_secs(10))
        .await
        .map_err(|e| e.to_string())?
    {
        Ok((_, val)) => {
            let resp = SourceResponse::from_cbor(&val).map_err(|e| e.to_string())?;
            Ok(Ok(resp))
        }
        Err(st) => Ok(Err(st)),
    }
}

fn has_record_for_cert(core: &NodeCore, cid: &Hash32, cert_hash: &Hash32) -> bool {
    core.records_by_cert.contains_key(&(*cid, *cert_hash))
        || core
            .pending_records
            .get(cid)
            .is_some_and(|r| r.outcome_cert.cert_hash() == *cert_hash)
        || core
            .store
            .get_tx_record(cid)
            .ok()
            .flatten()
            .is_some_and(|r| r.outcome_cert.cert_hash() == *cert_hash)
}

pub(super) fn resolve_records_for_body(
    store: &SqliteChainStore,
    pending_records: &BTreeMap<Hash32, TxExecutionRecord>,
    records_by_cert: &BTreeMap<(Hash32, Hash32), TxExecutionRecord>,
    body: &BlockBody,
) -> BTreeMap<Hash32, TxExecutionRecord> {
    let mut map = BTreeMap::new();
    for &(cid, ch) in &body.executed_tx_refs {
        if let Some(rec) = records_by_cert.get(&(cid, ch)) {
            map.insert(cid, rec.clone());
        } else if let Some(rec) = pending_records.get(&cid)
            && rec.outcome_cert.cert_hash() == ch
        {
            map.insert(cid, rec.clone());
        } else if let Ok(Some(rec)) = store.get_tx_record(&cid)
            && rec.outcome_cert.cert_hash() == ch
        {
            map.insert(cid, rec);
        }
    }
    map
}

/// Bounded insertion into `core.tx_manifest_hashes` (`P3D-13` / `P3D-15`).
fn insert_tx_manifest_hash(core: &mut NodeCore, tx_cid: Hash32, mh: Hash32) {
    if core.tx_manifest_hashes.contains_key(&tx_cid) {
        return;
    }
    if core.tx_manifest_hashes.len() >= MAX_TX_MANIFEST_HASHES {
        let to_evict: Vec<Hash32> = core
            .tx_manifest_hashes
            .keys()
            .copied()
            .filter(|cid| !core.pending_records.contains_key(cid))
            .take(MAX_TX_MANIFEST_HASHES / 4)
            .collect();
        for cid in to_evict {
            core.tx_manifest_hashes.remove(&cid);
        }
        while core.tx_manifest_hashes.len() >= MAX_TX_MANIFEST_HASHES {
            core.tx_manifest_hashes.pop_first();
        }
    }
    core.tx_manifest_hashes.insert(tx_cid, mh);
}

/// Verify cryptographic validity of a `TxExecutionRecord` returned by `0x71 TX_RECORD_RESPONSE`
/// (`P3D-15` + `F-05`): checks full `verify_tx_execution_record_for_pool` at `h_next`, with a
/// strict historical fallback anchored at `roster_at(rec.tx_header.block_ref)` for `0x74` sync!
fn verify_pulled_tx_record(
    store: &SqliteChainStore,
    network: Network,
    rec: &TxExecutionRecord,
) -> bool {
    let h_next = store.latest_height() + 1;
    if verify_tx_execution_record_for_pool(store, store, rec, h_next).is_ok() {
        return true;
    }
    verify_historical_tx_record_crypto(store, network, rec)
}

fn verify_historical_tx_record_crypto(
    store: &SqliteChainStore,
    network: Network,
    rec: &TxExecutionRecord,
) -> bool {
    let hdr = &rec.tx_header;
    let cert = &rec.outcome_cert;
    let outcome = &cert.outcome;
    if hdr.version != 1 || hdr.network != network || !hdr.payload_head.is_compile_tx() {
        return false;
    }
    let tx_cid = hdr.tx_cid();
    if outcome.tx_cid != tx_cid || outcome.block_ref != hdr.block_ref {
        return false;
    }
    if outcome.validate_invariants().is_err() {
        return false;
    }
    let Some(meta_ref) = store.block_meta(hdr.block_ref) else {
        return false;
    };
    let Some(roster_ref) = store.roster_at(hdr.block_ref) else {
        return false;
    };
    let params_ref = store.params_at(hdr.block_ref);
    let chain_ctx_ref = store.active_chain_hash(hdr.block_ref);
    if hdr.chain_context_hash != chain_ctx_ref
        || hdr.encode_canonical().len() > params_ref.max_tx_header_bytes
    {
        return false;
    }

    // Verify TxHeader wallet signature
    let wallet_leaf = store
        .get_leaf(StateTreeId::Gas, &key_hash32(PREFIX_WALLET, &hdr.sender))
        .and_then(|raw| WalletLeaf::decode_canonical(&raw).ok())
        .unwrap_or_default();
    let Ok(wallet_pk) = resolve_wallet_pubkey(
        &hdr.sender,
        wallet_leaf.auth_pubkey_opt.as_ref(),
        hdr.sender_pubkey_opt.as_ref(),
    ) else {
        return false;
    };
    if verify_auth_sig(&wallet_pk, &tx_cid, &hdr.sig, &params_ref.enabled_sig_algs).is_err() {
        return false;
    }

    let (foundation, cu_declared) = match &hdr.payload_head {
        TxPayloadHead::ProofSubmit {
            foundation,
            compute_units,
            ..
        }
        | TxPayloadHead::ProofPatch {
            foundation,
            compute_units,
            ..
        }
        | TxPayloadHead::GoalCreate {
            foundation,
            compute_units,
            ..
        }
        | TxPayloadHead::GoalDecompose {
            foundation,
            compute_units,
            ..
        } => (foundation.as_str(), *compute_units),
        _ => return false,
    };
    if cu_declared == 0 || cu_declared > params_ref.max_tx_cu {
        return false;
    }
    let expected_vh = outcome.calc_verdict_hash(network, &store.genesis_hash(), foundation);
    if outcome.verdict_hash != expected_vh {
        return false;
    }

    let Some((valid_pool, required_votes)) = select_committee(
        &roster_ref,
        &meta_ref.next_block_seed,
        hdr.block_ref,
        &hdr.sender,
        hdr.seq_num,
        foundation,
        cert.attempt,
        network,
        &params_ref,
    ) else {
        return false;
    };
    if cert.attestations.len() < required_votes {
        return false;
    }
    let outcome_hash = outcome.outcome_hash();
    let max_hb_raw = (cu_declared as u64).saturating_mul(params_ref.heartbeats_raw_per_cu);
    let mut prev_checker: Option<NodeId> = None;
    for att in &cert.attestations {
        if let Some(p) = prev_checker
            && p >= att.checker_node_id
        {
            return false;
        }
        prev_checker = Some(att.checker_node_id);
        if !valid_pool.contains(&att.checker_node_id) {
            return false;
        }
        if outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS && att.heartbeats_raw > max_hb_raw
        {
            return false;
        }
        let Some(checker_leaf) = roster_ref.get(&att.checker_node_id) else {
            return false;
        };
        let digest = att.reveal_digest(
            network,
            &chain_ctx_ref,
            &tx_cid,
            cert.attempt,
            &outcome_hash,
        );
        if verify_auth_sig(
            &checker_leaf.auth_pubkey,
            &digest,
            &att.sig,
            &params_ref.enabled_sig_algs,
        )
        .is_err()
        {
            return false;
        }
    }
    true
}

/// Pull any `TxExecutionRecord`s referenced by `refs` (matching exact `(tx_cid, cert_hash)`!)
/// via paginated `0x70 WANT_TX_RECORD` / `0x71 TX_RECORD_RESPONSE` (`SPEC-03 §2.4`),
/// strictly filtering to requested `(cid, ch)` pairs and verifying every record cryptographically
/// BEFORE inserting into bounded mempool caches (`P3D-15` + `F-05`).
pub(super) async fn ensure_missing_tx_records(
    node: Arc<NodeInner>,
    refs: &[(Hash32, Hash32)],
    preferred_peers: Vec<NodeId>,
) {
    let mut remaining: Vec<(Hash32, Option<Hash32>)> = {
        let core = node.core.lock().unwrap();
        refs.iter()
            .filter(|(cid, ch)| !has_record_for_cert(&core, cid, ch))
            .map(|&(cid, ch)| (cid, Some(ch)))
            .collect()
    };
    if remaining.is_empty() {
        return;
    }
    let mut peers = preferred_peers;
    for p in node.peers.read().await.keys().copied() {
        if !peers.contains(&p) {
            peers.push(p);
        }
    }
    for &p in &peers {
        if remaining.is_empty() {
            break;
        }
        let Ok(conn) = get_or_connect_peer(node.clone(), p, None).await else {
            continue;
        };
        let mut cursor = 0usize;
        while cursor < remaining.len() {
            let end = (cursor + 64).min(remaining.len());
            let batch = remaining[cursor..end].to_vec();
            let requested_set: BTreeSet<(Hash32, Hash32)> = batch
                .iter()
                .filter_map(|&(cid, ch_opt)| ch_opt.map(|ch| (cid, ch)))
                .collect();
            let req = WantTxRecord { refs: batch };
            let Ok(Ok(resp)) = send_want_tx_records(&node, &conn, &req).await else {
                break;
            };
            if resp.consumed_count == 0 || (resp.consumed_count as usize) > req.refs.len() {
                break; // anti-zero-progress guard (`SPEC-03 §2.4`)
            }
            // Pre-filter to active requested `(cid, ch)` pairs and verify `stub_lean_zstd` hash
            // OUTSIDE the global `node.core` Mutex!
            let mut prechecked: Vec<(Hash32, Hash32, TxExecutionRecord)> = Vec::new();
            for rec in resp.records {
                let cid = rec.tx_header.tx_cid();
                let ch = rec.outcome_cert.cert_hash();
                if !requested_set.contains(&(cid, ch)) {
                    node.metrics
                        .invalid_tx_records_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if rec.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS
                    && let Some(expected_stub_cid) = rec.outcome_cert.outcome.stub_cid
                {
                    let stub_ok = rec
                        .stub_lean_zstd
                        .as_deref()
                        .and_then(|z| decode_wire_zstd(z, MAX_STUB_LEAN_RAW_BYTES).ok())
                        .is_some_and(|raw| sha256(&raw) == expected_stub_cid);
                    if !stub_ok {
                        node.metrics
                            .invalid_tx_records_rejected
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                }
                prechecked.push((cid, ch, rec));
            }
            if !prechecked.is_empty() {
                let mut core = node.core.lock().unwrap();
                for (cid, ch, rec) in prechecked {
                    if has_record_for_cert(&core, &cid, &ch) {
                        continue;
                    }
                    if !verify_pulled_tx_record(&core.store, node.network, &rec) {
                        node.metrics
                            .invalid_tx_records_rejected
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let mh = rec.tx_header.manifest_hash();
                    insert_tx_manifest_hash(&mut core, cid, mh);
                    if core.records_by_cert.len() < MAX_PENDING_RECORDS * 2 {
                        core.records_by_cert.insert((cid, ch), rec.clone());
                    }
                    if !core.pending_records.contains_key(&cid)
                        && core.pending_records.len() < MAX_PENDING_RECORDS
                    {
                        core.pending_records.insert(cid, rec);
                    }
                }
            }
            cursor += resp.consumed_count as usize;
        }
        remaining.retain(|(cid, ch_opt)| {
            let core = node.core.lock().unwrap();
            match ch_opt {
                Some(ch) => !has_record_for_cert(&core, cid, ch),
                None => !core.pending_records.contains_key(cid),
            }
        });
    }
}

/// Persistent `manifest_hash` lookup across witness restarts:
/// checks in-memory `pending_records` -> disk SQLite `tx_records` -> volatile cache.
pub(super) fn lookup_manifest_hash(
    store: &SqliteChainStore,
    pending_records: &BTreeMap<Hash32, TxExecutionRecord>,
    tx_manifest_hashes: &BTreeMap<Hash32, Hash32>,
    tx_cid: &Hash32,
) -> Option<Hash32> {
    if let Some(rec) = pending_records.get(tx_cid) {
        return Some(rec.tx_header.manifest_hash());
    }
    if let Some(mh) = store.get_tx_manifest_hash(tx_cid) {
        return Some(mh);
    }
    tx_manifest_hashes.get(tx_cid).copied()
}

// ---------------------------------------------------------------------------
// Historical Backfill, Archive DA Retry Loop, & Sector Sealing
// ---------------------------------------------------------------------------

async fn sync_archive_backfill(node: &Arc<NodeInner>, peers: &[NodeId]) -> Result<usize, String> {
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

pub(super) async fn run_archive_da_convergence_retry_tick(node: Arc<NodeInner>) {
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
async fn seal_pending_sectors_off_mutex(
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

async fn maybe_send_seal_heartbeat(node: Arc<NodeInner>) {
    super::committee_disputes::maybe_emit_auto_heartbeat(node).await;
}

/// Classify the trailing `0x78 DA_RECEIPT` read after an `0x00 OK` status on `0x77 DA_PUSH_SOURCE`:
/// - `Ok(Some(receipt))`: valid `TAG_DA_RECEIPT` frame from an Archive peer.
/// - `Ok(None)`: clean stream EOF immediately after single-byte `0x00` ack (non-archive peer).
/// - `Err(_)`: wrong 5-byte header tag (e.g. malicious `8 MiB` `0x61`/`0x75`), oversized frame,
///   corrupt CBOR, truncated body, or timeout (`R3A-01`).
fn decode_0x77_receipt_read(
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use lemmarium_crypto::{AuthSig, SIG_ALG_ED25519, sha256};
    use lemmarium_protocol::cbor::CanonicalCbor;
    use lemmarium_protocol::types::{
        CommitteeOutcome, CommitteeOutcomeCert, Network, TxExecutionRecord, TxHeader,
        TxPayloadHead, TxRecordResponse,
    };

    use super::{
        AtomicFlagGuard, FetchedTxRecord, FetchedTxRecordItem, acquire_peer_upload_slot,
        encode_tx_record_response_off_mutex,
    };

    fn dummy_tx_record(seq: u64) -> TxExecutionRecord {
        let tx_header = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: [0x11; 32],
            sender: [0x22; 32],
            sender_pubkey_opt: None,
            seq_num: seq,
            block_ref: 0,
            payload_head: TxPayloadHead::ProofSubmit {
                module_name: format!("U_1122334455667788.TestMod{seq}"),
                foundation: "mathlib-v4.36.0".into(),
                deps_lock: BTreeMap::new(),
                compute_units: 1,
                priority_tip_lemma: 0,
                tags: vec![],
                goal_close: None,
                content_manifest: vec![],
            },
            sig: AuthSig {
                alg_id: SIG_ALG_ED25519,
                sig_bytes: vec![0u8; 64],
            },
        };
        let tx_cid = tx_header.tx_cid();
        let outcome = CommitteeOutcome {
            tx_cid,
            block_ref: 0,
            verdict_kind: CommitteeOutcome::VERDICT_PASS,
            reject_kind: 0,
            stub_cid: None,
            exported_decls: vec![],
            used_dep_cids: vec![],
            transitive_axioms: vec!["propext".into()],
            goal_match: 0,
            matched_decl: None,
            verdict_hash: sha256(b"vh"),
        };
        TxExecutionRecord {
            tx_header,
            outcome_cert: CommitteeOutcomeCert {
                attempt: 0,
                outcome,
                attestations: vec![],
            },
            stub_lean_zstd: None,
            goal_statements_zstd: vec![],
        }
    }

    #[test]
    fn off_mutex_tx_record_response_cbor_matches_canonical_encoding() {
        let rec1 = dummy_tx_record(1);
        let rec2 = dummy_tx_record(2);
        let missing_cid = [0x99; 32];
        let missing_ch = Some([0x88; 32]);

        let expected = TxRecordResponse {
            records: vec![rec1.clone(), rec2.clone()],
            missing: vec![(missing_cid, missing_ch)],
            consumed_count: 3,
            has_more: false,
        };
        let expected_cbor = expected.encode_canonical();

        let fetched = vec![
            FetchedTxRecordItem {
                tx_cid: rec1.tx_header.tx_cid(),
                cert_hash_opt: None,
                record: FetchedTxRecord::InMem(Box::new(rec1)),
            },
            FetchedTxRecordItem {
                tx_cid: rec2.tx_header.tx_cid(),
                cert_hash_opt: Some(rec2.outcome_cert.cert_hash()),
                record: FetchedTxRecord::RawCbor(rec2.encode_canonical()),
            },
            FetchedTxRecordItem {
                tx_cid: missing_cid,
                cert_hash_opt: missing_ch,
                record: FetchedTxRecord::Missing,
            },
        ];
        let spliced_cbor = encode_tx_record_response_off_mutex(fetched);
        assert_eq!(
            spliced_cbor, expected_cbor,
            "spliced off-mutex 0x71 CBOR MUST be byte-for-byte identical to TxRecordResponse::encode_canonical()"
        );
        assert_eq!(
            TxRecordResponse::decode_canonical(&spliced_cbor).unwrap(),
            expected
        );
    }

    #[test]
    fn peer_upload_guard_and_atomic_flag_guard_enforce_caps_and_cleanup() {
        let map = StdMutex::new(BTreeMap::new());
        let peer_a = [0xAA; 32];
        let peer_b = [0xBB; 32];

        let g1 = acquire_peer_upload_slot(&map, peer_a, 2).expect("slot 1");
        let g2 = acquire_peer_upload_slot(&map, peer_a, 2).expect("slot 2");
        assert!(
            acquire_peer_upload_slot(&map, peer_a, 2).is_none(),
            "3rd slot exceeds per-peer cap of 2"
        );
        let gb = acquire_peer_upload_slot(&map, peer_b, 1).expect("peer_b slot 1");
        assert!(acquire_peer_upload_slot(&map, peer_b, 1).is_none());

        drop(g1);
        let g3 = acquire_peer_upload_slot(&map, peer_a, 2).expect("slot freed on drop");
        drop(g2);
        drop(g3);
        drop(gb);
        assert!(
            map.lock().unwrap().is_empty(),
            "active peer upload map MUST remove entries when count drops to 0"
        );

        let flag = AtomicBool::new(true);
        {
            let _guard = AtomicFlagGuard(&flag);
            assert!(flag.load(Ordering::Acquire));
        }
        assert!(
            !flag.load(Ordering::Acquire),
            "AtomicFlagGuard MUST reset flag to false on drop"
        );
    }

    #[test]
    fn push_0x77_receipt_read_accepts_receipt_and_clean_eof_but_rejects_wrong_tag_and_errors() {
        use lemmarium_protocol::types::{
            DaReceipt, FrameError, StreamStatus, TAG_BLOCK_PROPOSE, TAG_BLOCK_RESPONSE,
            TAG_DA_RECEIPT, WireFrame,
        };

        use crate::p2p::wire::WireIoError;

        use super::decode_0x77_receipt_read;

        let rcpt = DaReceipt {
            tx_cid: [0x11; 32],
            manifest_hash: [0x22; 32],
            archive_node_id: [0x33; 32],
            sig: AuthSig {
                alg_id: SIG_ALG_ED25519,
                sig_bytes: vec![0x44; 64],
            },
        };
        let ok_frame = WireFrame {
            msg_tag: TAG_DA_RECEIPT,
            payload_cbor: rcpt.encode_canonical(),
        };
        assert_eq!(
            decode_0x77_receipt_read(Ok((ok_frame, rcpt.to_cbor()))).unwrap(),
            Some(rcpt)
        );

        // Single-byte `0x00` ack followed by clean stream FIN -> `Ok(None)`
        assert_eq!(
            decode_0x77_receipt_read(Err(WireIoError::StreamRead(
                "unexpected EOF while reading wire frame header".into(),
            )))
            .unwrap(),
            None
        );

        // Malicious peer replying with `0x61`/`0x75` header rejected BEFORE allocation MUST err!
        assert!(
            decode_0x77_receipt_read(Err(WireIoError::UnexpectedTag {
                expected: TAG_DA_RECEIPT,
                actual: TAG_BLOCK_PROPOSE,
            }))
            .is_err()
        );
        assert!(
            decode_0x77_receipt_read(Err(WireIoError::UnexpectedTag {
                expected: TAG_DA_RECEIPT,
                actual: TAG_BLOCK_RESPONSE,
            }))
            .is_err()
        );
        assert!(
            decode_0x77_receipt_read(Err(WireIoError::RejectedByHeader(
                StreamStatus::InvalidMsg,
            )))
            .is_err()
        );
        assert!(
            decode_0x77_receipt_read(Err(WireIoError::Frame(
                FrameError::ExceedsMaxFrameBytes {
                    tag: TAG_DA_RECEIPT,
                    len: 8 * 1024 * 1024,
                    max: 16 * 1024,
                },
            )))
            .is_err()
        );
        assert!(
            decode_0x77_receipt_read(Err(WireIoError::StreamRead(
                "unexpected EOF before wire frame body complete".into(),
            )))
            .is_err()
        );
        assert!(decode_0x77_receipt_read(Err(WireIoError::Timeout)).is_err());
    }
}
