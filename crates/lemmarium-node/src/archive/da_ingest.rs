//! Archive DA `0x77` ingress, out-of-order staging pool, hot LRU cache, `0x78` DA receipt signing,
//! and multi-tier blob lookup (`SPEC-03 §2.1 & §3.1`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::time::Instant;

use lemmarium_crypto::{AuthKeypair, AuthSig, Hash32, NodeId, sha256};
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::types::{
    ArchivableItem, ContentBlobRef, DaPushSource, DaReceipt, Network, SourceResponse, TxHeader,
    TxPayloadHead,
};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use super::{
    ArchiveDaStore, ArchiveError, BlobReadPlan, ChallengeStagedEntry, MAX_CHALLENGE_POOL_BYTES,
    MAX_CHALLENGE_POOL_BYTES_PER_SENDER, MAX_CHALLENGE_POOL_ENTRIES, MAX_GOAL_STMT_RAW_BYTES,
    MAX_RAW_BLOB_BYTES, MAX_TX_TOTAL_RAW_BYTES, MAX_WIRE_ZSTD_BYTES, STORAGE_KIND_TAIL_ZST,
    StagedTxEntry, TailReadSource, archivable_chunk_count, decode_wire_zstd, encode_wire_zstd,
};

/// Result of handling an inbound `0x77 DA_PUSH_SOURCE` on a node (`SPEC-03 §2.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DaPushOutcome {
    /// Archive node verified `0x80` (or `0x02 role=5` challenge), persisted blobs, and signed `0x78`.
    SignedReceipt(DaReceipt),
    /// Non-archive witness stored `0x02 role=5` challenge evidence; reply single byte `0x00` ONLY!
    ChallengeAckOnly,
    /// Archive node validated & staged `0x77` in bounded `32 MiB` LRU awaiting out-of-order `0x80`.
    StagedWaitingConfirm,
    /// Non-archive node cached hot copy (not eligible to issue `0x78`).
    CachedHotOnly,
}

/// Result of handling an inbound `0x72 WANT_SOURCE` (`SPEC-03 §2.1 #2` two-level miss contract).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceLookupOutcome {
    /// Blob present locally: reply `0x00 || SourceResponse { blob_zstd: Some(wire_zstd) }`.
    Hit(SourceResponse),
    /// Known in `ArchivableList` index but evicted from local hot cache:
    /// reply `0x00 || SourceResponse { blob_zstd: None }`.
    Evicted(SourceResponse),
    /// Completely unknown `(tx_cid, blob_index)`: reply outer status `0x01 NOT_FOUND`.
    NotFound,
}

/// Immutable pre-computed plan for serving `0x72 WANT_SOURCE` strictly OUTSIDE `node.core` (`R2D-05`).
#[derive(Clone, Debug)]
pub enum SourceLookupPlan {
    /// Local blob found -> execute Sloth-256 / Zstd decode + re-encode in `spawn_blocking`.
    Read(BlobReadPlan),
    /// Known in `ArchivableList` but evicted from local hot cache -> reply `blob_zstd: None`.
    Evicted,
    /// Completely unknown `(tx_cid, blob_index)` -> reply outer status `0x01 NOT_FOUND`.
    NotFound,
}

#[derive(Clone, Debug)]
struct BlobIndexEntry {
    storage_kind: i64,
    tail_offset: u64,
    comp_len: u32,
    raw_len: u32,
    cid: Hash32,
    chunk_root: Hash32,
    content_role: u8,
    global_chunk_start: Option<u64>,
    num_chunks: u32,
}

impl ArchiveDaStore {
    pub fn set_hot_cache_max_bytes(&mut self, max_bytes: usize) {
        self.hot_cache_max_bytes = max_bytes;
        self.evict_hot_cache_to_budget();
    }

    /// Check whether `(tx_cid, blob_index)` is permanently persisted (either in `tail.zst` or `pack_*.sealed`).
    pub fn has_archived_blob(&self, tx_cid: &Hash32, blob_index: u16) -> bool {
        self.lookup_index(tx_cid, blob_index).ok().flatten().is_some()
    }

    /// Immediately evict a staged `0x77` entry when `0x81 COMMITTEE_REJECT` confirms the tx failed.
    pub fn discard_staging(&mut self, tx_cid: &Hash32) {
        if let Some(staged) = self.staging.remove(tx_cid) {
            self.staging_bytes = self.staging_bytes.saturating_sub(staged.raw_bytes_total);
            self.staging_order.retain(|cid| cid != tx_cid);
        }
    }

    /// Explicitly evict a resolved `0x02 PROOF_CHALLENGE` entry from `challenge_pool` and disk.
    pub fn prune_resolved_challenge(&mut self, tx_cid: &Hash32) {
        if let Some(removed) = self.challenge_pool.remove(tx_cid) {
            self.challenge_pool_bytes = self
                .challenge_pool_bytes
                .saturating_sub(removed.raw_bytes_total);
            self.remove_challenge_staged_from_disk(tx_cid);
        }
    }

    /// Validate `0x77 DA_PUSH_SOURCE` manifest completeness, strict per-role & total raw/wire caps,
    /// streaming single-frame Zstd decompression, `SHA256 == cid`, `raw_bytes`, and `chunk_root`
    /// (`SPEC-03 §2.1 #1`). Pure CPU/RAM validation — safe to invoke OUTSIDE any global node Mutex!
    pub fn validate_da_push_blobs(
        push: &DaPushSource,
    ) -> Result<Vec<(u16, ContentBlobRef, Vec<u8>)>, ArchiveError> {
        let manifest = push.tx_header.payload_head.content_manifest();
        if manifest.is_empty() {
            return Err(ArchiveError::IntegrityMismatch(
                "0x77 tx_header has empty content_manifest",
            ));
        }
        if manifest.len() > 33 {
            return Err(ArchiveError::PayloadTooLarge {
                actual: manifest.len(),
                max: 33,
            });
        }
        if push.blobs.len() != manifest.len() {
            return Err(ArchiveError::IntegrityMismatch(
                "0x77 blobs len != content_manifest len",
            ));
        }
        let mut seen = BTreeSet::new();
        let mut decoded = Vec::with_capacity(manifest.len());
        let mut total_raw = 0usize;
        for (idx, zstd_bytes) in &push.blobs {
            let i = *idx as usize;
            if i >= manifest.len() || !seen.insert(*idx) {
                return Err(ArchiveError::IntegrityMismatch(
                    "0x77 blob_index out of bounds or duplicate",
                ));
            }
            if zstd_bytes.len() > MAX_WIRE_ZSTD_BYTES {
                return Err(ArchiveError::PayloadTooLarge {
                    actual: zstd_bytes.len(),
                    max: MAX_WIRE_ZSTD_BYTES,
                });
            }
            let blob_ref = &manifest[i];
            let role_max = match blob_ref.role {
                1 | 3 | 5 | 6 => MAX_RAW_BLOB_BYTES,
                2 | 4 => MAX_GOAL_STMT_RAW_BYTES,
                _ => {
                    return Err(ArchiveError::IntegrityMismatch(
                        "0x77 invalid content_role",
                    ));
                }
            };
            if blob_ref.raw_bytes == 0 || (blob_ref.raw_bytes as usize) > role_max {
                return Err(ArchiveError::PayloadTooLarge {
                    actual: blob_ref.raw_bytes as usize,
                    max: role_max,
                });
            }
            total_raw = total_raw.saturating_add(blob_ref.raw_bytes as usize);
            if total_raw > MAX_TX_TOTAL_RAW_BYTES {
                return Err(ArchiveError::PayloadTooLarge {
                    actual: total_raw,
                    max: MAX_TX_TOTAL_RAW_BYTES,
                });
            }
            let raw = decode_wire_zstd(zstd_bytes, blob_ref.raw_bytes as usize)?;
            if raw.len() != blob_ref.raw_bytes as usize {
                return Err(ArchiveError::IntegrityMismatch(
                    "0x77 decompressed raw_bytes mismatch",
                ));
            }
            if sha256(&raw) != blob_ref.cid {
                return Err(ArchiveError::IntegrityMismatch(
                    "0x77 decompressed SHA256 != cid",
                ));
            }
            let computed_root = chunk_root(&raw)
                .map_err(|_| ArchiveError::IntegrityMismatch("0x77 chunk_root failed"))?;
            if computed_root != blob_ref.chunk_root {
                return Err(ArchiveError::IntegrityMismatch(
                    "0x77 computed chunk_root != manifest chunk_root",
                ));
            }
            decoded.push((*idx, blob_ref.clone(), raw));
        }
        decoded.sort_by_key(|(idx, _, _)| *idx);
        Ok(decoded)
    }

    /// Execute the full `SPEC-03 §2.1` `0x77 DA_PUSH_SOURCE` ingress state machine.
    pub fn ingest_da_push(
        &mut self,
        push: &DaPushSource,
        network: Network,
        chain_context_hash: &Hash32,
        my_node_id: NodeId,
        my_keypair: &AuthKeypair,
        now: Instant,
    ) -> Result<DaPushOutcome, ArchiveError> {
        let decoded = Self::validate_da_push_blobs(push)?;
        self.ingest_prevalidated_da_push(
            &push.tx_header,
            decoded,
            network,
            chain_context_hash,
            my_node_id,
            my_keypair,
            now,
        )
    }

    /// Execute the `SPEC-03 §2.1` `0x77 DA_PUSH_SOURCE` state machine on ALREADY-VALIDATED blobs
    /// produced by `validate_da_push_blobs` (so callers can decompress & hash OUTSIDE any mutex!).
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_prevalidated_da_push(
        &mut self,
        tx_header: &TxHeader,
        decoded: Vec<(u16, ContentBlobRef, Vec<u8>)>,
        network: Network,
        chain_context_hash: &Hash32,
        my_node_id: NodeId,
        my_keypair: &AuthKeypair,
        now: Instant,
    ) -> Result<DaPushOutcome, ArchiveError> {
        let tx_cid = tx_header.tx_cid();

        // Branch 1: `0x02 PROOF_CHALLENGE` (`role = 5`) durable evidence staging (`SPEC-03 §2.1 #2`, `R2D-02`)
        if let TxPayloadHead::ProofChallenge { target_tx_cid, .. } = &tx_header.payload_head {
            if decoded.iter().any(|(_, r, _)| r.role != 5) {
                return Err(ArchiveError::IntegrityMismatch(
                    "0x02 challenge evidence must have role == 5",
                ));
            }
            // Persist durably to `challenge_staging/` (fsync + atomic rename) STRICTLY BEFORE
            // signing and returning `0x78 DA_RECEIPT`!
            self.insert_challenge_staged(
                tx_cid,
                tx_header.clone(),
                *target_tx_cid,
                decoded,
                self.is_archive,
            )?;
            if self.is_archive {
                let receipt = sign_da_receipt(
                    tx_cid,
                    tx_header.manifest_hash(),
                    my_node_id,
                    my_keypair,
                    network,
                    chain_context_hash,
                );
                return Ok(DaPushOutcome::SignedReceipt(receipt));
            } else {
                // Non-archive witness MUST reply single byte 0x00 and NEVER forge 0x78!
                return Ok(DaPushOutcome::ChallengeAckOnly);
            }
        }

        // Branch 2: Compile transactions (`0x01 / 0x03 / 0x20 / 0x22`)
        if !self.is_archive {
            for (idx, _, raw) in decoded {
                self.insert_hot_cache(tx_cid, idx, raw);
            }
            return Ok(DaPushOutcome::CachedHotOnly);
        }

        // Archive node: if `0x80` already confirmed (or already persisted), persist atomically to
        // active `tail_<gen:06>.zst` with `expire_after_height` (`R2D-09`), prune `confirmed_cids`, & sign `0x78`!
        let already_archived = decoded
            .iter()
            .all(|(idx, _, _)| self.has_archived_blob(&tx_cid, *idx));
        if already_archived || self.confirmed_cids.contains(&tx_cid) {
            if !already_archived {
                let expire_after = tx_header
                    .block_ref
                    .saturating_add(self.last_known_inclusion_window);
                self.persist_blobs_to_tail_atomic(tx_cid, &decoded, Some(expire_after))?;
            }
            self.confirmed_cids.remove(&tx_cid);
            let receipt = sign_da_receipt(
                tx_cid,
                tx_header.manifest_hash(),
                my_node_id,
                my_keypair,
                network,
                chain_context_hash,
            );
            return Ok(DaPushOutcome::SignedReceipt(receipt));
        }

        // Otherwise stage in bounded `32 MiB` / `300 s` LRU pool awaiting out-of-order `0x80`!
        self.insert_staging(tx_cid, tx_header.clone(), decoded, now);
        Ok(DaPushOutcome::StagedWaitingConfirm)
    }

    /// Called when a valid `0x80 COMMITTEE_CONFIRM` arrives (or a block commits `tx_cid` in `0x11`).
    /// If `tx_cid` was previously staged by an out-of-order `0x77`, atomically promotes it to
    /// `tail_<gen:06>.zst` and returns a signed `0x78 DA_RECEIPT`!
    pub fn on_committee_confirm_arrived(
        &mut self,
        tx_cid: Hash32,
        network: Network,
        chain_context_hash: &Hash32,
        my_node_id: NodeId,
        my_keypair: &AuthKeypair,
        now: Instant,
    ) -> Result<Option<DaReceipt>, ArchiveError> {
        self.purge_expired_staging(now);
        if !self.is_archive {
            return Ok(None);
        }
        let Some(staged) = self.staging.remove(&tx_cid) else {
            if !self.has_archived_blob(&tx_cid, 0) {
                self.insert_confirmed_cid(tx_cid);
            }
            return Ok(None);
        };
        self.staging_bytes = self.staging_bytes.saturating_sub(staged.raw_bytes_total);
        self.staging_order.retain(|cid| cid != &tx_cid);
        let expire_after = staged
            .tx_header
            .block_ref
            .saturating_add(self.last_known_inclusion_window);
        self.persist_blobs_to_tail_atomic(tx_cid, &staged.blobs, Some(expire_after))?;
        self.confirmed_cids.remove(&tx_cid);
        let receipt = sign_da_receipt(
            tx_cid,
            staged.tx_header.manifest_hash(),
            my_node_id,
            my_keypair,
            network,
            chain_context_hash,
        );
        Ok(Some(receipt))
    }

    /// Promote a `0x02` challenge's `role = 5` evidence from staging into `tail_<gen:06>.zst` when
    /// `Block[filed_height]` commits, and prune expired challenges (`local_head > block_ref + window`)
    /// from BOTH RAM and disk regardless of `is_archive` (`SPEC-03 §2.1 #2`, `P3D-13`, `R2D-02`, `R2D-09`).
    pub fn on_block_committed(
        &mut self,
        height: u64,
        tx_inclusion_window_blocks: u64,
        filed_dispute_tx_cids: &[Hash32],
    ) -> Result<(), ArchiveError> {
        self.set_chain_tip_params(height, tx_inclusion_window_blocks);
        for cid in filed_dispute_tx_cids {
            if let Some(entry) = self.challenge_pool.get_mut(cid) {
                entry.filed_height = Some(height);
                let blobs: Vec<(u16, ContentBlobRef, Vec<u8>)> = entry
                    .blobs
                    .iter()
                    .map(|(&idx, (r, raw))| (idx, r.clone(), raw.clone()))
                    .collect();
                if self.is_archive {
                    self.persist_blobs_to_tail_atomic(*cid, &blobs, None)?;
                } else {
                    for (idx, _, raw) in blobs {
                        self.insert_hot_cache(*cid, idx, raw);
                    }
                }
            }
        }
        // Height-bounded cleanup (`SPEC-03 §2.1 #2`, `R2D-02`): remove promoted (archive) and
        // expired (`height > block_ref + tx_inclusion_window_blocks`) entries from BOTH RAM and disk!
        let is_archive = self.is_archive;
        let to_remove: Vec<Hash32> = self
            .challenge_pool
            .iter()
            .filter_map(|(&cid, entry)| {
                let promoted_to_archive = is_archive && entry.filed_height.is_some();
                let expired = height
                    > entry
                        .tx_header
                        .block_ref
                        .saturating_add(tx_inclusion_window_blocks);
                if promoted_to_archive || expired {
                    Some(cid)
                } else {
                    None
                }
            })
            .collect();
        for cid in to_remove {
            if let Some(removed) = self.challenge_pool.remove(&cid) {
                self.challenge_pool_bytes = self
                    .challenge_pool_bytes
                    .saturating_sub(removed.raw_bytes_total);
                self.remove_challenge_staged_from_disk(&cid);
            }
        }
        if self.is_archive && self.has_expired_tail_orphans(height) {
            self.needs_tail_compaction_check = true;
        }
        Ok(())
    }

    /// Persist a single verified raw blob directly into `tail_<gen:06>.zst`
    /// (used by late-joining Archive nodes backfilling `ArchivableList` via `0x72/0x73`).
    pub fn store_verified_archivable_blob(
        &mut self,
        item: &ArchivableItem,
        raw: &[u8],
    ) -> Result<(), ArchiveError> {
        self.store_verified_archivable_blob_with_expiry(item, raw, None)
    }

    /// Persist a single verified raw blob directly into `tail_<gen:06>.zst` with an optional
    /// orphan expiry height (`R2D-09`, `R3D-04`):
    /// - `None`: committed `ArchivableList` item (clears any prior `expire_after_height` in SQLite
    ///   when `(tx_cid, blob_index)` is already present).
    /// - `Some(exp)`: uncommitted `0x80` gossip-converged item reclaimed by `compact_tail_at_height`
    ///   once `local_head > exp` if never included in `ArchivableList`.
    pub fn store_verified_archivable_blob_with_expiry(
        &mut self,
        item: &ArchivableItem,
        raw_bytes: &[u8],
        expire_after_height: Option<u64>,
    ) -> Result<(), ArchiveError> {
        if raw_bytes.len() != item.raw_bytes as usize {
            return Err(ArchiveError::IntegrityMismatch("backfill raw_bytes mismatch"));
        }
        let computed_root = chunk_root(raw_bytes)
            .map_err(|_| ArchiveError::IntegrityMismatch("backfill chunk_root failed"))?;
        if computed_root != item.chunk_root {
            return Err(ArchiveError::IntegrityMismatch("backfill chunk_root mismatch"));
        }
        let blob_ref = ContentBlobRef {
            role: item.content_role,
            cid: sha256(raw_bytes),
            raw_bytes: item.raw_bytes,
            chunk_root: item.chunk_root,
        };
        self.persist_blobs_to_tail_atomic(
            item.tx_cid,
            &[(item.blob_index, blob_ref, raw_bytes.to_vec())],
            expire_after_height,
        )
    }

    /// Store a verified blob into the bounded non-archive hot cache (e.g. Checker / hot witness).
    pub fn insert_hot_cache(&mut self, tx_cid: Hash32, blob_index: u16, raw: Vec<u8>) {
        if self.hot_cache_max_bytes == 0 {
            return;
        }
        let key = (tx_cid, blob_index);
        if let Some(old) = self.hot_cache.remove(&key) {
            self.hot_cache_bytes = self.hot_cache_bytes.saturating_sub(old.len());
            self.hot_cache_order.retain(|k| k != &key);
        }
        let sz = raw.len();
        self.hot_cache.insert(key, raw);
        self.hot_cache_order.push_back(key);
        self.hot_cache_bytes = self.hot_cache_bytes.saturating_add(sz);
        self.evict_hot_cache_to_budget();
    }

    fn evict_hot_cache_to_budget(&mut self) {
        while self.hot_cache_bytes > self.hot_cache_max_bytes {
            let Some(oldest) = self.hot_cache_order.pop_front() else {
                break;
            };
            if let Some(removed) = self.hot_cache.remove(&oldest) {
                self.hot_cache_bytes = self.hot_cache_bytes.saturating_sub(removed.len());
            }
        }
    }

    /// Snapshot a lightweight immutable read plan for `0x72 WANT_SOURCE` so all heavy Sloth-256
    /// decryption, SHA-256/`chunk_root` verification, and Wire Zstd compression run strictly
    /// OUTSIDE `node.core` (`tokio::task::spawn_blocking`, `R2D-05`)!
    pub fn prepare_source_lookup_plan(
        &self,
        tx_cid: &Hash32,
        blob_index: u16,
        known_in_archivable_index: bool,
    ) -> Result<SourceLookupPlan, ArchiveError> {
        if let Some(plan) = self.prepare_archived_blob_read_plan(tx_cid, blob_index, false)? {
            return Ok(SourceLookupPlan::Read(plan));
        }
        if let Some(ch) = self.challenge_pool.get(tx_cid)
            && let Some((_, raw)) = ch.blobs.get(&blob_index)
        {
            return Ok(SourceLookupPlan::Read(BlobReadPlan::ReadyRaw(raw.clone())));
        }
        if let Some(st) = self.staging.get(tx_cid)
            && let Some((_, _, raw)) = st.blobs.iter().find(|(i, _, _)| *i == blob_index)
        {
            return Ok(SourceLookupPlan::Read(BlobReadPlan::ReadyRaw(raw.clone())));
        }
        if let Some(raw) = self.hot_cache.get(&(*tx_cid, blob_index)) {
            return Ok(SourceLookupPlan::Read(BlobReadPlan::ReadyRaw(raw.clone())));
        }
        if known_in_archivable_index {
            return Ok(SourceLookupPlan::Evicted);
        }
        Ok(SourceLookupPlan::NotFound)
    }

    /// Execute a pre-snapshotted `SourceLookupPlan` strictly off-mutex (safe in `spawn_blocking`).
    pub fn execute_source_lookup_plan(
        tx_cid: Hash32,
        blob_index: u16,
        plan: SourceLookupPlan,
    ) -> Result<SourceLookupOutcome, ArchiveError> {
        match plan {
            SourceLookupPlan::NotFound => Ok(SourceLookupOutcome::NotFound),
            SourceLookupPlan::Evicted => Ok(SourceLookupOutcome::Evicted(SourceResponse {
                tx_cid,
                blob_index,
                blob_zstd: None,
            })),
            SourceLookupPlan::Read(read_plan) => {
                let raw = Self::execute_blob_read_plan(&read_plan)?;
                let wire_zstd = match read_plan {
                    BlobReadPlan::TailZst {
                        source: TailReadSource::Bytes(comp),
                        ..
                    } if !comp.is_empty() && comp.len() <= MAX_WIRE_ZSTD_BYTES => comp,
                    _ => encode_wire_zstd(&raw)?,
                };
                Ok(SourceLookupOutcome::Hit(SourceResponse {
                    tx_cid,
                    blob_index,
                    blob_zstd: Some(wire_zstd),
                }))
            }
        }
    }

    /// Serve `0x72 WANT_SOURCE` enforcing the exact `SPEC-03 §2.1 #2` two-level miss contract:
    /// - Found locally (in `tail_<gen:06>.zst` OR decoded on-the-fly from `pack_*.sealed`!) ->
    ///   `SourceLookupOutcome::Hit(SourceResponse { blob_zstd: Some(wire_zstd) })`
    /// - Evicted hot node (known in `ArchivableList`) ->
    ///   `SourceLookupOutcome::Evicted(SourceResponse { blob_zstd: None })`
    /// - Unknown index -> `SourceLookupOutcome::NotFound` (`0x01`)
    /// - Disk / integrity corruption -> propagates `Err(ArchiveError)` (`P3D-16`)!
    pub fn serve_want_source(
        &self,
        tx_cid: &Hash32,
        blob_index: u16,
        known_in_archivable_index: bool,
    ) -> Result<SourceLookupOutcome, ArchiveError> {
        let plan =
            self.prepare_source_lookup_plan(tx_cid, blob_index, known_in_archivable_index)?;
        Self::execute_source_lookup_plan(*tx_cid, blob_index, plan)
    }

    /// Read raw blob bytes from permanent Archive store (`tail_<gen:06>.zst` or on-the-fly Sloth decode
    /// from `pack_*.sealed`), challenge pool, staging, or hot cache.
    pub fn read_raw_blob_any_tier(
        &self,
        tx_cid: &Hash32,
        blob_index: u16,
    ) -> Result<Option<Vec<u8>>, ArchiveError> {
        if let Some(raw) = self.read_archived_blob(tx_cid, blob_index)? {
            return Ok(Some(raw));
        }
        if let Some(ch) = self.challenge_pool.get(tx_cid)
            && let Some((_, raw)) = ch.blobs.get(&blob_index)
        {
            return Ok(Some(raw.clone()));
        }
        if let Some(st) = self.staging.get(tx_cid)
            && let Some((_, _, raw)) = st.blobs.iter().find(|(i, _, _)| *i == blob_index)
        {
            return Ok(Some(raw.clone()));
        }
        if let Some(raw) = self.hot_cache.get(&(*tx_cid, blob_index)) {
            return Ok(Some(raw.clone()));
        }
        Ok(None)
    }

    /// Snapshot an immutable `BlobReadPlan` for an archived blob (`storage_kind == 0` or `1`).
    /// When `lazy_tail_file == true` (e.g. during single-flight sector sealing), disk-backed tail
    /// blobs record the tail file path with ZERO disk I/O under lock; otherwise compressed bytes
    /// (`<= 256 KiB`) are copied eagerly so concurrent tail compaction can never race with `0x72`.
    pub(super) fn prepare_archived_blob_read_plan(
        &self,
        tx_cid: &Hash32,
        blob_index: u16,
        lazy_tail_file: bool,
    ) -> Result<Option<BlobReadPlan>, ArchiveError> {
        let Some(entry) = self.lookup_index(tx_cid, blob_index)? else {
            return Ok(None);
        };
        if entry.storage_kind == STORAGE_KIND_TAIL_ZST {
            let source = if lazy_tail_file
                && let Some(dir) = &self.archive_dir
            {
                TailReadSource::FilePath(Self::tail_path_for_gen(dir, self.tail_gen))
            } else {
                TailReadSource::Bytes(
                    self.read_tail_slice(entry.tail_offset, entry.comp_len as usize)?,
                )
            };
            Ok(Some(BlobReadPlan::TailZst {
                source,
                tail_offset: entry.tail_offset,
                comp_len: entry.comp_len,
                raw_len: entry.raw_len,
                cid: entry.cid,
                chunk_root: entry.chunk_root,
                content_role: entry.content_role,
            }))
        } else {
            let c_start = entry.global_chunk_start.ok_or(ArchiveError::IntegrityMismatch(
                "sealed blob missing global_chunk_start",
            ))?;
            self.prepare_sealed_blob_read_plan(
                c_start,
                entry.num_chunks,
                entry.raw_len,
                entry.cid,
                entry.chunk_root,
                entry.content_role,
            )
            .map(Some)
        }
    }

    /// Read a single permanent blob either from active `archive/tail_<gen:06>.zst` (`storage_kind == 0`)
    /// or via on-the-fly Sloth-256 decode directly from `archive/pack_<P:06>.sealed` (`storage_kind == 1`),
    /// verifying `raw_len`, `SHA256(raw) == cid`, and `chunk_root(raw) == entry.chunk_root`!
    pub fn read_archived_blob(
        &self,
        tx_cid: &Hash32,
        blob_index: u16,
    ) -> Result<Option<Vec<u8>>, ArchiveError> {
        let Some(plan) = self.prepare_archived_blob_read_plan(tx_cid, blob_index, false)? else {
            return Ok(None);
        };
        Ok(Some(Self::execute_blob_read_plan(&plan)?))
    }

    // -----------------------------------------------------------------------
    // Internal Tail Persistence, Index Lookup & Staging Helpers
    // -----------------------------------------------------------------------

    fn insert_challenge_staged(
        &mut self,
        tx_cid: Hash32,
        tx_header: TxHeader,
        target_tx_cid: Hash32,
        decoded: Vec<(u16, ContentBlobRef, Vec<u8>)>,
        will_sign_receipt: bool,
    ) -> Result<(), ArchiveError> {
        // Opportunistically GC expired entries first whenever we have a known chain height.
        if self.last_known_height > 0 {
            let cur_h = self.last_known_height;
            let win = self.last_known_inclusion_window;
            let expired_cids: Vec<Hash32> = self
                .challenge_pool
                .iter()
                .filter_map(|(&cid, e)| {
                    (cur_h > e.tx_header.block_ref.saturating_add(win)).then_some(cid)
                })
                .collect();
            for cid in expired_cids {
                if let Some(removed) = self.challenge_pool.remove(&cid) {
                    self.challenge_pool_bytes = self
                        .challenge_pool_bytes
                        .saturating_sub(removed.raw_bytes_total);
                    self.remove_challenge_staged_from_disk(&cid);
                }
            }
        }

        // Exact idempotent re-push of an already-staged `tx_cid`: ensure durable persistence if
        // upgrading to signed receipt, without double-counting bytes or rejecting honest retries!
        if let Some(existing) = self.challenge_pool.get(&tx_cid) {
            if will_sign_receipt && !existing.has_signed_receipt {
                let mut updated = existing.clone();
                updated.has_signed_receipt = true;
                self.persist_challenge_staged_to_disk(&tx_cid, &updated)?;
                if let Some(slot) = self.challenge_pool.get_mut(&tx_cid) {
                    slot.has_signed_receipt = true;
                }
            }
            return Ok(());
        }

        let mut blob_map = BTreeMap::new();
        let mut raw_bytes_total = 0usize;
        for (idx, r, raw) in decoded {
            raw_bytes_total = raw_bytes_total.saturating_add(raw.len());
            blob_map.insert(idx, (r, raw));
        }

        // Per-sender limits (`R2D-02`):
        // - At most 1 active staged entry per `(sender, seq_num)`
        // - At most 1 active staged entry per `(sender, target_tx_cid)`
        // - At most `MAX_CHALLENGE_POOL_BYTES_PER_SENDER` (`2 MiB`) total per sender
        let mut sender_bytes = 0usize;
        for e in self.challenge_pool.values() {
            if e.tx_header.sender == tx_header.sender {
                if e.tx_header.seq_num == tx_header.seq_num {
                    return Err(ArchiveError::ChallengePoolRejected(
                        "duplicate (sender, seq_num) in challenge_pool",
                    ));
                }
                if e.target_tx_cid == target_tx_cid {
                    return Err(ArchiveError::ChallengePoolRejected(
                        "duplicate (sender, target_tx_cid) in challenge_pool",
                    ));
                }
                sender_bytes = sender_bytes.saturating_add(e.raw_bytes_total);
            }
        }
        if sender_bytes.saturating_add(raw_bytes_total) > MAX_CHALLENGE_POOL_BYTES_PER_SENDER {
            return Err(ArchiveError::ChallengePoolFull);
        }

        // Global cap (`256` entries / `32 MiB`): NEVER evict any `0x02` entry that already has a
        // signed `0x78 DA_RECEIPT` before expiry! Pre-check signed footprint so we don't evict
        // anything if admitting `tx_cid` still wouldn't fit.
        let mut signed_entries = 0usize;
        let mut signed_bytes = 0usize;
        for e in self.challenge_pool.values() {
            if e.has_signed_receipt {
                signed_entries += 1;
                signed_bytes = signed_bytes.saturating_add(e.raw_bytes_total);
            }
        }
        if signed_entries >= MAX_CHALLENGE_POOL_ENTRIES
            || signed_bytes.saturating_add(raw_bytes_total) > MAX_CHALLENGE_POOL_BYTES
        {
            return Err(ArchiveError::ChallengePoolFull);
        }

        while self.challenge_pool.len() >= MAX_CHALLENGE_POOL_ENTRIES
            || self.challenge_pool_bytes.saturating_add(raw_bytes_total) > MAX_CHALLENGE_POOL_BYTES
        {
            let Some(evict_cid) = self
                .challenge_pool
                .iter()
                .filter(|(_, e)| !e.has_signed_receipt)
                .min_by_key(|(cid, e)| (e.tx_header.block_ref, **cid))
                .map(|(&cid, _)| cid)
            else {
                return Err(ArchiveError::ChallengePoolFull);
            };
            if let Some(removed) = self.challenge_pool.remove(&evict_cid) {
                self.challenge_pool_bytes = self
                    .challenge_pool_bytes
                    .saturating_sub(removed.raw_bytes_total);
                self.remove_challenge_staged_from_disk(&evict_cid);
            }
        }

        let entry = ChallengeStagedEntry {
            tx_header,
            target_tx_cid,
            blobs: blob_map,
            raw_bytes_total,
            filed_height: None,
            has_signed_receipt: will_sign_receipt,
        };
        // Durable disk `fsync` STRICTLY BEFORE inserting and before caller signs `0x78`!
        self.persist_challenge_staged_to_disk(&tx_cid, &entry)?;
        self.challenge_pool.insert(tx_cid, entry);
        self.challenge_pool_bytes = self.challenge_pool_bytes.saturating_add(raw_bytes_total);
        Ok(())
    }

    fn persist_blobs_to_tail_atomic(
        &mut self,
        tx_cid: Hash32,
        blobs: &[(u16, ContentBlobRef, Vec<u8>)],
        expire_after_height: Option<u64>,
    ) -> Result<(), ArchiveError> {
        let mut to_write: Vec<(u16, &ContentBlobRef, Vec<u8>)> = Vec::new();
        let mut existing_to_make_permanent: Vec<u16> = Vec::new();
        for (idx, r, raw) in blobs {
            if self.lookup_index(&tx_cid, *idx)?.is_some() {
                if expire_after_height.is_none() {
                    existing_to_make_permanent.push(*idx);
                }
                continue;
            }
            let comp = encode_wire_zstd(raw)?;
            to_write.push((*idx, r, comp));
        }
        if to_write.is_empty() {
            if !existing_to_make_permanent.is_empty() {
                let tx = self
                    .conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)?;
                for idx in existing_to_make_permanent {
                    tx.execute(
                        "UPDATE archive_blobs SET expire_after_height = NULL
                         WHERE tx_cid = ?1 AND blob_index = ?2",
                        params![tx_cid.as_slice(), idx as i64],
                    )?;
                }
                tx.commit()?;
            }
            return Ok(());
        }

        // Append independent Wire Zstd frames to active `archive/tail_<gen:06>.zst` and fsync BEFORE SQLite commit
        let mut written_meta: Vec<(u16, &ContentBlobRef, u64, u32)> =
            Vec::with_capacity(to_write.len());
        if let Some(dir) = &self.archive_dir {
            let tail_p = Self::tail_path_for_gen(dir, self.tail_gen);
            let mut file = OpenOptions::new().create(true).append(true).open(&tail_p)?;
            for (idx, r, comp) in &to_write {
                let offset = file.seek(SeekFrom::End(0))?;
                file.write_all(comp)?;
                written_meta.push((*idx, *r, offset, comp.len() as u32));
            }
            file.sync_all()?;
        } else {
            for (idx, r, comp) in &to_write {
                let offset = self.mem_tail.len() as u64;
                self.mem_tail.extend_from_slice(comp);
                written_meta.push((*idx, *r, offset, comp.len() as u32));
            }
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exp_sql: Option<i64> = expire_after_height.map(|h| h as i64);
        for (idx, r, offset, comp_len) in written_meta {
            let num_chunks = archivable_chunk_count(r.raw_bytes) as u32;
            tx.execute(
                "INSERT OR IGNORE INTO archive_blobs (
                    tx_cid, blob_index, storage_kind, tail_offset, comp_len, raw_len,
                    cid, chunk_root, content_role, global_chunk_start, num_chunks,
                    expire_after_height
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, ?11)",
                params![
                    tx_cid.as_slice(),
                    idx as i64,
                    STORAGE_KIND_TAIL_ZST,
                    offset as i64,
                    comp_len as i64,
                    r.raw_bytes as i64,
                    r.cid.as_slice(),
                    r.chunk_root.as_slice(),
                    r.role as i64,
                    num_chunks as i64,
                    exp_sql,
                ],
            )?;
        }
        for idx in existing_to_make_permanent {
            tx.execute(
                "UPDATE archive_blobs SET expire_after_height = NULL
                 WHERE tx_cid = ?1 AND blob_index = ?2",
                params![tx_cid.as_slice(), idx as i64],
            )?;
        }
        tx.commit()?;
        self.needs_tail_compaction_check = true;
        Ok(())
    }

    fn lookup_index(
        &self,
        tx_cid: &Hash32,
        blob_index: u16,
    ) -> Result<Option<BlobIndexEntry>, ArchiveError> {
        type Row = (i64, i64, i64, i64, Vec<u8>, Vec<u8>, i64, Option<i64>, i64);
        let row: Option<Row> = self
            .conn
            .query_row(
                "SELECT storage_kind, tail_offset, comp_len, raw_len, cid, chunk_root,
                        content_role, global_chunk_start, num_chunks
                 FROM archive_blobs WHERE tx_cid = ?1 AND blob_index = ?2",
                params![tx_cid.as_slice(), blob_index as i64],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                    ))
                },
            )
            .optional()?;
        let Some((kind, off, clen, rlen, cid, croot, role, gstart, nchunks)) = row else {
            return Ok(None);
        };
        Ok(Some(BlobIndexEntry {
            storage_kind: kind,
            tail_offset: off as u64,
            comp_len: clen as u32,
            raw_len: rlen as u32,
            cid: cid.try_into().unwrap_or([0u8; 32]),
            chunk_root: croot.try_into().unwrap_or([0u8; 32]),
            content_role: role as u8,
            global_chunk_start: gstart.map(|v| v as u64),
            num_chunks: nchunks as u32,
        }))
    }

    fn insert_staging(
        &mut self,
        tx_cid: Hash32,
        tx_header: TxHeader,
        blobs: Vec<(u16, ContentBlobRef, Vec<u8>)>,
        now: Instant,
    ) {
        self.purge_expired_staging(now);
        if let Some(old) = self.staging.remove(&tx_cid) {
            self.staging_bytes = self.staging_bytes.saturating_sub(old.raw_bytes_total);
            self.staging_order.retain(|cid| cid != &tx_cid);
        }
        let raw_bytes_total: usize = blobs.iter().map(|(_, _, b)| b.len()).sum();
        self.staging.insert(
            tx_cid,
            StagedTxEntry {
                tx_header,
                blobs,
                raw_bytes_total,
                staged_at: now,
            },
        );
        self.staging_order.push_back(tx_cid);
        self.staging_bytes = self.staging_bytes.saturating_add(raw_bytes_total);
        while self.staging_bytes > self.staging_max_bytes {
            let Some(oldest) = self.staging_order.pop_front() else {
                break;
            };
            if let Some(removed) = self.staging.remove(&oldest) {
                self.staging_bytes = self.staging_bytes.saturating_sub(removed.raw_bytes_total);
            }
        }
    }

    fn purge_expired_staging(&mut self, now: Instant) {
        let ttl = self.staging_ttl;
        let expired: Vec<Hash32> = self
            .staging
            .iter()
            .filter(|(_, e)| now.saturating_duration_since(e.staged_at) > ttl)
            .map(|(&cid, _)| cid)
            .collect();
        if !expired.is_empty() {
            for cid in expired {
                if let Some(removed) = self.staging.remove(&cid) {
                    self.staging_bytes = self.staging_bytes.saturating_sub(removed.raw_bytes_total);
                }
            }
            self.staging_order
                .retain(|cid| self.staging.contains_key(cid));
        }
    }
}

/// Sign a canonical `0x78 DA_RECEIPT` using `DOMAIN_DA_RECEIPT_V1`.
pub fn sign_da_receipt(
    tx_cid: Hash32,
    manifest_hash: Hash32,
    archive_node_id: NodeId,
    keypair: &AuthKeypair,
    network: Network,
    chain_context_hash: &Hash32,
) -> DaReceipt {
    let mut receipt = DaReceipt {
        tx_cid,
        manifest_hash,
        archive_node_id,
        sig: AuthSig {
            alg_id: keypair.alg_id(),
            sig_bytes: Vec::new(),
        },
    };
    let digest = receipt.sign_digest(network, chain_context_hash);
    receipt.sig = keypair
        .sign_deterministic(&digest)
        .expect("sign da receipt");
    receipt
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Instant;

    use lemmarium_crypto::{AuthKeypair, AuthSig, SIG_ALG_ED25519, sha256};
    use lemmarium_protocol::merkle::chunk_root;
    use lemmarium_protocol::types::{
        ArchivableItem, ContentBlobRef, DaPushSource, Network, TxHeader, TxPayloadHead,
    };

    use crate::archive::{
        ArchiveDaStore, ArchiveError, DEFAULT_HOT_CACHE_MAX_BYTES, MAX_CHALLENGE_POOL_ENTRIES,
        decode_wire_zstd, encode_wire_zstd,
    };

    fn dummy_challenge_push(block_ref: u64, tag: u64, raw: &[u8]) -> DaPushSource {
        let z = encode_wire_zstd(raw).unwrap();
        let bref = ContentBlobRef {
            role: 5,
            cid: sha256(raw),
            raw_bytes: raw.len() as u32,
            chunk_root: chunk_root(raw).unwrap(),
        };
        let hdr = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: [0x11; 32],
            sender: [0x22; 32],
            sender_pubkey_opt: None,
            seq_num: tag,
            block_ref,
            payload_head: TxPayloadHead::ProofChallenge {
                challenge_kind: 3,
                target_tx_cid: sha256(&tag.to_be_bytes()),
                foundation: "mathlib-v4.36.0".into(),
                max_bond_lemma: 1_000_000_000,
                max_fee_lemma: 10_000_000,
                content_manifest: vec![bref],
            },
            sig: AuthSig {
                alg_id: SIG_ALG_ED25519,
                sig_bytes: vec![0u8; 64],
            },
        };
        DaPushSource {
            tx_header: hdr,
            blobs: vec![(0, z)],
        }
    }

    #[test]
    fn decode_wire_zstd_enforces_single_frame_exact_eof_and_size_caps() {
        let a = b"theorem foo : 1 + 1 = 2 := rfl\n";
        let b = b"theorem bar : True := trivial\n";
        let za = encode_wire_zstd(a).unwrap();
        let zb = encode_wire_zstd(b).unwrap();

        // Valid single frame succeeds
        assert_eq!(decode_wire_zstd(&za, a.len()).unwrap(), a);

        // Concatenated two-frame Zstd stream MUST fail (`P3D-16`)
        let mut concat = za.clone();
        concat.extend_from_slice(&zb);
        assert!(matches!(
            decode_wire_zstd(&concat, 4096),
            Err(ArchiveError::Zstd(_))
        ));

        // Single valid frame with 1 trailing garbage byte MUST fail (`P3D-16`)
        let mut trailing = za.clone();
        trailing.push(0xFF);
        assert!(matches!(
            decode_wire_zstd(&trailing, 4096),
            Err(ArchiveError::Zstd(_))
        ));

        // Oversized payload exceeding `max_raw_bytes` MUST return `PayloadTooLarge`
        assert!(matches!(
            decode_wire_zstd(&za, a.len() - 1),
            Err(ArchiveError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn validate_da_push_blobs_rejects_oversized_role_claims_before_decompression() {
        let raw = b"def x := 1\n";
        let z = encode_wire_zstd(raw).unwrap();
        // Claim a 2 GiB zip-bomb `raw_bytes` on role=1 -> immediately rejected with PayloadTooLarge!
        let bad_push = DaPushSource {
            tx_header: TxHeader {
                version: 1,
                network: Network::Devnet,
                chain_context_hash: [0x11; 32],
                sender: [0x22; 32],
                sender_pubkey_opt: None,
                seq_num: 1,
                block_ref: 0,
                payload_head: TxPayloadHead::ProofSubmit {
                    module_name: "U_1122334455667788.ZipBomb".into(),
                    foundation: "mathlib-v4.36.0".into(),
                    deps_lock: BTreeMap::new(),
                    compute_units: 1,
                    priority_tip_lemma: 0,
                    tags: vec![],
                    goal_close: None,
                    content_manifest: vec![ContentBlobRef {
                        role: 1,
                        cid: sha256(raw),
                        raw_bytes: u32::MAX,
                        chunk_root: chunk_root(raw).unwrap(),
                    }],
                },
                sig: AuthSig {
                    alg_id: SIG_ALG_ED25519,
                    sig_bytes: vec![0u8; 64],
                },
            },
            blobs: vec![(0, z.clone())],
        };
        assert!(matches!(
            ArchiveDaStore::validate_da_push_blobs(&bad_push),
            Err(ArchiveError::PayloadTooLarge { .. })
        ));

        // Role=2 (goal statement) strictly capped at 32 KiB (`32_768`)
        let bad_role2 = DaPushSource {
            tx_header: TxHeader {
                version: 1,
                network: Network::Devnet,
                chain_context_hash: [0x11; 32],
                sender: [0x22; 32],
                sender_pubkey_opt: None,
                seq_num: 2,
                block_ref: 0,
                payload_head: TxPayloadHead::GoalCreate {
                    goal_id: "g-big".into(),
                    title: "Big".into(),
                    foundation: "mathlib-v4.36.0".into(),
                    deps_lock: BTreeMap::new(),
                    initial_escrow_lemma: 1_000_000_000,
                    compute_units: 1,
                    priority_tip_lemma: 0,
                    content_manifest: vec![ContentBlobRef {
                        role: 2,
                        cid: sha256(raw),
                        raw_bytes: 32_769,
                        chunk_root: chunk_root(raw).unwrap(),
                    }],
                },
                sig: AuthSig {
                    alg_id: SIG_ALG_ED25519,
                    sig_bytes: vec![0u8; 64],
                },
            },
            blobs: vec![(0, z)],
        };
        assert!(matches!(
            ArchiveDaStore::validate_da_push_blobs(&bad_role2),
            Err(ArchiveError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn serve_want_source_propagates_corruption_and_challenge_pool_caps_and_prunes() {
        // 1. Corrupt in-memory tail -> `serve_want_source` MUST return `Err(...)`, NOT `Evicted` (`P3D-16`)!
        let mut arch = ArchiveDaStore::open_in_memory(true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();
        let raw = [0x55u8; 4096];
        let item = ArchivableItem {
            tx_cid: sha256(b"corrupt-me"),
            blob_index: 0,
            content_role: 1,
            raw_bytes: raw.len() as u32,
            chunk_root: chunk_root(&raw).unwrap(),
        };
        arch.store_verified_archivable_blob(&item, &raw).unwrap();
        // Corrupt the stored tail bytes directly
        arch.mem_tail[0] ^= 0xFF;
        assert!(
            arch.serve_want_source(&item.tx_cid, 0, true).is_err(),
            "disk/integrity error MUST propagate from serve_want_source instead of returning Evicted!"
        );

        // 2. Hard cap on `challenge_pool` + non-archive expiry pruning (`P3D-13`)
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x77; 32]).unwrap();
        let nid = kp.public_key().derive_node_id();
        let ctx = [0x11; 32];
        let mut witness = ArchiveDaStore::open_in_memory(false, 0).unwrap();
        let ev = b"counterexample evidence bytes";
        let oldest_push = dummy_challenge_push(1, 0, ev);
        let oldest_cid = oldest_push.tx_header.tx_cid();
        witness
            .ingest_da_push(&oldest_push, Network::Devnet, &ctx, nid, &kp, Instant::now())
            .unwrap();
        for i in 1..=(MAX_CHALLENGE_POOL_ENTRIES as u64 + 10) {
            let p = dummy_challenge_push(10 + i, i, ev);
            witness
                .ingest_da_push(&p, Network::Devnet, &ctx, nid, &kp, Instant::now())
                .unwrap();
        }
        assert!(
            witness.challenge_pool_len() <= MAX_CHALLENGE_POOL_ENTRIES,
            "challenge_pool MUST enforce MAX_CHALLENGE_POOL_ENTRIES cap"
        );
        assert!(
            witness.read_raw_blob_any_tier(&oldest_cid, 0).unwrap().is_none(),
            "oldest block_ref challenge must be evicted first on overflow"
        );

        // Mark one challenge filed on a non-archive node, then advance past `block_ref + window`:
        // it MUST be pruned regardless of `is_archive == false`!
        let sample_cid = *witness.challenge_pool.keys().next().unwrap();
        let sample_ref = witness.challenge_pool[&sample_cid].tx_header.block_ref;
        witness
            .on_block_committed(sample_ref + 1, 10, &[sample_cid])
            .unwrap();
        witness
            .on_block_committed(sample_ref + 1000, 10, &[])
            .unwrap();
        assert_eq!(
            witness.challenge_pool_len(),
            0,
            "expired challenges MUST be pruned on non-archive nodes too!"
        );
        assert_eq!(witness.challenge_pool_bytes(), 0);
    }

    #[test]
    fn challenge_0x02_survives_disk_reopen_and_resists_eviction_dos() {
        use crate::archive::{DaPushOutcome, MAX_RAW_BLOB_BYTES};

        let tmp = std::env::temp_dir().join(format!(
            "lemmarium_archive_r2d02_unit_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp).unwrap();

        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x88; 32]).unwrap();
        let nid = kp.public_key().derive_node_id();
        let ctx = [0x11; 32];

        let make_push = |sender: [u8; 32],
                         block_ref: u64,
                         seq_num: u64,
                         target: [u8; 32],
                         raw: &[u8]|
         -> DaPushSource {
            let z = encode_wire_zstd(raw).unwrap();
            let bref = ContentBlobRef {
                role: 5,
                cid: sha256(raw),
                raw_bytes: raw.len() as u32,
                chunk_root: chunk_root(raw).unwrap(),
            };
            let hdr = TxHeader {
                version: 1,
                network: Network::Devnet,
                chain_context_hash: ctx,
                sender,
                sender_pubkey_opt: None,
                seq_num,
                block_ref,
                payload_head: TxPayloadHead::ProofChallenge {
                    challenge_kind: 3,
                    target_tx_cid: target,
                    foundation: "mathlib-v4.36.0".into(),
                    max_bond_lemma: 1_000_000_000,
                    max_fee_lemma: 10_000_000,
                    content_manifest: vec![bref],
                },
                sig: AuthSig {
                    alg_id: SIG_ALG_ED25519,
                    sig_bytes: vec![0u8; 64],
                },
            };
            DaPushSource {
                tx_header: hdr,
                blobs: vec![(0, z)],
            }
        };

        let honest_sender = [0x01; 32];
        let honest_target = sha256(b"honest-target");
        let honest_raw = vec![0xABu8; 64 * 1024];
        let honest_push = make_push(honest_sender, 10, 1, honest_target, &honest_raw);
        let honest_cid = honest_push.tx_header.tx_cid();

        // (a) Push honest 0x02 to disk-backed archive -> signs 0x78 -> drop & reopen -> MUST survive!
        {
            let mut arch =
                ArchiveDaStore::open(&tmp, true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();
            let out = arch
                .ingest_da_push(&honest_push, Network::Devnet, &ctx, nid, &kp, Instant::now())
                .unwrap();
            assert!(matches!(out, DaPushOutcome::SignedReceipt(_)));
            assert!(
                tmp.join("archive")
                    .join("challenge_staging")
                    .join(format!("{}.cbor", hex::encode(honest_cid)))
                    .exists(),
                "0x02 challenge MUST be durably persisted in challenge_staging/ before signing 0x78"
            );
        }

        let mut arch = ArchiveDaStore::open(&tmp, true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();
        assert_eq!(
            arch.read_raw_blob_any_tier(&honest_cid, 0).unwrap(),
            Some(honest_raw.clone()),
            "signed 0x02 MUST survive ArchiveDaStore restart/reopen from disk!"
        );

        // Per-sender duplicate `(sender, seq_num)` and `(sender, target_tx_cid)` MUST be rejected!
        let dup_seq = make_push(honest_sender, 10, 1, sha256(b"other-target"), b"other-ev");
        assert!(matches!(
            arch.ingest_da_push(&dup_seq, Network::Devnet, &ctx, nid, &kp, Instant::now()),
            Err(ArchiveError::ChallengePoolRejected(_))
        ));
        let dup_target = make_push(honest_sender, 10, 2, honest_target, b"other-ev-2");
        assert!(matches!(
            arch.ingest_da_push(&dup_target, Network::Devnet, &ctx, nid, &kp, Instant::now()),
            Err(ArchiveError::ChallengePoolRejected(_))
        ));

        // (b) 129 attacker 0x02 pushes (256 KiB each) from ONE wallet hit the 2 MiB per-sender cap
        //     and CANNOT evict the honest signed 0x02!
        let attacker_wallet = [0xEE; 32];
        let mut big_blob = vec![0x5Au8; MAX_RAW_BLOB_BYTES];
        let mut single_wallet_accepted = 0usize;
        let mut single_wallet_rejected = 0usize;
        for i in 1..=129u64 {
            big_blob[0..8].copy_from_slice(&i.to_be_bytes());
            let p = make_push(
                attacker_wallet,
                11,
                i,
                sha256(&[b"att-1-".as_slice(), &i.to_be_bytes()].concat()),
                &big_blob,
            );
            match arch.ingest_da_push(&p, Network::Devnet, &ctx, nid, &kp, Instant::now()) {
                Ok(DaPushOutcome::SignedReceipt(_)) => single_wallet_accepted += 1,
                Err(ArchiveError::ChallengePoolFull) => single_wallet_rejected += 1,
                other => panic!("unexpected result on single-wallet flood: {other:?}"),
            }
        }
        assert_eq!(single_wallet_accepted, 8, "2 MiB / 256 KiB = 8 per-sender cap");
        assert_eq!(single_wallet_rejected, 121);
        assert_eq!(
            arch.read_raw_blob_any_tier(&honest_cid, 0).unwrap(),
            Some(honest_raw.clone()),
            "129 attacker pushes from one wallet MUST NOT evict honest signed 0x02!"
        );

        // (c) Even 129 attacker 0x02 pushes from 129 DISTINCT wallets (> 32 MiB global cap)
        //     MUST reject with ChallengePoolFull and NEVER evict the honest signed 0x02!
        let mut multi_wallet_rejected = 0usize;
        for i in 1..=129u64 {
            let mut sybil_wallet = [0u8; 32];
            sybil_wallet[0..8].copy_from_slice(&i.to_be_bytes());
            sybil_wallet[8] = 0xCC;
            big_blob[0..8].copy_from_slice(&(1000 + i).to_be_bytes());
            let p = make_push(
                sybil_wallet,
                12,
                1,
                sha256(&[b"sybil-".as_slice(), &i.to_be_bytes()].concat()),
                &big_blob,
            );
            if matches!(
                arch.ingest_da_push(&p, Network::Devnet, &ctx, nid, &kp, Instant::now()),
                Err(ArchiveError::ChallengePoolFull)
            ) {
                multi_wallet_rejected += 1;
            }
        }
        assert!(
            multi_wallet_rejected > 0,
            "32 MiB global cap MUST reject overflow instead of evicting signed 0x02!"
        );
        assert_eq!(
            arch.read_raw_blob_any_tier(&honest_cid, 0).unwrap(),
            Some(honest_raw),
            "honest signed 0x02 MUST NEVER be evicted before expiry!"
        );

        // (d) Once local_head > block_ref + window, expired 0x02 entries are GC'd from RAM & disk!
        arch.on_block_committed(50, 15, &[]).unwrap();
        assert_eq!(arch.challenge_pool_len(), 0);
        assert_eq!(arch.challenge_pool_bytes(), 0);
        assert!(
            !tmp.join("archive")
                .join("challenge_staging")
                .join(format!("{}.cbor", hex::encode(honest_cid)))
                .exists(),
            "expired 0x02 staging file MUST be deleted from disk on GC!"
        );

        drop(arch);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn gossip_converged_uncommitted_blob_expires_while_committed_and_promoted_survive() {
        let mut arch = ArchiveDaStore::open_in_memory(true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();

        let make_item = |label: &[u8], fill: u8, len: usize| -> (ArchivableItem, Vec<u8>) {
            let mut raw = vec![fill; len];
            raw[..label.len().min(len)].copy_from_slice(&label[..label.len().min(len)]);
            let item = ArchivableItem {
                tx_cid: sha256(label),
                blob_index: 0,
                content_role: 1,
                raw_bytes: raw.len() as u32,
                chunk_root: chunk_root(&raw).unwrap(),
            };
            (item, raw)
        };

        let (orphan_item, orphan_raw) = make_item(b"r3d04-uncommitted-orphan", 0xA1, 4096);
        let (committed_item, committed_raw) = make_item(b"r3d04-committed-backfill", 0xB2, 2048);
        let (later_included_item, later_included_raw) =
            make_item(b"r3d04-later-included", 0xC3, 2048);
        let (backfill_promoted_item, backfill_promoted_raw) =
            make_item(b"r3d04-backfill-promoted", 0xD4, 2048);

        // 1. Store uncommitted gossip-converged orphan with `expire_after_height = Some(25)`
        arch.store_verified_archivable_blob_with_expiry(&orphan_item, &orphan_raw, Some(25))
            .unwrap();
        // 2. Store committed backfill blob with `None` (permanent)
        arch.store_verified_archivable_blob(&committed_item, &committed_raw)
            .unwrap();
        // 3. Store uncommitted gossip-converged blob that will later be included in ArchivableList
        arch.store_verified_archivable_blob_with_expiry(
            &later_included_item,
            &later_included_raw,
            Some(25),
        )
        .unwrap();
        // 4. Store uncommitted gossip-converged blob later backfilled with `expire_after_height = None`
        arch.store_verified_archivable_blob_with_expiry(
            &backfill_promoted_item,
            &backfill_promoted_raw,
            Some(25),
        )
        .unwrap();
        let tail_before_gc = arch.tail_zst_bytes();

        // At height 25 (`local_head == expire_after_height`), nothing has expired yet!
        assert!(!arch.has_expired_tail_orphans(25));
        assert_eq!(
            arch.compact_tail_at_height(25, 0, |_, _| None).unwrap(),
            (0, 0)
        );
        assert!(arch.has_archived_blob(&orphan_item.tx_cid, 0));

        // Calling `store_verified_archivable_blob_with_expiry(..., None)` on an already-present
        // expiring row MUST clear `expire_after_height = NULL` without duplicating tail bytes!
        arch.store_verified_archivable_blob_with_expiry(
            &backfill_promoted_item,
            &backfill_promoted_raw,
            None,
        )
        .unwrap();
        assert_eq!(
            arch.tail_zst_bytes(),
            tail_before_gc,
            "promoting existing row to permanent MUST NOT append duplicate tail bytes"
        );

        // At height 26 (`local_head > 25`), `orphan_item` is unincluded and MUST be reclaimed,
        // while `later_included_item` (present in lookup_span), `committed_item` (`None`), and
        // `backfill_promoted_item` (expiry cleared to `NULL`) MUST ALL survive!
        assert!(arch.has_expired_tail_orphans(26));
        let (promoted, dropped) = arch
            .compact_tail_at_height(26, 0, |cid, bi| {
                (*cid == later_included_item.tx_cid && bi == 0).then_some((0, 1))
            })
            .unwrap();
        assert_eq!(promoted, 0);
        assert_eq!(
            dropped, 1,
            "ONLY the unincluded expired gossip-converged orphan MUST be dropped!"
        );
        assert!(
            !arch.has_archived_blob(&orphan_item.tx_cid, 0),
            "expired gossip-converged orphan MUST be deleted from archive_blobs"
        );
        assert_eq!(
            arch.read_archived_blob(&orphan_item.tx_cid, 0).unwrap(),
            None
        );
        assert!(
            arch.tail_zst_bytes() < tail_before_gc,
            "tail bytes MUST shrink after reclaiming expired gossip-converged orphan"
        );

        // All 3 permanent/committed items MUST remain intact with `expire_after_height = NULL`
        assert!(!arch.has_expired_tail_orphans(100));
        assert_eq!(
            arch.compact_tail_at_height(100, 0, |_, _| None).unwrap(),
            (0, 0),
            "committed, lookup_span-cleared, and backfill-promoted blobs MUST survive future GC"
        );
        assert_eq!(
            arch.read_archived_blob(&committed_item.tx_cid, 0).unwrap(),
            Some(committed_raw)
        );
        assert_eq!(
            arch.read_archived_blob(&later_included_item.tx_cid, 0)
                .unwrap(),
            Some(later_included_raw)
        );
        assert_eq!(
            arch.read_archived_blob(&backfill_promoted_item.tx_cid, 0)
                .unwrap(),
            Some(backfill_promoted_raw)
        );
    }
}
