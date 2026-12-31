//! Multi-tier blob lookup (`0x72 WANT_SOURCE`), bounded hot LRU cache, and SQLite archive index
//! queries (`SPEC-03 §2.1 #2 & §3.1`, `R2D-05`).

use lemmarium_crypto::Hash32;
use lemmarium_protocol::types::SourceResponse;
use rusqlite::{OptionalExtension, params};

use super::super::{
    ArchiveDaStore, ArchiveError, BlobReadPlan, MAX_WIRE_ZSTD_BYTES, STORAGE_KIND_TAIL_ZST,
    TailReadSource, encode_wire_zstd,
};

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
pub(super) struct BlobIndexEntry {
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

    /// Check whether `(tx_cid, blob_index)` is permanently persisted (either in `tail_<gen>.zst` or `pack_*.sealed`).
    pub fn has_archived_blob(&self, tx_cid: &Hash32, blob_index: u16) -> bool {
        self.lookup_index(tx_cid, blob_index).ok().flatten().is_some()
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
    pub(in crate::archive) fn prepare_archived_blob_read_plan(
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

    pub(super) fn lookup_index(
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
}
