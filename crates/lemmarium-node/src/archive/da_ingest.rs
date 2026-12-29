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
    ArchiveDaStore, ArchiveError, ChallengeStagedEntry, STORAGE_KIND_TAIL_ZST, StagedTxEntry,
    archivable_chunk_count, decode_wire_zstd, encode_wire_zstd,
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
        }
    }

    /// Validate `0x77 DA_PUSH_SOURCE` manifest completeness, streaming Zstd decompression,
    /// `SHA256 == cid`, `raw_bytes`, and `chunk_root` (`SPEC-03 §2.1 #1`).
    pub fn validate_da_push_blobs(
        push: &DaPushSource,
    ) -> Result<Vec<(u16, ContentBlobRef, Vec<u8>)>, ArchiveError> {
        let manifest = push.tx_header.payload_head.content_manifest();
        if manifest.is_empty() {
            return Err(ArchiveError::IntegrityMismatch(
                "0x77 tx_header has empty content_manifest",
            ));
        }
        if push.blobs.len() != manifest.len() {
            return Err(ArchiveError::IntegrityMismatch(
                "0x77 blobs len != content_manifest len",
            ));
        }
        let mut seen = BTreeSet::new();
        let mut decoded = Vec::with_capacity(manifest.len());
        for (idx, zstd_bytes) in &push.blobs {
            let i = *idx as usize;
            if i >= manifest.len() || !seen.insert(*idx) {
                return Err(ArchiveError::IntegrityMismatch(
                    "0x77 blob_index out of bounds or duplicate",
                ));
            }
            let blob_ref = &manifest[i];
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
        let tx_cid = push.tx_header.tx_cid();

        // Branch 1: `0x02 PROOF_CHALLENGE` (`role = 5`) fast evidence staging (`SPEC-03 §2.1 #2`)
        if matches!(
            push.tx_header.payload_head,
            TxPayloadHead::ProofChallenge { .. }
        ) {
            if decoded.iter().any(|(_, r, _)| r.role != 5) {
                return Err(ArchiveError::IntegrityMismatch(
                    "0x02 challenge evidence must have role == 5",
                ));
            }
            let mut blob_map = BTreeMap::new();
            for (idx, r, raw) in decoded {
                blob_map.insert(idx, (r, raw));
            }
            self.challenge_pool.insert(
                tx_cid,
                ChallengeStagedEntry {
                    tx_header: push.tx_header.clone(),
                    blobs: blob_map,
                    filed_height: None,
                },
            );
            if self.is_archive {
                let receipt = sign_da_receipt(
                    tx_cid,
                    push.tx_header.manifest_hash(),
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

        // Archive node: if `0x80` already confirmed, persist atomically to `tail.zst` & sign `0x78`!
        if self.confirmed_cids.contains(&tx_cid) {
            self.persist_blobs_to_tail_atomic(tx_cid, &decoded)?;
            let receipt = sign_da_receipt(
                tx_cid,
                push.tx_header.manifest_hash(),
                my_node_id,
                my_keypair,
                network,
                chain_context_hash,
            );
            return Ok(DaPushOutcome::SignedReceipt(receipt));
        }

        // Otherwise stage in bounded `32 MiB` / `300 s` LRU pool awaiting out-of-order `0x80`!
        self.insert_staging(tx_cid, push.tx_header.clone(), decoded, now);
        Ok(DaPushOutcome::StagedWaitingConfirm)
    }

    /// Called when a valid `0x80 COMMITTEE_CONFIRM` arrives (or a block commits `tx_cid` in `0x11`).
    /// If `tx_cid` was previously staged by an out-of-order `0x77`, atomically promotes it to
    /// `tail.zst` and returns a signed `0x78 DA_RECEIPT`!
    pub fn on_committee_confirm_arrived(
        &mut self,
        tx_cid: Hash32,
        network: Network,
        chain_context_hash: &Hash32,
        my_node_id: NodeId,
        my_keypair: &AuthKeypair,
        now: Instant,
    ) -> Result<Option<DaReceipt>, ArchiveError> {
        self.confirmed_cids.insert(tx_cid);
        self.purge_expired_staging(now);
        if !self.is_archive {
            return Ok(None);
        }
        let Some(staged) = self.staging.remove(&tx_cid) else {
            return Ok(None);
        };
        self.staging_bytes = self.staging_bytes.saturating_sub(staged.raw_bytes_total);
        self.persist_blobs_to_tail_atomic(tx_cid, &staged.blobs)?;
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

    /// Promote a `0x02` challenge's `role = 5` evidence from staging into `tail.zst` when
    /// `Block[filed_height]` commits, and prune expired unfiled challenges (`local_head > block_ref + window`).
    pub fn on_block_committed(
        &mut self,
        height: u64,
        tx_inclusion_window_blocks: u64,
        filed_dispute_tx_cids: &[Hash32],
    ) -> Result<(), ArchiveError> {
        for cid in filed_dispute_tx_cids {
            if let Some(entry) = self.challenge_pool.get_mut(cid) {
                entry.filed_height = Some(height);
                if self.is_archive {
                    let blobs: Vec<(u16, ContentBlobRef, Vec<u8>)> = entry
                        .blobs
                        .iter()
                        .map(|(&idx, (r, raw))| (idx, r.clone(), raw.clone()))
                        .collect();
                    self.persist_blobs_to_tail_atomic(*cid, &blobs)?;
                }
            }
        }
        // Height-bounded cleanup (`SPEC-03 §2.1 #2`): prune unfiled challenges strictly past window
        self.challenge_pool.retain(|_, entry| {
            if entry.filed_height.is_some() {
                !self.is_archive // archive already promoted to permanent store; non-archive keeps until resolved
            } else {
                height <= entry.tx_header.block_ref.saturating_add(tx_inclusion_window_blocks)
            }
        });
        Ok(())
    }

    /// Persist a single verified raw blob directly into `tail.zst`
    /// (used by late-joining Archive nodes backfilling `ArchivableList` via `0x72/0x73`).
    pub fn store_verified_archivable_blob(
        &mut self,
        item: &ArchivableItem,
        raw: &[u8],
    ) -> Result<(), ArchiveError> {
        if raw.len() != item.raw_bytes as usize {
            return Err(ArchiveError::IntegrityMismatch("backfill raw_bytes mismatch"));
        }
        let computed_root = chunk_root(raw)
            .map_err(|_| ArchiveError::IntegrityMismatch("backfill chunk_root failed"))?;
        if computed_root != item.chunk_root {
            return Err(ArchiveError::IntegrityMismatch("backfill chunk_root mismatch"));
        }
        let blob_ref = ContentBlobRef {
            role: item.content_role,
            cid: sha256(raw),
            raw_bytes: item.raw_bytes,
            chunk_root: item.chunk_root,
        };
        self.persist_blobs_to_tail_atomic(
            item.tx_cid,
            &[(item.blob_index, blob_ref, raw.to_vec())],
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

    /// Serve `0x72 WANT_SOURCE` enforcing the exact `SPEC-03 §2.1 #2` two-level miss contract:
    /// - Found locally (in `tail.zst` OR decoded on-the-fly from `pack_*.sealed`!) ->
    ///   `SourceLookupOutcome::Hit(SourceResponse { blob_zstd: Some(wire_zstd) })`
    /// - Evicted hot node (known in `ArchivableList`) ->
    ///   `SourceLookupOutcome::Evicted(SourceResponse { blob_zstd: None })`
    /// - Unknown index -> `SourceLookupOutcome::NotFound` (`0x01`)
    pub fn serve_want_source(
        &self,
        tx_cid: &Hash32,
        blob_index: u16,
        known_in_archivable_index: bool,
    ) -> Result<SourceLookupOutcome, ArchiveError> {
        if let Ok(Some(raw)) = self.read_raw_blob_any_tier(tx_cid, blob_index) {
            let wire_zstd = encode_wire_zstd(&raw)?;
            return Ok(SourceLookupOutcome::Hit(SourceResponse {
                tx_cid: *tx_cid,
                blob_index,
                blob_zstd: Some(wire_zstd),
            }));
        }
        if known_in_archivable_index {
            return Ok(SourceLookupOutcome::Evicted(SourceResponse {
                tx_cid: *tx_cid,
                blob_index,
                blob_zstd: None,
            }));
        }
        Ok(SourceLookupOutcome::NotFound)
    }

    /// Read raw blob bytes from permanent Archive store (`tail.zst` or on-the-fly Sloth decode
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

    /// Read a single permanent blob either from active `archive/tail.zst` (`storage_kind == 0`)
    /// or via on-the-fly Sloth-256 decode directly from `archive/pack_<P:06>.sealed` (`storage_kind == 1`),
    /// verifying `raw_len`, `SHA256(raw) == cid`, and `chunk_root(raw) == entry.chunk_root`!
    pub fn read_archived_blob(
        &self,
        tx_cid: &Hash32,
        blob_index: u16,
    ) -> Result<Option<Vec<u8>>, ArchiveError> {
        let Some(entry) = self.lookup_index(tx_cid, blob_index)? else {
            return Ok(None);
        };
        let raw = if entry.storage_kind == STORAGE_KIND_TAIL_ZST {
            let comp = self.read_tail_slice(entry.tail_offset, entry.comp_len as usize)?;
            decode_wire_zstd(&comp, entry.raw_len as usize)?
        } else {
            let c_start = entry.global_chunk_start.ok_or(ArchiveError::IntegrityMismatch(
                "sealed blob missing global_chunk_start",
            ))?;
            self.decode_blob_from_sealed_packs(c_start, entry.num_chunks, entry.raw_len as usize)?
        };
        if raw.len() != entry.raw_len as usize
            || sha256(&raw) != entry.cid
            || chunk_root(&raw).ok() != Some(entry.chunk_root)
            || entry.content_role == 0
        {
            return Err(ArchiveError::IntegrityMismatch(
                "archived blob corrupted on disk",
            ));
        }
        Ok(Some(raw))
    }

    // -----------------------------------------------------------------------
    // Internal Tail Persistence, Index Lookup & Staging Helpers
    // -----------------------------------------------------------------------

    fn persist_blobs_to_tail_atomic(
        &mut self,
        tx_cid: Hash32,
        blobs: &[(u16, ContentBlobRef, Vec<u8>)],
    ) -> Result<(), ArchiveError> {
        let mut to_write: Vec<(u16, &ContentBlobRef, Vec<u8>)> = Vec::new();
        for (idx, r, raw) in blobs {
            if self.lookup_index(&tx_cid, *idx)?.is_some() {
                continue;
            }
            let comp = encode_wire_zstd(raw)?;
            to_write.push((*idx, r, comp));
        }
        if to_write.is_empty() {
            return Ok(());
        }

        // Append independent Wire Zstd frames to `archive/tail.zst` and fsync BEFORE SQLite commit
        let mut written_meta: Vec<(u16, &ContentBlobRef, u64, u32)> =
            Vec::with_capacity(to_write.len());
        if let Some(dir) = &self.archive_dir {
            let tail_p = Self::tail_path(dir);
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
        for (idx, r, offset, comp_len) in written_meta {
            let num_chunks = archivable_chunk_count(r.raw_bytes) as u32;
            tx.execute(
                "INSERT OR IGNORE INTO archive_blobs (
                    tx_cid, blob_index, storage_kind, tail_offset, comp_len, raw_len,
                    cid, chunk_root, content_role, global_chunk_start, num_chunks
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10)",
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
                ],
            )?;
        }
        tx.commit()?;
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
        for cid in expired {
            if let Some(removed) = self.staging.remove(&cid) {
                self.staging_bytes = self.staging_bytes.saturating_sub(removed.raw_bytes_total);
            }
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
