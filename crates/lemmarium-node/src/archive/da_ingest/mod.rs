//! Archive DA `0x77` ingress, out-of-order staging pool, hot LRU cache, `0x78` DA receipt signing,
//! and multi-tier blob lookup (`SPEC-03 §2.1 & §3.1`).

mod challenge_pool;
mod lookup;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::time::Instant;

use lemmarium_crypto::{AuthKeypair, AuthSig, Hash32, NodeId, sha256};
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::types::{
    ArchivableItem, ContentBlobRef, DaPushSource, DaReceipt, Network, TxHeader, TxPayloadHead,
};
use rusqlite::{TransactionBehavior, params};

use super::{
    ArchiveDaStore, ArchiveError, MAX_GOAL_STMT_RAW_BYTES, MAX_RAW_BLOB_BYTES,
    MAX_TX_TOTAL_RAW_BYTES, MAX_WIRE_ZSTD_BYTES, STORAGE_KIND_TAIL_ZST, StagedTxEntry,
    archivable_chunk_count, decode_wire_zstd, encode_wire_zstd,
};

pub use lookup::{SourceLookupOutcome, SourceLookupPlan};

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

impl ArchiveDaStore {
    /// Immediately evict a staged `0x77` entry when `0x81 COMMITTEE_REJECT` confirms the tx failed.
    pub fn discard_staging(&mut self, tx_cid: &Hash32) {
        if let Some(staged) = self.staging.remove(tx_cid) {
            self.staging_bytes = self.staging_bytes.saturating_sub(staged.raw_bytes_total);
            self.staging_order.retain(|cid| cid != tx_cid);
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

    // -----------------------------------------------------------------------
    // Internal Tail Persistence & Out-of-Order Staging Helpers
    // -----------------------------------------------------------------------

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
