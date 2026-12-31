//! Off-mutex DRG + Sloth-256 Pack Sector sealing, SQLite commit, and crash-safe
//! generation-numbered tail compaction (`SPEC-03 §3.1 rc17`).

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};

use lemmarium_crypto::{Hash32, NodeId};
use lemmarium_protocol::seal::seal_sector_raw;
use lemmarium_protocol::types::{ArchivableItem, ArchiveSealCommitment};
use rusqlite::{TransactionBehavior, params};

use super::super::{ArchiveDaStore, ArchiveError, SECTORS_PER_PACK, STORAGE_KIND_SEALED_ONLY};
use super::{BlobReadPlan, CompletedSectorSeal, PendingSectorSealJob};

impl ArchiveDaStore {
    /// Snapshot immutable inputs for the NEXT eligible unsealed Sector (`sealed_sector_count()`),
    /// performing ZERO Zstd decode, ZERO DRG/Sloth sealing, and ZERO pack disk writes under lock (`R2D-05`).
    pub fn prepare_next_sector_seal_job<FChunk>(
        &self,
        my_node_id: NodeId,
        seal_sector_chunks: u32,
        sloth_rounds: u16,
        total_completed_sectors: u64,
        lookup_chunk: FChunk,
    ) -> Result<Option<PendingSectorSealJob>, ArchiveError>
    where
        FChunk: Fn(u64) -> Option<(ArchivableItem, u32)>,
    {
        if !self.is_archive || seal_sector_chunks == 0 {
            return Ok(None);
        }
        let s = self.sealed_sector_count();
        if s >= total_completed_sectors {
            return Ok(None);
        }
        let sector_chunks_u64 = seal_sector_chunks as u64;
        let c_lo = s * sector_chunks_u64;
        let c_hi = c_lo + sector_chunks_u64;
        let mut blob_plans: BTreeMap<(Hash32, u16), BlobReadPlan> = BTreeMap::new();
        let mut chunk_slots: Vec<(usize, (Hash32, u16), u32)> =
            Vec::with_capacity(seal_sector_chunks as usize);

        for gc in c_lo..c_hi {
            let Some((item, local_chunk)) = lookup_chunk(gc) else {
                return Ok(None);
            };
            let key = (item.tx_cid, item.blob_index);
            if let std::collections::btree_map::Entry::Vacant(v) = blob_plans.entry(key) {
                let Some(plan) =
                    self.prepare_archived_blob_read_plan(&item.tx_cid, item.blob_index, true)?
                else {
                    // Missing a blob not yet converged via 0x72 — stop cleanly at Sector `s`.
                    return Ok(None);
                };
                v.insert(plan);
            }
            chunk_slots.push(((gc - c_lo) as usize, key, local_chunk));
        }

        Ok(Some(PendingSectorSealJob {
            sector_id: s,
            node_id: my_node_id,
            seal_sector_chunks,
            sloth_rounds,
            pack_id: s / SECTORS_PER_PACK,
            archive_dir: self.archive_dir.clone(),
            blob_plans,
            chunk_slots,
        }))
    }

    /// Execute DRG + Sloth-256 sealing, Merkle tree computation, and atomic `pack_<P>.sealed`
    /// append + `fsync` strictly OUTSIDE `node.core` (`tokio::task::spawn_blocking`, `R2D-05`)!
    pub fn execute_sector_seal_job(
        job: PendingSectorSealJob,
    ) -> Result<CompletedSectorSeal, ArchiveError> {
        let sector_raw_len = (job.seal_sector_chunks as usize) * 4096;
        let mut raw_sector = vec![0u8; sector_raw_len];
        let mut decoded_blobs: BTreeMap<(Hash32, u16), Vec<u8>> = BTreeMap::new();
        for (key, plan) in &job.blob_plans {
            decoded_blobs.insert(*key, Self::execute_blob_read_plan(plan)?);
        }
        for (dst_slot, key, local_chunk) in &job.chunk_slots {
            let raw = decoded_blobs.get(key).ok_or(ArchiveError::MissingBlob)?;
            let src_start = (*local_chunk as usize) * 4096;
            if src_start >= raw.len() {
                return Err(ArchiveError::IntegrityMismatch(
                    "global chunk index exceeds blob raw length",
                ));
            }
            let src_end = (src_start + 4096).min(raw.len());
            let dst_start = (*dst_slot) * 4096;
            raw_sector[dst_start..dst_start + (src_end - src_start)]
                .copy_from_slice(&raw[src_start..src_end]);
        }

        let (sealed_nodes, sector_root) =
            seal_sector_raw(&job.node_id, job.sector_id, &raw_sector, job.sloth_rounds)
                .ok_or(ArchiveError::IntegrityMismatch("seal_sector_raw failed"))?;
        let mut sealed_bytes = Vec::with_capacity(sealed_nodes.len() * 32);
        for n in &sealed_nodes {
            sealed_bytes.extend_from_slice(n);
        }

        let (disk_pack_offset, mem_sealed_bytes) = if let Some(dir) = &job.archive_dir {
            let p = Self::pack_path(dir, job.pack_id);
            let mut file = OpenOptions::new().create(true).append(true).open(&p)?;
            let offset = file.seek(SeekFrom::End(0))?;
            file.write_all(&sealed_bytes)?;
            file.sync_all()?;
            (Some(offset), None)
        } else {
            (None, Some(sealed_bytes))
        };

        Ok(CompletedSectorSeal {
            sector_id: job.sector_id,
            node_id: job.node_id,
            seal_sector_chunks: job.seal_sector_chunks,
            sloth_rounds: job.sloth_rounds,
            pack_id: job.pack_id,
            sector_root,
            disk_pack_offset,
            mem_sealed_bytes,
        })
    }

    /// Commit a completed off-mutex sector seal into SQLite `sealed_sectors` (brief lock, `< 1 ms`, `R2D-05`).
    pub fn commit_completed_sector_seal(
        &mut self,
        completed: CompletedSectorSeal,
    ) -> Result<(), ArchiveError> {
        let cur = self.sealed_sector_count();
        if cur != completed.sector_id {
            return Err(ArchiveError::IntegrityMismatch(
                "sealed_sector_count changed concurrently before commit",
            ));
        }
        let pack_offset = if let Some(off) = completed.disk_pack_offset {
            off
        } else {
            let bytes = completed
                .mem_sealed_bytes
                .ok_or(ArchiveError::MissingBlob)?;
            let pack = self.mem_packs.entry(completed.pack_id).or_default();
            let off = pack.len() as u64;
            pack.extend_from_slice(&bytes);
            off
        };

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO sealed_sectors (
                sector_id, pack_id, pack_offset, sector_chunks, sloth_rounds, sector_root, node_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                completed.sector_id as i64,
                completed.pack_id as i64,
                pack_offset as i64,
                completed.seal_sector_chunks as i64,
                completed.sloth_rounds as i64,
                completed.sector_root.as_slice(),
                completed.node_id.as_slice(),
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn mark_tail_compaction_checked(&mut self) {
        self.needs_tail_compaction_check = false;
    }

    /// Seal every contiguous newly completed Sector `[sealed_count .. total_completed_sectors)`
    /// into single-copy `archive/pack_<P:06>.sealed` (`SECTORS_PER_PACK = 8` Sectors/Pack),
    /// then compact/truncate `archive/tail_<gen:06>.zst` so blobs fully inside sealed Sectors live
    /// ONLY in `.sealed` (`1×` storage, ZERO duplicate copy!) and expired unincluded orphan blobs
    /// are reclaimed (`R2D-09`).
    ///
    /// Returns `Ok((newly_sealed_count, self.seal_commitment()))`.
    pub fn seal_available_sectors<FChunk, FSpan>(
        &mut self,
        my_node_id: NodeId,
        seal_sector_chunks: u32,
        sloth_rounds: u16,
        total_completed_sectors: u64,
        lookup_chunk: FChunk,
        lookup_span: FSpan,
    ) -> Result<(u64, Option<ArchiveSealCommitment>), ArchiveError>
    where
        FChunk: Fn(u64) -> Option<(ArchivableItem, u32)>,
        FSpan: Fn(&Hash32, u16) -> Option<(u64, u64)>,
    {
        if !self.is_archive || seal_sector_chunks == 0 {
            return Ok((0, self.seal_commitment()));
        }
        let start_sector = self.sealed_sector_count();
        let mut sealed_now = 0u64;
        let sector_chunks_u64 = seal_sector_chunks as u64;

        while let Some(job) = self.prepare_next_sector_seal_job(
            my_node_id,
            seal_sector_chunks,
            sloth_rounds,
            total_completed_sectors,
            &lookup_chunk,
        )? {
            let completed = Self::execute_sector_seal_job(job)?;
            self.commit_completed_sector_seal(completed)?;
            sealed_now += 1;
        }

        let new_sealed_count = start_sector + sealed_now;
        let local_head = self.last_known_height;
        if (new_sealed_count > 0 && (sealed_now > 0 || self.has_tail_blobs()))
            || self.has_expired_tail_orphans(local_head)
        {
            let sealed_chunk_frontier = new_sealed_count * sector_chunks_u64;
            self.compact_tail_at_height(local_head, sealed_chunk_frontier, &lookup_span)?;
        }
        self.needs_tail_compaction_check = false;

        Ok((sealed_now, self.seal_commitment()))
    }

    /// Transition all `TailZst` blobs whose chunks lie completely within `[0, sealed_chunk_frontier)`
    /// to `SealedOnly`, garbage-collect expired unincluded orphan blobs (`local_head > expire_after_height`
    /// AND NOT in `ArchivableList`, `R2D-09`), and rewrite `archive/tail_<gen+1:06>.zst` (`1×` disk!).
    ///
    /// Returns `Ok((promoted_count, expired_orphans_dropped))`.
    pub fn compact_tail_at_height<FSpan>(
        &mut self,
        local_head: u64,
        sealed_chunk_frontier: u64,
        lookup_span: FSpan,
    ) -> Result<(usize, usize), ArchiveError>
    where
        FSpan: Fn(&Hash32, u16) -> Option<(u64, u64)>,
    {
        let mut tail_rows: Vec<(Hash32, u16, u64, u32, Option<u64>)> = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT tx_cid, blob_index, tail_offset, comp_len, expire_after_height
                 FROM archive_blobs WHERE storage_kind = 0 ORDER BY tail_offset ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                let cid: Vec<u8> = r.get(0)?;
                let bi: i64 = r.get(1)?;
                let off: i64 = r.get(2)?;
                let len: i64 = r.get(3)?;
                let exp: Option<i64> = r.get(4)?;
                Ok((
                    cid.try_into().unwrap_or([0u8; 32]),
                    bi as u16,
                    off as u64,
                    len as u32,
                    exp.map(|v| v as u64),
                ))
            })?;
            for row in rows {
                tail_rows.push(row?);
            }
        }

        let mut promoted_to_sealed: Vec<(Hash32, u16, u64)> = Vec::new();
        let mut expired_orphans: Vec<(Hash32, u16)> = Vec::new();
        // `(tx_cid, blob_index, old_off, comp_len, clear_expiry_because_committed)`
        let mut remaining_tail: Vec<(Hash32, u16, u64, u32, bool)> = Vec::new();
        for (tx_cid, bi, off, len, exp_opt) in tail_rows {
            if let Some((c_start, c_end)) = lookup_span(&tx_cid, bi) {
                if c_end <= sealed_chunk_frontier {
                    promoted_to_sealed.push((tx_cid, bi, c_start));
                } else {
                    // Committed in ArchivableList and not yet sealed -> NEVER drop!
                    // Clear `expire_after_height` so future orphan checks skip this committed row.
                    remaining_tail.push((tx_cid, bi, off, len, exp_opt.is_some()));
                }
            } else if let Some(exp_h) = exp_opt
                && local_head > exp_h
            {
                // Unincluded orphan blob whose inclusion window has expired -> drop & reclaim!
                expired_orphans.push((tx_cid, bi));
            } else {
                remaining_tail.push((tx_cid, bi, off, len, false));
            }
        }

        if promoted_to_sealed.is_empty() && expired_orphans.is_empty() {
            // Clear `expire_after_height` on newly-committed unsealed tail blobs without rewriting tail.
            let to_clear: Vec<(Hash32, u16)> = remaining_tail
                .iter()
                .filter_map(|&(cid, bi, _, _, clr)| clr.then_some((cid, bi)))
                .collect();
            if !to_clear.is_empty() {
                let tx = self
                    .conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)?;
                for (tx_cid, bi) in to_clear {
                    tx.execute(
                        "UPDATE archive_blobs SET expire_after_height = NULL
                         WHERE tx_cid = ?1 AND blob_index = ?2",
                        params![tx_cid.as_slice(), bi as i64],
                    )?;
                }
                tx.commit()?;
            }
            return Ok((0, 0));
        }

        let promoted_count = promoted_to_sealed.len();
        let expired_count = expired_orphans.len();

        // Build compacted new `tail_<gen+1>.zst` containing ONLY still-unsealed/unexpired tail blobs!
        let mut new_tail_buf = Vec::new();
        let mut updated_tail_offsets: Vec<(Hash32, u16, u64, u32, bool)> =
            Vec::with_capacity(remaining_tail.len());
        for (tx_cid, bi, old_off, comp_len, clear_exp) in remaining_tail {
            let slice = self.read_tail_slice(old_off, comp_len as usize)?;
            let new_off = new_tail_buf.len() as u64;
            new_tail_buf.extend_from_slice(&slice);
            updated_tail_offsets.push((tx_cid, bi, new_off, comp_len, clear_exp));
        }

        // Crash-safe generation-numbered tail compaction (`P3D-11`):
        // 1. Write & fsync compacted bytes to a NEW generation file `tail_<gen+1:06>.zst`
        //    leaving the active `tail_<gen:06>.zst` completely untouched on disk!
        // 2. Atomically commit `archive_blobs` transitions/deletions + `archive_meta('tail_gen', gen+1)`.
        // 3. ONLY AFTER `tx.commit()?` succeeds, advance `self.tail_gen` and best-effort remove
        //    the superseded `tail_<gen:06>.zst`.
        let next_gen = self
            .tail_gen
            .checked_add(1)
            .ok_or(ArchiveError::IntegrityMismatch("tail_gen overflow"))?;
        if let Some(dir) = &self.archive_dir {
            let next_path = Self::tail_path_for_gen(dir, next_gen);
            crate::wal::atomic_write_file(&next_path, &new_tail_buf)?;
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (tx_cid, bi, c_start) in promoted_to_sealed {
            tx.execute(
                "UPDATE archive_blobs
                 SET storage_kind = ?1, tail_offset = 0, comp_len = 0,
                     global_chunk_start = ?2, expire_after_height = NULL
                 WHERE tx_cid = ?3 AND blob_index = ?4",
                params![
                    STORAGE_KIND_SEALED_ONLY,
                    c_start as i64,
                    tx_cid.as_slice(),
                    bi as i64,
                ],
            )?;
        }
        for (tx_cid, bi) in expired_orphans {
            tx.execute(
                "DELETE FROM archive_blobs WHERE tx_cid = ?1 AND blob_index = ?2",
                params![tx_cid.as_slice(), bi as i64],
            )?;
        }
        for (tx_cid, bi, new_off, comp_len, clear_exp) in updated_tail_offsets {
            if clear_exp {
                tx.execute(
                    "UPDATE archive_blobs
                     SET tail_offset = ?1, comp_len = ?2, expire_after_height = NULL
                     WHERE tx_cid = ?3 AND blob_index = ?4",
                    params![new_off as i64, comp_len as i64, tx_cid.as_slice(), bi as i64],
                )?;
            } else {
                tx.execute(
                    "UPDATE archive_blobs SET tail_offset = ?1, comp_len = ?2
                     WHERE tx_cid = ?3 AND blob_index = ?4",
                    params![new_off as i64, comp_len as i64, tx_cid.as_slice(), bi as i64],
                )?;
            }
        }
        tx.execute(
            "INSERT OR REPLACE INTO archive_meta (k, v) VALUES ('tail_gen', ?1)",
            params![next_gen.to_be_bytes().as_slice()],
        )?;
        tx.commit()?;

        let old_gen = self.tail_gen;
        self.tail_gen = next_gen;
        if let Some(dir) = &self.archive_dir {
            let old_path = Self::tail_path_for_gen(dir, old_gen);
            let _ = std::fs::remove_file(old_path);
        } else {
            self.mem_tail = new_tail_buf;
        }
        Ok((promoted_count, expired_count))
    }
}
