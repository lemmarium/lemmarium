//! Single-copy `256 MiB` Pack Sector DRG + Sloth-256 PoRep sealing, tail compaction,
//! on-the-fly Sloth-256 decoding, and dual-mode `0x76 ARCHIVE_AUDIT_PROOF` generation
//! (`SPEC-01 §3.4 & SPEC-03 §3.1 rc17`).

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use lemmarium_crypto::{AuthKeypair, AuthSig, Hash32, NodeId};
use lemmarium_protocol::merkle::chunk_merkle_proof;
use lemmarium_protocol::seal::{
    SEAL_NODES_PER_CHUNK, calc_sealed_audit_draw, compute_replica_super_root,
    compute_replica_super_root_and_proof, drg_parents, flat_merkle_root,
    flat_merkle_root_and_proof, seal_mask, seal_sector_raw, sector_node_leaf_hash,
    sloth256_decode, xor32,
};
use lemmarium_protocol::types::{
    ArchivableItem, ArchiveAuditProof, ArchiveSealCommitment, Network, SealAuditProof,
    calc_archive_audit_draw, calc_archive_audit_item_index,
};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use super::{ArchiveDaStore, ArchiveError, SECTORS_PER_PACK, STORAGE_KIND_SEALED_ONLY};

#[derive(Clone, Debug)]
struct SealedSectorMeta {
    pack_id: u64,
    pack_offset: u64,
    sector_chunks: u32,
    sloth_rounds: u16,
    sector_root: Hash32,
    node_id: NodeId,
}

impl ArchiveDaStore {
    /// Current local `ArchiveSealCommitment` (`None` if `0` sectors have been sealed so far).
    pub fn seal_commitment(&self) -> Option<ArchiveSealCommitment> {
        let roots = self.load_sector_roots_prefix(None).ok()?;
        if roots.is_empty() {
            return None;
        }
        Some(ArchiveSealCommitment {
            sealed_sectors: roots.len() as u64,
            replica_super_root: compute_replica_super_root(&roots),
        })
    }

    /// Test-only real disk bit-rot injection: flips 1 bit directly inside `archive/pack_<P>.sealed`
    /// at `(sector_id, byte_offset)`!
    pub fn corrupt_sealed_pack_byte_for_test(
        &mut self,
        sector_id: u64,
        byte_offset: usize,
    ) -> Result<(), ArchiveError> {
        let Some(meta) = self.lookup_sealed_sector(sector_id)? else {
            return Err(ArchiveError::InsufficientSealedSectors);
        };
        let sector_bytes = (meta.sector_chunks as usize) * (SEAL_NODES_PER_CHUNK as usize) * 32;
        let off = byte_offset % sector_bytes.max(1);
        let abs_off = meta.pack_offset + off as u64;
        if let Some(dir) = &self.archive_dir {
            let path = Self::pack_path(dir, meta.pack_id);
            let mut f = OpenOptions::new().read(true).write(true).open(&path)?;
            f.seek(SeekFrom::Start(abs_off))?;
            let mut b = [0u8; 1];
            f.read_exact(&mut b)?;
            b[0] ^= 0x01;
            f.seek(SeekFrom::Start(abs_off))?;
            f.write_all(&b)?;
            f.sync_all()?;
        } else {
            let pack = self
                .mem_packs
                .get_mut(&meta.pack_id)
                .ok_or(ArchiveError::MissingBlob)?;
            let idx = abs_off as usize;
            if idx >= pack.len() {
                return Err(ArchiveError::MissingBlob);
            }
            pack[idx] ^= 0x01;
        }
        Ok(())
    }

    /// Test-only real disk bit-rot injection across ALL sealed sectors so any audit draw hits bit-rot!
    pub fn corrupt_all_sealed_sectors_for_test(&mut self) -> Result<usize, ArchiveError> {
        let n = self.sealed_sector_count();
        for s in 0..n {
            self.corrupt_sealed_pack_byte_for_test(s, 37)?;
        }
        Ok(n as usize)
    }

    /// Seal every contiguous newly completed Sector `[sealed_count .. total_completed_sectors)`
    /// into single-copy `archive/pack_<P:06>.sealed` (`SECTORS_PER_PACK = 8` Sectors/Pack),
    /// then compact/truncate `archive/tail.zst` so blobs fully inside sealed Sectors live ONLY
    /// in `.sealed` (`1×` storage, ZERO duplicate copy!).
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
        let sector_raw_len = (seal_sector_chunks as usize) * 4096;

        for s in start_sector..total_completed_sectors {
            let c_lo = s * sector_chunks_u64;
            let c_hi = c_lo + sector_chunks_u64;
            let mut raw_sector = vec![0u8; sector_raw_len];
            let mut blob_cache: BTreeMap<(Hash32, u16), Vec<u8>> = BTreeMap::new();
            let mut complete = true;

            for gc in c_lo..c_hi {
                let Some((item, local_chunk)) = lookup_chunk(gc) else {
                    complete = false;
                    break;
                };
                let key = (item.tx_cid, item.blob_index);
                let raw = if let Some(cached) = blob_cache.get(&key) {
                    cached
                } else {
                    match self.read_archived_blob(&item.tx_cid, item.blob_index)? {
                        Some(bytes) => {
                            blob_cache.insert(key, bytes);
                            blob_cache.get(&key).unwrap()
                        }
                        None => {
                            complete = false;
                            break;
                        }
                    }
                };
                let src_start = (local_chunk as usize) * 4096;
                if src_start >= raw.len() {
                    return Err(ArchiveError::IntegrityMismatch(
                        "global chunk index exceeds blob raw length",
                    ));
                }
                let src_end = (src_start + 4096).min(raw.len());
                let dst_start = ((gc - c_lo) as usize) * 4096;
                raw_sector[dst_start..dst_start + (src_end - src_start)]
                    .copy_from_slice(&raw[src_start..src_end]);
            }

            if !complete {
                // Missing a blob not yet converged via 0x72 — stop cleanly at Sector `s`.
                break;
            }

            let (sealed_nodes, sector_root) =
                seal_sector_raw(&my_node_id, s, &raw_sector, sloth_rounds)
                    .ok_or(ArchiveError::IntegrityMismatch("seal_sector_raw failed"))?;
            let mut sealed_bytes = Vec::with_capacity(sealed_nodes.len() * 32);
            for n in &sealed_nodes {
                sealed_bytes.extend_from_slice(n);
            }

            let pack_id = s / SECTORS_PER_PACK;
            // Write & fsync `pack_<P:06>.sealed` BEFORE committing SQLite metadata!
            let pack_offset = self.append_to_pack_fsync(pack_id, &sealed_bytes)?;

            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "INSERT INTO sealed_sectors (
                    sector_id, pack_id, pack_offset, sector_chunks, sloth_rounds, sector_root, node_id
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    s as i64,
                    pack_id as i64,
                    pack_offset as i64,
                    seal_sector_chunks as i64,
                    sloth_rounds as i64,
                    sector_root.as_slice(),
                    my_node_id.as_slice(),
                ],
            )?;
            tx.commit()?;
            sealed_now += 1;
        }

        let new_sealed_count = start_sector + sealed_now;
        if new_sealed_count > 0 && (sealed_now > 0 || self.has_tail_blobs()) {
            let sealed_chunk_frontier = new_sealed_count * sector_chunks_u64;
            self.compact_tail_after_sealing(sealed_chunk_frontier, &lookup_span)?;
        }
        self.needs_tail_compaction_check = false;

        Ok((sealed_now, self.seal_commitment()))
    }

    /// Deterministically build a signed `0x76 ARCHIVE_AUDIT_PROOF` for `audit_height` (`SPEC-01 §3.4 rc17`):
    /// - Mode 0 (`required_sectors == 0`): Tail Plaintext Audit (`seal_proof_opt = None`).
    /// - Mode 1 (`required_sectors >= 1`): Mandatory Zero-ZK DRG + Sloth-256 Sealed PoRep (`SealAuditProof`),
    ///   bound to `committed_sealed_sectors` (the archive's on-chain `0x07` `sealed_sectors`).
    #[allow(clippy::too_many_arguments)]
    pub fn build_audit_proof<FItem, FChunk>(
        &self,
        audit_height: u64,
        prev_block_seed: &Hash32,
        archivable_len: u64,
        required_sectors: u64,
        committed_sealed_sectors: u64,
        seal_sector_chunks: u32,
        lookup_item: FItem,
        lookup_global_chunk: FChunk,
        network: Network,
        chain_context_hash: &Hash32,
        my_node_id: NodeId,
        my_keypair: &AuthKeypair,
    ) -> Result<Option<ArchiveAuditProof>, ArchiveError>
    where
        FItem: FnOnce(u64) -> Option<ArchivableItem>,
        FChunk: FnOnce(u64) -> Option<(ArchivableItem, u32)>,
    {
        if !self.is_archive || archivable_len == 0 {
            return Ok(None);
        }

        let (item, chunk_idx, seal_proof_opt) = if required_sectors == 0 {
            // Mode 0: Tail Plaintext Audit
            let Some(item_idx) =
                calc_archive_audit_item_index(prev_block_seed, &my_node_id, archivable_len)
            else {
                return Ok(None);
            };
            let Some(item) = lookup_item(item_idx) else {
                return Ok(None);
            };
            let Some((_, chunk_idx)) =
                calc_archive_audit_draw(prev_block_seed, &my_node_id, archivable_len, item.raw_bytes)
            else {
                return Ok(None);
            };
            (item, chunk_idx, None)
        } else {
            // Mode 1: Mandatory DRG + Sloth-256 Sealed PoRep
            if committed_sealed_sectors < required_sectors
                || self.sealed_sector_count() < committed_sealed_sectors
            {
                return Err(ArchiveError::InsufficientSealedSectors);
            }
            let Some((sector_id, node_index)) = calc_sealed_audit_draw(
                prev_block_seed,
                &my_node_id,
                required_sectors,
                seal_sector_chunks,
            ) else {
                return Ok(None);
            };
            let global_chunk = sector_id * (seal_sector_chunks as u64)
                + (node_index / SEAL_NODES_PER_CHUNK) as u64;
            let Some((item, local_chunk_idx)) = lookup_global_chunk(global_chunk) else {
                return Ok(None);
            };

            let sector_roots = self.load_sector_roots_prefix(Some(committed_sealed_sectors))?;
            if (sector_roots.len() as u64) != committed_sealed_sectors {
                return Err(ArchiveError::InsufficientSealedSectors);
            }
            let (_, sector_super_proof) =
                compute_replica_super_root_and_proof(&sector_roots, sector_id)
                    .ok_or(ArchiveError::InsufficientSealedSectors)?;

            let meta = self
                .lookup_sealed_sector(sector_id)?
                .ok_or(ArchiveError::InsufficientSealedSectors)?;
            if meta.sector_chunks != seal_sector_chunks || meta.node_id != my_node_id {
                return Err(ArchiveError::IntegrityMismatch(
                    "sealed sector metadata mismatch",
                ));
            }
            let sealed_nodes = self.read_full_sealed_sector_nodes(&meta)?;
            let leaves: Vec<Hash32> = sealed_nodes
                .iter()
                .enumerate()
                .map(|(k, n)| sector_node_leaf_hash(k as u32, n))
                .collect();
            let disk_root = flat_merkle_root(&leaves);
            if disk_root != meta.sector_root {
                return Err(ArchiveError::IntegrityMismatch(
                    "sealed sector root mismatch (disk bit-rot detected!)",
                ));
            }
            let (_, sealed_node_proof) =
                flat_merkle_root_and_proof(&leaves, node_index as usize)
                    .ok_or(ArchiveError::IntegrityMismatch("sealed_node_proof failed"))?;
            let p_indices = drg_parents(sector_id, node_index);
            let mut parent_nodes = Vec::with_capacity(p_indices.len());
            for p_idx in p_indices {
                let (_, p_proof) = flat_merkle_root_and_proof(&leaves, p_idx as usize)
                    .ok_or(ArchiveError::IntegrityMismatch("parent_node_proof failed"))?;
                parent_nodes.push((sealed_nodes[p_idx as usize], p_proof));
            }
            let seal_proof = SealAuditProof {
                sector_id,
                sector_root: meta.sector_root,
                sector_super_proof,
                node_index,
                sealed_node: sealed_nodes[node_index as usize],
                sealed_node_proof,
                parent_nodes,
            };
            (item, local_chunk_idx, Some(seal_proof))
        };

        let Some(raw) = self.read_archived_blob(&item.tx_cid, item.blob_index)? else {
            return Err(ArchiveError::MissingBlob);
        };
        let (chunk_bytes, merkle_proof) = chunk_merkle_proof(&raw, chunk_idx)
            .map_err(|_| ArchiveError::IntegrityMismatch("chunk_merkle_proof failed"))?;
        let mut proof = ArchiveAuditProof {
            block_height: audit_height,
            archive_node_id: my_node_id,
            target_tx_cid: item.tx_cid,
            blob_index: item.blob_index,
            content_role: item.content_role,
            chunk_index: chunk_idx,
            chunk_bytes,
            merkle_proof,
            seal_proof_opt,
            sig: AuthSig {
                alg_id: my_keypair.alg_id(),
                sig_bytes: Vec::new(),
            },
        };
        let digest = proof.sign_digest(network, chain_context_hash);
        proof.sig = my_keypair
            .sign_deterministic(&digest)
            .expect("sign audit proof");
        Ok(Some(proof))
    }

    // -----------------------------------------------------------------------
    // Internal Pack & Sealing Helpers
    // -----------------------------------------------------------------------

    fn pack_path(dir: &Path, pack_id: u64) -> PathBuf {
        dir.join(format!("pack_{pack_id:06}.sealed"))
    }

    fn append_to_pack_fsync(&mut self, pack_id: u64, bytes: &[u8]) -> Result<u64, ArchiveError> {
        if let Some(dir) = &self.archive_dir {
            let p = Self::pack_path(dir, pack_id);
            let mut file = OpenOptions::new().create(true).append(true).open(&p)?;
            let offset = file.seek(SeekFrom::End(0))?;
            file.write_all(bytes)?;
            file.sync_all()?;
            Ok(offset)
        } else {
            let pack = self.mem_packs.entry(pack_id).or_default();
            let offset = pack.len() as u64;
            pack.extend_from_slice(bytes);
            Ok(offset)
        }
    }

    /// Transition all `TailZst` blobs whose chunks lie completely within `[0, sealed_chunk_frontier)`
    /// to `SealedOnly` and rewrite `archive/tail.zst` so sealed data is physically removed (`1×` disk!).
    fn compact_tail_after_sealing<FSpan>(
        &mut self,
        sealed_chunk_frontier: u64,
        lookup_span: &FSpan,
    ) -> Result<(), ArchiveError>
    where
        FSpan: Fn(&Hash32, u16) -> Option<(u64, u64)>,
    {
        let mut tail_rows: Vec<(Hash32, u16, u64, u32)> = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT tx_cid, blob_index, tail_offset, comp_len
                 FROM archive_blobs WHERE storage_kind = 0 ORDER BY tail_offset ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                let cid: Vec<u8> = r.get(0)?;
                let bi: i64 = r.get(1)?;
                let off: i64 = r.get(2)?;
                let len: i64 = r.get(3)?;
                Ok((
                    cid.try_into().unwrap_or([0u8; 32]),
                    bi as u16,
                    off as u64,
                    len as u32,
                ))
            })?;
            for row in rows {
                tail_rows.push(row?);
            }
        }

        let mut promoted_to_sealed: Vec<(Hash32, u16, u64)> = Vec::new();
        let mut remaining_tail: Vec<(Hash32, u16, u64, u32)> = Vec::new();
        for (tx_cid, bi, off, len) in tail_rows {
            if let Some((c_start, c_end)) = lookup_span(&tx_cid, bi)
                && c_end <= sealed_chunk_frontier
            {
                promoted_to_sealed.push((tx_cid, bi, c_start));
            } else {
                remaining_tail.push((tx_cid, bi, off, len));
            }
        }
        if promoted_to_sealed.is_empty() {
            return Ok(());
        }

        // Build compacted new `tail.zst` containing ONLY still-unsealed tail blobs!
        let mut new_tail_buf = Vec::new();
        let mut updated_tail_offsets: Vec<(Hash32, u16, u64, u32)> =
            Vec::with_capacity(remaining_tail.len());
        for (tx_cid, bi, old_off, comp_len) in remaining_tail {
            let slice = self.read_tail_slice(old_off, comp_len as usize)?;
            let new_off = new_tail_buf.len() as u64;
            new_tail_buf.extend_from_slice(&slice);
            updated_tail_offsets.push((tx_cid, bi, new_off, comp_len));
        }

        // Crash-safe generation-numbered tail compaction (`P3D-11`):
        // 1. Write & fsync compacted bytes to a NEW generation file `tail_<gen+1:06>.zst`
        //    leaving the active `tail_<gen:06>.zst` completely untouched on disk!
        // 2. Atomically commit `archive_blobs` transitions + `archive_meta('tail_gen', gen+1)`.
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
                 SET storage_kind = ?1, tail_offset = 0, comp_len = 0, global_chunk_start = ?2
                 WHERE tx_cid = ?3 AND blob_index = ?4",
                params![
                    STORAGE_KIND_SEALED_ONLY,
                    c_start as i64,
                    tx_cid.as_slice(),
                    bi as i64,
                ],
            )?;
        }
        for (tx_cid, bi, new_off, comp_len) in updated_tail_offsets {
            tx.execute(
                "UPDATE archive_blobs SET tail_offset = ?1, comp_len = ?2
                 WHERE tx_cid = ?3 AND blob_index = ?4",
                params![new_off as i64, comp_len as i64, tx_cid.as_slice(), bi as i64],
            )?;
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
        Ok(())
    }

    /// Reconstruct a blob's exact raw bytes directly from `archive/pack_<P:06>.sealed` via
    /// streaming O(blob_size) on-the-fly Sloth-256 modular squaring (`SPEC-03 §3.1 rc17`).
    pub(super) fn decode_blob_from_sealed_packs(
        &self,
        global_chunk_start: u64,
        num_chunks: u32,
        raw_len: usize,
    ) -> Result<Vec<u8>, ArchiveError> {
        let sector_chunks = self
            .conn
            .query_row(
                "SELECT sector_chunks FROM sealed_sectors WHERE sector_id = 0",
                [],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .ok_or(ArchiveError::InsufficientSealedSectors)? as u64;
        if sector_chunks == 0 {
            return Err(ArchiveError::IntegrityMismatch("sector_chunks == 0"));
        }

        let mut out = Vec::with_capacity((num_chunks as usize) * 4096);
        let mut sector_meta_cache: BTreeMap<u64, SealedSectorMeta> = BTreeMap::new();
        let mut node_cache: BTreeMap<(u64, u32), Hash32> = BTreeMap::new();
        let mut open_pack_files: BTreeMap<u64, File> = BTreeMap::new();

        for offset_chunk in 0..(num_chunks as u64) {
            let gc = global_chunk_start + offset_chunk;
            let sector_id = gc / sector_chunks;
            let local_chunk = (gc % sector_chunks) as u32;
            let meta = if let Some(m) = sector_meta_cache.get(&sector_id) {
                m.clone()
            } else {
                let m = self
                    .lookup_sealed_sector(sector_id)?
                    .ok_or(ArchiveError::InsufficientSealedSectors)?;
                sector_meta_cache.insert(sector_id, m.clone());
                m
            };

            // Read the contiguous 4096-byte (128-node) target chunk in a single read!
            let base_k = local_chunk * SEAL_NODES_PER_CHUNK;
            let chunk_sealed_bytes = self.read_pack_range_cached(
                &mut open_pack_files,
                meta.pack_id,
                meta.pack_offset + (base_k as u64) * 32,
                4096,
            )?;
            for sub in 0..SEAL_NODES_PER_CHUNK {
                let k = base_k + sub;
                let off = (sub as usize) * 32;
                let node_k: Hash32 = chunk_sealed_bytes[off..off + 32].try_into().unwrap();
                node_cache.insert((sector_id, k), node_k);
            }

            // Decode each 32-byte node in this chunk using its 4 DRG parents!
            let mut pvals: Vec<Hash32> = Vec::with_capacity(4);
            for sub in 0..SEAL_NODES_PER_CHUNK {
                let k = base_k + sub;
                let node_k = node_cache[&(sector_id, k)];
                pvals.clear();
                for p in drg_parents(sector_id, k) {
                    let pv = if let Some(&cached) = node_cache.get(&(sector_id, p)) {
                        cached
                    } else {
                        let raw_p = self.read_pack_range_cached(
                            &mut open_pack_files,
                            meta.pack_id,
                            meta.pack_offset + (p as u64) * 32,
                            32,
                        )?;
                        let arr: Hash32 = raw_p.try_into().unwrap();
                        node_cache.insert((sector_id, p), arr);
                        arr
                    };
                    pvals.push(pv);
                }
                let mk = seal_mask(&meta.node_id, sector_id, k, &pvals);
                let raw_k = xor32(&sloth256_decode(&node_k, meta.sloth_rounds), &mk);
                out.extend_from_slice(&raw_k);
            }
        }
        out.truncate(raw_len);
        Ok(out)
    }

    fn read_pack_range_cached(
        &self,
        open_files: &mut BTreeMap<u64, File>,
        pack_id: u64,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, ArchiveError> {
        if let Some(dir) = &self.archive_dir {
            let f = match open_files.entry(pack_id) {
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::btree_map::Entry::Vacant(v) => {
                    let file = File::open(Self::pack_path(dir, pack_id))?;
                    v.insert(file)
                }
            };
            f.seek(SeekFrom::Start(offset))?;
            let mut buf = vec![0u8; len];
            f.read_exact(&mut buf)?;
            Ok(buf)
        } else {
            let pack = self
                .mem_packs
                .get(&pack_id)
                .ok_or(ArchiveError::MissingBlob)?;
            let start = offset as usize;
            let end = start.saturating_add(len);
            if end > pack.len() {
                return Err(ArchiveError::MissingBlob);
            }
            Ok(pack[start..end].to_vec())
        }
    }

    fn read_full_sealed_sector_nodes(
        &self,
        meta: &SealedSectorMeta,
    ) -> Result<Vec<Hash32>, ArchiveError> {
        let n_nodes = (meta.sector_chunks as usize) * (SEAL_NODES_PER_CHUNK as usize);
        let byte_len = n_nodes * 32;
        let mut files = BTreeMap::new();
        let bytes =
            self.read_pack_range_cached(&mut files, meta.pack_id, meta.pack_offset, byte_len)?;
        let mut nodes = Vec::with_capacity(n_nodes);
        for chunk in bytes.chunks_exact(32) {
            nodes.push(chunk.try_into().unwrap());
        }
        Ok(nodes)
    }

    fn load_sector_roots_prefix(&self, limit: Option<u64>) -> Result<Vec<Hash32>, ArchiveError> {
        let mut out = Vec::new();
        let sql = if limit.is_some() {
            "SELECT sector_id, sector_root FROM sealed_sectors WHERE sector_id < ?1 ORDER BY sector_id ASC"
        } else {
            "SELECT sector_id, sector_root FROM sealed_sectors ORDER BY sector_id ASC"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = if let Some(lim) = limit {
            stmt.query_map(params![lim as i64], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?
        } else {
            stmt.query_map([], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?
        };
        for (idx, (sid, root_bytes)) in rows.into_iter().enumerate() {
            if sid != idx as u64 {
                return Err(ArchiveError::IntegrityMismatch(
                    "sealed_sectors non-contiguous sector_id",
                ));
            }
            let r: Hash32 = root_bytes
                .try_into()
                .map_err(|_| ArchiveError::IntegrityMismatch("invalid sector_root len"))?;
            out.push(r);
        }
        Ok(out)
    }

    fn lookup_sealed_sector(
        &self,
        sector_id: u64,
    ) -> Result<Option<SealedSectorMeta>, ArchiveError> {
        type Row = (i64, i64, i64, i64, Vec<u8>, Vec<u8>);
        let row: Option<Row> = self
            .conn
            .query_row(
                "SELECT pack_id, pack_offset, sector_chunks, sloth_rounds, sector_root, node_id
                 FROM sealed_sectors WHERE sector_id = ?1",
                params![sector_id as i64],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((pid, poff, schunks, srounds, sroot, nid)) = row else {
            return Ok(None);
        };
        Ok(Some(SealedSectorMeta {
            pack_id: pid as u64,
            pack_offset: poff as u64,
            sector_chunks: schunks as u32,
            sloth_rounds: srounds as u16,
            sector_root: sroot.try_into().unwrap_or([0u8; 32]),
            node_id: nid.try_into().unwrap_or([0u8; 32]),
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use lemmarium_crypto::{AuthKeypair, Hash32, SIG_ALG_ED25519, sha256};
    use lemmarium_protocol::merkle::chunk_root;
    use lemmarium_protocol::types::{ArchivableItem, Network};

    use crate::archive::{
        ArchiveDaStore, DEFAULT_HOT_CACHE_MAX_BYTES, SourceLookupOutcome, decode_wire_zstd,
    };

    #[test]
    fn single_copy_pack_sealing_tail_compaction_0x72_decode_and_bitrot() {
        let tmp = std::env::temp_dir().join(format!(
            "lemmarium_archive_rc17_unit_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();

        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x42; 32]).unwrap();
        let nid = kp.public_key().derive_node_id();
        let mut store = ArchiveDaStore::open(&tmp, true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();

        // Insert 2 blobs of 3 chunks + 5 chunks = 8 chunks = exact 2 Sectors (seal_sector_chunks = 4)!
        let raw_a = vec![0x61u8; 9_500]; // 3 chunks
        let raw_b = vec![0x62u8; 18_000]; // 5 chunks (crosses Sector 0 -> Sector 1 boundary!)
        let item_a = ArchivableItem {
            tx_cid: sha256(b"tx-a"),
            blob_index: 0,
            content_role: 1,
            raw_bytes: raw_a.len() as u32,
            chunk_root: chunk_root(&raw_a).unwrap(),
        };
        let item_b = ArchivableItem {
            tx_cid: sha256(b"tx-b"),
            blob_index: 0,
            content_role: 1,
            raw_bytes: raw_b.len() as u32,
            chunk_root: chunk_root(&raw_b).unwrap(),
        };
        store.store_verified_archivable_blob(&item_a, &raw_a).unwrap();
        store.store_verified_archivable_blob(&item_b, &raw_b).unwrap();
        assert!(store.tail_zst_bytes() > 0);
        assert_eq!(store.sealed_sector_count(), 0);

        let lookup_chunk = |gc: u64| -> Option<(ArchivableItem, u32)> {
            if gc < 3 {
                Some((item_a.clone(), gc as u32))
            } else if gc < 8 {
                Some((item_b.clone(), (gc - 3) as u32))
            } else {
                None
            }
        };
        let lookup_span = |cid: &Hash32, bi: u16| -> Option<(u64, u64)> {
            if *cid == item_a.tx_cid && bi == 0 {
                Some((0, 3))
            } else if *cid == item_b.tx_cid && bi == 0 {
                Some((3, 8))
            } else {
                None
            }
        };

        // Seal Sector 0 first: item_a (0..3) moves to SealedOnly, item_b (3..8) stays in tail.zst!
        let (n1, comm1) = store
            .seal_available_sectors(nid, 4, 4, 1, lookup_chunk, lookup_span)
            .unwrap();
        assert_eq!(n1, 1);
        assert_eq!(comm1.unwrap().sealed_sectors, 1);
        assert!(store.tail_zst_bytes() > 0, "spanning blob item_b remains in tail.zst");
        assert_eq!(store.pack_file_count(), 1);

        // Seal Sector 1: item_b (3..8) now fully sealed -> tail.zst shrinks to LITERALLY 0 bytes!
        let (n2, comm2) = store
            .seal_available_sectors(nid, 4, 4, 2, lookup_chunk, lookup_span)
            .unwrap();
        assert_eq!(n2, 1);
        assert_eq!(comm2.unwrap().sealed_sectors, 2);
        assert_eq!(
            store.tail_zst_bytes(),
            0,
            "1x single-copy invariant: tail.zst MUST be 0 bytes once all blobs are sealed!"
        );
        assert_eq!(store.pack_file_count(), 1, "both sectors live in pack_000000.sealed");

        // Serve BOTH blobs via `0x72` on-the-fly Sloth-256 decode directly from `pack_000000.sealed`!
        for (item, orig) in [(&item_a, &raw_a), (&item_b, &raw_b)] {
            let SourceLookupOutcome::Hit(resp) =
                store.serve_want_source(&item.tx_cid, 0, true).unwrap()
            else {
                panic!("expected Hit from sealed pack");
            };
            let dec = decode_wire_zstd(resp.blob_zstd.as_deref().unwrap(), orig.len()).unwrap();
            assert_eq!(&dec, orig, "on-the-fly Sloth decode must be byte-exact");
        }

        // Build Mode 1 Sealed `0x76` audit proof bound to `committed_sealed_sectors = 2`!
        let seed = sha256(b"audit-seed");
        let ctx = sha256(b"chain-ctx");
        let proof = store
            .build_audit_proof(
                10,
                &seed,
                2,
                2,
                2,
                4,
                |_| None,
                lookup_chunk,
                Network::Devnet,
                &ctx,
                nid,
                &kp,
            )
            .unwrap()
            .expect("Mode 1 proof built");
        assert!(proof.seal_proof_opt.is_some());

        // Real disk bit-rot on `pack_000000.sealed` -> both read and audit proof immediately detect corruption!
        store.corrupt_all_sealed_sectors_for_test().unwrap();
        assert!(
            store
                .build_audit_proof(
                    10,
                    &seed,
                    2,
                    2,
                    2,
                    4,
                    |_| None,
                    lookup_chunk,
                    Network::Devnet,
                    &ctx,
                    nid,
                    &kp,
                )
                .is_err(),
            "1-bit corruption in pack_000000.sealed MUST fail audit proof generation!"
        );

        drop(store);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn crash_safe_tail_generations_startup_recovery_and_unpromoted_compaction() {
        use std::io::Write;

        let tmp = std::env::temp_dir().join(format!(
            "lemmarium_archive_p3d11_unit_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let arch_dir = tmp.join("archive");

        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x53; 32]).unwrap();
        let nid = kp.public_key().derive_node_id();
        let mut store = ArchiveDaStore::open(&tmp, true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();
        assert_eq!(store.tail_gen(), 0);

        let raw_a = vec![0x41u8; 9_500]; // 3 chunks
        let raw_b = vec![0x42u8; 18_000]; // 5 chunks (crosses Sector 0 -> Sector 1)
        let item_a = ArchivableItem {
            tx_cid: sha256(b"p3d11-a"),
            blob_index: 0,
            content_role: 1,
            raw_bytes: raw_a.len() as u32,
            chunk_root: chunk_root(&raw_a).unwrap(),
        };
        let item_b = ArchivableItem {
            tx_cid: sha256(b"p3d11-b"),
            blob_index: 0,
            content_role: 1,
            raw_bytes: raw_b.len() as u32,
            chunk_root: chunk_root(&raw_b).unwrap(),
        };
        store.store_verified_archivable_blob(&item_a, &raw_a).unwrap();
        store.store_verified_archivable_blob(&item_b, &raw_b).unwrap();
        assert!(arch_dir.join("tail_000000.zst").exists());

        let lookup_chunk = |gc: u64| -> Option<(ArchivableItem, u32)> {
            if gc < 3 {
                Some((item_a.clone(), gc as u32))
            } else if gc < 8 {
                Some((item_b.clone(), (gc - 3) as u32))
            } else {
                None
            }
        };
        let lookup_span = |cid: &Hash32, bi: u16| -> Option<(u64, u64)> {
            if *cid == item_a.tx_cid && bi == 0 {
                Some((0, 3))
            } else if *cid == item_b.tx_cid && bi == 0 {
                Some((3, 8))
            } else {
                None
            }
        };

        // Seal Sector 0 -> generation advances 0 -> 1, old tail_000000.zst removed!
        let (n1, _) = store
            .seal_available_sectors(nid, 4, 4, 1, lookup_chunk, lookup_span)
            .unwrap();
        assert_eq!(n1, 1);
        assert_eq!(store.tail_gen(), 1);
        assert!(!arch_dir.join("tail_000000.zst").exists());
        assert!(arch_dir.join("tail_000001.zst").exists());

        // Simulate mid-crash artifacts before restart:
        // (1) Uncommitted next-gen tail_000002.zst and leftover .tmp file
        // (2) Orphan partial sector bytes appended to pack_000000.sealed
        // (3) Empty/uncommitted orphan pack_000005.sealed
        // (4) Orphan partial bytes appended to active tail_000001.zst
        let committed_pack0_len = fs::metadata(arch_dir.join("pack_000000.sealed"))
            .unwrap()
            .len();
        let committed_tail1_len = fs::metadata(arch_dir.join("tail_000001.zst"))
            .unwrap()
            .len();
        drop(store);

        fs::write(arch_dir.join("tail_000002.zst"), b"uncommitted-next-gen").unwrap();
        fs::write(arch_dir.join("tail_000002.zst.tmp"), b"partial-tmp").unwrap();
        fs::write(arch_dir.join("pack_000005.sealed"), b"orphan-uncommitted-pack").unwrap();
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(arch_dir.join("pack_000000.sealed"))
                .unwrap();
            f.write_all(&[0xEE; 1234]).unwrap();
        }
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(arch_dir.join("tail_000001.zst"))
                .unwrap();
            f.write_all(&[0xDD; 777]).unwrap();
        }

        // Reopen -> deterministic startup recovery MUST clean all crash debris!
        let mut reopened = ArchiveDaStore::open(&tmp, true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();
        assert_eq!(reopened.tail_gen(), 1);
        assert!(!arch_dir.join("tail_000002.zst").exists());
        assert!(!arch_dir.join("tail_000002.zst.tmp").exists());
        assert!(!arch_dir.join("pack_000005.sealed").exists());
        assert_eq!(
            fs::metadata(arch_dir.join("pack_000000.sealed"))
                .unwrap()
                .len(),
            committed_pack0_len
        );
        assert_eq!(
            fs::metadata(arch_dir.join("tail_000001.zst"))
                .unwrap()
                .len(),
            committed_tail1_len
        );
        assert_eq!(
            reopened
                .read_archived_blob(&item_a.tx_cid, 0)
                .unwrap()
                .unwrap(),
            raw_a
        );
        assert_eq!(
            reopened
                .read_archived_blob(&item_b.tx_cid, 0)
                .unwrap()
                .unwrap(),
            raw_b
        );

        // Simulate crash AFTER sealing Sector 1 BEFORE promoting item_b:
        // Seal Sector 1 first, then revert item_b in SQLite back to storage_kind = 0 in tail_000002.zst
        // and verify `seal_available_sectors(..., total_completed_sectors = 2)` with `sealed_now == 0`
        // STILL compacts & promotes item_b!
        let (n2, _) = reopened
            .seal_available_sectors(nid, 4, 4, 2, lookup_chunk, lookup_span)
            .unwrap();
        assert_eq!(n2, 1);
        assert_eq!(reopened.tail_gen(), 2);
        assert_eq!(reopened.tail_zst_bytes(), 0);
        // Re-insert an unpromoted tail row inside already-sealed frontier [0..8)
        let raw_c = [0x43u8; 4096]; // 1 chunk
        let item_c = ArchivableItem {
            tx_cid: sha256(b"p3d11-c"),
            blob_index: 0,
            content_role: 1,
            raw_bytes: raw_c.len() as u32,
            chunk_root: chunk_root(&raw_c).unwrap(),
        };
        reopened
            .store_verified_archivable_blob(&item_c, &raw_c)
            .unwrap();
        assert!(reopened.tail_zst_bytes() > 0);
        let lookup_span_with_c = |cid: &Hash32, bi: u16| -> Option<(u64, u64)> {
            if *cid == item_c.tx_cid && bi == 0 {
                Some((0, 1)) // inside already-sealed frontier 8!
            } else {
                lookup_span(cid, bi)
            }
        };
        let (n3, _) = reopened
            .seal_available_sectors(nid, 4, 4, 2, lookup_chunk, lookup_span_with_c)
            .unwrap();
        assert_eq!(n3, 0, "no new sectors sealed");
        assert_eq!(
            reopened.tail_zst_bytes(),
            0,
            "unpromoted tail row covered by already-sealed sectors MUST still be compacted when sealed_now == 0!"
        );
        assert_eq!(reopened.tail_gen(), 3);

        drop(reopened);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn legacy_tail_zst_migrates_to_tail_000000_on_open() {
        let tmp = std::env::temp_dir().join(format!(
            "lemmarium_archive_legacy_tail_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let arch_dir = tmp.join("archive");
        fs::create_dir_all(&arch_dir).unwrap();

        let raw = b"theorem legacy_tail_ok : True := trivial\n";
        let item = ArchivableItem {
            tx_cid: sha256(b"legacy-tx"),
            blob_index: 0,
            content_role: 1,
            raw_bytes: raw.len() as u32,
            chunk_root: chunk_root(raw).unwrap(),
        };
        let mut store = ArchiveDaStore::open(&tmp, true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();
        store.store_verified_archivable_blob(&item, raw).unwrap();
        drop(store);

        // Move `tail_000000.zst` back to legacy `tail.zst` and delete `archive_meta` row to emulate pre-P3D-11 DB
        fs::rename(arch_dir.join("tail_000000.zst"), arch_dir.join("tail.zst")).unwrap();
        let conn = rusqlite::Connection::open(arch_dir.join("archive_index.sqlite")).unwrap();
        conn.execute("DELETE FROM archive_meta", []).unwrap();
        drop(conn);

        let reopened = ArchiveDaStore::open(&tmp, true, DEFAULT_HOT_CACHE_MAX_BYTES).unwrap();
        assert_eq!(reopened.tail_gen(), 0);
        assert!(!arch_dir.join("tail.zst").exists());
        assert!(arch_dir.join("tail_000000.zst").exists());
        assert_eq!(
            reopened
                .read_archived_blob(&item.tx_cid, 0)
                .unwrap()
                .unwrap(),
            raw
        );
        drop(reopened);
        let _ = fs::remove_dir_all(&tmp);
    }
}
