//! Off-mutex sealed sector unsealing, Wire Zstd tail reads, and pack range IO helpers (`R2D-05`).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

use lemmarium_crypto::{Hash32, sha256};
use lemmarium_protocol::merkle::chunk_root;
use lemmarium_protocol::seal::{
    SEAL_NODES_PER_CHUNK, drg_parents, seal_mask, sloth256_decode, xor32,
};
use rusqlite::OptionalExtension;

use super::super::{ArchiveDaStore, ArchiveError, decode_wire_zstd};
use super::{BlobReadPlan, SealedSectorReadSource, TailReadSource};

impl ArchiveDaStore {
    /// Snapshot immutable `BlobReadPlan::SealedPacks` metadata for on-the-fly Sloth-256 decode
    /// strictly OUTSIDE `node.core` (`R2D-05`).
    pub(in crate::archive) fn prepare_sealed_blob_read_plan(
        &self,
        global_chunk_start: u64,
        num_chunks: u32,
        raw_len: u32,
        cid: Hash32,
        chunk_root: Hash32,
        content_role: u8,
    ) -> Result<BlobReadPlan, ArchiveError> {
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

        let mut sectors: BTreeMap<u64, SealedSectorReadSource> = BTreeMap::new();
        for offset_chunk in 0..(num_chunks as u64) {
            let gc = global_chunk_start + offset_chunk;
            let sector_id = gc / sector_chunks;
            if let std::collections::btree_map::Entry::Vacant(v) = sectors.entry(sector_id) {
                let meta = self
                    .lookup_sealed_sector(sector_id)?
                    .ok_or(ArchiveError::InsufficientSealedSectors)?;
                v.insert(self.make_sealed_sector_read_source(&meta)?);
            }
        }

        Ok(BlobReadPlan::SealedPacks {
            global_chunk_start,
            num_chunks,
            raw_len,
            cid,
            chunk_root,
            content_role,
            sector_chunks,
            sectors,
        })
    }

    /// Execute a `BlobReadPlan` (Zstd decode or on-the-fly Sloth-256 modular squaring decode)
    /// and verify `raw_len`, `SHA256(raw) == cid`, and `chunk_root(raw) == chunk_root`!
    /// Pure off-mutex function safe for `tokio::task::spawn_blocking` (`R2D-05`).
    pub fn execute_blob_read_plan(plan: &BlobReadPlan) -> Result<Vec<u8>, ArchiveError> {
        match plan {
            BlobReadPlan::ReadyRaw(raw) => Ok(raw.clone()),
            BlobReadPlan::TailZst {
                source,
                tail_offset,
                comp_len,
                raw_len,
                cid,
                chunk_root: expected_cr,
                content_role,
            } => {
                let comp = match source {
                    TailReadSource::Bytes(b) => b.clone(),
                    TailReadSource::FilePath(path) => {
                        let mut f = File::open(path)?;
                        f.seek(SeekFrom::Start(*tail_offset))?;
                        let mut buf = vec![0u8; *comp_len as usize];
                        f.read_exact(&mut buf)?;
                        buf
                    }
                };
                let raw = decode_wire_zstd(&comp, *raw_len as usize)?;
                if raw.len() != *raw_len as usize
                    || sha256(&raw) != *cid
                    || chunk_root(&raw).ok() != Some(*expected_cr)
                    || *content_role == 0
                {
                    return Err(ArchiveError::IntegrityMismatch(
                        "archived blob corrupted on disk",
                    ));
                }
                Ok(raw)
            }
            BlobReadPlan::SealedPacks {
                global_chunk_start,
                num_chunks,
                raw_len,
                cid,
                chunk_root: expected_cr,
                content_role,
                sector_chunks,
                sectors,
            } => {
                let mut out = Vec::with_capacity((*num_chunks as usize) * 4096);
                let mut node_cache: BTreeMap<(u64, u32), Hash32> = BTreeMap::new();
                let mut open_pack_files: BTreeMap<u64, File> = BTreeMap::new();

                for offset_chunk in 0..(*num_chunks as u64) {
                    let gc = global_chunk_start + offset_chunk;
                    let sector_id = gc / sector_chunks;
                    let local_chunk = (gc % sector_chunks) as u32;
                    let src = sectors
                        .get(&sector_id)
                        .ok_or(ArchiveError::InsufficientSealedSectors)?;

                    let base_k = local_chunk * SEAL_NODES_PER_CHUNK;
                    let chunk_sealed_bytes = read_pack_range_from_source(
                        &mut open_pack_files,
                        src,
                        src.pack_offset + (base_k as u64) * 32,
                        4096,
                    )?;
                    for sub in 0..SEAL_NODES_PER_CHUNK {
                        let k = base_k + sub;
                        let off = (sub as usize) * 32;
                        let node_k: Hash32 = chunk_sealed_bytes[off..off + 32].try_into().unwrap();
                        node_cache.insert((sector_id, k), node_k);
                    }

                    let mut pvals: Vec<Hash32> = Vec::with_capacity(4);
                    for sub in 0..SEAL_NODES_PER_CHUNK {
                        let k = base_k + sub;
                        let node_k = node_cache[&(sector_id, k)];
                        pvals.clear();
                        for p in drg_parents(sector_id, k) {
                            let pv = if let Some(&cached) = node_cache.get(&(sector_id, p)) {
                                cached
                            } else {
                                let raw_p = read_pack_range_from_source(
                                    &mut open_pack_files,
                                    src,
                                    src.pack_offset + (p as u64) * 32,
                                    32,
                                )?;
                                let arr: Hash32 = raw_p.try_into().unwrap();
                                node_cache.insert((sector_id, p), arr);
                                arr
                            };
                            pvals.push(pv);
                        }
                        let mk = seal_mask(&src.node_id, sector_id, k, &pvals);
                        let raw_k = xor32(&sloth256_decode(&node_k, src.sloth_rounds), &mk);
                        out.extend_from_slice(&raw_k);
                    }
                }
                out.truncate(*raw_len as usize);
                if out.len() != *raw_len as usize
                    || sha256(&out) != *cid
                    || chunk_root(&out).ok() != Some(*expected_cr)
                    || *content_role == 0
                {
                    return Err(ArchiveError::IntegrityMismatch(
                        "archived blob corrupted on disk",
                    ));
                }
                Ok(out)
            }
        }
    }
}

fn read_pack_range_from_source(
    open_files: &mut BTreeMap<u64, File>,
    src: &SealedSectorReadSource,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, ArchiveError> {
    if let Some(path) = &src.pack_path {
        let f = match open_files.entry(src.pack_id) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(v) => {
                let file = File::open(path)?;
                v.insert(file)
            }
        };
        f.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; len];
        f.read_exact(&mut buf)?;
        Ok(buf)
    } else if let Some(pack) = &src.mem_pack {
        let start = offset as usize;
        let end = start.saturating_add(len);
        if end > pack.len() {
            return Err(ArchiveError::MissingBlob);
        }
        Ok(pack[start..end].to_vec())
    } else {
        Err(ArchiveError::MissingBlob)
    }
}

pub(super) fn read_full_sealed_sector_nodes_from_source(
    src: &SealedSectorReadSource,
) -> Result<Vec<Hash32>, ArchiveError> {
    let n_nodes = (src.sector_chunks as usize) * (SEAL_NODES_PER_CHUNK as usize);
    let byte_len = n_nodes * 32;
    let mut files = BTreeMap::new();
    let bytes = read_pack_range_from_source(&mut files, src, src.pack_offset, byte_len)?;
    let mut nodes = Vec::with_capacity(n_nodes);
    for chunk in bytes.chunks_exact(32) {
        nodes.push(chunk.try_into().unwrap());
    }
    Ok(nodes)
}
