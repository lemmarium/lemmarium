//! Single-copy `256 MiB` Pack Sector DRG + Sloth-256 PoRep sealing, tail compaction,
//! on-the-fly Sloth-256 decoding, and dual-mode `0x76 ARCHIVE_AUDIT_PROOF` generation
//! (`SPEC-01 §3.4 & SPEC-03 §3.1 rc17`).

mod audit_proof;
mod read_plan;
mod seal;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
#[cfg(any(test, feature = "test-support"))]
use std::fs::OpenOptions;
#[cfg(any(test, feature = "test-support"))]
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use lemmarium_crypto::{Hash32, NodeId};
#[cfg(any(test, feature = "test-support"))]
use lemmarium_protocol::seal::SEAL_NODES_PER_CHUNK;
use lemmarium_protocol::seal::compute_replica_super_root;
use lemmarium_protocol::types::{ArchivableItem, ArchiveSealCommitment, Network};
use rusqlite::{OptionalExtension, params};

use super::{ArchiveDaStore, ArchiveError};

/// Backing source for reading a `storage_kind = 0` (`TailZst`) blob off-mutex (`R2D-05`).
#[derive(Clone, Debug)]
pub enum TailReadSource {
    /// Pre-copied compressed Wire Zstd frame (`<= 256 KiB`), immune to concurrent tail compaction.
    Bytes(Vec<u8>),
    /// Disk path to active `tail_<gen:06>.zst` (used during single-flight sector sealing).
    FilePath(PathBuf),
}

/// Immutable locator for reading nodes directly from a sealed `pack_<P>.sealed` file (or in-memory pack)
/// strictly OUTSIDE `node.core` (`tokio::task::spawn_blocking`, `R2D-05`).
#[derive(Clone, Debug)]
pub struct SealedSectorReadSource {
    pub pack_id: u64,
    pub pack_offset: u64,
    pub sector_chunks: u32,
    pub sloth_rounds: u16,
    pub sector_root: Hash32,
    pub node_id: NodeId,
    pub pack_path: Option<PathBuf>,
    pub mem_pack: Option<Vec<u8>>,
}

/// Self-contained immutable read plan for decoding an archived/staged/cached blob off-mutex (`R2D-05`).
#[derive(Clone, Debug)]
pub enum BlobReadPlan {
    ReadyRaw(Vec<u8>),
    TailZst {
        source: TailReadSource,
        tail_offset: u64,
        comp_len: u32,
        raw_len: u32,
        cid: Hash32,
        chunk_root: Hash32,
        content_role: u8,
    },
    SealedPacks {
        global_chunk_start: u64,
        num_chunks: u32,
        raw_len: u32,
        cid: Hash32,
        chunk_root: Hash32,
        content_role: u8,
        sector_chunks: u64,
        sectors: BTreeMap<u64, SealedSectorReadSource>,
    },
}

/// Immutable snapshot of a single sector ready for off-mutex DRG + Sloth-256 sealing (`R2D-05`).
#[derive(Clone, Debug)]
pub struct PendingSectorSealJob {
    pub sector_id: u64,
    pub node_id: NodeId,
    pub seal_sector_chunks: u32,
    pub sloth_rounds: u16,
    pub pack_id: u64,
    pub archive_dir: Option<PathBuf>,
    blob_plans: BTreeMap<(Hash32, u16), BlobReadPlan>,
    chunk_slots: Vec<(usize, (Hash32, u16), u32)>,
}

/// Output of off-mutex DRG + Sloth-256 sealing, ready to commit into SQLite under brief lock (`R2D-05`).
#[derive(Clone, Debug)]
pub struct CompletedSectorSeal {
    pub sector_id: u64,
    pub node_id: NodeId,
    pub seal_sector_chunks: u32,
    pub sloth_rounds: u16,
    pub pack_id: u64,
    pub sector_root: Hash32,
    pub disk_pack_offset: Option<u64>,
    pub mem_sealed_bytes: Option<Vec<u8>>,
}

/// Mode-specific immutable data snapshotted under brief lock for off-mutex `0x76` audit proof build (`R2D-05`).
#[derive(Clone, Debug)]
pub enum PendingAuditMode {
    Mode0Tail,
    Mode1Sealed {
        sector_id: u64,
        node_index: u32,
        sector_roots: Vec<Hash32>,
        sector_source: Box<SealedSectorReadSource>,
    },
}

/// Self-contained immutable job for building & signing a `0x76 ARCHIVE_AUDIT_PROOF` off-mutex (`R2D-05`).
#[derive(Clone, Debug)]
pub struct PendingAuditProofJob {
    pub audit_height: u64,
    pub network: Network,
    pub chain_context_hash: Hash32,
    pub my_node_id: NodeId,
    pub item: ArchivableItem,
    pub chunk_idx: u32,
    pub blob_plan: BlobReadPlan,
    pub mode: PendingAuditMode,
}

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
    #[cfg(any(test, feature = "test-support"))]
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
    #[cfg(any(test, feature = "test-support"))]
    pub fn corrupt_all_sealed_sectors_for_test(&mut self) -> Result<usize, ArchiveError> {
        let n = self.sealed_sector_count();
        for s in 0..n {
            self.corrupt_sealed_pack_byte_for_test(s, 37)?;
        }
        Ok(n as usize)
    }

    // -----------------------------------------------------------------------
    // Internal Pack & Sector Metadata Accessors
    // -----------------------------------------------------------------------

    fn pack_path(dir: &Path, pack_id: u64) -> PathBuf {
        dir.join(format!("pack_{pack_id:06}.sealed"))
    }

    fn make_sealed_sector_read_source(
        &self,
        meta: &SealedSectorMeta,
    ) -> Result<SealedSectorReadSource, ArchiveError> {
        let (pack_path, mem_pack) = if let Some(dir) = &self.archive_dir {
            (Some(Self::pack_path(dir, meta.pack_id)), None)
        } else {
            let pack = self
                .mem_packs
                .get(&meta.pack_id)
                .ok_or(ArchiveError::MissingBlob)?
                .clone();
            (None, Some(pack))
        };
        Ok(SealedSectorReadSource {
            pack_id: meta.pack_id,
            pack_offset: meta.pack_offset,
            sector_chunks: meta.sector_chunks,
            sloth_rounds: meta.sloth_rounds,
            sector_root: meta.sector_root,
            node_id: meta.node_id,
            pack_path,
            mem_pack,
        })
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
