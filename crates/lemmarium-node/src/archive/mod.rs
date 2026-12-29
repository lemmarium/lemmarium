//! Archive DA Cold/Hot Storage Engine (`SPEC-03 §2 & §3.1 rc17`):
//! - **Single-copy `1×` Disk Storage & Zero Inode Explosion**:
//!   - Active unsealed tail (`< 1` Sector, `< 32 MiB` on Mainnet): `archive/tail.zst` (independent
//!     Wire Zstd `level = 3` frames).
//!   - Sealed permanent Sectors: `archive/pack_<P:06>.sealed` (`SECTORS_PER_PACK = 8` Sectors per
//!     Pack file = `256 MiB` on Mainnet -> `~40 inodes/year`). Once a blob's chunks are completely
//!     covered by sealed Sectors, its row transitions to `storage_kind = 1 (SealedOnly)` and
//!     `archive/tail.zst` is compacted/truncated so ZERO duplicate plaintext or cold Zstd copy exists!
//!   - On-the-fly `0x72 WANT_SOURCE` serving directly decodes sealed nodes from `pack_*.sealed` via
//!     `~350×` faster Sloth-256 modular squaring and re-encodes standard Wire `level = 3` Zstd in RAM.
//! - **Dual-Mode `0x76 ARCHIVE_AUDIT_PROOF` Prover (`SPEC-01 §3.4 rc17`)**:
//!   - Mode 0 (`S_required == 0`): Tail Plaintext Chunk Audit (`seal_proof_opt = None`).
//!   - Mode 1 (`S_required >= 1`): Mandatory Zero-ZK DRG + Sloth-256 Sealed PoRep (`SealAuditProof`),
//!     bound to the node's on-chain `0x07 || node_id` `ArchiveSealLeaf` (`committed_sealed_sectors`).
//! - Bounded `32 MiB` / `300 s` LRU staging pool for out-of-order `0x77` arriving before `0x80`.
//! - Height-bounded challenge evidence staging pool (`0x02`, `role = 5`, NO wall-clock TTL!).
//! - Bounded LRU hot source cache for non-archive nodes with strict `0x73` two-level miss contract:
//!   `0x01 NOT_FOUND` (unknown index) vs `0x00 || SourceResponse(blob_zstd = None)` (evicted hot node).

mod da_ingest;
mod pack_seal;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use lemmarium_crypto::Hash32;
use lemmarium_protocol::merkle::CHUNK_SIZE_BYTES;
use lemmarium_protocol::types::{ContentBlobRef, TxHeader};
use rusqlite::Connection;

pub use da_ingest::{DaPushOutcome, SourceLookupOutcome, sign_da_receipt};

pub const WIRE_ZSTD_LEVEL: i32 = 3;
pub const WIRE_ZSTD_WINDOW_LOG: u32 = 19; // 512 KiB (`SPEC-03 §3.1`)
pub const MAX_WIRE_ZSTD_BYTES: usize = 262_656; // 256 KiB + 512 B
pub const MAX_RAW_BLOB_BYTES: usize = 262_144; // 256 KiB
pub const DEFAULT_STAGING_MAX_BYTES: usize = 32 * 1024 * 1024; // 32 MiB (`SPEC-03 §2.1 #3`)
pub const DEFAULT_STAGING_TTL: Duration = Duration::from_secs(300); // 300 s (`SPEC-03 §2.1 #3`)
pub const DEFAULT_HOT_CACHE_MAX_BYTES: usize = 1536 * 1024 * 1024; // 1.5 GiB (`SPEC-03 §3.1`)

/// Number of completed Sectors grouped into a single `archive/pack_<P:06>.sealed` Pack file
/// (`8 × 32 MiB = 256 MiB` on Mainnet -> `~40 inodes/year`, `SPEC-03 §3.1 rc17`).
pub const SECTORS_PER_PACK: u64 = 8;

const STORAGE_KIND_TAIL_ZST: i64 = 0;
const STORAGE_KIND_SEALED_ONLY: i64 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArchiveError {
    Io(String),
    Sqlite(String),
    Zstd(String),
    PayloadTooLarge { actual: usize, max: usize },
    IntegrityMismatch(&'static str),
    MissingBlob,
    InsufficientSealedSectors,
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ArchiveError {}

impl From<std::io::Error> for ArchiveError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

impl From<rusqlite::Error> for ArchiveError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e.to_string())
    }
}

/// Deterministic `4 KiB` chunk count for an archivable blob (`ceil(raw_bytes / CHUNK_SIZE_BYTES)`, min 1).
#[inline]
pub(crate) fn archivable_chunk_count(raw_bytes: u32) -> u64 {
    (raw_bytes as u64).div_ceil(CHUNK_SIZE_BYTES as u64).max(1)
}

/// Internal bounded streaming Zstd compressor (`level = 3`, `window_log = 19`).
pub(crate) fn zstd_compress_bounded(raw: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), WIRE_ZSTD_LEVEL)?;
    enc.window_log(WIRE_ZSTD_WINDOW_LOG)?;
    enc.write_all(raw)?;
    enc.finish()
}

/// Internal bounded streaming Zstd decompressor (`window_log <= 19`, capped at `max_raw_bytes`).
/// Returns `Ok(None)` if the decompressed payload exceeds `max_raw_bytes`.
pub(crate) fn zstd_decompress_bounded(
    zstd_bytes: &[u8],
    max_raw_bytes: usize,
) -> Result<Option<Vec<u8>>, std::io::Error> {
    let mut dec = zstd::stream::read::Decoder::new(zstd_bytes)?;
    dec.window_log_max(WIRE_ZSTD_WINDOW_LOG)?;
    let mut out = Vec::new();
    let limit = (max_raw_bytes as u64).saturating_add(1);
    dec.take(limit).read_to_end(&mut out)?;
    if out.len() > max_raw_bytes {
        return Ok(None);
    }
    Ok(Some(out))
}

/// Encode raw source/statement/evidence bytes into standard wire Zstd (`SPEC-03 §3.1`):
/// single frame, no dictionary, `level = 3`, `window_log <= 19` (`512 KiB`), `<= 262,656 B`.
pub fn encode_wire_zstd(raw: &[u8]) -> Result<Vec<u8>, ArchiveError> {
    if raw.is_empty() {
        return Err(ArchiveError::IntegrityMismatch("empty blob forbidden"));
    }
    if raw.len() > MAX_RAW_BLOB_BYTES {
        return Err(ArchiveError::PayloadTooLarge {
            actual: raw.len(),
            max: MAX_RAW_BLOB_BYTES,
        });
    }
    let out = zstd_compress_bounded(raw).map_err(|e| ArchiveError::Zstd(e.to_string()))?;
    if out.len() > MAX_WIRE_ZSTD_BYTES {
        return Err(ArchiveError::PayloadTooLarge {
            actual: out.len(),
            max: MAX_WIRE_ZSTD_BYTES,
        });
    }
    Ok(out)
}

/// Streaming bounded wire Zstd decoder enforcing `window_log <= 19` (`512 KiB`) and strict
/// `max_raw_bytes` anti-zip-bomb limit (`SPEC-03 §3.1`).
pub fn decode_wire_zstd(zstd_bytes: &[u8], max_raw_bytes: usize) -> Result<Vec<u8>, ArchiveError> {
    if zstd_bytes.is_empty() {
        return Err(ArchiveError::Zstd("empty zstd frame".into()));
    }
    let Some(out) = zstd_decompress_bounded(zstd_bytes, max_raw_bytes)
        .map_err(|e| ArchiveError::Zstd(e.to_string()))?
    else {
        return Err(ArchiveError::PayloadTooLarge {
            actual: max_raw_bytes.saturating_add(1),
            max: max_raw_bytes,
        });
    };
    if out.is_empty() {
        return Err(ArchiveError::IntegrityMismatch(
            "decompressed blob is empty",
        ));
    }
    Ok(out)
}

#[derive(Clone)]
struct StagedTxEntry {
    tx_header: TxHeader,
    blobs: Vec<(u16, ContentBlobRef, Vec<u8>)>,
    raw_bytes_total: usize,
    staged_at: Instant,
}

#[derive(Clone)]
struct ChallengeStagedEntry {
    tx_header: TxHeader,
    blobs: BTreeMap<u16, (ContentBlobRef, Vec<u8>)>,
    filed_height: Option<u64>,
}

/// Unified Archive DA Single-Copy Pack + Tail Store, Out-of-Order Staging Pool, and Non-Archive Hot LRU Cache.
pub struct ArchiveDaStore {
    is_archive: bool,
    archive_dir: Option<PathBuf>,
    conn: Connection,
    /// In-memory active unsealed tail (`archive/tail.zst`), used ONLY when `archive_dir == None`.
    mem_tail: Vec<u8>,
    /// In-memory sealed Pack files (`archive/pack_<P:06>.sealed`), used ONLY when `archive_dir == None`.
    mem_packs: BTreeMap<u64, Vec<u8>>,
    /// Out-of-order `0x77` staging pool (`<= 32 MiB` LRU, `300 s` TTL, `SPEC-03 §2.1 #3`).
    staging: BTreeMap<Hash32, StagedTxEntry>,
    staging_order: VecDeque<Hash32>,
    staging_bytes: usize,
    staging_max_bytes: usize,
    staging_ttl: Duration,
    /// Height-bounded `0x02 PROOF_CHALLENGE` (`role = 5`) pool (NO wall-clock TTL, `SPEC-03 §2.1 #2`).
    challenge_pool: BTreeMap<Hash32, ChallengeStagedEntry>,
    /// Non-archive bounded LRU hot blob cache (`<= 1.5 GiB` default, `SPEC-03 §3.1`).
    hot_cache: BTreeMap<(Hash32, u16), Vec<u8>>,
    hot_cache_order: VecDeque<(Hash32, u16)>,
    hot_cache_bytes: usize,
    hot_cache_max_bytes: usize,
    /// Set of `tx_cid`s already validated via `0x80 COMMITTEE_CONFIRM` (or committed in `0x11`).
    confirmed_cids: BTreeSet<Hash32>,
}

impl ArchiveDaStore {
    /// Open a disk-backed `ArchiveDaStore` under `data_dir/archive/` (`tail.zst` + `pack_*.sealed` + SQLite index).
    pub fn open(
        data_dir: impl AsRef<Path>,
        is_archive: bool,
        hot_cache_max_bytes: usize,
    ) -> Result<Self, ArchiveError> {
        let archive_dir = data_dir.as_ref().join("archive");
        fs::create_dir_all(&archive_dir)?;
        let db_path = archive_dir.join("archive_index.sqlite");
        let conn = Connection::open(db_path)?;
        Self::setup(Some(archive_dir), conn, is_archive, hot_cache_max_bytes)
    }

    /// Open an in-memory `ArchiveDaStore` with the exact same SQLite schema & single-copy Pack engine.
    pub fn open_in_memory(is_archive: bool, hot_cache_max_bytes: usize) -> Result<Self, ArchiveError> {
        let conn = Connection::open_in_memory()?;
        Self::setup(None, conn, is_archive, hot_cache_max_bytes)
    }

    fn setup(
        archive_dir: Option<PathBuf>,
        conn: Connection,
        is_archive: bool,
        hot_cache_max_bytes: usize,
    ) -> Result<Self, ArchiveError> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;

            CREATE TABLE IF NOT EXISTS archive_blobs (
                tx_cid BLOB NOT NULL,
                blob_index INTEGER NOT NULL,
                storage_kind INTEGER NOT NULL,
                tail_offset INTEGER NOT NULL,
                comp_len INTEGER NOT NULL,
                raw_len INTEGER NOT NULL,
                cid BLOB NOT NULL,
                chunk_root BLOB NOT NULL,
                content_role INTEGER NOT NULL,
                global_chunk_start INTEGER,
                num_chunks INTEGER NOT NULL,
                PRIMARY KEY (tx_cid, blob_index)
            );
            CREATE INDEX IF NOT EXISTS idx_archive_blobs_kind ON archive_blobs (storage_kind);

            CREATE TABLE IF NOT EXISTS sealed_sectors (
                sector_id INTEGER PRIMARY KEY,
                pack_id INTEGER NOT NULL,
                pack_offset INTEGER NOT NULL,
                sector_chunks INTEGER NOT NULL,
                sloth_rounds INTEGER NOT NULL,
                sector_root BLOB NOT NULL,
                node_id BLOB NOT NULL
            );
            ",
        )?;
        Ok(Self {
            is_archive,
            archive_dir,
            conn,
            mem_tail: Vec::new(),
            mem_packs: BTreeMap::new(),
            staging: BTreeMap::new(),
            staging_order: VecDeque::new(),
            staging_bytes: 0,
            staging_max_bytes: DEFAULT_STAGING_MAX_BYTES,
            staging_ttl: DEFAULT_STAGING_TTL,
            challenge_pool: BTreeMap::new(),
            hot_cache: BTreeMap::new(),
            hot_cache_order: VecDeque::new(),
            hot_cache_bytes: 0,
            hot_cache_max_bytes,
            confirmed_cids: BTreeSet::new(),
        })
    }

    /// Mark a `tx_cid` as confirmed (from `0x80` Gossip or committed `0x11` state).
    pub fn mark_confirmed(&mut self, tx_cid: Hash32) {
        self.confirmed_cids.insert(tx_cid);
    }

    /// Count of permanently stored blobs in SQLite index.
    pub fn archived_blob_count(&self) -> usize {
        self.conn
            .query_row("SELECT COUNT(*) FROM archive_blobs", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap_or(0) as usize
    }

    /// Number of contiguous Sectors sealed in `sealed_sectors` (`0..sealed_count`).
    pub fn sealed_sector_count(&self) -> u64 {
        self.conn
            .query_row("SELECT COUNT(*) FROM sealed_sectors", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap_or(0) as u64
    }

    /// Current byte size of active unsealed `archive/tail.zst` (`0` once all blobs are sealed!).
    pub fn tail_zst_bytes(&self) -> u64 {
        if let Some(dir) = &self.archive_dir {
            let p = Self::tail_path(dir);
            fs::metadata(p).map(|m| m.len()).unwrap_or(0)
        } else {
            self.mem_tail.len() as u64
        }
    }

    /// Count of distinct `pack_<P>.sealed` files currently stored (`ceil(sealed_sectors / 8)`).
    pub fn pack_file_count(&self) -> usize {
        if let Some(dir) = &self.archive_dir {
            fs::read_dir(dir)
                .map(|rd| {
                    rd.filter_map(Result::ok)
                        .filter(|e| {
                            e.file_name()
                                .to_str()
                                .is_some_and(|n| n.starts_with("pack_") && n.ends_with(".sealed"))
                        })
                        .count()
                })
                .unwrap_or(0)
        } else {
            self.mem_packs.len()
        }
    }

    pub fn staging_count(&self) -> usize {
        self.staging.len()
    }

    pub fn hot_cache_bytes(&self) -> usize {
        self.hot_cache_bytes
    }

    pub fn staging_bytes(&self) -> usize {
        self.staging_bytes
    }

    // -----------------------------------------------------------------------
    // Shared Tail Storage Helpers
    // -----------------------------------------------------------------------

    fn tail_path(dir: &Path) -> PathBuf {
        dir.join("tail.zst")
    }

    fn read_tail_slice(&self, offset: u64, len: usize) -> Result<Vec<u8>, ArchiveError> {
        if let Some(dir) = &self.archive_dir {
            let p = Self::tail_path(dir);
            let mut f = File::open(&p)?;
            f.seek(SeekFrom::Start(offset))?;
            let mut buf = vec![0u8; len];
            f.read_exact(&mut buf)?;
            Ok(buf)
        } else {
            let start = offset as usize;
            let end = start.saturating_add(len);
            if end > self.mem_tail.len() {
                return Err(ArchiveError::MissingBlob);
            }
            Ok(self.mem_tail[start..end].to_vec())
        }
    }
}
