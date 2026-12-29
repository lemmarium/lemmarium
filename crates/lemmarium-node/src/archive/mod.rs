//! Archive DA Cold/Hot Storage Engine (`SPEC-03 §2 & §3.1 rc17`):
//! - **Single-copy `1×` Disk Storage & Zero Inode Explosion**:
//!   - Active unsealed tail (`< 1` Sector, `< 32 MiB` on Mainnet): generation-numbered
//!     `archive/tail_<gen:06>.zst` (independent single-frame Wire Zstd `level = 3` frames).
//!   - Sealed permanent Sectors: `archive/pack_<P:06>.sealed` (`SECTORS_PER_PACK = 8` Sectors per
//!     Pack file = `256 MiB` on Mainnet -> `~40 inodes/year`). Once a blob's chunks are completely
//!     covered by sealed Sectors, its row transitions to `storage_kind = 1 (SealedOnly)` and
//!     a new compacted `archive/tail_<gen+1:06>.zst` is fsynced before atomically committing the
//!     SQLite transition and deleting the superseded generation file so ZERO duplicate copy exists!
//!   - On-the-fly `0x72 WANT_SOURCE` serving directly decodes sealed nodes from `pack_*.sealed` via
//!     `~350×` faster Sloth-256 modular squaring and re-encodes standard Wire `level = 3` Zstd in RAM.
//! - **Dual-Mode `0x76 ARCHIVE_AUDIT_PROOF` Prover (`SPEC-01 §3.4 rc17`)**:
//!   - Mode 0 (`S_required == 0`): Tail Plaintext Chunk Audit (`seal_proof_opt = None`).
//!   - Mode 1 (`S_required >= 1`): Mandatory Zero-ZK DRG + Sloth-256 Sealed PoRep (`SealAuditProof`),
//!     bound to the node's on-chain `0x07 || node_id` `ArchiveSealLeaf` (`committed_sealed_sectors`).
//! - Bounded `32 MiB` / `300 s` LRU staging pool for out-of-order `0x77` arriving before `0x80`.
//! - Hard-bounded height-pruned challenge evidence staging pool (`0x02`, `role = 5`).
//! - Bounded LRU hot source cache for non-archive nodes with strict `0x73` two-level miss contract:
//!   `0x01 NOT_FOUND` (unknown index) vs `0x00 || SourceResponse(blob_zstd = None)` (evicted hot node).

mod da_ingest;
mod pack_seal;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use lemmarium_crypto::Hash32;
use lemmarium_protocol::merkle::CHUNK_SIZE_BYTES;
use lemmarium_protocol::types::{ContentBlobRef, TxHeader};
use rusqlite::{Connection, OptionalExtension, params};

pub use da_ingest::{DaPushOutcome, SourceLookupOutcome, sign_da_receipt};

pub const WIRE_ZSTD_LEVEL: i32 = 3;
pub const WIRE_ZSTD_WINDOW_LOG: u32 = 19; // 512 KiB (`SPEC-03 §3.1`)
pub const MAX_WIRE_ZSTD_BYTES: usize = 262_656; // 256 KiB + 512 B
pub const MAX_RAW_BLOB_BYTES: usize = 262_144; // 256 KiB
pub const MAX_GOAL_STMT_RAW_BYTES: usize = 32_768; // 32 KiB (`SPEC-01 §1.5/1.7`)
pub const MAX_TX_TOTAL_RAW_BYTES: usize = 384 * 1024; // 384 KiB (`SPEC-01 §1.2/1.7`)
/// Hard defensive ceiling on `decode_wire_zstd` output (`16 MiB`), preventing 2+ GiB zip-bomb OOMs
/// while remaining large enough for genesis goals and catalog bundles.
pub const MAX_DECODE_ZSTD_RAW_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_STAGING_MAX_BYTES: usize = 32 * 1024 * 1024; // 32 MiB (`SPEC-03 §2.1 #3`)
pub const DEFAULT_STAGING_TTL: Duration = Duration::from_secs(300); // 300 s (`SPEC-03 §2.1 #3`)
pub const DEFAULT_HOT_CACHE_MAX_BYTES: usize = 1536 * 1024 * 1024; // 1.5 GiB (`SPEC-03 §3.1`)
pub const MAX_CHALLENGE_POOL_ENTRIES: usize = 256;
pub const MAX_CHALLENGE_POOL_BYTES: usize = 32 * 1024 * 1024; // 32 MiB
pub const MAX_CONFIRMED_CIDS: usize = 8_192;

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

/// Internal bounded streaming single-frame Zstd decompressor (`window_log <= 19`,
/// exact trailing-EOF check, capped at `min(max_raw_bytes, MAX_DECODE_ZSTD_RAW_BYTES)`).
/// Returns `Ok(None)` if the decompressed payload exceeds the effective raw byte limit.
pub(crate) fn zstd_decompress_bounded(
    zstd_bytes: &[u8],
    max_raw_bytes: usize,
) -> Result<Option<Vec<u8>>, std::io::Error> {
    let capped_max = max_raw_bytes.min(MAX_DECODE_ZSTD_RAW_BYTES);
    let mut dec = zstd::stream::read::Decoder::with_buffer(Cursor::new(zstd_bytes))?.single_frame();
    dec.window_log_max(WIRE_ZSTD_WINDOW_LOG)?;
    let mut out = Vec::new();
    let limit = (capped_max as u64).saturating_add(1);
    dec.by_ref().take(limit).read_to_end(&mut out)?;
    if out.len() > capped_max {
        return Ok(None);
    }
    let cursor = dec.finish();
    if cursor.position() as usize != zstd_bytes.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "trailing bytes or concatenated multi-frame zstd stream forbidden",
        ));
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

/// Streaming bounded single-frame wire Zstd decoder enforcing `window_log <= 19` (`512 KiB`),
/// exact single-frame EOF (no concatenated frames or trailing garbage), and strict defensive
/// `min(max_raw_bytes, MAX_DECODE_ZSTD_RAW_BYTES)` anti-zip-bomb limit (`SPEC-03 §3.1`).
pub fn decode_wire_zstd(zstd_bytes: &[u8], max_raw_bytes: usize) -> Result<Vec<u8>, ArchiveError> {
    if zstd_bytes.is_empty() {
        return Err(ArchiveError::Zstd("empty zstd frame".into()));
    }
    let capped_max = max_raw_bytes.min(MAX_DECODE_ZSTD_RAW_BYTES);
    let Some(out) = zstd_decompress_bounded(zstd_bytes, capped_max)
        .map_err(|e| ArchiveError::Zstd(e.to_string()))?
    else {
        return Err(ArchiveError::PayloadTooLarge {
            actual: capped_max.saturating_add(1),
            max: capped_max,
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
    raw_bytes_total: usize,
    filed_height: Option<u64>,
}

/// Unified Archive DA Single-Copy Pack + Tail Store, Out-of-Order Staging Pool, and Non-Archive Hot LRU Cache.
pub struct ArchiveDaStore {
    is_archive: bool,
    archive_dir: Option<PathBuf>,
    conn: Connection,
    /// Active tail file generation (`archive/tail_<tail_gen:06>.zst`), persisted in `archive_meta`.
    tail_gen: u64,
    /// Whether `seal_available_sectors` should check for unpromoted `storage_kind = 0` tail rows
    /// even if no new sectors completed (crash recovery between sector seal and tail compaction).
    needs_tail_compaction_check: bool,
    /// In-memory active unsealed tail (`archive/tail_<gen>.zst`), used ONLY when `archive_dir == None`.
    mem_tail: Vec<u8>,
    /// In-memory sealed Pack files (`archive/pack_<P:06>.sealed`), used ONLY when `archive_dir == None`.
    mem_packs: BTreeMap<u64, Vec<u8>>,
    /// Out-of-order `0x77` staging pool (`<= 32 MiB` LRU, `300 s` TTL, `SPEC-03 §2.1 #3`).
    staging: BTreeMap<Hash32, StagedTxEntry>,
    staging_order: VecDeque<Hash32>,
    staging_bytes: usize,
    staging_max_bytes: usize,
    staging_ttl: Duration,
    /// Hard-bounded height-pruned `0x02 PROOF_CHALLENGE` (`role = 5`) pool (`SPEC-03 §2.1 #2`).
    challenge_pool: BTreeMap<Hash32, ChallengeStagedEntry>,
    challenge_pool_bytes: usize,
    /// Non-archive bounded LRU hot blob cache (`<= 1.5 GiB` default, `SPEC-03 §3.1`).
    hot_cache: BTreeMap<(Hash32, u16), Vec<u8>>,
    hot_cache_order: VecDeque<(Hash32, u16)>,
    hot_cache_bytes: usize,
    hot_cache_max_bytes: usize,
    /// Bounded FIFO set of `tx_cid`s validated via `0x80` (or committed in `0x11`) awaiting `0x77`.
    confirmed_cids: BTreeSet<Hash32>,
    confirmed_cids_order: VecDeque<Hash32>,
}

impl ArchiveDaStore {
    /// Open a disk-backed `ArchiveDaStore` under `data_dir/archive/` (`tail_<gen:06>.zst` + `pack_*.sealed` + SQLite index),
    /// executing deterministic crash recovery on stale tail/tmp files and uncommitted pack/tail appends.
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

            CREATE TABLE IF NOT EXISTS archive_meta (
                k TEXT PRIMARY KEY,
                v BLOB NOT NULL
            );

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

        let tail_gen_opt: Option<Vec<u8>> = conn
            .query_row(
                "SELECT v FROM archive_meta WHERE k = 'tail_gen'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let tail_gen = match tail_gen_opt {
            Some(bytes) => {
                let arr: [u8; 8] = bytes.try_into().map_err(|_| {
                    ArchiveError::IntegrityMismatch("invalid archive_meta tail_gen length")
                })?;
                u64::from_be_bytes(arr)
            }
            None => {
                conn.execute(
                    "INSERT OR REPLACE INTO archive_meta (k, v) VALUES ('tail_gen', ?1)",
                    params![0u64.to_be_bytes().as_slice()],
                )?;
                0u64
            }
        };

        if let Some(ref dir) = archive_dir {
            Self::recover_disk_state(dir, &conn, tail_gen)?;
        }

        Ok(Self {
            is_archive,
            archive_dir,
            conn,
            tail_gen,
            needs_tail_compaction_check: true,
            mem_tail: Vec::new(),
            mem_packs: BTreeMap::new(),
            staging: BTreeMap::new(),
            staging_order: VecDeque::new(),
            staging_bytes: 0,
            staging_max_bytes: DEFAULT_STAGING_MAX_BYTES,
            staging_ttl: DEFAULT_STAGING_TTL,
            challenge_pool: BTreeMap::new(),
            challenge_pool_bytes: 0,
            hot_cache: BTreeMap::new(),
            hot_cache_order: VecDeque::new(),
            hot_cache_bytes: 0,
            hot_cache_max_bytes,
            confirmed_cids: BTreeSet::new(),
            confirmed_cids_order: VecDeque::new(),
        })
    }

    /// Deterministic crash recovery on startup (`P3D-11`):
    /// 1. Gracefully migrate legacy `tail.zst` -> `tail_000000.zst` when `tail_gen == 0`.
    /// 2. Delete all `*.tmp` files and stale `tail_<g>.zst` where `g != tail_gen`.
    /// 3. Truncate every `pack_<P>.sealed` file to its exact SQLite-committed byte end
    ///    `MAX(pack_offset + sector_chunks * 4096)` (deleting empty 0-byte orphan pack files).
    /// 4. Truncate active `tail_<tail_gen:06>.zst` to its exact SQLite-committed byte end
    ///    `MAX(tail_offset + comp_len)` across `storage_kind = 0` rows.
    fn recover_disk_state(dir: &Path, conn: &Connection, tail_gen: u64) -> Result<(), ArchiveError> {
        let legacy_tail = dir.join("tail.zst");
        let gen0_tail = Self::tail_path_for_gen(dir, 0);
        if tail_gen == 0 && legacy_tail.exists() && !gen0_tail.exists() {
            fs::rename(&legacy_tail, &gen0_tail)?;
        }

        for entry_res in fs::read_dir(dir)? {
            let entry = entry_res?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(fname) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if fname.ends_with(".tmp") || fname == "tail.zst" {
                let _ = fs::remove_file(&path);
                continue;
            }
            if let Some(g) = Self::parse_tail_gen(&fname) {
                if g != tail_gen {
                    let _ = fs::remove_file(&path);
                }
                continue;
            }
            if let Some(pack_id) = Self::parse_pack_id(&fname) {
                let committed_len: u64 = conn.query_row(
                    "SELECT COALESCE(MAX(pack_offset + sector_chunks * 4096), 0)
                     FROM sealed_sectors WHERE pack_id = ?1",
                    params![pack_id as i64],
                    |r| r.get::<_, i64>(0),
                )? as u64;
                if committed_len == 0 {
                    let _ = fs::remove_file(&path);
                } else {
                    let actual_len = fs::metadata(&path)?.len();
                    if actual_len > committed_len {
                        let f = OpenOptions::new().write(true).open(&path)?;
                        f.set_len(committed_len)?;
                        f.sync_all()?;
                    }
                }
            }
        }

        let active_tail = Self::tail_path_for_gen(dir, tail_gen);
        if active_tail.exists() {
            let committed_tail_len: u64 = conn.query_row(
                "SELECT COALESCE(MAX(tail_offset + comp_len), 0)
                 FROM archive_blobs WHERE storage_kind = 0",
                [],
                |r| r.get::<_, i64>(0),
            )? as u64;
            let actual_len = fs::metadata(&active_tail)?.len();
            if actual_len > committed_tail_len {
                let f = OpenOptions::new().write(true).open(&active_tail)?;
                f.set_len(committed_tail_len)?;
                f.sync_all()?;
            }
        }
        Ok(())
    }

    fn parse_tail_gen(fname: &str) -> Option<u64> {
        fname
            .strip_prefix("tail_")?
            .strip_suffix(".zst")?
            .parse::<u64>()
            .ok()
    }

    fn parse_pack_id(fname: &str) -> Option<u64> {
        fname
            .strip_prefix("pack_")?
            .strip_suffix(".sealed")?
            .parse::<u64>()
            .ok()
    }

    /// Mark a `tx_cid` as confirmed (from `0x80` Gossip or committed `0x11` state).
    pub fn mark_confirmed(&mut self, tx_cid: Hash32) {
        if !self.is_archive || self.has_archived_blob(&tx_cid, 0) {
            self.confirmed_cids.remove(&tx_cid);
            return;
        }
        self.insert_confirmed_cid(tx_cid);
    }

    pub(crate) fn insert_confirmed_cid(&mut self, tx_cid: Hash32) {
        if !self.confirmed_cids.insert(tx_cid) {
            return;
        }
        self.confirmed_cids_order.push_back(tx_cid);
        while self.confirmed_cids.len() > MAX_CONFIRMED_CIDS {
            let Some(oldest) = self.confirmed_cids_order.pop_front() else {
                break;
            };
            self.confirmed_cids.remove(&oldest);
        }
        if self.confirmed_cids_order.len() > MAX_CONFIRMED_CIDS * 2 {
            self.confirmed_cids_order
                .retain(|cid| self.confirmed_cids.contains(cid));
        }
    }

    /// Active tail file generation counter (`tail_<gen:06>.zst`).
    pub fn tail_gen(&self) -> u64 {
        self.tail_gen
    }

    pub(crate) fn needs_tail_compaction_check(&self) -> bool {
        self.needs_tail_compaction_check
    }

    pub(crate) fn has_tail_blobs(&self) -> bool {
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM archive_blobs WHERE storage_kind = 0)",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            != 0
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

    /// Current byte size of active unsealed `archive/tail_<gen:06>.zst` (`0` once all blobs are sealed!).
    pub fn tail_zst_bytes(&self) -> u64 {
        if let Some(dir) = &self.archive_dir {
            let p = Self::tail_path_for_gen(dir, self.tail_gen);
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

    pub fn challenge_pool_len(&self) -> usize {
        self.challenge_pool.len()
    }

    pub fn challenge_pool_bytes(&self) -> usize {
        self.challenge_pool_bytes
    }

    // -----------------------------------------------------------------------
    // Shared Tail Storage Helpers
    // -----------------------------------------------------------------------

    pub(super) fn tail_path_for_gen(dir: &Path, tail_gen: u64) -> PathBuf {
        dir.join(format!("tail_{tail_gen:06}.zst"))
    }

    fn read_tail_slice(&self, offset: u64, len: usize) -> Result<Vec<u8>, ArchiveError> {
        if let Some(dir) = &self.archive_dir {
            let p = Self::tail_path_for_gen(dir, self.tail_gen);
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
