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
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub use lemmarium_common::zstd_codec::{
    CLI_SUBMIT_ZSTD_DEFAULT_LEVEL, CLI_SUBMIT_ZSTD_ESCALATION_LEVELS, MAX_DECODE_ZSTD_RAW_BYTES,
    MAX_GENESIS_GOALS_RAW_BYTES, MAX_GENESIS_GOALS_ZSTD_BYTES, MAX_GOAL_STMT_RAW_BYTES,
    MAX_RAW_BLOB_BYTES, MAX_TX_TOTAL_RAW_BYTES, MAX_WIRE_ZSTD_BYTES, OFFLINE_BUNDLE_ZSTD_LEVEL,
    STUB_ZSTD_LEVEL, WIRE_ZSTD_LEVEL, WIRE_ZSTD_WINDOW_LOG, ZstdCodecError,
    decode_genesis_goals_zstd, decode_wire_zstd, encode_genesis_goals_zstd, encode_wire_zstd,
    encode_wire_zstd_with_level, zstd_compress_bounded_with_level, zstd_decompress_bounded,
};
use lemmarium_crypto::{Hash32, sha256};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, decode_strict_cbor, encode_cbor};
use lemmarium_protocol::merkle::{CHUNK_SIZE_BYTES, chunk_root};
use lemmarium_protocol::types::{ContentBlobRef, TxHeader, TxPayloadHead};
use rusqlite::{Connection, OptionalExtension, params};

pub use da_ingest::{DaPushOutcome, SourceLookupOutcome, SourceLookupPlan, sign_da_receipt};
pub use pack_seal::{
    BlobReadPlan, CompletedSectorSeal, PendingAuditMode, PendingAuditProofJob,
    PendingSectorSealJob, SealedSectorReadSource, TailReadSource,
};

pub const DEFAULT_STAGING_MAX_BYTES: usize = 32 * 1024 * 1024; // 32 MiB (`SPEC-03 §2.1 #3`)
pub const DEFAULT_STAGING_TTL: Duration = Duration::from_secs(300); // 300 s (`SPEC-03 §2.1 #3`)
pub const DEFAULT_HOT_CACHE_MAX_BYTES: usize = 512 * 1024 * 1024; // 512 MiB (safe for 8 GiB VPS + 6 GiB sandbox)
pub const MAX_CHALLENGE_POOL_ENTRIES: usize = 256;
pub const MAX_CHALLENGE_POOL_BYTES: usize = 32 * 1024 * 1024; // 32 MiB
/// Per-sender byte cap inside `challenge_pool` (`2 MiB` out of `32 MiB`, `R2D-02`).
pub const MAX_CHALLENGE_POOL_BYTES_PER_SENDER: usize = 2 * 1024 * 1024;
pub const MAX_CONFIRMED_CIDS: usize = 8_192;
const DEFAULT_TX_INCLUSION_WINDOW_BLOCKS: u64 = 15;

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
    ChallengePoolFull,
    ChallengePoolRejected(&'static str),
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

impl From<ZstdCodecError> for ArchiveError {
    fn from(e: ZstdCodecError) -> Self {
        match e {
            ZstdCodecError::Zstd(s) => Self::Zstd(s),
            ZstdCodecError::PayloadTooLarge { actual, max } => Self::PayloadTooLarge { actual, max },
            ZstdCodecError::IntegrityMismatch(s) => Self::IntegrityMismatch(s),
        }
    }
}

/// Deterministic `4 KiB` chunk count for an archivable blob (`ceil(raw_bytes / CHUNK_SIZE_BYTES)`, min 1).
#[inline]
pub(crate) fn archivable_chunk_count(raw_bytes: u32) -> u64 {
    (raw_bytes as u64).div_ceil(CHUNK_SIZE_BYTES as u64).max(1)
}

#[derive(Clone)]
struct StagedTxEntry {
    tx_header: TxHeader,
    blobs: Vec<(u16, ContentBlobRef, Vec<u8>)>,
    raw_bytes_total: usize,
    staged_at: Instant,
}

#[derive(Clone)]
pub(super) struct ChallengeStagedEntry {
    tx_header: TxHeader,
    target_tx_cid: Hash32,
    blobs: BTreeMap<u16, (ContentBlobRef, Vec<u8>)>,
    raw_bytes_total: usize,
    filed_height: Option<u64>,
    has_signed_receipt: bool,
}

/// Unified Archive DA Single-Copy Pack + Tail Store, Out-of-Order Staging Pool, and Non-Archive Hot LRU Cache.
pub struct ArchiveDaStore {
    is_archive: bool,
    archive_dir: Option<PathBuf>,
    conn: Connection,
    /// Active tail file generation (`archive/tail_<tail_gen:06>.zst`), persisted in `archive_meta`.
    tail_gen: u64,
    /// Whether `seal_available_sectors` should check for unpromoted `storage_kind = 0` tail rows
    /// or expired unincluded orphans even if no new sectors completed.
    needs_tail_compaction_check: bool,
    /// Latest committed block height and inclusion window known to the archive store (`R2D-02`, `R2D-09`).
    last_known_height: u64,
    last_known_inclusion_window: u64,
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
                expire_after_height INTEGER,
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

        let (challenge_pool, challenge_pool_bytes) = if let Some(ref dir) = archive_dir {
            Self::recover_disk_state(dir, &conn, tail_gen)?;
            Self::load_persisted_challenge_staging(dir, &conn, is_archive)?
        } else {
            (BTreeMap::new(), 0usize)
        };

        Ok(Self {
            is_archive,
            archive_dir,
            conn,
            tail_gen,
            needs_tail_compaction_check: true,
            last_known_height: 0,
            last_known_inclusion_window: DEFAULT_TX_INCLUSION_WINDOW_BLOCKS,
            mem_tail: Vec::new(),
            mem_packs: BTreeMap::new(),
            staging: BTreeMap::new(),
            staging_order: VecDeque::new(),
            staging_bytes: 0,
            staging_max_bytes: DEFAULT_STAGING_MAX_BYTES,
            staging_ttl: DEFAULT_STAGING_TTL,
            challenge_pool,
            challenge_pool_bytes,
            hot_cache: BTreeMap::new(),
            hot_cache_order: VecDeque::new(),
            hot_cache_bytes: 0,
            hot_cache_max_bytes,
            confirmed_cids: BTreeSet::new(),
            confirmed_cids_order: VecDeque::new(),
        })
    }

    /// Deterministic crash recovery on startup (`P3D-11`):
    /// 1. Delete all `*.tmp` files and stale `tail_<g>.zst` where `g != tail_gen`.
    /// 2. Truncate every `pack_<P>.sealed` file to its exact SQLite-committed byte end
    ///    `MAX(pack_offset + sector_chunks * 4096)` (deleting empty 0-byte orphan pack files).
    /// 3. Truncate active `tail_<tail_gen:06>.zst` to its exact SQLite-committed byte end
    ///    `MAX(tail_offset + comp_len)` across `storage_kind = 0` rows.
    fn recover_disk_state(dir: &Path, conn: &Connection, tail_gen: u64) -> Result<(), ArchiveError> {
        for entry_res in fs::read_dir(dir)? {
            let entry = entry_res?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(fname) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if fname.ends_with(".tmp") {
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

    pub fn is_archive(&self) -> bool {
        self.is_archive
    }

    /// Update the store's view of `(local_head, tx_inclusion_window_blocks)` (`R2D-02`, `R2D-09`).
    pub fn set_chain_tip_params(&mut self, local_head: u64, tx_inclusion_window_blocks: u64) {
        self.last_known_height = local_head;
        if tx_inclusion_window_blocks > 0 {
            self.last_known_inclusion_window = tx_inclusion_window_blocks;
        }
    }

    pub(crate) fn has_expired_tail_orphans(&self, local_head: u64) -> bool {
        self.conn
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM archive_blobs
                    WHERE storage_kind = 0
                      AND expire_after_height IS NOT NULL
                      AND expire_after_height < ?1
                 )",
                params![local_head as i64],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            != 0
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
    // Durable `0x02 PROOF_CHALLENGE` Staging Disk Helpers (`R2D-02`)
    // -----------------------------------------------------------------------

    fn challenge_staging_dir(dir: &Path) -> PathBuf {
        dir.join("challenge_staging")
    }

    fn challenge_staging_path(dir: &Path, tx_cid: &Hash32) -> PathBuf {
        Self::challenge_staging_dir(dir).join(format!("{}.cbor", hex::encode(tx_cid)))
    }

    fn encode_challenge_staged_cbor(entry: &ChallengeStagedEntry) -> Vec<u8> {
        let blobs_arr = entry
            .blobs
            .iter()
            .map(|(idx, (bref, raw))| {
                CborValue::Array(vec![
                    CborValue::uint(*idx as u64),
                    bref.to_cbor(),
                    CborValue::bytes(raw.clone()),
                ])
            })
            .collect();
        encode_cbor(&CborValue::Array(vec![
            entry.tx_header.to_cbor(),
            CborValue::Bool(entry.has_signed_receipt),
            CborValue::opt(entry.filed_height, CborValue::uint),
            CborValue::Array(blobs_arr),
        ]))
    }

    fn decode_challenge_staged_cbor(
        expected_cid: &Hash32,
        bytes: &[u8],
    ) -> Option<ChallengeStagedEntry> {
        let val = decode_strict_cbor(bytes).ok()?;
        let arr = val.as_array_exact(4).ok()?;
        let tx_header = TxHeader::from_cbor(&arr[0]).ok()?;
        if &tx_header.tx_cid() != expected_cid {
            return None;
        }
        let TxPayloadHead::ProofChallenge { target_tx_cid, .. } = &tx_header.payload_head else {
            return None;
        };
        let target_tx_cid = *target_tx_cid;
        let has_signed_receipt = arr[1].as_bool().ok()?;
        let filed_height = arr[2].as_opt(CborValue::as_u64).ok()?;
        let blobs_arr = arr[3].as_array().ok()?;
        if blobs_arr.is_empty() || blobs_arr.len() > 33 {
            return None;
        }
        let mut blobs = BTreeMap::new();
        let mut raw_bytes_total = 0usize;
        for item in blobs_arr {
            let p = item.as_array_exact(3).ok()?;
            let idx = p[0].as_u16().ok()?;
            let bref = ContentBlobRef::from_cbor(&p[1]).ok()?;
            let raw = p[2].as_bytes().ok()?.to_vec();
            if bref.role != 5
                || raw.is_empty()
                || raw.len() != bref.raw_bytes as usize
                || sha256(&raw) != bref.cid
                || chunk_root(&raw).ok() != Some(bref.chunk_root)
            {
                return None;
            }
            raw_bytes_total = raw_bytes_total.saturating_add(raw.len());
            blobs.insert(idx, (bref, raw));
        }
        Some(ChallengeStagedEntry {
            tx_header,
            target_tx_cid,
            blobs,
            raw_bytes_total,
            filed_height,
            has_signed_receipt,
        })
    }

    pub(super) fn persist_challenge_staged_to_disk(
        &self,
        tx_cid: &Hash32,
        entry: &ChallengeStagedEntry,
    ) -> Result<(), ArchiveError> {
        let Some(dir) = &self.archive_dir else {
            return Ok(());
        };
        let staging_dir = Self::challenge_staging_dir(dir);
        fs::create_dir_all(&staging_dir)?;
        let path = Self::challenge_staging_path(dir, tx_cid);
        let bytes = Self::encode_challenge_staged_cbor(entry);
        crate::wal::atomic_write_file(&path, &bytes)?;
        Ok(())
    }

    pub(super) fn remove_challenge_staged_from_disk(&self, tx_cid: &Hash32) {
        if let Some(dir) = &self.archive_dir {
            let path = Self::challenge_staging_path(dir, tx_cid);
            let _ = fs::remove_file(path);
        }
    }

    fn load_persisted_challenge_staging(
        dir: &Path,
        conn: &Connection,
        is_archive: bool,
    ) -> Result<(BTreeMap<Hash32, ChallengeStagedEntry>, usize), ArchiveError> {
        let staging_dir = Self::challenge_staging_dir(dir);
        if !staging_dir.exists() {
            return Ok((BTreeMap::new(), 0));
        }
        let mut pool = BTreeMap::new();
        let mut total_bytes = 0usize;
        for entry_res in fs::read_dir(&staging_dir)? {
            let entry = entry_res?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(fname) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if fname.ends_with(".tmp") {
                let _ = fs::remove_file(&path);
                continue;
            }
            let Some(stem) = fname.strip_suffix(".cbor") else {
                continue;
            };
            let Ok(cid_vec) = hex::decode(stem) else {
                let _ = fs::remove_file(&path);
                continue;
            };
            let Ok(tx_cid): Result<Hash32, _> = cid_vec.try_into() else {
                let _ = fs::remove_file(&path);
                continue;
            };
            let Ok(raw_file) = fs::read(&path) else {
                continue;
            };
            let Some(staged) = Self::decode_challenge_staged_cbor(&tx_cid, &raw_file) else {
                let _ = fs::remove_file(&path);
                continue;
            };
            if is_archive {
                let all_archived = staged.blobs.keys().all(|&bidx| {
                    conn.query_row(
                        "SELECT EXISTS(SELECT 1 FROM archive_blobs WHERE tx_cid = ?1 AND blob_index = ?2)",
                        params![tx_cid.as_slice(), bidx as i64],
                        |r| r.get::<_, i64>(0),
                    )
                    .unwrap_or(0)
                        != 0
                });
                if all_archived {
                    let _ = fs::remove_file(&path);
                    continue;
                }
            }
            total_bytes = total_bytes.saturating_add(staged.raw_bytes_total);
            pool.insert(tx_cid, staged);
        }
        Ok((pool, total_bytes))
    }

    // -----------------------------------------------------------------------
    // Shared Tail Storage Helpers
    // -----------------------------------------------------------------------

    pub(super) fn tail_path_for_gen(dir: &Path, tail_gen: u64) -> PathBuf {
        dir.join(format!("tail_{tail_gen:06}.zst"))
    }

    pub(super) fn read_tail_slice(&self, offset: u64, len: usize) -> Result<Vec<u8>, ArchiveError> {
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
