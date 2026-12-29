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

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use lemmarium_crypto::{AuthKeypair, Hash32, NodeId, sha256};
use lemmarium_protocol::merkle::{chunk_merkle_proof, chunk_root};
use lemmarium_protocol::seal::{
    SEAL_NODES_PER_CHUNK, calc_sealed_audit_draw, compute_replica_super_root,
    compute_replica_super_root_and_proof, drg_parents, flat_merkle_root,
    flat_merkle_root_and_proof, seal_mask, seal_sector_raw, sector_node_leaf_hash,
    sloth256_decode, xor32,
};
use lemmarium_protocol::types::{
    ArchivableItem, ArchiveAuditProof, ArchiveSealCommitment, ContentBlobRef, DaPushSource,
    DaReceipt, Network, SealAuditProof, SourceResponse, TxHeader, TxPayloadHead,
    calc_archive_audit_draw, calc_archive_audit_item_index,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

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
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), WIRE_ZSTD_LEVEL)
        .map_err(|e| ArchiveError::Zstd(e.to_string()))?;
    enc.window_log(WIRE_ZSTD_WINDOW_LOG)
        .map_err(|e| ArchiveError::Zstd(e.to_string()))?;
    enc.write_all(raw)
        .map_err(|e| ArchiveError::Zstd(e.to_string()))?;
    let out = enc.finish().map_err(|e| ArchiveError::Zstd(e.to_string()))?;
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
    let mut dec = zstd::stream::read::Decoder::new(zstd_bytes)
        .map_err(|e| ArchiveError::Zstd(e.to_string()))?;
    dec.window_log_max(WIRE_ZSTD_WINDOW_LOG)
        .map_err(|e| ArchiveError::Zstd(e.to_string()))?;
    let mut out = Vec::new();
    let limit = max_raw_bytes.saturating_add(1) as u64;
    dec.take(limit)
        .read_to_end(&mut out)
        .map_err(|e| ArchiveError::Zstd(e.to_string()))?;
    if out.len() > max_raw_bytes {
        return Err(ArchiveError::PayloadTooLarge {
            actual: out.len(),
            max: max_raw_bytes,
        });
    }
    if out.is_empty() {
        return Err(ArchiveError::IntegrityMismatch(
            "decompressed blob is empty",
        ));
    }
    Ok(out)
}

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

#[derive(Clone, Debug)]
struct SealedSectorMeta {
    pack_id: u64,
    pack_offset: u64,
    sector_chunks: u32,
    sloth_rounds: u16,
    sector_root: Hash32,
    node_id: NodeId,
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
    /// Test-only fault injection: intentionally fail `0x76` / `0x72` reads for corrupted keys.
    corrupted_for_test: BTreeSet<(Hash32, u16)>,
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
            corrupted_for_test: BTreeSet::new(),
        })
    }

    pub fn is_archive(&self) -> bool {
        self.is_archive
    }

    pub fn set_hot_cache_max_bytes(&mut self, max_bytes: usize) {
        self.hot_cache_max_bytes = max_bytes;
        self.evict_hot_cache_to_budget();
    }

    /// Mark a `tx_cid` as confirmed (from `0x80` Gossip or committed `0x11` state).
    pub fn mark_confirmed(&mut self, tx_cid: Hash32) {
        self.confirmed_cids.insert(tx_cid);
    }

    /// Check whether `(tx_cid, blob_index)` is permanently persisted (either in `tail.zst` or `pack_*.sealed`).
    pub fn has_archived_blob(&self, tx_cid: &Hash32, blob_index: u16) -> bool {
        if self.corrupted_for_test.contains(&(*tx_cid, blob_index)) {
            return false;
        }
        self.lookup_index(tx_cid, blob_index).ok().flatten().is_some()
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

    /// Current byte size of active unsealed `archive/tail.zst` (`0` once all blobs are sealed!).
    pub fn tail_zst_bytes(&self) -> u64 {
        if let Some(dir) = &self.archive_dir {
            let p = dir.join("tail.zst");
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

    /// Immediately evict a staged `0x77` entry when `0x81 COMMITTEE_REJECT` confirms the tx failed.
    pub fn discard_staging(&mut self, tx_cid: &Hash32) {
        if let Some(staged) = self.staging.remove(tx_cid) {
            self.staging_bytes = self.staging_bytes.saturating_sub(staged.raw_bytes_total);
        }
    }

    pub fn hot_cache_count(&self) -> usize {
        self.hot_cache.len()
    }

    /// Test-only fault injection: simulate missing/corrupted blob key.
    pub fn corrupt_blob_for_test(&mut self, tx_cid: Hash32, blob_index: u16) {
        self.corrupted_for_test.insert((tx_cid, blob_index));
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
    #[allow(clippy::too_many_arguments)]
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
    #[allow(clippy::too_many_arguments)]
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

    /// Seal every contiguous newly completed Sector `[sealed_count .. total_completed_sectors)`
    /// into single-copy `archive/pack_<P:06>.sealed` (`SECTORS_PER_PACK = 8` Sectors/Pack),
    /// then compact/truncate `archive/tail.zst` so blobs fully inside sealed Sectors live ONLY
    /// in `.sealed` (`1×` storage, ZERO duplicate copy!).
    ///
    /// Returns `Ok((newly_sealed_count, self.seal_commitment()))`.
    #[allow(clippy::too_many_arguments)]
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
        if total_completed_sectors <= start_sector {
            return Ok((0, self.seal_commitment()));
        }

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

        if sealed_now > 0 {
            let new_sealed_count = start_sector + sealed_now;
            let sealed_chunk_frontier = new_sealed_count * sector_chunks_u64;
            self.compact_tail_after_sealing(sealed_chunk_frontier, &lookup_span)?;
        }

        Ok((sealed_now, self.seal_commitment()))
    }

    pub fn hot_cache_bytes(&self) -> usize {
        self.hot_cache_bytes
    }

    pub fn staging_bytes(&self) -> usize {
        self.staging_bytes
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
        if self.corrupted_for_test.contains(&(*tx_cid, blob_index)) {
            return Ok(None);
        }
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
        if self.corrupted_for_test.contains(&(*tx_cid, blob_index)) {
            return Ok(None);
        }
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
            sig: my_keypair
                .sign_deterministic(&[0u8; 32])
                .expect("sign placeholder"),
        };
        let digest = proof.sign_digest(network, chain_context_hash);
        proof.sig = my_keypair
            .sign_deterministic(&digest)
            .expect("sign audit proof");
        Ok(Some(proof))
    }

    // -----------------------------------------------------------------------
    // Internal Pack & Tail Storage Helpers
    // -----------------------------------------------------------------------

    fn pack_path(dir: &Path, pack_id: u64) -> PathBuf {
        dir.join(format!("pack_{pack_id:06}.sealed"))
    }

    fn tail_path(dir: &Path) -> PathBuf {
        dir.join("tail.zst")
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
            let num_chunks = (r.raw_bytes as u64).div_ceil(4096).max(1) as u32;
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

        // Atomically commit SQLite transitions FIRST (the sealed packs are already fsynced, so even
        // on crash before tail.zst rename every sealed blob is already readable from pack_*.sealed;
        // for remaining tail blobs we write `tail.zst.tmp` + fsync + rename right before commit!).
        if let Some(dir) = &self.archive_dir {
            let tmp_path = dir.join("tail.zst.tmp");
            let final_path = Self::tail_path(dir);
            {
                let mut f = File::create(&tmp_path)?;
                f.write_all(&new_tail_buf)?;
                f.sync_all()?;
            }
            fs::rename(&tmp_path, &final_path)?;
        } else {
            self.mem_tail = new_tail_buf;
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
        tx.commit()?;
        Ok(())
    }

    /// Reconstruct a blob's exact raw bytes directly from `archive/pack_<P:06>.sealed` via
    /// streaming O(blob_size) on-the-fly Sloth-256 modular squaring (`SPEC-03 §3.1 rc17`).
    fn decode_blob_from_sealed_packs(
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
        sig: keypair
            .sign_deterministic(&[0u8; 32])
            .expect("sign placeholder"),
    };
    let digest = receipt.sign_digest(network, chain_context_hash);
    receipt.sig = keypair
        .sign_deterministic(&digest)
        .expect("sign da receipt");
    receipt
}

#[cfg(test)]
mod tests {
    use super::*;
    use lemmarium_crypto::SIG_ALG_ED25519;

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
}
