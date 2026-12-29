//! Archive DA Cold/Hot Storage Engine, Epoch Zstd Segment Files, Out-of-Order `0x77` Staging Pool,
//! Two-Level `0x73` Source Serving, and `0x76 ARCHIVE_AUDIT_PROOF` Prover (`SPEC-03 §2 & §3.1`).
//!
//! Strict protocol invariants enforced:
//! - Standard wire Zstd: single frame, no dictionary, `level = 3`, `window_log <= 19` (`512 KiB`),
//!   compressed payload `<= 262,656 B`, streaming decompression with hard anti-zip-bomb raw cap.
//! - Permanent Archive storage: `archive/epoch_<E>.zst` seekable independent Zstd frames + SQLite
//!   offset index `(tx_cid, blob_index) -> (epoch, seg_offset, comp_len, raw_len, cid, chunk_root)`,
//!   enabling `< 2 ms` random-offset reads for `0x76` audits and offline `level = 9 / 19` compaction
//!   without ever leaking custom dictionaries or >512 KiB windows onto the wire (`SPEC-03 §3.1`).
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
use lemmarium_protocol::types::{
    ArchivableItem, ArchiveAuditProof, ContentBlobRef, DaPushSource, DaReceipt, Network,
    SourceResponse, TxHeader, TxPayloadHead, calc_archive_audit_draw,
    calc_archive_audit_item_index,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

pub const WIRE_ZSTD_LEVEL: i32 = 3;
pub const WIRE_ZSTD_WINDOW_LOG: u32 = 19; // 512 KiB (`SPEC-03 §3.1`)
pub const LOCAL_COMPACT_MAX_WINDOW_LOG: u32 = 27;
pub const MAX_WIRE_ZSTD_BYTES: usize = 262_656; // 256 KiB + 512 B
pub const MAX_RAW_BLOB_BYTES: usize = 262_144; // 256 KiB
pub const DEFAULT_STAGING_MAX_BYTES: usize = 32 * 1024 * 1024; // 32 MiB (`SPEC-03 §2.1 #3`)
pub const DEFAULT_STAGING_TTL: Duration = Duration::from_secs(300); // 300 s (`SPEC-03 §2.1 #3`)
pub const DEFAULT_HOT_CACHE_MAX_BYTES: usize = 1536 * 1024 * 1024; // 1.5 GiB (`SPEC-03 §3.1`)

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArchiveError {
    Io(String),
    Sqlite(String),
    Zstd(String),
    PayloadTooLarge { actual: usize, max: usize },
    IntegrityMismatch(&'static str),
    MissingBlob,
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
    let out = encode_zstd_frame_with_level(raw, WIRE_ZSTD_LEVEL, Some(WIRE_ZSTD_WINDOW_LOG))?;
    if out.len() > MAX_WIRE_ZSTD_BYTES {
        return Err(ArchiveError::PayloadTooLarge {
            actual: out.len(),
            max: MAX_WIRE_ZSTD_BYTES,
        });
    }
    Ok(out)
}

fn encode_zstd_frame_with_level(
    raw: &[u8],
    level: i32,
    window_log: Option<u32>,
) -> Result<Vec<u8>, ArchiveError> {
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), level)
        .map_err(|e| ArchiveError::Zstd(e.to_string()))?;
    if let Some(wl) = window_log {
        enc.window_log(wl)
            .map_err(|e| ArchiveError::Zstd(e.to_string()))?;
    }
    enc.write_all(raw)
        .map_err(|e| ArchiveError::Zstd(e.to_string()))?;
    enc.finish().map_err(|e| ArchiveError::Zstd(e.to_string()))
}

/// Streaming bounded wire Zstd decoder enforcing `window_log <= 19` (`512 KiB`) and strict
/// `max_raw_bytes` anti-zip-bomb limit (`SPEC-03 §3.1`).
pub fn decode_wire_zstd(zstd_bytes: &[u8], max_raw_bytes: usize) -> Result<Vec<u8>, ArchiveError> {
    decode_zstd_bounded(zstd_bytes, max_raw_bytes, WIRE_ZSTD_WINDOW_LOG)
}

fn decode_zstd_bounded(
    zstd_bytes: &[u8],
    max_raw_bytes: usize,
    window_log_max: u32,
) -> Result<Vec<u8>, ArchiveError> {
    if zstd_bytes.is_empty() {
        return Err(ArchiveError::Zstd("empty zstd frame".into()));
    }
    let mut dec = zstd::stream::read::Decoder::new(zstd_bytes)
        .map_err(|e| ArchiveError::Zstd(e.to_string()))?;
    dec.window_log_max(window_log_max)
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
    epoch: u64,
    seg_offset: u64,
    comp_len: u32,
    raw_len: u32,
    cid: Hash32,
    chunk_root: Hash32,
    content_role: u8,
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

/// Unified Archive DA Segment Store + Out-of-Order Staging Pool + Non-Archive Hot LRU Cache.
pub struct ArchiveDaStore {
    is_archive: bool,
    archive_dir: Option<PathBuf>,
    conn: Connection,
    /// In-memory fallback segment bytes used ONLY when `archive_dir == None`.
    mem_segments: BTreeMap<u64, Vec<u8>>,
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
    /// Open a disk-backed `ArchiveDaStore` under `data_dir/archive/` (`epoch_<E>.zst` + SQLite index).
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

    /// Open an in-memory `ArchiveDaStore` with the exact same SQLite schema & seekable Zstd frame engine.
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
                epoch INTEGER NOT NULL,
                seg_offset INTEGER NOT NULL,
                comp_len INTEGER NOT NULL,
                raw_len INTEGER NOT NULL,
                cid BLOB NOT NULL,
                chunk_root BLOB NOT NULL,
                content_role INTEGER NOT NULL,
                PRIMARY KEY (tx_cid, blob_index)
            );
            CREATE INDEX IF NOT EXISTS idx_archive_blobs_epoch ON archive_blobs (epoch);
            ",
        )?;
        Ok(Self {
            is_archive,
            archive_dir,
            conn,
            mem_segments: BTreeMap::new(),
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

    /// Check whether `(tx_cid, blob_index)` is permanently persisted in the Archive segment store.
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

    /// Test-only fault injection: simulate bit-rot / missing blob on a bad archive node.
    pub fn corrupt_blob_for_test(&mut self, tx_cid: Hash32, blob_index: u16) {
        self.corrupted_for_test.insert((tx_cid, blob_index));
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
        epoch: u64,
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

        // Archive node: if `0x80` already confirmed, persist atomically to Epoch segment & sign `0x78`!
        if self.confirmed_cids.contains(&tx_cid) {
            self.persist_blobs_atomic(tx_cid, epoch, &decoded)?;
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
    /// If `tx_cid` was previously staged by an out-of-order `0x77`, atomically promotes it to the
    /// permanent Epoch Zstd segment store and returns a signed `0x78 DA_RECEIPT`!
    #[allow(clippy::too_many_arguments)]
    pub fn on_committee_confirm_arrived(
        &mut self,
        tx_cid: Hash32,
        epoch: u64,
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
        self.persist_blobs_atomic(tx_cid, epoch, &staged.blobs)?;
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

    /// Promote a `0x02` challenge's `role = 5` evidence from staging into permanent Epoch store
    /// when `Block[filed_height]` commits, and prune expired unfiled challenges (`local_head > block_ref + window`).
    pub fn on_block_committed(
        &mut self,
        height: u64,
        blocks_per_epoch: u64,
        tx_inclusion_window_blocks: u64,
        filed_dispute_tx_cids: &[Hash32],
    ) -> Result<(), ArchiveError> {
        let epoch = height / blocks_per_epoch.max(1);
        for cid in filed_dispute_tx_cids {
            if let Some(entry) = self.challenge_pool.get_mut(cid) {
                entry.filed_height = Some(height);
                if self.is_archive {
                    let blobs: Vec<(u16, ContentBlobRef, Vec<u8>)> = entry
                        .blobs
                        .iter()
                        .map(|(&idx, (r, raw))| (idx, r.clone(), raw.clone()))
                        .collect();
                    self.persist_blobs_atomic(*cid, epoch, &blobs)?;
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

    /// Persist a single verified raw blob directly into the permanent Epoch Zstd segment store
    /// (used by late-joining Archive nodes backfilling `ArchivableList` via `0x72/0x73`).
    pub fn store_verified_archivable_blob(
        &mut self,
        item: &ArchivableItem,
        raw: &[u8],
        epoch: u64,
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
        self.persist_blobs_atomic(
            item.tx_cid,
            epoch,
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
    /// - Found locally -> `SourceLookupOutcome::Hit(SourceResponse { blob_zstd: Some(wire_zstd) })`
    /// - Evicted hot node (known in `ArchivableList`) -> `SourceLookupOutcome::Evicted(SourceResponse { blob_zstd: None })`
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

    /// Read raw blob bytes from permanent Archive segment store, challenge pool, staging, or hot cache.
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

    /// Seek-read a single blob directly from `archive/epoch_<E>.zst` at `(seg_offset, comp_len)`
    /// (`< 2 ms` O(1) random read, verifying `SHA256(raw) == cid`).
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
        let comp = self.read_segment_slice(entry.epoch, entry.seg_offset, entry.comp_len as usize)?;
        let raw = decode_zstd_bounded(&comp, entry.raw_len as usize, LOCAL_COMPACT_MAX_WINDOW_LOG)?;
        if raw.len() != entry.raw_len as usize
            || sha256(&raw) != entry.cid
            || chunk_root(&raw).ok() != Some(entry.chunk_root)
            || entry.content_role == 0
        {
            return Err(ArchiveError::IntegrityMismatch(
                "archived segment blob corrupted on disk",
            ));
        }
        Ok(Some(raw))
    }

    /// Re-compress a sealed Epoch segment file to a higher Zstd level (`level = 9` warm or `19` cold,
    /// `SPEC-03 §3.1`), atomically swapping the file and updating SQLite offsets.
    pub fn compact_epoch(&mut self, epoch: u64, level: i32) -> Result<(usize, u64, u64), ArchiveError> {
        let mut entries: Vec<(Hash32, u16, BlobIndexEntry)> = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT tx_cid, blob_index, epoch, seg_offset, comp_len, raw_len, cid, chunk_root, content_role
                 FROM archive_blobs WHERE epoch = ?1 ORDER BY seg_offset ASC",
            )?;
            let rows = stmt.query_map(params![epoch as i64], |r| {
                let tx_cid: Vec<u8> = r.get(0)?;
                let blob_index: i64 = r.get(1)?;
                let ep: i64 = r.get(2)?;
                let seg_offset: i64 = r.get(3)?;
                let comp_len: i64 = r.get(4)?;
                let raw_len: i64 = r.get(5)?;
                let cid: Vec<u8> = r.get(6)?;
                let chunk_root: Vec<u8> = r.get(7)?;
                let content_role: i64 = r.get(8)?;
                Ok((
                    tx_cid.try_into().unwrap_or([0u8; 32]),
                    blob_index as u16,
                    BlobIndexEntry {
                        epoch: ep as u64,
                        seg_offset: seg_offset as u64,
                        comp_len: comp_len as u32,
                        raw_len: raw_len as u32,
                        cid: cid.try_into().unwrap_or([0u8; 32]),
                        chunk_root: chunk_root.try_into().unwrap_or([0u8; 32]),
                        content_role: content_role as u8,
                    },
                ))
            })?;
            for row in rows {
                entries.push(row?);
            }
        }
        if entries.is_empty() {
            return Ok((0, 0, 0));
        }
        let mut old_bytes = 0u64;
        let mut new_buf = Vec::new();
        let mut new_offsets: Vec<(Hash32, u16, u64, u32)> = Vec::with_capacity(entries.len());
        for (tx_cid, blob_index, e) in &entries {
            old_bytes += e.comp_len as u64;
            let comp = self.read_segment_slice(e.epoch, e.seg_offset, e.comp_len as usize)?;
            let raw = decode_zstd_bounded(&comp, e.raw_len as usize, LOCAL_COMPACT_MAX_WINDOW_LOG)?;
            let recomp = encode_zstd_frame_with_level(&raw, level, None)?;
            // Never bloat tiny already-compressed frames if higher level adds header bytes.
            let best = if recomp.len() <= comp.len() {
                recomp
            } else {
                comp
            };
            let new_off = new_buf.len() as u64;
            let new_len = best.len() as u32;
            new_buf.extend_from_slice(&best);
            new_offsets.push((*tx_cid, *blob_index, new_off, new_len));
        }
        let new_bytes = new_buf.len() as u64;
        if let Some(dir) = &self.archive_dir {
            let tmp_path = dir.join(format!("epoch_{epoch}.zst.tmp"));
            let final_path = dir.join(format!("epoch_{epoch}.zst"));
            {
                let mut f = File::create(&tmp_path)?;
                f.write_all(&new_buf)?;
                f.sync_all()?;
            }
            fs::rename(&tmp_path, &final_path)?;
        } else {
            self.mem_segments.insert(epoch, new_buf);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (tx_cid, blob_index, off, len) in new_offsets {
            tx.execute(
                "UPDATE archive_blobs SET seg_offset = ?1, comp_len = ?2 WHERE tx_cid = ?3 AND blob_index = ?4",
                params![off as i64, len as i64, tx_cid.as_slice(), blob_index as i64],
            )?;
        }
        tx.commit()?;
        Ok((entries.len(), old_bytes, new_bytes))
    }

    /// Deterministically build a signed `0x76 ARCHIVE_AUDIT_PROOF` for `audit_height` from local
    /// Epoch segment storage (`SPEC-01 §3.4`).
    #[allow(clippy::too_many_arguments)]
    pub fn build_audit_proof<F>(
        &self,
        audit_height: u64,
        prev_block_seed: &Hash32,
        archivable_len: u64,
        lookup_item: F,
        network: Network,
        chain_context_hash: &Hash32,
        my_node_id: NodeId,
        my_keypair: &AuthKeypair,
    ) -> Result<Option<ArchiveAuditProof>, ArchiveError>
    where
        F: FnOnce(u64) -> Option<ArchivableItem>,
    {
        if !self.is_archive || archivable_len == 0 {
            return Ok(None);
        }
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

    fn persist_blobs_atomic(
        &mut self,
        tx_cid: Hash32,
        epoch: u64,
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

        // Append independent Zstd frames to `epoch_<E>.zst` and fsync BEFORE SQLite commit
        let mut written_meta: Vec<(u16, &ContentBlobRef, u64, u32)> = Vec::with_capacity(to_write.len());
        if let Some(dir) = &self.archive_dir {
            let seg_path = dir.join(format!("epoch_{epoch}.zst"));
            let mut file = OpenOptions::new().create(true).append(true).open(&seg_path)?;
            for (idx, r, comp) in &to_write {
                let offset = file.seek(SeekFrom::End(0))?;
                file.write_all(comp)?;
                written_meta.push((*idx, *r, offset, comp.len() as u32));
            }
            file.sync_all()?;
        } else {
            let seg = self.mem_segments.entry(epoch).or_default();
            for (idx, r, comp) in &to_write {
                let offset = seg.len() as u64;
                seg.extend_from_slice(comp);
                written_meta.push((*idx, *r, offset, comp.len() as u32));
            }
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (idx, r, offset, comp_len) in written_meta {
            tx.execute(
                "INSERT OR IGNORE INTO archive_blobs (
                    tx_cid, blob_index, epoch, seg_offset, comp_len, raw_len, cid, chunk_root, content_role
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    tx_cid.as_slice(),
                    idx as i64,
                    epoch as i64,
                    offset as i64,
                    comp_len as i64,
                    r.raw_bytes as i64,
                    r.cid.as_slice(),
                    r.chunk_root.as_slice(),
                    r.role as i64,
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
        type Row = (i64, i64, i64, i64, Vec<u8>, Vec<u8>, i64);
        let row: Option<Row> = self
            .conn
            .query_row(
                "SELECT epoch, seg_offset, comp_len, raw_len, cid, chunk_root, content_role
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
                    ))
                },
            )
            .optional()?;
        let Some((ep, off, clen, rlen, cid, croot, role)) = row else {
            return Ok(None);
        };
        Ok(Some(BlobIndexEntry {
            epoch: ep as u64,
            seg_offset: off as u64,
            comp_len: clen as u32,
            raw_len: rlen as u32,
            cid: cid.try_into().unwrap_or([0u8; 32]),
            chunk_root: croot.try_into().unwrap_or([0u8; 32]),
            content_role: role as u8,
        }))
    }

    fn read_segment_slice(
        &self,
        epoch: u64,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, ArchiveError> {
        if let Some(dir) = &self.archive_dir {
            let seg_path = dir.join(format!("epoch_{epoch}.zst"));
            let mut f = File::open(&seg_path)?;
            f.seek(SeekFrom::Start(offset))?;
            let mut buf = vec![0u8; len];
            f.read_exact(&mut buf)?;
            Ok(buf)
        } else {
            let seg = self
                .mem_segments
                .get(&epoch)
                .ok_or(ArchiveError::MissingBlob)?;
            let start = offset as usize;
            let end = start.saturating_add(len);
            if end > seg.len() {
                return Err(ArchiveError::MissingBlob);
            }
            Ok(seg[start..end].to_vec())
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
