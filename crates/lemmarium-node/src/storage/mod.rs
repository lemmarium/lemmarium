//! SQLite ACID atomic block storage (`SPEC-03 §3.2`).
//!
//! Implements both `StateView` and `BlockHistoryView` directly over SQLite (`WAL` journal mode,
//! `SYNCHRONOUS = FULL`) with strict two-step block commit:
//!   1. Single `BEGIN IMMEDIATE ... COMMIT` ACID transaction writing 4-tree state delta,
//!      `Block` (`BlockHeader + BlockBody + FinalityCert`), `Roster[h]`, `TxExecutionRecord`s,
//!      and `ArchivableList[h]`.
//!   2. Only AFTER SQLite commit succeeds, idempotently clean external `ConsensusWal` for `<= h`.

mod commit;
mod queries;

pub use self::commit::CommitBlockOutcome;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use lemmarium_crypto::{Hash32, NodeId, sha256};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, decode_strict_cbor, encode_cbor};
use lemmarium_protocol::executor::{BlockHistoryView, HistoricalBlockMeta, LipRegistry};
use lemmarium_protocol::merkle::{JmtTree, SmtProof};
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, MIN_BASE_RATE_LEMMA, ProtocolParams};
use lemmarium_protocol::state_leaves::{
    LipStateLeaf, PREFIX_LIP_STATE, PREFIX_ROSTER_NODE, RosterNodeLeaf, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{ArchivableItem, BlockHeader, Network, RecoveryTuple};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::wal::WalError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageError {
    Sqlite(String),
    Protocol(String),
    Wal(WalError),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for StorageError {}

impl From<rusqlite::Error> for StorageError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e.to_string())
    }
}

impl From<WalError> for StorageError {
    fn from(e: WalError) -> Self {
        Self::Wal(e)
    }
}

/// Single state-tree mutation persisted per block for `lmr_getBlocks(detail = "results"|"full")`.
pub type StateLeafMutation = (StateTreeId, Vec<u8>, Option<Vec<u8>>);

/// Persistent SQLite state + block store implementing `StateView` & `BlockHistoryView`.
pub struct SqliteChainStore {
    conn: Connection,
    network: Network,
    genesis_hash: Hash32,
    genesis_roster_root: Hash32,
    initial_foundation: String,
    base_params: ProtocolParams,
    lips: LipRegistry,
    recoveries: BTreeMap<u64, RecoveryTuple>,
    jmt_trees: [JmtTree; 4],
}

impl SqliteChainStore {
    /// Open (or create) a SQLite DB on disk at `path`.
    pub fn open(
        path: impl AsRef<Path>,
        genesis: &GenesisConfig,
        goals: &[GenesisGoalEntry],
        base_params: ProtocolParams,
        lips: LipRegistry,
    ) -> Result<Self, StorageError> {
        let conn = Connection::open(path)?;
        Self::setup_connection(conn, genesis, goals, base_params, lips)
    }

    /// Open an in-memory SQLite DB (`:memory:`) with the exact same schema & ACID transactions.
    pub fn open_in_memory(
        genesis: &GenesisConfig,
        goals: &[GenesisGoalEntry],
        base_params: ProtocolParams,
        lips: LipRegistry,
    ) -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        Self::setup_connection(conn, genesis, goals, base_params, lips)
    }

    fn setup_connection(
        mut conn: Connection,
        genesis: &GenesisConfig,
        goals: &[GenesisGoalEntry],
        base_params: ProtocolParams,
        lips: LipRegistry,
    ) -> Result<Self, StorageError> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS meta (
                k TEXT PRIMARY KEY,
                v BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS state_leaves (
                tree_id INTEGER NOT NULL,
                key_bytes BLOB NOT NULL,
                val_cbor BLOB NOT NULL,
                PRIMARY KEY (tree_id, key_bytes)
            );
            CREATE TABLE IF NOT EXISTS blocks (
                height INTEGER PRIMARY KEY,
                header_hash BLOB NOT NULL,
                header_cbor BLOB NOT NULL,
                body_cbor BLOB NOT NULL,
                finality_cert_cbor BLOB NOT NULL,
                timestamp_utc INTEGER NOT NULL,
                next_block_seed BLOB NOT NULL,
                next_base_rate INTEGER NOT NULL,
                next_ema_base_rate INTEGER NOT NULL,
                next_transfer_fee_lemma INTEGER NOT NULL,
                active_chain_hash BLOB NOT NULL,
                has_body INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS historical_rosters (
                height INTEGER PRIMARY KEY,
                roster_cbor BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tx_records (
                tx_cid BLOB PRIMARY KEY,
                cert_hash BLOB NOT NULL,
                included_height INTEGER NOT NULL,
                record_cbor BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS archivable_items (
                seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                included_height INTEGER NOT NULL,
                tx_cid BLOB NOT NULL,
                blob_index INTEGER NOT NULL,
                content_role INTEGER NOT NULL,
                raw_bytes INTEGER NOT NULL,
                chunk_root BLOB NOT NULL,
                chunk_start INTEGER NOT NULL DEFAULT 0,
                chunk_end INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_archivable_chunk_end ON archivable_items (chunk_end);
            CREATE TABLE IF NOT EXISTS active_lips_history (
                height INTEGER NOT NULL,
                lip_id INTEGER NOT NULL,
                PRIMARY KEY (height, lip_id)
            );
            CREATE TABLE IF NOT EXISTS recoveries (
                halt_block INTEGER PRIMARY KEY,
                recovery_cbor BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS block_state_deltas (
                height INTEGER NOT NULL,
                tree_id INTEGER NOT NULL,
                key_bytes BLOB NOT NULL,
                val_cbor BLOB,
                PRIMARY KEY (height, tree_id, key_bytes)
            );
            CREATE TABLE IF NOT EXISTS active_stubs (
                tx_cid BLOB PRIMARY KEY,
                stub_lean_zstd BLOB NOT NULL,
                transitive_axioms_json TEXT
            );
            CREATE TABLE IF NOT EXISTS open_goal_statements (
                goal_id TEXT PRIMARY KEY,
                statement_raw BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tx_index (
                tx_cid BLOB PRIMARY KEY,
                included_height INTEGER NOT NULL,
                tx_kind INTEGER NOT NULL
            );
            ",
        )?;

        // Backward-compatible schema migrations for pre-existing SQLite databases
        ensure_column_exists(&conn, "blocks", "has_body", "INTEGER NOT NULL DEFAULT 1")?;
        ensure_column_exists(&conn, "active_stubs", "transitive_axioms_json", "TEXT")?;

        let genesis_hash = genesis.genesis_hash();
        let existing_gh: Option<Vec<u8>> = conn
            .query_row("SELECT v FROM meta WHERE k = 'genesis_hash'", [], |r| r.get(0))
            .optional()?;

        let genesis_roster_root: Hash32 = if let Some(gh) = existing_gh {
            if gh.as_slice() != genesis_hash.as_slice() {
                return Err(StorageError::Protocol("SQLite DB genesis_hash mismatch".into()));
            }
            let existing_grr: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT v FROM meta WHERE k = 'genesis_roster_root'",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(grr_bytes) = existing_grr {
                grr_bytes.try_into().map_err(|_| {
                    StorageError::Protocol(
                        "CORRUPT_DB_INTEGRITY: genesis_roster_root in meta is not 32 bytes".into(),
                    )
                })?
            } else {
                // Legacy DB without persisted `genesis_roster_root`: derive from height-0 roster
                // snapshot if present, else recompute deterministically from genesis seeds!
                let derived = conn
                    .query_row(
                        "SELECT roster_cbor FROM historical_rosters WHERE height = 0",
                        [],
                        |r| r.get::<_, Vec<u8>>(0),
                    )
                    .optional()?
                    .and_then(|raw| compute_roster_root_from_cbor(&raw))
                    .unwrap_or_else(|| compute_genesis_roster_root(genesis, &base_params));
                conn.execute(
                    "INSERT OR REPLACE INTO meta (k, v) VALUES ('genesis_roster_root', ?1)",
                    params![derived.as_slice()],
                )?;
                derived
            }
        } else {
            // Initialize State[0] inside a single BEGIN IMMEDIATE transaction
            let (mem0, roots0) =
                lemmarium_protocol::state_leaves::MemStateStore::from_genesis(genesis, goals, &base_params)
                    .map_err(|e| StorageError::Protocol(e.to_string()))?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "INSERT INTO meta (k, v) VALUES ('genesis_hash', ?1)",
                params![genesis_hash.as_slice()],
            )?;
            tx.execute(
                "INSERT INTO meta (k, v) VALUES ('genesis_roster_root', ?1)",
                params![roots0.roster_merkle_root_0.as_slice()],
            )?;
            tx.execute(
                "INSERT INTO meta (k, v) VALUES ('latest_height', ?1)",
                params![0u64.to_be_bytes().as_slice()],
            )?;
            for (tree_idx, map) in mem0.trees().iter().enumerate() {
                for (k, v) in map {
                    tx.execute(
                        "INSERT INTO state_leaves (tree_id, key_bytes, val_cbor) VALUES (?1, ?2, ?3)",
                        params![tree_idx as i64, k.as_slice(), v.as_slice()],
                    )?;
                }
            }
            let init_transfer_fee = base_params.transfer_base_fee_lemma;
            tx.execute(
                "INSERT INTO blocks (
                    height, header_hash, header_cbor, body_cbor, finality_cert_cbor,
                    timestamp_utc, next_block_seed, next_base_rate, next_ema_base_rate,
                    next_transfer_fee_lemma, active_chain_hash, has_body
                 ) VALUES (0, ?1, ?2, ?3, ?4, 0, ?5, ?6, ?7, ?8, ?9, 0)",
                params![
                    roots0.genesis_state_hash.as_slice(),
                    &[][..],
                    &[][..],
                    &[][..],
                    genesis.genesis_seed.as_slice(),
                    MIN_BASE_RATE_LEMMA as i64,
                    MIN_BASE_RATE_LEMMA as i64,
                    init_transfer_fee as i64,
                    genesis_hash.as_slice(),
                ],
            )?;
            // Persist full Tree 0 leaves at height 0 (for Roster[0] lookups & exact `roster_merkle_root` snapshots!)
            let roster0_entries: Vec<(Vec<u8>, Vec<u8>)> = mem0.scan_prefix(StateTreeId::Roster, &[]);
            let roster0_cbor = encode_roster_snapshot(&roster0_entries);
            tx.execute(
                "INSERT INTO historical_rosters (height, roster_cbor) VALUES (0, ?1)",
                params![roster0_cbor.as_slice()],
            )?;
            // Seed initial open goal statements (`SPEC-05 §4.1`)
            for g in goals {
                tx.execute(
                    "INSERT OR REPLACE INTO open_goal_statements (goal_id, statement_raw) VALUES (?1, ?2)",
                    params![g.goal_id.as_str(), g.statement_raw_bytes.as_slice()],
                )?;
            }
            tx.commit()?;
            roots0.roster_merkle_root_0
        };

        // Read and validate `latest_height` from `meta` without panicking
        let latest_height_raw: Vec<u8> = conn
            .query_row("SELECT v FROM meta WHERE k = 'latest_height'", [], |r| r.get(0))
            .optional()?
            .ok_or_else(|| {
                StorageError::Protocol("CORRUPT_DB_INTEGRITY: missing latest_height in meta".into())
            })?;
        let latest_height_arr: [u8; 8] = latest_height_raw.try_into().map_err(|_| {
            StorageError::Protocol(
                "CORRUPT_DB_INTEGRITY: latest_height in meta is not 8 bytes".into(),
            )
        })?;
        let latest_height = u64::from_be_bytes(latest_height_arr);
        if latest_height > i64::MAX as u64 {
            return Err(StorageError::Protocol(
                "CORRUPT_DB_INTEGRITY: latest_height exceeds i64::MAX".into(),
            ));
        }

        // Reload any saved recoveries in strictly ascending halt_block order
        let mut recoveries = BTreeMap::new();
        {
            let mut stmt = conn.prepare(
                "SELECT halt_block, recovery_cbor FROM recoveries ORDER BY halt_block ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                let hb: i64 = r.get(0)?;
                let raw: Vec<u8> = r.get(1)?;
                Ok((hb, raw))
            })?;
            for row in rows {
                let (hb_i64, raw) = row?;
                if hb_i64 < 0 {
                    return Err(StorageError::Protocol(format!(
                        "CORRUPT_DB_INTEGRITY: negative recovery halt_block {hb_i64}"
                    )));
                }
                let hb = hb_i64 as u64;
                let rec = RecoveryTuple::decode_canonical(&raw).map_err(|e| {
                    StorageError::Protocol(format!(
                        "CORRUPT_DB_INTEGRITY: invalid recovery_cbor at halt_block {hb}: {e}"
                    ))
                })?;
                if rec.halt_block != hb {
                    return Err(StorageError::Protocol(format!(
                        "CORRUPT_DB_INTEGRITY: recovery key halt_block {hb} != tuple halt_block {}",
                        rec.halt_block
                    )));
                }
                recoveries.insert(hb, rec);
            }
        }

        // Populate incremental JMT caches once on open/startup from committed `state_leaves`
        let mut jmt_trees: [JmtTree; 4] = Default::default();
        {
            let mut stmt = conn.prepare("SELECT tree_id, key_bytes, val_cbor FROM state_leaves")?;
            let rows = stmt.query_map([], |r| {
                let tid: i64 = r.get(0)?;
                let k: Vec<u8> = r.get(1)?;
                let v: Vec<u8> = r.get(2)?;
                Ok((tid, k, v))
            })?;
            for row in rows {
                let (tid, k, v) = row?;
                if !(0..4).contains(&tid) {
                    return Err(StorageError::Protocol(format!(
                        "CORRUPT_DB_INTEGRITY: invalid state_leaves tree_id {tid}"
                    )));
                }
                jmt_trees[tid as usize].insert_raw(&k, &v);
            }
        }

        // Startup 4-tree JMT root, finalized header, historical roster, and recovery chain
        // integrity verification: refuse to open ANY corrupted database so the node can never
        // serve or sign over inconsistent state.
        verify_startup_db_integrity(
            &conn,
            genesis.network,
            &genesis_hash,
            &genesis_roster_root,
            latest_height,
            &recoveries,
            &jmt_trees,
        )?;

        Ok(Self {
            conn,
            network: genesis.network,
            genesis_hash,
            genesis_roster_root,
            initial_foundation: genesis.initial_foundation.clone(),
            base_params,
            lips,
            recoveries,
            jmt_trees,
        })
    }

    pub fn current_roots(&self) -> [Hash32; 4] {
        [
            self.jmt_trees[0].root(),
            self.jmt_trees[1].root(),
            self.jmt_trees[2].root(),
            self.jmt_trees[3].root(),
        ]
    }

    pub fn prove_leaf(&self, tree: StateTreeId, key_bytes: &[u8]) -> SmtProof {
        self.jmt_trees[tree as usize].prove(key_bytes)
    }

    pub fn latest_height(&self) -> u64 {
        let raw: Vec<u8> = self
            .conn
            .query_row("SELECT v FROM meta WHERE k = 'latest_height'", [], |r| r.get(0))
            .expect("latest_height exists");
        u64::from_be_bytes(raw.try_into().expect("8-byte latest_height"))
    }

    /// Read a big-endian 8-byte `u64` value from the `meta` table (`#12`).
    pub fn get_meta_u64(&self, key: &str) -> Option<u64> {
        let raw: Vec<u8> = self
            .conn
            .query_row("SELECT v FROM meta WHERE k = ?1", params![key], |r| r.get(0))
            .optional()
            .ok()
            .flatten()?;
        let arr: [u8; 8] = raw.try_into().ok()?;
        Some(u64::from_be_bytes(arr))
    }

    /// Persist a big-endian 8-byte `u64` value into the `meta` table (`#12`).
    pub fn set_meta_u64(&self, key: &str, value: u64) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO meta (k, v) VALUES (?1, ?2)",
            params![key, value.to_be_bytes().as_slice()],
        )?;
        Ok(())
    }

    pub fn base_params(&self) -> &ProtocolParams {
        &self.base_params
    }

    pub fn lips(&self) -> &LipRegistry {
        &self.lips
    }

    pub fn genesis_seed(&self) -> Hash32 {
        self.block_meta(0)
            .map(|m| m.next_block_seed)
            .unwrap_or([0u8; 32])
    }

    /// Return the authoritative height-0 Tree 0 (`Roster`) JMT root (`roster_merkle_root_0`),
    /// preserved across snapshot imports at arbitrary heights for `verify_snapshot_payload`.
    pub fn genesis_roster_root(&self) -> Hash32 {
        self.genesis_roster_root
    }
}

fn ensure_column_exists(
    conn: &Connection,
    table: &str,
    column: &str,
    col_def: &str,
) -> Result<(), StorageError> {
    let pragma_sql = format!("PRAGMA table_info({table})");
    let exists = {
        let mut stmt = conn.prepare(&pragma_sql)?;
        let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
        cols.filter_map(Result::ok).any(|name| name == column)
    };
    if !exists {
        let alter_sql = format!("ALTER TABLE {table} ADD COLUMN {column} {col_def}");
        conn.execute(&alter_sql, [])?;
    }
    Ok(())
}

fn compute_genesis_state_hash(genesis_hash: &Hash32, roots: &[Hash32; 4]) -> Hash32 {
    sha256(&encode_cbor(&CborValue::Array(vec![
        CborValue::text("LMR_GENESIS_STATE_V1"),
        CborValue::hash32(genesis_hash),
        CborValue::hash32(&roots[0]),
        CborValue::hash32(&roots[1]),
        CborValue::hash32(&roots[2]),
        CborValue::hash32(&roots[3]),
    ])))
}

fn active_chain_hash_from(
    genesis_hash: &Hash32,
    recoveries: &BTreeMap<u64, RecoveryTuple>,
    height: u64,
) -> Hash32 {
    let mut cur = *genesis_hash;
    for (&halt_block, rec) in recoveries {
        if height > halt_block {
            cur = rec.recovery_hash();
        }
    }
    cur
}

fn verify_blocks_active_chain_hashes(
    conn: &Connection,
    genesis_hash: &Hash32,
    recoveries: &BTreeMap<u64, RecoveryTuple>,
) -> Result<(), StorageError> {
    let mut lower_exclusive: Option<i64> = None;
    let mut expected_ctx = *genesis_hash;
    for (&hb, rec) in recoveries {
        let upper_inclusive = hb as i64;
        let mismatch_h: Option<i64> = match lower_exclusive {
            None => conn
                .query_row(
                    "SELECT height FROM blocks WHERE height <= ?1 AND active_chain_hash != ?2 LIMIT 1",
                    params![upper_inclusive, expected_ctx.as_slice()],
                    |r| r.get(0),
                )
                .optional()?,
            Some(lo) => conn
                .query_row(
                    "SELECT height FROM blocks WHERE height > ?1 AND height <= ?2 AND active_chain_hash != ?3 LIMIT 1",
                    params![lo, upper_inclusive, expected_ctx.as_slice()],
                    |r| r.get(0),
                )
                .optional()?,
        };
        if let Some(h) = mismatch_h {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: blocks[{h}].active_chain_hash mismatches expected chain context"
            )));
        }
        lower_exclusive = Some(upper_inclusive);
        expected_ctx = rec.recovery_hash();
    }
    let mismatch_h: Option<i64> = match lower_exclusive {
        None => conn
            .query_row(
                "SELECT height FROM blocks WHERE active_chain_hash != ?1 LIMIT 1",
                params![expected_ctx.as_slice()],
                |r| r.get(0),
            )
            .optional()?,
        Some(lo) => conn
            .query_row(
                "SELECT height FROM blocks WHERE height > ?1 AND active_chain_hash != ?2 LIMIT 1",
                params![lo, expected_ctx.as_slice()],
                |r| r.get(0),
            )
            .optional()?,
    };
    if let Some(h) = mismatch_h {
        return Err(StorageError::Protocol(format!(
            "CORRUPT_DB_INTEGRITY: blocks[{h}].active_chain_hash mismatches expected chain context"
        )));
    }
    Ok(())
}

fn verify_startup_db_integrity(
    conn: &Connection,
    network: Network,
    genesis_hash: &Hash32,
    genesis_roster_root: &Hash32,
    latest_height: u64,
    recoveries: &BTreeMap<u64, RecoveryTuple>,
    jmt_trees: &[JmtTree; 4],
) -> Result<(), StorageError> {
    // 1. Validate recovery chain ordering, prev_chain_hash chaining, halt_block bounds/hashes,
    //    and every committed block's active_chain_hash consistency.
    let mut expected_prev_chain = *genesis_hash;
    let mut prev_halt: Option<u64> = None;
    for (&hb, rec) in recoveries {
        if rec.version != 1 || rec.network != network {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: recovery at halt_block {hb} has invalid version or network"
            )));
        }
        if hb > latest_height {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: recovery halt_block {hb} exceeds latest_height {latest_height}"
            )));
        }
        if let Some(prev) = prev_halt
            && hb <= prev
        {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: non-monotonic recovery halt_block {hb} <= {prev}"
            )));
        }
        if rec.prev_chain_hash != expected_prev_chain {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: recovery at halt_block {hb} prev_chain_hash mismatch"
            )));
        }
        if let Some(stored_halt_hh) = conn
            .query_row(
                "SELECT header_hash FROM blocks WHERE height = ?1",
                params![hb as i64],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?
            && stored_halt_hh.as_slice() != rec.halt_block_hash.as_slice()
        {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: recovery at halt_block {hb} halt_block_hash mismatch"
            )));
        }
        prev_halt = Some(hb);
        expected_prev_chain = rec.recovery_hash();
    }

    let out_of_range_h: Option<i64> = conn
        .query_row(
            "SELECT height FROM blocks WHERE height < 0 OR height > ?1 LIMIT 1",
            params![latest_height as i64],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(bad_h) = out_of_range_h {
        return Err(StorageError::Protocol(format!(
            "CORRUPT_DB_INTEGRITY: blocks row height {bad_h} outside 0..={latest_height}"
        )));
    }

    verify_blocks_active_chain_hashes(conn, genesis_hash, recoveries)?;

    // 2. Verify 4-tree JMT roots, tip block header/hash/context, and tip historical roster snapshot.
    let current_roots: [Hash32; 4] = [
        jmt_trees[0].root(),
        jmt_trees[1].root(),
        jmt_trees[2].root(),
        jmt_trees[3].root(),
    ];
    let expected_tip_ctx = active_chain_hash_from(genesis_hash, recoveries, latest_height);

    if latest_height == 0 {
        let row: Option<(Vec<u8>, Vec<u8>)> = conn
            .query_row(
                "SELECT header_hash, active_chain_hash FROM blocks WHERE height = 0",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((stored_hh, stored_ctx)) = row else {
            return Err(StorageError::Protocol(
                "CORRUPT_DB_INTEGRITY: missing blocks row at height 0".into(),
            ));
        };
        if stored_hh.len() != 32 || stored_ctx.len() != 32 {
            return Err(StorageError::Protocol(
                "CORRUPT_DB_INTEGRITY: malformed blocks[0] hash length".into(),
            ));
        }
        if current_roots[0] != *genesis_roster_root {
            return Err(StorageError::Protocol(
                "CORRUPT_DB_INTEGRITY: Tree 0 JMT root mismatches genesis_roster_root at height 0"
                    .into(),
            ));
        }
        let expected_gsh = compute_genesis_state_hash(genesis_hash, &current_roots);
        if stored_hh.as_slice() != expected_gsh.as_slice() {
            return Err(StorageError::Protocol(
                "CORRUPT_DB_INTEGRITY: genesis_state_hash mismatches blocks[0].header_hash".into(),
            ));
        }
        if stored_ctx.as_slice() != expected_tip_ctx.as_slice() {
            return Err(StorageError::Protocol(
                "CORRUPT_DB_INTEGRITY: blocks[0].active_chain_hash mismatch".into(),
            ));
        }
        let roster0_cbor: Option<Vec<u8>> = conn
            .query_row(
                "SELECT roster_cbor FROM historical_rosters WHERE height = 0",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let Some(roster0_cbor) = roster0_cbor else {
            return Err(StorageError::Protocol(
                "CORRUPT_DB_INTEGRITY: missing historical_rosters row at height 0".into(),
            ));
        };
        let roster0_root = compute_roster_root_from_cbor(&roster0_cbor).ok_or_else(|| {
            StorageError::Protocol("CORRUPT_DB_INTEGRITY: corrupt historical_rosters[0] CBOR".into())
        })?;
        if roster0_root != *genesis_roster_root {
            return Err(StorageError::Protocol(
                "CORRUPT_DB_INTEGRITY: historical_rosters[0] JMT root mismatches genesis_roster_root"
                    .into(),
            ));
        }
    } else {
        type TipBlockRow = (Vec<u8>, Vec<u8>, Vec<u8>);
        let row: Option<TipBlockRow> = conn
            .query_row(
                "SELECT header_hash, header_cbor, active_chain_hash FROM blocks WHERE height = ?1",
                params![latest_height as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((stored_hh, header_cbor, stored_ctx)) = row else {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: missing blocks row at latest_height {latest_height}"
            )));
        };
        if stored_hh.len() != 32 || stored_ctx.len() != 32 || header_cbor.is_empty() {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: malformed blocks[{latest_height}] row"
            )));
        }
        let header = BlockHeader::decode_canonical(&header_cbor).map_err(|e| {
            StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: corrupt BlockHeader CBOR at height {latest_height}: {e}"
            ))
        })?;
        if header.genesis_hash != *genesis_hash {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: blocks[{latest_height}] header genesis_hash mismatch"
            )));
        }
        if header.block_height != latest_height {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: blocks[{latest_height}] header.block_height={} != latest_height",
                header.block_height
            )));
        }
        if header.header_hash().as_slice() != stored_hh.as_slice() {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: blocks[{latest_height}] header_hash mismatch"
            )));
        }
        let header_roots = [
            header.roster_merkle_root,
            header.stubs_merkle_root,
            header.goals_state_merkle_root,
            header.gas_state_merkle_root,
        ];
        if header_roots != current_roots {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: 4-tree JMT state roots mismatch BlockHeader at height {latest_height}"
            )));
        }
        if stored_ctx.as_slice() != expected_tip_ctx.as_slice() {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: blocks[{latest_height}].active_chain_hash mismatch"
            )));
        }
        let roster_tip_cbor: Option<Vec<u8>> = conn
            .query_row(
                "SELECT roster_cbor FROM historical_rosters WHERE height = ?1",
                params![latest_height as i64],
                |r| r.get(0),
            )
            .optional()?;
        let Some(roster_tip_cbor) = roster_tip_cbor else {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: missing historical_rosters row at latest_height {latest_height}"
            )));
        };
        let roster_tip_root = compute_roster_root_from_cbor(&roster_tip_cbor).ok_or_else(|| {
            StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: corrupt historical_rosters[{latest_height}] CBOR"
            ))
        })?;
        if roster_tip_root != header.roster_merkle_root {
            return Err(StorageError::Protocol(format!(
                "CORRUPT_DB_INTEGRITY: historical_rosters[{latest_height}] JMT root mismatches header.roster_merkle_root"
            )));
        }
    }

    Ok(())
}

fn compute_roster_root_from_cbor(raw: &[u8]) -> Option<Hash32> {
    let val = decode_strict_cbor(raw).ok()?;
    let arr = val.as_array().ok()?;
    let mut jmt = JmtTree::new();
    let mut seen_keys: BTreeSet<&[u8]> = BTreeSet::new();
    for item in arr {
        let pair = item.as_array_exact(2).ok()?;
        let k = pair[0].as_bytes().ok()?;
        let v = pair[1].as_bytes().ok()?;
        if !seen_keys.insert(k) {
            return None;
        }
        jmt.insert_raw(k, v);
    }
    Some(jmt.root())
}

fn compute_genesis_roster_root(genesis: &GenesisConfig, base_params: &ProtocolParams) -> Hash32 {
    let mut jmt = JmtTree::new();
    for s in &genesis.genesis_seeds {
        let nid = s.node_id();
        let leaf = RosterNodeLeaf {
            auth_pubkey: s.auth_pubkey.clone(),
            seed_pubkey: s.seed_pubkey.clone(),
            reward_wallet: s.reward_wallet,
            is_archive: s.is_archive,
            joined_block: 0,
            lease_until_block: base_params.lease_expiry_blocks,
            kernel_stack: "lean-cpp-4.36.0".to_string(),
            supported_foundations_sorted: vec![genesis.initial_foundation.clone()],
            supported_features_sorted: Vec::new(),
            leave_deferred: false,
        };
        jmt.insert_raw(&key_hash32(PREFIX_ROSTER_NODE, &nid), &leaf.encode_canonical());
    }
    jmt.root()
}

fn encode_roster_snapshot(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    encode_cbor(&CborValue::Array(
        entries
            .iter()
            .map(|(k, v)| CborValue::Array(vec![CborValue::bytes(k.clone()), CborValue::bytes(v.clone())]))
            .collect(),
    ))
}

fn decode_roster_snapshot(raw: &[u8]) -> Option<BTreeMap<NodeId, RosterNodeLeaf>> {
    let val = decode_strict_cbor(raw).ok()?;
    let arr = val.as_array().ok()?;
    let mut map = BTreeMap::new();
    for item in arr {
        let pair = item.as_array_exact(2).ok()?;
        let k = pair[0].as_bytes().ok()?;
        let v = pair[1].as_bytes().ok()?;
        if k.len() == 33 && k[0] == PREFIX_ROSTER_NODE {
            let mut nid = [0u8; 32];
            nid.copy_from_slice(&k[1..33]);
            let leaf_val = decode_strict_cbor(v).ok()?;
            let leaf = RosterNodeLeaf::from_cbor(&leaf_val).ok()?;
            map.insert(nid, leaf);
        }
    }
    Some(map)
}

impl StateView for SqliteChainStore {
    fn get_leaf(&self, tree: StateTreeId, key_bytes: &[u8]) -> Option<Vec<u8>> {
        self.conn
            .query_row(
                "SELECT val_cbor FROM state_leaves WHERE tree_id = ?1 AND key_bytes = ?2",
                params![tree as i64, key_bytes],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }

    fn scan_prefix(&self, tree: StateTreeId, prefix: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut stmt = if prefix.is_empty() {
            self.conn
                .prepare(
                    "SELECT key_bytes, val_cbor FROM state_leaves WHERE tree_id = ?1 ORDER BY key_bytes ASC",
                )
                .unwrap()
        } else {
            self.conn
                .prepare(
                    "SELECT key_bytes, val_cbor FROM state_leaves WHERE tree_id = ?1 AND substr(key_bytes, 1, ?2) = ?3 ORDER BY key_bytes ASC",
                )
                .unwrap()
        };
        if prefix.is_empty() {
            stmt.query_map(params![tree as i64], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .filter_map(Result::ok)
                .collect()
        } else {
            stmt.query_map(params![tree as i64, prefix.len() as i64, prefix], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap()
            .filter_map(Result::ok)
            .collect()
        }
    }

    fn compute_updated_root(
        &self,
        tree: StateTreeId,
        mutations: &[(&[u8], Option<&[u8]>)],
    ) -> Option<Hash32> {
        Some(self.jmt_trees[tree as usize].preview_root_with_mutations(mutations))
    }
}

impl BlockHistoryView for SqliteChainStore {
    fn network(&self) -> Network {
        self.network
    }

    fn genesis_hash(&self) -> Hash32 {
        self.genesis_hash
    }

    fn active_chain_hash(&self, height: u64) -> Hash32 {
        active_chain_hash_from(&self.genesis_hash, &self.recoveries, height)
    }

    fn block_meta(&self, height: u64) -> Option<HistoricalBlockMeta> {
        type MetaRow = (Vec<u8>, i64, Vec<u8>, i64, i64, i64);
        let row: Option<MetaRow> = self
            .conn
            .query_row(
                "SELECT header_hash, timestamp_utc, next_block_seed, next_base_rate, next_ema_base_rate, next_transfer_fee_lemma
                 FROM blocks WHERE height = ?1",
                params![height as i64],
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
            .optional()
            .ok()
            .flatten();
        let (hh, ts, seed, br, ema, tf) = row?;
        Some(HistoricalBlockMeta {
            header_hash: hh.try_into().ok()?,
            timestamp_utc: ts as u64,
            next_block_seed: seed.try_into().ok()?,
            next_base_rate: br as u64,
            next_ema_base_rate: ema as u64,
            next_transfer_fee_lemma: tf as u64,
        })
    }

    fn roster_at(&self, height: u64) -> Option<BTreeMap<NodeId, RosterNodeLeaf>> {
        let raw: Vec<u8> = self
            .conn
            .query_row(
                "SELECT roster_cbor FROM historical_rosters WHERE height = ?1",
                params![height as i64],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()?;
        decode_roster_snapshot(&raw)
    }

    fn archivable_list_len(&self, height: u64) -> u64 {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM archivable_items WHERE included_height <= ?1",
                params![height as i64],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0) as u64
    }

    fn archivable_item_at(&self, height: u64, index: u64) -> Option<ArchivableItem> {
        self.conn
            .query_row(
                "SELECT tx_cid, blob_index, content_role, raw_bytes, chunk_root
                 FROM archivable_items WHERE included_height <= ?1
                 ORDER BY seq_id ASC LIMIT 1 OFFSET ?2",
                params![height as i64, index as i64],
                |r| queries::row_to_archivable_item(r, 0),
            )
            .optional()
            .ok()
            .flatten()
    }

    fn archivable_total_chunks(&self, height: u64) -> u64 {
        self.conn
            .query_row(
                "SELECT COALESCE(MAX(chunk_end), 0) FROM archivable_items WHERE included_height <= ?1",
                params![height as i64],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0) as u64
    }

    fn archivable_item_by_global_chunk(
        &self,
        height: u64,
        global_chunk_idx: u64,
    ) -> Option<(ArchivableItem, u32)> {
        let (item, c_start) = self
            .conn
            .query_row(
                "SELECT tx_cid, blob_index, content_role, raw_bytes, chunk_root, chunk_start
                 FROM archivable_items
                 WHERE included_height <= ?1 AND chunk_end > ?2
                 ORDER BY seq_id ASC LIMIT 1",
                params![height as i64, global_chunk_idx as i64],
                |r| Ok((queries::row_to_archivable_item(r, 0)?, r.get::<_, i64>(5)?)),
            )
            .optional()
            .ok()
            .flatten()?;
        let local_chunk = global_chunk_idx.checked_sub(c_start as u64)? as u32;
        Some((item, local_chunk))
    }

    fn recovery_for_block(&self, height: u64) -> Option<&RecoveryTuple> {
        if height == 0 {
            return None;
        }
        self.recoveries.get(&(height - 1))
    }

    fn params_at(&self, height: u64) -> ProtocolParams {
        let mut p = self.base_params.clone();
        let latest_h = self.latest_height();
        let eff_h = height.min(latest_h);
        let mut stmt = self
            .conn
            .prepare("SELECT lip_id FROM active_lips_history WHERE height = ?1 ORDER BY lip_id ASC")
            .unwrap();
        let ids: Vec<u32> = stmt
            .query_map(params![eff_h as i64], |r| Ok(r.get::<_, i64>(0)? as u32))
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        for id in ids {
            if let Some(ov) = self.lips.known.get(&id) {
                ov.apply_to(&mut p);
            }
        }
        // When querying uncommitted `h_next = latest_h + 1` at an exact epoch boundary, also
        // project any `STATUS_LOCKED_IN` Track-2 LIP activating at `epoch_h = height / blocks_per_epoch`
        // so BFT/pool checks at `h_next` match `apply_block` Phase 1 (`P3D-17`).
        if height > latest_h
            && height == latest_h.saturating_add(1)
            && p.blocks_per_epoch > 0
            && height.is_multiple_of(p.blocks_per_epoch)
        {
            let epoch_h = height / p.blocks_per_epoch;
            let mut activating: Vec<u32> = Vec::new();
            for (k, raw) in self.scan_prefix(StateTreeId::Roster, &[PREFIX_LIP_STATE]) {
                if k.len() == 5
                    && let Ok(cv) = decode_strict_cbor(&raw)
                    && let Ok(lip) = LipStateLeaf::from_cbor(&cv)
                    && lip.status == LipStateLeaf::STATUS_LOCKED_IN
                    && lip.activate_at_epoch == epoch_h
                {
                    activating.push(u32::from_be_bytes(k[1..5].try_into().unwrap()));
                }
            }
            activating.sort_unstable();
            for id in activating {
                if let Some(ov) = self.lips.known.get(&id) {
                    ov.apply_to(&mut p);
                }
            }
        }
        p
    }

    fn active_foundations_at(&self, _height: u64) -> Vec<String> {
        vec![self.initial_foundation.clone()]
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ED25519};
    use lemmarium_protocol::cbor::CanonicalCbor;
    use lemmarium_protocol::executor::{
        BlockHistoryView, LipParamOverride, LipRegistry, apply_block, bls_seed_reveal_digest,
        build_candidate_block, compute_archive_audit_slice,
    };
    use lemmarium_protocol::merkle::merkle_root;
    use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, GenesisSeed, ProtocolParams};
    use lemmarium_protocol::types::{
        Block, BlockBody, FinalityCert, Network, NodeHeartbeatUpdate, Vote,
    };

    use super::SqliteChainStore;

    #[test]
    fn params_at_h_next_reflects_track2_lip_overrides_and_genesis_roster_root() {
        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x21; 32]).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&[0x22; 32], b"p3d17-lip").unwrap();
        let nid = kp.public_key().derive_node_id();

        let mut base_params = ProtocolParams::devnet_v1();
        base_params.allow_single_node_bootstrap = true;
        base_params.blocks_per_epoch = 4;
        base_params.feature_grace_epochs = 1;
        base_params.reward_bucket_blocks = 2;
        base_params.lease_expiry_blocks = 100;
        let orig_fee = base_params.transfer_base_fee_lemma;
        let orig_win = base_params.tx_inclusion_window_blocks;

        let mut lips = LipRegistry::new();
        lips.register(
            42,
            LipParamOverride {
                transfer_base_fee_lemma: Some(orig_fee + 3_000_000),
                tx_inclusion_window_blocks: Some(orig_win + 17),
                ..Default::default()
            },
        );

        let g_entry = GenesisGoalEntry {
            goal_id: "g0".into(),
            title: "Goal 0".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 1_000_000_000,
            statement_raw_bytes: b"def Goal0 : Prop := True\n".to_vec(),
        };
        let enc = lemmarium_protocol::cbor::CanonicalCbor::encode_canonical(&g_entry);
        let groot = merkle_root(&[(b"g0".as_slice(), enc.as_slice())]);
        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: [0x11; 32],
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: [0x33; 32],
            genesis_seeds: vec![GenesisSeed {
                auth_pubkey: kp.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: [0x44; 32],
                is_archive: true,
            }],
            genesis_goals_merkle_root: groot,
        };

        let mut store =
            SqliteChainStore::open_in_memory(&genesis, &[g_entry], base_params.clone(), lips.clone())
                .unwrap();
        assert_eq!(store.genesis_roster_root(), store.current_roots()[0]);
        assert_eq!(store.params_at(0).transfer_base_fee_lemma, orig_fee);
        assert_eq!(store.params_at(1).transfer_base_fee_lemma, orig_fee);

        let empty_recs = BTreeMap::new();
        for h in 1..=8u64 {
            let prev_meta = store.block_meta(h - 1).unwrap();
            let ctx = store.active_chain_hash(h);
            let reveal = bls.sign_pop(&bls_seed_reveal_digest(
                Network::Devnet,
                &ctx,
                h,
                &prev_meta.next_block_seed,
            ));
            let mut body = BlockBody::default();
            if h == 1 {
                body.node_updates.push(NodeHeartbeatUpdate {
                    node_id: nid,
                    is_archive: true,
                    supported_foundations: vec!["mathlib-v4.36.0".into()],
                    supported_features: vec![42],
                    seal_commitment_opt: None,
                });
            }
            let params_h = store.params_at(h);
            if h.is_multiple_of(params_h.archive_audit_interval_blocks)
                && store.archivable_list_len(h - 1) == 0
            {
                body.passed_archive_nodes =
                    compute_archive_audit_slice(&store, &store, h, &BTreeSet::new());
            }
            let ts = 1_700_000_000 + h * 60;
            let (hdr, built_body, _) = build_candidate_block(
                &store,
                &store,
                &lips,
                h,
                nid,
                0,
                ts,
                reveal,
                body,
                &empty_recs,
                false,
            )
            .unwrap();
            let apply_res =
                apply_block(&store, &store, &lips, &hdr, &built_body, &empty_recs).unwrap();
            let hh = hdr.header_hash();
            let vote = Vote {
                block_height: h,
                round: 0,
                header_hash_opt: Some(hh),
                witness_id: nid,
                sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
            };
            let sig = kp
                .sign_deterministic(&vote.precommit_digest(Network::Devnet, &ctx))
                .unwrap();
            let block = Block {
                header: hdr,
                body: built_body,
                finality_cert: FinalityCert {
                    round: 0,
                    precommits: vec![(nid, sig)],
                },
            };
            store
                .commit_block_atomic(&block, &empty_recs, &apply_res)
                .unwrap();

            if h == 7 {
                // Before block 8 commits: h=7 still has orig_fee, while uncommitted h_next=8
                // projects the activating STATUS_LOCKED_IN LIP 42 at epoch 2!
                assert_eq!(store.params_at(7).transfer_base_fee_lemma, orig_fee);
                assert_eq!(
                    store.params_at(8).transfer_base_fee_lemma,
                    orig_fee + 3_000_000
                );
            }
        }

        // After block 8 commits LIP 42 as STATUS_ACTIVE:
        // - Historical heights 0 and 7 MUST still return base params
        // - Committed height 8 MUST return LIP 42 override
        // - Uncommitted h_next = 9 MUST return LIP 42 override (`P3D-17`)!
        assert_eq!(store.params_at(0).transfer_base_fee_lemma, orig_fee);
        assert_eq!(store.params_at(7).transfer_base_fee_lemma, orig_fee);
        assert_eq!(
            store.params_at(8).transfer_base_fee_lemma,
            orig_fee + 3_000_000
        );
        assert_eq!(
            store.params_at(9).transfer_base_fee_lemma,
            orig_fee + 3_000_000
        );
        assert_eq!(store.params_at(9).tx_inclusion_window_blocks, orig_win + 17);
    }

    #[test]
    fn snapshot_import_clears_all_four_aux_tables_and_active_stub_axioms_roundtrip() {
        use rusqlite::params;

        use crate::snapshot::{export_checkpoint_snapshot, import_checkpoint_snapshot};

        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x81; 32]).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&[0x82; 32], b"aux4-clean").unwrap();
        let mut params_cfg = ProtocolParams::devnet_v1();
        params_cfg.allow_single_node_bootstrap = true;
        let lips = LipRegistry::new();

        let g_entry = GenesisGoalEntry {
            goal_id: "g-aux-0".into(),
            title: "Aux Goal 0".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 1_000_000_000,
            statement_raw_bytes: b"def AuxGoal0 : Prop := True\n".to_vec(),
        };
        let enc = lemmarium_protocol::cbor::CanonicalCbor::encode_canonical(&g_entry);
        let groot = merkle_root(&[(b"g-aux-0".as_slice(), enc.as_slice())]);
        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: [0x19; 32],
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: [0x29; 32],
            genesis_seeds: vec![GenesisSeed {
                auth_pubkey: kp.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: [0x39; 32],
                is_archive: true,
            }],
            genesis_goals_merkle_root: groot,
        };

        let mut src = SqliteChainStore::open_in_memory(
            &genesis,
            std::slice::from_ref(&g_entry),
            params_cfg.clone(),
            lips.clone(),
        )
        .unwrap();
        let (blk1, res1) = build_single_node_block(&src, &kp, &bls, &lips, BlockBody::default());
        src.commit_block_atomic(&blk1, &BTreeMap::new(), &res1)
            .unwrap();

        // Export clean H_cp = 1 snapshot (> destination height 0 so import advances and clears aux tables!)
        let (man1, chunks1) = export_checkpoint_snapshot(&src, None, 65_536).unwrap();
        let msha1 = man1.manifest_sha256();

        let mut store =
            SqliteChainStore::open_in_memory(&genesis, &[g_entry], params_cfg, lips).unwrap();

        // Populate all 4 auxiliary tables (including `active_stubs.transitive_axioms_json`)
        let fake_cid = [0xAAu8; 32];
        let fake_cert = [0xBBu8; 32];
        store
            .conn
            .execute(
                "INSERT INTO tx_records (tx_cid, cert_hash, included_height, record_cbor) VALUES (?1, ?2, 1, ?3)",
                params![fake_cid.as_slice(), fake_cert.as_slice(), b"dummy".as_slice()],
            )
            .unwrap();
        store
            .conn
            .execute(
                "INSERT INTO block_state_deltas (height, tree_id, key_bytes, val_cbor) VALUES (1, 1, ?1, ?2)",
                params![fake_cid.as_slice(), b"delta".as_slice()],
            )
            .unwrap();
        store
            .conn
            .execute(
                "INSERT INTO active_stubs (tx_cid, stub_lean_zstd, transitive_axioms_json) VALUES (?1, ?2, ?3)",
                params![
                    fake_cid.as_slice(),
                    b"zstd".as_slice(),
                    "[\"Classical.choice\",\"propext\"]"
                ],
            )
            .unwrap();
        store
            .conn
            .execute(
                "INSERT INTO tx_index (tx_cid, included_height, tx_kind) VALUES (?1, 1, 1)",
                params![fake_cid.as_slice()],
            )
            .unwrap();

        assert_eq!(
            store.get_active_stub_axioms(&fake_cid),
            Some(vec!["Classical.choice".to_string(), "propext".to_string()])
        );

        // Import H_cp = 1 snapshot -> ALL 4 stale auxiliary tables MUST be empty!
        import_checkpoint_snapshot(&mut store, &man1, &msha1, &chunks1).unwrap();
        assert_eq!(store.latest_height(), 1);
        for table in ["tx_records", "block_state_deltas", "active_stubs", "tx_index"] {
            let sql = format!("SELECT COUNT(*) FROM {table}");
            let cnt: i64 = store.conn.query_row(&sql, [], |r| r.get(0)).unwrap();
            assert_eq!(cnt, 0, "table {table} MUST be cleared on snapshot import!");
        }
        assert_eq!(store.get_active_stub_axioms(&fake_cid), None);
    }

    #[test]
    fn ignition_persistence_and_tx_record_raw_cbor_roundtrip() {
        use rusqlite::params;

        let tmp = std::env::temp_dir().join(format!(
            "lemmarium_storage_r2a10_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        let db_path = tmp.join("state.sqlite");

        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x91; 32]).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&[0x92; 32], b"r2a10-ign").unwrap();
        let mut params_cfg = ProtocolParams::devnet_v1();
        params_cfg.allow_single_node_bootstrap = true;
        let lips = LipRegistry::new();
        let g_entry = GenesisGoalEntry {
            goal_id: "g-ign-0".into(),
            title: "Ign Goal 0".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 1_000_000_000,
            statement_raw_bytes: b"def IgnGoal0 : Prop := True\n".to_vec(),
        };
        let enc = lemmarium_protocol::cbor::CanonicalCbor::encode_canonical(&g_entry);
        let groot = merkle_root(&[(b"g-ign-0".as_slice(), enc.as_slice())]);
        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: [0x21; 32],
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: [0x22; 32],
            genesis_seeds: vec![GenesisSeed {
                auth_pubkey: kp.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: [0x23; 32],
                is_archive: true,
            }],
            genesis_goals_merkle_root: groot,
        };

        let ctx_a = genesis.genesis_hash();
        let ctx_b = [0xEEu8; 32];
        {
            let store = SqliteChainStore::open(
                &db_path,
                &genesis,
                std::slice::from_ref(&g_entry),
                params_cfg.clone(),
                lips.clone(),
            )
            .unwrap();
            assert!(!store.is_ignition_persisted(&ctx_a));
            assert!(!store.is_ignition_persisted(&ctx_b));
            store.persist_ignition(&ctx_a).unwrap();
            assert!(store.is_ignition_persisted(&ctx_a));
            assert!(!store.is_ignition_persisted(&ctx_b));

            // Test raw CBOR lookup helper (`R2D-05`)
            let cid = [0x55u8; 32];
            let ch = [0x66u8; 32];
            let raw_payload = b"raw-cbor-record-bytes".to_vec();
            store
                .conn
                .execute(
                    "INSERT INTO tx_records (tx_cid, cert_hash, included_height, record_cbor) VALUES (?1, ?2, 1, ?3)",
                    params![cid.as_slice(), ch.as_slice(), raw_payload.as_slice()],
                )
                .unwrap();
            assert_eq!(
                store.get_tx_record_raw_cbor(&cid).unwrap(),
                Some((ch, raw_payload))
            );
            assert_eq!(store.get_tx_record_raw_cbor(&[0x77; 32]).unwrap(), None);
        }

        // Reopen from disk -> ignition flag MUST survive restart!
        let reopened =
            SqliteChainStore::open(&db_path, &genesis, &[g_entry], params_cfg, lips).unwrap();
        assert!(reopened.is_ignition_persisted(&ctx_a));
        assert!(!reopened.is_ignition_persisted(&ctx_b));
        drop(reopened);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    fn unique_storage_tmp_dir(tag: &str) -> std::path::PathBuf {
        let mut rnd = [0u8; 8];
        let _ = getrandom::fill(&mut rnd);
        let dir = std::env::temp_dir().join(format!("lemmarium_storage_{tag}_{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_single_node_block(
        store: &SqliteChainStore,
        kp: &AuthKeypair,
        bls: &BlsSecretKey,
        lips: &LipRegistry,
        mut body: BlockBody,
    ) -> (Block, lemmarium_protocol::executor::BlockApplyResult) {
        let h = store.latest_height() + 1;
        let params_h = store.params_at(h);
        if h.is_multiple_of(params_h.archive_audit_interval_blocks)
            && store.archivable_list_len(h - 1) == 0
            && body.passed_archive_nodes.is_empty()
        {
            body.passed_archive_nodes =
                compute_archive_audit_slice(store, store, h, &BTreeSet::new());
        }
        let nid = kp.public_key().derive_node_id();
        let prev_meta = store.block_meta(h - 1).unwrap();
        let ctx = store.active_chain_hash(h);
        let reveal = bls.sign_pop(&bls_seed_reveal_digest(
            store.network(),
            &ctx,
            h,
            &prev_meta.next_block_seed,
        ));
        let empty_recs = BTreeMap::new();
        let ts = 1_700_000_000 + h * 60;
        let (hdr, built_body, _) = build_candidate_block(
            store,
            store,
            lips,
            h,
            nid,
            0,
            ts,
            reveal,
            body,
            &empty_recs,
            false,
        )
        .unwrap();
        let apply_res = apply_block(store, store, lips, &hdr, &built_body, &empty_recs).unwrap();
        let hh = hdr.header_hash();
        let vote = Vote {
            block_height: h,
            round: 0,
            header_hash_opt: Some(hh),
            witness_id: nid,
            sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let sig = kp
            .sign_deterministic(&vote.precommit_digest(store.network(), &ctx))
            .unwrap();
        let block = Block {
            header: hdr,
            body: built_body,
            finality_cert: FinalityCert {
                round: 0,
                precommits: vec![(nid, sig)],
            },
        };
        (block, apply_res)
    }

    struct TestNodeCred {
        nid: lemmarium_crypto::NodeId,
        kp: AuthKeypair,
        bls: BlsSecretKey,
        reward_wallet: lemmarium_crypto::WalletId,
    }

    fn make_test_nodes(count: usize, seed_base: u8) -> Vec<TestNodeCred> {
        let mut nodes: Vec<TestNodeCred> = (0..count)
            .map(|i| {
                let s = seed_base.wrapping_add(i as u8);
                let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[s; 32]).unwrap();
                let bls = BlsSecretKey::keygen_ietf(&[s.wrapping_add(50); 32], b"storage-test")
                    .unwrap();
                let nid = kp.public_key().derive_node_id();
                let reward_wallet =
                    lemmarium_crypto::sha256(&[b"wallet".as_slice(), &[s][..]].concat());
                TestNodeCred {
                    nid,
                    kp,
                    bls,
                    reward_wallet,
                }
            })
            .collect();
        nodes.sort_by_key(|n| n.nid);
        nodes
    }

    fn produce_multi_node_block(
        store: &mut SqliteChainStore,
        nodes: &[TestNodeCred],
        lips: &LipRegistry,
        mut body: BlockBody,
    ) -> Block {
        use lemmarium_protocol::executor::{build_recovery_view, select_witnesses};

        let h = store.latest_height() + 1;
        let params_h = store.params_at(h);
        if h.is_multiple_of(params_h.archive_audit_interval_blocks)
            && store.archivable_list_len(h - 1) == 0
            && body.passed_archive_nodes.is_empty()
        {
            body.passed_archive_nodes =
                compute_archive_audit_slice(store, store, h, &BTreeSet::new());
        }
        let prev_meta = store.block_meta(h - 1).unwrap();
        let prev_roster = store.roster_at(h - 1).unwrap();
        let effective_pre_roster = if let Some(rec) = store.recovery_for_block(h) {
            let foundations = store.active_foundations_at(rec.halt_block);
            build_recovery_view(store, rec, &prev_roster, &foundations, &params_h).unwrap()
        } else {
            prev_roster
        };
        let witnesses =
            select_witnesses(&effective_pre_roster, &prev_meta.next_block_seed, h, &params_h);
        let proposer_nid = witnesses[0];
        let proposer = nodes.iter().find(|n| n.nid == proposer_nid).unwrap();
        let ctx = store.active_chain_hash(h);
        let reveal = proposer.bls.sign_pop(&bls_seed_reveal_digest(
            store.network(),
            &ctx,
            h,
            &prev_meta.next_block_seed,
        ));
        let empty_recs = BTreeMap::new();
        let ts = 1_700_000_000 + h * 60;
        let (hdr, built_body, _) = build_candidate_block(
            store,
            store,
            lips,
            h,
            proposer_nid,
            0,
            ts,
            reveal,
            body,
            &empty_recs,
            false,
        )
        .unwrap();
        let apply_res = apply_block(store, store, lips, &hdr, &built_body, &empty_recs).unwrap();
        let hh = hdr.header_hash();
        let mut precommits = Vec::new();
        for &wid in &witnesses {
            let wnode = nodes.iter().find(|n| n.nid == wid).unwrap();
            let vote = Vote {
                block_height: h,
                round: 0,
                header_hash_opt: Some(hh),
                witness_id: wid,
                sig: wnode.kp.sign_deterministic(&[0u8; 32]).unwrap(),
            };
            let sig = wnode
                .kp
                .sign_deterministic(&vote.precommit_digest(store.network(), &ctx))
                .unwrap();
            precommits.push((wid, sig));
        }
        precommits.sort_by_key(|(nid, _)| *nid);
        let block = Block {
            header: hdr,
            body: built_body,
            finality_cert: FinalityCert {
                round: 0,
                precommits,
            },
        };
        store
            .commit_block_atomic(&block, &empty_recs, &apply_res)
            .unwrap();
        block
    }

    #[test]
    fn commit_block_then_clean_wal_distinguishes_sqlite_commit_from_wal_cleanup_err() {
        use crate::storage::{CommitBlockOutcome, StorageError};
        use crate::wal::{ConsensusWal, WAL_STEP_PREVOTE, WalError};

        let tmp = unique_storage_tmp_dir("audit16_wal");
        let db_path = tmp.join("state.sqlite");
        let wal_path = tmp.join("consensus.wal");

        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0xA1; 32]).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&[0xA2; 32], b"audit16").unwrap();
        let nid = kp.public_key().derive_node_id();
        let mut params_cfg = ProtocolParams::devnet_v1();
        params_cfg.allow_single_node_bootstrap = true;
        params_cfg.archive_audit_interval_blocks = 100;
        let lips = LipRegistry::new();
        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: [0x31; 32],
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: [0x32; 32],
            genesis_seeds: vec![GenesisSeed {
                auth_pubkey: kp.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: [0x33; 32],
                is_archive: true,
            }],
            genesis_goals_merkle_root: merkle_root(&[]),
        };

        let mut store =
            SqliteChainStore::open(&db_path, &genesis, &[], params_cfg, lips.clone()).unwrap();
        let mut wal = ConsensusWal::open_and_recover(&wal_path, 0).unwrap();
        let empty_recs = BTreeMap::new();

        // 1. Happy path: SQLite commits height 1 and WAL cleans cleanly (`wal_cleanup_err == None`)
        let (blk1, res1) = build_single_node_block(&store, &kp, &bls, &lips, BlockBody::default());
        let h1_hash = blk1.header.header_hash();
        let _ = wal
            .record_vote_before_send(1, 0, WAL_STEP_PREVOTE, Some(h1_hash), || Vote {
                block_height: 1,
                round: 0,
                header_hash_opt: Some(h1_hash),
                witness_id: nid,
                sig: kp.sign_deterministic(&h1_hash).unwrap(),
            })
            .unwrap();
        let out1 = store
            .commit_block_then_clean_wal(&mut wal, &blk1, &empty_recs, &res1)
            .unwrap();
        assert_eq!(
            out1,
            CommitBlockOutcome {
                committed_height: 1,
                wal_cleanup_err: None,
            }
        );
        assert_eq!(store.latest_height(), 1);
        assert!(wal.get_vote(1, 0, WAL_STEP_PREVOTE).is_none());

        // 2. Pre-commit SQLite failure (non-contiguous height) returns `Err` and does NOT touch WAL!
        let (blk2, res2) = build_single_node_block(&store, &kp, &bls, &lips, BlockBody::default());
        let h2_hash = blk2.header.header_hash();
        let _ = wal
            .record_vote_before_send(2, 0, WAL_STEP_PREVOTE, Some(h2_hash), || Vote {
                block_height: 2,
                round: 0,
                header_hash_opt: Some(h2_hash),
                witness_id: nid,
                sig: kp.sign_deterministic(&h2_hash).unwrap(),
            })
            .unwrap();
        let mut bad_blk = blk2.clone();
        bad_blk.header.block_height = 9;
        assert!(matches!(
            store.commit_block_then_clean_wal(&mut wal, &bad_blk, &empty_recs, &res2),
            Err(StorageError::Protocol(_))
        ));
        assert_eq!(store.latest_height(), 1);
        assert!(wal.get_vote(2, 0, WAL_STEP_PREVOTE).is_some());

        // 3. Post-commit WAL cleanup failure: block `<wal>.tmp` with a directory so `atomic_write_file`
        //    fails deterministically -> `commit_block_then_clean_wal` MUST return `Ok(CommitBlockOutcome)`
        //    with `committed_height == 2` and `wal_cleanup_err == Some(WalError::Io(_))`!
        let mut tmp_os = wal_path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let blocking_tmp_dir = std::path::PathBuf::from(tmp_os);
        std::fs::create_dir_all(&blocking_tmp_dir).unwrap();

        let out2 = store
            .commit_block_then_clean_wal(&mut wal, &blk2, &empty_recs, &res2)
            .expect("SQLite committed height 2; WAL cleanup failure must NOT return Err!");
        assert_eq!(out2.committed_height, 2);
        assert!(
            matches!(out2.wal_cleanup_err, Some(WalError::Io(_))),
            "expected WalError::Io in CommitBlockOutcome, got {:?}",
            out2.wal_cleanup_err
        );
        assert_eq!(store.latest_height(), 2);
        assert!(store.get_block(2).unwrap().is_some());
        assert!(
            wal.get_vote(2, 0, WAL_STEP_PREVOTE).is_some(),
            "failed WAL truncate must keep in-memory WAL entries intact"
        );

        // 4. Backward-compatible `commit_block_and_clean_wal` still surfaces `Err(StorageError::Wal(_))`
        let (blk3, res3) = build_single_node_block(&store, &kp, &bls, &lips, BlockBody::default());
        assert!(matches!(
            store.commit_block_and_clean_wal(&mut wal, &blk3, &empty_recs, &res3),
            Err(StorageError::Wal(WalError::Io(_)))
        ));
        assert_eq!(store.latest_height(), 3);

        // Unblock `.tmp` and confirm WAL cleanly truncates through height 3
        std::fs::remove_dir_all(&blocking_tmp_dir).unwrap();
        wal.truncate_committed_through(3).unwrap();
        assert!(wal.get_vote(2, 0, WAL_STEP_PREVOTE).is_none());

        drop(store);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn register_recovery_enforces_strict_monotonic_non_retroactive_and_state_checks() {
        use lemmarium_crypto::sha256;
        use lemmarium_protocol::state_leaves::{PREFIX_REVOKED, PREFIX_UNBOND, UnbondLeaf, key_hash32};
        use lemmarium_protocol::state_view::{StateTreeId, StateView};
        use lemmarium_protocol::types::{DoubleSignReport, RecoveryTuple};

        let tmp = unique_storage_tmp_dir("audit22_rec");
        let db_path = tmp.join("state.sqlite");

        let nodes = make_test_nodes(6, 0x41);
        let mut params_cfg = ProtocolParams::devnet_v1();
        params_cfg.blocks_per_epoch = 4;
        params_cfg.reward_bucket_blocks = 1;
        params_cfg.archive_audit_interval_blocks = 100;
        let lips = LipRegistry::new();

        let genesis_seeds: Vec<GenesisSeed> = nodes
            .iter()
            .map(|n| GenesisSeed {
                auth_pubkey: n.kp.public_key(),
                seed_pubkey: n.bls.public_key(),
                reward_wallet: n.reward_wallet,
                is_archive: true,
            })
            .collect();
        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: [0x51; 32],
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: [0x52; 32],
            genesis_seeds: genesis_seeds.clone(),
            genesis_goals_merkle_root: merkle_root(&[]),
        };

        let mut store = SqliteChainStore::open(
            &db_path,
            &genesis,
            &[],
            params_cfg.clone(),
            lips.clone(),
        )
        .unwrap();

        // Block 1: all 6 archive nodes earn `0x32` bond from archive stipend
        let blk1 = produce_multi_node_block(&mut store, &nodes, &lips, BlockBody::default());

        // Block 2: gracefully drop `nodes[0]` (creates `0x02` unbond leaf!) and double-sign slash
        // `nodes[1]` (creates `0x03` slash-ban leaf!), leaving 4 active nodes `nodes[2..6]`!
        let n_ret = &nodes[0];
        let n_ban = &nodes[1];
        let wb = &nodes[2];
        let ctx1 = store.active_chain_hash(1);
        let mut v_a = Vote {
            block_height: 1,
            round: 0,
            header_hash_opt: Some([0x11; 32]),
            witness_id: n_ban.nid,
            sig: n_ban.kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        v_a.sig = n_ban
            .kp
            .sign_deterministic(&v_a.prevote_digest(Network::Devnet, &ctx1))
            .unwrap();
        let mut v_b = Vote {
            block_height: 1,
            round: 0,
            header_hash_opt: Some([0x22; 32]),
            witness_id: n_ban.nid,
            sig: n_ban.kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        v_b.sig = n_ban
            .kp
            .sign_deterministic(&v_b.prevote_digest(Network::Devnet, &ctx1))
            .unwrap();
        let mut ds = DoubleSignReport {
            witness_id: n_ban.nid,
            block_height: 1,
            round: 0,
            step: 1,
            vote_a: v_a,
            vote_b: v_b,
            whistleblower_node_id: wb.nid,
            whistleblower_sig: wb.kp.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        ds.whistleblower_sig = wb
            .kp
            .sign_deterministic(&ds.whistleblower_digest(Network::Devnet, &ctx1))
            .unwrap();

        let mut b2_body = BlockBody::default();
        b2_body.dropped_nodes.push((n_ret.nid, 1));
        b2_body.double_sign_slashes.push(ds);
        let blk2 = produce_multi_node_block(&mut store, &nodes, &lips, b2_body);
        assert_eq!(store.latest_height(), 2);

        // Verify `0x02` unbonding and `0x03` slash-ban leaves exist in State[2]
        assert!(
            store
                .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_REVOKED, &n_ban.nid))
                .is_some()
        );
        let raw_ub = store
            .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_UNBOND, &n_ret.nid))
            .expect("n_ret must have 0x02 unbonding leaf");
        let ub = UnbondLeaf::decode_canonical(&raw_ub).unwrap();
        assert_eq!(ub.reward_wallet, n_ret.reward_wallet);

        // Valid 4-seed set: returning `nodes[0]` + active `nodes[2], nodes[3], nodes[4]`
        let make_valid_seeds = || -> Vec<GenesisSeed> {
            let mut s: Vec<GenesisSeed> = [&nodes[0], &nodes[2], &nodes[3], &nodes[4]]
                .into_iter()
                .map(|n| GenesisSeed {
                    auth_pubkey: n.kp.public_key(),
                    seed_pubkey: n.bls.public_key(),
                    reward_wallet: n.reward_wallet,
                    is_archive: true,
                })
                .collect();
            s.sort_by_key(GenesisSeed::node_id);
            s
        };
        let valid_rec2 = RecoveryTuple {
            version: 1,
            network: Network::Devnet,
            prev_chain_hash: store.genesis_hash(),
            halt_block: 2,
            halt_block_hash: blk2.header.header_hash(),
            recovery_seeds: make_valid_seeds(),
        };

        // 1. Invalid version / network / empty seeds / unsorted / duplicate seed_pubkey rejected
        let mut bad_ver = valid_rec2.clone();
        bad_ver.version = 2;
        assert!(store.register_recovery(bad_ver).is_err());

        let mut bad_net = valid_rec2.clone();
        bad_net.network = Network::Mainnet;
        assert!(store.register_recovery(bad_net).is_err());

        let mut empty_seeds = valid_rec2.clone();
        empty_seeds.recovery_seeds.clear();
        assert!(store.register_recovery(empty_seeds).is_err());

        let mut unsorted_seeds = valid_rec2.clone();
        unsorted_seeds.recovery_seeds.swap(0, 1);
        assert!(store.register_recovery(unsorted_seeds).is_err());

        let mut dup_seed_pk = valid_rec2.clone();
        dup_seed_pk.recovery_seeds[1].seed_pubkey = dup_seed_pk.recovery_seeds[0].seed_pubkey.clone();
        assert!(store.register_recovery(dup_seed_pk).is_err());

        // 2. Retroactive recovery (`halt_block = 1 < tip = 2`) & future (`halt_block = 3 > tip = 2`) rejected
        let mut retro = valid_rec2.clone();
        retro.halt_block = 1;
        retro.halt_block_hash = blk1.header.header_hash();
        assert!(store.register_recovery(retro).is_err());

        let mut future = valid_rec2.clone();
        future.halt_block = 3;
        assert!(store.register_recovery(future).is_err());

        // 3. Bad halt_block_hash & bad prev_chain_hash rejected
        let mut bad_hash = valid_rec2.clone();
        bad_hash.halt_block_hash[0] ^= 0x01;
        assert!(store.register_recovery(bad_hash).is_err());

        let mut bad_prev = valid_rec2.clone();
        bad_prev.prev_chain_hash[0] ^= 0x01;
        assert!(store.register_recovery(bad_prev).is_err());

        // 4. Returning seed with `0x03` slash-ban rejected
        let mut with_banned = valid_rec2.clone();
        with_banned.recovery_seeds = [&nodes[1], &nodes[2], &nodes[3], &nodes[4]]
            .into_iter()
            .map(|n| GenesisSeed {
                auth_pubkey: n.kp.public_key(),
                seed_pubkey: n.bls.public_key(),
                reward_wallet: n.reward_wallet,
                is_archive: true,
            })
            .collect();
        with_banned.recovery_seeds.sort_by_key(GenesisSeed::node_id);
        assert!(store.register_recovery(with_banned).is_err());

        // 5. Returning seed with `0x02` unbond mismatched `reward_wallet` rejected (`SPEC-01:396`)
        let mut hijack_0x02 = valid_rec2.clone();
        for s in &mut hijack_0x02.recovery_seeds {
            if s.node_id() == n_ret.nid {
                s.reward_wallet = sha256(b"hijacked-0x02-wallet");
            }
        }
        assert!(store.register_recovery(hijack_0x02).is_err());

        // 6. Active `0x01` seed with mismatched `reward_wallet` rejected
        let mut hijack_0x01 = valid_rec2.clone();
        for s in &mut hijack_0x01.recovery_seeds {
            if s.node_id() == nodes[2].nid {
                s.reward_wallet = sha256(b"hijacked-0x01-wallet");
            }
        }
        assert!(store.register_recovery(hijack_0x01).is_err());

        // 7. Valid recovery at `halt_block == tip == 2` is accepted & idempotent, while conflict is rejected!
        store.register_recovery(valid_rec2.clone()).unwrap();
        store.register_recovery(valid_rec2.clone()).unwrap(); // idempotent

        let mut conflicting_rec2 = valid_rec2.clone();
        conflicting_rec2.recovery_seeds = [&nodes[2], &nodes[3], &nodes[4], &nodes[5]]
            .into_iter()
            .map(|n| GenesisSeed {
                auth_pubkey: n.kp.public_key(),
                seed_pubkey: n.bls.public_key(),
                reward_wallet: n.reward_wallet,
                is_archive: true,
            })
            .collect();
        conflicting_rec2
            .recovery_seeds
            .sort_by_key(GenesisSeed::node_id);
        assert!(store.register_recovery(conflicting_rec2.clone()).is_err());

        // 8. Commit block 3 under `valid_rec2.recovery_hash()` -> idempotent re-register of `valid_rec2`
        //    STILL succeeds, conflicting re-register fails, retroactive `halt_block=1` fails,
        //    and next recovery at `halt_block=3` MUST chain from `valid_rec2.recovery_hash()`!
        let blk3 = produce_multi_node_block(&mut store, &nodes, &lips, BlockBody::default());
        assert_eq!(store.latest_height(), 3);
        store.register_recovery(valid_rec2.clone()).unwrap();
        assert!(store.register_recovery(conflicting_rec2).is_err());

        let mut rec3_bad_prev = RecoveryTuple {
            version: 1,
            network: Network::Devnet,
            prev_chain_hash: store.genesis_hash(), // WRONG: must be valid_rec2.recovery_hash()!
            halt_block: 3,
            halt_block_hash: blk3.header.header_hash(),
            recovery_seeds: make_valid_seeds(),
        };
        assert!(store.register_recovery(rec3_bad_prev.clone()).is_err());

        rec3_bad_prev.prev_chain_hash = valid_rec2.recovery_hash();
        store.register_recovery(rec3_bad_prev).unwrap();

        // 9. Production network (`Mainnet`) strictly requires `>= 4` recovery seeds!
        let mainnet_params = ProtocolParams::mainnet_v1();
        let mainnet_genesis = GenesisConfig {
            version: 1,
            network: Network::Mainnet,
            genesis_seed: [0x61; 32],
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: [0x62; 32],
            genesis_seeds: genesis_seeds.clone(),
            genesis_goals_merkle_root: merkle_root(&[]),
        };
        let mut mainnet_store =
            SqliteChainStore::open_in_memory(&mainnet_genesis, &[], mainnet_params, lips.clone())
                .unwrap();
        let mainnet_rec_3seeds = RecoveryTuple {
            version: 1,
            network: Network::Mainnet,
            prev_chain_hash: mainnet_store.genesis_hash(),
            halt_block: 0,
            halt_block_hash: mainnet_store.block_meta(0).unwrap().header_hash,
            recovery_seeds: genesis_seeds[..3].to_vec(),
        };
        assert!(mainnet_store.register_recovery(mainnet_rec_3seeds).is_err());

        // Reopen persisted DB from disk -> passes #23 startup verification with multi-recovery chain!
        drop(store);
        let reopened =
            SqliteChainStore::open(&db_path, &genesis, &[], params_cfg, lips).unwrap();
        assert_eq!(reopened.latest_height(), 3);
        assert_eq!(reopened.get_recoveries_sorted().len(), 2);
        drop(reopened);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn startup_integrity_verification_detects_corrupt_meta_state_rosters_headers_and_recoveries() {
        use rusqlite::{Connection, params};

        use crate::storage::StorageError;

        let tmp = unique_storage_tmp_dir("audit23_open");

        let nodes = make_test_nodes(4, 0x71);
        let mut params_cfg = ProtocolParams::devnet_v1();
        params_cfg.archive_audit_interval_blocks = 100;
        let lips = LipRegistry::new();
        let g_entry = GenesisGoalEntry {
            goal_id: "g-open-0".into(),
            title: "Open Goal 0".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            escrow_lemma: 1_000_000_000,
            statement_raw_bytes: b"def OpenGoal0 : Prop := True\n".to_vec(),
        };
        let enc = lemmarium_protocol::cbor::CanonicalCbor::encode_canonical(&g_entry);
        let groot = merkle_root(&[(b"g-open-0".as_slice(), enc.as_slice())]);
        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: [0x77; 32],
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: [0x78; 32],
            genesis_seeds: nodes
                .iter()
                .map(|n| GenesisSeed {
                    auth_pubkey: n.kp.public_key(),
                    seed_pubkey: n.bls.public_key(),
                    reward_wallet: n.reward_wallet,
                    is_archive: true,
                })
                .collect(),
            genesis_goals_merkle_root: groot,
        };

        let assert_corrupt = |path: &std::path::Path, label: &str| {
            let res = SqliteChainStore::open(
                path,
                &genesis,
                std::slice::from_ref(&g_entry),
                params_cfg.clone(),
                lips.clone(),
            );
            match res {
                Err(StorageError::Protocol(msg)) => {
                    assert!(
                        msg.contains("CORRUPT_DB_INTEGRITY"),
                        "{label}: expected CORRUPT_DB_INTEGRITY error, got: {msg}"
                    );
                }
                other => panic!("{label}: expected Err(StorageError::Protocol), got {:?}", other.err()),
            }
        };

        // --- Part A: Height 0 DB corruption checks ---
        let base_h0 = tmp.join("base_h0.sqlite");
        {
            let _ = SqliteChainStore::open(
                &base_h0,
                &genesis,
                std::slice::from_ref(&g_entry),
                params_cfg.clone(),
                lips.clone(),
            )
            .unwrap();
        }
        // Clean height-0 DB reopens cleanly
        assert!(
            SqliteChainStore::open(
                &base_h0,
                &genesis,
                std::slice::from_ref(&g_entry),
                params_cfg.clone(),
                lips.clone(),
            )
            .is_ok()
        );

        let clone_and_tamper = |src: &std::path::Path, name: &str, f: &dyn Fn(&Connection)| {
            let dst = tmp.join(format!("{name}.sqlite"));
            std::fs::copy(src, &dst).unwrap();
            {
                let conn = Connection::open(&dst).unwrap();
                f(&conn);
            }
            dst
        };

        // A1: Missing latest_height in meta (must return Err, NOT panic!)
        let p = clone_and_tamper(&base_h0, "h0_no_lh", &|c| {
            c.execute("DELETE FROM meta WHERE k = 'latest_height'", [])
                .unwrap();
        });
        assert_corrupt(&p, "h0 missing latest_height");

        // A2: Non-8-byte latest_height in meta (must return Err, NOT panic!)
        let p = clone_and_tamper(&base_h0, "h0_bad_lh", &|c| {
            c.execute(
                "UPDATE meta SET v = ?1 WHERE k = 'latest_height'",
                params![&[0u8; 4][..]],
            )
            .unwrap();
        });
        assert_corrupt(&p, "h0 non-8-byte latest_height");

        // A3: Missing Tree 0 leaf at height 0
        let p = clone_and_tamper(&base_h0, "h0_missing_t0", &|c| {
            c.execute(
                "DELETE FROM state_leaves WHERE rowid = (SELECT rowid FROM state_leaves WHERE tree_id = 0 LIMIT 1)",
                [],
            )
            .unwrap();
        });
        assert_corrupt(&p, "h0 missing Tree 0 leaf");

        // A4: Missing historical_rosters[0]
        let p = clone_and_tamper(&base_h0, "h0_missing_hr", &|c| {
            c.execute("DELETE FROM historical_rosters WHERE height = 0", [])
                .unwrap();
        });
        assert_corrupt(&p, "h0 missing historical_rosters[0]");

        // A5: Corrupted blocks[0].header_hash
        let p = clone_and_tamper(&base_h0, "h0_bad_b0_hash", &|c| {
            c.execute(
                "UPDATE blocks SET header_hash = ?1 WHERE height = 0",
                params![&[0xFFu8; 32][..]],
            )
            .unwrap();
        });
        assert_corrupt(&p, "h0 corrupted blocks[0].header_hash");

        // --- Part B: Height > 0 DB (with recovery + post-recovery block) corruption checks ---
        let base_h3 = tmp.join("base_h3.sqlite");
        {
            let mut store = SqliteChainStore::open(
                &base_h3,
                &genesis,
                std::slice::from_ref(&g_entry),
                params_cfg.clone(),
                lips.clone(),
            )
            .unwrap();
            let _ = produce_multi_node_block(&mut store, &nodes, &lips, BlockBody::default());
            let blk2 = produce_multi_node_block(&mut store, &nodes, &lips, BlockBody::default());
            let rec2 = lemmarium_protocol::types::RecoveryTuple {
                version: 1,
                network: Network::Devnet,
                prev_chain_hash: store.genesis_hash(),
                halt_block: 2,
                halt_block_hash: blk2.header.header_hash(),
                recovery_seeds: genesis.genesis_seeds.clone(),
            };
            store.register_recovery(rec2).unwrap();
            let _ = produce_multi_node_block(&mut store, &nodes, &lips, BlockBody::default());
            assert_eq!(store.latest_height(), 3);
        }
        // Clean height-3 DB with recovery reopens cleanly!
        let reopened_ok = SqliteChainStore::open(
            &base_h3,
            &genesis,
            std::slice::from_ref(&g_entry),
            params_cfg.clone(),
            lips.clone(),
        )
        .unwrap();
        assert_eq!(reopened_ok.latest_height(), 3);
        drop(reopened_ok);

        // B1: Missing Tree 0 leaf at height 3
        let p = clone_and_tamper(&base_h3, "h3_missing_t0", &|c| {
            c.execute(
                "DELETE FROM state_leaves WHERE rowid = (SELECT rowid FROM state_leaves WHERE tree_id = 0 LIMIT 1)",
                [],
            )
            .unwrap();
        });
        assert_corrupt(&p, "h3 missing Tree 0 leaf");

        // B2: Tampered Tree 3 (Gas) leaf -> 4-tree JMT root mismatch
        let p = clone_and_tamper(&base_h3, "h3_bad_t3", &|c| {
            c.execute(
                "UPDATE state_leaves SET val_cbor = ?1 WHERE tree_id = 3",
                params![b"corrupt-gas".as_slice()],
            )
            .unwrap();
        });
        assert_corrupt(&p, "h3 tampered Tree 3 leaf");

        // B3: Missing historical_rosters[3]
        let p = clone_and_tamper(&base_h3, "h3_missing_hr", &|c| {
            c.execute("DELETE FROM historical_rosters WHERE height = 3", [])
                .unwrap();
        });
        assert_corrupt(&p, "h3 missing historical_rosters[3]");

        // B4: Tampered historical_rosters[3] leaves
        let p = clone_and_tamper(&base_h3, "h3_bad_hr", &|c| {
            let empty_roster = super::encode_roster_snapshot(&[]);
            c.execute(
                "UPDATE historical_rosters SET roster_cbor = ?1 WHERE height = 3",
                params![empty_roster.as_slice()],
            )
            .unwrap();
        });
        assert_corrupt(&p, "h3 tampered historical_rosters[3]");

        // B5: Corrupted blocks[3].header_hash
        let p = clone_and_tamper(&base_h3, "h3_bad_hdr_hash", &|c| {
            c.execute(
                "UPDATE blocks SET header_hash = ?1 WHERE height = 3",
                params![&[0xEEu8; 32][..]],
            )
            .unwrap();
        });
        assert_corrupt(&p, "h3 corrupted header_hash");

        // B6: Corrupted blocks[3].header_cbor
        let p = clone_and_tamper(&base_h3, "h3_bad_hdr_cbor", &|c| {
            c.execute(
                "UPDATE blocks SET header_cbor = ?1 WHERE height = 3",
                params![b"not-cbor".as_slice()],
            )
            .unwrap();
        });
        assert_corrupt(&p, "h3 corrupted header_cbor");

        // B7: Mismatched blocks[3].active_chain_hash (does not match recovery_hash!)
        let p = clone_and_tamper(&base_h3, "h3_bad_ctx", &|c| {
            c.execute(
                "UPDATE blocks SET active_chain_hash = ?1 WHERE height = 3",
                params![genesis.genesis_hash().as_slice()],
            )
            .unwrap();
        });
        assert_corrupt(&p, "h3 mismatched blocks[3].active_chain_hash");

        // B8: Corrupted recovery chain linkage (`prev_chain_hash` tampered in `recoveries` table)
        let p = clone_and_tamper(&base_h3, "h3_bad_rec_prev", &|c| {
            let raw: Vec<u8> = c
                .query_row(
                    "SELECT recovery_cbor FROM recoveries WHERE halt_block = 2",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let mut rec = lemmarium_protocol::types::RecoveryTuple::decode_canonical(&raw).unwrap();
            rec.prev_chain_hash[0] ^= 0xFF;
            let tampered = rec.encode_canonical();
            c.execute(
                "UPDATE recoveries SET recovery_cbor = ?1 WHERE halt_block = 2",
                params![tampered.as_slice()],
            )
            .unwrap();
        });
        assert_corrupt(&p, "h3 corrupted recovery prev_chain_hash");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn meta_u64_persists_big_endian_across_reopen_and_ignores_malformed() {
        use rusqlite::params;

        let tmp = std::env::temp_dir().join(format!(
            "lemmarium_storage_meta_u64_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let db_path = tmp.join("state.sqlite");

        let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x71; 32]).unwrap();
        let bls = BlsSecretKey::keygen_ietf(&[0x72; 32], b"meta-u64-test").unwrap();
        let mut params_cfg = ProtocolParams::devnet_v1();
        params_cfg.allow_single_node_bootstrap = true;
        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: [0x73; 32],
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: [0x74; 32],
            genesis_seeds: vec![GenesisSeed {
                auth_pubkey: kp.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: [0x75; 32],
                is_archive: true,
            }],
            genesis_goals_merkle_root: merkle_root(&[]),
        };
        let key = "dir_seq_test_node";
        let val = 0x0123_4567_89AB_CDEF_u64;

        {
            let store = SqliteChainStore::open(
                &db_path,
                &genesis,
                &[],
                params_cfg.clone(),
                LipRegistry::new(),
            )
            .unwrap();
            assert_eq!(store.get_meta_u64(key), None);
            store.set_meta_u64(key, val).unwrap();
            assert_eq!(store.get_meta_u64(key), Some(val));
            store.set_meta_u64(key, val + 1).unwrap();
            assert_eq!(store.get_meta_u64(key), Some(val + 1));
            // Non-8-byte blob in meta must return None cleanly (no panic).
            store
                .conn
                .execute(
                    "INSERT OR REPLACE INTO meta (k, v) VALUES ('bad_u64', ?1)",
                    params![b"short".as_slice()],
                )
                .unwrap();
            assert_eq!(store.get_meta_u64("bad_u64"), None);
        }

        let reopened = SqliteChainStore::open(
            &db_path,
            &genesis,
            &[],
            params_cfg,
            LipRegistry::new(),
        )
        .unwrap();
        assert_eq!(reopened.get_meta_u64(key), Some(val + 1));
        assert_eq!(reopened.get_meta_u64("bad_u64"), None);

        drop(reopened);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
