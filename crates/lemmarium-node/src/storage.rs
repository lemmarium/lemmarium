//! SQLite ACID atomic block storage (`SPEC-03 §3.2`).
//!
//! Implements both `StateView` and `BlockHistoryView` directly over SQLite (`WAL` journal mode,
//! `SYNCHRONOUS = FULL`) with strict two-step block commit:
//!   1. Single `BEGIN IMMEDIATE ... COMMIT` ACID transaction writing 4-tree state delta,
//!      `Block` (`BlockHeader + BlockBody + FinalityCert`), `Roster[h]`, `TxExecutionRecord`s,
//!      and `ArchivableList[h]`.
//!   2. Only AFTER SQLite commit succeeds, idempotently clean external `ConsensusWal` for `<= h`.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use lemmarium_crypto::{Hash32, NodeId};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, decode_strict_cbor, encode_cbor};
use lemmarium_protocol::executor::{
    BlockApplyResult, BlockHistoryView, HistoricalBlockMeta, LipRegistry,
};
use lemmarium_protocol::merkle::{JmtTree, SmtProof};
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, MIN_BASE_RATE_LEMMA, ProtocolParams};
use lemmarium_protocol::snapshot::{
    SnapshotAnchorHeader, StateSnapshotManifest, StateSnapshotPayload,
};
use lemmarium_protocol::state_leaves::{
    CaseLeaf, CommitLeaf, GoalLeaf, Hash32Leaf, LipStateLeaf, PREFIX_CASE, PREFIX_COMMIT,
    PREFIX_DECL_LOCK, PREFIX_GOAL, PREFIX_LIP_STATE, PREFIX_MODULE_LOCK, PREFIX_PAYOUT_PLAN,
    PREFIX_ROSTER_NODE, PREFIX_ROUTE, PREFIX_STUB, PayoutPlanLeaf, RosterNodeLeaf, RouteLeaf,
    StubLeaf, key_str,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{
    ArchivableItem, Block, BlockHeader, CommitteeOutcome, FinalityCert, Network, RecoveryTuple,
    TxExecutionRecord, TxPayloadHead,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::archive::decode_wire_zstd;
use crate::wal::{ConsensusWal, WalError};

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
                active_chain_hash BLOB NOT NULL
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
                stub_lean_zstd BLOB NOT NULL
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

        let genesis_hash = genesis.genesis_hash();
        let existing_gh: Option<Vec<u8>> = conn
            .query_row("SELECT v FROM meta WHERE k = 'genesis_hash'", [], |r| r.get(0))
            .optional()?;

        if let Some(gh) = existing_gh {
            if gh.as_slice() != genesis_hash.as_slice() {
                return Err(StorageError::Protocol("SQLite DB genesis_hash mismatch".into()));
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
                    next_transfer_fee_lemma, active_chain_hash
                 ) VALUES (0, ?1, ?2, ?3, ?4, 0, ?5, ?6, ?7, ?8, ?9)",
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
        }

        // Reload any saved recoveries
        let mut recoveries = BTreeMap::new();
        {
            let mut stmt = conn.prepare("SELECT halt_block, recovery_cbor FROM recoveries")?;
            let rows = stmt.query_map([], |r| {
                let hb: i64 = r.get(0)?;
                let raw: Vec<u8> = r.get(1)?;
                Ok((hb as u64, raw))
            })?;
            for row in rows {
                let (hb, raw) = row?;
                let rec = RecoveryTuple::decode_canonical(&raw)
                    .map_err(|e| StorageError::Protocol(e.to_string()))?;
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
                if (0..4).contains(&tid) {
                    jmt_trees[tid as usize].insert_raw(&k, &v);
                }
            }
        }

        Ok(Self {
            conn,
            network: genesis.network,
            genesis_hash,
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

    pub fn register_recovery(&mut self, recovery: RecoveryTuple) -> Result<(), StorageError> {
        let raw = recovery.encode_canonical();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR REPLACE INTO recoveries (halt_block, recovery_cbor) VALUES (?1, ?2)",
            params![recovery.halt_block as i64, raw.as_slice()],
        )?;
        tx.commit()?;
        self.recoveries.insert(recovery.halt_block, recovery);
        Ok(())
    }

    pub fn latest_height(&self) -> u64 {
        let raw: Vec<u8> = self
            .conn
            .query_row("SELECT v FROM meta WHERE k = 'latest_height'", [], |r| r.get(0))
            .expect("latest_height exists");
        u64::from_be_bytes(raw.try_into().expect("8-byte latest_height"))
    }

    pub fn get_block(&self, height: u64) -> Result<Option<Block>, StorageError> {
        if height == 0 {
            return Ok(None);
        }
        let row: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT header_cbor, body_cbor, finality_cert_cbor FROM blocks WHERE height = ?1",
                params![height as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((h_raw, b_raw, fc_raw)) = row else {
            return Ok(None);
        };
        let header = lemmarium_protocol::types::BlockHeader::decode_canonical(&h_raw)
            .map_err(|e| StorageError::Protocol(e.to_string()))?;
        let body = lemmarium_protocol::types::BlockBody::decode_canonical(&b_raw)
            .map_err(|e| StorageError::Protocol(e.to_string()))?;
        let finality_cert = lemmarium_protocol::types::FinalityCert::decode_canonical(&fc_raw)
            .map_err(|e| StorageError::Protocol(e.to_string()))?;
        Ok(Some(Block {
            header,
            body,
            finality_cert,
        }))
    }

    /// Step 1 of `SPEC-03 §3.2`: Single SQLite `BEGIN IMMEDIATE ... COMMIT` atomic block commit.
    pub fn commit_block_atomic(
        &mut self,
        block: &Block,
        records: &BTreeMap<Hash32, TxExecutionRecord>,
        apply_res: &BlockApplyResult,
    ) -> Result<(), StorageError> {
        let h = block.header.block_height;
        if h > i64::MAX as u64 {
            return Err(StorageError::Protocol("block height exceeds i64::MAX".into()));
        }
        let expected_h = self.latest_height() + 1;
        if h != expected_h {
            return Err(StorageError::Protocol(format!(
                "non-contiguous block height: expected {expected_h}, got {h}"
            )));
        }

        let header_hash = block.header.header_hash();
        let header_cbor = block.header.encode_canonical();
        let body_cbor = block.body.encode_canonical();
        let fc_cbor = block.finality_cert.encode_canonical();
        let active_ctx = self.active_chain_hash(h);

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        // 1. Apply 4-tree state delta & record per-block `block_state_deltas` (`SPEC-05 §3.4`)
        for ((tree, key), val_opt) in &apply_res.delta.mutations {
            match val_opt {
                Some(v) => {
                    tx.execute(
                        "INSERT OR REPLACE INTO state_leaves (tree_id, key_bytes, val_cbor) VALUES (?1, ?2, ?3)",
                        params![*tree as i64, key.as_slice(), v.as_slice()],
                    )?;
                    tx.execute(
                        "INSERT OR REPLACE INTO block_state_deltas (height, tree_id, key_bytes, val_cbor) VALUES (?1, ?2, ?3, ?4)",
                        params![h as i64, *tree as i64, key.as_slice(), v.as_slice()],
                    )?;
                    // Prune revoked or patch-superseded old root stubs from active_stubs (`SPEC-05 §4.1 #2`)
                    if *tree == StateTreeId::Stubs
                        && key.len() == 33
                        && key[0] == PREFIX_STUB
                        && let Ok(cv) = decode_strict_cbor(v)
                        && let Ok(leaf) = StubLeaf::from_cbor(&cv)
                        && (leaf.status == StubLeaf::STATUS_REVOKED_UNSOUND
                            || leaf.active_patch_cid_opt.is_some())
                    {
                        tx.execute(
                            "DELETE FROM active_stubs WHERE tx_cid = ?1",
                            params![&key[1..33]],
                        )?;
                    }
                }
                None => {
                    tx.execute(
                        "DELETE FROM state_leaves WHERE tree_id = ?1 AND key_bytes = ?2",
                        params![*tree as i64, key.as_slice()],
                    )?;
                    tx.execute(
                        "INSERT OR REPLACE INTO block_state_deltas (height, tree_id, key_bytes, val_cbor) VALUES (?1, ?2, ?3, NULL)",
                        params![h as i64, *tree as i64, key.as_slice()],
                    )?;
                }
            }
        }

        // 2. Write block header, body, finality cert & derived caches
        tx.execute(
            "INSERT INTO blocks (
                height, header_hash, header_cbor, body_cbor, finality_cert_cbor,
                timestamp_utc, next_block_seed, next_base_rate, next_ema_base_rate,
                next_transfer_fee_lemma, active_chain_hash
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                h as i64,
                header_hash.as_slice(),
                header_cbor.as_slice(),
                body_cbor.as_slice(),
                fc_cbor.as_slice(),
                block.header.timestamp_utc as i64,
                block.header.next_block_seed.as_slice(),
                block.header.next_base_rate as i64,
                block.header.next_ema_base_rate as i64,
                block.header.next_transfer_fee_lemma as i64,
                active_ctx.as_slice(),
            ],
        )?;

        // 3. Snapshot full post-block Tree 0 (`0x01..0x04, 0x06`) & active LIPs[h] for historical lookups & checkpoint snapshots
        let roster_entries: Vec<(Vec<u8>, Vec<u8>)> = {
            let mut stmt = tx.prepare(
                "SELECT key_bytes, val_cbor FROM state_leaves WHERE tree_id = 0 ORDER BY key_bytes ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let roster_cbor = encode_roster_snapshot(&roster_entries);
        tx.execute(
            "INSERT INTO historical_rosters (height, roster_cbor) VALUES (?1, ?2)",
            params![h as i64, roster_cbor.as_slice()],
        )?;

        let active_lips: Vec<u32> = {
            let mut stmt = tx.prepare(
                "SELECT key_bytes, val_cbor FROM state_leaves WHERE tree_id = 0 AND substr(key_bytes, 1, 1) = ?1 ORDER BY key_bytes ASC",
            )?;
            let rows = stmt.query_map(params![&[PREFIX_LIP_STATE][..]], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?;
            let mut ids = Vec::new();
            for row in rows {
                let (k, raw) = row?;
                if k.len() == 5
                    && let Ok(v) = decode_strict_cbor(&raw)
                    && let Ok(lip) = LipStateLeaf::from_cbor(&v)
                    && lip.status == LipStateLeaf::STATUS_ACTIVE
                {
                    ids.push(u32::from_be_bytes(k[1..5].try_into().unwrap()));
                }
            }
            ids
        };
        for lid in active_lips {
            tx.execute(
                "INSERT INTO active_lips_history (height, lip_id) VALUES (?1, ?2)",
                params![h as i64, lid as i64],
            )?;
        }

        // 4. Persist TxExecutionRecords, O(1) `tx_index`, active `Stub.lean`, and open goal statements (`SPEC-05 §4.1`)
        for hdr in &block.body.ledger_txs {
            let cid = hdr.tx_cid();
            tx.execute(
                "INSERT OR REPLACE INTO tx_index (tx_cid, included_height, tx_kind) VALUES (?1, ?2, ?3)",
                params![cid.as_slice(), h as i64, hdr.payload_head.tag() as i64],
            )?;
        }
        for hdr in &block.body.filed_disputes {
            let cid = hdr.tx_cid();
            tx.execute(
                "INSERT OR REPLACE INTO tx_index (tx_cid, included_height, tx_kind) VALUES (?1, ?2, ?3)",
                params![cid.as_slice(), h as i64, hdr.payload_head.tag() as i64],
            )?;
        }
        for (tx_cid, cert_hash) in &block.body.executed_tx_refs {
            if let Some(rec) = records.get(tx_cid) {
                let rec_cbor = rec.encode_canonical();
                tx.execute(
                    "INSERT OR REPLACE INTO tx_records (tx_cid, cert_hash, included_height, record_cbor) VALUES (?1, ?2, ?3, ?4)",
                    params![tx_cid.as_slice(), cert_hash.as_slice(), h as i64, rec_cbor.as_slice()],
                )?;
                tx.execute(
                    "INSERT OR REPLACE INTO tx_index (tx_cid, included_height, tx_kind) VALUES (?1, ?2, ?3)",
                    params![tx_cid.as_slice(), h as i64, rec.tx_header.payload_head.tag() as i64],
                )?;
                if rec.outcome_cert.outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS {
                    if let Some(stub_zstd) = &rec.stub_lean_zstd {
                        // Persist compressed active stub unless already revoked/superseded in same block
                        let mut stub_key = [0u8; 33];
                        stub_key[0] = PREFIX_STUB;
                        stub_key[1..33].copy_from_slice(tx_cid);
                        let is_active_now = tx
                            .query_row(
                                "SELECT val_cbor FROM state_leaves WHERE tree_id = 1 AND key_bytes = ?1",
                                params![&stub_key[..]],
                                |r| r.get::<_, Vec<u8>>(0),
                            )
                            .optional()?
                            .and_then(|raw| decode_strict_cbor(&raw).ok())
                            .and_then(|cv| StubLeaf::from_cbor(&cv).ok())
                            .is_some_and(|leaf| {
                                matches!(leaf.status, StubLeaf::STATUS_CONFIRMED | StubLeaf::STATUS_HEALED)
                                    && leaf.active_patch_cid_opt.is_none()
                            });
                        if is_active_now {
                            tx.execute(
                                "INSERT OR REPLACE INTO active_stubs (tx_cid, stub_lean_zstd) VALUES (?1, ?2)",
                                params![tx_cid.as_slice(), stub_zstd.as_slice()],
                            )?;
                        }
                    }
                    match &rec.tx_header.payload_head {
                        TxPayloadHead::GoalCreate { goal_id, .. } => {
                            if let Some(stmt_zstd) = rec.goal_statements_zstd.first()
                                && let Ok(raw) = decode_wire_zstd(stmt_zstd, 65_536)
                            {
                                tx.execute(
                                    "INSERT OR REPLACE INTO open_goal_statements (goal_id, statement_raw) VALUES (?1, ?2)",
                                    params![goal_id.as_str(), raw.as_slice()],
                                )?;
                            }
                        }
                        TxPayloadHead::GoalDecompose { subgoals, .. } => {
                            for (sub, stmt_zstd) in subgoals.iter().zip(rec.goal_statements_zstd.iter()) {
                                if let Ok(raw) = decode_wire_zstd(stmt_zstd, 131_072) {
                                    tx.execute(
                                        "INSERT OR REPLACE INTO open_goal_statements (goal_id, statement_raw) VALUES (?1, ?2)",
                                        params![sub.goal_id.as_str(), raw.as_slice()],
                                    )?;
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        // 5. Append ArchivableList[h] entries with monotonic cumulative `4 KiB` chunk slots (`rc17`)
        if !apply_res.new_archivable_items.is_empty() {
            let mut cur_chunk: u64 = tx
                .query_row(
                    "SELECT COALESCE(MAX(chunk_end), 0) FROM archivable_items",
                    [],
                    |r| r.get::<_, i64>(0),
                )? as u64;
            for item in &apply_res.new_archivable_items {
                let n_chunks = (item.raw_bytes as u64).div_ceil(4096).max(1);
                let c_start = cur_chunk;
                let c_end = cur_chunk + n_chunks;
                cur_chunk = c_end;
                tx.execute(
                    "INSERT INTO archivable_items (
                        included_height, tx_cid, blob_index, content_role, raw_bytes, chunk_root,
                        chunk_start, chunk_end
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        h as i64,
                        item.tx_cid.as_slice(),
                        item.blob_index as i64,
                        item.content_role as i64,
                        item.raw_bytes as i64,
                        item.chunk_root.as_slice(),
                        c_start as i64,
                        c_end as i64,
                    ],
                )?;
            }
        }

        // 6. Advance latest_height
        tx.execute(
            "UPDATE meta SET v = ?1 WHERE k = 'latest_height'",
            params![h.to_be_bytes().as_slice()],
        )?;

        tx.commit()?;

        // Update incremental JMT caches ONLY after SQLite ACID commit succeeds!
        for ((tree, key), val_opt) in &apply_res.delta.mutations {
            match val_opt {
                Some(v) => self.jmt_trees[*tree as usize].insert_raw(key, v),
                None => self.jmt_trees[*tree as usize].remove_raw(key),
            }
        }
        debug_assert_eq!(self.current_roots(), apply_res.delta.new_roots);
        Ok(())
    }

    /// Strict `SPEC-03 §3.2` two-step commit: SQLite atomic commit FIRST, WAL purge SECOND!
    pub fn commit_block_and_clean_wal(
        &mut self,
        wal: &mut ConsensusWal,
        block: &Block,
        records: &BTreeMap<Hash32, TxExecutionRecord>,
        apply_res: &BlockApplyResult,
    ) -> Result<(), StorageError> {
        self.commit_block_atomic(block, records, apply_res)?;
        wal.truncate_committed_through(block.header.block_height)?;
        Ok(())
    }

    /// Look up the deterministic `(chunk_start, chunk_end)` global `4 KiB` slot span for a committed
    /// `ArchivableList` entry (`rc17` Sector sealing alignment).
    pub fn get_archivable_chunk_span(
        &self,
        tx_cid: &Hash32,
        blob_index: u16,
    ) -> Option<(u64, u64)> {
        self.conn
            .query_row(
                "SELECT chunk_start, chunk_end FROM archivable_items
                 WHERE tx_cid = ?1 AND blob_index = ?2 ORDER BY seq_id ASC LIMIT 1",
                params![tx_cid.as_slice(), blob_index as i64],
                |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)),
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn get_archivable_items_through(&self, height: u64) -> Result<Vec<ArchivableItem>, StorageError> {
        Ok(self
            .get_archivable_items_with_height_through(height)?
            .into_iter()
            .map(|(_, item)| item)
            .collect())
    }

    /// Return `(included_height, ArchivableItem)` pairs through `height` in exact canonical `seq_id` order
    /// (`SPEC-03 §4.1 rc17`: preserves `seal_grace_blocks` boundary alignment across checkpoint snapshots!).
    pub fn get_archivable_items_with_height_through(
        &self,
        height: u64,
    ) -> Result<Vec<(u64, ArchivableItem)>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT included_height, tx_cid, blob_index, content_role, raw_bytes, chunk_root
             FROM archivable_items WHERE included_height <= ?1 ORDER BY seq_id ASC",
        )?;
        let rows = stmt.query_map(params![height as i64], |r| {
            let inc_h: i64 = r.get(0)?;
            let cid: Vec<u8> = r.get(1)?;
            let blob_index: i64 = r.get(2)?;
            let content_role: i64 = r.get(3)?;
            let raw_bytes: i64 = r.get(4)?;
            let chunk_root: Vec<u8> = r.get(5)?;
            Ok((
                inc_h as u64,
                ArchivableItem {
                    tx_cid: cid.try_into().unwrap_or([0u8; 32]),
                    blob_index: blob_index as u16,
                    content_role: content_role as u8,
                    raw_bytes: raw_bytes as u32,
                    chunk_root: chunk_root.try_into().unwrap_or([0u8; 32]),
                },
            ))
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn has_archivable_item(&self, tx_cid: &Hash32, blob_index: u16) -> Result<bool, StorageError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM archivable_items WHERE tx_cid = ?1 AND blob_index = ?2",
            params![tx_cid.as_slice(), blob_index as i64],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn get_archivable_items_for_tx(&self, tx_cid: &Hash32) -> Result<Vec<ArchivableItem>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT tx_cid, blob_index, content_role, raw_bytes, chunk_root
             FROM archivable_items WHERE tx_cid = ?1 ORDER BY blob_index ASC",
        )?;
        let rows = stmt.query_map(params![tx_cid.as_slice()], |r| {
            let cid: Vec<u8> = r.get(0)?;
            let blob_index: i64 = r.get(1)?;
            let content_role: i64 = r.get(2)?;
            let raw_bytes: i64 = r.get(3)?;
            let chunk_root: Vec<u8> = r.get(4)?;
            Ok(ArchivableItem {
                tx_cid: cid.try_into().unwrap_or([0u8; 32]),
                blob_index: blob_index as u16,
                content_role: content_role as u8,
                raw_bytes: raw_bytes as u32,
                chunk_root: chunk_root.try_into().unwrap_or([0u8; 32]),
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Return `(included_height, TxExecutionRecord)` for `tx_cid` in O(1).
    pub fn get_tx_record_with_height(
        &self,
        tx_cid: &Hash32,
    ) -> Result<Option<(u64, TxExecutionRecord)>, StorageError> {
        let row: Option<(i64, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT included_height, record_cbor FROM tx_records WHERE tx_cid = ?1",
                params![tx_cid.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((h, bytes)) = row else {
            return Ok(None);
        };
        let rec = TxExecutionRecord::decode_canonical(&bytes)
            .map_err(|e| StorageError::Protocol(e.to_string()))?;
        Ok(Some((h as u64, rec)))
    }

    /// O(1) lookup of `(included_height, tx_kind)` for ANY committed transaction (ledger, dispute, or compile).
    pub fn get_tx_index(&self, tx_cid: &Hash32) -> Result<Option<(u64, u8)>, StorageError> {
        let row: Option<(i64, i64)> = self
            .conn
            .query_row(
                "SELECT included_height, tx_kind FROM tx_index WHERE tx_cid = ?1",
                params![tx_cid.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(h, k)| (h as u64, k as u8)))
    }

    /// Return all persisted `TxExecutionRecord`s included at `height`, ordered by `BlockBody.executed_tx_refs`.
    pub fn get_block_tx_records(
        &self,
        height: u64,
    ) -> Result<Vec<TxExecutionRecord>, StorageError> {
        let Some(blk) = self.get_block(height)? else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(blk.body.executed_tx_refs.len());
        for (cid, _) in &blk.body.executed_tx_refs {
            if let Some(rec) = self.get_tx_record(cid)? {
                out.push(rec);
            }
        }
        Ok(out)
    }

    /// Return all 4-tree state leaf mutations persisted at `height` (`SPEC-05 §3.4 detail="results"|"full"`).
    pub fn get_block_state_deltas(
        &self,
        height: u64,
    ) -> Result<Vec<StateLeafMutation>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT tree_id, key_bytes, val_cbor FROM block_state_deltas
             WHERE height = ?1 ORDER BY tree_id ASC, key_bytes ASC",
        )?;
        let rows = stmt.query_map(params![height as i64], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Option<Vec<u8>>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (tid, k, v) = row?;
            let tree = match tid {
                0 => StateTreeId::Roster,
                1 => StateTreeId::Stubs,
                2 => StateTreeId::Goals,
                3 => StateTreeId::Gas,
                _ => continue,
            };
            out.push((tree, k, v));
        }
        Ok(out)
    }

    /// Fetch compressed active `Stub.lean` bytes for `tx_cid` (falling back to `tx_records`).
    pub fn get_active_stub_zstd(&self, tx_cid: &Hash32) -> Result<Option<Vec<u8>>, StorageError> {
        if let Some(z) = self
            .conn
            .query_row(
                "SELECT stub_lean_zstd FROM active_stubs WHERE tx_cid = ?1",
                params![tx_cid.as_slice()],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?
        {
            return Ok(Some(z));
        }
        Ok(self
            .get_tx_record(tx_cid)?
            .and_then(|rec| rec.stub_lean_zstd))
    }

    /// Fetch decompressed UTF-8 `Stub.lean` bytes for `tx_cid`.
    pub fn get_active_stub_utf8(&self, tx_cid: &Hash32) -> Result<Option<Vec<u8>>, StorageError> {
        let Some(z) = self.get_active_stub_zstd(tx_cid)? else {
            return Ok(None);
        };
        let raw = decode_wire_zstd(&z, 65_536)
            .map_err(|e| StorageError::Protocol(format!("stub zstd decode failed: {e}")))?;
        Ok(Some(raw))
    }

    /// Return all active un-superseded `(tx_cid, stub_lean_utf8_bytes)` strictly ascending by `tx_cid`
    /// (`SPEC-05 §4.2 #2 StubBundle`).
    pub fn get_all_active_stubs_raw_sorted(&self) -> Result<Vec<(Hash32, Vec<u8>)>, StorageError> {
        let mut out = Vec::new();
        for (k, v) in self.scan_prefix(StateTreeId::Stubs, &[PREFIX_STUB]) {
            if k.len() != 33 {
                continue;
            }
            let mut cid = [0u8; 32];
            cid.copy_from_slice(&k[1..33]);
            let cv = decode_strict_cbor(&v).map_err(|e| StorageError::Protocol(e.to_string()))?;
            let leaf = StubLeaf::from_cbor(&cv).map_err(|e| StorageError::Protocol(e.to_string()))?;
            if matches!(leaf.status, StubLeaf::STATUS_CONFIRMED | StubLeaf::STATUS_HEALED)
                && leaf.active_patch_cid_opt.is_none()
                && leaf.stub_cid_opt.is_some()
                && let Some(raw) = self.get_active_stub_utf8(&cid)?
            {
                out.push((cid, raw));
            }
        }
        out.sort_by_key(|a| a.0);
        out.dedup_by(|a, b| a.0 == b.0);
        Ok(out)
    }

    /// Fetch persisted raw UTF-8 statement bytes for `goal_id` in O(1).
    pub fn get_goal_statement_raw(&self, goal_id: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let row: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT statement_raw FROM open_goal_statements WHERE goal_id = ?1",
                params![goal_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(row)
    }

    /// Return all open (`OPEN | REOPENED | PENDING_SUPERSEDE`) `(goal_id, statement_raw)` sorted ascending
    /// by UTF-8 bytes (`SPEC-05 §4.2 #1 GoalBundle` & `SPEC-03 §4.1 StateSnapshot`).
    pub fn get_all_open_goal_statements_sorted(
        &self,
    ) -> Result<Vec<(String, Vec<u8>)>, StorageError> {
        let mut out = Vec::new();
        for (k, v) in self.scan_prefix(StateTreeId::Goals, &[PREFIX_GOAL]) {
            if k.len() <= 1 {
                continue;
            }
            if let Ok(cv) = decode_strict_cbor(&v)
                && let Ok(gl) = GoalLeaf::from_cbor(&cv)
                && matches!(
                    gl.status,
                    GoalLeaf::STATUS_OPEN
                        | GoalLeaf::STATUS_REOPENED
                        | GoalLeaf::STATUS_PENDING_SUPERSEDE
                )
            {
                let gid = String::from_utf8_lossy(&k[1..]).into_owned();
                if let Some(raw) = self.get_goal_statement_raw(&gid)?
                    && lemmarium_crypto::sha256(&raw) == gl.statement_cid
                {
                    out.push((gid, raw));
                }
            }
        }
        out.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        out.dedup_by(|a, b| a.0 == b.0);
        Ok(out)
    }

    /// O(1) lookup of `0x12 || module_name` lock -> `tx_cid`.
    pub fn resolve_module_lock(&self, module_name: &str) -> Option<Hash32> {
        let raw = self.get_leaf(StateTreeId::Stubs, &key_str(PREFIX_MODULE_LOCK, module_name))?;
        let cv = decode_strict_cbor(&raw).ok()?;
        Some(Hash32Leaf::from_cbor(&cv).ok()?.0)
    }

    /// O(1) lookup of `0x13 || decl_fqn` lock -> `tx_cid`.
    pub fn resolve_decl_lock(&self, decl_fqn: &str) -> Option<Hash32> {
        let raw = self.get_leaf(StateTreeId::Stubs, &key_str(PREFIX_DECL_LOCK, decl_fqn))?;
        let cv = decode_strict_cbor(&raw).ok()?;
        Some(Hash32Leaf::from_cbor(&cv).ok()?.0)
    }

    /// Lookup a single Goal (`0x21`) plus its statement, decomposition routes (`0x22`),
    /// active blind commits (`0x23`), blocking dispute cases (`0x24`), and payout plans (`0x25`).
    #[allow(clippy::type_complexity)]
    pub fn get_goal_details(
        &self,
        goal_id: &str,
    ) -> Result<
        Option<(
            GoalLeaf,
            Option<Vec<u8>>,
            Vec<(Hash32, RouteLeaf)>,
            Vec<(Hash32, CommitLeaf)>,
            Vec<(Hash32, CaseLeaf)>,
            Vec<(Hash32, PayoutPlanLeaf)>,
        )>,
        StorageError,
    > {
        let Some(raw) = self.get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, goal_id)) else {
            return Ok(None);
        };
        let cv = decode_strict_cbor(&raw).map_err(|e| StorageError::Protocol(e.to_string()))?;
        let goal_leaf = GoalLeaf::from_cbor(&cv).map_err(|e| StorageError::Protocol(e.to_string()))?;
        let stmt = self.get_goal_statement_raw(goal_id)?;

        let mut routes = Vec::new();
        for (k, v) in self.scan_prefix(StateTreeId::Goals, &[PREFIX_ROUTE]) {
            if k.len() == 33
                && let Ok(cv) = decode_strict_cbor(&v)
                && let Ok(r) = RouteLeaf::from_cbor(&cv)
                && r.parent_id == goal_id
            {
                let mut rid = [0u8; 32];
                rid.copy_from_slice(&k[1..33]);
                routes.push((rid, r));
            }
        }
        let mut commits = Vec::new();
        for (k, v) in self.scan_prefix(StateTreeId::Goals, &[PREFIX_COMMIT]) {
            if k.len() == 33
                && let Ok(cv) = decode_strict_cbor(&v)
                && let Ok(c) = CommitLeaf::from_cbor(&cv)
                && c.goal_id == goal_id
            {
                let mut cid = [0u8; 32];
                cid.copy_from_slice(&k[1..33]);
                commits.push((cid, c));
            }
        }
        let mut cases = Vec::new();
        for cid in &goal_leaf.blocking_case_ids_sorted {
            if let Some(v) = self.get_leaf(
                StateTreeId::Goals,
                &lemmarium_protocol::state_leaves::key_hash32(PREFIX_CASE, cid),
            ) && let Ok(cv) = decode_strict_cbor(&v)
                && let Ok(c) = CaseLeaf::from_cbor(&cv)
            {
                cases.push((*cid, c));
            }
        }
        let mut payouts = Vec::new();
        for (k, v) in self.scan_prefix(StateTreeId::Goals, &[PREFIX_PAYOUT_PLAN]) {
            if k.len() == 33
                && let Ok(cv) = decode_strict_cbor(&v)
                && let Ok(p) = PayoutPlanLeaf::from_cbor(&cv)
                && p.goal_id == goal_id
            {
                let mut pid = [0u8; 32];
                pid.copy_from_slice(&k[1..33]);
                payouts.push((pid, p));
            }
        }
        Ok(Some((goal_leaf, stmt, routes, commits, cases, payouts)))
    }

    /// Return the single `ArchivableItem` matching `(tx_cid, blob_index)` if committed in `ArchivableList`.
    pub fn get_archivable_item_by_key(
        &self,
        tx_cid: &Hash32,
        blob_index: u16,
    ) -> Result<Option<ArchivableItem>, StorageError> {
        type Row = (Vec<u8>, i64, i64, i64, Vec<u8>);
        let row: Option<Row> = self
            .conn
            .query_row(
                "SELECT tx_cid, blob_index, content_role, raw_bytes, chunk_root
                 FROM archivable_items WHERE tx_cid = ?1 AND blob_index = ?2 ORDER BY seq_id ASC LIMIT 1",
                params![tx_cid.as_slice(), blob_index as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        Ok(row.and_then(|(cid, bi, role, rb, cr)| {
            Some(ArchivableItem {
                tx_cid: cid.try_into().ok()?,
                blob_index: bi as u16,
                content_role: role as u8,
                raw_bytes: rb as u32,
                chunk_root: cr.try_into().ok()?,
            })
        }))
    }

    pub fn get_tx_record(&self, tx_cid: &Hash32) -> Result<Option<TxExecutionRecord>, StorageError> {
        let raw: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT record_cbor FROM tx_records WHERE tx_cid = ?1",
                params![tx_cid.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        let Some(bytes) = raw else {
            return Ok(None);
        };
        let rec = TxExecutionRecord::decode_canonical(&bytes)
            .map_err(|e| StorageError::Protocol(e.to_string()))?;
        Ok(Some(rec))
    }

    /// Persistent `manifest_hash` lookup across witness restarts (`SPEC-01 §3.4`).
    pub fn get_tx_manifest_hash(&self, tx_cid: &Hash32) -> Option<Hash32> {
        self.get_tx_record(tx_cid)
            .ok()
            .flatten()
            .map(|rec| rec.tx_header.manifest_hash())
    }

    /// Return confirmed `0x11` stub `tx_cid`s that still lack `0x14` DA confirmation (bounded to `limit`).
    pub fn get_unconfirmed_da_tx_cids(&self, limit: usize) -> Vec<Hash32> {
        let mut out = Vec::new();
        for (k, _) in self.scan_prefix(
            StateTreeId::Stubs,
            &[lemmarium_protocol::state_leaves::PREFIX_STUB],
        ) {
            if k.len() != 33 {
                continue;
            }
            let mut cid = [0u8; 32];
            cid.copy_from_slice(&k[1..33]);
            let da_key = lemmarium_protocol::state_leaves::key_hash32(
                lemmarium_protocol::state_leaves::PREFIX_DA_CONFIRMED,
                &cid,
            );
            if self.get_leaf(StateTreeId::Stubs, &da_key).is_none()
                && self.has_archivable_item(&cid, 0).unwrap_or(false)
            {
                out.push(cid);
                if out.len() >= limit {
                    break;
                }
            }
        }
        out
    }

    pub fn get_header_and_cert(
        &self,
        height: u64,
    ) -> Result<Option<(BlockHeader, FinalityCert)>, StorageError> {
        if height == 0 {
            return Ok(None);
        }
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT header_cbor, finality_cert_cbor FROM blocks WHERE height = ?1",
                params![height as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((h_raw, fc_raw)) = row else {
            return Ok(None);
        };
        if h_raw.is_empty() || fc_raw.is_empty() {
            return Ok(None);
        }
        let hdr = BlockHeader::decode_canonical(&h_raw)
            .map_err(|e| StorageError::Protocol(e.to_string()))?;
        let fc = FinalityCert::decode_canonical(&fc_raw)
            .map_err(|e| StorageError::Protocol(e.to_string()))?;
        Ok(Some((hdr, fc)))
    }

    pub fn get_raw_tree0_snapshot(
        &self,
        height: u64,
    ) -> Result<Option<Vec<lemmarium_protocol::snapshot::RawKvLeaf>>, StorageError> {
        let raw: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT roster_cbor FROM historical_rosters WHERE height = ?1",
                params![height as i64],
                |r| r.get(0),
            )
            .optional()?;
        let Some(bytes) = raw else {
            return Ok(None);
        };
        let val = decode_strict_cbor(&bytes).map_err(|e| StorageError::Protocol(e.to_string()))?;
        let arr = val
            .as_array()
            .map_err(|e| StorageError::Protocol(e.to_string()))?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let pair = item
                .as_array_exact(2)
                .map_err(|e| StorageError::Protocol(e.to_string()))?;
            let k = pair[0]
                .as_bytes()
                .map_err(|e| StorageError::Protocol(e.to_string()))?
                .to_vec();
            let v = pair[1]
                .as_bytes()
                .map_err(|e| StorageError::Protocol(e.to_string()))?
                .to_vec();
            out.push((k, v));
        }
        Ok(Some(out))
    }

    pub fn get_all_tree_leaves(
        &self,
        tree: StateTreeId,
    ) -> Result<Vec<lemmarium_protocol::snapshot::RawKvLeaf>, StorageError> {
        Ok(self.scan_prefix(tree, &[]))
    }

    pub fn get_recoveries_sorted(&self) -> Vec<RecoveryTuple> {
        self.recoveries.values().cloned().collect()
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

    /// Atomically import an ALREADY-VERIFIED `StateSnapshotPayload` into SQLite in a single
    /// `BEGIN IMMEDIATE ... COMMIT` transaction and rebuild all 4 JMT caches (`SPEC-03 §4.1`).
    pub fn import_verified_snapshot(
        &mut self,
        manifest: &StateSnapshotManifest,
        payload: &StateSnapshotPayload,
    ) -> Result<(), StorageError> {
        if manifest.genesis_hash != self.genesis_hash || manifest.network != self.network {
            return Err(StorageError::Protocol(
                "snapshot genesis_hash or network mismatch".into(),
            ));
        }
        let h_cp = manifest.height;
        let recoveries = match &payload.anchor_header {
            SnapshotAnchorHeader::Genesis { .. } => Vec::new(),
            SnapshotAnchorHeader::Block {
                recovery_bundle, ..
            } => recovery_bundle.clone(),
        };

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        // 1. Replace all 4 state trees
        tx.execute("DELETE FROM state_leaves", [])?;
        for (tree_idx, leaves) in payload.state_trees.trees.iter().enumerate() {
            for (k, v) in leaves {
                tx.execute(
                    "INSERT INTO state_leaves (tree_id, key_bytes, val_cbor) VALUES (?1, ?2, ?3)",
                    params![tree_idx as i64, k.as_slice(), v.as_slice()],
                )?;
            }
        }

        // 2. Replace `blocks` (> 0) with verified `certified_lookback_window.headers_sorted`
        tx.execute("DELETE FROM blocks WHERE height > 0", [])?;
        for (hdr, fc) in &payload.certified_lookback_window.headers_sorted {
            let hh = hdr.header_hash();
            let h_cbor = hdr.encode_canonical();
            let fc_cbor = fc.encode_canonical();
            let mut active_ctx = self.genesis_hash;
            for rec in &recoveries {
                if hdr.block_height > rec.halt_block {
                    active_ctx = rec.recovery_hash();
                }
            }
            tx.execute(
                "INSERT OR REPLACE INTO blocks (
                    height, header_hash, header_cbor, body_cbor, finality_cert_cbor,
                    timestamp_utc, next_block_seed, next_base_rate, next_ema_base_rate,
                    next_transfer_fee_lemma, active_chain_hash
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    hdr.block_height as i64,
                    hh.as_slice(),
                    h_cbor.as_slice(),
                    &[][..],
                    fc_cbor.as_slice(),
                    hdr.timestamp_utc as i64,
                    hdr.next_block_seed.as_slice(),
                    hdr.next_base_rate as i64,
                    hdr.next_ema_base_rate as i64,
                    hdr.next_transfer_fee_lemma as i64,
                    active_ctx.as_slice(),
                ],
            )?;
        }

        // 3. Replace `historical_rosters` with verified `rosters_sorted`
        tx.execute("DELETE FROM historical_rosters", [])?;
        for (rh, leaves) in &payload.certified_lookback_window.rosters_sorted {
            let cbor = encode_roster_snapshot(leaves);
            tx.execute(
                "INSERT OR REPLACE INTO historical_rosters (height, roster_cbor) VALUES (?1, ?2)",
                params![*rh as i64, cbor.as_slice()],
            )?;
        }

        // 4. Rebuild `active_lips_history` from Tree 0 `0x04` leaves for every lookback roster height
        tx.execute("DELETE FROM active_lips_history", [])?;
        for (rh, leaves) in &payload.certified_lookback_window.rosters_sorted {
            for (k, v) in leaves {
                if k.len() == 5
                    && k[0] == PREFIX_LIP_STATE
                    && let Ok(cv) = decode_strict_cbor(v)
                    && let Ok(lip) = LipStateLeaf::from_cbor(&cv)
                    && lip.status == LipStateLeaf::STATUS_ACTIVE
                {
                    let lid = u32::from_be_bytes(k[1..5].try_into().unwrap());
                    tx.execute(
                        "INSERT OR IGNORE INTO active_lips_history (height, lip_id) VALUES (?1, ?2)",
                        params![*rh as i64, lid as i64],
                    )?;
                }
            }
        }

        // 5. Replace `archivable_items` in exact deterministic sequence order (preserving exact `included_height`
        //    and cumulative `4 KiB` slots so `S_required(h)` across `seal_grace_blocks` matches full-history nodes!)
        tx.execute("DELETE FROM archivable_items", [])?;
        let mut cur_chunk = 0u64;
        for (inc_h, item) in &payload.archivable_metadata_index {
            let n_chunks = (item.raw_bytes as u64).div_ceil(4096).max(1);
            let c_start = cur_chunk;
            let c_end = cur_chunk + n_chunks;
            cur_chunk = c_end;
            tx.execute(
                "INSERT INTO archivable_items (
                    included_height, tx_cid, blob_index, content_role, raw_bytes, chunk_root,
                    chunk_start, chunk_end
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    *inc_h as i64,
                    item.tx_cid.as_slice(),
                    item.blob_index as i64,
                    item.content_role as i64,
                    item.raw_bytes as i64,
                    item.chunk_root.as_slice(),
                    c_start as i64,
                    c_end as i64,
                ],
            )?;
        }

        // 6. Replace `open_goal_statements`, `recoveries` & advance `latest_height`
        tx.execute("DELETE FROM open_goal_statements", [])?;
        for (gid, raw_stmt) in &payload.active_auxiliary_payloads.open_goal_statements {
            tx.execute(
                "INSERT OR REPLACE INTO open_goal_statements (goal_id, statement_raw) VALUES (?1, ?2)",
                params![gid.as_str(), raw_stmt.as_slice()],
            )?;
        }
        tx.execute("DELETE FROM recoveries", [])?;
        for rec in &recoveries {
            let raw = rec.encode_canonical();
            tx.execute(
                "INSERT INTO recoveries (halt_block, recovery_cbor) VALUES (?1, ?2)",
                params![rec.halt_block as i64, raw.as_slice()],
            )?;
        }
        tx.execute(
            "UPDATE meta SET v = ?1 WHERE k = 'latest_height'",
            params![h_cp.to_be_bytes().as_slice()],
        )?;

        tx.commit()?;

        // Rebuild in-memory JMT caches & recoveries map ONLY after SQLite ACID commit succeeds
        let mut new_jmts: [JmtTree; 4] = Default::default();
        for (tree_idx, leaves) in payload.state_trees.trees.iter().enumerate() {
            for (k, v) in leaves {
                new_jmts[tree_idx].insert_raw(k, v);
            }
        }
        self.jmt_trees = new_jmts;
        self.recoveries = recoveries.into_iter().map(|r| (r.halt_block, r)).collect();
        debug_assert_eq!(self.current_roots(), manifest.state_roots);
        Ok(())
    }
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
        let mut cur = self.genesis_hash;
        for (&halt_block, rec) in &self.recoveries {
            if height > halt_block {
                cur = rec.recovery_hash();
            }
        }
        cur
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
        type Row = (Vec<u8>, i64, i64, i64, Vec<u8>);
        let row: Option<Row> = self
            .conn
            .query_row(
                "SELECT tx_cid, blob_index, content_role, raw_bytes, chunk_root
                 FROM archivable_items WHERE included_height <= ?1
                 ORDER BY seq_id ASC LIMIT 1 OFFSET ?2",
                params![height as i64, index as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .ok()
            .flatten();
        let (cid, bi, role, rb, cr) = row?;
        Some(ArchivableItem {
            tx_cid: cid.try_into().ok()?,
            blob_index: bi as u16,
            content_role: role as u8,
            raw_bytes: rb as u32,
            chunk_root: cr.try_into().ok()?,
        })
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
        type Row = (Vec<u8>, i64, i64, i64, Vec<u8>, i64);
        let row: Option<Row> = self
            .conn
            .query_row(
                "SELECT tx_cid, blob_index, content_role, raw_bytes, chunk_root, chunk_start
                 FROM archivable_items
                 WHERE included_height <= ?1 AND chunk_end > ?2
                 ORDER BY seq_id ASC LIMIT 1",
                params![height as i64, global_chunk_idx as i64],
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
        let (cid, bi, role, rb, cr, c_start) = row?;
        let local_chunk = global_chunk_idx.checked_sub(c_start as u64)? as u32;
        Some((
            ArchivableItem {
                tx_cid: cid.try_into().ok()?,
                blob_index: bi as u16,
                content_role: role as u8,
                raw_bytes: rb as u32,
                chunk_root: cr.try_into().ok()?,
            },
            local_chunk,
        ))
    }

    fn recovery_for_block(&self, height: u64) -> Option<&RecoveryTuple> {
        if height == 0 {
            return None;
        }
        self.recoveries.get(&(height - 1))
    }

    fn params_at(&self, height: u64) -> ProtocolParams {
        let mut p = self.base_params.clone();
        let mut stmt = self
            .conn
            .prepare("SELECT lip_id FROM active_lips_history WHERE height = ?1 ORDER BY lip_id ASC")
            .unwrap();
        let ids: Vec<u32> = stmt
            .query_map(params![height as i64], |r| Ok(r.get::<_, i64>(0)? as u32))
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        for id in ids {
            if let Some(ov) = self.lips.known.get(&id) {
                ov.apply_to(&mut p);
            }
        }
        p
    }

    fn active_foundations_at(&self, _height: u64) -> Vec<String> {
        vec![self.initial_foundation.clone()]
    }
}
