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

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use lemmarium_crypto::{Hash32, NodeId};
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, decode_strict_cbor, encode_cbor};
use lemmarium_protocol::executor::{BlockHistoryView, HistoricalBlockMeta, LipRegistry};
use lemmarium_protocol::merkle::{JmtTree, SmtProof};
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, MIN_BASE_RATE_LEMMA, ProtocolParams};
use lemmarium_protocol::state_leaves::{
    LipStateLeaf, PREFIX_LIP_STATE, PREFIX_ROSTER_NODE, RosterNodeLeaf, key_hash32,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use lemmarium_protocol::types::{ArchivableItem, Network, RecoveryTuple};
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
            if let Some(grr_bytes) = existing_grr
                && grr_bytes.len() == 32
            {
                grr_bytes.try_into().unwrap()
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

fn compute_roster_root_from_cbor(raw: &[u8]) -> Option<Hash32> {
    let val = decode_strict_cbor(raw).ok()?;
    let arr = val.as_array().ok()?;
    let mut jmt = JmtTree::new();
    for item in arr {
        let pair = item.as_array_exact(2).ok()?;
        let k = pair[0].as_bytes().ok()?;
        let v = pair[1].as_bytes().ok()?;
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

        let mut store =
            SqliteChainStore::open_in_memory(&genesis, &[g_entry], params_cfg, lips).unwrap();

        // Export clean H_cp = 0 snapshot first
        let (man0, chunks0) = export_checkpoint_snapshot(&store, None, 65_536).unwrap();
        let msha0 = man0.manifest_sha256();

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

        // Import snapshot -> ALL 4 stale auxiliary tables MUST be empty!
        import_checkpoint_snapshot(&mut store, &man0, &msha0, &chunks0).unwrap();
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
}
