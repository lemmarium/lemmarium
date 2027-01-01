//! SQLite connection PRAGMAs, DDL table creation, and height-0 genesis state initialization.

use lemmarium_crypto::Hash32;
use lemmarium_protocol::cbor::{CanonicalCbor, CborValue, encode_cbor};
use lemmarium_protocol::executor::LipRegistry;
use lemmarium_protocol::params::{
    GenesisConfig, GenesisGoalEntry, MIN_BASE_RATE_LEMMA, ProtocolParams,
};
use lemmarium_protocol::state_view::{StateTreeId, StateView};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::archive::{DEFAULT_HOT_CACHE_MAX_BYTES, encode_genesis_goals_zstd};

use super::integrity::{load_and_verify_startup_state, verify_existing_genesis_pins};
use super::roster_history::store_roster_checkpoint_tx;
use super::{SqliteChainStore, StorageError};

impl SqliteChainStore {
    pub(super) fn setup_connection(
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
            CREATE TABLE IF NOT EXISTS roster_blobs (
                blob_hash BLOB PRIMARY KEY,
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
                transitive_axioms_json TEXT NOT NULL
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

        let genesis_roster_root: Hash32 = if let Some(gh) = existing_gh {
            verify_existing_genesis_pins(&conn, &gh, &genesis_hash, genesis, goals)?
        } else {
            // Initialize State[0] inside a single BEGIN IMMEDIATE transaction
            let (mem0, roots0) =
                lemmarium_protocol::state_leaves::MemStateStore::from_genesis(genesis, goals, &base_params)
                    .map_err(|e| StorageError::Protocol(e.to_string()))?;
            let genesis_goals_cbor = encode_cbor(&CborValue::Array(
                goals.iter().map(CanonicalCbor::to_cbor).collect(),
            ));
            let genesis_goals_zstd = encode_genesis_goals_zstd(&genesis_goals_cbor).map_err(|e| {
                StorageError::Protocol(format!("genesis goals zstd encode failed: {e}"))
            })?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "INSERT INTO meta (k, v) VALUES ('genesis_hash', ?1)",
                params![genesis_hash.as_slice()],
            )?;
            tx.execute(
                "INSERT INTO meta (k, v) VALUES ('genesis_roster_root', ?1)",
                params![roots0.roster_merkle_root_0.as_slice()],
            )?;
            // #24: Persist immutable validated `genesis_goals_zstd` on DB creation so restarts
            // omitting `--genesis-goals` still serve exact valid `0x75` genesis pages!
            tx.execute(
                "INSERT INTO meta (k, v) VALUES ('genesis_goals_zstd', ?1)",
                params![genesis_goals_zstd.as_slice()],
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
            // Persist full Tree 0 leaves at height 0 via content-addressed `roster_blobs` (`#25`)
            let roster0_entries: Vec<(Vec<u8>, Vec<u8>)> = mem0.scan_prefix(StateTreeId::Roster, &[]);
            store_roster_checkpoint_tx(&tx, 0, &roster0_entries)?;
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

        let (recoveries, jmt_trees) = load_and_verify_startup_state(
            &conn,
            genesis.network,
            &genesis_hash,
            &genesis_roster_root,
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
            is_archive: false,
            hot_cache_max_bytes: DEFAULT_HOT_CACHE_MAX_BYTES,
            in_batch_tx: false,
            batch_jmt_undo: Vec::new(),
        })
    }
}
