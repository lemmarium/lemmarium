//! SQLite ACID atomic block storage (`SPEC-03 §3.2`).
//!
//! Implements both `StateView` and `BlockHistoryView` directly over SQLite (`WAL` journal mode,
//! `SYNCHRONOUS = FULL`) with strict two-step block commit:
//!   1. Single `BEGIN IMMEDIATE ... COMMIT` ACID transaction writing 4-tree state delta,
//!      `Block` (`BlockHeader + BlockBody + FinalityCert`), `Roster[h]`, `TxExecutionRecord`s,
//!      and `ArchivableList[h]`.
//!   2. Only AFTER SQLite commit succeeds, idempotently clean external `ConsensusWal` for `<= h`.

mod commit;
mod integrity;
mod pruning;
mod queries;
mod roster_history;
mod schema;
mod views;

pub use self::commit::CommitBlockOutcome;
/// Single state-tree mutation persisted per block for `lmr_getBlocks(detail = "results"|"full")`.
pub use lemmarium_common::StateLeafMutation;

#[cfg(test)]
use self::roster_history::encode_roster_snapshot;
pub(super) use self::roster_history::{
    resolve_roster_entries, store_roster_checkpoint_tx, store_roster_delta_or_checkpoint_tx,
};

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use lemmarium_crypto::Hash32;
use lemmarium_protocol::executor::{BlockHistoryView, LipRegistry};
use lemmarium_protocol::merkle::{JmtTree, SmtProof};
use lemmarium_protocol::params::{GenesisConfig, GenesisGoalEntry, ProtocolParams};
use lemmarium_protocol::state_view::StateTreeId;
use lemmarium_protocol::types::{Network, RecoveryTuple};
use rusqlite::{Connection, OptionalExtension, params};

/// Prefix byte marking a 33-byte content-addressed pointer `[0xFF || sha256(roster_cbor)]`
/// stored in `historical_rosters.roster_cbor` pointing into `roster_blobs` (`#25`).
/// Canonical CBOR arrays start with `0x80..=0x9B`, so `0xFF`/`0xFE` never collide with raw CBOR.
pub(super) const ROSTER_PTR_MAGIC: u8 = 0xFF;
/// Prefix byte marking a Tree 0 delta record `[0xFE || base_height_u64_be || delta_cbor]` (`#25`).
pub(super) const ROSTER_DELTA_MAGIC: u8 = 0xFE;
/// Periodic full-checkpoint cadence for `historical_rosters` delta chains (`#25`).
pub(super) const ROSTER_CHECKPOINT_INTERVAL: u64 = 16;
const MAX_ROSTER_DELTA_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageError {
    Sqlite(String),
    Protocol(String),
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
    is_archive: bool,
    hot_cache_max_bytes: usize,
    in_batch_tx: bool,
    batch_jmt_undo: Vec<(StateTreeId, Vec<u8>, Option<Vec<u8>>)>,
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
        let path = path.as_ref();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
                && !parent.exists()
            {
                std::fs::create_dir_all(parent)
                    .map_err(|e| StorageError::Protocol(format!("create db parent dir: {e}")))?;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let conn = Connection::open(path)?;
        #[cfg(unix)]
        Self::restrict_sqlite_file_permissions(path);
        let store = Self::setup_connection(conn, genesis, goals, base_params, lips)?;
        #[cfg(unix)]
        Self::restrict_sqlite_file_permissions(path);
        Ok(store)
    }

    #[cfg(unix)]
    fn restrict_sqlite_file_permissions(db_path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let mode_0600 = std::fs::Permissions::from_mode(0o600);
        let mut wal_os = db_path.as_os_str().to_os_string();
        wal_os.push("-wal");
        let mut shm_os = db_path.as_os_str().to_os_string();
        shm_os.push("-shm");
        for p in [
            db_path.to_path_buf(),
            std::path::PathBuf::from(wal_os),
            std::path::PathBuf::from(shm_os),
        ] {
            if std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
                let _ = std::fs::set_permissions(&p, mode_0600.clone());
            }
        }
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

#[cfg(test)]
mod tests;
