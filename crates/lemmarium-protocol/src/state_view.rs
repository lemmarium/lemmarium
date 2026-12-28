//! Pure synchronous `StateView` trait & `StateDelta` / `BlockError` boundary (`dev-roadmap.md §2.1 #1`).
//!
//! Keeps `lemmarium-protocol` 100% decoupled from SQLite, tokio, filesystem IO, and clocks,
//! enabling both deterministic `SimNet` testing and `wasm32-unknown-unknown` builds.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;

use lemmarium_crypto::Hash32;

/// Identifies one of the 4 canonical 256-bit Binary SMT / JMT state trees (`SPEC-01 §6.4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum StateTreeId {
    Roster = 0,
    Stubs = 1,
    Goals = 2,
    Gas = 3,
}

/// Pure read-only synchronous state view supplied by SQLite (in `lemmarium-node`)
/// or an in-memory map (in `SimNet` / WASM light clients).
pub trait StateView {
    /// Fetch raw Canonical CBOR bytes for `key_bytes` inside `tree`, if present.
    fn get_leaf(&self, tree: StateTreeId, key_bytes: &[u8]) -> Option<Vec<u8>>;

    /// Iterate all `(key_bytes, val_cbor_bytes)` leaves under `prefix` in ascending key order.
    fn scan_prefix(&self, tree: StateTreeId, prefix: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)>;

    /// Optional `O(k log N)` incremental JMT root preview over `mutations` without mutating `self`.
    /// Returning `None` falls back to scanning `tree` and recomputing via `jmt_root`.
    fn compute_updated_root(
        &self,
        _tree: StateTreeId,
        _mutations: &[(&[u8], Option<&[u8]>)],
    ) -> Option<Hash32> {
        None
    }
}

/// Deterministic atomic write-set produced by applying a block to a `StateView`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StateDelta {
    /// Per-tree leaf mutations: `Some(val_cbor)` = upsert, `None` = delete.
    pub mutations: BTreeMap<(StateTreeId, Vec<u8>), Option<Vec<u8>>>,
    pub new_roots: [Hash32; 4],
}

impl StateDelta {
    pub fn put(&mut self, tree: StateTreeId, key: Vec<u8>, val_cbor: Vec<u8>) {
        self.mutations.insert((tree, key), Some(val_cbor));
    }

    pub fn delete(&mut self, tree: StateTreeId, key: Vec<u8>) {
        self.mutations.insert((tree, key), None);
    }
}

/// Pure deterministic block validation / execution error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockError {
    HeaderExceedsLimit { actual: usize, max: usize },
    BodyExceedsLimit { actual: usize, max: usize },
    BodyHashMismatch,
    PrevBlockHashMismatch,
    NonMonotonicTimestamp,
    InvalidLedgerPartitionOrder,
    ProductionDevnetAirdropForbidden,
    UnknownLipUpgradeRequired { lip_id: u32 },
    InvalidSignature(&'static str),
    InvalidBlsReveal,
    HeaderCacheMismatch(&'static str),
    StateRootMismatch { tree: StateTreeId },
    ConservationViolation { delta_assets: i128, net_supply: i128 },
    ProtocolRule(&'static str),
}

impl fmt::Display for BlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for BlockError {}
