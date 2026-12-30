//! `SPEC-05 §4.3`: Zero-Trust Local Catalog Synchronizer (`--genesis` / `--trusted-checkpoint`
//! anchored cold boot -> `lmr_getBlocks(detail = "results")` intraday catch-up -> hardened
//! `WS lmr_subscribeHeaders` live merge), enforcing chain pinning, streaming chunk SHA-256
//! verification, fail-closed `FinalityCert` Q(W) quorum & Tree 0/1/2 JMT root verification,
//! duplicate-delta rejection, completeness & archive-backed revocation/closure/restore lifecycle,
//! and `active_stub_axioms_sorted` persistence (`P3C-01`, `P3C-07`, `R2C-01`, `R2C-02`, `R2C-03`,
//! `R2C-09`, `R2D-08`, `R3C-01`, `R3C-02`).


mod bundles;
mod db;
mod delta;
mod watch;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::path::PathBuf;

use lemmarium_crypto::{Hash32, NodeId};
use lemmarium_protocol::merkle::JmtTree;
use lemmarium_protocol::params::ProtocolParams;
use lemmarium_protocol::state_leaves::RosterNodeLeaf;
use lemmarium_protocol::types::{BlockHeader, Network};

use crate::verify_helpers::{effective_params_for_roster, params_for_network_and_roster};

pub(crate) use self::db::{
    load_catalog_trust_context, lookup_catalog_active_stub, lookup_catalog_open_goal,
};
pub use self::watch::run_catalog_sync;

pub(super) const MAX_DECOMPRESSED_BUNDLE_BYTES: usize = 64 * 1024 * 1024;
/// Hard total compressed payload ceiling per bundle (`256 MiB`, `P3C-07`).
pub(crate) const MAX_BUNDLE_TOTAL_PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum height gap bridged between a verified `StateSnapshot` and a lagging `StubBundle`.
pub(super) const MAX_BUNDLE_BRIDGE_GAP: u64 = 1_024;
/// Minimum historical block snapshots retained in `roster_history` (covers `[tip - 64 ..= tip]`, `R2C-01`).
pub(crate) const ROSTER_HISTORY_RETENTION_BLOCKS: u64 = 64;

/// Configuration options for `run_catalog_sync` (`SPEC-05 §4.3`, `R2C-01`).
#[derive(Clone, Debug, Default)]
pub struct CatalogSyncOptions {
    pub watch: bool,
    pub expected_network: Option<Network>,
    pub expected_genesis_hash: Option<Hash32>,
    pub genesis_path: Option<PathBuf>,
    pub genesis_goals_path: Option<PathBuf>,
    pub trusted_checkpoint: Option<(u64, Hash32)>,
}

#[derive(Clone, Debug)]
pub struct CatalogSyncReport {
    pub cold_boot_height: Option<u64>,
    pub goals_verified: usize,
    pub stubs_verified: usize,
    pub blocks_applied: u64,
    pub synced_height: u64,
}

/// Read-only trust anchor loaded from an existing `catalog.sqlite` for `stub --verify --catalog`
/// and `submit-proof --catalog` (`R2C-01`, `R2C-05`).
#[derive(Clone, Debug)]
pub(crate) struct CatalogTrustContext {
    pub network: Network,
    pub genesis_hash: Hash32,
    pub base_params: Option<ProtocolParams>,
    pub header_hash_at_target: Option<Hash32>,
    pub header_at_target: Option<BlockHeader>,
    pub prev_seed_at_target: Option<Hash32>,
    pub prev_roster_for_target: Option<BTreeMap<NodeId, RosterNodeLeaf>>,
    pub roster_and_seed_at_ref: Option<(BTreeMap<NodeId, RosterNodeLeaf>, Hash32)>,
}

impl CatalogTrustContext {
    pub(crate) fn effective_params(&self, roster_len: usize) -> ProtocolParams {
        match &self.base_params {
            Some(bp) => effective_params_for_roster(self.network, bp, roster_len),
            None => params_for_network_and_roster(self.network, roster_len),
        }
    }
}

/// Live verified tip state maintained across Step 1/2/3 of `sync-catalog`.
pub(super) struct CatalogTipState {
    pub(super) network: Network,
    pub(super) genesis_hash: Hash32,
    pub(super) chain_context_hash: Hash32,
    pub(super) base_params: Option<ProtocolParams>,
    pub(super) height: u64,
    pub(super) header_hash: Hash32,
    pub(super) next_block_seed: Hash32,
    pub(super) tree1_jmt: Option<JmtTree>,
    pub(super) tree2_jmt: Option<JmtTree>,
    pub(super) roster_leaves: Option<BTreeMap<Vec<u8>, Vec<u8>>>,
}

impl CatalogTipState {
    pub(super) fn effective_params(&self, roster_len: usize) -> ProtocolParams {
        match &self.base_params {
            Some(bp) => effective_params_for_roster(self.network, bp, roster_len),
            None => params_for_network_and_roster(self.network, roster_len),
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct VerifiedStubRecord {
    pub(super) tx_cid: Hash32,
    pub(super) tx_cid_hex: String,
    pub(super) stub_utf8: String,
    pub(super) transitive_axioms: Vec<String>,
}

/// SHA-256-verified archived stub payload eligible for restoration into `active_stubs` (`R3C-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ArchivedStubPayload {
    pub(super) tx_cid_hex: String,
    pub(super) stub_utf8: String,
    pub(super) transitive_axioms_json: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct VerifiedRecordPayloads {
    pub(super) stubs: Vec<VerifiedStubRecord>,
    pub(super) open_goals: Vec<(String, String)>,
    pub(super) archived_goals: Vec<(String, String)>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Tree1DeltaPlan {
    pub(super) pruned_cids: Vec<String>,
    pub(super) restored_stubs: Vec<ArchivedStubPayload>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Tree2DeltaPlan {
    pub(super) pruned_gids: Vec<String>,
    pub(super) restored_goals: Vec<(String, String)>,
}

pub(super) type ArchivedStubRow = (String, Option<String>);
pub(super) type ArchivedStubMap = BTreeMap<String, ArchivedStubRow>;
pub(super) type RosterHistoryEntry = (u64, BTreeMap<Vec<u8>, Vec<u8>>, Hash32, Hash32);
pub(super) type RosterHistoryLookup = (BTreeMap<NodeId, RosterNodeLeaf>, Hash32, Hash32);

