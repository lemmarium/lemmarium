//! Tendermint-Lite BFT consensus engine (`SPEC-01 §3.3`, `C-2`, `T-1..T-4`, `F1`).
//!
//! Strict protocol invariants enforced:
//! - Deterministic proposer `proposer(h, r) = witnesses[r % W]` — NEVER shrinks `W` or skips absent seats.
//! - Sign-Before-WAL for every `0x61 BLOCK_PROPOSE` (own), `0x62 PREVOTE`, `0x63 PRECOMMIT` (including `NIL`),
//!   monotonic `PrevoteQC` lock, and pending `FinalityCert`.
//! - Monotonic `PrevoteQC` lock update; NEVER downgrades lock; NEVER re-signs `NIL` after `Some(H)`.
//! - `0x65 WANT_PROPOSAL` pure proposal pull with separate `PrevoteQC` vs `FinalityCert` deduplication
//!   and expandable target retries.
//! - Bounded eviction (`<= 64`) of oldest unlocked proposals so >64 partition rounds always converge.
//! - Tendermint Algorithm 1 Line 55 `f + 1` witness round fast-forward decoupled from
//!   `MAX_FUTURE_ROUND_WINDOW = 16` via `O(W)` `highest_round_by_witness` tracking.
//! - Pending finality state: stops signing any new votes once `>= Q(W)` non-nil precommits arrive
//!   even before the block payload arrives, surviving crash-restart via WAL.
//! - Automatic detection & canonical `F1`-ordered `0x66 DOUBLE_SIGN_REPORT` emission.
//! - Safety halt (with recorded `safety_halt_reason`) on WAL context mismatch, conflicting `PrevoteQC`,
//!   conflicting `FinalityCert`, or quorum-precommitted invalid block.

mod propose;
mod recovery;
mod verify;
mod votes;

pub use self::verify::propose_timestamp_within_wall_clock;

use std::collections::{BTreeMap, BTreeSet};

use lemmarium_crypto::{AuthPubKey, Hash32, NodeId};
use lemmarium_protocol::types::{
    Block, BlockPropose, DoubleSignReport, FinalityCert, Network, Vote, WantProposal,
};

#[cfg(test)]
use lemmarium_crypto::{AuthKeypair, AuthSig};
#[cfg(test)]
use lemmarium_protocol::cbor::CanonicalCbor;
#[cfg(test)]
use lemmarium_protocol::types::{BlockBody, BlockHeader, PrevoteQc, ProposeEvidence};
#[cfg(test)]
use crate::wal::{ConsensusWal, WAL_STEP_PRECOMMIT, WAL_STEP_PREVOTE};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BftStep {
    Propose,
    Prevote,
    Precommit,
    Finalized,
    SafetyHalted,
}

/// Outbound actions emitted by `BftEngine` for `SimNet` or real P2P (`iroh`) to dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BftAction {
    BroadcastPropose(BlockPropose),
    BroadcastPrevote(Vote),
    BroadcastPrecommit(Vote),
    RequestProposal {
        target_witnesses: Vec<NodeId>,
        request: WantProposal,
    },
    RespondProposal {
        to_witness: NodeId,
        propose: BlockPropose,
    },
    EmitDoubleSign(DoubleSignReport),
    FinalizeBlock(Block),
    SafetyHalt(&'static str),
}

#[derive(Clone, Debug)]
pub struct BftHeightConfig {
    pub network: Network,
    pub chain_context_hash: Hash32,
    pub height: u64,
    pub witnesses: Vec<NodeId>,
    pub witness_pubkeys: BTreeMap<NodeId, AuthPubKey>,
    pub quorum: usize,
    pub enabled_sig_algs: Vec<u8>,
}

/// Maximum future rounds accepted into vote/proposal maps ahead of `self.round` (`F-12` memory/DoS bound).
pub const MAX_FUTURE_ROUND_WINDOW: u32 = 16;

/// Maximum past rounds retained in vote maps behind `self.round` outside locked/finality rounds (`I5`).
pub const MAX_RETAINED_PAST_ROUNDS: u32 = 16;

/// Soft cap on cached distinct proposals per height before oldest unlocked proposals are evicted (`#02`).
pub const MAX_CACHED_PROPOSALS_PER_HEIGHT: usize = 64;

/// Hard total serialized byte cap across all cached proposals per height (`64 MiB`, `I4`).
pub const MAX_PROPOSAL_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum future wall-clock drift (`SPEC-01 §4.2`, `R2A-01`) allowed for fresh `0x61 BLOCK_PROPOSE`
/// on production networks (`Mainnet | Testnet`).
pub const MAX_PROPOSE_FUTURE_DRIFT_PROD_SECS: u64 = 120;
/// Relaxed future wall-clock drift window on `Devnet` for rapid burst SimNet runs (`R2A-01`).
pub const MAX_PROPOSE_FUTURE_DRIFT_DEVNET_SECS: u64 = 600;

/// Votes indexed by `round -> header_hash_opt -> witness_id -> Vote` (`F-11`),
/// allowing up to 2 distinct votes per `(round, witness_id)` so same-round equivocating
/// quorums always trigger `SafetyHalt` in addition to emitting `0x66 DOUBLE_SIGN_REPORT`.
pub type RoundVoteMap = BTreeMap<u32, BTreeMap<Option<Hash32>, BTreeMap<NodeId, Vote>>>;

/// Deterministic Tendermint-Lite BFT state machine for one witness node at a single height.
pub struct BftEngine {
    pub node_id: NodeId,
    pub cfg: BftHeightConfig,
    pub round: u32,
    pub step: BftStep,
    pub proposals: BTreeMap<Hash32, BlockPropose>,
    pub proposals_by_round: BTreeMap<u32, Hash32>,
    pub seen_prevotes: RoundVoteMap,
    pub seen_precommits: RoundVoteMap,
    pub finalized_hash: Option<Hash32>,
    /// Persisted pending finality `(finality_round, header_hash, FinalityCert)` when `>= Q`
    /// non-nil precommits were received before the matching block payload (`#36`).
    pub pending_finality: Option<(u32, Hash32, FinalityCert)>,
    /// Human-readable diagnostic reason populated whenever `BftStep::SafetyHalted` is entered (`#38`).
    pub safety_halt_reason: Option<String>,
    prevotes_by_witness: BTreeMap<(u32, NodeId), Vec<Option<Hash32>>>,
    precommits_by_witness: BTreeMap<(u32, NodeId), Vec<Option<Hash32>>>,
    /// Bounded (`<= W`) highest signed vote round seen per witness for `f + 1` fast-forward (`#04`).
    highest_round_by_witness: BTreeMap<NodeId, (u32, u8, Vote)>,
    early_requested_proposals: BTreeSet<(u32, Hash32)>,
    /// Separate `0x65` pull target tracking for `PrevoteQC` (`#37`).
    prevote_qc_requested: BTreeMap<(u32, Hash32), BTreeSet<NodeId>>,
    /// Separate `0x65` pull target tracking for `FinalityCert` (`#37`).
    finality_requested: BTreeMap<(u32, Hash32), BTreeSet<NodeId>>,
    reported_double_signs: BTreeSet<(NodeId, u32, u8)>,
    /// Tracked serialized byte sizes of cached proposals in `self.proposals` (`I4`).
    proposal_sizes: BTreeMap<Hash32, usize>,
    proposal_cache_bytes: usize,
    /// Last finalized `(round, header_hash, FinalityCert)` observed at this height (`I6`),
    /// retained across `reset_uncommitted_finalization()` so finality protection is never dropped.
    last_finalized_cert: Option<(u32, Hash32, FinalityCert)>,
    /// Latch set once a finalized block has been observed at this height (`I6`).
    finality_observed: bool,
}

#[cfg(test)]
mod tests;
