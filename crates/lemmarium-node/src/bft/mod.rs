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

use std::collections::{BTreeMap, BTreeSet};

use lemmarium_crypto::{AuthKeypair, AuthPubKey, AuthSig, Hash32, NodeId, verify_auth_sig};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::consensus::double_sign_header_lt;
use lemmarium_protocol::types::{
    Block, BlockBody, BlockHeader, BlockPropose, DoubleSignReport, FinalityCert, Network,
    PrevoteQc, ProposeEvidence, Vote, WantProposal,
};

use crate::wal::{ConsensusWal, WAL_STEP_PRECOMMIT, WAL_STEP_PREVOTE, WalError};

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

/// Soft cap on cached distinct proposals per height before oldest unlocked proposals are evicted (`#02`).
pub const MAX_CACHED_PROPOSALS_PER_HEIGHT: usize = 64;

/// Maximum future wall-clock drift (`SPEC-01 §4.2`, `R2A-01`) allowed for fresh `0x61 BLOCK_PROPOSE`
/// on production networks (`Mainnet | Testnet`).
pub const MAX_PROPOSE_FUTURE_DRIFT_PROD_SECS: u64 = 120;
/// Relaxed future wall-clock drift window on `Devnet` for rapid burst SimNet runs (`R2A-01`).
pub const MAX_PROPOSE_FUTURE_DRIFT_DEVNET_SECS: u64 = 600;

/// Enforce `SPEC-01 §4.2` witness wall-clock future-timestamp ceiling (`R2A-01`):
/// - Always rejects `timestamp_utc > i64::MAX as u64`.
/// - For fresh proposals (`locked_qc.is_none()`), enforces `timestamp_utc <= now_utc + 120s`
///   on `Mainnet | Testnet` (`+600s` on `Devnet`).
/// - Quorum-backed re-proposals (`locked_qc.is_some()`) bypass local wall-clock drift so
///   locked round advances and `0x65` lock pulls never stall across clock skew.
pub fn propose_timestamp_within_wall_clock(
    network: Network,
    propose: &BlockPropose,
    now_utc: u64,
) -> bool {
    let ts = propose.header.timestamp_utc;
    if ts > i64::MAX as u64 {
        return false;
    }
    if propose.locked_qc.is_some() {
        return true;
    }
    let drift = if network.is_production() {
        MAX_PROPOSE_FUTURE_DRIFT_PROD_SECS
    } else {
        MAX_PROPOSE_FUTURE_DRIFT_DEVNET_SECS
    };
    ts <= now_utc.saturating_add(drift)
}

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
}

impl BftEngine {
    pub fn new(node_id: NodeId, cfg: BftHeightConfig, wal: &ConsensusWal) -> Self {
        let valid_quorum = !cfg.witnesses.is_empty()
            && cfg.quorum >= 1
            && cfg.quorum <= cfg.witnesses.len();
        let mut proposals = BTreeMap::new();
        let mut proposals_by_round = BTreeMap::new();
        let mut seen_prevotes: RoundVoteMap = BTreeMap::new();
        let mut seen_precommits: RoundVoteMap = BTreeMap::new();
        let mut prevotes_by_witness: BTreeMap<(u32, NodeId), Vec<Option<Hash32>>> = BTreeMap::new();
        let mut precommits_by_witness: BTreeMap<(u32, NodeId), Vec<Option<Hash32>>> =
            BTreeMap::new();
        let mut pending_finality: Option<(u32, Hash32, FinalityCert)> = None;
        let mut round = 0u32;
        let mut step = if valid_quorum {
            BftStep::Propose
        } else {
            // F-13: clean halted state instead of panicking on empty or < 4 production roster!
            BftStep::SafetyHalted
        };
        let mut safety_halt_reason = if valid_quorum {
            None
        } else {
            Some(format!(
                "invalid BFT quorum/roster at height {}: witnesses={}, quorum={}",
                cfg.height,
                cfg.witnesses.len(),
                cfg.quorum
            ))
        };

        // #21: Verify WAL domain & identity binding BEFORE seeding any WAL state!
        if step != BftStep::SafetyHalted
            && let Some(wctx) = wal.context()
            && (wctx.network != cfg.network
                || wctx.chain_context_hash != cfg.chain_context_hash
                || wctx.node_id != node_id)
        {
            step = BftStep::SafetyHalted;
            safety_halt_reason = Some(format!(
                "WAL context mismatch at height {}: wal=(network={:?}, chain_ctx={}, node={}) vs bft=(network={:?}, chain_ctx={}, node={})",
                cfg.height,
                wctx.network,
                hex::encode(&wctx.chain_context_hash[..8]),
                hex::encode(&wctx.node_id[..8]),
                cfg.network,
                hex::encode(&cfg.chain_context_hash[..8]),
                hex::encode(&node_id[..8]),
            ));
        }

        if step != BftStep::SafetyHalted {
            // #21: Cryptographically verify locked proposal & PrevoteQC against `(network, chain_context_hash, witnesses)`!
            if let Some(lock) = wal.get_lock(cfg.height)
                && lock.height == cfg.height
                && lock.locked_qc.locked_round == lock.locked_round
                && lock.locked_qc.header_hash == lock.locked_hash
                && Self::verify_prevote_qc_with_cfg(&cfg, &lock.locked_qc)
                && let Ok(prop) = lock.decode_propose()
                && prop.header.header_hash() == lock.locked_hash
                && prop.header.orig_round <= lock.locked_round
                && Self::validate_propose_precheck_with_cfg(&cfg, &prop)
            {
                proposals_by_round
                    .entry(prop.round)
                    .or_insert(lock.locked_hash);
                proposals.insert(lock.locked_hash, prop);
                round = round.max(lock.locked_round);

                // Seed verified lock PrevoteQC votes so relay & conflict detection have them immediately.
                let qc_r = lock.locked_qc.locked_round;
                let qc_h_opt = Some(lock.locked_qc.header_hash);
                for (nid, sig) in &lock.locked_qc.votes {
                    let vote = Vote {
                        block_height: cfg.height,
                        round: qc_r,
                        header_hash_opt: qc_h_opt,
                        witness_id: *nid,
                        sig: sig.clone(),
                    };
                    seen_prevotes
                        .entry(qc_r)
                        .or_default()
                        .entry(qc_h_opt)
                        .or_default()
                        .insert(*nid, vote);
                    let list = prevotes_by_witness.entry((qc_r, *nid)).or_default();
                    if !list.contains(&qc_h_opt) && list.len() < 2 {
                        list.push(qc_h_opt);
                    }
                }
            }

            // #35: Seed verified own persisted proposals from WAL so `0x65` & restart replay have them.
            for p_entry in wal.proposals_for_height(cfg.height) {
                if let Ok(prop) = p_entry.decode_propose()
                    && prop.sender_id == node_id
                    && prop.header.header_hash() == p_entry.proposal_hash
                    && Self::validate_propose_precheck_with_cfg(&cfg, &prop)
                {
                    proposals.entry(p_entry.proposal_hash).or_insert(prop.clone());
                    proposals_by_round
                        .entry(prop.round)
                        .or_insert(p_entry.proposal_hash);
                    round = round.max(prop.round);
                }
            }

            // #21 + F-22: Resume at highest round where we already signed a VALID vote for THIS
            // `(network, chain_context_hash, self_pubkey)` and seed into `seen_prevotes`/`seen_precommits`.
            // NEVER count an invalid or foreign-domain WAL vote!
            let self_pk_opt = if cfg.witnesses.contains(&node_id) {
                cfg.witness_pubkeys.get(&node_id)
            } else {
                None
            };
            if let Some(self_pk) = self_pk_opt {
                for v in wal.signed_votes_for_height(cfg.height) {
                    if !matches!(v.step, WAL_STEP_PREVOTE | WAL_STEP_PRECOMMIT) {
                        continue;
                    }
                    let Ok(vote) = Vote::decode_canonical(&v.vote_cbor) else {
                        continue;
                    };
                    if vote.block_height != cfg.height
                        || vote.round != v.round
                        || vote.header_hash_opt != v.voted_hash_opt
                        || vote.witness_id != node_id
                    {
                        continue;
                    }
                    let digest = if v.step == WAL_STEP_PREVOTE {
                        vote.prevote_digest(cfg.network, &cfg.chain_context_hash)
                    } else {
                        vote.precommit_digest(cfg.network, &cfg.chain_context_hash)
                    };
                    if verify_auth_sig(self_pk, &digest, &vote.sig, &cfg.enabled_sig_algs).is_err()
                    {
                        continue;
                    }

                    round = round.max(vote.round);
                    let h_opt = vote.header_hash_opt;
                    if v.step == WAL_STEP_PREVOTE {
                        seen_prevotes
                            .entry(vote.round)
                            .or_default()
                            .entry(h_opt)
                            .or_default()
                            .insert(vote.witness_id, vote);
                        let list = prevotes_by_witness.entry((v.round, node_id)).or_default();
                        if !list.contains(&h_opt) && list.len() < 2 {
                            list.push(h_opt);
                        }
                    } else {
                        seen_precommits
                            .entry(vote.round)
                            .or_default()
                            .entry(h_opt)
                            .or_default()
                            .insert(vote.witness_id, vote);
                        let list = precommits_by_witness.entry((v.round, node_id)).or_default();
                        if !list.contains(&h_opt) && list.len() < 2 {
                            list.push(h_opt);
                        }
                    }
                }
            }

            // #36: Restore persisted pending finality if cryptographically valid for this height/domain!
            if let Some(pf) = wal.get_pending_finality(cfg.height)
                && pf.height == cfg.height
                && pf.finality_cert.round == pf.round
                && Self::verify_finality_cert_fields(&cfg, pf.header_hash, &pf.finality_cert)
            {
                let pf_r = pf.round;
                let pf_h = pf.header_hash;
                for (nid, sig) in &pf.finality_cert.precommits {
                    let vote = Vote {
                        block_height: cfg.height,
                        round: pf_r,
                        header_hash_opt: Some(pf_h),
                        witness_id: *nid,
                        sig: sig.clone(),
                    };
                    seen_precommits
                        .entry(pf_r)
                        .or_default()
                        .entry(Some(pf_h))
                        .or_default()
                        .insert(*nid, vote);
                    let list = precommits_by_witness.entry((pf_r, *nid)).or_default();
                    if !list.contains(&Some(pf_h)) && list.len() < 2 {
                        list.push(Some(pf_h));
                    }
                }
                pending_finality = Some((pf_r, pf_h, pf.finality_cert.clone()));
                round = round.max(pf_r);
                step = BftStep::Precommit;
            }
        }

        Self {
            node_id,
            cfg,
            round,
            step,
            proposals,
            proposals_by_round,
            seen_prevotes,
            seen_precommits,
            finalized_hash: None,
            pending_finality,
            safety_halt_reason,
            prevotes_by_witness,
            precommits_by_witness,
            highest_round_by_witness: BTreeMap::new(),
            early_requested_proposals: BTreeSet::new(),
            prevote_qc_requested: BTreeMap::new(),
            finality_requested: BTreeMap::new(),
            reported_double_signs: BTreeSet::new(),
        }
    }

    pub fn is_witness(&self) -> bool {
        self.cfg.witnesses.contains(&self.node_id)
    }

    /// Returns `true` iff `>= Q(W)` non-nil precommits have already been collected for a block
    /// whose payload has not yet been finalized (`#36`). While true, this witness MUST NOT sign
    /// any further `PREVOTE` or `PRECOMMIT` (including `NIL`) or propose new candidates.
    pub fn is_awaiting_finality(&self) -> bool {
        self.pending_finality.is_some()
            && self.step != BftStep::Finalized
            && self.step != BftStep::SafetyHalted
    }

    /// Human-readable reason why `BftEngine` entered `BftStep::SafetyHalted` (`#38`).
    pub fn safety_halt_reason(&self) -> Option<&str> {
        self.safety_halt_reason.as_deref()
    }

    /// Transition cleanly into `BftStep::SafetyHalted` with a recorded diagnostic reason (`#38`).
    pub fn set_safety_halt(&mut self, reason: impl Into<String>) {
        self.step = BftStep::SafetyHalted;
        self.safety_halt_reason = Some(reason.into());
    }

    pub fn proposer_for_round_opt(&self, round: u32) -> Option<NodeId> {
        Self::proposer_for_round_cfg(&self.cfg, round)
    }

    pub fn proposer_for_round(&self, round: u32) -> NodeId {
        self.proposer_for_round_opt(round).unwrap_or([0u8; 32])
    }

    /// Clear pull deduplication for the active `pending_finality` hash so subsequent precommit
    /// arrivals or driver retries can re-pull from all signers (`#37`).
    pub fn reset_pending_finality_pull(&mut self) {
        if let Some((r, hh, _)) = &self.pending_finality {
            self.finality_requested.remove(&(*r, *hh));
        }
    }

    /// Build a `RequestProposal` action targeting all known precommit signers of the active
    /// `pending_finality` block if its payload is still missing (`#37`).
    pub fn retry_pending_finality_request(&self) -> Option<BftAction> {
        if self.step == BftStep::Finalized || self.step == BftStep::SafetyHalted {
            return None;
        }
        let (r, hh, fc) = self.pending_finality.as_ref()?;
        if self.proposals.contains_key(hh) {
            return None;
        }
        let mut targets: Vec<NodeId> = fc
            .precommits
            .iter()
            .map(|(nid, _)| *nid)
            .filter(|&nid| nid != self.node_id)
            .collect();
        targets.sort_unstable();
        targets.dedup();
        if targets.is_empty() {
            return None;
        }
        Some(BftAction::RequestProposal {
            target_witnesses: targets,
            request: WantProposal {
                block_height: self.cfg.height,
                round: *r,
                header_hash: *hh,
            },
        })
    }

    /// Return up to `max_votes` cryptographically verified `PREVOTE`s from `self.round` and prior
    /// rounds for peer relay on reconnect / round advance (`#20`).
    ///
    /// Priority order:
    /// 1. Quorum-backed (`>= quorum`) non-nil prevote sets (locked rounds), highest round first.
    /// 2. Current-round (`self.round`) non-nil prevotes, highest witness support first.
    /// 3. Current-round (`self.round`) `NIL` prevotes.
    /// 4. Prior-round (`< self.round`) non-nil prevotes, highest support then highest round first.
    /// 5. Prior-round (`< self.round`) `NIL` prevotes, highest round first.
    pub fn verified_prevotes_for_relay(&self, max_votes: usize) -> Vec<Vote> {
        if max_votes == 0 || self.step == BftStep::SafetyHalted {
            return Vec::new();
        }
        struct RelayGroup<'a> {
            tier: u8,
            round: u32,
            count: usize,
            hash_opt: Option<Hash32>,
            votes: &'a BTreeMap<NodeId, Vote>,
        }
        let mut groups: Vec<RelayGroup<'_>> = Vec::new();
        for (&r, by_h) in &self.seen_prevotes {
            if r > self.round {
                continue;
            }
            for (&h_opt, by_w) in by_h {
                if by_w.is_empty() {
                    continue;
                }
                let count = by_w.len();
                let tier = match (h_opt.is_some(), count >= self.cfg.quorum, r == self.round) {
                    (true, true, _) => 0u8,
                    (true, false, true) => 1u8,
                    (false, _, true) => 2u8,
                    (true, false, false) => 3u8,
                    (false, _, false) => 4u8,
                };
                groups.push(RelayGroup {
                    tier,
                    round: r,
                    count,
                    hash_opt: h_opt,
                    votes: by_w,
                });
            }
        }
        groups.sort_by(|a, b| {
            a.tier
                .cmp(&b.tier)
                .then_with(|| match a.tier {
                    // For locked/quorum rounds, highest round first then highest count
                    0 => b.round.cmp(&a.round).then_with(|| b.count.cmp(&a.count)),
                    // For non-quorum non-nil rounds, highest support first then highest round
                    1 | 3 => b.count.cmp(&a.count).then_with(|| b.round.cmp(&a.round)),
                    // For NIL rounds, highest round first
                    _ => b.round.cmp(&a.round).then_with(|| b.count.cmp(&a.count)),
                })
                .then_with(|| a.hash_opt.cmp(&b.hash_opt))
        });

        let mut out = Vec::with_capacity(max_votes.min(64));
        for group in groups {
            for vote in group.votes.values() {
                if out.len() >= max_votes {
                    return out;
                }
                out.push(vote.clone());
            }
        }
        out
    }

    /// Structural & cryptographic precheck of `BlockPropose` against `self.cfg` (`#34`):
    /// verifies height, `timestamp_utc <= i64::MAX`, round proposer, `body_hash`, proposer signature,
    /// `orig_round` invariants, and `locked_qc` (including `qc.locked_round < propose.round`).
    pub fn validate_propose_precheck(&self, propose: &BlockPropose) -> bool {
        Self::validate_propose_precheck_with_cfg(&self.cfg, propose)
    }

    /// Lightweight cryptographic pre-check for `0x61 BLOCK_PROPOSE` / `0x65` responses
    /// BEFORE triggering `0x70 WANT_TX_RECORD` cold pulls (`F-05`).
    pub fn precheck_propose_before_pulls(
        &self,
        propose: &BlockPropose,
        max_executed_txs_per_block: usize,
        max_block_body_bytes: usize,
    ) -> bool {
        if self.step == BftStep::Finalized || self.step == BftStep::SafetyHalted {
            return false;
        }
        let hh = propose.header.header_hash();
        let is_pending_finality = self
            .pending_finality
            .as_ref()
            .is_some_and(|(pf_r, pf_h, _)| *pf_h == hh && propose.header.orig_round <= *pf_r);
        if !is_pending_finality && propose.round > self.round.saturating_add(MAX_FUTURE_ROUND_WINDOW)
        {
            return false;
        }
        if propose.body.executed_tx_refs.len() > max_executed_txs_per_block {
            return false;
        }
        let body_bytes = propose.body.encode_canonical();
        if body_bytes.len() > max_block_body_bytes {
            return false;
        }
        if propose.header.body_hash != lemmarium_crypto::sha256(&body_bytes) {
            return false;
        }
        self.validate_propose_precheck(propose)
    }

    /// Lightweight `FinalityCert` + `body_hash` check BEFORE triggering `0x70 WANT_TX_RECORD`
    /// cold pulls during `0x74/0x75` block sync (`F-05`).
    pub fn verify_finality_cert_only(&self, block: &Block) -> bool {
        if self.step == BftStep::SafetyHalted {
            return false;
        }
        if block.header.block_height != self.cfg.height {
            return false;
        }
        if block.header.orig_round > block.finality_cert.round {
            return false;
        }
        if block.header.body_hash != block.body.body_hash() {
            return false;
        }
        Self::verify_finality_cert_fields(
            &self.cfg,
            block.header.header_hash(),
            &block.finality_cert,
        )
    }

    /// Re-emit any already-signed valid WAL votes for `self.round` after crash recovery (idempotent!).
    /// Verifies WAL context and each vote's signature against `(network, chain_context_hash, self_pubkey)`
    /// so foreign-domain or tampered WAL votes are NEVER replayed (`#21`).
    pub fn replay_wal_votes_for_current_round(&self, wal: &ConsensusWal) -> Vec<BftAction> {
        if self.step == BftStep::SafetyHalted {
            return Vec::new();
        }
        if let Some(wctx) = wal.context()
            && (wctx.network != self.cfg.network
                || wctx.chain_context_hash != self.cfg.chain_context_hash
                || wctx.node_id != self.node_id)
        {
            return Vec::new();
        }
        if !self.is_witness() {
            return Vec::new();
        }
        let Some(self_pk) = self.cfg.witness_pubkeys.get(&self.node_id) else {
            return Vec::new();
        };

        let mut actions = Vec::new();
        if let Some(pv) = wal.get_vote(self.cfg.height, self.round, WAL_STEP_PREVOTE)
            && let Ok(vote) = Vote::decode_canonical(&pv.vote_cbor)
            && vote.block_height == self.cfg.height
            && vote.round == self.round
            && vote.witness_id == self.node_id
            && vote.header_hash_opt == pv.voted_hash_opt
        {
            let dig = vote.prevote_digest(self.cfg.network, &self.cfg.chain_context_hash);
            if verify_auth_sig(self_pk, &dig, &vote.sig, &self.cfg.enabled_sig_algs).is_ok() {
                actions.push(BftAction::BroadcastPrevote(vote));
            }
        }
        if let Some(pc) = wal.get_vote(self.cfg.height, self.round, WAL_STEP_PRECOMMIT)
            && let Ok(vote) = Vote::decode_canonical(&pc.vote_cbor)
            && vote.block_height == self.cfg.height
            && vote.round == self.round
            && vote.witness_id == self.node_id
            && vote.header_hash_opt == pc.voted_hash_opt
        {
            let dig = vote.precommit_digest(self.cfg.network, &self.cfg.chain_context_hash);
            if verify_auth_sig(self_pk, &dig, &vote.sig, &self.cfg.enabled_sig_algs).is_ok() {
                actions.push(BftAction::BroadcastPrecommit(vote));
            }
        }
        actions
    }

    /// Begin proposing at `self.round` if `self.node_id == witnesses[self.round % W]`.
    /// - Persists own proposal in WAL BEFORE broadcast (`#35`) and replays ONLY that persisted
    ///   proposal on restart in the same `(height, round)`.
    /// - Never emits a 2nd conflicting candidate if we already prevoted in `self.round` (`#35`).
    /// - Never attaches `locked_qc` with `locked_round == self.round` on locked proposer restart (`#34`).
    /// - Stops proposing once `pending_finality` is active (`#36`).
    pub fn try_propose<F>(
        &mut self,
        keypair: &AuthKeypair,
        wal: &mut ConsensusWal,
        build_fresh_block: F,
    ) -> Result<Vec<BftAction>, WalError>
    where
        F: FnOnce(u32) -> Option<(BlockHeader, BlockBody, ProposeEvidence)>,
    {
        if self.step == BftStep::Finalized
            || self.step == BftStep::SafetyHalted
            || self.is_awaiting_finality()
        {
            return Ok(Vec::new());
        }
        if self.proposer_for_round_opt(self.round) != Some(self.node_id) {
            return Ok(Vec::new());
        }

        // #35: If we already persisted our own proposal for `(h, self.round)`, replay ONLY that exact
        // persisted proposal — NEVER build a fresh candidate with a new timestamp!
        if let Some(saved) = wal.get_proposal(self.cfg.height, self.round) {
            let orig = saved
                .decode_propose()
                .map_err(|e| WalError::CorruptWal(e.to_string()))?;
            if orig.round == self.round
                && orig.sender_id == self.node_id
                && orig.header.header_hash() == saved.proposal_hash
                && self.validate_propose_precheck(&orig)
            {
                let mut actions = vec![BftAction::BroadcastPropose(orig.clone())];
                let mut self_actions = self.on_propose(orig, keypair, wal, |_, _| true)?;
                actions.append(&mut self_actions);
                return Ok(actions);
            }
            return Ok(Vec::new());
        }

        // #34: If holding a WAL lock, check `lock.locked_round` vs `self.round`!
        if let Some(lock) = wal.get_lock(self.cfg.height).cloned() {
            if lock.locked_round == self.round {
                // NEVER build a re-proposal with `locked_round == round`! Replay exact original
                // proposal only if it was signed for `self.round` and passes precheck; else wait!
                if let Ok(orig) = lock.decode_propose()
                    && orig.round == self.round
                    && orig.sender_id == self.node_id
                    && orig.header.header_hash() == lock.locked_hash
                    && self.validate_propose_precheck(&orig)
                {
                    let _ = wal.record_proposal(&orig)?;
                    let mut actions = vec![BftAction::BroadcastPropose(orig.clone())];
                    let mut self_actions = self.on_propose(orig, keypair, wal, |_, _| true)?;
                    actions.append(&mut self_actions);
                    return Ok(actions);
                }
                return Ok(Vec::new());
            }
            if lock.locked_round > self.round {
                return Ok(Vec::new());
            }

            // #35: If we already prevoted in `self.round` (without a persisted proposal), never build
            // a conflicting candidate for a different hash!
            if let Some(pv) = wal.get_vote(self.cfg.height, self.round, WAL_STEP_PREVOTE) {
                if let Some(voted_hash) = pv.voted_hash_opt
                    && voted_hash != lock.locked_hash
                {
                    if let Some(prop) = self.proposals.get(&voted_hash).cloned()
                        && prop.round == self.round
                        && prop.sender_id == self.node_id
                        && self.validate_propose_precheck(&prop)
                    {
                        let _ = wal.record_proposal(&prop)?;
                        let mut actions = vec![BftAction::BroadcastPropose(prop.clone())];
                        let mut self_actions = self.on_propose(prop, keypair, wal, |_, _| true)?;
                        actions.append(&mut self_actions);
                        return Ok(actions);
                    }
                    return Ok(Vec::new());
                }
                if pv.voted_hash_opt.is_none() {
                    return Ok(Vec::new());
                }
            }

            let orig = lock
                .decode_propose()
                .map_err(|e| WalError::CorruptWal(e.to_string()))?;
            let mut propose = BlockPropose {
                block_height: self.cfg.height,
                round: self.round,
                sender_id: self.node_id,
                header: orig.header,
                body: orig.body,
                locked_qc: Some(lock.locked_qc),
                evidence: ProposeEvidence::default(),
                sig: AuthSig {
                    alg_id: keypair.alg_id(),
                    sig_bytes: Vec::new(),
                },
            };
            let digest = propose.sign_digest(self.cfg.network, &self.cfg.chain_context_hash);
            propose.sig = keypair.sign_deterministic(&digest).expect("sign");

            // #34: Enforce `validate_propose_precheck` on every proposal built before broadcast!
            if !self.validate_propose_precheck(&propose) {
                return Ok(Vec::new());
            }
            // #35: Persist own proposal durably to WAL BEFORE broadcasting!
            let propose = wal.record_proposal(&propose)?;
            let mut actions = vec![BftAction::BroadcastPropose(propose.clone())];
            let mut self_actions = self.on_propose(propose, keypair, wal, |_, _| true)?;
            actions.append(&mut self_actions);
            return Ok(actions);
        }

        // #35: No WAL lock — check if we ALREADY prevoted in `self.round` (e.g. crash/legacy WAL):
        // NEVER build a fresh conflicting candidate after prevoting in `self.round`!
        if let Some(pv) = wal.get_vote(self.cfg.height, self.round, WAL_STEP_PREVOTE) {
            if let Some(voted_hash) = pv.voted_hash_opt
                && let Some(prop) = self.proposals.get(&voted_hash).cloned()
                && prop.round == self.round
                && prop.sender_id == self.node_id
                && self.validate_propose_precheck(&prop)
            {
                let _ = wal.record_proposal(&prop)?;
                let mut actions = vec![BftAction::BroadcastPropose(prop.clone())];
                let mut self_actions = self.on_propose(prop, keypair, wal, |_, _| true)?;
                actions.append(&mut self_actions);
                return Ok(actions);
            }
            return Ok(Vec::new());
        }

        let Some((header, body, evidence)) = build_fresh_block(self.round) else {
            return Ok(Vec::new());
        };
        let mut propose = BlockPropose {
            block_height: self.cfg.height,
            round: self.round,
            sender_id: self.node_id,
            header,
            body,
            locked_qc: None,
            evidence,
            sig: AuthSig {
                alg_id: keypair.alg_id(),
                sig_bytes: Vec::new(),
            },
        };
        let digest = propose.sign_digest(self.cfg.network, &self.cfg.chain_context_hash);
        propose.sig = keypair.sign_deterministic(&digest).expect("sign");

        // #34: Enforce `validate_propose_precheck` on every proposal built before broadcast!
        if !self.validate_propose_precheck(&propose) {
            return Ok(Vec::new());
        }
        // #35: Persist own proposal durably to WAL BEFORE broadcasting!
        let propose = wal.record_proposal(&propose)?;

        let mut actions = vec![BftAction::BroadcastPropose(propose.clone())];
        // Self-deliver our own proposal (with trivially valid verify callback since we built it)
        let mut self_actions = self.on_propose(propose, keypair, wal, |_, _| true)?;
        actions.append(&mut self_actions);
        Ok(actions)
    }

    /// Process an incoming `0x61 BLOCK_PROPOSE` (or `0x65` response payload!).
    pub fn on_propose<V>(
        &mut self,
        propose: BlockPropose,
        keypair: &AuthKeypair,
        wal: &mut ConsensusWal,
        verify_block: V,
    ) -> Result<Vec<BftAction>, WalError>
    where
        V: FnOnce(&BlockHeader, &BlockBody) -> bool,
    {
        if self.step == BftStep::Finalized || self.step == BftStep::SafetyHalted {
            return Ok(Vec::new());
        }
        if propose.block_height != self.cfg.height || propose.header.block_height != self.cfg.height
        {
            return Ok(Vec::new());
        }
        let hh = propose.header.header_hash();
        let pending_match = self
            .pending_finality
            .as_ref()
            .filter(|(_, pf_h, _)| *pf_h == hh)
            .cloned();

        if pending_match.is_none() && propose.header.timestamp_utc > i64::MAX as u64 {
            return Ok(Vec::new());
        }
        if pending_match.is_none() && propose.round > self.round.saturating_add(MAX_FUTURE_ROUND_WINDOW)
        {
            return Ok(Vec::new());
        }
        if self.proposer_for_round_opt(propose.round) != Some(propose.sender_id) {
            return Ok(Vec::new());
        }
        if propose.header.body_hash != propose.body.body_hash() {
            return Ok(Vec::new());
        }
        let Some(sender_pk) = self.cfg.witness_pubkeys.get(&propose.sender_id) else {
            return Ok(Vec::new());
        };
        let digest = propose.sign_digest(self.cfg.network, &self.cfg.chain_context_hash);
        if verify_auth_sig(sender_pk, &digest, &propose.sig, &self.cfg.enabled_sig_algs).is_err() {
            return Ok(Vec::new());
        }

        let mut actions = Vec::new();
        // Validate fresh proposal vs re-proposal (`locked_qc`)
        if let Some(qc) = &propose.locked_qc {
            if propose.header.orig_round > qc.locked_round
                || qc.locked_round >= propose.round
                || qc.header_hash != hh
            {
                return Ok(Vec::new());
            }
            if !self.verify_prevote_qc(qc) {
                return Ok(Vec::new());
            }
            // R2A-12: Ingest every verified prevote from `locked_qc` into `seen_prevotes` /
            // `prevotes_by_witness` at `qc.locked_round` (emitting `0x66` on conflicting votes)
            // so conflicting `locked_qc`s at `qc.locked_round` deterministically trigger both
            // `EmitDoubleSign` and `SafetyHalted`!
            let qc_r = qc.locked_round;
            let qc_h_opt = Some(qc.header_hash);
            for (nid, sig) in &qc.votes {
                let already_exact = self
                    .seen_prevotes
                    .get(&qc_r)
                    .and_then(|by_h| by_h.get(&qc_h_opt))
                    .is_some_and(|by_w| by_w.contains_key(nid));
                if already_exact {
                    continue;
                }
                let vote = Vote {
                    block_height: self.cfg.height,
                    round: qc_r,
                    header_hash_opt: qc_h_opt,
                    witness_id: *nid,
                    sig: sig.clone(),
                };
                let prior_hashes = self
                    .prevotes_by_witness
                    .get(&(qc_r, *nid))
                    .cloned()
                    .unwrap_or_default();
                if prior_hashes.len() >= 2 {
                    continue;
                }
                if let Some(&first_h) = prior_hashes.first()
                    && let Some(prev) = self
                        .seen_prevotes
                        .get(&qc_r)
                        .and_then(|by_h| by_h.get(&first_h))
                        .and_then(|by_w| by_w.get(nid))
                        .cloned()
                    && let Some(ds) =
                        self.make_double_sign_report(WAL_STEP_PREVOTE, &prev, &vote, keypair)
                {
                    actions.push(BftAction::EmitDoubleSign(ds));
                }
                self.seen_prevotes
                    .entry(qc_r)
                    .or_default()
                    .entry(qc_h_opt)
                    .or_default()
                    .insert(*nid, vote);
                self.prevotes_by_witness
                    .entry((qc_r, *nid))
                    .or_default()
                    .push(qc_h_opt);
            }
            // F-11: Detect conflicting PrevoteQC at equal round against our WAL lock or seen prevotes!
            if let Some(lock) = wal.get_lock(self.cfg.height)
                && qc.locked_round == lock.locked_round
                && qc.header_hash != lock.locked_hash
            {
                actions.push(self.enter_safety_halt(
                    "conflicting PrevoteQC in locked_qc at same round",
                    "conflicting PrevoteQC in locked_qc at same round",
                ));
                return Ok(actions);
            }
            if self.has_other_prevote_quorum(qc.locked_round, qc.header_hash) {
                actions.push(self.enter_safety_halt(
                    "conflicting PrevoteQC in locked_qc vs seen prevotes",
                    "conflicting PrevoteQC in locked_qc vs seen prevotes",
                ));
                return Ok(actions);
            }
        } else if propose.header.orig_round != propose.round {
            return Ok(Vec::new());
        }

        // #36: If this authentic proposal matches active `pending_finality`, validate `orig_round <= pf_round`
        // and `verify_block` and finalize ONCE — triggering `SafetyHalt` if it fails despite `>= Q` precommits!
        if let Some((pf_round, _, pf_cert)) = pending_match {
            if propose.header.timestamp_utc > i64::MAX as u64
                || propose.header.orig_round > pf_round
            {
                actions.push(self.enter_safety_halt(
                    format!(
                        "pending finality block failed header invariants at height {} (orig_round={}, finality_round={})",
                        self.cfg.height, propose.header.orig_round, pf_round
                    ),
                    "pending finality block failed header invariants despite quorum precommits",
                ));
                return Ok(actions);
            }
            if !verify_block(&propose.header, &propose.body) {
                actions.push(self.enter_safety_halt(
                    format!(
                        "pending finality block {} failed execution validation despite >= Q precommits",
                        hex::encode(&hh[..8])
                    ),
                    "pending finality block failed validation despite quorum precommits",
                ));
                return Ok(actions);
            }
            self.admit_proposal_bounded(hh, propose.clone(), true, wal);
            self.pending_finality = None;
            self.finalized_hash = Some(hh);
            self.step = BftStep::Finalized;
            actions.push(BftAction::FinalizeBlock(Block {
                header: propose.header,
                body: propose.body,
                finality_cert: pf_cert,
            }));
            return Ok(actions);
        }

        // F-12: Reject a 2nd distinct proposal for an already-populated `proposals_by_round[r]`
        // unless quorum-backed (e.g. pulled via `0x65 WANT_PROPOSAL`).
        let quorum_backed = self.has_quorum_backing_for_hash(&hh);
        if self
            .proposals_by_round
            .get(&propose.round)
            .is_some_and(|&existing| existing != hh)
            && !quorum_backed
        {
            return Ok(actions);
        }

        // #02: If cache is full (`>= 64`) and this is neither current-round nor quorum-backed
        // and no unlocked old proposal can be evicted, reject BEFORE running expensive `verify_block`.
        if self.proposals.len() >= MAX_CACHED_PROPOSALS_PER_HEIGHT
            && !self.proposals.contains_key(&hh)
            && !quorum_backed
            && propose.round != self.round
            && !self.has_evictable_proposal(wal)
        {
            return Ok(actions);
        }

        // Full 8-phase execution verification
        if !verify_block(&propose.header, &propose.body) {
            return Ok(actions);
        }

        // #02: Evict oldest unlocked proposals before inserting so >64 rounds never stall convergence!
        self.admit_proposal_bounded(hh, propose.clone(), quorum_backed, wal);

        // Check if any already-seen >= Q(W) prevotes (including late 0x65 pull!) can now update lock
        self.try_complete_prevote_qc_for_hash(hh, keypair, wal, &mut actions)?;

        // Vote PREVOTE if this proposal is for `self.round` and we are a witness who hasn't prevoted yet
        // (and not awaiting pending finality!).
        if propose.round == self.round && !self.is_awaiting_finality() {
            self.maybe_prevote_for_proposal(hh, &propose, keypair, wal, &mut actions)?;
        }

        Ok(actions)
    }

    /// Process an incoming `0x62 BLOCK_PREVOTE`.
    pub fn on_prevote(
        &mut self,
        vote: Vote,
        keypair: &AuthKeypair,
        wal: &mut ConsensusWal,
    ) -> Result<Vec<BftAction>, WalError> {
        if self.step == BftStep::Finalized || self.step == BftStep::SafetyHalted {
            return Ok(Vec::new());
        }
        if vote.block_height != self.cfg.height {
            return Ok(Vec::new());
        }
        if !self.cfg.witnesses.contains(&vote.witness_id) {
            return Ok(Vec::new());
        }
        let Some(pk) = self.cfg.witness_pubkeys.get(&vote.witness_id) else {
            return Ok(Vec::new());
        };
        let digest = vote.prevote_digest(self.cfg.network, &self.cfg.chain_context_hash);
        if verify_auth_sig(pk, &digest, &vote.sig, &self.cfg.enabled_sig_algs).is_err() {
            return Ok(Vec::new());
        }

        let r = vote.round;
        let mut actions = Vec::new();
        // #04: Track `highest_round_by_witness` and check Tendermint Line 55 `f + 1` fast-forward
        // BEFORE enforcing `MAX_FUTURE_ROUND_WINDOW`!
        let fast_forwarded = if !self.is_awaiting_finality() && r > self.round {
            self.record_higher_round_witness_and_maybe_skip(WAL_STEP_PREVOTE, &vote)
        } else {
            false
        };

        if r <= self.round.saturating_add(MAX_FUTURE_ROUND_WINDOW) {
            self.ingest_verified_prevote(vote, keypair, wal, &mut actions)?;
        }

        if fast_forwarded && self.step != BftStep::Finalized && self.step != BftStep::SafetyHalted {
            self.ingest_saved_window_votes(keypair, wal, &mut actions)?;
            if self.step != BftStep::Finalized
                && self.step != BftStep::SafetyHalted
                && !self.is_awaiting_finality()
            {
                self.replay_cached_round_events(keypair, wal, &mut actions)?;
            }
        }

        Ok(actions)
    }

    /// Process an incoming `0x65 WANT_PROPOSAL` request (witness-only per `R2A-08`).
    pub fn on_want_proposal(&self, from_witness: NodeId, req: &WantProposal) -> Option<BftAction> {
        if !self.cfg.witnesses.contains(&from_witness) || req.block_height != self.cfg.height {
            return None;
        }
        self.proposals
            .get(&req.header_hash)
            .cloned()
            .map(|propose| BftAction::RespondProposal {
                to_witness: from_witness,
                propose,
            })
    }

    /// Returns `true` iff `hh` already has a verified `>= quorum` prevote or precommit set at any
    /// round, or matches active `pending_finality`.
    pub fn has_quorum_qc_backing(&self, hh: &Hash32) -> bool {
        self.pending_finality
            .as_ref()
            .is_some_and(|(_, pf_h, _)| pf_h == hh)
            || self.seen_prevotes.values().any(|by_h| {
                by_h.get(&Some(*hh))
                    .is_some_and(|by_w| by_w.len() >= self.cfg.quorum)
            })
            || self.seen_precommits.values().any(|by_h| {
                by_h.get(&Some(*hh))
                    .is_some_and(|by_w| by_w.len() >= self.cfg.quorum)
            })
    }

    /// Process an incoming `0x63 BLOCK_PRECOMMIT`.
    pub fn on_precommit(
        &mut self,
        vote: Vote,
        keypair: &AuthKeypair,
        wal: &mut ConsensusWal,
    ) -> Result<Vec<BftAction>, WalError> {
        if self.step == BftStep::SafetyHalted {
            return Ok(Vec::new());
        }
        if vote.block_height != self.cfg.height {
            return Ok(Vec::new());
        }
        if !self.cfg.witnesses.contains(&vote.witness_id) {
            return Ok(Vec::new());
        }
        let Some(pk) = self.cfg.witness_pubkeys.get(&vote.witness_id) else {
            return Ok(Vec::new());
        };
        let digest = vote.precommit_digest(self.cfg.network, &self.cfg.chain_context_hash);
        if verify_auth_sig(pk, &digest, &vote.sig, &self.cfg.enabled_sig_algs).is_err() {
            return Ok(Vec::new());
        }

        let r = vote.round;
        let mut actions = Vec::new();
        // #04: Track `highest_round_by_witness` and check Tendermint Line 55 `f + 1` fast-forward
        // BEFORE enforcing `MAX_FUTURE_ROUND_WINDOW`!
        let fast_forwarded =
            if self.step != BftStep::Finalized && !self.is_awaiting_finality() && r > self.round {
                self.record_higher_round_witness_and_maybe_skip(WAL_STEP_PRECOMMIT, &vote)
            } else {
                false
            };

        if r <= self.round.saturating_add(MAX_FUTURE_ROUND_WINDOW) {
            self.ingest_verified_precommit(vote, keypair, wal, &mut actions)?;
        }

        if fast_forwarded && self.step != BftStep::Finalized && self.step != BftStep::SafetyHalted {
            self.ingest_saved_window_votes(keypair, wal, &mut actions)?;
            if self.step != BftStep::Finalized
                && self.step != BftStep::SafetyHalted
                && !self.is_awaiting_finality()
            {
                self.replay_cached_round_events(keypair, wal, &mut actions)?;
            }
        }

        Ok(actions)
    }

    /// Trigger the `8s` virtual timeout for `round`:
    /// - Does NOTHING (never signs `NIL` or advances round!) when `pending_finality` is active (`#36`).
    /// - Signs `PREVOTE(NIL)` if not yet prevoted in `round`.
    /// - Signs `PRECOMMIT(NIL)` ONLY if not yet precommitted in `round` (NEVER resigns `Some(H)`!).
    /// - Advances `self.round = round + 1` (unless `round == u32::MAX`).
    pub fn on_round_timeout(
        &mut self,
        round: u32,
        keypair: &AuthKeypair,
        wal: &mut ConsensusWal,
    ) -> Result<Vec<BftAction>, WalError> {
        if self.step == BftStep::Finalized
            || self.step == BftStep::SafetyHalted
            || self.is_awaiting_finality()
            || round != self.round
        {
            return Ok(Vec::new());
        }
        let mut actions = Vec::new();
        if self.is_witness() {
            if wal
                .get_vote(self.cfg.height, round, WAL_STEP_PREVOTE)
                .is_none()
            {
                let v = self.sign_vote_wal(WAL_STEP_PREVOTE, round, None, keypair, wal)?;
                actions.push(BftAction::BroadcastPrevote(v.clone()));
                let mut sub = self.on_prevote(v, keypair, wal)?;
                actions.append(&mut sub);
            }
            if !self.is_awaiting_finality()
                && self.step != BftStep::Finalized
                && self.step != BftStep::SafetyHalted
                && wal
                    .get_vote(self.cfg.height, round, WAL_STEP_PRECOMMIT)
                    .is_none()
            {
                let v = self.sign_vote_wal(WAL_STEP_PRECOMMIT, round, None, keypair, wal)?;
                actions.push(BftAction::BroadcastPrecommit(v.clone()));
                let mut sub = self.on_precommit(v, keypair, wal)?;
                actions.append(&mut sub);
            }
        }
        if self.step != BftStep::Finalized
            && self.step != BftStep::SafetyHalted
            && !self.is_awaiting_finality()
            && self.round < u32::MAX
        {
            self.round += 1;
            self.step = BftStep::Propose;
            self.replay_cached_round_events(keypair, wal, &mut actions)?;
        }
        Ok(actions)
    }

    /// Process an incoming finalized `Block` (e.g. reconstructed from `0x82` + `0x79/0x7A` or
    /// pulled via `0x74 WANT_BLOCK`) carrying a `FinalityCert` (`SPEC-01 §3.3 #3`).
    ///
    /// Strictly verifies `header.orig_round <= fc.round`, `header.body_hash`, strictly ascending
    /// unique witness signatures (`>= Q(W)`), and `verify_block`. Triggers `BftStep::SafetyHalted`
    /// if a valid conflicting `FinalityCert` for a different `header_hash` arrives at this height.
    pub fn on_finalized_block<V>(&mut self, block: Block, verify_block: V) -> Vec<BftAction>
    where
        V: FnOnce(&BlockHeader, &BlockBody) -> bool,
    {
        if !self.verify_finality_cert_only(&block) {
            return Vec::new();
        }
        let hh = block.header.header_hash();

        if let Some(prev_fin) = self.finalized_hash {
            if prev_fin != hh {
                return vec![self.enter_safety_halt(
                    "conflicting FinalityCert at same height",
                    "conflicting FinalityCert at same height",
                )];
            }
            // Idempotent duplicate finalized block for the same hash: return empty to prevent
            // `FinalizeBlock` / `0x82` echo storms! (Commit failures use `reset_uncommitted_finalization`.)
            return Vec::new();
        }
        if let Some((_, pf_h, _)) = &self.pending_finality
            && *pf_h != hh
        {
            return vec![self.enter_safety_halt(
                "conflicting FinalityCert against pending finality at same height",
                "conflicting FinalityCert at same height",
            )];
        }
        if self.has_other_precommit_quorum(hh) {
            return vec![self.enter_safety_halt(
                "conflicting FinalityCert in same height",
                "conflicting FinalityCert in same height",
            )];
        }

        if !verify_block(&block.header, &block.body) {
            if self
                .pending_finality
                .as_ref()
                .is_some_and(|(_, pf_h, _)| *pf_h == hh)
            {
                return vec![self.enter_safety_halt(
                    "pending finality block failed validation despite quorum precommits",
                    "pending finality block failed validation despite quorum precommits",
                )];
            }
            return Vec::new();
        }
        self.pending_finality = None;
        self.finalized_hash = Some(hh);
        self.step = BftStep::Finalized;
        vec![BftAction::FinalizeBlock(block)]
    }

    /// Roll back an uncommitted `BftStep::Finalized` transition (e.g., if `commit_block_atomic`
    /// fails transiently after `on_finalized_block` returned `FinalizeBlock`, `F-03`).
    pub fn reset_uncommitted_finalization(&mut self) {
        if self.step == BftStep::Finalized {
            self.finalized_hash = None;
            self.step = BftStep::Propose;
        }
    }

    // -----------------------------------------------------------------------
    // Internal Helpers
    // -----------------------------------------------------------------------

    fn enter_safety_halt(
        &mut self,
        detailed_reason: impl Into<String>,
        action_msg: &'static str,
    ) -> BftAction {
        self.step = BftStep::SafetyHalted;
        self.safety_halt_reason = Some(detailed_reason.into());
        BftAction::SafetyHalt(action_msg)
    }

    fn proposer_for_round_cfg(cfg: &BftHeightConfig, round: u32) -> Option<NodeId> {
        if cfg.witnesses.is_empty() {
            return None;
        }
        Some(cfg.witnesses[(round as usize) % cfg.witnesses.len()])
    }

    fn validate_propose_precheck_with_cfg(cfg: &BftHeightConfig, propose: &BlockPropose) -> bool {
        if propose.block_height != cfg.height || propose.header.block_height != cfg.height {
            return false;
        }
        if propose.header.timestamp_utc > i64::MAX as u64 {
            return false;
        }
        if Self::proposer_for_round_cfg(cfg, propose.round) != Some(propose.sender_id) {
            return false;
        }
        if propose.header.body_hash != propose.body.body_hash() {
            return false;
        }
        let Some(sender_pk) = cfg.witness_pubkeys.get(&propose.sender_id) else {
            return false;
        };
        let digest = propose.sign_digest(cfg.network, &cfg.chain_context_hash);
        if verify_auth_sig(sender_pk, &digest, &propose.sig, &cfg.enabled_sig_algs).is_err() {
            return false;
        }
        let hh = propose.header.header_hash();
        if let Some(qc) = &propose.locked_qc {
            if propose.header.orig_round > qc.locked_round
                || qc.locked_round >= propose.round
                || qc.header_hash != hh
            {
                return false;
            }
            if !Self::verify_prevote_qc_with_cfg(cfg, qc) {
                return false;
            }
        } else if propose.header.orig_round != propose.round {
            return false;
        }
        true
    }

    fn verify_prevote_qc_with_cfg(cfg: &BftHeightConfig, qc: &PrevoteQc) -> bool {
        if qc.votes.len() < cfg.quorum {
            return false;
        }
        let mut prev: Option<NodeId> = None;
        for (nid, sig) in &qc.votes {
            if let Some(p) = prev
                && p >= *nid
            {
                return false;
            }
            prev = Some(*nid);
            if !cfg.witnesses.contains(nid) {
                return false;
            }
            let Some(pk) = cfg.witness_pubkeys.get(nid) else {
                return false;
            };
            let dummy = Vote {
                block_height: cfg.height,
                round: qc.locked_round,
                header_hash_opt: Some(qc.header_hash),
                witness_id: *nid,
                sig: sig.clone(),
            };
            let digest = dummy.prevote_digest(cfg.network, &cfg.chain_context_hash);
            if verify_auth_sig(pk, &digest, sig, &cfg.enabled_sig_algs).is_err() {
                return false;
            }
        }
        true
    }

    fn verify_finality_cert_fields(cfg: &BftHeightConfig, hh: Hash32, fc: &FinalityCert) -> bool {
        if fc.precommits.len() < cfg.quorum {
            return false;
        }
        let mut prev_nid: Option<NodeId> = None;
        for (nid, sig) in &fc.precommits {
            if let Some(p) = prev_nid
                && p >= *nid
            {
                return false;
            }
            prev_nid = Some(*nid);
            if !cfg.witnesses.contains(nid) {
                return false;
            }
            let Some(pk) = cfg.witness_pubkeys.get(nid) else {
                return false;
            };
            let dummy = Vote {
                block_height: cfg.height,
                round: fc.round,
                header_hash_opt: Some(hh),
                witness_id: *nid,
                sig: sig.clone(),
            };
            let digest = dummy.precommit_digest(cfg.network, &cfg.chain_context_hash);
            if verify_auth_sig(pk, &digest, sig, &cfg.enabled_sig_algs).is_err() {
                return false;
            }
        }
        true
    }

    fn find_oldest_evictable_proposal(&self, wal: &ConsensusWal) -> Option<Hash32> {
        let locked_hash = wal.get_lock(self.cfg.height).map(|l| l.locked_hash);
        let pending_fin_hash = self.pending_finality.as_ref().map(|(_, h, _)| *h);
        let current_round_hash = self.proposals_by_round.get(&self.round).copied();
        self.proposals
            .iter()
            .filter(|(cand_hh, prop)| {
                let cand_hh = **cand_hh;
                prop.round != self.round
                    && current_round_hash != Some(cand_hh)
                    && locked_hash != Some(cand_hh)
                    && pending_fin_hash != Some(cand_hh)
                    && !self.has_quorum_backing_for_hash(&cand_hh)
            })
            .min_by_key(|(cand_hh, prop)| (prop.round, **cand_hh))
            .map(|(cand_hh, _)| *cand_hh)
    }

    fn has_evictable_proposal(&self, wal: &ConsensusWal) -> bool {
        self.find_oldest_evictable_proposal(wal).is_some()
    }

    fn admit_proposal_bounded(
        &mut self,
        hh: Hash32,
        propose: BlockPropose,
        quorum_backed: bool,
        wal: &ConsensusWal,
    ) {
        if !self.proposals.contains_key(&hh) {
            while self.proposals.len() >= MAX_CACHED_PROPOSALS_PER_HEIGHT {
                let Some(victim) = self.find_oldest_evictable_proposal(wal) else {
                    break;
                };
                self.proposals.remove(&victim);
                self.proposals_by_round.retain(|_, h| *h != victim);
            }
        }
        let prop_round = propose.round;
        self.proposals.insert(hh, propose);
        if quorum_backed {
            self.proposals_by_round.insert(prop_round, hh);
        } else {
            self.proposals_by_round.entry(prop_round).or_insert(hh);
        }
    }

    fn record_higher_round_witness_and_maybe_skip(&mut self, step: u8, vote: &Vote) -> bool {
        let r = vote.round;
        let should_update = self
            .highest_round_by_witness
            .get(&vote.witness_id)
            .is_none_or(|(prev_r, prev_step, _)| {
                r > *prev_r || (r == *prev_r && step > *prev_step)
            });
        if should_update {
            self.highest_round_by_witness
                .insert(vote.witness_id, (r, step, vote.clone()));
        }
        let f_plus_1 = self.round_skip_threshold();
        let mut higher_rounds: Vec<u32> = self
            .highest_round_by_witness
            .values()
            .map(|(wr, _, _)| *wr)
            .filter(|&wr| wr > self.round)
            .collect();
        if higher_rounds.len() >= f_plus_1 {
            higher_rounds.sort_unstable_by(|a, b| b.cmp(a));
            let r_target = higher_rounds[f_plus_1 - 1];
            if r_target > self.round {
                self.round = r_target;
                self.step = BftStep::Propose;
                return true;
            }
        }
        false
    }

    fn ingest_saved_window_votes(
        &mut self,
        keypair: &AuthKeypair,
        wal: &mut ConsensusWal,
        actions: &mut Vec<BftAction>,
    ) -> Result<(), WalError> {
        let max_r = self.round.saturating_add(MAX_FUTURE_ROUND_WINDOW);
        let saved: Vec<(u8, Vote)> = self
            .highest_round_by_witness
            .values()
            .filter(|(wr, _, _)| *wr >= self.round && *wr <= max_r)
            .map(|(_, st, v)| (*st, v.clone()))
            .collect();
        for (st, v) in saved {
            if self.step == BftStep::SafetyHalted || self.step == BftStep::Finalized {
                break;
            }
            if st == WAL_STEP_PREVOTE {
                self.ingest_verified_prevote(v, keypair, wal, actions)?;
            } else if st == WAL_STEP_PRECOMMIT {
                self.ingest_verified_precommit(v, keypair, wal, actions)?;
            }
        }
        Ok(())
    }

    fn ingest_verified_prevote(
        &mut self,
        vote: Vote,
        keypair: &AuthKeypair,
        wal: &mut ConsensusWal,
        actions: &mut Vec<BftAction>,
    ) -> Result<(), WalError> {
        let r = vote.round;
        // Exact duplicate `(round, header_hash_opt, witness_id)` -> ignore
        if self
            .seen_prevotes
            .get(&r)
            .and_then(|by_h| by_h.get(&vote.header_hash_opt))
            .is_some_and(|by_w| by_w.contains_key(&vote.witness_id))
        {
            return Ok(());
        }

        // F-11: Allow up to 2 distinct votes per `(round, witness_id)` while emitting `0x66` on the
        // 2nd distinct vote so same-round conflicting `PrevoteQC`s always trigger `SafetyHalt`!
        let prior_hashes = self
            .prevotes_by_witness
            .get(&(r, vote.witness_id))
            .cloned()
            .unwrap_or_default();
        if prior_hashes.len() >= 2 {
            return Ok(());
        }
        if let Some(&first_h) = prior_hashes.first()
            && let Some(prev) = self
                .seen_prevotes
                .get(&r)
                .and_then(|by_h| by_h.get(&first_h))
                .and_then(|by_w| by_w.get(&vote.witness_id))
                .cloned()
            && let Some(ds) = self.make_double_sign_report(WAL_STEP_PREVOTE, &prev, &vote, keypair)
        {
            actions.push(BftAction::EmitDoubleSign(ds));
        }

        self.seen_prevotes
            .entry(r)
            .or_default()
            .entry(vote.header_hash_opt)
            .or_default()
            .insert(vote.witness_id, vote.clone());
        self.prevotes_by_witness
            .entry((r, vote.witness_id))
            .or_default()
            .push(vote.header_hash_opt);

        // Check if `>= Q(W)` prevotes for `Some(H)` exist in round `r`
        if let Some(hh) = vote.header_hash_opt {
            self.check_prevote_quorum_at_round(r, hh, keypair, wal, actions)?;
        }
        Ok(())
    }

    fn ingest_verified_precommit(
        &mut self,
        vote: Vote,
        keypair: &AuthKeypair,
        wal: &mut ConsensusWal,
        actions: &mut Vec<BftAction>,
    ) -> Result<(), WalError> {
        let r = vote.round;
        // Exact duplicate `(round, header_hash_opt, witness_id)` -> ignore
        if self
            .seen_precommits
            .get(&r)
            .and_then(|by_h| by_h.get(&vote.header_hash_opt))
            .is_some_and(|by_w| by_w.contains_key(&vote.witness_id))
        {
            return Ok(());
        }

        // F-11: Allow up to 2 distinct precommits per `(round, witness_id)` while emitting `0x66`
        // so same-round conflicting `FinalityCert`s trigger `SafetyHalt`!
        let prior_hashes = self
            .precommits_by_witness
            .get(&(r, vote.witness_id))
            .cloned()
            .unwrap_or_default();
        if prior_hashes.len() >= 2 {
            return Ok(());
        }
        if let Some(&first_h) = prior_hashes.first()
            && let Some(prev) = self
                .seen_precommits
                .get(&r)
                .and_then(|by_h| by_h.get(&first_h))
                .and_then(|by_w| by_w.get(&vote.witness_id))
                .cloned()
            && let Some(ds) =
                self.make_double_sign_report(WAL_STEP_PRECOMMIT, &prev, &vote, keypair)
        {
            actions.push(BftAction::EmitDoubleSign(ds));
        }

        self.seen_precommits
            .entry(r)
            .or_default()
            .entry(vote.header_hash_opt)
            .or_default()
            .insert(vote.witness_id, vote.clone());
        self.precommits_by_witness
            .entry((r, vote.witness_id))
            .or_default()
            .push(vote.header_hash_opt);

        // Check if `>= Q(W)` precommits for `Some(hh)` formed a FinalityCert
        if let Some(hh) = vote.header_hash_opt {
            self.check_precommit_quorum_at_round(r, hh, wal, actions)?;
        }
        Ok(())
    }

    fn emit_expandable_proposal_request(
        map: &mut BTreeMap<(u32, Hash32), BTreeSet<NodeId>>,
        height: u64,
        round: u32,
        hh: Hash32,
        signers: impl IntoIterator<Item = NodeId>,
        self_node_id: NodeId,
        actions: &mut Vec<BftAction>,
    ) {
        let already = map.entry((round, hh)).or_default();
        let mut new_targets = Vec::new();
        for nid in signers {
            if nid != self_node_id && already.insert(nid) {
                new_targets.push(nid);
            }
        }
        if !new_targets.is_empty() {
            new_targets.sort_unstable();
            actions.push(BftAction::RequestProposal {
                target_witnesses: new_targets,
                request: WantProposal {
                    block_height: height,
                    round,
                    header_hash: hh,
                },
            });
        }
    }

    fn check_precommit_quorum_at_round(
        &mut self,
        r: u32,
        hh: Hash32,
        wal: &mut ConsensusWal,
        actions: &mut Vec<BftAction>,
    ) -> Result<(), WalError> {
        let mut matching: Vec<(NodeId, AuthSig)> = self
            .seen_precommits
            .get(&r)
            .and_then(|by_h| by_h.get(&Some(hh)))
            .into_iter()
            .flat_map(|by_w| by_w.values())
            .map(|v| (v.witness_id, v.sig.clone()))
            .collect();
        if matching.len() < self.cfg.quorum {
            return Ok(());
        }
        matching.sort_by_key(|(nid, _)| *nid);

        // F-11: Check for conflicting `FinalityCert` against `finalized_hash`, `pending_finality`,
        // OR another `Some(other_h)` reaching `>= Q(W)` precommits at any round!
        if let Some(prev_fin) = self.finalized_hash {
            if prev_fin != hh {
                actions.push(self.enter_safety_halt(
                    "conflicting FinalityCert at same height",
                    "conflicting FinalityCert at same height",
                ));
                return Ok(());
            }
            return Ok(());
        }
        if let Some((_, pf_h, _)) = &self.pending_finality
            && *pf_h != hh
        {
            actions.push(self.enter_safety_halt(
                "conflicting FinalityCert against pending finality at same height",
                "conflicting FinalityCert at same height",
            ));
            return Ok(());
        }
        if self.has_other_precommit_quorum(hh) {
            actions.push(self.enter_safety_halt(
                "conflicting FinalityCert in same height",
                "conflicting FinalityCert in same height",
            ));
            return Ok(());
        }

        let signer_ids: Vec<NodeId> = matching.iter().map(|(nid, _)| *nid).collect();
        let fc = FinalityCert {
            round: r,
            precommits: matching,
        };

        if let Some(prop) = self.proposals.get(&hh).cloned() {
            if prop.header.orig_round > r {
                actions.push(self.enter_safety_halt(
                    format!(
                        "finality cert round {r} precedes block orig_round {}",
                        prop.header.orig_round
                    ),
                    "finality cert round precedes block orig_round",
                ));
                return Ok(());
            }
            self.pending_finality = None;
            self.finalized_hash = Some(hh);
            self.step = BftStep::Finalized;
            actions.push(BftAction::FinalizeBlock(Block {
                header: prop.header,
                body: prop.body,
                finality_cert: fc,
            }));
        } else {
            // #36: Persist pending finality in WAL and stop signing any new votes!
            match wal.record_pending_finality(self.cfg.height, r, hh, fc.clone()) {
                Ok(_) => {}
                Err(WalError::EquivocatingQcSafetyHalt { .. }) => {
                    actions.push(self.enter_safety_halt(
                        "conflicting pending finality in WAL at same height",
                        "conflicting FinalityCert at same height",
                    ));
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
            match &mut self.pending_finality {
                None => {
                    self.pending_finality = Some((r, hh, fc));
                }
                Some((pf_r, pf_h, pf_fc)) if *pf_h == hh => {
                    if r == *pf_r && fc.precommits.len() > pf_fc.precommits.len() {
                        *pf_fc = fc;
                    }
                }
                Some(_) => {}
            }
            self.step = BftStep::Precommit;

            // #37: Always pull via dedicated `finality_requested` with expandable target signers!
            Self::emit_expandable_proposal_request(
                &mut self.finality_requested,
                self.cfg.height,
                r,
                hh,
                signer_ids,
                self.node_id,
                actions,
            );
        }
        Ok(())
    }

    fn maybe_prevote_for_proposal(
        &mut self,
        hh: Hash32,
        propose: &BlockPropose,
        keypair: &AuthKeypair,
        wal: &mut ConsensusWal,
        actions: &mut Vec<BftAction>,
    ) -> Result<(), WalError> {
        if self.step == BftStep::Finalized
            || self.step == BftStep::SafetyHalted
            || self.is_awaiting_finality()
            || !self.is_witness()
            || wal
                .get_vote(self.cfg.height, self.round, WAL_STEP_PREVOTE)
                .is_some()
        {
            return Ok(());
        }
        let can_vote_h = match wal.get_lock(self.cfg.height) {
            None => true,
            Some(lock) => {
                lock.locked_hash == hh
                    || propose
                        .locked_qc
                        .as_ref()
                        .is_some_and(|qc| qc.locked_round > lock.locked_round)
            }
        };
        let vote_hash = if can_vote_h { Some(hh) } else { None };
        let vote = self.sign_vote_wal(WAL_STEP_PREVOTE, self.round, vote_hash, keypair, wal)?;
        self.step = BftStep::Prevote;
        actions.push(BftAction::BroadcastPrevote(vote.clone()));
        let mut sub = self.on_prevote(vote, keypair, wal)?;
        actions.append(&mut sub);
        Ok(())
    }

    fn replay_cached_round_events(
        &mut self,
        keypair: &AuthKeypair,
        wal: &mut ConsensusWal,
        actions: &mut Vec<BftAction>,
    ) -> Result<(), WalError> {
        if self.step == BftStep::Finalized
            || self.step == BftStep::SafetyHalted
            || self.is_awaiting_finality()
        {
            return Ok(());
        }
        let cur_r = self.round;
        if let Some(&hh) = self.proposals_by_round.get(&cur_r)
            && let Some(prop) = self.proposals.get(&hh).cloned()
        {
            self.maybe_prevote_for_proposal(hh, &prop, keypair, wal, actions)?;
        }
        if self.step == BftStep::Finalized
            || self.step == BftStep::SafetyHalted
            || self.is_awaiting_finality()
        {
            return Ok(());
        }
        let hashes_in_round: Vec<Hash32> = self
            .seen_prevotes
            .get(&cur_r)
            .into_iter()
            .flat_map(|by_h| by_h.keys())
            .filter_map(|&h_opt| h_opt)
            .collect();
        for hh in hashes_in_round {
            self.check_prevote_quorum_at_round(cur_r, hh, keypair, wal, actions)?;
            if self.step == BftStep::Finalized
                || self.step == BftStep::SafetyHalted
                || self.is_awaiting_finality()
            {
                break;
            }
        }
        Ok(())
    }

    /// Tendermint `f + 1 = W - Q(W) + 1` round-skip quorum:
    /// strictly greater than `f` (Byzantine nodes alone can never force a jump),
    /// yet `<= W - f - 1` so even with `f` silent/Byzantine nodes + 1 lagging honest node,
    /// the remaining honest witnesses always pull the lagging witness into round sync!
    #[inline]
    fn round_skip_threshold(&self) -> usize {
        self.cfg
            .witnesses
            .len()
            .saturating_sub(self.cfg.quorum)
            .saturating_add(1)
            .max(1)
    }

    fn has_other_prevote_quorum(&self, r: u32, hh: Hash32) -> bool {
        self.seen_prevotes.get(&r).is_some_and(|by_h| {
            by_h.iter().any(|(&h_opt, by_w)| {
                h_opt.is_some_and(|o| o != hh) && by_w.len() >= self.cfg.quorum
            })
        })
    }

    fn has_other_precommit_quorum(&self, hh: Hash32) -> bool {
        self.seen_precommits.values().any(|by_h| {
            by_h.iter().any(|(&h_opt, by_w)| {
                h_opt.is_some_and(|o| o != hh) && by_w.len() >= self.cfg.quorum
            })
        })
    }

    fn has_quorum_backing_for_hash(&self, hh: &Hash32) -> bool {
        if self
            .pending_finality
            .as_ref()
            .is_some_and(|(_, pf_h, _)| pf_h == hh)
            || self.prevote_qc_requested.keys().any(|(_, h)| h == hh)
            || self.finality_requested.keys().any(|(_, h)| h == hh)
            || self.early_requested_proposals.iter().any(|(_, h)| h == hh)
        {
            return true;
        }
        let skip = self.round_skip_threshold();
        if self.seen_prevotes.values().any(|by_h| {
            by_h.get(&Some(*hh))
                .is_some_and(|by_w| by_w.len() >= skip)
        }) {
            return true;
        }
        self.seen_precommits.values().any(|by_h| {
            by_h.get(&Some(*hh))
                .is_some_and(|by_w| by_w.len() >= self.cfg.quorum)
        })
    }

    fn verify_prevote_qc(&self, qc: &PrevoteQc) -> bool {
        Self::verify_prevote_qc_with_cfg(&self.cfg, qc)
    }

    fn check_prevote_quorum_at_round(
        &mut self,
        r: u32,
        hh: Hash32,
        keypair: &AuthKeypair,
        wal: &mut ConsensusWal,
        actions: &mut Vec<BftAction>,
    ) -> Result<(), WalError> {
        let mut votes: Vec<(NodeId, AuthSig)> = self
            .seen_prevotes
            .get(&r)
            .and_then(|by_h| by_h.get(&Some(hh)))
            .into_iter()
            .flat_map(|by_w| by_w.values())
            .map(|v| (v.witness_id, v.sig.clone()))
            .collect();
        if votes.len() < self.cfg.quorum {
            // Early multi-path witness relay (`0x65 WANT_PROPOSAL`): once `>= f + 1` distinct
            // witnesses in our current round have prevoted `Some(hh)` (proving >= 1 honest witness
            // validated the proposal!), pull it from those witnesses instead of deadlocking at
            // `Q - 1` prevotes when a heavy `3-4 MiB` `0x61` timed out on one direct proposer link!
            if r == self.round
                && !self.is_awaiting_finality()
                && !self.proposals.contains_key(&hh)
                && votes.len() >= self.round_skip_threshold()
                && self.early_requested_proposals.insert((r, hh))
            {
                let mut targets: Vec<NodeId> = votes
                    .into_iter()
                    .map(|(nid, _)| nid)
                    .filter(|&nid| nid != self.node_id)
                    .collect();
                targets.sort_unstable();
                if !targets.is_empty() {
                    actions.push(BftAction::RequestProposal {
                        target_witnesses: targets,
                        request: WantProposal {
                            block_height: self.cfg.height,
                            round: r,
                            header_hash: hh,
                        },
                    });
                }
            }
            return Ok(());
        }
        votes.sort_by_key(|(nid, _)| *nid);

        // Check for conflicting PrevoteQC at the SAME round `r`
        if self.has_other_prevote_quorum(r, hh) {
            actions.push(self.enter_safety_halt(
                "conflicting PrevoteQC in same round",
                "conflicting PrevoteQC in same round",
            ));
            return Ok(());
        }

        if let Some(prop) = self.proposals.get(&hh).cloned() {
            let qc = PrevoteQc {
                locked_round: r,
                header_hash: hh,
                votes,
            };
            // Monotonically update lock in WAL (even for late 0x65 arrival!)
            let should_update = wal
                .get_lock(self.cfg.height)
                .is_none_or(|l| r >= l.locked_round);
            if should_update {
                match wal.update_lock_monotonic(
                    self.cfg.height,
                    r,
                    hh,
                    qc,
                    prop.encode_canonical(),
                ) {
                    Ok(_) => {}
                    Err(WalError::EquivocatingQcSafetyHalt { .. }) => {
                        actions.push(self.enter_safety_halt(
                            "equivocating PrevoteQC lock",
                            "equivocating PrevoteQC lock",
                        ));
                        return Ok(());
                    }
                    Err(e) => return Err(e),
                }
            }

            // ONLY sign PRECOMMIT if `r == self.round`, NOT awaiting pending finality (`#36`),
            // and we have NOT already precommitted for `r`!
            if r == self.round
                && !self.is_awaiting_finality()
                && self.is_witness()
                && wal
                    .get_vote(self.cfg.height, r, WAL_STEP_PRECOMMIT)
                    .is_none()
            {
                let v = self.sign_vote_wal(WAL_STEP_PRECOMMIT, r, Some(hh), keypair, wal)?;
                self.step = BftStep::Precommit;
                actions.push(BftAction::BroadcastPrecommit(v.clone()));
                let mut sub = self.on_precommit(v, keypair, wal)?;
                actions.append(&mut sub);
            }
        } else if !self.is_awaiting_finality() {
            // #37: Separate `prevote_qc_requested` with expandable targets!
            Self::emit_expandable_proposal_request(
                &mut self.prevote_qc_requested,
                self.cfg.height,
                r,
                hh,
                votes.into_iter().map(|(nid, _)| nid),
                self.node_id,
                actions,
            );
        }
        Ok(())
    }

    fn try_complete_prevote_qc_for_hash(
        &mut self,
        hh: Hash32,
        keypair: &AuthKeypair,
        wal: &mut ConsensusWal,
        actions: &mut Vec<BftAction>,
    ) -> Result<(), WalError> {
        let rounds: Vec<u32> = self.seen_prevotes.keys().copied().collect();
        for r in rounds {
            self.check_prevote_quorum_at_round(r, hh, keypair, wal, actions)?;
            if self.step == BftStep::SafetyHalted || self.step == BftStep::Finalized {
                return Ok(());
            }
        }
        // Also check if a FinalityCert was waiting on this proposal
        let pc_rounds: Vec<u32> = self.seen_precommits.keys().copied().collect();
        for r in pc_rounds {
            self.check_precommit_quorum_at_round(r, hh, wal, actions)?;
            if self.step == BftStep::SafetyHalted || self.step == BftStep::Finalized {
                break;
            }
        }
        Ok(())
    }

    fn sign_vote_wal(
        &self,
        step: u8,
        round: u32,
        header_hash_opt: Option<Hash32>,
        keypair: &AuthKeypair,
        wal: &mut ConsensusWal,
    ) -> Result<Vote, WalError> {
        let height = self.cfg.height;
        let network = self.cfg.network;
        let chain_ctx = self.cfg.chain_context_hash;
        let witness_id = self.node_id;
        wal.record_vote_before_send(height, round, step, header_hash_opt, || {
            let mut v = Vote {
                block_height: height,
                round,
                header_hash_opt,
                witness_id,
                sig: AuthSig {
                    alg_id: keypair.alg_id(),
                    sig_bytes: Vec::new(),
                },
            };
            let digest = if step == WAL_STEP_PREVOTE {
                v.prevote_digest(network, &chain_ctx)
            } else {
                v.precommit_digest(network, &chain_ctx)
            };
            v.sig = keypair.sign_deterministic(&digest).expect("sign");
            v
        })
    }

    fn make_double_sign_report(
        &mut self,
        step: u8,
        v1: &Vote,
        v2: &Vote,
        keypair: &AuthKeypair,
    ) -> Option<DoubleSignReport> {
        if !self
            .reported_double_signs
            .insert((v1.witness_id, v1.round, step))
        {
            return None;
        }
        // Canonical F1 ordering: `CanonicalCBOR(vote_a.header_hash_opt) < CanonicalCBOR(vote_b.header_hash_opt)`
        let (vote_a, vote_b) = if double_sign_header_lt(&v1.header_hash_opt, &v2.header_hash_opt) {
            (v1.clone(), v2.clone())
        } else {
            (v2.clone(), v1.clone())
        };
        let mut report = DoubleSignReport {
            witness_id: v1.witness_id,
            block_height: self.cfg.height,
            round: v1.round,
            step,
            vote_a,
            vote_b,
            whistleblower_node_id: self.node_id,
            whistleblower_sig: AuthSig {
                alg_id: keypair.alg_id(),
                sig_bytes: Vec::new(),
            },
        };
        let digest = report.whistleblower_digest(self.cfg.network, &self.cfg.chain_context_hash);
        report.whistleblower_sig = keypair.sign_deterministic(&digest).expect("sign");
        Some(report)
    }
}

#[cfg(test)]
mod tests;
