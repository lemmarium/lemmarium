//! Tendermint-Lite BFT consensus engine (`SPEC-01 §3.3`, `C-2`, `T-1..T-4`, `F1`).
//!
//! Strict protocol invariants enforced:
//! - Deterministic proposer `proposer(h, r) = witnesses[r % W]` — NEVER shrinks `W` or skips absent seats.
//! - Sign-Before-WAL for every `0x62 PREVOTE` and `0x63 PRECOMMIT` (including `NIL`).
//! - Monotonic `PrevoteQC` lock update; NEVER downgrades lock; NEVER re-signs `NIL` after `Some(H)`.
//! - `0x65 WANT_PROPOSAL` pure proposal pull when a witness sees `>= Q(W)` prevotes for an unknown `H'`.
//! - Late `0x65` arrival monotonically updates WAL lock without retroactively signing an already-passed round.
//! - Automatic detection & canonical `F1`-ordered `0x66 DOUBLE_SIGN_REPORT` emission.
//! - Round fast-forward on `>= f + 1` (`W - Q(W) + 1`) distinct witnesses voting in `r_hi > current_round`
//!   (Tendermint Algorithm 1 Line 55: prevents `f = 1` offline + 1 lagging witness permanent phase-lock livelock!).
//! - Safety halt on conflicting `PrevoteQC` or conflicting `FinalityCert` at same height.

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

/// Maximum future rounds accepted ahead of `self.round` (`F-12` memory/DoS bound).
pub const MAX_FUTURE_ROUND_WINDOW: u32 = 16;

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
    prevotes_by_witness: BTreeMap<(u32, NodeId), Vec<Option<Hash32>>>,
    precommits_by_witness: BTreeMap<(u32, NodeId), Vec<Option<Hash32>>>,
    early_requested_proposals: BTreeSet<(u32, Hash32)>,
    requested_proposals: BTreeSet<(u32, Hash32)>,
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
        let mut precommits_by_witness: BTreeMap<(u32, NodeId), Vec<Option<Hash32>>> = BTreeMap::new();
        let mut round = 0u32;

        if valid_quorum {
            if let Some(lock) = wal.get_lock(cfg.height) {
                if let Ok(prop) = lock.decode_propose() {
                    proposals_by_round.entry(prop.round).or_insert(lock.locked_hash);
                    proposals.insert(lock.locked_hash, prop);
                }
                round = lock.locked_round;
            }
            // Resume at highest round where we already signed a vote in WAL AND seed our own
            // WAL votes into `seen_prevotes` / `seen_precommits` (`F-22`).
            let is_self_witness = cfg.witnesses.contains(&node_id);
            for v in wal.signed_votes_for_height(cfg.height) {
                if v.round > round {
                    round = v.round;
                }
                if is_self_witness
                    && let Ok(vote) = Vote::decode_canonical(&v.vote_cbor)
                    && vote.block_height == cfg.height
                    && vote.witness_id == node_id
                {
                    if v.step == WAL_STEP_PREVOTE {
                        let h_opt = vote.header_hash_opt;
                        seen_prevotes
                            .entry(vote.round)
                            .or_default()
                            .entry(h_opt)
                            .or_default()
                            .insert(vote.witness_id, vote);
                        let list = prevotes_by_witness
                            .entry((v.round, node_id))
                            .or_default();
                        if !list.contains(&h_opt) && list.len() < 2 {
                            list.push(h_opt);
                        }
                    } else if v.step == WAL_STEP_PRECOMMIT {
                        let h_opt = vote.header_hash_opt;
                        seen_precommits
                            .entry(vote.round)
                            .or_default()
                            .entry(h_opt)
                            .or_default()
                            .insert(vote.witness_id, vote);
                        let list = precommits_by_witness
                            .entry((v.round, node_id))
                            .or_default();
                        if !list.contains(&h_opt) && list.len() < 2 {
                            list.push(h_opt);
                        }
                    }
                }
            }
        }
        Self {
            node_id,
            cfg,
            round,
            step: if valid_quorum {
                BftStep::Propose
            } else {
                // F-13: clean halted state instead of panicking on empty or < 4 production roster!
                BftStep::SafetyHalted
            },
            proposals,
            proposals_by_round,
            seen_prevotes,
            seen_precommits,
            finalized_hash: None,
            prevotes_by_witness,
            precommits_by_witness,
            early_requested_proposals: BTreeSet::new(),
            requested_proposals: BTreeSet::new(),
            reported_double_signs: BTreeSet::new(),
        }
    }

    pub fn is_witness(&self) -> bool {
        self.cfg.witnesses.contains(&self.node_id)
    }

    pub fn proposer_for_round_opt(&self, round: u32) -> Option<NodeId> {
        if self.cfg.witnesses.is_empty() {
            return None;
        }
        Some(self.cfg.witnesses[(round as usize) % self.cfg.witnesses.len()])
    }

    pub fn proposer_for_round(&self, round: u32) -> NodeId {
        self.proposer_for_round_opt(round).unwrap_or([0u8; 32])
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
        if propose.block_height != self.cfg.height || propose.header.block_height != self.cfg.height
        {
            return false;
        }
        if propose.header.timestamp_utc > i64::MAX as u64 {
            return false;
        }
        if propose.round > self.round.saturating_add(MAX_FUTURE_ROUND_WINDOW) {
            return false;
        }
        if self.proposer_for_round_opt(propose.round) != Some(propose.sender_id) {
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
        let Some(sender_pk) = self.cfg.witness_pubkeys.get(&propose.sender_id) else {
            return false;
        };
        let digest = propose.sign_digest(self.cfg.network, &self.cfg.chain_context_hash);
        if verify_auth_sig(sender_pk, &digest, &propose.sig, &self.cfg.enabled_sig_algs).is_err() {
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
            if !self.verify_prevote_qc(qc) {
                return false;
            }
        } else if propose.header.orig_round != propose.round {
            return false;
        }
        true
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
        if block.finality_cert.precommits.len() < self.cfg.quorum {
            return false;
        }
        let hh = block.header.header_hash();
        let mut prev_nid: Option<NodeId> = None;
        for (nid, sig) in &block.finality_cert.precommits {
            if let Some(p) = prev_nid
                && p >= *nid
            {
                return false;
            }
            prev_nid = Some(*nid);
            let Some(pk) = self.cfg.witness_pubkeys.get(nid) else {
                return false;
            };
            let dummy = Vote {
                block_height: self.cfg.height,
                round: block.finality_cert.round,
                header_hash_opt: Some(hh),
                witness_id: *nid,
                sig: sig.clone(),
            };
            let digest = dummy.precommit_digest(self.cfg.network, &self.cfg.chain_context_hash);
            if verify_auth_sig(pk, &digest, sig, &self.cfg.enabled_sig_algs).is_err() {
                return false;
            }
        }
        true
    }

    /// Re-emit any already-signed WAL votes for `self.round` after crash recovery (idempotent!).
    pub fn replay_wal_votes_for_current_round(&self, wal: &ConsensusWal) -> Vec<BftAction> {
        if self.step == BftStep::SafetyHalted {
            return Vec::new();
        }
        let mut actions = Vec::new();
        if let Some(pv) = wal.get_vote(self.cfg.height, self.round, WAL_STEP_PREVOTE)
            && let Ok(vote) = Vote::decode_canonical(&pv.vote_cbor)
        {
            actions.push(BftAction::BroadcastPrevote(vote));
        }
        if let Some(pc) = wal.get_vote(self.cfg.height, self.round, WAL_STEP_PRECOMMIT)
            && let Ok(vote) = Vote::decode_canonical(&pc.vote_cbor)
        {
            actions.push(BftAction::BroadcastPrecommit(vote));
        }
        actions
    }

    /// Begin proposing at `self.round` if `self.node_id == witnesses[self.round % W]`.
    /// If holding a WAL lock, deterministically re-proposes the exact locked `(header, body)`
    /// with `locked_qc = Some(qc)` and empty `ProposeEvidence` (`SPEC-01 §3.3`)!
    pub fn try_propose<F>(
        &mut self,
        keypair: &AuthKeypair,
        wal: &mut ConsensusWal,
        build_fresh_block: F,
    ) -> Result<Vec<BftAction>, WalError>
    where
        F: FnOnce(u32) -> Option<(BlockHeader, BlockBody, ProposeEvidence)>,
    {
        if self.step == BftStep::Finalized || self.step == BftStep::SafetyHalted {
            return Ok(Vec::new());
        }
        if self.proposer_for_round_opt(self.round) != Some(self.node_id) {
            return Ok(Vec::new());
        }

        let (header, body, locked_qc, evidence) = if let Some(lock) = wal.get_lock(self.cfg.height) {
            let orig = lock
                .decode_propose()
                .map_err(|e| WalError::CorruptWal(e.to_string()))?;
            (
                orig.header,
                orig.body,
                Some(lock.locked_qc.clone()),
                ProposeEvidence::default(),
            )
        } else {
            let Some((h, b, ev)) = build_fresh_block(self.round) else {
                return Ok(Vec::new());
            };
            (h, b, None, ev)
        };

        let mut propose = BlockPropose {
            block_height: self.cfg.height,
            round: self.round,
            sender_id: self.node_id,
            header,
            body,
            locked_qc,
            evidence,
            sig: AuthSig {
                alg_id: keypair.alg_id(),
                sig_bytes: Vec::new(),
            },
        };
        let digest = propose.sign_digest(self.cfg.network, &self.cfg.chain_context_hash);
        propose.sig = keypair.sign_deterministic(&digest).expect("sign");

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
        if propose.header.timestamp_utc > i64::MAX as u64 {
            return Ok(Vec::new());
        }
        if propose.round > self.round.saturating_add(MAX_FUTURE_ROUND_WINDOW) {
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

        let hh = propose.header.header_hash();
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
                self.step = BftStep::SafetyHalted;
                actions.push(BftAction::SafetyHalt(
                    "conflicting PrevoteQC in locked_qc at same round",
                ));
                return Ok(actions);
            }
            if self.has_other_prevote_quorum(qc.locked_round, qc.header_hash) {
                self.step = BftStep::SafetyHalted;
                actions.push(BftAction::SafetyHalt(
                    "conflicting PrevoteQC in locked_qc vs seen prevotes",
                ));
                return Ok(actions);
            }
        } else if propose.header.orig_round != propose.round {
            return Ok(Vec::new());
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
        if self.proposals.len() >= 64 && !self.proposals.contains_key(&hh) && !quorum_backed {
            return Ok(actions);
        }

        // Full 8-phase execution verification
        if !verify_block(&propose.header, &propose.body) {
            return Ok(actions);
        }

        self.proposals.insert(hh, propose.clone());
        self.proposals_by_round.entry(propose.round).or_insert(hh);

        // Check if any already-seen >= Q(W) prevotes (including late 0x65 pull!) can now update lock
        self.try_complete_prevote_qc_for_hash(hh, keypair, wal, &mut actions)?;

        // Vote PREVOTE if this proposal is for `self.round` and we are a witness who hasn't prevoted yet
        if propose.round == self.round {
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
        let r = vote.round;
        if r > self.round.saturating_add(MAX_FUTURE_ROUND_WINDOW) {
            return Ok(Vec::new());
        }
        let Some(pk) = self.cfg.witness_pubkeys.get(&vote.witness_id) else {
            return Ok(Vec::new());
        };
        let digest = vote.prevote_digest(self.cfg.network, &self.cfg.chain_context_hash);
        if verify_auth_sig(pk, &digest, &vote.sig, &self.cfg.enabled_sig_algs).is_err() {
            return Ok(Vec::new());
        }

        // Exact duplicate `(round, header_hash_opt, witness_id)` -> ignore
        if self
            .seen_prevotes
            .get(&r)
            .and_then(|by_h| by_h.get(&vote.header_hash_opt))
            .is_some_and(|by_w| by_w.contains_key(&vote.witness_id))
        {
            return Ok(Vec::new());
        }

        let mut actions = Vec::new();
        // F-11: Allow up to 2 distinct votes per `(round, witness_id)` while emitting `0x66` on the
        // 2nd distinct vote so same-round conflicting `PrevoteQC`s always trigger `SafetyHalt`!
        let prior_hashes = self
            .prevotes_by_witness
            .get(&(r, vote.witness_id))
            .cloned()
            .unwrap_or_default();
        if prior_hashes.len() >= 2 {
            return Ok(Vec::new());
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

        // Check higher-round fast-forward (`>= f + 1 = W - Q(W) + 1` distinct witnesses in `r > self.round`)
        // and immediately replay cached events for the new round.
        if r > self.round && self.distinct_witnesses_in_round(r) >= self.round_skip_threshold() {
            self.round = r;
            self.step = BftStep::Propose;
            self.replay_cached_round_events(keypair, wal, &mut actions)?;
        }

        // Check if `>= Q(W)` prevotes for `Some(H)` exist in round `r`
        if let Some(hh) = vote.header_hash_opt {
            self.check_prevote_quorum_at_round(r, hh, keypair, wal, &mut actions)?;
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

    /// Returns `true` iff `hh` already has a verified `>= quorum` prevote or precommit set at any round.
    pub fn has_quorum_qc_backing(&self, hh: &Hash32) -> bool {
        self.seen_prevotes.values().any(|by_h| {
            by_h.get(&Some(*hh))
                .is_some_and(|by_w| by_w.len() >= self.cfg.quorum)
        }) || self.seen_precommits.values().any(|by_h| {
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
        let r = vote.round;
        if r > self.round.saturating_add(MAX_FUTURE_ROUND_WINDOW) {
            return Ok(Vec::new());
        }
        let Some(pk) = self.cfg.witness_pubkeys.get(&vote.witness_id) else {
            return Ok(Vec::new());
        };
        let digest = vote.precommit_digest(self.cfg.network, &self.cfg.chain_context_hash);
        if verify_auth_sig(pk, &digest, &vote.sig, &self.cfg.enabled_sig_algs).is_err() {
            return Ok(Vec::new());
        }

        // Exact duplicate `(round, header_hash_opt, witness_id)` -> ignore
        if self
            .seen_precommits
            .get(&r)
            .and_then(|by_h| by_h.get(&vote.header_hash_opt))
            .is_some_and(|by_w| by_w.contains_key(&vote.witness_id))
        {
            return Ok(Vec::new());
        }

        let mut actions = Vec::new();
        // F-11: Allow up to 2 distinct precommits per `(round, witness_id)` while emitting `0x66`
        // so same-round conflicting `FinalityCert`s trigger `SafetyHalt`!
        let prior_hashes = self
            .precommits_by_witness
            .get(&(r, vote.witness_id))
            .cloned()
            .unwrap_or_default();
        if prior_hashes.len() >= 2 {
            return Ok(Vec::new());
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

        // Check higher-round fast-forward (`>= f + 1 = W - Q(W) + 1`) and replay cached events.
        if self.step != BftStep::Finalized
            && r > self.round
            && self.distinct_witnesses_in_round(r) >= self.round_skip_threshold()
        {
            self.round = r;
            self.step = BftStep::Propose;
            self.replay_cached_round_events(keypair, wal, &mut actions)?;
        }

        // Check if `>= Q(W)` precommits for `Some(hh)` formed a FinalityCert
        if let Some(hh) = vote.header_hash_opt {
            let matching: Vec<(NodeId, lemmarium_crypto::AuthSig)> = self
                .seen_precommits
                .get(&r)
                .and_then(|by_h| by_h.get(&Some(hh)))
                .into_iter()
                .flat_map(|by_w| by_w.values())
                .map(|v| (v.witness_id, v.sig.clone()))
                .collect();

            if matching.len() >= self.cfg.quorum {
                // F-11: Check for conflicting `FinalityCert` against EITHER `self.finalized_hash`
                // OR another `Some(other_h)` reaching `>= Q(W)` precommits at any round!
                if let Some(prev_fin) = self.finalized_hash {
                    if prev_fin != hh {
                        self.step = BftStep::SafetyHalted;
                        actions.push(BftAction::SafetyHalt("conflicting FinalityCert at same height"));
                        return Ok(actions);
                    }
                    // Idempotent duplicate finality cert for same hash
                    return Ok(actions);
                }
                if self.has_other_precommit_quorum(hh) {
                    self.step = BftStep::SafetyHalted;
                    actions.push(BftAction::SafetyHalt("conflicting FinalityCert in same height"));
                    return Ok(actions);
                }

                if let Some(prop) = self.proposals.get(&hh).cloned() {
                    if prop.header.orig_round <= r {
                        let mut precommits = matching;
                        precommits.sort_by_key(|(nid, _)| *nid);
                        let fc = FinalityCert {
                            round: r,
                            precommits,
                        };
                        self.finalized_hash = Some(hh);
                        self.step = BftStep::Finalized;
                        actions.push(BftAction::FinalizeBlock(Block {
                            header: prop.header,
                            body: prop.body,
                            finality_cert: fc,
                        }));
                    }
                } else if self.requested_proposals.insert((r, hh)) {
                    let targets: Vec<NodeId> = matching.into_iter().map(|(nid, _)| nid).collect();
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
        }

        Ok(actions)
    }

    /// Trigger the `8s` virtual timeout for `round`:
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
            if wal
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
                self.step = BftStep::SafetyHalted;
                return vec![BftAction::SafetyHalt("conflicting FinalityCert at same height")];
            }
            // Idempotent duplicate finalized block for the same hash: return empty to prevent
            // `FinalizeBlock` / `0x82` echo storms! (Commit failures use `reset_uncommitted_finalization`.)
            return Vec::new();
        }

        if !verify_block(&block.header, &block.body) {
            return Vec::new();
        }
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
        if self.step == BftStep::Finalized || self.step == BftStep::SafetyHalted {
            return Ok(());
        }
        let cur_r = self.round;
        if let Some(&hh) = self.proposals_by_round.get(&cur_r)
            && let Some(prop) = self.proposals.get(&hh).cloned()
        {
            self.maybe_prevote_for_proposal(hh, &prop, keypair, wal, actions)?;
        }
        if self.step == BftStep::Finalized || self.step == BftStep::SafetyHalted {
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
            if self.step == BftStep::Finalized || self.step == BftStep::SafetyHalted {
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
        self.cfg.witnesses.len().saturating_sub(self.cfg.quorum) + 1
    }

    fn distinct_witnesses_in_round(&self, r: u32) -> usize {
        let mut set = BTreeSet::new();
        if let Some(by_h) = self.seen_prevotes.get(&r) {
            for by_w in by_h.values() {
                set.extend(by_w.keys().copied());
            }
        }
        if let Some(by_h) = self.seen_precommits.get(&r) {
            for by_w in by_h.values() {
                set.extend(by_w.keys().copied());
            }
        }
        set.len()
    }

    fn has_other_prevote_quorum(&self, r: u32, hh: Hash32) -> bool {
        self.seen_prevotes.get(&r).is_some_and(|by_h| {
            by_h.iter()
                .any(|(&h_opt, by_w)| h_opt.is_some_and(|o| o != hh) && by_w.len() >= self.cfg.quorum)
        })
    }

    fn has_other_precommit_quorum(&self, hh: Hash32) -> bool {
        self.seen_precommits.values().any(|by_h| {
            by_h.iter()
                .any(|(&h_opt, by_w)| h_opt.is_some_and(|o| o != hh) && by_w.len() >= self.cfg.quorum)
        })
    }

    fn has_quorum_backing_for_hash(&self, hh: &Hash32) -> bool {
        if self.requested_proposals.iter().any(|(_, h)| h == hh)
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
        if qc.votes.len() < self.cfg.quorum {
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
            let Some(pk) = self.cfg.witness_pubkeys.get(nid) else {
                return false;
            };
            let dummy = Vote {
                block_height: self.cfg.height,
                round: qc.locked_round,
                header_hash_opt: Some(qc.header_hash),
                witness_id: *nid,
                sig: sig.clone(),
            };
            let digest = dummy.prevote_digest(self.cfg.network, &self.cfg.chain_context_hash);
            if verify_auth_sig(pk, &digest, sig, &self.cfg.enabled_sig_algs).is_err() {
                return false;
            }
        }
        true
    }

    fn check_prevote_quorum_at_round(
        &mut self,
        r: u32,
        hh: Hash32,
        keypair: &AuthKeypair,
        wal: &mut ConsensusWal,
        actions: &mut Vec<BftAction>,
    ) -> Result<(), WalError> {
        let mut votes: Vec<(NodeId, lemmarium_crypto::AuthSig)> = self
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
                && !self.proposals.contains_key(&hh)
                && votes.len() >= self.round_skip_threshold()
                && self.early_requested_proposals.insert((r, hh))
            {
                let targets: Vec<NodeId> = votes.into_iter().map(|(nid, _)| nid).collect();
                actions.push(BftAction::RequestProposal {
                    target_witnesses: targets,
                    request: WantProposal {
                        block_height: self.cfg.height,
                        round: r,
                        header_hash: hh,
                    },
                });
            }
            return Ok(());
        }
        votes.sort_by_key(|(nid, _)| *nid);

        // Check for conflicting PrevoteQC at the SAME round `r`
        if self.has_other_prevote_quorum(r, hh) {
            self.step = BftStep::SafetyHalted;
            actions.push(BftAction::SafetyHalt("conflicting PrevoteQC in same round"));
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
                        self.step = BftStep::SafetyHalted;
                        actions.push(BftAction::SafetyHalt("equivocating PrevoteQC lock"));
                        return Ok(());
                    }
                    Err(e) => return Err(e),
                }
            }

            // ONLY sign PRECOMMIT if `r == self.round` and we have NOT already precommitted for `r`!
            // (Late 0x65 for an already-timed-out old round `r < self.round` NEVER back-signs!)
            if r == self.round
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
        } else if self.requested_proposals.insert((r, hh)) {
            let targets: Vec<NodeId> = votes.into_iter().map(|(nid, _)| nid).collect();
            actions.push(BftAction::RequestProposal {
                target_witnesses: targets,
                request: WantProposal {
                    block_height: self.cfg.height,
                    round: r,
                    header_hash: hh,
                },
            });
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
            if self.step == BftStep::SafetyHalted {
                return Ok(());
            }
        }
        // Also check if a FinalityCert was waiting on this proposal
        let pc_rounds: Vec<u32> = self.seen_precommits.keys().copied().collect();
        for r in pc_rounds {
            let matching: Vec<(NodeId, lemmarium_crypto::AuthSig)> = self
                .seen_precommits
                .get(&r)
                .and_then(|by_h| by_h.get(&Some(hh)))
                .into_iter()
                .flat_map(|by_w| by_w.values())
                .map(|v| (v.witness_id, v.sig.clone()))
                .collect();
            if matching.len() >= self.cfg.quorum
                && self.finalized_hash.is_none()
                && let Some(prop) = self.proposals.get(&hh).cloned()
                && prop.header.orig_round <= r
            {
                let mut precommits = matching;
                precommits.sort_by_key(|(nid, _)| *nid);
                self.finalized_hash = Some(hh);
                self.step = BftStep::Finalized;
                actions.push(BftAction::FinalizeBlock(Block {
                    header: prop.header,
                    body: prop.body,
                    finality_cert: FinalityCert {
                        round: r,
                        precommits,
                    },
                }));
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
        if !self.reported_double_signs.insert((v1.witness_id, v1.round, step)) {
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
mod tests {
    use super::*;
    use lemmarium_crypto::{
        BLS12_381_SIG_LEN, SEED_ALG_BLS12_381, SIG_ALG_ED25519, SeedReveal, sha256,
    };

    fn make_witness_set(n: usize) -> (Vec<AuthKeypair>, BftHeightConfig) {
        let mut kps = Vec::with_capacity(n);
        let mut witnesses = Vec::with_capacity(n);
        let mut witness_pubkeys = BTreeMap::new();
        for i in 0..n {
            let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &[(i as u8) + 1; 32]).unwrap();
            let pk = kp.public_key();
            let nid = pk.derive_node_id();
            witnesses.push(nid);
            witness_pubkeys.insert(nid, pk);
            kps.push(kp);
        }
        let quorum = (2 * n) / 3 + 1;
        let cfg = BftHeightConfig {
            network: Network::Devnet,
            chain_context_hash: sha256(b"bft-test-ctx"),
            height: 5,
            witnesses,
            witness_pubkeys,
            quorum,
            enabled_sig_algs: vec![SIG_ALG_ED25519],
        };
        (kps, cfg)
    }

    fn make_header(cfg: &BftHeightConfig, orig_proposer_id: NodeId, orig_round: u32, ts: u64, body: &BlockBody) -> BlockHeader {
        BlockHeader {
            genesis_hash: cfg.chain_context_hash,
            block_height: cfg.height,
            prev_block_hash: sha256(b"prev"),
            orig_proposer_id,
            orig_round,
            timestamp_utc: ts,
            body_hash: body.body_hash(),
            proposer_bls_reveal: SeedReveal {
                seed_alg_id: SEED_ALG_BLS12_381,
                sig_bytes: vec![0u8; BLS12_381_SIG_LEN],
            },
            roster_merkle_root: [0u8; 32],
            stubs_merkle_root: [0u8; 32],
            goals_state_merkle_root: [0u8; 32],
            gas_state_merkle_root: [0u8; 32],
            next_block_seed: sha256(&ts.to_be_bytes()),
            next_base_rate: 1,
            next_ema_base_rate: 1,
            next_transfer_fee_lemma: 1,
        }
    }

    fn sign_propose(
        cfg: &BftHeightConfig,
        kp: &AuthKeypair,
        round: u32,
        header: BlockHeader,
        body: BlockBody,
        locked_qc: Option<PrevoteQc>,
    ) -> BlockPropose {
        let sender_id = kp.public_key().derive_node_id();
        let mut p = BlockPropose {
            block_height: cfg.height,
            round,
            sender_id,
            header,
            body,
            locked_qc,
            evidence: ProposeEvidence::default(),
            sig: AuthSig {
                alg_id: kp.alg_id(),
                sig_bytes: Vec::new(),
            },
        };
        let dig = p.sign_digest(cfg.network, &cfg.chain_context_hash);
        p.sig = kp.sign_deterministic(&dig).unwrap();
        p
    }

    fn sign_vote(
        cfg: &BftHeightConfig,
        kp: &AuthKeypair,
        round: u32,
        step: u8,
        hh_opt: Option<Hash32>,
    ) -> Vote {
        let witness_id = kp.public_key().derive_node_id();
        let mut v = Vote {
            block_height: cfg.height,
            round,
            header_hash_opt: hh_opt,
            witness_id,
            sig: AuthSig {
                alg_id: kp.alg_id(),
                sig_bytes: Vec::new(),
            },
        };
        let dig = if step == WAL_STEP_PREVOTE {
            v.prevote_digest(cfg.network, &cfg.chain_context_hash)
        } else {
            v.precommit_digest(cfg.network, &cfg.chain_context_hash)
        };
        v.sig = kp.sign_deterministic(&dig).unwrap();
        v
    }

    #[test]
    fn bft_empty_or_invalid_quorum_enters_safety_halted_without_panic() {
        let wal = ConsensusWal::in_memory();
        let cfg = BftHeightConfig {
            network: Network::Mainnet,
            chain_context_hash: [0x11; 32],
            height: 1,
            witnesses: Vec::new(),
            witness_pubkeys: BTreeMap::new(),
            quorum: 0,
            enabled_sig_algs: vec![SIG_ALG_ED25519],
        };
        let eng = BftEngine::new([0x22; 32], cfg, &wal);
        assert_eq!(eng.step, BftStep::SafetyHalted);
        assert_eq!(eng.proposer_for_round_opt(0), None);
    }

    #[test]
    fn bft_wal_self_votes_seeded_into_seen_maps() {
        let (kps, cfg) = make_witness_set(4);
        let my_nid = cfg.witnesses[0];
        let mut wal = ConsensusWal::in_memory();
        let h1 = sha256(b"seeded-block");
        let pv = sign_vote(&cfg, &kps[0], 2, WAL_STEP_PREVOTE, Some(h1));
        let pc = sign_vote(&cfg, &kps[0], 2, WAL_STEP_PRECOMMIT, Some(h1));
        wal.record_vote_before_send(cfg.height, 2, WAL_STEP_PREVOTE, Some(h1), || pv)
            .unwrap();
        wal.record_vote_before_send(cfg.height, 2, WAL_STEP_PRECOMMIT, Some(h1), || pc)
            .unwrap();

        let eng = BftEngine::new(my_nid, cfg, &wal);
        assert_eq!(eng.round, 2);
        assert!(
            eng.seen_prevotes
                .get(&2)
                .and_then(|m| m.get(&Some(h1)))
                .is_some_and(|w| w.contains_key(&my_nid))
        );
        assert!(
            eng.seen_precommits
                .get(&2)
                .and_then(|m| m.get(&Some(h1)))
                .is_some_and(|w| w.contains_key(&my_nid))
        );
    }

    #[test]
    fn bft_future_round_window_and_second_proposal_rejected() {
        let (kps, cfg) = make_witness_set(4);
        let mut wal = ConsensusWal::in_memory();
        let mut eng = BftEngine::new(cfg.witnesses[1], cfg.clone(), &wal);

        // Vote beyond +MAX_FUTURE_ROUND_WINDOW is dropped
        let far_vote = sign_vote(
            &cfg,
            &kps[0],
            MAX_FUTURE_ROUND_WINDOW + 1,
            WAL_STEP_PREVOTE,
            None,
        );
        let acts = eng.on_prevote(far_vote, &kps[1], &mut wal).unwrap();
        assert!(acts.is_empty());
        assert!(!eng.seen_prevotes.contains_key(&(MAX_FUTURE_ROUND_WINDOW + 1)));

        // First proposal in round 0 accepted; second distinct proposal in round 0 rejected without quorum backing
        let body = BlockBody::default();
        let hdr1 = make_header(&cfg, cfg.witnesses[0], 0, 100, &body);
        let hh1 = hdr1.header_hash();
        let p1 = sign_propose(&cfg, &kps[0], 0, hdr1, body.clone(), None);
        let acts1 = eng.on_propose(p1, &kps[1], &mut wal, |_, _| true).unwrap();
        assert!(acts1.iter().any(|a| matches!(a, BftAction::BroadcastPrevote(_))));

        let hdr2 = make_header(&cfg, cfg.witnesses[0], 0, 200, &body);
        let hh2 = hdr2.header_hash();
        assert_ne!(hh1, hh2);
        let p2 = sign_propose(&cfg, &kps[0], 0, hdr2, body, None);
        let acts2 = eng.on_propose(p2, &kps[1], &mut wal, |_, _| true).unwrap();
        assert!(acts2.is_empty());
        assert!(!eng.proposals.contains_key(&hh2));
    }

    #[test]
    fn bft_same_round_conflicting_prevote_qc_and_locked_qc_trigger_safety_halt() {
        let (kps, cfg) = make_witness_set(4);
        let body = BlockBody::default();
        let hdr_a = make_header(&cfg, cfg.witnesses[0], 0, 100, &body);
        let hh_a = hdr_a.header_hash();
        let hdr_b = make_header(&cfg, cfg.witnesses[0], 0, 200, &body);
        let hh_b = hdr_b.header_hash();

        // Case 1: same-round conflicting PrevoteQC via equivocating witnesses
        let mut wal = ConsensusWal::in_memory();
        let mut eng = BftEngine::new(cfg.witnesses[3], cfg.clone(), &wal);
        let prop_a = sign_propose(&cfg, &kps[0], 0, hdr_a.clone(), body.clone(), None);
        eng.on_propose(prop_a, &kps[3], &mut wal, |_, _| true).unwrap();
        for i in 0..3 {
            let v = sign_vote(&cfg, &kps[i], 0, WAL_STEP_PREVOTE, Some(hh_a));
            eng.on_prevote(v, &kps[3], &mut wal).unwrap();
        }
        assert_ne!(eng.step, BftStep::SafetyHalted);

        let mut saw_double_sign = false;
        let mut saw_halt = false;
        for i in 0..3 {
            let v = sign_vote(&cfg, &kps[i], 0, WAL_STEP_PREVOTE, Some(hh_b));
            let acts = eng.on_prevote(v, &kps[3], &mut wal).unwrap();
            for a in acts {
                if matches!(a, BftAction::EmitDoubleSign(_)) {
                    saw_double_sign = true;
                }
                if matches!(a, BftAction::SafetyHalt(_)) {
                    saw_halt = true;
                }
            }
        }
        assert!(saw_double_sign);
        assert!(saw_halt);
        assert_eq!(eng.step, BftStep::SafetyHalted);

        // Case 2: conflicting locked_qc at equal round against WAL lock -> SafetyHalt
        let mut wal2 = ConsensusWal::in_memory();
        let mut votes_a: Vec<(NodeId, AuthSig)> = (0..3)
            .map(|i| {
                let v = sign_vote(&cfg, &kps[i], 0, WAL_STEP_PREVOTE, Some(hh_a));
                (v.witness_id, v.sig)
            })
            .collect();
        votes_a.sort_by_key(|(nid, _)| *nid);
        let qc_a = PrevoteQc {
            locked_round: 0,
            header_hash: hh_a,
            votes: votes_a,
        };
        let prop_a0 = sign_propose(&cfg, &kps[0], 0, hdr_a, body.clone(), None);
        wal2.update_lock_monotonic(cfg.height, 0, hh_a, qc_a, prop_a0.encode_canonical())
            .unwrap();

        let mut eng2 = BftEngine::new(cfg.witnesses[3], cfg.clone(), &wal2);
        let mut votes_b: Vec<(NodeId, AuthSig)> = (0..3)
            .map(|i| {
                let v = sign_vote(&cfg, &kps[i], 0, WAL_STEP_PREVOTE, Some(hh_b));
                (v.witness_id, v.sig)
            })
            .collect();
        votes_b.sort_by_key(|(nid, _)| *nid);
        let qc_b = PrevoteQc {
            locked_round: 0,
            header_hash: hh_b,
            votes: votes_b,
        };
        let prop_b1 = sign_propose(&cfg, &kps[1], 1, hdr_b, body, Some(qc_b));
        let acts = eng2.on_propose(prop_b1, &kps[3], &mut wal2, |_, _| true).unwrap();
        assert!(acts.iter().any(|a| matches!(a, BftAction::SafetyHalt(_))));
        assert_eq!(eng2.step, BftStep::SafetyHalted);
    }

    #[test]
    fn bft_same_round_conflicting_finality_cert_and_retry_behavior() {
        let (kps, cfg) = make_witness_set(4);
        let body = BlockBody::default();
        let hdr_a = make_header(&cfg, cfg.witnesses[0], 0, 100, &body);
        let hh_a = hdr_a.header_hash();
        let hdr_b = make_header(&cfg, cfg.witnesses[0], 0, 200, &body);
        let hh_b = hdr_b.header_hash();

        let make_block = |hdr: BlockHeader, hh: Hash32| -> Block {
            let mut precommits: Vec<(NodeId, AuthSig)> = (0..3)
                .map(|i| {
                    let v = sign_vote(&cfg, &kps[i], 0, WAL_STEP_PRECOMMIT, Some(hh));
                    (v.witness_id, v.sig)
                })
                .collect();
            precommits.sort_by_key(|(nid, _)| *nid);
            Block {
                header: hdr,
                body: body.clone(),
                finality_cert: FinalityCert { round: 0, precommits },
            }
        };

        let blk_a = make_block(hdr_a, hh_a);
        let blk_b = make_block(hdr_b, hh_b);
        let wal = ConsensusWal::in_memory();
        let mut eng = BftEngine::new(cfg.witnesses[3], cfg, &wal);

        // Failing verify_block must NOT transition step to Finalized (F-03)
        assert!(eng.on_finalized_block(blk_a.clone(), |_, _| false).is_empty());
        assert_eq!(eng.step, BftStep::Propose);

        // Valid finalize transitions to Finalized; duplicate same hash is idempotent (no echo storm),
        // and `reset_uncommitted_finalization` cleanly allows retry after a transient commit failure (F-03).
        let first = eng.on_finalized_block(blk_a.clone(), |_, _| true);
        assert!(matches!(first.as_slice(), [BftAction::FinalizeBlock(_)]));
        assert_eq!(eng.step, BftStep::Finalized);
        assert!(eng.on_finalized_block(blk_a.clone(), |_, _| true).is_empty());
        eng.reset_uncommitted_finalization();
        assert_eq!(eng.step, BftStep::Propose);
        let retry = eng.on_finalized_block(blk_a, |_, _| true);
        assert!(matches!(retry.as_slice(), [BftAction::FinalizeBlock(_)]));

        // Conflicting FinalityCert at same height halts (F-11)
        let conflict = eng.on_finalized_block(blk_b, |_, _| true);
        assert!(matches!(conflict.as_slice(), [BftAction::SafetyHalt(_)]));
        assert_eq!(eng.step, BftStep::SafetyHalted);
    }

    #[test]
    fn bft_future_timestamp_guard_and_i64_max_rejection_r2a01() {
        let (kps, cfg) = make_witness_set(4);
        let body = BlockBody::default();
        let now_utc = 1_750_000_000u64;

        // Fresh proposal within +120s allowed on Mainnet/Testnet/Devnet
        let hdr_ok = make_header(&cfg, cfg.witnesses[0], 0, now_utc + 120, &body);
        let prop_ok = sign_propose(&cfg, &kps[0], 0, hdr_ok, body.clone(), None);
        assert!(propose_timestamp_within_wall_clock(Network::Mainnet, &prop_ok, now_utc));
        assert!(propose_timestamp_within_wall_clock(Network::Testnet, &prop_ok, now_utc));
        assert!(propose_timestamp_within_wall_clock(Network::Devnet, &prop_ok, now_utc));

        // Fresh proposal at +121s rejected on Mainnet/Testnet (SPEC-01 §4.2), allowed within +600s on Devnet
        let hdr_drift = make_header(&cfg, cfg.witnesses[0], 0, now_utc + 121, &body);
        let prop_drift = sign_propose(&cfg, &kps[0], 0, hdr_drift, body.clone(), None);
        assert!(!propose_timestamp_within_wall_clock(Network::Mainnet, &prop_drift, now_utc));
        assert!(!propose_timestamp_within_wall_clock(Network::Testnet, &prop_drift, now_utc));
        assert!(propose_timestamp_within_wall_clock(Network::Devnet, &prop_drift, now_utc));

        // Fresh proposal beyond +600s rejected on Devnet too
        let hdr_far = make_header(&cfg, cfg.witnesses[0], 0, now_utc + 601, &body);
        let prop_far = sign_propose(&cfg, &kps[0], 0, hdr_far, body.clone(), None);
        assert!(!propose_timestamp_within_wall_clock(Network::Devnet, &prop_far, now_utc));

        // Re-proposal with `locked_qc = Some(...)` bypasses local wall-clock drift (as long as <= i64::MAX)
        let hdr_re = make_header(&cfg, cfg.witnesses[0], 0, now_utc + 5_000, &body);
        let hh_re = hdr_re.header_hash();
        let qc_re = PrevoteQc {
            locked_round: 0,
            header_hash: hh_re,
            votes: Vec::new(),
        };
        let prop_re = sign_propose(&cfg, &kps[1], 1, hdr_re, body.clone(), Some(qc_re));
        assert!(propose_timestamp_within_wall_clock(Network::Mainnet, &prop_re, now_utc));

        // `timestamp_utc > i64::MAX as u64` rejected everywhere (including `precheck_propose_before_pulls` & `on_propose`)
        let hdr_ovf = make_header(&cfg, cfg.witnesses[0], 0, (i64::MAX as u64) + 1, &body);
        let prop_ovf = sign_propose(&cfg, &kps[0], 0, hdr_ovf, body, None);
        assert!(!propose_timestamp_within_wall_clock(Network::Devnet, &prop_ovf, now_utc));
        let mut wal = ConsensusWal::in_memory();
        let mut eng = BftEngine::new(cfg.witnesses[1], cfg, &wal);
        assert!(!eng.precheck_propose_before_pulls(&prop_ovf, 64, 4 * 1024 * 1024));
        assert!(eng.on_propose(prop_ovf, &kps[1], &mut wal, |_, _| true).unwrap().is_empty());
    }

    #[test]
    fn bft_want_proposal_rejects_non_witness_r2a08() {
        let (kps, cfg) = make_witness_set(4);
        let mut wal = ConsensusWal::in_memory();
        let mut eng = BftEngine::new(cfg.witnesses[1], cfg.clone(), &wal);
        let body = BlockBody::default();
        let hdr = make_header(&cfg, cfg.witnesses[0], 0, 100, &body);
        let hh = hdr.header_hash();
        let prop = sign_propose(&cfg, &kps[0], 0, hdr, body, None);
        eng.on_propose(prop, &kps[1], &mut wal, |_, _| true).unwrap();

        let req = WantProposal {
            block_height: cfg.height,
            round: 0,
            header_hash: hh,
        };
        // Current-height witness succeeds
        assert!(eng.on_want_proposal(cfg.witnesses[2], &req).is_some());
        // Non-witness is strictly rejected
        let outsider = [0xEE; 32];
        assert!(eng.on_want_proposal(outsider, &req).is_none());
    }

    #[test]
    fn bft_conflicting_locked_qc_ingests_votes_emits_double_sign_and_halts_r2a12() {
        let (kps, cfg) = make_witness_set(4);
        let body = BlockBody::default();
        let hdr_a = make_header(&cfg, cfg.witnesses[0], 0, 100, &body);
        let hh_a = hdr_a.header_hash();
        let hdr_b = make_header(&cfg, cfg.witnesses[0], 0, 200, &body);
        let hh_b = hdr_b.header_hash();

        let mut votes_a: Vec<(NodeId, AuthSig)> = (0..3)
            .map(|i| {
                let v = sign_vote(&cfg, &kps[i], 0, WAL_STEP_PREVOTE, Some(hh_a));
                (v.witness_id, v.sig)
            })
            .collect();
        votes_a.sort_by_key(|(nid, _)| *nid);
        let qc_a = PrevoteQc {
            locked_round: 0,
            header_hash: hh_a,
            votes: votes_a,
        };

        let mut votes_b: Vec<(NodeId, AuthSig)> = (0..3)
            .map(|i| {
                let v = sign_vote(&cfg, &kps[i], 0, WAL_STEP_PREVOTE, Some(hh_b));
                (v.witness_id, v.sig)
            })
            .collect();
        votes_b.sort_by_key(|(nid, _)| *nid);
        let qc_b = PrevoteQc {
            locked_round: 0,
            header_hash: hh_b,
            votes: votes_b,
        };

        // Witness 3 starts with EMPTY WAL and NO prior direct prevotes.
        // Even if `prop_a` fails `verify_block` (so WAL never locks!), `qc_a` votes are recorded in
        // `seen_prevotes[0]`, so when `prop_b` arrives with conflicting `qc_b` at `locked_round = 0`,
        // `on_propose` emits `EmitDoubleSign` reports AND triggers `SafetyHalted`!
        let mut wal = ConsensusWal::in_memory();
        let mut eng = BftEngine::new(cfg.witnesses[3], cfg.clone(), &wal);
        let prop_a1 = sign_propose(&cfg, &kps[1], 1, hdr_a, body.clone(), Some(qc_a));
        let acts1 = eng.on_propose(prop_a1, &kps[3], &mut wal, |_, _| false).unwrap();
        assert!(acts1.is_empty());
        assert!(wal.get_lock(cfg.height).is_none());
        assert!(eng.has_quorum_qc_backing(&hh_a));

        let prop_b2 = sign_propose(&cfg, &kps[2], 2, hdr_b, body, Some(qc_b));
        let acts2 = eng.on_propose(prop_b2, &kps[3], &mut wal, |_, _| true).unwrap();
        let ds_count = acts2
            .iter()
            .filter(|a| matches!(a, BftAction::EmitDoubleSign(_)))
            .count();
        assert_eq!(ds_count, 3, "all 3 equivocating witnesses in locked_qc must emit 0x66");
        assert!(acts2.iter().any(|a| matches!(a, BftAction::SafetyHalt(_))));
        assert_eq!(eng.step, BftStep::SafetyHalted);
    }
}
