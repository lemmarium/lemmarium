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

/// Deterministic Tendermint-Lite BFT state machine for one witness node at a single height.
pub struct BftEngine {
    pub node_id: NodeId,
    pub cfg: BftHeightConfig,
    pub round: u32,
    pub step: BftStep,
    pub proposals: BTreeMap<Hash32, BlockPropose>,
    pub proposals_by_round: BTreeMap<u32, Hash32>,
    pub seen_prevotes: BTreeMap<u32, BTreeMap<NodeId, Vote>>,
    pub seen_precommits: BTreeMap<u32, BTreeMap<NodeId, Vote>>,
    pub finalized_hash: Option<Hash32>,
    early_requested_proposals: BTreeSet<(u32, Hash32)>,
    requested_proposals: BTreeSet<(u32, Hash32)>,
    reported_double_signs: BTreeSet<(NodeId, u32, u8)>,
}

impl BftEngine {
    pub fn new(node_id: NodeId, cfg: BftHeightConfig, wal: &ConsensusWal) -> Self {
        assert!(!cfg.witnesses.is_empty(), "BftEngine requires non-empty witness set");
        assert!(cfg.quorum >= 1 && cfg.quorum <= cfg.witnesses.len(), "invalid BFT quorum");
        let mut proposals = BTreeMap::new();
        let mut proposals_by_round = BTreeMap::new();
        let mut round = 0u32;
        if let Some(lock) = wal.get_lock(cfg.height) {
            if let Ok(prop) = lock.decode_propose() {
                proposals_by_round.entry(prop.round).or_insert(lock.locked_hash);
                proposals.insert(lock.locked_hash, prop);
            }
            round = lock.locked_round;
        }
        // Resume at highest round where we already signed a vote in WAL
        for v in wal.signed_votes_for_height(cfg.height) {
            if v.round > round {
                round = v.round;
            }
        }
        Self {
            node_id,
            cfg,
            round,
            step: BftStep::Propose,
            proposals,
            proposals_by_round,
            seen_prevotes: BTreeMap::new(),
            seen_precommits: BTreeMap::new(),
            finalized_hash: None,
            early_requested_proposals: BTreeSet::new(),
            requested_proposals: BTreeSet::new(),
            reported_double_signs: BTreeSet::new(),
        }
    }

    pub fn is_witness(&self) -> bool {
        self.cfg.witnesses.contains(&self.node_id)
    }

    pub fn proposer_for_round(&self, round: u32) -> NodeId {
        self.cfg.witnesses[(round as usize) % self.cfg.witnesses.len()]
    }

    /// Re-emit any already-signed WAL votes for `self.round` after crash recovery (idempotent!).
    pub fn replay_wal_votes_for_current_round(&self, wal: &ConsensusWal) -> Vec<BftAction> {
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
        if self.proposer_for_round(self.round) != self.node_id {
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
        if propose.sender_id != self.proposer_for_round(propose.round) {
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
        } else if propose.header.orig_round != propose.round {
            return Ok(Vec::new());
        }

        // Full 8-phase execution verification
        if !verify_block(&propose.header, &propose.body) {
            return Ok(Vec::new());
        }

        self.proposals.insert(hh, propose.clone());
        self.proposals_by_round.entry(propose.round).or_insert(hh);
        let mut actions = Vec::new();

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
        let Some(pk) = self.cfg.witness_pubkeys.get(&vote.witness_id) else {
            return Ok(Vec::new());
        };
        let digest = vote.prevote_digest(self.cfg.network, &self.cfg.chain_context_hash);
        if verify_auth_sig(pk, &digest, &vote.sig, &self.cfg.enabled_sig_algs).is_err() {
            return Ok(Vec::new());
        }

        let mut actions = Vec::new();
        let r = vote.round;
        let existing_prev = self
            .seen_prevotes
            .get(&r)
            .and_then(|m| m.get(&vote.witness_id))
            .cloned();
        if let Some(prev) = existing_prev {
            if prev.header_hash_opt != vote.header_hash_opt
                && let Some(ds) = self.make_double_sign_report(WAL_STEP_PREVOTE, &prev, &vote, keypair)
            {
                actions.push(BftAction::EmitDoubleSign(ds));
            }
            return Ok(actions);
        }
        self.seen_prevotes
            .entry(r)
            .or_default()
            .insert(vote.witness_id, vote.clone());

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

    /// Process an incoming `0x65 WANT_PROPOSAL` request.
    pub fn on_want_proposal(&self, from_witness: NodeId, req: &WantProposal) -> Option<BftAction> {
        if req.block_height != self.cfg.height {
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
        let Some(pk) = self.cfg.witness_pubkeys.get(&vote.witness_id) else {
            return Ok(Vec::new());
        };
        let digest = vote.precommit_digest(self.cfg.network, &self.cfg.chain_context_hash);
        if verify_auth_sig(pk, &digest, &vote.sig, &self.cfg.enabled_sig_algs).is_err() {
            return Ok(Vec::new());
        }

        let mut actions = Vec::new();
        let r = vote.round;
        let existing_prev = self
            .seen_precommits
            .get(&r)
            .and_then(|m| m.get(&vote.witness_id))
            .cloned();
        if let Some(prev) = existing_prev {
            if prev.header_hash_opt != vote.header_hash_opt
                && let Some(ds) =
                    self.make_double_sign_report(WAL_STEP_PRECOMMIT, &prev, &vote, keypair)
            {
                actions.push(BftAction::EmitDoubleSign(ds));
            }
            return Ok(actions);
        }
        self.seen_precommits
            .entry(r)
            .or_default()
            .insert(vote.witness_id, vote.clone());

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
                .into_iter()
                .flat_map(|m| m.values())
                .filter(|v| v.header_hash_opt == Some(hh))
                .map(|v| (v.witness_id, v.sig.clone()))
                .collect();

            if matching.len() >= self.cfg.quorum {
                if let Some(prev_fin) = self.finalized_hash {
                    if prev_fin != hh {
                        self.step = BftStep::SafetyHalted;
                        actions.push(BftAction::SafetyHalt("conflicting FinalityCert at same height"));
                        return Ok(actions);
                    }
                    // Idempotent duplicate finality cert for same hash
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
        if self.step != BftStep::Finalized && self.round < u32::MAX {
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
        if self.step == BftStep::SafetyHalted {
            return Vec::new();
        }
        if block.header.block_height != self.cfg.height {
            return Vec::new();
        }
        if block.header.orig_round > block.finality_cert.round {
            return Vec::new();
        }
        if block.header.body_hash != block.body.body_hash() {
            return Vec::new();
        }
        if block.finality_cert.precommits.len() < self.cfg.quorum {
            return Vec::new();
        }
        let hh = block.header.header_hash();
        let mut prev_nid: Option<NodeId> = None;
        for (nid, sig) in &block.finality_cert.precommits {
            if let Some(p) = prev_nid
                && p >= *nid
            {
                return Vec::new();
            }
            prev_nid = Some(*nid);
            let Some(pk) = self.cfg.witness_pubkeys.get(nid) else {
                return Vec::new();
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
                return Vec::new();
            }
        }

        if let Some(prev_fin) = self.finalized_hash {
            if prev_fin != hh {
                self.step = BftStep::SafetyHalted;
                return vec![BftAction::SafetyHalt("conflicting FinalityCert at same height")];
            }
            return Vec::new();
        }

        if !verify_block(&block.header, &block.body) {
            return Vec::new();
        }
        self.finalized_hash = Some(hh);
        self.step = BftStep::Finalized;
        vec![BftAction::FinalizeBlock(block)]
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
            .flat_map(|m| m.values())
            .filter_map(|v| v.header_hash_opt)
            .collect::<BTreeSet<_>>()
            .into_iter()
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
        if let Some(m) = self.seen_prevotes.get(&r) {
            set.extend(m.keys().copied());
        }
        if let Some(m) = self.seen_precommits.get(&r) {
            set.extend(m.keys().copied());
        }
        set.len()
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
            .into_iter()
            .flat_map(|m| m.values())
            .filter(|v| v.header_hash_opt == Some(hh))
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
        let other_quorum_exists = self
            .seen_prevotes
            .get(&r)
            .into_iter()
            .flat_map(|m| m.values())
            .filter_map(|v| v.header_hash_opt)
            .filter(|&other_h| other_h != hh)
            .any(|other_h| {
                self.seen_prevotes[&r]
                    .values()
                    .filter(|v| v.header_hash_opt == Some(other_h))
                    .count()
                    >= self.cfg.quorum
            });
        if other_quorum_exists {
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
        }
        // Also check if a FinalityCert was waiting on this proposal
        let pc_rounds: Vec<u32> = self.seen_precommits.keys().copied().collect();
        for r in pc_rounds {
            let matching: Vec<(NodeId, lemmarium_crypto::AuthSig)> = self
                .seen_precommits
                .get(&r)
                .into_iter()
                .flat_map(|m| m.values())
                .filter(|v| v.header_hash_opt == Some(hh))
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
