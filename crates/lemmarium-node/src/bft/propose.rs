//! BFT proposal construction, admission, bounded cache eviction, `0x65` pull handling,
//! finalized block ingestion, and cached round replay.

use std::collections::{BTreeMap, BTreeSet};

use lemmarium_crypto::{AuthKeypair, AuthSig, Hash32, NodeId, verify_auth_sig};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::types::{
    Block, BlockBody, BlockHeader, BlockPropose, ProposeEvidence, Vote, WantProposal,
};

use crate::wal::{ConsensusWal, WAL_STEP_PREVOTE, WalError};

use super::{
    BftAction, BftEngine, BftStep, MAX_CACHED_PROPOSALS_PER_HEIGHT, MAX_FUTURE_ROUND_WINDOW,
    MAX_PROPOSAL_CACHE_BYTES,
};

impl BftEngine {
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

            // #35: If we already prevoted in `self.round` (e.g. `PREVOTE(NIL)` on round timeout),
            // never build a conflicting candidate in `self.round`.
            if let Some(pv) = wal.get_vote(self.cfg.height, self.round, WAL_STEP_PREVOTE)
                && pv.voted_hash_opt != Some(lock.locked_hash)
            {
                return Ok(Vec::new());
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

        // #35: No WAL lock — if we ALREADY prevoted in `self.round` (e.g. timeout `PREVOTE(NIL)`),
        // NEVER build a fresh conflicting candidate!
        if wal
            .get_vote(self.cfg.height, self.round, WAL_STEP_PREVOTE)
            .is_some()
        {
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
            let prop_bytes = propose.encode_canonical().len();
            self.admit_proposal_bounded(hh, propose.clone(), prop_bytes, true, true, wal);
            self.last_finalized_cert = Some((pf_round, hh, pf_cert.clone()));
            self.finality_observed = true;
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

        // #02 / I4: If cache is full (`>= 64` entries or `> MAX_PROPOSAL_CACHE_BYTES`) and this is
        // neither current-round nor quorum-backed and no unprotected proposal can be evicted,
        // reject BEFORE running expensive `verify_block`.
        let prop_bytes = propose.encode_canonical().len();
        let is_cached = self.proposals.contains_key(&hh);
        let over_count = !is_cached && self.proposals.len() >= MAX_CACHED_PROPOSALS_PER_HEIGHT;
        let over_bytes = !is_cached
            && self.proposal_cache_bytes.saturating_add(prop_bytes) > MAX_PROPOSAL_CACHE_BYTES;
        if (over_count || over_bytes)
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

        // #02 / I4: Evict oldest unprotected proposals to enforce both count and total byte caps!
        if !self.admit_proposal_bounded(hh, propose.clone(), prop_bytes, quorum_backed, false, wal)
        {
            return Ok(actions);
        }

        // Check if any already-seen >= Q(W) prevotes (including late 0x65 pull!) can now update lock
        self.try_complete_prevote_qc_for_hash(hh, keypair, wal, &mut actions)?;

        // Vote PREVOTE if this proposal is for `self.round` and we are a witness who hasn't prevoted yet
        // (and not awaiting pending finality!).
        if propose.round == self.round && !self.is_awaiting_finality() {
            self.maybe_prevote_for_proposal(hh, &propose, keypair, wal, &mut actions)?;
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
        self.on_preverified_finalized_block_inner(block, verify_block)
    }

    /// Same as [`Self::on_finalized_block`] when the caller has already verified
    /// `self.verify_finality_cert_only(&block)` at the exact same `self.cfg.height` (e.g. during
    /// `0x74/0x75` block sync precheck), avoiding duplicate `Q(W)` ML-DSA-44 signature checks
    /// while preserving 100% of same-height conflicting-finality `SafetyHalted` guards.
    pub(crate) fn on_preverified_finalized_block<V>(
        &mut self,
        block: Block,
        verify_block: V,
    ) -> Vec<BftAction>
    where
        V: FnOnce(&BlockHeader, &BlockBody) -> bool,
    {
        if self.step == BftStep::SafetyHalted || block.header.block_height != self.cfg.height {
            return Vec::new();
        }
        self.on_preverified_finalized_block_inner(block, verify_block)
    }

    fn on_preverified_finalized_block_inner<V>(
        &mut self,
        block: Block,
        verify_block: V,
    ) -> Vec<BftAction>
    where
        V: FnOnce(&BlockHeader, &BlockBody) -> bool,
    {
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
        self.last_finalized_cert =
            Some((block.finality_cert.round, hh, block.finality_cert.clone()));
        self.finality_observed = true;
        self.pending_finality = None;
        self.finalized_hash = Some(hh);
        self.step = BftStep::Finalized;
        vec![BftAction::FinalizeBlock(block)]
    }

    fn find_oldest_evictable_proposal(&self, wal: &ConsensusWal) -> Option<Hash32> {
        let locked_hash = wal.get_lock(self.cfg.height).map(|l| l.locked_hash);
        let pending_fin_hash = self.pending_finality.as_ref().map(|(_, h, _)| *h);
        let last_fin_hash = self.last_finalized_cert.as_ref().map(|(_, h, _)| *h);
        let current_round_hash = self.proposals_by_round.get(&self.round).copied();
        self.proposals
            .iter()
            .filter(|(cand_hh, prop)| {
                let cand_hh = **cand_hh;
                // I4: Protect ONLY WAL-locked, current-round, and pending/observed finality
                // proposals from eviction — NEVER permanently exempt stale `f + 1` prevoted entries!
                prop.round != self.round
                    && current_round_hash != Some(cand_hh)
                    && locked_hash != Some(cand_hh)
                    && pending_fin_hash != Some(cand_hh)
                    && last_fin_hash != Some(cand_hh)
            })
            .min_by_key(|(cand_hh, prop)| (prop.round, **cand_hh))
            .map(|(cand_hh, _)| *cand_hh)
    }

    fn has_evictable_proposal(&self, wal: &ConsensusWal) -> bool {
        self.find_oldest_evictable_proposal(wal).is_some()
    }

    fn remove_cached_proposal(&mut self, victim: &Hash32) {
        self.proposals.remove(victim);
        if let Some(sz) = self.proposal_sizes.remove(victim) {
            self.proposal_cache_bytes = self.proposal_cache_bytes.saturating_sub(sz);
        }
        self.proposals_by_round.retain(|_, h| h != victim);
    }

    fn admit_proposal_bounded(
        &mut self,
        hh: Hash32,
        propose: BlockPropose,
        prop_bytes: usize,
        quorum_backed: bool,
        is_pending_finality: bool,
        wal: &ConsensusWal,
    ) -> bool {
        let prop_round = propose.round;
        let is_essential = is_pending_finality || quorum_backed || prop_round == self.round;
        if let Some(&old_bytes) = self.proposal_sizes.get(&hh) {
            let delta = prop_bytes.saturating_sub(old_bytes);
            if delta > 0 {
                while self.proposal_cache_bytes.saturating_add(delta) > MAX_PROPOSAL_CACHE_BYTES {
                    let Some(victim) = self.find_oldest_evictable_proposal(wal) else {
                        break;
                    };
                    if victim == hh {
                        break;
                    }
                    self.remove_cached_proposal(&victim);
                }
            }
            if !is_essential
                && self.proposal_cache_bytes.saturating_add(delta) > MAX_PROPOSAL_CACHE_BYTES
            {
                return false;
            }
            self.proposal_cache_bytes = self
                .proposal_cache_bytes
                .saturating_sub(old_bytes)
                .saturating_add(prop_bytes);
            self.proposal_sizes.insert(hh, prop_bytes);
            self.proposals.insert(hh, propose);
        } else {
            while self.proposals.len() >= MAX_CACHED_PROPOSALS_PER_HEIGHT
                || self.proposal_cache_bytes.saturating_add(prop_bytes) > MAX_PROPOSAL_CACHE_BYTES
            {
                let Some(victim) = self.find_oldest_evictable_proposal(wal) else {
                    break;
                };
                self.remove_cached_proposal(&victim);
            }
            if !is_essential
                && (self.proposals.len() >= MAX_CACHED_PROPOSALS_PER_HEIGHT
                    || self.proposal_cache_bytes.saturating_add(prop_bytes)
                        > MAX_PROPOSAL_CACHE_BYTES)
            {
                return false;
            }
            self.proposals.insert(hh, propose);
            self.proposal_sizes.insert(hh, prop_bytes);
            self.proposal_cache_bytes = self.proposal_cache_bytes.saturating_add(prop_bytes);
        }
        if quorum_backed {
            self.proposals_by_round.insert(prop_round, hh);
        } else {
            self.proposals_by_round.entry(prop_round).or_insert(hh);
        }
        true
    }

    pub(super) fn emit_expandable_proposal_request(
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

    pub(super) fn replay_cached_round_events(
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
}
