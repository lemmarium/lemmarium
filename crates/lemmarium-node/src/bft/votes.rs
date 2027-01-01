//! BFT vote ingestion (`PREVOTE` / `PRECOMMIT`), round timeouts, `f + 1` fast-forward,
//! quorum formation, peer prevote relay, WAL vote signing, and `0x66` double-sign reporting.

use std::collections::{BTreeMap, BTreeSet};

use lemmarium_crypto::{AuthKeypair, AuthSig, Hash32, NodeId, verify_auth_sig};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::consensus::double_sign_header_lt;
use lemmarium_protocol::types::{
    Block, DoubleSignReport, FinalityCert, PrevoteQc, Vote, WantProposal,
};

use crate::wal::{ConsensusWal, WAL_STEP_PRECOMMIT, WAL_STEP_PREVOTE, WalError};

use super::{
    BftAction, BftEngine, BftStep, MAX_FUTURE_ROUND_WINDOW, MAX_RETAINED_PAST_ROUNDS,
};

impl BftEngine {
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
        if fast_forwarded {
            self.prune_stale_vote_rounds(wal);
        }

        if self.is_vote_round_in_window(r, wal, false) {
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
        if fast_forwarded {
            self.prune_stale_vote_rounds(wal);
        }

        if self.is_vote_round_in_window(r, wal, true) {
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
            self.prune_stale_vote_rounds(wal);
            self.replay_cached_round_events(keypair, wal, &mut actions)?;
        }
        Ok(actions)
    }

    fn is_vote_round_in_window(&self, r: u32, wal: &ConsensusWal, is_precommit: bool) -> bool {
        if r > self.round.saturating_add(MAX_FUTURE_ROUND_WINDOW) {
            return false;
        }
        let min_keep = self.round.saturating_sub(MAX_RETAINED_PAST_ROUNDS);
        if r >= min_keep {
            return true;
        }
        if wal
            .get_lock(self.cfg.height)
            .is_some_and(|l| l.locked_round == r)
            || self
                .pending_finality
                .as_ref()
                .is_some_and(|(pf_r, _, _)| *pf_r == r)
            || self
                .last_finalized_cert
                .as_ref()
                .is_some_and(|(fin_r, _, _)| *fin_r == r)
        {
            return true;
        }
        if is_precommit {
            self.seen_precommits.contains_key(&r)
        } else {
            self.seen_prevotes.contains_key(&r)
        }
    }

    /// Prune ancient in-memory prevote/precommit rounds far behind `self.round` (`I5`),
    /// preserving the recent rounds window (`>= self.round.saturating_sub(16)`), the WAL-locked
    /// round, finality-relevant rounds, and the highest `PrevoteQC` round.
    pub(super) fn prune_stale_vote_rounds(&mut self, wal: &ConsensusWal) {
        let min_keep = self.round.saturating_sub(MAX_RETAINED_PAST_ROUNDS);
        if min_keep == 0 {
            return;
        }
        let locked_round = wal.get_lock(self.cfg.height).map(|l| l.locked_round);
        let pf_round = self.pending_finality.as_ref().map(|(r, _, _)| *r);
        let fin_round = self.last_finalized_cert.as_ref().map(|(r, _, _)| *r);
        let quorum = self.cfg.quorum;
        let highest_pv_qc_round = self.seen_prevotes.iter().rev().find_map(|(&r, by_h)| {
            by_h.iter()
                .any(|(h_opt, by_w)| h_opt.is_some() && by_w.len() >= quorum)
                .then_some(r)
        });

        let keep_prevote_round = |r: u32| -> bool {
            r >= min_keep
                || locked_round == Some(r)
                || pf_round == Some(r)
                || fin_round == Some(r)
                || highest_pv_qc_round == Some(r)
        };

        self.seen_prevotes.retain(|&r, _| keep_prevote_round(r));
        self.prevotes_by_witness
            .retain(|&(r, _), _| keep_prevote_round(r));

        let mut kept_pc_rounds = BTreeSet::new();
        self.seen_precommits.retain(|&r, by_h| {
            let keep = r >= min_keep
                || locked_round == Some(r)
                || pf_round == Some(r)
                || fin_round == Some(r)
                || by_h
                    .iter()
                    .any(|(h_opt, by_w)| h_opt.is_some() && by_w.len() >= quorum);
            if keep {
                kept_pc_rounds.insert(r);
            }
            keep
        });
        self.precommits_by_witness
            .retain(|&(r, _), _| kept_pc_rounds.contains(&r));

        self.early_requested_proposals
            .retain(|&(r, _)| keep_prevote_round(r));
        self.prevote_qc_requested
            .retain(|&(r, _), _| keep_prevote_round(r));
        self.finality_requested
            .retain(|&(r, _), _| kept_pc_rounds.contains(&r) || pf_round == Some(r));
        self.reported_double_signs
            .retain(|&(_, r, _)| keep_prevote_round(r) || kept_pc_rounds.contains(&r));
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
            self.last_finalized_cert = Some((r, hh, fc.clone()));
            self.finality_observed = true;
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
                Some((pf_r, _, pf_fc)) => {
                    if r == *pf_r && fc.precommits.len() > pf_fc.precommits.len() {
                        *pf_fc = fc;
                    }
                }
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

    /// Tendermint `f + 1 = W - Q(W) + 1` round-skip quorum:
    /// strictly greater than `f` (Byzantine nodes alone can never force a jump),
    /// yet `<= W - f - 1` so even with `f` silent/Byzantine nodes + 1 lagging honest node,
    /// the remaining honest witnesses always pull the lagging witness into round sync!
    #[inline]
    pub(super) fn round_skip_threshold(&self) -> usize {
        self.cfg
            .witnesses
            .len()
            .saturating_sub(self.cfg.quorum)
            .saturating_add(1)
            .max(1)
    }

    pub(super) fn check_prevote_quorum_at_round(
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

    pub(super) fn try_complete_prevote_qc_for_hash(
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

    pub(super) fn sign_vote_wal(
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

    pub(super) fn make_double_sign_report(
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
