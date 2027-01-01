//! `BftEngine` startup WAL recovery, replay helpers, pending-finality pull management,
//! safety-halt transitions, and state accessors.

use std::collections::{BTreeMap, BTreeSet};

use lemmarium_crypto::{AuthSig, Hash32, NodeId, verify_auth_sig};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::types::{FinalityCert, Vote, WantProposal};

use crate::wal::{ConsensusWal, WAL_STEP_PRECOMMIT, WAL_STEP_PREVOTE};

use super::{BftAction, BftEngine, BftHeightConfig, BftStep, RoundVoteMap};

impl BftEngine {
    pub fn new(node_id: NodeId, cfg: BftHeightConfig, wal: &ConsensusWal) -> Self {
        let valid_quorum = !cfg.witnesses.is_empty()
            && cfg.quorum >= 1
            && cfg.quorum <= cfg.witnesses.len();
        let mut proposals = BTreeMap::new();
        let mut proposals_by_round = BTreeMap::new();
        let mut proposal_sizes = BTreeMap::new();
        let mut proposal_cache_bytes = 0usize;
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
                let sz = lock.locked_propose_cbor.len();
                proposals.insert(lock.locked_hash, prop);
                proposal_sizes.insert(lock.locked_hash, sz);
                proposal_cache_bytes = proposal_cache_bytes.saturating_add(sz);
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
                    if let std::collections::btree_map::Entry::Vacant(e) =
                        proposals.entry(p_entry.proposal_hash)
                    {
                        let sz = p_entry.propose_cbor.len();
                        e.insert(prop.clone());
                        proposal_sizes.insert(p_entry.proposal_hash, sz);
                        proposal_cache_bytes = proposal_cache_bytes.saturating_add(sz);
                    }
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
            proposal_sizes,
            proposal_cache_bytes,
            last_finalized_cert: None,
            finality_observed: false,
        }
    }

    pub fn is_witness(&self) -> bool {
        self.cfg.witnesses.contains(&self.node_id)
    }

    /// Total serialized bytes currently held in `self.proposals` (`I4`).
    pub fn proposal_cache_bytes(&self) -> usize {
        self.proposal_cache_bytes
    }

    /// Returns `true` iff `>= Q(W)` non-nil precommits have already been collected for a block
    /// whose payload has not yet been committed (`#36`, `I6`). While true, this witness MUST NOT
    /// sign any further `PREVOTE` or `PRECOMMIT` (including `NIL`) or propose new candidates.
    pub fn is_awaiting_finality(&self) -> bool {
        (self.pending_finality.is_some() || self.finality_observed)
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
        if !self.finality_observed && self.proposals.contains_key(hh) {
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

    /// Roll back an uncommitted `BftStep::Finalized` transition (e.g., if `commit_block_atomic`
    /// fails transiently after `on_finalized_block` returned `FinalizeBlock`, `F-03`, `I6`).
    ///
    /// Retains/rebuilds `pending_finality` and transitions to `BftStep::Precommit` with
    /// `finality_observed = true` so `is_awaiting_finality()` stays `true`, round timeouts NEVER
    /// sign `PREVOTE(NIL)`/`PRECOMMIT(NIL)`, and `retry_pending_finality_request()` keeps retrying!
    pub fn reset_uncommitted_finalization(&mut self) {
        if self.step == BftStep::Finalized {
            let restored_pf = self.last_finalized_cert.clone().or_else(|| {
                let hh = self.finalized_hash?;
                self.seen_precommits.iter().rev().find_map(|(&r, by_h)| {
                    let by_w = by_h.get(&Some(hh))?;
                    if by_w.len() >= self.cfg.quorum {
                        let mut precommits: Vec<(NodeId, AuthSig)> = by_w
                            .values()
                            .map(|v| (v.witness_id, v.sig.clone()))
                            .collect();
                        precommits.sort_by_key(|(nid, _)| *nid);
                        Some((
                            r,
                            hh,
                            FinalityCert {
                                round: r,
                                precommits,
                            },
                        ))
                    } else {
                        None
                    }
                })
            });
            self.finalized_hash = None;
            if let Some((pf_r, pf_h, pf_fc)) = restored_pf {
                self.finality_requested.remove(&(pf_r, pf_h));
                self.pending_finality = Some((pf_r, pf_h, pf_fc));
            }
            self.finality_observed = true;
            self.step = BftStep::Precommit;
        }
    }

    pub(super) fn enter_safety_halt(
        &mut self,
        detailed_reason: impl Into<String>,
        action_msg: &'static str,
    ) -> BftAction {
        self.step = BftStep::SafetyHalted;
        self.safety_halt_reason = Some(detailed_reason.into());
        BftAction::SafetyHalt(action_msg)
    }
}
