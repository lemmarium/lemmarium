//! BFT proposal, `PrevoteQC`, `FinalityCert`, proposer-schedule, and quorum verification helpers.

use lemmarium_crypto::{Hash32, NodeId, verify_auth_sig};
use lemmarium_protocol::cbor::CanonicalCbor;
use lemmarium_protocol::types::{Block, BlockPropose, FinalityCert, Network, PrevoteQc, Vote};

use super::{
    BftEngine, BftHeightConfig, BftStep, MAX_FUTURE_ROUND_WINDOW,
    MAX_PROPOSE_FUTURE_DRIFT_DEVNET_SECS, MAX_PROPOSE_FUTURE_DRIFT_PROD_SECS,
};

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

impl BftEngine {
    pub fn proposer_for_round_opt(&self, round: u32) -> Option<NodeId> {
        Self::proposer_for_round_cfg(&self.cfg, round)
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

    fn proposer_for_round_cfg(cfg: &BftHeightConfig, round: u32) -> Option<NodeId> {
        if cfg.witnesses.is_empty() {
            return None;
        }
        Some(cfg.witnesses[(round as usize) % cfg.witnesses.len()])
    }

    pub(super) fn validate_propose_precheck_with_cfg(
        cfg: &BftHeightConfig,
        propose: &BlockPropose,
    ) -> bool {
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

    pub(super) fn verify_prevote_qc_with_cfg(cfg: &BftHeightConfig, qc: &PrevoteQc) -> bool {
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

    pub(super) fn verify_finality_cert_fields(
        cfg: &BftHeightConfig,
        hh: Hash32,
        fc: &FinalityCert,
    ) -> bool {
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

    pub(super) fn has_other_prevote_quorum(&self, r: u32, hh: Hash32) -> bool {
        self.seen_prevotes.get(&r).is_some_and(|by_h| {
            by_h.iter().any(|(&h_opt, by_w)| {
                h_opt.is_some_and(|o| o != hh) && by_w.len() >= self.cfg.quorum
            })
        })
    }

    pub(super) fn has_other_precommit_quorum(&self, hh: Hash32) -> bool {
        self.seen_precommits.values().any(|by_h| {
            by_h.iter().any(|(&h_opt, by_w)| {
                h_opt.is_some_and(|o| o != hh) && by_w.len() >= self.cfg.quorum
            })
        })
    }

    pub(super) fn has_quorum_backing_for_hash(&self, hh: &Hash32) -> bool {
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

    pub(super) fn verify_prevote_qc(&self, qc: &PrevoteQc) -> bool {
        Self::verify_prevote_qc_with_cfg(&self.cfg, qc)
    }
}
