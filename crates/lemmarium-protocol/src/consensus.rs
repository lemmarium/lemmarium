//! Consensus, Scheme A2 1D VRF Top-K selection, BFT thresholds, Phase 6c 4-seat guard,
//! unified `u64` 64-slot sliding window, blind `0x04` LIP tally, `0x66` double-sign ordering,
//! Tendermint-Lite WAL lock discipline, and `0x02` unbonding state machine (`Pilot 1a`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use lemmarium_crypto::{AuthPubKey, Hash32, NodeId, WalletId, sha256};

use crate::cbor::{CborValue, encode_cbor};
use crate::types::Lemma;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsensusError {
    SequenceOutOfWindow { base_seq: u64, seq: u64 },
    DuplicateSequence(u64),
    InvalidSampleK(usize),
    WalNilResignForbidden,
    WalConflictingPrevoteWithoutHigherQc,
    FirstSpendMissingPubKey,
    PubKeyDoesNotMatchWalletId,
    CachedPubKeyMismatch,
}

impl fmt::Display for ConsensusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for ConsensusError {}

// ---------------------------------------------------------------------------
// 1. Scheme A2 1D VRF Top-K Selection (`SPEC-01 §6.3`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VrfCandidate<ID> {
    pub id: ID,
    pub tier_priority: u8,
    pub sub_tier: u64,
}

/// Generic 1D VRF Top-K selection over `NodeId` (`[seed_tag, seed_args, node_id]`).
/// Strict total order `(tier_priority ASC, sub_tier ASC, score ASC, id ASC)`.
pub fn select_vrf_top_k_nodes(
    candidates: &[VrfCandidate<NodeId>],
    seed_tag: &str,
    seed_args: CborValue,
    limit: usize,
) -> Vec<NodeId> {
    let mut scored: Vec<(u8, u64, Hash32, NodeId)> = candidates
        .iter()
        .map(|c| {
            let score = sha256(&encode_cbor(&CborValue::Array(vec![
                CborValue::text(seed_tag),
                seed_args.clone(),
                CborValue::hash32(&c.id),
            ])));
            (c.tier_priority, c.sub_tier, score, c.id)
        })
        .collect();
    scored.sort();
    scored.into_iter().take(limit).map(|x| x.3).collect()
}

/// String-ID variant used by `golden_vectors.json` VRF permutation tests.
pub fn select_vrf_top_k_str(
    candidates: &[VrfCandidate<String>],
    seed_tag: &str,
    seed_args: CborValue,
    limit: usize,
) -> Vec<String> {
    let mut scored: Vec<(u8, u64, Hash32, String)> = candidates
        .iter()
        .map(|c| {
            let score = sha256(&encode_cbor(&CborValue::Array(vec![
                CborValue::text(seed_tag),
                seed_args.clone(),
                CborValue::text(c.id.clone()),
            ])));
            (c.tier_priority, c.sub_tier, score, c.id.clone())
        })
        .collect();
    scored.sort();
    scored.into_iter().take(limit).map(|x| x.3).collect()
}

/// Option C capped VRF archive DA reward sampling (`SPEC-01 §6.3 #5`).
/// - `M <= K`: fast path returning all `active_archives` sorted ascending by `NodeId`.
/// - `M > K`: flat equal-weight VRF Top-K via `LMR_SEL_ARCH_REWARD_V1([h, next_block_seed], node_id)`.
pub fn select_archive_reward_recipients(
    active_archives: &[NodeId],
    next_block_seed: &Hash32,
    block_height: u64,
    sample_k: usize,
) -> Result<Vec<NodeId>, ConsensusError> {
    if !(1..=1_024).contains(&sample_k) {
        return Err(ConsensusError::InvalidSampleK(sample_k));
    }
    let mut sorted: Vec<NodeId> = active_archives.to_vec();
    sorted.sort();
    sorted.dedup();
    if sorted.len() <= sample_k {
        return Ok(sorted);
    }
    let mut scored: Vec<(Hash32, NodeId)> = sorted
        .into_iter()
        .map(|nid| {
            let score = sha256(&encode_cbor(&CborValue::Array(vec![
                CborValue::text("LMR_SEL_ARCH_REWARD_V1"),
                CborValue::Array(vec![
                    CborValue::uint(block_height),
                    CborValue::hash32(next_block_seed),
                ]),
                CborValue::hash32(&nid),
            ])));
            (score, nid)
        })
        .collect();
    scored.sort();
    Ok(scored.into_iter().take(sample_k).map(|x| x.1).collect())
}

// ---------------------------------------------------------------------------
// 2. BFT Quorum, Dynamic Proposer Pause, Phase 6c 4-Seat Guard (`SPEC-01 §6.1..§6.3`)
// ---------------------------------------------------------------------------

/// Production BFT quorum `Q(W) = floor(2W/3) + 1` (`W=4->3`, `W=5->4`, `W=7->5`, `W=10->7`).
/// Returns `None` for `< 4` (safe halt on production networks).
#[inline]
pub const fn production_bft_quorum(w: usize) -> Option<usize> {
    if w < 4 {
        None
    } else {
        Some((2 * w) / 3 + 1)
    }
}

/// Dynamic proposer pause selection (`SPEC-01 §6.2 & §6.3 #3`).
/// `W_seats <= 4` keeps all seats (`paused = []`); `W_seats >= 5` tries `[P0,P1,P2]`, `[P0]`, `[]`.
pub fn dynamic_proposer_pause<ID: Clone>(
    roster_len: usize,
    duty_proposers: &[ID],
    avail_excluding_3: usize,
    avail_excluding_1: usize,
    committee_size_m: usize,
) -> Vec<ID> {
    if roster_len <= 4 {
        return Vec::new();
    }
    if avail_excluding_3 >= committee_size_m {
        duty_proposers.iter().take(3).cloned().collect()
    } else if avail_excluding_1 >= committee_size_m {
        duty_proposers.iter().take(1).cloned().collect()
    } else {
        Vec::new()
    }
}

/// Scheme A2 Phase 6c pure-bond 4-seat safety guard (`SPEC-01 §6.1`).
/// Returns `(final_roster_sorted, deferred_drop_ids_sorted)`.
pub fn reconcile_phase6_bond<ID: Clone + Ord>(
    active_ids: &[ID],
    cand_drops: &[ID],
    phase3_join_ids: &[ID],
    min_seats: usize,
) -> (Vec<ID>, Vec<ID>) {
    let mut active: BTreeSet<ID> = active_ids.iter().cloned().collect();
    let mut drops: BTreeSet<ID> = cand_drops.iter().cloned().collect();
    let mut deferred = Vec::new();
    let join_count = phase3_join_ids.len();
    for nid in core::mem::take(&mut drops) {
        if !active.contains(&nid) {
            continue;
        }
        if (active.len() - 1) + join_count < min_seats {
            deferred.push(nid);
        } else {
            active.remove(&nid);
        }
    }
    for j in phase3_join_ids {
        active.insert(j.clone());
    }
    deferred.sort();
    (active.into_iter().collect(), deferred)
}

// ---------------------------------------------------------------------------
// 3. Unified u64 64-Slot Sliding Window, Blind 0x04 LIP Tally, PubKey Cache
// ---------------------------------------------------------------------------

/// Consume `seq` in the unified 64-slot account sliding window `[base_seq + 1, base_seq + 64]`.
/// Advances `base_seq` continuously while bit 0 is set, keeping the window normalized.
pub fn consume_window64(
    mut base_seq: u64,
    mut bitmap: u64,
    seq: u64,
) -> Result<(u64, u64), ConsensusError> {
    let max_seq = base_seq.saturating_add(64);
    if seq <= base_seq || seq > max_seq {
        return Err(ConsensusError::SequenceOutOfWindow { base_seq, seq });
    }
    let offset = (seq - base_seq - 1) as u32;
    let bit = 1u64 << offset;
    if (bitmap & bit) != 0 {
        return Err(ConsensusError::DuplicateSequence(seq));
    }
    bitmap |= bit;
    while (bitmap & 1) != 0 {
        base_seq = base_seq.saturating_add(1);
        bitmap >>= 1;
    }
    Ok((base_seq, bitmap))
}

/// Blind Epoch-end `0x04` LIP tally (`SPEC-01 §6.1 Phase 6d`).
/// Returns only newly locked-in `lip_id -> (2 [LOCKED_IN], activate_at_epoch)`.
pub fn blind_tally_epoch_end(
    warmed_signals: &[Vec<u32>],
    existing_0x04: &BTreeMap<u32, (u8, u64)>,
    current_epoch: u64,
    threshold_bps: u16,
    grace_epochs: u64,
) -> BTreeMap<u32, (u8, u64)> {
    let eligible = warmed_signals.len() as u128;
    if eligible == 0 {
        return BTreeMap::new();
    }
    let mut counts: BTreeMap<u32, u128> = BTreeMap::new();
    for feats in warmed_signals {
        for &lid in feats {
            if lid >= 1 && !existing_0x04.contains_key(&lid) {
                *counts.entry(lid).or_insert(0) += 1;
            }
        }
    }
    let mut newly_locked = BTreeMap::new();
    let thresh = (threshold_bps as u128) * eligible;
    for (lid, yes) in counts {
        if yes * 10_000u128 >= thresh {
            newly_locked.insert(lid, (2u8, current_epoch + 1 + grace_epochs));
        }
    }
    newly_locked
}

/// Resolve and validate wallet public key against `0x31` cached pubkey (`SPEC-01 §1.0 / BftSafety`).
pub fn resolve_wallet_pubkey(
    sender: &WalletId,
    cached_pk_opt: Option<&AuthPubKey>,
    tx_pk_opt: Option<&AuthPubKey>,
) -> Result<AuthPubKey, ConsensusError> {
    match (cached_pk_opt, tx_pk_opt) {
        (None, None) => Err(ConsensusError::FirstSpendMissingPubKey),
        (None, Some(pk)) => {
            if &pk.derive_wallet_id() != sender {
                return Err(ConsensusError::PubKeyDoesNotMatchWalletId);
            }
            Ok(pk.clone())
        }
        (Some(cached), None) => Ok(cached.clone()),
        (Some(cached), Some(tx_pk)) => {
            if tx_pk != cached {
                return Err(ConsensusError::CachedPubKeyMismatch);
            }
            Ok(cached.clone())
        }
    }
}

// ---------------------------------------------------------------------------
// 4. `0x66` Canonical CBOR Ordering & Tendermint-Lite WAL Lock Discipline
// ---------------------------------------------------------------------------

/// `F1` canonical ordering for `0x66 DOUBLE_SIGN_REPORT`:
/// `CanonicalCBOR(a) < CanonicalCBOR(b)` (`Some(h)` encoded as `58 20 ...` < `None` encoded as `f6`).
pub fn double_sign_header_lt(a: &Option<Hash32>, b: &Option<Hash32>) -> bool {
    let ea = encode_cbor(&CborValue::opt(*a, |h| CborValue::hash32(&h)));
    let eb = encode_cbor(&CborValue::opt(*b, |h| CborValue::hash32(&h)));
    ea < eb
}

/// Tendermint-Lite per-height WAL lock state (`SPEC-01 §3.3 / Core 6 BftSafety`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalLockState {
    pub locked_round: Option<u32>,
    pub locked_hash: Option<Hash32>,
    pub precommitted_rounds: BTreeMap<u32, Option<Hash32>>,
}

impl WalLockState {
    /// Lock on `(round, hash)` when a valid `PrevoteQC` forms and record `PRECOMMIT(round, Some(hash))`.
    pub fn lock_and_precommit(&mut self, round: u32, header_hash: Hash32) -> Result<(), ConsensusError> {
        if let Some(prev) = self.precommitted_rounds.get(&round) {
            if *prev != Some(header_hash) {
                return Err(ConsensusError::WalNilResignForbidden);
            }
        }
        if self.locked_round.is_none_or(|lr| round >= lr) {
            self.locked_round = Some(round);
            self.locked_hash = Some(header_hash);
        }
        self.precommitted_rounds.insert(round, Some(header_hash));
        Ok(())
    }

    /// Attempt to sign `PRECOMMIT(round, NIL)` on timeout — forbidden if already precommitted `Some(H)`.
    pub fn try_timeout_precommit_nil(&mut self, round: u32) -> Result<(), ConsensusError> {
        if let Some(prev) = self.precommitted_rounds.get(&round) {
            if prev.is_some() {
                return Err(ConsensusError::WalNilResignForbidden);
            }
        }
        self.precommitted_rounds.insert(round, None);
        Ok(())
    }

    /// Check whether voting `PREVOTE(round, Some(proposal_hash))` with optional `qc_locked_round`
    /// is safe under Tendermint-Lite lock discipline.
    pub fn can_prevote(&self, proposal_hash: &Hash32, qc_locked_round: Option<u32>) -> bool {
        match (self.locked_round, self.locked_hash) {
            (None, _) | (_, None) => true,
            (Some(lr), Some(lh)) => {
                &lh == proposal_hash || qc_locked_round.is_some_and(|qr| qr > lr)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Pilot 1a `0x02` Unbonding Bond State Machine (`unlock_block <= h && !blocked`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unbond0x02Leaf {
    pub node_id: String,
    pub reward_wallet: String,
    pub bond_lemma: Lemma,
    pub unlock_block: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnbondCase0x24 {
    pub case_id: String,
    pub status: u8, // 1=PENDING_PANEL, 2=IN_REVIEW, 3=UPHELD_LIE, 4=UPHELD_BUG, 5=DISMISSED
    pub at_risk_nodes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Phase2Event {
    FileDispute {
        case_id: String,
        at_risk_nodes: Vec<String>,
    },
    ResolveDispute {
        case_id: String,
        verdict_kind: u8, // 3=UPHELD_LIE, 4=UPHELD_BUG, 5=DISMISSED
        payout_wallet: Option<String>,
        offending_nodes: Vec<String>,
    },
    DoubleSignSlash {
        target_node: String,
        whistleblower_wallet: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnbondBlockInput {
    pub height: u64,
    pub phase2_events: Vec<Phase2Event>,
    pub phase65_seat_cases: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnbondState {
    pub tracked_node_id: String,
    pub bond_0x02: Option<Unbond0x02Leaf>,
    pub revoked_0x03: bool,
    pub cases_0x24: Vec<UnbondCase0x24>,
    pub wallets_0x31: BTreeMap<String, Lemma>,
    pub burned_total: Lemma,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnbondStepOutput {
    pub height: u64,
    pub slashed_in_phase2: bool,
    pub slashed_amount: Lemma,
    pub bond_after_phase2: Option<Unbond0x02Leaf>,
    pub blocked_at_phase5: bool,
    pub refund_amount: Lemma,
    pub refund_recipient: Option<String>,
    pub bond_after_phase5: Option<Unbond0x02Leaf>,
    pub cases_after_block: Vec<UnbondCase0x24>,
    pub wallets_after: BTreeMap<String, Lemma>,
    pub burned_after: Lemma,
    pub revoked_after: bool,
}

impl UnbondState {
    pub fn has_active_case_at_risk(&self, node_id: &str) -> bool {
        self.cases_0x24
            .iter()
            .any(|c| (c.status == 1 || c.status == 2) && c.at_risk_nodes.iter().any(|n| n == node_id))
    }

    /// Execute one deterministic block step matching `Lemmarium.Unbond0x02` (`Pilot 1a`).
    pub fn step_block(&mut self, input: &UnbondBlockInput) -> UnbondStepOutput {
        let mut slashed_in_phase2 = false;
        let mut slashed_amount = 0u64;

        // Phase 2: Slash > Resolve > File
        for ev in &input.phase2_events {
            match ev {
                Phase2Event::DoubleSignSlash {
                    target_node,
                    whistleblower_wallet,
                } => {
                    if target_node == &self.tracked_node_id {
                        self.revoked_0x03 = true;
                        if let Some(leaf) = self.bond_0x02.take() {
                            slashed_in_phase2 = true;
                            slashed_amount += leaf.bond_lemma;
                            let bounty = leaf.bond_lemma / 2;
                            let burn = leaf.bond_lemma - bounty;
                            *self
                                .wallets_0x31
                                .entry(whistleblower_wallet.clone())
                                .or_insert(0) += bounty;
                            self.burned_total += burn;
                        }
                    }
                }
                Phase2Event::ResolveDispute {
                    case_id,
                    verdict_kind,
                    payout_wallet,
                    offending_nodes,
                } => {
                    if let Some(c) = self.cases_0x24.iter_mut().find(|c| &c.case_id == case_id) {
                        c.status = *verdict_kind;
                    }
                    if *verdict_kind == 3 && offending_nodes.iter().any(|n| n == &self.tracked_node_id)
                    {
                        self.revoked_0x03 = true;
                        if let Some(leaf) = self.bond_0x02.take() {
                            slashed_in_phase2 = true;
                            slashed_amount += leaf.bond_lemma;
                            let bounty = leaf.bond_lemma / 2;
                            let burn = leaf.bond_lemma - bounty;
                            if let Some(pw) = payout_wallet {
                                *self.wallets_0x31.entry(pw.clone()).or_insert(0) += bounty;
                            }
                            self.burned_total += burn;
                        }
                    }
                }
                Phase2Event::FileDispute {
                    case_id,
                    at_risk_nodes,
                } => {
                    self.cases_0x24.push(UnbondCase0x24 {
                        case_id: case_id.clone(),
                        status: 1, // PENDING_PANEL
                        at_risk_nodes: at_risk_nodes.clone(),
                    });
                }
            }
        }
        let bond_after_phase2 = self.bond_0x02.clone();

        // Phase 5: Idempotent `unlock_block <= h && !has_active_case_at_risk(node_id)` release
        let blocked_at_phase5 = self.has_active_case_at_risk(&self.tracked_node_id);
        let mut refund_amount = 0u64;
        let mut refund_recipient = None;
        if let Some(leaf) = &self.bond_0x02 {
            if leaf.unlock_block <= input.height && !blocked_at_phase5 {
                let released = self.bond_0x02.take().unwrap();
                refund_amount = released.bond_lemma;
                refund_recipient = Some(released.reward_wallet.clone());
                *self.wallets_0x31.entry(released.reward_wallet).or_insert(0) += released.bond_lemma;
            }
        }
        let bond_after_phase5 = self.bond_0x02.clone();

        // Phase 6.5: Seat panels
        for cid in &input.phase65_seat_cases {
            if let Some(c) = self.cases_0x24.iter_mut().find(|c| &c.case_id == cid) {
                if c.status == 1 {
                    c.status = 2; // IN_REVIEW
                }
            }
        }

        UnbondStepOutput {
            height: input.height,
            slashed_in_phase2,
            slashed_amount,
            bond_after_phase2,
            blocked_at_phase5,
            refund_amount,
            refund_recipient,
            bond_after_phase5,
            cases_after_block: self.cases_0x24.clone(),
            wallets_after: self.wallets_0x31.clone(),
            burned_after: self.burned_total,
            revoked_after: self.revoked_0x03,
        }
    }
}
