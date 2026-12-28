//! Goal closure, Mode-2 `10^12` subtree-capped recursive cross-route compensation,
//! `F2` zero-weight winning-layer split, `C02-A` candidate priority, `A02` closure IDs,
//! `A03` bottom-up order, and `A04` unified unlock height (`SPEC-01 §1.7, §1.8, §6.1`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use lemmarium_crypto::{Hash32, sha256};

use crate::cbor::{CborValue, encode_cbor};
use crate::types::{Bps, Lemma};

/// Fixed-point scale `10^12` preventing `u128` overflow across nesting depths `1..=16`.
pub const CROSS_ROUTE_SCALE: u128 = 1_000_000_000_000;

/// `route_id = SHA256(CanonicalCBOR(["LMR_ROUTE_V1", bridge_tx_cid]))` (`SPEC-01 §1.7 / C01`).
pub fn calc_route_id(bridge_tx_cid: &Hash32) -> Hash32 {
    sha256(&encode_cbor(&CborValue::Array(vec![
        CborValue::text("LMR_ROUTE_V1"),
        CborValue::hash32(bridge_tx_cid),
    ])))
}

/// `claim_id = SHA256(CanonicalCBOR(["LMR_CLAIM_V1", route_id, subgoal_id]))` (`SPEC-01 §6.1 / E01`).
pub fn calc_claim_id(route_id: &Hash32, subgoal_id: &str) -> Hash32 {
    sha256(&encode_cbor(&CborValue::Array(vec![
        CborValue::text("LMR_CLAIM_V1"),
        CborValue::hash32(route_id),
        CborValue::text(subgoal_id),
    ])))
}

/// `close_event_id = SHA256(CanonicalCBOR(["LMR_CLOSE_DIRECT_V1", root_tx_cid]))` (`A02`).
pub fn calc_close_direct_event_id(root_tx_cid: &Hash32) -> Hash32 {
    sha256(&encode_cbor(&CborValue::Array(vec![
        CborValue::text("LMR_CLOSE_DIRECT_V1"),
        CborValue::hash32(root_tx_cid),
    ])))
}

/// `close_event_id = SHA256(CanonicalCBOR(["LMR_CLOSE_ROUTE_V1", route_id]))` (`A02`).
pub fn calc_close_route_event_id(route_id: &Hash32) -> Hash32 {
    sha256(&encode_cbor(&CborValue::Array(vec![
        CborValue::text("LMR_CLOSE_ROUTE_V1"),
        CborValue::hash32(route_id),
    ])))
}

/// `plan_id = SHA256(CanonicalCBOR(["LMR_PAYOUT_V1", goal_id, reopen_epoch, close_event_id]))` (`A02`).
pub fn calc_plan_id(goal_id: &str, reopen_epoch: u32, close_event_id: &Hash32) -> Hash32 {
    sha256(&encode_cbor(&CborValue::Array(vec![
        CborValue::text("LMR_PAYOUT_V1"),
        CborValue::text(goal_id),
        CborValue::uint(reopen_epoch as u64),
        CborValue::hash32(close_event_id),
    ])))
}

/// Flat single-level 100%-cap pure pro-rata cross-route compensation (`D09 / C10`).
/// Returns `(claim_shares, winner_remaining)`.
pub fn cross_route_d09(pool: Lemma, weights_bps: &[Bps]) -> (Vec<Lemma>, Lemma) {
    let active: Vec<(usize, u128)> = weights_bps
        .iter()
        .enumerate()
        .filter(|&(_, &w)| w > 0)
        .map(|(i, &w)| (i, w as u128))
        .collect();
    let sum_bps: u128 = active.iter().map(|&(_, w)| w).sum();
    if sum_bps == 0 {
        return (vec![0; weights_bps.len()], pool);
    }
    let total_comp = (((pool as u128) * sum_bps.min(10_000)) / 10_000) as Lemma;
    let mut shares = vec![0u64; weights_bps.len()];
    let mut allocated: Lemma = 0;
    for &(i, w) in &active {
        let s = (((total_comp as u128) * w) / sum_bps) as Lemma;
        shares[i] = s;
        allocated += s;
    }
    let rem = (total_comp - allocated) as usize;
    for &(idx, _) in active.iter().take(rem) {
        shares[idx] += 1;
    }
    (shares, pool - total_comp)
}

/// Recursive compensation tree node for Mode-2 subtree-capped settlement (`SPEC-01 §6.1 / E01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompNode {
    pub id: String,
    pub weight_bps: Bps,
    pub matched_whole: bool,
    pub route_id: Hash32,
    pub children: Vec<CompNode>,
}

enum EvalPayload {
    Whole(String),
    Branch {
        raw_sum: u128,
        entries: Vec<(Hash32, u128, EvalPayload)>,
    },
}

fn eval_branch(children: &[CompNode]) -> (u128, u128, Vec<(Hash32, u128, EvalPayload)>) {
    let mut entries: Vec<(Hash32, u128, EvalPayload)> = Vec::new();
    for ch in children {
        if ch.weight_bps == 0 {
            continue;
        }
        let cid = calc_claim_id(&ch.route_id, &ch.id);
        let w = ch.weight_bps as u128;
        if ch.matched_whole {
            let eff = (w * CROSS_ROUTE_SCALE) / 10_000;
            if eff > 0 {
                entries.push((cid, eff, EvalPayload::Whole(ch.id.clone())));
            }
        } else {
            let (sub_cap, sub_raw, sub_entries) = eval_branch(&ch.children);
            let eff = (w * sub_cap) / 10_000;
            if eff > 0 {
                entries.push((
                    cid,
                    eff,
                    EvalPayload::Branch {
                        raw_sum: sub_raw,
                        entries: sub_entries,
                    },
                ));
            }
        }
    }
    entries.sort_by_key(|a| a.0);
    let raw_sum: u128 = entries.iter().map(|e| e.1).sum();
    (raw_sum.min(CROSS_ROUTE_SCALE), raw_sum, entries)
}

fn disburse_branch(
    raw_sum: u128,
    entries: &[(Hash32, u128, EvalPayload)],
    slice: Lemma,
    out: &mut BTreeMap<String, Lemma>,
) {
    if slice == 0 || raw_sum == 0 || entries.is_empty() {
        return;
    }
    let mut bases = Vec::with_capacity(entries.len());
    let mut allocated: Lemma = 0;
    for &(_, eff, _) in entries {
        let base = (((slice as u128) * eff) / raw_sum) as Lemma;
        bases.push(base);
        allocated += base;
    }
    let rem = (slice - allocated) as usize;
    for (idx, ((_, _, payload), base)) in entries.iter().zip(bases).enumerate() {
        let part = base + if idx < rem { 1 } else { 0 };
        if part == 0 {
            continue;
        }
        match payload {
            EvalPayload::Whole(id) => {
                *out.entry(id.clone()).or_insert(0) += part;
            }
            EvalPayload::Branch {
                raw_sum: sub_raw,
                entries: sub_entries,
            } => {
                disburse_branch(*sub_raw, sub_entries, part, out);
            }
        }
    }
}

/// Mode-2 recursive subtree-capped cross-route compensation (`SPEC-01 §6.1 / E01`).
/// Returns `(eval_demand_scale, payouts_by_id, winner_remaining)`.
pub fn cross_route_mode2(
    pool: Lemma,
    root_children: &[CompNode],
) -> (u128, BTreeMap<String, Lemma>, Lemma) {
    let (root_cap, root_raw, root_entries) = eval_branch(root_children);
    let total_comp = (((pool as u128) * root_cap) / CROSS_ROUTE_SCALE) as Lemma;
    let mut payouts = BTreeMap::new();
    disburse_branch(root_raw, &root_entries, total_comp, &mut payouts);
    (root_cap, payouts, pool - total_comp)
}

/// Winning-layer split skipping `0 bps` slots so zero-weight slots never absorb dust (`F2`).
pub fn winning_layer_split(pool: Lemma, weights_bps: &[Bps]) -> Vec<Lemma> {
    let active: Vec<(usize, u128)> = weights_bps
        .iter()
        .enumerate()
        .filter(|&(_, &w)| w > 0)
        .map(|(i, &w)| (i, w as u128))
        .collect();
    let mut shares = vec![0u64; weights_bps.len()];
    let mut allocated: Lemma = 0;
    for &(i, w) in &active {
        let s = (((pool as u128) * w) / 10_000) as Lemma;
        shares[i] = s;
        allocated += s;
    }
    let rem = (pool - allocated) as usize;
    for &(idx, _) in active.iter().take(rem) {
        shares[idx] += 1;
    }
    shares
}

/// `C02-A` strict total-order candidate priority key (`SPEC-01 §1.8`):
/// `(candidate_block ASC, sub_order ASC [0=direct | 1=route | 2=commit], sub_idx ASC, id_bytes ASC)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CandKey {
    pub candidate_block: u64,
    pub sub_order: u8,
    pub sub_idx: u32,
    pub id_bytes: Vec<u8>,
}

pub const SUB_ORDER_DIRECT: u8 = 0;
pub const SUB_ORDER_ROUTE: u8 = 1;
pub const SUB_ORDER_COMMIT: u8 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CandidatePick<ID> {
    Winner(ID),
    BlockedByEarlierUnrevealedCommit,
    NoValidCandidate,
}

/// Select the unique lowest-`CandKey` valid candidate unless blocked by an earlier unrevealed commit.
/// Permutation-invariant over both `candidates` and `unrevealed_commits`.
pub fn pick_winning_candidate<ID: Clone>(
    candidates: &[(CandKey, ID)],
    unrevealed_commits: &[CandKey],
) -> CandidatePick<ID> {
    let Some((best_key, best_id)) = candidates.iter().min_by(|a, b| a.0.cmp(&b.0)) else {
        return CandidatePick::NoValidCandidate;
    };
    if unrevealed_commits.iter().any(|u| u < best_key) {
        CandidatePick::BlockedByEarlierUnrevealedCommit
    } else {
        CandidatePick::Winner(best_id.clone())
    }
}

/// `A03` Phase 5a-2 bottom-up deterministic goal ordering: `(goal_depth DESC, goal_id_utf8 ASC)`.
pub fn sort_goals_bottom_up(goals: &mut [(u8, String)]) {
    goals.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.as_bytes().cmp(b.1.as_bytes())));
}

/// `A04` unified `init_unlock_block(closed_block, delay_blocks, core_da_blocks)`.
pub fn init_unlock_block(
    closed_block: u64,
    delay_blocks: u64,
    core_da_blocks: &[Option<u64>],
) -> Option<u64> {
    if delay_blocks == 0 {
        return Some(closed_block);
    }
    let mut max_da = 0u64;
    for da in core_da_blocks {
        let h = (*da)?;
        if h > max_da {
            max_da = h;
        }
    }
    Some(closed_block.max(max_da) + delay_blocks)
}
