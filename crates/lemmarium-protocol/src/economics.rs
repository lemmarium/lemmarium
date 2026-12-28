//! Pure integer economic formulas (`SPEC-01 §5.1, §6.1`, `SPEC-04 §1`, `Lemmarium.Economics`).
//!
//! Zero floating-point arithmetic; all intermediate products use `u128`.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;

use crate::LEMMA_PER_QED;
use crate::params::{
    MAX_BASE_RATE_LEMMA, MIN_BASE_RATE_LEMMA, MIN_EARNED_BOND_FLOOR_LEMMA, ProtocolParams,
};
use crate::types::Lemma;

pub const CHANNEL_B_BYTE_QUANTUM: u64 = 2_048;
pub const CHANNEL_B_MIN_MULT_BPS: u32 = 10_000;
pub const CHANNEL_B_MAX_MULT_BPS: u32 = 10_000_000;
pub const FLAGSHIP_ESCROW_THRESHOLD_LEMMA: Lemma = 10_000 * LEMMA_PER_QED;
pub const INSTANT_PAYOUT_CAP_LEMMA: Lemma = 100 * LEMMA_PER_QED;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EconError {
    WindowOutOfRange { window: u64, min: u64, max: u64 },
    SlackBpsOutOfRange(u16),
    BondCapBelowImmutableFloor { requested: Lemma, floor: Lemma },
    ZeroBlockCount,
}

impl fmt::Display for EconError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for EconError {}

/// Equal `divmod` distribution with 1-lemma dust awarded to the first `rem` recipients.
pub fn distribute_divmod(pool: u64, count: usize) -> Vec<u64> {
    if count == 0 {
        return Vec::new();
    }
    let c = count as u64;
    let q = pool / c;
    let rem = (pool % c) as usize;
    (0..count)
        .map(|i| if i < rem { q + 1 } else { q })
        .collect()
}

/// Channel A redundancy-adjusted effective block capacity (`SPEC-01 §6.1 Phase 7`).
pub fn calc_channel_a_capacity(
    effective_node_count: usize,
    nominal_lanes_per_node: usize,
    committee_size_m: usize,
) -> u64 {
    let raw = (effective_node_count as u128)
        * 60u128
        * (nominal_lanes_per_node as u128)
        / (committee_size_m.max(1) as u128);
    raw.max(60) as u64
}

/// Channel A EIP-1559 compute base rate controller (`u128`, clamped to `[0.001, 100] QED/CU`).
pub fn calc_next_base_rate(current_rate: Lemma, capacity_cu: u64, used_cu: u64) -> Lemma {
    let r = current_rate as u128;
    let t = (capacity_cu / 2).max(1) as u128;
    let u = used_cu as u128;
    if u == t {
        return current_rate;
    }
    if u > t {
        let diff = u - t;
        let max_step = r / 10;
        let prop = (r * diff) / (10 * t);
        let delta = max_step.min(prop.max(1));
        (r + delta).min(MAX_BASE_RATE_LEMMA as u128) as Lemma
    } else {
        let diff = t - u;
        let max_step = r / 20;
        let prop = (r * diff) / (20 * t);
        let delta = max_step.min(prop.max(1));
        r.saturating_sub(delta).max(MIN_BASE_RATE_LEMMA as u128) as Lemma
    }
}

/// Channel B Option A byte-aware effective load:
/// `U_tr_eff = max(u_tr_count, ceil(paid_cbor_bytes / 2_048))`.
pub fn calc_channel_b_effective_load(u_tr_count: u64, paid_cbor_bytes: u64) -> u64 {
    let byte_units = if paid_cbor_bytes == 0 {
        0
    } else {
        paid_cbor_bytes.div_ceil(CHANNEL_B_BYTE_QUANTUM)
    };
    u_tr_count.max(byte_units)
}

/// Channel B Option A transfer multiplier controller (`[10_000, 10_000_000] bps`).
pub fn calc_next_transfer_mult_bps(
    current_mult_bps: u32,
    u_tr_count: u64,
    target_tr: u64,
    paid_cbor_bytes: u64,
) -> u32 {
    let u_eff = calc_channel_b_effective_load(u_tr_count, paid_cbor_bytes);
    let m = current_mult_bps as u128;
    let t = target_tr.max(1) as u128;
    if (u_eff as u128) > t {
        let excess = ((u_eff as u128) - t).min(t);
        let delta = ((m * excess) / t).max(1_000);
        (m + delta).min(CHANNEL_B_MAX_MULT_BPS as u128) as u32
    } else if current_mult_bps > CHANNEL_B_MIN_MULT_BPS {
        ((m * 3) / 4).max(CHANNEL_B_MIN_MULT_BPS as u128) as u32
    } else {
        current_mult_bps
    }
}

/// Exact live transfer fee: `floor(base_fee * mult_bps / 10_000)`.
#[inline]
pub fn calc_transfer_fee_lemma(transfer_base_fee: Lemma, mult_bps: u32) -> Lemma {
    (((transfer_base_fee as u128) * (mult_bps as u128)) / 10_000).min(u64::MAX as u128) as Lemma
}

/// 1-Epoch EMA upward ratchet (`alpha = 1/8`, clamped `>= MIN_BASE_RATE_LEMMA`).
pub fn calc_ema_epoch_end(
    ema_prev: Lemma,
    epoch_rate_sum: u128,
    epoch_rate_blocks: u64,
) -> Result<Lemma, EconError> {
    if epoch_rate_blocks == 0 {
        return Err(EconError::ZeroBlockCount);
    }
    let epoch_avg = epoch_rate_sum / (epoch_rate_blocks as u128);
    let next = (7u128 * (ema_prev as u128) + epoch_avg) / 8u128;
    Ok(next.max(MIN_BASE_RATE_LEMMA as u128) as Lemma)
}

/// Uncapped Curve A (`0.05% -> 0.40%`) + static/EMA ratchet `0x23 GOAL_COMMIT` deposit (`SPEC-01 §1.8`).
pub fn calc_required_commit_deposit(
    prev_escrow_lemma: Lemma,
    ema_base_rate: Lemma,
    window_blocks: u64,
    params: &ProtocolParams,
) -> Result<(u64, Lemma, Lemma), EconError> {
    let min_w = params.goal_commit_window_blocks;
    let max_w = params.max_commit_window_blocks();
    if window_blocks < min_w || window_blocks > max_w {
        return Err(EconError::WindowOutOfRange {
            window: window_blocks,
            min: min_w,
            max: max_w,
        });
    }
    let dw = (window_blocks - min_w) as u128;
    let static_floor = (params.commit_base_deposit_lemma as u128)
        + dw * (params.commit_per_block_deposit_lemma as u128);
    let ratchet_floor = (10_000u128 + dw * 400u128) * (ema_base_rate as u128);
    let floor_dep = static_floor.max(ratchet_floor);
    let ppm = ((params.commit_base_ppm as u128) + dw * (params.commit_per_block_ppm as u128))
        .min(1_000_000u128);
    let escrow_dep = ((prev_escrow_lemma as u128) * ppm) / 1_000_000u128;
    let req = floor_dep.max(escrow_dep);
    Ok((
        ppm as u64,
        floor_dep.min(u64::MAX as u128) as Lemma,
        req.min(u64::MAX as u128) as Lemma,
    ))
}

/// Compute-proportional `0x02 PROOF_CHALLENGE` bond: `max(10 QED, 14 * max(1, cu) * ema)`.
pub fn calc_required_challenge_bond(
    target_cu: u16,
    ema_base_rate: Lemma,
    params: &ProtocolParams,
) -> Lemma {
    let cu = (target_cu.max(1)) as u128;
    let scaled = (params.challenge_cu_multiplier as u128) * cu * (ema_base_rate as u128);
    scaled
        .max(params.challenge_min_bond_lemma as u128)
        .min(u64::MAX as u128) as Lemma
}

/// `DISMISSED` challenge bond split: `(reviewers_pool = floor(bond / 2), burned = bond - reviewers_pool)`.
#[inline]
pub const fn calc_dismissed_challenge_split(bond_lemma: Lemma) -> (Lemma, Lemma) {
    let reviewers = bond_lemma / 2;
    (reviewers, bond_lemma - reviewers)
}

/// Double-sign or committee-lie slash split: `(bounty = floor(slashed / 2), burned = slashed - bounty)`.
#[inline]
pub const fn calc_slash_split(slashed_lemma: Lemma) -> (Lemma, Lemma) {
    let bounty = slashed_lemma / 2;
    (bounty, slashed_lemma - bounty)
}

/// Upward-ratcheted storage rate per KiB: `max(storage_min_rate, floor(ema / 2))`.
#[inline]
pub fn calc_storage_rate_per_kib(ema_base_rate: Lemma, params: &ProtocolParams) -> Lemma {
    params.storage_min_rate_per_kib_lemma.max(ema_base_rate / 2)
}

/// Upward-ratcheted minimum goal escrow: `max(1 QED, 1_000 * ema)`.
#[inline]
pub fn calc_min_goal_escrow(ema_base_rate: Lemma) -> Lemma {
    (1_000u128 * (ema_base_rate as u128))
        .max(LEMMA_PER_QED as u128)
        .min(u64::MAX as u128) as Lemma
}

/// Upward-ratcheted `0x22 GOAL_DECOMPOSE` sincerity deposit: `max(5 QED, 5_000 * ema)`.
#[inline]
pub fn calc_decompose_sincerity(ema_base_rate: Lemma) -> Lemma {
    (5_000u128 * (ema_base_rate as u128))
        .max((5 * LEMMA_PER_QED) as u128)
        .min(u64::MAX as u128) as Lemma
}

/// LIP-governed dynamic wall-clock fuse (`SPEC-02 §2.2 & SPEC-01 §5.1`).
pub fn calc_wall_clock_timeout_sec(
    cu_declared: u16,
    min_sec: u64,
    base_ms_per_cu: u64,
    slack_bps: u16,
) -> Result<u64, EconError> {
    if !(500..=10_000).contains(&slack_bps) {
        return Err(EconError::SlackBpsOutOfRange(slack_bps));
    }
    let num = (cu_declared as u128) * (base_ms_per_cu as u128) * (10_000u128 + slack_bps as u128);
    let ceil_sec = num.div_ceil(10_000_000u128) as u64;
    Ok(min_sec.max(ceil_sec))
}

/// Proportional commit grace window `clamp(elapsed_ms / 20, 3_000, 30_000)`.
#[inline]
pub fn calc_commit_grace_ms(elapsed_ms: u64) -> u64 {
    (elapsed_ms / 20).clamp(3_000, 30_000)
}

/// `reject_kind = 6 (RESOURCE_LIMIT_EXCEEDED)` fee split: 5% proposer, ~95% burn, 0% checker.
#[inline]
pub const fn calc_reject6_split(total_comp_lemma: Lemma) -> (Lemma, Lemma, Lemma) {
    let proposer = ((total_comp_lemma as u128 * 5) / 100) as Lemma;
    (proposer, total_comp_lemma - proposer, 0)
}

/// B-group progressive reward routing (`SPEC-01 §6`): `to_bond` capped at `cap - cur_bond`,
/// odd 1-lemma dust always routed to `0x33` queue.
#[inline]
pub fn route_node_reward(
    cur_bond: Lemma,
    reward: Lemma,
    bond_cap: Lemma,
    ratio_bps: u16,
) -> (Lemma, Lemma) {
    let room = bond_cap.saturating_sub(cur_bond);
    let desired = (((reward as u128) * (ratio_bps as u128)) / 10_000u128) as Lemma;
    let to_bond = room.min(desired);
    let to_queue = reward - to_bond;
    (to_bond, to_queue)
}

/// `0x33` reward bucket maturity block: `ceil((h + D) / W_eff) * W_eff`, `W_eff = min(W, D)`.
#[inline]
pub fn bucket_mature_block(block_height: u64, lock_blocks: u64, bucket_width: u64) -> u64 {
    let w_eff = bucket_width.min(lock_blocks).max(1);
    let raw = block_height + lock_blocks;
    raw.div_ceil(w_eff) * w_eff
}

/// Output of `lip_adjust_bond_cap`: `(updated_bonds, refunds_to_0x33)`.
pub type LipBondAdjustment<K> = (BTreeMap<K, Lemma>, BTreeMap<K, (u64, Lemma)>);

/// Track 2 LIP `earned_bond_floor_lemma` adjustment (`SPEC-01 §6.1 Phase 1`).
/// Returns `(updated_bonds, refunds_to_0x33: node_id -> (mature_blk, excess))`.
pub fn lip_adjust_bond_cap<K: Clone + Ord>(
    bonds_by_node: &BTreeMap<K, Lemma>,
    new_cap: Lemma,
    activate_height: u64,
    lock_blocks: u64,
    bucket_width: u64,
    enforce_prod_floor: bool,
) -> Result<LipBondAdjustment<K>, EconError> {
    if enforce_prod_floor && new_cap < MIN_EARNED_BOND_FLOOR_LEMMA {
        return Err(EconError::BondCapBelowImmutableFloor {
            requested: new_cap,
            floor: MIN_EARNED_BOND_FLOOR_LEMMA,
        });
    }
    let mut new_bonds = bonds_by_node.clone();
    let mut refunds = BTreeMap::new();
    let mature_blk = bucket_mature_block(activate_height, lock_blocks, bucket_width);
    for (nid, bond) in new_bonds.iter_mut() {
        if *bond > new_cap {
            let excess = *bond - new_cap;
            *bond = new_cap;
            refunds.insert(nid.clone(), (mature_blk, excess));
        }
    }
    Ok((new_bonds, refunds))
}

/// B05 Option A single net cap migration when multiple LIP overrides activate in the same block.
pub fn multi_lip_net_cap(old_cap: Lemma, overrides_asc: &[Lemma], cur_bond: Lemma) -> (Lemma, Lemma) {
    let final_cap = overrides_asc.last().copied().unwrap_or(old_cap);
    if final_cap < old_cap && cur_bond > final_cap {
        (final_cap, cur_bond - final_cap)
    } else if final_cap < old_cap {
        (cur_bond.min(final_cap), 0)
    } else {
        (cur_bond, 0)
    }
}

/// Dynamic bond-coupled instant payout threshold (`SPEC-01 §5.1 / rc10`): `min(100 QED, bond_cap)`.
#[inline]
pub fn instant_payout_threshold(bond_cap: Lemma) -> Lemma {
    INSTANT_PAYOUT_CAP_LEMMA.min(bond_cap)
}

/// Dynamic payout release gate (`SPEC-01 §6.1 Phase 5a-3 / rc10`).
#[inline]
pub fn can_disburse_goal(
    combined_escrow: Lemma,
    da_confirmed: bool,
    external_reviewers: usize,
    bond_cap: Lemma,
    review_panel_size: usize,
) -> bool {
    if combined_escrow < instant_payout_threshold(bond_cap) {
        return true;
    }
    if !da_confirmed {
        return false;
    }
    if combined_escrow >= FLAGSHIP_ESCROW_THRESHOLD_LEMMA {
        return external_reviewers >= review_panel_size;
    }
    true
}
