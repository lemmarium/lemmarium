//! Deterministic VRF roster selection (`select_witnesses`, `select_committee`, `select_reviewers`),
//! BFT quorum sizing, BLS seed reveal digest, and read-only Phase 0 social-recovery view (`SPEC-01 §3.3 & §6.3`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use lemmarium_crypto::{Hash32, NodeId, WalletId, validate_seed_pubkey};

use crate::cbor::{CanonicalCbor, CborValue, decode_strict_cbor};
use crate::consensus::{
    VrfCandidate, dynamic_proposer_pause, production_bft_quorum, select_vrf_top_k_nodes,
};
use crate::params::ProtocolParams;
use crate::state_leaves::{PREFIX_REVOKED, PREFIX_UNBOND, RosterNodeLeaf, UnbondLeaf, key_hash32};
use crate::state_view::{BlockError, StateTreeId, StateView};
use crate::types::{DOMAIN_BLS_SEED_V1, Network, RecoveryTuple, sign_digest};

use super::BlockHistoryView;

/// `LMR_BLS_SEED_V1` signing digest for `BlockHeader.proposer_bls_reveal`.
pub fn bls_seed_reveal_digest(
    network: Network,
    chain_context_hash: &Hash32,
    block_height: u64,
    prev_block_seed: &Hash32,
) -> Hash32 {
    sign_digest(
        DOMAIN_BLS_SEED_V1,
        network,
        chain_context_hash,
        CborValue::Array(vec![
            CborValue::uint(block_height),
            CborValue::hash32(prev_block_seed),
        ]),
    )
}

/// Quorum `Q(W)` respecting production 4-seat floor vs Devnet `allow_single_node_bootstrap`.
pub fn bft_quorum_for_roster(
    network: Network,
    params: &ProtocolParams,
    w: usize,
) -> Option<usize> {
    if network.is_production() || !params.allow_single_node_bootstrap {
        return production_bft_quorum(w);
    }
    match w {
        0 => None,
        1 => Some(1),
        2 => Some(2),
        3 => Some(2),
        _ => production_bft_quorum(w),
    }
}

/// `select_witnesses(Roster[h-1], block_seed[h-1], h)` (`SPEC-01 §6.3 #2`).
pub fn select_witnesses(
    roster: &BTreeMap<NodeId, RosterNodeLeaf>,
    prev_block_seed: &Hash32,
    block_height: u64,
    params: &ProtocolParams,
) -> Vec<NodeId> {
    let candidates: Vec<VrfCandidate<NodeId>> = roster
        .iter()
        .map(|(&nid, leaf)| {
            let warmed = block_height.saturating_sub(leaf.joined_block) >= params.blocks_per_epoch;
            VrfCandidate {
                id: nid,
                tier_priority: if warmed { 0 } else { 1 },
                sub_tier: if warmed { 0 } else { leaf.joined_block },
            }
        })
        .collect();
    select_vrf_top_k_nodes(
        &candidates,
        "LMR_SEL_WITNESS_V1",
        CborValue::Array(vec![
            CborValue::uint(block_height),
            CborValue::hash32(prev_block_seed),
        ]),
        params.steady_witness_count,
    )
}

/// `select_committee(Roster[H], block_seed[H], sender, seq_num, foundation, attempt)` (`SPEC-01 §6.3 #3`).
/// Returns `Some((valid_signers_for_attempt, required_votes))` or `None` if insufficient eligible nodes.
#[allow(clippy::too_many_arguments)]
pub fn select_committee(
    roster: &BTreeMap<NodeId, RosterNodeLeaf>,
    seed_at_ref: &Hash32,
    block_ref: u64,
    sender: &WalletId,
    seq_num: u64,
    foundation: &str,
    attempt: u8,
    network: Network,
    params: &ProtocolParams,
) -> Option<(Vec<NodeId>, usize)> {
    if attempt > 2 {
        return None;
    }
    let w_seats = roster.len();
    if w_seats == 0 {
        return None;
    }
    let allow_self = network == Network::Devnet && params.allow_single_node_bootstrap && w_seats == 1;
    let duty = select_witnesses(roster, seed_at_ref, block_ref + 1, params);
    let duty3: Vec<NodeId> = duty.into_iter().take(3).collect();

    let base_elig: Vec<NodeId> = roster
        .iter()
        .filter(|(_, v)| {
            v.supported_foundations_sorted.iter().any(|f| f == foundation)
                && (allow_self || &v.reward_wallet != sender)
        })
        .map(|(&nid, _)| nid)
        .collect();

    let avail_excl_3 = base_elig.iter().filter(|n| !duty3.contains(*n)).count();
    let avail_excl_1 = base_elig
        .iter()
        .filter(|n| duty3.first().copied() != Some(**n))
        .count();
    let paused = dynamic_proposer_pause(
        w_seats,
        &duty3,
        avail_excl_3,
        avail_excl_1,
        params.committee_size_m,
    );

    let candidates: Vec<VrfCandidate<NodeId>> = base_elig
        .into_iter()
        .filter(|n| !paused.contains(n))
        .map(|id| VrfCandidate {
            id,
            tier_priority: 0,
            sub_tier: 0,
        })
        .collect();

    let ranked = select_vrf_top_k_nodes(
        &candidates,
        "LMR_SEL_COMM_V1",
        CborValue::Array(vec![
            CborValue::hash32(seed_at_ref),
            CborValue::hash32(sender),
            CborValue::uint(seq_num),
            CborValue::text(foundation),
        ]),
        params.committee_size_m + 4,
    );

    let required_votes = if network.is_production() || !params.allow_single_node_bootstrap || w_seats >= 4 {
        if ranked.len() < params.committee_quorum_k {
            return None;
        }
        params.committee_quorum_k
    } else {
        match w_seats {
            3 => {
                if ranked.len() < 2 {
                    return None;
                }
                2
            }
            2 => {
                if ranked.is_empty() {
                    return None;
                }
                if ranked.len() >= 2 { 2 } else { 1 }
            }
            1 => {
                if ranked.is_empty() {
                    return None;
                }
                1
            }
            _ => unreachable!(),
        }
    };

    let m_base = params.committee_size_m.min(ranked.len());
    let pool_len = ranked.len().min(m_base + 2 * (attempt as usize));
    Some((ranked[..pool_len].to_vec(), required_votes))
}

/// `select_reviewers(Roster[panel_height], block_seed[panel_height], case_id, panel_epoch, ...)` (`SPEC-01 §6.3 #4`).
#[allow(clippy::too_many_arguments)]
pub fn select_reviewers(
    roster: &BTreeMap<NodeId, RosterNodeLeaf>,
    seed_at_panel: &Hash32,
    panel_height: u64,
    case_id: &Hash32,
    panel_epoch: u32,
    review_foundation: &str,
    excluded_nodes: &[NodeId],
    excluded_wallets: &[WalletId],
    params_panel: &ProtocolParams,
) -> Vec<NodeId> {
    let candidates: Vec<VrfCandidate<NodeId>> = roster
        .iter()
        .filter(|(nid, v)| {
            !v.leave_deferred
                && v.supported_foundations_sorted
                    .iter()
                    .any(|f| f == review_foundation)
                && !excluded_nodes.contains(*nid)
                && !excluded_wallets.contains(&v.reward_wallet)
        })
        .map(|(&nid, v)| {
            let warmed =
                panel_height.saturating_sub(v.joined_block) >= params_panel.blocks_per_epoch;
            VrfCandidate {
                id: nid,
                tier_priority: if warmed { 0 } else { 1 },
                sub_tier: if warmed { 0 } else { v.joined_block },
            }
        })
        .collect();
    if candidates.len() < params_panel.review_panel_size {
        return Vec::new();
    }
    select_vrf_top_k_nodes(
        &candidates,
        "LMR_SEL_REVIEW_V1",
        CborValue::Array(vec![
            CborValue::hash32(seed_at_panel),
            CborValue::hash32(case_id),
            CborValue::uint(panel_epoch as u64),
        ]),
        params_panel.review_panel_size,
    )
}

/// Read-only `recovery_view(H, recovery.toml)` projecting `recovery_seeds` into 10-slot `0x01` leaves
/// without ever mutating `State[H]` (`SPEC-01 §3.3 / C13 / A07`).
pub fn build_recovery_view(
    base_view: &dyn StateView,
    recovery: &RecoveryTuple,
    prev_roster: &BTreeMap<NodeId, RosterNodeLeaf>,
    active_foundations: &[String],
    params: &ProtocolParams,
) -> Result<BTreeMap<NodeId, RosterNodeLeaf>, BlockError> {
    if recovery.recovery_seeds.len() < 4 {
        return Err(BlockError::ProtocolRule("recovery_seeds.len() < 4"));
    }
    let mut prev_nid: Option<NodeId> = None;
    let mut seen_seed_pks = BTreeSet::new();
    let mut view = BTreeMap::new();

    for s in &recovery.recovery_seeds {
        s.auth_pubkey
            .validate_shape()
            .map_err(|_| BlockError::ProtocolRule("recovery seed invalid auth_pubkey shape"))?;
        if !params.enabled_sig_algs.contains(&s.auth_pubkey.alg_id) {
            return Err(BlockError::ProtocolRule(
                "recovery seed uses disabled sig_alg",
            ));
        }
        validate_seed_pubkey(&s.seed_pubkey, &params.enabled_seed_algs)
            .map_err(|_| BlockError::ProtocolRule("recovery seed has invalid seed_pubkey"))?;

        let nid = s.node_id();
        if let Some(p) = prev_nid
            && p >= nid
        {
            return Err(BlockError::ProtocolRule(
                "recovery_seeds not strictly ascending by node_id",
            ));
        }
        prev_nid = Some(nid);
        if !seen_seed_pks.insert(s.seed_pubkey.clone()) {
            return Err(BlockError::ProtocolRule("duplicate seed_pubkey in recovery.toml"));
        }
        if base_view
            .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_REVOKED, &nid))
            .is_some()
        {
            return Err(BlockError::ProtocolRule("revoked node in recovery_seeds"));
        }
        // Strict 0x01 ownership preservation: active node kept in recovery must preserve reward_wallet!
        if let Some(old) = prev_roster.get(&nid)
            && old.reward_wallet != s.reward_wallet
        {
            return Err(BlockError::ProtocolRule(
                "recovery seed reward_wallet mismatch with existing 0x01 roster leaf",
            ));
        }
        // A07 strict 0x02 ownership check: returning seed must preserve exact reward_wallet!
        if let Some(raw_ub) =
            base_view.get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_UNBOND, &nid))
            && let Ok(v) = decode_strict_cbor(&raw_ub)
            && let Ok(ub) = UnbondLeaf::from_cbor(&v)
            && ub.reward_wallet != s.reward_wallet
        {
            return Err(BlockError::ProtocolRule(
                "recovery returning seed reward_wallet mismatch with 0x02",
            ));
        }
        let joined_block = prev_roster
            .get(&nid)
            .map(|old| old.joined_block)
            .unwrap_or(recovery.halt_block);
        let mut foundations = active_foundations.to_vec();
        foundations.sort();
        foundations.dedup();
        view.insert(
            nid,
            RosterNodeLeaf {
                auth_pubkey: s.auth_pubkey.clone(),
                seed_pubkey: s.seed_pubkey.clone(),
                reward_wallet: s.reward_wallet,
                is_archive: s.is_archive,
                joined_block,
                lease_until_block: recovery.halt_block.saturating_add(params.lease_expiry_blocks),
                kernel_stack: "lean-cpp-4.36.0".to_string(),
                supported_foundations_sorted: foundations,
                supported_features_sorted: Vec::new(),
                leave_deferred: false,
            },
        );
    }
    Ok(view)
}

/// Resolve the authoritative pre-block roster for height `h` (`build_recovery_view` when
/// `history.recovery_for_block(h)` is active, else `history.roster_at(h - 1)`).
pub(crate) fn resolve_effective_pre_roster(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    h: u64,
    params_h: &ProtocolParams,
) -> Result<BTreeMap<NodeId, RosterNodeLeaf>, BlockError> {
    if h == 0 {
        return Err(BlockError::ProtocolRule("cannot resolve pre-roster for height 0"));
    }
    let prev_roster = history
        .roster_at(h - 1)
        .ok_or(BlockError::ProtocolRule("missing prev roster"))?;
    if let Some(recovery) = history.recovery_for_block(h) {
        if recovery.halt_block.saturating_add(1) != h {
            return Err(BlockError::ProtocolRule("recovery halt_block + 1 != h"));
        }
        let prev_meta = history
            .block_meta(h - 1)
            .ok_or(BlockError::ProtocolRule("missing prev meta for recovery"))?;
        if recovery.network != history.network() || recovery.halt_block_hash != prev_meta.header_hash
        {
            return Err(BlockError::ProtocolRule(
                "recovery network or halt_block_hash mismatch",
            ));
        }
        if recovery.prev_chain_hash != history.active_chain_hash(recovery.halt_block) {
            return Err(BlockError::ProtocolRule("recovery prev_chain_hash mismatch"));
        }
        let active_foundations = history.active_foundations_at(recovery.halt_block);
        build_recovery_view(base_view, recovery, &prev_roster, &active_foundations, params_h)
    } else {
        Ok(prev_roster)
    }
}

/// Project an already-applied historical social-recovery block's effective pre-roster for `height`
/// (used when validating historical `0x66 DOUBLE_SIGN_REPORT`s targeting a past recovery height).
pub(crate) fn project_historical_recovery_roster(
    recovery: &RecoveryTuple,
    prev_roster: &BTreeMap<NodeId, RosterNodeLeaf>,
    active_foundations: &[String],
    params: &ProtocolParams,
) -> BTreeMap<NodeId, RosterNodeLeaf> {
    let mut foundations = active_foundations.to_vec();
    foundations.sort();
    foundations.dedup();
    let mut view = BTreeMap::new();
    for s in &recovery.recovery_seeds {
        let nid = s.node_id();
        let joined_block = prev_roster
            .get(&nid)
            .map(|old| old.joined_block)
            .unwrap_or(recovery.halt_block);
        view.insert(
            nid,
            RosterNodeLeaf {
                auth_pubkey: s.auth_pubkey.clone(),
                seed_pubkey: s.seed_pubkey.clone(),
                reward_wallet: s.reward_wallet,
                is_archive: s.is_archive,
                joined_block,
                lease_until_block: recovery.halt_block.saturating_add(params.lease_expiry_blocks),
                kernel_stack: "lean-cpp-4.36.0".to_string(),
                supported_foundations_sorted: foundations.clone(),
                supported_features_sorted: Vec::new(),
                leave_deferred: false,
            },
        );
    }
    view
}
