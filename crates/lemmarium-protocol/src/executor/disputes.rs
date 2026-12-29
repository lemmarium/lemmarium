//! Phase 2 double-sign slashing (`0x66`), review rulings (`0x56`), dispute filing (`0x02`),
//! node balance slashing, and Phase 6.5 monotonic review panel seating (`SPEC-01 §6.1`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use lemmarium_crypto::{NodeId, WalletId, verify_auth_sig};

use crate::cbor::{CanonicalCbor, decode_strict_cbor};
use crate::consensus::double_sign_header_lt;
use crate::economics::{
    calc_dismissed_challenge_split, calc_required_challenge_bond, calc_slash_split,
    distribute_divmod,
};
use crate::params::ProtocolParams;
use crate::state_leaves::{
    CaseLeaf, PREFIX_ARCHIVE_SEAL, PREFIX_CASE, PREFIX_DOUBLE_SIGN_FACT, PREFIX_REJECT,
    PREFIX_REVOKED, PREFIX_ROSTER_NODE, PREFIX_STUB, PREFIX_UNBOND, PREFIX_UNMATURED_REWARD,
    RejectLeaf, RosterNodeLeaf, StubLeaf, U64Leaf, UnbondLeaf, WorkingState, key_hash32,
    parse_unmatured_reward_key,
};
use crate::state_view::{BlockError, StateTreeId, StateView};
use crate::types::{
    ArchivableItem, DoubleSignReport, Lemma, MAX_BLOB_RAW_BYTES, MAX_CHALLENGE_TOTAL_RAW_BYTES,
    ReviewCert, TAG_TX_GOAL_DECOMPOSE, TAG_TX_PROOF_PATCH, TAG_TX_PROOF_SUBMIT, TxHeader,
    TxPayloadHead, calc_case_id, calc_double_sign_fact_hash,
};

use super::goals::{
    apply_upheld_revocation_to_goals, load_all_cases, load_all_stubs, propagate_blocking_case,
    recompute_stub_dag, remove_blocking_case,
};
use super::selection::project_historical_recovery_roster;
use super::{
    BlockHistoryView, credit_node_reward, route_direct_ledger_fee, select_reviewers,
    select_witnesses, verify_and_consume_wallet_tx,
};

/// Sweep all remaining `0x32` earned bond, `0x02` unbonding escrow, and `0x33` unmatured rewards
/// for `node_id`, remove from `0x01`, and permanently record `0x03 || node_id -> [h]` (preserving first revoked_block).
pub(crate) fn slash_node_balances(state: &mut WorkingState<'_>, node_id: &NodeId, h: u64) -> Lemma {
    let mut slashed: Lemma = 0;

    let bond = state.get_earned_bond(node_id);
    if bond > 0 {
        slashed = slashed.saturating_add(bond);
        state.set_earned_bond(node_id, 0);
    }

    let ub_key = key_hash32(PREFIX_UNBOND, node_id);
    if let Some(ub) = state.get_typed::<UnbondLeaf>(StateTreeId::Roster, &ub_key) {
        slashed = slashed.saturating_add(ub.bond_lemma);
        state.delete(StateTreeId::Roster, ub_key);
    }

    let unmatured = state.scan_prefix(StateTreeId::Gas, &[PREFIX_UNMATURED_REWARD]);
    for (k, raw) in unmatured {
        if let Some((_, nid, _)) = parse_unmatured_reward_key(&k)
            && &nid == node_id
        {
            if let Ok(v) = decode_strict_cbor(&raw)
                && let Ok(amt) = U64Leaf::from_cbor(&v)
            {
                slashed = slashed.saturating_add(amt.0);
            }
            state.delete(StateTreeId::Gas, k);
        }
    }

    state.delete(StateTreeId::Roster, key_hash32(PREFIX_ROSTER_NODE, node_id));
    state.delete(StateTreeId::Roster, key_hash32(PREFIX_ARCHIVE_SEAL, node_id));
    let rev_key = key_hash32(PREFIX_REVOKED, node_id);
    if state.get_leaf(StateTreeId::Roster, &rev_key).is_none() {
        state.put_typed(StateTreeId::Roster, rev_key, &U64Leaf(h));
    }
    slashed
}

#[allow(clippy::too_many_arguments)]
pub(super) fn validate_and_apply_double_sign(
    state: &mut WorkingState<'_>,
    history: &dyn BlockHistoryView,
    report: &DoubleSignReport,
    pre_roster: &BTreeMap<NodeId, RosterNodeLeaf>,
    pre_unbonds: &BTreeMap<NodeId, UnbondLeaf>,
    h: u64,
    params_h: &ProtocolParams,
    burned: &mut Lemma,
    slashed_phase2: &mut BTreeSet<NodeId>,
) -> Result<(), BlockError> {
    if report.block_height == 0 || report.block_height > h {
        return Err(BlockError::ProtocolRule("0x66 block_height out of range"));
    }
    if report.whistleblower_node_id == report.witness_id {
        return Err(BlockError::ProtocolRule(
            "0x66 whistleblower_node_id cannot equal witness_id",
        ));
    }
    // Check idempotency key `0x06 || fact_hash`
    let fact_hash = calc_double_sign_fact_hash(
        &report.witness_id,
        report.block_height,
        report.round,
        report.step,
    );
    let fact_key = key_hash32(PREFIX_DOUBLE_SIGN_FACT, &fact_hash);
    if state.get_leaf(StateTreeId::Roster, &fact_key).is_some() {
        return Err(BlockError::ProtocolRule("duplicate 0x66 double-sign fact"));
    }

    // Verify canonical ordering `vote_a.header_hash < vote_b.header_hash` (`F1`)
    if report.vote_a.block_height != report.block_height
        || report.vote_b.block_height != report.block_height
        || report.vote_a.round != report.round
        || report.vote_b.round != report.round
        || report.vote_a.witness_id != report.witness_id
        || report.vote_b.witness_id != report.witness_id
    {
        return Err(BlockError::ProtocolRule("0x66 vote fields mismatch report"));
    }
    if !double_sign_header_lt(&report.vote_a.header_hash_opt, &report.vote_b.header_hash_opt) {
        return Err(BlockError::ProtocolRule("0x66 votes not in canonical CBOR order"));
    }

    // Verify witness_id was in `select_witnesses(block_height)` (using effective recovery view if applicable!)
    let bh_prev = report.block_height - 1;
    let hist_meta = history
        .block_meta(bh_prev)
        .ok_or(BlockError::ProtocolRule("missing meta for 0x66 block_height - 1"))?;
    let hist_params = if report.block_height == h {
        params_h.clone()
    } else {
        history.params_at(report.block_height)
    };
    let hist_roster = if report.block_height == h {
        pre_roster.clone()
    } else {
        let raw_roster = history
            .roster_at(bh_prev)
            .ok_or(BlockError::ProtocolRule("missing roster for 0x66 block_height - 1"))?;
        if let Some(rec) = history.recovery_for_block(report.block_height) {
            let active_f = history.active_foundations_at(rec.halt_block);
            project_historical_recovery_roster(rec, &raw_roster, &active_f, &hist_params)
        } else {
            raw_roster
        }
    };
    let witnesses = select_witnesses(
        &hist_roster,
        &hist_meta.next_block_seed,
        report.block_height,
        &hist_params,
    );
    if !witnesses.contains(&report.witness_id) {
        return Err(BlockError::ProtocolRule("0x66 witness_id not in witnesses(block_height)"));
    }

    // Lookup witness pubkey (0x01 -> 0x02 -> hist_roster)
    let witness_pk = pre_roster
        .get(&report.witness_id)
        .map(|r| r.auth_pubkey.clone())
        .or_else(|| pre_unbonds.get(&report.witness_id).map(|u| u.auth_pubkey.clone()))
        .or_else(|| hist_roster.get(&report.witness_id).map(|r| r.auth_pubkey.clone()))
        .ok_or(BlockError::ProtocolRule("0x66 witness pubkey not found"))?;

    let network = history.network();
    let vote_ctx = history.active_chain_hash(report.block_height);
    let (da, db) = match report.step {
        1 => (
            report.vote_a.prevote_digest(network, &vote_ctx),
            report.vote_b.prevote_digest(network, &vote_ctx),
        ),
        2 => (
            report.vote_a.precommit_digest(network, &vote_ctx),
            report.vote_b.precommit_digest(network, &vote_ctx),
        ),
        _ => return Err(BlockError::ProtocolRule("0x66 invalid step")),
    };
    verify_auth_sig(
        &witness_pk,
        &da,
        &report.vote_a.sig,
        &hist_params.enabled_sig_algs,
    )
        .map_err(|_| BlockError::InvalidSignature("0x66 vote_a sig"))?;
    verify_auth_sig(
        &witness_pk,
        &db,
        &report.vote_b.sig,
        &hist_params.enabled_sig_algs,
    )
        .map_err(|_| BlockError::InvalidSignature("0x66 vote_b sig"))?;

    // Verify whistleblower signature & resolve reward wallet (`Roster[h-1] -> 0x02[h-1] -> Roster[bh-1]`)
    let (wb_pk, wb_wallet) = pre_roster
        .get(&report.whistleblower_node_id)
        .map(|r| (r.auth_pubkey.clone(), r.reward_wallet))
        .or_else(|| {
            pre_unbonds
                .get(&report.whistleblower_node_id)
                .map(|u| (u.auth_pubkey.clone(), u.reward_wallet))
        })
        .or_else(|| {
            hist_roster
                .get(&report.whistleblower_node_id)
                .map(|r| (r.auth_pubkey.clone(), r.reward_wallet))
        })
        .ok_or(BlockError::ProtocolRule("0x66 whistleblower node not found"))?;

    let wb_ctx = history.active_chain_hash(h);
    let wb_digest = report.whistleblower_digest(network, &wb_ctx);
    verify_auth_sig(
        &wb_pk,
        &wb_digest,
        &report.whistleblower_sig,
        &params_h.enabled_sig_algs,
    )
        .map_err(|_| BlockError::InvalidSignature("0x66 whistleblower sig"))?;

    // Record idempotency key, slash all balances, 50% bounty -> whistleblower_wallet, remainder burned
    state.put_typed(StateTreeId::Roster, fact_key, &U64Leaf(h));
    let slashed = slash_node_balances(state, &report.witness_id, h);
    slashed_phase2.insert(report.witness_id);

    let (bounty, burn_amt) = calc_slash_split(slashed);
    *burned = burned.saturating_add(burn_amt);
    if bounty > 0 {
        if state
            .get_leaf(
                StateTreeId::Roster,
                &key_hash32(PREFIX_REVOKED, &report.whistleblower_node_id),
            )
            .is_some()
        {
            *burned = burned.saturating_add(bounty);
        } else {
            let mut w = state.get_wallet(&wb_wallet);
            w.balance = w.balance.saturating_add(bounty);
            state.put_wallet(&wb_wallet, &w);
        }
    }
    Ok(())
}

pub(super) fn validate_and_apply_review_cert(
    state: &mut WorkingState<'_>,
    history: &dyn BlockHistoryView,
    cert: &ReviewCert,
    h: u64,
    params_h: &ProtocolParams,
    burned: &mut Lemma,
    slashed_phase2: &mut BTreeSet<NodeId>,
) -> Result<(), BlockError> {
    let ruling = &cert.ruling;
    let case_key = key_hash32(PREFIX_CASE, &ruling.case_id);
    let mut case_leaf = state
        .get_typed::<CaseLeaf>(StateTreeId::Goals, &case_key)
        .ok_or(BlockError::ProtocolRule("0x56 target case missing"))?;

    if case_leaf.status != CaseLeaf::STATUS_IN_REVIEW {
        return Err(BlockError::ProtocolRule("0x56 case not IN_REVIEW"));
    }
    if ruling.panel_height != case_leaf.panel_height
        || ruling.panel_epoch != case_leaf.panel_epoch
        || ruling.target_tx_cid != case_leaf.target_tx_cid
    {
        return Err(BlockError::ProtocolRule(
            "0x56 ruling panel_height/panel_epoch/target mismatch",
        ));
    }

    // L-3: active panel parameters frozen at `case.panel_height`!
    let panel_params = history.params_at(case_leaf.panel_height);
    let panel_roster = history
        .roster_at(case_leaf.panel_height)
        .ok_or(BlockError::ProtocolRule("missing roster at panel_height"))?;
    let panel_meta = history
        .block_meta(case_leaf.panel_height)
        .ok_or(BlockError::ProtocolRule("missing meta at panel_height"))?;
    let panel = select_reviewers(
        &panel_roster,
        &panel_meta.next_block_seed,
        case_leaf.panel_height,
        &ruling.case_id,
        case_leaf.panel_epoch,
        &case_leaf.review_foundation,
        &case_leaf.excluded_nodes_sorted,
        &case_leaf.excluded_wallets_sorted,
        &panel_params,
    );
    if cert.votes.len() < panel_params.review_quorum {
        return Err(BlockError::ProtocolRule("0x56 insufficient review votes"));
    }

    let network = history.network();
    let panel_ctx = history.active_chain_hash(case_leaf.panel_height);
    let mut prev_nid: Option<NodeId> = None;
    let mut voter_wallets: Vec<(NodeId, WalletId)> = Vec::with_capacity(cert.votes.len());

    for (nid, sig) in &cert.votes {
        if let Some(p) = prev_nid
            && p >= *nid
        {
            return Err(BlockError::ProtocolRule("0x56 votes not strictly ascending"));
        }
        prev_nid = Some(*nid);
        if !panel.contains(nid) {
            return Err(BlockError::ProtocolRule("0x56 voter not in selected review panel"));
        }
        let reviewer_leaf = panel_roster
            .get(nid)
            .ok_or(BlockError::ProtocolRule("0x56 reviewer missing in panel_roster"))?;
        let digest = ruling.vote_digest(network, &panel_ctx, nid);
        verify_auth_sig(
            &reviewer_leaf.auth_pubkey,
            &digest,
            sig,
            &panel_params.enabled_sig_algs,
        )
            .map_err(|_| BlockError::InvalidSignature("0x56 review vote sig"))?;
        voter_wallets.push((*nid, reviewer_leaf.reward_wallet));
    }

    let bond = case_leaf.bond_lemma;
    case_leaf.bond_lemma = 0;

    match ruling.verdict {
        1 | 2 => {
            // 1 = UPHELD_COMMITTEE_LIE, 2 = UPHELD_KERNEL_OR_EXPORT_BUG
            if ruling.verdict == 1 {
                if ruling.offending_nodes.is_empty() {
                    return Err(BlockError::ProtocolRule(
                        "UPHELD_COMMITTEE_LIE requires non-empty offending_nodes",
                    ));
                }
                for w in ruling.offending_nodes.windows(2) {
                    if w[0] >= w[1] {
                        return Err(BlockError::ProtocolRule(
                            "offending_nodes not strictly ascending",
                        ));
                    }
                }
                for off in &ruling.offending_nodes {
                    if !case_leaf.at_risk_nodes_sorted.contains(off) {
                        return Err(BlockError::ProtocolRule(
                            "offending_node not in case.at_risk_nodes_sorted",
                        ));
                    }
                }
                let mut total_slashed: Lemma = 0;
                for off in &ruling.offending_nodes {
                    total_slashed =
                        total_slashed.saturating_add(slash_node_balances(state, off, h));
                    slashed_phase2.insert(*off);
                }
                let (bounty, burn_amt) = calc_slash_split(total_slashed);
                *burned = burned.saturating_add(burn_amt);
                if bounty > 0 {
                    let mut pw = state.get_wallet(&case_leaf.payout_wallet);
                    pw.balance = pw.balance.saturating_add(bounty);
                    state.put_wallet(&case_leaf.payout_wallet, &pw);
                }
                case_leaf.status = CaseLeaf::STATUS_UPHELD_LIE;
            } else {
                if !ruling.offending_nodes.is_empty() {
                    return Err(BlockError::ProtocolRule(
                        "0x56 UPHELD_KERNEL_OR_EXPORT_BUG must have empty offending_nodes",
                    ));
                }
                case_leaf.status = CaseLeaf::STATUS_UPHELD_BUG;
            }
            state.put_typed(StateTreeId::Goals, case_key, &case_leaf);

            // Refund challenge bond in full to challenger
            if bond > 0 {
                let mut ch_w = state.get_wallet(&case_leaf.challenger);
                ch_w.balance = ch_w.balance.saturating_add(bond);
                state.put_wallet(&case_leaf.challenger, &ch_w);
            }

            // Apply upheld effect to either 0x15 (FALSE_REJECT_PROOF) or 0x11 (confirmed stub)
            let rej_key = key_hash32(PREFIX_REJECT, &case_leaf.target_tx_cid);
            if let Some(mut rej) = state.get_typed::<RejectLeaf>(StateTreeId::Stubs, &rej_key) {
                rej.reject_kind = 0; // REVOKED_FALSE_REJECT
                state.put_typed(StateTreeId::Stubs, rej_key, &rej);
            } else {
                let stub_key = key_hash32(PREFIX_STUB, &case_leaf.target_tx_cid);
                if let Some(mut target_stub) =
                    state.get_typed::<StubLeaf>(StateTreeId::Stubs, &stub_key)
                {
                    target_stub.orig_revoked = true;
                    target_stub.status = StubLeaf::STATUS_REVOKED_UNSOUND;
                    let is_patch = target_stub.tx_kind == TAG_TX_PROOF_PATCH;
                    state.put_typed(StateTreeId::Stubs, stub_key, &target_stub);

                    // C03: if revoking a patch, only clear `active_patch_cid_opt` on roots still pointing to THIS patch!
                    if is_patch {
                        let all_stubs = load_all_stubs(state);
                        for (root_cid, mut root) in all_stubs {
                            if root.active_patch_cid_opt == Some(case_leaf.target_tx_cid) {
                                root.active_patch_cid_opt = None;
                                state.put_typed(
                                    StateTreeId::Stubs,
                                    key_hash32(PREFIX_STUB, &root_cid),
                                    &root,
                                );
                            }
                        }
                    }
                    let bad_stubs = recompute_stub_dag(state);
                    apply_upheld_revocation_to_goals(
                        state,
                        &case_leaf.target_tx_cid,
                        &bad_stubs,
                        &ruling.case_id,
                    );
                }
            }
        }
        3 => {
            // DISMISSED
            if !ruling.offending_nodes.is_empty() {
                return Err(BlockError::ProtocolRule(
                    "0x56 DISMISSED must have empty offending_nodes",
                ));
            }
            case_leaf.status = CaseLeaf::STATUS_DISMISSED;
            state.put_typed(StateTreeId::Goals, case_key, &case_leaf);
            remove_blocking_case(state, &ruling.case_id);
            let (rev_pool, burn_amt) = calc_dismissed_challenge_split(bond);
            *burned = burned.saturating_add(burn_amt);
            let shares = distribute_divmod(rev_pool, voter_wallets.len());
            for ((nid, rw), share) in voter_wallets.iter().zip(shares) {
                credit_node_reward(state, nid, rw, share, h, params_h, burned);
            }
        }
        _ => return Err(BlockError::ProtocolRule("invalid 0x56 ruling verdict")),
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn validate_and_apply_filed_dispute(
    state: &mut WorkingState<'_>,
    history: &dyn BlockHistoryView,
    hdr: &TxHeader,
    h: u64,
    current_transfer_fee: Lemma,
    ema_prev: Lemma,
    orig_proposer_id: &NodeId,
    proposer_wallet: &WalletId,
    pre_roster: &BTreeMap<NodeId, RosterNodeLeaf>,
    pre_unbonds: &BTreeMap<NodeId, UnbondLeaf>,
    params_h: &ProtocolParams,
    burned: &mut Lemma,
    new_archivable_disputes: &mut Vec<ArchivableItem>,
) -> Result<(), BlockError> {
    let TxPayloadHead::ProofChallenge {
        challenge_kind,
        target_tx_cid,
        foundation,
        max_bond_lemma,
        max_fee_lemma,
        content_manifest,
    } = &hdr.payload_head
    else {
        return Err(BlockError::ProtocolRule("non-0x02 tx in filed_disputes"));
    };

    if *max_fee_lemma < current_transfer_fee {
        return Err(BlockError::ProtocolRule("0x02 max_fee_lemma < current_transfer_fee"));
    }

    // Enforce exact SPEC-01 §1.2 content_manifest rules by challenge_kind (CRITICAL-03)
    match *challenge_kind {
        1 | 2 => {
            if !content_manifest.is_empty() {
                return Err(BlockError::ProtocolRule(
                    "0x02 challenge_kind 1/2 must have empty content_manifest",
                ));
            }
        }
        3 | 4 => {
            if content_manifest.len() != 1 {
                return Err(BlockError::ProtocolRule(
                    "0x02 challenge_kind 3/4 requires exactly 1 evidence blob",
                ));
            }
            let b = &content_manifest[0];
            if b.role != 5 || b.raw_bytes == 0 || b.raw_bytes > MAX_BLOB_RAW_BYTES {
                return Err(BlockError::ProtocolRule(
                    "0x02 challenge_kind 3/4 blob must have role=5 and raw_bytes in 1..=262_144",
                ));
            }
        }
        5 => {
            if content_manifest.is_empty() || content_manifest.len() > 33 {
                return Err(BlockError::ProtocolRule(
                    "0x02 challenge_kind 5 requires 1..=33 evidence blobs",
                ));
            }
            let mut total_raw: u64 = 0;
            for b in content_manifest {
                if b.role != 5 || b.raw_bytes == 0 || b.raw_bytes > MAX_BLOB_RAW_BYTES {
                    return Err(BlockError::ProtocolRule(
                        "0x02 challenge_kind 5 blob must have role=5 and raw_bytes in 1..=262_144",
                    ));
                }
                total_raw = total_raw.saturating_add(b.raw_bytes as u64);
            }
            if total_raw > MAX_CHALLENGE_TOTAL_RAW_BYTES {
                return Err(BlockError::ProtocolRule(
                    "0x02 challenge_kind 5 total evidence raw_bytes exceeds 384 KiB",
                ));
            }
        }
        _ => return Err(BlockError::ProtocolRule("invalid 0x02 challenge_kind")),
    }

    // Ensure at most 1 active pending/in-review case per target_tx_cid & compute monotonic case_nonce
    let existing_cases = load_all_cases(state);
    let mut case_nonce: u32 = 0;
    for c in existing_cases.values() {
        if &c.target_tx_cid == target_tx_cid {
            if c.is_active() {
                return Err(BlockError::ProtocolRule(
                    "target_tx_cid already has an active dispute case",
                ));
            }
            case_nonce = case_nonce.max(c.case_nonce + 1);
        }
    }

    // Self-contained lookup from S[h-1] (0x11 for kinds 1..=4, 0x15 for kind 5) + foundation validation (CRITICAL-02 / HIGH-08)
    let (target_cu, at_risk_nodes_sorted, is_stub_target) = match *challenge_kind {
        1..=4 => {
            let stub = state
                .get_typed::<StubLeaf>(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, target_tx_cid))
                .ok_or(BlockError::ProtocolRule("0x02 target stub missing in 0x11"))?;
            if !matches!(
                stub.tx_kind,
                TAG_TX_PROOF_SUBMIT | TAG_TX_PROOF_PATCH | TAG_TX_GOAL_DECOMPOSE
            ) {
                return Err(BlockError::ProtocolRule("0x02 target tx_kind not challengeable"));
            }
            if stub.status == StubLeaf::STATUS_REVOKED_UNSOUND || stub.orig_revoked {
                return Err(BlockError::ProtocolRule(
                    "0x02 target already revoked (cannot re-challenge orig_revoked stub)",
                ));
            }
            if matches!(*challenge_kind, 1 | 2) {
                if foundation != &stub.foundation {
                    return Err(BlockError::ProtocolRule(
                        "0x02 challenge_kind 1/2 foundation must match target stub foundation",
                    ));
                }
            } else if !history
                .active_foundations_at(h)
                .iter()
                .any(|f| f == foundation)
            {
                return Err(BlockError::ProtocolRule(
                    "0x02 challenge_kind 3/4 foundation not active at height h",
                ));
            }
            (stub.cu_declared, stub.signers_sorted, true)
        }
        5 => {
            let rej = state
                .get_typed::<RejectLeaf>(
                    StateTreeId::Stubs,
                    &key_hash32(PREFIX_REJECT, target_tx_cid),
                )
                .ok_or(BlockError::ProtocolRule("0x02 kind=5 target missing in 0x15"))?;
            if !(1..=5).contains(&rej.reject_kind) {
                return Err(BlockError::ProtocolRule(
                    "0x02 kind=5 only valid for reject_kind 1..=5",
                ));
            }
            if !history
                .active_foundations_at(h)
                .iter()
                .any(|f| f == foundation)
            {
                return Err(BlockError::ProtocolRule(
                    "0x02 challenge_kind 5 foundation not active at height h",
                ));
            }
            (rej.cu_declared, rej.signers_sorted, false)
        }
        _ => unreachable!(),
    };

    let required_bond = calc_required_challenge_bond(target_cu, ema_prev, params_h);
    if *max_bond_lemma < required_bond {
        return Err(BlockError::ProtocolRule("0x02 max_bond_lemma < required_bond"));
    }

    // Verify sig, consume 64-slot window, debit fee + bond
    let mut wallet = verify_and_consume_wallet_tx(
        state,
        history,
        hdr,
        h,
        params_h.tx_inclusion_window_blocks,
        params_h,
    )?;
    let total_debit = current_transfer_fee
        .checked_add(required_bond)
        .ok_or(BlockError::ProtocolRule("0x02 debit overflow"))?;
    if wallet.balance < total_debit {
        return Err(BlockError::ProtocolRule("insufficient balance for 0x02 challenge"));
    }
    wallet.balance -= total_debit;
    state.put_wallet(&hdr.sender, &wallet);

    // Fee routing (does NOT count toward U_tr!)
    route_direct_ledger_fee(
        state,
        current_transfer_fee,
        orig_proposer_id,
        proposer_wallet,
        h,
        params_h,
        burned,
    );

    // Build excluded_wallets_sorted from signers in Roster[h-1] U 0x02[h-1] + challenger
    let mut excl_wallets = BTreeSet::new();
    excl_wallets.insert(hdr.sender);
    for nid in &at_risk_nodes_sorted {
        if let Some(r) = pre_roster.get(nid) {
            excl_wallets.insert(r.reward_wallet);
        }
        if let Some(u) = pre_unbonds.get(nid) {
            excl_wallets.insert(u.reward_wallet);
        }
    }

    let case_id = calc_case_id(target_tx_cid, case_nonce);
    let case_leaf = CaseLeaf {
        target_tx_cid: *target_tx_cid,
        case_nonce,
        filed_block: h,
        panel_height: 0,
        panel_epoch: 0,
        review_foundation: foundation.clone(),
        challenger: hdr.sender,
        payout_wallet: hdr.sender,
        at_risk_nodes_sorted: at_risk_nodes_sorted.clone(),
        excluded_nodes_sorted: at_risk_nodes_sorted,
        excluded_wallets_sorted: excl_wallets.into_iter().collect(),
        bond_lemma: required_bond,
        status: CaseLeaf::STATUS_PENDING_PANEL,
    };
    state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_CASE, &case_id), &case_leaf);

    if is_stub_target {
        propagate_blocking_case(state, target_tx_cid, &case_id);
    }

    // Append role=5 evidence blobs to ArchivableList[h]
    let tx_cid = hdr.tx_cid();
    for (idx, b) in content_manifest.iter().enumerate() {
        if b.role == 5 {
            new_archivable_disputes.push(ArchivableItem {
                tx_cid,
                blob_index: idx as u16,
                content_role: b.role,
                raw_bytes: b.raw_bytes,
                chunk_root: b.chunk_root,
            });
        }
    }
    Ok(())
}

/// Phase 6.5: Monotonic `panel_epoch` review panel seating & timeout re-draw (`SPEC-01 §6.1`).
pub(super) fn advance_review_panels_phase65(
    state: &mut WorkingState<'_>,
    history: &dyn BlockHistoryView,
    roster_after_phase6: &BTreeMap<NodeId, RosterNodeLeaf>,
    h: u64,
    params_h: &ProtocolParams,
) {
    let cases_all = load_all_cases(state);
    for (case_id, mut c) in cases_all {
        if !c.is_active() {
            continue;
        }
        let eligible_rev_count = roster_after_phase6
            .iter()
            .filter(|(nid, v)| {
                !v.leave_deferred
                    && v.supported_foundations_sorted
                        .iter()
                        .any(|f| f == &c.review_foundation)
                    && !c.excluded_nodes_sorted.contains(*nid)
                    && !c.excluded_wallets_sorted.contains(&v.reward_wallet)
            })
            .count();

        if c.status == CaseLeaf::STATUS_PENDING_PANEL {
            if eligible_rev_count >= params_h.review_panel_size {
                if c.panel_height > 0 {
                    c.panel_epoch = c.panel_epoch.saturating_add(1);
                } else {
                    c.panel_epoch = 0;
                }
                c.panel_height = h;
                c.status = CaseLeaf::STATUS_IN_REVIEW;
                state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_CASE, &case_id), &c);
            }
        } else if c.status == CaseLeaf::STATUS_IN_REVIEW {
            let panel_params = if c.panel_height == h {
                params_h.clone()
            } else {
                history.params_at(c.panel_height)
            };
            if h >= c.panel_height.saturating_add(panel_params.panel_timeout_blocks) {
                if eligible_rev_count >= params_h.review_panel_size {
                    c.panel_epoch = c.panel_epoch.saturating_add(1);
                    c.panel_height = h;
                } else {
                    c.status = CaseLeaf::STATUS_PENDING_PANEL;
                    // Keep panel_height (>0) and panel_epoch intact!
                }
                state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_CASE, &case_id), &c);
            }
        }
    }
}
