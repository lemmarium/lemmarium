//! Standalone cryptographic pre-checks for mempool admission, P2P forwarding, and fresh
//! `0x61 BLOCK_PROPOSE` evidence (`ProposeEvidence`, `0x80/0x81`, `0x64`, `0x02`, `0x55`, `0x56`,
//! `0x66`, `0x31/0x32`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use lemmarium_crypto::{
    Hash32, NodeId, validate_seed_pubkey, verify_auth_sig, verify_seed_reveal,
};

use crate::cbor::CanonicalCbor;
use crate::economics::{
    calc_min_goal_escrow, calc_required_commit_deposit, calc_transfer_fee_lemma,
};
use crate::seal::MAX_SEALED_SECTORS;
use crate::state_leaves::{
    CaseLeaf, GasSingletonLeaf, GoalLeaf, PREFIX_CASE, PREFIX_GOAL, PREFIX_REVOKED,
    PREFIX_ROSTER_NODE, PREFIX_UNBOND, WorkingState, key_gas_singleton, key_hash32, key_str,
};
use crate::state_view::{BlockError, StateTreeId, StateView};
use crate::types::{
    BlockBody, BlockHeader, CommitteeOutcome, DOMAIN_BLS_POP_V1, DOMAIN_NODE_REG_V1,
    DoubleSignReport, NodeControl, NodeControlEnvelope, ProposeEvidence, ReviewCert, ReviewVote,
    TAG_TX_DEVNET_AIRDROP, TAG_TX_GOAL_COMMIT, TAG_TX_GOAL_SPONSOR, TAG_TX_NODE_BOND,
    TAG_TX_PROOF_CHALLENGE, TAG_TX_QED_TRANSFER, TxExecutionRecord, TxHeader, TxPayloadHead,
    sign_digest,
};

use super::archive_audit::{
    compute_archive_audit_slice, verify_archive_audit_proof, verify_da_receipt,
};
use super::compile_tx::validate_compile_tx_structure;
use super::disputes::{
    validate_and_apply_double_sign, validate_and_apply_filed_dispute,
    validate_and_apply_review_cert,
};
use super::goals::load_all_commits;
use super::selection::resolve_effective_pre_roster;
use super::{
    BlockHistoryView, load_roster_map, load_unbond_map, select_committee, select_reviewers,
    validate_kernel_stack, validate_node_capabilities, verify_and_consume_wallet_tx,
};

/// Verify fresh proposal `ProposeEvidence` (`SPEC-01 §3.3 & §6.1`) — MUST be called on every
/// `0x61 BLOCK_PROPOSE` with `locked_qc == None`!
///
/// Enforces:
/// 1. Every `tx_cid` in `body.da_confirmed_txs` is backed by `>= min(da_required_copies, M_arch)`
///    distinct valid `0x78 DA_RECEIPT`s from `active_archives[h-1] \ slashed_phase2`.
/// 2. On audit blocks with `ArchivableList[h-1].len() > 0`, every `nid` in
///    `body.passed_archive_nodes` is backed by a valid `0x76 ARCHIVE_AUDIT_PROOF` in `evidence`.
pub fn verify_propose_evidence<F>(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    header: &BlockHeader,
    body: &BlockBody,
    evidence: &ProposeEvidence,
    manifest_hash_lookup: F,
) -> Result<(), BlockError>
where
    F: Fn(&Hash32) -> Option<Hash32>,
{
    let h = header.block_height;
    if h == 0 {
        return Err(BlockError::ProtocolRule("cannot verify ProposeEvidence at height 0"));
    }
    let params_h = history.params_at(h);

    // Enforce ProposeEvidence length caps (HIGH-06)
    if evidence.node_controls.len() > 512
        || evidence.archive_audits.len() > params_h.max_archive_audits_per_block
        || evidence.da_receipts.len() > 512
    {
        return Err(BlockError::ProtocolRule(
            "ProposeEvidence list exceeds hard per-block cap",
        ));
    }

    // Mirror CRITICAL-01: every dropped_nodes reason MUST be 1 (GRACEFUL_LEAVE) or 2 (LEASE_EXPIRED)
    for &(_, reason) in &body.dropped_nodes {
        if !matches!(reason, 1 | 2) {
            return Err(BlockError::ProtocolRule(
                "body.dropped_nodes reason must be 1 (GRACEFUL_LEAVE) or 2 (LEASE_EXPIRED)",
            ));
        }
    }

    // Derive full Phase 2 slashed set: BOTH double signs AND verdict=1 review rulings (HIGH-06!)
    let mut slashed_phase2: BTreeSet<NodeId> = BTreeSet::new();
    for ds in &body.double_sign_slashes {
        slashed_phase2.insert(ds.witness_id);
    }
    for cert in &body.resolved_disputes {
        if cert.ruling.verdict == 1 {
            slashed_phase2.extend(cert.ruling.offending_nodes.iter().copied());
        }
    }

    let effective_pre_roster = resolve_effective_pre_roster(base_view, history, h, &params_h)?;

    // 1. Verify `body.da_confirmed_txs` backed by `>= min(r, M_arch)` distinct valid `0x78` receipts
    if !body.da_confirmed_txs.is_empty() {
        let valid_archives: BTreeSet<NodeId> = if history.recovery_for_block(h).is_some() {
            effective_pre_roster
                .iter()
                .filter(|(nid, v)| v.is_archive && !slashed_phase2.contains(*nid))
                .map(|(&nid, _)| nid)
                .collect()
        } else {
            let gas_prev = base_view
                .get_leaf(StateTreeId::Gas, &key_gas_singleton())
                .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok())
                .ok_or(BlockError::ProtocolRule("missing gas singleton"))?;
            gas_prev
                .active_archives_sorted
                .iter()
                .copied()
                .filter(|nid| !slashed_phase2.contains(nid))
                .collect()
        };
        if valid_archives.is_empty() {
            return Err(BlockError::ProtocolRule(
                "da_confirmed_txs non-empty while M_arch == 0",
            ));
        }
        let required = params_h.da_required_copies.min(valid_archives.len());
        let mut by_tx: BTreeMap<Hash32, BTreeSet<NodeId>> = BTreeMap::new();
        for rcpt in &evidence.da_receipts {
            if !body.da_confirmed_txs.contains(&rcpt.tx_cid) {
                continue;
            }
            let exp_mh = manifest_hash_lookup(&rcpt.tx_cid).ok_or(BlockError::ProtocolRule(
                "da_confirmed_tx missing manifest_hash for 0x78 DaReceipt verification",
            ))?;
            verify_da_receipt(base_view, history, rcpt, h, &exp_mh, &valid_archives)?;
            by_tx
                .entry(rcpt.tx_cid)
                .or_default()
                .insert(rcpt.archive_node_id);
        }
        for cid in &body.da_confirmed_txs {
            let count = by_tx.get(cid).map_or(0, BTreeSet::len);
            if count < required {
                return Err(BlockError::ProtocolRule(
                    "da_confirmed_tx lacks required distinct valid 0x78 DaReceipts",
                ));
            }
        }
    }

    // 2. Verify `body.passed_archive_nodes` backed by valid `0x76` proofs when `ArchivableList[h-1] > 0`
    if h.is_multiple_of(params_h.archive_audit_interval_blocks)
        && history.archivable_list_len(h - 1) > 0
        && !body.passed_archive_nodes.is_empty()
    {
        let audit_slice = compute_archive_audit_slice(base_view, history, h, &slashed_phase2);
        let mut proven: BTreeSet<NodeId> = BTreeSet::new();
        for proof in &evidence.archive_audits {
            if !body.passed_archive_nodes.contains(&proof.archive_node_id) {
                continue;
            }
            verify_archive_audit_proof(base_view, history, proof, h, &audit_slice)?;
            proven.insert(proof.archive_node_id);
        }
        for nid in &body.passed_archive_nodes {
            if !proven.contains(nid) {
                return Err(BlockError::ProtocolRule(
                    "passed_archive_nodes member missing valid 0x76 ArchiveAuditProof in ProposeEvidence",
                ));
            }
        }
    }

    // 3. Verify `body.node_updates` and non-deferred `GRACEFUL_LEAVE` (`reason == 1`) in
    //    `body.dropped_nodes` are backed by valid `0x32/0x31` `NodeControlEnvelope`s in `evidence.node_controls`.
    if !body.node_updates.is_empty() || body.dropped_nodes.iter().any(|&(_, r)| r == 1) {
        let mut verified_hb: BTreeMap<NodeId, &NodeControl> = BTreeMap::new();
        let mut verified_leave: BTreeSet<NodeId> = BTreeSet::new();
        for env in &evidence.node_controls {
            verify_node_control_envelope(base_view, history, env, h)?;
            match &env.control {
                NodeControl::Heartbeat { .. } => {
                    verified_hb.insert(env.node_id, &env.control);
                }
                NodeControl::Leave => {
                    verified_leave.insert(env.node_id);
                }
            }
        }
        for upd in &body.node_updates {
            let Some(NodeControl::Heartbeat {
                is_archive,
                supported_foundations,
                supported_features,
                seal_commitment_opt,
            }) = verified_hb.get(&upd.node_id)
            else {
                return Err(BlockError::ProtocolRule(
                    "body.node_updates entry missing valid 0x32 NodeControlEnvelope in ProposeEvidence",
                ));
            };
            if *is_archive != upd.is_archive
                || supported_foundations != &upd.supported_foundations
                || supported_features != &upd.supported_features
                || seal_commitment_opt != &upd.seal_commitment_opt
            {
                return Err(BlockError::ProtocolRule(
                    "body.node_updates payload mismatches 0x32 NodeControlEnvelope",
                ));
            }
        }
        for &(nid, reason) in &body.dropped_nodes {
            if reason == 1 {
                let already_deferred = effective_pre_roster
                    .get(&nid)
                    .is_some_and(|leaf| leaf.leave_deferred);
                if !already_deferred && !verified_leave.contains(&nid) {
                    return Err(BlockError::ProtocolRule(
                        "GRACEFUL_LEAVE in body.dropped_nodes missing valid 0x31 NodeControlEnvelope",
                    ));
                }
            }
        }
    }

    Ok(())
}

/// Standalone cryptographic admission check for `0x80 COMMITTEE_CONFIRM` / `0x81 COMMITTEE_REJECT`
/// `TxExecutionRecord`s BEFORE entering node mempools or triggering Archive DA promotion (`SPEC-01 §3.2`).
pub fn verify_tx_execution_record_for_pool(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    record: &TxExecutionRecord,
    h_next: u64,
) -> Result<(), BlockError> {
    if h_next == 0 {
        return Err(BlockError::ProtocolRule("h_next == 0"));
    }
    let hdr = &record.tx_header;
    let cert = &record.outcome_cert;
    let outcome = &cert.outcome;
    if !hdr.payload_head.is_compile_tx() {
        return Err(BlockError::ProtocolRule("non-compile tx in TxExecutionRecord"));
    }
    let tx_cid = hdr.tx_cid();
    if outcome.tx_cid != tx_cid || outcome.block_ref != hdr.block_ref {
        return Err(BlockError::ProtocolRule("TxExecutionRecord outcome tx_cid/block_ref mismatch"));
    }
    outcome
        .validate_invariants()
        .map_err(|_| BlockError::ProtocolRule("invalid CommitteeOutcome invariants"))?;

    let params_ref = history.params_at(hdr.block_ref);
    if h_next <= hdr.block_ref
        || h_next > hdr.block_ref.saturating_add(params_ref.tx_inclusion_window_blocks)
    {
        return Err(BlockError::ProtocolRule("TxExecutionRecord outside inclusion window"));
    }
    let meta_ref = history
        .block_meta(hdr.block_ref)
        .ok_or(BlockError::ProtocolRule("missing block_ref metadata"))?;
    let roster_ref = history
        .roster_at(hdr.block_ref)
        .ok_or(BlockError::ProtocolRule("missing block_ref roster"))?;
    let chain_ctx_ref = history.active_chain_hash(hdr.block_ref);
    if chain_ctx_ref != history.active_chain_hash(h_next) {
        return Err(BlockError::ProtocolRule(
            "TxExecutionRecord block_ref crosses social recovery boundary",
        ));
    }
    let network = history.network();

    // Verify TxHeader wallet signature (without mutating state)
    let mut scratch = WorkingState::new(base_view);
    let _ = verify_and_consume_wallet_tx(
        &mut scratch,
        history,
        hdr,
        h_next,
        params_ref.tx_inclusion_window_blocks,
        &params_ref,
    )?;

    let (foundation, cu_declared) =
        validate_compile_tx_structure(hdr, outcome, history, &params_ref)?;

    // I7: Validate auxiliary `goal_statements_zstd` / `stub_lean_zstd` structural binding & wire
    // size bounds. (Full Zstd decompression & SHA-256 `content_cid` matching run in `lemmarium-node`
    // because `lemmarium-protocol` is `#![no_std]` with no Zstd dependency.)
    const MAX_RECORD_GOAL_STMT_ZSTD_BYTES: usize = 65_536;
    const MAX_RECORD_SUBGOALS_TOTAL_ZSTD_BYTES: usize = 160 * 1024;
    if outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS {
        match &hdr.payload_head {
            TxPayloadHead::GoalCreate { .. } => {
                if record.stub_lean_zstd.is_some() {
                    return Err(BlockError::ProtocolRule(
                        "0x20 GoalCreate PASS must have null stub_lean_zstd",
                    ));
                }
                if record.goal_statements_zstd.len() != 1 {
                    return Err(BlockError::ProtocolRule(
                        "0x20 GoalCreate PASS must carry exactly 1 goal_statements_zstd blob",
                    ));
                }
                let z = &record.goal_statements_zstd[0];
                if z.is_empty() || z.len() > MAX_RECORD_GOAL_STMT_ZSTD_BYTES {
                    return Err(BlockError::ProtocolRule(
                        "0x20 GoalCreate PASS goal_statements_zstd[0] empty or exceeds 64 KiB cap",
                    ));
                }
            }
            TxPayloadHead::GoalDecompose { subgoals, .. } => {
                if record.stub_lean_zstd.is_some() {
                    return Err(BlockError::ProtocolRule(
                        "0x22 GoalDecompose PASS must have null stub_lean_zstd",
                    ));
                }
                if record.goal_statements_zstd.len() != subgoals.len() {
                    return Err(BlockError::ProtocolRule(
                        "0x22 GoalDecompose PASS goal_statements_zstd count != subgoals.len()",
                    ));
                }
                let mut total_zstd = 0usize;
                for z in &record.goal_statements_zstd {
                    if z.is_empty() || z.len() > MAX_RECORD_GOAL_STMT_ZSTD_BYTES {
                        return Err(BlockError::ProtocolRule(
                            "0x22 GoalDecompose PASS goal_statements_zstd blob empty or exceeds 64 KiB cap",
                        ));
                    }
                    total_zstd = total_zstd.saturating_add(z.len());
                }
                if total_zstd > MAX_RECORD_SUBGOALS_TOTAL_ZSTD_BYTES {
                    return Err(BlockError::ProtocolRule(
                        "0x22 GoalDecompose PASS aggregate goal_statements_zstd exceeds 160 KiB cap",
                    ));
                }
            }
            _ => {
                if !record.goal_statements_zstd.is_empty() {
                    return Err(BlockError::ProtocolRule(
                        "non-goal-creating TxExecutionRecord must have empty goal_statements_zstd",
                    ));
                }
            }
        }
    } else {
        if !record.goal_statements_zstd.is_empty() {
            return Err(BlockError::ProtocolRule(
                "REJECT TxExecutionRecord must have empty goal_statements_zstd",
            ));
        }
        if record.stub_lean_zstd.is_some() {
            return Err(BlockError::ProtocolRule(
                "REJECT TxExecutionRecord must have null stub_lean_zstd",
            ));
        }
    }

    let expected_vh = outcome.calc_verdict_hash(network, &history.genesis_hash(), foundation);
    if outcome.verdict_hash != expected_vh {
        return Err(BlockError::ProtocolRule("TxExecutionRecord verdict_hash mismatch"));
    }

    let (valid_pool, required_votes) = select_committee(
        &roster_ref,
        &meta_ref.next_block_seed,
        hdr.block_ref,
        &hdr.sender,
        hdr.seq_num,
        foundation,
        cert.attempt,
        network,
        &params_ref,
    )
    .ok_or(BlockError::ProtocolRule("no valid committee at block_ref"))?;

    if cert.attestations.len() < required_votes {
        return Err(BlockError::ProtocolRule("TxExecutionRecord insufficient attestations"));
    }
    let outcome_hash = outcome.outcome_hash();
    let max_hb_raw = (cu_declared as u64).saturating_mul(params_ref.heartbeats_raw_per_cu);
    let mut prev_checker: Option<NodeId> = None;
    for att in &cert.attestations {
        if let Some(p) = prev_checker
            && p >= att.checker_node_id
        {
            return Err(BlockError::ProtocolRule("attestations not strictly ascending"));
        }
        prev_checker = Some(att.checker_node_id);
        if !valid_pool.contains(&att.checker_node_id) {
            return Err(BlockError::ProtocolRule("attestation signer not in committee pool"));
        }
        if outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS
            && att.heartbeats_raw > max_hb_raw
        {
            return Err(BlockError::ProtocolRule("PASS attestation heartbeats_raw > budget"));
        }
        if outcome.verdict_kind == CommitteeOutcome::VERDICT_REJECT
            && outcome.reject_kind == CommitteeOutcome::REJECT_HEARTBEAT_EXCEEDED
            && att.heartbeats_raw <= max_hb_raw
        {
            return Err(BlockError::ProtocolRule(
                "REJECT_HEARTBEAT_EXCEEDED attestation heartbeats_raw <= budget",
            ));
        }
        let checker_leaf = roster_ref
            .get(&att.checker_node_id)
            .ok_or(BlockError::ProtocolRule("attestation signer missing from roster"))?;
        let digest = att.reveal_digest(network, &chain_ctx_ref, &tx_cid, cert.attempt, &outcome_hash);
        verify_auth_sig(
            &checker_leaf.auth_pubkey,
            &digest,
            &att.sig,
            &params_ref.enabled_sig_algs,
        )
        .map_err(|_| BlockError::InvalidSignature("TxExecutionRecord attestation sig"))?;
    }
    Ok(())
}

/// Standalone cryptographic & economic admission check for `0x64 LEDGER_TX_FORWARD`
/// (`0x02/0x10/0x11/0x21/0x23/0xF0`), enforcing full balance, fee, bond/PoP, and goal preconditions (F-01 / HIGH-06).
pub fn verify_ledger_tx_header_for_pool(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    tx: &TxHeader,
    h_next: u64,
) -> Result<(), BlockError> {
    if h_next == 0 {
        return Err(BlockError::ProtocolRule("h_next == 0"));
    }
    let tag = tx.payload_head.tag();
    if !matches!(
        tag,
        TAG_TX_PROOF_CHALLENGE
            | TAG_TX_QED_TRANSFER
            | TAG_TX_NODE_BOND
            | TAG_TX_GOAL_SPONSOR
            | TAG_TX_GOAL_COMMIT
            | TAG_TX_DEVNET_AIRDROP
    ) {
        return Err(BlockError::ProtocolRule("non-ledger tx in 0x64"));
    }
    if tag == TAG_TX_PROOF_CHALLENGE {
        return verify_proof_challenge_for_pool(base_view, history, tx, h_next);
    }
    let network = history.network();
    if tag == TAG_TX_DEVNET_AIRDROP && network.is_production() {
        return Err(BlockError::ProductionDevnetAirdropForbidden);
    }
    let params_h = history.params_at(h_next);
    let chain_ctx = history.active_chain_hash(h_next);
    let mut scratch = WorkingState::new(base_view);
    let sender_w = verify_and_consume_wallet_tx(
        &mut scratch,
        history,
        tx,
        h_next,
        params_h.tx_inclusion_window_blocks,
        &params_h,
    )?;

    if tag == TAG_TX_DEVNET_AIRDROP {
        return Ok(());
    }

    let gas_prev = base_view
        .get_leaf(StateTreeId::Gas, &key_gas_singleton())
        .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok())
        .ok_or(BlockError::ProtocolRule("missing 0x30 gas singleton for pool check"))?;
    let current_transfer_fee =
        calc_transfer_fee_lemma(params_h.transfer_base_fee_lemma, gas_prev.transfer_mult_bps);
    let ema_prev = gas_prev.ema_base_rate;

    match &tx.payload_head {
        TxPayloadHead::QedTransfer {
            to_wallet,
            amount_lemma,
            max_fee_lemma,
            ..
        } => {
            if *to_wallet == tx.sender || *amount_lemma == 0 {
                return Err(BlockError::ProtocolRule(
                    "invalid 0x10 transfer target or zero amount",
                ));
            }
            if *max_fee_lemma < current_transfer_fee {
                return Err(BlockError::ProtocolRule(
                    "0x10 max_fee_lemma < current_transfer_fee",
                ));
            }
            let debit = current_transfer_fee
                .checked_add(*amount_lemma)
                .ok_or(BlockError::ProtocolRule("0x10 debit overflow"))?;
            if sender_w.balance < debit {
                return Err(BlockError::ProtocolRule("insufficient balance for 0x10"));
            }
        }
        TxPayloadHead::NodeBond {
            node_id,
            amount_lemma,
            max_fee_lemma,
            register_opt,
        } => {
            if *max_fee_lemma < current_transfer_fee {
                return Err(BlockError::ProtocolRule(
                    "0x11 max_fee_lemma < current_transfer_fee",
                ));
            }
            let debit = current_transfer_fee
                .checked_add(*amount_lemma)
                .ok_or(BlockError::ProtocolRule("0x11 debit overflow"))?;
            if sender_w.balance < debit {
                return Err(BlockError::ProtocolRule("insufficient balance for 0x11"));
            }
            if let Some(spec) = register_opt {
                if *amount_lemma != params_h.earned_bond_floor_lemma {
                    return Err(BlockError::ProtocolRule(
                        "0x11 register amount must equal earned_bond_floor_lemma",
                    ));
                }
                if spec.auth_pubkey.derive_node_id() != *node_id {
                    return Err(BlockError::ProtocolRule("0x11 auth_pubkey != node_id"));
                }
                if scratch
                    .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_ROSTER_NODE, node_id))
                    .is_some()
                    || scratch
                        .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_UNBOND, node_id))
                        .is_some()
                    || scratch
                        .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_REVOKED, node_id))
                        .is_some()
                {
                    return Err(BlockError::ProtocolRule(
                        "0x11 register node_id already active/unbonding/revoked",
                    ));
                }
                validate_kernel_stack(&spec.kernel_stack)?;
                validate_node_capabilities(
                    &spec.supported_foundations_sorted,
                    &spec.supported_features_sorted,
                )?;
                validate_seed_pubkey(&spec.seed_pubkey, &params_h.enabled_seed_algs)
                    .map_err(|_| BlockError::ProtocolRule("0x11 invalid seed_pubkey"))?;
                let existing_roster = load_roster_map(&scratch);
                if existing_roster
                    .values()
                    .any(|r| r.seed_pubkey == spec.seed_pubkey)
                {
                    return Err(BlockError::ProtocolRule("0x11 duplicate seed_pubkey"));
                }
                let reg_digest = sign_digest(
                    DOMAIN_NODE_REG_V1,
                    network,
                    &chain_ctx,
                    spec.node_reg_unsigned_body(&tx.sender, node_id),
                );
                verify_auth_sig(
                    &spec.auth_pubkey,
                    &reg_digest,
                    &spec.node_sig,
                    &params_h.enabled_sig_algs,
                )
                .map_err(|_| BlockError::InvalidSignature("0x11 LMR_NODE_REG_V1"))?;
                let pop_digest = sign_digest(
                    DOMAIN_BLS_POP_V1,
                    network,
                    &chain_ctx,
                    spec.bls_pop_unsigned_body(node_id),
                );
                verify_seed_reveal(
                    &spec.seed_pubkey,
                    &pop_digest,
                    &spec.seed_pop_sig,
                    &params_h.enabled_seed_algs,
                )
                .map_err(|_| BlockError::InvalidSignature("0x11 LMR_BLS_POP_V1"))?;
            } else {
                if scratch
                    .get_leaf(StateTreeId::Roster, &key_hash32(PREFIX_ROSTER_NODE, node_id))
                    .is_none()
                {
                    return Err(BlockError::ProtocolRule("0x11 top-up target not active"));
                }
                let cur = scratch.get_earned_bond(node_id);
                let next_bond = cur
                    .checked_add(*amount_lemma)
                    .ok_or(BlockError::ProtocolRule("0x11 top-up overflow"))?;
                if *amount_lemma == 0 || next_bond > params_h.earned_bond_floor_lemma {
                    return Err(BlockError::ProtocolRule("0x11 top-up out of range"));
                }
            }
        }
        TxPayloadHead::GoalSponsor {
            goal_id,
            amount_lemma,
            max_fee_lemma,
        } => {
            if *max_fee_lemma < current_transfer_fee {
                return Err(BlockError::ProtocolRule(
                    "0x21 max_fee_lemma < current_transfer_fee",
                ));
            }
            if *amount_lemma < calc_min_goal_escrow(ema_prev) {
                return Err(BlockError::ProtocolRule("0x21 sponsor amount below minimum"));
            }
            let g = scratch
                .get_typed::<GoalLeaf>(StateTreeId::Goals, &key_str(PREFIX_GOAL, goal_id))
                .ok_or(BlockError::ProtocolRule("0x21 target goal missing"))?;
            if !g.is_open() {
                return Err(BlockError::ProtocolRule("0x21 target goal not open"));
            }
            let debit = current_transfer_fee
                .checked_add(*amount_lemma)
                .ok_or(BlockError::ProtocolRule("0x21 debit overflow"))?;
            if sender_w.balance < debit {
                return Err(BlockError::ProtocolRule("insufficient balance for 0x21"));
            }
        }
        TxPayloadHead::GoalCommit {
            goal_id,
            reopen_epoch,
            window_blocks,
            max_deposit_lemma,
            max_fee_lemma,
            ..
        } => {
            if *max_fee_lemma < current_transfer_fee {
                return Err(BlockError::ProtocolRule(
                    "0x23 max_fee_lemma < current_transfer_fee",
                ));
            }
            let g = scratch
                .get_typed::<GoalLeaf>(StateTreeId::Goals, &key_str(PREFIX_GOAL, goal_id))
                .ok_or(BlockError::ProtocolRule("0x23 target goal missing"))?;
            if !g.is_open() || g.reopen_epoch != *reopen_epoch {
                return Err(BlockError::ProtocolRule(
                    "0x23 target goal closed or reopen_epoch mismatch",
                ));
            }
            let commits = load_all_commits(&scratch);
            let mut goal_commit_count = 0usize;
            for c in commits.values() {
                if c.goal_id == *goal_id && c.reopen_epoch == *reopen_epoch {
                    goal_commit_count += 1;
                    if c.sender == tx.sender {
                        return Err(BlockError::ProtocolRule(
                            "duplicate active 0x23 commit by sender on goal",
                        ));
                    }
                }
            }
            if goal_commit_count >= 16 {
                return Err(BlockError::ProtocolRule(
                    "goal active 0x23 commits full (>= 16)",
                ));
            }
            let (_, _, required_dep) =
                calc_required_commit_deposit(g.escrow_lemma, ema_prev, *window_blocks, &params_h)
                    .map_err(|_| BlockError::ProtocolRule("0x23 window_blocks out of range"))?;
            if *max_deposit_lemma < required_dep {
                return Err(BlockError::ProtocolRule(
                    "0x23 max_deposit_lemma < required_dep",
                ));
            }
            let debit = current_transfer_fee
                .checked_add(required_dep)
                .ok_or(BlockError::ProtocolRule("0x23 debit overflow"))?;
            if sender_w.balance < debit {
                return Err(BlockError::ProtocolRule(
                    "insufficient balance for 0x23 GOAL_COMMIT",
                ));
            }
        }
        _ => unreachable!(),
    }

    Ok(())
}

/// Standalone cryptographic admission check for `0x02 PROOF_CHALLENGE` before queuing into `filed_disputes`.
pub fn verify_proof_challenge_for_pool(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    tx: &TxHeader,
    h_next: u64,
) -> Result<(), BlockError> {
    if h_next == 0 {
        return Err(BlockError::ProtocolRule("h_next == 0"));
    }
    let prev_meta = history
        .block_meta(h_next - 1)
        .ok_or(BlockError::ProtocolRule("0x02 missing prev_meta"))?;
    let mut scratch = WorkingState::new(base_view);
    let params_h = history.params_at(h_next);
    let pre_roster = resolve_effective_pre_roster(base_view, history, h_next, &params_h)?;
    let pre_unbonds = load_unbond_map(base_view);
    let current_transfer_fee = base_view
        .get_leaf(StateTreeId::Gas, &key_gas_singleton())
        .and_then(|raw| GasSingletonLeaf::decode_canonical(&raw).ok())
        .map(|g| calc_transfer_fee_lemma(params_h.transfer_base_fee_lemma, g.transfer_mult_bps))
        .unwrap_or(prev_meta.next_transfer_fee_lemma);
    let dummy_proposer = pre_roster
        .keys()
        .next()
        .copied()
        .unwrap_or([0u8; 32]);
    let dummy_wallet = pre_roster
        .values()
        .next()
        .map(|l| l.reward_wallet)
        .unwrap_or([0u8; 32]);
    let mut burned = 0u64;
    let mut new_arch = Vec::new();
    validate_and_apply_filed_dispute(
        &mut scratch,
        history,
        tx,
        h_next,
        current_transfer_fee,
        prev_meta.next_ema_base_rate,
        &dummy_proposer,
        &dummy_wallet,
        &pre_roster,
        &pre_unbonds,
        &params_h,
        &mut burned,
        &mut new_arch,
    )
}

/// Standalone cryptographic verification for `0x55 REVIEW_VOTE` (`SPEC-01 §3.2`).
/// Returns `(selected_panel_nodes, required_review_quorum)` for the case's frozen `panel_height`.
pub fn verify_review_vote_for_pool(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    vote: &ReviewVote,
) -> Result<(Vec<NodeId>, usize), BlockError> {
    let ruling = &vote.ruling;
    let case_key = key_hash32(PREFIX_CASE, &ruling.case_id);
    let case_leaf = base_view
        .get_leaf(StateTreeId::Goals, &case_key)
        .and_then(|raw| CaseLeaf::decode_canonical(&raw).ok())
        .ok_or(BlockError::ProtocolRule("0x55 target case missing"))?;
    if case_leaf.status != CaseLeaf::STATUS_IN_REVIEW {
        return Err(BlockError::ProtocolRule("0x55 case not IN_REVIEW"));
    }
    if ruling.panel_height != case_leaf.panel_height
        || ruling.panel_epoch != case_leaf.panel_epoch
        || ruling.target_tx_cid != case_leaf.target_tx_cid
    {
        return Err(BlockError::ProtocolRule(
            "0x55 ruling panel_height/panel_epoch/target mismatch",
        ));
    }
    match ruling.verdict {
        1 => {
            if ruling.offending_nodes.is_empty() {
                return Err(BlockError::ProtocolRule(
                    "0x55 UPHELD_COMMITTEE_LIE requires non-empty offending_nodes",
                ));
            }
            for w in ruling.offending_nodes.windows(2) {
                if w[0] >= w[1] {
                    return Err(BlockError::ProtocolRule(
                        "0x55 offending_nodes not strictly ascending",
                    ));
                }
            }
            for off in &ruling.offending_nodes {
                if !case_leaf.at_risk_nodes_sorted.contains(off) {
                    return Err(BlockError::ProtocolRule(
                        "0x55 offending_node not in at_risk_nodes_sorted",
                    ));
                }
            }
        }
        2 | 3 => {
            if !ruling.offending_nodes.is_empty() {
                return Err(BlockError::ProtocolRule(
                    "0x55 verdict 2/3 must have empty offending_nodes",
                ));
            }
        }
        _ => return Err(BlockError::ProtocolRule("0x55 invalid verdict")),
    }
    let panel_params = history.params_at(case_leaf.panel_height);
    let panel_roster = history
        .roster_at(case_leaf.panel_height)
        .ok_or(BlockError::ProtocolRule("0x55 missing roster at panel_height"))?;
    let panel_meta = history
        .block_meta(case_leaf.panel_height)
        .ok_or(BlockError::ProtocolRule("0x55 missing meta at panel_height"))?;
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
    if !panel.contains(&vote.reviewer_node_id) {
        return Err(BlockError::ProtocolRule(
            "0x55 voter not in selected review panel",
        ));
    }
    let reviewer_leaf = panel_roster
        .get(&vote.reviewer_node_id)
        .ok_or(BlockError::ProtocolRule("0x55 reviewer missing in panel_roster"))?;
    let panel_ctx = history.active_chain_hash(case_leaf.panel_height);
    let digest = vote.sign_digest(history.network(), &panel_ctx);
    verify_auth_sig(
        &reviewer_leaf.auth_pubkey,
        &digest,
        &vote.sig,
        &panel_params.enabled_sig_algs,
    )
    .map_err(|_| BlockError::InvalidSignature("0x55 review vote sig"))?;
    Ok((panel, panel_params.review_quorum))
}

/// Standalone cryptographic admission check for `0x56 REVIEW_CERT` before queuing into `resolved_disputes`.
pub fn verify_review_cert_for_pool(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    cert: &ReviewCert,
    h_next: u64,
) -> Result<(), BlockError> {
    if h_next == 0 {
        return Err(BlockError::ProtocolRule("h_next == 0"));
    }
    let mut scratch = WorkingState::new(base_view);
    let params_h = history.params_at(h_next);
    let mut burned = 0u64;
    let mut slashed = BTreeSet::new();
    validate_and_apply_review_cert(
        &mut scratch,
        history,
        cert,
        h_next,
        &params_h,
        &mut burned,
        &mut slashed,
    )
}

/// Standalone cryptographic admission check for `0x66 DOUBLE_SIGN_REPORT` before queuing into mempool.
pub fn verify_double_sign_report_for_pool(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    report: &DoubleSignReport,
    h_next: u64,
) -> Result<(), BlockError> {
    if h_next == 0 || report.block_height == 0 || report.block_height > h_next {
        return Err(BlockError::ProtocolRule("0x66 invalid block_height"));
    }
    let mut scratch = WorkingState::new(base_view);
    let params_h = history.params_at(h_next);
    let pre_roster = resolve_effective_pre_roster(base_view, history, h_next, &params_h)?;
    let pre_unbonds = load_unbond_map(base_view);
    let mut burned = 0u64;
    let mut slashed = BTreeSet::new();
    validate_and_apply_double_sign(
        &mut scratch,
        history,
        report,
        &pre_roster,
        &pre_unbonds,
        h_next,
        &params_h,
        &mut burned,
        &mut slashed,
    )
}

/// Standalone cryptographic verification of `0x31 NODE_LEAVE` / `0x32 NODE_HEARTBEAT` (`SPEC-01 §2`).
pub fn verify_node_control_envelope(
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    env: &NodeControlEnvelope,
    h_next: u64,
) -> Result<(), BlockError> {
    if h_next == 0 || env.version != 1 {
        return Err(BlockError::ProtocolRule("invalid NodeControlEnvelope version/height"));
    }
    // SPEC-01 §2.0: `h ∈ [block_ref + 1, block_ref + 2]`
    if h_next < env.block_ref.saturating_add(1) || h_next > env.block_ref.saturating_add(2) {
        return Err(BlockError::ProtocolRule("NodeControlEnvelope block_ref out of [h-2, h-1]"));
    }
    let ctx = history.active_chain_hash(h_next);
    if history.active_chain_hash(env.block_ref) != ctx {
        return Err(BlockError::ProtocolRule(
            "NodeControlEnvelope block_ref crosses social recovery boundary",
        ));
    }
    let params_h = history.params_at(h_next);
    let roster_prev = resolve_effective_pre_roster(base_view, history, h_next, &params_h)?;
    let leaf = roster_prev
        .get(&env.node_id)
        .ok_or(BlockError::ProtocolRule("NodeControlEnvelope signer not in effective pre-roster"))?;
    if let NodeControl::Heartbeat {
        is_archive,
        supported_foundations,
        supported_features,
        seal_commitment_opt,
    } = &env.control
    {
        if !*is_archive && seal_commitment_opt.is_some() {
            return Err(BlockError::ProtocolRule(
                "0x32 non-archive must have seal_commitment_opt == None",
            ));
        }
        if let Some(c) = seal_commitment_opt
            && (c.sealed_sectors == 0 || c.sealed_sectors > MAX_SEALED_SECTORS)
        {
            return Err(BlockError::ProtocolRule(
                "0x32 sealed_sectors out of bounds (1..=2^24)",
            ));
        }
        validate_node_capabilities(supported_foundations, supported_features)?;
    }
    let digest = env.sign_digest(history.network(), &ctx);
    verify_auth_sig(&leaf.auth_pubkey, &digest, &env.sig, &params_h.enabled_sig_algs)
        .map_err(|_| BlockError::InvalidSignature("0x31/0x32 NodeControlEnvelope sig"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec;
    use lemmarium_crypto::{AuthKeypair, BlsSecretKey, SIG_ALG_ED25519, sha256};

    use crate::LEMMA_PER_QED;
    use crate::executor::HistoricalBlockMeta;
    use crate::merkle::merkle_root;
    use crate::params::{GenesisConfig, GenesisSeed, ProtocolParams};
    use crate::state_leaves::{MemStateStore, PREFIX_WALLET, RosterNodeLeaf, WalletLeaf};
    use crate::types::{
        CommitteeAttestation, CommitteeOutcomeCert, ContentBlobRef, Network, RecoveryTuple,
        SubgoalHeadSpec,
    };

    struct PoolTestHistory {
        net: Network,
        gh: Hash32,
        metas: BTreeMap<u64, HistoricalBlockMeta>,
        rosters: BTreeMap<u64, BTreeMap<NodeId, RosterNodeLeaf>>,
        params: ProtocolParams,
    }

    impl BlockHistoryView for PoolTestHistory {
        fn network(&self) -> Network {
            self.net
        }
        fn genesis_hash(&self) -> Hash32 {
            self.gh
        }
        fn active_chain_hash(&self, _height: u64) -> Hash32 {
            self.gh
        }
        fn block_meta(&self, height: u64) -> Option<HistoricalBlockMeta> {
            self.metas.get(&height).cloned()
        }
        fn roster_at(&self, height: u64) -> Option<BTreeMap<NodeId, RosterNodeLeaf>> {
            self.rosters.get(&height).cloned()
        }
        fn archivable_list_len(&self, _height: u64) -> u64 {
            0
        }
        fn recovery_for_block(&self, _height: u64) -> Option<&RecoveryTuple> {
            None
        }
        fn params_at(&self, _height: u64) -> ProtocolParams {
            self.params.clone()
        }
        fn active_foundations_at(&self, _height: u64) -> Vec<String> {
            vec!["mathlib-v4.36.0".into()]
        }
    }

    fn setup_pool_fixture() -> (
        Vec<(NodeId, AuthKeypair)>,
        MemStateStore,
        PoolTestHistory,
        AuthKeypair,
    ) {
        let params = ProtocolParams::devnet_v1();
        let mut nodes = Vec::new();
        let mut seeds = Vec::new();
        for i in 0u8..4 {
            let mut s1 = [0u8; 32];
            s1[0] = i + 1;
            s1[1] = 0xD1;
            let kp = AuthKeypair::from_seed(SIG_ALG_ED25519, &s1).unwrap();
            let mut s2 = [0u8; 32];
            s2[0] = i + 1;
            s2[1] = 0xD2;
            let bls = BlsSecretKey::keygen_ietf(&s2, b"").unwrap();
            let nid = kp.public_key().derive_node_id();
            seeds.push(GenesisSeed {
                auth_pubkey: kp.public_key(),
                seed_pubkey: bls.public_key(),
                reward_wallet: sha256(&[0xE0, i]),
                is_archive: true,
            });
            nodes.push((nid, kp));
        }
        seeds.sort_by_key(GenesisSeed::node_id);
        let genesis = GenesisConfig {
            version: 1,
            network: Network::Devnet,
            genesis_seed: [0x17; 32],
            initial_foundation: "mathlib-v4.36.0".into(),
            mathlib_manifest_sha256: [0x22; 32],
            genesis_seeds: seeds,
            genesis_goals_merkle_root: merkle_root(&[]),
            devnet_overrides: None,
        };
        let (mut store, roots0) = MemStateStore::from_genesis(&genesis, &[], &params).unwrap();
        let gh = genesis.genesis_hash();
        let r0 = load_roster_map(&store);
        let mut metas = BTreeMap::new();
        metas.insert(
            0,
            HistoricalBlockMeta {
                header_hash: roots0.genesis_state_hash,
                timestamp_utc: 0,
                next_block_seed: [0x17; 32],
                next_base_rate: 1_000_000,
                next_ema_base_rate: 1_000_000,
                next_transfer_fee_lemma: 2_000_000,
            },
        );
        let mut rosters = BTreeMap::new();
        rosters.insert(0, r0);
        let author = AuthKeypair::from_seed(SIG_ALG_ED25519, &[0x77; 32]).unwrap();
        let pk = author.public_key();
        let wid = pk.derive_wallet_id();
        store.put(
            StateTreeId::Gas,
            key_hash32(PREFIX_WALLET, &wid),
            WalletLeaf {
                balance: 50 * LEMMA_PER_QED,
                base_seq: 0,
                bitmap: 0,
                auth_pubkey_opt: Some(pk),
            }
            .encode_canonical(),
        );
        let hist = PoolTestHistory {
            net: Network::Devnet,
            gh,
            metas,
            rosters,
            params,
        };
        (nodes, store, hist, author)
    }

    fn sign_record(
        nodes: &[(NodeId, AuthKeypair)],
        hist: &PoolTestHistory,
        author: &AuthKeypair,
        payload_head: TxPayloadHead,
        verdict_kind: u8,
        reject_kind: u8,
        goal_statements_zstd: Vec<Vec<u8>>,
    ) -> TxExecutionRecord {
        let mut hdr = TxHeader {
            version: 1,
            network: Network::Devnet,
            chain_context_hash: hist.gh,
            sender: author.wallet_id(),
            sender_pubkey_opt: None,
            seq_num: 1,
            block_ref: 0,
            payload_head,
            sig: author.sign_deterministic(&[0u8; 32]).unwrap(),
        };
        let tx_cid = hdr.tx_cid();
        hdr.sig = author.sign_deterministic(&tx_cid).unwrap();
        let found = hdr.payload_head.foundation_opt().unwrap();
        let mut outcome = CommitteeOutcome {
            tx_cid,
            block_ref: 0,
            verdict_kind,
            reject_kind,
            verdict_hash: [0u8; 32],
            stub_cid: None,
            goal_match: 0,
            matched_decl: None,
            used_dep_cids: vec![],
            transitive_axioms: vec![],
            exported_decls: vec![],
        };
        outcome.verdict_hash = outcome.calc_verdict_hash(Network::Devnet, &hist.gh, found);
        let (pool, req) = select_committee(
            &hist.rosters[&0],
            &hist.metas[&0].next_block_seed,
            0,
            &hdr.sender,
            hdr.seq_num,
            found,
            0,
            Network::Devnet,
            &hist.params,
        )
        .unwrap();
        let mut chosen: Vec<NodeId> = pool.into_iter().take(req).collect();
        chosen.sort();
        let oh = outcome.outcome_hash();
        let mut atts = Vec::new();
        for nid in chosen {
            let (_, kp) = nodes.iter().find(|(id, _)| *id == nid).unwrap();
            let mut att = CommitteeAttestation {
                checker_node_id: nid,
                nonce: sha256(&nid),
                heartbeats_raw: 1_000,
                sig: kp.sign_deterministic(&[0u8; 32]).unwrap(),
            };
            let dig = att.reveal_digest(Network::Devnet, &hist.gh, &tx_cid, 0, &oh);
            att.sig = kp.sign_deterministic(&dig).unwrap();
            atts.push(att);
        }
        TxExecutionRecord {
            tx_header: hdr,
            outcome_cert: CommitteeOutcomeCert {
                attempt: 0,
                outcome,
                attestations: atts,
            },
            stub_lean_zstd: None,
            goal_statements_zstd,
        }
    }

    #[test]
    fn i7_pool_verify_enforces_goal_statements_zstd_count_and_bounds() {
        let (nodes, store, hist, author) = setup_pool_fixture();

        let gc_payload = TxPayloadHead::GoalCreate {
            goal_id: "G_i7".into(),
            title: "I7 Test Goal".into(),
            foundation: "mathlib-v4.36.0".into(),
            deps_lock: BTreeMap::new(),
            compute_units: 1,
            priority_tip_lemma: 0,
            initial_escrow_lemma: 2 * LEMMA_PER_QED,
            content_manifest: vec![ContentBlobRef {
                role: 2,
                cid: sha256(b"def G : Prop := True\n"),
                raw_bytes: 21,
                chunk_root: sha256(b"def G : Prop := True\n"),
            }],
        };

        // Valid 0x20 GoalCreate PASS with 1 non-empty blob succeeds
        let ok_gc = sign_record(
            &nodes,
            &hist,
            &author,
            gc_payload.clone(),
            CommitteeOutcome::VERDICT_PASS,
            0,
            vec![vec![0x28, 0xb5, 0x2f, 0xfd]],
        );
        assert!(verify_tx_execution_record_for_pool(&store, &hist, &ok_gc, 1).is_ok());

        // Missing, empty, duplicate, or oversized goal_statements_zstd on 0x20 PASS MUST fail
        for bad_stmts in [
            vec![],
            vec![vec![]],
            vec![vec![1, 2], vec![3, 4]],
            vec![vec![0xAA; 65_537]],
        ] {
            let mut bad = ok_gc.clone();
            bad.goal_statements_zstd = bad_stmts;
            assert!(verify_tx_execution_record_for_pool(&store, &hist, &bad, 1).is_err());
        }

        // REJECT record carrying non-empty goal_statements_zstd MUST fail; empty succeeds
        let bad_rej = sign_record(
            &nodes,
            &hist,
            &author,
            gc_payload.clone(),
            CommitteeOutcome::VERDICT_REJECT,
            CommitteeOutcome::REJECT_TYPE_ERROR,
            vec![vec![1, 2, 3]],
        );
        assert!(verify_tx_execution_record_for_pool(&store, &hist, &bad_rej, 1).is_err());
        let ok_rej = sign_record(
            &nodes,
            &hist,
            &author,
            gc_payload,
            CommitteeOutcome::VERDICT_REJECT,
            CommitteeOutcome::REJECT_TYPE_ERROR,
            vec![],
        );
        assert!(verify_tx_execution_record_for_pool(&store, &hist, &ok_rej, 1).is_ok());

        // 0x22 GoalDecompose PASS with 2 subgoals requires exactly 2 non-empty blobs
        let dec_payload = TxPayloadHead::GoalDecompose {
            parent_goal_id: "G_parent".into(),
            foundation: "mathlib-v4.36.0".into(),
            bridge_weight_bps: 2_000,
            subgoals: vec![
                SubgoalHeadSpec {
                    goal_id: "G_sub1".into(),
                    weight_bps: 4_000,
                },
                SubgoalHeadSpec {
                    goal_id: "G_sub2".into(),
                    weight_bps: 4_000,
                },
            ],
            sincerity_deposit_lemma: 5 * LEMMA_PER_QED,
            compute_units: 1,
            priority_tip_lemma: 0,
            deps_lock: BTreeMap::new(),
            content_manifest: vec![
                ContentBlobRef {
                    role: 3,
                    cid: sha256(b"bridge"),
                    raw_bytes: 6,
                    chunk_root: sha256(b"bridge"),
                },
                ContentBlobRef {
                    role: 4,
                    cid: sha256(b"sub1"),
                    raw_bytes: 4,
                    chunk_root: sha256(b"sub1"),
                },
                ContentBlobRef {
                    role: 4,
                    cid: sha256(b"sub2"),
                    raw_bytes: 4,
                    chunk_root: sha256(b"sub2"),
                },
            ],
        };
        let ok_dec = sign_record(
            &nodes,
            &hist,
            &author,
            dec_payload.clone(),
            CommitteeOutcome::VERDICT_PASS,
            0,
            vec![vec![1, 2, 3], vec![4, 5, 6]],
        );
        assert!(verify_tx_execution_record_for_pool(&store, &hist, &ok_dec, 1).is_ok());
        let bad_dec = sign_record(
            &nodes,
            &hist,
            &author,
            dec_payload,
            CommitteeOutcome::VERDICT_PASS,
            0,
            vec![vec![1, 2, 3]],
        );
        assert!(verify_tx_execution_record_for_pool(&store, &hist, &bad_dec, 1).is_err());
    }
}
