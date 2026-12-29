//! Phase 4 compile transactions (`0x01 / 0x03 / 0x20 / 0x22`), committee attestation checks,
//! per-tx compute fee splitting, stub/patch writes, and end-of-Phase-4 DA confirmations (`SPEC-01 §6.1`).

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use lemmarium_crypto::{Hash32, NodeId, WalletId, verify_auth_sig};

use crate::bundles::{is_reserved_lean_root, validate_module_namespace};
use crate::cbor::{CborValue, encode_cbor};
use crate::economics::{
    calc_decompose_sincerity, calc_min_goal_escrow, calc_reject6_split, calc_storage_rate_per_kib,
    distribute_divmod,
};
use crate::params::{EXPORT_PROFILE_PROP_ONLY, MAX_GOAL_DEPTH, ProtocolParams};
use crate::settlement::{
    CandKey, CandidatePick, SUB_ORDER_COMMIT, SUB_ORDER_DIRECT, calc_route_id, init_unlock_block,
    pick_winning_candidate,
};
use crate::state_leaves::{
    CommitLeaf, DirectCloseRef, GoalLeaf, Hash32Leaf, PREFIX_COMMIT, PREFIX_DA_CONFIRMED,
    PREFIX_DECL_LOCK, PREFIX_GOAL, PREFIX_MODULE_LOCK, PREFIX_PAYOUT_PLAN, PREFIX_REJECT,
    PREFIX_ROUTE, PREFIX_STUB, RejectLeaf, RouteLeaf, StubLeaf, U64Leaf, WorkingState, key_hash32,
    key_str,
};
use crate::state_view::{BlockError, StateTreeId, StateView};
use crate::types::{
    ArchivableItem, CommitteeOutcome, Lemma, MAX_BLOB_RAW_BYTES, TAG_TX_GOAL_CREATE,
    TAG_TX_GOAL_DECOMPOSE, TAG_TX_PROOF_PATCH, TAG_TX_PROOF_SUBMIT, TxExecutionRecord, TxHeader,
    TxPayloadHead, calc_exported_decls_hash, calc_goal_commit_hash, is_valid_lean_ident,
    is_valid_lean_module_name,
};

use super::goals::{
    build_patch_dag, close_goal_and_create_plan, goal_depth, load_all_commits, load_all_goals,
    load_all_plans, load_all_stubs, recompute_stub_dag,
};
use super::{
    BlockHistoryView, credit_node_reward, select_committee, verify_and_consume_wallet_tx,
};

/// Standard V1 Lean 4 / Mathlib foundation axiom whitelist (`SPEC-01 §1.3`).
pub(super) const STANDARD_FOUNDATION_AXIOMS: &[&str] = &[
    "Classical.choice",
    "Quot.sound",
    "propext",
];

fn axiom_name_to_id(name: &str) -> u32 {
    match name {
        "propext" => 1,
        "Quot.sound" => 2,
        "Classical.choice" => 3,
        _ => 0,
    }
}

fn sender_personal_u_prefix(sender: &WalletId) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(18);
    out.push_str("U_");
    for &b in &sender[..8] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Stateless structural & consensus precondition validation for compile transactions
/// (`0x01 / 0x03 / 0x20 / 0x22`), shared by Phase 4 execution and mempool admission (`CRITICAL-05`).
pub(super) fn validate_compile_tx_structure<'a>(
    hdr: &'a TxHeader,
    outcome: &CommitteeOutcome,
    history: &dyn BlockHistoryView,
    params_ref: &ProtocolParams,
) -> Result<(&'a str, u16), BlockError> {
    let (foundation, cu_declared, deps_lock, content_manifest) = match &hdr.payload_head {
        TxPayloadHead::ProofSubmit {
            foundation,
            compute_units,
            deps_lock,
            content_manifest,
            ..
        }
        | TxPayloadHead::ProofPatch {
            foundation,
            compute_units,
            deps_lock,
            content_manifest,
            ..
        }
        | TxPayloadHead::GoalCreate {
            foundation,
            compute_units,
            deps_lock,
            content_manifest,
            ..
        }
        | TxPayloadHead::GoalDecompose {
            foundation,
            compute_units,
            deps_lock,
            content_manifest,
            ..
        } => (
            foundation.as_str(),
            *compute_units,
            deps_lock,
            content_manifest.as_slice(),
        ),
        _ => return Err(BlockError::ProtocolRule("non-compile tx payload")),
    };

    if cu_declared == 0 || cu_declared > params_ref.max_tx_cu {
        return Err(BlockError::ProtocolRule("compile tx cu_declared out of bounds"));
    }
    if !history
        .active_foundations_at(hdr.block_ref)
        .iter()
        .any(|f| f == foundation)
    {
        return Err(BlockError::ProtocolRule(
            "compile tx foundation not active at block_ref",
        ));
    }
    if deps_lock.len() > 128 {
        return Err(BlockError::ProtocolRule("deps_lock exceeds 128 items"));
    }
    if encode_cbor(&CborValue::from_deps_lock(deps_lock)).len() > 8_192 {
        return Err(BlockError::ProtocolRule("deps_lock CBOR exceeds 8192 bytes"));
    }
    if deps_lock.keys().any(|k| {
        let root_seg = k.split('.').next().unwrap_or("");
        !is_valid_lean_module_name(k) || is_reserved_lean_root(root_seg)
    }) {
        return Err(BlockError::ProtocolRule(
            "deps_lock contains invalid or reserved Lean module name",
        ));
    }

    // Per-action exact payload & content_manifest schema bounds (`SPEC-01 §1.1/1.3/1.5/1.7`)
    match &hdr.payload_head {
        TxPayloadHead::ProofSubmit {
            module_name,
            tags,
            goal_close,
            ..
        } => {
            if !is_valid_lean_module_name(module_name) {
                return Err(BlockError::ProtocolRule("0x01 invalid Lean module_name"));
            }
            if tags.len() > 8 || tags.iter().any(|t| t.len() > 32) {
                return Err(BlockError::ProtocolRule("0x01 tags exceed limits"));
            }
            if let Some(gc) = goal_close {
                if gc.goal_id.is_empty() || gc.goal_id.len() > 256 {
                    return Err(BlockError::ProtocolRule("0x01 goal_close goal_id out of bounds"));
                }
                if !is_valid_lean_ident(&gc.target_decl) {
                    return Err(BlockError::ProtocolRule(
                        "0x01 goal_close target_decl invalid Lean ident",
                    ));
                }
            }
            if content_manifest.len() != 1
                || content_manifest[0].role != 1
                || content_manifest[0].raw_bytes == 0
                || content_manifest[0].raw_bytes > MAX_BLOB_RAW_BYTES
            {
                return Err(BlockError::ProtocolRule(
                    "0x01 content_manifest must be 1 blob with role=1 and raw_bytes in 1..=262_144",
                ));
            }
        }
        TxPayloadHead::ProofPatch { .. } => {
            if content_manifest.len() != 1
                || content_manifest[0].role != 6
                || content_manifest[0].raw_bytes == 0
                || content_manifest[0].raw_bytes > MAX_BLOB_RAW_BYTES
            {
                return Err(BlockError::ProtocolRule(
                    "0x03 content_manifest must be 1 blob with role=6 and raw_bytes in 1..=262_144",
                ));
            }
        }
        TxPayloadHead::GoalCreate { goal_id, title, .. } => {
            if !(1..=10).contains(&cu_declared) {
                return Err(BlockError::ProtocolRule("0x20 compute_units must be 1..=10"));
            }
            if goal_id.is_empty() || goal_id.len() > 256 {
                return Err(BlockError::ProtocolRule("0x20 goal_id must be 1..=256 B"));
            }
            if title.is_empty() || title.len() > 512 {
                return Err(BlockError::ProtocolRule("0x20 title must be 1..=512 B"));
            }
            if content_manifest.len() != 1
                || content_manifest[0].role != 2
                || content_manifest[0].raw_bytes == 0
                || content_manifest[0].raw_bytes > 32_768
            {
                return Err(BlockError::ProtocolRule(
                    "0x20 content_manifest must be 1 blob with role=2 and raw_bytes in 1..=32_768",
                ));
            }
        }
        TxPayloadHead::GoalDecompose {
            parent_goal_id,
            subgoals,
            ..
        } => {
            if parent_goal_id.is_empty() || parent_goal_id.len() > 256 {
                return Err(BlockError::ProtocolRule(
                    "0x22 parent_goal_id must be 1..=256 B",
                ));
            }
            if !(2..=32).contains(&subgoals.len()) {
                return Err(BlockError::ProtocolRule("0x22 subgoals count must be 2..=32"));
            }
            for sg in subgoals {
                if sg.goal_id.is_empty() || sg.goal_id.len() > 256 || sg.weight_bps > 10_000 {
                    return Err(BlockError::ProtocolRule("0x22 invalid subgoal spec"));
                }
            }
            if content_manifest.len() != 1 + subgoals.len() {
                return Err(BlockError::ProtocolRule(
                    "0x22 content_manifest length must equal 1 + subgoals.len()",
                ));
            }
            let bridge_blob = &content_manifest[0];
            if bridge_blob.role != 3
                || bridge_blob.raw_bytes == 0
                || bridge_blob.raw_bytes > MAX_BLOB_RAW_BYTES
            {
                return Err(BlockError::ProtocolRule(
                    "0x22 blob[0] must have role=3 and raw_bytes in 1..=262_144",
                ));
            }
            let mut sub_raw_sum: u64 = 0;
            for b in &content_manifest[1..] {
                if b.role != 4 || b.raw_bytes == 0 || b.raw_bytes > 32_768 {
                    return Err(BlockError::ProtocolRule(
                        "0x22 subgoal blob must have role=4 and raw_bytes in 1..=32_768",
                    ));
                }
                sub_raw_sum = sub_raw_sum.saturating_add(b.raw_bytes as u64);
            }
            let total_raw = (bridge_blob.raw_bytes as u64).saturating_add(sub_raw_sum);
            if sub_raw_sum > 128 * 1024 || total_raw > 384 * 1024 {
                return Err(BlockError::ProtocolRule(
                    "0x22 content_manifest exceeds subgoal (128 KiB) or total (384 KiB) raw cap",
                ));
            }
        }
        _ => unreachable!(),
    }

    // PASS outcome consensus preconditions (`CRITICAL-05`, `P3D-01/02/03/04/10`)
    if outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS {
        let locked_cids: BTreeSet<Hash32> = deps_lock.values().copied().collect();
        for dep_cid in &outcome.used_dep_cids {
            if !locked_cids.contains(dep_cid) {
                return Err(BlockError::ProtocolRule(
                    "PASS outcome used_dep_cids contains CID absent from deps_lock",
                ));
            }
        }
        for ax in &outcome.transitive_axioms {
            if !STANDARD_FOUNDATION_AXIOMS.contains(&ax.as_str()) {
                return Err(BlockError::ProtocolRule(
                    "PASS outcome contains non-whitelisted transitive axiom",
                ));
            }
        }
        match &hdr.payload_head {
            TxPayloadHead::ProofSubmit {
                module_name,
                goal_close,
                ..
            } => {
                if outcome.stub_cid.is_none() {
                    return Err(BlockError::ProtocolRule("0x01 PASS missing stub_cid"));
                }
                if params_ref.export_profile == EXPORT_PROFILE_PROP_ONLY
                    && (outcome.exported_decls.is_empty()
                        || !outcome.exported_decls.iter().all(|d| d.kind == 1))
                {
                    return Err(BlockError::ProtocolRule(
                        "0x01 PASS under PROP_ONLY requires non-empty theorem-only (kind=1) exported_decls",
                    ));
                }
                validate_module_namespace(module_name, &hdr.sender)
                    .map_err(|_| BlockError::ProtocolRule("0x01 invalid or stolen module namespace"))?;
                let personal_prefix = sender_personal_u_prefix(&hdr.sender);
                let is_personal_mod = module_name.starts_with("U_");
                for decl in &outcome.exported_decls {
                    if !is_valid_lean_ident(&decl.name) {
                        return Err(BlockError::ProtocolRule(
                            "0x01 exported_decl name invalid Lean ident",
                        ));
                    }
                    let root_seg = decl.name.split('.').next().unwrap_or("");
                    if is_reserved_lean_root(root_seg) {
                        return Err(BlockError::ProtocolRule(
                            "0x01 exported_decl uses reserved Lean root namespace",
                        ));
                    }
                    if is_personal_mod {
                        if root_seg != personal_prefix || !decl.name.contains('.') {
                            return Err(BlockError::ProtocolRule(
                                "0x01 personal U_* module exported decl outside sender namespace",
                            ));
                        }
                    } else if root_seg.starts_with("U_") && root_seg != personal_prefix {
                        return Err(BlockError::ProtocolRule(
                            "0x01 exported decl steals another wallet's U_* namespace",
                        ));
                    }
                }
                if let Some(gc) = goal_close {
                    if outcome.goal_match == CommitteeOutcome::GOAL_MATCH_NONE {
                        return Err(BlockError::ProtocolRule("goal_close PASS missing goal_match"));
                    }
                    if outcome.matched_decl.as_deref() != Some(gc.target_decl.as_str()) {
                        return Err(BlockError::ProtocolRule(
                            "goal_close PASS matched_decl != target_decl",
                        ));
                    }
                    if !outcome
                        .exported_decls
                        .iter()
                        .any(|d| d.name == gc.target_decl && d.kind == 1)
                    {
                        return Err(BlockError::ProtocolRule(
                            "goal_close target_decl missing or not theorem (kind=1) in exported_decls",
                        ));
                    }
                } else if outcome.goal_match != CommitteeOutcome::GOAL_MATCH_NONE
                    || outcome.matched_decl.is_some()
                {
                    return Err(BlockError::ProtocolRule(
                        "0x01 PASS without goal_close must have goal_match == 0",
                    ));
                }
            }
            TxPayloadHead::ProofPatch { .. } => {
                if outcome.stub_cid.is_none() {
                    return Err(BlockError::ProtocolRule("0x03 PASS missing stub_cid"));
                }
                if params_ref.export_profile == EXPORT_PROFILE_PROP_ONLY
                    && (outcome.exported_decls.is_empty()
                        || !outcome.exported_decls.iter().all(|d| d.kind == 1))
                {
                    return Err(BlockError::ProtocolRule(
                        "0x03 PASS under PROP_ONLY requires non-empty theorem-only (kind=1) exported_decls",
                    ));
                }
                if outcome.goal_match != CommitteeOutcome::GOAL_MATCH_NONE
                    || outcome.matched_decl.is_some()
                {
                    return Err(BlockError::ProtocolRule(
                        "0x03 PASS must have goal_match == 0",
                    ));
                }
                for decl in &outcome.exported_decls {
                    if !is_valid_lean_ident(&decl.name) {
                        return Err(BlockError::ProtocolRule(
                            "0x03 exported_decl name invalid Lean ident",
                        ));
                    }
                    let root_seg = decl.name.split('.').next().unwrap_or("");
                    if is_reserved_lean_root(root_seg) {
                        return Err(BlockError::ProtocolRule(
                            "0x03 exported_decl uses reserved Lean root namespace",
                        ));
                    }
                }
            }
            TxPayloadHead::GoalCreate { .. } | TxPayloadHead::GoalDecompose { .. } => {
                if outcome.stub_cid.is_some() || !outcome.exported_decls.is_empty() {
                    return Err(BlockError::ProtocolRule(
                        "0x20/0x22 PASS must have null stub_cid and empty exported_decls",
                    ));
                }
                if outcome.goal_match != CommitteeOutcome::GOAL_MATCH_NONE
                    || outcome.matched_decl.is_some()
                {
                    return Err(BlockError::ProtocolRule(
                        "0x20/0x22 PASS must have goal_match == 0",
                    ));
                }
            }
            _ => unreachable!(),
        }
    }

    Ok((foundation, cu_declared))
}

/// Shared Phase 4 PASS / REJECT(1..=5) compute-fee split: 5% to proposer, 95% equal divmod to checkers.
fn distribute_compile_fee_to_proposer_and_checkers(
    state: &mut WorkingState<'_>,
    proposer: (&NodeId, &WalletId),
    signer_wallets: &[(NodeId, WalletId)],
    r_comp: Lemma,
    h: u64,
    params_h: &ProtocolParams,
    burned: &mut Lemma,
) {
    let proposer_share = (((r_comp as u128) * 5) / 100) as Lemma;
    credit_node_reward(state, proposer.0, proposer.1, proposer_share, h, params_h, burned);
    let checkers_pool = r_comp - proposer_share;
    let shares = distribute_divmod(checkers_pool, signer_wallets.len());
    for ((checker_id, checker_w), share) in signer_wallets.iter().zip(shares) {
        credit_node_reward(state, checker_id, checker_w, share, h, params_h, burned);
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_phase4_compile_tx(
    state: &mut WorkingState<'_>,
    history: &dyn BlockHistoryView,
    record: &TxExecutionRecord,
    expected_tx_cid: &Hash32,
    expected_cert_hash: &Hash32,
    exec_idx: u32,
    h: u64,
    orig_proposer_id: &NodeId,
    proposer_wallet: &WalletId,
    params_h: &ProtocolParams,
    block_storage_fees_pool: &mut Lemma,
    burned: &mut Lemma,
    phase4_checkers: &mut BTreeSet<NodeId>,
    new_archivable: &mut Vec<ArchivableItem>,
) -> Result<u64, BlockError> {
    let hdr = &record.tx_header;
    let cert = &record.outcome_cert;
    let outcome = &cert.outcome;

    // 1. Verify tx_cid, cert_hash, action kind, and outcome invariants
    let actual_tx_cid = hdr.tx_cid();
    if &actual_tx_cid != expected_tx_cid {
        return Err(BlockError::ProtocolRule("executed_tx_refs tx_cid mismatch"));
    }
    if &cert.cert_hash() != expected_cert_hash {
        return Err(BlockError::ProtocolRule("executed_tx_refs cert_hash mismatch"));
    }
    if !hdr.payload_head.is_compile_tx() {
        return Err(BlockError::ProtocolRule("non-compile tx in executed_tx_refs"));
    }
    if outcome.tx_cid != actual_tx_cid || outcome.block_ref != hdr.block_ref {
        return Err(BlockError::ProtocolRule("outcome tx_cid/block_ref mismatch"));
    }
    outcome
        .validate_invariants()
        .map_err(|_| BlockError::ProtocolRule("invalid CommitteeOutcome invariants"))?;

    // Must not have executed before (neither 0x11 nor 0x15)
    if state
        .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, &actual_tx_cid))
        .is_some()
        || state
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_REJECT, &actual_tx_cid))
            .is_some()
    {
        return Err(BlockError::ProtocolRule("duplicate compile tx execution"));
    }

    // Parameter height binding (L-3): compile txs resolve params, base_rate, ema_base_rate,
    // inclusion window, and committee at `hdr.block_ref`!
    let params_ref = history.params_at(hdr.block_ref);
    let meta_ref = history
        .block_meta(hdr.block_ref)
        .ok_or(BlockError::ProtocolRule("missing block_ref historical metadata"))?;
    let roster_ref = history
        .roster_at(hdr.block_ref)
        .ok_or(BlockError::ProtocolRule("missing block_ref historical roster"))?;
    let chain_ctx_ref = history.active_chain_hash(hdr.block_ref);
    let chain_ctx_h = history.active_chain_hash(h);
    if chain_ctx_ref != chain_ctx_h {
        return Err(BlockError::ProtocolRule(
            "compile tx block_ref crosses social recovery boundary",
        ));
    }
    let network = history.network();

    // Verify inclusion window against params_ref (L-3!)
    if h <= hdr.block_ref || h > hdr.block_ref.saturating_add(params_ref.tx_inclusion_window_blocks) {
        return Err(BlockError::ProtocolRule("compile tx outside block_ref inclusion window"));
    }

    // Validate all compile tx structural, foundation, manifest, namespace, axiom & PASS invariants
    let (foundation, cu_declared) =
        validate_compile_tx_structure(hdr, outcome, history, &params_ref)?;

    // Extract common compile fields for fee & state execution
    let (priority_tip, deps_lock, content_manifest) = match &hdr.payload_head {
        TxPayloadHead::ProofSubmit {
            priority_tip_lemma,
            deps_lock,
            content_manifest,
            ..
        }
        | TxPayloadHead::ProofPatch {
            priority_tip_lemma,
            deps_lock,
            content_manifest,
            ..
        }
        | TxPayloadHead::GoalCreate {
            priority_tip_lemma,
            deps_lock,
            content_manifest,
            ..
        }
        | TxPayloadHead::GoalDecompose {
            priority_tip_lemma,
            deps_lock,
            content_manifest,
            ..
        } => (*priority_tip_lemma, deps_lock, content_manifest.as_slice()),
        _ => unreachable!(),
    };

    // Verify verdict_hash
    let expected_vh = outcome.calc_verdict_hash(network, &history.genesis_hash(), foundation);
    if outcome.verdict_hash != expected_vh {
        return Err(BlockError::ProtocolRule("outcome verdict_hash mismatch"));
    }

    // Verify CommitteeOutcomeCert attestations against Roster[block_ref]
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
        return Err(BlockError::ProtocolRule("insufficient committee attestations"));
    }
    let outcome_hash = outcome.outcome_hash();
    let max_hb_raw = (cu_declared as u64).saturating_mul(params_ref.heartbeats_raw_per_cu);
    let mut prev_checker: Option<NodeId> = None;
    let mut signers_sorted: Vec<NodeId> = Vec::with_capacity(cert.attestations.len());
    let mut signer_wallets: Vec<(NodeId, WalletId)> = Vec::with_capacity(cert.attestations.len());

    for att in &cert.attestations {
        if let Some(prev) = prev_checker
            && prev >= att.checker_node_id
        {
            return Err(BlockError::ProtocolRule(
                "committee attestations not strictly ascending",
            ));
        }
        prev_checker = Some(att.checker_node_id);
        if !valid_pool.contains(&att.checker_node_id) {
            return Err(BlockError::ProtocolRule("attestation signer not in committee pool"));
        }
        if outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS && att.heartbeats_raw > max_hb_raw
        {
            return Err(BlockError::ProtocolRule(
                "PASS committee attestation heartbeats_raw exceeds CU budget",
            ));
        }
        if outcome.verdict_kind == CommitteeOutcome::VERDICT_REJECT
            && outcome.reject_kind == CommitteeOutcome::REJECT_HEARTBEAT_EXCEEDED
            && att.heartbeats_raw <= max_hb_raw
        {
            return Err(BlockError::ProtocolRule(
                "REJECT_HEARTBEAT_EXCEEDED committee attestation heartbeats_raw must exceed CU budget",
            ));
        }
        if !params_ref.enabled_sig_algs.contains(&att.sig.alg_id) {
            return Err(BlockError::ProtocolRule("disabled sig alg in attestation"));
        }
        let node_leaf = roster_ref
            .get(&att.checker_node_id)
            .ok_or(BlockError::ProtocolRule("attestation signer missing in roster_ref"))?;
        let digest = att.reveal_digest(network, &chain_ctx_ref, &actual_tx_cid, cert.attempt, &outcome_hash);
        verify_auth_sig(
            &node_leaf.auth_pubkey,
            &digest,
            &att.sig,
            &params_ref.enabled_sig_algs,
        )
            .map_err(|_| BlockError::InvalidSignature("committee reveal signature"))?;
        signers_sorted.push(att.checker_node_id);
        signer_wallets.push((att.checker_node_id, node_leaf.reward_wallet));
        phase4_checkers.insert(att.checker_node_id);
    }

    // 2. Real-time PASS preconditions BEFORE debiting fees / consuming seq (T-1!)
    let is_pass = outcome.verdict_kind == CommitteeOutcome::VERDICT_PASS;
    let mut action_principal: Lemma = 0;

    if is_pass {
        // Real-time deps_lock check across ALL 4 compile actions:
        // Every dep_cid must exist in 0x11, have tx_kind == 0x01, and be healthy (CONFIRMED/HEALED).
        for &dep_cid in deps_lock.values() {
            let dep_leaf = state
                .get_typed::<StubLeaf>(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, &dep_cid))
                .ok_or(BlockError::ProtocolRule("PASS deps_lock target missing in 0x11"))?;
            if dep_leaf.tx_kind != TAG_TX_PROOF_SUBMIT || !dep_leaf.is_healthy() {
                return Err(BlockError::ProtocolRule(
                    "PASS deps_lock target not healthy 0x01 stub",
                ));
            }
        }

        match &hdr.payload_head {
            TxPayloadHead::ProofSubmit {
                module_name,
                goal_close,
                ..
            } => {
                if state
                    .get_leaf(StateTreeId::Stubs, &key_str(PREFIX_MODULE_LOCK, module_name))
                    .is_some()
                {
                    return Err(BlockError::ProtocolRule("module_name already locked in 0x12"));
                }
                for decl in &outcome.exported_decls {
                    if state
                        .get_leaf(StateTreeId::Stubs, &key_str(PREFIX_DECL_LOCK, &decl.name))
                        .is_some()
                    {
                        return Err(BlockError::ProtocolRule("decl_name already locked in 0x13"));
                    }
                }
                if let Some(gc) = goal_close {
                    let g = state
                        .get_typed::<GoalLeaf>(StateTreeId::Goals, &key_str(PREFIX_GOAL, &gc.goal_id))
                        .ok_or(BlockError::ProtocolRule("goal_close target goal missing"))?;
                    if !g.is_open() || g.reopen_epoch != gc.reopen_epoch {
                        return Err(BlockError::ProtocolRule(
                            "goal_close target not open or reopen_epoch mismatch",
                        ));
                    }
                    if outcome.goal_match == CommitteeOutcome::GOAL_MATCH_NONE {
                        return Err(BlockError::ProtocolRule("goal_close PASS missing goal_match"));
                    }
                }
            }
            TxPayloadHead::ProofPatch { target_tx_cid, .. } => {
                let root_leaf = state
                    .get_typed::<StubLeaf>(
                        StateTreeId::Stubs,
                        &key_hash32(PREFIX_STUB, target_tx_cid),
                    )
                    .ok_or(BlockError::ProtocolRule("0x03 patch target missing"))?;
                if root_leaf.tx_kind != TAG_TX_PROOF_SUBMIT {
                    return Err(BlockError::ProtocolRule("0x03 target must be 0x01 root"));
                }
                if !matches!(
                    root_leaf.status,
                    StubLeaf::STATUS_TAINTED | StubLeaf::STATUS_REVOKED_UNSOUND
                ) {
                    return Err(BlockError::ProtocolRule("0x03 target is already healthy"));
                }
                // Exported decls hash must match original root (C11 Option A)
                if calc_exported_decls_hash(&outcome.exported_decls) != root_leaf.exported_decls_hash {
                    return Err(BlockError::ProtocolRule("0x03 exported_decls_hash mismatch"));
                }
                // Acyclicity & zero-axiom-laundering guard via PatchDag (using real foundation whitelist!)
                let stubs = load_all_stubs(state);
                let mut dag = build_patch_dag(&stubs);
                let allowed_axioms: BTreeSet<u32> = [1u32, 2, 3].into_iter().collect();
                let patch_axiom_ids: Vec<u32> = outcome
                    .transitive_axioms
                    .iter()
                    .map(|ax| axiom_name_to_id(ax))
                    .collect();
                dag.apply_patch_0x03(
                    target_tx_cid,
                    actual_tx_cid,
                    outcome.used_dep_cids.clone(),
                    patch_axiom_ids,
                    &allowed_axioms,
                )
                .map_err(|_| BlockError::ProtocolRule("0x03 patch introduces cycle or violates C11"))?;
            }
            TxPayloadHead::GoalCreate {
                goal_id,
                initial_escrow_lemma,
                content_manifest,
                ..
            } => {
                if content_manifest.is_empty() {
                    return Err(BlockError::ProtocolRule("0x20 missing statement manifest"));
                }
                if state
                    .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, goal_id))
                    .is_some()
                {
                    return Err(BlockError::ProtocolRule("0x20 goal_id already exists"));
                }
                let min_escrow = calc_min_goal_escrow(meta_ref.next_ema_base_rate);
                if *initial_escrow_lemma < min_escrow {
                    return Err(BlockError::ProtocolRule("0x20 initial_escrow below minimum"));
                }
                action_principal = *initial_escrow_lemma;
            }
            TxPayloadHead::GoalDecompose {
                parent_goal_id,
                bridge_weight_bps,
                subgoals,
                sincerity_deposit_lemma,
                content_manifest,
                ..
            } => {
                let goals = load_all_goals(state);
                let parent = goals
                    .get(parent_goal_id)
                    .ok_or(BlockError::ProtocolRule("0x22 parent goal missing"))?;
                if !parent.is_open() {
                    return Err(BlockError::ProtocolRule("0x22 parent goal not open"));
                }
                if goal_depth(parent_goal_id, &goals) >= MAX_GOAL_DEPTH {
                    return Err(BlockError::ProtocolRule("0x22 exceeds MAX_GOAL_DEPTH"));
                }
                if !(2..=32).contains(&subgoals.len())
                    || content_manifest.len() != subgoals.len() + 1
                {
                    return Err(BlockError::ProtocolRule("0x22 subgoals/manifest mismatch"));
                }
                let total_w: u32 = (*bridge_weight_bps as u32)
                    + subgoals.iter().map(|s| s.weight_bps as u32).sum::<u32>();
                if total_w != 10_000 {
                    return Err(BlockError::ProtocolRule("0x22 weights must sum to 10_000 bps"));
                }
                let mut seen_sub = BTreeSet::new();
                for sg in subgoals {
                    if !seen_sub.insert(sg.goal_id.as_str())
                        || goals.contains_key(&sg.goal_id)
                        || sg.goal_id == *parent_goal_id
                    {
                        return Err(BlockError::ProtocolRule("0x22 duplicate or existing subgoal_id"));
                    }
                }
                let expected_sincerity = calc_decompose_sincerity(meta_ref.next_ema_base_rate);
                if *sincerity_deposit_lemma != expected_sincerity {
                    return Err(BlockError::ProtocolRule(
                        "0x22 sincerity_deposit mismatch with ema_base_rate[block_ref]",
                    ));
                }
                action_principal = *sincerity_deposit_lemma;
            }
            _ => unreachable!(),
        }
    }

    // 3. Verify wallet signature, consume unified 64-slot sliding window, and debit fees + principal
    let mut wallet = verify_and_consume_wallet_tx(
        state,
        history,
        hdr,
        h,
        params_ref.tx_inclusion_window_blocks,
        &params_ref,
    )?;

    let f_base = u64::try_from((cu_declared as u128) * (meta_ref.next_base_rate as u128))
        .map_err(|_| BlockError::ProtocolRule("compile f_base overflow"))?;
    let f_tip = u64::try_from((cu_declared as u128) * (priority_tip as u128))
        .map_err(|_| BlockError::ProtocolRule("compile f_tip overflow"))?;
    let mut total_raw_bytes: u64 = 0;
    for b in content_manifest {
        total_raw_bytes = total_raw_bytes
            .checked_add(b.raw_bytes as u64)
            .ok_or(BlockError::ProtocolRule("content_manifest raw_bytes overflow"))?;
    }
    let stor_rate = calc_storage_rate_per_kib(meta_ref.next_ema_base_rate, &params_ref);
    let f_storage = if total_raw_bytes == 0 {
        0
    } else {
        u64::try_from((total_raw_bytes.div_ceil(1024) as u128) * (stor_rate as u128))
            .map_err(|_| BlockError::ProtocolRule("compile f_storage overflow"))?
    };
    let total_fee = f_base
        .checked_add(f_tip)
        .and_then(|x| x.checked_add(f_storage))
        .ok_or(BlockError::ProtocolRule("compile fee overflow"))?;
    let total_debit = total_fee
        .checked_add(action_principal)
        .ok_or(BlockError::ProtocolRule("compile debit overflow"))?;
    if wallet.balance < total_debit {
        return Err(BlockError::ProtocolRule("insufficient balance for compile tx"));
    }
    wallet.balance -= total_debit;
    state.put_wallet(&hdr.sender, &wallet);
    *block_storage_fees_pool = block_storage_fees_pool
        .checked_add(f_storage)
        .ok_or(BlockError::ProtocolRule("block_storage_fees_pool overflow"))?;

    // 4. Per-tx fee split & credit_node_reward (M03 Option A — never batch across txs!)
    if is_pass {
        let burn_base = f_base / 10;
        *burned = burned.saturating_add(burn_base);
        distribute_compile_fee_to_proposer_and_checkers(
            state,
            (orig_proposer_id, proposer_wallet),
            &signer_wallets,
            (f_base - burn_base) + f_tip,
            h,
            params_h,
            burned,
        );
    } else if outcome.reject_kind == CommitteeOutcome::REJECT_RESOURCE_LIMIT_EXCEEDED {
        let (proposer_share, burn_comp, _) = calc_reject6_split(f_base + f_tip);
        *burned = burned.saturating_add(burn_comp);
        credit_node_reward(
            state,
            orig_proposer_id,
            proposer_wallet,
            proposer_share,
            h,
            params_h,
            burned,
        );
        // 0% to checkers! Write 4-slot 0x15 reject leaf
        let rej = RejectLeaf {
            included_block: h,
            reject_kind: outcome.reject_kind,
            cu_declared,
            signers_sorted,
        };
        state.put_typed(StateTreeId::Stubs, key_hash32(PREFIX_REJECT, &actual_tx_cid), &rej);
        return Ok(cu_declared as u64);
    } else {
        // REJECT (reject_kind 1..=5): 50% base burn, 5% of remainder to proposer, 95% to checkers
        let burn_base = f_base / 2;
        *burned = burned.saturating_add(burn_base);
        distribute_compile_fee_to_proposer_and_checkers(
            state,
            (orig_proposer_id, proposer_wallet),
            &signer_wallets,
            (f_base - burn_base) + f_tip,
            h,
            params_h,
            burned,
        );
        let rej = RejectLeaf {
            included_block: h,
            reject_kind: outcome.reject_kind,
            cu_declared,
            signers_sorted,
        };
        state.put_typed(StateTreeId::Stubs, key_hash32(PREFIX_REJECT, &actual_tx_cid), &rej);
        return Ok(cu_declared as u64);
    }

    // 5. PASS write-set + ArchivableList expansion
    for (blob_idx, blob_ref) in content_manifest.iter().enumerate() {
        new_archivable.push(ArchivableItem {
            tx_cid: actual_tx_cid,
            blob_index: blob_idx as u16,
            content_role: blob_ref.role,
            raw_bytes: blob_ref.raw_bytes,
            chunk_root: blob_ref.chunk_root,
        });
    }

    let exported_decls_hash = calc_exported_decls_hash(&outcome.exported_decls);
    let mut used_deps = outcome.used_dep_cids.clone();
    used_deps.sort();
    used_deps.dedup();

    match &hdr.payload_head {
        TxPayloadHead::ProofSubmit {
            module_name,
            goal_close,
            content_manifest,
            ..
        } => {
            let stub = StubLeaf {
                tx_kind: TAG_TX_PROOF_SUBMIT,
                status: StubLeaf::STATUS_CONFIRMED,
                foundation: foundation.to_string(),
                stub_cid_opt: outcome.stub_cid,
                exported_decls_hash,
                used_dep_cids_sorted: used_deps,
                taint_reasons_sorted: Vec::new(),
                active_patch_cid_opt: None,
                orig_revoked: false,
                sender: hdr.sender,
                cu_declared,
                signers_sorted,
            };
            state.put_typed(StateTreeId::Stubs, key_hash32(PREFIX_STUB, &actual_tx_cid), &stub);
            state.put_typed(
                StateTreeId::Stubs,
                key_str(PREFIX_MODULE_LOCK, module_name),
                &Hash32Leaf(actual_tx_cid),
            );
            for decl in &outcome.exported_decls {
                state.put_typed(
                    StateTreeId::Stubs,
                    key_str(PREFIX_DECL_LOCK, &decl.name),
                    &Hash32Leaf(actual_tx_cid),
                );
            }

            if let Some(gc) = goal_close {
                // Check whether this reveal matches an active unrevealed 0x23 commit
                let commits = load_all_commits(state);
                let mut matched_commit: Option<(Hash32, CommitLeaf)> = None;
                if let Some(salt) = gc.commit_salt_opt
                    && let Some(src_blob) = content_manifest.first()
                {
                    let expected_ch = calc_goal_commit_hash(
                        network,
                        &history.genesis_hash(),
                        &hdr.sender,
                        &gc.goal_id,
                        gc.reopen_epoch,
                        &src_blob.cid,
                        &salt,
                    );
                    for (ccid, c) in &commits {
                        if c.goal_id == gc.goal_id
                            && c.reopen_epoch == gc.reopen_epoch
                            && c.sender == hdr.sender
                            && c.commit_hash == expected_ch
                        {
                            if c.revealed_by_opt.is_some() {
                                return Err(BlockError::ProtocolRule("0x23 commit already revealed"));
                            }
                            matched_commit = Some((*ccid, c.clone()));
                            break;
                        }
                    }
                }

                let close_ref = DirectCloseRef {
                    included_block: h,
                    exec_idx,
                    tx_cid: actual_tx_cid,
                    goal_match: outcome.goal_match,
                };

                // Build current CandKey and check earlier unrevealed commits (C02-A)
                let my_key = if let Some((ccid, mut c)) = matched_commit {
                    // Refund commit deposit immediately on reveal (before Phase 5 forfeiture!)
                    if c.deposit_lemma > 0 {
                        let mut w = state.get_wallet(&c.sender);
                        w.balance = w.balance.saturating_add(c.deposit_lemma);
                        state.put_wallet(&c.sender, &w);
                        c.deposit_lemma = 0;
                    }
                    c.revealed_by_opt = Some(close_ref.clone());
                    state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_COMMIT, &ccid), &c);
                    CandKey {
                        candidate_block: c.committed_block,
                        sub_order: SUB_ORDER_COMMIT,
                        sub_idx: c.block_ledger_index,
                        id_bytes: ccid.to_vec(),
                    }
                } else {
                    CandKey {
                        candidate_block: h,
                        sub_order: SUB_ORDER_DIRECT,
                        sub_idx: exec_idx,
                        id_bytes: actual_tx_cid.to_vec(),
                    }
                };

                // Collect any earlier unrevealed commits or earlier healthy revealed commits on this goal (HIGH-02!)
                let stubs = load_all_stubs(state);
                let updated_commits = load_all_commits(state);
                let mut unrevealed_keys = Vec::new();
                let mut existing_candidates: Vec<(CandKey, bool)> = vec![(my_key.clone(), true)];
                for (ccid, c) in &updated_commits {
                    if c.goal_id == gc.goal_id && c.reopen_epoch == gc.reopen_epoch {
                        let ck = CandKey {
                            candidate_block: c.committed_block,
                            sub_order: SUB_ORDER_COMMIT,
                            sub_idx: c.block_ledger_index,
                            id_bytes: ccid.to_vec(),
                        };
                        match &c.revealed_by_opt {
                            None => unrevealed_keys.push(ck),
                            Some(rev) => {
                                if ck != my_key
                                    && stubs.get(&rev.tx_cid).is_some_and(StubLeaf::is_healthy)
                                {
                                    existing_candidates.push((ck, false));
                                }
                            }
                        }
                    }
                }

                // Also check existing healthy deferred direct closes on G (HIGH-02!)
                let mut g = state
                    .get_typed::<GoalLeaf>(StateTreeId::Goals, &key_str(PREFIX_GOAL, &gc.goal_id))
                    .unwrap();
                for d in &g.deferred_direct_closes_sorted {
                    if stubs.get(&d.tx_cid).is_some_and(StubLeaf::is_healthy) {
                        existing_candidates.push((
                            CandKey {
                                candidate_block: d.included_block,
                                sub_order: SUB_ORDER_DIRECT,
                                sub_idx: d.exec_idx,
                                id_bytes: d.tx_cid.to_vec(),
                            },
                            false,
                        ));
                    }
                }

                match pick_winning_candidate(&existing_candidates, &unrevealed_keys) {
                    CandidatePick::Winner(true) => {
                        // Immediate Phase 4 direct closure!
                        close_goal_and_create_plan(
                            state,
                            &gc.goal_id,
                            Some((actual_tx_cid, outcome.goal_match)),
                            None,
                            h,
                            params_h,
                        )?;
                    }
                    _ => {
                        // Deferred until blocking earlier commit expires/resolves in Phase 5a-2
                        if my_key.sub_order == SUB_ORDER_DIRECT {
                            if g.deferred_direct_closes_sorted.len() >= 16 {
                                return Err(BlockError::ProtocolRule(
                                    "deferred_direct_closes queue full (>= 16)",
                                ));
                            }
                            g.deferred_direct_closes_sorted.push(close_ref);
                            g.deferred_direct_closes_sorted.sort();
                            state.put_typed(
                                StateTreeId::Goals,
                                key_str(PREFIX_GOAL, &gc.goal_id),
                                &g,
                            );
                        }
                    }
                }
            }
        }
        TxPayloadHead::ProofPatch { target_tx_cid, .. } => {
            let patch_stub = StubLeaf {
                tx_kind: TAG_TX_PROOF_PATCH,
                status: StubLeaf::STATUS_CONFIRMED,
                foundation: foundation.to_string(),
                stub_cid_opt: outcome.stub_cid,
                exported_decls_hash,
                used_dep_cids_sorted: used_deps,
                taint_reasons_sorted: Vec::new(),
                active_patch_cid_opt: None,
                orig_revoked: false,
                sender: hdr.sender,
                cu_declared,
                signers_sorted,
            };
            state.put_typed(
                StateTreeId::Stubs,
                key_hash32(PREFIX_STUB, &actual_tx_cid),
                &patch_stub,
            );
            let mut root_leaf = state
                .get_typed::<StubLeaf>(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, target_tx_cid))
                .unwrap();
            root_leaf.active_patch_cid_opt = Some(actual_tx_cid);
            state.put_typed(
                StateTreeId::Stubs,
                key_hash32(PREFIX_STUB, target_tx_cid),
                &root_leaf,
            );
            // Recompute full effective-dependency DAG fixed point (C03 / H-3)
            recompute_stub_dag(state);
        }
        TxPayloadHead::GoalCreate {
            goal_id,
            deps_lock,
            initial_escrow_lemma,
            content_manifest,
            ..
        } => {
            let stub = StubLeaf {
                tx_kind: TAG_TX_GOAL_CREATE,
                status: StubLeaf::STATUS_CONFIRMED,
                foundation: foundation.to_string(),
                stub_cid_opt: None,
                exported_decls_hash: calc_exported_decls_hash(&[]),
                used_dep_cids_sorted: used_deps,
                taint_reasons_sorted: Vec::new(),
                active_patch_cid_opt: None,
                orig_revoked: false,
                sender: hdr.sender,
                cu_declared,
                signers_sorted,
            };
            state.put_typed(StateTreeId::Stubs, key_hash32(PREFIX_STUB, &actual_tx_cid), &stub);
            let goal = GoalLeaf {
                parent_id_opt: None,
                foundation: foundation.to_string(),
                statement_cid: content_manifest[0].cid,
                deps_lock: deps_lock.clone(),
                status: GoalLeaf::STATUS_OPEN,
                reopen_epoch: 0,
                escrow_lemma: *initial_escrow_lemma,
                winning_route_opt: None,
                closed_by_tx_opt: None,
                blocking_case_ids_sorted: Vec::new(),
                deferred_direct_closes_sorted: Vec::new(),
            };
            state.put_typed(StateTreeId::Goals, key_str(PREFIX_GOAL, goal_id), &goal);
        }
        TxPayloadHead::GoalDecompose {
            parent_goal_id,
            bridge_weight_bps,
            subgoals,
            sincerity_deposit_lemma,
            deps_lock,
            content_manifest,
            ..
        } => {
            let stub = StubLeaf {
                tx_kind: TAG_TX_GOAL_DECOMPOSE,
                status: StubLeaf::STATUS_CONFIRMED,
                foundation: foundation.to_string(),
                stub_cid_opt: None,
                exported_decls_hash: calc_exported_decls_hash(&[]),
                used_dep_cids_sorted: used_deps,
                taint_reasons_sorted: Vec::new(),
                active_patch_cid_opt: None,
                orig_revoked: false,
                sender: hdr.sender,
                cu_declared,
                signers_sorted,
            };
            state.put_typed(StateTreeId::Stubs, key_hash32(PREFIX_STUB, &actual_tx_cid), &stub);

            // Inject sincerity deposit into parent goal escrow
            let mut parent = state
                .get_typed::<GoalLeaf>(StateTreeId::Goals, &key_str(PREFIX_GOAL, parent_goal_id))
                .unwrap();
            parent.escrow_lemma = parent.escrow_lemma.saturating_add(*sincerity_deposit_lemma);
            state.put_typed(
                StateTreeId::Goals,
                key_str(PREFIX_GOAL, parent_goal_id),
                &parent,
            );

            let route_id = calc_route_id(&actual_tx_cid);
            let route = RouteLeaf {
                parent_id: parent_goal_id.clone(),
                bridge_tx_cid: actual_tx_cid,
                bridge_author: hdr.sender,
                bridge_weight_bps: *bridge_weight_bps,
                subgoals: subgoals
                    .iter()
                    .map(|s| (s.goal_id.clone(), s.weight_bps))
                    .collect(),
                status: RouteLeaf::STATUS_ACTIVE,
                first_ready_block_opt: None,
            };
            state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_ROUTE, &route_id), &route);

            for (i, sg) in subgoals.iter().enumerate() {
                let sub_leaf = GoalLeaf {
                    parent_id_opt: Some(parent_goal_id.clone()),
                    foundation: foundation.to_string(),
                    statement_cid: content_manifest[i + 1].cid,
                    deps_lock: deps_lock.clone(),
                    status: GoalLeaf::STATUS_OPEN,
                    reopen_epoch: 0,
                    escrow_lemma: 0,
                    winning_route_opt: None,
                    closed_by_tx_opt: None,
                    blocking_case_ids_sorted: Vec::new(),
                    deferred_direct_closes_sorted: Vec::new(),
                };
                state.put_typed(
                    StateTreeId::Goals,
                    key_str(PREFIX_GOAL, &sg.goal_id),
                    &sub_leaf,
                );
            }
        }
        _ => unreachable!(),
    }

    Ok(cu_declared as u64)
}

/// End of Phase 4: validate `da_confirmed_txs`, write `0x14 || tx_cid -> [h]`, and backfill
/// `unlock_block_opt` on all waiting `0x25` plans (`N04 / A04 / A2`).
pub(crate) fn apply_phase4_da_confirmations(
    state: &mut WorkingState<'_>,
    da_confirmed_txs: &[Hash32],
    valid_archives_count: usize,
    h: u64,
    params: &ProtocolParams,
) -> Result<(), BlockError> {
    if !da_confirmed_txs.is_empty() && valid_archives_count == 0 {
        return Err(BlockError::ProtocolRule(
            "da_confirmed_txs forbidden when M_arch == 0",
        ));
    }
    let max_first_confirm = params
        .max_da_receipts_per_block
        / params.da_required_copies.min(valid_archives_count.max(1)).max(1);
    if da_confirmed_txs.len() > max_first_confirm && valid_archives_count > 0 {
        return Err(BlockError::ProtocolRule(
            "da_confirmed_txs exceeds floor(max_da_receipts / min(r, M_arch))",
        ));
    }
    for w in da_confirmed_txs.windows(2) {
        if w[0] >= w[1] {
            return Err(BlockError::ProtocolRule(
                "da_confirmed_txs not strictly ascending deduplicated",
            ));
        }
    }
    for cid in da_confirmed_txs {
        if state
            .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_STUB, cid))
            .is_none()
        {
            return Err(BlockError::ProtocolRule("da_confirmed_tx missing in 0x11"));
        }
        let da_key = key_hash32(PREFIX_DA_CONFIRMED, cid);
        if state.get_leaf(StateTreeId::Stubs, &da_key).is_some() {
            return Err(BlockError::ProtocolRule("duplicate da_confirmed_tx write"));
        }
        state.put_typed(StateTreeId::Stubs, da_key, &U64Leaf(h));
    }

    // Backfill `unlock_block_opt` on any waiting `0x25` plans
    let plans = load_all_plans(state);
    for (plan_id, mut plan) in plans {
        if plan.unlock_block_opt.is_some() {
            continue;
        }
        let core_da: Vec<Option<u64>> = plan
            .core_tx_cids_sorted
            .iter()
            .map(|cid| {
                state
                    .get_typed::<U64Leaf>(StateTreeId::Stubs, &key_hash32(PREFIX_DA_CONFIRMED, cid))
                    .map(|x| x.0)
            })
            .collect();
        if let Some(u) = init_unlock_block(plan.closed_block, plan.delay_blocks, &core_da) {
            plan.unlock_block_opt = Some(u);
            state.put_typed(
                StateTreeId::Goals,
                key_hash32(PREFIX_PAYOUT_PLAN, &plan_id),
                &plan,
            );
        }
    }
    Ok(())
}
