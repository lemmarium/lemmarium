//! `0x11` Patch DAG fixed-point, `A02` closure/cancel/reopen/payout matrices, `A03` bottom-up
//! closure, `A04` unlock & Mode-2 `view_at_payout` cross-route compensation, and Phase 5a/5b
//! goal settlement execution (`SPEC-01 §6.1`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use lemmarium_crypto::{Hash32, NodeId, WalletId};

use crate::cbor::{CanonicalCbor, decode_strict_cbor};
use crate::economics::{
    FLAGSHIP_ESCROW_THRESHOLD_LEMMA, calc_required_commit_deposit, instant_payout_threshold,
};
use crate::params::{MAX_GOAL_DEPTH, ProtocolParams};
use crate::patch_dag::{PatchDag, StubDagNode, StubStatus};
use crate::settlement::{
    CandKey, CandidatePick, CompNode, SUB_ORDER_COMMIT, SUB_ORDER_DIRECT, SUB_ORDER_ROUTE,
    calc_close_direct_event_id, calc_close_route_event_id, calc_plan_id, cross_route_mode2,
    init_unlock_block, pick_winning_candidate, sort_goals_bottom_up, winning_layer_split,
};
use crate::state_leaves::{
    CaseLeaf, CommitLeaf, GoalLeaf, PREFIX_CASE, PREFIX_COMMIT, PREFIX_DA_CONFIRMED, PREFIX_GOAL,
    PREFIX_PAYOUT_PLAN, PREFIX_ROUTE, PREFIX_STUB, PREFIX_UNBOND, PREFIX_UNMATURED_REWARD,
    PayoutPlanLeaf, RosterNodeLeaf, RouteLeaf, StubLeaf, U64Leaf, UnbondLeaf, WorkingState,
    key_hash32, key_str, parse_unmatured_reward_key,
};
use crate::state_view::{BlockError, StateTreeId, StateView};
use crate::types::{CommitteeOutcome, Lemma, TxHeader, TxPayloadHead};

use super::{
    BlockHistoryView, load_hash32_leaves, route_direct_ledger_fee, verify_and_consume_wallet_tx,
};

// ---------------------------------------------------------------------------
// 0x11 Effective Dependency DAG & Fixed-Point Taint/Healing (`C03 / H-3`)
// ---------------------------------------------------------------------------

pub(crate) fn load_all_stubs(state: &WorkingState<'_>) -> BTreeMap<Hash32, StubLeaf> {
    load_hash32_leaves(state, StateTreeId::Stubs, PREFIX_STUB)
}

pub(crate) fn load_all_goals(state: &WorkingState<'_>) -> BTreeMap<String, GoalLeaf> {
    let mut out = BTreeMap::new();
    for (k, raw) in state.scan_prefix(StateTreeId::Goals, &[PREFIX_GOAL]) {
        if k.len() > 1
            && let Ok(gid) = core::str::from_utf8(&k[1..])
            && let Ok(v) = decode_strict_cbor(&raw)
            && let Ok(leaf) = GoalLeaf::from_cbor(&v)
        {
            out.insert(gid.to_string(), leaf);
        }
    }
    out
}

pub(crate) fn load_all_routes(state: &WorkingState<'_>) -> BTreeMap<Hash32, RouteLeaf> {
    load_hash32_leaves(state, StateTreeId::Goals, PREFIX_ROUTE)
}

pub(crate) fn load_all_commits(state: &WorkingState<'_>) -> BTreeMap<Hash32, CommitLeaf> {
    load_hash32_leaves(state, StateTreeId::Goals, PREFIX_COMMIT)
}

pub(crate) fn load_all_cases(state: &WorkingState<'_>) -> BTreeMap<Hash32, CaseLeaf> {
    load_hash32_leaves(state, StateTreeId::Goals, PREFIX_CASE)
}

pub(crate) fn load_all_plans(state: &WorkingState<'_>) -> BTreeMap<Hash32, PayoutPlanLeaf> {
    load_hash32_leaves(state, StateTreeId::Goals, PREFIX_PAYOUT_PLAN)
}

pub(super) fn build_patch_dag(stubs: &BTreeMap<Hash32, StubLeaf>) -> PatchDag<Hash32> {
    let mut dag = PatchDag::default();
    for (&cid, s) in stubs {
        dag.insert_node(StubDagNode {
            id: cid,
            tx_kind: s.tx_kind,
            used_dep_cids: s.used_dep_cids_sorted.clone(),
            direct_axioms: Vec::new(),
            orig_revoked: s.orig_revoked,
            active_patch_opt: s.active_patch_cid_opt,
        });
    }
    dag
}

/// Recompute `taint_reasons_sorted` and `status` across all `0x11` leaves using
/// the exact `PatchDag` effective-dependency fixed point (`SPEC-01 §6.1 / C03 / R3B-01`).
/// Returns the set of all currently unhealthy (`TAINTED` or `REVOKED_UNSOUND`) `0x11` CIDs.
pub(crate) fn recompute_stub_dag(state: &mut WorkingState<'_>) -> BTreeSet<Hash32> {
    let stubs = load_all_stubs(state);
    let dag = build_patch_dag(&stubs);
    let mut evaluated = dag.eval_all_status_with_reasons();
    let mut bad = BTreeSet::new();
    for (cid, mut leaf) in stubs {
        let (stub_status, reasons) = evaluated
            .remove(&cid)
            .unwrap_or((StubStatus::Confirmed, Vec::new()));
        let status = match stub_status {
            StubStatus::Confirmed => StubLeaf::STATUS_CONFIRMED,
            StubStatus::Tainted => StubLeaf::STATUS_TAINTED,
            StubStatus::RevokedUnsound => StubLeaf::STATUS_REVOKED_UNSOUND,
            StubStatus::Healed => StubLeaf::STATUS_HEALED,
        };
        if status == StubLeaf::STATUS_TAINTED || status == StubLeaf::STATUS_REVOKED_UNSOUND {
            bad.insert(cid);
        }
        if leaf.taint_reasons_sorted != reasons || leaf.status != status {
            leaf.taint_reasons_sorted = reasons;
            leaf.status = status;
            state.put_typed(StateTreeId::Stubs, key_hash32(PREFIX_STUB, &cid), &leaf);
        }
    }
    bad
}

/// Active version of a stub CID: `active_patch_cid_opt` if present, else `cid` itself.
pub(crate) fn active_version_in_stubs(stubs: &BTreeMap<Hash32, StubLeaf>, cid: &Hash32) -> Hash32 {
    stubs
        .get(cid)
        .and_then(|s| s.active_patch_cid_opt)
        .unwrap_or(*cid)
}

/// Full transitive upstream dependency closure including `seeds` themselves along
/// `effective_deps(view, X) = stubs[active_version(X)].used_dep_cids_sorted` (`H-3`).
pub fn effective_deps_closure(
    stubs: &BTreeMap<Hash32, StubLeaf>,
    seeds: &[Hash32],
) -> BTreeSet<Hash32> {
    let mut visited = BTreeSet::new();
    let mut stack: Vec<Hash32> = Vec::new();
    for &s in seeds {
        let av = active_version_in_stubs(stubs, &s);
        stack.push(s);
        if av != s {
            stack.push(av);
        }
    }
    while let Some(cur) = stack.pop() {
        if !visited.insert(cur) {
            continue;
        }
        let ver = active_version_in_stubs(stubs, &cur);
        visited.insert(ver);
        if let Some(leaf) = stubs.get(&ver) {
            for &dep in &leaf.used_dep_cids_sorted {
                if !visited.contains(&dep) {
                    stack.push(dep);
                }
            }
        }
    }
    visited
}

/// Collect all stub CIDs that can reach `target_tx_cid` via effective deps or goal `0x21.deps_lock` (`H-3`).
fn goal_affected_by_stub(
    goal_id: &str,
    plan_opt: Option<&PayoutPlanLeaf>,
    goals: &BTreeMap<String, GoalLeaf>,
    stubs: &BTreeMap<Hash32, StubLeaf>,
    target_tx_cid: &Hash32,
) -> bool {
    let mut seeds: Vec<Hash32> = Vec::new();
    if let Some(plan) = plan_opt {
        seeds.extend_from_slice(&plan.core_tx_cids_sorted);
        for sg_id in &plan.roll_up_subgoals_sorted {
            if let Some(sg) = goals.get(sg_id) {
                seeds.extend(sg.deps_lock.values().copied());
            }
        }
    }
    if let Some(g) = goals.get(goal_id) {
        seeds.extend(g.deps_lock.values().copied());
        if let Some(c) = g.closed_by_tx_opt {
            seeds.push(c);
        }
    }
    let closure = effective_deps_closure(stubs, &seeds);
    closure.contains(target_tx_cid)
}

/// Collect all active `case_id`s whose `target_tx_cid` affects `goal_id` + `core_tx_cids` + `roll_up_subgoals` (`H-3`).
fn collect_blocking_cases_for_plan(
    goal_id: &str,
    core_tx_cids: &[Hash32],
    roll_up_subgoals: &[String],
    goals: &BTreeMap<String, GoalLeaf>,
    stubs: &BTreeMap<Hash32, StubLeaf>,
    cases: &BTreeMap<Hash32, CaseLeaf>,
) -> Vec<Hash32> {
    let mut seeds: Vec<Hash32> = core_tx_cids.to_vec();
    if let Some(g) = goals.get(goal_id) {
        seeds.extend(g.deps_lock.values().copied());
    }
    for sg_id in roll_up_subgoals {
        if let Some(sg) = goals.get(sg_id) {
            seeds.extend(sg.deps_lock.values().copied());
        }
    }
    let closure = effective_deps_closure(stubs, &seeds);
    let mut out = BTreeSet::new();
    for (&case_id, c) in cases {
        if c.is_active() && closure.contains(&c.target_tx_cid) {
            out.insert(case_id);
        }
    }
    out.into_iter().collect()
}

/// Phase 2 `0x02 PROOF_CHALLENGE` filing: attach `case_id` to all unpaid goals affected via
/// effective reverse closure OR `0x21.deps_lock` (`H-3` symmetry!).
pub(crate) fn propagate_blocking_case(
    state: &mut WorkingState<'_>,
    target_tx_cid: &Hash32,
    case_id: &Hash32,
) {
    let stubs = load_all_stubs(state);
    let goals = load_all_goals(state);
    let plans = load_all_plans(state);
    for plan in plans.values() {
        if goal_affected_by_stub(&plan.goal_id, Some(plan), &goals, &stubs, target_tx_cid)
            && let Some(mut g) = goals.get(&plan.goal_id).cloned()
            && !g.blocking_case_ids_sorted.contains(case_id)
        {
            g.blocking_case_ids_sorted.push(*case_id);
            g.blocking_case_ids_sorted.sort();
            g.blocking_case_ids_sorted.dedup();
            state.put_typed(StateTreeId::Goals, key_str(PREFIX_GOAL, &plan.goal_id), &g);
        }
    }
}

/// Remove `case_id` from all goals' `blocking_case_ids_sorted`.
pub(crate) fn remove_blocking_case(state: &mut WorkingState<'_>, case_id: &Hash32) {
    let goals = load_all_goals(state);
    for (gid, mut g) in goals {
        if let Some(pos) = g.blocking_case_ids_sorted.iter().position(|x| x == case_id) {
            g.blocking_case_ids_sorted.remove(pos);
            state.put_typed(StateTreeId::Goals, key_str(PREFIX_GOAL, &gid), &g);
        }
    }
}

// ---------------------------------------------------------------------------
// Goal Depth, Subtree Collection & A02 Closure/Cancel/Reopen Matrices
// ---------------------------------------------------------------------------

pub(super) fn goal_depth(goal_id: &str, goals: &BTreeMap<String, GoalLeaf>) -> u8 {
    let mut depth = 0u8;
    let mut cur = goal_id;
    while let Some(g) = goals.get(cur) {
        if let Some(parent) = &g.parent_id_opt {
            depth = depth.saturating_add(1);
            cur = parent.as_str();
            if depth >= MAX_GOAL_DEPTH {
                break;
            }
        } else {
            break;
        }
    }
    depth
}

/// Collect all descendants of `goal_id` reachable via routes (excluding `exclude_route_opt`)
/// that are currently `OPEN` or `REOPENED` for single-pass Roll-Up into `PENDING_SUPERSEDE`.
fn collect_roll_up_subgoals(
    goal_id: &str,
    exclude_route_opt: Option<&Hash32>,
    goals: &BTreeMap<String, GoalLeaf>,
    routes: &BTreeMap<Hash32, RouteLeaf>,
) -> Vec<String> {
    let mut collected = BTreeSet::new();
    let mut stack: Vec<(String, Option<Hash32>)> = vec![(goal_id.to_string(), exclude_route_opt.copied())];
    while let Some((cur_gid, excl)) = stack.pop() {
        for (&rid, r) in routes {
            if r.parent_id != cur_gid {
                continue;
            }
            if excl == Some(rid) {
                continue;
            }
            for (sg_id, _) in &r.subgoals {
                if let Some(sg) = goals.get(sg_id) {
                    if sg.is_open() && collected.insert(sg_id.clone()) {
                        stack.push((sg_id.clone(), None));
                    }
                }
            }
        }
    }
    collected.into_iter().collect()
}

/// Collect all core tx CIDs (bridges + leaves + active patches) for a winning subtree (`A04`).
fn collect_winning_core_txs(
    direct_root_opt: Option<Hash32>,
    winning_route_opt: Option<Hash32>,
    goals: &BTreeMap<String, GoalLeaf>,
    routes: &BTreeMap<Hash32, RouteLeaf>,
    stubs: &BTreeMap<Hash32, StubLeaf>,
) -> Vec<Hash32> {
    let mut set = BTreeSet::new();
    if let Some(root_cid) = direct_root_opt {
        set.insert(root_cid);
        if let Some(s) = stubs.get(&root_cid)
            && let Some(p) = s.active_patch_cid_opt
        {
            set.insert(p);
        }
        return set.into_iter().collect();
    }
    if let Some(rid) = winning_route_opt
        && let Some(r) = routes.get(&rid)
    {
        set.insert(r.bridge_tx_cid);
        if let Some(bs) = stubs.get(&r.bridge_tx_cid)
            && let Some(p) = bs.active_patch_cid_opt
        {
            set.insert(p);
        }
        for (sg_id, _) in &r.subgoals {
            if let Some(sg) = goals.get(sg_id) {
                let sub_core = collect_winning_core_txs(
                    sg.closed_by_tx_opt,
                    sg.winning_route_opt,
                    goals,
                    routes,
                    stubs,
                );
                set.extend(sub_core);
            }
        }
    }
    set.into_iter().collect()
}

/// Collect winning core roots dynamically at payout time (`view_at_payout` for `H-3`!)
/// returning ONLY the current `active_version` of each winning root/bridge/leaf (dropping superseded patches!).
fn collect_winning_active_roots_at_payout(
    goal_id: &str,
    goals: &BTreeMap<String, GoalLeaf>,
    routes: &BTreeMap<Hash32, RouteLeaf>,
    stubs: &BTreeMap<Hash32, StubLeaf>,
) -> Vec<Hash32> {
    let mut out = BTreeSet::new();
    let Some(g) = goals.get(goal_id) else {
        return Vec::new();
    };
    if let Some(root_cid) = g.closed_by_tx_opt {
        out.insert(active_version_in_stubs(stubs, &root_cid));
    } else if let Some(rid) = g.winning_route_opt
        && let Some(r) = routes.get(&rid)
    {
        out.insert(active_version_in_stubs(stubs, &r.bridge_tx_cid));
        for (sg_id, _) in &r.subgoals {
            for cid in collect_winning_active_roots_at_payout(sg_id, goals, routes, stubs) {
                out.insert(cid);
            }
        }
    }
    out.into_iter().collect()
}

/// Refund and delete all active `0x23` commits belonging to `target_goal_ids`.
fn refund_commits_for_goals(state: &mut WorkingState<'_>, target_goal_ids: &BTreeSet<String>) {
    let commits = load_all_commits(state);
    for (commit_cid, commit) in commits {
        if target_goal_ids.contains(&commit.goal_id) {
            if commit.deposit_lemma > 0 {
                let mut w = state.get_wallet(&commit.sender);
                w.balance = w.balance.saturating_add(commit.deposit_lemma);
                state.put_wallet(&commit.sender, &w);
            }
            state.delete(StateTreeId::Goals, key_hash32(PREFIX_COMMIT, &commit_cid));
        }
    }
}

/// Unified goal closure procedure (shared by Phase 4 direct close & Phase 5a-2 bottom-up closure).
/// Implements `A02` Option A+, `A04` `init_unlock_block`, `J6` frozen `payout_tier`, and `H-3` blocking cases.
pub(super) fn close_goal_and_create_plan(
    state: &mut WorkingState<'_>,
    goal_id: &str,
    direct_close_opt: Option<(Hash32, u8)>, // (root_tx_cid, goal_match 1=PROVED|2=REFUTED)
    winning_route_opt: Option<Hash32>,
    h: u64,
    params: &ProtocolParams,
) -> Result<(), BlockError> {
    let goals = load_all_goals(state);
    let routes = load_all_routes(state);
    let stubs = load_all_stubs(state);
    let cases = load_all_cases(state);

    let mut g = goals
        .get(goal_id)
        .cloned()
        .ok_or(BlockError::ProtocolRule("close target goal missing"))?;
    if !g.is_open() {
        return Err(BlockError::ProtocolRule("close target goal is not open"));
    }

    let (new_status, close_event_id, core_tx_cids_sorted, exclude_route) =
        if let Some((root_cid, goal_match)) = direct_close_opt {
            let st = if goal_match == CommitteeOutcome::GOAL_MATCH_REFUTED {
                GoalLeaf::STATUS_REFUTED
            } else {
                GoalLeaf::STATUS_PROVED
            };
            let ev = calc_close_direct_event_id(&root_cid);
            let core = collect_winning_core_txs(Some(root_cid), None, &goals, &routes, &stubs);
            g.winning_route_opt = None;
            g.closed_by_tx_opt = Some(root_cid);
            (st, ev, core, None)
        } else if let Some(rid) = winning_route_opt {
            let ev = calc_close_route_event_id(&rid);
            let core = collect_winning_core_txs(None, Some(rid), &goals, &routes, &stubs);
            g.winning_route_opt = Some(rid);
            g.closed_by_tx_opt = None;
            (GoalLeaf::STATUS_PROVED, ev, core, Some(rid))
        } else {
            return Err(BlockError::ProtocolRule("close requires direct tx or route"));
        };

    // Roll up all OPEN/REOPENED descendants under losing routes into PENDING_SUPERSEDE
    let roll_up_subgoals_sorted =
        collect_roll_up_subgoals(goal_id, exclude_route.as_ref(), &goals, &routes);

    // Compute combined escrow (parent + all rolled-up subgoals)
    let mut combined_escrow: Lemma = g.escrow_lemma;
    let mut refund_goal_set = BTreeSet::new();
    refund_goal_set.insert(goal_id.to_string());
    for sg_id in &roll_up_subgoals_sorted {
        refund_goal_set.insert(sg_id.clone());
        if let Some(mut sg) = goals.get(sg_id).cloned() {
            combined_escrow = combined_escrow.saturating_add(sg.escrow_lemma);
            sg.status = GoalLeaf::STATUS_PENDING_SUPERSEDE;
            sg.deferred_direct_closes_sorted.clear();
            state.put_typed(StateTreeId::Goals, key_str(PREFIX_GOAL, sg_id), &sg);
        }
    }

    // Single-pass refund of all 0x23 commits on G and rolled-up subgoals
    refund_commits_for_goals(state, &refund_goal_set);

    // Update routes under G per A02 Option A+:
    // - Winning route -> 2 (WON), first_ready_block_opt = None
    // - Losing ACTIVE routes -> remain 1 (ACTIVE), clear first_ready_block_opt = None
    // - Already DEAD or REFUTED_SUBGOAL routes -> untouched!
    for (&rid, r_orig) in &routes {
        if r_orig.parent_id != goal_id {
            continue;
        }
        let mut r = r_orig.clone();
        if Some(rid) == winning_route_opt {
            r.status = RouteLeaf::STATUS_WON;
            r.first_ready_block_opt = None;
            state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_ROUTE, &rid), &r);
        } else if r.status == RouteLeaf::STATUS_ACTIVE && r.first_ready_block_opt.is_some() {
            r.first_ready_block_opt = None;
            state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_ROUTE, &rid), &r);
        }
    }

    // If G is a subgoal closed as REFUTED, mark its owning ACTIVE route as 4 (REFUTED_SUBGOAL)
    if new_status == GoalLeaf::STATUS_REFUTED {
        for (&rid, r_orig) in &routes {
            if r_orig.status == RouteLeaf::STATUS_ACTIVE
                && r_orig.subgoals.iter().any(|(sg, _)| sg == goal_id)
            {
                let mut r = r_orig.clone();
                r.status = RouteLeaf::STATUS_REFUTED_SUBGOAL;
                r.first_ready_block_opt = None;
                state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_ROUTE, &rid), &r);
            }
        }
    }

    // Inherit blocking cases (H-3: effectiveDeps(core) U 0x21.deps_lock of G and roll_up_subgoals)
    let inherited_cases = collect_blocking_cases_for_plan(
        goal_id,
        &core_tx_cids_sorted,
        &roll_up_subgoals_sorted,
        &goals,
        &stubs,
        &cases,
    );
    let mut blocking: BTreeSet<Hash32> = g.blocking_case_ids_sorted.iter().copied().collect();
    blocking.extend(inherited_cases);
    g.blocking_case_ids_sorted = blocking.into_iter().collect();
    g.status = new_status;
    g.deferred_direct_closes_sorted.clear();
    state.put_typed(StateTreeId::Goals, key_str(PREFIX_GOAL, goal_id), &g);

    // Freeze payout_tier & delay_blocks at creation block (J6)
    let inst_thresh = instant_payout_threshold(params.earned_bond_floor_lemma);
    let (payout_tier, delay_blocks) = if combined_escrow < inst_thresh {
        (PayoutPlanLeaf::TIER_INSTANT, 0)
    } else if combined_escrow < FLAGSHIP_ESCROW_THRESHOLD_LEMMA {
        (PayoutPlanLeaf::TIER_MEDIUM, params.medium_goal_delay_blocks)
    } else {
        (PayoutPlanLeaf::TIER_FLAGSHIP, params.flagship_delay_blocks)
    };

    // Unified A04 init_unlock_block
    let core_da_blocks: Vec<Option<u64>> = core_tx_cids_sorted
        .iter()
        .map(|cid| {
            state
                .get_typed::<U64Leaf>(StateTreeId::Stubs, &key_hash32(PREFIX_DA_CONFIRMED, cid))
                .map(|x| x.0)
        })
        .collect();
    let unlock_block_opt = init_unlock_block(h, delay_blocks, &core_da_blocks);

    let plan_id = calc_plan_id(goal_id, g.reopen_epoch, &close_event_id);
    let plan = PayoutPlanLeaf {
        goal_id: goal_id.to_string(),
        reopen_epoch: g.reopen_epoch,
        close_event_id,
        closed_block: h,
        delay_blocks,
        unlock_block_opt,
        combined_escrow_lemma: combined_escrow,
        core_tx_cids_sorted,
        roll_up_subgoals_sorted,
        payout_tier,
    };
    state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_PAYOUT_PLAN, &plan_id), &plan);
    Ok(())
}

/// Restore a previously winning route (`WON -> ACTIVE / REFUTED_SUBGOAL / DEAD`) when its
/// goal's closure is cancelled or reopened under Phase 2 revocation (`SPEC-01 §6.1 / A02`).
fn restore_reopened_winning_route(
    state: &mut WorkingState<'_>,
    orig_winning_route: Option<Hash32>,
    stubs: &BTreeMap<Hash32, StubLeaf>,
) {
    let Some(rid) = orig_winning_route else {
        return;
    };
    let Some(mut r) =
        state.get_typed::<RouteLeaf>(StateTreeId::Goals, &key_hash32(PREFIX_ROUTE, &rid))
    else {
        return;
    };
    let cur_goals = load_all_goals(state);
    let bridge_revoked = stubs
        .get(&r.bridge_tx_cid)
        .is_some_and(|s| s.orig_revoked && s.active_patch_cid_opt.is_none());
    let any_refuted = r.subgoals.iter().any(|(sg_id, _)| {
        cur_goals
            .get(sg_id)
            .is_some_and(|sg| sg.status == GoalLeaf::STATUS_REFUTED)
    });
    let any_superseded = r.subgoals.iter().any(|(sg_id, _)| {
        cur_goals
            .get(sg_id)
            .is_some_and(|sg| sg.status == GoalLeaf::STATUS_SUPERSEDED)
    });
    r.first_ready_block_opt = None;
    r.status = if bridge_revoked || any_superseded {
        RouteLeaf::STATUS_DEAD
    } else if any_refuted {
        RouteLeaf::STATUS_REFUTED_SUBGOAL
    } else {
        RouteLeaf::STATUS_ACTIVE
    };
    state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_ROUTE, &rid), &r);
}

/// Phase 2 upheld revocation transition for goals & routes (`SPEC-01 §6.1 / A02 / J-2 / H-3`).
pub(crate) fn apply_upheld_revocation_to_goals(
    state: &mut WorkingState<'_>,
    revoked_target_cid: &Hash32,
    all_bad_stubs: &BTreeSet<Hash32>,
    case_id: &Hash32,
) {
    // First remove this resolved case from all goals' blocking sets
    remove_blocking_case(state, case_id);

    // 1. Any route whose bridge_tx_cid is revoked becomes permanently 3 (DEAD)
    let routes = load_all_routes(state);
    for (rid, mut r) in routes {
        if &r.bridge_tx_cid == revoked_target_cid {
            r.status = RouteLeaf::STATUS_DEAD;
            r.first_ready_block_opt = None;
            state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_ROUTE, &rid), &r);
        } else if all_bad_stubs.contains(&r.bridge_tx_cid) && r.first_ready_block_opt.is_some() {
            r.first_ready_block_opt = None;
            state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_ROUTE, &rid), &r);
        }
    }

    // 2. Check all unpaid plans affected by `all_bad_stubs` (or whose winning core became bad)
    // Capture immutable pre-mutation `goals_pre` & `routes_pre` BEFORE Step 2 so reopening a
    // child subgoal never hides its parent's winning subtree in Steps 2 & 3 (CRITICAL-04)!
    let stubs = load_all_stubs(state);
    let goals_pre = load_all_goals(state);
    let routes_pre = load_all_routes(state);
    let plans_snap = load_all_plans(state);
    let mut handled_goals = BTreeSet::new();

    for (plan_id, plan) in plans_snap {
        let Some(mut g) = goals_pre.get(&plan.goal_id).cloned() else {
            continue;
        };
        let win_roots = collect_winning_active_roots_at_payout(
            &plan.goal_id,
            &goals_pre,
            &routes_pre,
            &stubs,
        );
        let mut check_seeds = plan.core_tx_cids_sorted.clone();
        check_seeds.extend(win_roots);
        let closure = effective_deps_closure(&stubs, &check_seeds);
        let core_compromised = closure.iter().any(|c| all_bad_stubs.contains(c))
            || g.closed_by_tx_opt
                .is_some_and(|c| all_bad_stubs.contains(&c));

        if core_compromised {
            // Unpaid cancel (A02): delete 0x25, preserve escrow & reopen_epoch, restore G and roll_up_subgoals
            state.delete(StateTreeId::Goals, key_hash32(PREFIX_PAYOUT_PLAN, &plan_id));
            let orig_winning_route = g.winning_route_opt;
            g.winning_route_opt = None;
            g.closed_by_tx_opt = None;
            g.blocking_case_ids_sorted.clear();
            g.deferred_direct_closes_sorted.clear();
            g.status = if g.reopen_epoch == 0 {
                GoalLeaf::STATUS_OPEN
            } else {
                GoalLeaf::STATUS_REOPENED
            };
            state.put_typed(StateTreeId::Goals, key_str(PREFIX_GOAL, &plan.goal_id), &g);

            // Restore rolled-up PENDING_SUPERSEDE descendants
            for sg_id in &plan.roll_up_subgoals_sorted {
                if let Some(mut sg) = state.get_typed::<GoalLeaf>(
                    StateTreeId::Goals,
                    &key_str(PREFIX_GOAL, sg_id),
                ) && sg.status == GoalLeaf::STATUS_PENDING_SUPERSEDE
                {
                    sg.status = if sg.reopen_epoch == 0 {
                        GoalLeaf::STATUS_OPEN
                    } else {
                        GoalLeaf::STATUS_REOPENED
                    };
                    sg.blocking_case_ids_sorted.clear();
                    sg.deferred_direct_closes_sorted.clear();
                    state.put_typed(StateTreeId::Goals, key_str(PREFIX_GOAL, sg_id), &sg);
                }
            }

            // Restore original winning route WON -> ACTIVE (unless bridge revoked -> DEAD or refuted subgoal)
            restore_reopened_winning_route(state, orig_winning_route, &stubs);
            handled_goals.insert(plan.goal_id.clone());
        }
    }

    // 3. Check already-paid closed goals (no 0x25 plan) whose closing tx or winning subtree is compromised -> REOPEN!
    let active_plan_goals: BTreeSet<String> = load_all_plans(state)
        .values()
        .map(|p| p.goal_id.clone())
        .collect();

    for (gid, g_orig) in &goals_pre {
        if handled_goals.contains(gid) || active_plan_goals.contains(gid) || !g_orig.is_closed() {
            continue;
        }
        let win_roots =
            collect_winning_active_roots_at_payout(gid, &goals_pre, &routes_pre, &stubs);
        let closure = effective_deps_closure(&stubs, &win_roots);
        let compromised = closure.iter().any(|c| all_bad_stubs.contains(c))
            || g_orig
                .closed_by_tx_opt
                .is_some_and(|c| all_bad_stubs.contains(&c));
        if compromised {
            let mut g = g_orig.clone();
            let orig_win_route = g.winning_route_opt;
            g.status = GoalLeaf::STATUS_REOPENED;
            g.reopen_epoch = g.reopen_epoch.saturating_add(1);
            g.winning_route_opt = None;
            g.closed_by_tx_opt = None;
            g.blocking_case_ids_sorted.clear();
            g.deferred_direct_closes_sorted.clear();
            state.put_typed(StateTreeId::Goals, key_str(PREFIX_GOAL, gid), &g);

            // Clear old-epoch commits for this goal
            let mut single = BTreeSet::new();
            single.insert(gid.clone());
            refund_commits_for_goals(state, &single);

            restore_reopened_winning_route(state, orig_win_route, &stubs);
        }
    }

    // 4. Reconcile any routes referencing subgoals whose status changed (e.g. REFUTED subgoal reopened!)
    // Guard J-2: NEVER revive a route that is DEAD or has ANY SUPERSEDED subgoal!
    let final_goals = load_all_goals(state);
    let final_routes = load_all_routes(state);
    for (rid, mut r) in final_routes {
        if r.status == RouteLeaf::STATUS_DEAD {
            continue;
        }
        let any_superseded = r.subgoals.iter().any(|(sg_id, _)| {
            final_goals
                .get(sg_id)
                .is_some_and(|sg| sg.status == GoalLeaf::STATUS_SUPERSEDED)
        });
        if any_superseded && r.status != RouteLeaf::STATUS_WON {
            r.status = RouteLeaf::STATUS_DEAD;
            r.first_ready_block_opt = None;
            state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_ROUTE, &rid), &r);
            continue;
        }
        let any_refuted = r.subgoals.iter().any(|(sg_id, _)| {
            final_goals
                .get(sg_id)
                .is_some_and(|sg| sg.status == GoalLeaf::STATUS_REFUTED)
        });
        let all_proved_clean = r.subgoals.iter().all(|(sg_id, _)| {
            final_goals
                .get(sg_id)
                .is_some_and(|sg| sg.status == GoalLeaf::STATUS_PROVED)
        });
        let bridge_clean = stubs.get(&r.bridge_tx_cid).is_some_and(StubLeaf::is_healthy);

        if r.status == RouteLeaf::STATUS_REFUTED_SUBGOAL && !any_refuted && bridge_clean {
            r.status = RouteLeaf::STATUS_ACTIVE;
            r.first_ready_block_opt = None;
            state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_ROUTE, &rid), &r);
        } else if r.status == RouteLeaf::STATUS_ACTIVE
            && (!all_proved_clean || !bridge_clean)
            && r.first_ready_block_opt.is_some()
        {
            r.first_ready_block_opt = None;
            state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_ROUTE, &rid), &r);
        }
    }
}

// ---------------------------------------------------------------------------
// Phase 5a: 5a-1 Forfeit, 5a-2 Bottom-Up Closure, 5a-3 Payouts & <=h Releases
// ---------------------------------------------------------------------------

/// Count qualified external reviewers for a flagship payout (`SPEC-01 §6.1 Phase 5a-3 / H-2`).
pub(crate) fn external_review_seats_for_plan(
    pre_roster: &BTreeMap<NodeId, RosterNodeLeaf>,
    pre_unbonds: &BTreeMap<NodeId, UnbondLeaf>,
    plan: &PayoutPlanLeaf,
    stubs: &BTreeMap<Hash32, StubLeaf>,
) -> usize {
    let mut core_foundations: BTreeSet<&str> = BTreeSet::new();
    let mut excl_nodes: BTreeSet<NodeId> = BTreeSet::new();
    let mut excl_wallets: BTreeSet<WalletId> = BTreeSet::new();

    for cid in &plan.core_tx_cids_sorted {
        if let Some(s) = stubs.get(cid) {
            core_foundations.insert(s.foundation.as_str());
            excl_wallets.insert(s.sender);
            for &nid in &s.signers_sorted {
                excl_nodes.insert(nid);
                if let Some(r) = pre_roster.get(&nid) {
                    excl_wallets.insert(r.reward_wallet);
                }
                if let Some(u) = pre_unbonds.get(&nid) {
                    excl_wallets.insert(u.reward_wallet);
                }
            }
        }
    }

    pre_roster
        .iter()
        .filter(|(nid, v)| {
            !v.leave_deferred
                && !excl_nodes.contains(*nid)
                && !excl_wallets.contains(&v.reward_wallet)
                && core_foundations
                    .iter()
                    .all(|f| v.supported_foundations_sorted.iter().any(|sf| sf == f))
        })
        .count()
}

/// Check whether a proved goal `X` is a whole-subtree hit under `D_win` (`SPEC-01 §6.1 / Mode 2`).
fn is_whole_hit(
    goal_id: &str,
    goals: &BTreeMap<String, GoalLeaf>,
    routes: &BTreeMap<Hash32, RouteLeaf>,
    stubs: &BTreeMap<Hash32, StubLeaf>,
    d_win: &BTreeSet<Hash32>,
) -> bool {
    let Some(g) = goals.get(goal_id) else {
        return false;
    };
    if g.status != GoalLeaf::STATUS_PROVED {
        return false;
    }
    if let Some(root_cid) = g.closed_by_tx_opt {
        let av = active_version_in_stubs(stubs, &root_cid);
        return d_win.contains(&root_cid) || d_win.contains(&av);
    }
    if let Some(rid) = g.winning_route_opt
        && let Some(r) = routes.get(&rid)
    {
        return !r.subgoals.is_empty()
            && r.subgoals
                .iter()
                .all(|(sg_id, _)| is_whole_hit(sg_id, goals, routes, stubs, d_win));
    }
    false
}

/// Build the recursive Mode-2 `CompNode` tree for non-excluded routes of `parent_goal_id`.
fn build_comp_children(
    parent_goal_id: &str,
    exclude_route_opt: Option<Hash32>,
    goals: &BTreeMap<String, GoalLeaf>,
    routes: &BTreeMap<Hash32, RouteLeaf>,
    stubs: &BTreeMap<Hash32, StubLeaf>,
    d_win: &BTreeSet<Hash32>,
) -> Vec<CompNode> {
    let mut out = Vec::new();
    for (&rid, r) in routes {
        if r.parent_id != parent_goal_id {
            continue;
        }
        if exclude_route_opt == Some(rid) {
            continue;
        }
        for (sg_id, w_bps) in &r.subgoals {
            if *w_bps == 0 {
                continue;
            }
            let Some(sg) = goals.get(sg_id) else {
                continue;
            };
            if sg.status == GoalLeaf::STATUS_REFUTED {
                continue;
            }
            let whole = is_whole_hit(sg_id, goals, routes, stubs, d_win);
            let children = if whole {
                Vec::new()
            } else {
                build_comp_children(sg_id, None, goals, routes, stubs, d_win)
            };
            out.push(CompNode {
                id: sg_id.clone(),
                weight_bps: *w_bps,
                matched_whole: whole,
                route_id: rid,
                children,
            });
        }
    }
    out
}

/// Exact 1-lemma-conserving `distributeWinnerOnly(X, slice)` skipping `0 bps` slots (`F2`).
fn distribute_winner_only(
    state: &mut WorkingState<'_>,
    goal_id: &str,
    slice: Lemma,
    goals: &BTreeMap<String, GoalLeaf>,
    routes: &BTreeMap<Hash32, RouteLeaf>,
    stubs: &BTreeMap<Hash32, StubLeaf>,
) -> Result<(), BlockError> {
    if slice == 0 {
        return Ok(());
    }
    let g = goals.get(goal_id).ok_or(BlockError::ProtocolRule(
        "distribute_winner_only target goal missing",
    ))?;
    if let Some(root_cid) = g.closed_by_tx_opt {
        let s = stubs.get(&root_cid).ok_or(BlockError::ProtocolRule(
            "distribute_winner_only closing stub missing",
        ))?;
        let mut w = state.get_wallet(&s.sender);
        w.balance = w.balance.saturating_add(slice);
        state.put_wallet(&s.sender, &w);
        return Ok(());
    }
    if let Some(rid) = g.winning_route_opt {
        let r = routes.get(&rid).ok_or(BlockError::ProtocolRule(
            "distribute_winner_only winning route missing",
        ))?;
        let mut weights = Vec::with_capacity(1 + r.subgoals.len());
        weights.push(r.bridge_weight_bps);
        for &(_, w) in &r.subgoals {
            weights.push(w);
        }
        let shares = winning_layer_split(slice, &weights);
        if shares[0] > 0 {
            let mut w = state.get_wallet(&r.bridge_author);
            w.balance = w.balance.saturating_add(shares[0]);
            state.put_wallet(&r.bridge_author, &w);
        }
        for ((sg_id, _), &sub_slice) in r.subgoals.iter().zip(shares.iter().skip(1)) {
            if sub_slice > 0 {
                distribute_winner_only(state, sg_id, sub_slice, goals, routes, stubs)?;
            }
        }
        return Ok(());
    }
    Err(BlockError::ProtocolRule(
        "distribute_winner_only hit unclosed goal leaf with non-zero slice",
    ))
}

/// Full Phase 5a: 5a-1 expired commit forfeiture, 5a-2 bottom-up fixed-point closure,
/// 5a-3 `plan_id` ascending disbursement, and `<= h && !blocked` `0x33`/`0x02` releases.
pub(crate) fn execute_phase5a(
    state: &mut WorkingState<'_>,
    pre_roster: &BTreeMap<NodeId, RosterNodeLeaf>,
    pre_unbonds: &BTreeMap<NodeId, UnbondLeaf>,
    h: u64,
    params: &ProtocolParams,
) -> Result<(), BlockError> {
    // --- 5a-1: Global expired unrevealed 0x23 forfeiture (goal_id ASC) ---
    let goals_init = load_all_goals(state);
    let commits_init = load_all_commits(state);
    for (gid, mut g) in goals_init {
        if !g.is_open() {
            continue;
        }
        let mut forfeited: Lemma = 0;
        for (ccid, c) in &commits_init {
            if c.goal_id == gid && c.expires_block <= h && c.revealed_by_opt.is_none() {
                forfeited = forfeited.saturating_add(c.deposit_lemma);
                state.delete(StateTreeId::Goals, key_hash32(PREFIX_COMMIT, ccid));
            }
        }
        if forfeited > 0 {
            g.escrow_lemma = g.escrow_lemma.saturating_add(forfeited);
            state.put_typed(StateTreeId::Goals, key_str(PREFIX_GOAL, &gid), &g);
        }
    }

    // --- 5a-2: Bottom-up `(goal_depth DESC, goal_id ASC)` fixed-point closure (`A03`) ---
    loop {
        let mut closed_any = false;
        let goals = load_all_goals(state);
        let stubs = load_all_stubs(state);
        let mut open_order: Vec<(u8, String)> = goals
            .iter()
            .filter(|(_, g)| g.is_open())
            .map(|(gid, _)| (goal_depth(gid, &goals), gid.clone()))
            .collect();
        sort_goals_bottom_up(&mut open_order);

        for (_, gid) in open_order {
            // Refresh goal & routes since earlier subgoal in same iteration may have closed
            let Some(g) = state.get_typed::<GoalLeaf>(StateTreeId::Goals, &key_str(PREFIX_GOAL, &gid))
            else {
                continue;
            };
            if !g.is_open() {
                continue;
            }
            let cur_goals = load_all_goals(state);
            let cur_routes = load_all_routes(state);

            // Refresh ACTIVE routes under G (`first_ready_block_opt`)
            let mut ready_routes: Vec<(CandKey, Hash32)> = Vec::new();
            for (rid, mut r) in cur_routes {
                if r.parent_id != gid || r.status != RouteLeaf::STATUS_ACTIVE {
                    continue;
                }
                let bridge_clean = stubs.get(&r.bridge_tx_cid).is_some_and(StubLeaf::is_healthy);
                let all_subs_proved = !r.subgoals.is_empty()
                    && r.subgoals.iter().all(|(sg_id, _)| {
                        cur_goals
                            .get(sg_id)
                            .is_some_and(|sg| sg.status == GoalLeaf::STATUS_PROVED)
                    });
                if bridge_clean && all_subs_proved {
                    let rb = match r.first_ready_block_opt {
                        Some(b) => b,
                        None => {
                            r.first_ready_block_opt = Some(h);
                            state.put_typed(
                                StateTreeId::Goals,
                                key_hash32(PREFIX_ROUTE, &rid),
                                &r,
                            );
                            h
                        }
                    };
                    ready_routes.push((
                        CandKey {
                            candidate_block: rb,
                            sub_order: SUB_ORDER_ROUTE,
                            sub_idx: 0,
                            id_bytes: rid.to_vec(),
                        },
                        rid,
                    ));
                } else if r.first_ready_block_opt.is_some() {
                    r.first_ready_block_opt = None;
                    state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_ROUTE, &rid), &r);
                }
            }

            // Collect all candidates (revealed commits, deferred direct closes, ready routes)
            #[derive(Clone)]
            enum PickTarget {
                Direct(Hash32, u8),
                Route(Hash32),
            }
            let commits = load_all_commits(state);
            let mut candidates: Vec<(CandKey, PickTarget)> = Vec::new();
            let mut unrevealed: Vec<CandKey> = Vec::new();

            for (ccid, c) in &commits {
                if c.goal_id != gid || c.reopen_epoch != g.reopen_epoch {
                    continue;
                }
                let ck = CandKey {
                    candidate_block: c.committed_block,
                    sub_order: SUB_ORDER_COMMIT,
                    sub_idx: c.block_ledger_index,
                    id_bytes: ccid.to_vec(),
                };
                if let Some(rev) = &c.revealed_by_opt {
                    if stubs.get(&rev.tx_cid).is_some_and(StubLeaf::is_healthy) {
                        candidates.push((ck, PickTarget::Direct(rev.tx_cid, rev.goal_match)));
                    }
                } else {
                    unrevealed.push(ck);
                }
            }
            for d in &g.deferred_direct_closes_sorted {
                if stubs.get(&d.tx_cid).is_some_and(StubLeaf::is_healthy) {
                    candidates.push((
                        CandKey {
                            candidate_block: d.included_block,
                            sub_order: SUB_ORDER_DIRECT,
                            sub_idx: d.exec_idx,
                            id_bytes: d.tx_cid.to_vec(),
                        },
                        PickTarget::Direct(d.tx_cid, d.goal_match),
                    ));
                }
            }
            for (ck, rid) in ready_routes {
                candidates.push((ck, PickTarget::Route(rid)));
            }

            if let CandidatePick::Winner(target) = pick_winning_candidate(&candidates, &unrevealed) {
                match target {
                    PickTarget::Direct(tx_cid, gm) => {
                        close_goal_and_create_plan(state, &gid, Some((tx_cid, gm)), None, h, params)?;
                    }
                    PickTarget::Route(rid) => {
                        close_goal_and_create_plan(state, &gid, None, Some(rid), h, params)?;
                    }
                }
                closed_any = true;
            }
        }
        if !closed_any {
            break;
        }
    }

    // --- 5a-3: Disburse matured plans strictly in `plan_id` ascending order (`J-1 / J-2 / H-2 / H-3`) ---
    let plans = load_all_plans(state);
    for (plan_id, plan) in plans {
        let Some(u) = plan.unlock_block_opt else {
            continue;
        };
        if h < u {
            continue;
        }
        let goals = load_all_goals(state);
        let Some(mut g) = goals.get(&plan.goal_id).cloned() else {
            continue;
        };
        if !g.blocking_case_ids_sorted.is_empty() {
            continue;
        }
        let stubs = load_all_stubs(state);
        if plan.payout_tier != PayoutPlanLeaf::TIER_INSTANT {
            let all_da = plan.core_tx_cids_sorted.iter().all(|cid| {
                state
                    .get_leaf(StateTreeId::Stubs, &key_hash32(PREFIX_DA_CONFIRMED, cid))
                    .is_some()
            });
            if !all_da {
                continue;
            }
            if plan.payout_tier == PayoutPlanLeaf::TIER_FLAGSHIP {
                let seats = external_review_seats_for_plan(pre_roster, pre_unbonds, &plan, &stubs);
                if seats < params.review_panel_size {
                    continue;
                }
            }
        }

        // Disburse! Note J-1: NEVER early-exit on g.escrow_lemma == 0 because subgoals may hold the pool!
        let mut total_pool = g.escrow_lemma;
        g.escrow_lemma = 0;
        state.put_typed(StateTreeId::Goals, key_str(PREFIX_GOAL, &plan.goal_id), &g);

        let mut newly_superseded = BTreeSet::new();
        for sg_id in &plan.roll_up_subgoals_sorted {
            if let Some(mut sg) = state.get_typed::<GoalLeaf>(
                StateTreeId::Goals,
                &key_str(PREFIX_GOAL, sg_id),
            ) {
                total_pool = total_pool.saturating_add(sg.escrow_lemma);
                sg.escrow_lemma = 0;
                sg.status = GoalLeaf::STATUS_SUPERSEDED;
                state.put_typed(StateTreeId::Goals, key_str(PREFIX_GOAL, sg_id), &sg);
                newly_superseded.insert(sg_id.clone());
            }
        }

        // J-2 fix: ANY non-winning route (ACTIVE OR REFUTED_SUBGOAL!) containing >= 1 newly SUPERSEDED
        // subgoal becomes irreversibly 3 (DEAD) (`first_ready_block_opt = None`).
        // Losing routes whose subgoals are ALL independently PROVED (zero SUPERSEDED) remain 1 (ACTIVE)!
        let cur_routes = load_all_routes(state);
        for (rid, mut r) in cur_routes {
            if Some(rid) == g.winning_route_opt || r.status == RouteLeaf::STATUS_DEAD {
                continue;
            }
            if r.subgoals.iter().any(|(sg_id, _)| newly_superseded.contains(sg_id)) {
                r.status = RouteLeaf::STATUS_DEAD;
                r.first_ready_block_opt = None;
                state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_ROUTE, &rid), &r);
            }
        }

        // Delete 0x25 plan leaf atomically
        state.delete(StateTreeId::Goals, key_hash32(PREFIX_PAYOUT_PLAN, &plan_id));

        if total_pool > 0 {
            let view_goals = load_all_goals(state);
            let view_routes = load_all_routes(state);
            // H-3: compute winning core roots dynamically at `view_at_payout`!
            let winning_active_roots =
                collect_winning_active_roots_at_payout(&plan.goal_id, &view_goals, &view_routes, &stubs);
            let d_win = effective_deps_closure(&stubs, &winning_active_roots);
            let root_comp_children = build_comp_children(
                &plan.goal_id,
                g.winning_route_opt,
                &view_goals,
                &view_routes,
                &stubs,
                &d_win,
            );
            let (_, comp_payouts, winner_remaining) =
                cross_route_mode2(total_pool, &root_comp_children);

            for (comp_gid, comp_slice) in comp_payouts {
                distribute_winner_only(
                    state,
                    &comp_gid,
                    comp_slice,
                    &view_goals,
                    &view_routes,
                    &stubs,
                )?;
            }
            distribute_winner_only(
                state,
                &plan.goal_id,
                winner_remaining,
                &view_goals,
                &view_routes,
                &stubs,
            )?;
        }
    }

    // --- Idempotent `<= h && !has_active_case_at_risk(node_id)` releases (`C10`) ---
    let active_at_risk: BTreeSet<NodeId> = load_all_cases(state)
        .values()
        .filter(|c| c.is_active())
        .flat_map(|c| c.at_risk_nodes_sorted.iter().copied())
        .collect();

    // Release matured 0x33 rewards
    let unmatured = state.scan_prefix(StateTreeId::Gas, &[PREFIX_UNMATURED_REWARD]);
    for (k, raw) in unmatured {
        if let Some((mature_blk, nid, rw)) = parse_unmatured_reward_key(&k)
            && mature_blk <= h
            && !active_at_risk.contains(&nid)
            && let Ok(v) = decode_strict_cbor(&raw)
            && let Ok(amount) = U64Leaf::from_cbor(&v)
        {
            if amount.0 > 0 {
                let mut w = state.get_wallet(&rw);
                w.balance = w.balance.saturating_add(amount.0);
                state.put_wallet(&rw, &w);
            }
            state.delete(StateTreeId::Gas, k);
        }
    }

    // Release matured 0x02 unbonding escrows
    let unbonds = state.scan_prefix(StateTreeId::Roster, &[PREFIX_UNBOND]);
    for (k, raw) in unbonds {
        if k.len() == 33
            && let Ok(v) = decode_strict_cbor(&raw)
            && let Ok(ub) = UnbondLeaf::from_cbor(&v)
        {
            let mut nid = [0u8; 32];
            nid.copy_from_slice(&k[1..33]);
            if ub.unlock_block <= h && !active_at_risk.contains(&nid) {
                if ub.bond_lemma > 0 {
                    let mut w = state.get_wallet(&ub.reward_wallet);
                    w.balance = w.balance.saturating_add(ub.bond_lemma);
                    state.put_wallet(&ub.reward_wallet, &w);
                }
                state.delete(StateTreeId::Roster, k);
            }
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Phase 5b: Post-Closure `0x23 GOAL_COMMIT` (`ledger_txs` back partition)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_phase5b_goal_commit(
    state: &mut WorkingState<'_>,
    base_view: &dyn StateView,
    history: &dyn BlockHistoryView,
    hdr: &TxHeader,
    block_ledger_index: u32,
    h: u64,
    current_transfer_fee: Lemma,
    ema_prev: Lemma,
    orig_proposer_id: &NodeId,
    proposer_wallet: &WalletId,
    params_h: &ProtocolParams,
    burned: &mut Lemma,
) -> Result<(), BlockError> {
    let TxPayloadHead::GoalCommit {
        goal_id,
        reopen_epoch,
        commit_hash,
        window_blocks,
        max_deposit_lemma,
        max_fee_lemma,
    } = &hdr.payload_head
    else {
        return Err(BlockError::ProtocolRule("expected 0x23 GOAL_COMMIT in Phase 5b"));
    };

    if *max_fee_lemma < current_transfer_fee {
        return Err(BlockError::ProtocolRule("0x23 max_fee_lemma < current_transfer_fee"));
    }
    let g = state
        .get_typed::<GoalLeaf>(StateTreeId::Goals, &key_str(PREFIX_GOAL, goal_id))
        .ok_or(BlockError::ProtocolRule("0x23 target goal missing"))?;
    if !g.is_open() || g.reopen_epoch != *reopen_epoch {
        return Err(BlockError::ProtocolRule("0x23 target goal closed or reopen_epoch mismatch"));
    }

    // Active commit count < 16 and no duplicate in-flight commit by same sender on same goal
    let commits = load_all_commits(state);
    let mut goal_commit_count = 0usize;
    for c in commits.values() {
        if c.goal_id == *goal_id && c.reopen_epoch == *reopen_epoch {
            goal_commit_count += 1;
            if c.sender == hdr.sender {
                return Err(BlockError::ProtocolRule(
                    "duplicate active 0x23 commit by sender on goal",
                ));
            }
        }
    }
    if goal_commit_count >= 16 {
        return Err(BlockError::ProtocolRule("goal active 0x23 commits full (>= 16)"));
    }

    // Anchor Curve A on S[h-1].0x21[goal_id].escrow_lemma (0 if created in this block!)
    let prev_escrow = base_view
        .get_leaf(StateTreeId::Goals, &key_str(PREFIX_GOAL, goal_id))
        .and_then(|raw| decode_strict_cbor(&raw).ok())
        .and_then(|v| GoalLeaf::from_cbor(&v).ok())
        .map(|pg| pg.escrow_lemma)
        .unwrap_or(0);
    let (_, _, required_dep) =
        calc_required_commit_deposit(prev_escrow, ema_prev, *window_blocks, params_h)
            .map_err(|_| BlockError::ProtocolRule("0x23 window_blocks out of range"))?;
    if *max_deposit_lemma < required_dep {
        return Err(BlockError::ProtocolRule("0x23 max_deposit_lemma < required_dep"));
    }

    // Verify sig & consume 64-slot window, debit fee + deposit from LIVE post-Phase-5a balance (T-3!)
    let mut wallet = verify_and_consume_wallet_tx(
        state,
        history,
        hdr,
        h,
        params_h.tx_inclusion_window_blocks,
        params_h,
    )?;
    let total_debit = current_transfer_fee
        .checked_add(required_dep)
        .ok_or(BlockError::ProtocolRule("0x23 debit overflow"))?;
    if wallet.balance < total_debit {
        return Err(BlockError::ProtocolRule("insufficient balance for 0x23 GOAL_COMMIT"));
    }
    wallet.balance -= total_debit;
    state.put_wallet(&hdr.sender, &wallet);

    // Fee routing: 50% of transfer_base_fee to proposer, rest (50% base + 100% surge) burned
    route_direct_ledger_fee(
        state,
        current_transfer_fee,
        orig_proposer_id,
        proposer_wallet,
        h,
        params_h,
        burned,
    );

    let commit_cid = hdr.tx_cid();
    let leaf = CommitLeaf {
        goal_id: goal_id.clone(),
        reopen_epoch: *reopen_epoch,
        sender: hdr.sender,
        commit_hash: *commit_hash,
        deposit_lemma: required_dep,
        committed_block: h,
        block_ledger_index,
        expires_block: h.saturating_add(*window_blocks),
        revealed_by_opt: None,
    };
    state.put_typed(StateTreeId::Goals, key_hash32(PREFIX_COMMIT, &commit_cid), &leaf);
    Ok(())
}
