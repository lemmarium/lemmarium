//! `0x03 PROOF_PATCH` effective dependency graph, acyclicity preservation,
//! multi-source taint fixed-point evaluation, zero axiom laundering, `C11` Option A gates,
//! and stale vs active patch revocation (`SPEC-01 §1.3, §6.1`, `Lemmarium.PatchDag`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::fmt;

use crate::types::{TAG_TX_PROOF_PATCH, TAG_TX_PROOF_SUBMIT};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum StubStatus {
    Confirmed = 1,
    Tainted = 2,
    RevokedUnsound = 3,
    Healed = 4,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StubDagNode<ID: Ord> {
    pub id: ID,
    pub tx_kind: u8,
    pub used_dep_cids: Vec<ID>,
    pub direct_axioms: Vec<u32>,
    pub orig_revoked: bool,
    pub active_patch_opt: Option<ID>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PatchDagError {
    UnknownTarget,
    TargetNotProofSubmit,
    TargetAlreadyHealthy,
    PatchIntroducesCycle,
    UnknownDependency,
    UnhealthyDependency,
    AxiomLaunderingDetected,
    PatchAlreadyExists,
}

impl fmt::Display for PatchDagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for PatchDagError {}

/// Pure deterministic `0x11` effective dependency DAG engine (`SPEC-01 §6.1 / Core 5 PatchDag`).
#[derive(Clone, Debug, Default)]
pub struct PatchDag<ID: Clone + Ord> {
    pub nodes: BTreeMap<ID, StubDagNode<ID>>,
}

impl<ID: Clone + Ord> PatchDag<ID> {
    pub fn insert_node(&mut self, node: StubDagNode<ID>) {
        self.nodes.insert(node.id.clone(), node);
    }

    /// `active_version(X)`: returns `active_patch_cid` if present, else `X`.
    pub fn active_version(&self, id: &ID) -> Option<ID> {
        let n = self.nodes.get(id)?;
        Some(n.active_patch_opt.clone().unwrap_or_else(|| id.clone()))
    }

    /// `effective_deps(X) = nodes[active_version(X)].used_dep_cids`.
    pub fn effective_deps(&self, id: &ID) -> Vec<ID> {
        let Some(ver) = self.active_version(id) else {
            return Vec::new();
        };
        let Some(node) = self.nodes.get(&ver) else {
            return Vec::new();
        };
        let mut deps = node.used_dep_cids.clone();
        deps.sort();
        deps.dedup();
        deps
    }

    /// Compute the sorted deduplicated set of `taint_reasons` for `id` (permutation invariant).
    pub fn taint_reasons_sorted(&self, id: &ID) -> Vec<ID> {
        let mut out = BTreeSet::new();
        let mut visited = BTreeSet::new();
        let mut visiting = BTreeSet::new();
        self.collect_taint(id, &mut visited, &mut visiting, &mut out, None);
        out.into_iter().collect()
    }

    /// Explicit heap-allocated iterative DFS taint collector (`R3B-01`).
    ///
    /// Maintains `(node_id, exiting)` frames on a heap `Vec` instead of the OS call stack so
    /// arbitrarily deep linear dependency chains never overflow the stack. Preserves exact
    /// cycle-tainting semantics (`R2B-01`: encountering any active `visiting` node inserts it
    /// into `out`) and optionally memoizes proven-acyclic subgraphs into `memo`.
    fn collect_taint(
        &self,
        start_id: &ID,
        visited: &mut BTreeSet<ID>,
        visiting: &mut BTreeSet<ID>,
        out: &mut BTreeSet<ID>,
        mut memo: Option<&mut BTreeMap<ID, Vec<ID>>>,
    ) {
        if let Some(m) = memo.as_deref()
            && let Some(cached) = m.get(start_id)
        {
            out.extend(cached.iter().cloned());
            return;
        }
        let mut stack: Vec<(ID, bool)> = alloc::vec![(start_id.clone(), false)];
        while let Some((cur, exiting)) = stack.pop() {
            if exiting {
                visiting.remove(&cur);
                visited.insert(cur.clone());
                if let Some(m) = memo.as_deref_mut()
                    && let Some(node) = self.nodes.get(&cur)
                {
                    let deps = self.effective_deps(&cur);
                    if deps
                        .iter()
                        .all(|d| !self.nodes.contains_key(d) || m.contains_key(d))
                    {
                        let mut node_reasons = BTreeSet::new();
                        if node.orig_revoked && node.active_patch_opt.is_none() {
                            node_reasons.insert(cur.clone());
                        }
                        for dep in &deps {
                            if let Some(dep_reasons) = m.get(dep) {
                                node_reasons.extend(dep_reasons.iter().cloned());
                            }
                        }
                        m.insert(cur, node_reasons.into_iter().collect());
                    }
                }
                continue;
            }
            if visiting.contains(&cur) {
                // Defense-in-depth (R2B-01): any cycle reachable in `effective_deps` deterministically
                // taints the cycle entry so no node reaching a cycle can ever evaluate to Confirmed/Healed.
                out.insert(cur);
                continue;
            }
            if let Some(m) = memo.as_deref()
                && let Some(cached) = m.get(&cur)
            {
                out.extend(cached.iter().cloned());
                visited.insert(cur);
                continue;
            }
            if visited.contains(&cur) {
                continue;
            }
            let Some(node) = self.nodes.get(&cur) else {
                visited.insert(cur);
                continue;
            };
            visiting.insert(cur.clone());
            if node.orig_revoked && node.active_patch_opt.is_none() {
                out.insert(cur.clone());
            }
            let deps = self.effective_deps(&cur);
            stack.push((cur, true));
            for dep in deps.into_iter().rev() {
                stack.push((dep, false));
            }
        }
    }

    #[inline]
    fn status_from_node_and_reasons(node: &StubDagNode<ID>, reasons: &[ID]) -> StubStatus {
        if node.orig_revoked && node.active_patch_opt.is_none() {
            StubStatus::RevokedUnsound
        } else if !reasons.is_empty() {
            StubStatus::Tainted
        } else if node.active_patch_opt.is_some() {
            StubStatus::Healed
        } else {
            StubStatus::Confirmed
        }
    }

    /// Evaluate canonical status of `id`:
    /// `self_bad -> REVOKED_UNSOUND > taint_reasons non-empty -> TAINTED > active_patch -> HEALED > CONFIRMED`.
    pub fn eval_status(&self, id: &ID) -> Option<StubStatus> {
        let node = self.nodes.get(id)?;
        if node.orig_revoked && node.active_patch_opt.is_none() {
            return Some(StubStatus::RevokedUnsound);
        }
        if !self.taint_reasons_sorted(id).is_empty() {
            return Some(StubStatus::Tainted);
        }
        if node.active_patch_opt.is_some() {
            Some(StubStatus::Healed)
        } else {
            Some(StubStatus::Confirmed)
        }
    }

    /// Evaluate canonical status and sorted deduplicated `taint_reasons` of `id` in a single pass
    /// (`R3B-01`), avoiding redundant DFS traversals.
    pub fn eval_status_with_reasons(&self, id: &ID) -> Option<(StubStatus, Vec<ID>)> {
        let node = self.nodes.get(id)?;
        let reasons = self.taint_reasons_sorted(id);
        let status = Self::status_from_node_and_reasons(node, &reasons);
        Some((status, reasons))
    }

    /// Evaluate canonical status and sorted deduplicated `taint_reasons` for every node in the DAG,
    /// memoizing proven-acyclic subgraphs across stubs while preserving exact deterministic
    /// cycle-tainting semantics (`R3B-01`).
    pub fn eval_all_status_with_reasons(&self) -> BTreeMap<ID, (StubStatus, Vec<ID>)> {
        let mut memo: BTreeMap<ID, Vec<ID>> = BTreeMap::new();
        let mut results: BTreeMap<ID, (StubStatus, Vec<ID>)> = BTreeMap::new();
        for (id, node) in &self.nodes {
            let reasons = if let Some(cached) = memo.get(id) {
                cached.clone()
            } else {
                let mut out = BTreeSet::new();
                let mut visited = BTreeSet::new();
                let mut visiting = BTreeSet::new();
                self.collect_taint(id, &mut visited, &mut visiting, &mut out, Some(&mut memo));
                out.into_iter().collect()
            };
            let status = Self::status_from_node_and_reasons(node, &reasons);
            results.insert(id.clone(), (status, reasons));
        }
        results
    }

    /// Compute sorted deduplicated transitive axioms reachable along `effective_deps`.
    pub fn transitive_axioms_sorted(&self, id: &ID) -> Vec<u32> {
        let mut axioms = BTreeSet::new();
        let mut visited = BTreeSet::new();
        self.collect_axioms(id, &mut visited, &mut axioms);
        axioms.into_iter().collect()
    }

    /// Explicit heap-allocated iterative DFS axiom collector (`R3B-01`).
    fn collect_axioms(&self, start_id: &ID, visited: &mut BTreeSet<ID>, out: &mut BTreeSet<u32>) {
        let mut stack: Vec<ID> = alloc::vec![start_id.clone()];
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur.clone()) {
                continue;
            }
            let Some(ver) = self.active_version(&cur) else {
                continue;
            };
            let Some(node) = self.nodes.get(&ver) else {
                continue;
            };
            for &ax in &node.direct_axioms {
                out.insert(ax);
            }
            for dep in self.effective_deps(&cur).into_iter().rev() {
                if !visited.contains(&dep) {
                    stack.push(dep);
                }
            }
        }
    }

    /// Outgoing edges of `id` in the union graph `G_union`:
    /// `nodes[id].used_dep_cids ∪ nodes[active_patch(id)].used_dep_cids`.
    /// Because revoking a patch can only remove edges from `G_union`, enforcing acyclicity over
    /// `G_union` guarantees `G_effective ⊆ G_union` stays acyclic across arbitrary submit/patch/revoke
    /// sequences (`R2B-01`).
    fn union_deps(&self, id: &ID) -> Vec<ID> {
        let Some(node) = self.nodes.get(id) else {
            return Vec::new();
        };
        let mut deps = node.used_dep_cids.clone();
        if let Some(patch_id) = &node.active_patch_opt
            && let Some(patch_node) = self.nodes.get(patch_id)
        {
            deps.extend(patch_node.used_dep_cids.iter().cloned());
        }
        deps.sort();
        deps.dedup();
        deps
    }

    /// Check whether `target` is reachable from `start` via `union_deps` (`G_union`).
    fn reaches(&self, start: &ID, target: &ID) -> bool {
        let mut stack = alloc::vec![start.clone()];
        let mut seen = BTreeSet::new();
        while let Some(cur) = stack.pop() {
            if &cur == target {
                return true;
            }
            if !seen.insert(cur.clone()) {
                continue;
            }
            for dep in self.union_deps(&cur) {
                stack.push(dep);
            }
        }
        false
    }

    /// Apply a `0x03 PROOF_PATCH` enforcing `C11` Option A, acyclicity, and zero axiom laundering.
    pub fn apply_patch_0x03(
        &mut self,
        target_root_id: &ID,
        patch_id: ID,
        patch_deps: Vec<ID>,
        patch_direct_axioms: Vec<u32>,
        allowed_axioms: &BTreeSet<u32>,
    ) -> Result<(), PatchDagError> {
        if self.nodes.contains_key(&patch_id) {
            return Err(PatchDagError::PatchAlreadyExists);
        }
        let target_kind = self
            .nodes
            .get(target_root_id)
            .ok_or(PatchDagError::UnknownTarget)?
            .tx_kind;
        if target_kind != TAG_TX_PROOF_SUBMIT {
            return Err(PatchDagError::TargetNotProofSubmit);
        }
        let status = self
            .eval_status(target_root_id)
            .ok_or(PatchDagError::UnknownTarget)?;
        if !matches!(status, StubStatus::Tainted | StubStatus::RevokedUnsound) {
            return Err(PatchDagError::TargetAlreadyHealthy);
        }

        // Acyclicity guard: no patch dependency may be `target_root_id`, `patch_id` itself, or reach `target_root_id`
        for dep in &patch_deps {
            if dep == target_root_id || dep == &patch_id || self.reaches(dep, target_root_id) {
                return Err(PatchDagError::PatchIntroducesCycle);
            }
        }

        // Every patch dependency must exist in the DAG, be a `0x01 PROOF_SUBMIT` root, and be currently healthy
        for dep in &patch_deps {
            let dep_node = self
                .nodes
                .get(dep)
                .ok_or(PatchDagError::UnknownDependency)?;
            if dep_node.tx_kind != TAG_TX_PROOF_SUBMIT
                || !matches!(
                    self.eval_status(dep),
                    Some(StubStatus::Confirmed | StubStatus::Healed)
                )
            {
                return Err(PatchDagError::UnhealthyDependency);
            }
        }

        // Zero axiom laundering: direct axioms + all transitive axioms of `patch_deps` must be whitelisted
        let mut all_axioms: BTreeSet<u32> = patch_direct_axioms.iter().copied().collect();
        for dep in &patch_deps {
            for ax in self.transitive_axioms_sorted(dep) {
                all_axioms.insert(ax);
            }
        }
        if !all_axioms.is_subset(allowed_axioms) {
            return Err(PatchDagError::AxiomLaunderingDetected);
        }

        self.nodes.insert(
            patch_id.clone(),
            StubDagNode {
                id: patch_id.clone(),
                tx_kind: TAG_TX_PROOF_PATCH,
                used_dep_cids: patch_deps,
                direct_axioms: patch_direct_axioms,
                orig_revoked: false,
                active_patch_opt: None,
            },
        );
        self.nodes.get_mut(target_root_id).unwrap().active_patch_opt = Some(patch_id);
        Ok(())
    }

    /// Revoke `target_id` (root `0x01` or patch `0x03`).
    /// Preserves any newer active patch if `target_id` is an already-superseded stale patch (`C03`).
    pub fn revoke_stub(&mut self, target_id: &ID) {
        if let Some(node) = self.nodes.get_mut(target_id) {
            node.orig_revoked = true;
            if node.tx_kind == TAG_TX_PROOF_PATCH {
                // Only clear `active_patch_opt` on roots currently pointing to THIS exact patch
                let patch_id = target_id.clone();
                for other in self.nodes.values_mut() {
                    if other.active_patch_opt.as_ref() == Some(&patch_id) {
                        other.active_patch_opt = None;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn apply_patch_0x03_rejects_self_loop_missing_and_unhealthy_deps() {
        let allowed: BTreeSet<u32> = [1, 2, 3].into_iter().collect();
        let mut dag = PatchDag::<u32>::default();
        dag.insert_node(StubDagNode {
            id: 1,
            tx_kind: TAG_TX_PROOF_SUBMIT,
            used_dep_cids: vec![],
            direct_axioms: vec![1],
            orig_revoked: true,
            active_patch_opt: None,
        });
        dag.insert_node(StubDagNode {
            id: 2,
            tx_kind: TAG_TX_PROOF_SUBMIT,
            used_dep_cids: vec![],
            direct_axioms: vec![1],
            orig_revoked: true,
            active_patch_opt: None,
        });
        dag.insert_node(StubDagNode {
            id: 3,
            tx_kind: TAG_TX_PROOF_PATCH,
            used_dep_cids: vec![],
            direct_axioms: vec![1],
            orig_revoked: false,
            active_patch_opt: None,
        });
        // Self-loop on patch_id
        assert_eq!(
            dag.apply_patch_0x03(&1, 100, vec![100], vec![1], &allowed),
            Err(PatchDagError::PatchIntroducesCycle)
        );
        // Unknown dep
        assert_eq!(
            dag.apply_patch_0x03(&1, 100, vec![999], vec![1], &allowed),
            Err(PatchDagError::UnknownDependency)
        );
        // Unhealthy (revoked) dep
        assert_eq!(
            dag.apply_patch_0x03(&1, 100, vec![2], vec![1], &allowed),
            Err(PatchDagError::UnhealthyDependency)
        );
        // Non-0x01 dep (directly referencing a 0x03 patch)
        assert_eq!(
            dag.apply_patch_0x03(&1, 100, vec![3], vec![1], &allowed),
            Err(PatchDagError::UnhealthyDependency)
        );
    }

    #[test]
    fn r2b_01_union_graph_blocks_circular_dependency_resurrection() {
        let allowed: BTreeSet<u32> = [1, 2, 3].into_iter().collect();
        let mut dag = PatchDag::<u32>::default();
        // A (1, False) <- B (2, depends on A) <- C (3, depends on B)
        dag.insert_node(StubDagNode {
            id: 1,
            tx_kind: TAG_TX_PROOF_SUBMIT,
            used_dep_cids: vec![],
            direct_axioms: vec![1],
            orig_revoked: false,
            active_patch_opt: None,
        });
        dag.insert_node(StubDagNode {
            id: 2,
            tx_kind: TAG_TX_PROOF_SUBMIT,
            used_dep_cids: vec![1],
            direct_axioms: vec![1],
            orig_revoked: false,
            active_patch_opt: None,
        });
        dag.insert_node(StubDagNode {
            id: 3,
            tx_kind: TAG_TX_PROOF_SUBMIT,
            used_dep_cids: vec![2],
            direct_axioms: vec![1],
            orig_revoked: false,
            active_patch_opt: None,
        });

        // 1. Revoke A -> A is RevokedUnsound, B and C are Tainted
        dag.revoke_stub(&1);
        assert_eq!(dag.eval_status(&1), Some(StubStatus::RevokedUnsound));
        assert_eq!(dag.eval_status(&2), Some(StubStatus::Tainted));
        assert_eq!(dag.eval_status(&3), Some(StubStatus::Tainted));

        // 2. Patch B with P_B (20, deps = []) -> B becomes Healed, C becomes Confirmed
        dag.apply_patch_0x03(&2, 20, vec![], vec![1], &allowed)
            .unwrap();
        assert_eq!(dag.eval_status(&2), Some(StubStatus::Healed));
        assert_eq!(dag.eval_status(&3), Some(StubStatus::Confirmed));

        // 3. Attack: P_A (10, deps = [B]) MUST be rejected as cyclic in G_union (B.used_dep_cids still has A!)
        assert_eq!(
            dag.apply_patch_0x03(&1, 10, vec![2], vec![1], &allowed),
            Err(PatchDagError::PatchIntroducesCycle)
        );

        // 4. Transitive attack: P_A (11, deps = [C]) MUST ALSO be rejected as cyclic in G_union (C -> B -> A!)
        assert_eq!(
            dag.apply_patch_0x03(&1, 11, vec![3], vec![1], &allowed),
            Err(PatchDagError::PatchIntroducesCycle)
        );

        // 5. Legitimate acyclic patch P_A (12, deps = []) succeeds; revoking P_B (20) afterwards keeps DAG acyclic!
        dag.apply_patch_0x03(&1, 12, vec![], vec![1], &allowed)
            .unwrap();
        assert_eq!(dag.eval_status(&1), Some(StubStatus::Healed));
        dag.revoke_stub(&20);
        assert_eq!(dag.eval_status(&2), Some(StubStatus::Confirmed));
        assert_eq!(dag.eval_status(&3), Some(StubStatus::Confirmed));
    }

    #[test]
    fn r2b_01_collect_taint_defense_in_depth_taints_cycles() {
        // Directly construct a pathological cyclic effective_deps graph (bypassing apply_patch_0x03)
        // to verify collect_taint / eval_status NEVER mark cyclic or cycle-reaching nodes Confirmed/Healed.
        let mut dag = PatchDag::<u32>::default();
        dag.insert_node(StubDagNode {
            id: 1, // A: orig_revoked=true, active_patch=10 (deps=[2])
            tx_kind: TAG_TX_PROOF_SUBMIT,
            used_dep_cids: vec![],
            direct_axioms: vec![1],
            orig_revoked: true,
            active_patch_opt: Some(10),
        });
        dag.insert_node(StubDagNode {
            id: 10, // P_A: deps=[2]
            tx_kind: TAG_TX_PROOF_PATCH,
            used_dep_cids: vec![2],
            direct_axioms: vec![1],
            orig_revoked: false,
            active_patch_opt: None,
        });
        dag.insert_node(StubDagNode {
            id: 2, // B: deps=[1] -> cycle 1 -> 2 -> 1
            tx_kind: TAG_TX_PROOF_SUBMIT,
            used_dep_cids: vec![1],
            direct_axioms: vec![1],
            orig_revoked: false,
            active_patch_opt: None,
        });
        dag.insert_node(StubDagNode {
            id: 3, // C: depends on A -> reaches cycle
            tx_kind: TAG_TX_PROOF_SUBMIT,
            used_dep_cids: vec![1],
            direct_axioms: vec![1],
            orig_revoked: false,
            active_patch_opt: None,
        });
        dag.insert_node(StubDagNode {
            id: 4, // D: self-loop 4 -> 4
            tx_kind: TAG_TX_PROOF_SUBMIT,
            used_dep_cids: vec![4],
            direct_axioms: vec![1],
            orig_revoked: false,
            active_patch_opt: None,
        });

        for id in [1u32, 2, 3, 4] {
            assert!(
                !dag.taint_reasons_sorted(&id).is_empty(),
                "cyclic/cycle-reaching node {id} must have non-empty taint_reasons"
            );
            assert_eq!(
                dag.eval_status(&id),
                Some(StubStatus::Tainted),
                "cyclic/cycle-reaching node {id} must evaluate to Tainted"
            );
        }
    }

    #[test]
    fn r3b_01_deep_linear_chain_5000_iterative_dfs_and_cyclic_parity() {
        const DEPTH: u32 = 5_000;
        let mut dag = PatchDag::<u32>::default();
        for i in 0..DEPTH {
            let deps = if i == 0 { vec![] } else { vec![i - 1] };
            let direct_axioms = match i {
                0 => vec![1],
                2_500 => vec![2],
                4_999 => vec![3],
                _ => vec![],
            };
            dag.insert_node(StubDagNode {
                id: i,
                tx_kind: TAG_TX_PROOF_SUBMIT,
                used_dep_cids: deps,
                direct_axioms,
                orig_revoked: false,
                active_patch_opt: None,
            });
        }

        let top = DEPTH - 1;
        // 1. Healthy 5,000-deep chain: iterative taint/status/axiom traversals complete without stack overflow
        assert_eq!(dag.taint_reasons_sorted(&top), Vec::<u32>::new());
        assert_eq!(dag.eval_status(&top), Some(StubStatus::Confirmed));
        assert_eq!(
            dag.eval_status_with_reasons(&top),
            Some((StubStatus::Confirmed, Vec::new()))
        );
        assert_eq!(dag.transitive_axioms_sorted(&top), vec![1, 2, 3]);

        // 2. Revoke root S_0: taint propagates cleanly across all 5,000 hops and memoized eval_all matches
        dag.revoke_stub(&0);
        assert_eq!(dag.taint_reasons_sorted(&top), vec![0]);
        assert_eq!(dag.eval_status(&top), Some(StubStatus::Tainted));
        assert_eq!(
            dag.eval_status_with_reasons(&top),
            Some((StubStatus::Tainted, vec![0]))
        );
        assert_eq!(
            dag.eval_status_with_reasons(&0),
            Some((StubStatus::RevokedUnsound, vec![0]))
        );
        assert_eq!(dag.transitive_axioms_sorted(&top), vec![1, 2, 3]);

        let all = dag.eval_all_status_with_reasons();
        assert_eq!(all.len(), DEPTH as usize);
        assert_eq!(all.get(&0), Some(&(StubStatus::RevokedUnsound, vec![0])));
        assert_eq!(all.get(&1), Some(&(StubStatus::Tainted, vec![0])));
        assert_eq!(all.get(&2_500), Some(&(StubStatus::Tainted, vec![0])));
        assert_eq!(all.get(&top), Some(&(StubStatus::Tainted, vec![0])));

        // 3. Verify cyclic detection still deterministically taints BOTH A and B (and reaches-cycle C)
        //    across both single-node and memoized eval_all_status_with_reasons!
        let mut cyc = PatchDag::<u32>::default();
        cyc.insert_node(StubDagNode {
            id: 10, // A -> B
            tx_kind: TAG_TX_PROOF_SUBMIT,
            used_dep_cids: vec![20],
            direct_axioms: vec![7],
            orig_revoked: false,
            active_patch_opt: None,
        });
        cyc.insert_node(StubDagNode {
            id: 20, // B -> A (cycle A <-> B)
            tx_kind: TAG_TX_PROOF_SUBMIT,
            used_dep_cids: vec![10],
            direct_axioms: vec![9],
            orig_revoked: false,
            active_patch_opt: None,
        });
        cyc.insert_node(StubDagNode {
            id: 30, // C -> [A, D] (diamond branch to acyclic D + cyclic A)
            tx_kind: TAG_TX_PROOF_SUBMIT,
            used_dep_cids: vec![10, 40],
            direct_axioms: vec![11],
            orig_revoked: false,
            active_patch_opt: None,
        });
        cyc.insert_node(StubDagNode {
            id: 40, // D: clean acyclic leaf
            tx_kind: TAG_TX_PROOF_SUBMIT,
            used_dep_cids: vec![],
            direct_axioms: vec![13],
            orig_revoked: false,
            active_patch_opt: None,
        });

        let cyc_all = cyc.eval_all_status_with_reasons();
        for id in [10u32, 20, 30] {
            let expected = cyc.eval_status_with_reasons(&id).unwrap();
            assert_eq!(expected.0, StubStatus::Tainted);
            assert!(!expected.1.is_empty());
            assert_eq!(cyc_all.get(&id), Some(&expected));
        }
        assert_eq!(
            cyc_all.get(&40),
            Some(&(StubStatus::Confirmed, Vec::new()))
        );
        assert_eq!(cyc.transitive_axioms_sorted(&30), vec![7, 9, 11, 13]);
    }
}
