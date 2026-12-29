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
        self.collect_taint(id, &mut visited, &mut out);
        out.into_iter().collect()
    }

    fn collect_taint(&self, id: &ID, visited: &mut BTreeSet<ID>, out: &mut BTreeSet<ID>) {
        if !visited.insert(id.clone()) {
            return;
        }
        let Some(node) = self.nodes.get(id) else {
            return;
        };
        if node.orig_revoked && node.active_patch_opt.is_none() {
            out.insert(id.clone());
        }
        for dep in self.effective_deps(id) {
            self.collect_taint(&dep, visited, out);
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

    /// Compute sorted deduplicated transitive axioms reachable along `effective_deps`.
    pub fn transitive_axioms_sorted(&self, id: &ID) -> Vec<u32> {
        let mut axioms = BTreeSet::new();
        let mut visited = BTreeSet::new();
        self.collect_axioms(id, &mut visited, &mut axioms);
        axioms.into_iter().collect()
    }

    fn collect_axioms(&self, id: &ID, visited: &mut BTreeSet<ID>, out: &mut BTreeSet<u32>) {
        if !visited.insert(id.clone()) {
            return;
        }
        let Some(ver) = self.active_version(id) else {
            return;
        };
        let Some(node) = self.nodes.get(&ver) else {
            return;
        };
        for &ax in &node.direct_axioms {
            out.insert(ax);
        }
        for dep in self.effective_deps(id) {
            self.collect_axioms(&dep, visited, out);
        }
    }

    /// Check whether `target` is reachable from `start` via `effective_deps`.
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
            for dep in self.effective_deps(&cur) {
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
}
