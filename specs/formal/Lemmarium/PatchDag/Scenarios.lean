import Lemmarium.PatchDag.Invariants

/-!
# Lemmarium Core Module 5 · `0x03 PROOF_PATCH` 黄金场景与验收定理
-/

namespace Lemmarium.PatchDag.Scenarios

open Lemmarium.PatchDag

/-- 底座认证公理白名单：`[1 = propext, 2 = Classical.choice, 3 = Quot.sound]`。 -/
def coreWhitelist : List AxiomId := [1, 2, 3]

/-- 构造多源菱形依赖图：
- `10`（根 A，被吊销）与 `20`（根 B，被吊销），
- `30`（下游 C，同时依赖 `10` 和 `20`），
- `40`（后发干净工具引理 N，无依赖），
- `50`（`0x22` 拆题桥接，`isProofSubmit = false`，被吊销 — 用于验证 C11 方案 A 严禁修补 `0x22`）。 -/
def diamondDagBefore : DagState := [
  { rootCid := 10, origDeps := [],       origAxioms := [1, 2], origRevoked := true },
  { rootCid := 20, origDeps := [],       origAxioms := [1, 3], origRevoked := true },
  { rootCid := 30, origDeps := [20, 10], origAxioms := [1],    origRevoked := false },
  { rootCid := 40, origDeps := [],       origAxioms := [1],    origRevoked := false },
  { rootCid := 50, isProofSubmit := false, origDeps := [], origAxioms := [1], origRevoked := true }
]

/-- 用后发干净引理 `40` 修补早期坏根 `10`（跨时间向前引用但无环！）。 -/
def patchA1 : PatchRecord := {
  patchCid := 101
  targetRoot := 10
  usedDeps := [40]
  ownAxioms := [1, 2]
}

/-- 补丁 `patchA2`（同块重复第二笔补丁，应被拒绝）。 -/
def patchA2Dup : PatchRecord := {
  patchCid := 102
  targetRoot := 10
  usedDeps := []
  ownAxioms := [1]
}

/-- 修补坏根 `20`。 -/
def patchB1 : PatchRecord := {
  patchCid := 201
  targetRoot := 20
  usedDeps := [40]
  ownAxioms := [1, 3]
}

/-- 恶意成环补丁：试图让根 `10` 依赖下游 `30`（`30 → 10` 成环，必拒！）。 -/
def cyclicPatch : PatchRecord := {
  patchCid := 901
  targetRoot := 10
  usedDeps := [30]
  ownAxioms := [1]
}

/-- 恶意洗白公理补丁：夹带非白名单公理 `99`（必拒！）。 -/
def badAxiomPatch : PatchRecord := {
  patchCid := 902
  targetRoot := 10
  usedDeps := []
  ownAxioms := [1, 99]
}

/-- 试图修补 `0x22` 桥接 `50`（`C11` 方案 A 必拒！）。 -/
def bridgePatch : PatchRecord := {
  patchCid := 903
  targetRoot := 50
  usedDeps := []
  ownAxioms := [1]
}

def dagAfterPatchA : DagState :=
  (applyPatch0x03 diamondDagBefore patchA1 coreWhitelist).getD diamondDagBefore

def dagAfterPatchAB : DagState :=
  (applyPatch0x03 dagAfterPatchA patchB1 coreWhitelist).getD dagAfterPatchA

/-- 黄金验收 1：多源污染保护（双坏根 `10, 20` 仅修 `10` 时 `30` 必保 `TAINTED [20]`，再修 `20` 后 `30` 清零转 `CONFIRMED`）+ 全排列不变。 -/
theorem vec_multi_source_heal_and_perm :
    taintReasons diamondDagBefore 30 = [10, 20] ∧
    evalStatus diamondDagBefore 30 = .tainted ∧
    taintReasons diamondDagBefore.reverse 30 = [10, 20] ∧
    evalStatus dagAfterPatchA 10 = .healed ∧
    taintReasons dagAfterPatchA 30 = [20] ∧
    evalStatus dagAfterPatchA 30 = .tainted ∧
    taintReasons dagAfterPatchAB 30 = [] ∧
    evalStatus dagAfterPatchAB 30 = .confirmed ∧
    transitiveAxioms dagAfterPatchAB 30 = [1, 2, 3] := by
  decide

/-- 黄金验收 2：四大拒收门禁（成环、公理洗白、`0x22` 桥接、同块第二笔重复补丁）+ 旧补丁撤回保新。 -/
theorem vec_patch_gates_and_old_revoke :
    applyPatch0x03 diamondDagBefore cyclicPatch coreWhitelist = none ∧
    applyPatch0x03 diamondDagBefore badAxiomPatch coreWhitelist = none ∧
    applyPatch0x03 diamondDagBefore bridgePatch coreWhitelist = none ∧
    applyPatch0x03 dagAfterPatchA patchA2Dup coreWhitelist = none ∧
    evalStatus (revokePatch dagAfterPatchAB 10 999) 10 = .healed ∧
    evalStatus (revokePatch dagAfterPatchAB 10 101) 10 = .revokedUnsound ∧
    taintReasons (revokePatch dagAfterPatchAB 10 101) 30 = [10] := by
  decide

end Lemmarium.PatchDag.Scenarios
