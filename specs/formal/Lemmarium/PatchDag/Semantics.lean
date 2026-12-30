import Lemmarium.PatchDag.Types

/-!
# Lemmarium Core Module 5 · `0x03 PROOF_PATCH` 语义、有效依赖边、固定点污染重算与传递公理审计
-/

namespace Lemmarium.PatchDag

/-! ## 1. 确定性升序去重工具（保证跨实现逐元素一致） -/

/-- 将自然数插入严格升序去重列表。 -/
def insertDedup (x : Nat) : List Nat → List Nat
  | [] => [x]
  | y :: ys =>
    if x < y then x :: y :: ys
    else if x == y then y :: ys
    else y :: insertDedup x ys

/-- 规范化排序去重（对应协议中的 `sorted_dedup`）。 -/
def dedupSort : List Nat → List Nat
  | [] => []
  | x :: xs => insertDedup x (dedupSort xs)

/-! ## 2. 有效版本指针与有效出边投影 (`SPEC-02 §6.2`) -/

/-- 在 `DagState` 中按 `rootCid` 查找原根记录。 -/
def findRoot (s : DagState) (x : TxCid) : Option RootRecord :=
  s.find? (fun r => r.rootCid == x)

/-- 有效出边依赖 `effective_deps(X) = 0x11[active_version(X)].used_dep_cids_sorted`。 -/
def effectiveDeps (s : DagState) (x : TxCid) : List TxCid :=
  match findRoot s x with
  | none => []
  | some r =>
    match r.activePatchOpt with
    | some p => dedupSort p.usedDeps
    | none => dedupSort r.origDeps

/-- 有效自身公理集 `effective_own_axioms(X)`。 -/
def effectiveOwnAxioms (s : DagState) (x : TxCid) : List AxiomId :=
  match findRoot s x with
  | none => []
  | some r =>
    match r.activePatchOpt with
    | some p => dedupSort p.ownAxioms
    | none => dedupSort r.origAxioms

/-- 节点自身是否处于未修复吊销态：`self_bad(X) ↔ orig_revoked ∧ active_patch_cid_opt == None`。 -/
def selfBad (s : DagState) (x : TxCid) : Bool :=
  match findRoot s x with
  | none => false
  | some r => r.origRevoked && r.activePatchOpt.isNone

/-! ## 3. 依赖可达性与有界固定点计算 -/

/-- 单步有效依赖边：`x` 直接依赖 `u`。 -/
def DepStep (s : DagState) (x u : TxCid) : Prop :=
  u ∈ effectiveDeps s x

/-- 1 步或多步有效依赖可达关系（传递闭包）。 -/
inductive Reaches (s : DagState) : TxCid → TxCid → Prop where
  | single {x u : TxCid} : DepStep s x u → Reaches s x u
  | trans {x y z : TxCid} : DepStep s x y → Reaches s y z → Reaches s x z

/-- 严格无环性（DAG 不变量）：任意节点无法沿有效依赖边回到自身。 -/
def Acyclic (s : DagState) : Prop :=
  ∀ x, ¬ Reaches s x x

/-- 可执行有界可达检测（用于 `0x03 PROOF_PATCH` 链上防成环校验）。 -/
def reachesBoolFuel (s : DagState) : Nat → TxCid → TxCid → Bool
  | 0, _, _ => false
  | k + 1, x, target =>
    (effectiveDeps s x).any (fun u => u == target || reachesBoolFuel s k u target)

/-- `SPEC-02 §6.2` 污染原因集有界递归计算：`taint_reasons_sorted(X)`。 -/
def taintReasonsFuel (s : DagState) : Nat → TxCid → List TxCid
  | 0, x => if selfBad s x then [x] else []
  | k + 1, x =>
    let own := if selfBad s x then [x] else []
    let up := (effectiveDeps s x).flatMap (taintReasonsFuel s k)
    dedupSort (own ++ up)

/-- 以图节点数为步数上界的规范污染原因集。 -/
def taintReasons (s : DagState) (x : TxCid) : List TxCid :=
  taintReasonsFuel s s.length x

/-- 传递公理闭包有界递归计算：`transitive_axioms(X)`。 -/
def transitiveAxiomsFuel (s : DagState) : Nat → TxCid → List AxiomId
  | 0, x => effectiveOwnAxioms s x
  | k + 1, x =>
    let own := effectiveOwnAxioms s x
    let up := (effectiveDeps s x).flatMap (transitiveAxiomsFuel s k)
    dedupSort (own ++ up)

/-- 规范传递公理集。 -/
def transitiveAxioms (s : DagState) (x : TxCid) : List AxiomId :=
  transitiveAxiomsFuel s s.length x

/-- `SPEC-02 §6.2` 唯一状态优先级：`REVOKED_UNSOUND (3) > TAINTED (2) > HEALED (4) > CONFIRMED (1)`。 -/
def evalStatus (s : DagState) (x : TxCid) : TxStatus :=
  if selfBad s x then
    .revokedUnsound
  else if !(taintReasons s x).isEmpty then
    .tainted
  else
    match findRoot s x with
    | some r => if r.activePatchOpt.isSome then .healed else .confirmed
    | none => .confirmed

/-! ## 4. 状态迁移：`0x02` 吊销原根、`0x02` 吊销旧补丁与 `0x03 PROOF_PATCH` 原地自愈 -/

/-- 将指定原根的 `origRevoked` 置为 `true`（`0x02` 撤销原件）。 -/
def revokeRoot (s : DagState) (target : TxCid) : DagState :=
  s.map fun r => if r.rootCid == target then { r with origRevoked := true } else r

/-- 撤销历史补丁 `oldPatchCid`（`SPEC-02 §6.2`：仅当 `activePatchOpt == some oldPatchCid` 才清空指针，绝不抹掉已替换的更新补丁！）。 -/
def revokePatch (s : DagState) (target oldPatchCid : TxCid) : DagState :=
  s.map fun r =>
    if r.rootCid == target then
      match r.activePatchOpt with
      | some p => if p.patchCid == oldPatchCid then { r with activePatchOpt := none } else r
      | none => r
    else r

/-- 替换指定原根的 `activePatchOpt`（内部更新算子）。 -/
def setActivePatch (s : DagState) (p : PatchRecord) : DagState :=
  s.map fun r => if r.rootCid == p.targetRoot then { r with activePatchOpt := some p } else r

/-- 执行 `0x03 PROOF_PATCH` 完整链上门禁：
1. 目标原根存在且必须为 `0x01 PROOF_SUBMIT`（`C11` 方案 A：严禁修补 `0x20/0x22`）；
2. 目标当前状态必须为 `REVOKED_UNSOUND` 或 `TAINTED`（杜绝同块第二笔重复补丁）；
3. 防成环门禁：`target ∉ p.usedDeps` 且无任何新依赖可沿当前有效图到达 `target`；
4. 零公理洗白门禁：`p.ownAxioms` 全部落于活跃底座白名单 `whitelist` 内。 -/
def applyPatch0x03 (s : DagState) (p : PatchRecord) (whitelist : List AxiomId) : Option DagState :=
  match findRoot s p.targetRoot with
  | none => none
  | some r =>
    if !r.isProofSubmit then
      none
    else
      let st := evalStatus s p.targetRoot
      if st != .revokedUnsound && st != .tainted then
        none
      else if p.usedDeps.any (fun u => u == p.targetRoot || reachesBoolFuel s s.length u p.targetRoot) then
        none
      else if !(p.ownAxioms.all (fun ax => whitelist.contains ax)) then
        none
      else
        some (setActivePatch s p)

end Lemmarium.PatchDag
