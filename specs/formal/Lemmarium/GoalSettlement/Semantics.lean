import Lemmarium.GoalSettlement.Types

/-!
# Lemmarium Core Module 3 · 跨路线递归分账、`C02-A` 优先全序与 `A02/A03` 状态机语义
-/

namespace Lemmarium.GoalSettlement

/-! ## 1. 确定性按权重整数余数分账（胜出路线自顶向下 & 通用权重分账） -/

/-- 仅向正权重槽分配余数（跳过 0 权重槽，保持原序），与规范 Python / 模拟器逐槽 100% 一致。 -/
def addDustPositive : List Nat → List Nat → Nat → List Nat
  | [], _, _ => []
  | _, [], _ => []
  | x :: xs, w :: ws, d =>
    if w = 0 then x :: addDustPositive xs ws d
    else if d = 0 then x :: addDustPositive xs ws 0
    else (x + 1) :: addDustPositive xs ws (d - 1)

/-- 按任意正总权重列表 `weights` 将 `slice` 精确分账（向下取整 + 仅正权重槽顺序 `+1 lemma` 吸收全部余数；0 权重槽恒得 0）。 -/
def distributeProportional (slice : Nat) (weights : List Nat) : List Nat :=
  let totalW := weights.sum
  if totalW = 0 || slice = 0 then
    weights.map (fun _ => 0)
  else
    let base := weights.map (fun w => (slice * w) / totalW)
    let dust := slice - base.sum
    addDustPositive base weights dust

/-! ## 2. 模式二逐节点 100% 封顶递归跨路线补偿 (`SCALE = 10^12`) -/

mutual
  /-- 递归求取节点需求比例（恒 `≤ CROSS_ROUTE_SCALE = 10^12`）。 -/
  def evalDemand : DemandNode → Nat
    | .whole _ => CROSS_ROUTE_SCALE
    | .branch _ cs => min CROSS_ROUTE_SCALE (evalChildrenRaw cs)

  /-- 分支子节点未封顶原始需求之和：`Σ floor(weightBps * evalDemand(child) / 10_000)`。 -/
  def evalChildrenRaw : List (ClaimId × Nat × DemandNode) → Nat
    | [] => 0
    | (_, wBps, child) :: rest => (wBps * evalDemand child) / BPS_SCALE + evalChildrenRaw rest
end

/-- 计算分支子节点基础向下取整份额之和。 -/
def branchBaseSum (slice totalW : Nat) : List (ClaimId × Nat × DemandNode) → Nat
  | [] => 0
  | (_, wBps, child) :: rest =>
    let eff := (wBps * evalDemand child) / BPS_SCALE
    (slice * eff) / totalW + branchBaseSum slice totalW rest

/-- 计算分支内有效（`eff > 0`）子边个数。 -/
def branchPosCount : List (ClaimId × Nat × DemandNode) → Nat
  | [] => 0
  | (_, wBps, child) :: rest =>
    let eff := (wBps * evalDemand child) / BPS_SCALE
    (if eff > 0 then 1 else 0) + branchPosCount rest

mutual
  /-- 按模式二公式将 `slice` 递归清偿至所有命中的整节点叶目标（结构互递归，自动终止）。 -/
  def disburseDemand : DemandNode → Nat → List (GoalId × Nat)
    | .whole gid, slice => if slice = 0 then [] else [(gid, slice)]
    | .branch _ cs, slice =>
      if slice = 0 then
        []
      else
        let totalW := evalChildrenRaw cs
        if totalW = 0 then
          []
        else
          let dust := slice - branchBaseSum slice totalW cs
          disburseBranchChildren cs slice totalW dust

  /-- 结构递归逐子边分配：仅对 `eff > 0` 子边消耗 `dust`，与过滤后 `distributeProportional` 逐 `1 lemma` 完全等价。 -/
  def disburseBranchChildren : List (ClaimId × Nat × DemandNode) → Nat → Nat → Nat → List (GoalId × Nat)
    | [], _, _, _ => []
    | (_, wBps, child) :: rest, slice, totalW, dust =>
      let eff := (wBps * evalDemand child) / BPS_SCALE
      if eff = 0 then
        disburseBranchChildren rest slice totalW dust
      else
        let share := (slice * eff) / totalW + (if dust > 0 then 1 else 0)
        disburseDemand child share ++ disburseBranchChildren rest slice totalW (dust - 1)
end

/-- 顶层跨路线清偿入口（调用契约：各分支子边列表须已按 `claim_id` 严格升序排列）：
返回 `(清偿明细, 清偿总额, 留给胜出者的剩余赏金)`。 -/
def compensateCrossRoute (root : DemandNode) (totalPool : Nat) :
    List (GoalId × Nat) × Nat × Nat :=
  let d := evalDemand root
  let compBudget := (totalPool * d) / CROSS_ROUTE_SCALE
  let entries := disburseDemand root compBudget
  let paid := (entries.map Prod.snd).sum
  (entries, paid, totalPool - paid)

/-- 胜出拆题路线单层精确分账（桥接 + 各子目标按权重列表分配 `pool`）。 -/
def disburseRouteLevel (pool : Nat) (slots : List (String × Nat)) : List (String × Nat) :=
  let shares := distributeProportional pool (slots.map Prod.snd)
  (slots.map Prod.fst).zip shares

/-! ## 3. `C02-A` 统一候选优先级严格全序与选举 -/

/-- `CandKey` 严格词典序比较：`(blockHeight, kind.subOrder, secondaryIdx, tieId)`。 -/
def candKeyLt (a b : CandKey) : Prop :=
  a.blockHeight < b.blockHeight ∨
  (a.blockHeight = b.blockHeight ∧
    (a.kind.subOrder < b.kind.subOrder ∨
      (a.kind.subOrder = b.kind.subOrder ∧
        (a.secondaryIdx < b.secondaryIdx ∨
          (a.secondaryIdx = b.secondaryIdx ∧ a.tieId < b.tieId)))))

instance : DecidableRel candKeyLt := fun a b => by
  unfold candKeyLt
  infer_instance

/-- 在非空候选列表中选出词典序最小键。 -/
def minCandKey : List CandKey → Option CandKey
  | [] => none
  | x :: xs =>
    match minCandKey xs with
    | none => some x
    | some m => if candKeyLt x m then some x else some m

/-- `C02-A` 统一候选裁决：若最早未揭示阻塞承诺严格早于最优就绪候选，则继续阻塞（返回 `none`）；否则由最优就绪候选胜出。 -/
def pickWinningCandidate (blockingCommits readyCandidates : List CandKey) : Option CandKey :=
  match minCandKey readyCandidates with
  | none => none
  | some best =>
    match minCandKey blockingCommits with
    | none => some best
    | some blk => if candKeyLt blk best then none else some best

/-! ## 4. `A02` 改良方案 A+ 路线单调性与 Escrow Roll-Up 两阶段状态机 -/

def cooldownFreezeSubgoals (subgoals : List GoalNode) : List GoalNode :=
  subgoals.map fun g =>
    match g.status with
    | .openState k => { g with status := .pendingSupersede k }
    | _ => g

def unpaidCancelRestoreRoutes (routes : List RouteRec) (hasRefuted : RouteId → Bool) : List RouteRec :=
  routes.map fun r =>
    match r.status with
    | .dead => r
    | .won => if r.bridgeRevoked then r else { r with status := .active }
    | .refutedSubgoal =>
      if !r.bridgeRevoked && !hasRefuted r.routeId then { r with status := .active } else r
    | .active => r

def unpaidCancelRestoreSubgoals (subgoals : List GoalNode) : List GoalNode :=
  subgoals.map fun g =>
    match g.status with
    | .pendingSupersede pre => { g with status := .openState pre }
    | _ => g

def revokeBridgeOnRoutes (routes : List RouteRec) (revokedRouteId : RouteId) : List RouteRec :=
  routes.map fun r =>
    if r.routeId = revokedRouteId then
      { r with status := .dead, bridgeRevoked := true }
    else
      r

def isLosingUnsolved : GoalStatus → Bool
  | .openState _ => true
  | .pendingSupersede _ => true
  | _ => false

def disburseRollUpSubgoals (parent : GoalNode) (subgoals : List GoalNode) :
    GoalNode × List GoalNode × Nat :=
  let mapped := subgoals.map fun g =>
    if isLosingUnsolved g.status then
      ({ g with status := .superseded, escrow := 0 }, g.escrow)
    else
      (g, 0)
  let newSubs := mapped.map Prod.fst
  let rolledUp := (mapped.map Prod.snd).sum
  ({ parent with escrow := parent.escrow + rolledUp }, newSubs, rolledUp)

def markSupersededRoutesDead
    (routes : List RouteRec)
    (winningRouteId? : Option RouteId)
    (isSuperseded : GoalId → Bool) : List RouteRec :=
  routes.map fun r =>
    if winningRouteId? = some r.routeId then
      r
    else if r.subgoalIds.any isSuperseded then
      { r with status := .dead }
    else
      r

/-! ## 5. `A03` 方案 A 自底向上 `(depth DESC, goalId ASC)` 结算严格全序 -/

def bottomUpLt (a b : GoalNode) : Prop :=
  b.depth < a.depth ∨ (a.depth = b.depth ∧ a.goalId < b.goalId)

instance : DecidableRel bottomUpLt := fun a b => by
  unfold bottomUpLt
  infer_instance

end Lemmarium.GoalSettlement
