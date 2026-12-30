/-!
# Lemmarium Core Module 3 · 目标 DAG 结算、跨路线递归分账与 `A02/A03/C02-A` 类型定义

对齐规范：`lemmarium-docs/SPEC-01-PROTOCOL.md` §1.6, §1.8, §6.1 (`v1.0.0-rc7` · Wave-5/6 独立审计定稿)。
-/

namespace Lemmarium.GoalSettlement

abbrev GoalId := String
abbrev RouteId := String
abbrev ClaimId := String

/-- 模式二 16 层递归跨路线补偿定点精度标尺 (`10^12`，防 `u128` 溢出)。 -/
def CROSS_ROUTE_SCALE : Nat := 1_000_000_000_000

/-- 权重万分比基数 (`10,000 bps = 100%`)。 -/
def BPS_SCALE : Nat := 10_000

/-- 模式二跨路线递归需求树：
- `whole gid`：非根已证节点整节点命中，立即截断不再下钻（彻底杜绝重复计费）；
- `branch gid children`：递归穿透子树，每条子边携带 `(claimId, weightBps, childTree)`，且每个分支节点独立封顶于 `CROSS_ROUTE_SCALE` (100%)。 -/
inductive DemandNode where
  | whole (goalId : GoalId)
  | branch (goalId : GoalId) (children : List (ClaimId × Nat × DemandNode))
  deriving Repr

/-- `C02-A` 统一闭合候选子序：`0 = Direct < 1 = Route < 2 = Commit`（彻底杜绝同块蛙跳）。 -/
inductive CandKind where
  | direct  -- 0
  | route   -- 1
  | commit  -- 2
  deriving Repr, DecidableEq

namespace CandKind

def subOrder : CandKind → Nat
  | .direct => 0
  | .route  => 1
  | .commit => 2

end CandKind

/-- `C02-A` 统一候选优先级键 `(blockHeight, subOrder, secondaryIdx, tieId)`。 -/
structure CandKey where
  blockHeight : Nat
  kind : CandKind
  secondaryIdx : Nat
  tieId : String
  deriving Repr, DecidableEq

/-- 目标开放前态（用于 `PENDING_SUPERSEDE` 无损恢复）。 -/
inductive OpenKind where
  | openGoal
  | reopened
  deriving Repr, DecidableEq

/-- 目标状态机（对齐 `SPEC-01 §6.1` Escrow Roll-Up 两阶段状态）。 -/
inductive GoalStatus where
  | openState (k : OpenKind)
  | pendingSupersede (pre : OpenKind)
  | proved
  | refuted
  | superseded
  deriving Repr, DecidableEq

/-- 拆题路线状态机（对齐 `A02` 改良方案 A+：`DEAD` 严格单调不可逆）。 -/
inductive RouteStatus where
  | active
  | won
  | dead
  | refutedSubgoal
  deriving Repr, DecidableEq

/-- 目标节点投影（用于 `A02` 归并守恒与 `A03` 自底向上闭环次序证明）。 -/
structure GoalNode where
  goalId : GoalId
  depth : Nat
  status : GoalStatus
  escrow : Nat
  deriving Repr, DecidableEq

/-- 拆题路线投影。 -/
structure RouteRec where
  routeId : RouteId
  status : RouteStatus
  subgoalIds : List GoalId
  bridgeRevoked : Bool
  deriving Repr, DecidableEq

end Lemmarium.GoalSettlement
