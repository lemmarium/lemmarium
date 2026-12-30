import Lemmarium.GoalSettlement.Invariants

/-!
# Lemmarium Core Module 3 · 黄金回归场景与内核 `rfl` 自检
-/

namespace Lemmarium.GoalSettlement.Scenarios

open Lemmarium.GoalSettlement

/-- 1. `D09 / C10` 单层跨路线 100% 纯比例封顶黄金向量（pool = `100_000_000_003`，权重 `7000 / 6000` -> 精确总和 `100_000_000_003`）。 -/
def d09OverCapRoot : DemandNode :=
  .branch "G_Root" [
    ("claim_A", 7_000, .whole "Sub_A"),
    ("claim_B", 6_000, .whole "Sub_B")
  ]

theorem vec_d09_over_100pct_exact_cap :
    let (entries, paid, rem) := compensateCrossRoute d09OverCapRoot 100_000_000_003
    entries = [("Sub_A", 53_846_153_848), ("Sub_B", 46_153_846_155)] ∧
    paid = 100_000_000_003 ∧
    rem = 0 := by
  decide

/-- 2. 模式二双层递归穿透与逐节点 100% 封顶（未证中层节点下挂 2 个已证孙节点，权重 `50%` × `60%` + `50%` × `60%` 封顶为 `50%`）。 -/
def nestedMode2Root : DemandNode :=
  .branch "G_Top" [
    ("claim_Mid", 5_000,
      .branch "G_Mid" [
        ("claim_GC1", 6_000, .whole "GC_1"),
        ("claim_GC2", 6_000, .whole "GC_2")
      ])
  ]

theorem vec_mode2_subtree_cap_50pct :
    let (entries, paid, rem) := compensateCrossRoute nestedMode2Root 100_000_000_001
    evalDemand nestedMode2Root = 500_000_000_000 ∧
    entries = [("GC_1", 25_000_000_000), ("GC_2", 25_000_000_000)] ∧
    paid = 50_000_000_000 ∧
    rem = 50_000_000_001 := by
  decide

/-- 3. 胜出拆题路线 `5% / 45% / 50%` 奇数赏金 `100_000_000_001` 精确 1-lemma 分配。 -/
theorem vec_winning_route_odd_pool :
    disburseRouteLevel 100_000_000_001 [("bridge", 500), ("Q1", 4_500), ("Q2", 5_000)] =
      [("bridge", 5_000_000_001), ("Q1", 45_000_000_000), ("Q2", 50_000_000_000)] := rfl

/-- 4. `C02-A` 同块禁蛙跳：Block #2 直接闭合 `(2, direct)` 严格胜于同块阶段 5b 承诺 `(2, commit)`，且任意置换结果一致。 -/
def kDirectB2 : CandKey := ⟨2, .direct, 0, "tx_bob"⟩
def kRouteB2  : CandKey := ⟨2, .route, 0, "route_1"⟩
def kCommitB2 : CandKey := ⟨2, .commit, 1, "commit_carol"⟩
def kCommitB1 : CandKey := ⟨1, .commit, 0, "commit_alice"⟩

theorem vec_c02a_same_block_no_leapfrog :
    pickWinningCandidate [] [kCommitB2, kRouteB2, kDirectB2] = some kDirectB2 ∧
    pickWinningCandidate [kCommitB1] [kDirectB2, kCommitB2] = none := by
  decide

/-- 5. `A02` 改良方案 A+：桥接吊销 `DEAD` 路线在未付取消恢复后保持 `DEAD`，且放款归并精确守恒 `180,000 + 25,000 = 205,000 QED`。 -/
theorem vec_a02_dead_stays_dead_and_rollup :
    let routes : List RouteRec := [
      { routeId := "R_win", status := .won, subgoalIds := ["Q1", "Q2"], bridgeRevoked := false },
      { routeId := "R_dead", status := .dead, subgoalIds := ["Q3"], bridgeRevoked := true },
      { routeId := "R_lose", status := .active, subgoalIds := ["Q4"], bridgeRevoked := false }
    ]
    let restored := unpaidCancelRestoreRoutes routes (fun _ => false)
    let parent : GoalNode := { goalId := "G", depth := 0, status := .proved, escrow := 180_000 }
    let subs : List GoalNode := [
      { goalId := "Q1", depth := 1, status := .proved, escrow := 0 },
      { goalId := "Q4", depth := 1, status := .pendingSupersede .openGoal, escrow := 25_000 }
    ]
    let (p', s', rolled) := disburseRollUpSubgoals parent subs
    restored.map (·.status) = [.active, .dead, .active] ∧
    p'.escrow = 205_000 ∧ rolled = 25_000 ∧
    s'.map (·.escrow) = [0, 0] := by
  decide

/-- 6. `F2` 零权重槽绝不得余数（与 Python `winning_layer_split` / 模拟器逐槽一致）。 -/
theorem vec_f2_zero_weight_no_dust :
    disburseRouteLevel 6_000_000_001 [("bridge", 0), ("X", 5_000), ("Y", 5_000)] =
      [("bridge", 0), ("X", 3_000_000_001), ("Y", 3_000_000_000)] := by
  decide

/-- 7. `J-2` 含已归并子题 `Y` 的 `REFUTED_SUBGOAL` 落败路线一律进入 `DEAD`，后续撤销反例绝不复活。 -/
theorem vec_j2_refuted_subgoal_superseded_becomes_dead :
    let rs0 : List RouteRec := [
      { routeId := "r_ref", status := .refutedSubgoal, subgoalIds := ["X", "Y"], bridgeRevoked := false },
      { routeId := "r_act", status := .active, subgoalIds := ["X", "Y"], bridgeRevoked := false }
    ]
    let rs1 := markSupersededRoutesDead rs0 none (fun g => g == "Y")
    let rs2 := unpaidCancelRestoreRoutes rs1 (fun _ => false)
    rs1.map (·.status) = [.dead, .dead] ∧ rs2.map (·.status) = [.dead, .dead] := by
  decide

end Lemmarium.GoalSettlement.Scenarios
