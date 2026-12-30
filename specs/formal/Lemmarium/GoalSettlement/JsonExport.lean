import Lemmarium.GoalSettlement.Scenarios

/-!
# Lemmarium Core Module 3 · `GoalSettlement` 跨语言黄金向量 JSON 导出器
-/

namespace Lemmarium.GoalSettlement.JsonExport

open Lemmarium.GoalSettlement
open Lemmarium.GoalSettlement.Scenarios

private def jStr (s : String) : String := "\"" ++ s ++ "\""
private def jNat (n : Nat) : String := toString n
private def jObj (indent : String) (fields : List (String × String)) : String :=
  let inner := indent ++ "  "
  "{\n" ++ String.intercalate ",\n" (fields.map fun (k, v) => inner ++ jStr k ++ ": " ++ v) ++ "\n" ++ indent ++ "}"

private def jEntries (xs : List (String × Nat)) : String :=
  "[" ++ String.intercalate ", " (xs.map fun (k, v) => "{\"id\": " ++ jStr k ++ ", \"amount\": " ++ jNat v ++ "}") ++ "]"

def renderGoalSettlementVectorsJson : String :=
  let (d09E, d09Paid, d09Rem) := compensateCrossRoute d09OverCapRoot 100_000_000_003
  let (m2E, m2Paid, m2Rem) := compensateCrossRoute nestedMode2Root 100_000_000_001
  let routeOdd := disburseRouteLevel 100_000_000_001 [("bridge", 500), ("Q1", 4_500), ("Q2", 5_000)]
  let c02Win := match pickWinningCandidate [] [kCommitB2, kRouteB2, kDirectB2] with
    | some k => k.tieId
    | none => "NONE"
  let c02Blk := match pickWinningCandidate [kCommitB1] [kDirectB2, kCommitB2] with
    | some k => k.tieId
    | none => "BLOCKED"
  jObj "" [
    ("schema_version", jStr "lemmarium-formal-core-3-goal-settlement-v1"),
    ("spec_version", jStr "v1.0.0-rc7-delta"),
    ("lean_toolchain", jStr "leanprover/lean4:v4.36.0"),
    ("d09_over_100pct_vector", jObj "  " [
      ("total_pool", jNat 100_000_000_003),
      ("eval_demand", jNat (evalDemand d09OverCapRoot)),
      ("entries", jEntries d09E),
      ("paid", jNat d09Paid),
      ("remaining", jNat d09Rem)
    ]),
    ("mode2_nested_subtree_cap_vector", jObj "  " [
      ("total_pool", jNat 100_000_000_001),
      ("eval_demand", jNat (evalDemand nestedMode2Root)),
      ("entries", jEntries m2E),
      ("paid", jNat m2Paid),
      ("remaining", jNat m2Rem)
    ]),
    ("winning_route_odd_pool_vector", jObj "  " [
      ("total_pool", jNat 100_000_000_001),
      ("entries", jEntries routeOdd)
    ]),
    ("c02a_priority_vector", jObj "  " [
      ("unblocked_winner_tie_id", jStr c02Win),
      ("blocked_by_earlier_commit", jStr c02Blk)
    ]),
    ("f2_zero_weight_no_dust_vector", jObj "  " [
      ("total_pool", jNat 6_000_000_001),
      ("entries", jEntries (disburseRouteLevel 6_000_000_001 [("bridge", 0), ("X", 5_000), ("Y", 5_000)]))
    ])
  ] ++ "\n"

end Lemmarium.GoalSettlement.JsonExport
