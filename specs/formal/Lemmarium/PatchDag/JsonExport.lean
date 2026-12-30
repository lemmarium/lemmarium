import Lemmarium.PatchDag.Scenarios

/-!
# Lemmarium Core Module 5 · `PatchDag` 跨语言黄金向量 JSON 导出器
-/

namespace Lemmarium.PatchDag.JsonExport

open Lemmarium.PatchDag
open Lemmarium.PatchDag.Scenarios

private def jStr (s : String) : String := "\"" ++ s ++ "\""
private def jNat (n : Nat) : String := toString n
private def jBool (b : Bool) : String := if b then "true" else "false"
private def jArr (xs : List String) : String := "[" ++ String.intercalate ", " xs ++ "]"
private def jObj (fs : List (String × String)) : String :=
  "{" ++ String.intercalate ", " (fs.map fun (k, v) => jStr k ++ ": " ++ v) ++ "}"

private def statusStr : TxStatus → String
  | .confirmed => "CONFIRMED"
  | .tainted => "TAINTED"
  | .revokedUnsound => "REVOKED_UNSOUND"
  | .healed => "HEALED"

def renderPatchDagVectorsJson : String :=
  let afterRevokeWrongOld := revokePatch dagAfterPatchAB 10 999
  let afterRevokeActive := revokePatch dagAfterPatchAB 10 101
  jObj [
    ("schema_version", jStr "lemmarium-formal-core-5-patch-dag-v1"),
    ("lean_toolchain", jStr "leanprover/lean4:v4.36.0"),
    ("multi_source_diamond_vector", jObj [
      ("initial_c30_taint_reasons", jArr ((taintReasons diamondDagBefore 30).map jNat)),
      ("initial_c30_reversed_taint_reasons", jArr ((taintReasons diamondDagBefore.reverse 30).map jNat)),
      ("initial_c30_status", jStr (statusStr (evalStatus diamondDagBefore 30))),
      ("after_patch_a10_status_a10", jStr (statusStr (evalStatus dagAfterPatchA 10))),
      ("after_patch_a10_c30_taint_reasons", jArr ((taintReasons dagAfterPatchA 30).map jNat)),
      ("after_patch_a10_c30_status", jStr (statusStr (evalStatus dagAfterPatchA 30))),
      ("after_patch_ab_c30_taint_reasons", jArr ((taintReasons dagAfterPatchAB 30).map jNat)),
      ("after_patch_ab_c30_status", jStr (statusStr (evalStatus dagAfterPatchAB 30))),
      ("after_patch_ab_c30_transitive_axioms", jArr ((transitiveAxioms dagAfterPatchAB 30).map jNat))
    ]),
    ("patch_0x03_rejection_gates_vector", jObj [
      ("cyclic_patch_rejected", jBool (applyPatch0x03 diamondDagBefore cyclicPatch coreWhitelist == none)),
      ("axiom_laundering_rejected", jBool (applyPatch0x03 diamondDagBefore badAxiomPatch coreWhitelist == none)),
      ("bridge_0x22_patch_rejected", jBool (applyPatch0x03 diamondDagBefore bridgePatch coreWhitelist == none)),
      ("duplicate_second_patch_rejected", jBool (applyPatch0x03 dagAfterPatchA patchA2Dup coreWhitelist == none))
    ]),
    ("old_patch_revocation_vector", jObj [
      ("revoke_stale_patch_keeps_healed", jStr (statusStr (evalStatus afterRevokeWrongOld 10))),
      ("revoke_active_patch_reverts_a10", jStr (statusStr (evalStatus afterRevokeActive 10))),
      ("revoke_active_patch_retaints_c30", jArr ((taintReasons afterRevokeActive 30).map jNat))
    ])
  ] ++ "\n"

end Lemmarium.PatchDag.JsonExport
