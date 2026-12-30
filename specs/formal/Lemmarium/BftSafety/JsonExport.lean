import Lemmarium.BftSafety.Scenarios

/-!
# Lemmarium Core Module 6 · `BftSafety` 跨语言黄金向量 JSON 导出器
-/

namespace Lemmarium.BftSafety.JsonExport

open Lemmarium.BftSafety
open Lemmarium.BftSafety.Scenarios

private def jStr (s : String) : String := "\"" ++ s ++ "\""
private def jNat (n : Nat) : String := toString n
private def jBool (b : Bool) : String := if b then "true" else "false"
private def jArr (xs : List String) : String := "[" ++ String.intercalate ", " xs ++ "]"
private def jObj (fs : List (String × String)) : String :=
  "{" ++ String.intercalate ", " (fs.map fun (k, v) => jStr k ++ ": " ++ v) ++ "}"

def renderBftSafetyVectorsJson : String :=
  let reps4 := extractDoubleSignReports conflictQcA4 conflictQcB4 99
  let reps5 := extractDoubleSignReports conflictQcA5 conflictQcB5 99
  let (oddBounty, oddBurned) := calcDoubleSignSlashSplit 25_000_000_001
  let walChecks :=
    match walAfterPrecommit0 with
    | some s =>
      (s.lockedRound == some 0 && s.lockedHash == some 100,
       applyWalPrecommit s 0 none false == none,
       applyWalPrevote s 1 (some 200) none == none,
       (applyWalPrevote s 1 (some 200) (some 1)).isSome)
    | none => (false, false, false, false)
  jObj [
    ("schema_version", jStr "lemmarium-formal-core-6-bft-safety-v1"),
    ("lean_toolchain", jStr "leanprover/lean4:v4.36.0"),
    ("quorum_tiers_vector", jObj [
      ("w4_quorum", jNat (bftQuorum 4)),
      ("w5_quorum", jNat (bftQuorum 5)),
      ("w7_quorum", jNat (bftQuorum 7)),
      ("w10_quorum", jNat (bftQuorum 10)),
      ("w4_round_skip", jNat (bftRoundSkipThreshold 4)),
      ("w5_round_skip", jNat (bftRoundSkipThreshold 5)),
      ("w7_round_skip", jNat (bftRoundSkipThreshold 7)),
      ("w10_round_skip", jNat (bftRoundSkipThreshold 10))
    ]),
    ("accountable_0x66_extraction_vector", jObj [
      ("w4_conflict_slash_witnesses", jArr (reps4.map (fun r => jNat r.witness))),
      ("w4_all_reports_valid", jBool (reps4.all (isValidDoubleSign0x66 genesis4Witnesses))),
      ("w5_conflict_slash_witnesses", jArr (reps5.map (fun r => jNat r.witness))),
      ("w5_all_reports_valid", jBool (reps5.all (isValidDoubleSign0x66 steady5Witnesses))),
      ("odd_slash_25qed_plus1_bounty", jNat oddBounty),
      ("odd_slash_25qed_plus1_burned", jNat oddBurned)
    ]),
    ("wal_lock_discipline_vector", jObj [
      ("locked_at_r0_h100", jBool walChecks.1),
      ("timeout_nil_resign_rejected", jBool walChecks.2.1),
      ("conflicting_r1_prevote_without_qc_rejected", jBool walChecks.2.2.1),
      ("conflicting_r1_prevote_with_higher_qc_allowed", jBool walChecks.2.2.2)
    ]),
    ("d04_frame_budget_vector", jObj [
      ("max_block_content_bytes", jNat MAX_BLOCK_CONTENT_BYTES),
      ("max_propose_r0_bytes", jNat MAX_PROPOSE_R0_BYTES),
      ("max_repropose_overhead_bytes", jNat MAX_REPROPOSE_OVERHEAD),
      ("max_frame_propose_bytes", jNat MAX_FRAME_PROPOSE_BYTES)
    ]),
    ("rc11_crypto_agility_vector", jObj [
      ("ed25519_pk_bytes", jNat (expectedPkBytes .ed25519)),
      ("ed25519_sig_bytes", jNat (expectedSigBytes .ed25519)),
      ("mldsa44_pk_bytes", jNat (expectedPkBytes .mlDsa44)),
      ("mldsa44_sig_bytes", jNat (expectedSigBytes .mlDsa44)),
      ("first_spend_missing_pk_rejected", jBool (resolveWalletPubKey none none (fun p => p.pkTag == 77) == none)),
      ("cached_spend_none_accepted", jBool (resolveWalletPubKey (some sampleMlDsaPk) none (fun p => p.pkTag == 77) == some sampleMlDsaPk)),
      ("cached_alg_spoof_rejected", jBool (resolveWalletPubKey (some sampleMlDsaPk) (some sampleEdPk) (fun p => p.pkTag == 77) == none))
    ]),
    ("double_sign_cbor_order_vector", jObj [
      ("some_lt_none", jBool (isValidDoubleSign0x66 genesis4Witnesses ⟨1, 1, 0, .prevote, some 0, none, 2⟩)),
      ("none_lt_some", jBool (isValidDoubleSign0x66 genesis4Witnesses ⟨1, 1, 0, .prevote, none, some 0, 2⟩)),
      ("some0_lt_some1", jBool (isValidDoubleSign0x66 genesis4Witnesses ⟨1, 1, 0, .prevote, some 0, some 1, 2⟩)),
      ("some1_lt_some1", jBool (isValidDoubleSign0x66 genesis4Witnesses ⟨1, 1, 0, .prevote, some 1, some 1, 2⟩)),
      ("none_lt_none", jBool (isValidDoubleSign0x66 genesis4Witnesses ⟨1, 1, 0, .prevote, none, none, 2⟩))
    ])
  ] ++ "\n"

end Lemmarium.BftSafety.JsonExport
