import Lemmarium.Economics.Scenarios

/-!
# Lemmarium Core Module 2 · `Economics` 跨语言黄金向量 JSON 导出器
-/

namespace Lemmarium.Economics.JsonExport

open Lemmarium.Economics
open Lemmarium.Economics.Scenarios

private def jStr (s : String) : String := "\"" ++ s ++ "\""
private def jNat (n : Nat) : String := toString n
private def jBool (b : Bool) : String := if b then "true" else "false"
private def jArr (items : List String) : String := "[" ++ String.intercalate ", " items ++ "]"

private def jObj (indent : String) (fields : List (String × String)) : String :=
  let inner := indent ++ "  "
  "{\n" ++ String.intercalate ",\n" (fields.map fun (k, v) => inner ++ jStr k ++ ": " ++ v) ++ "\n" ++ indent ++ "}"

private def curveACases : List (Nat × Nat × Nat) := [
  (10_000 * LEMMA_PER_QED, MIN_BASE_RATE, 10),
  (10_000 * LEMMA_PER_QED, MIN_BASE_RATE, 60),
  (10_000 * LEMMA_PER_QED, MIN_BASE_RATE, 360),
  (180_000 * LEMMA_PER_QED, MIN_BASE_RATE, 10),
  (180_000 * LEMMA_PER_QED, MIN_BASE_RATE, 60),
  (180_000 * LEMMA_PER_QED, MIN_BASE_RATE, 180),
  (180_000 * LEMMA_PER_QED, MIN_BASE_RATE, 360),
  (1_000_000 * LEMMA_PER_QED, MIN_BASE_RATE, 10),
  (1_000_000 * LEMMA_PER_QED, MIN_BASE_RATE, 60),
  (1_000_000 * LEMMA_PER_QED, MIN_BASE_RATE, 360),
  (10_000 * LEMMA_PER_QED, 5_000_000, 10),
  (10_000 * LEMMA_PER_QED, 5_000_000, 360)
]

private def challengeCases : List (Nat × Nat) := [
  (15, 1_000_000),
  (300, 1_000_000),
  (300, 10_000_000),
  (300, 100_000_000)
]

private def renderLedgerTotals (indent : String) (s : LedgerTotals) : String :=
  jObj indent [
    ("wallets_total", jNat s.walletsTotal),
    ("bonds_total", jNat s.bondsTotal),
    ("unmatured_total", jNat s.unmaturedTotal),
    ("escrows_total", jNat s.escrowsTotal),
    ("commit_deposits_total", jNat s.commitDepositsTotal),
    ("burned_total", jNat s.burnedTotal),
    ("archive_da_minted", jNat s.archiveDaMinted),
    ("conservation_sum", jNat s.conservationSum)
  ]

def renderEconomicsVectorsJson : String :=
  let curveJson := curveACases.map fun (esc, ema, w) =>
    jObj "    " [
      ("prev_escrow_lemma", jNat esc),
      ("ema_base_rate", jNat ema),
      ("window_blocks", jNat w),
      ("ppm", jNat (calcGoalCommitPpm w)),
      ("floor_lemma", jNat (calcGoalCommitFloor ema w)),
      ("required_deposit_lemma", jNat (calcGoalCommitDeposit esc ema w))
    ]
  let chalJson := challengeCases.map fun (cu, ema) =>
    let b := calcChallengeBond cu ema
    let (rev, burn) := calcDismissedChallengeSplit (b + 1)
    jObj "    " [
      ("target_cu", jNat cu),
      ("ema_base_rate", jNat ema),
      ("required_bond_lemma", jNat b),
      ("odd_bond_dismissed_reviewers", jNat rev),
      ("odd_bond_dismissed_burned", jNat burn)
    ]
  let emaEnd := calcNextEmaBaseRate { ema := 1_000_000, epochRateSum := 14_390_000_000, epochRateBlocks := 1439 } 10_000_000 1439 1440
  let oddRoute := creditNodeReward 0 EARNED_BOND_INITIAL_CAP EARNED_BOND_RATIO_BPS 4_505_625 2 1440 60
  let sameBlockCommit := settleGoalCommitPhase5b
    (100 * LEMMA_PER_QED) (500_100 * LEMMA_PER_QED) MIN_BASE_RATE 10
    (10 * LEMMA_PER_QED) (10 * LEMMA_PER_QED) 10_000
    (90 * LEMMA_PER_QED) 10_002_000_000
  let finalLedger := runLedgerTrace sampleInitialLedger sampleMixedEvents
  let chBMldsaMult := calcNextTransferMultBpsByteAware 10_000 1_000 3_880_000 1_024
  let chB4MibMult := calcNextTransferMultBpsByteAware 10_000 1_000 4_177_920 1_024
  jObj "" [
    ("schema_version", jStr "lemmarium-formal-core-2-economics-v1"),
    ("spec_version", jStr "v1.0.0-rc11-delta"),
    ("lean_toolchain", jStr "leanprover/lean4:v4.36.0"),
    ("goal_commit_curve_a", "[\n" ++ String.intercalate ",\n" (curveJson.map ("    " ++ ·)) ++ "\n  ]"),
    ("challenge_bonds", "[\n" ++ String.intercalate ",\n" (chalJson.map ("    " ++ ·)) ++ "\n  ]"),
    ("ema_epoch_end_vector", jObj "  " [
      ("prev_ema", jNat 1_000_000),
      ("block_height", jNat 1439),
      ("blocks_per_epoch", jNat 1440),
      ("next_ema", jNat emaEnd.ema),
      ("next_sum", jNat emaEnd.epochRateSum),
      ("next_blocks", jNat emaEnd.epochRateBlocks)
    ]),
    ("same_block_sponsor_immune_commit", jObj "  " [
      ("pre_block_escrow", jNat (100 * LEMMA_PER_QED)),
      ("live_escrow_after_phase3", jNat (500_100 * LEMMA_PER_QED)),
      ("accepted", jBool sameBlockCommit.accepted),
      ("locked_deposit", jNat sameBlockCommit.lockedDeposit),
      ("fee_paid", jNat sameBlockCommit.feePaid),
      ("new_owner_free_bal", jNat sameBlockCommit.newOwnerFreeBal)
    ]),
    ("b_group_odd_proposer_route", jObj "  " [
      ("amount", jNat 4_505_625),
      ("to_bond", jNat oddRoute.toBond),
      ("to_queue", jNat oddRoute.toQueue),
      ("mature_block", jNat oddRoute.matureBlock)
    ]),
    ("distribute_equal_dust_100_3", jArr ((distributeEqualDust 100 3).map jNat)),
    ("channel_b_option_a_vectors", jObj "  " [
      ("byte_quantum_bytes", jNat 2_048),
      ("ed25519_1024_bytes_256k_mult", jNat (calcNextTransferMultBpsByteAware 10_000 1_024 262_144 1_024)),
      ("exact_2mib_mult", jNat (calcNextTransferMultBpsByteAware 10_000 1_024 2_097_152 1_024)),
      ("two_mib_plus_1b_mult", jNat (calcNextTransferMultBpsByteAware 10_000 1 2_097_153 1_024)),
      ("mldsa_first_spend_1000_u_eff", jNat (calcChannelBEffectiveLoad 1_000 3_880_000)),
      ("mldsa_first_spend_1000_mult", jNat chBMldsaMult),
      ("mldsa_first_spend_1000_fee_lemma", jNat (calcTransferFeeSplit chBMldsaMult).totalFee),
      ("full_4mib_block_content_u_eff", jNat (calcChannelBEffectiveLoad 1_000 4_177_920)),
      ("full_4mib_block_content_mult", jNat chB4MibMult)
    ]),
    ("mixed_trace_conservation", jObj "  " [
      ("initial", renderLedgerTotals "    " sampleInitialLedger),
      ("final", renderLedgerTotals "    " finalLedger)
    ])
  ] ++ "\n"

end Lemmarium.Economics.JsonExport
