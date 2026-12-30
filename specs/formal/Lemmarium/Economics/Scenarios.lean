import Lemmarium.Economics.Invariants

/-!
# Lemmarium Core Module 2 · 黄金回归场景与内核 `rfl` 自检 (`Delta` / `v1.0.0-rc7`)

所有数值严格对齐 `SPEC-01-PROTOCOL.md` 与 `spec-vectors/golden_vectors.json`，
并在 Lean 内核中经 `rfl` 零误差自证。
-/

namespace Lemmarium.Economics.Scenarios

open Lemmarium.Economics

/-- 1. `GOAL_COMMIT` 曲线 A 与单边棘轮核验向量（对齐 `spec-vectors/golden_vectors.json`）。 -/
theorem vec_curve_a_10k_10 :
    calcGoalCommitDeposit (10_000 * LEMMA_PER_QED) MIN_BASE_RATE 10 = 10 * LEMMA_PER_QED := rfl
theorem vec_curve_a_10k_60 :
    calcGoalCommitDeposit (10_000 * LEMMA_PER_QED) MIN_BASE_RATE 60 = 30 * LEMMA_PER_QED := rfl
theorem vec_curve_a_10k_360 :
    calcGoalCommitDeposit (10_000 * LEMMA_PER_QED) MIN_BASE_RATE 360 = 150 * LEMMA_PER_QED := rfl
theorem vec_curve_a_180k_10 :
    calcGoalCommitDeposit (180_000 * LEMMA_PER_QED) MIN_BASE_RATE 10 = 90 * LEMMA_PER_QED := rfl
theorem vec_curve_a_180k_60 :
    calcGoalCommitDeposit (180_000 * LEMMA_PER_QED) MIN_BASE_RATE 60 = 180 * LEMMA_PER_QED := rfl
theorem vec_curve_a_180k_180 :
    calcGoalCommitDeposit (180_000 * LEMMA_PER_QED) MIN_BASE_RATE 180 = 396 * LEMMA_PER_QED := rfl
theorem vec_curve_a_180k_360 :
    calcGoalCommitDeposit (180_000 * LEMMA_PER_QED) MIN_BASE_RATE 360 = 720 * LEMMA_PER_QED := rfl
theorem vec_curve_a_1m_10 :
    calcGoalCommitDeposit (1_000_000 * LEMMA_PER_QED) MIN_BASE_RATE 10 = 500 * LEMMA_PER_QED := rfl
theorem vec_curve_a_1m_60 :
    calcGoalCommitDeposit (1_000_000 * LEMMA_PER_QED) MIN_BASE_RATE 60 = 1_000 * LEMMA_PER_QED := rfl
theorem vec_curve_a_1m_360 :
    calcGoalCommitDeposit (1_000_000 * LEMMA_PER_QED) MIN_BASE_RATE 360 = 4_000 * LEMMA_PER_QED := rfl

/-- 2. 同块 `GOAL_SPONSOR` +500,000 QED 抢跑免疫：阶段 5b 锚定 `S[h-1]=100 QED` 仍精确锁 10 QED！ -/
theorem vec_same_block_sponsor_immune :
    let r := settleGoalCommitPhase5b
      (100 * LEMMA_PER_QED) (500_100 * LEMMA_PER_QED) MIN_BASE_RATE 10
      (10 * LEMMA_PER_QED) (10 * LEMMA_PER_QED) 10_000
      (90 * LEMMA_PER_QED) (10_002_000_000)
    r.accepted = true ∧ r.lockedDeposit = 10 * LEMMA_PER_QED ∧ r.feePaid = 2_000_000 := by
  decide

/-- 3. `1 Epoch` (`α = 1/8`) `ema_base_rate` 在第 1,439 块精确跳升至 `2_125_000` 并清零累加器。 -/
theorem vec_ema_epoch_end_update :
    let st : EmaState := { ema := 1_000_000, epochRateSum := 14_390_000_000, epochRateBlocks := 1439 }
    calcNextEmaBaseRate st 10_000_000 1439 1440 =
      { ema := 2_125_000, epochRateSum := 0, epochRateBlocks := 0 } := rfl

/-- 4. `PROOF_CHALLENGE` 算力挂钩押金与奇数 `DISMISSED` 分账核验。 -/
theorem vec_challenge_bond_300cu_001 :
    calcChallengeBond 300 10_000_000 = 42 * LEMMA_PER_QED := rfl
theorem vec_challenge_bond_300cu_010 :
    calcChallengeBond 300 100_000_000 = 420 * LEMMA_PER_QED := rfl
theorem vec_challenge_dismissed_odd :
    calcDismissedChallengeSplit 10_000_000_001 = (5_000_000_000, 5_000_000_001) := rfl

/-- 5. B 组 `W = 60` 分桶、奇数 `1 lemma` 归 `0x33` 与 Track 2 LIP `100 -> 50 QED` 平滑退还。 -/
theorem vec_bucket_block1_to_1500 :
    bucketMatureBlock 1 1440 60 = 1500 := rfl
theorem vec_bucket_block60_to_1500 :
    bucketMatureBlock 60 1440 60 = 1500 := rfl
theorem vec_bucket_block61_to_1560 :
    bucketMatureBlock 61 1440 60 = 1560 := rfl
theorem vec_credit_odd_lemma_to_0x33 :
    let r := creditNodeReward 0 EARNED_BOND_INITIAL_CAP EARNED_BOND_RATIO_BPS 4_505_625 2 1440 60
    r.toBond = 2_252_812 ∧ r.toQueue = 2_252_813 ∧ r.matureBlock = 1500 := by
  decide

theorem vec_lip_lower_cap_100_to_50 :
    let ns : List BondNodeState := [
      { nodeId := "n0", bond := 100 * LEMMA_PER_QED, unmatured := 2_500_000_000 },
      { nodeId := "n1", bond := 40 * LEMMA_PER_QED, unmatured := 1_000_000_000 }
    ]
    applyLipBondCap ns (50 * LEMMA_PER_QED) =
      .ok ([
        { nodeId := "n0", bond := 50 * LEMMA_PER_QED, unmatured := 52_500_000_000 },
        { nodeId := "n1", bond := 40 * LEMMA_PER_QED, unmatured := 1_000_000_000 }
      ], 50 * LEMMA_PER_QED) := rfl

/-- 6. 混合多事件全局账本轨迹 1-lemma 精确守恒验收样例。 -/
def sampleInitialLedger : LedgerTotals := {
  walletsTotal := 1_000 * LEMMA_PER_QED
  bondsTotal := 200 * LEMMA_PER_QED
  unmaturedTotal := 0
  escrowsTotal := 500_000 * LEMMA_PER_QED
  commitDepositsTotal := 0
  burnedTotal := 0
  archiveDaMinted := 0
}

def sampleMixedEvents : List LedgerEvent := [
  .archiveDaMint 4 EARNED_BOND_INITIAL_CAP EARNED_BOND_RATIO_BPS,
  .proofPass 15 MIN_BASE_RATE 0 12 MIN_BASE_RATE 2,
  .proofReject 10 MIN_BASE_RATE 500_000 8 MIN_BASE_RATE 2,
  .proofResourceLimit 300 MIN_BASE_RATE 0 20 MIN_BASE_RATE,
  .qedTransfer (2 * LEMMA_PER_QED) 10_000,
  .goalSponsor (50 * LEMMA_PER_QED) 15_000,
  .goalCommitAccept (90 * LEMMA_PER_QED) 10_000,
  .goalCommitForfeitToEscrow (90 * LEMMA_PER_QED),
  .challengeDismissed 10_000_000_001,
  .lipLowerCap (50 * LEMMA_PER_QED)
]

theorem vec_sample_trace_conservation :
    let s1 := runLedgerTrace sampleInitialLedger sampleMixedEvents
    s1.conservationSum + sampleInitialLedger.archiveDaMinted =
      sampleInitialLedger.conservationSum + s1.archiveDaMinted :=
  runLedgerTrace_exact_supply_conservation sampleInitialLedger sampleMixedEvents

/-- 7. 通道 B 方案 A 笔数/字节双因子等效负载与反 `ML-DSA-44` 首花撑满块黄金核验。 -/
theorem vec_channel_b_option_a_ed25519_1024 :
    calcNextTransferMultBpsByteAware 10_000 1_024 262_144 1_024 = 10_000 := rfl
theorem vec_channel_b_option_a_exact_2mib :
    calcNextTransferMultBpsByteAware 10_000 1_024 2_097_152 1_024 = 10_000 := rfl
theorem vec_channel_b_option_a_2mib_plus_1b :
    calcNextTransferMultBpsByteAware 10_000 1 2_097_153 1_024 = 11_000 := rfl
theorem vec_channel_b_option_a_mldsa_first_spend_1000 :
    calcChannelBEffectiveLoad 1_000 3_880_000 = 1_895 ∧
    calcNextTransferMultBpsByteAware 10_000 1_000 3_880_000 1_024 = 18_505 ∧
    (calcTransferFeeSplit (calcNextTransferMultBpsByteAware 10_000 1_000 3_880_000 1_024)).totalFee = 3_701_000 := by
  exact ⟨rfl, rfl, rfl⟩
theorem vec_channel_b_option_a_full_4mib_block_content :
    calcChannelBEffectiveLoad 1_000 4_177_920 = 2_040 ∧
    calcNextTransferMultBpsByteAware 10_000 1_000 4_177_920 1_024 = 19_921 := by
  exact ⟨rfl, rfl⟩

end Lemmarium.Economics.Scenarios
