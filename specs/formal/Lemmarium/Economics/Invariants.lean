import Lemmarium.Economics.Semantics

/-!
# Lemmarium Core Module 2 · 宏观经济与全账本核心形式化定理（0 `sorry` · 纯内核公理）

机器证明覆盖：
1. 排序余数分配 (`distributeEqualDust`) 精确 1-lemma 守恒与公平上界；
2. 通道 A（PASS / 确定性 REJECT / `reject_kind = 6` 资源超限）、永久存储费、通道 B 转账费精确守恒；
3. EIP-1559 通道 A `base_rate` 永久夹紧于 `[MIN_BASE_RATE, MAX_BASE_RATE]` 与 `+10% / -5%` 步幅钳制；
4. 1-Epoch (`α = 1/8`) `ema_base_rate` 永久 `≥ MIN_BASE_RATE`、Epoch 内不变、单边向上防爆棘轮绝不突破静态底线；
5. `GOAL_COMMIT` 曲线 A 单调性、`S[h-1].escrow` 锚定彻底免疫同块 `GOAL_SPONSOR` 抢跑、滑点保护与精确守恒；
6. `PROOF_CHALLENGE` 算力挂钩押金覆盖 7 人复审 2 倍成本 + 奇数 `DISMISSED` 销毁守恒；
7. B 组 50% 渐进分流（含奇数 `1 lemma` 严格归 `0x33`）、`W = 60` 分桶整除性与不提前解锁、Track 2 LIP `≥ 25 QED` 硬底线与总资产守恒；
8. 全局账本全事件单步与任意多步轨迹的严格 `1 lemma` 供给守恒定理。
-/

namespace Lemmarium.Economics

/-! ## 1. 排序余数分配 (`distributeEqualDust`) 精确守恒 -/

private theorem range_map_const_plus_lt_sum (q r n : Nat) (hr : r ≤ n) :
    ((List.range n).map (fun i => if i < r then q + 1 else q)).sum = n * q + r := by
  induction n generalizing r with
  | zero =>
    have : r = 0 := by omega
    subst this
    simp
  | succ k ih =>
    rw [List.range_succ, List.map_append, List.sum_append]
    simp only [List.map_cons, List.map_nil, List.sum_cons, List.sum_nil, Nat.add_zero]
    by_cases hkr : k < r
    · have hreq : r = k + 1 := by omega
      subst hreq
      have hsub :
          ((List.range k).map (fun i => if i < k + 1 then q + 1 else q)) =
          ((List.range k).map (fun i => if i < k then q + 1 else q)) := by
        apply List.map_congr_left
        intro i hi
        have hik : i < k := List.mem_range.mp hi
        have h1 : i < k + 1 := by omega
        simp [hik, h1]
      rw [hsub, ih k (Nat.le_refl k)]
      simp only [hkr, ↓reduceIte]
      have : (k + 1) * q = k * q + q := Nat.succ_mul k q
      omega
    · have hrk : r ≤ k := by omega
      rw [ih r hrk]
      simp only [hkr, ↓reduceIte]
      have : (k + 1) * q = k * q + q := Nat.succ_mul k q
      omega

theorem distributeEqualDust_length (pool n : Nat) :
    (distributeEqualDust pool n).length = n := by
  unfold distributeEqualDust
  split
  · subst_vars; rfl
  · simp

theorem distributeEqualDust_sum (pool n : Nat) (hn : 0 < n) :
    (distributeEqualDust pool n).sum = pool := by
  unfold distributeEqualDust
  have hne : n ≠ 0 := by omega
  simp only [hne, ↓reduceIte]
  have hlt : pool % n < n := Nat.mod_lt pool hn
  rw [range_map_const_plus_lt_sum (pool / n) (pool % n) n (Nat.le_of_lt hlt)]
  exact Nat.div_add_mod pool n

theorem distributeEqualDust_bounds (pool n : Nat) (x : Nat)
    (hx : x ∈ distributeEqualDust pool n) :
    x = pool / n ∨ x = pool / n + 1 := by
  unfold distributeEqualDust at hx
  split at hx
  · simp at hx
  · simp only [List.mem_map, List.mem_range] at hx
    rcases hx with ⟨i, _, rfl⟩
    by_cases h : i < pool % n
    · right; simp [h]
    · left; simp [h]

/-! ## 2. 通道 A、永久存储费与通道 B 转账费精确守恒 -/

theorem calcFeeBurnSplit_conservation (cu baseRate tip : Nat) (isConfirmed : Bool) :
    (calcFeeBurnSplit cu baseRate tip isConfirmed).burnedBase +
    (calcFeeBurnSplit cu baseRate tip isConfirmed).proposerFee +
    (calcFeeBurnSplit cu baseRate tip isConfirmed).checkerPool =
    (calcFeeBurnSplit cu baseRate tip isConfirmed).billedTotal := by
  unfold calcFeeBurnSplit
  dsimp only
  generalize max 1 cu * baseRate = b
  generalize max 1 cu * tip = t
  cases isConfirmed
  · simp only [Bool.false_eq_true, ↓reduceIte]
    generalize hnb : (b - b / 2 + t) = nb
    have h1 : b / 2 ≤ b := Nat.div_le_self b 2
    have h2 : nb * 5 / 100 ≤ nb := by omega
    omega
  · simp only [↓reduceIte]
    generalize hnb : (b - b / 10 + t) = nb
    have h1 : b / 10 ≤ b := Nat.div_le_self b 10
    have h2 : nb * 5 / 100 ≤ nb := by omega
    omega

theorem calcFeeBurnSplit_pass_positive_burn (cu baseRate tip : Nat)
    (hRate : MIN_BASE_RATE ≤ baseRate) :
    0 < (calcFeeBurnSplit cu baseRate tip true).burnedBase := by
  unfold calcFeeBurnSplit
  dsimp only
  simp only [↓reduceIte]
  have hcu : 1 ≤ max 1 cu := Nat.le_max_left 1 cu
  have hRate' : 1_000_000 ≤ baseRate := hRate
  have hprod : 1_000_000 ≤ max 1 cu * baseRate := by
    calc 1_000_000 = 1 * 1_000_000 := by omega
      _ ≤ max 1 cu * baseRate := Nat.mul_le_mul hcu hRate'
  omega

theorem calcResourceLimitFeeSplit_conservation (cu baseRate tip : Nat) :
    (calcResourceLimitFeeSplit cu baseRate tip).proposerFee +
    (calcResourceLimitFeeSplit cu baseRate tip).burnedComp =
    (calcResourceLimitFeeSplit cu baseRate tip).billedTotal ∧
    (calcResourceLimitFeeSplit cu baseRate tip).checkerPool = 0 := by
  unfold calcResourceLimitFeeSplit
  dsimp only
  exact ⟨by omega, rfl⟩

theorem calcStorageFee_conservation_and_ratchet (kb ema : Nat) :
    (calcStorageFee kb ema).archiveShare + (calcStorageFee kb ema).burnedShare =
      (calcStorageFee kb ema).totalFee ∧
    (calcStorageFee kb ema).archiveShare ≤ (calcStorageFee kb ema).burnedShare ∧
    (calcStorageFee kb ema).burnedShare ≤ (calcStorageFee kb ema).archiveShare + 1 ∧
    STORAGE_FLOOR_PER_KB ≤ (calcStorageFee kb ema).ratePerKb := by
  unfold calcStorageFee
  dsimp only
  refine ⟨by omega, by omega, by omega, Nat.le_max_left _ _⟩

theorem calcTransferFeeSplit_conservation (multBps : Nat) :
    (calcTransferFeeSplit multBps).burned + (calcTransferFeeSplit multBps).proposerFee =
      (calcTransferFeeSplit multBps).totalFee ∧
    TRANSFER_MIN_BASE_FEE ≤ (calcTransferFeeSplit multBps).totalFee := by
  unfold calcTransferFeeSplit TRANSFER_MIN_BASE_FEE TRANSFER_MULT_MIN_BPS
  dsimp only
  have hmult : 10_000 ≤ max 10_000 multBps := Nat.le_max_left 10_000 multBps
  have hmul : 2_000_000 * 10_000 ≤ 2_000_000 * max 10_000 multBps :=
    Nat.mul_le_mul_left 2_000_000 hmult
  have htot : 2_000_000 ≤ 2_000_000 * max 10_000 multBps / 10_000 := by omega
  constructor <;> omega

/-! ## 3. EIP-1559 通道 A `base_rate` 区间不变量与步幅钳制 -/

theorem calcNextBaseRate_bounds (cur used cap : Nat) :
    MIN_BASE_RATE ≤ calcNextBaseRate cur used cap ∧
    calcNextBaseRate cur used cap ≤ MAX_BASE_RATE := by
  unfold calcNextBaseRate
  dsimp only
  have hmin_le_max : MIN_BASE_RATE ≤ MAX_BASE_RATE := by decide
  have hfl_lo : MIN_BASE_RATE ≤ min MAX_BASE_RATE (max MIN_BASE_RATE cur) :=
    Nat.le_min.mpr ⟨hmin_le_max, Nat.le_max_left _ _⟩
  have hfl_hi : min MAX_BASE_RATE (max MIN_BASE_RATE cur) ≤ MAX_BASE_RATE :=
    Nat.min_le_left _ _
  split
  · exact ⟨hfl_lo, hfl_hi⟩
  · split
    · refine ⟨Nat.le_min.mpr ⟨hmin_le_max, Nat.le_trans hfl_lo (Nat.le_add_right _ _)⟩, Nat.min_le_left _ _⟩
    · split
      · split
        · exact ⟨Nat.le_refl _, hmin_le_max⟩
        · exact ⟨Nat.le_max_left _ _, Nat.max_le.mpr ⟨hmin_le_max, Nat.le_trans (Nat.sub_le _ _) hfl_hi⟩⟩
      · exact ⟨hfl_lo, hfl_hi⟩

theorem calcNextBaseRate_up_step_clamped (cur used cap : Nat)
    (hlo : MIN_BASE_RATE ≤ cur) (hhi : cur ≤ MAX_BASE_RATE) :
    calcNextBaseRate cur used cap ≤ cur + cur / 10 := by
  unfold calcNextBaseRate
  dsimp only
  have hclamp : min MAX_BASE_RATE (max MIN_BASE_RATE cur) = cur := by
    rw [Nat.max_eq_right hlo, Nat.min_eq_right hhi]
  rw [hclamp]
  have hstep1 : 1 ≤ cur / 10 := by unfold MIN_BASE_RATE at hlo; omega
  split
  · exact Nat.le_add_right _ _
  · split
    · refine Nat.le_trans (Nat.min_le_right _ _) ?_
      have hmax : max 1 (min (cur * (used - max 1 (cap / 2)) / (max 1 (cap / 2) * 10)) (cur / 10)) ≤ cur / 10 :=
        Nat.max_le.mpr ⟨hstep1, Nat.min_le_right _ _⟩
      exact Nat.add_le_add_left hmax cur
    · split
      · split
        · exact Nat.le_trans hlo (Nat.le_add_right _ _)
        · exact Nat.max_le.mpr ⟨Nat.le_trans hlo (Nat.le_add_right _ _), Nat.le_trans (Nat.sub_le _ _) (Nat.le_add_right _ _)⟩
      · exact Nat.le_add_right _ _

theorem calcNextBaseRate_down_step_clamped (cur used cap : Nat)
    (hlo : MIN_BASE_RATE ≤ cur) (hhi : cur ≤ MAX_BASE_RATE) :
    cur - cur / 20 ≤ calcNextBaseRate cur used cap := by
  unfold calcNextBaseRate
  dsimp only
  have hclamp : min MAX_BASE_RATE (max MIN_BASE_RATE cur) = cur := by
    rw [Nat.max_eq_right hlo, Nat.min_eq_right hhi]
  rw [hclamp]
  have hstep1 : 1 ≤ cur / 20 := by unfold MIN_BASE_RATE at hlo; omega
  split
  · exact Nat.sub_le _ _
  · split
    · exact Nat.le_min.mpr ⟨Nat.le_trans (Nat.sub_le _ _) hhi, Nat.le_trans (Nat.sub_le _ _) (Nat.le_add_right _ _)⟩
    · split
      · split
        · rename_i hle
          exact Nat.le_trans (Nat.sub_le _ _) hle
        · refine Nat.le_trans ?_ (Nat.le_max_right _ _)
          have hmax : max 1 (min (cur * (max 1 (cap / 2) - used) / (max 1 (cap / 2) * 20)) (cur / 20)) ≤ cur / 20 :=
            Nat.max_le.mpr ⟨hstep1, Nat.min_le_right _ _⟩
          exact Nat.sub_le_sub_left hmax cur
      · exact Nat.sub_le _ _

theorem calcNextTransferMultBps_bounds (cur count target : Nat) :
    TRANSFER_MULT_MIN_BPS ≤ calcNextTransferMultBps cur count target ∧
    calcNextTransferMultBps cur count target ≤ TRANSFER_MULT_MAX_BPS := by
  unfold calcNextTransferMultBps
  dsimp only
  have hmin_le_max : TRANSFER_MULT_MIN_BPS ≤ TRANSFER_MULT_MAX_BPS := by decide
  have hlo : TRANSFER_MULT_MIN_BPS ≤ min TRANSFER_MULT_MAX_BPS (max TRANSFER_MULT_MIN_BPS cur) :=
    Nat.le_min.mpr ⟨hmin_le_max, Nat.le_max_left _ _⟩
  have hhi : min TRANSFER_MULT_MAX_BPS (max TRANSFER_MULT_MIN_BPS cur) ≤ TRANSFER_MULT_MAX_BPS :=
    Nat.min_le_left _ _
  split
  · exact ⟨Nat.le_min.mpr ⟨hmin_le_max, Nat.le_trans hlo (Nat.le_add_right _ _)⟩, Nat.min_le_left _ _⟩
  · split
    · refine ⟨Nat.le_max_left _ _, Nat.max_le.mpr ⟨hmin_le_max, ?_⟩⟩
      unfold TRANSFER_MULT_MAX_BPS at hhi ⊢
      omega
    · exact ⟨hlo, hhi⟩

/-- 通道 B 方案 A 等效负载同时严格兜底笔数与字节数（`count ≤ eff ∧ paidCborBytes ≤ eff * 2_048`）。 -/
theorem calcChannelBEffectiveLoad_ge_count_and_bytes (count paidCborBytes : Nat) :
    count ≤ calcChannelBEffectiveLoad count paidCborBytes ∧
    paidCborBytes ≤ calcChannelBEffectiveLoad count paidCborBytes * 2_048 := by
  unfold calcChannelBEffectiveLoad
  refine ⟨Nat.le_max_left _ _, ?_⟩
  have h1 : (paidCborBytes + 2_047) / 2_048 ≤ max count ((paidCborBytes + 2_047) / 2_048) :=
    Nat.le_max_right _ _
  omega

/-- 通道 B 方案 A 字节感知拥堵倍率永久夹紧于 `[10_000, 10_000_000]`。 -/
theorem calcNextTransferMultBpsByteAware_bounds (cur count paidCborBytes target : Nat) :
    TRANSFER_MULT_MIN_BPS ≤ calcNextTransferMultBpsByteAware cur count paidCborBytes target ∧
    calcNextTransferMultBpsByteAware cur count paidCborBytes target ≤ TRANSFER_MULT_MAX_BPS :=
  calcNextTransferMultBps_bounds cur (calcChannelBEffectiveLoad count paidCborBytes) target

/-- 反 `ML-DSA-44` 首花千笔填满 `4 MiB` 块免涨价攻击定理：`1,000` 笔 × `3,880 B = 3.88 MB` 精确触发 `18,505 bps` 涨价！ -/
theorem mldsa_first_spend_block_fill_triggers_surge :
    calcNextTransferMultBpsByteAware TRANSFER_MULT_MIN_BPS 1_000 3_880_000 1_024 = 18_505 ∧
    TRANSFER_MULT_MIN_BPS < calcNextTransferMultBpsByteAware TRANSFER_MULT_MIN_BPS 1_000 3_880_000 1_024 := by
  refine ⟨rfl, ?_⟩
  change 10_000 < 18_505
  omega

/-! ## 4. 1-Epoch (`α = 1/8`) `ema_base_rate` 慢棘轮与单边向上防爆定理 -/

theorem calcNextEmaBaseRate_ge_min (st : EmaState) (blockRate h blocksPerEpoch : Nat) :
    MIN_BASE_RATE ≤ (calcNextEmaBaseRate st blockRate h blocksPerEpoch).ema := by
  unfold calcNextEmaBaseRate
  dsimp only
  split
  · exact Nat.le_max_left _ _
  · exact Nat.le_max_left _ _

theorem calcNextEmaBaseRate_mid_epoch_unchanged
    (st : EmaState) (blockRate h blocksPerEpoch : Nat)
    (hSafe : MIN_BASE_RATE ≤ st.ema)
    (hMid : (h + 1) % max 1 blocksPerEpoch ≠ 0) :
    (calcNextEmaBaseRate st blockRate h blocksPerEpoch).ema = st.ema ∧
    (calcNextEmaBaseRate st blockRate h blocksPerEpoch).epochRateBlocks = st.epochRateBlocks + 1 := by
  unfold calcNextEmaBaseRate
  dsimp only
  simp only [hMid, ↓reduceIte]
  exact ⟨Nat.max_eq_right hSafe, trivial⟩

theorem calcNextEmaBaseRate_epoch_end_resets_accumulators
    (st : EmaState) (blockRate h blocksPerEpoch : Nat)
    (hEnd : (h + 1) % max 1 blocksPerEpoch = 0) :
    (calcNextEmaBaseRate st blockRate h blocksPerEpoch).epochRateSum = 0 ∧
    (calcNextEmaBaseRate st blockRate h blocksPerEpoch).epochRateBlocks = 0 := by
  unfold calcNextEmaBaseRate
  dsimp only
  simp only [hEnd, ↓reduceIte]
  exact ⟨trivial, trivial⟩

/-- 单边向上防爆总定理：即使遇到任意低 `ema`（乃至 `0`），四大参数永不低于各自静态底线。 -/
theorem emaRatchets_never_below_static_floor (ema kb w : Nat) :
    STORAGE_FLOOR_PER_KB ≤ (calcStorageFee kb ema).ratePerKb ∧
    GOAL_MIN_ESCROW_FLOOR ≤ calcMinGoalEscrow ema ∧
    GOAL_DECOMPOSE_FLOOR ≤ calcDecomposeSincerity ema ∧
    GOAL_COMMIT_BASE_FLOOR + (w - GOAL_COMMIT_MIN_W) * GOAL_COMMIT_PER_BLOCK_FLOOR
      ≤ calcGoalCommitFloor ema w := by
  refine ⟨Nat.le_max_left _ _, Nat.le_max_left _ _, Nat.le_max_left _ _, Nat.le_max_left _ _⟩

/-! ## 5. `GOAL_COMMIT` 曲线 A、同块 `GOAL_SPONSOR` 免疫与滑点守恒 -/

theorem calcGoalCommitDeposit_ge_floor (prevEscrow ema w : Nat) :
    calcGoalCommitFloor ema w ≤ calcGoalCommitDeposit prevEscrow ema w := by
  unfold calcGoalCommitDeposit
  exact Nat.le_max_left _ _

theorem calcGoalCommitDeposit_monotone_escrow (e1 e2 ema w : Nat) (hle : e1 ≤ e2) :
    calcGoalCommitDeposit e1 ema w ≤ calcGoalCommitDeposit e2 ema w := by
  unfold calcGoalCommitDeposit
  dsimp only
  have hmul : e1 * calcGoalCommitPpm w ≤ e2 * calcGoalCommitPpm w :=
    Nat.mul_le_mul_right _ hle
  have hdiv : e1 * calcGoalCommitPpm w / PPM_SCALE ≤ e2 * calcGoalCommitPpm w / PPM_SCALE :=
    Nat.div_le_div_right hmul
  omega

theorem calcGoalCommitDeposit_monotone_w (prevEscrow ema w1 w2 : Nat) (hle : w1 ≤ w2) :
    calcGoalCommitDeposit prevEscrow ema w1 ≤ calcGoalCommitDeposit prevEscrow ema w2 := by
  unfold calcGoalCommitDeposit calcGoalCommitFloor calcGoalCommitPpm
  dsimp only
  have hdw : w1 - GOAL_COMMIT_MIN_W ≤ w2 - GOAL_COMMIT_MIN_W := Nat.sub_le_sub_right hle _
  have hf1 :
      GOAL_COMMIT_BASE_FLOOR + (w1 - GOAL_COMMIT_MIN_W) * GOAL_COMMIT_PER_BLOCK_FLOOR ≤
      GOAL_COMMIT_BASE_FLOOR + (w2 - GOAL_COMMIT_MIN_W) * GOAL_COMMIT_PER_BLOCK_FLOOR :=
    Nat.add_le_add_left (Nat.mul_le_mul_right _ hdw) _
  have hf2 :
      (10_000 + (w1 - GOAL_COMMIT_MIN_W) * 400) * ema ≤
      (10_000 + (w2 - GOAL_COMMIT_MIN_W) * 400) * ema :=
    Nat.mul_le_mul_right ema (Nat.add_le_add_left (Nat.mul_le_mul_right _ hdw) _)
  have hfloor :
      max (GOAL_COMMIT_BASE_FLOOR + (w1 - GOAL_COMMIT_MIN_W) * GOAL_COMMIT_PER_BLOCK_FLOOR)
          ((10_000 + (w1 - GOAL_COMMIT_MIN_W) * 400) * ema) ≤
      max (GOAL_COMMIT_BASE_FLOOR + (w2 - GOAL_COMMIT_MIN_W) * GOAL_COMMIT_PER_BLOCK_FLOOR)
          ((10_000 + (w2 - GOAL_COMMIT_MIN_W) * 400) * ema) :=
    Nat.max_le.mpr ⟨Nat.le_trans hf1 (Nat.le_max_left _ _), Nat.le_trans hf2 (Nat.le_max_right _ _)⟩
  have hppm_raw :
      GOAL_COMMIT_BASE_PPM + (w1 - GOAL_COMMIT_MIN_W) * GOAL_COMMIT_PER_BLOCK_PPM ≤
      GOAL_COMMIT_BASE_PPM + (w2 - GOAL_COMMIT_MIN_W) * GOAL_COMMIT_PER_BLOCK_PPM :=
    Nat.add_le_add_left (Nat.mul_le_mul_right GOAL_COMMIT_PER_BLOCK_PPM hdw) GOAL_COMMIT_BASE_PPM
  have hppm :
      min PPM_SCALE (GOAL_COMMIT_BASE_PPM + (w1 - GOAL_COMMIT_MIN_W) * GOAL_COMMIT_PER_BLOCK_PPM) ≤
      min PPM_SCALE (GOAL_COMMIT_BASE_PPM + (w2 - GOAL_COMMIT_MIN_W) * GOAL_COMMIT_PER_BLOCK_PPM) :=
    Nat.le_min.mpr ⟨Nat.min_le_left _ _, Nat.le_trans (Nat.min_le_right _ _) hppm_raw⟩
  have hesc :
      prevEscrow * min PPM_SCALE (GOAL_COMMIT_BASE_PPM + (w1 - GOAL_COMMIT_MIN_W) * GOAL_COMMIT_PER_BLOCK_PPM) / PPM_SCALE ≤
      prevEscrow * min PPM_SCALE (GOAL_COMMIT_BASE_PPM + (w2 - GOAL_COMMIT_MIN_W) * GOAL_COMMIT_PER_BLOCK_PPM) / PPM_SCALE :=
    Nat.div_le_div_right (Nat.mul_le_mul_left prevEscrow hppm)
  exact Nat.max_le.mpr ⟨Nat.le_trans hfloor (Nat.le_max_left _ _), Nat.le_trans hesc (Nat.le_max_right _ _)⟩

/-- 核心反抢跑定理：阶段 5b 锚定 `S[h-1].escrow`，对同块阶段 3 任意巨额 `GOAL_SPONSOR` 完全免疫！ -/
theorem settleGoalCommitPhase5b_immune_to_same_block_sponsor
    (preBlockEscrow liveEscrow1 liveEscrow2 preBlockEma w maxDeposit maxFee multBps freeBal reservedFree : Nat) :
    settleGoalCommitPhase5b preBlockEscrow liveEscrow1 preBlockEma w maxDeposit maxFee multBps freeBal reservedFree =
    settleGoalCommitPhase5b preBlockEscrow liveEscrow2 preBlockEma w maxDeposit maxFee multBps freeBal reservedFree := by
  rfl

/-- `GOAL_COMMIT` 滑点上限与精确 1-lemma 资金守恒定理。 -/
theorem settleGoalCommitPhase5b_slippage_and_conservation
    (preBlockEscrow liveEscrow preBlockEma w maxDeposit maxFee multBps freeBal reservedFree : Nat) :
    ∀ res, res = settleGoalCommitPhase5b preBlockEscrow liveEscrow preBlockEma w maxDeposit maxFee multBps freeBal reservedFree →
    res.newOwnerFreeBal + res.lockedDeposit + res.feeBurned + res.feeProposer = freeBal + reservedFree ∧
    (res.accepted = true → res.lockedDeposit = res.requiredDeposit ∧ res.lockedDeposit ≤ maxDeposit ∧ res.feePaid ≤ maxFee) ∧
    (res.accepted = false → res.lockedDeposit = 0 ∧ res.feePaid = 0 ∧ res.newOwnerFreeBal = freeBal + reservedFree) := by
  intro res hres
  have hfee := (calcTransferFeeSplit_conservation multBps).1
  unfold settleGoalCommitPhase5b at hres
  dsimp only at hres
  split at hres
  · rename_i hcond
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hcond
    rcases hcond with ⟨⟨hdep, hmf⟩, hbal⟩
    subst hres
    dsimp only
    refine ⟨by omega, (fun _ => ⟨rfl, hdep, hmf⟩), (fun h => nomatch h)⟩
  · subst hres
    dsimp only
    refine ⟨by omega, (fun h => nomatch h), (fun _ => ⟨rfl, rfl, rfl⟩)⟩

/-! ## 6. `PROOF_CHALLENGE` 算力挂钩押金与 `DISMISSED` 奇数销毁守恒 -/

theorem calcChallengeBond_spec (targetCu ema : Nat) :
    CHALLENGE_BOND_FLOOR ≤ calcChallengeBond targetCu ema ∧
    CHALLENGE_CU_MULT * max 1 targetCu * ema ≤ calcChallengeBond targetCu ema := by
  unfold calcChallengeBond
  exact ⟨Nat.le_max_left _ _, Nat.le_max_right _ _⟩

theorem calcDismissedChallengeSplit_conservation (bond : Nat) :
    (calcDismissedChallengeSplit bond).1 + (calcDismissedChallengeSplit bond).2 = bond ∧
    (calcDismissedChallengeSplit bond).1 ≤ (calcDismissedChallengeSplit bond).2 ∧
    (calcDismissedChallengeSplit bond).2 ≤ (calcDismissedChallengeSplit bond).1 + 1 := by
  unfold calcDismissedChallengeSplit
  dsimp only
  omega

/-! ## 7. B 组 50% 渐进分流、`W = 60` 分桶与 Track 2 LIP `≥ 25 QED` 调仓 -/

theorem bucketMatureBlock_spec (h d w : Nat) (hw : 0 < w) :
    h + d ≤ bucketMatureBlock h d w ∧
    bucketMatureBlock h d w < h + d + w ∧
    w ∣ bucketMatureBlock h d w := by
  unfold bucketMatureBlock
  have hne : w ≠ 0 := by omega
  simp only [hne, ↓reduceIte]
  have hdiv := Nat.div_add_mod (h + d + w - 1) w
  have hmod : (h + d + w - 1) % w < w := Nat.mod_lt _ hw
  refine ⟨?_, ?_, Nat.dvd_mul_left w _⟩
  · have : (h + d + w - 1) / w * w = w * ((h + d + w - 1) / w) := Nat.mul_comm _ _
    omega
  · have : (h + d + w - 1) / w * w = w * ((h + d + w - 1) / w) := Nat.mul_comm _ _
    omega

theorem creditNodeReward_conservation_and_cap (bond cap ratioBps amount h d w : Nat) :
    (creditNodeReward bond cap ratioBps amount h d w).toBond +
    (creditNodeReward bond cap ratioBps amount h d w).toQueue = amount ∧
    (creditNodeReward bond cap ratioBps amount h d w).newBond ≤ max bond cap := by
  unfold creditNodeReward
  dsimp only
  have hm : amount * min 10_000 ratioBps ≤ amount * 10_000 :=
    Nat.mul_le_mul_left amount (Nat.min_le_left 10_000 ratioBps)
  have hdes : amount * min 10_000 ratioBps / 10_000 ≤ amount := by omega
  constructor <;> omega

/-- 奇数 `1 lemma` 归 `0x33` 定理：在 `ratioBps = 5_000` (50%) 时，`toBond ≤ toQueue` 恒成立！ -/
theorem creditNodeReward_50pct_odd_to_0x33 (bond cap amount h d w : Nat) :
    (creditNodeReward bond cap EARNED_BOND_RATIO_BPS amount h d w).toBond ≤
    (creditNodeReward bond cap EARNED_BOND_RATIO_BPS amount h d w).toQueue := by
  unfold creditNodeReward EARNED_BOND_RATIO_BPS
  dsimp only
  have hmin : min 10_000 5_000 = 5_000 := by decide
  rw [hmin]
  omega

theorem applyLipBondCap_rejects_below_25_QED (nodes : List BondNodeState) (newCap : Nat)
    (hlt : newCap < MIN_EARNED_BOND_FLOOR) :
    applyLipBondCap nodes newCap = .error "400_IMMUTABLE_FLOOR_VIOLATION" := by
  simp only [applyLipBondCap, hlt, ↓reduceIte]

def totalBonds (nodes : List BondNodeState) : Nat :=
  (nodes.map (·.bond)).sum

def totalUnmatured (nodes : List BondNodeState) : Nat :=
  (nodes.map (·.unmatured)).sum

private theorem applyLipBondCap_list_inv (nodes : List BondNodeState) (newCap : Nat) :
    let updated := nodes.map fun n =>
      if n.bond > newCap then
        let excess := n.bond - newCap
        ({ n with bond := newCap, unmatured := n.unmatured + excess }, excess)
      else (n, 0)
    totalBonds (updated.map Prod.fst) + (updated.map Prod.snd).sum = totalBonds nodes ∧
    totalUnmatured (updated.map Prod.fst) = totalUnmatured nodes + (updated.map Prod.snd).sum ∧
    (∀ n ∈ updated.map Prod.fst, n.bond ≤ newCap) := by
  induction nodes with
  | nil =>
    simp [totalBonds, totalUnmatured]
  | cons hd tl ih =>
    dsimp only at ih ⊢
    rcases ih with ⟨hb, hu, hcap⟩
    simp only [List.map_cons, List.sum_cons, totalBonds, totalUnmatured] at hb hu hcap ⊢
    by_cases hgt : hd.bond > newCap
    · simp only [hgt, ↓reduceIte, List.mem_cons]
      refine ⟨by omega, by omega, ?_⟩
      intro n hn
      rcases hn with rfl | hmem
      · exact Nat.le_refl newCap
      · exact hcap n hmem
    · simp only [hgt, ↓reduceIte, List.mem_cons]
      refine ⟨by omega, by omega, ?_⟩
      intro n hn
      rcases hn with rfl | hmem
      · omega
      · exact hcap n hmem

/-- Track 2 LIP 调仓守恒与上界总定理：合法新底仓（`≥ 25 QED`）必满足每节点 `bond ≤ newCap` 且 `Σ bond + Σ unmatured` 逐 `1 lemma` 严格守恒！ -/
theorem applyLipBondCap_conservation_and_cap (nodes : List BondNodeState) (newCap : Nat)
    (hFloor : MIN_EARNED_BOND_FLOOR ≤ newCap) :
    ∃ newNodes totalExcess,
      applyLipBondCap nodes newCap = .ok (newNodes, totalExcess) ∧
      totalBonds newNodes + totalUnmatured newNodes = totalBonds nodes + totalUnmatured nodes ∧
      (∀ n ∈ newNodes, n.bond ≤ newCap) := by
  have hnotlt : ¬ newCap < MIN_EARNED_BOND_FLOOR := by omega
  simp only [applyLipBondCap, hnotlt, ↓reduceIte]
  have hinv := applyLipBondCap_list_inv nodes newCap
  dsimp only at hinv
  rcases hinv with ⟨hb, hu, hcap⟩
  refine ⟨_, _, rfl, by omega, hcap⟩

/-! ## 8. 全局账本单步与任意多步轨迹的严格 1-lemma 供给守恒总定理 -/

theorem stepLedger_exact_supply_conservation (s : LedgerTotals) (ev : LedgerEvent) :
    (stepLedger s ev).conservationSum + s.archiveDaMinted =
    s.conservationSum + (stepLedger s ev).archiveDaMinted := by
  generalize hs' : stepLedger s ev = s'
  cases ev with
  | proofPass cu baseRate tip kb ema checkerCount =>
    have hc := calcFeeBurnSplit_conservation cu baseRate tip true
    have hs := (calcStorageFee_conservation_and_ratchet kb ema).1
    unfold stepLedger at hs'; dsimp only at hs'
    split at hs' <;> subst hs' <;> unfold LedgerTotals.conservationSum LedgerTotals.totalHeld <;> dsimp only <;> omega
  | proofReject cu baseRate tip kb ema checkerCount =>
    have hc := calcFeeBurnSplit_conservation cu baseRate tip false
    have hs := (calcStorageFee_conservation_and_ratchet kb ema).1
    unfold stepLedger at hs'; dsimp only at hs'
    split at hs' <;> subst hs' <;> unfold LedgerTotals.conservationSum LedgerTotals.totalHeld <;> dsimp only <;> omega
  | proofResourceLimit cu baseRate tip kb ema =>
    have hc := (calcResourceLimitFeeSplit_conservation cu baseRate tip).1
    have hs := (calcStorageFee_conservation_and_ratchet kb ema).1
    unfold stepLedger at hs'; dsimp only at hs'
    split at hs' <;> subst hs' <;> unfold LedgerTotals.conservationSum LedgerTotals.totalHeld <;> dsimp only <;> omega
  | qedTransfer amount multBps =>
    have hf := (calcTransferFeeSplit_conservation multBps).1
    unfold stepLedger at hs'; dsimp only at hs'
    split at hs' <;> subst hs' <;> unfold LedgerTotals.conservationSum LedgerTotals.totalHeld <;> dsimp only <;> omega
  | goalSponsor amount multBps =>
    have hf := (calcTransferFeeSplit_conservation multBps).1
    unfold stepLedger at hs'; dsimp only at hs'
    split at hs' <;> subst hs' <;> unfold LedgerTotals.conservationSum LedgerTotals.totalHeld <;> dsimp only <;> omega
  | goalCommitAccept reqDep multBps =>
    have hf := (calcTransferFeeSplit_conservation multBps).1
    unfold stepLedger at hs'; dsimp only at hs'
    split at hs' <;> subst hs' <;> unfold LedgerTotals.conservationSum LedgerTotals.totalHeld <;> dsimp only <;> omega
  | goalCommitRefund dep =>
    unfold stepLedger at hs'; dsimp only at hs'
    split at hs' <;> subst hs' <;> unfold LedgerTotals.conservationSum LedgerTotals.totalHeld <;> dsimp only <;> omega
  | goalCommitForfeitToEscrow dep =>
    unfold stepLedger at hs'; dsimp only at hs'
    split at hs' <;> subst hs' <;> unfold LedgerTotals.conservationSum LedgerTotals.totalHeld <;> dsimp only <;> omega
  | challengeDismissed bond =>
    have hd := (calcDismissedChallengeSplit_conservation bond).1
    unfold stepLedger at hs'; dsimp only at hs'
    split at hs' <;> subst hs' <;> unfold LedgerTotals.conservationSum LedgerTotals.totalHeld <;> dsimp only <;> omega
  | archiveDaMint activeArchives bondCap ratioBps =>
    have hr := (creditNodeReward_conservation_and_cap 0 bondCap ratioBps EPOCH_ARCHIVE_DA_BASE 1 WARMUP_BLOCKS_D REWARD_BUCKET_W).1
    unfold stepLedger at hs'; dsimp only at hs'
    split at hs' <;> subst hs' <;> unfold LedgerTotals.conservationSum LedgerTotals.totalHeld <;> dsimp only <;> omega
  | lipLowerCap excessMoved =>
    unfold stepLedger at hs'; dsimp only at hs'
    split at hs' <;> subst hs' <;> unfold LedgerTotals.conservationSum LedgerTotals.totalHeld <;> dsimp only <;> omega

theorem runLedgerTrace_exact_supply_conservation (s : LedgerTotals) (evs : List LedgerEvent) :
    (runLedgerTrace s evs).conservationSum + s.archiveDaMinted =
    s.conservationSum + (runLedgerTrace s evs).archiveDaMinted := by
  induction evs generalizing s with
  | nil => simp [runLedgerTrace]
  | cons ev rest ih =>
    simp only [runLedgerTrace, List.foldl_cons]
    have h1 := stepLedger_exact_supply_conservation s ev
    have h2 := ih (stepLedger s ev)
    unfold runLedgerTrace at h2
    omega

end Lemmarium.Economics
