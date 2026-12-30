import Lemmarium.GoalSettlement.Semantics

/-!
# Lemmarium Core Module 3 · 目标 DAG 结算核心形式化定理（0 `sorry` · 纯内核公理）

机器证明覆盖：
1. `distributeProportional` 任意正总权重下的精确 1-lemma 整数分账守恒（含 `dust ≤ weights.length` 定理）；
2. 模式二逐节点 100% 封顶递归跨路线补偿 (`evalDemand_le_scale`、`disburseDemand_exact_sum`、`compensateCrossRoute_exact_partition`)；
3. 胜出拆题路线自顶向下逐层精确守恒 (`disburseRouteLevel_exact_sum`)；
4. `C02-A` 统一候选优先级严格全序、同块 `Direct < Route < Commit` 禁蛙跳、早承诺阻塞晚候选、以及任意列表置换不变性 (`pickWinningCandidate_perm`)；
5. `A02` 改良方案 A+：`DEAD` 路线在取消/放款/吊销全路径下的严格不可逆单调性、冷静期冻结-未付取消无损回滚与放款归并 1-lemma 托管池守恒；
6. `A03` 方案 A：自底向上 `(depth DESC, goalId ASC)` 严格全序且任意子目标必先于父目标结算。
-/

namespace Lemmarium.GoalSettlement

/-! ## 1. 任意正权重整数余数分账 (`distributeProportional`) 精确 1-lemma 守恒 -/

private def posWeightCount : List Nat → Nat
  | [] => 0
  | w :: ws => (if w = 0 then 0 else 1) + posWeightCount ws

private theorem addDustPositive_length (xs ws : List Nat) (d : Nat) (h : xs.length = ws.length) :
    (addDustPositive xs ws d).length = xs.length := by
  induction xs generalizing ws d with
  | nil => simp [addDustPositive]
  | cons x rest ih =>
    cases ws with
    | nil => simp at h
    | cons w wrest =>
      simp only [List.length_cons] at h
      simp only [addDustPositive]
      split
      · simp [ih wrest d (by omega)]
      · split <;> simp [ih wrest _ (by omega)]

private theorem addDustPositive_sum (xs ws : List Nat) (d : Nat)
    (hlen : xs.length = ws.length) (hd : d ≤ posWeightCount ws) :
    (addDustPositive xs ws d).sum = xs.sum + d := by
  induction xs generalizing ws d with
  | nil =>
    cases ws with
    | nil =>
      simp [posWeightCount] at hd
      subst hd
      simp [addDustPositive]
    | cons _ _ => simp at hlen
  | cons x rest ih =>
    cases ws with
    | nil => simp at hlen
    | cons w wrest =>
      simp only [List.length_cons] at hlen
      simp only [addDustPositive, posWeightCount] at hd ⊢
      by_cases hw0 : w = 0
      · simp only [hw0, ↓reduceIte, Nat.zero_add, List.sum_cons] at hd ⊢
        rw [ih wrest d (by omega) hd]
        omega
      · simp only [hw0, ↓reduceIte] at hd ⊢
        by_cases hd0 : d = 0
        · simp only [hd0, ↓reduceIte, List.sum_cons]
          rw [ih wrest 0 (by omega) (Nat.zero_le _)]
          omega
        · simp only [hd0, ↓reduceIte, List.sum_cons]
          rw [ih wrest (d - 1) (by omega) (by omega)]
          omega

private theorem map_mul_sum (slice : Nat) (ws : List Nat) :
    (ws.map (fun w => slice * w)).sum = slice * ws.sum := by
  induction ws with
  | nil => simp
  | cons w rest ih =>
    simp only [List.map_cons, List.sum_cons, ih, Nat.mul_add]

private theorem sum_div_mul_le (xs : List Nat) (m : Nat) :
    (xs.map (· / m)).sum * m ≤ xs.sum := by
  induction xs with
  | nil => simp
  | cons x rest ih =>
    simp only [List.map_cons, List.sum_cons]
    have h1 : (x / m) * m ≤ x := Nat.div_mul_le_self x m
    have hadd : (x / m + (rest.map (· / m)).sum) * m = (x / m) * m + (rest.map (· / m)).sum * m :=
      Nat.add_mul _ _ _
    omega

private theorem map_slice_mul_upper (slice m : Nat) (hm : 0 < m) :
    ∀ (ws : List Nat),
      slice * ws.sum ≤ ((ws.map (fun w => (slice * w) / m)).sum + posWeightCount ws) * m
  | [] => by simp [posWeightCount]
  | w :: rest => by
    have ih := map_slice_mul_upper slice m hm rest
    simp only [List.sum_cons, List.map_cons, posWeightCount, Nat.mul_add]
    by_cases hw0 : w = 0
    · simp only [hw0, Nat.mul_zero, Nat.zero_div, ↓reduceIte, Nat.zero_add]
      exact ih
    · simp only [hw0, ↓reduceIte]
      have hdiv := Nat.div_add_mod (slice * w) m
      have hmod : (slice * w) % m < m := Nat.mod_lt _ hm
      have h1 : slice * w ≤ ((slice * w) / m) * m + m := by
        have hc : m * ((slice * w) / m) = ((slice * w) / m) * m := Nat.mul_comm _ _
        omega
      have hmul_rhs :
          ((slice * w) / m + (rest.map (fun w => (slice * w) / m)).sum + (1 + posWeightCount rest)) * m =
          (((slice * w) / m) * m + m) + ((rest.map (fun w => (slice * w) / m)).sum + posWeightCount rest) * m := by
        rw [Nat.add_mul, Nat.add_mul, Nat.add_mul, Nat.add_mul, Nat.one_mul]
        omega
      omega

theorem distributeProportional_length (slice : Nat) (weights : List Nat) :
    (distributeProportional slice weights).length = weights.length := by
  unfold distributeProportional
  dsimp only
  split
  · simp
  · rw [addDustPositive_length] <;> simp

private theorem sum_map_zero {α : Type} (xs : List α) : (xs.map (fun _ => 0)).sum = 0 := by
  induction xs with
  | nil => simp
  | cons _ tl ih => simp [ih]

private theorem map_snd_zip_eq {α β : Type} (xs : List α) (ys : List β) (h : xs.length = ys.length) :
    (xs.zip ys).map Prod.snd = ys := by
  induction xs generalizing ys with
  | nil =>
    cases ys with
    | nil => rfl
    | cons _ _ => simp at h
  | cons _ xt ih =>
    cases ys with
    | nil => simp at h
    | cons _ yt =>
      simp only [List.length_cons] at h
      simp [List.zip_cons_cons, ih yt (by omega)]

/-- 核心整数分账守恒定理：只要权重和 `> 0`，向下取整加仅正权重槽顺序 `+1` 余数必精确吸收 100% 尾差（`Σ shares = slice`）。 -/
theorem distributeProportional_sum (slice : Nat) (weights : List Nat) (hw : 0 < weights.sum) :
    (distributeProportional slice weights).sum = slice := by
  unfold distributeProportional
  dsimp only
  have hne : weights.sum ≠ 0 := by omega
  by_cases hs : slice = 0
  · subst hs
    simp only [Bool.or_eq_true, decide_eq_true_eq, or_true, ↓reduceIte]
    exact sum_map_zero weights
  · have hcond : (decide (weights.sum = 0) || decide (slice = 0)) = false := by
      simp [hne, hs]
    simp only [hcond, Bool.false_eq_true, ↓reduceIte]
    let xs := weights.map (fun w => slice * w)
    have hxs_sum : xs.sum = slice * weights.sum := map_mul_sum slice weights
    have hbase_eq : weights.map (fun w => slice * w / weights.sum) = xs.map (· / weights.sum) := by
      simp [xs, List.map_map, Function.comp_def]
    have hle1 : (xs.map (· / weights.sum)).sum * weights.sum ≤ slice * weights.sum := by
      rw [← hxs_sum]
      exact sum_div_mul_le xs weights.sum
    have hbase_le : (weights.map (fun w => slice * w / weights.sum)).sum ≤ slice := by
      rw [hbase_eq]
      exact Nat.le_of_mul_le_mul_right hle1 hw
    have hle2 := map_slice_mul_upper slice weights.sum hw weights
    have hslice_le : slice ≤ (weights.map (fun w => slice * w / weights.sum)).sum + posWeightCount weights :=
      Nat.le_of_mul_le_mul_right hle2 hw
    have hdust_le : slice - (weights.map (fun w => slice * w / weights.sum)).sum ≤ posWeightCount weights := by omega
    rw [addDustPositive_sum _ weights _ (by simp) hdust_le]
    omega

/-- 胜出拆题路线自顶向下单层精确 1-lemma 守恒定理。 -/
theorem disburseRouteLevel_exact_sum (pool : Nat) (slots : List (String × Nat))
    (hw : 0 < (slots.map Prod.snd).sum) :
    ((disburseRouteLevel pool slots).map Prod.snd).sum = pool := by
  unfold disburseRouteLevel
  dsimp only
  have hlen : (slots.map Prod.fst).length = (distributeProportional pool (slots.map Prod.snd)).length := by
    rw [List.length_map, distributeProportional_length, List.length_map]
  rw [map_snd_zip_eq _ _ hlen]
  exact distributeProportional_sum pool (slots.map Prod.snd) hw

/-! ## 2. 模式二逐节点 100% 封顶递归跨路线补偿 (`SCALE = 10^12`) 精确守恒 -/

/-- 自相似逐节点 100% 封顶定理：任意深度、任意重叠权重的子树，`evalDemand ≤ 10^12` 恒成立！ -/
theorem evalDemand_le_scale (t : DemandNode) :
    evalDemand t ≤ CROSS_ROUTE_SCALE := by
  cases t with
  | whole _ => exact Nat.le_refl _
  | branch _ _ => exact Nat.min_le_left _ _

private theorem branchBaseSum_mul_le (slice totalW : Nat) (cs : List (ClaimId × Nat × DemandNode)) :
    branchBaseSum slice totalW cs * totalW ≤ slice * evalChildrenRaw cs := by
  induction cs with
  | nil => simp [branchBaseSum, evalChildrenRaw]
  | cons hd tl ih =>
    rcases hd with ⟨cid, wBps, child⟩
    simp only [branchBaseSum, evalChildrenRaw, Nat.add_mul, Nat.mul_add]
    have h1 : (slice * ((wBps * evalDemand child) / BPS_SCALE) / totalW) * totalW ≤
        slice * ((wBps * evalDemand child) / BPS_SCALE) :=
      Nat.div_mul_le_self _ _
    omega

private theorem branchBaseSum_upper (slice totalW : Nat) (ht : 0 < totalW)
    (cs : List (ClaimId × Nat × DemandNode)) :
    slice * evalChildrenRaw cs ≤ (branchBaseSum slice totalW cs + branchPosCount cs) * totalW := by
  induction cs with
  | nil => simp [branchBaseSum, evalChildrenRaw, branchPosCount]
  | cons hd tl ih =>
    rcases hd with ⟨cid, wBps, child⟩
    simp only [branchBaseSum, evalChildrenRaw, branchPosCount]
    generalize (wBps * evalDemand child) / BPS_SCALE = eff
    by_cases h0 : eff = 0
    · simp only [h0, Nat.mul_zero, Nat.zero_div, Nat.zero_add]
      have hfalse : ¬ (0 > 0) := by omega
      simp only [hfalse, ↓reduceIte, Nat.zero_add]
      exact ih
    · have hpos : eff > 0 := by omega
      simp only [hpos, ↓reduceIte]
      have hdiv := Nat.div_add_mod (slice * eff) totalW
      have hmod : (slice * eff) % totalW < totalW := Nat.mod_lt _ ht
      have h1 : slice * eff ≤ (slice * eff / totalW) * totalW + totalW := by
        have hc : totalW * (slice * eff / totalW) = (slice * eff / totalW) * totalW := Nat.mul_comm _ _
        omega
      have hmul_lhs : slice * (eff + evalChildrenRaw tl) = slice * eff + slice * evalChildrenRaw tl :=
        Nat.mul_add _ _ _
      have hmul_rhs :
          (slice * eff / totalW + branchBaseSum slice totalW tl + (1 + branchPosCount tl)) * totalW =
          ((slice * eff / totalW) * totalW + totalW) + (branchBaseSum slice totalW tl + branchPosCount tl) * totalW := by
        rw [Nat.add_mul, Nat.add_mul, Nat.add_mul, Nat.add_mul, Nat.one_mul]
        omega
      rw [hmul_lhs, hmul_rhs]
      omega

mutual
  /-- 模式二递归清偿精确 1-lemma 守恒定理：对任意需求为正的任意深度子树，清偿明细之和严格等于分配预算 `slice`！ -/
  theorem disburseDemand_exact_sum (t : DemandNode) (slice : Nat) (hpos : 0 < evalDemand t) :
      ((disburseDemand t slice).map Prod.snd).sum = slice := by
    cases t with
    | whole gid =>
      unfold disburseDemand
      by_cases hs : slice = 0
      · simp [hs]
      · simp [hs]
    | branch gid cs =>
      unfold disburseDemand
      by_cases hs : slice = 0
      · simp [hs]
      · simp only [hs, ↓reduceIte]
        have hraw_pos : 0 < evalChildrenRaw cs := by
          unfold evalDemand at hpos
          omega
        have hraw_ne : evalChildrenRaw cs ≠ 0 := by omega
        simp only [hraw_ne, ↓reduceIte]
        have hle1 : branchBaseSum slice (evalChildrenRaw cs) cs * evalChildrenRaw cs ≤
            slice * evalChildrenRaw cs :=
          branchBaseSum_mul_le slice (evalChildrenRaw cs) cs
        have hbase_le : branchBaseSum slice (evalChildrenRaw cs) cs ≤ slice :=
          Nat.le_of_mul_le_mul_right hle1 hraw_pos
        have hle2 : slice * evalChildrenRaw cs ≤
            (branchBaseSum slice (evalChildrenRaw cs) cs + branchPosCount cs) * evalChildrenRaw cs :=
          branchBaseSum_upper slice (evalChildrenRaw cs) hraw_pos cs
        have hslice_le : slice ≤ branchBaseSum slice (evalChildrenRaw cs) cs + branchPosCount cs :=
          Nat.le_of_mul_le_mul_right hle2 hraw_pos
        have hdust_le : slice - branchBaseSum slice (evalChildrenRaw cs) cs ≤ branchPosCount cs := by omega
        rw [disburseBranchChildren_exact_sum cs slice (evalChildrenRaw cs)
              (slice - branchBaseSum slice (evalChildrenRaw cs) cs) hdust_le]
        omega

  theorem disburseBranchChildren_exact_sum
      (cs : List (ClaimId × Nat × DemandNode)) (slice totalW dust : Nat)
      (hdust : dust ≤ branchPosCount cs) :
      ((disburseBranchChildren cs slice totalW dust).map Prod.snd).sum =
        branchBaseSum slice totalW cs + dust := by
    cases cs with
    | nil =>
      simp only [branchPosCount] at hdust
      have h0 : dust = 0 := by omega
      subst h0
      simp [disburseBranchChildren, branchBaseSum]
    | cons hd tl =>
      rcases hd with ⟨cid, wBps, child⟩
      simp only [disburseBranchChildren, branchBaseSum, branchPosCount] at hdust ⊢
      by_cases heff : (wBps * evalDemand child) / BPS_SCALE = 0
      · simp only [heff, ↓reduceIte, Nat.mul_zero, Nat.zero_div, Nat.zero_add]
        simp only [heff] at hdust
        have hfalse : ¬ (0 > 0) := by omega
        simp only [hfalse, ↓reduceIte, Nat.zero_add] at hdust
        exact disburseBranchChildren_exact_sum tl slice totalW dust hdust
      · have hpos_eff : (wBps * evalDemand child) / BPS_SCALE > 0 := Nat.pos_of_ne_zero heff
        simp only [heff, ↓reduceIte]
        simp only [hpos_eff, ↓reduceIte] at hdust
        have hcpos : 0 < evalDemand child := by
          cases hce : evalDemand child with
          | zero => rw [hce, Nat.mul_zero, Nat.zero_div] at hpos_eff; omega
          | succ _ => exact Nat.succ_pos _
        simp only [List.map_append, List.sum_append]
        rw [disburseDemand_exact_sum child _ hcpos]
        have hdust' : dust - 1 ≤ branchPosCount tl := by omega
        rw [disburseBranchChildren_exact_sum tl slice totalW (dust - 1) hdust']
        by_cases hd0 : dust > 0
        · simp only [hd0, ↓reduceIte]; omega
        · simp only [hd0, ↓reduceIte]; omega
end

/-- 跨路线总清算核心安全定理：
1. 跨路线清偿总额永不超过目标总池 100% (`paid ≤ totalPool`)；
2. 跨路线清偿总额 + 胜出者余款严格等于目标总池 (`paid + remaining = totalPool`)；
3. 清偿总额严格等于闭式预算 `floor(totalPool * evalDemand(root) / 10^12)`（递归内部零尾差损失）！ -/
theorem compensateCrossRoute_exact_partition (root : DemandNode) (totalPool : Nat) :
    (compensateCrossRoute root totalPool).2.1 ≤ totalPool ∧
    (compensateCrossRoute root totalPool).2.1 + (compensateCrossRoute root totalPool).2.2 = totalPool ∧
    (compensateCrossRoute root totalPool).2.1 = (totalPool * evalDemand root) / CROSS_ROUTE_SCALE := by
  unfold compensateCrossRoute
  dsimp only
  have hle_scale : evalDemand root ≤ CROSS_ROUTE_SCALE := evalDemand_le_scale root
  have hbudget_le : (totalPool * evalDemand root) / CROSS_ROUTE_SCALE ≤ totalPool := by
    have hmul : totalPool * evalDemand root ≤ totalPool * CROSS_ROUTE_SCALE :=
      Nat.mul_le_mul_left totalPool hle_scale
    have hscale_pos : 0 < CROSS_ROUTE_SCALE := by decide
    have := Nat.div_le_div_right (c := CROSS_ROUTE_SCALE) hmul
    rw [Nat.mul_div_cancel totalPool hscale_pos] at this
    exact this
  by_cases hpos : 0 < evalDemand root
  · have hpaid : ((disburseDemand root ((totalPool * evalDemand root) / CROSS_ROUTE_SCALE)).map Prod.snd).sum =
        (totalPool * evalDemand root) / CROSS_ROUTE_SCALE :=
      disburseDemand_exact_sum root _ hpos
    rw [hpaid]
    exact ⟨hbudget_le, by omega, rfl⟩
  · have h0 : evalDemand root = 0 := by omega
    rw [h0, Nat.mul_zero, Nat.zero_div]
    have he : disburseDemand root 0 = [] := by
      cases root <;> simp [disburseDemand]
    rw [he]
    simp

/-! ## 3. `C02-A` 统一候选优先级严格全序、禁蛙跳与置换不变性 -/

private theorem candKind_subOrder_inj {a b : CandKind} (h : a.subOrder = b.subOrder) : a = b := by
  cases a <;> cases b <;> simp [CandKind.subOrder] at h <;> rfl

theorem candKeyLt_irrefl (a : CandKey) : ¬ candKeyLt a a := by
  unfold candKeyLt
  intro h
  rcases h with h1 | ⟨_, h2 | ⟨_, h3 | ⟨_, h4⟩⟩⟩
  · omega
  · omega
  · omega
  · exact Std.lt_irrefl h4

theorem candKeyLt_trans {a b c : CandKey} (hab : candKeyLt a b) (hbc : candKeyLt b c) :
    candKeyLt a c := by
  unfold candKeyLt at *
  rcases hab with h1 | ⟨e1, h2 | ⟨e2, h3 | ⟨e3, h4⟩⟩⟩ <;>
  rcases hbc with g1 | ⟨f1, g2 | ⟨f2, g3 | ⟨f3, g4⟩⟩⟩
  · left; omega
  · left; omega
  · left; omega
  · left; omega
  · left; omega
  · right; exact ⟨by omega, Or.inl (by omega)⟩
  · right; exact ⟨by omega, Or.inl (by omega)⟩
  · right; exact ⟨by omega, Or.inl (by omega)⟩
  · left; omega
  · right; exact ⟨by omega, Or.inl (by omega)⟩
  · right; exact ⟨by omega, Or.inr ⟨by omega, Or.inl (by omega)⟩⟩
  · right; exact ⟨by omega, Or.inr ⟨by omega, Or.inl (by omega)⟩⟩
  · left; omega
  · right; exact ⟨by omega, Or.inl (by omega)⟩
  · right; exact ⟨by omega, Or.inr ⟨by omega, Or.inl (by omega)⟩⟩
  · right; exact ⟨by omega, Or.inr ⟨by omega, Or.inr ⟨by omega, Std.lt_trans h4 g4⟩⟩⟩

theorem candKeyLt_asymm {a b : CandKey} (h : candKeyLt a b) : ¬ candKeyLt b a :=
  fun hba => candKeyLt_irrefl a (candKeyLt_trans h hba)

theorem candKeyLt_trichotomy (a b : CandKey) :
    candKeyLt a b ∨ a = b ∨ candKeyLt b a := by
  unfold candKeyLt
  by_cases h1 : a.blockHeight < b.blockHeight
  · left; left; exact h1
  · by_cases h1' : b.blockHeight < a.blockHeight
    · right; right; left; exact h1'
    · have e1 : a.blockHeight = b.blockHeight := by omega
      by_cases h2 : a.kind.subOrder < b.kind.subOrder
      · left; right; exact ⟨e1, Or.inl h2⟩
      · by_cases h2' : b.kind.subOrder < a.kind.subOrder
        · right; right; right; exact ⟨e1.symm, Or.inl h2'⟩
        · have e2 : a.kind.subOrder = b.kind.subOrder := by omega
          by_cases h3 : a.secondaryIdx < b.secondaryIdx
          · left; right; exact ⟨e1, Or.inr ⟨e2, Or.inl h3⟩⟩
          · by_cases h3' : b.secondaryIdx < a.secondaryIdx
            · right; right; right; exact ⟨e1.symm, Or.inr ⟨e2.symm, Or.inl h3'⟩⟩
            · have e3 : a.secondaryIdx = b.secondaryIdx := by omega
              rcases Std.lt_trichotomy a.tieId b.tieId with h4 | e4 | h4'
              · left; right; exact ⟨e1, Or.inr ⟨e2, Or.inr ⟨e3, h4⟩⟩⟩
              · right; left
                cases a; cases b
                dsimp only at e1 e2 e3 e4
                have ek := candKind_subOrder_inj e2
                subst e1 ek e3 e4
                rfl
              · right; right; right; exact ⟨e1.symm, Or.inr ⟨e2.symm, Or.inr ⟨e3.symm, h4'⟩⟩⟩

/-- 同块禁蛙跳定理：在同一区块 `h` 内，阶段 4 直接闭合 (`0`) 必胜于阶段 5a 自动路线 (`1`)，且两者均必胜于阶段 5b 新承诺 (`2`)！ -/
theorem sameBlock_direct_lt_route_lt_commit
    (h i1 i2 i3 : Nat) (t1 t2 t3 : String) :
    candKeyLt ⟨h, .direct, i1, t1⟩ ⟨h, .route, i2, t2⟩ ∧
    candKeyLt ⟨h, .route, i2, t2⟩ ⟨h, .commit, i3, t3⟩ ∧
    candKeyLt ⟨h, .direct, i1, t1⟩ ⟨h, .commit, i3, t3⟩ := by
  refine ⟨?_, ?_, ?_⟩
  · unfold candKeyLt; dsimp only [CandKind.subOrder]; right; exact ⟨rfl, Or.inl (by omega)⟩
  · unfold candKeyLt; dsimp only [CandKind.subOrder]; right; exact ⟨rfl, Or.inl (by omega)⟩
  · unfold candKeyLt; dsimp only [CandKind.subOrder]; right; exact ⟨rfl, Or.inl (by omega)⟩

private def pickMin2 (a b : CandKey) : CandKey :=
  if candKeyLt a b then a else b

private theorem pickMin2_comm (a b : CandKey) : pickMin2 a b = pickMin2 b a := by
  unfold pickMin2
  rcases candKeyLt_trichotomy a b with h | rfl | h
  · have hna : ¬ candKeyLt b a := candKeyLt_asymm h
    simp [h, hna]
  · simp
  · have hna : ¬ candKeyLt a b := candKeyLt_asymm h
    simp [h, hna]

private theorem pickMin2_assoc (a b c : CandKey) :
    pickMin2 a (pickMin2 b c) = pickMin2 (pickMin2 a b) c := by
  unfold pickMin2
  by_cases hab : candKeyLt a b <;> by_cases hbc : candKeyLt b c <;> by_cases hac : candKeyLt a c
  · simp [hab, hbc, hac]
  · exact False.elim (hac (candKeyLt_trans hab hbc))
  · simp [hab, hbc, hac]
  · simp [hab, hbc, hac]
  · simp [hab, hbc]
  · simp [hab, hbc]
  · rcases candKeyLt_trichotomy a b with h | rfl | h
    · exact False.elim (hab h)
    · simp [hbc]
    · exact False.elim (hbc (candKeyLt_trans h hac))
  · simp [hab, hbc, hac]

private theorem minCandKey_cons_some (a : CandKey) (xs : List CandKey) (m : CandKey)
    (hm : minCandKey xs = some m) :
    minCandKey (a :: xs) = some (pickMin2 a m) := by
  simp only [minCandKey, hm, pickMin2]
  split <;> rfl

private theorem minCandKey_eq_none {xs : List CandKey} (h : minCandKey xs = none) : xs = [] := by
  cases xs with
  | nil => rfl
  | cons hd tl =>
    simp only [minCandKey] at h
    cases htl : minCandKey tl with
    | none => simp [htl] at h
    | some m =>
      simp only [htl] at h
      split at h <;> cases h

/-- 候选列表任意置换不变性：不论节点以何种存储/遍历顺序传入阻塞承诺或就绪候选，`C02-A` 裁决结果 100% 唯一！ -/
theorem minCandKey_perm {xs ys : List CandKey} (hp : xs.Perm ys) :
    minCandKey xs = minCandKey ys := by
  induction hp with
  | nil => rfl
  | cons x _ ih => simp [minCandKey, ih]
  | swap x y l =>
    cases h : minCandKey l with
    | none =>
      have h1 : minCandKey (x :: l) = some x := by simp [minCandKey, h]
      have h2 : minCandKey (y :: l) = some y := by simp [minCandKey, h]
      rw [minCandKey_cons_some y (x :: l) x h1, minCandKey_cons_some x (y :: l) y h2]
      exact congrArg some (pickMin2_comm y x)
    | some m =>
      have h1 : minCandKey (x :: l) = some (pickMin2 x m) := minCandKey_cons_some x l m h
      have h2 : minCandKey (y :: l) = some (pickMin2 y m) := minCandKey_cons_some y l m h
      rw [minCandKey_cons_some y (x :: l) _ h1, minCandKey_cons_some x (y :: l) _ h2]
      rw [pickMin2_assoc, pickMin2_assoc, pickMin2_comm y x]
  | trans _ _ ih1 ih2 => exact ih1.trans ih2

theorem pickWinningCandidate_perm {b1 b2 r1 r2 : List CandKey}
    (hb : b1.Perm b2) (hr : r1.Perm r2) :
    pickWinningCandidate b1 r1 = pickWinningCandidate b2 r2 := by
  unfold pickWinningCandidate
  rw [minCandKey_perm hb, minCandKey_perm hr]

private theorem minCandKey_le_mem {xs : List CandKey} {x m : CandKey}
    (hmin : minCandKey xs = some m) (hx : x ∈ xs) :
    m = x ∨ candKeyLt m x := by
  induction xs generalizing m with
  | nil => simp at hx
  | cons hd tl ih =>
    simp only [List.mem_cons] at hx
    cases htl : minCandKey tl with
    | none =>
      have htl_nil : tl = [] := minCandKey_eq_none htl
      subst htl_nil
      simp only [minCandKey] at hmin
      injection hmin with hm
      rcases hx with rfl | hmem
      · left; exact hm.symm
      · simp at hmem
    | some mtl =>
      simp only [minCandKey, htl] at hmin
      by_cases hlt : candKeyLt hd mtl
      · simp only [hlt, ↓reduceIte] at hmin
        injection hmin with hm
        subst hm
        rcases hx with rfl | hmem
        · left; rfl
        · rcases ih htl hmem with rfl | h2
          · right; exact hlt
          · right; exact candKeyLt_trans hlt h2
      · simp only [hlt, ↓reduceIte] at hmin
        injection hmin with hm
        subst hm
        rcases hx with rfl | hmem
        · rcases candKeyLt_trichotomy x mtl with h1 | hEq | h1
          · exact False.elim (hlt h1)
          · left; exact hEq.symm
          · right; exact h1
        · exact ih htl hmem

/-- 早承诺绝对阻塞定理：只要存在未揭示活跃承诺的区块高度严格早于所有就绪候选，就必返回 `none`（绝不提前放行晚候选）！ -/
theorem earlierCommit_blocks_later_candidates
    (blocking ready : List CandKey) (blk : CandKey)
    (hblk : blk ∈ blocking)
    (hlater : ∀ c ∈ ready, blk.blockHeight < c.blockHeight) :
    pickWinningCandidate blocking ready = none := by
  unfold pickWinningCandidate
  cases hr : minCandKey ready with
  | none => rfl
  | some best =>
    have hbest_mem : best ∈ ready := by
      clear hlater hblk blocking
      induction ready generalizing best with
      | nil => simp [minCandKey] at hr
      | cons hd tl ih =>
        cases htl : minCandKey tl with
        | none =>
          simp [minCandKey, htl] at hr
          subst hr
          exact List.mem_cons_self ..
        | some mtl =>
          simp only [minCandKey, htl] at hr
          split at hr
          · injection hr with h; subst h; exact List.mem_cons_self ..
          · injection hr with h; subst h; exact List.mem_cons_of_mem hd (ih mtl htl)
    have hlt_blk_best : candKeyLt blk best := Or.inl (hlater best hbest_mem)
    cases hb : minCandKey blocking with
    | none =>
      have := minCandKey_eq_none hb
      subst this
      simp at hblk
    | some mblk =>
      have hlt_m_best : candKeyLt mblk best := by
        rcases minCandKey_le_mem hb hblk with rfl | hmb
        · exact hlt_blk_best
        · exact candKeyLt_trans hmb hlt_blk_best
      simp [hlt_m_best]

/-! ## 4. `A02` 改良方案 A+：`DEAD` 路线严格单调不可逆与托管池 1-lemma 归并守恒 -/

/-- `DEAD` 不可逆定理 1：未付取消恢复绝不会把任何 `DEAD` 路线复活！ -/
theorem dead_route_irreversible_unpaidCancel
    (routes : List RouteRec) (hasRefuted : RouteId → Bool) (r : RouteRec)
    (hmem : r ∈ routes) (hdead : r.status = .dead) :
    r ∈ unpaidCancelRestoreRoutes routes hasRefuted := by
  unfold unpaidCancelRestoreRoutes
  refine List.mem_map.mpr ⟨r, hmem, ?_⟩
  simp [hdead]

/-- `DEAD` 不可逆定理 2：放款归并阶段绝不会把任何 `DEAD` 路线改回非 `DEAD`！ -/
theorem dead_route_irreversible_disburse
    (routes : List RouteRec) (win? : Option RouteId) (isSup : GoalId → Bool) (r : RouteRec)
    (hmem : r ∈ routes) (hdead : r.status = .dead) :
    r ∈ markSupersededRoutesDead routes win? isSup := by
  unfold markSupersededRoutesDead
  refine List.mem_map.mpr ⟨r, hmem, ?_⟩
  by_cases hw : win? = some r.routeId
  · simp [hw]
  · by_cases hs : r.subgoalIds.any isSup = true
    · simp only [hw, hs, ↓reduceIte]
      cases r
      dsimp only at hdead ⊢
      subst hdead
      rfl
    · simp [hw, hs]

/-- `J-2` 形成定理：任何非胜出且含任一终态归并子题的路线（含 `REFUTED_SUBGOAL`），归并后必进入 `DEAD`！ -/
theorem markSupersededRoutesDead_terminates_losing_route
    (routes : List RouteRec) (win? : Option RouteId) (isSup : GoalId → Bool) (r : RouteRec)
    (hmem : r ∈ routes) (hnotWin : win? ≠ some r.routeId) (hs : r.subgoalIds.any isSup = true) :
    { r with status := .dead } ∈ markSupersededRoutesDead routes win? isSup := by
  unfold markSupersededRoutesDead
  refine List.mem_map.mpr ⟨r, hmem, ?_⟩
  simp [hnotWin, hs]

/-- `A02` 改良方案 A+：冷静期冻结 + 未付取消对正常子目标 100% 无损恢复（且 Escrow 零损失）！ -/
theorem cooldownFreeze_then_unpaidCancel_roundtrip (subs : List GoalNode)
    (hNoPrePend : ∀ g ∈ subs, ∀ pre, g.status ≠ .pendingSupersede pre) :
    unpaidCancelRestoreSubgoals (cooldownFreezeSubgoals subs) = subs := by
  induction subs with
  | nil => rfl
  | cons g rest ih =>
    unfold cooldownFreezeSubgoals unpaidCancelRestoreSubgoals
    simp only [List.map_cons]
    have hg : ∀ pre, g.status ≠ .pendingSupersede pre := hNoPrePend g (List.mem_cons_self ..)
    have htl : unpaidCancelRestoreSubgoals (cooldownFreezeSubgoals rest) = rest :=
      ih (fun x hx => hNoPrePend x (List.mem_cons_of_mem g hx))
    unfold cooldownFreezeSubgoals unpaidCancelRestoreSubgoals at htl
    rw [htl]
    cases g with
    | mk gid dp st esc =>
      cases st with
      | openState k => rfl
      | pendingSupersede pre => exact False.elim (hg pre rfl)
      | proved => rfl
      | refuted => rfl
      | superseded => rfl

def totalGoalEscrow (gs : List GoalNode) : Nat :=
  (gs.map (·.escrow)).sum

/-- Escrow Roll-Up 阶段 B 放款归并精确 1-lemma 守恒定理：
1. `新父池 + Σ新子池 == 旧父池 + Σ旧子池`（零漏钱、零凭空增发）；
2. 全部落败未解子目标均转为终态 `SUPERSEDED` 且 `escrow = 0`（零永久死锁资金）。 -/
theorem disburseRollUpSubgoals_exact_conservation (parent : GoalNode) (subgoals : List GoalNode) :
    (disburseRollUpSubgoals parent subgoals).1.escrow =
      parent.escrow + (disburseRollUpSubgoals parent subgoals).2.2 ∧
    (disburseRollUpSubgoals parent subgoals).1.escrow +
      totalGoalEscrow (disburseRollUpSubgoals parent subgoals).2.1 =
      parent.escrow + totalGoalEscrow subgoals ∧
    (∀ g ∈ (disburseRollUpSubgoals parent subgoals).2.1, isLosingUnsolved g.status = false) := by
  unfold disburseRollUpSubgoals
  dsimp only
  suffices h :
      totalGoalEscrow ((subgoals.map fun g => if isLosingUnsolved g.status then ({ g with status := .superseded, escrow := 0 }, g.escrow) else (g, 0)).map Prod.fst) +
      ((subgoals.map fun g => if isLosingUnsolved g.status then ({ g with status := .superseded, escrow := 0 }, g.escrow) else (g, 0)).map Prod.snd).sum =
      totalGoalEscrow subgoals ∧
      (∀ g ∈ (subgoals.map fun g => if isLosingUnsolved g.status then ({ g with status := .superseded, escrow := 0 }, g.escrow) else (g, 0)).map Prod.fst,
        isLosingUnsolved g.status = false) by
    rcases h with ⟨hsum, hclean⟩
    refine ⟨rfl, by omega, hclean⟩
  induction subgoals with
  | nil => simp [totalGoalEscrow]
  | cons hd tl ih =>
    rcases ih with ⟨hsum, hclean⟩
    simp only [List.map_cons, List.sum_cons, totalGoalEscrow] at hsum hclean ⊢
    by_cases hl : isLosingUnsolved hd.status = true
    · simp only [hl, ↓reduceIte, List.mem_cons]
      refine ⟨by omega, ?_⟩
      intro g hg
      rcases hg with rfl | hmem
      · rfl
      · exact hclean g hmem
    · have hf : isLosingUnsolved hd.status = false := by
        cases h : isLosingUnsolved hd.status <;> simp_all
      simp only [hf, Bool.false_eq_true, ↓reduceIte, List.mem_cons]
      refine ⟨by omega, ?_⟩
      intro g hg
      rcases hg with rfl | hmem
      · exact hf
      · exact hclean g hmem

/-! ## 5. `A03` 方案 A 自底向上 `(depth DESC, goalId ASC)` 严格全序定理 -/

theorem bottomUpLt_irrefl (a : GoalNode) : ¬ bottomUpLt a a := by
  unfold bottomUpLt
  intro h
  rcases h with h1 | ⟨_, h2⟩
  · omega
  · exact Std.lt_irrefl h2

theorem bottomUpLt_trans {a b c : GoalNode} (hab : bottomUpLt a b) (hbc : bottomUpLt b c) :
    bottomUpLt a c := by
  unfold bottomUpLt at *
  rcases hab with h1 | ⟨e1, h2⟩ <;> rcases hbc with g1 | ⟨f1, g2⟩
  · left; omega
  · left; omega
  · left; omega
  · right; exact ⟨by omega, Std.lt_trans h2 g2⟩

/-- `A03` 自底向上保序定理：任何满足 `child.depth = parent.depth + 1` 的子目标必严格排在父目标之前结算！ -/
theorem bottomUpLt_child_before_parent (child parent : GoalNode)
    (hdepth : child.depth = parent.depth + 1) :
    bottomUpLt child parent := by
  unfold bottomUpLt
  left
  omega

end Lemmarium.GoalSettlement
