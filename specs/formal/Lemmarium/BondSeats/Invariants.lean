import Lemmarium.BondSeats.Semantics

/-!
# Lemmarium Core Module 4 · 方案 A2 纯底仓席位抽签、4 席守卫与 `0x11 NODE_BOND` 核心定理（0 `sorry` · 纯核心公理）

核心机器证明覆盖：
1. `vrfKeyLt` 严格全序（反自反、传递、不对称）与 `selectVrfTopK` 精确基数 `min limit cands.length` 及全排列不变性 (`selectVrfTopK_perm`)；
2. 4 席创世全员兼职优先判定 (`dynamicProposerPause_4seat_genesis_keeps_all`)；
3. 阶段 6c 极简纯底仓 4 席守卫总定理：对任意初始花名册、任意非罚没候选退网列表与任意阶段 3 原子入册列表，只要初始 `active.length + phase3Joins.length ≥ 4`，输出**无条件满足 `Roster_after_phase6.length ≥ 4`** 且 **100% 接纳全部阶段 3 已质押新节点**（彻底消灭旧版两遍前缀驱逐漏洞！）；
4. `0x11 NODE_BOND` 精确 `1-lemma` 资产守恒、底仓封顶与吊销/锁仓期防重注册定理。
-/

namespace Lemmarium.BondSeats

/-! ## 1. `vrfKeyLt` 严格偏序性质与 `sortVrf` 排列不变性 -/

private theorem string_lt_irrefl (s : String) : ¬ (s < s) :=
  fun h => Std.lt_irrefl h

private theorem string_lt_trans {a b c : String} (hab : a < b) (hbc : b < c) : a < c :=
  Std.lt_trans hab hbc

private theorem string_lt_trichotomy (a b : String) : a < b ∨ a = b ∨ b < a :=
  Std.lt_trichotomy a b

theorem vrfKeyLt_irrefl (h e : Nat) (a : BondNode) :
    vrfKeyLt h e a a = false := by
  unfold vrfKeyLt
  simp [string_lt_irrefl]

theorem vrfKeyLt_trans (h e : Nat) {a b c : BondNode}
    (hab : vrfKeyLt h e a b = true)
    (hbc : vrfKeyLt h e b c = true) :
    vrfKeyLt h e a c = true := by
  unfold vrfKeyLt at hab hbc ⊢
  dsimp only at hab hbc ⊢
  split at hab <;> split at hbc
  · rename_i h1 h2
    have h1' : tierPriority h e a < tierPriority h e b := by simpa using hab
    have h2' : tierPriority h e b < tierPriority h e c := by simpa using hbc
    have hne : (tierPriority h e a != tierPriority h e c) = true := by simp; omega
    simp [hne]; omega
  · rename_i h1 h2
    have h1' : tierPriority h e a < tierPriority h e b := by simpa using hab
    have h2' : tierPriority h e b = tierPriority h e c := by simpa using h2
    have hne : (tierPriority h e a != tierPriority h e c) = true := by simp; omega
    simp [hne]; omega
  · rename_i h1 h2
    have h1' : tierPriority h e a = tierPriority h e b := by simpa using h1
    have h2' : tierPriority h e b < tierPriority h e c := by simpa using hbc
    have hne : (tierPriority h e a != tierPriority h e c) = true := by simp; omega
    simp [hne]; omega
  · rename_i h1 h2
    have h1' : tierPriority h e a = tierPriority h e b := by simpa using h1
    have h2' : tierPriority h e b = tierPriority h e c := by simpa using h2
    have heqT : (tierPriority h e a != tierPriority h e c) = false := by simp [h1', h2']
    simp only [heqT, Bool.false_eq_true, ↓reduceIte]
    split at hab <;> split at hbc
    · rename_i s1 s2
      have s1' : subTier h e a < subTier h e b := by simpa using hab
      have s2' : subTier h e b < subTier h e c := by simpa using hbc
      have hne : (subTier h e a != subTier h e c) = true := by simp; omega
      simp [hne]; omega
    · rename_i s1 s2
      have s1' : subTier h e a < subTier h e b := by simpa using hab
      have s2' : subTier h e b = subTier h e c := by simpa using s2
      have hne : (subTier h e a != subTier h e c) = true := by simp; omega
      simp [hne]; omega
    · rename_i s1 s2
      have s1' : subTier h e a = subTier h e b := by simpa using s1
      have s2' : subTier h e b < subTier h e c := by simpa using hbc
      have hne : (subTier h e a != subTier h e c) = true := by simp; omega
      simp [hne]; omega
    · rename_i s1 s2
      have s1' : subTier h e a = subTier h e b := by simpa using s1
      have s2' : subTier h e b = subTier h e c := by simpa using s2
      have heqS : (subTier h e a != subTier h e c) = false := by simp [s1', s2']
      simp only [heqS, Bool.false_eq_true, ↓reduceIte]
      split at hab <;> split at hbc
      · rename_i c1 c2
        have c1' : a.score < b.score := by simpa using hab
        have c2' : b.score < c.score := by simpa using hbc
        have hne : (a.score != c.score) = true := by simp; omega
        simp [hne]; omega
      · rename_i c1 c2
        have c1' : a.score < b.score := by simpa using hab
        have c2' : b.score = c.score := by simpa using c2
        have hne : (a.score != c.score) = true := by simp; omega
        simp [hne]; omega
      · rename_i c1 c2
        have c1' : a.score = b.score := by simpa using c1
        have c2' : b.score < c.score := by simpa using hbc
        have hne : (a.score != c.score) = true := by simp; omega
        simp [hne]; omega
      · rename_i c1 c2
        have c1' : a.score = b.score := by simpa using c1
        have c2' : b.score = c.score := by simpa using c2
        have heqC : (a.score != c.score) = false := by simp [c1', c2']
        simp only [heqC, Bool.false_eq_true, ↓reduceIte]
        have l1 : a.nodeId < b.nodeId := by simpa using hab
        have l2 : b.nodeId < c.nodeId := by simpa using hbc
        simpa using string_lt_trans l1 l2

theorem vrfKeyLt_asymm (h e : Nat) {a b : BondNode}
    (hab : vrfKeyLt h e a b = true) :
    vrfKeyLt h e b a = false := by
  cases hba : vrfKeyLt h e b a
  · rfl
  · have hself := vrfKeyLt_trans h e hab hba
    rw [vrfKeyLt_irrefl] at hself
    cases hself

theorem vrfKeyLt_total_of_ne_id (h e : Nat) {a b : BondNode}
    (hne : a.nodeId ≠ b.nodeId) :
    vrfKeyLt h e a b = true ∨ vrfKeyLt h e b a = true := by
  unfold vrfKeyLt
  dsimp only
  by_cases ht : tierPriority h e a = tierPriority h e b
  · have ht1 : (tierPriority h e a != tierPriority h e b) = false := by simp [ht]
    have ht2 : (tierPriority h e b != tierPriority h e a) = false := by simp [ht]
    simp only [ht1, ht2, Bool.false_eq_true, ↓reduceIte]
    by_cases hs : subTier h e a = subTier h e b
    · have hs1 : (subTier h e a != subTier h e b) = false := by simp [hs]
      have hs2 : (subTier h e b != subTier h e a) = false := by simp [hs]
      simp only [hs1, hs2, Bool.false_eq_true, ↓reduceIte]
      by_cases hc : a.score = b.score
      · have hc1 : (a.score != b.score) = false := by simp [hc]
        have hc2 : (b.score != a.score) = false := by simp [hc]
        simp only [hc1, hc2, Bool.false_eq_true, ↓reduceIte]
        rcases string_lt_trichotomy a.nodeId b.nodeId with hlt | heq | hgt
        · exact Or.inl (by simpa using hlt)
        · exact False.elim (hne heq)
        · exact Or.inr (by simpa using hgt)
      · have hc1 : (a.score != b.score) = true := by simp [hc]
        have hc2 : (b.score != a.score) = true := by simp [Ne.symm hc]
        simp only [hc1, hc2, ↓reduceIte]
        by_cases hlt : a.score < b.score
        · exact Or.inl (by simpa using hlt)
        · exact Or.inr (by simp; omega)
    · have hs1 : (subTier h e a != subTier h e b) = true := by simp [hs]
      have hs2 : (subTier h e b != subTier h e a) = true := by simp [Ne.symm hs]
      simp only [hs1, hs2, ↓reduceIte]
      by_cases hlt : subTier h e a < subTier h e b
      · exact Or.inl (by simpa using hlt)
      · exact Or.inr (by simp; omega)
  · have ht1 : (tierPriority h e a != tierPriority h e b) = true := by simp [ht]
    have ht2 : (tierPriority h e b != tierPriority h e a) = true := by simp [Ne.symm ht]
    simp only [ht1, ht2, ↓reduceIte]
    by_cases hlt : tierPriority h e a < tierPriority h e b
    · exact Or.inl (by simpa using hlt)
    · exact Or.inr (by simp; omega)

private theorem insertVrf_length (h e : Nat) (x : BondNode) (xs : List BondNode) :
    (insertVrf h e x xs).length = xs.length + 1 := by
  induction xs with
  | nil => rfl
  | cons y ys ih =>
    simp only [insertVrf]
    split
    · rfl
    · simp [ih]

theorem sortVrf_length (h e : Nat) (xs : List BondNode) :
    (sortVrf h e xs).length = xs.length := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    simp [sortVrf, insertVrf_length, ih]

/-- 精确基数定理：1D VRF Top-K 抽签永远精确返回 `min limit candidates.length` 名节点，零贪心漏席！ -/
theorem selectVrfTopK_length (candidates : List BondNode) (h e limit : Nat) :
    (selectVrfTopK candidates h e limit).length = min limit candidates.length := by
  simp [selectVrfTopK, List.length_take, sortVrf_length]

private theorem insertVrf_comm (h e : Nat) (x y : BondNode) (xs : List BondNode)
    (hne : x.nodeId ≠ y.nodeId) :
    insertVrf h e x (insertVrf h e y xs) = insertVrf h e y (insertVrf h e x xs) := by
  induction xs with
  | nil =>
    simp only [insertVrf]
    rcases vrfKeyLt_total_of_ne_id h e hne with hxy | hyx
    · rw [hxy, vrfKeyLt_asymm h e hxy]; rfl
    · rw [hyx, vrfKeyLt_asymm h e hyx]; rfl
  | cons z zs ih =>
    simp only [insertVrf]
    rcases vrfKeyLt_total_of_ne_id h e hne with hxy | hyx
    · have hyx_f := vrfKeyLt_asymm h e hxy
      cases hxz : vrfKeyLt h e x z <;> cases hyz : vrfKeyLt h e y z
      · simp [insertVrf, hxz, hyz, ih]
      · have hxz_t := vrfKeyLt_trans h e hxy hyz
        rw [hxz] at hxz_t; cases hxz_t
      · simp [insertVrf, hxz, hyz, hyx_f]
      · simp [insertVrf, hyz, hxy, hyx_f]
    · have hxy_f := vrfKeyLt_asymm h e hyx
      cases hxz : vrfKeyLt h e x z <;> cases hyz : vrfKeyLt h e y z
      · simp [insertVrf, hxz, hyz, ih]
      · simp [insertVrf, hxz, hyz, hxy_f]
      · have hyz_t := vrfKeyLt_trans h e hyx hxz
        rw [hyz] at hyz_t; cases hyz_t
      · simp [insertVrf, hxz, hyx, hxy_f]

/-- 全排列不变性定理：只要花名册内 `nodeId` 唯一，任意 `n!` 种容器排列输入经 `sortVrf` 产出逐元素完全相同的序列！ -/
theorem sortVrf_perm (h e : Nat) {p1 p2 : List BondNode}
    (hperm : p1.Perm p2)
    (hnodup : (p1.map (·.nodeId)).Nodup) :
    sortVrf h e p1 = sortVrf h e p2 := by
  induction hperm with
  | nil => rfl
  | cons x htail ih =>
    simp only [List.map_cons, List.nodup_cons] at hnodup
    simp only [sortVrf, ih hnodup.2]
  | swap x y l =>
    simp only [List.map_cons, List.nodup_cons, List.mem_cons] at hnodup
    have hne : x.nodeId ≠ y.nodeId := fun heq => hnodup.1 (Or.inl heq.symm)
    simp only [sortVrf]
    exact insertVrf_comm h e y x (sortVrf h e l) (Ne.symm hne)
  | trans h12 h23 ih1 ih2 =>
    have hnodup2 := (h12.map BondNode.nodeId).nodup_iff.mp hnodup
    exact (ih1 hnodup).trans (ih2 hnodup2)

/-- 旗舰定理 1：`selectVrfTopK` 对任意排列输入产出逐席位完全一致的有序列表。 -/
theorem selectVrfTopK_perm (h e limit : Nat) {p1 p2 : List BondNode}
    (hperm : p1.Perm p2)
    (hnodup : (p1.map (·.nodeId)).Nodup) :
    selectVrfTopK p1 h e limit = selectVrfTopK p2 h e limit := by
  unfold selectVrfTopK
  rw [sortVrf_perm h e hperm hnodup]

/-! ## 2. 创世 4 席全员兼职定理 -/

/-- 旗舰定理 2：生产网 4 席创世下 `dynamicProposerPause` 必返回空列表 `[]`（全员兼职，绝不把 `P0` 排除导致仅剩 3 席）。 -/
theorem dynamicProposerPause_4seat_genesis_keeps_all
    (roster : List BondNode) (duty : List NodeId) (prover : WalletId)
    (hle : roster.length ≤ MIN_ACTIVE_SEATS) :
    dynamicProposerPause roster duty prover = [] := by
  simp [dynamicProposerPause, hle]

/-! ## 3. 阶段 6c 极简纯底仓 4 席守卫总定理（零前缀冲突！） -/

private theorem filter_ne_length_ge (l : List NodeId) (d : NodeId) (hnodup : l.Nodup) :
    l.length - 1 ≤ (l.filter (· != d)).length := by
  induction l with
  | nil => simp
  | cons x xs ih =>
    simp only [List.nodup_cons] at hnodup
    simp only [List.filter_cons, List.length_cons]
    by_cases hxd : x = d
    · subst hxd
      have hnot : x ∉ xs := hnodup.1
      have hkeep : xs.filter (· != x) = xs := by
        apply List.filter_eq_self.mpr
        intro y hy
        simp only [bne_iff_ne]
        intro heq
        subst heq
        exact hnot hy
      simp [hkeep]
    · have hne : (x != d) = true := by simp [hxd]
      simp only [hne, ↓reduceIte, List.length_cons]
      have hsub := ih hnodup.2
      omega

private theorem filter_ne_nodup {l : List NodeId} (hnodup : l.Nodup) (d : NodeId) :
    (l.filter (· != d)).Nodup :=
  hnodup.filter _

private theorem reconcileDropsStep_preserves_min4
    (joinCount : Nat) (active candDrops : List NodeId)
    (hnodup : active.Nodup)
    (hge : MIN_ACTIVE_SEATS ≤ active.length + joinCount) :
    MIN_ACTIVE_SEATS ≤ (reconcileDropsStep joinCount active candDrops).1.length + joinCount := by
  induction candDrops generalizing active with
  | nil => simpa [reconcileDropsStep] using hge
  | cons d ds ih =>
    simp only [reconcileDropsStep]
    split
    · split
      · exact ih active hnodup hge
      · rename_i _ hnotlt
        have hnext : MIN_ACTIVE_SEATS ≤ (active.filter (· != d)).length + joinCount := by
          have hflen := filter_ne_length_ge active d hnodup
          omega
        exact ih (active.filter (· != d)) (filter_ne_nodup hnodup d) hnext
    · exact ih active hnodup hge

/-- 旗舰定理 3（阶段 6c 纯底仓 4 席守卫总定理）：
对任意去重活跃花名册 `active`、任意非罚没退网请求 `candDrops` 与任意阶段 3 原子入册 `phase3Joins`，
只要 `active.length + phase3Joins.length ≥ 4`，调和后的最终花名册**无条件满足 `length ≥ 4`**（零前缀驱逐死角！）。 -/
theorem reconcilePhase6Bond_preserves_min4
    (active candDrops phase3Joins : List NodeId)
    (hnodup : active.Nodup)
    (hge : MIN_ACTIVE_SEATS ≤ active.length + phase3Joins.length) :
    MIN_ACTIVE_SEATS ≤ (reconcilePhase6Bond active candDrops phase3Joins).1.length := by
  unfold reconcilePhase6Bond
  simp only [List.length_append]
  exact reconcileDropsStep_preserves_min4 phase3Joins.length active candDrops hnodup hge

/-- 旗舰定理 4（全部已质押新节点 100% 接纳定理）：
阶段 3 通过 `0x11 NODE_BOND` 原子锁仓的任意新节点 `j ∈ phase3Joins`，阶段 6c 绝不因前缀冲突将其驱逐。 -/
theorem reconcilePhase6Bond_admits_all_joins
    (active candDrops phase3Joins : List NodeId)
    (j : NodeId) (hj : j ∈ phase3Joins) :
    j ∈ (reconcilePhase6Bond active candDrops phase3Joins).1 := by
  unfold reconcilePhase6Bond
  simp only [List.mem_append]
  exact Or.inr hj

/-! ## 4. `0x11 NODE_BOND` 原子质押入册 / 补仓精确守恒与门禁定理 -/

theorem calcChannelBFeeSplit_sum (baseFee currentFee : Nat) :
    let (p, b) := calcChannelBFeeSplit baseFee currentFee
    p + b = currentFee := by
  unfold calcChannelBFeeSplit
  dsimp only
  omega

/-- 旗舰定理 5（`0x11 NODE_BOND` 精确 1-lemma 资产守恒、底仓封顶与入册激活定理）：
任意成功执行的 `0x11 NODE_BOND`（无论是首次原子质押入册还是在岗补仓），严格满足：
① 总资产逐 `1 lemma` 绝对守恒（`st'.totalAssets = st.totalAssets`）；
② 节点 `0x32` 底仓永不超限（`st'.nodeBond ≤ bondCap`，入册模式下精确等于 `bondCap`）；
③ 节点必处于活跃花名册（`st'.inRoster = true`）。 -/
theorem applyNodeBond0x11_conservation_and_cap
    (st st' : BondLedgerNodeState) (tx : NodeBondTx)
    (bondCap baseFee currentFee : Nat)
    (hzero : tx.isRegister = true → st.nodeBond = 0)
    (hok : applyNodeBond0x11 st tx bondCap baseFee currentFee = some st') :
    st'.totalAssets = st.totalAssets ∧
    st'.nodeBond ≤ bondCap ∧
    st'.inRoster = true ∧
    (tx.isRegister = true → st'.nodeBond = bondCap) := by
  unfold applyNodeBond0x11 at hok
  split at hok
  · cases hok
  · split at hok
    · cases hok
    · rename_i hfee hbal
      dsimp only at hok
      have hsplit := calcChannelBFeeSplit_sum baseFee currentFee
      dsimp only at hsplit
      split at hok
      · rename_i hreg
        have hbond0 : st.nodeBond = 0 := hzero hreg
        split at hok
        · cases hok
        · split at hok
          · cases hok
          · split at hok
            · cases hok
            · rename_i _ hamt _
              have hamtEq : tx.amountLemma = bondCap := by simpa using hamt
              injection hok with hEq
              subst hEq
              refine ⟨?_, ?_, rfl, fun _ => hamtEq⟩
              · unfold BondLedgerNodeState.totalAssets
                dsimp only
                omega
              · dsimp only
                omega
      · rename_i hnotreg
        have hregF : tx.isRegister = false := by
          cases h : tx.isRegister
          · rfl
          · exact False.elim (hnotreg h)
        split at hok
        · cases hok
        · split at hok
          · cases hok
          · rename_i _ hbounds
            have hleCap : st.nodeBond + tx.amountLemma ≤ bondCap := by
              simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hbounds
              omega
            injection hok with hEq
            subst hEq
            refine ⟨?_, hleCap, rfl, fun ht => by rw [hregF] at ht; cases ht⟩
            · unfold BondLedgerNodeState.totalAssets
              dsimp only
              omega

/-- 旗舰定理 6：凡处于 `0x02` 退网锁仓期或 `0x03` 永久吊销表的 `node_id`，严禁再次调用 `0x11 NODE_BOND` 入册。 -/
theorem applyNodeBond0x11_rejects_unbond_or_revoked_register
    (st : BondLedgerNodeState) (tx : NodeBondTx)
    (bondCap baseFee currentFee : Nat)
    (hreg : tx.isRegister = true)
    (hbad : st.inUnbond = true ∨ st.revoked = true) :
    applyNodeBond0x11 st tx bondCap baseFee currentFee = none := by
  unfold applyNodeBond0x11
  rcases hbad with hu | hr
  · simp [hreg, hu]
  · simp [hreg, hr]

/-! ## 5. `v1.0.0-rc10` 动态防合谋放款门控与 `0x15` 防二次追打定理 (`SPEC-01 §6.1 Phase 2 & 5a-3`) -/

/-- 旗舰定理 7（`rc10` 动态防合谋 `2×` 罚没安全裕度定理）：
任意满足即时放款条件（`combinedEscrow < instantPayoutThreshold bondCap`）的目标，
必严格满足 `combinedEscrow < bondCap` 且 `2 * combinedEscrow < 2 * bondCap`；
故 `k = 2` 合谋验证者即便串通欺诈，双人底仓全额罚没 `2 * bondCap` 严格大于涉案赏金的 2 倍，
彻底封堵创世 `25 QED` 底仓下 `[50, 100) QED` 稳赚套利漏洞！ -/
theorem instant_payout_2x_slash_margin
    (combinedEscrow bondCap : Nat)
    (hinst : combinedEscrow < instantPayoutThreshold bondCap) :
    combinedEscrow < bondCap ∧ 2 * combinedEscrow < 2 * bondCap := by
  unfold instantPayoutThreshold at hinst
  omega

/-- 旗舰定理 8（`[bondCap, ∞)` 强锁冷却与 DA 定理）：
对任意底仓 `bondCap` 与任意 `bondCap ≤ combinedEscrow` 的目标（含创世 `25 QED` 下的 `[25, 100) QED` 区间），
核心 DA 未确认（`daConfirmed = false`）时放款门控恒为 `false`。 -/
theorem canDisburseGoalRc10_blocks_collusion_band_without_da
    (combinedEscrow externalReviewers reviewPanelSize bondCap : Nat)
    (hge : bondCap ≤ combinedEscrow) :
    canDisburseGoalRc10 combinedEscrow false externalReviewers reviewPanelSize bondCap = false := by
  have hnot : ¬ (combinedEscrow < instantPayoutThreshold bondCap) := by
    unfold instantPayoutThreshold
    omega
  unfold canDisburseGoalRc10
  simp [hnot]

/-- 旗舰定理 9（消灭创世中档卡款死锁定理）：
任意 `< 10,000 QED` 目标只要核心 DA 达标，无论当前外部复审席位多寡（即便创世 4 节点下 `externalReviewers = 0`）与底仓档位高低，放款门控恒为 `true`。 -/
theorem canDisburseGoalRc10_medium_unlocked_at_genesis
    (combinedEscrow externalReviewers reviewPanelSize bondCap : Nat)
    (hlt : combinedEscrow < FLAGSHIP_GOAL_MIN_LEMMA) :
    canDisburseGoalRc10 combinedEscrow true externalReviewers reviewPanelSize bondCap = true := by
  unfold canDisburseGoalRc10
  by_cases hinst : combinedEscrow < instantPayoutThreshold bondCap
  · simp [hinst]
  · simp [hinst, hlt]

/-- 旗舰定理 10（旗舰目标双门控定理）：
任意 `≥ 10,000 QED` 旗舰目标对任意底仓 `bondCap` 可放款当且仅当核心 DA 达标且独立外审席位 `≥ reviewPanelSize`（V1 `5`，LIP 可升 `7`）。 -/
theorem canDisburseGoalRc10_flagship_requires_panel
    (combinedEscrow externalReviewers reviewPanelSize bondCap : Nat)
    (daConfirmed : Bool)
    (hflag : FLAGSHIP_GOAL_MIN_LEMMA ≤ combinedEscrow) :
    canDisburseGoalRc10 combinedEscrow daConfirmed externalReviewers reviewPanelSize bondCap = true ↔
      daConfirmed = true ∧ reviewPanelSize ≤ externalReviewers := by
  have hnotInst : ¬ (combinedEscrow < instantPayoutThreshold bondCap) := by
    unfold instantPayoutThreshold INSTANT_PAYOUT_MAX_LEMMA FLAGSHIP_GOAL_MIN_LEMMA at *
    omega
  have hnotMed : ¬ (combinedEscrow < FLAGSHIP_GOAL_MIN_LEMMA) := by omega
  unfold canDisburseGoalRc10
  cases daConfirmed <;> simp [hnotInst, hnotMed]

/-- 旗舰定理 11（`0x15` 冤杀撤回防二次追打定理）：
任意 `0x15` 拒绝收据一旦经 `0x02 FALSE_REJECT_PROOF` 成立置为 `rejectKind = 0`，保留收据叶且再次提交冤杀挑战恒返回 `none`，杜绝二次罚没与双倍赏金。 -/
theorem upholdFalseReject0x15_no_double_challenge
    (r r' : RejectReceipt0x15)
    (hok : upholdFalseReject0x15 r = some r') :
    r'.rejectKind = 0 ∧ upholdFalseReject0x15 r' = none := by
  unfold upholdFalseReject0x15 at hok
  split at hok
  · injection hok with hEq
    subst hEq
    exact ⟨rfl, by simp [upholdFalseReject0x15]⟩
  · cases hok

/-! ## 6. `v1.0.0-rc9/rc10` 单一全账户 `u64` 64 并发滑窗不变量 (`SPEC-01 §1.1 & §6.4`) -/

private theorem set_zero_bit_lt_pow2 {bm idx N : Nat}
    (hbm : bm < 2 ^ N) (hidx : idx < N) (hbit0 : (bm / 2 ^ idx) % 2 = 0) :
    bm + 2 ^ idx < 2 ^ N := by
  have hk : N = idx + (N - idx) := by omega
  have hsub : 1 ≤ N - idx := by omega
  have hpow : 2 ^ N = 2 ^ idx * 2 ^ (N - idx) := by
    conv => lhs; rw [hk]
    exact Nat.pow_add 2 idx (N - idx)
  have h2k : 2 ^ (N - idx) = 2 * 2 ^ (N - idx - 1) := by
    have heq : N - idx = 1 + (N - idx - 1) := by omega
    conv => lhs; rw [heq]
    rw [Nat.pow_add, Nat.pow_one]
  let p := 2 ^ idx
  let m := 2 ^ (N - idx - 1)
  have hp_pos : 0 < p := Nat.pow_pos (by decide : 0 < 2)
  have hN_eq : 2 ^ N = p * (2 * m) := by show 2 ^ N = 2 ^ idx * (2 * 2 ^ (N - idx - 1)); rw [hpow, h2k]
  have hdivmod : p * (bm / p) + bm % p = bm := Nat.div_add_mod bm p
  have hmod_lt : bm % p < p := Nat.mod_lt bm hp_pos
  have hbm' : p * (bm / p) + bm % p < p * (2 * m) := by rw [hdivmod, ← hN_eq]; exact hbm
  have hmul_lt : p * (bm / p) < p * (2 * m) :=
    Nat.lt_of_le_of_lt (Nat.le_add_right (p * (bm / p)) (bm % p)) hbm'
  have hq_lt : bm / p < 2 * m := Nat.lt_of_mul_lt_mul_left hmul_lt
  have hbit0' : (bm / p) % 2 = 0 := hbit0
  have hq_add2 : bm / p + 2 ≤ 2 * m := by omega
  have hmul2 : p * (bm / p + 2) ≤ p * (2 * m) := Nat.mul_le_mul_left p hq_add2
  have hstep : p * (bm / p + 2) = p * (bm / p) + p + p := by
    rw [Nat.mul_add, Nat.mul_two, Nat.add_assoc]
  have hbm_add : bm + p < p * (bm / p + 2) := by
    rw [hstep]
    omega
  rw [hN_eq]
  exact Nat.lt_of_lt_of_le hbm_add hmul2

private theorem advanceWindow64Loop_spec (fuel base bm : Nat) (hbm : bm < 2 ^ fuel) :
    let res := advanceWindow64Loop fuel base bm
    base ≤ res.baseSeq ∧ res.baseSeq ≤ base + fuel ∧ res.bitmap < 2 ^ fuel ∧ res.bitmap % 2 = 0 := by
  induction fuel generalizing base bm with
  | zero =>
    simp only [advanceWindow64Loop, Nat.pow_zero] at *
    omega
  | succ k ih =>
    unfold advanceWindow64Loop
    by_cases hodd : bm % 2 = 1
    · have hcond : (bm % 2 == 1) = true := by simp [hodd]
      simp only [hcond, ↓reduceIte]
      have hhalf : bm / 2 < 2 ^ k := by
        have hp : 2 ^ (k + 1) = 2 ^ k * 2 := Nat.pow_succ 2 k
        omega
      have hrec := ih (base + 1) (bm / 2) hhalf
      have hpow_le : 2 ^ k ≤ 2 ^ (k + 1) := by
        have hp : 2 ^ (k + 1) = 2 ^ k * 2 := Nat.pow_succ 2 k
        omega
      refine ⟨by omega, by omega, by omega, hrec.2.2.2⟩
    · have hcond : (bm % 2 == 1) = false := by simp [hodd]
      simp only [hcond, Bool.false_eq_true, ↓reduceIte]
      refine ⟨Nat.le_refl _, by omega, hbm, by omega⟩

/-- 旗舰定理 9（64 槽滑窗越界必拒定理）：`seqNum ≤ baseSeq` 或 `seqNum > baseSeq + 64` 恒被拒收。 -/
theorem consumeWindow64_rejects_out_of_range (w : WalletWindow64) (seqNum : Nat)
    (hout : seqNum ≤ w.baseSeq ∨ w.baseSeq + SEQ_WINDOW_SIZE < seqNum) :
    consumeWindow64 w seqNum = none := by
  unfold consumeWindow64
  rcases hout with hlo | hhi
  · simp [hlo]
  · simp [hhi]

/-- 旗舰定理 10（64 槽滑窗防重放必拒定理）：窗内对应位已为 `1` 时必拒收重复序号。 -/
theorem consumeWindow64_rejects_duplicate (w : WalletWindow64) (seqNum : Nat)
    (hlo : w.baseSeq < seqNum) (hhi : seqNum ≤ w.baseSeq + SEQ_WINDOW_SIZE)
    (hset : (w.bitmap / 2 ^ (seqNum - w.baseSeq - 1)) % 2 = 1) :
    consumeWindow64 w seqNum = none := by
  unfold consumeWindow64
  have hc1 : ¬ (seqNum ≤ w.baseSeq) := by omega
  have hc2 : ¬ (w.baseSeq + SEQ_WINDOW_SIZE < seqNum) := by omega
  simp [hc1, hc2, hset]

/-- 旗舰定理 11（64 槽滑窗单调推进、永不溢出 `u64` 与规范低位清零总定理）：
只要当前位图合法（`bitmap < 2^64`），任意成功消费一笔交易后必满足：
① `baseSeq` 单调不减且步进不超过 `64`；
② 新位图永不溢出 `u64`（`w'.bitmap < 2^64`）；
③ 新位图始终规范化（`w'.bitmap % 2 = 0`，最低待填槽永不为 `1`）。 -/
theorem consumeWindow64_monotone_and_normalized (w w' : WalletWindow64) (seqNum : Nat)
    (hbound : w.bitmap < 2 ^ SEQ_WINDOW_SIZE)
    (hok : consumeWindow64 w seqNum = some w') :
    w.baseSeq ≤ w'.baseSeq ∧
    w'.baseSeq ≤ w.baseSeq + SEQ_WINDOW_SIZE ∧
    w'.bitmap < 2 ^ SEQ_WINDOW_SIZE ∧
    w'.bitmap % 2 = 0 := by
  unfold consumeWindow64 at hok
  split at hok
  · cases hok
  · rename_i hrange
    dsimp only at hok
    split at hok
    · cases hok
    · rename_i hnotset
      injection hok with hEq
      subst hEq
      have hidx_lt : seqNum - w.baseSeq - 1 < SEQ_WINDOW_SIZE := by
        simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hrange
        omega
      have hbit0 : (w.bitmap / 2 ^ (seqNum - w.baseSeq - 1)) % 2 = 0 := by
        simp only [beq_iff_eq] at hnotset
        omega
      have hlt' : w.bitmap + 2 ^ (seqNum - w.baseSeq - 1) < 2 ^ SEQ_WINDOW_SIZE :=
        set_zero_bit_lt_pow2 hbound hidx_lt hbit0
      exact advanceWindow64Loop_spec SEQ_WINDOW_SIZE w.baseSeq (w.bitmap + 2 ^ (seqNum - w.baseSeq - 1)) hlt'

/-! ## 8. 方案 C · 归档 DA 块奖封顶 VRF 抽样核心定理 (`SPEC-01 §6.1 Phase 7 & §6.3 #5`) -/

/-- 旗舰定理 12（LIP `archive_da_reward_sample_k` 安全边界）：通过校验的 `K` 恒满足 `1 ≤ K ≤ 1_024`（零除零可能）。 -/
theorem validArchiveSampleK_bounds (k : Nat)
    (hok : validArchiveSampleK k = true) :
    1 ≤ k ∧ k ≤ ARCHIVE_DA_SAMPLE_K_MAX := by
  unfold validArchiveSampleK ARCHIVE_DA_SAMPLE_K_MIN at hok
  exact of_decide_eq_true hok

/-- 旗舰定理 13（方案 C 精确基数与单块 `O(K)` 状态树写上界）：
无论在册归档节点数 `M` 是 4 台还是 10,000 台，每块分奖接收者数恒精确等于 `min(K, M)`，单块 `0x33` 写入恒不超过 `K`！ -/
theorem selectArchiveRewardRecipients_length (archives : List BondNode) (sampleK : Nat) :
    (selectArchiveRewardRecipients archives sampleK).length = min sampleK archives.length := by
  unfold selectArchiveRewardRecipients
  split
  · rename_i hle
    omega
  · exact selectVrfTopK_length archives 0 0 sampleK

/-- 旗舰定理 14（方案 C 小网直通快路径恒等定理）：
当在册归档 `M ≤ K`（如创世 4 台及前中期 `≤ 16` 台）时，原样全员返回、零方差、零额外哈希。 -/
theorem selectArchiveRewardRecipients_fast_path (archives : List BondNode) (sampleK : Nat)
    (hle : archives.length ≤ sampleK) :
    selectArchiveRewardRecipients archives sampleK = archives := by
  simp [selectArchiveRewardRecipients, hle]

/-- 旗舰定理 15（方案 C 大网封顶 VRF 抽样全排列不变性）：
当 `M > K` 且 `nodeId` 唯一时，任意 `M!` 种排列输入产出逐席位完全一致的前 `K` 名中签归档节点。 -/
theorem selectArchiveRewardRecipients_sample_perm (sampleK : Nat) {a1 a2 : List BondNode}
    (hgt : sampleK < a1.length)
    (hperm : a1.Perm a2)
    (hnodup : (a1.map (·.nodeId)).Nodup) :
    selectArchiveRewardRecipients a1 sampleK = selectArchiveRewardRecipients a2 sampleK := by
  have hlen : a1.length = a2.length := hperm.length_eq
  have h1 : ¬ (a1.length ≤ sampleK) := by omega
  have h2 : ¬ (a2.length ≤ sampleK) := by omega
  simp only [selectArchiveRewardRecipients, h1, h2, ↓reduceIte]
  exact selectVrfTopK_perm 0 0 sampleK hperm hnodup

end Lemmarium.BondSeats
