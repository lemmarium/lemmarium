import Lemmarium.BftSafety.Semantics

/-!
# Lemmarium Core Module 6 · 极简真 BFT 永不双终局、双签可归责性与 WAL 锁定定理（0 `sorry` · 纯核心公理）

核心旗舰定理覆盖：
1. **有限集合法定人数交集下界定理** (`quorum_intersection_card`)：任意两份去重子集 `S₁, S₂ ⊆ W` 必满足 `|S₁| + |S₂| ≤ |W| + |S₁ ∩ S₂|`；
2. **Lemmarium 生产网 BFT 阈值安全与活性定理** (`bftQuorum_safety_and_liveness`)：对任意 `W ≥ 3f + 1`（含 `W=4, Q=3, f=1` 与 `W=5, Q=4, f=1`），必有 `2Q - W ≥ f + 1`（容错 `f` 个拜占庭）且 `Q + f ≤ W`（容错 `f` 个离线）；
3. **Tendermint-Lite 跨轮锁安全总定理（永不双终局）** (`cross_round_bft_safety`)：对任意轮次 `r₁, r₂`，只要拜占庭见证人数 `≤ f` 且诚实节点遵守 `SPEC-01 §3.3` 单次签票与跨轮锁定规则，同一高度绝不可能终局两个冲突区块（`v₁ = v₂`）！
4. **可归责安全 → `0x66 DOUBLE_SIGN_REPORT` 必提 `≥ f + 1` 份合法罚没证据定理** (`accountable_safety_extracts_0x66_slashes`) + `1-lemma` 精确罚没分账守恒 (`calcDoubleSignSlashSplit_sum`)；
5. **WAL 防双签、严禁超时改签 `NIL` 且锁绝不降级定理** (`wal_prevents_double_sign_and_nil_resign`, `wal_lock_monotone`)；
6. **`D04` 最宽重提帧预算红线定理** (`d04_repropose_always_fits_4mib`)。
-/

namespace Lemmarium.BftSafety

/-! ## 1. 有限无重列表计数与法定人数交集引理（纯构造性，零外部依赖） -/

private theorem filter_ne_length_lt {x : Nat} :
    ∀ (ys : List Nat), x ∈ ys → (ys.filter (· != x)).length < ys.length
  | [], h => by cases h
  | y :: ys, h => by
    simp only [List.filter_cons, List.length_cons]
    by_cases hyx : y = x
    · subst hyx
      have hf : (y != y) = false := by simp
      simp only [hf, Bool.false_eq_true, ↓reduceIte]
      have hle : (ys.filter (· != y)).length ≤ ys.length := List.length_filter_le _ _
      omega
    · have ht : (y != x) = true := by simp [hyx]
      simp only [ht, ↓reduceIte, List.length_cons]
      rcases List.mem_cons.mp h with rfl | hmem
      · exact False.elim (hyx rfl)
      · have ih := filter_ne_length_lt ys hmem
        omega

/-- 鸽巢计数引理：任意无重复子集 `xs ⊆ ys` 必有 `xs.length ≤ ys.length`。 -/
theorem nodup_subset_length_le :
    ∀ (xs ys : List Nat), xs.Nodup → (∀ a, a ∈ xs → a ∈ ys) → xs.length ≤ ys.length
  | [], _, _, _ => Nat.zero_le _
  | x :: xs, ys, hnd, hsub => by
    simp only [List.nodup_cons] at hnd
    have hx : x ∈ ys := hsub x (List.mem_cons_self ..)
    have hsub' : ∀ a, a ∈ xs → a ∈ ys.filter (· != x) := by
      intro a ha
      have hax : a ≠ x := fun heq => hnd.1 (heq ▸ ha)
      exact List.mem_filter.mpr ⟨hsub a (List.mem_cons_of_mem x ha), by simp [hax]⟩
    have ih := nodup_subset_length_le xs (ys.filter (· != x)) hnd.2 hsub'
    have hlt := filter_ne_length_lt ys hx
    simp only [List.length_cons]
    omega

private theorem length_filter_partition (p : Nat → Bool) :
    ∀ (xs : List Nat), (xs.filter (fun a => !(p a))).length + (xs.filter p).length = xs.length
  | [] => rfl
  | x :: xs => by
    have ih := length_filter_partition p xs
    cases hpx : p x <;> simp [hpx] <;> omega

private theorem nodup_append_of_disjoint {xs ys : List Nat}
    (hx : xs.Nodup) (hy : ys.Nodup) (hdisj : ∀ a, a ∈ xs → a ∉ ys) :
    (xs ++ ys).Nodup := by
  induction xs with
  | nil => simpa using hy
  | cons a as ih =>
    simp only [List.nodup_cons, List.cons_append] at hx ⊢
    refine ⟨?_, ih hx.2 (fun b hb => hdisj b (List.mem_cons_of_mem a hb))⟩
    intro hmem
    rcases List.mem_append.mp hmem with h1 | h2
    · exact hx.1 h1
    · exact hdisj a (List.mem_cons_self ..) h2

/-- 旗舰定理 1（有限集合法定人数交集下界定理）：
对任意见证人列表 `witnesses` 与其任意两个无重复子集 `s1, s2 ⊆ witnesses`，
恒有 `s1.length + s2.length ≤ witnesses.length + (overlapSigners s1 s2).length`！ -/
theorem quorum_intersection_card
    (witnesses s1 s2 : List WitnessId)
    (hnd1 : s1.Nodup) (hnd2 : s2.Nodup)
    (hsub1 : ∀ w, w ∈ s1 → w ∈ witnesses)
    (hsub2 : ∀ w, w ∈ s2 → w ∈ witnesses) :
    s1.length + s2.length ≤ witnesses.length + (overlapSigners s1 s2).length := by
  let only1 := s1.filter (fun w => !(s2.contains w))
  have hpart : only1.length + (overlapSigners s1 s2).length = s1.length :=
    length_filter_partition (fun w => s2.contains w) s1
  have hndOnly : only1.Nodup := hnd1.filter _
  have hdisj : ∀ a, a ∈ only1 → a ∉ s2 := by
    intro a ha ha2
    have hcond := (List.mem_filter.mp ha).2
    simp at hcond
    exact hcond ha2
  have hndUnion : (only1 ++ s2).Nodup := nodup_append_of_disjoint hndOnly hnd2 hdisj
  have hsubUnion : ∀ a, a ∈ only1 ++ s2 → a ∈ witnesses := by
    intro a ha
    rcases List.mem_append.mp ha with h1 | h2
    · exact hsub1 a (List.mem_filter.mp h1).1
    · exact hsub2 a h2
  have hle := nodup_subset_length_le (only1 ++ s2) witnesses hndUnion hsubUnion
  rw [List.length_append] at hle
  omega

/-- 纯构造性诚实节点提取引理：若无重复交集 `inter` 基数严格大于拜占庭集合 `byz`，必可构造性提取一名诚实节点 `w ∈ inter ∧ w ∉ byz`！ -/
theorem exists_honest_in_overlap (inter byz : List WitnessId)
    (hnd : inter.Nodup) (hgt : byz.length < inter.length) :
    ∃ w, w ∈ inter ∧ w ∉ byz := by
  induction inter with
  | nil => simp at hgt
  | cons x xs ih =>
    by_cases hx : x ∈ byz
    · simp only [List.nodup_cons] at hnd
      by_cases hsub : ∀ a, a ∈ xs → a ∈ byz
      · have hfull : ∀ a, a ∈ x :: xs → a ∈ byz := by
          intro a ha
          rcases List.mem_cons.mp ha with rfl | hmem
          · exact hx
          · exact hsub a hmem
        have hle := nodup_subset_length_le (x :: xs) byz (List.nodup_cons.mpr hnd) hfull
        omega
      · -- Find element in xs not in byz directly via filter
        have hpos : 0 < (xs.filter (fun a => !(byz.contains a))).length := by
          cases hf : xs.filter (fun a => !(byz.contains a)) with
          | nil =>
            exfalso
            apply hsub
            intro a ha
            have hnot : a ∉ xs.filter (fun b => !(byz.contains b)) := by rw [hf]; simp
            by_cases hab : a ∈ byz
            · exact hab
            · exfalso
              apply hnot
              apply List.mem_filter.mpr
              refine ⟨ha, ?_⟩
              simp [hab]
          | cons _ _ => simp
        cases hf : xs.filter (fun a => !(byz.contains a)) with
        | nil => rw [hf] at hpos; simp at hpos
        | cons y ys =>
          have hyMem : y ∈ xs.filter (fun a => !(byz.contains a)) := by rw [hf]; exact List.mem_cons_self ..
          have hy := List.mem_filter.mp hyMem
          have hynot : y ∉ byz := by
            have hcond := hy.2
            simp at hcond
            exact hcond
          exact ⟨y, List.mem_cons_of_mem x hy.1, hynot⟩
    · exact ⟨x, List.mem_cons_self .., hx⟩

/-! ## 2. 旗舰定理 2：Lemmarium 生产网 BFT 阈值安全与活性定理 -/

/-- 旗舰定理 2（一般 `W ≥ 3f + 1` 真 BFT 阈值安全与活性定理）：
对任意满足 `3 * f + 1 ≤ W` 的见证人规模（包含生产网创世 `W=4, Q=3, f=1` 与稳态 `W=5, Q=4, f=1`），
法定人数 `Q = bftQuorum W = ⌊2W/3⌋ + 1` 同步满足：
① 安全交集：`2 * Q ≥ W + f + 1`（任意两份法定人数证书必交于至少 `f + 1` 名见证人，必含至少 1 名诚实节点）；
② 容错活性：`Q + f ≤ W`（至多 `f` 台离线/作恶时剩余 `W - f` 名诚实节点仍可出块终局）。 -/
theorem bftQuorum_safety_and_liveness (W f : Nat) (h3f : 3 * f + 1 ≤ W) :
    W + f + 1 ≤ 2 * bftQuorum W ∧ bftQuorum W + f ≤ W := by
  unfold bftQuorum
  omega

/-- 具体生产网档位特化验证：`W = 4 (Q = 3)` 交集 `≥ 2`、`W = 5 (Q = 4)` 交集 `≥ 3`，均严格容错 `f = 1`。 -/
theorem bftQuorum_production_tiers :
    bftQuorum 4 = 3 ∧ bftQuorum 5 = 4 ∧ bftQuorum 7 = 5 ∧ bftQuorum 10 = 7 := by
  decide

/-- 旗舰定理 2b（`rc15` `f + 1 = W - Q(W) + 1` 跳轮与早期 `0x65 WANT_PROPOSAL` 接力门限安全与活性定理）：
对任意生产网 BFT 委员会规模（`1 ≤ f` 且 `3 * f + 1 ≤ W`，含 `W = 4/5/7/10`），门限 `T = bftRoundSkipThreshold W = W - Q(W) + 1` 同步满足：
① **拜占庭安全**：`f < T`（`≤ f` 名拜占庭节点永无法伪造 `T` 张票诱导诚实节点跳轮或发起无效早期 `0x65` 拉取）；
② **容错活性**：`T + f + 1 ≤ W`（即便 `f` 台节点离线/作恶且 1 台诚实见证人落后一轮或丢失直连 `0x61`，其余 `W - f - 1` 名诚实见证人仍必凑足 `T` 票完成快进与 `0x65` 接力，彻底封死 Seed-19 相位锁与 `Q - 1` 死锁）。 -/
theorem bftRoundSkipThreshold_safety_and_liveness (W f : Nat) (hf : 1 ≤ f) (h3f : 3 * f + 1 ≤ W) :
    f < bftRoundSkipThreshold W ∧ bftRoundSkipThreshold W + f + 1 ≤ W := by
  unfold bftRoundSkipThreshold bftQuorum
  omega

/-- 纯构造性 `f + 1` 诚实见证人存在定理：任意无重复投票者集合 `S` 只要满足 `|S| ≥ bftRoundSkipThreshold W` 且 `3 * |byz| + 1 ≤ W`，必可构造性提取至少一名诚实见证人 `w ∈ S ∧ w ∉ byz`（证明早期 `0x65` 接力必命中已验诚实缓存，且 `f + 1` 跳轮必有诚实见证人背书）！ -/
theorem exists_honest_in_f_plus_1_set
    (witnesses byz S : List WitnessId)
    (hndS : S.Nodup)
    (h3f : 3 * byz.length + 1 ≤ witnesses.length)
    (hge : bftRoundSkipThreshold witnesses.length ≤ S.length) :
    ∃ w, w ∈ S ∧ w ∉ byz := by
  have hgt : byz.length < S.length := by
    unfold bftRoundSkipThreshold bftQuorum at hge
    omega
  exact exists_honest_in_overlap S byz hndS hgt

/-! ## 3. 旗舰定理 3：Tendermint-Lite 单高度同轮与跨轮永不双终局总定理 (`SPEC-01 §3.3`) -/

/-- 抽象 Tendermint-Lite 单高度共识执行轨迹与诚实见证人锁定纪律 (`SPEC-01 §3.3`)。 -/
structure SingleHeightTrace where
  witnesses       : List WitnessId
  byz             : List WitnessId
  hasPrevoteQc    : Nat → BlockHash → Prop
  hasFinalityCert : Nat → BlockHash → Prop
  votedPrevote    : WitnessId → Nat → BlockHash → Prop
  votedPrecommit  : WitnessId → Nat → BlockHash → Prop
  qc_signers      : ∀ r v, hasPrevoteQc r v →
      ∃ (S : List WitnessId), S.Nodup ∧ (∀ w, w ∈ S → w ∈ witnesses ∧ votedPrevote w r v) ∧ bftQuorum witnesses.length ≤ S.length
  fc_signers      : ∀ r v, hasFinalityCert r v →
      ∃ (S : List WitnessId), S.Nodup ∧ (∀ w, w ∈ S → w ∈ witnesses ∧ votedPrecommit w r v) ∧ bftQuorum witnesses.length ≤ S.length
  fc_implies_qc   : ∀ r v, hasFinalityCert r v → hasPrevoteQc r v
  honest_unique_pv : ∀ w r v1 v2, w ∉ byz → votedPrevote w r v1 → votedPrevote w r v2 → v1 = v2
  /-- 诚实节点跨轮锁纪律：一旦在轮 `r` 对 `v` 签发非空 `PRECOMMIT`，即锁定 `(r, v)`；
  在任意后续轮 `r' > r` 绝不对冲突值 `v' ≠ v` 投 `PREVOTE`，除非存在中间轮 `r < rMid < r'` 的合法 `PrevoteQC(rMid, v')` 解锁！ -/
  honest_lock_rule : ∀ w r r' v v', w ∉ byz → votedPrecommit w r v → r < r' →
      votedPrevote w r' v' → v' ≠ v → ∃ rMid, r < rMid ∧ rMid < r' ∧ hasPrevoteQc rMid v'

private theorem no_conflicting_prevote_qc_after_finality
    (tr : SingleHeightTrace)
    (h3f : 3 * tr.byz.length + 1 ≤ tr.witnesses.length)
    (r1 : Nat) (v1 : BlockHash)
    (hfc1 : tr.hasFinalityCert r1 v1) :
    ∀ r', r1 < r' → ∀ v', tr.hasPrevoteQc r' v' → v' = v1 := by
  intro r'
  refine Nat.strongRecOn r' ?_
  intro r' ih hlt v' hpv'
  by_cases heq : v' = v1
  · exact heq
  · exfalso
    rcases tr.fc_signers r1 v1 hfc1 with ⟨Sfc, hndFc, hmemFc, hlenFc⟩
    rcases tr.qc_signers r' v' hpv' with ⟨Spv, hndPv, hmemPv, hlenPv⟩
    have hcard := quorum_intersection_card tr.witnesses Sfc Spv hndFc hndPv
      (fun w hw => (hmemFc w hw).1) (fun w hw => (hmemPv w hw).1)
    have hsafe := (bftQuorum_safety_and_liveness tr.witnesses.length tr.byz.length h3f).1
    have hgt : tr.byz.length < (overlapSigners Sfc Spv).length := by omega
    have hndInter : (overlapSigners Sfc Spv).Nodup := hndFc.filter _
    rcases exists_honest_in_overlap (overlapSigners Sfc Spv) tr.byz hndInter hgt with ⟨w, hwInter, hwHonest⟩
    have hwPair := List.mem_filter.mp hwInter
    have hwFc : tr.votedPrecommit w r1 v1 := (hmemFc w hwPair.1).2
    have hwPv : tr.votedPrevote w r' v' := (hmemPv w (List.contains_iff_mem.mp hwPair.2)).2
    rcases tr.honest_lock_rule w r1 r' v1 v' hwHonest hwFc hlt hwPv heq with ⟨rMid, hlo, hhi, hpvMid⟩
    have hvEq := ih rMid hhi hlo v' hpvMid
    exact heq hvEq

private theorem same_round_prevote_qc_unique
    (tr : SingleHeightTrace)
    (h3f : 3 * tr.byz.length + 1 ≤ tr.witnesses.length)
    (r : Nat) (v1 v2 : BlockHash)
    (h1 : tr.hasPrevoteQc r v1) (h2 : tr.hasPrevoteQc r v2) :
    v1 = v2 := by
  rcases tr.qc_signers r v1 h1 with ⟨S1, hnd1, hmem1, hlen1⟩
  rcases tr.qc_signers r v2 h2 with ⟨S2, hnd2, hmem2, hlen2⟩
  have hcard := quorum_intersection_card tr.witnesses S1 S2 hnd1 hnd2
    (fun w hw => (hmem1 w hw).1) (fun w hw => (hmem2 w hw).1)
  have hsafe := (bftQuorum_safety_and_liveness tr.witnesses.length tr.byz.length h3f).1
  have hgt : tr.byz.length < (overlapSigners S1 S2).length := by omega
  have hndInter : (overlapSigners S1 S2).Nodup := hnd1.filter _
  rcases exists_honest_in_overlap (overlapSigners S1 S2) tr.byz hndInter hgt with ⟨w, hwInter, hwHonest⟩
  have hwPair := List.mem_filter.mp hwInter
  exact tr.honest_unique_pv w r v1 v2 hwHonest
    (hmem1 w hwPair.1).2 (hmem2 w (List.contains_iff_mem.mp hwPair.2)).2

/-- 旗舰定理 3（Lemmarium 极简真 BFT 跨轮永不双终局总定理）：
只要活跃见证人数满足 `3 * |byz| + 1 ≤ |witnesses|`（例如 `W = 4, f = 1` 或 `W = 5, f = 1`），
则在任意相同或不同轮次 `r1, r2` 上诞生的任意两份合法 `FinalityCert`，其终局区块哈希**必然完全相等（`v1 = v2`）**！ -/
theorem cross_round_bft_safety
    (tr : SingleHeightTrace)
    (h3f : 3 * tr.byz.length + 1 ≤ tr.witnesses.length)
    (r1 r2 : Nat) (v1 v2 : BlockHash)
    (hfc1 : tr.hasFinalityCert r1 v1)
    (hfc2 : tr.hasFinalityCert r2 v2) :
    v1 = v2 := by
  by_cases hlt12 : r1 < r2
  · exact (no_conflicting_prevote_qc_after_finality tr h3f r1 v1 hfc1 r2 hlt12 v2 (tr.fc_implies_qc r2 v2 hfc2)).symm
  · by_cases hlt21 : r2 < r1
    · exact no_conflicting_prevote_qc_after_finality tr h3f r2 v2 hfc2 r1 hlt21 v1 (tr.fc_implies_qc r1 v1 hfc1)
    · have heq : r1 = r2 := by omega
      subst heq
      exact same_round_prevote_qc_unique tr h3f r1 v1 v2 (tr.fc_implies_qc r1 v1 hfc1) (tr.fc_implies_qc r1 v2 hfc2)

/-! ## 4. 旗舰定理 4：可归责安全 → `0x66 DOUBLE_SIGN_REPORT` 必提 `≥ 2Q - W` 份合法罚没证据 -/

theorem isNodupBool_iff_nodup : ∀ (xs : List Nat), isNodupBool xs = true ↔ xs.Nodup
  | [] => by simp [isNodupBool]
  | x :: xs => by
    simp only [isNodupBool, Bool.and_eq_true, Bool.not_eq_true', List.nodup_cons]
    have ih := isNodupBool_iff_nodup xs
    constructor
    · rintro ⟨hnot, hrest⟩
      refine ⟨?_, ih.mp hrest⟩
      intro hmem
      have hc : xs.contains x = true := List.contains_iff_mem.mpr hmem
      rw [hc] at hnot
      cases hnot
    · rintro ⟨hnot, hrest⟩
      refine ⟨?_, ih.mpr hrest⟩
      cases hc : xs.contains x
      · rfl
      · exact False.elim (hnot (List.contains_iff_mem.mp hc))

/-- 旗舰定理 4（可归责安全与 `0x66` 双签举报必提定理）：
一旦同高度、同轮次、同阶段出现两份合法但冲突的法定人数证书 `qc1.blockHash ≠ qc2.blockHash`，
则 `extractDoubleSignReports qc1 qc2 whistleblower`：
① 必提取出 **`≥ 2 * Q(W) - W`** 份（`W = 4` 时 `≥ 2` 份，`W = 5` 时 `≥ 3` 份）独立双签证据；
② 每一份证据均严格通过 `isValidDoubleSign0x66 witnesses` 校验（规范升序、合法见证人）！ -/
theorem accountable_safety_extracts_0x66_slashes
    (witnesses : List WitnessId) (qc1 qc2 : QuorumCert) (wb : WitnessId)
    (hv1 : isValidQuorumCert witnesses qc1 = true)
    (hv2 : isValidQuorumCert witnesses qc2 = true)
    (hh : qc1.height = qc2.height)
    (hr : qc1.round = qc2.round)
    (hs : qc1.step = qc2.step)
    (hne : qc1.blockHash ≠ qc2.blockHash) :
    let reports := extractDoubleSignReports qc1 qc2 wb
    2 * bftQuorum witnesses.length ≤ witnesses.length + reports.length ∧
    ∀ rep, rep ∈ reports → isValidDoubleSign0x66 witnesses rep = true := by
  unfold isValidQuorumCert at hv1 hv2
  simp only [Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at hv1 hv2
  have hnd1 : qc1.signers.Nodup := (isNodupBool_iff_nodup qc1.signers).mp hv1.1.1
  have hnd2 : qc2.signers.Nodup := (isNodupBool_iff_nodup qc2.signers).mp hv2.1.1
  have hsub1 : ∀ w, w ∈ qc1.signers → w ∈ witnesses :=
    fun w hw => List.contains_iff_mem.mp (hv1.1.2 w hw)
  have hsub2 : ∀ w, w ∈ qc2.signers → w ∈ witnesses :=
    fun w hw => List.contains_iff_mem.mp (hv2.1.2 w hw)
  have hcard := quorum_intersection_card witnesses qc1.signers qc2.signers hnd1 hnd2 hsub1 hsub2
  have hcond : (qc1.height == qc2.height && qc1.round == qc2.round &&
      qc1.step == qc2.step && qc1.blockHash != qc2.blockHash) = true := by
    simp [hh, hr, hs, hne]
  dsimp only
  unfold extractDoubleSignReports
  simp only [hcond, ↓reduceIte]
  constructor
  · rw [List.length_map]
    omega
  · intro rep hmem
    rcases List.mem_map.mp hmem with ⟨w, hwInter, rfl⟩
    have hw1 : w ∈ qc1.signers := (List.mem_filter.mp hwInter).1
    have hwMem : w ∈ witnesses := hsub1 w hw1
    unfold isValidDoubleSign0x66
    by_cases hlt : qc1.blockHash < qc2.blockHash
    · simp [hlt, hwMem, optHashLt]
    · have hgt : qc2.blockHash < qc1.blockHash :=
        Nat.lt_of_le_of_ne (Nat.le_of_not_lt hlt) hne.symm
      simp [hlt, hgt, hwMem, optHashLt]

/-- `0x66 DOUBLE_SIGN_REPORT` 罚没分账精确 `1-lemma` 守恒（举报人 `50%`，余数销毁）。 -/
theorem calcDoubleSignSlashSplit_sum (slashedTotal : Nat) :
    let (bounty, burned) := calcDoubleSignSlashSplit slashedTotal
    bounty + burned = slashedTotal ∧ bounty = slashedTotal / 2 := by
  unfold calcDoubleSignSlashSplit
  dsimp only
  omega

/-! ## 5. 旗舰定理 5 & 6：WAL 防双签/严禁超时改签 `NIL` 与 `D04` 4 MiB 重提红线 -/

/-- 旗舰定理 5（WAL 防双签与超时绝不改签 `NIL` 定理 — `SPEC-01 §3.3`）：
一旦见证人在轮 `r` 成功签发 `PRECOMMIT(r, hOpt)` 并落盘 WAL 得 `st'`：
① 同轮再次尝试签发任意 `PRECOMMIT`（包括超时改签 `NIL` 或改签冲突值 `Some(h')`）恒返回 `none`；
② 本地锁 `lockedRound` 绝不丢失或降级。 -/
theorem wal_precommit_prevents_double_sign_and_nil_resign
    (st st' : WitnessWalState) (r : Nat) (hOpt hOpt2 : Option BlockHash) (hasQc hasQc2 : Bool)
    (hok : applyWalPrecommit st r hOpt hasQc = some st') :
    applyWalPrecommit st' r hOpt2 hasQc2 = none ∧
    (∀ lr, st.lockedRound = some lr → ∃ lr', st'.lockedRound = some lr' ∧ lr ≤ lr') := by
  unfold applyWalPrecommit at hok
  split at hok
  · cases hok
  · cases hOpt with
    | none =>
      injection hok with hEq
      subst hEq
      refine ⟨?_, fun lr hlr => ⟨lr, hlr, Nat.le_refl lr⟩⟩
      unfold applyWalPrecommit hasVotedRound
      simp
    | some h =>
      dsimp only at hok
      split at hok
      · cases hok
      · injection hok with hEq
        subst hEq
        refine ⟨?_, ?_⟩
        · unfold applyWalPrecommit hasVotedRound
          simp
        · intro lr hlr
          dsimp only
          rw [hlr]
          by_cases hle : lr ≤ r
          · exact ⟨r, by simp [hle], hle⟩
          · exact ⟨lr, by simp [hle], Nat.le_refl lr⟩

/-- 旗舰定理 6（`D04` `v1.0.0-rc11` 最坏 100% `ML-DSA-44` 帧预算永不超限死锁定理）：
任意首提帧体 `≤ 8,372,224 B`（`8 MiB - 16 KiB`），即便推进至 `round = u32::MAX` 且附加最宽 5 票 `ML-DSA-44` `PrevoteQC`（`12,344 B ≤ 16 KiB`），
重提帧体恒满足 `≤ 8,388,608 B (8 MiB)`，绝不出现“首提能送达、锁后重提被拒”死锁。 -/
theorem d04_repropose_always_fits_8mib (r0BodyBytes : Nat)
    (hle : r0BodyBytes ≤ MAX_PROPOSE_R0_BYTES) :
    r0BodyBytes + MAX_REPROPOSE_OVERHEAD ≤ MAX_FRAME_PROPOSE_BYTES := by
  unfold MAX_PROPOSE_R0_BYTES MAX_REPROPOSE_OVERHEAD MAX_FRAME_PROPOSE_BYTES at *
  omega

/-- 旗舰定理 7（`v1.0.0-rc11` `0x31` 钱包公钥缓存不可篡改与防跨算法顶替定理）：
一旦钱包首次花费将公钥 `cpk` 缓存入 `0x31`，此后任意合法解析（无论后续交易填 `none` 省 `1,316 B` 还是并发首花重复附带 `some pk`），
返回公钥必恒等于 `cpk`，且附带任意 `pk ≠ cpk`（含跨算法切换）必返回 `none`！ -/
theorem resolveWalletPubKey_cached_immutable
    (cpk : TaggedPubKey) (supplied : Option TaggedPubKey) (f : TaggedPubKey → Bool) :
    (∀ res, resolveWalletPubKey (some cpk) supplied f = some res → res = cpk) ∧
    (∀ pk, pk ≠ cpk → resolveWalletPubKey (some cpk) (some pk) f = none) := by
  constructor
  · intro res hok
    cases supplied with
    | none =>
      simp only [resolveWalletPubKey] at hok
      injection hok with hEq
      exact hEq.symm
    | some pk =>
      simp only [resolveWalletPubKey] at hok
      by_cases heq : pk = cpk
      · simp [heq] at hok
        exact hok.symm
      · have hf : (pk == cpk) = false := by simp [heq]
        simp [hf] at hok
  · intro pk hne
    unfold resolveWalletPubKey
    have hf : (pk == cpk) = false := by simp [hne]
    simp [hf]

end Lemmarium.BftSafety
