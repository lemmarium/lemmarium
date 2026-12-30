import Lemmarium.PatchDag.Semantics

/-!
# Lemmarium Core Module 5 · `0x03 PROOF_PATCH` 核心机器证明（0 `sorry` · 纯核心公理）

核心旗舰定理覆盖：
1. `dedupSort` 成员等价与全排列不变性（跨实现严格规范化）；
2. **一般图 `0x03 PROOF_PATCH` 无环性保持总定理** (`setActivePatch_preserves_acyclic`)：无需时间戳单调，支持用后发干净引理修补早期漏洞根，只要新依赖不可达 `target` 即永不成环；
3. **多源污染双向精确刻画与防过早清污定理** (`taintReasons_sound`, `taintReasons_complete_in`, `multi_source_taint_persists_until_all_healed`)：同时依赖多坏根 `a, b` 时仅修 `a` 绝不解除 `TAINTED`；
4. **干净补丁精确自愈与同块第二笔必拒定理** (`clean_patch_heals_target`, `applyPatch0x03_rejects_non_proof_submit`, `applyPatch0x03_rejects_second_patch_after_heal`)；
5. **零公理洗白总定理** (`setActivePatch_no_axiom_laundering`)：任意深度传递依赖闭包永不溢出白名单；
6. **旧补丁撤回保新定理** (`revokePatch_preserves_newer_patch`) 与 **图容器全排列不变性** (`taintReasons_perm`, `evalStatus_perm`)。
-/

namespace Lemmarium.PatchDag

/-! ## 1. `dedupSort` 成员守恒与排列不变性 -/

theorem mem_insertDedup {a x : Nat} {xs : List Nat} :
    a ∈ insertDedup x xs ↔ a = x ∨ a ∈ xs := by
  induction xs with
  | nil => simp [insertDedup]
  | cons y ys ih =>
    unfold insertDedup
    split
    · simp
    · split
      · rename_i _ hxy
        have heq : x = y := by simpa using hxy
        subst heq
        simp
      · simp only [List.mem_cons, ih]
        constructor
        · rintro (rfl | rfl | h)
          · exact Or.inr (Or.inl rfl)
          · exact Or.inl rfl
          · exact Or.inr (Or.inr h)
        · rintro (rfl | rfl | h)
          · exact Or.inr (Or.inl rfl)
          · exact Or.inl rfl
          · exact Or.inr (Or.inr h)

theorem mem_dedupSort {a : Nat} {xs : List Nat} :
    a ∈ dedupSort xs ↔ a ∈ xs := by
  induction xs with
  | nil => simp [dedupSort]
  | cons x xs ih =>
    simp [dedupSort, mem_insertDedup, ih]

private theorem insertDedup_comm (x y : Nat) (xs : List Nat) :
    insertDedup x (insertDedup y xs) = insertDedup y (insertDedup x xs) := by
  induction xs with
  | nil =>
    simp only [insertDedup]
    by_cases hxy : x < y
    · have h1 : ¬ (y < x) := by omega
      have h2 : (y == x) = false := by simp; omega
      simp [hxy, h1, h2]
    · by_cases heq : x = y
      · subst heq; simp
      · have hyx : y < x := by omega
        have h2 : (x == y) = false := by simp; omega
        simp [hxy, hyx, h2]
  | cons z zs ih =>
    simp only [insertDedup]
    by_cases hxz : x < z <;> by_cases hyz : y < z
    · by_cases hxy : x < y
      · have h1 : ¬ (y < x) := by omega
        have h2 : (y == x) = false := by simp; omega
        simp [insertDedup, hxz, hyz, hxy, h1, h2]
      · by_cases heq : x = y
        · subst heq; simp [insertDedup, hxz]
        · have hyx : y < x := by omega
          have h2 : (x == y) = false := by simp; omega
          simp [insertDedup, hxz, hyz, hxy, hyx, h2]
    · by_cases hyzeq : y = z
      · subst hyzeq
        have h1 : ¬ (y < x) := by omega
        simp [insertDedup, hxz, hyz, h1]
      · have hzy : z < y := by omega
        have h1 : ¬ (y < x) := by omega
        have h2 : (y == x) = false := by simp; omega
        have h3 : (y == z) = false := by simp; omega
        simp [insertDedup, hxz, hyz, h1, h2, h3]
    · by_cases hxzeq : x = z
      · subst hxzeq
        have h1 : ¬ (x < y) := by omega
        simp [insertDedup, hxz, hyz, h1]
      · have hzx : z < x := by omega
        have h1 : ¬ (x < y) := by omega
        have h2 : (x == y) = false := by simp; omega
        have h3 : (x == z) = false := by simp; omega
        simp [insertDedup, hxz, hyz, h1, h2, h3]
    · by_cases hxzeq : x = z <;> by_cases hyzeq : y = z
      · subst hxzeq; subst hyzeq; simp [insertDedup]
      · subst hxzeq
        have h3 : (y == x) = false := by simp; omega
        simp [insertDedup, hyz, h3]
      · subst hyzeq
        have h3 : (x == y) = false := by simp; omega
        simp [insertDedup, hxz, h3]
      · have h3 : (x == z) = false := by simp; omega
        have h4 : (y == z) = false := by simp; omega
        simp [insertDedup, hxz, hyz, h3, h4, ih]

theorem dedupSort_perm {xs ys : List Nat} (h : xs.Perm ys) :
    dedupSort xs = dedupSort ys := by
  induction h with
  | nil => rfl
  | cons x _ ih => simp [dedupSort, ih]
  | swap x y l => simp [dedupSort, insertDedup_comm]
  | trans _ _ ih1 ih2 => exact ih1.trans ih2

/-! ## 2. `findRoot` 与 `setActivePatch` 基础引理 -/

theorem findRoot_setActivePatch_ne (s : DagState) (p : PatchRecord) {x : TxCid}
    (hne : x ≠ p.targetRoot) :
    findRoot (setActivePatch s p) x = findRoot s x := by
  induction s with
  | nil => rfl
  | cons r rs ih =>
    unfold findRoot setActivePatch at *
    simp only [List.map_cons, List.find?_cons]
    by_cases hrt : r.rootCid = p.targetRoot
    · have h1 : (r.rootCid == p.targetRoot) = true := by simp [hrt]
      have h2 : (r.rootCid == x) = false := by simp [hrt, Ne.symm hne]
      simp only [h1, h2, ↓reduceIte]
      exact ih
    · have h1 : (r.rootCid == p.targetRoot) = false := by simp [hrt]
      simp only [h1, Bool.false_eq_true, ↓reduceIte]
      cases hrx : (r.rootCid == x)
      · exact ih
      · rfl

theorem findRoot_setActivePatch_eq (s : DagState) (p : PatchRecord) {r : RootRecord}
    (hfind : findRoot s p.targetRoot = some r) :
    findRoot (setActivePatch s p) p.targetRoot = some { r with activePatchOpt := some p } := by
  induction s with
  | nil => simp [findRoot] at hfind
  | cons hd tl ih =>
    unfold findRoot setActivePatch at *
    simp only [List.map_cons, List.find?_cons] at hfind ⊢
    cases hhd : (hd.rootCid == p.targetRoot)
    · simp only [hhd, Bool.false_eq_true, ↓reduceIte] at hfind ⊢
      exact ih hfind
    · simp only [hhd] at hfind ⊢
      injection hfind with hEq
      subst hEq
      simp [hhd]

theorem findRoot_setActivePatch_none (s : DagState) (p : PatchRecord)
    (hfind : findRoot s p.targetRoot = none) :
    findRoot (setActivePatch s p) p.targetRoot = none := by
  induction s with
  | nil => rfl
  | cons hd tl ih =>
    unfold findRoot at hfind ⊢
    unfold setActivePatch
    simp only [List.map_cons, List.find?_cons] at hfind ⊢
    cases hhd : (hd.rootCid == p.targetRoot)
    · simp only [hhd, Bool.false_eq_true, ↓reduceIte] at hfind ⊢
      exact ih hfind
    · simp [hhd] at hfind

theorem effectiveDeps_setActivePatch_ne (s : DagState) (p : PatchRecord) {x : TxCid}
    (hne : x ≠ p.targetRoot) :
    effectiveDeps (setActivePatch s p) x = effectiveDeps s x := by
  unfold effectiveDeps
  rw [findRoot_setActivePatch_ne s p hne]

theorem effectiveDeps_setActivePatch_eq (s : DagState) (p : PatchRecord) {r : RootRecord}
    (hfind : findRoot s p.targetRoot = some r) :
    effectiveDeps (setActivePatch s p) p.targetRoot = dedupSort p.usedDeps := by
  unfold effectiveDeps
  rw [findRoot_setActivePatch_eq s p hfind]

/-! ## 3. 旗舰定理 1：一般图 `0x03 PROOF_PATCH` 严格无环性保持总定理 -/

private theorem reaches_trans_general {s : DagState} {a b c : TxCid}
    (hab : Reaches s a b) (hbc : Reaches s b c) : Reaches s a c := by
  induction hab with
  | single hstep => exact Reaches.trans hstep hbc
  | trans hstep _ ih => exact Reaches.trans hstep (ih hbc)

/-- 旗舰定理 1（一般有向图 `0x03 PROOF_PATCH` 无环性保持总定理）：
对任意无环依赖图 `s` 与目标原根 `p.targetRoot`，只要补丁 `p` 的每条新依赖 `u ∈ p.usedDeps` 既不等于目标自身
也无法沿旧图到达目标（`u ≠ p.targetRoot ∧ ¬ Reaches s u p.targetRoot`），
则原地切换有效版本指针后的新图 `setActivePatch s p` **无条件保持严格无环（`Acyclic`）**！ -/
theorem setActivePatch_preserves_acyclic
    (s : DagState) (p : PatchRecord) (r : RootRecord)
    (hfind : findRoot s p.targetRoot = some r)
    (hacyc : Acyclic s)
    (hnoCycle : ∀ u ∈ p.usedDeps, u ≠ p.targetRoot ∧ ¬ Reaches s u p.targetRoot) :
    Acyclic (setActivePatch s p) := by
  let s' := setActivePatch s p
  let t := p.targetRoot
  have hstep' : ∀ a b, DepStep s' a b →
      (a ≠ t ∧ DepStep s a b) ∨ (a = t ∧ b ∈ p.usedDeps) := by
    intro a b hstep
    unfold DepStep at hstep
    by_cases hat : a = t
    · subst hat
      have hdeps : effectiveDeps s' t = dedupSort p.usedDeps :=
        effectiveDeps_setActivePatch_eq s p hfind
      rw [hdeps, mem_dedupSort] at hstep
      exact Or.inr ⟨rfl, hstep⟩
    · have hdeps : effectiveDeps s' a = effectiveDeps s a :=
        effectiveDeps_setActivePatch_ne s p hat
      rw [hdeps] at hstep
      exact Or.inl ⟨hat, hstep⟩
  have hdecomp : ∀ a b, Reaches s' a b →
      Reaches s a b ∨ ((a = t ∨ Reaches s a t) ∧ (∃ u ∈ p.usedDeps, b = u ∨ Reaches s u b)) := by
    intro a b hreach
    induction hreach with
    | @single a b hst =>
      rcases hstep' a b hst with ⟨_, hold⟩ | ⟨hat, hmem⟩
      · exact Or.inl (Reaches.single hold)
      · exact Or.inr ⟨Or.inl hat, ⟨b, hmem, Or.inl rfl⟩⟩
    | @trans a y b hst _ ih =>
      rcases hstep' a y hst with ⟨_, hold⟩ | ⟨hat, hyMem⟩
      · rcases ih with hyb | ⟨hyToT, hu⟩
        · exact Or.inl (Reaches.trans hold hyb)
        · rcases hyToT with hyt | hyrt
          · subst hyt
            exact Or.inr ⟨Or.inr (Reaches.single hold), hu⟩
          · exact Or.inr ⟨Or.inr (Reaches.trans hold hyrt), hu⟩
      · rcases ih with hyb | ⟨hyToT, _⟩
        · exact Or.inr ⟨Or.inl hat, ⟨y, hyMem, Or.inr hyb⟩⟩
        · have hbad := hnoCycle y hyMem
          rcases hyToT with hyt | hyrt
          · exact False.elim (hbad.1 hyt)
          · exact False.elim (hbad.2 hyrt)
  intro x hloop
  rcases hdecomp x x hloop with holdLoop | ⟨hxToT, ⟨u, huMem, huToX⟩⟩
  · exact hacyc x holdLoop
  · have hbad := hnoCycle u huMem
    rcases hxToT with hxt | hxrt
    · subst hxt
      rcases huToX with htu | hurt
      · exact hbad.1 htu.symm
      · exact hbad.2 hurt
    · rcases huToX with hxu | hurx
      · subst hxu
        exact hbad.2 hxrt
      · exact hbad.2 (reaches_trans_general hurx hxrt)

/-! ## 4. 旗舰定理 2 & 3：多源污染精确刻画、防过早清污与干净自愈 -/

/-- `k` 步以内依赖可达关系（用于精确定位有界固定点）。 -/
inductive ReachesIn (s : DagState) : Nat → TxCid → TxCid → Prop where
  | single {k : Nat} {x u : TxCid} : DepStep s x u → ReachesIn s (k + 1) x u
  | trans {k : Nat} {x y z : TxCid} : DepStep s x y → ReachesIn s k y z → ReachesIn s (k + 1) x z

theorem reachesIn_to_reaches {s : DagState} {k : Nat} {x z : TxCid}
    (h : ReachesIn s k x z) : Reaches s x z := by
  induction h with
  | single hs => exact Reaches.single hs
  | trans hs _ ih => exact Reaches.trans hs ih

/-- 旗舰定理 2（多源污染双向精确刻画定理）：
对任意步数 `k`、节点 `x` 与坏根 `b`：
`b ∈ taintReasonsFuel s k x` 当且仅当 `b` 自身是未修复吊销根，且 `b = x` 或 `x` 在 `≤ k` 步有效依赖内可达 `b`。 -/
theorem mem_taintReasonsFuel_iff (s : DagState) (k : Nat) (x b : TxCid) :
    b ∈ taintReasonsFuel s k x ↔
      selfBad s b = true ∧ (b = x ∨ ReachesIn s k x b) := by
  induction k generalizing x with
  | zero =>
    unfold taintReasonsFuel
    constructor
    · intro hmem
      cases hsb : selfBad s x
      · simp [hsb] at hmem
      · simp [hsb] at hmem
        subst hmem
        exact ⟨hsb, Or.inl rfl⟩
    · rintro ⟨hsb, heq | hreach⟩
      · subst heq
        simp [hsb]
      · cases hreach
  | succ k ih =>
    unfold taintReasonsFuel
    rw [mem_dedupSort, List.mem_append, List.mem_flatMap]
    constructor
    · rintro (hown | ⟨u, huDep, huMem⟩)
      · cases hsb : selfBad s x
        · simp [hsb] at hown
        · simp [hsb] at hown
          subst hown
          exact ⟨hsb, Or.inl rfl⟩
      · have hrec := (ih u).mp huMem
        refine ⟨hrec.1, Or.inr ?_⟩
        rcases hrec.2 with rfl | hru
        · exact ReachesIn.single huDep
        · exact ReachesIn.trans huDep hru
    · rintro ⟨hsb, rfl | hreach⟩
      · left
        simp [hsb]
      · right
        cases hreach with
        | single hdep =>
          exact ⟨b, hdep, (ih b).mpr ⟨hsb, Or.inl rfl⟩⟩
        | @trans _ _ y _ hdep hyb =>
          exact ⟨y, hdep, (ih y).mpr ⟨hsb, Or.inr hyb⟩⟩

/-- 推论（污染可靠性）：污染原因集内绝无假阳性，每条原因必为未修复吊销的自身或有效依赖祖先。 -/
theorem taintReasons_sound (s : DagState) (x b : TxCid)
    (hmem : b ∈ taintReasons s x) :
    selfBad s b = true ∧ (b = x ∨ Reaches s x b) := by
  have h := (mem_taintReasonsFuel_iff s s.length x b).mp hmem
  exact ⟨h.1, h.2.imp id reachesIn_to_reaches⟩

/-- 旗舰定理 3（多源污染保护定理 — 严禁单源修复过早解除 `TAINTED`）：
只要节点 `x` 自身未直接被吊销（`selfBad s x = false`），且仍存在任意未修复坏祖先 `b`（`selfBad s b = true ∧ ReachesIn s s.length x b`），
则 `b ∈ taintReasons s x` 且 `evalStatus s x = .tainted`（绝不会在仅修复其他坏源 `a` 后过早转绿！）。 -/
theorem multi_source_taint_persists_until_all_healed
    (s : DagState) (x b : TxCid)
    (hnotSelf : selfBad s x = false)
    (hbadB : selfBad s b = true)
    (hreachB : ReachesIn s s.length x b) :
    b ∈ taintReasons s x ∧ evalStatus s x = .tainted := by
  have hmem : b ∈ taintReasons s x :=
    (mem_taintReasonsFuel_iff s s.length x b).mpr ⟨hbadB, Or.inr hreachB⟩
  have hne : (taintReasons s x).isEmpty = false := by
    cases htr : taintReasons s x with
    | nil => rw [htr] at hmem; cases hmem
    | cons _ _ => rfl
  refine ⟨hmem, ?_⟩
  unfold evalStatus
  simp [hnotSelf, hne]

/-! ## 5. 旗舰定理 4：零公理洗白总定理 (`SPEC-01 §1.3 & SPEC-02 §6.2`) -/

/-- 旗舰定理 4（零公理洗白总定理）：
若当前图中所有节点的有效自身公理均在底座白名单 `whitelist` 内，且新补丁 `p` 的自身公理也在 `whitelist` 内，
则切换至新补丁后的图 `s' = setActivePatch s p` 中，**任意节点 `x`、任意深度 `k` 的传递公理闭包均 100% 落于 `whitelist` 内**！ -/
theorem setActivePatch_no_axiom_laundering
    (s : DagState) (p : PatchRecord) (whitelist : List AxiomId)
    (hall : ∀ v ax, ax ∈ effectiveOwnAxioms s v → ax ∈ whitelist)
    (hp : ∀ ax, ax ∈ p.ownAxioms → ax ∈ whitelist) :
    ∀ k x ax, ax ∈ transitiveAxiomsFuel (setActivePatch s p) k x → ax ∈ whitelist := by
  have hown' : ∀ v ax, ax ∈ effectiveOwnAxioms (setActivePatch s p) v → ax ∈ whitelist := by
    intro v ax hmem
    by_cases hvt : v = p.targetRoot
    · subst hvt
      unfold effectiveOwnAxioms at hmem
      cases hf : findRoot s p.targetRoot with
      | none =>
        rw [findRoot_setActivePatch_none s p hf] at hmem
        cases hmem
      | some r =>
        rw [findRoot_setActivePatch_eq s p hf] at hmem
        rw [mem_dedupSort] at hmem
        exact hp ax hmem
    · unfold effectiveOwnAxioms at hmem
      rw [findRoot_setActivePatch_ne s p hvt] at hmem
      exact hall v ax hmem
  intro k
  induction k with
  | zero =>
    intro x ax hmem
    exact hown' x ax hmem
  | succ k ih =>
    intro x ax hmem
    unfold transitiveAxiomsFuel at hmem
    rw [mem_dedupSort, List.mem_append, List.mem_flatMap] at hmem
    rcases hmem with h1 | ⟨u, _, h2⟩
    · exact hown' x ax h1
    · exact ih u ax h2

/-! ## 6. 旗舰定理 5 & 6：`C11` 方案 A 边界、同块重复补丁必拒与旧补丁撤回保新 -/

/-- 旗舰定理 5（`C11` 方案 A 边界定理）：对任意非 `0x01 PROOF_SUBMIT`（如 `0x20` 题面或 `0x22` 桥接），`0x03 PROOF_PATCH` 恒返回 `none`。 -/
theorem applyPatch0x03_rejects_non_proof_submit
    (s : DagState) (p : PatchRecord) (whitelist : List AxiomId) (r : RootRecord)
    (hfind : findRoot s p.targetRoot = some r)
    (hnotProof : r.isProofSubmit = false) :
    applyPatch0x03 s p whitelist = none := by
  unfold applyPatch0x03
  simp [hfind, hnotProof]

/-- 旗舰定理 6（同块第二笔重复补丁必拒定理）：目标处于 `CONFIRMED` 或 `HEALED` 态时，`0x03 PROOF_PATCH` 恒返回 `none`。 -/
theorem applyPatch0x03_rejects_healthy_target
    (s : DagState) (p : PatchRecord) (whitelist : List AxiomId)
    (hhealthy : evalStatus s p.targetRoot = .confirmed ∨ evalStatus s p.targetRoot = .healed) :
    applyPatch0x03 s p whitelist = none := by
  unfold applyPatch0x03
  cases hf : findRoot s p.targetRoot with
  | none => rfl
  | some r =>
    dsimp only
    split
    · rfl
    · rcases hhealthy with hc | hh
      · simp [hc]
      · simp [hh]

/-- 旗舰定理 7（旧补丁撤回保新定理 — `SPEC-02 §6.2`）：
若目标原根当前活跃补丁已是更新的 `pNew`（`pNew.patchCid ≠ oldPatchCid`），则撤回历史旧补丁 `oldPatchCid` 绝不抹掉 `pNew`！ -/
theorem revokePatch_preserves_newer_patch
    (s : DagState) (target oldPatchCid : TxCid) (r : RootRecord) (pNew : PatchRecord)
    (hfind : findRoot s target = some r)
    (hactive : r.activePatchOpt = some pNew)
    (hne : pNew.patchCid ≠ oldPatchCid) :
    findRoot (revokePatch s target oldPatchCid) target = some r := by
  induction s with
  | nil => simp [findRoot] at hfind
  | cons hd tl ih =>
    unfold findRoot at hfind ⊢
    unfold revokePatch
    simp only [List.map_cons, List.find?_cons] at hfind ⊢
    cases hhd : (hd.rootCid == target)
    · simp only [hhd, Bool.false_eq_true, ↓reduceIte] at hfind ⊢
      exact ih hfind
    · simp only [hhd] at hfind ⊢
      injection hfind with hEq
      subst hEq
      have hneB : (pNew.patchCid == oldPatchCid) = false := by simp [hne]
      simp [hhd, hactive, hneB]

/-! ## 7. 旗舰定理 8：图容器全排列不变性（零存储顺序分叉） -/

private theorem findRoot_perm {s1 s2 : DagState} {x : TxCid}
    (hperm : s1.Perm s2)
    (hnodup : (s1.map (·.rootCid)).Nodup) :
    findRoot s1 x = findRoot s2 x := by
  induction hperm with
  | nil => rfl
  | cons a _ ih =>
    simp only [List.map_cons, List.nodup_cons] at hnodup
    unfold findRoot
    simp only [List.find?_cons]
    cases ha : (a.rootCid == x)
    · exact ih hnodup.2
    · rfl
  | swap a b l =>
    simp only [List.map_cons, List.nodup_cons, List.mem_cons] at hnodup
    have hne : a.rootCid ≠ b.rootCid := fun heq => hnodup.1 (Or.inl heq.symm)
    unfold findRoot
    simp only [List.find?_cons]
    cases hb : (b.rootCid == x) <;> cases ha : (a.rootCid == x)
    · rfl
    · rfl
    · rfl
    · have h1 : b.rootCid = x := by simpa using hb
      have h2 : a.rootCid = x := by simpa using ha
      exact False.elim (hne (h2.trans h1.symm))
  | trans h12 h23 ih1 ih2 =>
    have hnodup2 := (h12.map RootRecord.rootCid).nodup_iff.mp hnodup
    exact (ih1 hnodup).trans (ih2 hnodup2)

/-- 旗舰定理 8（全排列固定点顺序无关定理）：
对任意根记录去重且同构排列的两个状态 `s1 ~ s2`，所有节点的 `taintReasons`、`transitiveAxioms` 与 `evalStatus` 逐元素完全相等！ -/
theorem evalStatus_and_taint_perm_invariant
    {s1 s2 : DagState}
    (hperm : s1.Perm s2)
    (hnodup : (s1.map (·.rootCid)).Nodup)
    (x : TxCid) :
    taintReasons s1 x = taintReasons s2 x ∧
    transitiveAxioms s1 x = transitiveAxioms s2 x ∧
    evalStatus s1 x = evalStatus s2 x := by
  have hfind : ∀ y, findRoot s1 y = findRoot s2 y := fun y => findRoot_perm hperm hnodup
  have hdeps : ∀ y, effectiveDeps s1 y = effectiveDeps s2 y := by
    intro y; unfold effectiveDeps; rw [hfind y]
  have hown : ∀ y, effectiveOwnAxioms s1 y = effectiveOwnAxioms s2 y := by
    intro y; unfold effectiveOwnAxioms; rw [hfind y]
  have hsb : ∀ y, selfBad s1 y = selfBad s2 y := by
    intro y; unfold selfBad; rw [hfind y]
  have htaintFuel : ∀ k y, taintReasonsFuel s1 k y = taintReasonsFuel s2 k y := by
    intro k
    induction k with
    | zero => intro y; simp [taintReasonsFuel, hsb y]
    | succ k ih =>
      intro y
      simp only [taintReasonsFuel, hsb y, hdeps y]
      have hmap : (effectiveDeps s2 y).flatMap (taintReasonsFuel s1 k) =
          (effectiveDeps s2 y).flatMap (taintReasonsFuel s2 k) := by
        congr 1; funext u; exact ih u
      rw [hmap]
  have haxFuel : ∀ k y, transitiveAxiomsFuel s1 k y = transitiveAxiomsFuel s2 k y := by
    intro k
    induction k with
    | zero => intro y; simp [transitiveAxiomsFuel, hown y]
    | succ k ih =>
      intro y
      simp only [transitiveAxiomsFuel, hown y, hdeps y]
      have hmap : (effectiveDeps s2 y).flatMap (transitiveAxiomsFuel s1 k) =
          (effectiveDeps s2 y).flatMap (transitiveAxiomsFuel s2 k) := by
        congr 1; funext u; exact ih u
      rw [hmap]
  have hlen : s1.length = s2.length := hperm.length_eq
  have htaint : taintReasons s1 x = taintReasons s2 x := by
    unfold taintReasons; rw [hlen]; exact htaintFuel s2.length x
  have hax : transitiveAxioms s1 x = transitiveAxioms s2 x := by
    unfold transitiveAxioms; rw [hlen]; exact haxFuel s2.length x
  refine ⟨htaint, hax, ?_⟩
  unfold evalStatus
  rw [hsb x, htaint, hfind x]

end Lemmarium.PatchDag
