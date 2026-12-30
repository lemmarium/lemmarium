import Lemmarium.Unbond0x02.Semantics

/-!
# Lemmarium Pilot 1a · 四条核心性质、跨块守恒与等号对照反例的形式化证明

所有定理均不依赖 `sorry` 或自定义公理，且显式列出前置前提。
-/

namespace Lemmarium.Unbond0x02

/-! ## 1. 钱包账本精确算术引理 -/

theorem walletBalance_creditPos_self (ws : WalletMap) (w : WalletId) (amt : Lemma) :
    walletBalance (creditWalletPos ws w amt) w = walletBalance ws w + amt := by
  induction ws with
  | nil =>
    simp [creditWalletPos, walletBalance]
  | cons hd tl ih =>
    rcases hd with ⟨k, v⟩
    by_cases hkw : k = w
    · subst hkw
      simp [creditWalletPos, walletBalance, Nat.add_right_comm]
    · have hkbeq : (k == w) = false := beq_false_of_ne hkw
      simp [creditWalletPos, hkbeq, walletBalance, ih]

theorem walletBalance_credit_self (ws : WalletMap) (w : WalletId) (amt : Lemma) :
    walletBalance (creditWallet ws w amt) w = walletBalance ws w + amt := by
  unfold creditWallet
  by_cases h0 : amt = 0
  · subst h0
    simp
  · have hbeq : (amt == 0) = false := beq_false_of_ne h0
    simp only [hbeq, Bool.false_eq_true, ↓reduceIte]
    exact walletBalance_creditPos_self ws w amt

theorem walletBalance_creditPos_other (ws : WalletMap) (w w' : WalletId) (amt : Lemma)
    (hne : w' ≠ w) :
    walletBalance (creditWalletPos ws w amt) w' = walletBalance ws w' := by
  have hww' : (w == w') = false := beq_false_of_ne (Ne.symm hne)
  induction ws with
  | nil =>
    simp [creditWalletPos, walletBalance, hww']
  | cons hd tl ih =>
    rcases hd with ⟨k, v⟩
    by_cases hkw : k = w
    · subst hkw
      simp [creditWalletPos, walletBalance, hww']
    · have hkbeq : (k == w) = false := beq_false_of_ne hkw
      simp [creditWalletPos, hkbeq, walletBalance, ih]

theorem walletBalance_credit_other (ws : WalletMap) (w w' : WalletId) (amt : Lemma)
    (hne : w' ≠ w) :
    walletBalance (creditWallet ws w amt) w' = walletBalance ws w' := by
  unfold creditWallet
  by_cases h0 : amt = 0
  · subst h0
    simp
  · have hbeq : (amt == 0) = false := beq_false_of_ne h0
    simp only [hbeq, Bool.false_eq_true, ↓reduceIte]
    exact walletBalance_creditPos_other ws w w' amt hne

theorem totalWalletBalances_creditPos (ws : WalletMap) (w : WalletId) (amt : Lemma) :
    totalWalletBalances (creditWalletPos ws w amt) = totalWalletBalances ws + amt := by
  induction ws with
  | nil =>
    simp [creditWalletPos, totalWalletBalances]
  | cons hd tl ih =>
    rcases hd with ⟨k, v⟩
    by_cases hkw : k = w
    · subst hkw
      simp [creditWalletPos, totalWalletBalances, Nat.add_right_comm]
    · have hkbeq : (k == w) = false := beq_false_of_ne hkw
      simp [creditWalletPos, hkbeq, totalWalletBalances, ih, Nat.add_assoc]

theorem totalWalletBalances_credit (ws : WalletMap) (w : WalletId) (amt : Lemma) :
    totalWalletBalances (creditWallet ws w amt) = totalWalletBalances ws + amt := by
  unfold creditWallet
  by_cases h0 : amt = 0
  · subst h0
    simp
  · have hbeq : (amt == 0) = false := beq_false_of_ne h0
    simp only [hbeq, Bool.false_eq_true, ↓reduceIte]
    exact totalWalletBalances_creditPos ws w amt

/-! ## 2. 阶段 6.5 不触碰底仓、钱包与销毁账 -/

theorem applyPhase65Event_preserves_money (s : State) (ev : Phase65Event) :
    (applyPhase65Event s ev).bond = s.bond ∧
    (applyPhase65Event s ev).wallets = s.wallets ∧
    (applyPhase65Event s ev).burnedTotal = s.burnedTotal ∧
    (applyPhase65Event s ev).revoked = s.revoked ∧
    (applyPhase65Event s ev).trackedNodeId = s.trackedNodeId := by
  cases ev with
  | seatPanel cid =>
    unfold applyPhase65Event
    cases hfc : findCase s.cases cid with
    | none => simp [hfc]
    | some c =>
      simp only [hfc]
      by_cases hst : c.status = .pendingPanel
      · simp [hst]
      · simp [hst]
  | unseatPanel cid =>
    unfold applyPhase65Event
    cases hfc : findCase s.cases cid with
    | none => simp [hfc]
    | some c =>
      simp only [hfc]
      by_cases hst : c.status = .inReview
      · simp [hst]
      · simp [hst]

theorem applyPhase65_preserves_money (s : State) (evts : List Phase65Event) :
    (applyPhase65 s evts).bond = s.bond ∧
    (applyPhase65 s evts).wallets = s.wallets ∧
    (applyPhase65 s evts).burnedTotal = s.burnedTotal ∧
    (applyPhase65 s evts).revoked = s.revoked ∧
    (applyPhase65 s evts).trackedNodeId = s.trackedNodeId := by
  induction evts generalizing s with
  | nil => simp [applyPhase65]
  | cons ev rest ih =>
    simp only [applyPhase65]
    have h1 := applyPhase65Event_preserves_money s ev
    have h2 := ih (applyPhase65Event s ev)
    exact ⟨h2.1.trans h1.1, h2.2.1.trans h1.2.1, h2.2.2.1.trans h1.2.2.1,
      h2.2.2.2.1.trans h1.2.2.2.1, h2.2.2.2.2.trans h1.2.2.2.2⟩

/-! ## 3. 底仓已清零（`bond = none`）永不复活 -/

theorem slashTrackedBond_none (s : State) (beneficiary : WalletId) (h : s.bond = none) :
    (slashTrackedBond s beneficiary).1.bond = none ∧
    (slashTrackedBond s beneficiary).2.slashedAmount = 0 ∧
    (slashTrackedBond s beneficiary).2.slashed = false := by
  simp [slashTrackedBond, h]

theorem slashTrackedBond_slashed_imp_none (s : State) (beneficiary : WalletId)
    (h : (slashTrackedBond s beneficiary).2.slashed = true) :
    (slashTrackedBond s beneficiary).1.bond = none := by
  unfold slashTrackedBond at h ⊢
  cases hb : s.bond with
  | none => simp [hb] at h
  | some e => simp

theorem applyPhase2Event_none (s : State) (ev : Phase2Event) (h : s.bond = none) :
    (applyPhase2Event s ev).1.bond = none ∧
    (applyPhase2Event s ev).2.slashedAmount = 0 ∧
    (applyPhase2Event s ev).2.slashed = false := by
  cases ev with
  | doubleSignSlash target wb =>
    unfold applyPhase2Event
    by_cases ht : target = s.trackedNodeId
    · simp only [ht, beq_self_eq_true, ↓reduceIte]
      exact slashTrackedBond_none s wb h
    · have hne : (target == s.trackedNodeId) = false := beq_false_of_ne ht
      simp [hne, h]
  | resolveDispute cid ruling offending =>
    unfold applyPhase2Event
    cases hfc : findCase s.cases cid with
    | none => simp [hfc, h]
    | some c =>
      simp only [hfc]
      by_cases hst : c.status = .inReview
      · simp only [hst, beq_self_eq_true, ↓reduceIte]
        cases ruling with
        | upheldCommitteeLie pw =>
          by_cases hv : (!offending.isEmpty && offending.all (fun n => c.atRiskNodes.contains n)) = true
          · simp only [hv, ↓reduceIte]
            by_cases hin : offending.contains s.trackedNodeId = true
            · simp only [hin, ↓reduceIte]
              exact slashTrackedBond_none _ pw h
            · simp only [hin, Bool.false_eq_true, ↓reduceIte]
              simp [h]
          · simp only [hv, Bool.false_eq_true, ↓reduceIte]
            simp [h]
        | upheldKernelOrExportBug => simp [h]
        | dismissed => simp [h]
      · have hne : (c.status == .inReview) = false := beq_false_of_ne hst
        simp [hne, h]
  | fileDispute cid atRisk =>
    unfold applyPhase2Event
    by_cases hnone : (findCase s.cases cid).isNone = true
    · simp [hnone, h]
    · simp [hnone, h]

theorem applyPhase2_none (s : State) (evts : List Phase2Event) (h : s.bond = none) :
    (applyPhase2 s evts).1.bond = none ∧
    (applyPhase2 s evts).2.slashedAmount = 0 ∧
    (applyPhase2 s evts).2.slashed = false := by
  induction evts generalizing s with
  | nil => exact ⟨h, rfl, rfl⟩
  | cons ev rest ih =>
    unfold applyPhase2
    have h1 := applyPhase2Event_none s ev h
    rcases heq1 : applyPhase2Event s ev with ⟨s1, o1⟩
    rw [heq1] at h1
    dsimp only at h1 ⊢
    have h2 := ih s1 h1.1
    rcases heq2 : applyPhase2 s1 rest with ⟨s2, o2⟩
    rw [heq2] at h2
    dsimp only at h2 ⊢
    simp [h1.2.1, h1.2.2, h2.1, h2.2.1, h2.2.2]

theorem applyPhase2Event_slashed_imp_none (s : State) (ev : Phase2Event)
    (h : (applyPhase2Event s ev).2.slashed = true) :
    (applyPhase2Event s ev).1.bond = none := by
  cases ev with
  | doubleSignSlash target wb =>
    unfold applyPhase2Event at h ⊢
    by_cases ht : target = s.trackedNodeId
    · simp only [ht, beq_self_eq_true, ↓reduceIte] at h ⊢
      exact slashTrackedBond_slashed_imp_none s wb h
    · have hne : (target == s.trackedNodeId) = false := beq_false_of_ne ht
      simp [hne] at h
  | resolveDispute cid ruling offending =>
    unfold applyPhase2Event at h ⊢
    cases hfc : findCase s.cases cid with
    | none => simp [hfc] at h
    | some c =>
      simp only [hfc] at h ⊢
      by_cases hst : c.status = .inReview
      · simp only [hst, beq_self_eq_true, ↓reduceIte] at h ⊢
        cases ruling with
        | upheldCommitteeLie pw =>
          by_cases hv : (!offending.isEmpty && offending.all (fun n => c.atRiskNodes.contains n)) = true
          · simp only [hv, ↓reduceIte] at h ⊢
            by_cases hin : offending.contains s.trackedNodeId = true
            · simp only [hin, ↓reduceIte] at h ⊢
              exact slashTrackedBond_slashed_imp_none _ pw h
            · simp only [hin, Bool.false_eq_true, ↓reduceIte] at h
          · simp only [hv, Bool.false_eq_true, ↓reduceIte] at h
        | upheldKernelOrExportBug => simp at h
        | dismissed => simp at h
      · have hne : (c.status == .inReview) = false := beq_false_of_ne hst
        simp [hne] at h
  | fileDispute cid atRisk =>
    unfold applyPhase2Event at h ⊢
    by_cases hnone : (findCase s.cases cid).isNone = true
    · simp [hnone] at h
    · simp [hnone] at h

theorem applyPhase2_slashed_imp_none (s : State) (evts : List Phase2Event)
    (h : (applyPhase2 s evts).2.slashed = true) :
    (applyPhase2 s evts).1.bond = none := by
  induction evts generalizing s with
  | nil => simp [applyPhase2] at h
  | cons ev rest ih =>
    unfold applyPhase2 at h ⊢
    rcases heq1 : applyPhase2Event s ev with ⟨s1, o1⟩
    rcases heq2 : applyPhase2 s1 rest with ⟨s2, o2⟩
    simp only [heq1, heq2] at h ⊢
    rcases Bool.or_eq_true_iff.mp h with h1 | h2
    · have hnone1 : s1.bond = none := by
        have := applyPhase2Event_slashed_imp_none s ev (by rw [heq1]; exact h1)
        rw [heq1] at this
        exact this
      have := (applyPhase2_none s1 rest hnone1).1
      rw [heq2] at this
      exact this
    · have := ih s1 (by rw [heq2]; exact h2)
      rw [heq2] at this
      exact this

theorem applyPhase5_none (rule : UnlockRule) (h : BlockHeight) (s : State)
    (hb : s.bond = none) :
    (applyPhase5 rule h s).1 = s ∧
    (applyPhase5 rule h s).2.refundAmount = 0 ∧
    (applyPhase5 rule h s).2.refundRecipient = none := by
  simp [applyPhase5, hb]

theorem stepBlock_none (rule : UnlockRule) (blk : BlockInput) (s : State)
    (hb : s.bond = none) :
    (stepBlock rule blk s).1.bond = none ∧
    (stepBlock rule blk s).2.slashedAmount = 0 ∧
    (stepBlock rule blk s).2.slashedInPhase2 = false ∧
    (stepBlock rule blk s).2.refundAmount = 0 ∧
    (stepBlock rule blk s).2.refundRecipient = none ∧
    (stepBlock rule blk s).2.bondAfterPhase2 = none ∧
    (stepBlock rule blk s).2.bondAfterPhase5 = none := by
  unfold stepBlock
  have h2 := applyPhase2_none s blk.phase2Events hb
  rcases heq2 : applyPhase2 s blk.phase2Events with ⟨s2, out2⟩
  rw [heq2] at h2
  dsimp only at h2 ⊢
  have h5 := applyPhase5_none rule blk.height s2 h2.1
  rcases heq5 : applyPhase5 rule blk.height s2 with ⟨s5, out5⟩
  rw [heq5] at h5
  dsimp only at h5 ⊢
  have h65 := applyPhase65_preserves_money s5 blk.phase65Events
  refine ⟨?_, h2.2.1, h2.2.2, h5.2.1, h5.2.2, h2.1, ?_⟩
  · rw [h65.1, h5.1, h2.1]
  · rw [h5.1, h2.1]

theorem runTrace_none (rule : UnlockRule) (s : State) (blks : List BlockInput)
    (hb : s.bond = none) :
    (runTrace rule s blks).1.bond = none ∧
    ∀ t ∈ (runTrace rule s blks).2,
      t.refundAmount = 0 ∧ t.refundRecipient = none ∧ t.slashedAmount = 0 := by
  induction blks generalizing s with
  | nil =>
    simp [runTrace, hb]
  | cons blk rest ih =>
    unfold runTrace
    have hstep := stepBlock_none rule blk s hb
    rcases hs : stepBlock rule blk s with ⟨s1, tr⟩
    rw [hs] at hstep
    dsimp only at hstep ⊢
    have hrest := ih s1 hstep.1
    rcases hr : runTrace rule s1 rest with ⟨sFinal, trs⟩
    rw [hr] at hrest
    dsimp only at hrest ⊢
    refine ⟨hrest.1, ?_⟩
    intro t ht
    rcases List.mem_cons.mp ht with rfl | hmem
    · exact ⟨hstep.2.2.2.1, hstep.2.2.2.2.1, hstep.2.1⟩
    · exact hrest.2 t hmem

/-! ## 4. 四条核心性质（对应 `formalize_proposal.md` §3） -/

/-- **性质 1 · 保留锁仓（阶段 5）**：
若阶段 2 后底仓仍在 (`s2.bond = some entry`)，且尚未到期 (`h < entry.unlockBlock`)
或仍受未决关联案阻断 (`hasActiveCaseAtRisk s2.cases entry.nodeId = true`)，
则阶段 5 保留原锁仓记录且不产生任何退款与钱包变动。 -/
theorem prop1_retain_bond_when_not_due_or_blocked
    (s2 : State) (entry : UnbondEntry) (h : BlockHeight)
    (hBond : s2.bond = some entry)
    (hGuard : h < entry.unlockBlock ∨ hasActiveCaseAtRisk s2.cases entry.nodeId = true) :
    (applyPhase5 .le h s2).1 = s2 ∧
    (applyPhase5 .le h s2).1.bond = some entry ∧
    (applyPhase5 .le h s2).2.refundAmount = 0 ∧
    (applyPhase5 .le h s2).2.refundRecipient = none := by
  have hCondFalse :
      (UnlockRule.le.isDue entry.unlockBlock h && !hasActiveCaseAtRisk s2.cases entry.nodeId) = false := by
    rcases hGuard with hlt | hblk
    · have hnotle : ¬ (entry.unlockBlock ≤ h) := Nat.not_le.mpr hlt
      simp [UnlockRule.isDue, hnotle]
    · simp [hblk]
  simp [applyPhase5, hBond, hCondFalse]

/-- **性质 1 · 整块封装版**：阶段 2 后底仓仍在且未到期或受阻时，整块执行完毕底仓依然保留、
本块退款为 `0` 且钱包保持阶段 2 后原状。 -/
theorem prop1_stepBlock_retain_bond
    (s : State) (blk : BlockInput) (entry : UnbondEntry)
    (hBond : (applyPhase2 s blk.phase2Events).1.bond = some entry)
    (hGuard : blk.height < entry.unlockBlock ∨
      hasActiveCaseAtRisk (applyPhase2 s blk.phase2Events).1.cases entry.nodeId = true) :
    let (sEnd, tr) := stepBlock .le blk s
    tr.bondAfterPhase5 = some entry ∧
    tr.refundAmount = 0 ∧
    tr.refundRecipient = none ∧
    sEnd.bond = some entry ∧
    sEnd.wallets = (applyPhase2 s blk.phase2Events).1.wallets := by
  unfold stepBlock
  rcases heq2 : applyPhase2 s blk.phase2Events with ⟨s2, out2⟩
  rw [heq2] at hBond hGuard
  dsimp only at hBond hGuard ⊢
  have h5 := prop1_retain_bond_when_not_due_or_blocked s2 entry blk.height hBond hGuard
  rcases heq5 : applyPhase5 .le blk.height s2 with ⟨s5, out5⟩
  rw [heq5] at h5
  dsimp only at h5 ⊢
  have h65 := applyPhase65_preserves_money s5 blk.phase65Events
  refine ⟨h5.2.1, h5.2.2.1, h5.2.2.2, ?_, ?_⟩
  · rw [h65.1, h5.2.1]
  · rw [h65.2.1, h5.1]

/-- **性质 2 · 罚没优先（当块及任意后续区块）**：
若阶段 2 已罚没该笔底仓 (`(applyPhase2 s blk.phase2Events).2.slashed = true`)，
则在当块及任意有限后续区块轨迹 `future` 中，均不再产生退款且 `0x02` 保持删除。 -/
theorem prop2_slash_precedence_same_and_future_blocks
    (rule : UnlockRule) (s : State) (blk : BlockInput) (future : List BlockInput)
    (hSlash : (applyPhase2 s blk.phase2Events).2.slashed = true) :
    let (sNext, tr) := stepBlock rule blk s
    let (sFinal, futureTraces) := runTrace rule sNext future
    tr.slashedInPhase2 = true ∧
    tr.bondAfterPhase2 = none ∧
    tr.bondAfterPhase5 = none ∧
    tr.refundAmount = 0 ∧
    tr.refundRecipient = none ∧
    sNext.bond = none ∧
    sFinal.bond = none ∧
    (∀ t ∈ futureTraces, t.refundAmount = 0 ∧ t.refundRecipient = none) := by
  unfold stepBlock
  have hNone2 := applyPhase2_slashed_imp_none s blk.phase2Events hSlash
  rcases heq2 : applyPhase2 s blk.phase2Events with ⟨s2, out2⟩
  rw [heq2] at hSlash hNone2
  dsimp only at hSlash hNone2 ⊢
  have h5 := applyPhase5_none rule blk.height s2 hNone2
  rcases heq5 : applyPhase5 rule blk.height s2 with ⟨s5, out5⟩
  rw [heq5] at h5
  dsimp only at h5 ⊢
  have h65 := applyPhase65_preserves_money s5 blk.phase65Events
  have hNoneNext : (applyPhase65 s5 blk.phase65Events).bond = none := by
    rw [h65.1, h5.1, hNone2]
  have hFut := runTrace_none rule (applyPhase65 s5 blk.phase65Events) future hNoneNext
  rcases hrf : runTrace rule (applyPhase65 s5 blk.phase65Events) future with ⟨sFinal, futureTraces⟩
  rw [hrf] at hFut
  dsimp only at hFut ⊢
  refine ⟨hSlash, hNone2, ?_, h5.2.1, h5.2.2, hNoneNext, hFut.1, ?_⟩
  · rw [h5.1, hNone2]
  · intro t ht
    have hm := hFut.2 t ht
    exact ⟨hm.1, hm.2.1⟩

/-- **性质 3 · 及时退款（阶段 5，不假定所有案件最终都会结案）**：
进入阶段 5 时，若记录仍在 (`s2.bond = some entry`)、已到期 (`entry.unlockBlock ≤ h`)
且无未决关联案阻断 (`hasActiveCaseAtRisk s2.cases entry.nodeId = false`)，
则在规范规则 `.le` 下必须在本次清账全额支付给记录中的 `entry.rewardWallet`、
保持其余钱包不变并删除 `0x02` 记录。 -/
theorem prop3_timely_refund_when_due_and_unblocked
    (s2 : State) (entry : UnbondEntry) (h : BlockHeight)
    (hBond : s2.bond = some entry)
    (hDue : entry.unlockBlock ≤ h)
    (hUnblocked : hasActiveCaseAtRisk s2.cases entry.nodeId = false) :
    let (s5, out) := applyPhase5 .le h s2
    s5.bond = none ∧
    s5.walletBalance entry.rewardWallet = s2.walletBalance entry.rewardWallet + entry.bondLemma ∧
    (∀ w, w ≠ entry.rewardWallet → s5.walletBalance w = s2.walletBalance w) ∧
    out.refundAmount = entry.bondLemma ∧
    out.refundRecipient = some entry.rewardWallet := by
  have hCondTrue :
      (UnlockRule.le.isDue entry.unlockBlock h && !hasActiveCaseAtRisk s2.cases entry.nodeId) = true := by
    simp [UnlockRule.isDue, hDue, hUnblocked]
  simp only [applyPhase5, hBond, hCondTrue, ↓reduceIte, State.walletBalance]
  refine ⟨trivial, ?_, ?_, trivial, trivial⟩
  · exact walletBalance_credit_self s2.wallets entry.rewardWallet entry.bondLemma
  · intro w hne
    exact walletBalance_credit_other s2.wallets entry.rewardWallet w entry.bondLemma hne

/-- **性质 3 · 整块封装版**。 -/
theorem prop3_stepBlock_timely_refund
    (s : State) (blk : BlockInput) (entry : UnbondEntry)
    (hBond : (applyPhase2 s blk.phase2Events).1.bond = some entry)
    (hDue : entry.unlockBlock ≤ blk.height)
    (hUnblocked : hasActiveCaseAtRisk (applyPhase2 s blk.phase2Events).1.cases entry.nodeId = false) :
    let (sEnd, tr) := stepBlock .le blk s
    tr.bondAfterPhase5 = none ∧
    tr.refundAmount = entry.bondLemma ∧
    tr.refundRecipient = some entry.rewardWallet ∧
    sEnd.bond = none ∧
    sEnd.walletBalance entry.rewardWallet =
      (applyPhase2 s blk.phase2Events).1.walletBalance entry.rewardWallet + entry.bondLemma := by
  unfold stepBlock
  rcases heq2 : applyPhase2 s blk.phase2Events with ⟨s2, out2⟩
  rw [heq2] at hBond hUnblocked
  dsimp only at hBond hUnblocked ⊢
  have h5 := prop3_timely_refund_when_due_and_unblocked s2 entry blk.height hBond hDue hUnblocked
  rcases heq5 : applyPhase5 .le blk.height s2 with ⟨s5, out5⟩
  rw [heq5] at h5
  dsimp only at h5 ⊢
  have h65 := applyPhase65_preserves_money s5 blk.phase65Events
  refine ⟨h5.1, h5.2.2.2.1, h5.2.2.2.2, ?_, ?_⟩
  · rw [h65.1, h5.1]
  · unfold State.walletBalance
    rw [h65.2.1]
    exact h5.2.1

/-! ## 5. 性质 4 · 幂等性、至多一次退款与全系统金额守恒 -/

/-- **性质 4a · 重复清账幂等**：连续执行两次阶段 5 清账，第二次必不再改变账本且退款为 `0`。 -/
theorem prop4a_phase5_idempotent (rule : UnlockRule) (h : BlockHeight) (s : State) :
    let (s1, _) := applyPhase5 rule h s
    let (s2, out2) := applyPhase5 rule h s1
    s2 = s1 ∧ out2.refundAmount = 0 ∧ out2.refundRecipient = none := by
  unfold applyPhase5
  cases hb : s.bond with
  | none => simp [hb]
  | some entry =>
    dsimp only
    by_cases hcond : (rule.isDue entry.unlockBlock h && !hasActiveCaseAtRisk s.cases entry.nodeId) = true
    · simp [hcond]
    · simp [hcond, hb]

/-- **性质 4b · 阶段 5 精确守恒**：钱包增量严格等于锁仓减少额，且不产生销毁变动。 -/
theorem prop4b_phase5_exact_delta_conservation (rule : UnlockRule) (h : BlockHeight) (s : State) :
    let (s', out) := applyPhase5 rule h s
    s'.bondAmount + out.refundAmount = s.bondAmount ∧
    s'.totalWalletBalances = s.totalWalletBalances + out.refundAmount ∧
    s'.burnedTotal = s.burnedTotal ∧
    s'.totalAssets = s.totalAssets := by
  unfold applyPhase5
  cases hb : s.bond with
  | none =>
    simp [State.bondAmount, State.totalAssets, hb]
  | some entry =>
    dsimp only
    by_cases hcond : (rule.isDue entry.unlockBlock h && !hasActiveCaseAtRisk s.cases entry.nodeId) = true
    · simp only [hcond, ↓reduceIte, State.bondAmount, State.totalWalletBalances, State.totalAssets, hb]
      have hw := totalWalletBalances_credit s.wallets entry.rewardWallet entry.bondLemma
      refine ⟨Nat.zero_add _, hw, trivial, ?_⟩
      rw [hw]
      simp [Nat.zero_add, Nat.add_comm, Nat.add_left_comm]
    · simp [hcond, State.bondAmount, State.totalAssets, hb]

/-! ### 跨阶段全系统守恒与底仓流出精确划分 -/

def refundCount : List StepTrace → Nat
  | [] => 0
  | t :: rest => (if t.refunded then 1 else 0) + refundCount rest

def totalRefunded : List StepTrace → Lemma
  | [] => 0
  | t :: rest => t.refundAmount + totalRefunded rest

def totalSlashed : List StepTrace → Lemma
  | [] => 0
  | t :: rest => t.slashedAmount + totalSlashed rest

theorem slashTrackedBond_conservation (s : State) (beneficiary : WalletId) :
    let (s', out) := slashTrackedBond s beneficiary
    s'.bondAmount + out.slashedAmount = s.bondAmount ∧
    s'.totalAssets = s.totalAssets := by
  unfold slashTrackedBond
  cases hb : s.bond with
  | none =>
    simp [State.bondAmount, State.totalAssets, State.totalWalletBalances, hb]
  | some entry =>
    simp only [hb, State.bondAmount, State.totalWalletBalances, State.totalAssets]
    have hw := totalWalletBalances_credit s.wallets beneficiary (entry.bondLemma / 2)
    have hsplit : entry.bondLemma / 2 + (entry.bondLemma - entry.bondLemma / 2) = entry.bondLemma := by
      have hle : entry.bondLemma / 2 ≤ entry.bondLemma := Nat.div_le_self _ _
      exact Nat.add_sub_cancel' hle
    refine ⟨Nat.zero_add _, ?_⟩
    rw [hw]
    calc
      0 + (totalWalletBalances s.wallets + entry.bondLemma / 2) +
          (s.burnedTotal + (entry.bondLemma - entry.bondLemma / 2))
        = (entry.bondLemma / 2 + (entry.bondLemma - entry.bondLemma / 2)) +
          totalWalletBalances s.wallets + s.burnedTotal := by
            simp [Nat.zero_add, Nat.add_assoc, Nat.add_left_comm, Nat.add_comm]
      _ = entry.bondLemma + totalWalletBalances s.wallets + s.burnedTotal := by
            rw [hsplit]

theorem applyPhase2Event_conservation (s : State) (ev : Phase2Event) :
    let (s', out) := applyPhase2Event s ev
    s'.bondAmount + out.slashedAmount = s.bondAmount ∧
    s'.totalAssets = s.totalAssets := by
  cases ev with
  | doubleSignSlash target wb =>
    unfold applyPhase2Event
    by_cases ht : target = s.trackedNodeId
    · simp only [ht, beq_self_eq_true, ↓reduceIte]
      exact slashTrackedBond_conservation s wb
    · have hne : (target == s.trackedNodeId) = false := beq_false_of_ne ht
      simp [hne]
  | resolveDispute cid ruling offending =>
    unfold applyPhase2Event
    cases hfc : findCase s.cases cid with
    | none => simp [hfc]
    | some c =>
      simp only [hfc]
      by_cases hst : c.status = .inReview
      · simp only [hst, beq_self_eq_true, ↓reduceIte]
        cases ruling with
        | upheldCommitteeLie pw =>
          by_cases hv : (!offending.isEmpty && offending.all (fun n => c.atRiskNodes.contains n)) = true
          · simp only [hv, ↓reduceIte]
            by_cases hin : offending.contains s.trackedNodeId = true
            · simp only [hin, ↓reduceIte]
              exact slashTrackedBond_conservation _ pw
            · simp only [hin, Bool.false_eq_true, ↓reduceIte]
              simp [State.bondAmount, State.totalAssets, State.totalWalletBalances]
          · simp only [hv, Bool.false_eq_true, ↓reduceIte]
            simp
        | upheldKernelOrExportBug =>
          simp [State.bondAmount, State.totalAssets, State.totalWalletBalances]
        | dismissed =>
          simp [State.bondAmount, State.totalAssets, State.totalWalletBalances]
      · have hne : (c.status == .inReview) = false := beq_false_of_ne hst
        simp [hne]
  | fileDispute cid atRisk =>
    unfold applyPhase2Event
    by_cases hnone : (findCase s.cases cid).isNone = true
    · simp [hnone, State.bondAmount, State.totalAssets, State.totalWalletBalances]
    · simp [hnone]

theorem applyPhase2_conservation (s : State) (evts : List Phase2Event) :
    let (s', out) := applyPhase2 s evts
    s'.bondAmount + out.slashedAmount = s.bondAmount ∧
    s'.totalAssets = s.totalAssets := by
  induction evts generalizing s with
  | nil => simp [applyPhase2]
  | cons ev rest ih =>
    unfold applyPhase2
    have h1 := applyPhase2Event_conservation s ev
    rcases heq1 : applyPhase2Event s ev with ⟨s1, o1⟩
    rw [heq1] at h1
    dsimp only at h1 ⊢
    have h2 := ih s1
    rcases heq2 : applyPhase2 s1 rest with ⟨s2, o2⟩
    rw [heq2] at h2
    dsimp only at h2 ⊢
    rcases h1 with ⟨h1a, h1b⟩
    rcases h2 with ⟨h2a, h2b⟩
    refine ⟨?_, h2b.trans h1b⟩
    calc
      s2.bondAmount + (o1.slashedAmount + o2.slashedAmount)
        = (s2.bondAmount + o2.slashedAmount) + o1.slashedAmount := by
            simp [Nat.add_assoc, Nat.add_comm]
      _ = s1.bondAmount + o1.slashedAmount := by rw [h2a]
      _ = s.bondAmount := h1a

theorem applyPhase5_refunded_imp_none (rule : UnlockRule) (h : BlockHeight) (s : State)
    (href : (applyPhase5 rule h s).2.refundRecipient.isSome = true) :
    (applyPhase5 rule h s).1.bond = none := by
  unfold applyPhase5 at href ⊢
  cases hb : s.bond with
  | none => simp [hb] at href
  | some entry =>
    simp only [hb] at href ⊢
    by_cases hcond : (rule.isDue entry.unlockBlock h && !hasActiveCaseAtRisk s.cases entry.nodeId) = true
    · simp [hcond]
    · simp [hcond] at href

theorem stepBlock_conservation (rule : UnlockRule) (blk : BlockInput) (s : State) :
    let (sEnd, tr) := stepBlock rule blk s
    sEnd.bondAmount + tr.refundAmount + tr.slashedAmount = s.bondAmount ∧
    sEnd.totalAssets = s.totalAssets ∧
    (tr.refunded = true → sEnd.bond = none) := by
  unfold stepBlock
  have h2 := applyPhase2_conservation s blk.phase2Events
  rcases heq2 : applyPhase2 s blk.phase2Events with ⟨s2, out2⟩
  rw [heq2] at h2
  dsimp only at h2 ⊢
  have h5 := prop4b_phase5_exact_delta_conservation rule blk.height s2
  have h5ref := applyPhase5_refunded_imp_none rule blk.height s2
  rcases heq5 : applyPhase5 rule blk.height s2 with ⟨s5, out5⟩
  rw [heq5] at h5 h5ref
  dsimp only at h5 h5ref ⊢
  have h65 := applyPhase65_preserves_money s5 blk.phase65Events
  have hBond65 : (applyPhase65 s5 blk.phase65Events).bondAmount = s5.bondAmount := by
    simp [State.bondAmount, h65.1]
  have hTot65 : (applyPhase65 s5 blk.phase65Events).totalAssets = s5.totalAssets := by
    simp [State.totalAssets, State.totalWalletBalances, hBond65, h65.2.1, h65.2.2.1]
  rcases h2 with ⟨h2a, h2b⟩
  rcases h5 with ⟨h5a, _, _, h5d⟩
  refine ⟨?_, ?_, ?_⟩
  · rw [hBond65, h5a, h2a]
  · rw [hTot65, h5d, h2b]
  · intro href
    rw [h65.1]
    exact h5ref href

theorem refundCount_zero_of_none (rule : UnlockRule) (s : State) (blks : List BlockInput)
    (hb : s.bond = none) :
    refundCount (runTrace rule s blks).2 = 0 := by
  induction blks generalizing s with
  | nil => simp [runTrace, refundCount]
  | cons blk rest ih =>
    unfold runTrace
    have hstep := stepBlock_none rule blk s hb
    rcases hs : stepBlock rule blk s with ⟨s1, tr⟩
    rw [hs] at hstep
    dsimp only at hstep ⊢
    have hrest := ih s1 hstep.1
    rcases hr : runTrace rule s1 rest with ⟨sFinal, trs⟩
    rw [hr] at hrest
    dsimp only at hrest ⊢
    have href : tr.refunded = false := by
      simp [StepTrace.refunded, hstep.2.2.2.2.1]
    simp [refundCount, href, hrest]

/-- **性质 4c · 跨块至多退一次与累计底仓守恒**：
对任意初态 `s0` 与任意有限区块序列 `blks`：
1. 最多只有 1 个区块发生退款（`refundCount ≤ 1`）；
2. 终态剩余底仓 + 累计退款 + 累计罚没 = 初始底仓；
3. 全系统总资产 `bond + wallets + burned` 严格守恒。 -/
theorem prop4c_at_most_once_and_trace_conservation
    (rule : UnlockRule) (s0 : State) (blks : List BlockInput) :
    let (sFinal, trs) := runTrace rule s0 blks
    refundCount trs ≤ 1 ∧
    sFinal.bondAmount + totalRefunded trs + totalSlashed trs = s0.bondAmount ∧
    totalRefunded trs ≤ s0.bondAmount ∧
    sFinal.totalAssets = s0.totalAssets := by
  induction blks generalizing s0 with
  | nil =>
    simp [runTrace, refundCount, totalRefunded, totalSlashed]
  | cons blk rest ih =>
    unfold runTrace
    have hstep := stepBlock_conservation rule blk s0
    rcases hs : stepBlock rule blk s0 with ⟨s1, tr⟩
    rw [hs] at hstep
    dsimp only at hstep ⊢
    have hrest := ih s1
    rcases hr : runTrace rule s1 rest with ⟨sFinal, trs⟩
    rw [hr] at hrest
    dsimp only at hrest ⊢
    rcases hstep with ⟨hs1, hs2, hs3⟩
    rcases hrest with ⟨hr1, hr2, _, hr4⟩
    simp only [refundCount, totalRefunded, totalSlashed]
    have hsum :
        sFinal.bondAmount + (tr.refundAmount + totalRefunded trs) +
          (tr.slashedAmount + totalSlashed trs) = s0.bondAmount := by
      calc
        sFinal.bondAmount + (tr.refundAmount + totalRefunded trs) +
            (tr.slashedAmount + totalSlashed trs)
          = (sFinal.bondAmount + totalRefunded trs + totalSlashed trs) +
              tr.refundAmount + tr.slashedAmount := by
              simp [Nat.add_assoc, Nat.add_left_comm, Nat.add_comm]
        _ = s1.bondAmount + tr.refundAmount + tr.slashedAmount := by rw [hr2]
        _ = s0.bondAmount := hs1
    refine ⟨?_, hsum, ?_, hr4.trans hs2⟩
    · cases href : tr.refunded with
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte, Nat.zero_add]
        exact hr1
      | true =>
        have hnone := hs3 href
        have hzero := refundCount_zero_of_none rule s1 rest hnone
        rw [hr] at hzero
        dsimp only at hzero
        simp [hzero]
    · have hle : tr.refundAmount + totalRefunded trs ≤
          sFinal.bondAmount + (tr.refundAmount + totalRefunded trs) +
            (tr.slashedAmount + totalSlashed trs) := by
        calc
          tr.refundAmount + totalRefunded trs
            ≤ sFinal.bondAmount + (tr.refundAmount + totalRefunded trs) := Nat.le_add_left _ _
          _ ≤ sFinal.bondAmount + (tr.refundAmount + totalRefunded trs) +
                (tr.slashedAmount + totalSlashed trs) := Nat.le_add_right _ _
      rw [hsum] at hle
      exact hle

/-! ## 6. 严格校验包装器（`stepBlockChecked` / `runTraceChecked`）与纯语义等价 -/

theorem validateAndApplyPhase2Event_ok {s : State} {ev : Phase2Event} {res : State × Phase2Output}
    (h : validateAndApplyPhase2Event s ev = .ok res) :
    res = applyPhase2Event s ev := by
  cases ev with
  | doubleSignSlash target wb =>
    simp [validateAndApplyPhase2Event] at h
    exact h.symm
  | resolveDispute cid ruling offending =>
    unfold validateAndApplyPhase2Event at h
    cases hfc : findCase s.cases cid with
    | none => simp [hfc] at h
    | some c =>
      simp only [hfc] at h
      by_cases hst : (c.status != .inReview) = true
      · simp [hst] at h
      · simp only [hst, Bool.false_eq_true, ↓reduceIte] at h
        cases ruling with
        | upheldCommitteeLie pw =>
          by_cases hemp : offending.isEmpty = true
          · simp [hemp] at h
          · simp only [hemp, Bool.false_eq_true, ↓reduceIte] at h
            split at h
            · simp at h
            · simp at h
              exact h.symm
        | upheldKernelOrExportBug =>
          simp at h
          exact h.symm
        | dismissed =>
          simp at h
          exact h.symm
  | fileDispute cid atRisk =>
    unfold validateAndApplyPhase2Event at h
    by_cases hsome : (findCase s.cases cid).isSome = true
    · simp [hsome] at h
    · simp [hsome] at h
      exact h.symm

theorem validateAndApplyPhase2_ok {s : State} {evts : List Phase2Event} {res : State × Phase2Output}
    (h : validateAndApplyPhase2 s evts = .ok res) :
    res = applyPhase2 s evts := by
  induction evts generalizing s res with
  | nil =>
    simp [validateAndApplyPhase2, applyPhase2] at h ⊢
    exact h.symm
  | cons ev rest ih =>
    unfold validateAndApplyPhase2 at h
    cases h1 : validateAndApplyPhase2Event s ev with
    | error e => simp [h1, bind, Except.bind] at h
    | ok r1 =>
      rcases r1 with ⟨s1, o1⟩
      simp only [h1, bind, Except.bind] at h
      cases h2 : validateAndApplyPhase2 s1 rest with
      | error e => simp [h2] at h
      | ok r2 =>
        rcases r2 with ⟨s2, o2⟩
        simp only [h2, Except.ok.injEq] at h
        have heq1 := validateAndApplyPhase2Event_ok h1
        have heq2 := ih h2
        unfold applyPhase2
        rw [← heq1]
        dsimp only
        rw [← heq2]
        exact h.symm

theorem validateAndApplyPhase65Event_ok {s : State} {ev : Phase65Event} {s' : State}
    (h : validateAndApplyPhase65Event s ev = .ok s') :
    s' = applyPhase65Event s ev := by
  cases ev with
  | seatPanel cid =>
    unfold validateAndApplyPhase65Event at h
    cases hfc : findCase s.cases cid with
    | none => simp [hfc] at h
    | some c =>
      simp only [hfc] at h
      by_cases hst : (c.status != .pendingPanel) = true
      · simp [hst] at h
      · simp [hst] at h
        exact h.symm
  | unseatPanel cid =>
    unfold validateAndApplyPhase65Event at h
    cases hfc : findCase s.cases cid with
    | none => simp [hfc] at h
    | some c =>
      simp only [hfc] at h
      by_cases hst : (c.status != .inReview) = true
      · simp [hst] at h
      · simp [hst] at h
        exact h.symm

theorem validateAndApplyPhase65_ok {s : State} {evts : List Phase65Event} {s' : State}
    (h : validateAndApplyPhase65 s evts = .ok s') :
    s' = applyPhase65 s evts := by
  induction evts generalizing s s' with
  | nil =>
    simp [validateAndApplyPhase65, applyPhase65] at h ⊢
    exact h.symm
  | cons ev rest ih =>
    unfold validateAndApplyPhase65 at h
    cases h1 : validateAndApplyPhase65Event s ev with
    | error e => simp [h1, bind, Except.bind] at h
    | ok s1 =>
      simp only [h1, bind, Except.bind] at h
      have heq1 := validateAndApplyPhase65Event_ok h1
      have heq2 := ih h
      rw [heq2, heq1, applyPhase65]

/-- 凡通过 `stepBlockChecked` 校验的单块输入，其执行结果与纯确定性语义 `stepBlock` 完全一致，
因此上述四条性质自动继承至所有合法校验轨迹。 -/
theorem stepBlockChecked_ok {rule : UnlockRule} {blk : BlockInput} {s : State}
    {res : State × StepTrace}
    (h : stepBlockChecked rule blk s = .ok res) :
    res = stepBlock rule blk s := by
  unfold stepBlockChecked at h
  cases hwf : checkStateWellFormed s with
  | error e => simp [hwf, bind, Except.bind] at h
  | ok _ =>
    simp only [hwf, bind, Except.bind] at h
    cases hord : checkPhase2Order 0 blk.phase2Events with
    | error e => simp [hord] at h
    | ok _ =>
      simp only [hord] at h
      cases h2 : validateAndApplyPhase2 s blk.phase2Events with
      | error e => simp [h2] at h
      | ok r2 =>
        rcases r2 with ⟨s2, out2⟩
        simp only [h2] at h
        rcases heq5 : applyPhase5 rule blk.height s2 with ⟨s5, out5⟩
        simp only [heq5] at h
        cases h65 : validateAndApplyPhase65 s5 blk.phase65Events with
        | error e => simp [h65] at h
        | ok sEnd =>
          simp only [h65, Except.ok.injEq] at h
          have heq2 := validateAndApplyPhase2_ok h2
          have heq65 := validateAndApplyPhase65_ok h65
          unfold stepBlock
          rw [← heq2]
          dsimp only
          rw [heq5]
          dsimp only
          rw [← heq65]
          exact h.symm

theorem runTraceCheckedAux_ok {rule : UnlockRule} {lh : Option BlockHeight} {s : State}
    {blks : List BlockInput} {res : State × List StepTrace}
    (h : runTraceCheckedAux rule lh s blks = .ok res) :
    res = runTrace rule s blks := by
  induction blks generalizing lh s res with
  | nil =>
    simp [runTraceCheckedAux, runTrace] at h ⊢
    exact h.symm
  | cons blk rest ih =>
    unfold runTraceCheckedAux at h
    cases lh with
    | none =>
      simp only [bind, Except.bind] at h
      cases hstep : stepBlockChecked rule blk s with
      | error e => simp [hstep] at h
      | ok r1 =>
        rcases r1 with ⟨s1, tr⟩
        simp only [hstep] at h
        cases hrest : runTraceCheckedAux rule (some blk.height) s1 rest with
        | error e => simp [hrest] at h
        | ok r2 =>
          rcases r2 with ⟨sFinal, trs⟩
          simp only [hrest, Except.ok.injEq] at h
          have heq1 := stepBlockChecked_ok hstep
          have heq2 := ih hrest
          unfold runTrace
          rw [← heq1]
          dsimp only
          rw [← heq2]
          exact h.symm
    | some prev =>
      simp only [bind, Except.bind] at h
      by_cases hle : blk.height ≤ prev
      · simp [hle, throw, throwThe, MonadExceptOf.throw] at h
      · simp only [hle, ↓reduceIte] at h
        cases hstep : stepBlockChecked rule blk s with
        | error e => simp [hstep] at h
        | ok r1 =>
          rcases r1 with ⟨s1, tr⟩
          simp only [hstep] at h
          cases hrest : runTraceCheckedAux rule (some blk.height) s1 rest with
          | error e => simp [hrest] at h
          | ok r2 =>
            rcases r2 with ⟨sFinal, trs⟩
            simp only [hrest, Except.ok.injEq] at h
            have heq1 := stepBlockChecked_ok hstep
            have heq2 := ih hrest
            unfold runTrace
            rw [← heq1]
            dsimp only
            rw [← heq2]
            exact h.symm

theorem runTraceChecked_ok {rule : UnlockRule} {s0 : State} {blks : List BlockInput}
    {res : State × List StepTrace}
    (h : runTraceChecked rule s0 blks = .ok res) :
    res = runTrace rule s0 blks :=
  runTraceCheckedAux_ok h

/-! ## 7. 等号对照普遍反例定理（证明 `unlock_block == h` 必然破坏性质 3） -/

/-- **对照反例定理**：若将清账规则改为 `unlock_block == h` (`.eq`)，
则对任意已越过到期高度的块 `h > entry.unlockBlock`，即便毫无阻断案件，
底仓也会被永久滞留（`s5 = s2`, `refundAmount = 0`），直接违背性质 3（及时退款）。 -/
theorem eq_rule_strands_bond_after_due_block
    (s2 : State) (entry : UnbondEntry) (h : BlockHeight)
    (hBond : s2.bond = some entry)
    (hPastDue : entry.unlockBlock < h) :
    (applyPhase5 .eq h s2).1 = s2 ∧
    (applyPhase5 .eq h s2).1.bond = some entry ∧
    (applyPhase5 .eq h s2).2.refundAmount = 0 ∧
    (applyPhase5 .eq h s2).2.refundRecipient = none := by
  have hne : entry.unlockBlock ≠ h := Nat.ne_of_lt hPastDue
  simp [applyPhase5, UnlockRule.isDue, hBond, hne]

end Lemmarium.Unbond0x02
