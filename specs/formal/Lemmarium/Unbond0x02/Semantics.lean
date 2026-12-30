import Lemmarium.Unbond0x02.Types

/-!
# Lemmarium Pilot 1a · `0x02` 退网底仓结算可执行语义

按 `SPEC-01-PROTOCOL.md` §6.1 严格执行：
- 阶段 2（`applyPhase2`）：双签罚没 → 复审终裁（含 `UPHELD_COMMITTEE_LIE` 罚没）→ 新争议立案；
- 阶段 5（`applyPhase5`）：若 `0x02` 仍存且满足 `rule.isDue unlock_block h` 且 `!hasActiveCaseAtRisk`，
  则全额打入 `entry.rewardWallet` 并删除 `0x02` 叶；
- 阶段 6.5（`applyPhase65`）：复审组庭（`1 -> 2`）或缺员回挂（`2 -> 1`）。

同时提供严格校验入口 `stepBlockChecked` / `runTraceChecked`，对非法输入返回显式 `StepError`。
-/

namespace Lemmarium.Unbond0x02

/-! ## 钱包账本辅助函数 -/

def walletBalance (ws : WalletMap) (w : WalletId) : Lemma :=
  match ws with
  | [] => 0
  | (k, v) :: rest => (if k == w then v else 0) + walletBalance rest w

def totalWalletBalances (ws : WalletMap) : Lemma :=
  match ws with
  | [] => 0
  | (_, v) :: rest => v + totalWalletBalances rest

def creditWalletPos (ws : WalletMap) (w : WalletId) (amt : Lemma) : WalletMap :=
  match ws with
  | [] => [(w, amt)]
  | (k, v) :: rest =>
    if k == w then (k, v + amt) :: rest
    else (k, v) :: creditWalletPos rest w amt

def creditWallet (ws : WalletMap) (w : WalletId) (amt : Lemma) : WalletMap :=
  if amt == 0 then ws else creditWalletPos ws w amt

def State.walletBalance (s : State) (w : WalletId) : Lemma :=
  Lemmarium.Unbond0x02.walletBalance s.wallets w

def State.totalWalletBalances (s : State) : Lemma :=
  Lemmarium.Unbond0x02.totalWalletBalances s.wallets

def State.totalAssets (s : State) : Lemma :=
  s.bondAmount + s.totalWalletBalances + s.burnedTotal

/-! ## `0x24` 争议案件查询与阻断判定 -/

def findCase (cases : List DisputeCase) (cid : CaseId) : Option DisputeCase :=
  cases.find? (fun c => c.caseId == cid)

def updateCaseStatus (cases : List DisputeCase) (cid : CaseId) (newStatus : CaseStatus) :
    List DisputeCase :=
  cases.map (fun c => if c.caseId == cid then { c with status := newStatus } else c)

/-- 是否存在状态为 `1 (PENDING_PANEL)` 或 `2 (IN_REVIEW)` 且 `at_risk_nodes` 包含 `nodeId` 的未决案。 -/
def hasActiveCaseAtRisk (cases : List DisputeCase) (nodeId : NodeId) : Bool :=
  cases.any (fun c => c.blocks nodeId)

/-! ## 阶段 2 · 双签罚没、复审终裁与新争议立案 -/

/-- 执行对被追踪节点 `0x02` 底仓的罚没：
- 立即删除 `0x02` 锁仓并标记 `0x03` 永久吊销；
- `bounty = floor(B / 2)` 直接打入受益钱包（举报人或挑战者 `payout_wallet`）；
- 余数 `B - bounty`（含奇数 `1 lemma`）永久销毁。 -/
def slashTrackedBond (s : State) (beneficiary : WalletId) : State × Phase2Output :=
  match s.bond with
  | none =>
    ({ s with revoked := true }, { slashedAmount := 0, slashed := false })
  | some entry =>
    let amt := entry.bondLemma
    let bounty := amt / 2
    let burn := amt - bounty
    let s' : State := { s with
      bond := none
      revoked := true
      wallets := creditWallet s.wallets beneficiary bounty
      burnedTotal := s.burnedTotal + burn
    }
    (s', { slashedAmount := amt, slashed := true })

def applyPhase2Event (s : State) (ev : Phase2Event) : State × Phase2Output :=
  match ev with
  | .doubleSignSlash target whistleblowerWallet =>
    if target == s.trackedNodeId then
      slashTrackedBond s whistleblowerWallet
    else
      (s, { slashedAmount := 0, slashed := false })
  | .resolveDispute caseId ruling offendingNodes =>
    match findCase s.cases caseId with
    | some c =>
      if c.status == .inReview then
        match ruling with
        | .upheldCommitteeLie payoutWallet =>
          if !offendingNodes.isEmpty && offendingNodes.all (fun n => c.atRiskNodes.contains n) then
            let s1 := { s with cases := updateCaseStatus s.cases caseId .upheldLie }
            if offendingNodes.contains s.trackedNodeId then
              slashTrackedBond s1 payoutWallet
            else
              (s1, { slashedAmount := 0, slashed := false })
          else
            (s, { slashedAmount := 0, slashed := false })
        | .upheldKernelOrExportBug =>
          ({ s with cases := updateCaseStatus s.cases caseId .upheldBug },
            { slashedAmount := 0, slashed := false })
        | .dismissed =>
          ({ s with cases := updateCaseStatus s.cases caseId .dismissed },
            { slashedAmount := 0, slashed := false })
      else
        (s, { slashedAmount := 0, slashed := false })
    | none =>
      (s, { slashedAmount := 0, slashed := false })
  | .fileDispute caseId atRiskNodes =>
    if (findCase s.cases caseId).isNone then
      ({ s with cases := s.cases ++ [{ caseId, status := .pendingPanel, atRiskNodes }] },
        { slashedAmount := 0, slashed := false })
    else
      (s, { slashedAmount := 0, slashed := false })

def applyPhase2 (s : State) : List Phase2Event → State × Phase2Output
  | [] => (s, { slashedAmount := 0, slashed := false })
  | ev :: rest =>
    let (s1, o1) := applyPhase2Event s ev
    let (s2, o2) := applyPhase2 s1 rest
    (s2, {
      slashedAmount := o1.slashedAmount + o2.slashedAmount
      slashed := o1.slashed || o2.slashed
    })

/-! ## 阶段 5 · `0x02` 退网底仓清账 -/

def applyPhase5 (rule : UnlockRule) (h : BlockHeight) (s : State) : State × Phase5Output :=
  match s.bond with
  | none =>
    (s, { refundAmount := 0, refundRecipient := none, blocked := false })
  | some entry =>
    let isBlocked := hasActiveCaseAtRisk s.cases entry.nodeId
    if rule.isDue entry.unlockBlock h && !isBlocked then
      let s' : State := { s with
        bond := none
        wallets := creditWallet s.wallets entry.rewardWallet entry.bondLemma
      }
      (s', {
        refundAmount := entry.bondLemma
        refundRecipient := some entry.rewardWallet
        blocked := false
      })
    else
      (s, {
        refundAmount := 0
        refundRecipient := none
        blocked := isBlocked
      })

/-! ## 阶段 6.5 · 复审组庭状态更新 -/

def applyPhase65Event (s : State) (ev : Phase65Event) : State :=
  match ev with
  | .seatPanel caseId =>
    match findCase s.cases caseId with
    | some c =>
      if c.status == .pendingPanel then
        { s with cases := updateCaseStatus s.cases caseId .inReview }
      else
        s
    | none => s
  | .unseatPanel caseId =>
    match findCase s.cases caseId with
    | some c =>
      if c.status == .inReview then
        { s with cases := updateCaseStatus s.cases caseId .pendingPanel }
      else
        s
    | none => s

def applyPhase65 (s : State) : List Phase65Event → State
  | [] => s
  | ev :: rest => applyPhase65 (applyPhase65Event s ev) rest

/-! ## 单块与多块轨迹执行 -/

def stepBlock (rule : UnlockRule) (blk : BlockInput) (s : State) : State × StepTrace :=
  let (s2, out2) := applyPhase2 s blk.phase2Events
  let (s5, out5) := applyPhase5 rule blk.height s2
  let sEnd := applyPhase65 s5 blk.phase65Events
  let trace : StepTrace := {
    height := blk.height
    slashedAmount := out2.slashedAmount
    slashedInPhase2 := out2.slashed
    bondAfterPhase2 := s2.bond
    casesAfterPhase2 := s2.cases
    blockedAtPhase5 := out5.blocked
    refundAmount := out5.refundAmount
    refundRecipient := out5.refundRecipient
    bondAfterPhase5 := s5.bond
    casesAfterBlock := sEnd.cases
    walletsAfter := sEnd.wallets
    burnedAfter := sEnd.burnedTotal
    revokedAfter := sEnd.revoked
  }
  (sEnd, trace)

def runTrace (rule : UnlockRule) (s0 : State) : List BlockInput → State × List StepTrace
  | [] => (s0, [])
  | blk :: rest =>
    let (s1, tr) := stepBlock rule blk s0
    let (sFinal, trs) := runTrace rule s1 rest
    (sFinal, tr :: trs)

/-! ## 显式错误校验包装器（`SPEC-01 §6.1` 合法性门禁） -/

def checkPhase2Order (prevStage : Nat) : List Phase2Event → Except StepError Unit
  | [] => .ok ()
  | ev :: rest =>
    let st := ev.subStage
    if st < prevStage then
      .error (.invalidPhase2Order prevStage st)
    else
      checkPhase2Order st rest

def validateAndApplyPhase2Event (s : State) (ev : Phase2Event) :
    Except StepError (State × Phase2Output) :=
  match ev with
  | .doubleSignSlash .. =>
    .ok (applyPhase2Event s ev)
  | .resolveDispute caseId ruling offendingNodes =>
    match findCase s.cases caseId with
    | none => .error (.caseNotFound caseId)
    | some c =>
      if c.status != .inReview then
        .error (.caseNotInReview caseId c.status)
      else
        match ruling with
        | .upheldCommitteeLie _ =>
          if offendingNodes.isEmpty then
            .error (.emptyOffendingNodes caseId)
          else
            match offendingNodes.find? (fun n => !c.atRiskNodes.contains n) with
            | some badNode => .error (.offendingNotSubsetAtRisk caseId badNode)
            | none => .ok (applyPhase2Event s ev)
        | .upheldKernelOrExportBug => .ok (applyPhase2Event s ev)
        | .dismissed => .ok (applyPhase2Event s ev)
  | .fileDispute caseId _ =>
    if (findCase s.cases caseId).isSome then
      .error (.duplicateCaseId caseId)
    else
      .ok (applyPhase2Event s ev)

def validateAndApplyPhase2 (s : State) :
    List Phase2Event → Except StepError (State × Phase2Output)
  | [] => .ok (s, { slashedAmount := 0, slashed := false })
  | ev :: rest => do
    let (s1, o1) ← validateAndApplyPhase2Event s ev
    let (s2, o2) ← validateAndApplyPhase2 s1 rest
    .ok (s2, {
      slashedAmount := o1.slashedAmount + o2.slashedAmount
      slashed := o1.slashed || o2.slashed
    })

def validateAndApplyPhase65Event (s : State) (ev : Phase65Event) : Except StepError State :=
  match ev with
  | .seatPanel caseId =>
    match findCase s.cases caseId with
    | none => .error (.caseNotFound caseId)
    | some c =>
      if c.status != .pendingPanel then
        .error (.caseNotPendingPanel caseId c.status)
      else
        .ok (applyPhase65Event s ev)
  | .unseatPanel caseId =>
    match findCase s.cases caseId with
    | none => .error (.caseNotFound caseId)
    | some c =>
      if c.status != .inReview then
        .error (.caseNotInReview caseId c.status)
      else
        .ok (applyPhase65Event s ev)

def validateAndApplyPhase65 (s : State) : List Phase65Event → Except StepError State
  | [] => .ok s
  | ev :: rest => do
    let s1 ← validateAndApplyPhase65Event s ev
    validateAndApplyPhase65 s1 rest

def checkStateWellFormed (s : State) : Except StepError Unit :=
  match s.bond with
  | none => .ok ()
  | some e =>
    if e.nodeId == s.trackedNodeId then .ok ()
    else .error (.bondNodeMismatch s.trackedNodeId e.nodeId)

def stepBlockChecked (rule : UnlockRule) (blk : BlockInput) (s : State) :
    Except StepError (State × StepTrace) := do
  checkStateWellFormed s
  checkPhase2Order 0 blk.phase2Events
  let (s2, out2) ← validateAndApplyPhase2 s blk.phase2Events
  let (s5, out5) := applyPhase5 rule blk.height s2
  let sEnd ← validateAndApplyPhase65 s5 blk.phase65Events
  let trace : StepTrace := {
    height := blk.height
    slashedAmount := out2.slashedAmount
    slashedInPhase2 := out2.slashed
    bondAfterPhase2 := s2.bond
    casesAfterPhase2 := s2.cases
    blockedAtPhase5 := out5.blocked
    refundAmount := out5.refundAmount
    refundRecipient := out5.refundRecipient
    bondAfterPhase5 := s5.bond
    casesAfterBlock := sEnd.cases
    walletsAfter := sEnd.wallets
    burnedAfter := sEnd.burnedTotal
    revokedAfter := sEnd.revoked
  }
  .ok (sEnd, trace)

def runTraceCheckedAux (rule : UnlockRule) (lastHeight : Option BlockHeight) (s : State) :
    List BlockInput → Except StepError (State × List StepTrace)
  | [] => .ok (s, [])
  | blk :: rest => do
    if let some prev := lastHeight then
      if blk.height ≤ prev then
        throw (.nonMonotonicHeight prev blk.height)
    let (s1, tr) ← stepBlockChecked rule blk s
    let (sFinal, trs) ← runTraceCheckedAux rule (some blk.height) s1 rest
    .ok (sFinal, tr :: trs)

def runTraceChecked (rule : UnlockRule) (s0 : State) (blks : List BlockInput) :
    Except StepError (State × List StepTrace) :=
  runTraceCheckedAux rule none s0 blks

end Lemmarium.Unbond0x02
