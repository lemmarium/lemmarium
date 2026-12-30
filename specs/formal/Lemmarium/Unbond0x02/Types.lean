/-!
# Lemmarium Pilot 1a · `0x02` 退网底仓结算核心数据类型

对齐规范：`SPEC-01-PROTOCOL.md` §6.1 / §6.4 (`v1.0.0-rc7`)、`SPEC-04-OPS-GOVERNANCE.md` §1.2
与 `formalize_proposal.md` §3。
-/

namespace Lemmarium.Unbond0x02

abbrev NodeId := String
abbrev WalletId := String
abbrev CaseId := String
abbrev Lemma := Nat
abbrev BlockHeight := Nat
abbrev WalletMap := List (WalletId × Lemma)

/-- `0x24` 争议案件状态码（严格对齐 `SPEC-01 §6.4`）。 -/
inductive CaseStatus where
  | pendingPanel -- 1 = PENDING_PANEL
  | inReview     -- 2 = IN_REVIEW
  | upheldLie    -- 3 = UPHELD_LIE
  | upheldBug    -- 4 = UPHELD_BUG
  | dismissed    -- 5 = DISMISSED
  deriving Repr, DecidableEq

namespace CaseStatus

def code : CaseStatus → Nat
  | .pendingPanel => 1
  | .inReview     => 2
  | .upheldLie    => 3
  | .upheldBug    => 4
  | .dismissed    => 5

def name : CaseStatus → String
  | .pendingPanel => "PENDING_PANEL"
  | .inReview     => "IN_REVIEW"
  | .upheldLie    => "UPHELD_LIE"
  | .upheldBug    => "UPHELD_BUG"
  | .dismissed    => "DISMISSED"

/-- 状态为 `1 (PENDING_PANEL)` 或 `2 (IN_REVIEW)` 的案件属于未决活跃案。 -/
def isActive : CaseStatus → Bool
  | .pendingPanel => true
  | .inReview     => true
  | .upheldLie    => false
  | .upheldBug    => false
  | .dismissed    => false

end CaseStatus

/-- `0x24 || case_id` 中与 `0x02` 退网底仓阻断/罚没直接相关的最小投影。 -/
structure DisputeCase where
  caseId : CaseId
  status : CaseStatus
  atRiskNodes : List NodeId
  deriving Repr, DecidableEq

namespace DisputeCase

/-- 当且仅当案件未决 (`status ∈ {1, 2}`) 且 `nodeId ∈ at_risk_nodes_sorted` 时阻断该节点。 -/
def blocks (c : DisputeCase) (nodeId : NodeId) : Bool :=
  c.status.isActive && c.atRiskNodes.contains nodeId

end DisputeCase

/-- `0x02 || node_id -> [reward_wallet, bond_lemma, unlock_block]` 退网锁仓记录。 -/
structure UnbondEntry where
  nodeId : NodeId
  rewardWallet : WalletId
  bondLemma : Lemma
  unlockBlock : BlockHeight
  deriving Repr, DecidableEq

/-- 阶段 5 退网底仓到期判定规则：
- `.le`：规范 `SPEC-01 §6.1` (`unlock_block <= h`)；
- `.eq`：对照实验 (`unlock_block == h`)，用于验证延后退款回归覆盖度。 -/
inductive UnlockRule where
  | le
  | eq
  deriving Repr, DecidableEq

namespace UnlockRule

def name : UnlockRule → String
  | .le => "unlock_block <= h"
  | .eq => "unlock_block == h"

def isDue : UnlockRule → BlockHeight → BlockHeight → Bool
  | .le, u, h => decide (u ≤ h)
  | .eq, u, h => decide (u = h)

end UnlockRule

/-- 阶段 2 `resolved_disputes` 复审裁决结果。 -/
inductive ResolutionKind where
  | upheldCommitteeLie (payoutWallet : WalletId)
  | upheldKernelOrExportBug
  | dismissed
  deriving Repr, DecidableEq

/-- 阶段 2 已核验输入事件（对应 `SPEC-01 §6.1` 阶段 2 严格三段顺序）：
1. `double_sign_slashes`
2. `resolved_disputes`
3. `filed_disputes` -/
inductive Phase2Event where
  | doubleSignSlash (target : NodeId) (whistleblowerWallet : WalletId)
  | resolveDispute (caseId : CaseId) (ruling : ResolutionKind) (offendingNodes : List NodeId)
  | fileDispute (caseId : CaseId) (atRiskNodes : List NodeId)
  deriving Repr, DecidableEq

namespace Phase2Event

/-- 阶段 2 子段序号，用于严格校验 `double_sign_slashes -> resolved_disputes -> filed_disputes` 顺序。 -/
def subStage : Phase2Event → Nat
  | .doubleSignSlash .. => 0
  | .resolveDispute ..  => 1
  | .fileDispute ..     => 2

end Phase2Event

/-- 阶段 6.5 复审组庭/回挂事件（仅变更 `0x24.status ∈ {1, 2}`，不触碰 `0x02` 或钱包）。 -/
inductive Phase65Event where
  | seatPanel (caseId : CaseId)
  | unseatPanel (caseId : CaseId)
  deriving Repr, DecidableEq

/-- 单块输入：块高、阶段 2 事件列表、阶段 6.5 组庭事件列表。 -/
structure BlockInput where
  height : BlockHeight
  phase2Events : List Phase2Event := []
  phase65Events : List Phase65Event := []
  deriving Repr, DecidableEq

/-- 试点 1a 最小核心状态（单笔 `0x02` 退网底仓 + 关联 `0x24` 案件 + 钱包余额 + 销毁累计）。 -/
structure State where
  trackedNodeId : NodeId
  bond : Option UnbondEntry
  revoked : Bool := false
  cases : List DisputeCase := []
  wallets : WalletMap := []
  burnedTotal : Lemma := 0
  deriving Repr, DecidableEq

namespace State

/-- 若 `0x02` 存在，其 `nodeId` 必须与被追踪节点一致。 -/
def WellFormed (s : State) : Prop :=
  ∀ e, s.bond = some e → e.nodeId = s.trackedNodeId

def bondAmount (s : State) : Lemma :=
  match s.bond with
  | none => 0
  | some e => e.bondLemma

end State

structure Phase2Output where
  slashedAmount : Lemma
  slashed : Bool
  deriving Repr, DecidableEq

structure Phase5Output where
  refundAmount : Lemma
  refundRecipient : Option WalletId
  blocked : Bool
  deriving Repr, DecidableEq

/-- 单块重放轨迹记录（供跨语言黄金向量导出与逐块差分对拍）。 -/
structure StepTrace where
  height : BlockHeight
  slashedAmount : Lemma
  slashedInPhase2 : Bool
  bondAfterPhase2 : Option UnbondEntry
  casesAfterPhase2 : List DisputeCase
  blockedAtPhase5 : Bool
  refundAmount : Lemma
  refundRecipient : Option WalletId
  bondAfterPhase5 : Option UnbondEntry
  casesAfterBlock : List DisputeCase
  walletsAfter : WalletMap
  burnedAfter : Lemma
  revokedAfter : Bool
  deriving Repr, DecidableEq

namespace StepTrace

def refunded (t : StepTrace) : Bool :=
  t.refundRecipient.isSome

end StepTrace

/-- 严格校验模式（`stepBlockChecked`）返回的显式错误类型。 -/
inductive StepError where
  | bondNodeMismatch (expected actual : NodeId)
  | invalidPhase2Order (prevStage nextStage : Nat)
  | duplicateCaseId (caseId : CaseId)
  | caseNotFound (caseId : CaseId)
  | caseNotInReview (caseId : CaseId) (actualStatus : CaseStatus)
  | caseNotPendingPanel (caseId : CaseId) (actualStatus : CaseStatus)
  | emptyOffendingNodes (caseId : CaseId)
  | offendingNotSubsetAtRisk (caseId : CaseId) (nodeId : NodeId)
  | nonMonotonicHeight (prevHeight nextHeight : BlockHeight)
  deriving Repr, DecidableEq

namespace StepError

def code : StepError → String
  | .bondNodeMismatch ..         => "BOND_NODE_MISMATCH"
  | .invalidPhase2Order ..       => "INVALID_PHASE2_ORDER"
  | .duplicateCaseId ..          => "DUPLICATE_CASE_ID"
  | .caseNotFound ..             => "CASE_NOT_FOUND"
  | .caseNotInReview ..          => "CASE_NOT_IN_REVIEW"
  | .caseNotPendingPanel ..      => "CASE_NOT_PENDING_PANEL"
  | .emptyOffendingNodes ..      => "EMPTY_OFFENDING_NODES"
  | .offendingNotSubsetAtRisk .. => "OFFENDING_NOT_SUBSET_AT_RISK"
  | .nonMonotonicHeight ..       => "NON_MONOTONIC_HEIGHT"

end StepError

end Lemmarium.Unbond0x02
