import Lemmarium.Unbond0x02.Invariants

/-!
# Lemmarium Pilot 1a · 最小回归样例与等号对照实验

覆盖 `formalize_proposal.md` §3 要求的全部样例，以及真实协议中的关键边界组合：
1. `delayed_refund_after_due_block`：§3 主表 (`u - 1 .. u + 3`) + `== h` 首次差异于 `u + 2`；
2. `due_no_case_direct_refund`：到期无案直接退款；
3. `due_same_block_double_sign_slash`：到期同块双签罚没（含奇数 `1 lemma` 归销毁）；
4. `due_same_block_upheld_lie_slash`：到期同块 `UPHELD_COMMITTEE_LIE` 罚没；
5. `multi_case_partial_close_then_release`：多案仅结一案继续阻断、最后一案结案后延后退款（+ `== h` 差异对照）；
6. `unrelated_node_case_does_not_block`：无关节点立案不阻断目标节点到期退款；
7. `dispute_0x54_honest_checker_unblocked`：`0x54` 双人涉险冲突案裁决仅罚没作恶者，诚实者立即可退；
8. `same_block_close_old_and_file_new_case`：阶段 2 同块旧案结案且新案立案，阶段 5 仍保持阻断；
9. 5 组 `stepBlockChecked` 非法输入显式拒绝校验。
-/

namespace Lemmarium.Unbond0x02.Scenarios

def bond100Qed : Lemma := 100_000_000_000
def bond100QedOdd : Lemma := 100_000_000_001
def dueHeight : BlockHeight := 1540

def mkInitialState (nodeId : NodeId) (rewardWallet : WalletId)
    (bondLemma : Lemma) (unlockBlock : BlockHeight)
    (initialCases : List DisputeCase := []) : State :=
  {
    trackedNodeId := nodeId
    bond := some {
      nodeId := nodeId
      rewardWallet := rewardWallet
      bondLemma := bondLemma
      unlockBlock := unlockBlock
    }
    revoked := false
    cases := initialCases
    wallets := [(rewardWallet, 0)]
    burnedTotal := 0
  }

structure ScenarioSpec where
  id : String
  description : String
  specRef : String
  initialState : State
  blocks : List BlockInput
  includeEqControl : Bool := false
  deriving Repr

/-- 1. `formalize_proposal.md` §3 主表：跨过到期高度后解除阻断延后退款 (`u-1 .. u+3`)。 -/
def delayedRefundAfterDueBlock : ScenarioSpec := {
  id := "delayed_refund_after_due_block"
  description := "主表场景：u-1 未到期，u 同块立案阻断，u+1 仍未决，u+2 最后一案结案未罚没立即全额退款 B，u+3 幂等为 0；等号对照在 u+2 首次出现差异。"
  specRef := "SPEC-01 §6.1 / SPEC-04 §1.2 / formalize_proposal.md §3"
  initialState := mkInitialState "node_alpha" "wallet_alpha" bond100Qed dueHeight
  blocks := [
    { height := dueHeight - 1 },
    { height := dueHeight
      phase2Events := [.fileDispute "case_1" ["node_alpha"]]
      phase65Events := [.seatPanel "case_1"] },
    { height := dueHeight + 1 },
    { height := dueHeight + 2
      phase2Events := [.resolveDispute "case_1" .dismissed []] },
    { height := dueHeight + 3 }
  ]
  includeEqControl := true
}

/-- 2. 到期无案直接退款。 -/
def dueNoCaseDirectRefund : ScenarioSpec := {
  id := "due_no_case_direct_refund"
  description := "到期无案直接退款：u-1 保留，u 当块立即全额退还 B，u+1 幂等不再退款。"
  specRef := "SPEC-01 §6.1 / formalize_proposal.md §3"
  initialState := mkInitialState "node_alpha" "wallet_alpha" bond100Qed dueHeight
  blocks := [
    { height := dueHeight - 1 },
    { height := dueHeight },
    { height := dueHeight + 1 }
  ]
  includeEqControl := true
}

/-- 3. 到期同块双签罚没（使用奇数 `100_000_000_001` 验证 `floor(B/2)` 给举报人、余数含奇数 1 lemma 销毁）。 -/
def dueSameBlockDoubleSignSlash : ScenarioSpec := {
  id := "due_same_block_double_sign_slash"
  description := "到期同块双签罚没：阶段 2 先于阶段 5 扫清 0x02，50% 向下取整奖举报人、余数销毁，当块及后续块退款恒为 0。"
  specRef := "SPEC-01 §6.1 (Phase 2 -> Phase 5) / SPEC-04 §1.2"
  initialState := mkInitialState "node_alpha" "wallet_alpha" bond100QedOdd dueHeight
  blocks := [
    { height := dueHeight - 1 },
    { height := dueHeight
      phase2Events := [.doubleSignSlash "node_alpha" "wallet_whistleblower"] },
    { height := dueHeight + 1 }
  ]
}

/-- 4. 到期同块复审裁定 `UPHELD_COMMITTEE_LIE` 罚没。 -/
def dueSameBlockUpheldLieSlash : ScenarioSpec := {
  id := "due_same_block_upheld_lie_slash"
  description := "到期同块复审实锤罚没：已组庭案件在 u 块阶段 2 裁定 UPHELD_COMMITTEE_LIE 罚没 node_alpha，当块及后续块退款恒为 0。"
  specRef := "SPEC-01 §6.1 (Phase 2 resolved_disputes -> Phase 5)"
  initialState := mkInitialState "node_alpha" "wallet_alpha" bond100Qed dueHeight
    [{ caseId := "case_lie", status := .inReview, atRiskNodes := ["node_alpha"] }]
  blocks := [
    { height := dueHeight - 1 },
    { height := dueHeight
      phase2Events := [.resolveDispute "case_lie" (.upheldCommitteeLie "wallet_challenger") ["node_alpha"]] },
    { height := dueHeight + 1 }
  ]
}

/-- 5. 多案仅结一案继续阻断，全部结案后延后退款。 -/
def multiCasePartialCloseThenRelease : ScenarioSpec := {
  id := "multi_case_partial_close_then_release"
  description := "多案仅结一案：case_1 与 case_2 同涉 node_alpha；u+1 仅结 case_1 仍受 case_2 阻断，u+3 结 case_2（UPHELD_BUG 不罚节点）后立即退还 B。"
  specRef := "SPEC-01 §6.1 / formalize_proposal.md §3"
  initialState := mkInitialState "node_alpha" "wallet_alpha" bond100Qed dueHeight
    [
      { caseId := "case_1", status := .inReview, atRiskNodes := ["node_alpha"] },
      { caseId := "case_2", status := .inReview, atRiskNodes := ["node_alpha", "node_beta"] }
    ]
  blocks := [
    { height := dueHeight },
    { height := dueHeight + 1
      phase2Events := [.resolveDispute "case_1" .dismissed []] },
    { height := dueHeight + 2 },
    { height := dueHeight + 3
      phase2Events := [.resolveDispute "case_2" .upheldKernelOrExportBug []] },
    { height := dueHeight + 4 }
  ]
  includeEqControl := true
}

/-- 6. 无关节点立案不阻断目标节点到期退款。 -/
def unrelatedNodeCaseDoesNotBlock : ScenarioSpec := {
  id := "unrelated_node_case_does_not_block"
  description := "无关节点立案：u 块立案仅涉及 node_other，不阻断 node_alpha 在 u 块正常全额退款 B。"
  specRef := "SPEC-01 §6.1 / formalize_proposal.md §3"
  initialState := mkInitialState "node_alpha" "wallet_alpha" bond100Qed dueHeight
  blocks := [
    { height := dueHeight - 1 },
    { height := dueHeight
      phase2Events := [.fileDispute "case_other" ["node_other"]] },
    { height := dueHeight + 1 }
  ]
}

/-- 7. `0x54` 冲突案中诚实涉险节点在裁决作恶方后立即可退。 -/
def dispute0x54HonestCheckerUnblocked : ScenarioSpec := {
  id := "dispute_0x54_honest_checker_unblocked"
  description := "0x54 冲突案双人涉险：at_risk=[node_alpha, node_liar] 阻断 u 块；u+1 裁定 UPHELD_COMMITTEE_LIE 仅罚没 node_liar，未罚没的 node_alpha 于 u+1 立即退还 B。"
  specRef := "SPEC-01 §6.1 (0x54 trigger_kind=2 at_risk vs offending_nodes)"
  initialState := mkInitialState "node_alpha" "wallet_alpha" bond100Qed dueHeight
    [{ caseId := "case_conflict", status := .inReview, atRiskNodes := ["node_alpha", "node_liar"] }]
  blocks := [
    { height := dueHeight },
    { height := dueHeight + 1
      phase2Events := [.resolveDispute "case_conflict" (.upheldCommitteeLie "wallet_reporter") ["node_liar"]] },
    { height := dueHeight + 2 }
  ]
  includeEqControl := true
}

/-- 8. 阶段 2 同块旧案结案且新案立案，阶段 5 必须保持阻断。 -/
def sameBlockCloseOldAndFileNewCase : ScenarioSpec := {
  id := "same_block_close_old_and_file_new_case"
  description := "同块结旧立新：u+1 块阶段 2 先结案 case_1 再立案 case_2，阶段 5 看到 case_2 未决保持锁仓，至 u+2 结案 case_2 后退还 B。"
  specRef := "SPEC-01 §6.1 (Phase 2 sub-order: resolved_disputes -> filed_disputes -> Phase 5)"
  initialState := mkInitialState "node_alpha" "wallet_alpha" bond100Qed dueHeight
    [{ caseId := "case_1", status := .inReview, atRiskNodes := ["node_alpha"] }]
  blocks := [
    { height := dueHeight },
    { height := dueHeight + 1
      phase2Events := [
        .resolveDispute "case_1" .dismissed [],
        .fileDispute "case_2" ["node_alpha"]
      ]
      phase65Events := [.seatPanel "case_2"] },
    { height := dueHeight + 2
      phase2Events := [.resolveDispute "case_2" .dismissed []] }
  ]
  includeEqControl := true
}

def allScenarios : List ScenarioSpec := [
  delayedRefundAfterDueBlock,
  dueNoCaseDirectRefund,
  dueSameBlockDoubleSignSlash,
  dueSameBlockUpheldLieSlash,
  multiCasePartialCloseThenRelease,
  unrelatedNodeCaseDoesNotBlock,
  dispute0x54HonestCheckerUnblocked,
  sameBlockCloseOldAndFileNewCase
]

/-- 比较两种规则轨迹，返回首个出现差异的块高（若完全一致则返回 `none`）。 -/
def firstDivergenceHeight : List StepTrace → List StepTrace → Option BlockHeight
  | [], [] => none
  | t1 :: r1, t2 :: r2 =>
    if t1.refundAmount != t2.refundAmount || t1.bondAfterPhase5 != t2.bondAfterPhase5 then
      some t1.height
    else
      firstDivergenceHeight r1 r2
  | t1 :: _, [] => some t1.height
  | [], t2 :: _ => some t2.height

/-! ## 内核级回归断言定理（由 Lean 4.36.0 内核逐条验证） -/

/-- 主表回归验证：5 步退款精确为 `[0, 0, 0, B, 0]`，且 `== h` 对照首次差异精确落在 `u + 2`。 -/
theorem check_delayed_refund_main_table :
    (let sc := delayedRefundAfterDueBlock
     match runTraceChecked .le sc.initialState sc.blocks,
           runTraceChecked .eq sc.initialState sc.blocks with
     | .ok (sLe, trLe), .ok (sEq, trEq) =>
       trLe.map (·.refundAmount) == [0, 0, 0, bond100Qed, 0] &&
       trLe.map (·.bondAfterPhase5.isSome) == [true, true, true, false, false] &&
       sLe.bond.isNone &&
       sLe.walletBalance "wallet_alpha" == bond100Qed &&
       trEq.map (·.refundAmount) == [0, 0, 0, 0, 0] &&
       sEq.bond.isSome &&
       firstDivergenceHeight trLe trEq == some (dueHeight + 2)
     | _, _ => false) = true := by
  rfl

/-- 到期无案直接退款：u 当块退还 `B`，`<= h` 与 `== h` 在此场景无差异。 -/
theorem check_due_no_case_direct_refund :
    (let sc := dueNoCaseDirectRefund
     match runTraceChecked .le sc.initialState sc.blocks,
           runTraceChecked .eq sc.initialState sc.blocks with
     | .ok (sLe, trLe), .ok (_, trEq) =>
       trLe.map (·.refundAmount) == [0, bond100Qed, 0] &&
       sLe.bond.isNone &&
       sLe.walletBalance "wallet_alpha" == bond100Qed &&
       firstDivergenceHeight trLe trEq == none
     | _, _ => false) = true := by
  rfl

/-- 到期同块双签罚没（奇数底仓）：当块及后续退款均为 `0`，举报人得 `50_000_000_000`，销毁 `50_000_000_001`。 -/
theorem check_due_same_block_double_sign_slash :
    (let sc := dueSameBlockDoubleSignSlash
     match runTraceChecked .le sc.initialState sc.blocks with
     | .ok (sFinal, trs) =>
       trs.map (·.refundAmount) == [0, 0, 0] &&
       trs.map (·.slashedAmount) == [0, bond100QedOdd, 0] &&
       sFinal.bond.isNone &&
       sFinal.revoked &&
       sFinal.walletBalance "wallet_alpha" == 0 &&
       sFinal.walletBalance "wallet_whistleblower" == 50_000_000_000 &&
       sFinal.burnedTotal == 50_000_000_001 &&
       sFinal.totalAssets == sc.initialState.totalAssets
     | .error _ => false) = true := by
  rfl

/-- 到期同块复审实锤罚没。 -/
theorem check_due_same_block_upheld_lie_slash :
    (let sc := dueSameBlockUpheldLieSlash
     match runTraceChecked .le sc.initialState sc.blocks with
     | .ok (sFinal, trs) =>
       trs.map (·.refundAmount) == [0, 0, 0] &&
       trs.map (·.slashedAmount) == [0, bond100Qed, 0] &&
       sFinal.bond.isNone &&
       sFinal.revoked &&
       sFinal.walletBalance "wallet_alpha" == 0 &&
       sFinal.walletBalance "wallet_challenger" == 50_000_000_000 &&
       sFinal.burnedTotal == 50_000_000_000
     | .error _ => false) = true := by
  rfl

/-- 多案仅结一案仍阻断，最后一案结案后于 `u + 3` 退款，`== h` 对照首次差异在 `u + 3`。 -/
theorem check_multi_case_partial_close :
    (let sc := multiCasePartialCloseThenRelease
     match runTraceChecked .le sc.initialState sc.blocks,
           runTraceChecked .eq sc.initialState sc.blocks with
     | .ok (sLe, trLe), .ok (_, trEq) =>
       trLe.map (·.refundAmount) == [0, 0, 0, bond100Qed, 0] &&
       sLe.bond.isNone &&
       sLe.walletBalance "wallet_alpha" == bond100Qed &&
       firstDivergenceHeight trLe trEq == some (dueHeight + 3)
     | _, _ => false) = true := by
  rfl

/-- 无关节点立案不阻断目标节点于 `u` 块直接退款。 -/
theorem check_unrelated_node_case :
    (let sc := unrelatedNodeCaseDoesNotBlock
     match runTraceChecked .le sc.initialState sc.blocks with
     | .ok (sFinal, trs) =>
       trs.map (·.refundAmount) == [0, bond100Qed, 0] &&
       sFinal.bond.isNone &&
       sFinal.walletBalance "wallet_alpha" == bond100Qed
     | .error _ => false) = true := by
  rfl

/-- `0x54` 冲突案中仅罚没作恶者，诚实节点 `node_alpha` 于 `u + 1` 解冻退款，`== h` 差异在 `u + 1`。 -/
theorem check_0x54_honest_checker_unblocked :
    (let sc := dispute0x54HonestCheckerUnblocked
     match runTraceChecked .le sc.initialState sc.blocks,
           runTraceChecked .eq sc.initialState sc.blocks with
     | .ok (sLe, trLe), .ok (_, trEq) =>
       trLe.map (·.refundAmount) == [0, bond100Qed, 0] &&
       sLe.bond.isNone &&
       !sLe.revoked &&
       sLe.walletBalance "wallet_alpha" == bond100Qed &&
       firstDivergenceHeight trLe trEq == some (dueHeight + 1)
     | _, _ => false) = true := by
  rfl

/-- 同块阶段 2 结旧立新：阶段 5 看到新案阻断，延至 `u + 2` 才退还。 -/
theorem check_same_block_close_and_file :
    (let sc := sameBlockCloseOldAndFileNewCase
     match runTraceChecked .le sc.initialState sc.blocks,
           runTraceChecked .eq sc.initialState sc.blocks with
     | .ok (sLe, trLe), .ok (_, trEq) =>
       trLe.map (·.refundAmount) == [0, 0, bond100Qed] &&
       sLe.bond.isNone &&
       firstDivergenceHeight trLe trEq == some (dueHeight + 2)
     | _, _ => false) = true := by
  rfl

/-! ## 非法输入显式错误校验回归 -/

structure InvalidCaseSpec where
  id : String
  description : String
  initialState : State
  blocks : List BlockInput
  expectedErrorCode : String
  deriving Repr

def invalidRejectCases : List InvalidCaseSpec := [
  {
    id := "reject_resolve_pending_panel"
    description := "拒绝直接裁决尚未组庭（status=1 PENDING_PANEL）的案件。"
    initialState := mkInitialState "node_alpha" "wallet_alpha" bond100Qed dueHeight
      [{ caseId := "c1", status := .pendingPanel, atRiskNodes := ["node_alpha"] }]
    blocks := [{ height := dueHeight, phase2Events := [.resolveDispute "c1" .dismissed []] }]
    expectedErrorCode := "CASE_NOT_IN_REVIEW"
  },
  {
    id := "reject_offending_not_subset_at_risk"
    description := "拒绝 UPHELD_COMMITTEE_LIE 罚没不在 at_risk_nodes 中的节点。"
    initialState := mkInitialState "node_alpha" "wallet_alpha" bond100Qed dueHeight
      [{ caseId := "c1", status := .inReview, atRiskNodes := ["node_other"] }]
    blocks := [{
      height := dueHeight
      phase2Events := [.resolveDispute "c1" (.upheldCommitteeLie "wallet_c") ["node_alpha"]]
    }]
    expectedErrorCode := "OFFENDING_NOT_SUBSET_AT_RISK"
  },
  {
    id := "reject_empty_offending_nodes"
    description := "拒绝 UPHELD_COMMITTEE_LIE 提供空 offending_nodes。"
    initialState := mkInitialState "node_alpha" "wallet_alpha" bond100Qed dueHeight
      [{ caseId := "c1", status := .inReview, atRiskNodes := ["node_alpha"] }]
    blocks := [{
      height := dueHeight
      phase2Events := [.resolveDispute "c1" (.upheldCommitteeLie "wallet_c") []]
    }]
    expectedErrorCode := "EMPTY_OFFENDING_NODES"
  },
  {
    id := "reject_invalid_phase2_substage_order"
    description := "拒绝阶段 2 事件违背 double_sign -> resolved_disputes -> filed_disputes 顺序。"
    initialState := mkInitialState "node_alpha" "wallet_alpha" bond100Qed dueHeight
    blocks := [{
      height := dueHeight
      phase2Events := [
        .fileDispute "c1" ["node_alpha"],
        .doubleSignSlash "node_alpha" "wallet_wb"
      ]
    }]
    expectedErrorCode := "INVALID_PHASE2_ORDER"
  },
  {
    id := "reject_non_monotonic_height"
    description := "拒绝非严格递增的块高序列。"
    initialState := mkInitialState "node_alpha" "wallet_alpha" bond100Qed dueHeight
    blocks := [{ height := dueHeight }, { height := dueHeight }]
    expectedErrorCode := "NON_MONOTONIC_HEIGHT"
  }
]

theorem check_all_invalid_reject_cases :
    invalidRejectCases.all (fun ic =>
      match runTraceChecked .le ic.initialState ic.blocks with
      | .error err => err.code == ic.expectedErrorCode
      | .ok _ => false) = true := by
  decide

end Lemmarium.Unbond0x02.Scenarios
