import Lemmarium.Unbond0x02.Scenarios

/-!
# Lemmarium Pilot 1a · 跨语言黄金向量 JSON 导出器

导出确定性、无外部依赖的 JSON 文件，供 Rust (`crates/lemmarium-protocol`)、
TypeScript (`lemmarium-sim`) 与 Python (`spec-vectors`) 直接读取并逐块差分对拍。
-/

namespace Lemmarium.Unbond0x02.JsonExport

open Lemmarium.Unbond0x02
open Lemmarium.Unbond0x02.Scenarios

private def escapeJsonString (s : String) : String :=
  let chars := s.toList.map fun c =>
    match c with
    | '"'  => "\\\""
    | '\\' => "\\\\"
    | '\n' => "\\n"
    | '\r' => "\\r"
    | '\t' => "\\t"
    | _    => String.singleton c
  String.join chars

private def jStr (s : String) : String :=
  "\"" ++ escapeJsonString s ++ "\""

private def jNat (n : Nat) : String :=
  toString n

private def jBool (b : Bool) : String :=
  if b then "true" else "false"

private def jOpt (f : α → String) : Option α → String
  | none => "null"
  | some a => f a

private def jArr (indent : String) (items : List String) : String :=
  if items.isEmpty then
    "[]"
  else
    let inner := indent ++ "  "
    "[\n" ++ String.intercalate ",\n" (items.map (fun x => inner ++ x)) ++ "\n" ++ indent ++ "]"

private def jArrInline (items : List String) : String :=
  "[" ++ String.intercalate ", " items ++ "]"

private def jObj (indent : String) (fields : List (String × String)) : String :=
  if fields.isEmpty then
    "{}"
  else
    let inner := indent ++ "  "
    "{\n" ++
      String.intercalate ",\n" (fields.map fun (k, v) => inner ++ jStr k ++ ": " ++ v) ++
      "\n" ++ indent ++ "}"

private def jUnbondEntry (indent : String) (e : UnbondEntry) : String :=
  jObj indent [
    ("node_id", jStr e.nodeId),
    ("reward_wallet", jStr e.rewardWallet),
    ("bond_lemma", jNat e.bondLemma),
    ("unlock_block", jNat e.unlockBlock)
  ]

private def jDisputeCase (indent : String) (c : DisputeCase) : String :=
  jObj indent [
    ("case_id", jStr c.caseId),
    ("status_code", jNat c.status.code),
    ("status", jStr c.status.name),
    ("at_risk_nodes", jArrInline (c.atRiskNodes.map jStr))
  ]

private def jWalletMap (indent : String) (ws : WalletMap) : String :=
  jObj indent (ws.map fun (w, bal) => (w, jNat bal))

private def jResolutionKind (r : ResolutionKind) : String :=
  match r with
  | .upheldCommitteeLie pw =>
    "{\"kind\": \"UPHELD_COMMITTEE_LIE\", \"payout_wallet\": " ++ jStr pw ++ "}"
  | .upheldKernelOrExportBug =>
    "{\"kind\": \"UPHELD_KERNEL_OR_EXPORT_BUG\"}"
  | .dismissed =>
    "{\"kind\": \"DISMISSED\"}"

private def jPhase2Event (indent : String) (ev : Phase2Event) : String :=
  match ev with
  | .doubleSignSlash target wb =>
    jObj indent [
      ("type", jStr "double_sign_slash"),
      ("target_node", jStr target),
      ("whistleblower_wallet", jStr wb)
    ]
  | .resolveDispute cid ruling offending =>
    jObj indent [
      ("type", jStr "resolve_dispute"),
      ("case_id", jStr cid),
      ("ruling", jResolutionKind ruling),
      ("offending_nodes", jArrInline (offending.map jStr))
    ]
  | .fileDispute cid atRisk =>
    jObj indent [
      ("type", jStr "file_dispute"),
      ("case_id", jStr cid),
      ("at_risk_nodes", jArrInline (atRisk.map jStr))
    ]

private def jPhase65Event (indent : String) (ev : Phase65Event) : String :=
  match ev with
  | .seatPanel cid =>
    jObj indent [("type", jStr "seat_panel"), ("case_id", jStr cid)]
  | .unseatPanel cid =>
    jObj indent [("type", jStr "unseat_panel"), ("case_id", jStr cid)]

private def jBlockInput (indent : String) (blk : BlockInput) : String :=
  jObj indent [
    ("height", jNat blk.height),
    ("phase2_events", jArr (indent ++ "  ") (blk.phase2Events.map (jPhase2Event (indent ++ "    ")))),
    ("phase65_events", jArr (indent ++ "  ") (blk.phase65Events.map (jPhase65Event (indent ++ "    "))))
  ]

private def jState (indent : String) (s : State) : String :=
  jObj indent [
    ("tracked_node_id", jStr s.trackedNodeId),
    ("bond_0x02", jOpt (jUnbondEntry (indent ++ "  ")) s.bond),
    ("revoked_0x03", jBool s.revoked),
    ("cases_0x24", jArr (indent ++ "  ") (s.cases.map (jDisputeCase (indent ++ "    ")))),
    ("wallets_0x31", jWalletMap (indent ++ "  ") s.wallets),
    ("burned_total", jNat s.burnedTotal)
  ]

private def jStepTrace (indent : String) (t : StepTrace) : String :=
  jObj indent [
    ("height", jNat t.height),
    ("slashed_in_phase2", jBool t.slashedInPhase2),
    ("slashed_amount", jNat t.slashedAmount),
    ("bond_after_phase2", jOpt (jUnbondEntry (indent ++ "  ")) t.bondAfterPhase2),
    ("blocked_at_phase5", jBool t.blockedAtPhase5),
    ("refund_amount", jNat t.refundAmount),
    ("refund_recipient", jOpt jStr t.refundRecipient),
    ("bond_after_phase5", jOpt (jUnbondEntry (indent ++ "  ")) t.bondAfterPhase5),
    ("cases_after_block", jArr (indent ++ "  ") (t.casesAfterBlock.map (jDisputeCase (indent ++ "    ")))),
    ("wallets_after", jWalletMap (indent ++ "  ") t.walletsAfter),
    ("burned_after", jNat t.burnedAfter),
    ("revoked_after", jBool t.revokedAfter)
  ]

private def jScenario (indent : String) (sc : ScenarioSpec) : Except String String := do
  let (sLe, trLe) ←
    match runTraceChecked .le sc.initialState sc.blocks with
    | .ok res => .ok res
    | .error err => .error s!"Scenario {sc.id} failed under .le: {err.code}"
  let eqControlField ←
    if sc.includeEqControl then
      match runTraceChecked .eq sc.initialState sc.blocks with
      | .error err => .error s!"Scenario {sc.id} failed under .eq: {err.code}"
      | .ok (sEq, trEq) =>
        let divH := firstDivergenceHeight trLe trEq
        .ok [
          ("eq_control", jObj (indent ++ "  ") [
            ("rule", jStr UnlockRule.eq.name),
            ("first_divergence_height", jOpt jNat divH),
            ("final_bond_present", jBool sEq.bond.isSome),
            ("refund_sequence", jArrInline (trEq.map (fun t => jNat t.refundAmount)))
          ])
        ]
    else
      .ok []
  let baseFields : List (String × String) := [
    ("id", jStr sc.id),
    ("description", jStr sc.description),
    ("spec_ref", jStr sc.specRef),
    ("initial_state", jState (indent ++ "  ") sc.initialState),
    ("blocks", jArr (indent ++ "  ") (sc.blocks.map (jBlockInput (indent ++ "    ")))),
    ("expected_steps", jArr (indent ++ "  ") (trLe.map (jStepTrace (indent ++ "    ")))),
    ("expected_final_state", jState (indent ++ "  ") sLe)
  ]
  .ok (jObj indent (baseFields ++ eqControlField))

private def jInvalidCase (indent : String) (ic : InvalidCaseSpec) : Except String String :=
  match runTraceChecked .le ic.initialState ic.blocks with
  | .ok _ => .error s!"Invalid case {ic.id} unexpectedly succeeded"
  | .error err =>
    if err.code != ic.expectedErrorCode then
      .error s!"Invalid case {ic.id} returned {err.code}, expected {ic.expectedErrorCode}"
    else
      .ok (jObj indent [
        ("id", jStr ic.id),
        ("description", jStr ic.description),
        ("initial_state", jState (indent ++ "  ") ic.initialState),
        ("blocks", jArr (indent ++ "  ") (ic.blocks.map (jBlockInput (indent ++ "    ")))),
        ("expected_error_code", jStr err.code)
      ])

def renderVectorsJson : Except String String := do
  let scenarioJsons ← allScenarios.mapM (jScenario "    ")
  let invalidJsons ← invalidRejectCases.mapM (jInvalidCase "    ")
  let root := jObj "" [
    ("schema_version", jStr "lemmarium-pilot-1a-unbond-0x02-v1"),
    ("spec_version", jStr "v1.0.0-rc7"),
    ("lean_toolchain", jStr "leanprover/lean4:v4.36.0"),
    ("rule", jStr UnlockRule.le.name),
    ("proved_theorems", jArrInline [
      jStr "prop1_retain_bond_when_not_due_or_blocked",
      jStr "prop2_slash_precedence_same_and_future_blocks",
      jStr "prop3_timely_refund_when_due_and_unblocked",
      jStr "prop4a_phase5_idempotent",
      jStr "prop4b_phase5_exact_delta_conservation",
      jStr "prop4c_at_most_once_and_trace_conservation",
      jStr "stepBlockChecked_ok",
      jStr "runTraceChecked_ok",
      jStr "eq_rule_strands_bond_after_due_block"
    ]),
    ("scenarios", jArr "  " scenarioJsons),
    ("invalid_reject_cases", jArr "  " invalidJsons)
  ]
  .ok (root ++ "\n")

end Lemmarium.Unbond0x02.JsonExport
