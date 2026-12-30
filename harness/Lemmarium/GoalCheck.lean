module
public meta import Lean
public meta import Lemmarium.Profile
public meta import Lemmarium.AxiomAudit

open Lean Meta Elab Command
open Lemmarium.Profile
open Lemmarium.AxiomAudit

namespace Lemmarium.GoalCheck

-- Scope-balance pre-checker for `0x22 GOAL_DECOMPOSE` subgoal wrapping (prevents `end` escape)
public meta def checkScopeBalance (src : String) (srcPath : String := "<subgoal>") : CommandElabM (Except String Unit) := do
  let ictx := Parser.mkInputContext src srcPath
  let (_, ps0, msgs0) ← Parser.parseHeader ictx
  if msgs0.hasErrors then
    return .error "HEADER_PARSE_ERROR"
  let mut pstate := ps0
  let mut msgLog := msgs0
  let mut depth : Int := 0
  let envCur ← getEnv
  let opts ← getOptions
  while true do
    let pmctx : Parser.ParserModuleContext := { env := envCur, options := opts }
    let (stx, ps', ms') := Parser.parseCommand ictx pmctx pstate msgLog
    pstate := ps'
    msgLog := ms'
    if Parser.isTerminalCommand stx then break
    let d := getScopeDelta stx
    depth := depth + d
    if depth < 0 then
      return .error s!"UNBALANCED_SCOPE_UNDERFLOW:depth={depth}"
  if depth != 0 then
    return .error s!"UNBALANCED_SCOPE_UNCLOSED:depth={depth}"
  return .ok ()

public meta def HARNESS_SCHEMA_VERSION : String := "harness-protocol-v1"

public meta def runCheckSubgoalBalance (srcPath : String) (outJsonPath : String) : CommandElabM Unit := do
  let src ← IO.FS.readFile srcPath
  match ← checkScopeBalance src srcPath with
  | .ok () =>
      IO.FS.writeFile outJsonPath (Json.mkObj [
        ("schema_version", toJson HARNESS_SCHEMA_VERSION),
        ("verdict_kind", toJson (1 : Nat)),
        ("reject_kind", toJson (0 : Nat)),
        ("error", toJson "")
      ]).pretty
  | .error err =>
      IO.FS.writeFile outJsonPath (Json.mkObj [
        ("schema_version", toJson HARNESS_SCHEMA_VERSION),
        ("verdict_kind", toJson (2 : Nat)),
        ("reject_kind", toJson (4 : Nat)),
        ("error", toJson err)
      ]).pretty

-- Strict ASCII dotted identifier parser (P3D-01: eliminates backtick syntax interpolation)
public meta def parseDottedName (s : String) : Option Name := Id.run do
  if s.isEmpty || s.toUTF8.size > 256 then
    return none
  let segs := s.splitOn "."
  if segs.isEmpty then
    return none
  let mut nm := Name.anonymous
  for seg in segs do
    match seg.toList with
    | [] => return none
    | first :: rest =>
        let firstOk := (first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') || first == '_'
        if !firstOk then
          return none
        for c in rest do
          let ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '\''
          if !ok then
            return none
        nm := Name.mkStr nm seg
  return some nm

-- ==============================================================================
-- 0x01 GOAL_CLOSE isDefEq Matcher (SPEC-02 §6.1)
-- Enforces:
--   - Strict String-parsed identifiers (P3D-01)
--   - Kernel defining-module binding (`subModName`) & `.thmInfo` origin (P3D-04)
--   - Kernel module-origin binding on transitive upstream Stub axioms (R2-C02)
-- ==============================================================================
public meta def runGoalCloseCheck
    (goalDeclStr : String)
    (subModStr : String)
    (targetDeclStr : String)
    (outJsonPath : String)
    (upAxiomsJson : String := "{}")
    (modToCidJson : String := "{}") : CommandElabM Unit := do
  let env ← withoutExporting getEnv
  let upAxioms := parseUpAxiomsMap upAxiomsJson
  let modToCid := parseModToCidMap modToCidJson
  let writeOut (verdict reject goalMatch : Nat) (msg : String) (axs : Array String) : CommandElabM Unit := do
    IO.FS.writeFile outJsonPath (Json.mkObj [
      ("schema_version", toJson HARNESS_SCHEMA_VERSION),
      ("verdict_kind", toJson verdict),
      ("reject_kind", toJson reject),
      ("goal_match", toJson goalMatch),
      ("message", toJson msg),
      ("axioms", toJson axs)
    ]).pretty

  let some goalDeclName := parseDottedName goalDeclStr | do
    writeOut 2 4 0 s!"INVALID_GOAL_DECL:{goalDeclStr}" #[]
    return
  let some subModName := parseDottedName subModStr | do
    writeOut 2 4 0 s!"INVALID_SUB_MOD:{subModStr}" #[]
    return
  let some targetDeclName := parseDottedName targetDeclStr | do
    writeOut 2 4 0 s!"INVALID_TARGET_DECL:{targetDeclStr}" #[]
    return

  let some gci := env.find? goalDeclName | do
    writeOut 2 5 0 s!"GOAL_MISSING:{goalDeclName}" #[]
    return
  let some tci := env.find? targetDeclName | do
    writeOut 2 5 0 s!"TARGET_DECL_MISSING:{targetDeclName}" #[]
    return

  -- P3D-04: Target declaration MUST be a theorem defined in `subModName` (prevents Mathlib/upstream theft!)
  let some subModIdx := env.getModuleIdx? subModName | do
    writeOut 2 5 0 s!"SUB_MOD_MISSING:{subModName}" #[]
    return
  let some targetModIdx := env.getModuleIdxFor? targetDeclName | do
    writeOut 2 5 0 s!"TARGET_DECL_NOT_IMPORTED:{targetDeclName}" #[]
    return
  if targetModIdx != subModIdx then
    let defMod := env.header.moduleNames[targetModIdx.toNat]!.toString
    writeOut 2 5 0 s!"TARGET_DECL_WRONG_MODULE:{targetDeclName}:defined_in={defMod}:expected={subModName}" #[]
    return
  match tci with
  | .thmInfo _ => pure ()
  | _ =>
      writeOut 2 5 0 s!"TARGET_DECL_NOT_THEOREM:{targetDeclName}" #[]
      return

  let rawAxs := (← liftCoreM (withoutExporting (Lean.collectAxioms targetDeclName))).map Name.toString
  let (good, bad) := auditTransitiveAxioms env modToCid rawAxs #[] upAxioms
  if !bad.isEmpty then
    writeOut 2 3 0 ("AXIOM_VIOLATION:" ++ String.intercalate "," (formatViolationAxioms bad).toList) (formatViolationAxioms bad)
    return

  if gci.levelParams.length != tci.levelParams.length then
    writeOut 2 5 0 s!"UNIV_ARITY_MISMATCH: goal={gci.levelParams.length} target={tci.levelParams.length}" good
    return

  let freshLvls := (List.range gci.levelParams.length).map (fun i => Level.param (Name.mkSimple s!"_lmr_u{i}"))
  let gConst := mkConst goalDeclName freshLvls
  let tType := tci.type.instantiateLevelParams tci.levelParams freshLvls

  let isGoalProp ← liftTermElabM (withoutExporting (do
    let gTy ← inferType gConst
    isDefEq gTy (mkSort Level.zero)))
  if !isGoalProp then
    writeOut 2 5 0 "GOAL_NOT_PROP" good
    return

  let eqProved ← liftTermElabM (withoutExporting (isDefEq tType gConst))
  if eqProved then
    writeOut 1 0 1 "PROVED" good
    return

  let notGoal := mkApp (mkConst ``Not) gConst
  let eqRefuted ← liftTermElabM (withoutExporting (isDefEq tType notGoal))
  if eqRefuted then
    writeOut 1 0 2 "REFUTED" good
    return

  writeOut 2 5 0 "GOAL_MISMATCH" good

-- ==============================================================================
-- 0x22 GOAL_DECOMPOSE Bridge Matcher (SPEC-02 §6.1)
-- Enforces:
--   - Kernel defining-module binding (`bridgeModName`) & `.thmInfo` origin (P3D-04)
--   - Universe-parameter-safe `isDefEq` matching against `Subgoal_0 → ... → ParentGoal`
--   - Kernel module-origin binding on transitive upstream Stub axioms (R2-C02)
-- ==============================================================================
public meta def runBridgeCheck
    (bridgeModStr : String)
    (numSubgoals : Nat)
    (outJsonPath : String)
    (upAxiomsJson : String := "{}")
    (modToCidJson : String := "{}") : CommandElabM Unit := do
  let env ← withoutExporting getEnv
  let upAxioms := parseUpAxiomsMap upAxiomsJson
  let modToCid := parseModToCidMap modToCidJson
  let writeOut (verdict reject : Nat) (msg : String) (axs : Array String) : CommandElabM Unit := do
    IO.FS.writeFile outJsonPath (Json.mkObj [
      ("schema_version", toJson HARNESS_SCHEMA_VERSION),
      ("verdict_kind", toJson verdict),
      ("reject_kind", toJson reject),
      ("message", toJson msg),
      ("axioms", toJson axs)
    ]).pretty

  let some bridgeModName := parseDottedName bridgeModStr | do
    writeOut 2 4 s!"INVALID_BRIDGE_MOD:{bridgeModStr}" #[]
    return
  if numSubgoals == 0 then
    writeOut 2 4 "INVALID_NUM_SUBGOALS:0" #[]
    return

  let some bci := env.find? `Bridge | do
    writeOut 2 5 "BRIDGE_DECL_MISSING" #[]
    return
  let some brModIdx := env.getModuleIdx? bridgeModName | do
    writeOut 2 5 s!"BRIDGE_MOD_MISSING:{bridgeModName}" #[]
    return
  let some bciModIdx := env.getModuleIdxFor? `Bridge | do
    writeOut 2 5 "BRIDGE_DECL_NOT_IMPORTED" #[]
    return
  if bciModIdx != brModIdx then
    let defMod := env.header.moduleNames[bciModIdx.toNat]!.toString
    writeOut 2 5 s!"BRIDGE_DECL_WRONG_MODULE:defined_in={defMod}:expected={bridgeModName}" #[]
    return
  let .thmInfo bti := bci | do
    writeOut 2 5 "BRIDGE_DECL_NOT_THEOREM" #[]
    return

  let rawAxs := (← liftCoreM (withoutExporting (Lean.collectAxioms `Bridge))).map Name.toString
  let (good, bad) := auditTransitiveAxioms env modToCid rawAxs #[] upAxioms
  if !bad.isEmpty then
    writeOut 2 3 ("AXIOM_VIOLATION:" ++ String.intercalate "," (formatViolationAxioms bad).toList) (formatViolationAxioms bad)
    return

  let some pCi := env.find? `ParentGoal | do
    writeOut 2 5 "PARENT_GOAL_MISSING" good
    return
  let mut sgCis : Array (Name × ConstantInfo) := #[]
  for i in [:numSubgoals] do
    let sgName := Name.mkSimple s!"Subgoal_{i}"
    let some sCi := env.find? sgName | do
      writeOut 2 5 s!"SUBGOAL_MISSING:{sgName}" good
      return
    sgCis := sgCis.push (sgName, sCi)

  if bti.levelParams.length < pCi.levelParams.length then
    writeOut 2 5 s!"BRIDGE_UNIV_ARITY_MISMATCH:bridge={bti.levelParams.length}:parent={pCi.levelParams.length}" good
    return

  let bFresh := (List.range bti.levelParams.length).map (fun i => Level.param (Name.mkSimple s!"_lmr_bu{i}"))
  let pFresh := bFresh.take pCi.levelParams.length
  let bType := bti.type.instantiateLevelParams bti.levelParams bFresh

  let checkRes ← liftTermElabM (withoutExporting (do
    let pConst := mkConst `ParentGoal pFresh
    let pTy ← inferType pConst
    if !(← isDefEq pTy (mkSort Level.zero)) then
      return Except.error "PARENT_GOAL_NOT_PROP"
    let mut expected : Expr := pConst
    for i in [:numSubgoals] do
      let idx := numSubgoals - 1 - i
      let (sgName, sCi) := sgCis[idx]!
      let sLvls ← sCi.levelParams.mapM (fun _ => mkFreshLevelMVar)
      let sgConst := mkConst sgName sLvls
      let sgTy ← inferType sgConst
      if !(← isDefEq sgTy (mkSort Level.zero)) then
        return Except.error s!"SUBGOAL_NOT_PROP:{sgName}"
      expected := mkForall Name.anonymous BinderInfo.default sgConst expected
    if ← isDefEq bType expected then
      return Except.ok ()
    else
      return Except.error "BRIDGE_TYPE_MISMATCH"))

  match checkRes with
  | .ok () => writeOut 1 0 "BRIDGE_MATCH" good
  | .error errMsg => writeOut 2 5 errMsg good

end Lemmarium.GoalCheck
