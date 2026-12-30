module
public meta import Lean
public meta import LeanExport.Basic
public meta import Lemmarium.Crypto
public meta import Lemmarium.Profile
public meta import Lemmarium.ExprHash
public meta import Lemmarium.AxiomAudit
public meta import Lemmarium.StubExporter
public meta import Lemmarium.KernelGate
public meta import Lemmarium.GoalCheck

open Lean Meta Elab Command
open Lemmarium.Crypto
open Lemmarium.Profile
open Lemmarium.ExprHash
open Lemmarium.AxiomAudit
open Lemmarium.StubExporter
open Lemmarium.KernelGate
open Lemmarium.GoalCheck

namespace Lemmarium.Harness

-- Structured heartbeat detection ONLY via Lean 4.36.0 `Exception.isMaxHeartbeat` / `runtime.maxHeartbeats` tag
public meta def isMaxHeartbeatMsg (m : Message) : Bool :=
  m.data.hasTag (· == `runtime.maxHeartbeats)

public meta def isMaxHeartbeatEx (ex : Exception) : Bool :=
  ex.isMaxHeartbeat || ex.toMessageData.hasTag (· == `runtime.maxHeartbeats)

-- Detect Lean 4.36.0 module-system private reference error during elabCommand
public meta def isPrivateVisErrorStr (s : String) : Bool :=
  (s.splitOn "A private declaration").length > 1 && (s.splitOn "would need to be public").length > 1

-- ==============================================================================
-- Unified Verification & Stub-Export Driver (SPEC-02 §5.0 / §5.1)
--   profileCode = 0 -> PROP_ONLY    (Mainnet Safe Baseline: 1..=128 public `: Prop` theorems/lemmas)
--   profileCode = 1 -> SLIM_ROUTE_C (Option A Devnet Experimental / Track-2 LIP Target)
--   allowGoalStatementDef = true -> `0x20 GOAL_CREATE` / `0x22` subgoal statement mode
-- ==============================================================================
-- Export verified declarations in `envAll` to official `lean4export 3.1.0` NDJSON format (works with Stripped Mathlib!)
-- and emit kernel-verified `trusted_axioms.json` by auditing EVERY `"axiom"` record actually written into the NDJSON
-- against `envAll` (strictly imported ONLY, never local `map₂`, never `sorryAx`/`Lean.ofReduceBool`/`Lean.trustCompiler`,
-- and enforcing `R2-C02` module-origin binding on `Lemmarium.Stub.tx*`). Zero drift from `LeanExport.dumpEnv`!
public meta def dumpVerifiedEnvNdjson
    (envAll : Environment)
    (modToCid : Std.HashMap String String)
    (exportNames : List Name)
    (outNdjsonPath : String) : CommandElabM Unit := do
  let h ← IO.FS.Handle.mk outNdjsonPath IO.FS.Mode.write
  let stream := IO.FS.Stream.ofHandle h
  IO.withStdout stream (LeanExport.dumpEnv envAll (some exportNames) [])
  h.flush
  let content ← IO.FS.readFile outNdjsonPath
  let mut idToName : Std.HashMap Nat Name := {}
  idToName := idToName.insert 0 Name.anonymous
  let mut trusted : Std.HashSet String := {}
  trusted := trusted.insert "propext" |>.insert "Quot.sound" |>.insert "Classical.choice"
  for line in content.splitOn "\n" do
    let t := line.trimAscii.toString
    if t.isEmpty then continue
    if let .ok (.obj kv) := Json.parse t then
      if let some (.num nidJson) := kv.get? "in" then
        let nid := nidJson.mantissa.toNat
        if let some (.obj sObj) := kv.get? "str" then
          let pre := match sObj.get? "pre" with | some (.num j) => j.mantissa.toNat | _ => 0
          let seg := match sObj.get? "str" with | some (.str s) => s | _ => ""
          idToName := idToName.insert nid (Name.mkStr (idToName.getD pre Name.anonymous) seg)
        else if let some (.obj nObj) := kv.get? "num" then
          let pre := match nObj.get? "pre" with | some (.num j) => j.mantissa.toNat | _ => 0
          let k := match nObj.get? "i" with | some (.num j) => j.mantissa.toNat | _ => 0
          idToName := idToName.insert nid (Name.mkNum (idToName.getD pre Name.anonymous) k)
      else if let some (.obj axObj) := kv.get? "axiom" then
        if let some (.num nameIdJson) := axObj.get? "name" then
          let n := idToName.getD nameIdJson.mantissa.toNat Name.anonymous
          let s := n.toString
          let isBanned := s == "sorryAx" || s == "Lean.ofReduceBool" || s == "Lean.trustCompiler" || s.endsWith ".sorryAx"
          if !isBanned && !envAll.constants.map₂.contains n then
            if s.startsWith "Lemmarium.Stub.tx" then
              let rest := (s.drop 17).toString
              let upCid := (rest.splitOn ".").headD ""
              if let some midx := envAll.getModuleIdxFor? n then
                let defMod := envAll.header.moduleNames[midx.toNat]!.toString
                if modToCid.get? defMod == some upCid then
                  trusted := trusted.insert s
            else if let some midx := envAll.getModuleIdxFor? n then
              let defMod := envAll.header.moduleNames[midx.toNat]!.toString
              if !modToCid.contains defMod then
                trusted := trusted.insert s
              else
                -- R2D-12: For an imported constant from a user stub module in `modToCid`,
                -- NEVER trust a smuggled non-Stub axiom (`collectAxioms n` contains `n` or any unverified axiom).
                -- Trust ONLY verified module-erased theorems whose `collectAxioms` contains solely
                -- whitelist axioms or module-origin-verified `Lemmarium.Stub.tx<upCid>.*` axioms!
                let nAxs ← liftCoreM (withoutExporting (Lean.collectAxioms n))
                let allOrigOk := !nAxs.contains n && nAxs.all fun a =>
                  let as := a.toString
                  if isWhitelistAxiom as then true
                  else if as.startsWith "Lemmarium.Stub.tx" then
                    let rest := (as.drop 17).toString
                    let upCid := (rest.splitOn ".").headD ""
                    match envAll.getModuleIdxFor? a with
                    | some aMidx =>
                        let aMod := envAll.header.moduleNames[aMidx.toNat]!.toString
                        modToCid.get? aMod == some upCid
                    | none => false
                  else false
                if allOrigOk then
                  trusted := trusted.insert s
  let sorted := trusted.toArray.qsort utf8Lt
  IO.FS.writeFile (outNdjsonPath ++ ".trusted_axioms.json") (toJson sorted).pretty

public meta def runVerifyFile
    (srcPath : String)
    (profileCode : Nat)
    (emitStub : Bool)
    (cidHex : String)
    (budgetRaw : Nat)
    (ownExemptCid : String)
    (modToCidJson : String)
    (upAxiomsJson : String)
    (outJsonPath : String)
    (outStubPath : String)
    (allowGoalStatementDef : Bool := false)
    (outNdjsonPath : String := "") : CommandElabM Unit := do
  let stateInit ← get
  let writeResult (profCode : Nat) (profLabel : String) (verdictKind rejectKind : Nat) (errMsg : String) (hbRaw : Nat)
      (proj? : Option ModuleProjection) (transAxioms : Array String)
      (stubBytesLen : Nat) (stubSha : String) : CommandElabM Unit := do
    let declsJson := match proj? with
      | some p => Json.arr <| p.exportedDecls.map fun d => Json.mkObj [
          ("name", toJson d.name.toString),
          ("kind", toJson d.kind.toNat),
          ("reducibility", toJson d.reducibility.toNat),
          ("type_hash", toJson (toHex d.typeHash)),
          ("pe_type_hash", toJson (toHex d.peTypeHash)),
          ("raw_val_hash", match d.rawValHash with | some h => toJson (toHex h) | none => Json.null),
          ("pe_val_hash", match d.peValHash with | some h => toJson (toHex h) | none => Json.null),
          ("inst_prio", match d.instPrio with | some pr => toJson pr | none => Json.null)
        ]
      | none => Json.arr #[]
    let attrsJson := match proj? with
      | some p => Json.arr <| p.attrs.map fun a => Json.mkObj [
          ("decl", toJson a.declName),
          ("tag", toJson a.attrTag.toNat),
          ("scope", match a.scopeNs? with | some s => toJson s | none => Json.null),
          ("flags", toJson a.flags.toNat),
          ("prio", match a.prio with | some pr => toJson pr | none => Json.null)
        ]
      | none => Json.arr #[]
    let obj := Json.mkObj [
      ("schema_version", toJson HARNESS_SCHEMA_VERSION),
      ("export_profile", toJson profCode),
      ("export_profile_label", toJson profLabel),
      ("verdict_kind", toJson verdictKind),
      ("reject_kind", toJson rejectKind),
      ("error", toJson errMsg),
      ("heartbeats_raw", toJson hbRaw),
      ("exported_decls", declsJson),
      ("attrs", attrsJson),
      ("raw_iface_hash", match proj? with | some p => toJson (toHex p.rawIfaceCborHash) | none => Json.null),
      ("pe_iface_hash", match proj? with | some p => toJson (toHex p.peIfaceCborHash) | none => Json.null),
      ("transitive_axioms", toJson transAxioms),
      ("used_dep_cids", match proj? with | some p => toJson (p.usedAllDepCids.map toHex) | none => Json.arr #[]),
      ("stub_bytes", toJson stubBytesLen),
      ("stub_sha256", toJson stubSha)
    ]
    IO.FS.writeFile outJsonPath obj.pretty
    -- Restore clean driver Command.State so user type/elab errors never pollute Drv_*.lean exit code (R2D-01 strict rc==0)
    set stateInit

  let some profile := ExportProfile.ofNat? profileCode | do
    writeResult profileCode "UNKNOWN" 2 4 s!"UNKNOWN_EXPORT_PROFILE:{profileCode}" 0 none #[] 0 ""
    return

  -- Universally enforce `-DautoImplicit=false`, `-DrelaxedAutoImplicit=false`, & `-DmaxRecDepth=131072`
  modifyScope fun s => { s with opts := Lean.maxRecDepth.set (s.opts.setBool `autoImplicit false |>.setBool `relaxedAutoImplicit false) DEFAULT_MAX_REC_DEPTH }
  modify fun st => { st with infoState := { st.infoState with enabled := false } }
  let stateBase ← get

  let src ← IO.FS.readFile srcPath
  let ictx := Parser.mkInputContext src srcPath
  let (headerStx, ps0, msgs0) ← Parser.parseHeader ictx
  let origImports := extractHeaderImports headerStx

  let modToCid := parseModToCidMap modToCidJson
  let upAxioms := parseUpAxiomsMap upAxiomsJson

  if msgs0.hasErrors then
    let mut errTxt := ""
    for m in msgs0.toList do errTxt := errTxt ++ (← m.toString) ++ "\n"
    writeResult profile.toNat profile.label 2 4 s!"HEADER_PARSE_ERROR: {errTxt}" 0 none #[] 0 ""
    return

  if let some hdrErr := checkHeaderImportsPolicy headerStx then
    writeResult profile.toNat profile.label 2 4 hdrErr 0 none #[] 0 ""
    return

  -- Parse + elab loop preserving strict Priority 1 > Priority 2 > Priority 3 > Priority 4
  let hbStart ← IO.getNumHeartbeats
  let mut pstate := ps0
  let mut msgLog := msgs0
  let mut parseError : Option String := none
  let mut policyViolations : Array String := #[]
  let mut elabPrivViolations : Array String := #[]
  let mut hbExceeded : Bool := false
  let mut typeErrors : Array String := #[]
  let mut topDeclCount : Nat := 0
  let mut cmds : Array CapturedCmd := #[]
  let mut notations : Array String := #[]
  let mut allOpenedNs : Std.HashSet Name := {}

  while true do
    let envCur ← getEnv
    let pmctx : Parser.ParserModuleContext := { env := envCur, options := (← getOptions) }
    let (stx, ps', ms') := Parser.parseCommand ictx pmctx pstate msgLog
    pstate := ps'
    if ms'.hasErrors && parseError.isNone then
      let mut txt := ""
      for m in ms'.toList do
        if m.severity == .error then txt := txt ++ (← m.toString) ++ "\n"
      parseError := some s!"PARSE_ERROR: {txt}"
      msgLog := {}
    else
      msgLog := ms'
    if Parser.isTerminalCommand stx then break

    let declInc := countTopLevelUserDecls stx src
    if declInc > 0 then
      topDeclCount := topDeclCount + declInc

    let curScope ← getScope

    if let some pv := checkProfileAstPolicy profile src stx curScope.isPublic allowGoalStatementDef then
      policyViolations := policyViolations.push pv

    -- R2D-01 HARD GUARD: NEVER elaborate ANY command once a policy violation is detected!
    if !policyViolations.isEmpty then
      break

    let (_, inner) := unwrapInCmd src stx
    if isNotationCmdKind inner.getKind && !syntaxHasAtom "local" inner then
      if let (some p, some q) := (stx.getPos? true, stx.getTailPos? true) then
        notations := notations.push (extractSpan src p.byteIdx q.byteIdx)

    if parseError.isNone && policyViolations.isEmpty && !hbExceeded then
      let preMsgCount := (← get).messages.toList.length
      try
        elabCommand stx
      catch ex =>
        if isMaxHeartbeatEx ex then
          hbExceeded := true
        else
          let msg ← ex.toMessageData.toString
          if isPrivateVisErrorStr msg then
            elabPrivViolations := elabPrivViolations.push msg
          else
            typeErrors := typeErrors.push msg
      let postMsgs := (← get).messages.toList
      if postMsgs.length > preMsgCount then
        for m in postMsgs.drop preMsgCount do
          if m.severity == .error then
            if isMaxHeartbeatMsg m then
              hbExceeded := true
            else
              let ms ← m.toString
              if isPrivateVisErrorStr ms then
                elabPrivViolations := elabPrivViolations.push ms
              else
                typeErrors := typeErrors.push ms
      let curHb ← IO.getNumHeartbeats
      if budgetRaw > 0 && (curHb - hbStart) > budgetRaw then
        hbExceeded := true
      let postScope ← getScope
      for od in postScope.openDecls do
        match od with
        | .simple ns _ => allOpenedNs := allOpenedNs.insert ns
        | .explicit _ declName => allOpenedNs := allOpenedNs.insert declName

    if let (some p, some q) := (stx.getPos? true, stx.getTailPos? true) then
      cmds := cmds.push {
        stx := stx, startPos := p.byteIdx, endPos := q.byteIdx,
        nsAtCmd := curScope.currNamespace,
        inPublicSection := curScope.isPublic,
        scopeLevelNames := curScope.levelNames,
        scopeOpenDecls := curScope.openDecls,
        scopeVarDecls := curScope.varDecls
      }

    if hbExceeded && parseError.isNone then
      break

  let hbAfterElab ← IO.getNumHeartbeats
  let mut hbRaw := hbAfterElab - hbStart

  -- Priority 1 (Pre-projection): parse errors, >128 decls, profile AST policy, elab-time private-ref
  if let some pe := parseError then
    writeResult profile.toNat profile.label 2 4 pe hbRaw none #[] 0 ""
    return
  if topDeclCount > MAX_TOPLEVEL_DECLS then
    writeResult profile.toNat profile.label 2 4 s!"DECL_LIMIT_EXCEEDED: {topDeclCount} > {MAX_TOPLEVEL_DECLS}" hbRaw none #[] 0 ""
    return
  if !policyViolations.isEmpty then
    writeResult profile.toNat profile.label 2 4 (String.intercalate "; " policyViolations.toList) hbRaw none #[] 0 ""
    return
  if !elabPrivViolations.isEmpty then
    writeResult profile.toNat profile.label 2 4 ("PRIVATE_REF_VIOLATION: " ++ String.intercalate "; " elabPrivViolations.toList) hbRaw none #[] 0 ""
    return

  -- Priority 2: Heartbeat budget exceeded
  if hbExceeded || (budgetRaw > 0 && hbRaw > budgetRaw) then
    if budgetRaw > 0 && hbRaw <= budgetRaw then
      hbRaw := budgetRaw + 1
    writeResult profile.toNat profile.label 2 1 s!"HEARTBEAT_EXCEEDED: {hbRaw} > {budgetRaw}" hbRaw none #[] 0 ""
    return

  -- Collect user-declared AST full names (exempting own Stub prefix during self-recompile)
  let envAllForNames ← withoutExporting getEnv
  let ownPfxForNames := if ownExemptCid == "" then "" else s!"Lemmarium.Stub.tx{ownExemptCid}."
  let mut userDeclNames : Std.HashSet Name := {}
  for c in cmds do
    if let some sn := getUserAstDeclShortName? src c.stx c.inPublicSection then
      let full := resolveFullDeclName envAllForNames c.nsAtCmd sn
      if !(ownPfxForNames != "" && full.toString.startsWith ownPfxForNames) then
        userDeclNames := userDeclNames.insert full

  -- Run ModuleProjection BEFORE Priority 3 so Priority-1 structural checks beat Priority-3 TYPE_ERROR
  let projRes ← analyzeCurrentModule ownExemptCid modToCid userDeclNames notations
  match projRes with
  | .error err =>
      writeResult profile.toNat profile.label 2 4 err hbRaw none #[] 0 ""
      return
  | .ok proj =>
      if !proj.forbiddenNsViolations.isEmpty then
        writeResult profile.toNat profile.label 2 4 ("FORBIDDEN_NAMESPACE: " ++ String.intercalate "; " proj.forbiddenNsViolations.toList) hbRaw none #[] 0 ""
        return
      if !proj.publicOpaqueViolations.isEmpty then
        let tag := match profile with | .propOnly => "NON_PROP_EXPORT_FORBIDDEN" | .slimRouteC => "PUBLIC_OPAQUE_FORBIDDEN"
        writeResult profile.toNat profile.label 2 4 (s!"{tag}: " ++ String.intercalate "; " proj.publicOpaqueViolations.toList) hbRaw none #[] 0 ""
        return
      if !proj.privateRefViolations.isEmpty then
        writeResult profile.toNat profile.label 2 4 ("PRIVATE_REF_VIOLATION: " ++ String.intercalate "; " proj.privateRefViolations.toList) hbRaw none #[] 0 ""
        return
      if proj.exportedDecls.size > MAX_TOPLEVEL_DECLS then
        writeResult profile.toNat profile.label 2 4 s!"EXPORTED_DECL_LIMIT_EXCEEDED: {proj.exportedDecls.size} > {MAX_TOPLEVEL_DECLS}" hbRaw none #[] 0 ""
        return

      -- Kernel-level PROP_ONLY (export_profile = 0) defense-in-depth gate
      if profile == .propOnly then
        for d in proj.exportedDecls do
          let allowedGoalDef := allowGoalStatementDef && d.name == `GoalStatement && d.kind == 2
          if d.kind != 1 && !allowedGoalDef then
            writeResult profile.toNat profile.label 2 4 s!"NON_PROP_EXPORT_FORBIDDEN_KERNEL:{d.name}:kind={d.kind}" hbRaw none #[] 0 ""
            return
        if !proj.notations.isEmpty then
          writeResult profile.toNat profile.label 2 4 "NON_PROP_EXPORT_FORBIDDEN_KERNEL:notation" hbRaw none #[] 0 ""
          return

      -- Priority 3: Type errors
      if !typeErrors.isEmpty then
        writeResult profile.toNat profile.label 2 2 (String.intercalate "\n" typeErrors.toList) hbRaw none #[] 0 ""
        return

      -- Priority 4: Transitive Axiom Audit (with kernel module-origin verification + full module sweep)
      let envForAudit ← withoutExporting getEnv
      let (transAxioms, badAxioms) := auditTransitiveAxioms envForAudit modToCid proj.rawAxioms proj.allConstNonWhitelistAxioms upAxioms
      if !badAxioms.isEmpty then
        let fmtBad := formatViolationAxioms badAxioms
        writeResult profile.toNat profile.label 2 3 ("AXIOM_VIOLATION: " ++ String.intercalate ", " fmtBad.toList) hbRaw none fmtBad 0 ""
        return

      -- Role-specific structural checks (checked after Priority 3 & 4 so type errors / axiom violations keep exact reject_kind)
      if allowGoalStatementDef then
        let envPub ← getEnv
        if profile == .propOnly && (proj.exportedDecls.size != 1 || proj.exportedDecls[0]!.name != `GoalStatement) then
          writeResult profile.toNat profile.label 2 4 "GOAL_CREATE_EXTRA_EXPORTS_FORBIDDEN" hbRaw none #[] 0 ""
          return
        match envForAudit.constants.map₂.find? `GoalStatement with
        | some (.defnInfo gdi) =>
            if !envPub.hasExposedBody `GoalStatement then
              writeResult profile.toNat profile.label 2 4 "GOAL_STATEMENT_NOT_EXPOSED" hbRaw none #[] 0 ""
              return
            let freshLvls := (List.range gdi.levelParams.length).map (fun i => Level.param (Name.mkSimple s!"_lmr_gu{i}"))
            let gConst := mkConst `GoalStatement freshLvls
            let isProp ← liftTermElabM (withoutExporting (do
              let gTy ← inferType gConst
              isDefEq gTy (mkSort Level.zero)))
            if !isProp then
              writeResult profile.toNat profile.label 2 5 "GOAL_STATEMENT_NOT_PROP" hbRaw none #[] 0 ""
              return
        | _ =>
            writeResult profile.toNat profile.label 2 5 "GOAL_STATEMENT_MISSING" hbRaw none #[] 0 ""
            return
      else if profile == .propOnly && proj.exportedDecls.isEmpty then
        writeResult profile.toNat profile.label 2 4 "NO_PUBLIC_EXPORTS" hbRaw none #[] 0 ""
        return

      -- Stub generation + IN-PROCESS KERNEL SOUNDNESS GATE
      if emitStub then
        let envOrig ← withoutExporting getEnv
        let hasProofOnlyUserDep := origImports.any (fun m => modToCid.contains m && !proj.nonProofUsedModNames.contains m)
        let mut stubText := ""
        let mut stubAxMap : Array (Name × Name) := #[]
        let mut stubKeptImports : Array String := #[]
        match ← generateStub src cidHex proj origImports cmds modToCid true allOpenedNs with
        | .ok (st, am, imps) => stubText := st; stubAxMap := am; stubKeptImports := imps
        | .error err =>
            writeResult profile.toNat profile.label 2 4 s!"STUB_GEN_ERROR: {err}" hbRaw none #[] 0 ""
            return
        let mut gateRes ← verifyStubKernelSoundness stateBase envOrig proj cidHex stubText stubAxMap modToCid
        let gateFailed := match gateRes with | .error _ => true | .ok _ => false
        if gateFailed && hasProofOnlyUserDep then
          -- Fallback only if a SLIM_ROUTE_C user dep provided surface syntax (notation/open) needed to parse Stub.lean
          match ← generateStub src cidHex proj origImports cmds modToCid false allOpenedNs with
          | .ok (st2, am2, imps2) =>
              let gateRes2 ← verifyStubKernelSoundness stateBase envOrig proj cidHex st2 am2 modToCid
              match gateRes2 with
              | .ok () =>
                  stubText := st2
                  stubAxMap := am2
                  stubKeptImports := imps2
                  gateRes := gateRes2
              | .error _ => pure ()
          | .error _ => pure ()
        -- Invariant: every user module retained in `Stub.lean`'s header MUST appear in `used_dep_cids`
        -- so downstream transitive dependency resolution always materializes its `.olean` before compiling `Stub.lean`.
        let mut mergedUsedDepCids := proj.usedAllDepCids
        for m in stubKeptImports do
          if let some hex := modToCid.get? m then
            let bs := fromHex hex
            if !mergedUsedDepCids.contains bs then
              mergedUsedDepCids := mergedUsedDepCids.push bs
        let projWithStubDeps : ModuleProjection :=
          { proj with usedAllDepCids := mergedUsedDepCids.qsort byteArrayLt }
        let stubUtf8 := stubText.toUTF8
        if stubUtf8.size > MAX_STUB_RAW_BYTES then
          writeResult profile.toNat profile.label 2 4 s!"STUB_SIZE_EXCEEDED: {stubUtf8.size} > {MAX_STUB_RAW_BYTES}" hbRaw none #[] stubUtf8.size ""
          return
        match gateRes with
        | .ok () => pure ()
        | .error gErr =>
            writeResult profile.toNat profile.label 2 4 s!"KERNEL_SOUNDNESS_GATE_FAILED: {gErr}" hbRaw none #[] stubUtf8.size ""
            return
        let hbEnd ← IO.getNumHeartbeats
        hbRaw := hbEnd - hbStart
        if budgetRaw > 0 && hbRaw > budgetRaw then
          writeResult profile.toNat profile.label 2 1 s!"HEARTBEAT_EXCEEDED_EXPORT: {hbRaw} > {budgetRaw}" hbRaw none #[] 0 ""
          return
        IO.FS.writeFile outStubPath stubText
        if outNdjsonPath != "" then
          let exportNames := projWithStubDeps.exportedDecls.toList.map (·.name)
          dumpVerifiedEnvNdjson envOrig modToCid exportNames outNdjsonPath
        writeResult profile.toNat profile.label 1 0 "" hbRaw (some projWithStubDeps) transAxioms stubUtf8.size (sha256Hex stubUtf8)
      else
        let hbEnd ← IO.getNumHeartbeats
        hbRaw := hbEnd - hbStart
        if budgetRaw > 0 && hbRaw > budgetRaw then
          writeResult profile.toNat profile.label 2 1 s!"HEARTBEAT_EXCEEDED_EXPORT: {hbRaw} > {budgetRaw}" hbRaw none #[] 0 ""
          return
        if outNdjsonPath != "" then
          let envOrig ← withoutExporting getEnv
          let exportNames := proj.exportedDecls.toList.map (·.name)
          dumpVerifiedEnvNdjson envOrig modToCid exportNames outNdjsonPath
        -- P3D-10: `0x20 GOAL_CREATE` (`allowGoalStatementDef = true`) strips `GoalStatement` -> `exported_decls == []`
        let projOut :=
          if allowGoalStatementDef then
            { proj with exportedDecls := #[] }
          else
            proj
        writeResult profile.toNat profile.label 1 0 "" hbRaw (some projOut) transAxioms 0 ""

-- Convenience wrappers re-exported under `Lemmarium.Harness`
public meta def runCheckSubgoalBalance (srcPath : String) (outJsonPath : String) : CommandElabM Unit :=
  Lemmarium.GoalCheck.runCheckSubgoalBalance srcPath outJsonPath

public meta def runGoalCloseCheck
    (goalDeclStr : String)
    (subModStr : String)
    (targetDeclStr : String)
    (outJsonPath : String)
    (upAxiomsJson : String := "{}")
    (modToCidJson : String := "{}") : CommandElabM Unit :=
  Lemmarium.GoalCheck.runGoalCloseCheck goalDeclStr subModStr targetDeclStr outJsonPath upAxiomsJson modToCidJson

public meta def runBridgeCheck
    (bridgeModStr : String)
    (numSubgoals : Nat)
    (outJsonPath : String)
    (upAxiomsJson : String := "{}")
    (modToCidJson : String := "{}") : CommandElabM Unit :=
  Lemmarium.GoalCheck.runBridgeCheck bridgeModStr numSubgoals outJsonPath upAxiomsJson modToCidJson

end Lemmarium.Harness
