module
public meta import Lean
public meta import Lemmarium.Crypto
public meta import Lemmarium.Profile
public meta import Lemmarium.ExprHash

open Lean Meta Elab Command
open Lemmarium.Crypto
open Lemmarium.Profile
open Lemmarium.ExprHash

namespace Lemmarium.StubExporter

public meta structure CapturedCmd where
  stx : Syntax
  startPos : Nat
  endPos : Nat
  nsAtCmd : Name
  inPublicSection : Bool
  scopeLevelNames : List Name
  scopeOpenDecls : List OpenDecl
  scopeVarDecls : Array (TSyntax `Lean.Parser.Term.bracketedBinder)
  deriving Inhabited

public meta def escapeDeclName (fullName : String) (used : Std.HashSet String) : String × Std.HashSet String := Id.run do
  let mut base := ""
  for c in fullName.toList do
    if c.isAlphanum || c == '_' then
      base := base.push c
    else
      base := base.push '_'
  if !used.contains base then
    (base, used.insert base)
  else
    let h := (sha256StrHex fullName).take 8
    let cand := s!"{base}_{h}"
    (cand, used.insert cand)

public meta def isAttrTacticMod (m : String) : Bool :=
  m == "Mathlib.Tactic.Ext" || m == "Mathlib.Tactic.GCongr" || m == "Mathlib.Tactic.FunProp"

public meta def isPureTacticMod (m : String) : Bool :=
  (m.startsWith "Mathlib.Tactic." || m == "Mathlib.Tactic") && !isAttrTacticMod m

-- Extract imported module names directly from `Parser.parseHeader` AST (handles multiline imports)
public meta def extractHeaderImports (headerStx : HeaderSyntax) : Array String := Id.run do
  let imps := Lean.Elab.headerToImports headerStx
  let mut out : Array String := #[]
  for imp in imps do
    let m := imp.module.toString
    if m != "Init" && m != "" && !out.contains m then
      out := out.push m
  out

-- Check whether module `m` (or any user dep transitively imported by `m`) exports parser/notation entries.
private meta def moduleHasExportedNotation
    (env : Environment)
    (nameToIdx : Std.HashMap String Nat)
    (userDepMods : Std.HashMap String String)
    (startMod : String) : Bool := Id.run do
  let modData := env.header.moduleData
  let mut visited : Std.HashSet String := {}
  let mut work : Array String := #[startMod]
  while !work.isEmpty do
    let cur := work.back!
    work := work.pop
    if visited.contains cur then continue
    visited := visited.insert cur
    if let some idx := nameToIdx.get? cur then
      if !(Lean.Parser.parserExtension.ext.getModuleEntries env idx).isEmpty then
        return true
      if h : idx < modData.size then
        for imp in modData[idx].imports do
          let ims := imp.module.toString
          if userDepMods.contains ims && !visited.contains ims then
            work := work.push ims
  false

-- Check whether module `m` (or any user dep transitively imported by `m`) defines any namespace
-- or declaration referenced by `open` / `open scoped` or `variable` type annotations retained in `Stub.lean`.
private meta def moduleProvidesStubSurfaceRef
    (env : Environment)
    (nameToIdx : Std.HashMap String Nat)
    (userDepMods : Std.HashMap String String)
    (openedNs : Std.HashSet Name)
    (varRefNames : Std.HashSet Name)
    (startMod : String) : Bool := Id.run do
  if openedNs.isEmpty && varRefNames.isEmpty then return false
  let modData := env.header.moduleData
  let mut visited : Std.HashSet String := {}
  let mut work : Array String := #[startMod]
  while !work.isEmpty do
    let cur := work.back!
    work := work.pop
    if visited.contains cur then continue
    visited := visited.insert cur
    if let some idx := nameToIdx.get? cur then
      if h : idx < modData.size then
        for cn in modData[idx].constNames do
          if !varRefNames.isEmpty && varRefNames.contains cn then
            return true
          if !openedNs.isEmpty then
            let mut p := cn
            while !p.isAnonymous do
              if openedNs.contains p then
                return true
              p := p.getPrefix
        for imp in modData[idx].imports do
          let ims := imp.module.toString
          if userDepMods.contains ims && !visited.contains ims then
            work := work.push ims
  false

private meta partial def collectSyntaxIdents (stx : Syntax) (acc : Array Name) : Array Name :=
  match stx with
  | .ident _ _ val _ => acc.push val
  | .node _ _ args => args.foldl (fun a arg => collectSyntaxIdents arg a) acc
  | _ => acc

-- Compute transitive module reachability in `env.header.moduleData` so pure tactic imports and
-- proof-only user dependency imports (`R2D-03b`) are dropped ONLY when no non-proof exported constant
-- depends on them and they export no syntax/notation or opened namespace needed to compile `Stub.lean`
-- (while retaining any non-proof module transitively imported through dropped modules).
public meta def filterHeaderImportsWithClosure
    (env : Environment)
    (origImports : Array String)
    (attrs : Array AttrEntryInfo)
    (nonProofUsedModNames : Array String)
    (stripPureTactics : Bool)
    (userDepMods : Std.HashMap String String := {})
    (stripProofOnlyUserDeps : Bool := true)
    (openedNs : Std.HashSet Name := {})
    (varRefNames : Std.HashSet Name := {}) : Array String := Id.run do
  let modNames := env.header.moduleNames
  let modData := env.header.moduleData
  let mut nameToIdx : Std.HashMap String Nat := {}
  for i in [:modNames.size] do
    nameToIdx := nameToIdx.insert modNames[i]!.toString i
  let hasExt := attrs.any (fun a => a.attrTag == 2)
  let hasGCongr := attrs.any (fun a => a.attrTag == 3)
  let hasFunProp := attrs.any (fun a => a.attrTag == 4)
  let mut kept : Array String := #[]
  let mut dropped : Array String := #[]
  for m in origImports do
    let isProofOnlyUserDep :=
      stripProofOnlyUserDeps &&
      userDepMods.contains m &&
      !nonProofUsedModNames.contains m &&
      !moduleHasExportedNotation env nameToIdx userDepMods m &&
      !moduleProvidesStubSurfaceRef env nameToIdx userDepMods openedNs varRefNames m
    let shouldDrop :=
      isProofOnlyUserDep || (
        stripPureTactics && (
          isPureTacticMod m ||
          (m == "Mathlib.Tactic.Ext" && !hasExt) ||
          (m == "Mathlib.Tactic.GCongr" && !hasGCongr) ||
          (m == "Mathlib.Tactic.FunProp" && !hasFunProp)
        )
      )
    if shouldDrop then
      dropped := dropped.push m
    else if !kept.contains m then
      kept := kept.push m
  if !dropped.isEmpty && !nonProofUsedModNames.isEmpty then
    let mut reachable : Std.HashSet String := {}
    let mut work : Array String := kept
    while !work.isEmpty do
      let cur := work.back!
      work := work.pop
      if reachable.contains cur then continue
      reachable := reachable.insert cur
      if let some idx := nameToIdx.get? cur then
        if h : idx < modData.size then
          for imp in modData[idx].imports do
            let ims := imp.module.toString
            if !reachable.contains ims then
              work := work.push ims
    for req in nonProofUsedModNames do
      if !reachable.contains req && req != "Init.Prelude" then
        if !kept.contains req then
          kept := kept.push req
  kept.qsort utf8Lt

public meta def extractDeclSigParts (src : String) (declSig : Syntax) : String × String × Nat := Id.run do
  let bindersStx := declSig[0]
  let typeSpecStx := declSig[1]
  let bindersStr := match bindersStx.getPos? true, bindersStx.getTailPos? true with
    | some p, some q => extractSpan src p.byteIdx q.byteIdx
    | _, _ => ""
  let typeTermStx := if typeSpecStx.getNumArgs >= 2 then typeSpecStx[1] else typeSpecStx
  let typeStr := match typeTermStx.getPos? true, typeTermStx.getTailPos? true with
    | some p, some q => extractSpan src p.byteIdx q.byteIdx
    | _, _ => ""
  let mut nBinders : Nat := 0
  for b in bindersStx.getArgs do
    let k := b.getKind
    if k == ``Lean.Parser.Term.explicitBinder || k == ``Lean.Parser.Term.implicitBinder || k == ``Lean.Parser.Term.strictImplicitBinder then
      nBinders := nBinders + b[1].getArgs.size
    else if k == ``Lean.Parser.Term.instBinder || b.isIdent then
      nBinders := nBinders + 1
  (bindersStr, typeStr, nBinders)

-- Rewrite anonymous binders in `variable ...` commands into deterministic `_lmr_v<k>`
public meta def rewriteVariableCmd (src : String) (stx : Syntax) (counter : Nat) : String × Array (String × BinderInfo) × Nat := Id.run do
  let some cmdStart := stx.getPos? true | return ("", #[], counter)
  let some cmdEnd := stx.getTailPos? true | return ("", #[], counter)
  let bindersArr := stx[2]
  let mut vars : Array (String × BinderInfo) := #[]
  let mut repls : Array (Nat × Nat × String) := #[]
  let mut cnt := counter
  for b in bindersArr.getArgs do
    let k := b.getKind
    if k == ``Lean.Parser.Term.explicitBinder then
      for idStx in b[1].getArgs do
        if idStx.isIdent then
          vars := vars.push (idStx.getId.toString, .default)
        else
          let nm := s!"_lmr_v{cnt}"; cnt := cnt + 1
          vars := vars.push (nm, .default)
          if let (some p, some q) := (idStx.getPos? true, idStx.getTailPos? true) then
            repls := repls.push (p.byteIdx, q.byteIdx, nm)
    else if k == ``Lean.Parser.Term.implicitBinder then
      for idStx in b[1].getArgs do
        if idStx.isIdent then
          vars := vars.push (idStx.getId.toString, .implicit)
        else
          let nm := s!"_lmr_v{cnt}"; cnt := cnt + 1
          vars := vars.push (nm, .implicit)
          if let (some p, some q) := (idStx.getPos? true, idStx.getTailPos? true) then
            repls := repls.push (p.byteIdx, q.byteIdx, nm)
    else if k == ``Lean.Parser.Term.strictImplicitBinder then
      for idStx in b[1].getArgs do
        if idStx.isIdent then
          vars := vars.push (idStx.getId.toString, .strictImplicit)
        else
          let nm := s!"_lmr_v{cnt}"; cnt := cnt + 1
          vars := vars.push (nm, .strictImplicit)
          if let (some p, some q) := (idStx.getPos? true, idStx.getTailPos? true) then
            repls := repls.push (p.byteIdx, q.byteIdx, nm)
    else if k == ``Lean.Parser.Term.instBinder then
      let optId := b[1]
      if optId.getNumArgs > 0 && optId[0].isIdent then
        vars := vars.push (optId[0].getId.toString, .instImplicit)
      else
        let nm := s!"_lmr_v{cnt}"; cnt := cnt + 1
        vars := vars.push (nm, .instImplicit)
        if let some p := b[0].getTailPos? true then
          repls := repls.push (p.byteIdx, p.byteIdx, s!"{nm} : ")
  let sorted := repls.qsort (fun a b => a.1 < b.1)
  let mut out := ""
  let mut cur := cmdStart.byteIdx
  for (p, q, s) in sorted do
    if p >= cur && q <= cmdEnd.byteIdx then
      out := out ++ extractSpan src cur p ++ s
      cur := q
  out := out ++ extractSpan src cur cmdEnd.byteIdx
  (out, vars, cnt)

-- Type-checked section variable matching (`isDefEq` against leading `forallE` domains; supports `Type*` via level mvars)
public meta def findIncludedSectionVarsTyped
    (ciType : Expr)
    (ciLevelParams : List Name)
    (nsAtCmd : Name)
    (openDecls : List OpenDecl)
    (scopeLevelNames : List Name)
    (scopeVarDecls : Array (TSyntax `Lean.Parser.Term.bracketedBinder))
    (activeSecVars : Array (String × BinderInfo))
    (nSigBinders : Nat) : CommandElabM (Array String) := do
  if activeSecVars.isEmpty then return #[]
  let mut totalForalls : Nat := 0
  let mut tmp := ciType
  while tmp.isForall do
    match tmp with
    | .forallE _ _ b _ => totalForalls := totalForalls + 1; tmp := b
    | _ => break
  if totalForalls <= nSigBinders then return #[]
  let maxSecBinders := totalForalls - nSigBinders

  try
    let matched ← liftTermElabM (withoutExporting (withoutModifyingState do
      withLCtx {} {} do
        Elab.Term.withLevelNames scopeLevelNames do
          withTheReader Core.Context (fun ctx => { ctx with currNamespace := nsAtCmd, openDecls := openDecls }) do
            let mut instLvls : List Level := []
            for u in ciLevelParams do
              if scopeLevelNames.contains u then
                instLvls := instLvls ++ [Level.param u]
              else
                instLvls := instLvls ++ [← mkFreshLevelMVar]
            let ciTypeInst := ciType.instantiateLevelParams ciLevelParams instLvls
            Elab.Term.elabBinders (scopeVarDecls.map (·.raw)) fun fvars => do
              if fvars.size != activeSecVars.size then
                return none
              let mut res : Array String := #[]
              let mut curTy := ciTypeInst
              let mut svIdx : Nat := 0
              let mut matchedCount : Nat := 0
              while matchedCount < maxSecBinders && curTy.isForall && svIdx < activeSecVars.size do
                match curTy with
                | .forallE bName bDom bBody bBi =>
                    let mut found : Option Nat := none
                    for j in [svIdx : activeSecVars.size] do
                      let (svName, svBi) := activeSecVars[j]!
                      if svBi == bBi then
                        let isAnonSec := svName.startsWith "_lmr_v"
                        let nameOk := (bName.toString == svName) || isAnonSec
                        if nameOk then
                          let fvarTy ← inferType fvars[j]!
                          if ← isDefEq bDom fvarTy then
                            found := some j
                            break
                    match found with
                    | some j =>
                        res := res.push activeSecVars[j]!.1
                        curTy := bBody.instantiate1 fvars[j]!
                        svIdx := j + 1
                        matchedCount := matchedCount + 1
                    | none => break
                | _ => break
              return some res))
    match matched with
    | some arr => return arr
    | none => return #[]
  catch _ =>
    return #[]

-- Shared Deterministic Stub Exporter (SPEC-02 §5.1.3):
-- Identical for `export_profile = 0` (`PROP_ONLY`) and `export_profile = 1` (`SLIM_ROUTE_C`),
-- guaranteeing strict byte-for-byte forward compatibility across the profile upgrade boundary.
public meta def generateStub
    (src : String)
    (cidHex : String)
    (proj : ModuleProjection)
    (origImports : Array String)
    (cmds : Array CapturedCmd)
    (modToCid : Std.HashMap String String := {})
    (stripProofOnlyUserDeps : Bool := true)
    (openedNs : Std.HashSet Name := {}) : CommandElabM (Except String (String × Array (Name × Name) × Array String)) := do
  let envAll ← withoutExporting getEnv
  -- Merge top-level `open` / `open scoped` commands, inline `open ... in` wrappers, and
  -- `variable` binder type identifiers so any proof-only user dep required by retained
  -- surface directives in `Stub.lean` stays imported (and recorded in `used_dep_cids`).
  let addResolved (acc : Std.HashSet Name) (nsAtCmd : Name) (openDecls : List OpenDecl) (id : Name) : Std.HashSet Name := Id.run do
    let mut s := acc.insert id
    let mut nsPfx := nsAtCmd
    while !nsPfx.isAnonymous do
      s := s.insert (nsPfx ++ id)
      nsPfx := nsPfx.getPrefix
    for od in openDecls do
      match od with
      | .simple ns _ => s := s.insert (ns ++ id)
      | .explicit aliasNm declName =>
          if aliasNm == id then s := s.insert declName
    s
  let mut allOpenedNs := openedNs
  let mut varRefNames : Std.HashSet Name := {}
  for c in cmds do
    if c.stx.getKind == ``Lean.Parser.Command.open then
      for id in collectSyntaxIdents c.stx #[] do
        allOpenedNs := addResolved allOpenedNs c.nsAtCmd c.scopeOpenDecls id
    else if c.stx.getKind == ``Lean.Parser.Command.variable then
      for b in c.stx[2].getArgs do
        if b.getNumArgs >= 3 then
          for id in collectSyntaxIdents b[2] #[] do
            varRefNames := addResolved varRefNames c.nsAtCmd c.scopeOpenDecls id
    let (inWrappers, _) := unwrapInCmd src c.stx
    for (ws, _) in inWrappers do
      if ws.getKind == ``Lean.Parser.Command.open then
        for id in collectSyntaxIdents ws #[] do
          allOpenedNs := addResolved allOpenedNs c.nsAtCmd c.scopeOpenDecls id
  let imps := filterHeaderImportsWithClosure envAll origImports proj.attrs proj.nonProofUsedModNames true modToCid stripProofOnlyUserDeps allOpenedNs varRefNames
  let mut out : Array String := #["module"]
  for m in imps do
    out := out.push s!"public import {m}"
  out := out.push ""

  let mut usedEsc : Std.HashSet String := {}
  let mut secVarStack : Array (Array (String × BinderInfo)) := #[#[]]
  let mut varCounter : Nat := 0
  let mut stubAxMap : Array (Name × Name) := #[]

  for c in cmds do
    let k := c.stx.getKind
    let delta := getScopeDelta c.stx
    if delta > 0 then
      for _ in [:delta.toNat] do
        secVarStack := secVarStack.push #[]
      out := out.push (extractSpan src c.startPos c.endPos)
      out := out.push ""
      continue
    if delta < 0 then
      let pops := (-delta).toNat
      for _ in [:pops] do
        if secVarStack.size > 1 then secVarStack := secVarStack.pop
      out := out.push (extractSpan src c.startPos c.endPos)
      out := out.push ""
      continue
    if k == ``Lean.Parser.Command.variable then
      let (rewritten, newVars, cnt') := rewriteVariableCmd src c.stx varCounter
      varCounter := cnt'
      let topIdx := secVarStack.size - 1
      secVarStack := secVarStack.set! topIdx (secVarStack[topIdx]! ++ newVars)
      out := out.push rewritten
      out := out.push ""
      continue

    let (inWrappers, inner) := unwrapInCmd src c.stx
    if isDeclarationOrLemma inner then
      let mods := inner[0]
      let decl := inner[1]
      if decl.getKind == ``Lean.Parser.Command.example then
        continue
      if isEffectivelyPrivate mods c.inPublicSection then
        continue
      if isTheoremOrLemma inner decl then
        let declId := decl[1]
        let declSig := decl[2]
        let shortName := getDeclShortName declId
        let fullName := resolveFullDeclName envAll c.nsAtCmd shortName
        let some (.thmInfo ti) := envAll.find? fullName |
          return .error s!"STUB_INTERNAL_MISSING_THM:{fullName}"

        let (esc, ue') := escapeDeclName fullName.toString usedEsc
        usedEsc := ue'
        let axFullName := (`Lemmarium.Stub).str s!"tx{cidHex}" |>.str esc
        let axName := s!"_root_.Lemmarium.Stub.tx{cidHex}.{esc}"
        stubAxMap := stubAxMap.push (axFullName, fullName)

        let uText := getDeclUnivParamsText src declId
        let modsStr := match mods.getPos? true, mods.getTailPos? true with
          | some p, some q => extractSpan src p.byteIdx q.byteIdx
          | _, _ => ""
        let declIdStr := match declId.getPos? true, declId.getTailPos? true with
          | some p, some q => extractSpan src p.byteIdx q.byteIdx
          | _, _ => shortName.toString
        let (bindersStr, typeStr, nSigBinders) := extractDeclSigParts src declSig

        let mut activeSecVars : Array (String × BinderInfo) := #[]
        for frame in secVarStack do
          activeSecVars := activeSecVars ++ frame
        let incVars ← findIncludedSectionVarsTyped ti.type ti.levelParams c.nsAtCmd c.scopeOpenDecls c.scopeLevelNames c.scopeVarDecls activeSecVars nSigBinders

        let trimB := bindersStr.trimAscii.toString
        let fullForallTy := if trimB == "" then typeStr else s!"∀ {trimB}, {typeStr}"

        let allLvlsInScope := !ti.levelParams.isEmpty && ti.levelParams.all (fun u => c.scopeLevelNames.contains u)
        let callUnivText :=
          if uText != "" then uText
          else if allLvlsInScope then ".{" ++ String.intercalate ", " (ti.levelParams.map Name.toString) ++ "}"
          else ""
        let sigLvls := (collectLevelParams {} ti.type).params
        let extraProofOnlyLvls :=
          if uText == "" && allLvlsInScope then
            ti.levelParams.filter (fun u => !sigLvls.contains u)
          else []

        let axVis := if c.inPublicSection then "axiom" else "public axiom"
        let mut axTypeStr := fullForallTy
        if !incVars.isEmpty then
          let underscores := String.intercalate " " (List.replicate incVars.size "_")
          let varList := String.intercalate " " incVars.toList
          axTypeStr := s!"(fun {underscores} => {axTypeStr}) {varList}"
        if !extraProofOnlyLvls.isEmpty then
          let uBinders := String.intercalate " " (extraProofOnlyLvls.map fun u => s!"(_ : Type {u})")
          let uArgs := String.intercalate " " (extraProofOnlyLvls.map fun u => s!"PUnit.{"{"}{u} + 1{"}"}")
          axTypeStr := s!"(fun {uBinders} => {axTypeStr}) {uArgs}"

        let openAndOmitWrappers := inWrappers.filter (fun (ws, _) => ws.getKind != ``Lean.Parser.Command.include)
        let openOnlyWrappers := openAndOmitWrappers.filter (fun (ws, _) => ws.getKind != ``Lean.Parser.Command.omit)
        let axWrapPfx := String.intercalate "\n" (openOnlyWrappers.map (·.2)).toList
        let thmBasePfx := String.intercalate "\n" (openAndOmitWrappers.map (·.2)).toList
        let axWrapLine := if axWrapPfx == "" then "" else axWrapPfx ++ "\n"
        let incLine := if incVars.isEmpty then "" else "include " ++ String.intercalate " " incVars.toList ++ " in\n"
        let thmWrapLine := (if thmBasePfx == "" then "" else thmBasePfx ++ "\n") ++ incLine
        let modsPrefix := if modsStr.trimAscii.toString == "" then "" else modsStr ++ " "

        let rhsCall :=
          if incVars.isEmpty then s!"@{axName}{callUnivText}"
          else s!"@{axName}{callUnivText} " ++ String.intercalate " " incVars.toList

        out := out.push s!"{axWrapLine}{axVis} {axName}{uText} : {axTypeStr}"
        out := out.push s!"{thmWrapLine}{modsPrefix}theorem {declIdStr} : {fullForallTy} := {rhsCall}"
        out := out.push ""
        continue

    out := out.push (extractSpan src c.startPos c.endPos)
    out := out.push ""

  return .ok ((String.intercalate "\n" out.toList).trimAsciiEnd.toString ++ "\n", stubAxMap, imps)

end Lemmarium.StubExporter
