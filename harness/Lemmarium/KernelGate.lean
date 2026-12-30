module
public meta import Lean
public meta import Lemmarium.Profile
public meta import Lemmarium.ExprHash

open Lean Meta Elab Command
open Lemmarium.Profile
open Lemmarium.ExprHash

namespace Lemmarium.KernelGate

-- ==============================================================================
-- KERNEL SOUNDNESS GATE (SPEC-02 §5.1.4):
-- Elaborates generated `Stub.lean` in-memory starting from `stateBase` (clean imports)
-- and proves IN THE LEAN KERNEL (`Lean.Kernel.isDefEq`):
--   1. Zero parse or elaboration errors.
--   2. Every `.axiomInfo` in `envStub.constants.map₂` is a registered `Lemmarium.Stub.tx<cid>.*` axiom.
--   3. Every `(axFullName, origThmName)` satisfies:
--        - `origThmName` is a real kernel `.thmInfo` in `envOrig.constants.map₂`
--        - `ax.levelParams.length == orig.levelParams.length`
--        - `Lean.Kernel.isDefEq envCheck {} axTy origTy == .ok true`
--   4. `Stub.lean`'s `ModuleProjection` matches `projOrig` (`peIfaceCborHash` + 1-to-1 exported decls).
-- ==============================================================================
public meta def verifyStubKernelSoundness
    (stateBase : Command.State)
    (envOrig : Environment)
    (projOrig : ModuleProjection)
    (cidHex : String)
    (stubText : String)
    (stubAxMap : Array (Name × Name))
    (modToCid : Std.HashMap String String) : CommandElabM (Except String Unit) := do
  let savedState ← get
  try
    set stateBase
    modifyScope fun s => { s with opts := Lean.maxRecDepth.set (s.opts.setBool `autoImplicit false |>.setBool `relaxedAutoImplicit false) DEFAULT_MAX_REC_DEPTH }
    modify fun st => { st with infoState := { st.infoState with enabled := false } }
    let ictx := Parser.mkInputContext stubText "<lmr-stub-gate>"
    let (_, ps0, msgs0) ← Parser.parseHeader ictx
    if msgs0.hasErrors then
      set savedState
      return .error "KERNEL_GATE_STUB_HEADER_PARSE_ERROR"
    let mut pstate := ps0
    let mut msgLog := msgs0
    let mut stubUserDecls : Std.HashSet Name := {}
    let mut stubNotations : Array String := #[]
    while true do
      let envCur ← getEnv
      let pmctx : Parser.ParserModuleContext := { env := envCur, options := (← getOptions) }
      let (stx, ps', ms') := Parser.parseCommand ictx pmctx pstate msgLog
      pstate := ps'
      if ms'.hasErrors then
        let mut txt := ""
        for m in ms'.toList do
          if m.severity == .error then txt := txt ++ (← m.toString) ++ "; "
        set savedState
        return .error s!"KERNEL_GATE_STUB_PARSE_ERROR:{txt}"
      msgLog := ms'
      if Parser.isTerminalCommand stx then break
      let curScope ← getScope
      let (_, inner) := unwrapInCmd stubText stx
      if isNotationCmdKind inner.getKind && !syntaxHasAtom "local" inner then
        if let (some p, some q) := (stx.getPos? true, stx.getTailPos? true) then
          stubNotations := stubNotations.push (extractSpan stubText p.byteIdx q.byteIdx)
      let preMsgCount := (← get).messages.toList.length
      try
        elabCommand stx
      catch ex =>
        let em ← ex.toMessageData.toString
        set savedState
        return .error s!"KERNEL_GATE_STUB_ELAB_EX:{em}"
      let postMsgs := (← get).messages.toList
      if postMsgs.length > preMsgCount then
        for m in postMsgs.drop preMsgCount do
          if m.severity == .error then
            let em ← m.toString
            set savedState
            return .error s!"KERNEL_GATE_STUB_ELAB_ERR:{em}"
      if let some sn := getUserAstDeclShortName? stubText stx curScope.isPublic then
        let envNow ← withoutExporting getEnv
        let full := resolveFullDeclName envNow curScope.currNamespace sn
        let ownPfx := s!"Lemmarium.Stub.tx{cidHex}."
        if !full.toString.startsWith ownPfx then
          stubUserDecls := stubUserDecls.insert full

    let envStub ← withoutExporting getEnv
    let ownPrefix := s!"Lemmarium.Stub.tx{cidHex}."
    let mut allowedAx : Std.HashMap Name Name := {}
    for (axNm, origNm) in stubAxMap do
      allowedAx := allowedAx.insert axNm origNm

    -- Extend `envOrig` ONLY with kernel-typechecked pure `isMatcherCore` `.defnInfo` helpers from `envStub`
    -- (never axioms!), so pattern-matchers generated inside theorem signatures unfold identically in the kernel.
    let mut envCheck := envOrig
    for (mn, mci) in envStub.constants.map₂.toList do
      if Lean.Meta.isMatcherCore envStub mn && !envCheck.contains mn then
        if let .defnInfo di := mci then
          if let .ok env' := envCheck.addDeclCore 0 0 (.defnDecl di) none then
            envCheck := env'

    for (n, ci) in envStub.constants.map₂.toList do
      match ci with
      | .axiomInfo ai =>
          if !n.toString.startsWith ownPrefix then
            set savedState
            return .error s!"KERNEL_GATE_UNAUTHORIZED_AXIOM:{n}"
          let some origNm := allowedAx.get? n | do
            set savedState
            return .error s!"KERNEL_GATE_UNREGISTERED_STUB_AXIOM:{n}"
          let some (.thmInfo ti) := envOrig.constants.map₂.find? origNm | do
            set savedState
            return .error s!"KERNEL_GATE_ORIG_NOT_THM:{origNm}"
          if ai.levelParams.length != ti.levelParams.length then
            set savedState
            return .error s!"KERNEL_GATE_LEVEL_ARITY_MISMATCH:{n}:stub={ai.levelParams.length}:orig={ti.levelParams.length}"
          let freshLvls := (List.range ti.levelParams.length).map (fun i => Level.param (Name.mkSimple s!"_lmr_ku{i}"))
          let axTy := ai.type.instantiateLevelParams ai.levelParams freshLvls
          let origTy := ti.type.instantiateLevelParams ti.levelParams freshLvls
          match Lean.Kernel.isDefEq envCheck {} axTy origTy with
          | .ok true => pure ()
          | .ok false =>
              set savedState
              return .error s!"KERNEL_GATE_AXIOM_TYPE_MISMATCH:{n}:vs:{origNm}"
          | .error _ =>
              set savedState
              return .error s!"KERNEL_GATE_KERNEL_EX:{n}:vs:{origNm}"
      | _ => pure ()

    let projStub ← match ← analyzeCurrentModule cidHex modToCid stubUserDecls stubNotations with
      | .ok p => pure p
      | .error err =>
          set savedState
          return .error s!"KERNEL_GATE_STUB_ANALYZE_ERR:{err}"
    if projStub.peIfaceCborHash != projOrig.peIfaceCborHash then
      set savedState
      return .error "KERNEL_GATE_PE_IFACE_MISMATCH"
    if projStub.exportedDecls.size != projOrig.exportedDecls.size then
      set savedState
      return .error s!"KERNEL_GATE_DECL_COUNT_MISMATCH:stub={projStub.exportedDecls.size}:orig={projOrig.exportedDecls.size}"
    for i in [:projOrig.exportedDecls.size] do
      let d1 := projOrig.exportedDecls[i]!
      let d2 := projStub.exportedDecls[i]!
      if d1.name != d2.name || d1.kind != d2.kind || d1.peTypeHash != d2.peTypeHash then
        set savedState
        return .error s!"KERNEL_GATE_DECL_MISMATCH:{d1.name}:vs:{d2.name}"

    set savedState
    return .ok ()
  catch ex =>
    let em ← ex.toMessageData.toString
    set savedState
    return .error s!"KERNEL_GATE_EXCEPTION:{em}"

end Lemmarium.KernelGate
