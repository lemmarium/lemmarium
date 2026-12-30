module
public meta import Lean

open Lean

namespace Lemmarium.Profile

-- SPEC-02 §5.0 Dual Export Profile:
--   0 = PROP_ONLY    (Mainnet safe baseline: 1..=128 public `: Prop` theorem/lemma exports only)
--   1 = SLIM_ROUTE_C (Devnet experimental / LIP upgrade target: Option A Slim Route C)
public meta inductive ExportProfile where
  | propOnly
  | slimRouteC
  deriving BEq, Repr, Inhabited

public meta def ExportProfile.ofNat? (code : Nat) : Option ExportProfile :=
  match code with
  | 0 => some .propOnly
  | 1 => some .slimRouteC
  | _ => none

public meta def ExportProfile.toNat (p : ExportProfile) : Nat :=
  match p with
  | .propOnly => 0
  | .slimRouteC => 1

public meta def ExportProfile.label (p : ExportProfile) : String :=
  match p with
  | .propOnly => "PROP_ONLY"
  | .slimRouteC => "SLIM_ROUTE_C"

public meta def MAX_TOPLEVEL_DECLS : Nat := 128
public meta def MAX_STUB_RAW_BYTES : Nat := 65536
public meta def DEFAULT_MAX_REC_DEPTH : Nat := 131072

public meta def extractSpan (src : String) (p q : Nat) : String :=
  String.Pos.Raw.extract src ⟨p⟩ ⟨q⟩

public meta partial def syntaxHasAtom (target : String) (s : Syntax) : Bool :=
  if s.isAtom && s.getAtomVal == target then true
  else s.getArgs.any (syntaxHasAtom target)

public meta partial def syntaxHasKind (target : SyntaxNodeKind) (s : Syntax) : Bool :=
  if s.getKind == target then true
  else s.getArgs.any (syntaxHasKind target)

-- Detect ANY inline tactic syntax (`by`, `:= by`, `decreasing_by`, `tacticSeq`)
public meta partial def syntaxHasTactic (s : Syntax) : Bool :=
  let k := s.getKind
  if k == ``Lean.Parser.Term.byTactic ||
     k == ``Lean.Parser.Term.binderTactic ||
     k == ``Lean.Parser.Termination.decreasingBy ||
     k == ``Lean.Parser.Tactic.tacticSeq then
    true
  else
    s.getArgs.any syntaxHasTactic

public meta def isDeclarationOrLemma (inner : Syntax) : Bool :=
  inner.getKind == ``Lean.Parser.Command.declaration || inner.getKind == `lemma

public meta def isTheoremOrLemma (inner : Syntax) (decl : Syntax) : Bool :=
  inner.getKind == `lemma || decl.getKind == ``Lean.Parser.Command.theorem

public meta def isNotationCmdKind (k : SyntaxNodeKind) : Bool :=
  k == ``Lean.Parser.Command.notation ||
  k == ``Lean.Parser.Command.mixfix ||
  k == ``Lean.Parser.Command.prefix ||
  k == ``Lean.Parser.Command.postfix ||
  k == ``Lean.Parser.Command.infix ||
  k == ``Lean.Parser.Command.infixl ||
  k == ``Lean.Parser.Command.infixr

public meta def declModifiersIsPrivate (mods : Syntax) : Bool :=
  let vis := mods[2]
  if vis.isNone then false else syntaxHasAtom "private" vis

public meta def declModifiersHasPublic (mods : Syntax) : Bool :=
  let vis := mods[2]
  if vis.isNone then false else syntaxHasAtom "public" vis

-- In Lean 4.36.0 `module` mode, any declaration without `public` outside `public section` is implicitly private!
public meta def isEffectivelyPrivate (mods : Syntax) (inPublicSection : Bool) : Bool :=
  declModifiersIsPrivate mods || (!inPublicSection && !declModifiersHasPublic mods)

public meta def getDeclShortName (declId : Syntax) : Name :=
  if declId.getNumArgs > 0 && declId[0].isIdent then declId[0].getId
  else Name.anonymous

public meta def getDeclUnivParamsText (src : String) (declId : Syntax) : String :=
  if declId.getNumArgs > 1 && !declId[1].isNone then
    match declId[1].getPos? true, declId[1].getTailPos? true with
    | some p, some q => extractSpan src p.byteIdx q.byteIdx
    | _, _ => ""
  else ""

-- Strip leading `_root_.` prefix from a Name (fixes A-CRIT-03, C-CRIT-01, C1b)
public meta partial def stripRootPrefix (n : Name) : Name × Bool :=
  match n with
  | .str .anonymous "_root_" => (.anonymous, true)
  | .str p s =>
      let (p', had) := stripRootPrefix p
      if had then (.str p' s, true) else (n, false)
  | .num p k =>
      let (p', had) := stripRootPrefix p
      if had then (.num p' k, true) else (n, false)
  | .anonymous => (.anonymous, false)

public meta def resolveFullDeclName (env : Environment) (ns : Name) (shortName : Name) : Name :=
  let (stripped, hadRoot) := stripRootPrefix shortName
  if hadRoot then
    stripped
  else
    let cand := ns ++ shortName
    if env.contains cand then cand
    else if env.contains shortName then shortName
    else cand

-- Unwrap `in` wrappers (`include ... in`, `omit ... in`, `open ... in`)
public meta partial def unwrapInCmd (src : String) (stx : Syntax) : Array (Syntax × String) × Syntax :=
  if stx.getKind == ``Lean.Parser.Command.in then
    let pfxStx := stx[0]
    let pfxStr := match pfxStx.getPos? true, stx[1].getTailPos? true with
      | some p, some q => extractSpan src p.byteIdx q.byteIdx
      | _, _ => ""
    let (rest, inner) := unwrapInCmd src stx[2]
    (#[(pfxStx, pfxStr)] ++ rest, inner)
  else
    (#[], stx)

-- Exact scope frame push/pop delta matching Lean's `Command.State.scopes` (`namespace A.B` = +2, `end B` = -1)
public meta def getScopeDelta (stx : Syntax) : Int :=
  let k := stx.getKind
  if k == ``Lean.Parser.Command.section then 1
  else if k == ``Lean.Parser.Command.namespace then
    let nm := if stx.getNumArgs > 1 && stx[1].isIdent then stx[1].getId else Name.anonymous
    max 1 nm.getNumParts
  else if k == ``Lean.Parser.Command.end then
    if stx.getNumArgs > 1 && !stx[1].isNone && stx[1].getNumArgs > 0 && stx[1][0].isIdent then
      -(Int.ofNat (max 1 stx[1][0].getId.getNumParts))
    else -1
  else 0

-- Count ALL top-level user declarations including `opaque`, `lemma`, `classInductive`, and `mutual` children (F1 / R2D-01)
public meta partial def countTopLevelUserDecls (stx : Syntax) (src : String) : Nat :=
  let (_, inner) := unwrapInCmd src stx
  if inner.getKind == ``Lean.Parser.Command.mutual then
    if inner.getNumArgs > 1 then
      inner[1].getArgs.foldl (init := 0) fun acc child => acc + countTopLevelUserDecls child src
    else 0
  else if isDeclarationOrLemma inner then
    let decl := inner[1]
    let k := decl.getKind
    if isTheoremOrLemma inner decl ||
       k == ``Lean.Parser.Command.definition ||
       k == ``Lean.Parser.Command.abbrev ||
       k == ``Lean.Parser.Command.structure ||
       k == ``Lean.Parser.Command.inductive ||
       k == ``Lean.Parser.Command.classInductive ||
       k == ``Lean.Parser.Command.instance ||
       k == ``Lean.Parser.Command.example ||
       k == ``Lean.Parser.Command.axiom ||
       k == ``Lean.Parser.Command.opaque then 1 else 0
  else 0

public meta def isTopLevelUserDecl (stx : Syntax) (src : String) : Bool :=
  countTopLevelUserDecls stx src > 0

-- Extract user-declared AST short name for effectively-public, non-example declarations
public meta def getUserAstDeclShortName? (src : String) (stx : Syntax) (inPublicSection : Bool) : Option Name :=
  let (_, inner) := unwrapInCmd src stx
  if isDeclarationOrLemma inner then
    let mods := inner[0]
    let decl := inner[1]
    if isEffectivelyPrivate mods inPublicSection || decl.getKind == ``Lean.Parser.Command.example then
      none
    else
      let k := decl.getKind
      if isTheoremOrLemma inner decl ||
         k == ``Lean.Parser.Command.definition ||
         k == ``Lean.Parser.Command.abbrev ||
         k == ``Lean.Parser.Command.axiom ||
         k == ``Lean.Parser.Command.opaque ||
         k == ``Lean.Parser.Command.structure ||
         k == ``Lean.Parser.Command.inductive ||
         k == ``Lean.Parser.Command.classInductive then
        let nm := getDeclShortName decl[1]
        if nm.isAnonymous then none else some nm
      else if k == ``Lean.Parser.Command.instance then
        let optId := decl[3]
        if !optId.isNone && optId.getNumArgs > 0 then
          let nm := getDeclShortName optId[0]
          if nm.isAnonymous then none else some nm
        else none
      else none
  else none

-- Explicit allowlist of pure mathematical Lean 4.36.0 / Mathlib attributes (R2D-01).
-- NEVER permits metaprogramming, compiler, FFI, or elaborator-registration attributes
-- (`command_elab`, `term_elab`, `tactic`, `macro`, `simproc`, `dsimproc`, `init`, `builtin_*`,
-- `extern`, `implemented_by`, `csimp`, `export`, `delab`, `app_delab`, `unexpander`, `widget_module`, `linter`, etc.).
public meta def isSafeMathAttrName (nm : String) : Bool :=
  match nm with
  | "expose" | "simp" | "dsimp" | "ext" | "gcongr" | "fun_prop"
  | "reducible" | "semireducible" | "irreducible"
  | "norm_cast" | "push_cast" | "measurability" | "continuity"
  | "aesop" | "mono" | "positivity" | "bound" | "coe" | "match_pattern"
  | "inline" | "noinline" | "always_inline" | "specialize"
  | "default_instance" | "instance" | "nolint" | "grind"
  | "scoped" | "local" | "deprecated" | "class"
  | "inherit_doc" | "pp_dot" | "refl" | "symm" | "trans" => true
  | _ => false

public meta def isSafeMathOption (opt : String) : Bool :=
  opt.startsWith "linter." || opt == "quotPrecheck" || opt == "tactic.hygienic"

public meta def isForbiddenNsIdentStr (ns : String) : Bool :=
  let hasPrefix (pfx : String) : Bool := ns == pfx || ns.startsWith (pfx ++ ".")
  hasPrefix "IO" ||
  hasPrefix "BaseIO" ||
  hasPrefix "EIO" ||
  hasPrefix "EST" ||
  hasPrefix "RealWorld" ||
  hasPrefix "Task" ||
  hasPrefix "Lean" ||
  hasPrefix "System" ||
  hasPrefix "Lake" ||
  hasPrefix "Init.System" ||
  hasPrefix "Std.Internal.UV" ||
  hasPrefix "Std.Net" ||
  hasPrefix "Std.Time" ||
  hasPrefix "Std.Process" ||
  hasPrefix "Lemmarium.Harness" ||
  hasPrefix "LeanExport" ||
  hasPrefix "Mathlib.Tactic.RunTac" ||
  hasPrefix "Mathlib.Tactic.RunCmd"

public meta def isForbiddenIdentExact (ns : String) : Bool :=
  match ns with
  | "run_tac" | "run_cmd" | "run_elab" | "run_meta" | "run_io" | "native_decide"
  | "by_elab" | "by_elabq" | "include_str"
  | "evalTerm" | "evalExpr" | "evalConst"
  | "dbg_trace" | "dbgTrace" | "dbgTraceVal" | "dbgSleep" | "Task"
  | "sorryAx" | "Lean.ofReduceBool" | "Lean.trustCompiler"
  | "meta" | "unsafe" | "simproc" | "dsimproc" | "builtin_simproc" | "builtin_dsimproc"
  | "command_elab" | "term_elab" | "builtin_command_elab" | "builtin_term_elab"
  | "builtin_tactic" | "builtin_macro" | "macro_attr"
  | "builtin_initialize" | "initialize" | "builtin_init"
  | "csimp" | "extern" | "implemented_by" | "__LMR_PROOF_ERASED__" => true
  | _ => false

public meta def isForbiddenIdentLastSeg (seg : String) : Bool :=
  match seg with
  | "sorryAx" | "__LMR_PROOF_ERASED__" | "ofReduceBool" | "trustCompiler"
  | "run_tac" | "run_cmd" | "run_elab" | "run_meta" | "run_io" | "native_decide"
  | "by_elab" | "by_elabq" | "include_str"
  | "evalTerm" | "evalExpr" | "evalConst"
  | "dbg_trace" | "dbgTrace" | "dbgTraceVal" | "dbgSleep" | "Task" => true
  | _ => false

public meta def isForbiddenAtomVal (a : String) : Bool :=
  match a with
  | "meta" | "unsafe" | "run_tac" | "run_cmd" | "run_elab" | "run_meta" | "run_io" | "native_decide"
  | "by_elab" | "by_elabq" | "include_str"
  | "evalTerm" | "evalExpr" | "evalConst"
  | "dbg_trace" | "dbgTrace" | "dbgTraceVal" | "dbgSleep" | "Task"
  | "simproc" | "dsimproc" | "builtin_simproc" | "builtin_dsimproc"
  | "initialize" | "builtin_initialize" | "elab" | "elab_rules" | "macro" | "macro_rules"
  | "syntax" | "declare_syntax_cat" | "command_elab" | "term_elab"
  | "builtin_command_elab" | "builtin_term_elab" | "builtin_tactic" | "builtin_macro"
  | "macro_attr" | "csimp" | "extern" | "implemented_by" => true
  | _ => false

-- Deep recursive Syntax AST scan (R2D-01 Layer 2): rejects dangerous tactics/terms/idents/atoms
-- anywhere inside a command, skipping only inert string/char/number/doc literals (while scanning `{...}` interp holes!).
public meta partial def scanForbiddenSyntax (s : Syntax) : Option String := Id.run do
  let k := s.getKind
  if k == Lean.strLitKind || k == Lean.charLitKind || k == Lean.numLitKind ||
     k == Lean.scientificLitKind || k == `interpolatedStrLitKind ||
     k == ``Lean.Parser.Command.docComment then
    return none
  if k == ``Lean.Parser.Command.meta then
    return some "FORBIDDEN_SYNTAX:meta"
  if k == ``Lean.Parser.Command.unsafe then
    return some "FORBIDDEN_SYNTAX:unsafe"
  if k == ``Lean.Parser.Command.initialize then
    return some "FORBIDDEN_SYNTAX:initialize"
  if k == ``Lean.Parser.Tactic.nativeDecide then
    return some "FORBIDDEN_SYNTAX:native_decide"
  if k == ``Lean.Parser.Tactic.runTac then
    return some "FORBIDDEN_SYNTAX:run_tac"
  let ks := k.toString
  if (ks.splitOn "runTac").length > 1 || (ks.splitOn "runCmd").length > 1 ||
     (ks.splitOn "runElab").length > 1 || (ks.splitOn "runMeta").length > 1 ||
     (ks.splitOn "runIO").length > 1 || (ks.splitOn "byElab").length > 1 ||
     (ks.splitOn "includeStr").length > 1 || (ks.splitOn "dbgTrace").length > 1 ||
     (ks.splitOn "DbgTrace").length > 1 || (ks.splitOn "simproc").length > 1 ||
     (ks.splitOn "Simproc").length > 1 || (ks.splitOn "nativeDecide").length > 1 then
    return some s!"FORBIDDEN_SYNTAX_KIND:{ks}"
  if s.isAtom then
    let a := s.getAtomVal
    if isForbiddenAtomVal a then
      return some s!"FORBIDDEN_SYNTAX_ATOM:{a}"
  if s.isIdent then
    let (norm, _) := stripRootPrefix s.getId
    let ns := norm.toString
    let lastSeg := match norm with | .str _ seg => seg | _ => ns
    if isForbiddenIdentExact ns || isForbiddenIdentLastSeg lastSeg || isForbiddenNsIdentStr ns then
      return some s!"FORBIDDEN_IDENT:{ns}"
  for arg in s.getArgs do
    if let some err := scanForbiddenSyntax arg then
      return some err
  return none

public meta def extractAttrItemName? (it : Syntax) : Option String :=
  if it.getKind == ``Lean.Parser.Command.eraseAttr then
    if it.getNumArgs >= 2 && it[1].isIdent then some it[1].getId.toString else none
  else if it.getKind == ``Lean.Parser.Term.attrInstance && it.getNumArgs >= 2 then
    let ak := it[0]
    let akOk :=
      ak.getNumArgs == 0 || ak[0].isNone ||
      (ak[0].getNumArgs == 1 && (ak[0][0].getKind == ``Lean.Parser.Term.local || ak[0][0].getKind == ``Lean.Parser.Term.scoped))
    if !akOk then
      none
    else
      let a := it[1]
      if a.getKind == ``Lean.Parser.Attr.simple then
        if a.getNumArgs > 0 && a[0].isIdent then some a[0].getId.toString else none
      else if a.getNumArgs > 0 then
        if a[0].isAtom then some a[0].getAtomVal
        else if a[0].isIdent then some a[0].getId.toString
        else none
      else none
  else none

public meta def checkAttrSepList (sepList : Syntax) : Option String := Id.run do
  for it in sepList.getSepArgs do
    match extractAttrItemName? it with
    | some nm =>
        if !isSafeMathAttrName nm then
          return some s!"FORBIDDEN_ATTRIBUTE:{nm}"
    | none =>
        return some s!"FORBIDDEN_ATTRIBUTE_SYNTAX:{it.getKind}"
  return none

public meta def checkDeclModifiersPolicy (mods : Syntax) : Option String := Id.run do
  if syntaxHasKind ``Lean.Parser.Command.meta mods || syntaxHasAtom "meta" mods then
    return some "FORBIDDEN_MODIFIER:meta"
  if syntaxHasKind ``Lean.Parser.Command.unsafe mods || syntaxHasAtom "unsafe" mods then
    return some "FORBIDDEN_MODIFIER:unsafe"
  if mods.getNumArgs > 1 && !mods[1].isNone then
    for attrGrp in mods[1].getArgs do
      if attrGrp.getKind != ``Lean.Parser.Term.attributes || attrGrp.getNumArgs < 2 then
        return some s!"FORBIDDEN_ATTRIBUTE_GROUP:{attrGrp.getKind}"
      if let some err := checkAttrSepList attrGrp[1] then
        return some err
  return none

-- Header import defense-in-depth gate (R2D-01 Layer 2)
public meta def checkHeaderImportsPolicy (headerStx : Lean.Elab.HeaderSyntax) : Option String := Id.run do
  if syntaxHasAtom "meta" headerStx.raw then
    return some "FORBIDDEN_IMPORT:meta_import"
  if syntaxHasAtom "all" headerStx.raw then
    return some "FORBIDDEN_IMPORT:import_all"
  for imp in Lean.Elab.headerToImports headerStx do
    let m := imp.module.toString
    if m == "Mathlib" then
      return some "FORBIDDEN_IMPORT:bare_Mathlib"
    let badPfx (p : String) : Bool := m == p || m.startsWith (p ++ ".")
    if badPfx "Lean" || badPfx "Lake" || badPfx "IO" || badPfx "BaseIO" ||
       badPfx "EIO" || badPfx "EST" || badPfx "RealWorld" || badPfx "System" ||
       badPfx "Lemmarium" || badPfx "LeanExport" || badPfx "_LmrWrap" ||
       badPfx "Init.System" || badPfx "Init.System.IO" || badPfx "Init.System.FilePath" || badPfx "Init.System.Platform" ||
       badPfx "Std.Internal.UV" || badPfx "Std.Net" || badPfx "Std.Time" || badPfx "Std.Process" ||
       badPfx "Mathlib.Tactic.RunTac" || badPfx "Mathlib.Tactic.RunCmd" then
      return some s!"FORBIDDEN_IMPORT:{m}"
  return none

private meta def isAllowedDeclKind (inner : Syntax) (decl : Syntax) : Bool :=
  let k := decl.getKind
  isTheoremOrLemma inner decl ||
  k == ``Lean.Parser.Command.definition ||
  k == ``Lean.Parser.Command.abbrev ||
  k == ``Lean.Parser.Command.structure ||
  k == ``Lean.Parser.Command.inductive ||
  k == ``Lean.Parser.Command.classInductive ||
  k == ``Lean.Parser.Command.instance ||
  k == ``Lean.Parser.Command.example ||
  k == ``Lean.Parser.Command.axiom ||
  k == ``Lean.Parser.Command.opaque

private meta partial def checkAllowedCmdPolicy
    (profile : ExportProfile)
    (src : String)
    (stx : Syntax)
    (inPublicSection : Bool)
    (allowGoalStatementDef : Bool) : Option String :=
  let k := stx.getKind
  if k == ``Lean.Parser.Command.in then
    if stx.getNumArgs < 3 then
      some "FORBIDDEN_COMMAND:malformed_in"
    else
      match checkAllowedCmdPolicy profile src stx[0] inPublicSection allowGoalStatementDef with
      | some err => some err
      | none => checkAllowedCmdPolicy profile src stx[2] inPublicSection allowGoalStatementDef
  else if k == ``Lean.Parser.Command.mutual then
    if stx.getNumArgs < 2 then
      some "FORBIDDEN_COMMAND:malformed_mutual"
    else
      Id.run do
        for child in stx[1].getArgs do
          if let some err := checkAllowedCmdPolicy profile src child inPublicSection allowGoalStatementDef then
            return some err
        return none
  else if isDeclarationOrLemma stx then
    let mods := stx[0]
    let decl := stx[1]
    let dk := decl.getKind
    -- R2D-01: UNCONDITIONALLY validate `meta`/`unsafe` modifiers & `@[...]` attribute allowlist BEFORE privacy check!
    match checkDeclModifiersPolicy mods with
    | some err => some err
    | none =>
        if !isAllowedDeclKind stx decl then
          some s!"FORBIDDEN_DECL_KIND:{dk}"
        else if isEffectivelyPrivate mods inPublicSection || dk == ``Lean.Parser.Command.example then
          none
        else if dk == ``Lean.Parser.Command.axiom then
          none
        else if dk == ``Lean.Parser.Command.opaque then
          match profile with
          | .propOnly => some "NON_PROP_EXPORT_FORBIDDEN:opaque"
          | .slimRouteC => some "PUBLIC_OPAQUE_FORBIDDEN"
        else if isTheoremOrLemma stx decl then
          let declSig := decl[2]
          if syntaxHasTactic declSig then
            some "EMBEDDED_TACTIC_FORBIDDEN:theorem_signature"
          else none
        else
          match profile with
          | .propOnly =>
              let (strippedShort, _) := stripRootPrefix (getDeclShortName decl[1])
              if allowGoalStatementDef && dk == ``Lean.Parser.Command.definition && strippedShort == `GoalStatement then
                if syntaxHasTactic decl then some "EMBEDDED_TACTIC_FORBIDDEN:GoalStatement" else none
              else
                some s!"NON_PROP_EXPORT_FORBIDDEN:{dk}"
          | .slimRouteC =>
              if syntaxHasTactic decl then
                some s!"EMBEDDED_TACTIC_FORBIDDEN:{dk}"
              else none
  else if k == ``Lean.Parser.Command.attribute then
    if stx.getNumArgs < 3 then
      some "FORBIDDEN_COMMAND:malformed_attribute"
    else
      checkAttrSepList stx[2]
  else if isNotationCmdKind k then
    if syntaxHasAtom "local" stx then
      none
    else
      match profile with
      | .propOnly => some s!"NON_PROP_EXPORT_FORBIDDEN:{k}"
      | .slimRouteC =>
          if syntaxHasTactic stx then
            some s!"EMBEDDED_TACTIC_FORBIDDEN:{k}"
          else none
  else if k == ``Lean.Parser.Command.section then
    if stx.getNumArgs > 0 && syntaxHasAtom "meta" stx[0] then
      some "FORBIDDEN_MODIFIER:meta_section"
    else none
  else if k == ``Lean.Parser.Command.namespace ||
          k == ``Lean.Parser.Command.end ||
          k == ``Lean.Parser.Command.open ||
          k == ``Lean.Parser.Command.variable ||
          k == ``Lean.Parser.Command.universe ||
          k == ``Lean.Parser.Command.export ||
          k == ``Lean.Parser.Command.include ||
          k == ``Lean.Parser.Command.omit then
    none
  else if k == ``Lean.Parser.Command.set_option then
    let optName := if stx.getNumArgs > 1 && stx[1].isIdent then stx[1].getId.toString else ""
    if isSafeMathOption optName then none
    else some s!"FORBIDDEN_SET_OPTION:{optName}"
  else
    some s!"FORBIDDEN_COMMAND:{k}"

-- Unified Profile-Aware AST Policy Gate (SPEC-02 §5.0, §5.1, & R2D-01 Layer 2):
-- - Runs deep recursive `scanForbiddenSyntax` across the entire command AST first.
-- - Enforces strict command-kind allowlist, unconditional `meta`/`unsafe` ban (even on `private`/`example`),
--   and explicit `SAFE_MATH_ATTRS` allowlist on both `@[...]` and standalone `attribute [...]`.
-- - Enforces `ExportProfile.propOnly` (0) and `ExportProfile.slimRouteC` (1) export policies.
public meta def checkProfileAstPolicy
    (profile : ExportProfile)
    (src : String)
    (stx : Syntax)
    (inPublicSection : Bool)
    (allowGoalStatementDef : Bool := false) : Option String :=
  match scanForbiddenSyntax stx with
  | some err => some err
  | none => checkAllowedCmdPolicy profile src stx inPublicSection allowGoalStatementDef

end Lemmarium.Profile
