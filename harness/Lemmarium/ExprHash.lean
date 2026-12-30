module
public meta import Lean
public meta import Lean.Util.CollectAxioms
public meta import Mathlib.Tactic.GCongr.Core
public meta import Mathlib.Tactic.FunProp
public meta import Mathlib.Tactic.Ext
public meta import Lemmarium.Crypto

open Lean Meta Elab Command
open Lemmarium.Crypto

namespace Lemmarium.ExprHash

public meta def MAX_EXPR_DEPTH : Nat := 4096
public meta def MAX_EXPR_NODES : Nat := 1000000

-- SPEC-02 §4.1: enc_name(name) distinguishing Name.str (0x01) vs Name.num (0x02)
public meta def encNameInto (buf : ByteArray) (n : Name) : ByteArray := Id.run do
  let mut segs : Array (Bool × String × UInt64) := #[]
  let mut cur := n
  while !cur.isAnonymous do
    match cur with
    | .str p s =>
        segs := segs.push (true, s, 0)
        cur := p
    | .num p k =>
        segs := segs.push (false, "", k.toUInt64)
        cur := p
    | .anonymous => break
  let mut b := pushU32BE buf segs.size.toUInt32
  for i in [:segs.size] do
    let (isStr, s, k) := segs[segs.size - 1 - i]!
    if isStr then
      let utf := s.toUTF8
      b := b.push 0x01
      b := pushU32BE b utf.size.toUInt32
      b := b ++ utf
    else
      b := b.push 0x02
      b := pushU64BE b k
  b

-- Iterative Level preorder serialization with Level.normalize + STRICT positional `ci.levelParams` indexing
public meta def encLevelInto
    (buf : ByteArray)
    (uMap : Std.HashMap Name UInt32)
    (lvl : Level) : Except String ByteArray := do
  let mut b := buf
  let mut stack : Array (Level × Nat) := #[(lvl.normalize, 0)]
  while !stack.isEmpty do
    let (l, d) := stack.back!
    stack := stack.pop
    if d > MAX_EXPR_DEPTH then
      throw "LEVEL_DEPTH_EXCEEDED"
    match l with
    | .zero =>
        b := b.push 0x00
    | .succ l' =>
        b := b.push 0x01
        stack := stack.push (l', d + 1)
    | .max l1 l2 =>
        b := b.push 0x02
        stack := stack.push (l2, d + 1)
        stack := stack.push (l1, d + 1)
    | .imax l1 l2 =>
        b := b.push 0x03
        stack := stack.push (l2, d + 1)
        stack := stack.push (l1, d + 1)
    | .param n =>
        match uMap.get? n with
        | some i =>
            b := b.push 0x04
            b := pushU32BE b i
        | none =>
            throw s!"UNBOUND_LEVEL_PARAM:{n}"
    | .mvar _ =>
        throw "LEVEL_MVAR_FORBIDDEN"
  return b

public meta def biCode (bi : BinderInfo) : UInt8 :=
  match bi with
  | .default => 0
  | .implicit => 1
  | .strictImplicit => 2
  | .instImplicit => 3

public meta def proofSentinelName : Name := `__LMR_PROOF_ERASED__

-- Iterative preorder byte-stream serializer for Expr (SPEC-02 §4.1, positional `ci.levelParams`)
public meta def encExprStream
    (e : Expr)
    (levelParams : List Name)
    (domainTag : String := "LMR_EXPR_V3")
    (allowProofSentinel : Bool := false) : Except String ByteArray := do
  let mut buf := domainTag.toUTF8
  buf := pushU32BE buf levelParams.length.toUInt32
  let mut uMap : Std.HashMap Name UInt32 := {}
  let mut idx : UInt32 := 0
  for p in levelParams do
    uMap := uMap.insert p idx
    idx := idx + 1
  let mut nodes : Nat := 0
  let mut stack : Array (Expr × Nat) := #[(e, 0)]
  while !stack.isEmpty do
    let (cur, depth) := stack.back!
    stack := stack.pop
    if depth > MAX_EXPR_DEPTH then
      throw s!"EXPR_DEPTH_EXCEEDED:{depth}"
    match cur with
    | .mdata _ inner =>
        stack := stack.push (inner, depth)
    | _ =>
        nodes := nodes + 1
        if nodes > MAX_EXPR_NODES then
          throw s!"EXPR_NODES_EXCEEDED:{nodes}"
        match cur with
        | .bvar bidx =>
            buf := buf.push 0x00
            buf := pushU64BE buf bidx.toUInt64
        | .sort lvl =>
            buf := buf.push 0x01
            buf ← encLevelInto buf uMap lvl
        | .const n ls =>
            if allowProofSentinel && n == proofSentinelName && ls.isEmpty then
              buf := buf.push 0x09
            else
              buf := buf.push 0x02
              buf := encNameInto buf n
              buf := pushU32BE buf ls.length.toUInt32
              for l in ls do
                buf ← encLevelInto buf uMap l
        | .app fn arg =>
            buf := buf.push 0x03
            stack := stack.push (arg, depth + 1)
            stack := stack.push (fn, depth + 1)
        | .lam _ ty body bi =>
            buf := buf.push 0x04
            buf := buf.push (biCode bi)
            stack := stack.push (body, depth + 1)
            stack := stack.push (ty, depth + 1)
        | .forallE _ ty body bi =>
            buf := buf.push 0x05
            buf := buf.push (biCode bi)
            stack := stack.push (body, depth + 1)
            stack := stack.push (ty, depth + 1)
        | .letE _ ty val body nondep =>
            buf := buf.push 0x06
            buf := buf.push (if nondep then 1 else 0)
            stack := stack.push (body, depth + 1)
            stack := stack.push (val, depth + 1)
            stack := stack.push (ty, depth + 1)
        | .lit (.natVal n) =>
            buf := buf.push 0x07
            buf := buf.push 0x00
            let be := natToMinimalBE n
            buf := pushU32BE buf be.size.toUInt32
            buf := buf ++ be
        | .lit (.strVal s) =>
            buf := buf.push 0x07
            buf := buf.push 0x01
            let utf := s.toUTF8
            buf := pushU32BE buf utf.size.toUInt32
            buf := buf ++ utf
        | .proj typeName pidx structExpr =>
            buf := buf.push 0x08
            buf := encNameInto buf typeName
            buf := pushU64BE buf pidx.toUInt64
            stack := stack.push (structExpr, depth + 1)
        | .fvar _ =>
            throw "EXPR_FVAR_FORBIDDEN"
        | .mvar _ =>
            throw "EXPR_MVAR_FORBIDDEN"
        | .mdata _ _ => pure ()
  return buf

public meta def hashExprV2 (e : Expr) (levelParams : List Name) : Except String ByteArray := do
  let stream ← encExprStream e levelParams "LMR_EXPR_V2" false
  return sha256 stream

public meta def hashExprV3ProofErased (e : Expr) (levelParams : List Name) : Except String ByteArray := do
  let stream ← encExprStream e levelParams "LMR_EXPR_V3" true
  return sha256 stream

-- Pure proof erasure + transparent unfolding of module-local compiler matchers (`*.match_k`)
private meta partial def eraseProofsPureCore (e : Expr) (depth : Nat) : StateRefT Nat MetaM Expr := do
  if depth > MAX_EXPR_DEPTH then
    throwError "EXPR_DEPTH_EXCEEDED:{depth}"
  let nodes ← modifyGet fun n => (n + 1, n + 1)
  if nodes > MAX_EXPR_NODES then
    throwError "EXPR_NODES_EXCEEDED:{nodes}"
  if ← isProof e then
    return mkConst proofSentinelName
  match e with
  | .mdata _ inner => eraseProofsPureCore inner depth
  | .app f a => return mkApp (← eraseProofsPureCore f (depth + 1)) (← eraseProofsPureCore a (depth + 1))
  | .lam n ty body bi =>
      let ty' ← eraseProofsPureCore ty (depth + 1)
      withLocalDecl n bi ty fun fvar => do
        let body' ← eraseProofsPureCore (body.instantiate1 fvar) (depth + 1)
        return .lam n ty' (body'.abstract #[fvar]) bi
  | .forallE n ty body bi =>
      let ty' ← eraseProofsPureCore ty (depth + 1)
      withLocalDecl n bi ty fun fvar => do
        let body' ← eraseProofsPureCore (body.instantiate1 fvar) (depth + 1)
        return .forallE n ty' (body'.abstract #[fvar]) bi
  | .letE n ty val body nondep =>
      let ty' ← eraseProofsPureCore ty (depth + 1)
      let val' ← eraseProofsPureCore val (depth + 1)
      withLetDecl n ty val fun fvar => do
        let body' ← eraseProofsPureCore (body.instantiate1 fvar) (depth + 1)
        return .letE n ty' val' (body'.abstract #[fvar]) nondep
  | .proj n i s => return .proj n i (← eraseProofsPureCore s (depth + 1))
  | .const n ls =>
      let env ← getEnv
      if env.constants.map₂.contains n && Lean.Meta.isMatcherCore env n then
        match env.find? n with
        | some (.defnInfo di) =>
            eraseProofsPureCore (di.value.instantiateLevelParams di.levelParams ls) (depth + 1)
        | _ => return e
      else
        return e
  | _ => return e

public meta def eraseProofsPure (e : Expr) : MetaM Expr := do
  let (res, _) ← (eraseProofsPureCore e 0).run 0
  return res

-- Kernel-level reserved namespace predicate (zero exemptions for `_LmrWrap.*` or `Lemmarium.Harness.*`)
public meta def isReservedNamespace (n : Name) (ownStubPrefix : String) : Bool :=
  let s := n.toString
  if s == "__LMR_PROOF_ERASED__" then true
  else if s == "Lemmarium.Harness" || s.startsWith "Lemmarium.Harness." then true
  else if s == "_LmrWrap" || s.startsWith "_LmrWrap." then true
  else if s == "Lemmarium.Stub" || s.startsWith "Lemmarium.Stub." then
    !(ownStubPrefix != "" && s.startsWith ownStubPrefix)
  else false

-- R3D-02: Case-insensitive reserved root-segment guard for user-declared exported declarations
public meta def isReservedExportRoot (n : Name) : Bool :=
  let rootSeg := match n.getRoot with
    | .str _ s => s.toLower
    | _ => ""
  match rootSeg with
  | "lean" | "lake" | "init" | "std" | "mathlib"
  | "lemmarium" | "leanexport" | "_lmrwrap"
  | "__lmr_proof_erased__" | "io" | "system" => true
  | _ => false

public meta def isCompilerGeneratedAux
    (env : Environment)
    (userDeclNames : Std.HashSet Name)
    (ownStubPrefix : String)
    (n : Name)
    (ci : ConstantInfo) : Bool :=
  if userDeclNames.contains n then false
  else if Lean.isPrivateName n || n.isInternal || n.isInternalDetail then true
  else if Lean.isAuxRecursor env n || Lean.isNoConfusion env n || Lean.Meta.isMatcherCore env n then true
  else if env.isProjectionFn n then true
  else match ci with
    | .ctorInfo _ | .recInfo _ | .quotInfo _ => true
    | _ =>
        let s := n.toString
        if ownStubPrefix != "" && s.startsWith ownStubPrefix then true
        else
          match n with
          | .str p last =>
              let parentIsConst := env.constants.map₂.contains p
              let parentIsBrec := match p with | .str _ "brecOn" => true | _ => false
              if parentIsConst && (
                 last == "ctorIdx" || last == "noConfusionType" || last == "ctorElimType" ||
                 last == "inj" || last == "injEq" || last == "sizeOf_spec" ||
                 last == "eq_def" || last == "decEq" || last == "repr" ||
                 last.startsWith "eq_" || last.startsWith "match_" || last.startsWith "proof_") then
                true
              else if parentIsBrec && (last == "go" || last == "eq") then
                true
              else false
          | _ => false

public meta structure ExportedDeclInfo where
  name : Name
  kind : UInt8 -- 1=thm, 2=def/abbrev, 3=structure/class, 4=inductive, 5=instance
  reducibility : UInt8 -- 1=abbrev, 0=regular def/instance
  typeHash : ByteArray
  peTypeHash : ByteArray
  rawValHash : Option ByteArray
  peValHash : Option ByteArray
  instPrio : Option Nat
  hasExposed : Bool
  deriving Inhabited

public meta structure StructFieldIface where
  fieldName : String
  defaultValHash : Option ByteArray
  deriving Inhabited

public meta structure InductIfaceInfo where
  name : Name
  isClass : Bool
  numParams : UInt32
  numIndices : UInt32
  isUnsafe : Bool
  ctors : Array (String × UInt32 × ByteArray)
  fields : Array StructFieldIface
  deriving Inhabited

public meta structure AttrEntryInfo where
  declName : String
  attrTag : UInt8 -- 1=simp, 2=ext, 3=gcongr, 4=fun_prop, 5=expose
  scopeNs? : Option String
  flags : UInt8
  prio : Option Nat
  deriving Inhabited

public meta structure ModuleProjection where
  exportedDecls : Array ExportedDeclInfo
  inductIfaces : Array InductIfaceInfo
  attrs : Array AttrEntryInfo
  notations : Array String
  usedAllDepCids : Array ByteArray
  nonProofUsedModNames : Array String
  rawAxioms : Array String
  allConstNonWhitelistAxioms : Array String
  rawIfaceCborHash : ByteArray
  peIfaceCborHash : ByteArray
  privateRefViolations : Array String
  forbiddenNsViolations : Array String
  publicOpaqueViolations : Array String
  deriving Inhabited

public meta def encPrioCbor (p? : Option Nat) : CborVal :=
  match p? with
  | none => CborVal.null
  | some p =>
      if p <= UInt64.size - 1 then CborVal.uint p.toUInt64
      else CborVal.bstr (natToMinimalBE p)

public meta def collectLocalWhitelistAttrs (env : Environment) (exportedSet : Std.HashSet Name) : Array AttrEntryInfo := Id.run do
  let mut out : Array AttrEntryInfo := #[]
  let simpEntries := (Lean.Meta.simpExtension.ext.toEnvExtension.getState env).state.newEntries
  for e in simpEntries do
    let (scopeNs?, x) := match e with
      | .global x => (none, x)
      | .scoped ns x => (some ns.toString, x)
    match x with
    | .thm t =>
        if let .decl n post inv := t.origin then
          let fl : UInt8 := (if post then 1 else 0) ||| (if inv then 2 else 0)
          if exportedSet.contains n then
            out := out.push { declName := n.toString, attrTag := 1, scopeNs? := scopeNs?, flags := fl, prio := some t.priority }
          else
            match n with
            | .str p last =>
                if (last.startsWith "eq_" || last == "eq_def") && exportedSet.contains p then
                  out := out.push { declName := p.toString, attrTag := 1, scopeNs? := scopeNs?, flags := fl ||| 8, prio := some t.priority }
            | _ => pure ()
    | .toUnfold n =>
        if exportedSet.contains n then
          out := out.push { declName := n.toString, attrTag := 1, scopeNs? := scopeNs?, flags := 4, prio := none }
    | .toUnfoldThms n _ =>
        if exportedSet.contains n then
          out := out.push { declName := n.toString, attrTag := 1, scopeNs? := scopeNs?, flags := 12, prio := none }
  let extEntries := (Lean.Meta.Ext.extExtension.ext.toEnvExtension.getState env).state.newEntries
  for e in extEntries do
    let (scopeNs?, t) := match e with
      | .global x => (none, x)
      | .scoped ns x => (some ns.toString, x)
    if exportedSet.contains t.declName then
      out := out.push { declName := t.declName.toString, attrTag := 2, scopeNs? := scopeNs?, flags := 0, prio := some t.priority }
  let gcEntries := (Mathlib.Tactic.GCongr.gcongrExt.ext.toEnvExtension.getState env).state.newEntries
  for e in gcEntries do
    let (scopeNs?, t) := match e with
      | .global x => (none, x)
      | .scoped ns x => (some ns.toString, x)
    if exportedSet.contains t.declName then
      out := out.push { declName := t.declName.toString, attrTag := 3, scopeNs? := scopeNs?, flags := 0, prio := some t.prio }
  let fpFunc := (Mathlib.Meta.FunProp.functionTheoremsExt.ext.toEnvExtension.getState env).state.newEntries
  for e in fpFunc do
    let (scopeNs?, t) := match e with
      | .global x => (none, x)
      | .scoped ns x => (some ns.toString, x)
    if exportedSet.contains t.thmOrigin.name then
      out := out.push { declName := t.thmOrigin.name.toString, attrTag := 4, scopeNs? := scopeNs?, flags := 0, prio := some t.priority }
  let fpLam := (Mathlib.Meta.FunProp.lambdaTheoremsExt.ext.toEnvExtension.getState env).state.newEntries
  for e in fpLam do
    let (scopeNs?, t) := match e with
      | .global x => (none, x)
      | .scoped ns x => (some ns.toString, x)
    if exportedSet.contains t.thmName then
      out := out.push { declName := t.thmName.toString, attrTag := 4, scopeNs? := scopeNs?, flags := 1, prio := none }
  let fpTrans := (Mathlib.Meta.FunProp.transitionTheoremsExt.ext.toEnvExtension.getState env).state.newEntries
  for e in fpTrans do
    let (scopeNs?, t) := match e with
      | .global x => (none, x)
      | .scoped ns x => (some ns.toString, x)
    if exportedSet.contains t.thmName then
      out := out.push { declName := t.thmName.toString, attrTag := 4, scopeNs? := scopeNs?, flags := 2, prio := none }
  let fpMor := (Mathlib.Meta.FunProp.morTheoremsExt.ext.toEnvExtension.getState env).state.newEntries
  for e in fpMor do
    let (scopeNs?, t) := match e with
      | .global x => (none, x)
      | .scoped ns x => (some ns.toString, x)
    if exportedSet.contains t.thmName then
      out := out.push { declName := t.thmName.toString, attrTag := 4, scopeNs? := scopeNs?, flags := 3, prio := none }
  out

public meta def encodeProjectionCbor
    (decls : Array ExportedDeclInfo)
    (inducts : Array InductIfaceInfo)
    (attrs : Array AttrEntryInfo)
    (nonProofCids : Array ByteArray)
    (notations : Array String)
    (useProofErased : Bool) : ByteArray := Id.run do
  let mut slot1 : Array CborVal := #[]
  for d in decls do
    if d.kind == 2 || d.kind == 5 then
      let th := if useProofErased then d.peTypeHash else d.typeHash
      let vh := (if useProofErased then d.peValHash else d.rawValHash).getD (ByteArray.empty)
      slot1 := slot1.push <| CborVal.arr #[
        .tstr d.name.toString,
        .uint d.kind.toUInt64,
        .uint d.reducibility.toUInt64,
        .bstr th,
        .bstr vh,
        encPrioCbor d.instPrio
      ]
  let mut slot2 : Array CborVal := #[]
  for ind in inducts do
    let mut cs : Array CborVal := #[]
    for (cn, nf, cth) in ind.ctors do
      cs := cs.push <| CborVal.arr #[.tstr cn, .uint nf.toUInt64, .bstr cth]
    let mut fs : Array CborVal := #[]
    for fi in ind.fields do
      let dh := match fi.defaultValHash with | some h => CborVal.bstr h | none => CborVal.null
      fs := fs.push <| CborVal.arr #[.tstr fi.fieldName, dh]
    slot2 := slot2.push <| CborVal.arr #[
      .tstr ind.name.toString,
      .bool ind.isClass,
      .uint ind.numParams.toUInt64,
      .uint ind.numIndices.toUInt64,
      .bool ind.isUnsafe,
      .arr cs,
      .arr fs
    ]
  let mut slot3 : Array CborVal := #[]
  for a in attrs do
    let scCbor := match a.scopeNs? with | some s => CborVal.tstr s | none => CborVal.null
    slot3 := slot3.push <| CborVal.arr #[
      .tstr a.declName,
      .uint a.attrTag.toUInt64,
      scCbor,
      .uint a.flags.toUInt64,
      encPrioCbor a.prio
    ]
  let mut slot4 : Array CborVal := #[]
  for c in nonProofCids do
    slot4 := slot4.push (.bstr c)
  let mut slot5 : Array CborVal := #[]
  for nt in notations do
    slot5 := slot5.push (.tstr nt)
  let tag := if useProofErased then "LMR_STUB_IFACE_V3" else "LMR_STUB_IFACE_RAW_V3"
  encCbor <| CborVal.arr #[.tstr tag, .arr slot1, .arr slot2, .arr slot3, .arr slot4, .arr slot5]

public meta def analyzeCurrentModule
    (ownCidHex : String)
    (modToCid : Std.HashMap String String)
    (userDeclNames : Std.HashSet Name := {})
    (notations : Array String := #[]) : CommandElabM (Except String ModuleProjection) := do
  let envPub ← getEnv
  let envAll ← withoutExporting getEnv
  let instSt := Lean.Meta.instanceExtension.getState envAll
  let ownStubPrefix := if ownCidHex == "" then "" else s!"Lemmarium.Stub.tx{ownCidHex}."
  let mut decls : Array ExportedDeclInfo := #[]
  let mut inducts : Array InductIfaceInfo := #[]
  let mut exportedSet : Std.HashSet Name := {}
  let mut privViolations : Array String := #[]
  let mut forbNsViolations : Array String := #[]
  let mut pubOpaqueViolations : Array String := #[]
  let mut nonProofUsedMods : Std.HashSet String := {}
  let mut allUsedMods : Std.HashSet String := {}

  let recordUsedMods (e : Expr) (isNonProof : Bool) (accAll accNP : Std.HashSet String) : Std.HashSet String × Std.HashSet String := Id.run do
    let mut a := accAll
    let mut np := accNP
    for c in e.getUsedConstants do
      if let some idx := envAll.getModuleIdxFor? c then
        let m := envAll.header.moduleNames[idx.toNat]!.toString
        a := a.insert m
        if isNonProof then np := np.insert m
    (a, np)

  let safeEraseProofs (e : Expr) : CommandElabM (Except String Expr) := do
    try
      let pe ← liftTermElabM (withoutExporting (eraseProofsPure e))
      return .ok pe
    catch ex =>
      return .error (← ex.toMessageData.toString)

  -- Allow references ONLY to imported `_LmrWrap.*` constants defined inside trusted `0x22` wrapper
  -- modules (`LmrParentGoal` / `LmrSubgoal_*`), which users can never declare or import directly (R2D-11).
  let isTrustedGoalWrapConst (u : Name) : Bool :=
    let s := u.toString
    if s.startsWith "_LmrWrap." && !envAll.constants.map₂.contains u then
      match envAll.getModuleIdxFor? u with
      | some midx =>
          let m := envAll.header.moduleNames[midx.toNat]!.toString
          m == "LmrParentGoal" || m.startsWith "LmrSubgoal_"
      | none => false
    else false

  for (n, ci) in envAll.constants.map₂.toList do
    if isReservedNamespace n ownStubPrefix then
      forbNsViolations := forbNsViolations.push s!"DECL_IN_RESERVED_NS:{n}"
    if !(ownStubPrefix != "" && n.toString.startsWith ownStubPrefix) then
      -- Record imported dependencies across ALL local declarations (including `private` helpers),
      -- preventing `private` wrappers from hiding upstream user deps from `used_dep_cids` / taint propagation.
      let (aT, _) := recordUsedMods ci.type false allUsedMods nonProofUsedMods
      allUsedMods := aT
      for used in ci.type.getUsedConstants do
        if isReservedNamespace used ownStubPrefix && !Lean.Meta.isMatcherCore envAll used && !isTrustedGoalWrapConst used then
          forbNsViolations := forbNsViolations.push s!"REF_RESERVED_NS:{n}->{used}"
      if let some valAll := ci.value? (allowOpaque := true) then
        let (aV, _) := recordUsedMods valAll false allUsedMods nonProofUsedMods
        allUsedMods := aV
        for used in valAll.getUsedConstants do
          if isReservedNamespace used ownStubPrefix && !Lean.Meta.isMatcherCore envAll used && !isTrustedGoalWrapConst used then
            forbNsViolations := forbNsViolations.push s!"REF_RESERVED_NS:{n}->{used}"

  for (n, ci) in envAll.constants.map₂.toList do
    if isCompilerGeneratedAux envAll userDeclNames ownStubPrefix n ci then
      continue
    if isReservedExportRoot n then
      forbNsViolations := forbNsViolations.push s!"DECL_IN_RESERVED_EXPORT_ROOT:{n}"
    let isStruct := Lean.isStructure envAll n
    let isClass := Lean.isClass envAll n
    let isInst := instSt.instanceNames.contains n
    let hasExp := envPub.hasExposedBody n

    -- Private-reference check on exported declaration types AND non-proof bodies
    for used in ci.type.getUsedConstants do
      if Lean.isPrivateName used then
        privViolations := privViolations.push s!"{n} type references private {used}"
    match ci with
    | .defnInfo _ | .opaqueInfo _ =>
        if let some valAll := ci.value? (allowOpaque := true) then
          for used in valAll.getUsedConstants do
            if Lean.isPrivateName used then
              let isPrivProp := match envAll.find? used with
                | some (.thmInfo _) => true
                | _ => false
              if !isPrivProp || !hasExp then
                privViolations := privViolations.push s!"{n} references private {used}"
    | _ => pure ()

    let typeHash ← match hashExprV2 ci.type ci.levelParams with
      | .ok h => pure h
      | .error err => return .error err
    let peTypeExpr ← match ← safeEraseProofs ci.type with
      | .ok pe => pure pe
      | .error err => return .error err
    let peTypeHash ← match hashExprV3ProofErased peTypeExpr ci.levelParams with
      | .ok h => pure h
      | .error err => return .error err

    let (a1, np1) := recordUsedMods ci.type true allUsedMods nonProofUsedMods
    allUsedMods := a1; nonProofUsedMods := np1

    match ci with
    | .thmInfo ti =>
        let (a2, np2) := recordUsedMods ti.value false allUsedMods nonProofUsedMods
        allUsedMods := a2; nonProofUsedMods := np2
        exportedSet := exportedSet.insert n
        decls := decls.push {
          name := n, kind := 1, reducibility := 0,
          typeHash := typeHash, peTypeHash := peTypeHash, rawValHash := none, peValHash := none,
          instPrio := none, hasExposed := false
        }
    | .defnInfo di =>
        let isAbbrev := match di.hints with | .abbrev => true | _ => false
        let kind : UInt8 := if isInst then 5 else 2
        let red : UInt8 := if isAbbrev then 1 else 0
        let prio? ← if isInst then
          liftCoreM (Lean.Meta.getInstancePriority? n)
        else pure none
        let rawVH ← match hashExprV2 di.value di.levelParams with
          | .ok h => pure h
          | .error err => return .error err
        let peExpr ← match ← safeEraseProofs di.value with
          | .ok pe => pure pe
          | .error err => return .error err
        let peVH ← match hashExprV3ProofErased peExpr di.levelParams with
          | .ok h => pure h
          | .error err => return .error err
        let (a2, np2) := recordUsedMods di.value true allUsedMods nonProofUsedMods
        allUsedMods := a2; nonProofUsedMods := np2
        exportedSet := exportedSet.insert n
        decls := decls.push {
          name := n, kind := kind, reducibility := red,
          typeHash := typeHash, peTypeHash := peTypeHash, rawValHash := some rawVH, peValHash := some peVH,
          instPrio := prio?, hasExposed := hasExp
        }
    | .inductInfo ii =>
        let kind : UInt8 := if isStruct || isClass then 3 else 4
        let mut ctorRows : Array (String × UInt32 × ByteArray) := #[]
        for cn in ii.ctors do
          if let some (.ctorInfo cci) := envAll.find? cn then
            let cpeTy ← match ← safeEraseProofs cci.type with
              | .ok pe => pure pe
              | .error err => return .error err
            let cth ← match hashExprV3ProofErased cpeTy cci.levelParams with
              | .ok h => pure h
              | .error err => return .error err
            let (a2, np2) := recordUsedMods cci.type true allUsedMods nonProofUsedMods
            allUsedMods := a2; nonProofUsedMods := np2
            ctorRows := ctorRows.push (cn.toString, cci.numFields.toUInt32, cth)
        let mut fieldRows : Array StructFieldIface := #[]
        if let some sinfo := Lean.getStructureInfo? envAll n then
          for fi in sinfo.fieldInfo do
            let defName1 := n ++ fi.fieldName ++ `_default
            let defName2 := n ++ fi.fieldName ++ `_inherited_default
            let defCi? := match envAll.find? defName1 with
              | some dci => some dci
              | none => envAll.find? defName2
            let defHash? ← match defCi? with
              | some dci =>
                  match dci.value? (allowOpaque := true) with
                  | some dv =>
                      let (a2, np2) := recordUsedMods dv true allUsedMods nonProofUsedMods
                      allUsedMods := a2; nonProofUsedMods := np2
                      let peDv ← match ← safeEraseProofs dv with
                        | .ok pe => pure pe
                        | .error err => return .error err
                      let dh ← match hashExprV3ProofErased peDv dci.levelParams with
                        | .ok h => pure h
                        | .error err => return .error err
                      pure (some dh)
                  | none => pure none
              | none => pure none
            fieldRows := fieldRows.push { fieldName := fi.fieldName.toString, defaultValHash := defHash? }
        exportedSet := exportedSet.insert n
        decls := decls.push {
          name := n, kind := kind, reducibility := 0,
          typeHash := typeHash, peTypeHash := peTypeHash, rawValHash := none, peValHash := none,
          instPrio := none, hasExposed := false
        }
        inducts := inducts.push {
          name := n, isClass := isClass, numParams := ii.numParams.toUInt32,
          numIndices := ii.numIndices.toUInt32, isUnsafe := ii.isUnsafe,
          ctors := ctorRows, fields := fieldRows
        }
    | .axiomInfo _ =>
        exportedSet := exportedSet.insert n
        decls := decls.push {
          name := n, kind := 1, reducibility := 0,
          typeHash := typeHash, peTypeHash := peTypeHash, rawValHash := none, peValHash := none,
          instPrio := none, hasExposed := false
        }
    | .opaqueInfo oi =>
        pubOpaqueViolations := pubOpaqueViolations.push n.toString
        let rawVH ← match hashExprV2 oi.value oi.levelParams with
          | .ok h => pure h
          | .error err => return .error err
        let peExpr ← match ← safeEraseProofs oi.value with
          | .ok pe => pure pe
          | .error err => return .error err
        let peVH ← match hashExprV3ProofErased peExpr oi.levelParams with
          | .ok h => pure h
          | .error err => return .error err
        let (a2, np2) := recordUsedMods oi.value true allUsedMods nonProofUsedMods
        allUsedMods := a2; nonProofUsedMods := np2
        exportedSet := exportedSet.insert n
        decls := decls.push {
          name := n, kind := 2, reducibility := 0,
          typeHash := typeHash, peTypeHash := peTypeHash, rawValHash := some rawVH, peValHash := some peVH,
          instPrio := none, hasExposed := false
        }
    | _ => pure ()

  decls := decls.qsort (fun a b => utf8Lt a.name.toString b.name.toString)
  inducts := inducts.qsort (fun a b => utf8Lt a.name.toString b.name.toString)

  let mut attrs := collectLocalWhitelistAttrs envAll exportedSet
  for d in decls do
    if d.hasExposed then
      attrs := attrs.push { declName := d.name.toString, attrTag := 5, scopeNs? := none, flags := 0, prio := none }
  attrs := attrs.qsort fun a b =>
    if a.declName != b.declName then utf8Lt a.declName b.declName
    else if a.attrTag != b.attrTag then a.attrTag < b.attrTag
    else if a.scopeNs? != b.scopeNs? then
      match a.scopeNs?, b.scopeNs? with
      | none, some _ => true
      | some _, none => false
      | some x, some y => utf8Lt x y
      | none, none => false
    else if a.flags != b.flags then a.flags < b.flags
    else match a.prio, b.prio with
      | none, some _ => true
      | some _, none => false
      | some x, some y => x < y
      | none, none => false
  let mut uniqAttrs : Array AttrEntryInfo := #[]
  for a in attrs do
    if uniqAttrs.isEmpty ||
       uniqAttrs.back!.declName != a.declName ||
       uniqAttrs.back!.attrTag != a.attrTag ||
       uniqAttrs.back!.scopeNs? != a.scopeNs? ||
       uniqAttrs.back!.flags != a.flags ||
       uniqAttrs.back!.prio != a.prio then
      uniqAttrs := uniqAttrs.push a

  let mut axSet : Std.HashSet String := {}
  for d in decls do
    let axs ← liftCoreM (withoutExporting (Lean.collectAxioms d.name))
    for a in axs do
      let s := a.toString
      if ownStubPrefix != "" && s.startsWith ownStubPrefix then
        continue
      axSet := axSet.insert s
  let mut allBadAxSet : Std.HashSet String := {}
  for (n, ci) in envAll.constants.map₂.toList do
    let ns := n.toString
    if ownStubPrefix != "" && ns.startsWith ownStubPrefix then
      continue
    match ci with
    | .ctorInfo _ | .recInfo _ | .quotInfo _ => continue
    | _ =>
        let axs ← liftCoreM (withoutExporting (Lean.collectAxioms n))
        for a in axs do
          let s := a.toString
          if ownStubPrefix != "" && s.startsWith ownStubPrefix then
            continue
          if s != "propext" && s != "Quot.sound" && s != "Classical.choice" then
            allBadAxSet := allBadAxSet.insert s
  let rawAxioms := axSet.toArray.qsort utf8Lt
  let allBadAxioms := allBadAxSet.toArray.qsort utf8Lt

  let resolveCids (ms : Std.HashSet String) : Array ByteArray := Id.run do
    let mut cids : Array ByteArray := #[]
    for m in ms.toList do
      if let some hex := modToCid.get? m then
        let bs := fromHex hex
        if !cids.contains bs then cids := cids.push bs
    cids.qsort byteArrayLt

  let npCids := resolveCids nonProofUsedMods
  let allCids := resolveCids allUsedMods
  let npModNames := nonProofUsedMods.toArray.qsort utf8Lt
  let sortedNotations := notations.qsort utf8Lt

  let rawCbor := encodeProjectionCbor decls inducts uniqAttrs npCids sortedNotations false
  let peCbor := encodeProjectionCbor decls inducts uniqAttrs npCids sortedNotations true

  return .ok {
    exportedDecls := decls,
    inductIfaces := inducts,
    attrs := uniqAttrs,
    notations := sortedNotations,
    usedAllDepCids := allCids,
    nonProofUsedModNames := npModNames,
    rawAxioms := rawAxioms,
    allConstNonWhitelistAxioms := allBadAxioms,
    rawIfaceCborHash := sha256 rawCbor,
    peIfaceCborHash := sha256 peCbor,
    privateRefViolations := privViolations,
    forbiddenNsViolations := forbNsViolations,
    publicOpaqueViolations := pubOpaqueViolations
  }

end Lemmarium.ExprHash
