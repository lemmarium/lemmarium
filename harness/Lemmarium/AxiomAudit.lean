module
public meta import Lean
public meta import Lemmarium.Crypto

open Lean
open Lemmarium.Crypto

namespace Lemmarium.AxiomAudit

public meta def isWhitelistAxiom (a : String) : Bool :=
  a == "propext" || a == "Quot.sound" || a == "Classical.choice"

-- SPEC-02 §3.2 Priority 4: 4-step pipeline for invalid axioms
--   1. Normalize names > 128 UTF-8 bytes to "sha256:" ++ hex64
--   2. Deduplicate
--   3. Sort ascending by raw UTF-8 bytes
--   4. Truncate to at most 16 entries
public meta def formatViolationAxioms (bad : Array String) : Array String := Id.run do
  let mut norm : Array String := #[]
  for a in bad do
    let s := if a.toUTF8.size > 128 then "sha256:" ++ sha256StrHex a else a
    if !norm.contains s then norm := norm.push s
  let sorted := norm.qsort utf8Lt
  if sorted.size > 16 then sorted.extract 0 16 else sorted

public meta def parseUpAxiomsMap (upAxiomsJson : String) : Std.HashMap String (Array String) := Id.run do
  let mut upAxioms : Std.HashMap String (Array String) := {}
  if let .ok (.obj kv) := Json.parse upAxiomsJson then
    for (k, v) in kv.toList do
      if let .arr arr := v then
        let mut axs : Array String := #[]
        for item in arr do
          if let .str s := item then axs := axs.push s
        upAxioms := upAxioms.insert k axs
  upAxioms

public meta def parseModToCidMap (modToCidJson : String) : Std.HashMap String String := Id.run do
  let mut modToCid : Std.HashMap String String := {}
  if let .ok (.obj kv) := Json.parse modToCidJson then
    for (k, v) in kv.toList do
      if let .str s := v then modToCid := modToCid.insert k s
  modToCid

-- Shared transitive axiom auditor with KERNEL MODULE-ORIGIN VERIFICATION (SPEC-02 §5.1.5 / R2-C02):
-- Expands upstream `Lemmarium.Stub.tx<up_cid>.*` ONLY IF:
--   1. The axiom is NOT declared in the current module (`!env.constants.map₂.contains axName`), AND
--   2. Its kernel defining module (`env.getModuleIdxFor? axName`) is mapped in `modToCid` to `up_cid`, AND
--   3. `up_cid` is present in `upAxioms`.
-- Fails closed (`AXIOM_VIOLATION`) on any spoofed `Lemmarium.Stub.tx*` axiom across 0x01/0x03/0x22!
public meta def auditTransitiveAxioms
    (env : Environment)
    (modToCid : Std.HashMap String String)
    (rawAxioms : Array String)
    (extraSweepBad : Array String)
    (upAxioms : Std.HashMap String (Array String)) : Array String × Array String := Id.run do
  let mut transAxSet : Std.HashSet String := {}
  let mut badAxioms : Array String := #[]
  let verifyUpstreamOrigin (axStr : String) (upCid : String) : Bool :=
    let axName := axStr.toName
    if env.constants.map₂.contains axName then
      false
    else
      match env.getModuleIdxFor? axName with
      | none => false
      | some modIdx =>
          let defMod := env.header.moduleNames[modIdx.toNat]!.toString
          match modToCid.get? defMod with
          | some defCid => defCid == upCid
          | none => false
  let checkOne (a : String) (addGood : Bool) (tSet : Std.HashSet String) (bArr : Array String) :=
    if a.startsWith "Lemmarium.Stub.tx" then
      let rest := (a.drop 17).toString
      let parts := rest.splitOn "."
      let upCid := parts.headD ""
      if !verifyUpstreamOrigin a upCid then
        (tSet, bArr.push a)
      else
        match upAxioms.get? upCid with
        | some upList =>
            upList.foldl (init := (tSet, bArr)) fun (ts, ba) ua =>
              if isWhitelistAxiom ua then
                (if addGood then ts.insert ua else ts, ba)
              else
                (ts, ba.push ua)
        | none =>
            (tSet, bArr.push a)
    else if isWhitelistAxiom a then
      (if addGood then tSet.insert a else tSet, bArr)
    else
      (tSet, bArr.push a)
  for a in rawAxioms do
    let (ts, ba) := checkOne a true transAxSet badAxioms
    transAxSet := ts; badAxioms := ba
  for a in extraSweepBad do
    let (ts, ba) := checkOne a false transAxSet badAxioms
    transAxSet := ts; badAxioms := ba
  (transAxSet.toArray.qsort utf8Lt, badAxioms)

end Lemmarium.AxiomAudit
