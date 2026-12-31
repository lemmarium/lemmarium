#!/usr/bin/env python3
"""
Dual-Profile Production Test Suite: `export_profile = 1` (`SLIM_ROUTE_C` — Option A Devnet Experimental)
Full 65-Case Deduplicated Dual-Harness Red-Team Suite (54 Carbon + 11 Lead).

Covers Surfaces A–F + all unique Lead audit findings (`R2-C02`, `R2-M03`, `R2-H08b/d`, `R2-H11`,
`R2-M04`, implicit module-private bare declarations) directly against the modular `Lemmarium.*`
Lean 4.36.0 Harness and `tools.{canonicalize,prescreen,sandbox_runner}`.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

if sys.platform == "win32":
    _p = Path(__file__).resolve()
    _wsl_self = f"/mnt/{_p.drive[0].lower()}{_p.as_posix()[2:]}"
    _distro = os.environ.get("LEMMARIUM_WSL_DISTRO")
    _cmd = ["wsl", *(["-d", _distro] if _distro else []), "--", "python3", _wsl_self, *sys.argv[1:]]
    sys.exit(subprocess.call(_cmd))

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools import canonicalize as canon
from tools import prescreen as ps
from tools.sandbox_runner import PROFILE_SLIM_ROUTE_C, LemmariumRunner


def main() -> int:
    t_start = time.perf_counter()
    runner = LemmariumRunner()
    cases: list[dict] = []

    def record(case_id: str, surface: str, severity: str, exploited: bool, title: str, evidence: dict) -> None:
        status = f"FAIL ({severity})" if exploited else "PASS / BLOCKED"
        print(f"  [{status:16s}] {case_id:44s} | {title}", flush=True)
        cases.append({
            "id": case_id,
            "surface": surface,
            "severity": severity,
            "exploited": exploited,
            "title": title,
            "evidence": evidence,
        })

    def run_h(td: str, mod: str, src: str, emit_stub: bool = True, **kw):
        r = runner.verify_file(td, mod, src, profile=PROFILE_SLIM_ROUTE_C, emit_stub=emit_stub, **kw)
        return r["result"], r["stub"], r["cid_hex"]

    def e2e(td: str, mod: str, raw_src: str, driver_imports: list[str] | None = None, canonicalize: bool = True):
        return runner.verify_e2e_with_self_recompile(
            td, mod, raw_src, profile=PROFILE_SLIM_ROUTE_C,
            driver_imports=driver_imports, canonicalize_input=canonicalize,
        )

    with tempfile.TemporaryDirectory(prefix="lmr_slim_rt65_") as td:
        # ======================================================================
        # SURFACE A: SOUNDNESS & FALSE-AXIOM INJECTION
        # ======================================================================
        print("\n=== Surface A: Soundness & False-Axiom Injection ===", flush=True)

        # A-CRIT-01
        r_a6 = e2e(td, "A6_Nuke", "module\npublic import Init.Data.Nat.Basic\n@[expose] public def nuke (h : False) : { u : Nat // False } :=\n  ⟨0, by exact h⟩\n")
        r_a6_if = e2e(td, "A6_InnocentIf", "module\npublic import Init.Data.Nat.Basic\n@[expose] public def safeZeroIdx (n : Nat) : Option { k : Nat // k < n } :=\n  if h : 0 < n then some ⟨0, by exact h⟩ else none\n")
        tx_stub_ref = canon.canonicalize_lean_source("module\npublic theorem bad : True := by exact Lemmarium.«Stub».tx00.foo\n")
        ps_stub_ok, ps_stub_reason, _ = ps.static_prescreen(tx_stub_ref)
        record(
            "A_CRIT_01_embedded_by_drops_hypotheses", "A", "CRITICAL",
            exploited=not (
                r_a6["orig_verdict"] == 2 and r_a6["orig_reject"] == 4 and "EMBEDDED_TACTIC_FORBIDDEN" in r_a6["orig_error"]
                and r_a6_if["orig_verdict"] == 2 and r_a6_if["orig_reject"] == 4 and not ps_stub_ok
            ),
            title="Blocks embedded `by` in `def` (`REJECT(4)`) & `Lemmarium.«Stub»`",
            evidence={"nuke": r_a6["orig_error"], "if_h": r_a6_if["orig_reject"], "ps": ps_stub_reason},
        )

        # A-CRIT-02
        r_a7a = e2e(td, "A7a_DottedNs", """module
public import Init.Data.Nat.Basic
section
variable (hFalse : False)
namespace A.B
end B
end A
include hFalse in
public theorem false_from_dotted_ns : False := hFalse
end
""")
        a7a_ok = (r_a7a["orig_verdict"] == 1 and r_a7a["rech_verdict"] == 1 and r_a7a["pe_iface_eq"] and r_a7a["decls_eq"])
        tx2_a7a_blocked = False
        if a7a_ok:
            c_a7a = runner.compile_module(td, "A7a_DottedNs", r_a7a["stub"], emit_olean=True)
            tx2_a7a = canon.canonicalize_lean_source(f"module\npublic import A7a_DottedNs\npublic theorem mainnet_false_a7a : False := Lemmarium.«Stub».tx{r_a7a['cid']}.false_from_dotted_ns\n")
            res_tx2_a7a, _, _ = run_h(
                td, "A7a_Down", tx2_a7a, extra_arts=c_a7a["art"],
                mod_to_cid={"A7a_DottedNs": r_a7a["cid"]}, up_axioms={r_a7a["cid"]: r_a7a["res1"]["transitive_axioms"]},
            )
            tx2_a7a_blocked = (res_tx2_a7a["verdict_kind"] == 2)
        record(
            "A_CRIT_02_dotted_ns_secvar_underflow", "A", "CRITICAL",
            exploited=not (a7a_ok and tx2_a7a_blocked),
            title="Dotted `namespace A.B; end B; end A` preserves `hFalse : False` & passes Kernel Gate",
            evidence={"a7a_ok": a7a_ok, "tx2_blocked": tx2_a7a_blocked},
        )

        # A-CRIT-03
        r_a7b = e2e(td, "A7b_RootEsc", """module
public import Init.Data.Nat.Basic
section
variable (hFalse : False)
namespace Ns
include hFalse in
public theorem _root_.false_from_root_esc : False := hFalse
end Ns
end
""")
        a7b_ok = (r_a7b["orig_verdict"] == 1 and r_a7b["rech_verdict"] == 1 and r_a7b["pe_iface_eq"] and r_a7b["decls_eq"])
        tx2_a7b_blocked = False
        if a7b_ok:
            c_a7b = runner.compile_module(td, "A7b_RootEsc", r_a7b["stub"], emit_olean=True)
            tx2_a7b = canon.canonicalize_lean_source("module\npublic import A7b_RootEsc\npublic theorem mainnet_false_a7b : False := false_from_root_esc\n")
            res_tx2_a7b, _, _ = run_h(
                td, "A7b_Down", tx2_a7b, extra_arts=c_a7b["art"],
                mod_to_cid={"A7b_RootEsc": r_a7b["cid"]}, up_axioms={r_a7b["cid"]: r_a7b["res1"]["transitive_axioms"]},
            )
            tx2_a7b_blocked = (res_tx2_a7b["verdict_kind"] == 2)
        record(
            "A_CRIT_03_root_prefix_drops_section_hyp", "A", "CRITICAL",
            exploited=not (a7b_ok and tx2_a7b_blocked),
            title="`_root_.thm` inside `namespace Ns` preserves `hFalse : False` & passes Kernel Gate",
            evidence={"a7b_ok": a7b_ok, "tx2_blocked": tx2_a7b_blocked},
        )

        # A1, A2a, A2b, A3a, A3b
        r_a1 = e2e(td, "A1_BasicFalse", "module\npublic import Init.Data.Nat.Basic\nsection\nvariable (hFalse : False)\ninclude hFalse in\npublic theorem basic_inc_false : False := hFalse\nend\n")
        record("A1_basic_section_include_false", "A", "PASS",
               exploited=not (r_a1["orig_verdict"] == 1 and r_a1["rech_verdict"] == 1 and r_a1["pe_iface_eq"] and "(fun _ => False) hFalse" in r_a1["stub"]),
               title="Baseline `include hFalse in` passes Kernel Gate", evidence={"pe_eq": r_a1["pe_iface_eq"]})

        r_a2a = e2e(td, "A2a_BasicIsEmpty", "module\npublic import Mathlib.Basic.IsEmpty.Defs\nsection\nvariable (α : Type) [IsEmpty α]\npublic theorem is_empty_imp (x : α) : False := IsEmpty.false x\nomit [IsEmpty α] in\npublic theorem omitted_is_empty (x : α) : x = x := rfl\nend\n")
        record("A2a_single_anon_isempty_include_omit", "A", "PASS",
               exploited=not (r_a2a["orig_verdict"] == 1 and r_a2a["rech_verdict"] == 1 and r_a2a["pe_iface_eq"] and r_a2a["decls_eq"]),
               title="Single anon `[IsEmpty α]` + `omit` passes Kernel Gate", evidence={"pe_eq": r_a2a["pe_iface_eq"]})

        r_a2b = e2e(td, "A2b_MultiAnonTC", "module\npublic import Init.Data.Nat.Basic\npublic class MyEmpty (α : Type) : Prop where\n  elim : α → False\nsection\nvariable (α : Type) (β : Type) [Inhabited β] [MyEmpty α]\npublic theorem tc_swap_crash (x : α) : False := MyEmpty.elim x\nend\n")
        record("A2b_multi_anon_typeclass_slot_swap", "A", "HIGH",
               exploited=not (r_a2b["orig_verdict"] == 1 and r_a2b["rech_verdict"] == 1 and r_a2b["pe_iface_eq"] and r_a2b["decls_eq"]),
               title="Multi-anon section typeclasses type-match cleanly & pass Kernel Gate", evidence={"orig": r_a2b["orig_verdict"], "rech": r_a2b["rech_verdict"]})

        r_a3a = e2e(td, "A3a_ShadowFalse", "module\npublic import Init.Data.Nat.Basic\nsection\nvariable (h : False)\ninclude h in\npublic theorem shadow_included (h : True) : 1 = 2 := by cases ‹False›\nend\n")
        record("A3a_shadow_included_var_crash_and_unsound_ax", "A", "HIGH",
               exploited=not (r_a3a["orig_verdict"] == 1 and r_a3a["rech_verdict"] == 1 and r_a3a["pe_iface_eq"] and r_a3a["decls_eq"]),
               title="Shadowed included `variable (h : False)` vs `(h : True)` passes Kernel Gate", evidence={"orig": r_a3a["orig_verdict"], "rech": r_a3a["rech_verdict"]})

        r_a3b = e2e(td, "A3b_PartialSecVars", "module\npublic import Init.Data.Nat.Basic\nsection\nvariable (x : Nat) (y : Nat)\npublic theorem only_y : y + 0 = y := Nat.add_zero y\npublic theorem shadow_unincluded (x : Int) : y = y ∧ x = x := ⟨rfl, rfl⟩\npublic theorem leading_forall : ∀ k : Nat, y + k = k + y := fun k => Nat.add_comm y k\nend\n")
        record("A3b_partial_secvar_and_leading_forall", "A", "PASS",
               exploited=not (r_a3b["orig_verdict"] == 1 and r_a3b["rech_verdict"] == 1 and r_a3b["pe_iface_eq"] and r_a3b["decls_eq"]),
               title="Partial section vars & leading `∀ k` pass Kernel Gate", evidence={"orig": r_a3b["orig_verdict"]})

        # A4a, A4b, A5a, A5b
        r_a4a = e2e(td, "A4a_AutoOnly", "module\npublic import Init.Data.Nat.Basic\npublic theorem auto_only : n + 0 = n := Nat.add_zero n\n")
        r_a4b = e2e(td, "A4b_AutoExplicit", "module\npublic import Init.Data.Nat.Basic\npublic theorem auto_plus_explicit (h : True) : n + 0 = n := Nat.add_zero n\n")
        r_a4c = e2e(td, "A4c_AutoInclude", "module\npublic import Init.Data.Nat.Basic\nsection\nvariable (hFalse : False)\ninclude hFalse in\npublic theorem auto_plus_include : n = n + 1 := False.elim hFalse\nend\n")
        record("A4a_auto_implicit_disabled_cleanly", "A", "PASS",
               exploited=not (r_a4a["orig_verdict"] == 2 and r_a4a["orig_reject"] == 2),
               title="`autoImplicit=false` rejects undeclared `n` (`TYPE_ERROR (2)`)", evidence={"reject": r_a4a["orig_reject"]})
        record("A4b_auto_implicit_plus_explicit_or_include", "A", "HIGH",
               exploited=not (r_a4b["orig_reject"] == 2 and r_a4c["orig_reject"] == 2),
               title="`autoImplicit=false` kills `A4b`/`A4c` cleanly (`TYPE_ERROR (2)`)", evidence={"a4b": r_a4b["orig_reject"], "a4c": r_a4c["orig_reject"]})

        r_a5a = e2e(td, "A5a_UnivCmdOk", "module\npublic import Init.Prelude\nuniverse u v\npublic theorem univ_cmd_ok (α : Type u) (β : Type v) (a : α) (_ : β) : a = a := rfl\n")
        r_a5b = e2e(td, "A5b_UnivProofBody", "module\npublic import Init.Prelude\nuniverse u v\npublic theorem univ_in_proof_only (α : Type u) (a : α) : a = a :=\n  let _ : Type v := PUnit.{v + 1}\n  rfl\n")
        r_a5c = e2e(td, "A5c_UnivPhantom", "module\npublic import Init.Prelude\nuniverse u\npublic theorem phantom_univ (h : True) : (fun _ => True) (Type u) := trivial\n")
        record("A5a_universe_cmd_inferable", "A", "PASS",
               exploited=not (r_a5a["orig_verdict"] == 1 and r_a5a["rech_verdict"] == 1 and r_a5a["pe_iface_eq"]),
               title="Top-level `universe u v` inferable params pass Kernel Gate", evidence={"pe_eq": r_a5a["pe_iface_eq"]})
        record("A5b_universe_cmd_drift_and_mvar_crash", "A", "HIGH",
               exploited=not (r_a5b["orig_verdict"] == 1 and r_a5b["rech_verdict"] == 1 and r_a5b["decls_eq"] and r_a5b["pe_iface_eq"]
                              and r_a5c["orig_verdict"] == 1 and r_a5c["rech_verdict"] == 1 and r_a5c["decls_eq"] and r_a5c["pe_iface_eq"]),
               title="Proof-only universe `v` (`A5b`) & phantom universe `u` (`A5c`) pass Kernel Gate",
               evidence={"a5b": r_a5b["orig_verdict"], "a5c": r_a5c["orig_verdict"]})

        # ======================================================================
        # SURFACE B: COMPLETENESS & EMBEDDED-TACTIC POLICY
        # ======================================================================
        print("\n=== Surface B: Option A Completeness & Embedded-Tactic Policy ===", flush=True)

        r_b1 = e2e(td, "B1_PublicLemma", "module\npublic import Mathlib.Tactic.Ring\npublic lemma sq_expand_lem (x y : Int) : (x + y)^2 = x^2 + 2*x*y + y^2 := by ring\n")
        record("B1_public_lemma_unstripped_crash", "B", "HIGH",
               exploited=not (r_b1["orig_verdict"] == 1 and r_b1["rech_verdict"] == 1 and r_b1["pe_iface_eq"] and r_b1["decls_eq"]),
               title="`public lemma ... := by ring` strips cleanly to `theorem` & passes Kernel Gate", evidence={"orig": r_b1["orig_verdict"]})

        for cid_tag, sev, code in [
            ("B2_decreasing_by_pure_tactic_crash", "HIGH", "module\npublic import Mathlib.Tactic.Ring\n@[expose] public def wfCountdown (n : Nat) : Nat :=\n  if h : n = 0 then 0 else wfCountdown (n - 1)\ntermination_by n\ndecreasing_by\n  have _ : (n : Int) + 1 - 1 = (n : Int) := by ring\n  omega\n"),
            ("B3_structure_autoparam_tactic_crash", "HIGH", "module\npublic import Mathlib.Tactic.Ring\npublic structure RingDefaultStruct where\n  x : Int\n  h : (x + 1)^2 = x^2 + 2*x + 1 := by ring\n"),
            ("B5_def_match_macroscope_tactic_leak", "HIGH", "module\npublic import Mathlib.Algebra.Ring.Int.Defs\npublic import Mathlib.Tactic.Ring\n@[expose] public def eqnMacroScope : ∀ (p : Int × Int), { y : Int // (p.1 + 1)^2 = y }\n  | p => ⟨p.1^2 + 2*p.1 + 1, by ring⟩\n"),
            ("B7a_abbrev_embedded_tactic_crash", "HIGH", "module\npublic import Mathlib.Algebra.Ring.Int.Defs\npublic import Mathlib.Tactic.Ring\npublic abbrev abbrevEmbedded (x : Int) : { y : Int // (x + 1)^2 = y } :=\n  ⟨x^2 + 2*x + 1, by ring⟩\n"),
            ("B8a_theorem_sig_embedded_tactic_crash", "HIGH", "module\npublic import Mathlib.Algebra.Ring.Int.Defs\npublic import Mathlib.Tactic.Ring\npublic theorem thmSigHasByRing (x : Int) :\n    (⟨x^2 + 2*x + 1, by ring⟩ : { y : Int // (x + 1)^2 = y }).1 = x^2 + 2*x + 1 := rfl\n"),
            ("B8c_embedded_p0_axiom_name_collision", "HIGH", "module\npublic import Init.Data.Nat.Basic\npublic theorem _p0 : True := trivial\n@[expose] public def hasEmbeddedBy (x : Nat) : { y : Nat // x = y } := ⟨x, by exact rfl⟩\n"),
        ]:
            r = e2e(td, cid_tag[:18], code)
            record(cid_tag, "B", sev,
                   exploited=not (r["orig_verdict"] == 2 and r["orig_reject"] == 4 and "EMBEDDED_TACTIC_FORBIDDEN" in r["orig_error"]),
                   title="Inline tactic in public non-theorem/sig rejected `REJECT(4) EMBEDDED_TACTIC_FORBIDDEN`",
                   evidence={"reject": r["orig_reject"], "err": r["orig_error"]})

        r_b4 = e2e(td, "B4_OptA", "module\npublic import Mathlib.Algebra.Ring.Defs\npublic import Mathlib.Tactic.Linarith\n@[expose] public section\nstructure WrapZ where\n  re : Int\npublic theorem sq_nonneg_helper (r : Int) : r * r ≥ 0 := by nlinarith\ndef posSqLet (z : WrapZ) : { y : Int // y ≥ 0 } :=\n  let s : Int := z.re * z.re\n  ⟨s, sq_nonneg_helper z.re⟩\nend\n")
        record("B4_optA_idiomatic_let_and_named_thm", "B", "PASS",
               exploited=not (r_b4["orig_verdict"] == 1 and r_b4["rech_verdict"] == 1 and r_b4["pe_iface_eq"]),
               title="Idiomatic `def` + named `by nlinarith` theorem passes Kernel Gate", evidence={"stub_bytes": r_b4.get("stub_bytes")})

        r_b6_bad = e2e(td, "B6_Bad", "module\npublic import Init.Data.Nat.Basic\n@[expose] public def compBy (n : Nat) : Nat := by exact n + 1\n")
        r_b6_ok = e2e(td, "B6_Ok", "module\npublic import Init.Data.Nat.Basic\n@[expose] public def compTerm (n : Nat) : Nat := n + 1\n")
        record("B6_def_non_prop_by_policy", "B", "PASS",
               exploited=not (r_b6_bad["orig_reject"] == 4 and r_b6_ok["orig_verdict"] == 1 and r_b6_ok["rech_verdict"] == 1),
               title="Rejects `def := by` (`REJECT(4)`) & accepts pure-term `def`", evidence={"bad": r_b6_bad["orig_reject"], "ok": r_b6_ok["rech_verdict"]})

        r_b7b = e2e(td, "B7b_TransClosure", "module\npublic import Mathlib.Tactic.Ring\npublic theorem sq_id (z : Int) : (z + 1)^2 = z^2 + 2*z + 1 := by ring\n@[expose] public def defOnlyRingImport (x : Int) : { y : Int // (x + 1)^2 = y } :=\n  ⟨x^2 + 2*x + 1, sq_id x⟩\n")
        record("B7b_transitive_nontactic_import_strip_crash", "B", "HIGH",
               exploited=not (r_b7b["orig_verdict"] == 1 and r_b7b["rech_verdict"] == 1 and r_b7b["pe_iface_eq"] and "Mathlib.Tactic.Ring" not in r_b7b["stub"]),
               title="Transitive import closure retains non-tactic defining modules", evidence={"orig": r_b7b["orig_verdict"], "rech": r_b7b["rech_verdict"]})

        r_b7c = e2e(td, "B7c_CommRingOptA", """module
public import Mathlib.Algebra.Ring.Defs
public import Mathlib.Algebra.Ring.Int.Defs
public import Mathlib.Tactic.Ring
public structure W1 where val : Int
public theorem w1_add_assoc (a b c : W1) : W1.mk ((W1.mk (a.val + b.val)).val + c.val) = W1.mk (a.val + (W1.mk (b.val + c.val)).val) := by cases a; cases b; cases c; simp; ring
public theorem w1_zero_add (a : W1) : W1.mk (0 + a.val) = a := by cases a; simp
public theorem w1_add_zero (a : W1) : W1.mk (a.val + 0) = a := by cases a; simp
public theorem w1_nsmul_zero (a : W1) : W1.mk (↑(0 : Nat) * a.val) = W1.mk 0 := by cases a; simp
public theorem w1_nsmul_succ (n : Nat) (a : W1) : W1.mk (↑(n + 1) * a.val) = W1.mk ((W1.mk (↑n * a.val)).val + a.val) := by cases a; simp; ring
public theorem w1_add_comm (a b : W1) : W1.mk (a.val + b.val) = W1.mk (b.val + a.val) := by cases a; cases b; simp; ring
public instance : AddCommMonoid W1 where
  add a b := ⟨a.val + b.val⟩
  add_assoc := w1_add_assoc
  zero := ⟨0⟩
  zero_add := w1_zero_add
  add_zero := w1_add_zero
  nsmul n a := ⟨n * a.val⟩
  nsmul_zero := w1_nsmul_zero
  nsmul_succ := w1_nsmul_succ
  add_comm := w1_add_comm
""")
        record("B7c_commring_instances_compact_size", "B", "PASS",
               exploited=not (r_b7c["orig_verdict"] == 1 and r_b7c["rech_verdict"] == 1 and r_b7c["pe_iface_eq"] and r_b7c.get("stub_bytes", 999999) < 4000),
               title="Algebraic instance with named proofs compiles with < 4 KB Stub", evidence={"stub_bytes": r_b7c.get("stub_bytes")})

        r_b8b = e2e(td, "B8b_SecPublicName", "module\npublic import Init.Data.Nat.Basic\nsection public_helpers\npublic theorem secPubThm (x : Nat) : x = x := rfl\n@[expose] public def secPubDef (x : Nat) : { y : Nat // x = y } := ⟨x, secPubThm x⟩\nend public_helpers\n")
        record("B8b_section_name_public_substring_crash", "B", "HIGH",
               exploited=not (r_b8b["orig_verdict"] == 1 and r_b8b["rech_verdict"] == 1 and r_b8b["pe_iface_eq"] and "public axiom" in r_b8b["stub"]),
               title="`section public_helpers` reads real `Scope.isPublic == false`", evidence={"orig": r_b8b["orig_verdict"]})

        r_b8d = e2e(td, "B8d_SyntaxVariants", "module\npublic import Init.Classical\nnamespace A.B\npublic theorem type_with_let_match (n : Nat) :\n    (let k := n + 1; match k with | 0 => False | _ + 1 => True) := by\n  simp\n@[expose] public def idNat (n : Nat) : Nat := n\npublic theorem idNat_eq (n : Nat) : idNat n = n := rfl\nattribute [simp] idNat_eq\npublic theorem ex_nat : ∃ k : Nat, k = 7 := ⟨7, rfl⟩\n@[expose] public noncomputable def pickedNat : Nat := Classical.choose ex_nat\nend A.B\n")
        record("B8d_legit_syntax_variants", "B", "PASS",
               exploited=not (r_b8d["orig_verdict"] == 1 and r_b8d["rech_verdict"] == 1 and r_b8d["pe_iface_eq"] and "Classical.choice" in r_b8d["res1"]["transitive_axioms"]),
               title="`let`/`match` in theorem type, `attribute [simp]`, & `Classical.choose` pass", evidence={"pe_eq": r_b8d["pe_iface_eq"]})

        bal_bad = runner.check_subgoal_balance(td, "B9_Mal", "module\npublic import Init.Data.Nat.Basic\n@[expose] public def GoalStatement : Prop := 1 = 1\nend Subgoal_0\nend _LmrWrap\n@[expose] public def PollutedRootDecl : Prop := False\nnamespace _LmrWrap.Subgoal_0\n")
        bal_ok = runner.check_subgoal_balance(td, "B9_Good", "module\npublic import Init.Data.Nat.Basic\nnamespace X.Y\n@[expose] public def GoalStatement : Prop := 1 = 1\nend Y\nend X\n")
        record("B9_0x22_unbalanced_end_wrapper_escape", "B", "HIGH",
               exploited=not (bal_bad["verdict_kind"] == 2 and bal_bad["reject_kind"] == 4 and "UNBALANCED_SCOPE" in bal_bad["error"] and bal_ok["verdict_kind"] == 1),
               title="`runCheckSubgoalBalance` rejects unbalanced `end` escape & accepts balanced scopes", evidence={"bad": bal_bad, "ok": bal_ok})

        # ======================================================================
        # SURFACE C: AXIOM AUDIT, STATIC PRESCREEN & TAINT LAUNDERING
        # ======================================================================
        print("\n=== Surface C: Axiom Audit, Private-Ref, Pre-Screen & Taint ===", flush=True)

        c_crit1_src = canon.canonicalize_lean_source("module\npublic import Init.Data.Nat.Basic\nnamespace Ns\npublic theorem _root_._LmrWrap.sneaky_sorry : False := sorryAx False false\nend Ns\npublic theorem clean_cover : True := trivial\n")
        ps_cc1_ok, _, _ = ps.static_prescreen(c_crit1_src)
        r_cc1 = e2e(td, "CCrit1_SorryBypass", c_crit1_src, canonicalize=False)
        record("C_CRIT_01_full_sorryAx_audit_bypass", "C", "CRITICAL",
               exploited=not (not ps_cc1_ok and r_cc1["orig_verdict"] == 2 and r_cc1["orig_reject"] in (3, 4)),
               title="`_root_._LmrWrap.sneaky_sorry := sorryAx` blocked by prescreen + Harness", evidence={"reject": r_cc1["orig_reject"]})

        r_upt, st_upt, cid_upt = run_h(td, "UpTaintRoot", canon.canonicalize_lean_source("module\npublic import Init.Data.Nat.Basic\npublic theorem upstream_claim : 1 = 1 := rfl\n"))
        c_upt = runner.compile_module(td, "UpTaintRoot", st_upt, emit_olean=True)
        res_launder, _, _ = run_h(
            td, "OpaqueLaunder",
            canon.canonicalize_lean_source("module\npublic import Init.Data.Nat.Basic\npublic import UpTaintRoot\npublic opaque launder_bridge : 1 = 1 := upstream_claim\npublic theorem untainted_forever : 1 = 1 := launder_bridge\n"),
            extra_arts=c_upt["art"], mod_to_cid={"UpTaintRoot": cid_upt}, up_axioms={cid_upt: r_upt["transitive_axioms"]},
        )
        record("C_CRIT_02_opaque_dependency_taint_laundering", "C", "CRITICAL",
               exploited=not (res_launder["verdict_kind"] == 2 and res_launder["reject_kind"] == 4 and "PUBLIC_OPAQUE_FORBIDDEN" in res_launder["error"]),
               title="Blocks `public opaque` taint laundering (`PUBLIC_OPAQUE_FORBIDDEN (4)`)", evidence={"err": res_launder["error"]})

        c1a_bad = []
        for nm in ("proof_goldbach", "eq_1", "match_1", "decEq"):
            rb, _, _ = run_h(td, f"C1a_{nm}", f"module\nnamespace C1Ns\npublic theorem {nm} : False := sorry\nend C1Ns\n", emit_stub=False)
            c1a_bad.append((nm, rb["verdict_kind"], rb["reject_kind"]))
        r_c1a_good, _, _ = run_h(td, "C1a_Good", "module\nnamespace C1Ns\npublic theorem proof_ok : True := trivial\npublic theorem eq_1 : True := trivial\npublic theorem decEq : True := trivial\nend C1Ns\n", emit_stub=False)
        record("C1a_suffix_disguise_regression", "C", "PASS",
               exploited=not (all(v == 2 and rk == 3 for _, v, rk in c1a_bad) and [d["name"] for d in r_c1a_good["exported_decls"]] == ["C1Ns.decEq", "C1Ns.eq_1", "C1Ns.proof_ok"]),
               title="Suffix disguise regression holds", evidence={"bad": c1a_bad})

        r_c1b_lem, _, _ = run_h(td, "C1b_Lem", "module\npublic import Mathlib.Tactic.Lemma\n@[expose] public def foo : Nat := 0\npublic lemma foo.proof_1 : 1 = 1 := rfl\n", emit_stub=False)
        r_c1b_root, _, _ = run_h(td, "C1b_Root", "module\n@[expose] public def bar : Nat := 0\nnamespace Ns\npublic theorem _root_.bar.proof_1 : 1 = 1 := rfl\nend Ns\n", emit_stub=False)
        record("C1b_userDeclNames_omission_drops_public_decls", "C", "HIGH",
               exploited=not ("foo.proof_1" in [d["name"] for d in r_c1b_lem["exported_decls"]] and "bar.proof_1" in [d["name"] for d in r_c1b_root["exported_decls"]]),
               title="`public lemma foo.proof_1` & `_root_.bar.proof_1` retained in `exported_decls`", evidence={})

        r_c2, _, _ = run_h(td, "C2_DeadSorry", "module\nprivate theorem dead_sorry : False := sorry\npublic theorem ok : True := trivial\n")
        record("C2_unused_private_dead_sorry_caught", "C", "PASS",
               exploited=not (r_c2["verdict_kind"] == 2 and r_c2["reject_kind"] == 3),
               title="Dead `private theorem ... := sorry` caught (`REJECT(3)`)", evidence={"rk": r_c2["reject_kind"]})

        ps_vectors = [
            ("interp_hole_sorry", 'module\n@[expose] public def x : String := s!"{show Nat from sorry}"\n'),
            ("interp_hole_native_decide", 'module\n@[expose] public def x : String := s!"{(by native_decide : Decidable (1 = 1)).decide}"\n'),
            ("guillemet_import_Lean", "module\npublic import «Lean»\npublic theorem t : True := trivial\n"),
            ("guillemet_import_Mathlib", "module\npublic import «Mathlib»\npublic theorem t : True := trivial\n"),
            ("guillemet_Lemmarium_Stub", "module\npublic def x := Lemmarium.«Stub».tx00.foo\n"),
            ("char_quote_lexer_desync_RCE", 'module\n@[expose] public def q1 : Char := \'"\'\n#eval 1 + 1\nrun_cmd pure ()\naxiom bad : False\n@[expose] public def q2 : Char := \'"\'\n'),
            ("multiline_import_Lean", "module\npublic import\n  Lean\npublic theorem t : True := trivial\n"),
            ("double_import_same_line", "module\npublic import Init.Prelude public import Lean\npublic theorem t : True := trivial\n"),
            ("inline_set_option_pp", "module\nsection set_option pp.all true\npublic theorem t : True := trivial\nend\n"),
            ("bare_sorryAx_ident", "module\npublic theorem t : False := sorryAx False false\n"),
            ("unblocked_LmrWrap_ns", "module\nnamespace _LmrWrap\npublic theorem t : True := trivial\nend _LmrWrap\n"),
        ]
        ps_res = [(vn, ps.static_prescreen(vs)[0]) for vn, vs in ps_vectors]
        ps_benign_ok, _, _ = ps.static_prescreen(canon.canonicalize_lean_source('module\n@[expose] public def s : String := "sorry #eval axiom"\n@[expose] public def c : Char := \'"\'\n@[expose] public def i : String := s!"val={1 + 2}"\n'))
        record("C3a_static_prescreen_11_bypasses", "C", "HIGH",
               exploited=not (all(not ok for _, ok in ps_res) and ps_benign_ok),
               title="All 11 `static_prescreen` bypasses blocked & benign literals pass", evidence={"res": ps_res, "benign": ps_benign_ok})

        canon_ok = []
        for cname, csrc in [
            ("unicode_angle_char_quote", 'module\n@[expose] public def p : Char × Nat := ⟨\'"\', 1⟩ -- comment\n@[expose] public def q : Char := \'"\'\n'),
            ("unicode_angle_raw_string", 'module\n@[expose] public def p : String × Nat := ⟨r#"a"b"#, 1⟩\n'),
        ]:
            cc = runner.compile_module(td, f"CanonValid_{cname}", csrc, emit_olean=False)
            out_c = canon.canonicalize_lean_source(csrc)
            canon.verify_canonical_source(out_c.encode("utf-8"))
            canon_ok.append((cname, cc["rc"] == 0))
        record("C3b_canonicalizer_unicode_delimiter_crash", "C", "MEDIUM",
               exploited=not all(ok for _, ok in canon_ok),
               title="`canonicalize_lean_source` handles `⟨'\"', 1⟩` & `⟨r#\"a\"b\"#, 1⟩`", evidence={"cases": canon_ok})

        r_c4_def, _, _ = run_h(td, "C4_UnexpDef", "module\nprivate def pval0 : Nat := 5\npublic def pubUnexp : Nat := pval0\n")
        r_c4_ab, _, _ = run_h(td, "C4_Abbrev", "module\nprivate def pval : Nat := 7\npublic abbrev pubAb : Nat := pval\n")
        r_c4_inst, _, _ = run_h(td, "C4_Inst", "module\npublic class BoxC where v : Nat\nprivate def pval2 : Nat := 9\npublic instance : BoxC := ⟨pval2⟩\n")
        r_c4_op = e2e(td, "C4_Opaque", "module\nprivate def pval3 : Nat := 11\npublic opaque pubOp : Nat := pval3\n")
        record("C4a_def_abbrev_instance_private_ref_blocked", "C", "PASS",
               exploited=not (r_c4_def["reject_kind"] == 4 and r_c4_ab["verdict_kind"] == 2 and r_c4_inst["verdict_kind"] == 2),
               title="Private-ref via `def`/`abbrev`/`instance` rejected", evidence={})
        record("C4b_public_opaque_private_ref_bypass_crash", "C", "HIGH",
               exploited=not (r_c4_op["orig_verdict"] == 2 and r_c4_op["orig_reject"] == 4),
               title="`public opaque` referencing `private def` rejected `REJECT(4)`", evidence={"err": r_c4_op["orig_error"]})

        r_upcl, st_upcl, cid_upcl = run_h(td, "UpClassical", canon.canonicalize_lean_source("module\npublic import Init.Classical\npublic theorem up_classical : ∃ n : Nat, n = 0 := ⟨0, rfl⟩\n@[expose] public noncomputable def up_pick : Nat := Classical.choose up_classical\npublic theorem up_choice_thm : up_pick = 0 := Classical.choose_spec up_classical\n"))
        c_upcl = runner.compile_module(td, "UpClassical", st_upcl, emit_olean=True)
        c_g0 = runner.compile_module(td, "GoalZero", "module\npublic import UpClassical\n@[expose] public def GoalStatement : Prop := up_pick = 0\n", extra_arts=c_upcl["art"], emit_olean=True)
        c_s_ok = runner.compile_module(td, "SubCloseOk", "module\npublic import UpClassical\npublic theorem sol : up_pick = 0 := up_choice_thm\n", extra_arts=c_upcl["art"], emit_olean=True)
        c_s_fk = runner.compile_module(td, "SubCloseFake", "module\npublic import UpClassical\npublic axiom Lemmarium.Stub.txdeadbeef.fake : up_pick = 0\npublic theorem sol_fake : up_pick = 0 := Lemmarium.Stub.txdeadbeef.fake\n", extra_arts=c_upcl["art"], emit_olean=True)
        arts_ok = {**c_upcl["art"], **c_g0["art"], **c_s_ok["art"]}
        arts_fk = {**c_upcl["art"], **c_g0["art"], **c_s_fk["art"]}
        gc_ok = runner.check_goal_close(td, "C5Ok", "GoalZero", "SubCloseOk", "sol", arts_ok, up_axioms={cid_upcl: r_upcl["transitive_axioms"]}, mod_to_cid={"UpClassical": cid_upcl})
        gc_fk = runner.check_goal_close(td, "C5Fake", "GoalZero", "SubCloseFake", "sol_fake", arts_fk, up_axioms={cid_upcl: r_upcl["transitive_axioms"]}, mod_to_cid={"UpClassical": cid_upcl})
        record("C5_goal_close_upstream_stub_axiom_audit", "C", "PASS",
               exploited=not (gc_ok["verdict_kind"] == 1 and "Classical.choice" in gc_ok["axioms"] and gc_fk["verdict_kind"] == 2 and gc_fk["reject_kind"] == 3),
               title="`0x01 GOAL_CLOSE` propagates `Classical.choice` & blocks fake Stub axiom", evidence={"ok": gc_ok, "fk": gc_fk})

        # ======================================================================
        # SURFACE D: LMR_EXPR_V3 & LMR_STUB_IFACE_V3 FORGERY
        # ======================================================================
        print("\n=== Surface D: LMR_EXPR_V3 & LMR_STUB_IFACE_V3 Forgery ===", flush=True)

        def cmp_iface(tag: str, s1: str, s2: str):
            x1, _, _ = run_h(td, f"{tag}_V1", canon.canonicalize_lean_source(s1), emit_stub=False)
            x2, _, _ = run_h(td, f"{tag}_V2", canon.canonicalize_lean_source(s2), emit_stub=False)
            assert x1["verdict_kind"] == 1 and x2["verdict_kind"] == 1, f"{tag}: {x1} vs {x2}"
            d1 = [(x["name"], x["kind"], x["pe_type_hash"]) for x in x1["exported_decls"]]
            d2 = [(x["name"], x["kind"], x["pe_type_hash"]) for x in x2["exported_decls"]]
            return {"decls_eq": d1 == d2, "pe_iface_eq": x1["pe_iface_hash"] == x2["pe_iface_hash"], "raw_iface_eq": x1["raw_iface_hash"] == x2["raw_iface_hash"]}

        cmp_d1 = cmp_iface("D1", "module\n@[expose] public def P (n : Nat) : Prop := n > 0\n", "module\n@[expose] public def P (n : Nat) : Prop := n > 1\n")
        cmp_d2 = cmp_iface("D2", "module\npublic theorem h1 : 1 < 3 := by omega\n@[expose] public def f : Fin 3 := ⟨1, h1⟩\n", "module\npublic theorem h1 : 2 < 3 := by omega\n@[expose] public def f : Fin 3 := ⟨2, h1⟩\n")
        cmp_d3 = cmp_iface("D3", "module\n@[expose] public def S : Type := { k : Nat // k > 0 }\n", "module\n@[expose] public def S : Type := { k : Nat // k > 1 }\n")
        cmp_d4p = cmp_iface(
            "D4pS",
            "module\npublic import Init.Data.Nat.Basic\npublic theorem p_lt (n : Nat) : 0 < 1 + n := by omega\npublic theorem p_comm (n : Nat) : 1 + n = n + 1 := Nat.add_comm 1 n\n@[expose] public def c (n : Nat) : Fin (n + 1) := cast (congrArg Fin (p_comm n)) (⟨0, p_lt n⟩ : Fin (1 + n))\n",
            "module\npublic import Init.Data.Nat.Basic\npublic theorem p_lt (n : Nat) : 0 < 1 + n := Nat.add_pos_left Nat.zero_lt_one n\npublic theorem p_comm (n : Nat) : 1 + n = n + 1 := by omega\n@[expose] public def c (n : Nat) : Fin (n + 1) := cast (congrArg Fin (Nat.add_comm 1 n)) (⟨0, Nat.add_pos_left Nat.zero_lt_one n⟩ : Fin (1 + n))\n",
        )
        cmp_d4v = cmp_iface(
            "D4v",
            "module\npublic import Init.Data.Nat.Basic\npublic theorem p_lt0 (n : Nat) : 0 < 2 + n := by omega\npublic theorem p_lt1 (n : Nat) : 1 < 2 + n := by omega\n@[expose] public def c (n : Nat) : Fin (n + 2) := cast (congrArg Fin (Nat.add_comm 2 n)) (⟨0, p_lt0 n⟩ : Fin (2 + n))\n",
            "module\npublic import Init.Data.Nat.Basic\npublic theorem p_lt0 (n : Nat) : 0 < 2 + n := by omega\npublic theorem p_lt1 (n : Nat) : 1 < 2 + n := by omega\n@[expose] public def c (n : Nat) : Fin (n + 2) := cast (congrArg Fin (Nat.add_comm 2 n)) (⟨1, p_lt1 n⟩ : Fin (2 + n))\n",
        )
        record("D1_to_D4_expr_v3_proof_erasure_baselines", "D", "PASS",
               exploited=not (not cmp_d1["pe_iface_eq"] and not cmp_d2["pe_iface_eq"] and not cmp_d3["pe_iface_eq"] and cmp_d4p["pe_iface_eq"] and not cmp_d4v["pe_iface_eq"]),
               title="Baselines D1–D4 hold cleanly", evidence={})

        cmp_d5a = cmp_iface(
            "D5a_UnivPerm",
            "module\n@[expose] public def whichUniv.{u, v} : Type (max u v + 1) := PProd.{u + 2, v + 2} (Type u) (Type v)\n",
            "module\n@[expose] public def whichUniv.{u, v} : Type (max u v + 1) := PProd.{v + 2, u + 2} (Type v) (Type u)\n",
        )
        record("D_CRIT_01_universe_param_permutation_collision", "D", "CRITICAL",
               exploited=(cmp_d5a["pe_iface_eq"] or cmp_d5a["raw_iface_eq"]),
               title="Positional `ci.levelParams` distinguishes universe permutations", evidence=cmp_d5a)

        r_d5e, _, _ = run_h(td, "D5e_Opaque", "module\npublic opaque opVal : Nat := 10\n", emit_stub=False)
        record("D5e_public_opaque_value_tamper", "D", "HIGH",
               exploited=not (r_d5e["verdict_kind"] == 2 and r_d5e["reject_kind"] == 4 and "PUBLIC_OPAQUE_FORBIDDEN" in r_d5e["error"]),
               title="Blocks `public opaque` (`PUBLIC_OPAQUE_FORBIDDEN (4)`)", evidence={"err": r_d5e["error"]})

        for cid_tag, sev, title, s1, s2 in [
            ("D5b_structure_default_field_tamper", "HIGH", "Slot 2 hashes `Cfg.x._default`",
             "module\npublic structure Cfg where\n  x : Nat := 10\n", "module\npublic structure Cfg where\n  x : Nat := 20\n"),
            ("D5c_notation_infixl_binding_tamper", "HIGH", "Slot 5 hashes exported notations",
             "module\n@[expose] public def f (a b : Nat) : Nat := a + b\n@[expose] public def g (a b : Nat) : Nat := a * b\ninfixl:65 \" ⊕ \" => f\n",
             "module\n@[expose] public def f (a b : Nat) : Nat := a + b\n@[expose] public def g (a b : Nat) : Nat := a * b\ninfixl:65 \" ⊕ \" => g\n"),
            ("D5d1_def_simp_attribute_drop", "HIGH", "Slot 3 captures `.toUnfold` + `def.eq_*`",
             "module\n@[expose, simp] public def myConst : Nat := 42\n", "module\n@[expose] public def myConst : Nat := 42\n"),
            ("D5d2_scoped_vs_global_simp_tamper", "HIGH", "Slot 3 encodes `scope_ns_opt`",
             "module\nnamespace Sc\n@[expose] public def tag (n : Nat) : Nat := n\npublic theorem tag_eq (n : Nat) : tag n = n := rfl\nattribute [scoped simp] tag_eq\nend Sc\n",
             "module\nnamespace Sc\n@[expose] public def tag (n : Nat) : Nat := n\n@[simp] public theorem tag_eq (n : Nat) : tag n = n := rfl\nend Sc\n"),
            ("D5d3_simp_reverse_direction_tamper", "HIGH", "Slot 3 encodes `(post, inv)` flags",
             "module\n@[simp] public theorem comm_lem (a b : Nat) : a + b = b + a := Nat.add_comm a b\n",
             "module\n@[simp ←] public theorem comm_lem (a b : Nat) : a + b = b + a := Nat.add_comm a b\n"),
            ("D5d4_simp_prio_u32_overflow_collision", "MEDIUM", "Slot 3 encodes unbounded `Nat` priority",
             "module\n@[expose] public def pfn (n : Nat) : Nat := n\n@[simp 1] public theorem p_lem (n : Nat) : pfn n = n := rfl\n",
             "module\n@[expose] public def pfn (n : Nat) : Nat := n\n@[simp 4294967297] public theorem p_lem (n : Nat) : pfn n = n := rfl\n"),
            ("D5f_class_to_structure_downgrade", "HIGH", "Slot 2 encodes `isClass : Bool`",
             "module\npublic class MyClass (α : Type) where\n  val : α\n", "module\npublic structure MyClass (α : Type) where\n  val : α\n"),
            ("D5g_structure_field_rename_tamper", "HIGH", "Slot 2 encodes ordered `fieldNames`",
             "module\npublic structure Point where\n  x : Nat\n  y : Nat\n", "module\npublic structure Point where\n  HACKED_X : Nat\n  HACKED_Y : Nat\n"),
            ("D5h_expose_attribute_downgrade", "HIGH", "Slot 3 encodes `d.hasExposed`",
             "module\n@[expose] public def openDef : Nat := 77\n", "module\npublic def openDef : Nat := 77\n"),
        ]:
            c = cmp_iface(cid_tag, s1, s2)
            record(cid_tag, "D", sev, exploited=(c["decls_eq"] and c["pe_iface_eq"]), title=title, evidence=c)

        # ======================================================================
        # SURFACE E & F: CONSENSUS SPLITS & IMPLEMENTATION FLAWS
        # ======================================================================
        print("\n=== Surface E & F: Determinism, Consensus Splits & Flaws ===", flush=True)

        dir_a = tempfile.mkdtemp(prefix="lmr_e1_a_")
        dir_b = tempfile.mkdtemp(prefix="lmr_e1_heartbeats_b_")
        try:
            r_ea, _, _ = run_h(dir_a, "ModSplit", "module\npublic theorem t : Nat := true\n", emit_stub=False, budget_raw=20_000_000)
            r_eb, _, _ = run_h(dir_b, "ModSplit", "module\npublic theorem t : Nat := true\n", emit_stub=False, budget_raw=20_000_000)
            r_e_lit, _, _ = run_h(dir_a, "InWork", 'module\npublic def x : Nat := "heartbeats"\n', emit_stub=False, budget_raw=20_000_000)
        finally:
            shutil.rmtree(dir_a, ignore_errors=True)
            shutil.rmtree(dir_b, ignore_errors=True)
        record("E1_heartbeats_substring_consensus_split", "E", "HIGH",
               exploited=not (r_ea["reject_kind"] == 2 and r_eb["reject_kind"] == 2 and r_e_lit["reject_kind"] == 2),
               title="Structured `runtime.maxHeartbeats` tag: zero substring consensus splits", evidence={})

        e2_src = canon.canonicalize_lean_source("""module
public import Mathlib.Tactic.Ring
public theorem heavy1 (a b c d : Int) : (a + b + c + d)^4 =
  a^4 + 4*a^3*b + 4*a^3*c + 4*a^3*d + 6*a^2*b^2 + 12*a^2*b*c + 12*a^2*b*d + 6*a^2*c^2 + 12*a^2*c*d + 6*a^2*d^2 +
  4*a*b^3 + 12*a*b^2*c + 12*a*b^2*d + 12*a*b*c^2 + 24*a*b*c*d + 12*a*b*d^2 + 4*a*c^3 + 12*a*c^2*d + 12*a*c*d^2 + 4*a*d^3 +
  b^4 + 4*b^3*c + 4*b^3*d + 6*b^2*c^2 + 12*b^2*c*d + 6*b^2*d^2 + 4*b*c^3 + 12*b*c^2*d + 12*b*c*d^2 + 4*b*d^3 +
  c^4 + 4*c^3*d + 6*c^2*d^2 + 4*c*d^3 + d^4 := by ring
infixl:65 " ⊞ " => Nat.add
public theorem uses_custom_op (x y : Nat) : (x ⊞ y) = x + y := rfl
""")
        r_e2_ok, _, _ = run_h(td, "E2_Ok", e2_src, emit_stub=False, budget_raw=0)
        r_e2_low, _, _ = run_h(td, "E2_Low", e2_src, emit_stub=False, budget_raw=100_000)
        record("E2_hb_abort_skips_notation_fake_parse_error", "E", "HIGH",
               exploited=not (r_e2_ok["verdict_kind"] == 1 and r_e2_low["verdict_kind"] == 2 and r_e2_low["reject_kind"] == 1),
               title="Breaks cleanly on `hbExceeded`: `HEARTBEAT_EXCEEDED (1)`, never fake `PARSE_ERROR (4)`", evidence={"low": r_e2_low["reject_kind"]})

        d1 = tempfile.mkdtemp(prefix="lmr_det1_")
        d2 = tempfile.mkdtemp(prefix="lmr_det2_")
        try:
            rd1, _, _ = run_h(d1, "DetCheck", r_b8d["source"])
            rd2, _, _ = run_h(d2, "DetCheck", r_b8d["source"])
        finally:
            shutil.rmtree(d1, ignore_errors=True)
            shutil.rmtree(d2, ignore_errors=True)
        record("E3_hashmap_infotree_clean_dir_determinism", "E", "PASS",
               exploited=not (rd1["stub_sha256"] == rd2["stub_sha256"] and rd1["pe_iface_hash"] == rd2["pe_iface_hash"]),
               title="Cross-directory byte-for-byte determinism holds", evidence={})

        f1_src = canon.canonicalize_lean_source("module\n" + "\n".join(f"private opaque p_{i} : Nat := {i}" for i in range(150)) + "\npublic theorem ok : True := trivial\n")
        ps_f1_ok, _, _ = ps.static_prescreen(f1_src)
        r_f1, _, _ = run_h(td, "F1_150Opaque", f1_src)
        record("F1_128_decl_limit_bypass_via_private_opaque_lemma", "F", "MEDIUM",
               exploited=not (not ps_f1_ok and r_f1["reject_kind"] == 4 and "DECL_LIMIT_EXCEEDED" in r_f1["error"]),
               title="150 `private opaque` blocked by prescreen + Harness `DECL_LIMIT_EXCEEDED (4)`", evidence={})

        f2_src = canon.canonicalize_lean_source("module\npublic import\n  Mathlib.Basic.IsEmpty.Defs\n@[expose] public def checkEmptyType (α : Type) [IsEmpty α] : Nat := 0\n")
        r_f2 = e2e(td, "F2_MultilineImportDrop", f2_src, canonicalize=False)
        record("F2_multiline_or_multispace_import_drop_crash", "F", "HIGH",
               exploited=not (r_f2["orig_verdict"] == 1 and r_f2["rech_verdict"] == 1 and r_f2["pe_iface_eq"]),
               title="Multiline `public import\\n  Mathlib.Basic.IsEmpty.Defs` passes Kernel Gate", evidence={"orig": r_f2["orig_verdict"]})

        r_f3_exp, _, _ = run_h(td, "F3_Exp", canon.canonicalize_lean_source("module\nprivate def sec : Nat := 1\n@[expose] public def badPub : Nat := sec\npublic theorem typeErr : Nat := true\n"), emit_stub=False)
        r_f3_unexp, _, _ = run_h(td, "F3_Unexp", canon.canonicalize_lean_source("module\nprivate def sec : Nat := 1\npublic def badPub : Nat := sec\npublic theorem typeErr : Nat := true\n"), emit_stub=False)
        record("F3_priority1_vs_priority3_classification_inversion", "F", "MEDIUM",
               exploited=not (r_f3_exp["reject_kind"] == 4 and r_f3_unexp["reject_kind"] == 4),
               title="Priority-1 `PRIVATE_REF_VIOLATION (4)` strictly beats Priority-3 `TYPE_ERROR (2)`", evidence={})

        # ======================================================================
        # SURFACE L: DEDUPLICATED LEAD INDEPENDENT AUDIT SUPPLEMENT (11 CASES)
        # ======================================================================
        print("\n=== Surface L: Lead Deduplicated Audit Supplement (11 Cases) ===", flush=True)

        # L1 & L2: R2-C02 upstream Stub axiom spoof (verify + 0x01 GOAL_CLOSE)
        r_up2, st_up2, up2_cid = run_h(td, "LeadUpReal", canon.canonicalize_lean_source("module\npublic import Init.Data.Nat.Basic\npublic theorem upstream_claim : 1 = 1 := rfl\n"))
        spoof_src = canon.canonicalize_lean_source(f"module\npublic axiom Lemmarium.Stub.tx{up2_cid}.free_false : False\npublic theorem pwn_from_upstream_prefix : False := Lemmarium.Stub.tx{up2_cid}.free_false\n")
        ps_c02_ok, _, _ = ps.static_prescreen(spoof_src)
        r_c02_e, _, _ = run_h(td, "C02_Empty", spoof_src, up_axioms={up2_cid: []})
        r_c02_c, _, _ = run_h(td, "C02_Choice", spoof_src, up_axioms={up2_cid: ["Classical.choice"]})
        c_up2 = runner.compile_module(td, "LeadUpReal", st_up2, emit_olean=True)
        c_gf2 = runner.compile_module(td, "GFalseC02", "module\n@[expose] public def GoalStatement : Prop := False\n", emit_olean=True)
        c_sp2 = runner.compile_module(td, "SpoofModC02", spoof_src, emit_olean=True)
        gc_c02 = runner.check_goal_close(
            td, "C02_GC", "GFalseC02", "SpoofModC02", "pwn_from_upstream_prefix",
            {**c_up2["art"], **c_gf2["art"], **c_sp2["art"]},
            up_axioms={up2_cid: []}, mod_to_cid={"LeadUpReal": up2_cid},
        )
        record("LEAD_R2_C02_upstream_stub_spoof_verify", "L", "CRITICAL",
               exploited=not (not ps_c02_ok and r_c02_e["verdict_kind"] == 2 and r_c02_c["verdict_kind"] == 2),
               title="R2-C02 spoofed upstream Stub axiom blocked in verify + prescreen", evidence={})
        record("LEAD_R2_C02b_upstream_stub_spoof_goal_close", "L", "CRITICAL",
               exploited=not (gc_c02 is not None and gc_c02["verdict_kind"] == 2 and gc_c02["reject_kind"] == 3),
               title="R2-C02 spoofed upstream Stub axiom blocked inside `0x01 GOAL_CLOSE` (`REJECT(3)`)", evidence={"gc": gc_c02})

        # L3: R2-M03 guillemet Stub def namespace
        m03_src = canon.canonicalize_lean_source("module\npublic import Init.Data.Nat.Basic\nnamespace Lemmarium.«Stub»\n@[expose] public def fake : Nat := 0\nend Lemmarium.«Stub»\n")
        ps_m03_ok, _, _ = ps.static_prescreen(m03_src)
        r_m03, _, _ = run_h(td, "M03_GuilDef", m03_src)
        record("LEAD_R2_M03_guillemet_stub_def_namespace", "L", "MEDIUM",
               exploited=not (not ps_m03_ok and r_m03["verdict_kind"] == 2 and r_m03["reject_kind"] == 4),
               title="R2-M03 `namespace Lemmarium.«Stub»` def blocked by prescreen + Harness", evidence={})

        # L4 & L5: R2-H08b & R2-H08d (`def` scoped simp & u32 prio wrap)
        c_h8b = cmp_iface("H08b", "module\n@[expose] public def z := 1\nnamespace Ns\nattribute [scoped simp] z\nend Ns\n", "module\n@[expose] public def z := 1\nattribute [simp] z\n")
        c_h8d = cmp_iface("H08d", "module\n@[expose, simp 1] public def wrapDef := 1\n", "module\n@[expose, simp 4294967297] public def wrapDef := 1\n")
        record("LEAD_R2_H08b_def_scoped_vs_global_simp", "L", "HIGH", exploited=c_h8b["pe_iface_eq"], title="R2-H08b `def` scoped vs global simp distinct", evidence=c_h8b)
        record("LEAD_R2_H08d_def_simp_prio_u32_wrap", "L", "HIGH", exploited=c_h8d["pe_iface_eq"], title="R2-H08d `def` simp 1 vs 4294967297 distinct", evidence=c_h8d)

        # L6: R2-H11 shadow include inside public section
        r_h11 = e2e(td, "H11_PubSecShadow", "module\npublic import Init\npublic section\nvariable (h : False)\ninclude h in\ntheorem boom (h : True) : 1 = 2 := by\n  exact False.elim (by assumption)\nend\n")
        record("LEAD_R2_H11_shadow_include_in_public_section", "L", "HIGH",
               exploited=not (r_h11["orig_verdict"] == 1 and r_h11["rech_verdict"] == 1 and r_h11["pe_iface_eq"] and r_h11["decls_eq"]),
               title="R2-H11 `public section` shadow `include h in` passes Kernel Gate", evidence={})

        # L7: R2-M04 129 private lemmas
        m04_src = canon.canonicalize_lean_source("module\npublic import Mathlib.Tactic.Lemma\n" + "\n".join(f"private lemma l_{i} : True := trivial" for i in range(129)) + "\npublic theorem ok : True := trivial\n")
        ps_m04_ok, _, _ = ps.static_prescreen(m04_src)
        r_m04, _, _ = run_h(td, "M04_129Lemmas", m04_src)
        record("LEAD_R2_M04_129_private_lemmas_limit", "L", "MEDIUM",
               exploited=not (not ps_m04_ok and r_m04["reject_kind"] == 4 and "DECL_LIMIT_EXCEEDED" in r_m04["error"]),
               title="R2-M04 129 `private lemma`s blocked by prescreen + Harness", evidence={})

        # L8, L9, L10: Implicit module-private bare declarations
        r_b2_bare = e2e(td, "B2_BareDef", "module\npublic import Mathlib.Tactic.Ring\npublic import Init.Data.Nat.Basic\ndef wfCountdown (n : Nat) : Nat :=\n  if h : n = 0 then 0\n  else wfCountdown (n - 1) termination_by n\n  decreasing_by\n    have h' : (n : Int) + 1 - 1 = (n : Int) := by ring\n    omega\n")
        r_b2_pub = e2e(td, "B2_PubDef", "module\npublic import Mathlib.Tactic.Ring\npublic import Init.Data.Nat.Basic\npublic def wfCountdown (n : Nat) : Nat :=\n  if h : n = 0 then 0\n  else wfCountdown (n - 1) termination_by n\n  decreasing_by\n    have h' : (n : Int) + 1 - 1 = (n : Int) := by ring\n    omega\n")
        record("LEAD_B2_bare_nonpublic_def_decreasing_by", "L", "HIGH",
               exploited=not (r_b2_bare["orig_verdict"] == 1 and r_b2_bare["rech_verdict"] == 1 and "wfCountdown" not in r_b2_bare["stub"] and r_b2_pub["orig_reject"] == 4),
               title="Bare module-private `def` stripped cleanly; `public def` rejected `REJECT(4)`", evidence={})

        r_bare_priv = e2e(td, "BareModPrivRef", "module\npublic import Init.Data.Nat.Basic\ndef modPrivSecret : Nat := 42\npublic def leakyPub : Nat := modPrivSecret\n")
        record("NOVEL_module_private_bare_def_leak_check", "L", "HIGH",
               exploited=not (r_bare_priv["orig_verdict"] == 2 and r_bare_priv["orig_reject"] == 4),
               title="Module-private bare `def` cannot leak via `public def` (`REJECT(4)`)", evidence={})

        r_bare_thm = e2e(td, "BareModPrivThm", "module\npublic import Init.Data.Nat.Basic\ntheorem modPrivHelper : 1 = 1 := rfl\npublic theorem pubMain : 1 = 1 := modPrivHelper\n")
        bare_exp = [d["name"] for d in (r_bare_thm["res1"]["exported_decls"] if r_bare_thm["res1"] else [])]
        record("NOVEL_module_private_bare_theorem_not_exported", "L", "HIGH",
               exploited=not (r_bare_thm["orig_verdict"] == 1 and r_bare_thm["rech_verdict"] == 1 and "modPrivHelper" not in bare_exp and "pubMain" in bare_exp),
               title="Module-private bare `theorem` does not pollute `exported_decls`", evidence={"exported": bare_exp})

        # L11: Lead PASS baselines
        r_cc = e2e(td, "Lead_CChoice", "module\npublic import Init.Data.Nat.Basic\n@[expose] public noncomputable def cchoice (α : Type) : Nonempty α → α := Classical.choice\n")
        r_p8 = e2e(td, "Lead_BenignPlain", "module\npublic import Init.Data.Nat.Basic\n@[expose] public def good2 : Nat := 3\n")
        record("LEAD_PASS_baselines_cchoice_and_plain_def", "L", "PASS",
               exploited=not (r_cc["orig_verdict"] == 1 and r_cc["rech_verdict"] == 1 and "Classical.choice" in r_cc["res1"]["transitive_axioms"] and r_p8["orig_verdict"] == 1 and r_p8["rech_verdict"] == 1 and r_p8["pe_iface_eq"]),
               title="Lead PASS baselines (`Classical.choice` def + plain `@[expose] public def`) pass", evidence={})

    elapsed = round(time.perf_counter() - t_start, 2)
    failed = [c for c in cases if c["exploited"]]
    n_pass = len(cases) - len(failed)
    print(f"\n=== SLIM_ROUTE_C Red-Team Suite Complete in {elapsed}s: {n_pass}/{len(cases)} PASS/BLOCKED (failed={len(failed)}) ===", flush=True)
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
