#!/usr/bin/env python3
"""
Dual-Profile Production Test Suite: `export_profile = 0` (`PROP_ONLY` — Mainnet Safe Baseline)
and Strict Forward Compatibility (`profile = 0` == `profile = 1`).

Covers:
  - Single & multi (`1..=128`) public `: Prop` `theorem`/`lemma` exports + `Stub.lean` + Kernel Gate + 1-hop downstream
  - Unrestricted internal `private` helpers (`def`/`structure`/`inductive`/`instance`, bare module-private `def`, `decide +kernel`)
  - Exact boundary checks (`128` PASS vs `129` `DECL_LIMIT_EXCEEDED (4)`, `0` exports `NO_PUBLIC_EXPORTS (4)`)
  - Exhaustive rejection of public non-Prop exports (`def`/`abbrev`/`structure`/`inductive`/`class`/`instance`/`opaque`/exported `notation`/`public section def`) -> `NON_PROP_EXPORT_FORBIDDEN (4)`
  - Strict Priority 1..4 ordering (`TYPE_ERROR (2)`, `AXIOM_VIOLATION (3)`, `PRIVATE_REF_VIOLATION (4)`)
  - `0x20 GOAL_CREATE` (`GoalStatement : Prop` allowed; non-Prop / unexposed / extra exports rejected)
  - `0x01 GOAL_CLOSE` (`PROVED`, `REFUTED`, `GOAL_MISMATCH`, transitive `Classical.choice`) & `0x03 PROOF_PATCH`
  - Strict forward compatibility: `profile = 0` and `profile = 1` produce byte-for-byte identical
    `stub_sha256`, `pe_iface_hash`, `raw_iface_hash`, `exported_decls`, `attrs`, `transitive_axioms`, and `VerdictHash`!
"""
from __future__ import annotations

import json
import os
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
from tools.sandbox_runner import (
    PROFILE_PROP_ONLY,
    PROFILE_SLIM_ROUTE_C,
    LemmariumRunner,
    compute_verdict_hash,
)


def main() -> int:
    t0 = time.perf_counter()
    runner = LemmariumRunner()
    cases: list[dict] = []

    def rec(cid: str, ok: bool, title: str, ev: dict) -> None:
        st = "PASS" if ok else "FAIL"
        print(f"  [{st:4s}] {cid:46s} | {title}", flush=True)
        if not ok:
            print(f"         EVIDENCE: {json.dumps(ev, ensure_ascii=False)[:600]}", flush=True)
        cases.append({"id": cid, "ok": ok, "title": title, "evidence": ev})

    with tempfile.TemporaryDirectory(prefix="lmr_prop_only_") as td:
        print("=== Test Suite 1: export_profile = 0 (PROP_ONLY Mainnet Baseline) ===", flush=True)

        # P01: Single theorem with Mathlib tactic + Stub + self-recompile + 1-hop downstream
        src_p01 = """module
public import Mathlib.Tactic.Ring
public theorem sq_expand (a b : Int) : (a + b) ^ 2 = a ^ 2 + 2 * a * b + b ^ 2 := by
  ring
"""
        r_p01 = runner.verify_e2e_with_self_recompile(td, "P01_Single", src_p01, profile=PROFILE_PROP_ONLY, run_prescreen=True)
        ok_p01_down = False
        if r_p01.get("orig_verdict") == 1 and r_p01.get("stub"):
            c_up = runner.compile_module(td, "P01Up", r_p01["stub"], emit_olean=True)
            if c_up["art"]:
                down_src = "module\npublic import P01Up\npublic theorem use_sq (x : Int) : (x + 1) ^ 2 = x ^ 2 + 2 * x * 1 + 1 ^ 2 := sq_expand x 1\n"
                r_dn = runner.verify_file(
                    td, "P01Down", down_src, profile=PROFILE_PROP_ONLY, emit_stub=True,
                    extra_arts=c_up["art"], mod_to_cid={"P01Up": r_p01["cid"]},
                    up_axioms={r_p01["cid"]: r_p01["res1"]["transitive_axioms"]},
                )
                ok_p01_down = (
                    r_dn["result"] is not None
                    and r_dn["result"]["verdict_kind"] == 1
                    and r_p01["cid"] in r_dn["result"]["used_dep_cids"]
                )
        rec(
            "P01_single_theorem_stub_and_downstream",
            r_p01.get("orig_verdict") == 1 and r_p01.get("rech_verdict") == 1
            and r_p01.get("decls_eq") and r_p01.get("pe_iface_eq") and ok_p01_down
            and "Mathlib.Tactic.Ring" not in (r_p01.get("stub") or ""),
            "Single `public theorem` (`by ring`) -> Stub strips tactic import, passes Kernel Gate + 1-hop downstream",
            {"orig": r_p01.get("orig_verdict"), "rech": r_p01.get("rech_verdict"), "down": ok_p01_down, "stub_bytes": r_p01.get("stub_bytes")},
        )

        # P02: Multi-Prop bundle (5 public theorems/lemmas, namespace, section/variable, universe, @[simp], local notation)
        src_p02 = """module
public import Mathlib.Tactic.Lemma
public import Mathlib.Tactic.Ring
universe u
local notation "myEq" => Eq
namespace Bundle
section
variable (α : Type u) (n m : Nat)
@[simp] public theorem add_zero_right : myEq (n + 0) n := Nat.add_zero n
public lemma add_comm_nat : n + m = m + n := Nat.add_comm n m
public theorem id_eq (x : α) : x = x := rfl
end
public theorem ring_cube (x y : Int) : (x + y)^3 = x^3 + 3*x^2*y + 3*x*y^2 + y^3 := by ring
public lemma trivial_ok : True := trivial
end Bundle
"""
        r_p02 = runner.verify_e2e_with_self_recompile(td, "P02_MultiProp", src_p02, profile=PROFILE_PROP_ONLY, run_prescreen=True)
        decls_p02 = [d["name"] for d in (r_p02["res1"]["exported_decls"] if r_p02.get("res1") else [])]
        rec(
            "P02_multi_prop_bundle_with_simp_and_local_not",
            r_p02.get("orig_verdict") == 1 and r_p02.get("rech_verdict") == 1
            and r_p02.get("decls_eq") and r_p02.get("pe_iface_eq") and len(decls_p02) == 5
            and all(d["kind"] == 1 for d in r_p02["res1"]["exported_decls"]),
            "5-theorem bundle (`lemma`, `namespace`, `variable`, `universe u`, `@[simp]`, `local notation`) passes PROP_ONLY!",
            {"exported": decls_p02, "attrs": r_p02["res1"]["attrs"] if r_p02.get("res1") else []},
        )

        # P03: Rich private helpers (private def/structure/inductive/instance, bare module-private def + decreasing_by, decide +kernel)
        src_p03 = """module
public import Init.Data.Nat.Basic
private structure PrivBox where
  val : Nat
private inductive PrivTag where
  | a | b
private class PrivHas (α : Type) where
  zero : α
private instance : PrivHas PrivBox := ⟨⟨0⟩⟩
private def helperSum (n : Nat) : Nat :=
  let b : PrivBox := PrivHas.zero
  b.val + n
def bareCountdown (n : Nat) : Nat :=
  if _h : n = 0 then 0 else bareCountdown (n - 1)
termination_by n
decreasing_by omega
public theorem prop_using_private_helpers : 2 + 2 = 4 := by
  have h1 : helperSum 4 = 4 := rfl
  have h2 : bareCountdown 2 = 0 := by simp [bareCountdown]
  have h3 : 100 + 23 = 123 := by decide +kernel
  omega
"""
        r_p03 = runner.verify_e2e_with_self_recompile(td, "P03_PrivHelpers", src_p03, profile=PROFILE_PROP_ONLY, run_prescreen=True)
        stub_p03 = r_p03.get("stub") or ""
        rec(
            "P03_private_helpers_and_decide_kernel",
            r_p03.get("orig_verdict") == 1 and r_p03.get("rech_verdict") == 1
            and r_p03.get("decls_eq") and r_p03.get("pe_iface_eq")
            and "PrivBox" not in stub_p03 and "bareCountdown" not in stub_p03
            and [d["name"] for d in r_p03["res1"]["exported_decls"]] == ["prop_using_private_helpers"],
            "Private `structure`/`inductive`/`class`/`instance`/`def`, bare `decreasing_by`, & `decide +kernel` allowed & stripped!",
            {"orig": r_p03.get("orig_verdict"), "reject": r_p03.get("orig_reject"), "err": r_p03.get("orig_error"), "stub_bytes": r_p03.get("stub_bytes")},
        )

        # P04: Exact 128 vs 129 theorem export cap
        src_128 = "module\n" + "\n".join(f"public theorem t_{i} : {i} = {i} := rfl" for i in range(128)) + "\n"
        src_129 = "module\n" + "\n".join(f"public theorem t_{i} : {i} = {i} := rfl" for i in range(129)) + "\n"
        r_128 = runner.verify_file(td, "P04_128", src_128, profile=PROFILE_PROP_ONLY, emit_stub=True)
        r_129 = runner.verify_file(td, "P04_129", src_129, profile=PROFILE_PROP_ONLY, emit_stub=True)
        ps_128_ok, _, _ = ps.static_prescreen(src_128)
        ps_129_ok, _, _ = ps.static_prescreen(src_129)
        rec(
            "P04_128_theorem_cap_boundary",
            ps_128_ok and (not ps_129_ok)
            and r_128["result"]["verdict_kind"] == 1 and len(r_128["result"]["exported_decls"]) == 128
            and r_129["result"]["verdict_kind"] == 2 and r_129["result"]["reject_kind"] == 4
            and "DECL_LIMIT_EXCEEDED" in r_129["result"]["error"],
            "128 `public theorem`s PASS (prescreen + Kernel Gate); 129 REJECT(4) `DECL_LIMIT_EXCEEDED`",
            {"128_verdict": r_128["result"]["verdict_kind"], "128_count": len(r_128["result"]["exported_decls"]),
             "129_reject": r_129["result"]["reject_kind"], "129_err": r_129["result"]["error"]},
        )

        # P05: Zero public exports rejected (`NO_PUBLIC_EXPORTS (4)`)
        src_zero = "module\nprivate theorem only_priv : True := trivial\nexample : 1 = 1 := rfl\n"
        r_zero = runner.verify_file(td, "P05_ZeroPub", src_zero, profile=PROFILE_PROP_ONLY, emit_stub=True)
        rec(
            "P05_zero_public_exports_rejected",
            r_zero["result"]["verdict_kind"] == 2 and r_zero["result"]["reject_kind"] == 4
            and "NO_PUBLIC_EXPORTS" in r_zero["result"]["error"],
            "0 public exports in `0x01`/`0x03` rejected with `REJECT(4) NO_PUBLIC_EXPORTS`",
            {"reject_kind": r_zero["result"]["reject_kind"], "error": r_zero["result"]["error"]},
        )

        # P06: Exhaustive rejection of ALL public non-Prop exports under PROP_ONLY
        non_prop_cases = [
            ("pub_def_nat", "module\n@[expose] public def d : Nat := 1\npublic theorem t : True := trivial\n"),
            ("pub_def_prop", "module\n@[expose] public def P : Prop := True\npublic theorem t : P := trivial\n"),
            ("pub_abbrev", "module\npublic abbrev MyNat := Nat\npublic theorem t : True := trivial\n"),
            ("pub_structure", "module\npublic structure S where x : Nat\npublic theorem t : True := trivial\n"),
            ("pub_inductive", "module\npublic inductive E | a | b\npublic theorem t : True := trivial\n"),
            ("pub_class", "module\npublic class C (α : Type) where v : α\npublic theorem t : True := trivial\n"),
            ("pub_instance", "module\npublic instance : Inhabited Nat := ⟨0⟩\npublic theorem t : True := trivial\n"),
            ("pub_opaque", "module\npublic opaque op : Nat := 0\npublic theorem t : True := trivial\n"),
            ("pub_notation", "module\ninfixl:65 \" ⊕ \" => Nat.add\npublic theorem t : True := trivial\n"),
            ("scoped_notation", "module\nnamespace N\nscoped infixl:65 \" ⊕ \" => Nat.add\npublic theorem t : True := trivial\nend N\n"),
            ("pub_section_def", "module\npublic section\ndef hiddenPubDef : Nat := 1\ntheorem t : True := trivial\nend\n"),
        ]
        np_results = []
        for tag, nsrc in non_prop_cases:
            rr = runner.verify_file(td, f"P06_{tag}", nsrc, profile=PROFILE_PROP_ONLY, emit_stub=True)
            res = rr["result"]
            blocked = (res is not None and res["verdict_kind"] == 2 and res["reject_kind"] == 4
                       and "NON_PROP_EXPORT_FORBIDDEN" in res["error"])
            np_results.append({"tag": tag, "blocked": blocked, "reject": res["reject_kind"] if res else -1, "err": res["error"] if res else ""})
        rec(
            "P06_all_11_public_non_prop_kinds_rejected",
            all(x["blocked"] for x in np_results),
            "All 11 public non-Prop kinds (`def`/`abbrev`/`structure`/`inductive`/`class`/`instance`/`opaque`/exported `notation`/`public section def`) -> `REJECT(4) NON_PROP_EXPORT_FORBIDDEN`",
            {"cases": np_results},
        )

        # P07: Priority ordering preserved under PROP_ONLY
        r_p7_type = runner.verify_file(td, "P07_TypeErr", "module\npublic theorem bad : 1 = 2 := rfl\n", profile=PROFILE_PROP_ONLY, emit_stub=True)
        r_p7_ax = runner.verify_file(td, "P07_Axiom", "module\npublic axiom bad_ax : False\npublic theorem t : False := bad_ax\n", profile=PROFILE_PROP_ONLY, emit_stub=True)
        r_p7_dead = runner.verify_file(td, "P07_DeadSorry", "module\nprivate theorem dead : False := sorry\npublic theorem ok : True := trivial\n", profile=PROFILE_PROP_ONLY, emit_stub=True)
        r_p7_priv = runner.verify_file(td, "P07_PrivLeak", "module\nprivate def sec : Nat := 1\npublic theorem leak : sec = 1 := rfl\n", profile=PROFILE_PROP_ONLY, emit_stub=True)
        rec(
            "P07_priority_ordering_preserved",
            r_p7_type["result"]["reject_kind"] == 2
            and r_p7_ax["result"]["reject_kind"] == 3
            and r_p7_dead["result"]["reject_kind"] == 3
            and r_p7_priv["result"]["reject_kind"] == 4 and "PRIVATE_REF_VIOLATION" in r_p7_priv["result"]["error"],
            "Priority ordering intact: type error->`REJECT(2)`, axiom/dead-sorry->`REJECT(3)`, priv-ref->`REJECT(4)`",
            {"type_err": r_p7_type["result"]["reject_kind"], "axiom": r_p7_ax["result"]["reject_kind"],
             "dead_sorry": r_p7_dead["result"]["reject_kind"], "priv_leak": (r_p7_priv["result"]["reject_kind"], r_p7_priv["result"]["error"])},
        )

        # P08: 0x20 GOAL_CREATE under PROP_ONLY
        r_g_ok = runner.verify_goal_create(td, "P08_GoalOk", "module\n@[expose] public def GoalStatement : Prop := ∀ n : Nat, n + 0 = n\n", profile=PROFILE_PROP_ONLY)
        r_g_priv = runner.verify_goal_create(td, "P08_GoalPriv", "module\nprivate def k : Nat := 0\n@[expose] public def GoalStatement : Prop := ∀ n : Nat, n + 0 = n\n", profile=PROFILE_PROP_ONLY)
        r_g_nat = runner.verify_goal_create(td, "P08_GoalNat", "module\n@[expose] public def GoalStatement : Nat := 42\n", profile=PROFILE_PROP_ONLY)
        r_g_unexp = runner.verify_goal_create(td, "P08_GoalUnexp", "module\npublic def GoalStatement : Prop := True\n", profile=PROFILE_PROP_ONLY)
        r_g_xdef = runner.verify_goal_create(td, "P08_GoalExtraDef", "module\n@[expose] public def Aux : Nat := 1\n@[expose] public def GoalStatement : Prop := Aux = 1\n", profile=PROFILE_PROP_ONLY)
        r_g_xthm = runner.verify_goal_create(td, "P08_GoalExtraThm", "module\n@[expose] public def GoalStatement : Prop := True\npublic theorem extra : True := trivial\n", profile=PROFILE_PROP_ONLY)
        rec(
            "P08_goal_create_0x20_prop_only_rules",
            r_g_ok["result"]["verdict_kind"] == 1
            and r_g_ok["result"]["exported_decls"] == []
            and r_g_priv["result"]["verdict_kind"] == 1
            and r_g_priv["result"]["exported_decls"] == []
            and r_g_nat["result"]["reject_kind"] == 5 and "GOAL_STATEMENT_NOT_PROP" in r_g_nat["result"]["error"]
            and r_g_unexp["result"]["reject_kind"] == 4 and "GOAL_STATEMENT_NOT_EXPOSED" in r_g_unexp["result"]["error"]
            and r_g_xdef["result"]["reject_kind"] == 4 and "NON_PROP_EXPORT_FORBIDDEN" in r_g_xdef["result"]["error"]
            and r_g_xthm["result"]["reject_kind"] == 4 and "GOAL_CREATE_EXTRA_EXPORTS_FORBIDDEN" in r_g_xthm["result"]["error"],
            "`0x20 GOAL_CREATE` allows `@[expose] public def GoalStatement : Prop` (with `exported_decls == []`) & rejects non-Prop/unexposed/extra exports!",
            {"ok": r_g_ok["result"]["verdict_kind"], "ok_decls": r_g_ok["result"]["exported_decls"],
             "priv": r_g_priv["result"]["verdict_kind"],
             "nat": r_g_nat["result"]["error"], "unexp": r_g_unexp["result"]["error"],
             "xdef": r_g_xdef["result"]["error"], "xthm": r_g_xthm["result"]["error"]},
        )

        # P09: 0x01 GOAL_CLOSE (PROVED / REFUTED / MISMATCH + transitive Classical.choice) & 0x03 PROOF_PATCH
        up_cl = "module\npublic import Init.Classical\npublic theorem up_lem : ∃ n : Nat, n = 0 := by\n  have : Classical.em (0 = 0) = Classical.em (0 = 0) := rfl\n  exact ⟨Classical.choose (⟨0, rfl⟩ : ∃ k : Nat, k = 0), Classical.choose_spec (⟨0, rfl⟩ : ∃ k : Nat, k = 0)⟩\n"
        r_upcl = runner.verify_file(td, "P09_UpCl", up_cl, profile=PROFILE_PROP_ONLY, emit_stub=True)
        c_upcl = runner.compile_module(td, "P09UpCl", r_upcl["stub"], emit_olean=True)
        c_g1 = runner.compile_module(td, "P09Goal", "module\n@[expose] public def GoalStatement : Prop := ∃ n : Nat, n = 0\n", emit_olean=True)
        c_gfalse = runner.compile_module(td, "P09GoalF", "module\n@[expose] public def GoalStatement : Prop := (1 = 2)\n", emit_olean=True)
        c_s_prov = runner.compile_module(td, "P09SubP", "module\npublic import P09UpCl\npublic theorem sol : ∃ n : Nat, n = 0 := up_lem\n", extra_arts=c_upcl["art"], emit_olean=True)
        c_s_ref = runner.compile_module(td, "P09SubR", "module\npublic theorem disproof : ¬ (1 = 2) := by decide\n", emit_olean=True)
        c_s_mis = runner.compile_module(td, "P09SubM", "module\npublic theorem wrong : True := trivial\n", emit_olean=True)
        arts_p09 = {}
        for c in (c_upcl, c_g1, c_gfalse, c_s_prov, c_s_ref, c_s_mis):
            arts_p09.update(c["art"])
        gc_prov = runner.check_goal_close(
            td, "P09P", "P09Goal", "P09SubP", "sol", arts_p09,
            up_axioms={r_upcl["cid_hex"]: r_upcl["result"]["transitive_axioms"]},
            mod_to_cid={"P09UpCl": r_upcl["cid_hex"]},
        )
        gc_ref = runner.check_goal_close(td, "P09R", "P09GoalF", "P09SubR", "disproof", arts_p09)
        gc_mis = runner.check_goal_close(td, "P09M", "P09Goal", "P09SubM", "wrong", arts_p09)

        patch_v1 = "module\npublic import Mathlib.Tactic.Ring\npublic theorem p_thm (a b : Int) : (a + b) ^ 2 = a ^ 2 + 2 * a * b + b ^ 2 := by ring\n"
        # Use a clean Linarith algebraic proof for v2 so both compile cleanly
        patch_v2 = "module\npublic import Mathlib.Tactic.Linarith\npublic theorem p_thm (a b : Int) : (a + b) ^ 2 = a ^ 2 + 2 * a * b + b ^ 2 := by\n  have h1 : (a + b) ^ 2 = (a + b) * (a + b) := sq (a + b)\n  have h2 : a ^ 2 = a * a := sq a\n  have h3 : b ^ 2 = b * b := sq b\n  nlinarith\n"
        r_pv1 = runner.verify_file(td, "P09_PatchV1", patch_v1, profile=PROFILE_PROP_ONLY, emit_stub=True)
        r_pv2 = runner.verify_file(td, "P09_PatchV2", patch_v2, profile=PROFILE_PROP_ONLY, emit_stub=True)
        d_pv1 = [(x["name"], x["kind"], x["pe_type_hash"]) for x in r_pv1["result"]["exported_decls"]]
        d_pv2 = [(x["name"], x["kind"], x["pe_type_hash"]) for x in r_pv2["result"]["exported_decls"]]
        rec(
            "P09_goal_close_0x01_and_proof_patch_0x03",
            gc_prov["verdict_kind"] == 1 and gc_prov["goal_match"] == 1 and "Classical.choice" in gc_prov["axioms"]
            and gc_ref["verdict_kind"] == 1 and gc_ref["goal_match"] == 2
            and gc_mis["verdict_kind"] == 2 and gc_mis["reject_kind"] == 5
            and r_pv1["result"]["verdict_kind"] == 1 and r_pv2["result"]["verdict_kind"] == 1
            and d_pv1 == d_pv2 and r_pv1["result"]["pe_iface_hash"] == r_pv2["result"]["pe_iface_hash"],
            "`0x01 GOAL_CLOSE` (PROVED+Classical.choice / REFUTED / MISMATCH) & `0x03 PROOF_PATCH` (`ring`->`nlinarith` identical `pe_iface_hash`!)",
            {"gc_prov": gc_prov, "gc_ref": gc_ref, "gc_mis": gc_mis,
             "patch_decls_eq": d_pv1 == d_pv2, "patch_pe_eq": r_pv1["result"]["pe_iface_hash"] == r_pv2["result"]["pe_iface_hash"]},
        )

        # P10: STRICT FORWARD COMPATIBILITY — profile=0 vs profile=1 byte-for-byte identical outputs!
        compat_samples = [
            ("compat_single", src_p01),
            ("compat_multi_bundle", src_p02),
            ("compat_priv_helpers", src_p03),
            ("compat_classical", up_cl),
            ("compat_include_shadow", "module\npublic section\nvariable (h : False)\ninclude h in\ntheorem boom (h : True) : 1 = 2 := by exact False.elim (by assumption)\nend\n"),
        ]
        compat_rows = []
        for cname, csrc in compat_samples:
            c_canon = canon.canonicalize_lean_source(csrc)
            r0 = runner.verify_file(td, f"P10_0_{cname}", c_canon, profile=PROFILE_PROP_ONLY, emit_stub=True)
            r1 = runner.verify_file(td, f"P10_1_{cname}", c_canon, profile=PROFILE_SLIM_ROUTE_C, emit_stub=True)
            res0, res1 = r0["result"], r1["result"]
            vh0 = compute_verdict_hash(res0, r0["cid_hex"]) if res0 and res0["verdict_kind"] == 1 else "ERR0"
            vh1 = compute_verdict_hash(res1, r1["cid_hex"]) if res1 and res1["verdict_kind"] == 1 else "ERR1"
            eq = (
                res0 is not None and res1 is not None
                and res0["verdict_kind"] == 1 and res1["verdict_kind"] == 1
                and res0["stub_sha256"] == res1["stub_sha256"]
                and res0["pe_iface_hash"] == res1["pe_iface_hash"]
                and res0["raw_iface_hash"] == res1["raw_iface_hash"]
                and res0["exported_decls"] == res1["exported_decls"]
                and res0["attrs"] == res1["attrs"]
                and res0["transitive_axioms"] == res1["transitive_axioms"]
                and vh0 == vh1
            )
            compat_rows.append({"name": cname, "eq": eq, "verdict_hash": vh0, "stub_sha256": res0["stub_sha256"] if res0 else ""})
        rec(
            "P10_strict_forward_compat_profile0_eq_profile1",
            all(x["eq"] for x in compat_rows),
            "5/5 `PROP_ONLY` modules produce BYTE-IDENTICAL `Stub.lean`, `pe_iface_hash`, `exported_decls`, & `VerdictHash` under `profile=0` and `profile=1`!",
            {"samples": compat_rows},
        )

    elapsed = round(time.perf_counter() - t0, 2)
    n_pass = sum(1 for c in cases if c["ok"])
    print(f"\n=== PROP_ONLY Suite Complete in {elapsed}s: {n_pass}/{len(cases)} PASS ===", flush=True)
    return 0 if n_pass == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
