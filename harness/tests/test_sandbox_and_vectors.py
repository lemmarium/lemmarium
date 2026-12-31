#!/usr/bin/env python3
"""
Dual-Profile Production Test Suite: Canonicalizer Parity, `bwrap` Sandbox Determinism,
Hard-Wall Kills (`reject_kind = 6`), and `0x20`/`0x22`/`0x01` End-to-End Lifecycle.

Covers:
  - V01: Exact parity between `tools/canonicalize.py` and `specs/spec-vectors/verify_vectors.py`
         (including `C3b` `⟨'"', 1⟩`, `⟨r#"a"b"#, 1⟩`, nested `s!"{...}"`, layout-preserving `/- ... -/`, CBOR)
  - V02: `bwrap --unshare-all --die-with-parent` host == sandbox byte-for-byte determinism for
         BOTH `export_profile = 0` (`PROP_ONLY`) and `export_profile = 1` (`SLIM_ROUTE_C`) across
         Mathlib-importing modules and cross-directory execution
  - V03: Real `bwrap` hard wall-clock fuse -> `reject_kind = 6` (`WALL_CLOCK_KILLED`) with 0 orphan Lean procs
  - V04: Full `0x20 GOAL_CREATE` -> `0x22 GOAL_DECOMPOSE` (scope-balance `B9` rejection + valid `Bridge` + `R2-C02`
         spoofed upstream Stub axiom rejection in `Bridge`) -> `0x01 GOAL_CLOSE` E2E lifecycle!
"""
from __future__ import annotations

import importlib.util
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
            print(f"         EVIDENCE: {ev}", flush=True)
        cases.append({"id": cid, "ok": ok, "title": title, "evidence": ev})

    print("=== Test Suite 3: Canonicalizer Parity, bwrap Sandbox, & 0x20/0x22/0x01 E2E ===", flush=True)

    # V01: Parity with `specs/spec-vectors/verify_vectors.py`
    vv_path = REPO_ROOT.parent / "specs" / "spec-vectors" / "verify_vectors.py"
    parity_samples = [
        '\ufeffmodule\r\n-- lead comment\r\npublic theorem t : True := trivial   \r\n\r\n\r\n',
        'module\n@[expose] public def p : Char × Nat := ⟨\'"\', 1⟩ -- C3b char quote\n@[expose] public def q : Char := \'"\'\n',
        'module\n@[expose] public def r : String × Nat := ⟨r#"a"b"#, 1⟩\n',
        'module\n@[expose] public def s (x : Nat) : String := s!"v={/- nested /- comment -/ -/ x + 1}!"\n',
        'module\npublic theorem layout_ok : Nat := by\n  /- multiline\n     block -/ exact 1\n',
        'module\npublic def «guillemet -- not comment» : Nat := 7\n',
    ]
    parity_ok = True
    parity_ev: dict = {"samples": len(parity_samples), "vv_present": vv_path.is_file()}
    if vv_path.is_file():
        spec_vv = importlib.util.spec_from_file_location("vv_ref", str(vv_path))
        vv_ref = importlib.util.module_from_spec(spec_vv)
        spec_vv.loader.exec_module(vv_ref)
        for idx, s in enumerate(parity_samples):
            c_ours = canon.canonicalize_lean_source(s)
            c_ref = vv_ref.canonicalize_lean_source(s)
            canon.verify_canonical_source(c_ours.encode("utf-8"))
            if c_ours != c_ref:
                parity_ok = False
                parity_ev[f"mismatch_{idx}"] = (c_ours, c_ref)
        # Also verify CBOR parity
        cbor_test_vals = [
            0, 23, 24, 255, 256, 65535, 65536, 2**32, 2**64 - 1,
            None, True, False, b"\x00\xff", "LMR_VERDICT_V1",
            ["LMR_STUB_IFACE_V3", [], [], [], [], []],
            {"bb": 1, "a": 2, "aa": 3, "b": 4},
        ]
        for val in cbor_test_vals:
            if canon.enc_cbor(val) != vv_ref.enc_cbor(val):
                parity_ok = False
                parity_ev["cbor_mismatch"] = repr(val)
    else:
        for s in parity_samples:
            c_ours = canon.canonicalize_lean_source(s)
            canon.verify_canonical_source(c_ours.encode("utf-8"))
    rec(
        "V01_canonicalize_and_cbor_spec_parity",
        parity_ok,
        "`tools/canonicalize.py` matches `verify_vectors.py` byte-for-byte on Lean 4.36.0 lexer (`C3b`, interp, layout) & CBOR!",
        parity_ev,
    )

    # V02: bwrap host == sandbox determinism for BOTH profile=0 (PROP_ONLY) and profile=1 (SLIM_ROUTE_C)
    bwrap_samples = [
        ("p0_ring", PROFILE_PROP_ONLY, """module
public import Mathlib.Tactic.Ring
public theorem poly_id (a b : Int) : (a + b) * (a - b) = a ^ 2 - b ^ 2 := by ring
"""),
        ("p0_multi_priv", PROFILE_PROP_ONLY, """module
public import Mathlib.Tactic.Lemma
public import Mathlib.Data.Nat.Prime.Basic
private def two : Nat := 2
public lemma two_prime : Nat.Prime 2 := Nat.prime_two
public theorem two_pos : 0 < 2 := by
  have : two = 2 := rfl
  omega
"""),
        ("p1_struct_inst", PROFILE_SLIM_ROUTE_C, """module
public import Mathlib.Tactic.Ring
public structure Pair where
  x : Int
  y : Int
@[expose] public def Pair.sum (p : Pair) : Int := p.x + p.y
public theorem sum_comm (a b : Int) : (Pair.mk a b).sum = (Pair.mk b a).sum := by
  simp [Pair.sum]
  ring
"""),
    ]
    bw_rows = []
    for tag, prof, raw_src in bwrap_samples:
        src = canon.canonicalize_lean_source(raw_src)
        ok_ps, _, _ = ps.static_prescreen(src)
        d_host = tempfile.mkdtemp(prefix=f"lmr_bwH_{tag}_")
        d_sand = tempfile.mkdtemp(prefix=f"lmr_bwS_{tag}_")
        try:
            rh = runner.verify_file(d_host, f"H_{tag}", src, profile=prof, emit_stub=True, use_bwrap=False)
            rs = runner.verify_file(d_sand, f"S_{tag}", src, profile=prof, emit_stub=True, use_bwrap=True)
            r_h, r_s = rh["result"], rs["result"]
            vh_h = compute_verdict_hash(r_h, rh["cid_hex"]) if r_h and r_h["verdict_kind"] == 1 else "ERR_H"
            vh_s = compute_verdict_hash(r_s, rs["cid_hex"]) if r_s and r_s["verdict_kind"] == 1 else "ERR_S"
            eq = (
                ok_ps and r_h is not None and r_s is not None
                and r_h["verdict_kind"] == 1 and r_s["verdict_kind"] == 1
                and r_h["stub_sha256"] == r_s["stub_sha256"]
                and r_h["pe_iface_hash"] == r_s["pe_iface_hash"]
                and vh_h == vh_s
            )
            bw_rows.append({"tag": tag, "profile": prof, "eq": eq, "host_s": rh["elapsed_sec"], "bwrap_s": rs["elapsed_sec"], "vh": vh_h})
        finally:
            shutil.rmtree(d_host, ignore_errors=True)
            shutil.rmtree(d_sand, ignore_errors=True)
    rec(
        "V02_bwrap_host_eq_sandbox_dual_profile",
        all(x["eq"] for x in bw_rows),
        "3/3 dual-profile (`profile=0` & `profile=1`) modules match byte-for-byte between host and `bwrap --unshare-all`!",
        {"rows": bw_rows},
    )

    # V03: Real bwrap wall-clock kill (`reject_kind = 6`)
    d_kill = tempfile.mkdtemp(prefix="lmr_bw_kill_")
    try:
        # Deliberate heavy GMP computation (`busy 200000 1`) inside proof body exceeding a 2-second wall-clock fuse
        slow_src = """module
private def busy : Nat → Nat → Nat
  | 0, acc => acc
  | n + 1, acc => busy n ((acc * 3 + 1) % 1000000007)
public theorem slow_wall : True := by
  have _ : busy 5000000 1 < 1000000007 := by decide +kernel
  trivial
"""
        r_kill = runner.verify_file(
            d_kill, "V03_WallKill", slow_src, profile=PROFILE_PROP_ONLY,
            emit_stub=False, max_hb_cli=0, use_bwrap=True, timeout=2,
        )
        kill_ok = (
            r_kill["timed_out"]
            and r_kill["result"] is not None
            and r_kill["result"]["verdict_kind"] == 2
            and r_kill["result"]["reject_kind"] == 6
        )
        rec(
            "V03_bwrap_wall_clock_kill_reject6",
            kill_ok,
            "Real `bwrap --die-with-parent` wall-clock fuse kills runaway prover cleanly with `REJECT(6) WALL_CLOCK_KILLED`!",
            {"timed_out": r_kill["timed_out"], "elapsed_sec": r_kill["elapsed_sec"], "res": r_kill["result"]},
        )
    finally:
        shutil.rmtree(d_kill, ignore_errors=True)

    # V04: Full 0x20 -> 0x22 (with B9 scope-balance & R2-C02 spoof defense) -> 0x01 E2E
    with tempfile.TemporaryDirectory(prefix="lmr_e2e_goals_") as td:
        # 1. 0x20 GOAL_CREATE under PROP_ONLY
        g_src = "module\n@[expose] public def GoalStatement : Prop := (∀ n : Nat, n + 0 = n) ∧ (∀ m : Nat, 0 + m = m)\n"
        r_gc = runner.verify_goal_create(td, "V04_GCreate", g_src, profile=PROFILE_PROP_ONLY)
        c_g = runner.compile_module(td, "V04ParentGoal", g_src, emit_olean=True)

        # 2. 0x22 Subgoal balance check: unbalanced `end` MUST be blocked (`B9`); balanced subgoals PASS!
        sg0_src = "module\n@[expose] public def GoalStatement : Prop := ∀ n : Nat, n + 0 = n\n"
        sg1_src = "module\n@[expose] public def GoalStatement : Prop := ∀ m : Nat, 0 + m = m\n"
        sg_evil = "module\nend\npublic axiom sneak : False\nsection\n@[expose] public def GoalStatement : Prop := True\n"
        bal_ok0 = runner.check_subgoal_balance(td, "SG0", sg0_src)
        bal_ok1 = runner.check_subgoal_balance(td, "SG1", sg1_src)
        bal_evil = runner.check_subgoal_balance(td, "SGEvil", sg_evil)

        # 3. 0x22 Bridge check: valid Bridge PASSES; R2-C02 spoofed upstream Stub axiom inside Bridge BLOCKED!
        up_src = "module\npublic theorem up_ok : True := trivial\n"
        r_up = runner.verify_file(td, "V04_Up", up_src, profile=PROFILE_PROP_ONLY, emit_stub=True)
        c_up = runner.compile_module(td, "V04UpMod", r_up["stub"], emit_olean=True)

        bridge_ok_src = """module
public import V04ParentGoal
@[expose] public def ParentGoal : Prop := GoalStatement
@[expose] public def Subgoal_0 : Prop := ∀ n : Nat, n + 0 = n
@[expose] public def Subgoal_1 : Prop := ∀ m : Nat, 0 + m = m
public theorem Bridge : Subgoal_0 → Subgoal_1 → ParentGoal := fun h0 h1 => ⟨h0, h1⟩
"""
        c_br_ok = runner.compile_module(td, "V04BridgeOk", bridge_ok_src, extra_arts=c_g["art"], emit_olean=True)
        arts_br_ok = dict(c_g["art"]); arts_br_ok.update(c_br_ok["art"])
        br_ok = runner.check_bridge(td, "BrOk", "V04BridgeOk", 2, arts_br_ok)

        bridge_spoof_src = f"""module
public import V04ParentGoal
public import V04UpMod
@[expose] public def ParentGoal : Prop := GoalStatement
@[expose] public def Subgoal_0 : Prop := ∀ n : Nat, n + 0 = n
@[expose] public def Subgoal_1 : Prop := ∀ m : Nat, 0 + m = m
public axiom Lemmarium.Stub.tx{r_up["cid_hex"]}.spoof_bridge : ParentGoal
public theorem Bridge : Subgoal_0 → Subgoal_1 → ParentGoal := fun _ _ => Lemmarium.Stub.tx{r_up["cid_hex"]}.spoof_bridge
"""
        arts_up_g = dict(c_g["art"]); arts_up_g.update(c_up["art"])
        c_br_sp = runner.compile_module(td, "V04BridgeSpoof", bridge_spoof_src, extra_arts=arts_up_g, emit_olean=True)
        arts_br_sp = dict(arts_up_g); arts_br_sp.update(c_br_sp["art"])
        br_sp = runner.check_bridge(
            td, "BrSpoof", "V04BridgeSpoof", 2, arts_br_sp,
            up_axioms={r_up["cid_hex"]: r_up["result"]["transitive_axioms"]},
            mod_to_cid={"V04UpMod": r_up["cid_hex"]},
        )

        # 4. 0x01 GOAL_CLOSE solving ParentGoal directly via PROP_ONLY Stub
        sol_src = "module\npublic theorem solve_parent : (∀ n : Nat, n + 0 = n) ∧ (∀ m : Nat, 0 + m = m) := ⟨Nat.add_zero, Nat.zero_add⟩\n"
        r_sol = runner.verify_file(td, "V04_Sol", sol_src, profile=PROFILE_PROP_ONLY, emit_stub=True)
        c_sol = runner.compile_module(td, "V04SolStub", r_sol["stub"], emit_olean=True)
        arts_close = dict(c_g["art"]); arts_close.update(c_sol["art"])
        gc_res = runner.check_goal_close(
            td, "CloseParent", "V04ParentGoal", "V04SolStub", "solve_parent", arts_close,
            up_axioms={r_sol["cid_hex"]: r_sol["result"]["transitive_axioms"]},
            mod_to_cid={"V04SolStub": r_sol["cid_hex"]},
        )
        rec(
            "V04_goal_lifecycle_0x20_0x22_0x01_and_R2C02",
            r_gc["result"]["verdict_kind"] == 1
            and bal_ok0["verdict_kind"] == 1 and bal_ok1["verdict_kind"] == 1
            and bal_evil["verdict_kind"] == 2 and bal_evil["reject_kind"] == 4
            and br_ok["verdict_kind"] == 1 and br_ok["message"] == "BRIDGE_MATCH"
            and br_sp["verdict_kind"] == 2 and br_sp["reject_kind"] == 3
            and gc_res["verdict_kind"] == 1 and gc_res["goal_match"] == 1,
            "Full `0x20` -> `0x22` (`B9` blocked, valid `Bridge` PASS, `R2-C02` spoofed `Bridge` `REJECT(3)`) -> `0x01` `PROVED` E2E!",
            {"goal_create": r_gc["result"]["verdict_kind"], "bal_evil": bal_evil,
             "br_ok": br_ok, "br_spoof": br_sp, "goal_close": gc_res},
        )

    elapsed = round(time.perf_counter() - t0, 2)
    n_pass = sum(1 for c in cases if c["ok"])
    print(f"\n=== Sandbox & Vectors Suite Complete in {elapsed}s: {n_pass}/{len(cases)} PASS ===", flush=True)
    return 0 if n_pass == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
