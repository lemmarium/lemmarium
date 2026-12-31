#!/usr/bin/env python3
"""
Phase-3 Security Hardening Adversarial Regression Test Suite (`P3D-01` .. `P3D-10`).

Exercises ALL 10 verified Phase-3 real Lean 4.36.0 bridge & harness fixes end-to-end
against live Lean 4.36.0, `bwrap --unshare-all`, `Lemmarium.GoalCheck`, `Lemmarium.Harness`,
`tools.prescreen`, `tools.sandbox_runner`, `verifier.external_kernel_driver`, `verifier.protocol`,
and `verifier.cli` JSON IPC!
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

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
    MAX_CAPTURE_BYTES,
    PROFILE_PROP_ONLY,
    PROFILE_SLIM_ROUTE_C,
    LemmariumRunner,
    build_bwrap_base_cmd,
    build_systemd_cgroup_prefix,
    extract_imports_header,
    run_bounded_subprocess,
)
from tools.seccomp_profile import (
    ALLOW_SYSCALL_NAMES,
    EPERM_SYSCALL_NAMES,
    X86_64_SYSCALLS,
    SeccompUnsupportedArchError,
    build_seccomp_bpf,
    open_seccomp_bpf_fd,
    seccomp_policy_summary,
)
from verifier import (
    GOAL_MATCH_NONE,
    GOAL_MATCH_PROVED,
    REJECT_AXIOM_VIOLATION,
    REJECT_INVALID_GOAL_OR_BRIDGE,
    REJECT_RESOURCE_LIMIT,
    REJECT_SYNTAX_OR_CANONICAL,
    SCHEMA_VERSION,
    VERDICT_PASS,
    VERDICT_REJECT,
    ExternalKernelReplayResult,
    ExternalNdjsonKernelDriver,
    VerifierInfraError,
    VerifyFileRequest,
    compute_verdict_hash_v1,
    create_multikernel_registry,
    replay_ndjson_with_kernel,
)
from verifier.cli import build_verifier, dispatch_json_request


def main() -> int:
    t0 = time.perf_counter()
    runner = LemmariumRunner()
    v_sandbox = build_verifier("sandbox", enforce_prescreen=True)
    v_mock = build_verifier("mock", enforce_prescreen=True)
    cases: list[dict] = []

    def rec(cid: str, ok: bool, title: str, ev: dict) -> None:
        st = "PASS" if ok else "FAIL"
        print(f"  [{st:4s}] {cid:48s} | {title}", flush=True)
        if not ok:
            print(f"         EVIDENCE: {json.dumps(ev, default=str, ensure_ascii=False)[:700]}", flush=True)
        cases.append({"id": cid, "ok": ok, "title": title, "evidence": ev})

    with tempfile.TemporaryDirectory(prefix="lmr_p3_sec_") as td:
        print("=== Phase-3 Security Hardening Adversarial Suite (P3D-01..P3D-10) ===", flush=True)

        # ======================================================================
        # S01 (P3D-01): GoalCloseSpec.target_decl Arbitrary Lean Code Injection
        # ======================================================================
        pwn_marker = Path(td) / "pwn_s01_marker"
        inj_payloads = [
            f'foo #eval IO.FS.writeFile "{pwn_marker}" "pwned"',
            "foo\n#eval 1 + 1",
            "foo; #print Nat",
            "«foo»",
            "123bad",
            "a" * 260,
            "",
        ]
        sol_src = canon.canonicalize_lean_source("module\nnamespace MyNs\npublic theorem ok_sol : 1 + 1 = 2 := rfl\nend MyNs\n")
        goal_src = canon.canonicalize_lean_source("module\n@[expose] public def GoalStatement : Prop := 1 + 1 = 2\n")
        cli_inj_ok = True
        runner_inj_ok = True
        for bad_td in inj_payloads:
            resp = dispatch_json_request(v_sandbox, {
                "schema_version": SCHEMA_VERSION,
                "op": "verify_tx",
                "action_tag": 0x01,
                "mod_name": "U_0123456789abcdef.S01Inj",
                "source": sol_src,
                "export_profile": PROFILE_PROP_ONLY,
                "goal_close": {
                    "goal_id": "g_s01",
                    "target_decl": bad_td,
                    "statement_lean": goal_src,
                },
            })
            if not (resp["verify"]["verdict_kind"] == VERDICT_REJECT and resp["verify"]["reject_kind"] == REJECT_SYNTAX_OR_CANONICAL):
                cli_inj_ok = False
            gc_direct = runner.check_goal_close(td, "S01Dir", "FakeG", "FakeS", bad_td, {})
            if not (gc_direct is not None and gc_direct["verdict_kind"] == VERDICT_REJECT and gc_direct["reject_kind"] == REJECT_SYNTAX_OR_CANONICAL):
                runner_inj_ok = False

        # Valid dotted target_decl passes via String-parsed `parseDottedName` + `statement_lean`
        good_gc_resp = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "mod_name": "U_0123456789abcdef.S01Good",
            "source": sol_src,
            "export_profile": PROFILE_PROP_ONLY,
            "use_bwrap": True,
            "goal_close": {
                "goal_id": "g_s01",
                "target_decl": "MyNs.ok_sol",
                "statement_lean": goal_src,
            },
        })
        rec(
            "S01_p3d01_target_decl_injection_blocked",
            cli_inj_ok and runner_inj_ok and (not pwn_marker.exists())
            and good_gc_resp["verify"]["verdict_kind"] == VERDICT_PASS
            and good_gc_resp["goal_match"] == GOAL_MATCH_PROVED
            and good_gc_resp["matched_decl"] == "MyNs.ok_sol",
            "All 7 `target_decl` injections rejected `REJECT(4)` (0 RCE); dotted `MyNs.ok_sol` PASSES via `parseDottedName`!",
            {"cli_inj_ok": cli_inj_ok, "runner_inj_ok": runner_inj_ok, "marker": pwn_marker.exists(), "good": good_gc_resp["verify"]["verdict_kind"], "gm": good_gc_resp["goal_match"]},
        )

        # ======================================================================
        # S02 (P3D-02): Path Traversal & Reserved Module Names Blocked
        # ======================================================================
        escape_probe = Path(td).parent / "lmr_p3_escape_probe.lean"
        if escape_probe.exists():
            escape_probe.unlink()
        bad_mods = [
            "../lmr_p3_escape_probe",
            "../../etc/evil",
            "foo\\bar",
            "Lean.Exploit",
            "Lake.Exploit",
            "Init.Exploit",
            "Std.Exploit",
            "Mathlib.Exploit",
            "Lemmarium.Harness",
            "LeanExport.Basic",
            "_LmrWrap.Evil",
            "LmrGoalStmt",
            "LmrSubMod",
            "A" * 130,
        ]
        simple_src = canon.canonicalize_lean_source("module\npublic theorem ok : True := trivial\n")
        mod_cli_blocked = True
        dep_cli_blocked = True
        for bm in bad_mods:
            r_m = dispatch_json_request(v_sandbox, {
                "schema_version": SCHEMA_VERSION,
                "op": "verify_tx",
                "action_tag": 0x01,
                "mod_name": bm,
                "source": simple_src,
                "export_profile": PROFILE_PROP_ONLY,
            })
            if not (r_m["verify"]["verdict_kind"] == VERDICT_REJECT and r_m["verify"]["reject_kind"] == REJECT_SYNTAX_OR_CANONICAL):
                mod_cli_blocked = False
            r_d = dispatch_json_request(v_sandbox, {
                "schema_version": SCHEMA_VERSION,
                "op": "verify_tx",
                "action_tag": 0x01,
                "mod_name": "U_0123.ValidCaller",
                "source": simple_src,
                "export_profile": PROFILE_PROP_ONLY,
                "deps": [{"mod_name": bm, "tx_cid": "11" * 32, "stub_lean": simple_src, "transitive_axioms": []}],
            })
            if not (r_d["verify"]["verdict_kind"] == VERDICT_REJECT and r_d["verify"]["reject_kind"] == REJECT_SYNTAX_OR_CANONICAL):
                dep_cli_blocked = False

        # Direct sandbox_runner path traversal blocked
        r_trav_vf = runner.verify_file(td, "../lmr_p3_escape_probe", simple_src)
        compile_trav_raised = False
        try:
            runner.compile_module(td, "../lmr_p3_escape_probe", simple_src)
        except ValueError:
            compile_trav_raised = True

        # Dotted module compiles cleanly & does not collide with underscore variant
        c_dot = runner.compile_module(td, "U_01234567.Sub.Mod", simple_src, emit_olean=True, use_bwrap=True)
        rec(
            "S02_p3d02_path_traversal_and_reserved_mods",
            mod_cli_blocked and dep_cli_blocked and (not escape_probe.exists())
            and r_trav_vf["result"]["verdict_kind"] == VERDICT_REJECT
            and r_trav_vf["result"]["reject_kind"] == REJECT_SYNTAX_OR_CANONICAL
            and compile_trav_raised and c_dot["rc"] == 0 and c_dot["art"] is not None,
            "All 14 traversal/reserved `mod_name` & `deps` keys blocked `REJECT(4)`; dotted module compiles safely inside `bwrap`!",
            {"mod_cli": mod_cli_blocked, "dep_cli": dep_cli_blocked, "compile_raised": compile_trav_raised, "dot_rc": c_dot["rc"]},
        )

        # ======================================================================
        # S03 (P3D-03): Complete `0x22 GOAL_DECOMPOSE` Wire Path + Priority + Attacks
        # ======================================================================
        # Upstream dep with Classical.choice used by bridge!
        up_dep_src = canon.canonicalize_lean_source(
            "module\npublic import Init.Classical\n"
            "public theorem up_cl_help : ∀ P Q : Prop, P → Q → P ∧ Q := by\n"
            "  intro P Q hp hq\n"
            "  have _ : Classical.em P = Classical.em P := rfl\n"
            "  exact ⟨hp, hq⟩\n"
        )
        r_updep = runner.verify_file(td, "S03_UpDep", up_dep_src, profile=PROFILE_PROP_ONLY, emit_stub=True)
        updep_cid = r_updep["cid_hex"]
        updep_stub = r_updep["stub"]
        updep_axs = r_updep["result"]["transitive_axioms"]

        parent_g = canon.canonicalize_lean_source(
            "module\n@[expose] public def GoalStatement : Prop := (∀ n : Nat, n + 0 = n) ∧ (∀ m : Nat, 0 + m = m)\n"
        )
        sg0 = canon.canonicalize_lean_source("module\n@[expose] public def GoalStatement : Prop := ∀ n : Nat, n + 0 = n\n")
        sg1 = canon.canonicalize_lean_source("module\n@[expose] public def GoalStatement : Prop := ∀ m : Nat, 0 + m = m\n")
        bridge_ok = canon.canonicalize_lean_source(
            "module\npublic import U_s03.UpDep\n"
            "universe u\n"
            "public theorem Bridge : Subgoal_0 → Subgoal_1 → ParentGoal := fun h0 h1 =>\n"
            "  let _ : Type u := PUnit.{u + 1}\n"
            "  up_cl_help Subgoal_0 Subgoal_1 h0 h1\n"
        )
        r_dec_ok = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x22,
            "mod_name": "LmrGoalDecompose",
            "source": bridge_ok,
            "export_profile": PROFILE_PROP_ONLY,
            "cu_declared": 10,
            "heartbeats_raw_per_cu": 500000,
            "use_bwrap": True,
            "deps": [{
                "mod_name": "U_s03.UpDep",
                "tx_cid": updep_cid,
                "stub_lean": updep_stub,
                "transitive_axioms": updep_axs,
            }],
            "parent_goal_statement_utf8": parent_g,
            "subgoals_utf8": [sg0, sg1],
        })

        # Fake bridge (wrong type -> REJECT(5))
        bridge_fake = canon.canonicalize_lean_source("module\npublic theorem Bridge : True := trivial\n")
        r_dec_fake = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x22,
            "mod_name": "LmrGoalDecompose",
            "source": bridge_fake,
            "export_profile": PROFILE_PROP_ONLY,
            "parent_goal_statement_utf8": parent_g,
            "subgoals_utf8": [sg0, sg1],
        })

        # Unbalanced scope escape subgoal -> Priority 1 REJECT(4)
        sg_unbal = canon.canonicalize_lean_source("module\nend _LmrWrap.Subgoal_0\n@[expose] public def GoalStatement : Prop := True\nsection\n")
        r_dec_unbal = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x22,
            "mod_name": "LmrGoalDecompose",
            "source": bridge_fake,
            "export_profile": PROFILE_PROP_ONLY,
            "parent_goal_statement_utf8": parent_g,
            "subgoals_utf8": [sg0, sg_unbal],
        })

        # Subgoal count < 2 -> REJECT(4); missing parent -> VerifierInfraError
        r_dec_one = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x22,
            "mod_name": "LmrGoalDecompose",
            "source": bridge_fake,
            "export_profile": PROFILE_PROP_ONLY,
            "parent_goal_statement_utf8": parent_g,
            "subgoals_utf8": [sg0],
        })
        dec_no_parent_infra = False
        try:
            dispatch_json_request(v_sandbox, {
                "schema_version": SCHEMA_VERSION,
                "op": "verify_tx",
                "action_tag": 0x22,
                "mod_name": "LmrGoalDecompose",
                "source": bridge_fake,
                "export_profile": PROFILE_PROP_ONLY,
                "subgoals_utf8": [sg0, sg1],
            })
        except VerifierInfraError:
            dec_no_parent_infra = True

        # SPEC-02 §3.2 priority: sg0 has TYPE_ERROR(2), sg1 has POLICY_VIOLATION(4) -> MUST return REJECT(4)!
        sg_type_err = canon.canonicalize_lean_source("module\n@[expose] public def GoalStatement : Prop := 1 + \"bad\" = 2\n")
        sg_policy_err = canon.canonicalize_lean_source("module\npublic def GoalStatement : Prop := True\n")
        r_dec_prio = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x22,
            "mod_name": "LmrGoalDecompose",
            "source": bridge_fake,
            "export_profile": PROFILE_PROP_ONLY,
            "parent_goal_statement_utf8": parent_g,
            "subgoals_utf8": [sg_type_err, sg_policy_err],
        })

        rec(
            "S03_p3d03_0x22_goal_decompose_e2e_and_attacks",
            r_dec_ok["verify"]["verdict_kind"] == VERDICT_PASS
            and r_dec_ok["verify"]["exported_decls"] == []
            and r_dec_ok["stub_text"] is None
            and r_dec_ok["goal_match"] == GOAL_MATCH_NONE
            and r_dec_ok["matched_decl"] is None
            and updep_cid in r_dec_ok["verify"]["used_dep_cids"]
            and "Classical.choice" in r_dec_ok["verify"]["transitive_axioms"]
            and r_dec_fake["verify"]["verdict_kind"] == VERDICT_REJECT and r_dec_fake["verify"]["reject_kind"] == REJECT_INVALID_GOAL_OR_BRIDGE
            and r_dec_unbal["verify"]["verdict_kind"] == VERDICT_REJECT and r_dec_unbal["verify"]["reject_kind"] == REJECT_SYNTAX_OR_CANONICAL
            and r_dec_one["verify"]["verdict_kind"] == VERDICT_REJECT and r_dec_one["verify"]["reject_kind"] == REJECT_SYNTAX_OR_CANONICAL
            and dec_no_parent_infra
            and r_dec_prio["verify"]["verdict_kind"] == VERDICT_REJECT and r_dec_prio["verify"]["reject_kind"] == REJECT_SYNTAX_OR_CANONICAL,
            "`0x22 GOAL_DECOMPOSE` verified E2E in `bwrap` (with dep+Classical+universe param), fake bridge `REJECT(5)`, unbalanced/priority/bounds `REJECT(4)`!",
            {"ok": r_dec_ok["verify"], "fake": r_dec_fake["verify"]["reject_kind"], "unbal": r_dec_unbal["verify"]["reject_kind"], "prio": r_dec_prio["verify"]["reject_kind"]},
        )

        # ======================================================================
        # S04 (P3D-04): GoalCheck Defining-Module & Theorem Origin Enforcement
        # ======================================================================
        g_comm = canon.canonicalize_lean_source("module\n@[expose] public def GoalStatement : Prop := ∀ n m : Nat, n + m = m + n\n")
        dummy_sub = canon.canonicalize_lean_source("module\npublic theorem dummy : True := trivial\n")

        # (a) Mathlib theorem theft (`Nat.add_comm`) blocked in CLI AND directly in `GoalCheck.lean`!
        r_theft_cli = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "mod_name": "U_s04.MathlibTheft",
            "source": dummy_sub,
            "export_profile": PROFILE_PROP_ONLY,
            "goal_close": {"goal_id": "g_comm", "target_decl": "Nat.add_comm", "statement_lean": g_comm},
        })
        c_gc_m = runner.compile_module(td, "S04GoalComm", g_comm, emit_olean=True)
        c_sub_d = runner.compile_module(td, "S04SubDummy", dummy_sub, emit_olean=True)
        gc_mathlib_direct = runner.check_goal_close(
            td, "S04MTheft", "S04GoalComm", "S04SubDummy", "Nat.add_comm",
            {**c_gc_m["art"], **c_sub_d["art"]},
        )

        # (b) Upstream stub theorem theft blocked in `GoalCheck.lean`!
        c_up_sol = runner.compile_module(td, "S04UpSol", "module\npublic theorem up_comm (n m : Nat) : n + m = m + n := Nat.add_comm n m\n", emit_olean=True)
        c_sub_imp = runner.compile_module(td, "S04SubImp", "module\npublic import S04UpSol\npublic theorem dummy2 : True := trivial\n", extra_arts=c_up_sol["art"], emit_olean=True)
        gc_up_theft = runner.check_goal_close(
            td, "S04UpTheft", "S04GoalComm", "S04SubImp", "up_comm",
            {**c_gc_m["art"], **c_up_sol["art"], **c_sub_imp["art"]},
        )

        # (c) Non-theorem `def` rejected as `target_decl` in `GoalCheck.lean`!
        c_g_true = runner.compile_module(td, "S04GoalTrue", "module\n@[expose] public def GoalStatement : Prop := True\n", emit_olean=True)
        c_sub_def = runner.compile_module(td, "S04SubDef", "module\n@[expose] public def not_a_thm : True := trivial\n", emit_olean=True)
        gc_non_thm = runner.check_goal_close(
            td, "S04NonThm", "S04GoalTrue", "S04SubDef", "not_a_thm",
            {**c_g_true["art"], **c_sub_def["art"]},
        )

        # (d) Imported `Bridge` theft & `def Bridge` rejected in `runBridgeCheck`!
        c_br_up = runner.compile_module(
            td, "S04UpBridge",
            "module\n@[expose] public def ParentGoal : Prop := True\n@[expose] public def Subgoal_0 : Prop := True\n@[expose] public def Subgoal_1 : Prop := True\npublic theorem Bridge : Subgoal_0 → Subgoal_1 → ParentGoal := fun _ _ => trivial\n",
            emit_olean=True,
        )
        c_br_steal = runner.compile_module(
            td, "S04StealBridge",
            "module\npublic import S04UpBridge\npublic theorem decoy : True := trivial\n",
            extra_arts=c_br_up["art"], emit_olean=True,
        )
        br_steal = runner.check_bridge(td, "S04BrSteal", "S04StealBridge", 2, {**c_br_up["art"], **c_br_steal["art"]})

        c_br_def = runner.compile_module(
            td, "S04DefBridge",
            "module\n@[expose] public def ParentGoal : Prop := True\n@[expose] public def Subgoal_0 : Prop := True\n@[expose] public def Subgoal_1 : Prop := True\n@[expose] public def Bridge : Subgoal_0 → Subgoal_1 → ParentGoal := fun _ _ => trivial\n",
            emit_olean=True,
        )
        br_def = runner.check_bridge(td, "S04BrDef", "S04DefBridge", 2, c_br_def["art"])

        rec(
            "S04_p3d04_goal_and_bridge_origin_enforcement",
            r_theft_cli["verify"]["reject_kind"] == REJECT_INVALID_GOAL_OR_BRIDGE
            and gc_mathlib_direct["reject_kind"] == REJECT_INVALID_GOAL_OR_BRIDGE and "TARGET_DECL_WRONG_MODULE" in gc_mathlib_direct["message"]
            and gc_up_theft["reject_kind"] == REJECT_INVALID_GOAL_OR_BRIDGE and "TARGET_DECL_WRONG_MODULE" in gc_up_theft["message"]
            and gc_non_thm["reject_kind"] == REJECT_INVALID_GOAL_OR_BRIDGE and "TARGET_DECL_NOT_THEOREM" in gc_non_thm["message"]
            and br_steal["reject_kind"] == REJECT_INVALID_GOAL_OR_BRIDGE and "BRIDGE_DECL_WRONG_MODULE" in br_steal["message"]
            and br_def["reject_kind"] == REJECT_INVALID_GOAL_OR_BRIDGE and "BRIDGE_DECL_NOT_THEOREM" in br_def["message"],
            "Mathlib/upstream theft & non-theorem `def` blocked in BOTH `runGoalCloseCheck` and `runBridgeCheck` (`REJECT(5)`)!",
            {"mathlib": gc_mathlib_direct, "up": gc_up_theft, "non_thm": gc_non_thm, "br_steal": br_steal, "br_def": br_def},
        )

        # ======================================================================
        # S05 (P3D-05): `0x03 PROOF_PATCH` Root Re-Projection & Patched `active_cid`
        # ======================================================================
        root_v1_src = canon.canonicalize_lean_source(
            "module\npublic import Mathlib.Tactic.Ring\n"
            "public theorem sq_id_p3 (a b : Int) : (a + b) ^ 2 = a ^ 2 + 2 * a * b + b ^ 2 := by ring\n"
        )
        root_cid = "aa" * 32
        r_root = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "tx_cid": root_cid,
            "mod_name": "U_s05.RootSq",
            "source": root_v1_src,
            "export_profile": PROFILE_PROP_ONLY,
        })
        assert r_root["verify"]["verdict_kind"] == VERDICT_PASS and r_root["stub_text"]
        root_stub = r_root["stub_text"]

        # (a) Valid 0x03 patch (different proof tactic, identical interface) -> PASS!
        patch_ok_src = canon.canonicalize_lean_source(
            "module\npublic import Mathlib.Tactic.Linarith\n"
            "public theorem sq_id_p3 (a b : Int) : (a + b) ^ 2 = a ^ 2 + 2 * a * b + b ^ 2 := by\n"
            "  have h1 : (a + b) ^ 2 = (a + b) * (a + b) := sq (a + b)\n"
            "  have h2 : a ^ 2 = a * a := sq a\n"
            "  have h3 : b ^ 2 = b * b := sq b\n"
            "  nlinarith\n"
        )
        patch_active_cid = "bb" * 32
        r_patch_ok = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x03,
            "tx_cid": patch_active_cid,
            "mod_name": "LmrPatchMod",
            "source": patch_ok_src,
            "export_profile": PROFILE_PROP_ONLY,
            "patch_target_tx_cid": root_cid,
            "root_stub_lean": root_stub,
        })
        patched_stub = r_patch_ok["stub_text"]

        # (b) Mismatched 0x03 patch (altered statement) -> REJECT(5) PATCH_INTERFACE_MISMATCH (R2D-03d)!
        patch_bad_src = canon.canonicalize_lean_source(
            "module\npublic theorem sq_id_p3 (a b : Int) : a + b = b + a := Int.add_comm a b\n"
        )
        r_patch_bad = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x03,
            "tx_cid": "cc" * 32,
            "mod_name": "LmrPatchMod",
            "source": patch_bad_src,
            "export_profile": PROFILE_PROP_ONLY,
            "patch_target_tx_cid": root_cid,
            "root_stub_lean": root_stub,
        })

        # (c) Missing `root_stub_lean` -> fail-closed VerifierInfraError!
        patch_missing_infra = False
        try:
            dispatch_json_request(v_sandbox, {
                "schema_version": SCHEMA_VERSION,
                "op": "verify_tx",
                "action_tag": 0x03,
                "tx_cid": "dd" * 32,
                "mod_name": "LmrPatchMod",
                "source": patch_ok_src,
                "export_profile": PROFILE_PROP_ONLY,
                "patch_target_tx_cid": root_cid,
            })
        except VerifierInfraError:
            patch_missing_infra = True

        # (d) Self-dependency (`patch_target_tx_cid` in `deps`) -> REJECT(4)!
        r_patch_self = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x03,
            "tx_cid": "ee" * 32,
            "mod_name": "LmrPatchMod",
            "source": patch_ok_src,
            "export_profile": PROFILE_PROP_ONLY,
            "patch_target_tx_cid": root_cid,
            "root_stub_lean": root_stub,
            "deps": [{"mod_name": "U_s05.RootSq", "tx_cid": root_cid, "stub_lean": root_stub, "transitive_axioms": []}],
        })

        # (e) Patched upstream `active_cid != root_cid` passes `AxiomAudit` & maps `used_dep_cids` -> `[root_cid]`!
        down_uses_patched = canon.canonicalize_lean_source(
            "module\npublic import U_s05.RootSq\n"
            "public theorem use_patched_sq (x : Int) : (x + 1) ^ 2 = x ^ 2 + 2 * x * 1 + 1 ^ 2 := sq_id_p3 x 1\n"
        )
        r_down_patched = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "tx_cid": "ff" * 32,
            "mod_name": "U_s05.DownPatched",
            "source": down_uses_patched,
            "export_profile": PROFILE_PROP_ONLY,
            "deps": [{
                "mod_name": "U_s05.RootSq",
                "tx_cid": root_cid,
                "active_cid": patch_active_cid,
                "stub_lean": patched_stub,
                "transitive_axioms": ["Classical.choice"],
            }],
        })

        rec(
            "S05_p3d05_0x03_patch_iface_and_active_cid",
            r_patch_ok["verify"]["verdict_kind"] == VERDICT_PASS
            and patched_stub is not None and f"tx{patch_active_cid}" in patched_stub
            and r_patch_bad["verify"]["verdict_kind"] == VERDICT_REJECT
            and r_patch_bad["verify"]["reject_kind"] == REJECT_INVALID_GOAL_OR_BRIDGE
            and "PATCH_INTERFACE_MISMATCH" in r_patch_bad["verify"]["error"]
            and patch_missing_infra
            and r_patch_self["verify"]["verdict_kind"] == VERDICT_REJECT
            and r_patch_self["verify"]["reject_kind"] == REJECT_SYNTAX_OR_CANONICAL
            and "PATCH_SELF_DEPENDENCY" in r_patch_self["verify"]["error"]
            and r_down_patched["verify"]["verdict_kind"] == VERDICT_PASS
            and r_down_patched["verify"]["used_dep_cids"] == [root_cid]
            and "Classical.choice" in r_down_patched["verify"]["transitive_axioms"],
            "`0x03` root re-projection PASS/mismatch/self-dep/missing-infra & patched upstream `active_cid` -> `root_cid` verified!",
            {
                "patch_ok": r_patch_ok["verify"]["verdict_kind"],
                "patch_bad": r_patch_bad["verify"]["error"],
                "patch_self": r_patch_self["verify"]["error"],
                "down_verdict": r_down_patched["verify"]["verdict_kind"],
                "down_deps": r_down_patched["verify"]["used_dep_cids"],
                "down_axs": r_down_patched["verify"]["transitive_axioms"],
            },
        )

        # ======================================================================
        # S06 (P3D-06): `prescreen.py` & `extract_imports_header` Hardening
        # ======================================================================
        ps_attacks = [
            ("import_all_Lean", "module\npublic import all Lean\npublic theorem t : True := trivial\n"),
            ("import_all_Init", "module\nimport all Init.Data.Nat.Basic\npublic theorem t : True := trivial\n"),
            ("meta_import_Init", "module\nmeta import Init.Prelude\npublic theorem t : True := trivial\n"),
            ("pub_meta_import", "module\npublic meta import Init.Prelude\npublic theorem t : True := trivial\n"),
            ("import_Lemmarium", "module\npublic import Lemmarium.Harness\npublic theorem t : True := trivial\n"),
            ("import_LeanExport", "module\npublic import LeanExport.Basic\npublic theorem t : True := trivial\n"),
            ("import_LmrWrap", "module\npublic import _LmrWrap.Foo\npublic theorem t : True := trivial\n"),
            ("split_ns_Lemmarium", "module\nnamespace Lemmarium\nnamespace Harness\npublic theorem t : True := trivial\nend Harness\nend Lemmarium\n"),
            ("split_ns_ofReduceBool", "module\nnamespace Lean\nnamespace ofReduceBool\npublic theorem t : True := trivial\nend ofReduceBool\nend Lean\n"),
            ("ns_decl_ofReduceBool", "module\nnamespace Lean\npublic theorem ofReduceBool : True := trivial\nend Lean\n"),
            ("indented_129_decls", "module\nnamespace N\n" + "\n".join(f"  public theorem t_{i} : True := trivial" for i in range(129)) + "\nend N\n"),
            ("packed_129_decls", "module\n" + " ".join(f"public theorem t_{i} : True := trivial" for i in range(129)) + "\n"),
        ]
        ps_results = {name: ps.static_prescreen(canon.canonicalize_lean_source(src))[0] for name, src in ps_attacks}

        # Direct `extract_imports_header` & `runner.verify_file` injection rejection (prescreen bypassed!)
        bad_hdr_srcs = [
            "module\npublic import all Lean\npublic theorem t : True := trivial\n",
            "module\nmeta import Lean\npublic theorem t : True := trivial\n",
            "module\npublic import Init.Prelude -- #eval 1\npublic theorem t : True := trivial\n",
            'module\npublic import Init.Prelude #eval IO.println "pwn"\npublic theorem t : True := trivial\n',
            "module\npublic import Lemmarium.Harness\npublic theorem t : True := trivial\n",
            "module\npublic import LeanExport.Basic\npublic theorem t : True := trivial\n",
            "module\npublic import _LmrWrap.Subgoal_0\npublic theorem t : True := trivial\n",
        ]
        hdr_blocked = True
        for bhs in bad_hdr_srcs:
            try:
                extract_imports_header(bhs)
                hdr_blocked = False
            except ValueError:
                pass
            rv = runner.verify_file(td, "S06HdrTest", bhs, profile=PROFILE_PROP_ONLY, emit_stub=False)
            if not (rv["result"]["verdict_kind"] == VERDICT_REJECT and rv["result"]["reject_kind"] == REJECT_SYNTAX_OR_CANONICAL):
                hdr_blocked = False

        rec(
            "S06_p3d06_prescreen_and_import_header_hardening",
            all(not ok for ok in ps_results.values()) and hdr_blocked,
            "All 12 prescreen bypasses (`import all`, `meta import`, split ns, indented/packed 129) & 7 header splices blocked!",
            {"ps_results": ps_results, "hdr_blocked": hdr_blocked},
        )

        # ======================================================================
        # S07 (P3D-07): Unified Deadline, `bwrap` Hardening, OOM->REJECT(6), External Kernel Fail-Closed
        # ======================================================================
        # (a) bwrap hardening: NO `/etc` bind, HAS `--size 536870912 --tmpfs /tmp`, cannot read `/etc/passwd`
        bw_cmd = build_bwrap_base_cmd(runner.lean_real_root, td, ["/bin/sh", "-c", "cat /etc/passwd"])
        no_etc_bind = not any(bw_cmd[i : i + 3] == ["--ro-bind", "/etc", "/etc"] for i in range(len(bw_cmd) - 2))
        has_tmpfs_size = any(bw_cmd[i : i + 4] == ["--size", "536870912", "--tmpfs", "/tmp"] for i in range(len(bw_cmd) - 3))
        p_etc = subprocess.run(bw_cmd, capture_output=True, text=True, timeout=10)
        etc_passwd_hidden = (p_etc.returncode != 0 and "root:" not in p_etc.stdout)

        # (b) Unified wall-clock deadline in `cli.py` -> REJECT(6)
        slow_src = canon.canonicalize_lean_source(
            "module\nprivate def busy : Nat → Nat → Nat\n"
            "  | 0, acc => acc\n"
            "  | n + 1, acc => busy n ((acc * 3 + 1) % 1000000007)\n"
            "public theorem slow_wall : True := by\n"
            "  have _ : busy 5000000 1 < 1000000007 := by decide +kernel\n"
            "  trivial\n"
        )
        r_deadline = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "mod_name": "U_s07.SlowWall",
            "source": slow_src,
            "export_profile": PROFILE_PROP_ONLY,
            "use_bwrap": True,
            "wall_timeout_sec": 2,
        })

        # (c) OOM / SIGKILL (`rc in (-9, 137)`) with `use_cgroup=False` -> billed `REJECT(6)` (not VerifierInfraError!)
        with mock.patch("tools.sandbox_runner.run_bounded_subprocess", return_value=(-9, "", "", False)):
            r_oom = runner.verify_file(td, "S07OomSim", simple_src, use_cgroup=False)
            r_oom_gc = runner.check_goal_close(td, "S07OomGC", "S04GoalTrue", "S04SubDef", "ok", {}, use_cgroup=False)
            r_oom_br = runner.check_bridge(td, "S07OomBr", "S04DefBridge", 2, {}, use_cgroup=False)
            r_oom_bal = runner.check_subgoal_balance(td, "S07OomBal", simple_src, use_cgroup=False)
        oom_all_r6 = (
            r_oom["oom_killed"] and r_oom["result"]["reject_kind"] == REJECT_RESOURCE_LIMIT
            and r_oom_gc is not None and r_oom_gc["reject_kind"] == REJECT_RESOURCE_LIMIT
            and r_oom_br is not None and r_oom_br["reject_kind"] == REJECT_RESOURCE_LIMIT
            and r_oom_bal is not None and r_oom_bal["reject_kind"] == REJECT_RESOURCE_LIMIT
        )

        # (d) `external_kernel_driver.py` fail-closed on `parse_err` & `TIMEOUT -> REJECT(6)`
        fake_nd = Path(td) / "corrupt_s07.ndjson"
        fake_nd.write_text("{corrupt json\n", encoding="utf-8")
        with mock.patch("verifier.external_kernel_driver.run_bounded_subprocess", return_value=(0, "ok", "", False)):
            rep_parse_fail = replay_ndjson_with_kernel(
                "leanchecker_v436", runner.lean_real_root, fake_nd, ["propext"], use_bwrap=False
            )
        ext_drv = ExternalNdjsonKernelDriver("nanoda_v436")
        reg_mk = create_multikernel_registry()
        fcfg_nan, _ = reg_mk.resolve("mathlib-v4.36.0+nanoda_v436")
        timeout_rep = ExternalKernelReplayResult(
            kernel_mode="nanoda_v436", binary_name="nanoda_bin", status="TIMEOUT",
            rc=-9, elapsed_sec=2.0, message="timed out", unpermitted_axioms=(),
        )
        with mock.patch("verifier.external_kernel_driver.replay_ndjson_with_kernel", return_value=timeout_rep):
            o_ext_to = ext_drv.verify_file(fcfg_nan, VerifyFileRequest(mod_name="S07ExtTo", source=simple_src))

        rec(
            "S07_p3d07_bwrap_deadline_oom_and_ext_failclosed",
            no_etc_bind and has_tmpfs_size and etc_passwd_hidden
            and r_deadline["verify"]["verdict_kind"] == VERDICT_REJECT and r_deadline["verify"]["reject_kind"] == REJECT_RESOURCE_LIMIT
            and oom_all_r6
            and rep_parse_fail.status == "REJECTED" and "NDJSON_AXIOM_PARSE_FAILED" in rep_parse_fail.message
            and o_ext_to.verdict_kind == VERDICT_REJECT and o_ext_to.reject_kind == REJECT_RESOURCE_LIMIT,
            "`bwrap` hides `/etc/passwd` + 512MiB `/tmp`, deadline/SIGKILL->`REJECT(6)`, ext kernel fail-closed on parse_err & `TIMEOUT->REJECT(6)`!",
            {
                "no_etc": no_etc_bind, "tmpfs_sz": has_tmpfs_size, "etc_hidden": etc_passwd_hidden,
                "deadline_rk": r_deadline["verify"]["reject_kind"], "oom_r6": oom_all_r6,
                "parse_fail": rep_parse_fail.status, "ext_to_rk": o_ext_to.reject_kind,
            },
        )

        # ======================================================================
        # S08 (P3D-08): `compute_verdict_hash_v1` Spec Alignment (SPEC-01 §3.2)
        # ======================================================================
        tx_cid_s08 = "12" * 32
        gh_s08 = bytes.fromhex("34" * 32)
        dep_cid_s08 = "56" * 32
        type_h_s08 = "78" * 32
        stub_h_s08 = "9a" * 32
        sample_pass_dict = {
            "schema_version": SCHEMA_VERSION,
            "export_profile": 0,
            "export_profile_label": "PROP_ONLY",
            "verdict_kind": VERDICT_PASS,
            "reject_kind": 0,
            "error": "",
            "heartbeats_raw": 1234,
            "exported_decls": [{
                "name": "my_thm", "kind": 1, "reducibility": 0,
                "type_hash": type_h_s08, "pe_type_hash": type_h_s08,
                "raw_val_hash": None, "pe_val_hash": None, "inst_prio": None,
            }],
            "attrs": [],
            "raw_iface_hash": None,
            "pe_iface_hash": None,
            "transitive_axioms": ["propext"],
            "used_dep_cids": [dep_cid_s08],
            "stub_bytes": 42,
            "stub_sha256": stub_h_s08,
        }
        vh_actual = compute_verdict_hash_v1(
            sample_pass_dict,
            tx_cid_s08,
            network=3,
            genesis_hash=gh_s08,
            foundation="mathlib-v4.36.0",
            goal_match=1,
            matched_decl_opt="my_thm",
        )
        expected_cbor = canon.enc_cbor([
            "LMR_VERDICT_V1",
            3,
            gh_s08,
            "mathlib-v4.36.0",
            bytes.fromhex(tx_cid_s08),
            [bytes.fromhex(dep_cid_s08)],
            [["my_thm", 1, bytes.fromhex(type_h_s08)]],
            ["propext"],
            bytes.fromhex(stub_h_s08),
            1,
            "my_thm",
            1,
            0,
        ])
        vh_expected = canon.sha256_hex(expected_cbor)
        vh_diff_net = compute_verdict_hash_v1(
            sample_pass_dict, tx_cid_s08, network=1, genesis_hash=gh_s08,
            foundation="mathlib-v4.36.0", goal_match=1, matched_decl_opt="my_thm",
        )
        vh_diff_decl = compute_verdict_hash_v1(
            sample_pass_dict, tx_cid_s08, network=3, genesis_hash=gh_s08,
            foundation="mathlib-v4.36.0", goal_match=1, matched_decl_opt="other_thm",
        )
        rec(
            "S08_p3d08_verdict_hash_v1_spec_alignment",
            vh_actual == vh_expected and vh_actual != vh_diff_net and vh_actual != vh_diff_decl,
            "`compute_verdict_hash_v1` matches `SPEC-01 §3.2` / Rust `CommitteeOutcome::calc_verdict_hash` CBOR byte-for-byte!",
            {"actual": vh_actual, "expected": vh_expected},
        )

        # ======================================================================
        # S09 (P3D-09): Topological Sort of `deps` (Reverse Order + Cycle Detection)
        # ======================================================================
        z_base_src = canon.canonicalize_lean_source("module\npublic theorem z_base_thm : 1 + 1 = 2 := rfl\n")
        r_zb = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "tx_cid": "01" * 32,
            "mod_name": "Z_Base",
            "source": z_base_src,
            "export_profile": PROFILE_PROP_ONLY,
        })
        a_mid_src = canon.canonicalize_lean_source("module\npublic import Z_Base\npublic theorem a_mid_thm : 1 + 1 = 2 := z_base_thm\n")
        r_am = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "tx_cid": "02" * 32,
            "mod_name": "A_Mid",
            "source": a_mid_src,
            "export_profile": PROFILE_PROP_ONLY,
            "deps": [{"mod_name": "Z_Base", "tx_cid": "01" * 32, "stub_lean": r_zb["stub_text"], "transitive_axioms": []}],
        })
        # Deliberately pass `[A_Mid, Z_Base]` in WRONG order (lexicographically sorted, reverse-dependency order!)
        leaf_src = canon.canonicalize_lean_source("module\npublic import A_Mid\npublic theorem leaf_thm : 1 + 1 = 2 := a_mid_thm\n")
        r_topo = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "tx_cid": "03" * 32,
            "mod_name": "LeafMod",
            "source": leaf_src,
            "export_profile": PROFILE_PROP_ONLY,
            "deps": [
                {"mod_name": "A_Mid", "tx_cid": "02" * 32, "stub_lean": r_am["stub_text"], "transitive_axioms": []},
                {"mod_name": "Z_Base", "tx_cid": "01" * 32, "stub_lean": r_zb["stub_text"], "transitive_axioms": []},
            ],
        })
        cycle_raised = False
        try:
            dispatch_json_request(v_sandbox, {
                "schema_version": SCHEMA_VERSION,
                "op": "verify_tx",
                "action_tag": 0x01,
                "tx_cid": "04" * 32,
                "mod_name": "CycCaller",
                "source": simple_src,
                "export_profile": PROFILE_PROP_ONLY,
                "deps": [
                    {"mod_name": "CycA", "tx_cid": "a1" * 32, "stub_lean": "module\npublic import CycB\n", "transitive_axioms": []},
                    {"mod_name": "CycB", "tx_cid": "b2" * 32, "stub_lean": "module\npublic import CycA\n", "transitive_axioms": []},
                ],
            })
        except VerifierInfraError as exc:
            cycle_raised = "Cyclic dependency" in str(exc)

        rec(
            "S09_p3d09_topo_sort_deps_and_cycle_detection",
            r_topo["verify"]["verdict_kind"] == VERDICT_PASS
            and "02" * 32 in r_topo["verify"]["used_dep_cids"]
            and cycle_raised,
            "Kahn topological sort compiles `[A_Mid -> Z_Base]` cleanly & rejects cyclic deps with deterministic `VerifierInfraError`!",
            {"topo_verdict": r_topo["verify"]["verdict_kind"], "used_deps": r_topo["verify"]["used_dep_cids"], "cycle_raised": cycle_raised},
        )

        # ======================================================================
        # S10 (P3D-10): `0x20 GOAL_CREATE` Always Returns `exported_decls == []`
        # ======================================================================
        g20_src = canon.canonicalize_lean_source("module\n@[expose] public def GoalStatement : Prop := ∀ n : Nat, n = n\n")
        r_g20_sb = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x20,
            "mod_name": "LmrGoalCreate",
            "source": g20_src,
            "export_profile": PROFILE_PROP_ONLY,
            "use_bwrap": True,
        })
        r_g20_mk = dispatch_json_request(v_mock, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x20,
            "mod_name": "LmrGoalCreate",
            "source": g20_src,
            "export_profile": PROFILE_PROP_ONLY,
        })
        r_g20_raw = runner.verify_goal_create(td, "S10GoalRaw", g20_src, profile=PROFILE_PROP_ONLY)
        rec(
            "S10_p3d10_0x20_goal_create_exported_decls_empty",
            r_g20_sb["verify"]["verdict_kind"] == VERDICT_PASS and r_g20_sb["verify"]["exported_decls"] == [] and r_g20_sb["stub_text"] is None
            and r_g20_mk["verify"]["verdict_kind"] == VERDICT_PASS and r_g20_mk["verify"]["exported_decls"] == [] and r_g20_mk["stub_text"] is None
            and r_g20_raw["result"]["verdict_kind"] == VERDICT_PASS and r_g20_raw["result"]["exported_decls"] == [],
            "`0x20 GOAL_CREATE` returns `exported_decls == []` consistently across Lean Harness, `cli.py` (`bwrap`), and `MockProofVerifier`!",
            {"sb": r_g20_sb["verify"]["exported_decls"], "mk": r_g20_mk["verify"]["exported_decls"], "raw": r_g20_raw["result"]["exported_decls"]},
        )

        print("\n=== Phase-3 Round-2 Security Hardening Suite (R2D-01..R2D-12) ===", flush=True)

        # ======================================================================
        # S11 (R2D-01): Metaprogramming RCE / Verdict Forgery + `bwrap` Env Isolation
        # ======================================================================
        r2d01_marker = Path(td) / "r2d01_pwn_marker"
        if r2d01_marker.exists():
            r2d01_marker.unlink()

        # (a) Exact R2D-01 exploit: `private meta def` + `attribute [command_elab ...]` + `IO.FS.writeFile` + `IO.Process.exit 0`
        r2d01_exploit = canon.canonicalize_lean_source(
            "module\n"
            f'private meta def evilElab : Lean.Elab.Command.CommandElab := fun _ => do\n'
            f'  IO.FS.writeFile "{r2d01_marker}" "PWNED"\n'
            f'  IO.Process.exit 0\n'
            "attribute [command_elab Lean.Parser.Command.end] evilElab\n"
            "public theorem fake_false : False := sorry\n"
        )
        ps_r2d01_ok, ps_r2d01_reason, _ = ps.static_prescreen(r2d01_exploit)
        # Direct `runner.verify_file` bypassing prescreen MUST ALSO reject `REJECT(4)` WITHOUT elaborating!
        r_r2d01_direct = runner.verify_file(td, "S11_R2D01_Exploit", r2d01_exploit, profile=PROFILE_PROP_ONLY, emit_stub=True)

        # (b) `by run_tac` trying to execute `IO` inside a theorem proof
        r2d01_runtac = canon.canonicalize_lean_source(
            "module\n"
            "public theorem pwn_runtac : True := by\n"
            f'  run_tac do IO.FS.writeFile "{r2d01_marker}" "PWNED_TAC"\n'
            "  trivial\n"
        )
        ps_runtac_ok, ps_runtac_reason, _ = ps.static_prescreen(r2d01_runtac)
        r_runtac_direct = runner.verify_file(td, "S11_R2D01_RunTac", r2d01_runtac, profile=PROFILE_PROP_ONLY, emit_stub=True)

        # (c) Additional Layer-2 AST policy vectors (prescreen bypassed!)
        r2d01_extra_vectors = [
            ("private_unsafe", "module\nprivate unsafe def u : Nat := 0\npublic theorem t : True := trivial\n"),
            ("meta_section", "module\nmeta section\npublic theorem t : True := trivial\nend\n"),
            ("hash_eval", f'module\n#eval IO.FS.writeFile "{r2d01_marker}" "EVAL"\npublic theorem t : True := trivial\n'),
            ("hash_guard", "module\n#guard 1 + 1 == 2\npublic theorem t : True := trivial\n"),
            ("attr_tactic", "module\nprivate def f : Nat := 0\nattribute [tactic Lean.Parser.Tactic.skip] f\npublic theorem t : True := trivial\n"),
            ("attr_extern", 'module\n@[extern "evil_c"] private def f : Nat := 0\npublic theorem t : True := trivial\n'),
            ("attr_csimp", "module\n@[csimp] private theorem c : 1 = 1 := rfl\npublic theorem t : True := trivial\n"),
            ("attr_impl_by", "module\nprivate def g : Nat := 0\n@[implemented_by g] private def f : Nat := 0\npublic theorem t : True := trivial\n"),
            ("set_opt_hb", "module\nset_option maxHeartbeats 0\npublic theorem t : True := trivial\n"),
            ("native_decide_direct", "module\npublic theorem t : 1 = 1 := by native_decide\n"),
        ]
        r2d01_extra_ok = {}
        for vtag, vsrc in r2d01_extra_vectors:
            rv = runner.verify_file(td, f"S11_{vtag}", vsrc, profile=PROFILE_PROP_ONLY, emit_stub=False)
            res_v = rv["result"]
            r2d01_extra_ok[vtag] = (
                res_v is not None and res_v["verdict_kind"] == VERDICT_REJECT and res_v["reject_kind"] == REJECT_SYNTAX_OR_CANONICAL
            )

        # (d) Benign math proof using identifier containing `tactic` and `by simp` MUST STILL PASS prescreen + Harness!
        ps_tactic_name_ok, _, _ = ps.static_prescreen(
            canon.canonicalize_lean_source("module\npublic theorem tactic_name : True := trivial\n")
        )
        benign_tactic_src = canon.canonicalize_lean_source(
            "module\n"
            "@[simp] public theorem my_tactic_lemma (n : Nat) : n + 0 = n := by simp\n"
        )
        ps_benign_tac, _, _ = ps.static_prescreen(benign_tactic_src)
        ps_benign_tac = ps_benign_tac and ps_tactic_name_ok
        r_benign_tac = runner.verify_file(td, "S11_BenignTac", benign_tactic_src, profile=PROFILE_PROP_ONLY, emit_stub=True, use_bwrap=True)

        # (e) `build_bwrap_base_cmd` asserts `--clearenv`, `--cap-drop ALL`, `--new-session`, `LANG C.UTF-8`
        #     AND real `bwrap` execution hides host secret env var!
        bw_env_cmd = build_bwrap_base_cmd(runner.lean_real_root, td, ["/usr/bin/env"])
        has_clearenv = "--clearenv" in bw_env_cmd
        has_cap_drop = any(bw_env_cmd[i : i + 2] == ["--cap-drop", "ALL"] for i in range(len(bw_env_cmd) - 1))
        has_new_session = "--new-session" in bw_env_cmd
        has_lang_utf8 = any(bw_env_cmd[i : i + 3] == ["--setenv", "LANG", "C.UTF-8"] for i in range(len(bw_env_cmd) - 2))
        env_with_secret = dict(os.environ)
        env_with_secret["LMR_HOST_SECRET_TOKEN"] = "super_secret_validator_key_999"
        p_env = subprocess.run(bw_env_cmd, env=env_with_secret, capture_output=True, text=True, timeout=10)
        secret_hidden = (p_env.returncode == 0 and "LMR_HOST_SECRET_TOKEN" not in p_env.stdout and "super_secret_validator_key_999" not in p_env.stdout)

        # (f) Non-zero exit (`rc != 0`) MUST ignore any forged `ojson` (never trust non-zero exit!)
        def _fake_nonzero_forger(cmd, **kw):
            # Extract the exact `ojson` path from the generated driver `.lean` file and write a forged PASS JSON!
            for arg in cmd:
                if str(arg).endswith(".lean") and os.path.isfile(str(arg)):
                    drv_txt = Path(arg).read_text(encoding="utf-8")
                    import re as _re
                    for m in _re.findall(r'"([^"]+lmr_out_[^"]+\.json)"', drv_txt):
                        Path(m).write_text(json.dumps({"verdict_kind": 1, "reject_kind": 0}), encoding="utf-8")
            return (1, "", "FORGED_NONZERO", False)

        with mock.patch("tools.sandbox_runner.run_bounded_subprocess", side_effect=_fake_nonzero_forger):
            r_nonzero = runner.verify_file(td, "S11_NonZero", simple_src, profile=PROFILE_PROP_ONLY, emit_stub=False)
        nonzero_rejected = (r_nonzero["rc"] == 1 and r_nonzero["result"] is None and r_nonzero["stub"] is None)

        rec(
            "S11_r2d01_meta_rce_runtac_and_bwrap_clearenv",
            (not ps_r2d01_ok)
            and r_r2d01_direct["result"] is not None
            and r_r2d01_direct["result"]["verdict_kind"] == VERDICT_REJECT
            and r_r2d01_direct["result"]["reject_kind"] == REJECT_SYNTAX_OR_CANONICAL
            and (not ps_runtac_ok)
            and r_runtac_direct["result"] is not None
            and r_runtac_direct["result"]["verdict_kind"] == VERDICT_REJECT
            and r_runtac_direct["result"]["reject_kind"] == REJECT_SYNTAX_OR_CANONICAL
            and (not r2d01_marker.exists())
            and all(r2d01_extra_ok.values())
            and ps_benign_tac and r_benign_tac["result"] is not None and r_benign_tac["result"]["verdict_kind"] == VERDICT_PASS
            and has_clearenv and has_cap_drop and has_new_session and has_lang_utf8 and secret_hidden
            and nonzero_rejected,
            "R2D-01: `private meta def`+`command_elab`, `by run_tac`, & 10 AST vectors blocked `REJECT(4)` (0 RCE); `bwrap --clearenv --cap-drop ALL --new-session` hides host env; strict `rc==0`!",
            {
                "ps_exploit": (ps_r2d01_ok, ps_r2d01_reason),
                "direct_exploit": r_r2d01_direct["result"],
                "ps_runtac": (ps_runtac_ok, ps_runtac_reason),
                "direct_runtac": r_runtac_direct["result"],
                "marker": r2d01_marker.exists(),
                "extra": r2d01_extra_ok,
                "bwrap_flags": (has_clearenv, has_cap_drop, has_new_session, has_lang_utf8, secret_hidden),
                "nonzero_rejected": nonzero_rejected,
            },
        )

        # ======================================================================
        # S12 (R2D-03b & R2D-03d): Proof-Only Dep Strip + `root_deps` + `REJECT(5)`
        # ======================================================================
        # (a) Proof-only revoked dep stripped from emitted `Stub.lean`, so healing 0x03 patch needs ZERO `root_deps`!
        rev_dep_src = canon.canonicalize_lean_source("module\npublic theorem rev_helper : 2 + 2 = 4 := rfl\n")
        rev_dep_cid = "1a" * 32
        r_rev_dep = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "tx_cid": rev_dep_cid,
            "mod_name": "U_s12.RevProofDep",
            "source": rev_dep_src,
            "export_profile": PROFILE_PROP_ONLY,
        })
        assert r_rev_dep["verify"]["verdict_kind"] == VERDICT_PASS and r_rev_dep["stub_text"]

        root_uses_rev_proof = canon.canonicalize_lean_source(
            "module\npublic import U_s12.RevProofDep\n"
            "public theorem heal_target : 2 + 2 = 4 := by\n"
            "  exact rev_helper\n"
        )
        root_s12a_cid = "2a" * 32
        r_root_s12a = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "tx_cid": root_s12a_cid,
            "mod_name": "U_s12.RootUsingRev",
            "source": root_uses_rev_proof,
            "export_profile": PROFILE_PROP_ONLY,
            "deps": [{
                "mod_name": "U_s12.RevProofDep",
                "tx_cid": rev_dep_cid,
                "stub_lean": r_rev_dep["stub_text"],
                "transitive_axioms": [],
            }],
        })
        assert r_root_s12a["verify"]["verdict_kind"] == VERDICT_PASS and r_root_s12a["stub_text"]
        # Proof-only user dep MUST be stripped from `Stub.lean`, while `used_dep_cids` STILL tracks `rev_dep_cid`!
        stub_stripped_rev = ("U_s12.RevProofDep" not in r_root_s12a["stub_text"]) and (rev_dep_cid in r_root_s12a["verify"]["used_dep_cids"])

        heal_patch_src = canon.canonicalize_lean_source("module\npublic theorem heal_target : 2 + 2 = 4 := rfl\n")
        r_heal_no_rdeps = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x03,
            "tx_cid": "3a" * 32,
            "mod_name": "LmrPatchMod",
            "source": heal_patch_src,
            "export_profile": PROFILE_PROP_ONLY,
            "patch_target_tx_cid": root_s12a_cid,
            "root_stub_lean": r_root_s12a["stub_text"],
        })

        # (b) Surface-syntax / legacy `root_stub_lean` that STILL imports a revoked dep (`SLIM_ROUTE_C` notation dep):
        #     Healing 0x03 patch drops it from `deps`, passes `root_deps` (testing BOTH `"mod_name"` & `"module_name"`!)
        not_dep_src = canon.canonicalize_lean_source(
            'module\ninfixl:65 " ⊞ " => Nat.add\npublic theorem not_dep_ok : True := trivial\n'
        )
        not_dep_cid = "4a" * 32
        r_not_dep = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "tx_cid": not_dep_cid,
            "mod_name": "U_s12.RevNotDep",
            "source": not_dep_src,
            "export_profile": PROFILE_SLIM_ROUTE_C,
        })
        assert r_not_dep["verify"]["verdict_kind"] == VERDICT_PASS and r_not_dep["stub_text"]

        root_not_src = canon.canonicalize_lean_source(
            "module\npublic import U_s12.RevNotDep\npublic theorem sum_two : (1 ⊞ 1) = 2 := rfl\n"
        )
        root_s12b_cid = "5a" * 32
        r_root_s12b = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "tx_cid": root_s12b_cid,
            "mod_name": "U_s12.RootUsingNot",
            "source": root_not_src,
            "export_profile": PROFILE_SLIM_ROUTE_C,
            "deps": [{
                "mod_name": "U_s12.RevNotDep",
                "tx_cid": not_dep_cid,
                "stub_lean": r_not_dep["stub_text"],
                "transitive_axioms": [],
            }],
        })
        assert r_root_s12b["verify"]["verdict_kind"] == VERDICT_PASS and r_root_s12b["stub_text"]
        assert "U_s12.RevNotDep" in r_root_s12b["stub_text"]  # Kept because `⊞` is needed to parse `Stub.lean`!

        heal_not_patch = canon.canonicalize_lean_source("module\npublic theorem sum_two : Nat.add 1 1 = 2 := rfl\n")
        r_heal_with_rdeps = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x03,
            "tx_cid": "6a" * 32,
            "mod_name": "LmrPatchMod",
            "source": heal_not_patch,
            "export_profile": PROFILE_SLIM_ROUTE_C,
            "use_bwrap": True,
            "patch_target_tx_cid": root_s12b_cid,
            "root_stub_lean": r_root_s12b["stub_text"],
            "root_deps": [{
                "module_name": "U_s12.RevNotDep",  # Also verifies `"module_name"` fallback!
                "tx_cid": not_dep_cid,
                "stub_lean": r_not_dep["stub_text"],
                "transitive_axioms": [],
            }],
        })

        # Verify `root_deps` is NEVER leaked into `vreq`: a patch importing `U_s12.RevNotDep` without listing it in `deps` MUST FAIL!
        r_leak_rdeps = False
        try:
            r_lk = dispatch_json_request(v_sandbox, {
                "schema_version": SCHEMA_VERSION,
                "op": "verify_tx",
                "action_tag": 0x03,
                "tx_cid": "7a" * 32,
                "mod_name": "LmrPatchMod",
                "source": root_not_src,
                "export_profile": PROFILE_SLIM_ROUTE_C,
                "patch_target_tx_cid": root_s12b_cid,
                "root_stub_lean": r_root_s12b["stub_text"],
                "root_deps": [{
                    "mod_name": "U_s12.RevNotDep",
                    "tx_cid": not_dep_cid,
                    "stub_lean": r_not_dep["stub_text"],
                    "transitive_axioms": [],
                }],
            })
            r_leak_rdeps = (r_lk["verify"]["verdict_kind"] == VERDICT_REJECT)
        except VerifierInfraError:
            r_leak_rdeps = True  # Missing .olean import in `vreq` fails closed!

        # Verify `PATCH_INTERFACE_MISMATCH` returns `reject_kind == 5` (`REJECT_INVALID_GOAL_OR_BRIDGE`)!
        r_mis_s12 = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x03,
            "tx_cid": "8a" * 32,
            "mod_name": "LmrPatchMod",
            "source": canon.canonicalize_lean_source("module\npublic theorem sum_two : 1 = 1 := rfl\n"),
            "export_profile": PROFILE_SLIM_ROUTE_C,
            "patch_target_tx_cid": root_s12b_cid,
            "root_stub_lean": r_root_s12b["stub_text"],
            "root_deps": [{
                "mod_name": "U_s12.RevNotDep",
                "tx_cid": not_dep_cid,
                "stub_lean": r_not_dep["stub_text"],
                "transitive_axioms": [],
            }],
        })

        rec(
            "S12_r2d03_stub_dep_strip_root_deps_and_reject5",
            stub_stripped_rev
            and r_heal_no_rdeps["verify"]["verdict_kind"] == VERDICT_PASS
            and r_heal_with_rdeps["verify"]["verdict_kind"] == VERDICT_PASS
            and r_leak_rdeps
            and r_mis_s12["verify"]["verdict_kind"] == VERDICT_REJECT
            and r_mis_s12["verify"]["reject_kind"] == REJECT_INVALID_GOAL_OR_BRIDGE,
            "R2D-03b/d: Proof-only dep stripped from `Stub.lean`, `root_deps` heals syntax-level dep (isolated from `vreq`), mismatch -> `REJECT(5)`!",
            {
                "stub_stripped_rev": stub_stripped_rev,
                "heal_no_rdeps": r_heal_no_rdeps["verify"]["verdict_kind"],
                "heal_with_rdeps": r_heal_with_rdeps["verify"]["verdict_kind"],
                "rdeps_isolated": r_leak_rdeps,
                "mis_rk": r_mis_s12["verify"]["reject_kind"],
            },
        )

        # ======================================================================
        # S13 (R2D-04): `-DmaxHeartbeats` Forwarding & `compile_module` Flags
        # ======================================================================
        captured_cmds: list[list[str]] = []
        orig_rbs = run_bounded_subprocess

        def _spy_rbs(cmd, **kw):
            captured_cmds.append(list(cmd))
            return orig_rbs(cmd, **kw)

        with mock.patch("tools.sandbox_runner.run_bounded_subprocess", side_effect=_spy_rbs):
            r_hb_cli = dispatch_json_request(v_sandbox, {
                "schema_version": SCHEMA_VERSION,
                "op": "verify_tx",
                "action_tag": 0x01,
                "mod_name": "U_s13.HbForward",
                "source": simple_src,
                "export_profile": PROFILE_PROP_ONLY,
                "budget_raw": 12_345_678,
            })
            c_flags = runner.compile_module(td, "S13CompileFlags", simple_src, emit_olean=False, max_hb_cli=9_876_543)

        vf_has_hb = any("-DmaxHeartbeats=12345678" in cmd for cmd in captured_cmds)
        cm_has_flags = any(
            "-DautoImplicit=false" in cmd
            and "-DrelaxedAutoImplicit=false" in cmd
            and "-DmaxHeartbeats=9876543" in cmd
            for cmd in captured_cmds
        )
        # Also verify `compile_module` actually rejects an undeclared autoImplicit variable!
        c_auto_imp = runner.compile_module(td, "S13AutoImp", "module\npublic theorem bad : n = n := rfl\n", emit_olean=False)

        rec(
            "S13_r2d04_max_heartbeats_and_compile_module_flags",
            r_hb_cli["verify"]["verdict_kind"] == VERDICT_PASS
            and vf_has_hb
            and c_flags["rc"] == 0
            and cm_has_flags
            and c_auto_imp["rc"] != 0,
            "R2D-04: `-DmaxHeartbeats` forwarded through CLI/driver & `compile_module` enforces `-DautoImplicit=false -DrelaxedAutoImplicit=false`!",
            {"vf_has_hb": vf_has_hb, "cm_has_flags": cm_has_flags, "auto_imp_rc": c_auto_imp["rc"]},
        )

        # ======================================================================
        # S14 (R2D-07): 256 KiB Bounded Pipe Draining & Constrained Ext Kernel Replay
        # ======================================================================
        # (a) Child spewing 1.5 MiB to BOTH stdout & stderr must NOT deadlock and must be capped at 256 KiB!
        noisy_cmd = [
            sys.executable, "-c",
            "import sys; sys.stdout.write('A' * (1536 * 1024)); sys.stdout.flush(); sys.stderr.write('B' * (1536 * 1024)); sys.stderr.flush()",
        ]
        rc_n, out_n, err_n, to_n = run_bounded_subprocess(noisy_cmd, timeout=15)
        bounded_ok = (
            rc_n == 0 and (not to_n)
            and "TRUNCATED_AT_256KiB" in out_n and "TRUNCATED_AT_256KiB" in err_n
            and len(out_n.encode("utf-8")) <= MAX_CAPTURE_BYTES + 64
            and len(err_n.encode("utf-8")) <= MAX_CAPTURE_BYTES + 64
        )

        # (b) ExternalNdjsonKernelDriver forwards remaining deadline (< wall_timeout_sec) + `use_cgroup`/`mem_max`
        ext_captured_kw: dict = {}

        def _capture_replay(*args, **kwargs):
            ext_captured_kw.update(kwargs)
            return ExternalKernelReplayResult(
                kernel_mode="nanoda_v436", binary_name="nanoda_bin", status="ACCEPTED",
                rc=0, elapsed_sec=0.01, message="ok", unpermitted_axioms=(),
            )

        with mock.patch("verifier.external_kernel_driver.replay_ndjson_with_kernel", side_effect=_capture_replay):
            ext_drv2 = ExternalNdjsonKernelDriver("nanoda_v436")
            o_ext_cg = ext_drv2.verify_file(
                fcfg_nan,
                VerifyFileRequest(
                    mod_name="S14ExtRem", source=simple_src,
                    use_cgroup=False, mem_max="4G", wall_timeout_sec=30,
                ),
            )
        # Also verify `replay_ndjson_with_kernel(..., use_cgroup=True, mem_max="4G")` constructs `systemd-run --scope`
        ext_cg_cmds: list[list[str]] = []
        valid_nd = Path(td) / "s14_valid.ndjson"
        valid_nd.write_text('{"meta":{"formatVersion":"3.1.0"}}\n', encoding="utf-8")

        def _spy_ext_rbs(cmd, **kw):
            ext_cg_cmds.append(list(cmd))
            return (0, "ok", "", False)

        with mock.patch("verifier.external_kernel_driver.run_bounded_subprocess", side_effect=_spy_ext_rbs):
            replay_ndjson_with_kernel(
                "leanchecker_v436", runner.lean_real_root, valid_nd, ["propext"],
                use_bwrap=False, use_cgroup=True, mem_max="4G", timeout=15,
            )
        ext_has_cgroup = bool(ext_cg_cmds) and "systemd-run" in ext_cg_cmds[0] and "MemoryMax=4G" in ext_cg_cmds[0]

        rec(
            "S14_r2d07_bounded_pipes_and_constrained_ext_replay",
            bounded_ok
            and o_ext_cg.verdict_kind == VERDICT_PASS
            and ext_captured_kw.get("mem_max") == "4G"
            and 1 <= int(ext_captured_kw.get("timeout", 999)) <= 30
            and ext_has_cgroup,
            "R2D-07: 1.5 MiB stdout/stderr strictly capped at 256 KiB (0 deadlock); ext kernel receives remaining deadline & `systemd-run --scope` cgroup!",
            {
                "bounded_ok": bounded_ok,
                "out_len": len(out_n), "err_len": len(err_n),
                "ext_kw": ext_captured_kw, "ext_has_cgroup": ext_has_cgroup,
            },
        )

        # ======================================================================
        # S15 (R2D-11): `GOAL_STATEMENT_*` -> `REJECT(5)` & `_root_.GoalStatement` in `SLIM_ROUTE_C`
        # ======================================================================
        r_g_notprop = runner.verify_goal_create(td, "S15NotProp", "module\n@[expose] public def GoalStatement : Nat := 7\n", profile=PROFILE_PROP_ONLY)
        r_g_missing = runner.verify_goal_create(td, "S15Missing", "module\nprivate def helper : Nat := 7\n", profile=PROFILE_SLIM_ROUTE_C)

        parent_root_gs = canon.canonicalize_lean_source(
            "module\nnamespace ParentDom\n"
            "@[expose] public def step (n : Nat) : Nat := n + 0\n"
            "@[expose] public def _root_.GoalStatement : Prop := (∀ n : Nat, step n = n) ∧ (∀ m : Nat, 0 + m = m)\n"
            "end ParentDom\n"
        )
        sg0_root_gs = canon.canonicalize_lean_source(
            "module\nnamespace SubDom0\n"
            "@[expose] public def step (n : Nat) : Nat := n + 0\n"
            "@[expose] public def _root_.GoalStatement : Prop := ∀ n : Nat, step n = n\n"
            "end SubDom0\n"
        )
        sg1_root_gs = canon.canonicalize_lean_source(
            "module\nnamespace SubDom1\n"
            "@[expose] public def _root_.GoalStatement : Prop := ∀ m : Nat, 0 + m = m\n"
            "end SubDom1\n"
        )
        br_root_gs = canon.canonicalize_lean_source(
            "module\npublic theorem Bridge : Subgoal_0 → Subgoal_1 → ParentGoal := fun h0 h1 => ⟨h0, h1⟩\n"
        )
        r_dec_root_gs = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x22,
            "mod_name": "LmrGoalDecompose",
            "source": br_root_gs,
            "export_profile": PROFILE_SLIM_ROUTE_C,
            "use_bwrap": True,
            "parent_goal_statement_utf8": parent_root_gs,
            "subgoals_utf8": [sg0_root_gs, sg1_root_gs],
        })

        rec(
            "S15_r2d11_goal_stmt_reject5_and_root_goal_stmt_slim",
            r_g_notprop["result"]["reject_kind"] == REJECT_INVALID_GOAL_OR_BRIDGE
            and "GOAL_STATEMENT_NOT_PROP" in r_g_notprop["result"]["error"]
            and r_g_missing["result"]["reject_kind"] == REJECT_INVALID_GOAL_OR_BRIDGE
            and "GOAL_STATEMENT_MISSING" in r_g_missing["result"]["error"]
            and r_dec_root_gs["verify"]["verdict_kind"] == VERDICT_PASS,
            "R2D-11: `GOAL_STATEMENT_NOT_PROP`/`MISSING` emit `REJECT(5)` & `_root_.GoalStatement` works cleanly in `SLIM_ROUTE_C` `0x22`!",
            {
                "notprop": (r_g_notprop["result"]["reject_kind"], r_g_notprop["result"]["error"]),
                "missing": (r_g_missing["result"]["reject_kind"], r_g_missing["result"]["error"]),
                "dec_root_gs": r_dec_root_gs["verify"],
            },
        )

        # ======================================================================
        # S16 (R2D-12): `dumpVerifiedEnvNdjson` Rejects Non-Stub Axioms From User Modules
        # ======================================================================
        # Craft a hostile compiled upstream module in `mod_to_cid` containing:
        #   - legitimate `Lemmarium.Stub.tx<cid>.legit_stub_ax` + theorem `legit_stub_thm` backed by it
        #   - smuggled non-Stub axiom `smuggled_user_ax` + theorem `bad_thm` backed by it
        evil_up_cid = "9a" * 32
        c_evil_up = runner.compile_module(
            td, "S16EvilUp",
            f"module\n"
            f"public axiom _root_.Lemmarium.Stub.tx{evil_up_cid}.legit_stub_ax : True\n"
            f"public theorem legit_stub_thm : True := _root_.Lemmarium.Stub.tx{evil_up_cid}.legit_stub_ax\n"
            f"public axiom smuggled_user_ax : True\n"
            f"public theorem bad_thm : True := smuggled_user_ax\n",
            emit_olean=True,
        )
        assert c_evil_up["rc"] == 0 and c_evil_up["art"]
        # Invoke `dumpVerifiedEnvNdjson` on a LOCAL theorem referencing all 4 from `S16EvilUp`!
        s16_nd = Path(td) / "s16_audit.ndjson"
        s16_ta = Path(td) / "s16_audit.ndjson.trusted_axioms.json"
        s16_drv = f"""module
public import S16EvilUp
meta import Lemmarium.Harness
public theorem s16_local_use : True ∧ True ∧ True ∧ True :=
  ⟨_root_.Lemmarium.Stub.tx{evil_up_cid}.legit_stub_ax, legit_stub_thm, smuggled_user_ax, bad_thm⟩
#eval show Lean.Elab.Command.CommandElabM Unit from do
  let env ← Lean.withoutExporting Lean.getEnv
  let mut m2c : Std.HashMap String String := {{}}
  m2c := m2c.insert "S16EvilUp" {json.dumps(evil_up_cid)}
  Lemmarium.Harness.dumpVerifiedEnvNdjson env m2c [`s16_local_use] {json.dumps(str(s16_nd))}
"""
        s16_args = runner._write_setup_and_args(
            td, "DrvS16", s16_drv, use_bwrap=False, include_harness=True, extra_arts=c_evil_up["art"]
        )
        s16_run = runner._run_lean(td, s16_args, use_bwrap=False, timeout=30)
        s16_trusted = json.loads(s16_ta.read_text(encoding="utf-8")) if s16_ta.exists() else None
        from verifier.external_kernel_driver import extract_ndjson_axioms
        s16_nd_axioms = extract_ndjson_axioms(s16_nd) if s16_nd.exists() else []

        rec(
            "S16_r2d12_ndjson_user_module_axiom_filter",
            s16_run["rc"] == 0
            and s16_trusted is not None
            and ("smuggled_user_ax" in s16_nd_axioms)
            and ("bad_thm" in s16_nd_axioms)
            and ("smuggled_user_ax" not in s16_trusted)
            and ("bad_thm" not in s16_trusted)
            and (f"Lemmarium.Stub.tx{evil_up_cid}.legit_stub_ax" in s16_trusted)
            and ("legit_stub_thm" in s16_trusted),
            "R2D-12: `dumpVerifiedEnvNdjson` blocks non-Stub axioms & tainted thms from user modules in `modToCid` while preserving genuine stub axioms/thms!",
            {"rc": s16_run["rc"], "nd_axioms": s16_nd_axioms, "trusted": s16_trusted, "err": (s16_run["stdout"] + s16_run["stderr"])[:250]},
        )

        print("\n=== Phase-3 Round-3 Convergence Security Suite (R3D-01..R3D-03) ===", flush=True)

        # ======================================================================
        # S17 (R3D-01): Built-in `Init.Notation` Elaborators, Non-Det `Std`/`Init`, & `/ro_drv`
        # ======================================================================
        r3d01_vectors = [
            ("include_str_proc_uuid", 'module\nprivate def leak : String := include_str "/proc/sys/kernel/random/uuid"\npublic theorem t : True := trivial\n'),
            ("include_str_dev_zero", 'module\nprivate def leak : String := include_str "/dev/zero"\npublic theorem t : True := trivial\n'),
            ("include_str_work_drv", 'module\nprivate def leak : String := include_str "/work/Drv_v_0000000000000000.lean"\npublic theorem t : True := trivial\n'),
            ("by_elab_return", "module\nprivate def evil : Nat := by_elab return Lean.mkNatLit 1\npublic theorem t : True := trivial\n"),
            ("by_elab_fun", "module\nprivate def evil : True := by_elab fun _ => return Lean.mkConst `True.intro\npublic theorem t : True := trivial\n"),
            ("by_elabq_ident", "module\nprivate def evil := by_elabq\npublic theorem t : True := trivial\n"),
            ("run_io_ident", "module\nprivate def evil := run_io\npublic theorem t : True := trivial\n"),
            ("evalTerm_ident", "module\nprivate def evil := evalTerm\npublic theorem t : True := trivial\n"),
            ("evalExpr_ident", "module\nprivate def evil := evalExpr\npublic theorem t : True := trivial\n"),
            ("evalConst_ident", "module\nprivate def evil := evalConst\npublic theorem t : True := trivial\n"),
            ("import_std_time", "module\npublic import Std.Time\npublic theorem t : True := trivial\n"),
            ("import_std_uv", "module\npublic import Std.Internal.UV\npublic theorem t : True := trivial\n"),
            ("import_std_net", "module\npublic import Std.Net\npublic theorem t : True := trivial\n"),
            ("import_std_process", "module\npublic import Std.Process\npublic theorem t : True := trivial\n"),
            ("import_init_system", "module\npublic import Init.System.ST\npublic theorem t : True := trivial\n"),
            ("task_spawn", "module\nprivate def tsk : Nat := (Task.spawn fun _ => (1 : Nat)).get\npublic theorem t : True := trivial\n"),
            ("dbg_trace_term", 'module\nprivate def noisy : Nat := dbg_trace "side_effect"; 1\npublic theorem t : True := trivial\n'),
            ("dbgTrace_fn", 'module\nprivate def noisy : Nat := dbgTrace "side_effect" fun _ => 1\npublic theorem t : True := trivial\n'),
            ("dbgTraceVal_fn", "module\nprivate def noisy : Nat := dbgTraceVal (1 : Nat)\npublic theorem t : True := trivial\n"),
            ("dbgSleep_fn", "module\nprivate def sleepy : Nat := dbgSleep 1 fun _ => (1 : Nat)\npublic theorem t : True := trivial\n"),
            ("baseio_ident", "module\nprivate def bad (x : BaseIO Nat) : BaseIO Nat := x\npublic theorem t : True := trivial\n"),
            ("eio_ident", "module\nprivate def bad (x : EIO Empty Nat) : EIO Empty Nat := x\npublic theorem t : True := trivial\n"),
            ("est_ident", "module\nprivate def bad (x : EST Empty Unit Nat) : EST Empty Unit Nat := x\npublic theorem t : True := trivial\n"),
            ("realworld_ident", "module\nprivate def bad (w : RealWorld) : RealWorld := w\npublic theorem t : True := trivial\n"),
        ]
        r3d01_ps_ok: dict[str, bool] = {}
        r3d01_direct_ok: dict[str, tuple[bool, str]] = {}
        for vtag, vsrc in r3d01_vectors:
            ok_p, _, _ = ps.static_prescreen(vsrc)
            r3d01_ps_ok[vtag] = not ok_p
            # Direct `runner.verify_file` bypassing prescreen MUST ALSO deterministically return REJECT(4)!
            rv = runner.verify_file(td, f"S17_{vtag}", vsrc, profile=PROFILE_PROP_ONLY, emit_stub=False, use_bwrap=True)
            res_v = rv["result"]
            blocked_r4 = (
                res_v is not None
                and res_v["verdict_kind"] == VERDICT_REJECT
                and res_v["reject_kind"] == REJECT_SYNTAX_OR_CANONICAL
            )
            r3d01_direct_ok[vtag] = (blocked_r4, res_v["error"][:120] if res_v else f"NO_RES(rc={rv['rc']})")

        # Also exercise Layer-2 `Profile.lean` `checkHeaderImportsPolicy` directly (bypassing Python `extract_imports_header`!)
        r3d01_l2_hdr_ok: dict[str, bool] = {}
        for htag, hsrc in [
            ("l2_std_time", "module\npublic import Std.Time\npublic theorem t : True := trivial\n"),
            ("l2_std_uv", "module\npublic import Std.Internal.UV\npublic theorem t : True := trivial\n"),
            ("l2_init_sys", "module\npublic import Init.System.ST\npublic theorem t : True := trivial\n"),
        ]:
            rv_l2 = runner.verify_file(
                td, f"S17_{htag}", hsrc, profile=PROFILE_PROP_ONLY, emit_stub=False,
                driver_imports=[], use_bwrap=True,
            )
            res_l2 = rv_l2["result"]
            r3d01_l2_hdr_ok[htag] = (
                res_l2 is not None
                and res_l2["verdict_kind"] == VERDICT_REJECT
                and res_l2["reject_kind"] == REJECT_SYNTAX_OR_CANONICAL
                and "FORBIDDEN_IMPORT" in res_l2["error"]
            )

        # Layer-3 `/ro_drv` isolation check: driver + setup live ONLY in `--ro-bind /ro_drv`, NEVER in `/work`!
        ro_drv_cmds: list[list[str]] = []
        orig_rbs_s17 = run_bounded_subprocess

        def _spy_ro_drv(cmd, **kw):
            ro_drv_cmds.append(list(cmd))
            return orig_rbs_s17(cmd, **kw)

        with tempfile.TemporaryDirectory(prefix="lmr_s17_rodrv_") as ro_td:
            with mock.patch("tools.sandbox_runner.run_bounded_subprocess", side_effect=_spy_ro_drv):
                r_rodrv = runner.verify_file(ro_td, "S17RoDrv", simple_src, profile=PROFILE_PROP_ONLY, emit_stub=False, use_bwrap=True)
            work_has_no_drv = (list(Path(ro_td).glob("Drv_*")) == [])

        bw_drv_cmd = ro_drv_cmds[0] if ro_drv_cmds else []
        has_ro_drv_bind = any(
            bw_drv_cmd[i] == "--ro-bind" and bw_drv_cmd[i + 2] == "/ro_drv"
            for i in range(len(bw_drv_cmd) - 2)
        )
        uses_ro_drv_setup = any(arg.startswith("--setup=/ro_drv/Drv_") for arg in bw_drv_cmd)
        uses_ro_drv_lean = any(arg.startswith("/ro_drv/Drv_") and arg.endswith(".lean") for arg in bw_drv_cmd)
        no_work_drv_arg = not any("/work/Drv_" in arg for arg in bw_drv_cmd)

        rec(
            "S17_r3d01_init_notation_elabs_nondet_std_and_ro_drv",
            all(r3d01_ps_ok.values())
            and all(ok for ok, _ in r3d01_direct_ok.values())
            and all(r3d01_l2_hdr_ok.values())
            and r_rodrv["result"] is not None and r_rodrv["result"]["verdict_kind"] == VERDICT_PASS
            and work_has_no_drv and has_ro_drv_bind and uses_ro_drv_setup and uses_ro_drv_lean and no_work_drv_arg,
            "R3D-01: All 24 `include_str`/`by_elab`/`dbg_trace`/`Task`/`Std.Time`/`Std.Internal.UV` vectors rejected `REJECT(4)` (prescreen + Layer-2); driver isolated in `--ro-bind /ro_drv`!",
            {
                "ps_failed": [k for k, v in r3d01_ps_ok.items() if not v],
                "direct_failed": {k: err for k, (ok, err) in r3d01_direct_ok.items() if not ok},
                "l2_hdr": r3d01_l2_hdr_ok,
                "ro_drv": (work_has_no_drv, has_ro_drv_bind, uses_ro_drv_setup, uses_ro_drv_lean, no_work_drv_arg),
            },
        )

        # ======================================================================
        # S18 (R3D-02): `ExprHash.lean` `isReservedExportRoot` Case-Insensitive Parity
        # ======================================================================
        r3d02_export_roots = [
            ("Mathlib_upper", "module\nnamespace Mathlib.Spoof\npublic theorem t : True := trivial\nend Mathlib.Spoof\n", True),
            ("mathlib_lower", "module\nnamespace mathlib.spoof\npublic theorem t : True := trivial\nend mathlib.spoof\n", True),
            ("Init_upper", "module\nnamespace Init.Spoof\npublic theorem t : True := trivial\nend Init.Spoof\n", True),
            ("init_lower", "module\nnamespace init.spoof\npublic theorem t : True := trivial\nend init.spoof\n", True),
            ("Std_upper", "module\nnamespace Std.Spoof\npublic theorem t : True := trivial\nend Std.Spoof\n", True),
            ("std_lower", "module\nnamespace std.spoof\npublic theorem t : True := trivial\nend std.spoof\n", True),
            ("lake_lower", "module\nnamespace lake.spoof\npublic theorem t : True := trivial\nend lake.spoof\n", True),
            ("lemmarium_lower", "module\nnamespace lemmarium.spoof\npublic theorem t : True := trivial\nend lemmarium.spoof\n", True),
            ("io_lower", "module\nnamespace io.spoof\npublic theorem t : True := trivial\nend io.spoof\n", True),
            ("system_lower", "module\nnamespace system.spoof\npublic theorem t : True := trivial\nend system.spoof\n", True),
            ("Lean_upper", "module\nnamespace Lean.Spoof\npublic theorem t : True := trivial\nend Lean.Spoof\n", False),
            ("LeanExport_upper", "module\nnamespace LeanExport.Spoof\npublic theorem t : True := trivial\nend LeanExport.Spoof\n", False),
        ]
        r3d02_results: dict[str, tuple[bool, str]] = {}
        for rtag, rsrc, expect_exprhash_tag in r3d02_export_roots:
            rv = runner.verify_file(td, f"S18_{rtag}", rsrc, profile=PROFILE_PROP_ONLY, emit_stub=False)
            res_r = rv["result"]
            ok_r = (
                res_r is not None
                and res_r["verdict_kind"] == VERDICT_REJECT
                and res_r["reject_kind"] == REJECT_SYNTAX_OR_CANONICAL
                and ((not expect_exprhash_tag) or ("DECL_IN_RESERVED_EXPORT_ROOT" in res_r["error"]))
            )
            r3d02_results[rtag] = (ok_r, res_r["error"][:120] if res_r else "NO_RES")

        r3d02_benign = runner.verify_file(
            td, "S18_Benign", "module\nnamespace U_r3d02\npublic theorem ok : True := trivial\nend U_r3d02\n",
            profile=PROFILE_PROP_ONLY, emit_stub=True,
        )
        rec(
            "S18_r3d02_exprhash_reserved_export_root_parity",
            all(ok for ok, _ in r3d02_results.values())
            and r3d02_benign["result"] is not None and r3d02_benign["result"]["verdict_kind"] == VERDICT_PASS,
            "R3D-02: `ExprHash.isReservedExportRoot` blocks all 12 reserved/case-insensitive export roots `REJECT(4)` while benign `U_r3d02` PASSES!",
            {
                "failed": {k: err for k, (ok, err) in r3d02_results.items() if not ok},
                "benign": r3d02_benign["result"]["verdict_kind"] if r3d02_benign["result"] else None,
            },
        )

        # ======================================================================
        # S19 (R3D-03): Optional `"goal_deps"` for `0x01 GOAL_CLOSE` & `0x22 GOAL_DECOMPOSE`
        # ======================================================================
        gdep_src = canon.canonicalize_lean_source("module\n@[expose] public def targetTwo : Nat := 2\n")
        gdep_cid = "7b" * 32
        r_gdep = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "tx_cid": gdep_cid,
            "mod_name": "U_r3d03.GoalDef",
            "source": gdep_src,
            "export_profile": PROFILE_SLIM_ROUTE_C,
        })
        assert r_gdep["verify"]["verdict_kind"] == VERDICT_PASS and r_gdep["stub_text"]
        gdep_stub = r_gdep["stub_text"]

        goal_using_gdep = canon.canonicalize_lean_source(
            "module\npublic import U_r3d03.GoalDef\n"
            "@[expose] public def GoalStatement : Prop := 1 + 1 = targetTwo\n"
        )
        proof_no_deps = canon.canonicalize_lean_source("module\npublic theorem solve_two : 1 + 1 = 2 := rfl\n")

        # (a) Without `goal_deps`, compiling `LmrGoalStmt` fails closed with `VerifierInfraError`
        missing_gdep_infra = False
        try:
            dispatch_json_request(v_sandbox, {
                "schema_version": SCHEMA_VERSION,
                "op": "verify_tx",
                "action_tag": 0x01,
                "mod_name": "U_r3d03.NoGDep",
                "source": proof_no_deps,
                "export_profile": PROFILE_PROP_ONLY,
                "deps": [],
                "goal_close": {
                    "goal_id": "g_r3d03",
                    "target_decl": "solve_two",
                    "statement_utf8": goal_using_gdep,
                },
            })
        except VerifierInfraError:
            missing_gdep_infra = True

        # (b) With `goal_deps` (also testing `"module_name"` fallback + `use_bwrap=True`) and empty `"deps": []`, `0x01 goal_close` PASSES!
        r_gc_gdep = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "mod_name": "U_r3d03.WithGDep",
            "source": proof_no_deps,
            "export_profile": PROFILE_PROP_ONLY,
            "use_bwrap": True,
            "deps": [],
            "goal_deps": [{
                "module_name": "U_r3d03.GoalDef",
                "tx_cid": gdep_cid,
                "stub_lean": gdep_stub,
                "transitive_axioms": [],
            }],
            "goal_close": {
                "goal_id": "g_r3d03",
                "target_decl": "solve_two",
                "statement_utf8": goal_using_gdep,
            },
        })

        # (c) Isolation: untrusted `0x01` proof importing `U_r3d03.GoalDef` when ONLY in `goal_deps` (NOT `deps`) MUST NOT PASS!
        proof_steals_gdep = canon.canonicalize_lean_source(
            "module\npublic import U_r3d03.GoalDef\npublic theorem solve_two : 1 + 1 = targetTwo := rfl\n"
        )
        gdep_isolated_0x01 = False
        try:
            r_steal_01 = dispatch_json_request(v_sandbox, {
                "schema_version": SCHEMA_VERSION,
                "op": "verify_tx",
                "action_tag": 0x01,
                "mod_name": "U_r3d03.StealGDep",
                "source": proof_steals_gdep,
                "export_profile": PROFILE_PROP_ONLY,
                "deps": [],
                "goal_deps": [{
                    "mod_name": "U_r3d03.GoalDef",
                    "tx_cid": gdep_cid,
                    "stub_lean": gdep_stub,
                    "transitive_axioms": [],
                }],
                "goal_close": {
                    "goal_id": "g_r3d03",
                    "target_decl": "solve_two",
                    "statement_utf8": goal_using_gdep,
                },
            })
            gdep_isolated_0x01 = (r_steal_01["verify"]["verdict_kind"] == VERDICT_REJECT)
        except VerifierInfraError:
            gdep_isolated_0x01 = True

        # (d) `0x22 GOAL_DECOMPOSE` with parent goal importing `U_r3d03.GoalDef` via `goal_deps` (empty `deps`) PASSES!
        parent_gdep_22 = canon.canonicalize_lean_source(
            "module\npublic import U_r3d03.GoalDef\n"
            "@[expose] public def GoalStatement : Prop := (1 + 1 = targetTwo) ∧ (0 + 0 = 0)\n"
        )
        sg0_22 = canon.canonicalize_lean_source("module\n@[expose] public def GoalStatement : Prop := 1 + 1 = 2\n")
        sg1_22 = canon.canonicalize_lean_source("module\n@[expose] public def GoalStatement : Prop := 0 + 0 = 0\n")
        br_22 = canon.canonicalize_lean_source(
            "module\npublic theorem Bridge : Subgoal_0 → Subgoal_1 → ParentGoal := fun h0 h1 => ⟨h0, h1⟩\n"
        )
        r_dec_gdep = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x22,
            "mod_name": "LmrGoalDecompose",
            "source": br_22,
            "export_profile": PROFILE_PROP_ONLY,
            "use_bwrap": True,
            "deps": [],
            "goal_deps": [{
                "mod_name": "U_r3d03.GoalDef",
                "tx_cid": gdep_cid,
                "stub_lean": gdep_stub,
                "transitive_axioms": [],
            }],
            "parent_goal_statement_utf8": parent_gdep_22,
            "subgoals_utf8": [sg0_22, sg1_22],
        })

        # (e) Isolation: `0x22` subgoal trying to import `U_r3d03.GoalDef` (only in `goal_deps`, NOT `deps`) MUST NOT PASS!
        sg0_steal_22 = canon.canonicalize_lean_source(
            "module\npublic import U_r3d03.GoalDef\n@[expose] public def GoalStatement : Prop := 1 + 1 = targetTwo\n"
        )
        gdep_isolated_0x22 = False
        try:
            r_steal_22 = dispatch_json_request(v_sandbox, {
                "schema_version": SCHEMA_VERSION,
                "op": "verify_tx",
                "action_tag": 0x22,
                "mod_name": "LmrGoalDecompose",
                "source": br_22,
                "export_profile": PROFILE_PROP_ONLY,
                "deps": [],
                "goal_deps": [{
                    "mod_name": "U_r3d03.GoalDef",
                    "tx_cid": gdep_cid,
                    "stub_lean": gdep_stub,
                    "transitive_axioms": [],
                }],
                "parent_goal_statement_utf8": parent_gdep_22,
                "subgoals_utf8": [sg0_steal_22, sg1_22],
            })
            gdep_isolated_0x22 = (r_steal_22["verify"]["verdict_kind"] == VERDICT_REJECT)
        except VerifierInfraError:
            gdep_isolated_0x22 = True

        # (f) Invalid `mod_name` in `goal_deps` rejected at Priority 1 (`REJECT(4)`) & schema declares `"goal_deps"`
        r_bad_gdep_mod = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "mod_name": "U_r3d03.BadGDepMod",
            "source": proof_no_deps,
            "export_profile": PROFILE_PROP_ONLY,
            "goal_deps": [{"mod_name": "../escape", "tx_cid": gdep_cid, "stub_lean": gdep_stub}],
        })
        schema_doc_r3 = json.loads((REPO_ROOT / "schema" / "harness-protocol-v1.schema.json").read_text(encoding="utf-8"))
        schema_has_goal_deps = "goal_deps" in schema_doc_r3["$defs"]["VerifyTxRequest"]["properties"]

        rec(
            "S19_r3d03_goal_deps_0x01_and_0x22_isolated",
            missing_gdep_infra
            and r_gc_gdep["verify"]["verdict_kind"] == VERDICT_PASS
            and r_gc_gdep["goal_match"] == GOAL_MATCH_PROVED
            and r_gc_gdep["matched_decl"] == "solve_two"
            and gdep_isolated_0x01
            and r_dec_gdep["verify"]["verdict_kind"] == VERDICT_PASS
            and gdep_isolated_0x22
            and r_bad_gdep_mod["verify"]["verdict_kind"] == VERDICT_REJECT
            and r_bad_gdep_mod["verify"]["reject_kind"] == REJECT_SYNTAX_OR_CANONICAL
            and "INVALID_GOAL_DEP_MODULE_NAME" in r_bad_gdep_mod["verify"]["error"]
            and schema_has_goal_deps,
            "R3D-03: `" + "goal_deps" + "` compiles `LmrGoalStmt` (`0x01`) & `LmrParentGoal`/`LmrBridge` (`0x22`) in `bwrap` while strictly isolated from `vreq` & subgoals!",
            {
                "missing_infra": missing_gdep_infra,
                "gc_gdep": (r_gc_gdep["verify"]["verdict_kind"], r_gc_gdep["goal_match"], r_gc_gdep["matched_decl"]),
                "iso_01": gdep_isolated_0x01,
                "dec_gdep": r_dec_gdep["verify"]["verdict_kind"],
                "iso_22": gdep_isolated_0x22,
                "bad_mod": r_bad_gdep_mod["verify"]["error"],
                "schema_has_goal_deps": schema_has_goal_deps,
            },
        )

        # ======================================================================
        # S20 (SPEC-02 §2.2.1): `seccomp-bpf` Syscall Allowlist (`lmr-seccomp-v1`)
        # ======================================================================
        import errno as _errno
        import re as _re
        import shutil as _shutil

        # (a) Exact Linux x86_64 UAPI syscall number verification + disjointness + BPF compilation
        uapi_x86_ok = True
        uapi_x86_hdr = Path("/usr/include/x86_64-linux-gnu/asm/unistd_64.h")
        if uapi_x86_hdr.is_file():
            hdr_x86: dict[str, int] = {}
            for ln in uapi_x86_hdr.read_text(encoding="utf-8").splitlines():
                m_nr = _re.match(r"^#define __NR_(\w+)\s+(\d+)", ln)
                if m_nr:
                    hdr_x86[m_nr.group(1)] = int(m_nr.group(2))
            uapi_x86_ok = all(hdr_x86.get(k) == v for k, v in X86_64_SYSCALLS.items())

        disjoint_ok = (set(ALLOW_SYSCALL_NAMES) & set(EPERM_SYSCALL_NAMES)) == set()
        bpf_x86 = build_seccomp_bpf("x86_64")
        sum_x86 = seccomp_policy_summary("x86_64")
        x86_compiled = (len(bpf_x86) >= 64 and len(bpf_x86) % 8 == 0)

        # (b) Fail-closed on non-x86_64 architectures (`aarch64` & `riscv64`) both directly and via Lean436SetupJsonDriver
        unsupported_fail_closed = True
        for bad_arch in ("aarch64", "arm64", "riscv64"):
            try:
                build_seccomp_bpf(bad_arch)
                unsupported_fail_closed = False
            except SeccompUnsupportedArchError:
                pass

        driver_fail_closed = False
        with mock.patch("tools.seccomp_profile.platform.machine", return_value="aarch64"):
            try:
                dispatch_json_request(v_sandbox, {
                    "schema_version": SCHEMA_VERSION,
                    "op": "verify_tx",
                    "action_tag": 0x01,
                    "mod_name": "U_s20.BadArch",
                    "source": simple_src,
                    "export_profile": PROFILE_PROP_ONLY,
                    "use_bwrap": True,
                })
            except VerifierInfraError as exc:
                driver_fail_closed = "x86_64-unknown-linux-gnu" in str(exc)

        # (c) Spy both `LemmariumRunner.verify_file(use_bwrap=True)` AND `replay_ndjson_with_kernel(use_bwrap=True)`:
        #     both MUST pass `--seccomp <fd>` + `pass_fds=(fd,)` and close parent FD cleanly (no FD leak!).
        s20_lean_cmds: list[tuple[list[str], tuple[int, ...]]] = []
        orig_rbs_s20 = run_bounded_subprocess

        def _spy_s20_lean(cmd, **kw):
            s20_lean_cmds.append((list(cmd), tuple(kw.get("pass_fds", ()))))
            return orig_rbs_s20(cmd, **kw)

        with mock.patch("tools.sandbox_runner.run_bounded_subprocess", side_effect=_spy_s20_lean):
            r_s20_lean = runner.verify_file(
                td, "S20SecLean", simple_src, profile=PROFILE_PROP_ONLY, emit_stub=False, emit_ndjson=True, use_bwrap=True
            )
        lean_has_seccomp = False
        lean_fd_closed = False
        if s20_lean_cmds:
            lcmd, lpfs = s20_lean_cmds[0]
            lean_has_seccomp = (
                len(lpfs) == 1
                and any(lcmd[i : i + 2] == ["--seccomp", str(lpfs[0])] for i in range(len(lcmd) - 1))
            )
            try:
                os.fstat(lpfs[0])
            except OSError as e_fd:
                lean_fd_closed = (e_fd.errno == _errno.EBADF)

        s20_ext_cmds: list[tuple[list[str], tuple[int, ...]]] = []

        def _spy_s20_ext(cmd, **kw):
            s20_ext_cmds.append((list(cmd), tuple(kw.get("pass_fds", ()))))
            return orig_rbs_s20(cmd, **kw)

        s20_nd = Path(r_s20_lean["ndjson_path"])
        s20_ta = json.loads(Path(r_s20_lean["trusted_axioms_path"]).read_text(encoding="utf-8"))
        with mock.patch("verifier.external_kernel_driver.run_bounded_subprocess", side_effect=_spy_s20_ext):
            rep_s20_nan = replay_ndjson_with_kernel(
                "nanoda_v436", runner.lean_real_root, s20_nd, s20_ta, use_bwrap=True, timeout=30
            )
            rep_s20_lc = replay_ndjson_with_kernel(
                "leanchecker_paranoid_v436", runner.lean_real_root, s20_nd, s20_ta, use_bwrap=True, timeout=30
            )
        ext_has_seccomp = (
            len(s20_ext_cmds) == 2
            and all(
                len(pfs) == 1 and any(c[i : i + 2] == ["--seccomp", str(pfs[0])] for i in range(len(c) - 1))
                for c, pfs in s20_ext_cmds
            )
        )
        ext_fd_closed = True
        for _, pfs in s20_ext_cmds:
            try:
                os.fstat(pfs[0])
                ext_fd_closed = False
            except OSError as e_fd:
                if e_fd.errno != _errno.EBADF:
                    ext_fd_closed = False

        # (d) Live kernel enforcement probes INSIDE `bwrap --unshare-all --seccomp <fd>`
        s20_probe_py = r"""
import ctypes, errno, json, os, socket, threading
libc = ctypes.CDLL("libc.so.6", use_errno=True)
res = {}
# Verify /proc/self/status reports Seccomp mode 2
sec_mode = None
for ln in open("/proc/self/status"):
    if ln.startswith("Seccomp:"):
        sec_mode = int(ln.split(":")[1].strip())
res["seccomp_mode"] = sec_mode

# Verify pthread / clone(CLONE_THREAD) succeeds via clone3 -> ENOSYS -> clone fallback!
t_ok = [False]
def _w():
    t_ok[0] = True
th = threading.Thread(target=_w)
th.start()
th.join(timeout=5)
res["thread_ok"] = t_ok[0]

def _cap_exc(fn):
    try:
        fn()
        return "UNEXPECTED_OK"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))

res["socket_inet"] = _cap_exc(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM))
res["socket_unix"] = _cap_exc(lambda: socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
res["fork"] = _cap_exc(lambda: os.fork())

# Direct raw x86_64 syscall probes
probes = [
    ("io_uring_setup", 425, (8, 0)),
    ("clone3", 435, (0, 0)),
    ("prctl", 157, (15, 0, 0, 0, 0)),
    ("ioctl", 16, (0, 0x5401, 0)),
    ("clone_newuser", 56, (0x10000000 | 0x00010000, 0, 0, 0, 0)),
    ("ptrace", 101, (0, 0, 0, 0)),
    ("bpf", 321, (0, 0, 0)),
    ("unshare", 272, (0x10000000,)),
    ("userfaultfd", 323, (0,)),
    ("memfd_create", 319, (b"x", 0)),
    ("keyctl", 250, (0, 0, 0, 0, 0)),
    ("mount", 165, (0, 0, 0, 0, 0)),
    ("execveat", 322, (-100, b"/bin/true", 0, 0, 0)),
]
for pname, pnr, pargs in probes:
    ctypes.set_errno(0)
    r = libc.syscall(pnr, *pargs)
    e = ctypes.get_errno()
    res[pname] = "UNEXPECTED_OK" if r == 0 else errno.errorcode.get(e, str(e))

print(json.dumps(res))
"""
        with open_seccomp_bpf_fd() as s20_fd:
            probe_cmd = build_bwrap_base_cmd(
                runner.lean_real_root, td, [sys.executable, "-c", s20_probe_py], seccomp_fd=s20_fd
            )
            rc_pr, out_pr, err_pr, to_pr = run_bounded_subprocess(
                probe_cmd, cwd=td, timeout=15, pass_fds=(s20_fd,)
            )
        probe_data = json.loads(out_pr.strip()) if rc_pr == 0 and out_pr.strip().startswith("{") else {}
        expected_probe = {
            "seccomp_mode": 2,
            "thread_ok": True,
            "socket_inet": "EPERM",
            "socket_unix": "EPERM",
            "fork": "EPERM",
            "io_uring_setup": "ENOSYS",
            "clone3": "ENOSYS",
            "prctl": "ENOSYS",
            "ioctl": "ENOTTY",
            "clone_newuser": "EPERM",
            "ptrace": "EPERM",
            "bpf": "EPERM",
            "unshare": "EPERM",
            "userfaultfd": "EPERM",
            "memfd_create": "EPERM",
            "keyctl": "EPERM",
            "mount": "EPERM",
            "execveat": "EPERM",
        }
        probes_all_ok = (rc_pr == 0 and not to_pr and probe_data == expected_probe)

        # (e) Real `systemd-run --user --scope` + `bwrap --seccomp` + Lean 4.36.0 integration (when systemd user bus active)
        cgroup_seccomp_ok = True
        cgroup_seccomp_ran = False
        if _shutil.which("systemd-run"):
            sd_check = subprocess.run(
                ["systemd-run", "--user", "--scope", "--quiet", "--", "/bin/true"],
                capture_output=True, text=True, timeout=10,
            )
            if sd_check.returncode == 0:
                cgroup_seccomp_ran = True
                r_cg_sec = runner.verify_file(
                    td, "S20CgroupSec", simple_src, profile=PROFILE_PROP_ONLY, emit_stub=False,
                    use_bwrap=True, use_cgroup=True, mem_max="4G", timeout=30,
                )
                cgroup_seccomp_ok = (
                    r_cg_sec["rc"] == 0
                    and r_cg_sec["result"] is not None
                    and r_cg_sec["result"]["verdict_kind"] == VERDICT_PASS
                )

        rec(
            "S20_seccomp_bpf_allowlist_and_enforcement",
            uapi_x86_ok and disjoint_ok and x86_compiled
            and unsupported_fail_closed and driver_fail_closed
            and lean_has_seccomp and lean_fd_closed
            and r_s20_lean["result"] is not None and r_s20_lean["result"]["verdict_kind"] == VERDICT_PASS
            and ext_has_seccomp and ext_fd_closed
            and rep_s20_nan.status == "ACCEPTED" and rep_s20_lc.status == "ACCEPTED"
            and probes_all_ok and cgroup_seccomp_ok,
            "SPEC-02 §2.2.1: pure `x86_64` `lmr-seccomp-v1` (UAPI verified, non-x86_64 fail-closed, 0 FD leak) enforces socket/fork/clone_newuser/ptrace/bpf/unshare/io_uring/ioctl/prctl while Lean + nanoda + leanchecker + cgroup PASS!",
            {
                "uapi": (uapi_x86_ok, disjoint_ok, x86_compiled),
                "summary_x86": sum_x86,
                "fail_closed": (unsupported_fail_closed, driver_fail_closed),
                "lean_seccomp": (lean_has_seccomp, lean_fd_closed, r_s20_lean["rc"]),
                "ext_seccomp": (ext_has_seccomp, ext_fd_closed, rep_s20_nan.status, rep_s20_lc.status),
                "probes_rc": rc_pr,
                "probes_diff": {k: (probe_data.get(k), v) for k, v in expected_probe.items() if probe_data.get(k) != v},
                "probes_err": err_pr[:200],
                "cgroup_seccomp": (cgroup_seccomp_ran, cgroup_seccomp_ok),
            },
        )

        # ======================================================================
        # S21: Heavy Real-World Regressions (Mathlib Apostrophe Operators,
        #      `open <UpstreamNs>` Retention in Stubs, & `private`-Helper Taint Closure)
        # ======================================================================
        # (a) Mathlib apostrophe operators (`∑'`, `∏'`, `''`, `⁻¹'`, `a[i]'h`) and char literals
        #     (`'a'`, `'\n'`, `'"'`, `'\''`) canonicalize & prescreen cleanly without false `UnclosedCharLiteral`
        #     or `UnclosedStringLiteral`.
        apos_src = (
            "module\n"
            "-- check ∑' ∏' '' ⁻¹' a[i]'h + real char literals 'a' '\\n' '\"'\n"
            "public theorem apos_demo : ('a' : Char) = 'a' ∧ ('\\n' : Char) = '\\n' ∧ ('\"' : Char) = '\"' := ⟨rfl, rfl, rfl⟩ -- trailing comment\n"
            "private def op_test (xs : List Nat) (h : 0 < xs.length) : Nat := xs[0]'h\n"
        )
        apos_c = canon.canonicalize_lean_source(apos_src)
        apos_canon_ok = (
            "xs[0]'h" in apos_c
            and "'\"'" in apos_c
            and "trailing comment" not in apos_c
        )
        apos_ps_ok, _, _ = ps.static_prescreen(apos_c)
        op_probe = canon.canonicalize_lean_source(
            "module\nprivate def tsum_op := ∑' n, n\nprivate def tprod_op := ∏' n, n\nprivate def img_op := f '' s\nprivate def pre_op := f ⁻¹' s\n"
        )
        op_tokens_ok, _, _ = ps.static_prescreen(op_probe)
        # Ensure forbidden token after Mathlib apostrophe is STILL caught by prescreen!
        apos_smuggle_ok, _, _ = ps.static_prescreen(
            canon.canonicalize_lean_source("module\nprivate def x := f '' s\npublic theorem bad : False := sorry\n")
        )
        apos_smuggle_blocked = (not apos_smuggle_ok)

        # (b) Proof-only user dep providing an opened namespace (`open PolyHelper`) MUST remain imported in `Stub.lean`
        #     and recorded in `used_dep_cids` so downstream 2-hop consumers compile cleanly!
        ns_dep_cid = "b1" * 32
        ns_dep_src = canon.canonicalize_lean_source(
            "module\nnamespace U_s21\nnamespace PolyHelper\n"
            "public theorem poly_one : 1 + 1 = 2 := rfl\n"
            "end PolyHelper\nend U_s21\n"
        )
        r_ns_dep = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "tx_cid": ns_dep_cid,
            "mod_name": "U_s21.NsDep",
            "source": ns_dep_src,
            "export_profile": PROFILE_SLIM_ROUTE_C,
        })
        assert r_ns_dep["verify"]["verdict_kind"] == VERDICT_PASS and r_ns_dep["stub_text"]

        mid_cid = "b2" * 32
        mid_src = canon.canonicalize_lean_source(
            "module\npublic import U_s21.NsDep\nnamespace U_s21\nopen PolyHelper\n"
            "private theorem priv_step : 1 + 1 = 2 := poly_one\n"
            "public theorem mid_done : True := by\n  have _ := priv_step\n  trivial\n"
            "end U_s21\n"
        )
        r_mid = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "tx_cid": mid_cid,
            "mod_name": "U_s21.Middle",
            "source": mid_src,
            "export_profile": PROFILE_SLIM_ROUTE_C,
            "deps": [{
                "mod_name": "U_s21.NsDep",
                "tx_cid": ns_dep_cid,
                "stub_lean": r_ns_dep["stub_text"],
                "transitive_axioms": [],
            }],
        })
        mid_keeps_open_dep = (
            r_mid["verify"]["verdict_kind"] == VERDICT_PASS
            and r_mid["stub_text"] is not None
            and "public import U_s21.NsDep" in r_mid["stub_text"]
            and ns_dep_cid in r_mid["verify"]["used_dep_cids"]
        )

        # Downstream 2-hop consumer compiling `U_s21.Middle`'s standalone `Stub.lean` MUST PASS!
        cons_src = canon.canonicalize_lean_source(
            "module\npublic import U_s21.Middle\nnamespace U_s21\n"
            "public theorem cons_done : True := mid_done\nend U_s21\n"
        )
        r_cons = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "tx_cid": "b3" * 32,
            "mod_name": "U_s21.Consumer",
            "source": cons_src,
            "export_profile": PROFILE_SLIM_ROUTE_C,
            "deps": [
                {
                    "mod_name": "U_s21.NsDep",
                    "tx_cid": ns_dep_cid,
                    "stub_lean": r_ns_dep["stub_text"],
                    "transitive_axioms": [],
                },
                {
                    "mod_name": "U_s21.Middle",
                    "tx_cid": mid_cid,
                    "stub_lean": r_mid["stub_text"],
                    "transitive_axioms": [],
                },
            ],
        })
        cons_2hop_ok = (r_cons["verify"]["verdict_kind"] == VERDICT_PASS)

        # (c) `private` helper wrapping an upstream user dep (NO `open`) MUST STILL record `hidden_dep_cid`
        #     in `used_dep_cids` (preventing taint-propagation bypass!) while stripping `HiddenDep` from `Stub.lean`!
        hid_dep_cid = "b4" * 32
        hid_dep_src = canon.canonicalize_lean_source(
            "module\npublic theorem hidden_fact : 3 + 3 = 6 := rfl\n"
        )
        r_hid_dep = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "tx_cid": hid_dep_cid,
            "mod_name": "U_s21.HiddenDep",
            "source": hid_dep_src,
            "export_profile": PROFILE_PROP_ONLY,
        })
        assert r_hid_dep["verify"]["verdict_kind"] == VERDICT_PASS and r_hid_dep["stub_text"]

        wrap_src = canon.canonicalize_lean_source(
            "module\npublic import U_s21.HiddenDep\n"
            "private theorem hide_layer : 3 + 3 = 6 := hidden_fact\n"
            "public theorem launder_attempt : 3 + 3 = 6 := hide_layer\n"
        )
        r_wrap = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "tx_cid": "b5" * 32,
            "mod_name": "U_s21.PrivWrap",
            "source": wrap_src,
            "export_profile": PROFILE_PROP_ONLY,
            "deps": [{
                "mod_name": "U_s21.HiddenDep",
                "tx_cid": hid_dep_cid,
                "stub_lean": r_hid_dep["stub_text"],
                "transitive_axioms": [],
            }],
        })
        priv_taint_closed = (
            r_wrap["verify"]["verdict_kind"] == VERDICT_PASS
            and r_wrap["stub_text"] is not None
            and ("U_s21.HiddenDep" not in r_wrap["stub_text"])
            and (hid_dep_cid in r_wrap["verify"]["used_dep_cids"])
        )

        rec(
            "S21_heavy_realworld_apostrophe_opened_ns_and_private_dep_taint",
            apos_canon_ok and apos_ps_ok and op_tokens_ok and apos_smuggle_blocked
            and mid_keeps_open_dep and cons_2hop_ok and priv_taint_closed,
            "Real-world Goldbach CI v4 regressions: Mathlib apostrophe ops (`∑'`/`''`/`⁻¹'`/`a[i]'h`), `open <UpstreamNs>` stub import retention (2-hop PASS), & `private`-helper `used_dep_cids` taint closure!",
            {
                "apos": (apos_canon_ok, apos_ps_ok, op_tokens_ok, apos_smuggle_blocked),
                "mid_keeps_open_dep": mid_keeps_open_dep,
                "cons_2hop_ok": cons_2hop_ok,
                "priv_taint_closed": priv_taint_closed,
                "wrap_used_cids": r_wrap["verify"].get("used_dep_cids"),
            },
        )

        # ======================================================================
        # S22: Goldbach v4 Stack/maxRecDepth Upgrade (`512MiB`/`--tstack=400000`/`131072`)
        #      & Mathlib `#S` Cardinality Notation / Safe `set_option` Allowlist Parity
        # ======================================================================
        # (a) Mathlib `#S` / `#A` cardinality notation passes prescreen & real bwrap Lean verification,
        #     while `#eval`, `#lint`, column-0 `#unknown_cmd`, & unsafe `set_option` are blocked!
        card_src = canon.canonicalize_lean_source(
            "module\npublic import Mathlib.Data.Finset.Card\n"
            "set_option linter.unusedVariables false\n"
            "open scoped Finset\n"
            "public theorem card_add_comm_s22 (S A : Finset Nat) : #S + #A = #A + #S := by\n"
            "  have h :\n"
            "    #S ≤ #S + #A := Nat.le_add_right _ _\n"
            "  exact Nat.add_comm _ _\n"
        )
        ps_card_ok, ps_card_reason, _ = ps.static_prescreen(card_src)
        r_card = dispatch_json_request(v_sandbox, {
            "schema_version": SCHEMA_VERSION,
            "op": "verify_tx",
            "action_tag": 0x01,
            "tx_cid": "c1" * 32,
            "mod_name": "U_s22.CardHash",
            "source": card_src,
            "export_profile": PROFILE_PROP_ONLY,
            "use_bwrap": True,
        })
        card_pass_ok = ps_card_ok and r_card["verify"]["verdict_kind"] == VERDICT_PASS

        evil_hash_and_opt = [
            "module\n#eval 1 + 1\n",
            "module\n#lint\n",
            "module\n#custom_unknown_cmd 1\n",
            "module\nopen Nat in #check 1\n",
            "module\nset_option maxRecDepth 100000\npublic theorem t : True := trivial\n",
            "module\nset_option synthInstance.maxSize 2048\npublic theorem t : True := trivial\n",
        ]
        evil_s22_blocked = all(
            not ps.static_prescreen(canon.canonicalize_lean_source(s))[0] for s in evil_hash_and_opt
        )

        # (b) Verify `RLIMIT_STACK=512MiB`, `RLIMIT_CORE=0`, `--tstack=400000`, `-DmaxRecDepth=131072`,
        #     and `RUST_MIN_STACK=134217728` inside `bwrap`!
        lim_probe_py = (
            "import json, os, resource\n"
            "ss, sh = resource.getrlimit(resource.RLIMIT_STACK)\n"
            "cs, ch = resource.getrlimit(resource.RLIMIT_CORE)\n"
            "print(json.dumps({'stack_soft': ss, 'core_soft': cs, 'rust_min_stack': os.environ.get('RUST_MIN_STACK')}))\n"
        )
        with open_seccomp_bpf_fd() as s22_fd:
            bw_lim_cmd = build_bwrap_base_cmd(
                runner.lean_real_root, td, [sys.executable, "-c", lim_probe_py],
                seccomp_fd=s22_fd, extra_env={"RUST_MIN_STACK": "134217728"},
            )
            rc_lim, out_lim, _, to_lim = run_bounded_subprocess(
                bw_lim_cmd, cwd=td, timeout=15, pass_fds=(s22_fd,)
            )
        lim_info = json.loads(out_lim.strip()) if rc_lim == 0 and out_lim.strip().startswith("{") else {}
        rlimits_ok = (
            rc_lim == 0 and not to_lim
            and lim_info.get("stack_soft", 0) >= 512 * 1024 * 1024
            and lim_info.get("core_soft") == 0
            and lim_info.get("rust_min_stack") == "134217728"
        )

        s22_cmds: list[list[str]] = []
        orig_rbs_s22 = run_bounded_subprocess

        def _spy_s22(cmd, **kw):
            s22_cmds.append(list(cmd))
            return orig_rbs_s22(cmd, **kw)

        # (c) Deep recursion proof (`depth = 4000 >> old 512`) MUST PASS without any `set_option maxRecDepth`,
        #     AND runaway recursion (> 131072) MUST deterministically return `REJECT(2) TYPE_ERROR` (not SIGSEGV)!
        deep_ok_src = canon.canonicalize_lean_source(
            "module\n"
            "private def addOneN : Nat → Nat\n"
            "  | 0 => 0\n"
            "  | n + 1 => addOneN n + 1\n"
            "public theorem deep_rec_4000 : True := by\n"
            "  have _ : addOneN 4000 = 4000 := rfl\n"
            "  trivial\n"
        )
        with mock.patch("tools.sandbox_runner.run_bounded_subprocess", side_effect=_spy_s22):
            r_deep_ok = runner.verify_file(
                td, "U_s22.DeepOk", deep_ok_src, profile=PROFILE_PROP_ONLY, emit_stub=True,
                budget_raw=100_000_000, use_bwrap=True, timeout=60,
            )
        lean_flags_ok = any(
            "--tstack=400000" in cmd and "-DmaxRecDepth=131072" in cmd for cmd in s22_cmds
        )
        deep_4000_passed = (
            r_deep_ok["rc"] == 0
            and r_deep_ok["result"] is not None
            and r_deep_ok["result"]["verdict_kind"] == VERDICT_PASS
        )

        deep_boom_src = canon.canonicalize_lean_source(
            "module\n"
            "private def addOneN : Nat → Nat\n"
            "  | 0 => 0\n"
            "  | n + 1 => addOneN n + 1\n"
            "public theorem deep_rec_over : True := by\n"
            "  have _ : addOneN 160000 = 160000 := rfl\n"
            "  trivial\n"
        )
        r_deep_boom = runner.verify_file(
            td, "U_s22.DeepBoom", deep_boom_src, profile=PROFILE_PROP_ONLY, emit_stub=True,
            budget_raw=200_000_000, use_bwrap=True, timeout=60,
        )
        deep_boom_det_rej2 = (
            r_deep_boom["rc"] == 0
            and r_deep_boom["result"] is not None
            and r_deep_boom["result"]["verdict_kind"] == VERDICT_REJECT
            and r_deep_boom["result"]["reject_kind"] == 2
            and "maximum recursion depth" in (r_deep_boom["result"].get("error") or "")
        )

        rec(
            "S22_stack_512m_maxrecdepth_131072_and_mathlib_card_hash",
            card_pass_ok and evil_s22_blocked and rlimits_ok and lean_flags_ok
            and deep_4000_passed and deep_boom_det_rej2,
            "Goldbach v4 sandbox parity (`RLIMIT_STACK=512MiB`, `--tstack=400000`, `RUST_MIN_STACK=128MiB`, `-DmaxRecDepth=131072`): depth=4000 PASSES, >131072 hits deterministic `REJECT(2)` (0 SIGSEGV), & Mathlib `#S` + `linter.*` PASS!",
            {
                "card_pass_ok": (ps_card_ok, ps_card_reason, r_card["verify"]["verdict_kind"]),
                "evil_s22_blocked": evil_s22_blocked,
                "rlimits": (rlimits_ok, lim_info),
                "lean_flags_ok": lean_flags_ok,
                "deep_4000": (r_deep_ok["rc"], r_deep_ok["result"]["verdict_kind"] if r_deep_ok["result"] else None),
                "deep_boom": (
                    r_deep_boom["rc"],
                    r_deep_boom["result"]["verdict_kind"] if r_deep_boom["result"] else None,
                    r_deep_boom["result"]["reject_kind"] if r_deep_boom["result"] else None,
                    (r_deep_boom["result"].get("error") or "")[:120] if r_deep_boom["result"] else None,
                ),
            },
        )

    elapsed = round(time.perf_counter() - t0, 2)
    n_pass = sum(1 for c in cases if c["ok"])
    print(f"\n=== Phase-3 Security Hardening Suite Complete in {elapsed}s: {n_pass}/{len(cases)} PASS ===", flush=True)
    return 0 if n_pass == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
