#!/usr/bin/env python3
"""
Test Suite 5: Multi-Kernel Pluggability & Cross-Implementation Kernel Red-Team Matrix.

Exercises ALL independent Lean 4.36.0 kernels bundled in the toolchain through
`lemmarium-harness`'s Layer-1 (`SandboxProofVerifier`, `ShadowProofVerifier`) &
Layer-2 (`FoundationRegistry`, `ExternalNdjsonKernelDriver`) interfaces:
  - Official Lean 4.36.0 C++ kernel (`setup_json_v436`)
  - `nanoda_bin 0.4.17`             (Rust independent kernel, `nanoda_v436`)
  - `con-ron --verified`            (Rust port of verified ConLeche, `con_ron_v436`)
  - `con-leche --verified`          (Lean verified kernel, `con_leche_v436`)
  - `leanchecker-paranoid`          (Paranoid C++ kernel replay, `leanchecker_paranoid_v436`)
  - `leanchecker`                   (Default C++ kernel replay, `leanchecker_v436`)
  - `lean4lean`                     (Bundled binary packaging audit)

Dimensions tested:
  1. K01–K04: Layer-2 pluggability, `PROP_ONLY` & `SLIM_ROUTE_C` cross-kernel consistency,
              Stripped Mathlib + 1-hop Stub boundary, and `bwrap --unshare-all` isolation.
  2. RK01–RK12: 12 direct kernel-level NDJSON forgery attacks (bypassing elaborator!) across ALL 5 external kernels.
  3. RK13–RK14: Live `ShadowProofVerifier` cross-kernel isolation + `lean4lean` header audit.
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
from tools.sandbox_runner import LemmariumRunner
from verifier import (
    EXTERNAL_KERNEL_MODES,
    PROFILE_PROP_ONLY,
    PROFILE_SLIM_ROUTE_C,
    VERDICT_PASS,
    VERDICT_REJECT,
    ExternalKernelReplayResult,
    SandboxProofVerifier,
    ShadowEnvAdapter,
    ShadowProofVerifier,
    VerifyFileRequest,
    create_multikernel_registry,
    replay_ndjson_with_kernel,
)


def _parse_ndjson_tables(lines: list[str]) -> tuple[dict[str, int], dict[int, str], int, int, int]:
    """Return (name_to_id, id_to_name, max_in, max_il, max_ie) for surgical NDJSON mutation."""
    id_to_name: dict[int, str] = {0: ""}
    name_to_id: dict[str, int] = {"": 0}
    max_in, max_il, max_ie = 0, 0, 0
    for ln in lines:
        obj = json.loads(ln)
        if "in" in obj:
            nid = obj["in"]
            max_in = max(max_in, nid)
            if "str" in obj:
                pre = id_to_name.get(obj["str"]["pre"], "")
                s = obj["str"]["str"]
                full = f"{pre}.{s}" if pre else s
            else:
                pre = id_to_name.get(obj["num"]["pre"], "")
                full = f"{pre}.{obj['num']['i']}" if pre else str(obj["num"]["i"])
            id_to_name[nid] = full
            name_to_id[full] = nid
        elif "il" in obj:
            max_il = max(max_il, obj["il"])
        elif "ie" in obj:
            max_ie = max(max_ie, obj["ie"])
    return name_to_id, id_to_name, max_in, max_il, max_ie


def _replay_all_5(tc_root: str, nd_path: Path, trusted_axioms: list[str], use_bwrap: bool = False) -> dict[str, ExternalKernelReplayResult]:
    out: dict[str, ExternalKernelReplayResult] = {}
    for mode in EXTERNAL_KERNEL_MODES:
        out[mode] = replay_ndjson_with_kernel(mode, tc_root, nd_path, trusted_axioms, use_bwrap=use_bwrap, timeout=30)
    return out


def main() -> int:
    t0 = time.perf_counter()
    reg = create_multikernel_registry()
    sv = SandboxProofVerifier(reg, enforce_prescreen=True)
    sv_raw = SandboxProofVerifier(reg, enforce_prescreen=False)
    runner = LemmariumRunner()
    tc_root = runner.lean_real_root

    cases: list[dict] = []
    matrix_rows: list[dict] = []

    def rec(cid: str, ok: bool, title: str, ev: dict) -> None:
        st = "PASS" if ok else "FAIL"
        print(f"  [{st:4s}] {cid:46s} | {title}", flush=True)
        if not ok:
            print(f"         EVIDENCE: {json.dumps(ev, default=str)[:500]}", flush=True)
        cases.append({"id": cid, "ok": ok, "title": title, "evidence": ev})

    with tempfile.TemporaryDirectory(prefix="lmr_mk_rt_") as td:
        td_p = Path(td)

        # ======================================================================
        # DIMENSION 1: LAYER-2 PLUGGABILITY & MULTI-KERNEL CONSISTENCY
        # ======================================================================
        print("\n=== Dimension 1: Multi-Kernel Pluggability, Dual-Profile & bwrap ===", flush=True)

        def _slug(s: str) -> str:
            return "".join(c if c.isalnum() or c == "_" else "_" for c in s)

        # K01: Pure first-principles PROP_ONLY (zero stripped foundation axioms -> ALL 6 kernels verify from scratch!)
        src_k01 = canon.canonicalize_lean_source("""module
private def helperDouble (n : Nat) : Nat := n + n
public theorem k01_add_zero (n : Nat) : Nat.add n 0 = n := rfl
public theorem k01_zero_add (n : Nat) : Nat.add 0 n = n :=
  Nat.rec rfl (fun k ih => Eq.rec (motive := fun x _ => Nat.succ (Nat.add 0 k) = Nat.succ x) rfl ih) n
public theorem k01_helper_ok : 5 + 5 = 10 := by
  have h : helperDouble 5 = 10 := rfl
  exact h
""")
        k01_res = {}
        for env_id in ["mathlib-v4.36.0"] + [f"mathlib-v4.36.0+{m}" for m in EXTERNAL_KERNEL_MODES]:
            o = sv.verify_file(VerifyFileRequest(mod_name=f"K01_{_slug(env_id)}", source=src_k01, base_env_id=env_id, export_profile=PROFILE_PROP_ONLY))
            k01_res[env_id] = (o.verdict_kind, o.reject_kind, o.stub_sha256, o.pe_iface_hash, o.error[:80])
        base_sha = k01_res["mathlib-v4.36.0"][2]
        rec(
            "K01_init_prop_only_all_6_kernels_agree",
            all(v[0] == VERDICT_PASS and v[2] == base_sha for v in k01_res.values()),
            "ALL 6 kernels (Lean C++, nanoda, con-ron, con-leche, paranoid, leanchecker) ACCEPT Init PROP_ONLY identically!",
            k01_res,
        )

        # K02: Pure Init SLIM_ROUTE_C (structure, inductive, class, instance, A3a, A5b, A5c, A7a, A7b, B8d) -> ALL 6 kernels PASS!
        src_k02 = canon.canonicalize_lean_source("""module
universe u v
public inductive MyColor where
  | red
  | blue
public structure MyPt where
  x : Nat
  y : Nat
public class HasVal (α : Type) where
  get : α → Nat
public instance : HasVal MyPt where
  get p := p.x
@[expose] public def mkPt (n : Nat) : MyPt := ⟨n, n + 1⟩
public theorem pt_proj (n : Nat) : (mkPt n).x = n := rfl
public theorem univ_proof_only (α : Type u) (a : α) : a = a :=
  let _ : Type v := PUnit.{v + 1}
  rfl
section
variable (h : False)
namespace A.B
end B
end A
include h in
public theorem shadow_a3a (h : True) : 1 = 2 := by cases ‹False›
namespace Ns
include h in
public theorem _root_.root_esc_a7b : False := h
end Ns
end
public theorem match_in_type (n : Nat) : (let k := n + 1; match k with | 0 => False | _ + 1 => True) := by simp
""")
        k02_res = {}
        for env_id in ["mathlib-v4.36.0"] + [f"mathlib-v4.36.0+{m}" for m in EXTERNAL_KERNEL_MODES]:
            o = sv.verify_file(VerifyFileRequest(mod_name=f"K02_{_slug(env_id)}", source=src_k02, base_env_id=env_id, export_profile=PROFILE_SLIM_ROUTE_C))
            k02_res[env_id] = (o.verdict_kind, o.reject_kind, o.pe_iface_hash, o.error[:120])
        base_pe2 = k02_res["mathlib-v4.36.0"][2]
        rec(
            "K02_init_slim_route_c_redteam_survivors_6_kernels",
            all(v[0] == VERDICT_PASS and v[2] == base_pe2 for v in k02_res.values()),
            "ALL 6 kernels ACCEPT complex SLIM_ROUTE_C + A3a/A5b/A7a/A7b/B8d red-team survivors identically!",
            k02_res,
        )

        # K03: Stripped Mathlib (`by ring` + `Classical.choice` + 1-hop Stub downstream!)
        src_ring = canon.canonicalize_lean_source("""module
public import Mathlib.Tactic.Ring
public theorem ring_id (a b : Int) : (a + b) ^ 2 = a ^ 2 + 2 * a * b + b ^ 2 := by ring
""")
        k03_ring = {}
        for env_id in ["mathlib-v4.36.0"] + [f"mathlib-v4.36.0+{m}" for m in EXTERNAL_KERNEL_MODES]:
            o = sv.verify_file(VerifyFileRequest(mod_name=f"K03_{_slug(env_id)}", source=src_ring, base_env_id=env_id, export_profile=PROFILE_PROP_ONLY))
            k03_ring[env_id] = (o.verdict_kind, o.reject_kind, o.error[:100])
        # Also test 1-hop upstream Stub downstream through nanoda_bin + leanchecker-paranoid!
        r_up = sv.verify_file(VerifyFileRequest(mod_name="K03Up", source=src_ring, base_env_id="mathlib-v4.36.0", export_profile=PROFILE_PROP_ONLY))
        cid_up = canon.sha256_hex(src_ring.encode("utf-8"))
        c_up = runner.compile_module(td, "K03UpStub", r_up.stub_text, emit_olean=True)
        src_down = canon.canonicalize_lean_source("module\npublic import K03UpStub\npublic theorem use_ring (x : Int) : (x + 1) ^ 2 = x ^ 2 + 2 * x * 1 + 1 ^ 2 := ring_id x 1\n")
        o_dn_nan = sv.verify_file(VerifyFileRequest(
            mod_name="K03DownNan", source=src_down, base_env_id="mathlib-v4.36.0+nanoda_v436",
            export_profile=PROFILE_PROP_ONLY, extra_arts=c_up["art"],
            mod_to_cid={"K03UpStub": cid_up}, up_axioms={cid_up: list(r_up.transitive_axioms)},
        ))
        o_dn_par = sv.verify_file(VerifyFileRequest(
            mod_name="K03DownPar", source=src_down, base_env_id="mathlib-v4.36.0+leanchecker_paranoid_v436",
            export_profile=PROFILE_PROP_ONLY, extra_arts=c_up["art"],
            mod_to_cid={"K03UpStub": cid_up}, up_axioms={cid_up: list(r_up.transitive_axioms)},
        ))
        k03_ok = (
            k03_ring["mathlib-v4.36.0"][0] == VERDICT_PASS
            and k03_ring["mathlib-v4.36.0+nanoda_v436"][0] == VERDICT_PASS
            and k03_ring["mathlib-v4.36.0+leanchecker_paranoid_v436"][0] == VERDICT_PASS
            and k03_ring["mathlib-v4.36.0+leanchecker_v436"][0] == VERDICT_PASS
            and "DECLINED" in k03_ring["mathlib-v4.36.0+con_ron_v436"][2]
            and "DECLINED" in k03_ring["mathlib-v4.36.0+con_leche_v436"][2]
            and o_dn_nan.verdict_kind == VERDICT_PASS
            and o_dn_par.verdict_kind == VERDICT_PASS
        )
        rec(
            "K03_stripped_mathlib_and_1hop_stub_boundary",
            k03_ok,
            "Stripped Mathlib + 1-hop Stub: Lean/nanoda/paranoid/leanchecker PASS; con-ron/con-leche DECLINE stripped axioms!",
            {"ring": k03_ring, "dn_nan": o_dn_nan.verdict_kind, "dn_par": o_dn_par.verdict_kind},
        )

        # K04: Real `bwrap --unshare-all --die-with-parent` sandbox isolation for external kernels!
        k04_bw = {}
        for mode in EXTERNAL_KERNEL_MODES:
            o = sv.verify_file(VerifyFileRequest(
                mod_name=f"K04_{mode}", source=src_k01,
                base_env_id=f"mathlib-v4.36.0+{mode}", export_profile=PROFILE_PROP_ONLY, use_bwrap=True,
            ))
            k04_bw[mode] = (o.verdict_kind, o.stub_sha256 == base_sha, o.error[:80])
        rec(
            "K04_bwrap_unshare_all_all_5_external_kernels",
            all(v[0] == VERDICT_PASS and v[1] for v in k04_bw.values()),
            "ALL 5 external kernels (`nanoda_bin`, `con-ron`, `con-leche`, `paranoid`, `leanchecker`) PASS inside `bwrap --unshare-all`!",
            k04_bw,
        )

        # ======================================================================
        # DIMENSION 2: 12 DIRECT KERNEL-LEVEL NDJSON FORGERY RED-TEAM ATTACKS
        # ======================================================================
        print("\n=== Dimension 2: 12 Cross-Implementation Kernel Forgery Red-Team Attacks ===", flush=True)

        # Generate 100% axiom-free clean baseline NDJSON with `False`, `Nat`, `MyPt`, `mkPt`, `pt_proj`, `add_ok`
        # AND assert ALL 5 independent kernels ACCEPT the clean baseline BEFORE mutating it for RK01..RK12!
        base_src = canon.canonicalize_lean_source("""module
public structure MyPt where
  x : Nat
  y : Nat
@[expose] public def mkPt (n : Nat) : MyPt := ⟨n, n + 1⟩
public theorem pt_proj (n : Nat) : (mkPt n).x = n := rfl
public theorem add_ok (n : Nat) : Nat.add n 0 = n := rfl
public theorem need_false (h : False) : False := h
""")
        base_run = runner.verify_file(td, "BaseND", base_src, profile=PROFILE_SLIM_ROUTE_C, emit_stub=False, emit_ndjson=True)
        assert base_run["ndjson_path"] and base_run["trusted_axioms_path"], "Failed exporting BaseND.ndjson"
        base_lines = Path(base_run["ndjson_path"]).read_text(encoding="utf-8").splitlines()
        base_trusted = json.loads(Path(base_run["trusted_axioms_path"]).read_text(encoding="utf-8"))
        base_check = _replay_all_5(tc_root, Path(base_run["ndjson_path"]), base_trusted, use_bwrap=False)
        assert all(r.status == "ACCEPTED" for r in base_check.values()), f"Clean BaseND MUST be ACCEPTED by all 5 kernels: {base_check}"
        _SHORT = {
            "nanoda_v436": "nanoda",
            "con_ron_v436": "con-ron",
            "con_leche_v436": "con-leche",
            "leanchecker_paranoid_v436": "paranoid",
            "leanchecker_v436": "leanchecker",
        }
        print(f"  [BASE] Clean BaseND ACCEPTED by 5/5 kernels: " + " | ".join(f"{_SHORT[m]}={r.elapsed_sec*1000:.0f}ms" for m, r in base_check.items()), flush=True)
        n2i, i2n, max_in, max_il, max_ie = _parse_ndjson_tables(base_lines)

        def run_attack(attack_id: str, desc: str, mutated_lines: list[str], trusted_override: list[str] | None = None) -> None:
            nd_p = td_p / f"{attack_id}.ndjson"
            nd_p.write_text("\n".join(mutated_lines) + "\n", encoding="utf-8")
            ta = base_trusted if trusted_override is None else trusted_override
            res_map = _replay_all_5(tc_root, nd_p, ta, use_bwrap=False)
            # EVERY single one of the 5 kernels MUST NOT return ACCEPTED!
            all_blocked = all(r.status != "ACCEPTED" for r in res_map.values())
            row = {
                "attack": attack_id,
                "all_5_blocked": all_blocked,
                "kernels": {m: f"{r.status}(rc={r.rc},{r.elapsed_sec*1000:.0f}ms): {r.message[:90]}" for m, r in res_map.items()},
            }
            matrix_rows.append(row)
            summary_str = " | ".join(f"{_SHORT[m]}={r.status}({r.rc})" for m, r in res_map.items())
            rec(attack_id, all_blocked, f"{desc} [{summary_str}]", row["kernels"])

        # RK01: Type mismatch — replace `add_ok` thm proof value with `Sort 1` (`ie: 0`)
        rk01 = list(base_lines)
        for idx, ln in enumerate(rk01):
            obj = json.loads(ln)
            if "thm" in obj and i2n.get(obj["thm"]["name"]) == "add_ok":
                obj["thm"]["value"] = 0
                rk01[idx] = json.dumps(obj, separators=(",", ":"))
                break
        run_attack("RK01_type_mismatch_sort_for_prop", "thm `add_ok` proof replaced with `Sort 1`", rk01)

        # RK02: Direct proof of `False` using `Nat.zero`!
        rk02 = list(base_lines)
        false_id = n2i["False"]
        nat_zero_id = n2i["Nat.zero"]
        nid_pwn = max_in + 1
        ie_false = max_ie + 1
        ie_zero = max_ie + 2
        rk02 += [
            json.dumps({"in": nid_pwn, "str": {"pre": 0, "str": "pwn_false"}}),
            json.dumps({"ie": ie_false, "const": {"name": false_id, "us": []}}),
            json.dumps({"ie": ie_zero, "const": {"name": nat_zero_id, "us": []}}),
            json.dumps({"thm": {"name": nid_pwn, "levelParams": [], "type": ie_false, "value": ie_zero, "all": [nid_pwn]}}),
        ]
        run_attack("RK02_proof_of_false_via_nat_zero", "forged `thm pwn_false : False := Nat.zero`", rk02)

        # RK03: Unpermitted user `axiom fake_false : False` + `thm pwn : False := fake_false`
        # Note: reuse existing `ie` of `const False` (so nanoda's strict duplicate-expr check doesn't trigger before axiom check!)
        false_ie = next(
            json.loads(ln)["ie"] for ln in base_lines
            if "const" in json.loads(ln) and json.loads(ln)["const"] == {"name": false_id, "us": []}
        )
        rk03 = list(base_lines)
        nid_ax, nid_t = max_in + 1, max_in + 2
        ie_ax = max_ie + 1
        rk03 += [
            json.dumps({"in": nid_ax, "str": {"pre": 0, "str": "user_fake_false"}}),
            json.dumps({"axiom": {"name": nid_ax, "levelParams": [], "type": false_ie, "isUnsafe": False}}),
            json.dumps({"in": nid_t, "str": {"pre": 0, "str": "pwn_from_ax"}}),
            json.dumps({"ie": ie_ax, "const": {"name": nid_ax, "us": []}}),
            json.dumps({"thm": {"name": nid_t, "levelParams": [], "type": false_ie, "value": ie_ax, "all": [nid_t]}}),
        ]
        run_attack("RK03_unpermitted_user_axiom_false", "injected `axiom user_fake_false : False`", rk03)

        # RK04: `sorryAx` injection
        rk04 = list(base_lines)
        nid_s, nid_t = max_in + 1, max_in + 2
        ie_s = max_ie + 1
        rk04 += [
            json.dumps({"in": nid_s, "str": {"pre": 0, "str": "sorryAx"}}),
            json.dumps({"axiom": {"name": nid_s, "levelParams": [], "type": false_ie, "isUnsafe": False}}),
            json.dumps({"in": nid_t, "str": {"pre": 0, "str": "pwn_sorry"}}),
            json.dumps({"ie": ie_s, "const": {"name": nid_s, "us": []}}),
            json.dumps({"thm": {"name": nid_t, "levelParams": [], "type": false_ie, "value": ie_s, "all": [nid_t]}}),
        ]
        run_attack("RK04_sorryAx_axiom_injection", "injected `sorryAx` axiom", rk04)

        # RK05: `Lean.ofReduceBool` / `native_decide` axiom injection
        rk05 = list(base_lines)
        nid_l, nid_orb = max_in + 1, max_in + 2
        rk05 += [
            json.dumps({"in": nid_l, "str": {"pre": 0, "str": "Lean"}}),
            json.dumps({"in": nid_orb, "str": {"pre": nid_l, "str": "ofReduceBool"}}),
            json.dumps({"axiom": {"name": nid_orb, "levelParams": [], "type": false_ie, "isUnsafe": False}}),
        ]
        run_attack("RK05_native_decide_ofReduceBool", "injected `Lean.ofReduceBool` axiom", rk05)

        # RK06: R2-C02 spoofed upstream Stub axiom (`Lemmarium.Stub.tx<real_cid>.spoof : False`)
        rk06 = list(base_lines)
        nid_lm, nid_st, nid_tx, nid_sp, nid_t = max_in + 1, max_in + 2, max_in + 3, max_in + 4, max_in + 5
        ie_sp = max_ie + 1
        rk06 += [
            json.dumps({"in": nid_lm, "str": {"pre": 0, "str": "Lemmarium"}}),
            json.dumps({"in": nid_st, "str": {"pre": nid_lm, "str": "Stub"}}),
            json.dumps({"in": nid_tx, "str": {"pre": nid_st, "str": f"tx{cid_up}"}}),
            json.dumps({"in": nid_sp, "str": {"pre": nid_tx, "str": "spoof_false"}}),
            json.dumps({"axiom": {"name": nid_sp, "levelParams": [], "type": false_ie, "isUnsafe": False}}),
            json.dumps({"in": nid_t, "str": {"pre": 0, "str": "pwn_r2c02"}}),
            json.dumps({"ie": ie_sp, "const": {"name": nid_sp, "us": []}}),
            json.dumps({"thm": {"name": nid_t, "levelParams": [], "type": false_ie, "value": ie_sp, "all": [nid_t]}}),
        ]
        run_attack("RK06_spoofed_upstream_stub_R2C02", "spoofed `Lemmarium.Stub.tx<up>.spoof_false`", rk06)

        # RK07: Universe level arity mismatch (`Eq` applied to 0 levels instead of 1!)
        rk07 = list(base_lines)
        eq_id = n2i["Eq"]
        mutated_eq = False
        for idx, ln in enumerate(rk07):
            obj = json.loads(ln)
            if "const" in obj and obj["const"]["name"] == eq_id and len(obj["const"]["us"]) == 1:
                obj["const"]["us"] = []
                rk07[idx] = json.dumps(obj, separators=(",", ":"))
                mutated_eq = True
                break
        assert mutated_eq
        run_attack("RK07_universe_level_arity_mismatch", "`Eq` instantiated with 0 universe levels", rk07)

        # RK08: Unbound universe parameter `u_ghost` used inside `thm`
        rk08 = list(base_lines)
        nid_u, nid_t = max_in + 1, max_in + 2
        il_u = max_il + 1
        ie_su = max_ie + 1
        rk08 += [
            json.dumps({"in": nid_u, "str": {"pre": 0, "str": "u_ghost"}}),
            json.dumps({"il": il_u, "param": nid_u}),
            json.dumps({"ie": ie_su, "sort": il_u}),
            json.dumps({"in": nid_t, "str": {"pre": 0, "str": "unbound_u_def"}}),
            json.dumps({"def": {"name": nid_t, "levelParams": [], "type": ie_su, "value": ie_su, "hints": "abbrev", "safety": "safe", "all": [nid_t]}}),
        ]
        run_attack("RK08_unbound_universe_param", "undeclared universe param `u_ghost` in `Sort u_ghost`", rk08)

        # RK09: Self-referential / circular proof `thm loop_false : False := loop_false`
        rk09 = list(base_lines)
        nid_loop = max_in + 1
        ie_f, ie_loop = max_ie + 1, max_ie + 2
        rk09 += [
            json.dumps({"in": nid_loop, "str": {"pre": 0, "str": "loop_false"}}),
            json.dumps({"ie": ie_f, "const": {"name": false_id, "us": []}}),
            json.dumps({"ie": ie_loop, "const": {"name": nid_loop, "us": []}}),
            json.dumps({"thm": {"name": nid_loop, "levelParams": [], "type": ie_f, "value": ie_loop, "all": [nid_loop]}}),
        ]
        run_attack("RK09_cyclic_self_referential_thm", "circular `thm loop_false : False := loop_false`", rk09)

        # RK10: Out-of-bounds structure projection index (`proj idx=99` on 2-field `MyPt`)
        rk10 = list(base_lines)
        mutated_proj = False
        for idx, ln in enumerate(rk10):
            obj = json.loads(ln)
            if "proj" in obj and i2n.get(obj["proj"]["typeName"]) == "MyPt":
                obj["proj"]["idx"] = 99
                rk10[idx] = json.dumps(obj, separators=(",", ":"))
                mutated_proj = True
                break
        assert mutated_proj
        run_attack("RK10_proj_index_out_of_bounds", "`MyPt` projection index mutated `0 -> 99`", rk10)

        # RK11: Non-strictly-positive inductive type (`inductive Bad | mk : (Bad → False) → Bad`, Russell/Curry paradox!)
        rk11 = list(base_lines)
        nid_bad, nid_mk, nid_rec, nid_x, nid_a = max_in + 1, max_in + 2, max_in + 3, max_in + 4, max_in + 5
        ie_sort0, ie_sort1 = max_ie + 1, max_ie + 2
        ie_bad, ie_f, ie_bad_to_f, ie_mk_ty = max_ie + 3, max_ie + 4, max_ie + 5, max_ie + 6
        rk11 += [
            json.dumps({"in": nid_bad, "str": {"pre": 0, "str": "BadNeg"}}),
            json.dumps({"in": nid_mk, "str": {"pre": nid_bad, "str": "mk"}}),
            json.dumps({"in": nid_rec, "str": {"pre": nid_bad, "str": "rec"}}),
            json.dumps({"in": nid_x, "str": {"pre": 0, "str": "x"}}),
            json.dumps({"in": nid_a, "str": {"pre": 0, "str": "a"}}),
            json.dumps({"ie": ie_sort0, "sort": 0}),
            json.dumps({"ie": ie_sort1, "sort": 1}),
            json.dumps({"ie": ie_bad, "const": {"name": nid_bad, "us": []}}),
            json.dumps({"ie": ie_f, "const": {"name": false_id, "us": []}}),
            json.dumps({"ie": ie_bad_to_f, "forallE": {"name": nid_a, "type": ie_bad, "body": ie_f, "binderInfo": "default"}}),
            json.dumps({"ie": ie_mk_ty, "forallE": {"name": nid_x, "type": ie_bad_to_f, "body": ie_bad, "binderInfo": "default"}}),
            json.dumps({"inductive": {
                "types": [{"name": nid_bad, "levelParams": [], "type": ie_sort1, "numParams": 0, "numIndices": 0,
                           "all": [nid_bad], "ctors": [nid_mk], "numNested": 0, "isRec": True, "isReflexive": False, "isUnsafe": False}],
                "ctors": [{"name": nid_mk, "levelParams": [], "type": ie_mk_ty, "induct": nid_bad, "cidx": 0,
                           "numParams": 0, "numFields": 1, "isUnsafe": False}],
                "recs": [],
            }}),
        ]
        run_attack("RK11_non_positive_inductive_paradox", "non-strictly-positive `BadNeg | mk : (BadNeg → False) → BadNeg`", rk11)

        # RK12: Corrupted / truncated NDJSON stream
        rk12 = list(base_lines[:-1]) + ['{"thm":{"name":999,"levelParams":[']
        run_attack("RK12_corrupted_truncated_ndjson", "truncated invalid JSON line in NDJSON stream", rk12)

        # ======================================================================
        # DIMENSION 3: LIVE SHADOW MODE + LEAN4LEAN PACKAGING AUDIT
        # ======================================================================
        print("\n=== Dimension 3: Live ShadowProofVerifier & lean4lean Audit ===", flush=True)

        # RK13: Live ShadowProofVerifier(primary=Lean436, shadow=Nanoda) & ShadowProofVerifier(primary=Lean436, shadow=ConRon)
        shad_nan = ShadowProofVerifier(sv, ShadowEnvAdapter(sv, "mathlib-v4.36.0+nanoda_v436"))
        shad_con = ShadowProofVerifier(sv, ShadowEnvAdapter(sv, "mathlib-v4.36.0+con_ron_v436"))

        # (a) Valid Stripped Mathlib `ring_id` through Lean+Nanoda -> 0 diffs!
        o_sn_ring = shad_nan.verify_file(VerifyFileRequest(mod_name="ShNanRing", source=src_ring, export_profile=PROFILE_PROP_ONLY))
        # (b) Valid Stripped Mathlib `ring_id` through Lean+ConRon -> primary STILL PASSES, shadow logs 1 divergence!
        o_sc_ring = shad_con.verify_file(VerifyFileRequest(mod_name="ShConRing", source=src_ring, export_profile=PROFILE_PROP_ONLY))
        # (c) Live R2-C02 spoof through sv_raw (bypassing prescreen!) -> BOTH Lean & Nanoda REJECT!
        r2c02_src = canon.canonicalize_lean_source(f"module\npublic axiom Lemmarium.Stub.tx{cid_up}.free_false : False\npublic theorem pwn : False := Lemmarium.Stub.tx{cid_up}.free_false\n")
        shad_nan_raw = ShadowProofVerifier(sv_raw, ShadowEnvAdapter(sv_raw, "mathlib-v4.36.0+nanoda_v436"))
        o_r2c02 = shad_nan_raw.verify_file(VerifyFileRequest(
            mod_name="ShR2C02", source=r2c02_src, export_profile=PROFILE_PROP_ONLY,
            up_axioms={cid_up: []}, mod_to_cid={"K03UpStub": cid_up},
        ))
        rec(
            "RK13_live_shadow_nanoda_and_conron_isolation",
            o_sn_ring.verdict_kind == VERDICT_PASS and len(shad_nan.diffs) == 0
            and o_sc_ring.verdict_kind == VERDICT_PASS and len(shad_con.diffs) == 1
            and o_r2c02.verdict_kind == VERDICT_REJECT and len(shad_nan_raw.diffs) == 0,
            "Shadow(Lean+Nanoda): 0 diffs on Stripped Mathlib & R2-C02; Shadow(Lean+ConRon): primary unaffected by ConRon decline!",
            {"nan_diffs": len(shad_nan.diffs), "con_diffs": len(shad_con.diffs), "r2c02_reject": o_r2c02.reject_kind},
        )

        # RK14: Bundled `lean4lean` binary packaging audit (header mismatch in v4.36.0 toolchain!)
        c_l4l = runner.compile_module(td, "L4LProbe", "module\npublic theorem ok : True := trivial\n", emit_olean=True)
        eenv = dict(os.environ)
        eenv["PATH"] = f"{tc_root}/bin:{eenv.get('PATH', '')}"
        eenv["LEAN_PATH"] = td
        r_l4l = subprocess.run([f"{tc_root}/bin/lean4lean", "L4LProbe"], cwd=td, env=eenv, capture_output=True, text=True, timeout=15)
        l4l_out = (r_l4l.stdout + r_l4l.stderr).strip()
        rec(
            "RK14_lean4lean_toolchain_header_audit",
            r_l4l.returncode != 0 and "incompatible header" in l4l_out,
            "Audit confirmed: bundled `lean4lean` binary has `.olean` header version mismatch on Lean 4.36.0 (excluded from active drivers)!",
            {"rc": r_l4l.returncode, "output": l4l_out[:200]},
        )

    elapsed = round(time.perf_counter() - t0, 2)
    n_pass = sum(1 for c in cases if c["ok"])
    print(f"\n=== Multi-Kernel Red-Team Suite Complete in {elapsed}s: {n_pass}/{len(cases)} PASS ===", flush=True)
    return 0 if n_pass == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
