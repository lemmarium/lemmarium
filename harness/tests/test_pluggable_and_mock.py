#!/usr/bin/env python3
"""
Test Suite 4: Frozen `harness-protocol-v1` Schema, Two-Layer Pluggable Interfaces
(`ProofVerifier` + `KernelDriver` / `FoundationRegistry`), `MockProofVerifier`,
`ShadowProofVerifier`, CLI JSON IPC, and Live Lean 4.36.0 Schema Validation.

Runs natively on Windows (with `--mock-only` — zero WSL/Lean needed!) and in full
Lean 4.36.0 + `bwrap` mode on Linux / WSL2!
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools import canonicalize as canon
from verifier import (
    GOAL_MATCH_PROVED,
    GOAL_MATCH_REFUTED,
    PROFILE_PROP_ONLY,
    PROFILE_SLIM_ROUTE_C,
    REJECT_AXIOM_VIOLATION,
    REJECT_HEARTBEAT_EXCEEDED,
    REJECT_RESOURCE_LIMIT,
    REJECT_SYNTAX_OR_CANONICAL,
    REJECT_TYPE_ERROR,
    SCHEMA_VERSION,
    VERDICT_PASS,
    VERDICT_REJECT,
    BridgeCheckRequest,
    BridgeOutcome,
    ExportedDecl,
    FoundationConfig,
    FoundationRegistry,
    GoalCloseOutcome,
    GoalCloseRequest,
    GoalCreateRequest,
    KernelDriver,
    MockKernelDriver,
    MockProofVerifier,
    MockRule,
    SandboxProofVerifier,
    SchemaValidationError,
    ShadowProofVerifier,
    SubgoalBalanceOutcome,
    SubgoalBalanceRequest,
    UnknownFoundationError,
    UnknownLoaderModeError,
    VerifierInfraError,
    VerifyFileRequest,
    VerifyOutcome,
    compute_verdict_hash_v1,
    validate_verify_outcome_v1,
)


class CustomThirdPartyKernelDriver(KernelDriver):
    """Example third-party kernel driver (e.g. `nanoda_export_v1`) plugged into Layer 2."""

    loader_mode = "nanoda_export_v1"

    def verify_file(self, foundation: FoundationConfig, req: VerifyFileRequest) -> VerifyOutcome:
        cid = req.resolved_tx_cid()
        th = canon.sha256_hex(f"NANODA:{foundation.base_env_id}:{cid}".encode("utf-8"))
        pe_h = canon.sha256_hex(canon.enc_cbor(["LMR_STUB_IFACE_V3", [], [], [], [], []]))
        raw_h = canon.sha256_hex(canon.enc_cbor(["LMR_STUB_IFACE_RAW_V3", [], [], [], [], []]))
        return VerifyOutcome(
            export_profile=req.export_profile,
            export_profile_label="PROP_ONLY" if req.export_profile == 0 else "SLIM_ROUTE_C",
            verdict_kind=VERDICT_PASS,
            reject_kind=0,
            error="",
            heartbeats_raw=42_000,
            exported_decls=(ExportedDecl("nanoda_thm", 1, 0, th, th),),
            raw_iface_hash=raw_h,
            pe_iface_hash=pe_h,
            transitive_axioms=("propext",),
            used_dep_cids=(),
            stub_bytes=0,
            stub_sha256="",
        )

    def check_goal_close(self, foundation: FoundationConfig, req: GoalCloseRequest) -> GoalCloseOutcome:
        return GoalCloseOutcome(VERDICT_PASS, 0, GOAL_MATCH_PROVED, "PROVED_BY_NANODA", ())

    def check_subgoal_balance(self, foundation: FoundationConfig, req: SubgoalBalanceRequest) -> SubgoalBalanceOutcome:
        return SubgoalBalanceOutcome(VERDICT_PASS, 0, "")

    def check_bridge(self, foundation: FoundationConfig, req: BridgeCheckRequest) -> BridgeOutcome:
        return BridgeOutcome(VERDICT_PASS, 0, "BRIDGE_MATCH_BY_NANODA", ())


def main() -> int:
    mock_only = ("--mock-only" in sys.argv) or (sys.platform == "win32")
    t0 = time.perf_counter()
    cases: list[dict] = []

    def rec(cid: str, ok: bool, title: str, ev: dict) -> None:
        st = "PASS" if ok else "FAIL"
        print(f"  [{st:4s}] {cid:46s} | {title}", flush=True)
        if not ok:
            print(f"         EVIDENCE: {ev}", flush=True)
        cases.append({"id": cid, "ok": ok, "title": title, "evidence": ev})

    print(f"=== Test Suite 4: v1 Schema, Two-Layer Pluggability & MockVerifier (mock_only={mock_only}) ===", flush=True)

    # M01: Frozen v1 JSON Schema file + strict negative validation
    schema_path = REPO_ROOT / "schema" / "harness-protocol-v1.schema.json"
    schema_doc = json.loads(schema_path.read_text(encoding="utf-8"))
    bad_payloads = [
        {"schema_version": "wrong"},
        {
            "schema_version": SCHEMA_VERSION, "export_profile": 0, "export_profile_label": "PROP_ONLY",
            "verdict_kind": 1, "reject_kind": 2, "error": "", "heartbeats_raw": 0, "exported_decls": [],
            "attrs": [], "raw_iface_hash": None, "pe_iface_hash": None, "transitive_axioms": [],
            "used_dep_cids": [], "stub_bytes": 0, "stub_sha256": "",
        },  # PASS with reject_kind != 0
        {
            "schema_version": SCHEMA_VERSION, "export_profile": 0, "export_profile_label": "PROP_ONLY",
            "verdict_kind": 2, "reject_kind": 4, "error": "x", "heartbeats_raw": 0, "exported_decls": [],
            "attrs": [], "raw_iface_hash": None, "pe_iface_hash": None, "transitive_axioms": [],
            "used_dep_cids": [], "stub_bytes": 0, "stub_sha256": "", "unexpected_extra": 1,
        },  # extra key forbidden
        {
            "schema_version": SCHEMA_VERSION, "export_profile": 0, "export_profile_label": "PROP_ONLY",
            "verdict_kind": 1, "reject_kind": 0, "error": "", "heartbeats_raw": 0, "exported_decls": [],
            "attrs": [], "raw_iface_hash": "not-hex64", "pe_iface_hash": None, "transitive_axioms": [],
            "used_dep_cids": [], "stub_bytes": 0, "stub_sha256": "",
        },  # invalid hex64
    ]
    rejected_all_bad = True
    for bp in bad_payloads:
        try:
            validate_verify_outcome_v1(bp)
            rejected_all_bad = False
        except SchemaValidationError:
            pass
    rec(
        "M01_frozen_v1_schema_and_negative_validation",
        schema_doc["$defs"]["schemaVersion"]["const"] == SCHEMA_VERSION and rejected_all_bad,
        "Frozen `harness-protocol-v1.schema.json` loaded & strict validator rejects all 4 malformed payloads!",
        {"schema_id": schema_doc["$id"], "rejected_all_bad": rejected_all_bad},
    )

    # M02: MockProofVerifier cross-node determinism + PROP_ONLY + prescreen
    src_ok = canon.canonicalize_lean_source("module\npublic theorem t_one : 1 = 1 := rfl\npublic lemma t_two : True := trivial\n")
    cid_ok = canon.sha256_hex(src_ok.encode("utf-8"))
    mv_n1 = MockProofVerifier(default_node_id="N1")
    mv_n2 = MockProofVerifier(default_node_id="N2")
    o1 = mv_n1.verify_file(VerifyFileRequest(mod_name="Tx1", source=src_ok, export_profile=PROFILE_PROP_ONLY))
    o2 = mv_n2.verify_file(VerifyFileRequest(mod_name="Tx1", source=src_ok, export_profile=PROFILE_PROP_ONLY))
    vh1 = compute_verdict_hash_v1(o1, cid_ok)
    vh2 = compute_verdict_hash_v1(o2, cid_ok)
    o_bad_ps = mv_n1.verify_file(VerifyFileRequest(mod_name="BadPs", source="module\npublic theorem bad : False := sorry\n"))
    o_bad_np = mv_n1.verify_file(VerifyFileRequest(mod_name="BadNP", source="module\npublic def x : Nat := 1\n", export_profile=PROFILE_PROP_ONLY))
    o_ok_rc = mv_n1.verify_file(VerifyFileRequest(mod_name="OkRC", source="module\npublic def x : Nat := 1\n", export_profile=PROFILE_SLIM_ROUTE_C))
    empty_iface_sha = canon.sha256_hex(canon.enc_cbor(["LMR_STUB_IFACE_V3", [], [], [], [], []]))
    rec(
        "M02_mock_determinism_prescreen_and_profiles",
        o1.verdict_kind == VERDICT_PASS and o2.verdict_kind == VERDICT_PASS
        and vh1 == vh2 and o1.stub_sha256 == o2.stub_sha256 and o1.pe_iface_hash == empty_iface_sha
        and [d.name for d in o1.exported_decls] == ["t_one", "t_two"]
        and o_bad_ps.reject_kind == REJECT_SYNTAX_OR_CANONICAL and "PRESCREEN_REJECT" in o_bad_ps.error
        and o_bad_np.reject_kind == REJECT_SYNTAX_OR_CANONICAL and "NON_PROP_EXPORT_FORBIDDEN" in o_bad_np.error
        and o_ok_rc.verdict_kind == VERDICT_PASS,
        "Honest mock nodes compute identical `VerdictHash` & real `LMR_STUB_IFACE_V3` hash; prescreen & `PROP_ONLY` enforced!",
        {"vh1": vh1, "vh2": vh2, "decls": [d.name for d in o1.exported_decls]},
    )

    # M03: MockProofVerifier simulated compute pacing (`ms_per_cu` & `delay_ms`)
    sleeps: list[float] = []
    mv_paced = MockProofVerifier(ms_per_cu=25.0, sleep_fn=sleeps.append)
    mv_paced.verify_file(VerifyFileRequest(mod_name="Paced1", source=src_ok, cu_declared=4))
    mv_paced.set_rule(MockRule(delay_ms=350), tx_cid=cid_ok)
    mv_paced.verify_file(VerifyFileRequest(mod_name="Paced2", source=src_ok, cu_declared=4))
    rec(
        "M03_mock_simulated_work_delay_pacing",
        sleeps == [0.1, 0.35],
        "`MockProofVerifier` simulates exact compute work (`4 CU * 25ms = 0.1s` & rule override `350ms = 0.35s`)!",
        {"recorded_sleeps_sec": sleeps},
    )

    # M04: Canonical-safe inline `@mock` directives (survive SPEC-02 §1 canonicalization & prescreen!)
    src_inline = canon.canonicalize_lean_source(
        'module\nprivate def _mock_cfg : String := "@mock verdict=REJECT reject=1 hb=90000000"\npublic theorem thm_a : True := trivial\n'
    )
    o_inl = MockProofVerifier().verify_file(VerifyFileRequest(mod_name="Inline1", source=src_inline, budget_raw=20_000_000))
    src_inline_ax = canon.canonicalize_lean_source(
        'module\nprivate def _mock_cfg : String := "@mock verdict=PASS axioms=Classical.choice,propext decls=custom_lem"\npublic theorem thm_b : True := trivial\n'
    )
    o_inl_ax = MockProofVerifier().verify_file(VerifyFileRequest(mod_name="Inline2", source=src_inline_ax))
    rec(
        "M04_mock_canonical_safe_inline_directives",
        o_inl.verdict_kind == VERDICT_REJECT and o_inl.reject_kind == REJECT_HEARTBEAT_EXCEEDED and o_inl.heartbeats_raw == 90_000_000
        and o_inl_ax.verdict_kind == VERDICT_PASS and o_inl_ax.transitive_axioms == ("Classical.choice", "propext")
        and [d.name for d in o_inl_ax.exported_decls] == ["custom_lem"],
        'Canonical-safe `"@mock ..."` string directives survive canonicalization/prescreen & control Mock outcomes!',
        {"hb_reject": (o_inl.verdict_kind, o_inl.reject_kind, o_inl.heartbeats_raw), "ax_pass": o_inl_ax.transitive_axioms},
    )

    # M05: Byzantine / Consensus / 0x02 / Goal / Bridge fault injection via `(node_id, tx_cid)` rule table
    mv_net = MockProofVerifier()
    mv_net.set_rule(MockRule(verdict_kind=VERDICT_REJECT, reject_kind=REJECT_TYPE_ERROR, error="BYZ_FALSE_REJECT"), tx_cid=cid_ok, node_id="N3_BYZ")
    mv_net.set_rule(MockRule(verdict_tamper_salt="forged_vote"), tx_cid=cid_ok, node_id="N4_TAMPER")
    mv_net.set_rule(MockRule(verdict_kind=VERDICT_REJECT, reject_kind=REJECT_RESOURCE_LIMIT, error="OOM_KILLED"), tx_cid=cid_ok, node_id="N5_OOM")
    mv_net.set_rule(MockRule(raise_infra_error="bwrap missing"), tx_cid=cid_ok, node_id="N6_INFRA")

    r_n1 = mv_net.verify_file(VerifyFileRequest(mod_name="Net", source=src_ok, node_id="N1"))
    r_n2 = mv_net.verify_file(VerifyFileRequest(mod_name="Net", source=src_ok, node_id="N2"))
    r_n3 = mv_net.verify_file(VerifyFileRequest(mod_name="Net", source=src_ok, node_id="N3_BYZ"))
    r_n4 = mv_net.verify_file(VerifyFileRequest(mod_name="Net", source=src_ok, node_id="N4_TAMPER"))
    r_n5 = mv_net.verify_file(VerifyFileRequest(mod_name="Net", source=src_ok, node_id="N5_OOM"))
    n6_raised = False
    try:
        mv_net.verify_file(VerifyFileRequest(mod_name="Net", source=src_ok, node_id="N6_INFRA"))
    except VerifierInfraError:
        n6_raised = True

    gc_p = mv_net.check_goal_close(GoalCloseRequest(tag="g1", goal_mod="G", sub_mod="S", target_decl="t", tx_cid="t_prov"))
    mv_net.set_rule(MockRule(verdict_kind=VERDICT_PASS, goal_match=GOAL_MATCH_REFUTED), tx_cid="t_ref")
    gc_r = mv_net.check_goal_close(GoalCloseRequest(tag="g2", goal_mod="G", sub_mod="S", target_decl="t", tx_cid="t_ref"))
    br_ok = mv_net.check_bridge(BridgeCheckRequest(tag="b1", bridge_mod="B", num_subgoals=2))
    bal_ok = mv_net.check_subgoal_balance(SubgoalBalanceRequest(tag="sb1", source=src_ok))
    rec(
        "M05_mock_byzantine_fault_table_and_goal_ops",
        compute_verdict_hash_v1(r_n1, cid_ok) == compute_verdict_hash_v1(r_n2, cid_ok)
        and compute_verdict_hash_v1(r_n1, cid_ok) != compute_verdict_hash_v1(r_n4, cid_ok)
        and r_n3.reject_kind == REJECT_TYPE_ERROR and r_n5.reject_kind == REJECT_RESOURCE_LIMIT
        and n6_raised
        and gc_p.goal_match == GOAL_MATCH_PROVED and gc_r.goal_match == GOAL_MATCH_REFUTED
        and br_ok.verdict_kind == VERDICT_PASS and bal_ok.verdict_kind == VERDICT_PASS
        and len(mv_net.history) == 9,
        "Per-`(node_id, tx_cid)` fault table models honest consensus, Byzantine tamper, `REJECT(6)`, Priority-0 crash, & goals!",
        {"history_len": len(mv_net.history), "n6_raised": n6_raised},
    )

    # M06: Layer-2 Pluggability (`FoundationRegistry` routing multi-generation + 3rd-party `KernelDriver` + fail-closed)
    reg = FoundationRegistry()
    reg.register_driver(MockKernelDriver())
    reg.register_driver(CustomThirdPartyKernelDriver())
    reg.register_foundation(FoundationConfig(base_env_id="mathlib-v4.36.0", loader_mode="mock_v1"))
    reg.register_foundation(FoundationConfig(base_env_id="mathlib-v4.42.0-nanoda", loader_mode="nanoda_export_v1"))
    reg.register_foundation(FoundationConfig(base_env_id="mathlib-future-unknown", loader_mode="future_loader_v9"))

    sv = SandboxProofVerifier(reg, enforce_prescreen=True)
    out_v436 = sv.verify_file(VerifyFileRequest(mod_name="Multi1", source=src_ok, base_env_id="mathlib-v4.36.0"))
    out_nanoda = sv.verify_file(VerifyFileRequest(mod_name="Multi2", source=src_ok, base_env_id="mathlib-v4.42.0-nanoda"))
    unknown_env_blocked = False
    try:
        sv.verify_file(VerifyFileRequest(mod_name="UnkEnv", source=src_ok, base_env_id="mathlib-v9.99.0"))
    except UnknownFoundationError:
        unknown_env_blocked = True
    unknown_mode_blocked = False
    try:
        sv.verify_file(VerifyFileRequest(mod_name="UnkMode", source=src_ok, base_env_id="mathlib-future-unknown"))
    except UnknownLoaderModeError:
        unknown_mode_blocked = True
    rec(
        "M06_layer2_foundation_registry_and_3p_driver",
        out_v436.verdict_kind == VERDICT_PASS and [d.name for d in out_v436.exported_decls] == ["t_one", "t_two"]
        and out_nanoda.verdict_kind == VERDICT_PASS and [d.name for d in out_nanoda.exported_decls] == ["nanoda_thm"]
        and unknown_env_blocked and unknown_mode_blocked,
        "Layer-2 `FoundationRegistry` dispatches multi-gen & 3rd-party `KernelDriver`s and fails closed on unknown env/mode!",
        {"foundations": reg.list_foundations(), "loader_modes": reg.list_loader_modes()},
    )

    # M07: Layer-1 `ShadowProofVerifier` + `verifier.cli` JSON IPC round-trip
    prim = MockProofVerifier(default_node_id="PRIMARY")
    shad = MockProofVerifier(default_node_id="SHADOW")
    shad.set_rule(MockRule(verdict_kind=VERDICT_REJECT, reject_kind=REJECT_AXIOM_VIOLATION, transitive_axioms=("evilAx",)), tx_cid=cid_ok)
    captured_diffs = []
    shadow_v = ShadowProofVerifier(prim, shad, on_diff=captured_diffs.append)
    s_res1 = shadow_v.verify_file(VerifyFileRequest(mod_name="Sh1", source=src_ok))

    # Also verify shadow exception NEVER hurts primary!
    shad.set_rule(MockRule(raise_infra_error="shadow crashed"), tx_cid=cid_ok)
    s_res2 = shadow_v.verify_file(VerifyFileRequest(mod_name="Sh2", source=src_ok))

    cli_req = json.dumps({"schema_version": SCHEMA_VERSION, "op": "verify_file", "mod_name": "CliTx", "source": src_ok, "export_profile": 0})
    cli_proc = subprocess.run(
        [sys.executable, "-m", "verifier.cli", "--backend=mock"],
        cwd=str(REPO_ROOT), input=cli_req, capture_output=True, text=True, timeout=15,
    )
    cli_out = json.loads(cli_proc.stdout) if cli_proc.returncode == 0 else None
    if cli_out is not None:
        validate_verify_outcome_v1(cli_out)
    rec(
        "M07_layer1_shadow_mode_and_cli_json_ipc",
        s_res1.verdict_kind == VERDICT_PASS and s_res2.verdict_kind == VERDICT_PASS
        and len(shadow_v.diffs) == 2 and "verdict_kind" in shadow_v.diffs[0].diff_fields
        and "shadow_exception" in shadow_v.diffs[1].diff_fields
        and cli_proc.returncode == 0 and cli_out is not None and cli_out["verdict_kind"] == VERDICT_PASS,
        "`ShadowProofVerifier` isolates primary from shadow divergence/crash & `verifier.cli` round-trips v1 JSON!",
        {"diffs": [d.diff_fields for d in shadow_v.diffs], "cli_rc": cli_proc.returncode},
    )

    # M08: Live Real Lean 4.36.0 through Layer 1 `SandboxProofVerifier` + Layer 2 `Lean436SetupJsonDriver`
    if not mock_only:
        from verifier.lean_driver import create_default_lean436_registry

        lean_reg = create_default_lean436_registry()
        real_sv = SandboxProofVerifier(lean_reg, enforce_prescreen=True)
        real_src_p0 = canon.canonicalize_lean_source("module\npublic import Mathlib.Tactic.Ring\npublic theorem ring_v1 (a b : Int) : (a + b)^2 = a^2 + 2*a*b + b^2 := by ring\n")
        real_src_p1 = canon.canonicalize_lean_source("module\npublic structure Pt where\n  x : Nat\n@[expose] public def Pt.inc (p : Pt) : Nat := p.x + 1\n")
        real_goal = canon.canonicalize_lean_source("module\n@[expose] public def GoalStatement : Prop := 2 + 2 = 4\n")

        out_r0 = real_sv.verify_file(VerifyFileRequest(mod_name="RealP0", source=real_src_p0, export_profile=PROFILE_PROP_ONLY, use_bwrap=True))
        out_r1 = real_sv.verify_file(VerifyFileRequest(mod_name="RealP1", source=real_src_p1, export_profile=PROFILE_SLIM_ROUTE_C, use_bwrap=False))
        out_rg = real_sv.verify_goal_create(GoalCreateRequest(mod_name="RealG", source=real_goal, export_profile=PROFILE_PROP_ONLY))
        out_rb = real_sv.check_subgoal_balance(SubgoalBalanceRequest(tag="RealBal", source=real_goal))

        # Run ShadowProofVerifier(primary=Real Lean, shadow=Mock) -> primary MUST return real Lean PASS!
        shad_real = ShadowProofVerifier(real_sv, MockProofVerifier(enforce_prescreen=True))
        out_sr = shad_real.verify_file(VerifyFileRequest(mod_name="RealShad", source=real_src_p0, export_profile=PROFILE_PROP_ONLY))

        rec(
            "M08_live_lean436_two_layer_v1_schema_e2e",
            out_r0.schema_version == SCHEMA_VERSION and out_r0.verdict_kind == VERDICT_PASS
            and out_r1.schema_version == SCHEMA_VERSION and out_r1.verdict_kind == VERDICT_PASS
            and out_rg.schema_version == SCHEMA_VERSION and out_rg.verdict_kind == VERDICT_PASS
            and out_rg.exported_decls == ()
            and out_rb.schema_version == SCHEMA_VERSION and out_rb.verdict_kind == VERDICT_PASS
            and out_sr.verdict_kind == VERDICT_PASS and out_sr.stub_sha256 == out_r0.stub_sha256,
            "Live Lean 4.36.0 (`bwrap` PROP_ONLY, SLIM_ROUTE_C, `0x20` with `exported_decls == ()`, balance, Shadow) 100% conforms to frozen v1 schema!",
            {"r0_stub_sha": out_r0.stub_sha256, "r1_pe_hash": out_r1.pe_iface_hash, "rg_decls": out_rg.exported_decls, "shadow_diffs": len(shad_real.diffs)},
        )

    elapsed = round(time.perf_counter() - t0, 2)
    n_pass = sum(1 for c in cases if c["ok"])
    print(f"\n=== Pluggable & Mock Suite Complete in {elapsed}s: {n_pass}/{len(cases)} PASS ===", flush=True)
    return 0 if n_pass == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
