"""
Concrete Layer-2 External Independent Kernel Drivers (`SPEC-02 §0` Shadow Mode & Cross-Implementation Defense).

Plugs ALL 5 independent external kernels bundled in Lean v4.36.0 into Layer-2 `FoundationRegistry`:
  1. `nanoda_v436`               -> `nanoda_bin 0.4.17` (Rust independent Lean 4 kernel; supports Stripped Mathlib + Stubs via kernel-verified `permitted_axioms`)
  2. `con_ron_v436`              -> `con-ron --verified --jobs=1` (Rust port of machine-verified `ConLeche` kernel, `conron.no_proof_of_False`)
  3. `con_leche_v436`            -> `con-leche --verified --jobs=1` (Lean machine-verified kernel, `ConLeche.no_proof_of_False`)
  4. `leanchecker_paranoid_v436` -> `leanchecker-paranoid --from-export` (Paranoid C++ kernel replay + axiom allowlist audit)
  5. `leanchecker_v436`          -> `leanchecker --from-export` (Standard C++ kernel replay + axiom allowlist audit)

Each external kernel replays the official `lean4export 3.1.0` NDJSON stream emitted from `Lemmarium.Harness`
(which works with Stripped Mathlib `0` `.olean.private`!), inside its own isolated `bwrap --unshare-all` sandbox
when `use_bwrap=True`.
"""
from __future__ import annotations

import json
import math
import os
import subprocess
import tempfile
import time
from dataclasses import dataclass, replace
from pathlib import Path

from tools.sandbox_runner import (
    DEFAULT_RUST_MIN_STACK_BYTES,
    MAX_CAPTURE_BYTES,
    build_bwrap_base_cmd,
    build_systemd_cgroup_prefix,
    run_bounded_subprocess,
)
from tools.seccomp_profile import SeccompUnsupportedArchError, open_seccomp_bpf_fd

from .interfaces import FoundationConfig, FoundationRegistry, KernelDriver, VerifierInfraError
from .lean_driver import Lean436SetupJsonDriver, create_default_lean436_registry
from .protocol import (
    REJECT_AXIOM_VIOLATION,
    REJECT_RESOURCE_LIMIT,
    REJECT_TYPE_ERROR,
    VERDICT_PASS,
    VERDICT_REJECT,
    BridgeCheckRequest,
    BridgeOutcome,
    GoalCloseOutcome,
    GoalCloseRequest,
    SubgoalBalanceOutcome,
    SubgoalBalanceRequest,
    VerifyFileRequest,
    VerifyOutcome,
)

EXTERNAL_KERNEL_MODES: dict[str, tuple[str, str]] = {
    "nanoda_v436": ("nanoda_bin", "Rust independent Lean 4 kernel (nanoda_bin 0.4.17)"),
    "con_ron_v436": ("con-ron", "Rust port of machine-verified ConLeche kernel (conron.no_proof_of_False)"),
    "con_leche_v436": ("con-leche", "Lean machine-verified kernel (ConLeche.no_proof_of_False)"),
    "leanchecker_paranoid_v436": ("leanchecker-paranoid", "Paranoid C++ kernel NDJSON replay"),
    "leanchecker_v436": ("leanchecker", "Default C++ kernel NDJSON replay"),
}


@dataclass(frozen=True)
class ExternalKernelReplayResult:
    kernel_mode: str
    binary_name: str
    status: str         # "ACCEPTED" | "REJECTED" | "DECLINED" | "PANIC" | "TIMEOUT"
    rc: int
    elapsed_sec: float
    message: str
    unpermitted_axioms: tuple[str, ...] = ()


def extract_ndjson_axioms(ndjson_path: Path) -> list[str]:
    """Parse all declared `axiom` names out of a `lean4export 3.1.0` NDJSON file."""
    names_by_id: dict[int, str] = {0: ""}
    axioms: list[str] = []
    with ndjson_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if "in" in obj:
                nid = obj["in"]
                if "str" in obj:
                    pre = names_by_id.get(obj["str"]["pre"], "")
                    s = obj["str"]["str"]
                    names_by_id[nid] = f"{pre}.{s}" if pre else s
                elif "num" in obj:
                    pre = names_by_id.get(obj["num"]["pre"], "")
                    k = obj["num"]["i"]
                    names_by_id[nid] = f"{pre}.{k}" if pre else str(k)
            elif "axiom" in obj:
                nm = names_by_id.get(obj["axiom"]["name"], "")
                if nm:
                    axioms.append(nm)
    return axioms


def replay_ndjson_with_kernel(
    kernel_mode: str,
    toolchain_root: str,
    ndjson_path: Path,
    trusted_axioms: list[str] | set[str],
    use_bwrap: bool = False,
    timeout: int = 60,
    use_cgroup: bool = False,
    mem_max: str = "6G",
    tasks_max: str = "48",
) -> ExternalKernelReplayResult:
    """
    Replay a `lean4export 3.1.0` NDJSON proof stream through a specified independent kernel binary,
    optionally isolated inside `bwrap --unshare-all --die-with-parent` and `systemd-run --scope` cgroup v2,
    with stdout/stderr strictly bounded to 256 KiB per stream (`R2D-07`).
    """
    if kernel_mode not in EXTERNAL_KERNEL_MODES:
        raise VerifierInfraError(f"Unknown external kernel_mode: {kernel_mode!r}")
    bin_name, _ = EXTERNAL_KERNEL_MODES[kernel_mode]
    tc_real = os.path.realpath(toolchain_root)
    host_bin = Path(tc_real) / "bin" / bin_name
    if not host_bin.is_file():
        raise VerifierInfraError(f"External kernel binary not found: {host_bin}")

    workdir = str(ndjson_path.parent)
    nd_name = ndjson_path.name
    in_nd = f"/work/{nd_name}" if use_bwrap else str(ndjson_path)
    exe = f"/ro_toolchain/bin/{bin_name}" if use_bwrap else str(host_bin)

    trusted_set = set(trusted_axioms)
    trusted_sorted = sorted(trusted_set)

    # Pre-audit NDJSON axiom records for checkers that don't enforce a custom allowlist natively
    # (note: nanoda_bin ALSO enforces `permitted_axioms` + `unpermitted_axiom_hard_error: true` natively!)
    stream_axioms: list[str] = []
    parse_err: str | None = None
    try:
        stream_axioms = extract_ndjson_axioms(ndjson_path)
    except Exception as exc:
        parse_err = str(exc)

    unpermitted = tuple(sorted({a for a in stream_axioms if a not in trusted_set}))

    cfg_path: Path | None = None
    if kernel_mode == "nanoda_v436":
        cfg_path = ndjson_path.parent / f"nanoda_cfg_{ndjson_path.stem}.json"
        cfg_path.write_text(
            json.dumps({
                "export_file_path": in_nd,
                "use_stdin": False,
                "print_success_message": True,
                "permitted_axioms": trusted_sorted,
                "unpermitted_axiom_hard_error": True,
                "nat_extension": True,
                "string_extension": True,
                "pp_declars": [],
                "pp_to_stdout": False,
            }),
            encoding="utf-8",
        )
        inner_cmd = [exe, f"/work/{cfg_path.name}" if use_bwrap else str(cfg_path)]
    elif kernel_mode in ("con_ron_v436", "con_leche_v436"):
        inner_cmd = [exe, "--verified", "--jobs=1", in_nd]
    elif kernel_mode in ("leanchecker_paranoid_v436", "leanchecker_v436"):
        inner_cmd = [exe, "--from-export", in_nd]
    else:
        raise VerifierInfraError(f"Unhandled kernel_mode: {kernel_mode}")

    unit_name: str | None = None
    use_user_bus = False
    sd_prefix: list[str] = []
    if use_cgroup:
        sd_prefix, unit_name, use_user_bus = build_systemd_cgroup_prefix(
            mem_max=mem_max, tasks_max=tasks_max, unit_prefix="lmr-extk"
        )

    def _kill_scope() -> None:
        if unit_name:
            kcmd = ["systemctl"] + (["--user"] if use_user_bus else []) + ["kill", "--signal=SIGKILL", f"{unit_name}.scope"]
            subprocess.run(kcmd, capture_output=True)

    eff_timeout = max(1, int(timeout))
    t0 = time.perf_counter()
    if use_bwrap:
        try:
            with open_seccomp_bpf_fd() as seccomp_fd:
                cmd = sd_prefix + build_bwrap_base_cmd(
                    tc_real,
                    workdir,
                    inner_cmd,
                    seccomp_fd=seccomp_fd,
                    extra_env={"RUST_MIN_STACK": str(DEFAULT_RUST_MIN_STACK_BYTES)},
                )
                rc, stdout, stderr, timed_out = run_bounded_subprocess(
                    cmd,
                    cwd=workdir,
                    env=None,
                    timeout=eff_timeout,
                    max_capture_bytes=MAX_CAPTURE_BYTES,
                    on_timeout=_kill_scope if unit_name else None,
                    pass_fds=(seccomp_fd,),
                )
        except SeccompUnsupportedArchError as exc:
            raise VerifierInfraError(str(exc)) from exc
    else:
        env = dict(os.environ)
        env["PATH"] = f"{tc_real}/bin:{env.get('PATH', '')}"
        env["RUST_MIN_STACK"] = str(DEFAULT_RUST_MIN_STACK_BYTES)
        cmd = sd_prefix + inner_cmd
        rc, stdout, stderr, timed_out = run_bounded_subprocess(
            cmd,
            cwd=workdir,
            env=env,
            timeout=eff_timeout,
            max_capture_bytes=MAX_CAPTURE_BYTES,
            on_timeout=_kill_scope if unit_name else None,
        )
    dt = round(time.perf_counter() - t0, 4)
    if timed_out:
        return ExternalKernelReplayResult(
            kernel_mode=kernel_mode, binary_name=bin_name, status="TIMEOUT",
            rc=-9, elapsed_sec=dt,
            message=f"{bin_name} timed out after {eff_timeout}s", unpermitted_axioms=unpermitted,
        )
    out_msg = (stdout + "\n" + stderr).strip()

    if rc != 0:
        oom_killed = rc in (-9, 137)
        if not oom_killed and unit_name:
            scmd = ["systemctl"] + (["--user"] if use_user_bus else []) + ["show", "-p", "Result", f"{unit_name}.scope"]
            sr = subprocess.run(scmd, capture_output=True, text=True)
            if "oom-kill" in sr.stdout:
                oom_killed = True
        if oom_killed:
            return ExternalKernelReplayResult(
                kernel_mode=kernel_mode, binary_name=bin_name, status="OOM",
                rc=-9, elapsed_sec=dt,
                message=f"{bin_name} OOM_KILLED (rc={rc})", unpermitted_axioms=unpermitted,
            )

    if rc == 0:
        # P3D-07: Fail-closed whenever NDJSON axiom extraction failed — NEVER return ACCEPTED!
        if parse_err is not None:
            return ExternalKernelReplayResult(
                kernel_mode=kernel_mode, binary_name=bin_name, status="REJECTED",
                rc=1, elapsed_sec=dt,
                message=f"NDJSON_AXIOM_PARSE_FAILED: {parse_err}"[:400],
                unpermitted_axioms=(),
            )
        # For leanchecker/leanchecker-paranoid (which accept custom axioms unless audited), enforce allowlist fail-closed!
        if kernel_mode in ("leanchecker_paranoid_v436", "leanchecker_v436") and unpermitted:
            return ExternalKernelReplayResult(
                kernel_mode=kernel_mode, binary_name=bin_name, status="REJECTED",
                rc=1, elapsed_sec=dt,
                message=f"AXIOM_ALLOWLIST_REJECTED: unpermitted axioms {list(unpermitted)[:8]}",
                unpermitted_axioms=unpermitted,
            )
        return ExternalKernelReplayResult(
            kernel_mode=kernel_mode, binary_name=bin_name, status="ACCEPTED",
            rc=0, elapsed_sec=dt, message=out_msg[:400], unpermitted_axioms=(),
        )

    # Distinguish con-leche / con-ron exit code 2 ("DECLINED", e.g. non-standard stripped Mathlib axiom)
    if kernel_mode in ("con_ron_v436", "con_leche_v436") and rc == 2:
        return ExternalKernelReplayResult(
            kernel_mode=kernel_mode, binary_name=bin_name, status="DECLINED",
            rc=2, elapsed_sec=dt, message=out_msg[:400], unpermitted_axioms=unpermitted,
        )

    # Rust nanoda_bin panics with rc=101 on type mismatch (`assert!(self.def_eq(u, v))`) -> classify explicitly!
    status = "PANIC" if rc in (101, -6, 134) else "REJECTED"
    if parse_err and status == "REJECTED":
        out_msg = f"{out_msg} (ndjson_parse_err={parse_err})"
    return ExternalKernelReplayResult(
        kernel_mode=kernel_mode, binary_name=bin_name, status=status,
        rc=rc, elapsed_sec=dt, message=out_msg[:400], unpermitted_axioms=unpermitted,
    )


class ExternalNdjsonKernelDriver(KernelDriver):
    """
    Production Layer-2 `KernelDriver` combining Lean 4.36.0 frontend elaboration + `LeanExport.Basic`
    with an independent external type-checking kernel (`nanoda_bin`, `con-ron`, `con-leche`,
    `leanchecker-paranoid`, or `leanchecker`).
    """

    def __init__(self, loader_mode: str, treat_decline_as_infra: bool = False) -> None:
        if loader_mode not in EXTERNAL_KERNEL_MODES:
            raise ValueError(f"Unsupported external loader_mode: {loader_mode!r}")
        self.loader_mode = loader_mode
        self.treat_decline_as_infra = treat_decline_as_infra
        self._frontend = Lean436SetupJsonDriver()
        self.last_replay: ExternalKernelReplayResult | None = None

    def verify_file(self, foundation: FoundationConfig, req: VerifyFileRequest) -> VerifyOutcome:
        runner = self._frontend._runner_for(foundation)

        def _exec(td: str) -> VerifyOutcome:
            deadline = time.monotonic() + max(1, int(req.wall_timeout_sec))
            run = runner.verify_file(
                workdir=td,
                mod_name=req.mod_name,
                src_text=req.source,
                profile=req.export_profile,
                emit_stub=req.emit_stub,
                cid_hex=req.resolved_tx_cid(),
                budget_raw=req.budget_raw,
                own_exempt_cid=req.own_exempt_cid,
                extra_arts=req.extra_arts or None,
                mod_to_cid=req.mod_to_cid or None,
                up_axioms=req.up_axioms or None,
                driver_imports=req.driver_imports,
                max_hb_cli=req.resolved_max_hb_cli(),
                allow_goal_statement=req.allow_goal_statement,
                emit_ndjson=True,
                use_bwrap=req.use_bwrap,
                use_cgroup=req.use_cgroup,
                mem_max=req.mem_max,
                timeout=max(1, int(math.ceil(deadline - time.monotonic()))),
            )
            res = run["result"]
            if res is None:
                raise VerifierInfraError(f"Frontend produced no JSON (rc={run['rc']})")
            outcome = VerifyOutcome.from_dict(res, stub_text=run["stub"], elapsed_sec=run["elapsed_sec"])
            if outcome.verdict_kind != VERDICT_PASS:
                self.last_replay = None
                return outcome

            nd_path = run.get("ndjson_path")
            ta_path = run.get("trusted_axioms_path")
            if not nd_path or not ta_path:
                raise VerifierInfraError(f"External kernel {self.loader_mode}: missing NDJSON export artifacts")

            rem = deadline - time.monotonic()
            if rem <= 0.0:
                self.last_replay = None
                return VerifyOutcome(
                    export_profile=outcome.export_profile,
                    export_profile_label=outcome.export_profile_label,
                    verdict_kind=VERDICT_REJECT,
                    reject_kind=REJECT_RESOURCE_LIMIT,
                    error="WALL_CLOCK_KILLED",
                    heartbeats_raw=outcome.heartbeats_raw,
                    elapsed_sec=outcome.elapsed_sec,
                )
            rem_sec = max(1, int(math.ceil(rem)))

            trusted_axioms = json.loads(Path(ta_path).read_text(encoding="utf-8"))
            tc_root = str(Path(os.path.realpath(runner.lean_bin)).parent.parent)
            replay = replay_ndjson_with_kernel(
                kernel_mode=self.loader_mode,
                toolchain_root=tc_root,
                ndjson_path=Path(nd_path),
                trusted_axioms=trusted_axioms,
                use_bwrap=req.use_bwrap,
                timeout=rem_sec,
                use_cgroup=req.use_cgroup,
                mem_max=req.mem_max,
            )
            self.last_replay = replay
            if replay.status == "ACCEPTED":
                return outcome
            if replay.status == "DECLINED" and self.treat_decline_as_infra:
                raise VerifierInfraError(f"EXTERNAL_KERNEL_DECLINED ({self.loader_mode}): {replay.message}")
            if replay.status in ("TIMEOUT", "OOM") or replay.rc in (-9, 137):
                rk = REJECT_RESOURCE_LIMIT
            elif replay.unpermitted_axioms:
                rk = REJECT_AXIOM_VIOLATION
            else:
                rk = REJECT_TYPE_ERROR
            return VerifyOutcome(
                export_profile=outcome.export_profile,
                export_profile_label=outcome.export_profile_label,
                verdict_kind=VERDICT_REJECT,
                reject_kind=rk,
                error=f"EXTERNAL_KERNEL_{replay.status}({self.loader_mode},rc={replay.rc}): {replay.message}",
                heartbeats_raw=outcome.heartbeats_raw,
                transitive_axioms=replay.unpermitted_axioms if rk == REJECT_AXIOM_VIOLATION else (),
                elapsed_sec=round(outcome.elapsed_sec + replay.elapsed_sec, 4),
            )

        if req.workdir:
            return _exec(req.workdir)
        with tempfile.TemporaryDirectory(prefix=f"lmr_ext_{self.loader_mode}_") as td:
            return _exec(td)

    def check_goal_close(self, foundation: FoundationConfig, req: GoalCloseRequest) -> GoalCloseOutcome:
        return self._frontend.check_goal_close(foundation, req)

    def check_subgoal_balance(self, foundation: FoundationConfig, req: SubgoalBalanceRequest) -> SubgoalBalanceOutcome:
        return self._frontend.check_subgoal_balance(foundation, req)

    def check_bridge(self, foundation: FoundationConfig, req: BridgeCheckRequest) -> BridgeOutcome:
        return self._frontend.check_bridge(foundation, req)

    def compile_module(
        self,
        foundation: FoundationConfig,
        workdir: str,
        mod_name: str,
        source: str,
        extra_arts: dict | None = None,
        emit_olean: bool = True,
        use_bwrap: bool = False,
        use_cgroup: bool = False,
        timeout: int = 60,
        max_hb_cli: int | None = None,
    ) -> dict:
        return self._frontend.compile_module(
            foundation,
            workdir=workdir,
            mod_name=mod_name,
            source=source,
            extra_arts=extra_arts,
            emit_olean=emit_olean,
            use_bwrap=use_bwrap,
            use_cgroup=use_cgroup,
            timeout=timeout,
            max_hb_cli=max_hb_cli,
        )


def create_multikernel_registry(
    lean_bin: str | None = None,
    ro_mathlib: str | None = None,
    ro_harness: str | None = None,
    mathlib_arts_host: str | None = None,
    mathlib_arts_bwrap: str | None = None,
) -> FoundationRegistry:
    """
    Create a Layer-2 `FoundationRegistry` registering official Lean 4.36.0 PLUS all 5 bundled
    independent external kernels (`nanoda_bin`, `con-ron`, `con-leche`, `leanchecker-paranoid`, `leanchecker`)!
    """
    reg = create_default_lean436_registry(
        lean_bin=lean_bin,
        ro_mathlib=ro_mathlib,
        ro_harness=ro_harness,
        mathlib_arts_host=mathlib_arts_host,
        mathlib_arts_bwrap=mathlib_arts_bwrap,
    )
    base_cfg, _ = reg.resolve("mathlib-v4.36.0")
    for mode in EXTERNAL_KERNEL_MODES:
        reg.register_driver(ExternalNdjsonKernelDriver(mode))
        reg.register_foundation(
            replace(base_cfg, base_env_id=f"mathlib-v4.36.0+{mode}", loader_mode=mode)
        )
    return reg
