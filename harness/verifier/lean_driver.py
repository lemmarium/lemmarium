"""
Concrete Layer-2 Lean Kernel Drivers (`SPEC-02 §7.3`):
  - `Lean436SetupJsonDriver` (`loader_mode = "setup_json_v436"`): production Lean 4.36.0 + `Lemmarium.Harness`
  - `LeanPathKernelDriver`   (`loader_mode = "lean_path"`): adapter for legacy `LEAN_PATH` foundations (e.g. `mathlib-v4.30.0`)
"""
from __future__ import annotations

import os
import tempfile
from typing import Any

from tools.sandbox_runner import LemmariumRunner, resolve_foundation_paths
from tools.seccomp_profile import SeccompUnsupportedArchError

from .interfaces import FoundationConfig, FoundationRegistry, KernelDriver, VerifierInfraError
from .protocol import (
    BridgeCheckRequest,
    BridgeOutcome,
    GoalCloseOutcome,
    GoalCloseRequest,
    SubgoalBalanceOutcome,
    SubgoalBalanceRequest,
    VerifyFileRequest,
    VerifyOutcome,
)


class Lean436SetupJsonDriver(KernelDriver):
    """Production Lean 4.36.0 `--setup=<json>` driver wrapping `LemmariumRunner`."""

    loader_mode = "setup_json_v436"

    def __init__(self) -> None:
        self._runners: dict[str, LemmariumRunner] = {}

    def _runner_for(self, foundation: FoundationConfig) -> LemmariumRunner:
        runner = self._runners.get(foundation.base_env_id)
        if runner is None:
            try:
                runner = LemmariumRunner(
                    lean_bin=foundation.toolchain_bin or None,
                    ro_mathlib=foundation.ro_mathlib_dir or None,
                    ro_harness=foundation.ro_harness_dir or None,
                    mathlib_arts_host=foundation.mathlib_arts_host,
                    mathlib_arts_bwrap=foundation.mathlib_arts_bwrap,
                )
            except Exception as exc:
                raise VerifierInfraError(
                    f"Failed initializing Lean436 runner for {foundation.base_env_id}: {exc}"
                ) from exc
            self._runners[foundation.base_env_id] = runner
        return runner

    def verify_file(self, foundation: FoundationConfig, req: VerifyFileRequest) -> VerifyOutcome:
        runner = self._runner_for(foundation)

        def _exec(td: str) -> VerifyOutcome:
            try:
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
                    use_bwrap=req.use_bwrap,
                    use_cgroup=req.use_cgroup,
                    mem_max=req.mem_max,
                    timeout=req.wall_timeout_sec,
                )
            except SeccompUnsupportedArchError as exc:
                raise VerifierInfraError(str(exc)) from exc
            res = run["result"]
            if res is None:
                raise VerifierInfraError(
                    f"Lean436 driver produced no output JSON (rc={run['rc']}): {(run['stdout'] + run['stderr'])[:400]}"
                )
            return VerifyOutcome.from_dict(res, stub_text=run["stub"], elapsed_sec=run["elapsed_sec"])

        if req.workdir:
            return _exec(req.workdir)
        with tempfile.TemporaryDirectory(prefix="lmr_drv436_") as td:
            return _exec(td)

    def check_goal_close(self, foundation: FoundationConfig, req: GoalCloseRequest) -> GoalCloseOutcome:
        runner = self._runner_for(foundation)

        def _exec(td: str) -> GoalCloseOutcome:
            try:
                res = runner.check_goal_close(
                    workdir=td,
                    tag=req.tag,
                    goal_mod=req.goal_mod,
                    sub_mod=req.sub_mod,
                    target_decl=req.target_decl,
                    extra_arts=req.extra_arts,
                    up_axioms=req.up_axioms or None,
                    mod_to_cid=req.mod_to_cid or None,
                    use_bwrap=req.use_bwrap,
                    use_cgroup=req.use_cgroup,
                    timeout=req.wall_timeout_sec,
                )
            except SeccompUnsupportedArchError as exc:
                raise VerifierInfraError(str(exc)) from exc
            if res is None:
                raise VerifierInfraError(f"Lean436 goal_close produced no output JSON for tag={req.tag}")
            return GoalCloseOutcome.from_dict(res)

        if req.workdir:
            return _exec(req.workdir)
        with tempfile.TemporaryDirectory(prefix="lmr_gc436_") as td:
            return _exec(td)

    def check_subgoal_balance(self, foundation: FoundationConfig, req: SubgoalBalanceRequest) -> SubgoalBalanceOutcome:
        runner = self._runner_for(foundation)

        def _exec(td: str) -> SubgoalBalanceOutcome:
            try:
                res = runner.check_subgoal_balance(
                    workdir=td,
                    tag=req.tag,
                    raw_src=req.source,
                    use_bwrap=req.use_bwrap,
                    use_cgroup=req.use_cgroup,
                    timeout=req.wall_timeout_sec,
                )
            except SeccompUnsupportedArchError as exc:
                raise VerifierInfraError(str(exc)) from exc
            if res is None:
                raise VerifierInfraError(f"Lean436 subgoal_balance produced no output JSON for tag={req.tag}")
            return SubgoalBalanceOutcome.from_dict(res)

        if req.workdir:
            return _exec(req.workdir)
        with tempfile.TemporaryDirectory(prefix="lmr_bal436_") as td:
            return _exec(td)

    def check_bridge(self, foundation: FoundationConfig, req: BridgeCheckRequest) -> BridgeOutcome:
        runner = self._runner_for(foundation)

        def _exec(td: str) -> BridgeOutcome:
            try:
                res = runner.check_bridge(
                    workdir=td,
                    tag=req.tag,
                    bridge_mod=req.bridge_mod,
                    num_subgoals=req.num_subgoals,
                    extra_arts=req.extra_arts,
                    up_axioms=req.up_axioms or None,
                    mod_to_cid=req.mod_to_cid or None,
                    use_bwrap=req.use_bwrap,
                    use_cgroup=req.use_cgroup,
                    timeout=req.wall_timeout_sec,
                )
            except SeccompUnsupportedArchError as exc:
                raise VerifierInfraError(str(exc)) from exc
            if res is None:
                raise VerifierInfraError(f"Lean436 bridge_check produced no output JSON for tag={req.tag}")
            return BridgeOutcome.from_dict(res)

        if req.workdir:
            return _exec(req.workdir)
        with tempfile.TemporaryDirectory(prefix="lmr_br436_") as td:
            return _exec(td)

    def compile_module(
        self,
        foundation: FoundationConfig,
        workdir: str,
        mod_name: str,
        source: str,
        extra_arts: dict[str, Any] | None = None,
        emit_olean: bool = True,
        use_bwrap: bool = False,
        use_cgroup: bool = False,
        timeout: int = 60,
        max_hb_cli: int | None = None,
    ) -> dict[str, Any]:
        try:
            return self._runner_for(foundation).compile_module(
                workdir=workdir,
                mod_name=mod_name,
                src_text=source,
                extra_arts=extra_arts,
                emit_olean=emit_olean,
                use_bwrap=use_bwrap,
                use_cgroup=use_cgroup,
                timeout=timeout,
                max_hb_cli=max_hb_cli,
            )
        except SeccompUnsupportedArchError as exc:
            raise VerifierInfraError(str(exc)) from exc


class LeanPathKernelDriver(KernelDriver):
    """SPEC-02 §7.3 `loader_mode = "lean_path"` adapter slot for pre-v4.36 Lean foundations."""

    loader_mode = "lean_path"

    def verify_file(self, foundation: FoundationConfig, req: VerifyFileRequest) -> VerifyOutcome:
        raise VerifierInfraError(
            f"LeanPathKernelDriver for {foundation.base_env_id} requires a lean_path toolchain bundle"
        )

    def check_goal_close(self, foundation: FoundationConfig, req: GoalCloseRequest) -> GoalCloseOutcome:
        raise VerifierInfraError(f"LeanPathKernelDriver not configured for {foundation.base_env_id}")

    def check_subgoal_balance(self, foundation: FoundationConfig, req: SubgoalBalanceRequest) -> SubgoalBalanceOutcome:
        raise VerifierInfraError(f"LeanPathKernelDriver not configured for {foundation.base_env_id}")

    def check_bridge(self, foundation: FoundationConfig, req: BridgeCheckRequest) -> BridgeOutcome:
        raise VerifierInfraError(f"LeanPathKernelDriver not configured for {foundation.base_env_id}")


def create_default_lean436_registry(
    base_env_id: str = "mathlib-v4.36.0",
    lean_bin: str | None = None,
    ro_mathlib: str | None = None,
    ro_harness: str | None = None,
    mathlib_arts_host: str | None = None,
    mathlib_arts_bwrap: str | None = None,
    foundation_dir: str | None = None,
) -> FoundationRegistry:
    """Build a ready-to-use Layer-2 `FoundationRegistry` pre-loaded with Lean 4.36.0."""
    paths = resolve_foundation_paths(
        foundation_dir=foundation_dir,
        lean_bin=lean_bin,
        ro_mathlib=ro_mathlib,
        ro_harness=ro_harness,
        mathlib_arts_host=mathlib_arts_host,
        mathlib_arts_bwrap=mathlib_arts_bwrap,
    )
    reg = FoundationRegistry()
    reg.register_driver(Lean436SetupJsonDriver())
    reg.register_driver(LeanPathKernelDriver())
    reg.register_foundation(
        FoundationConfig(
            base_env_id=base_env_id,
            loader_mode="setup_json_v436",
            toolchain_bin=paths["lean_bin"],
            ro_mathlib_dir=paths["ro_mathlib"],
            ro_harness_dir=paths["ro_harness"],
            mathlib_arts_host=paths["arts_host"],
            mathlib_arts_bwrap=paths["arts_bwrap"],
        )
    )
    return reg
