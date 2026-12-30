#!/usr/bin/env python3
"""
Unified `harness-protocol-v1` JSON IPC CLI (`mock` | `sandbox` | `shadow` | `shadow-nanoda`).

Reads a frozen v1 JSON request from stdin (or `--request-file`) and writes the
strictly validated `harness-protocol-v1` JSON response to stdout.
Enables Rust `lemmarium-node` or shell orchestration to plug in any backend uniformly!
"""
from __future__ import annotations

import argparse
import heapq
import json
import math
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from tools import canonicalize as canon
from tools import prescreen as ps
from tools.sandbox_runner import (
    extract_imports_header,
    split_module_header_and_body,
    validate_module_name,
    validate_target_decl,
)
from tools.seccomp_profile import SeccompUnsupportedArchError

from .external_kernel_driver import create_multikernel_registry
from .interfaces import ProofVerifier, VerifierInfraError
from .lean_driver import create_default_lean436_registry
from .mock_verifier import MockProofVerifier
from .protocol import (
    GOAL_MATCH_NONE,
    PROFILE_LABELS,
    REJECT_AXIOM_VIOLATION,
    REJECT_HEARTBEAT_EXCEEDED,
    REJECT_INVALID_GOAL_OR_BRIDGE,
    REJECT_NONE,
    REJECT_RESOURCE_LIMIT,
    REJECT_SYNTAX_OR_CANONICAL,
    REJECT_TYPE_ERROR,
    SCHEMA_VERSION,
    VERDICT_PASS,
    VERDICT_REJECT,
    BridgeCheckRequest,
    GoalCloseRequest,
    GoalCreateRequest,
    SubgoalBalanceRequest,
    VerifyFileRequest,
    validate_verify_outcome_v1,
)
from .sandbox_verifier import SandboxProofVerifier
from .shadow_verifier import ShadowEnvAdapter, ShadowProofVerifier

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

# SPEC-02 §3.2 Global Failure Priority (lower rank = higher priority):
#   Priority 1: REJECT_SYNTAX_OR_CANONICAL (4)
#   Priority 2: REJECT_HEARTBEAT_EXCEEDED (1)
#   Priority 3: REJECT_TYPE_ERROR (2)
#   Priority 4: REJECT_AXIOM_VIOLATION (3)
#   Priority 5: REJECT_INVALID_GOAL_OR_BRIDGE (5)
_REJECT_PRIORITY: dict[int, int] = {
    REJECT_SYNTAX_OR_CANONICAL: 1,
    REJECT_HEARTBEAT_EXCEEDED: 2,
    REJECT_TYPE_ERROR: 3,
    REJECT_AXIOM_VIOLATION: 4,
    REJECT_INVALID_GOAL_OR_BRIDGE: 5,
}


class _WallResourceKilled(Exception):
    """Raised when unified request wall-clock deadline or OOM kill triggers billed `REJECT(6)`."""


def _remaining_timeout(deadline: float) -> int:
    rem = deadline - time.monotonic()
    if rem <= 0.0:
        raise _WallResourceKilled("WALL_CLOCK_KILLED")
    return max(1, int(math.ceil(rem)))


def _is_hex64(v: Any) -> bool:
    return isinstance(v, str) and bool(_HEX64_RE.match(v))


def _make_reject_verify_dict(
    export_profile: int,
    reject_kind: int,
    error: str,
    heartbeats_raw: int = 0,
    transitive_axioms: list[str] | None = None,
) -> dict[str, Any]:
    axs = (
        sorted(set(transitive_axioms or []), key=lambda s: s.encode("utf-8"))[:16]
        if reject_kind == REJECT_AXIOM_VIOLATION
        else []
    )
    out = {
        "schema_version": SCHEMA_VERSION,
        "export_profile": export_profile,
        "export_profile_label": PROFILE_LABELS.get(export_profile, "UNKNOWN"),
        "verdict_kind": VERDICT_REJECT,
        "reject_kind": reject_kind,
        "error": error,
        "heartbeats_raw": max(0, int(heartbeats_raw)),
        "exported_decls": [],
        "attrs": [],
        "raw_iface_hash": None,
        "pe_iface_hash": None,
        "transitive_axioms": axs,
        "used_dep_cids": [],
        "stub_bytes": 0,
        "stub_sha256": "",
    }
    validate_verify_outcome_v1(out)
    return out


def _make_tx_response(
    verify_dict: dict[str, Any],
    goal_match: int = GOAL_MATCH_NONE,
    matched_decl: str | None = None,
    stub_text: str | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "verify": verify_dict,
        "goal_match": goal_match,
        "matched_decl": matched_decl,
        "stub_text": stub_text,
    }


def _resolve_budget_raw(payload: dict[str, Any]) -> int:
    if payload.get("budget_raw") is not None:
        return int(payload["budget_raw"])
    if payload.get("heartbeats_raw_per_cu") is not None:
        cu = max(0, int(payload.get("cu_declared", 1)))
        return cu * int(payload["heartbeats_raw_per_cu"])
    return 0


def _topo_sort_deps(deps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """P3D-09: Deterministic Kahn's topological sort of upstream `deps` based on stub imports."""
    by_mod: dict[str, dict[str, Any]] = {}
    for d in deps:
        dm = d["mod_name"]
        if dm in by_mod:
            raise VerifierInfraError(f"Duplicate upstream dep module name: {dm!r}")
        by_mod[dm] = d

    dep_mods = set(by_mod.keys())
    in_deg: dict[str, int] = {m: 0 for m in dep_mods}
    dependents: dict[str, list[str]] = {m: [] for m in dep_mods}

    for dm, d in by_mod.items():
        stub_src = d.get("stub_lean", "")
        try:
            imp_lines = extract_imports_header(stub_src, allow_internal=False)
        except ValueError as exc:
            raise VerifierInfraError(f"Invalid import in upstream stub '{dm}': {exc}") from exc
        local_deps: set[str] = set()
        for ln in imp_lines:
            imp_mod = ln.rsplit(" ", 1)[-1]
            if imp_mod in dep_mods:
                local_deps.add(imp_mod)
        in_deg[dm] = len(local_deps)
        for req_mod in sorted(local_deps):
            dependents[req_mod].append(dm)

    ready: list[str] = [m for m, deg in in_deg.items() if deg == 0]
    heapq.heapify(ready)
    ordered: list[dict[str, Any]] = []
    while ready:
        cur = heapq.heappop(ready)
        ordered.append(by_mod[cur])
        for nxt in sorted(dependents[cur]):
            in_deg[nxt] -= 1
            if in_deg[nxt] == 0:
                heapq.heappush(ready, nxt)

    if len(ordered) != len(deps):
        cyc = sorted(m for m, deg in in_deg.items() if deg > 0)
        raise VerifierInfraError(f"Cyclic dependency detected in upstream deps: {cyc}")
    return ordered


def _normalize_dep_item(dep: Any) -> dict[str, Any]:
    """Normalize a dependency dict, accepting `"mod_name"` (primary) or `"module_name"` fallback."""
    if not isinstance(dep, dict):
        return {}
    if "mod_name" not in dep and "module_name" in dep:
        out = dict(dep)
        out["mod_name"] = out["module_name"]
        return out
    return dep


_ROOT_GOAL_PREFIXES = (
    "_root_.GoalStatement",
    "_root_.«GoalStatement»",
    "«_root_».GoalStatement",
    "«_root_».«GoalStatement»",
)


def _rewrite_root_goal_statement(body: str, wrap_ns: str) -> str:
    """
    Lexer-aware rewrite of `_root_.GoalStatement` -> `_root_.{wrap_ns}.GoalStatement` in code
    (skipping string/raw-string/char literals and comments while scanning inside `s!"{...}"` holes).
    Fixes `R2D-11` so `SLIM_ROUTE_C` (and `PROP_ONLY`) goals using `_root_.GoalStatement` inside
    helper namespaces wrap cleanly without root-namespace collisions in `0x22 GOAL_DECOMPOSE`.
    """
    out: list[str] = []
    i = 0
    n = len(body)
    replacement = f"_root_.{wrap_ns}.GoalStatement"

    def scan_interp() -> None:
        nonlocal i
        while i < n:
            c = body[i]
            if c == "\\" and i + 1 < n:
                out.append(body[i : i + 2])
                i += 2
            elif c == '"':
                out.append(c)
                i += 1
                return
            elif c == "{":
                out.append(c)
                i += 1
                scan_code(brace_stop=True)
            else:
                out.append(c)
                i += 1

    def scan_code(brace_stop: bool) -> None:
        nonlocal i
        brace_depth = 0
        while i < n:
            ch = body[i]
            # 1. Raw string r#*"..."#*
            if ch == "r" and (i == 0 or not canon.is_ident_cont(body[i - 1])):
                j = i + 1
                while j < n and body[j] == "#":
                    j += 1
                if j < n and body[j] == '"':
                    hashes = j - (i + 1)
                    close = '"' + ("#" * hashes)
                    ci = body.find(close, j + 1)
                    if ci != -1:
                        end_idx = ci + len(close)
                        out.append(body[i:end_idx])
                        i = end_idx
                        continue
            # 2. Interpolated string <ident>!"...{...}..."
            if ch == '"' and i >= 2 and body[i - 1] == "!" and canon.is_ident_cont(body[i - 2]):
                out.append(ch)
                i += 1
                scan_interp()
                continue
            # 3. Normal string "..."
            if ch == '"':
                start = i
                i += 1
                while i < n:
                    if body[i] == "\\" and i + 1 < n:
                        i += 2
                    elif body[i] == '"':
                        i += 1
                        break
                    else:
                        i += 1
                out.append(body[start:i])
                continue
            # 4. Char literal '...'
            if ch == "'" and (i == 0 or not canon.is_ident_cont(body[i - 1])):
                j = i + 1
                if j < n:
                    if body[j] == "\\":
                        j += 1
                        if j < n:
                            if body[j] == "x":
                                j += 3
                            elif body[j] == "u":
                                j += 5
                            else:
                                j += 1
                    else:
                        j += 1
                    if j < n and body[j] == "'":
                        out.append(body[i : j + 1])
                        i = j + 1
                        continue
            # 5. Line comment
            if ch == "-" and i + 1 < n and body[i + 1] == "-":
                start = i
                i += 2
                while i < n and body[i] != "\n":
                    i += 1
                out.append(body[start:i])
                continue
            # 6. Nested block comment
            if ch == "/" and i + 1 < n and body[i + 1] == "-":
                start = i
                depth = 1
                i += 2
                while i < n and depth > 0:
                    if body[i] == "/" and i + 1 < n and body[i + 1] == "-":
                        depth += 1
                        i += 2
                    elif body[i] == "-" and i + 1 < n and body[i + 1] == "/":
                        depth -= 1
                        i += 2
                    else:
                        i += 1
                out.append(body[start:i])
                continue
            # 7. Interpolation braces
            if brace_stop:
                if ch == "{":
                    brace_depth += 1
                    out.append(ch)
                    i += 1
                    continue
                if ch == "}":
                    out.append(ch)
                    i += 1
                    if brace_depth == 0:
                        return
                    brace_depth -= 1
                    continue
            # 8. Match standalone `_root_.GoalStatement` (including guillemet forms)
            if ch in ("_", "\u00ab") and (i == 0 or (not canon.is_ident_cont(body[i - 1]) and body[i - 1] != ".")):
                matched_len = 0
                for cand in _ROOT_GOAL_PREFIXES:
                    if body.startswith(cand, i):
                        end_p = i + len(cand)
                        after_ok = (
                            end_p >= n
                            or (
                                not canon.is_ident_cont(body[end_p])
                                and (body[end_p] != "." or (end_p + 1 < n and body[end_p + 1] == "{"))
                            )
                        )
                        if after_ok:
                            matched_len = len(cand)
                            break
                if matched_len:
                    out.append(replacement)
                    i += matched_len
                    continue
            out.append(ch)
            i += 1

    scan_code(brace_stop=False)
    return "".join(out)


def _wrap_goal_module(src: str, wrap_ns: str, alias_name: str) -> str:
    """Wrap a `0x20` goal statement inside `namespace <wrap_ns>` and expose `<alias_name> : Prop`."""
    imps, body = split_module_header_and_body(src, allow_internal=False)
    imp_block = ("\n".join(imps) + "\n") if imps else ""
    rewritten_body = _rewrite_root_goal_statement(body, wrap_ns)
    return (
        f"module\n"
        f"{imp_block}"
        f"namespace {wrap_ns}\n"
        f"{rewritten_body}"
        f"end {wrap_ns}\n"
        f"public abbrev {alias_name} : Prop := _root_.{wrap_ns}.GoalStatement\n"
    )


def build_verifier(backend: str, enforce_prescreen: bool = True, ms_per_cu: float = 0.0, node_id: str = "") -> ProofVerifier:
    if backend == "mock":
        return MockProofVerifier(
            enforce_prescreen=enforce_prescreen, ms_per_cu=ms_per_cu, default_node_id=node_id
        )
    if backend == "sandbox":
        reg = create_multikernel_registry()
        return SandboxProofVerifier(reg, enforce_prescreen=enforce_prescreen)
    if backend == "shadow-nanoda":
        reg = create_multikernel_registry()
        primary = SandboxProofVerifier(reg, enforce_prescreen=enforce_prescreen)
        shadow = SandboxProofVerifier(reg, enforce_prescreen=enforce_prescreen)
        return ShadowProofVerifier(primary, ShadowEnvAdapter(shadow, "mathlib-v4.36.0+nanoda_v436"))
    if backend == "shadow":
        reg = create_default_lean436_registry()
        primary = SandboxProofVerifier(reg, enforce_prescreen=enforce_prescreen)
        shadow = MockProofVerifier(enforce_prescreen=enforce_prescreen, default_node_id=node_id)
        return ShadowProofVerifier(primary, shadow)
    raise ValueError(f"Unknown backend: {backend!r}")


def _compile_dep_stubs_if_supported(
    verifier: ProofVerifier,
    base_env_id: str,
    workdir: str,
    deps: list[dict[str, Any]],
    use_bwrap: bool,
    use_cgroup: bool,
    deadline: float,
    *,
    existing_arts: dict[str, Any] | None = None,
    existing_mod_to_cid: dict[str, str] | None = None,
    existing_up_axioms: dict[str, list[str]] | None = None,
    existing_active_to_root: dict[str, str] | None = None,
) -> tuple[dict[str, Any], dict[str, str], dict[str, list[str]], dict[str, str]]:
    """
    Topologically sort and lazily compile upstream `Stub.lean` files into `.olean` artifacts.
    Supports patched upstream `active_cid` (`P3D-05`), unified wall deadline (`P3D-07`),
    and incremental compilation skipping modules already compiled with matching `active_cid` (`R2D-03b`).
    """
    extra_arts: dict[str, Any] = dict(existing_arts or {})
    mod_to_cid: dict[str, str] = dict(existing_mod_to_cid or {})
    up_axioms: dict[str, list[str]] = {k: list(v) for k, v in (existing_up_axioms or {}).items()}
    active_to_root: dict[str, str] = dict(existing_active_to_root or {})

    if not deps:
        return extra_arts, mod_to_cid, up_axioms, active_to_root

    ordered_deps = _topo_sort_deps(deps)

    # Unwrap ShadowProofVerifier -> primary to check if it is a SandboxProofVerifier
    target = verifier.primary if isinstance(verifier, ShadowProofVerifier) else verifier
    compile_fn = None
    foundation = None
    if isinstance(target, SandboxProofVerifier):
        foundation, driver = target.registry.resolve(base_env_id)
        if hasattr(driver, "compile_module"):
            compile_fn = driver.compile_module

    for dep in ordered_deps:
        dep_mod = dep["mod_name"]
        root_cid = dep.get("tx_cid", "")
        active_cid = dep.get("active_cid") or root_cid
        if not _is_hex64(root_cid) or not _is_hex64(active_cid):
            raise VerifierInfraError(f"Invalid hex CID for upstream dep '{dep_mod}'")
        dep_stub = dep["stub_lean"]
        dep_axs = list(dep.get("transitive_axioms", []))

        already_compiled = (
            existing_mod_to_cid is not None
            and existing_mod_to_cid.get(dep_mod) == active_cid
            and (compile_fn is None or dep_mod in extra_arts)
        )
        mod_to_cid[dep_mod] = active_cid
        up_axioms[active_cid] = dep_axs
        active_to_root[active_cid] = root_cid
        if already_compiled:
            continue

        if compile_fn is not None and foundation is not None:
            rem_sec = _remaining_timeout(deadline)
            res = compile_fn(
                foundation,
                workdir=workdir,
                mod_name=dep_mod,
                source=dep_stub,
                extra_arts=extra_arts or None,
                emit_olean=True,
                use_bwrap=use_bwrap,
                use_cgroup=use_cgroup,
                timeout=rem_sec,
            )
            if res.get("timed_out") or res.get("oom_killed"):
                raise _WallResourceKilled("OOM_KILLED" if res.get("oom_killed") else "WALL_CLOCK_KILLED")
            if res.get("rc", 1) != 0 or not res.get("art"):
                err_txt = (res.get("stdout", "") + "\n" + res.get("stderr", "")).strip()
                raise VerifierInfraError(
                    f"Failed compiling upstream stub '{dep_mod}' ({active_cid[:8]}): {err_txt[:400]}"
                )
            extra_arts.update(res["art"])

    return extra_arts, mod_to_cid, up_axioms, active_to_root


def _dispatch_verify_tx(verifier: ProofVerifier, payload: dict[str, Any]) -> dict[str, Any]:
    """Full transaction verification envelope for `lemmarium-node` (`0x01 / 0x03 / 0x20 / 0x22`)."""
    action_tag = int(payload.get("action_tag", 1))
    base_env_id = payload.get("base_env_id", "mathlib-v4.36.0")
    export_profile = int(payload.get("export_profile", 0))
    mod_name = payload["mod_name"]
    source = payload["source"]
    tx_cid = payload.get("tx_cid", "")
    cu_declared = int(payload.get("cu_declared", 1))
    budget_raw = _resolve_budget_raw(payload)
    node_id = payload.get("node_id", "")
    use_bwrap = bool(payload.get("use_bwrap", False))
    use_cgroup = bool(payload.get("use_cgroup", False))
    wall_timeout_sec = max(1, int(payload.get("wall_timeout_sec", 120)))
    deps = [_normalize_dep_item(d) for d in (payload.get("deps") or [])]
    root_deps = [_normalize_dep_item(d) for d in (payload.get("root_deps") or [])]
    goal_deps = [_normalize_dep_item(d) for d in (payload.get("goal_deps") or [])]
    goal_close = payload.get("goal_close")
    subgoals_utf8 = payload.get("subgoals_utf8")
    parent_goal_statement_utf8 = payload.get("parent_goal_statement_utf8")
    patch_target_tx_cid = payload.get("patch_target_tx_cid")
    root_stub_lean = payload.get("root_stub_lean")

    deadline = time.monotonic() + wall_timeout_sec

    # Priority-1 input policy validation BEFORE touching workdir or spawning Lean
    if action_tag not in (0x01, 0x03, 0x20, 0x22):
        return _make_tx_response(
            _make_reject_verify_dict(export_profile, REJECT_SYNTAX_OR_CANONICAL, f"UNSUPPORTED_ACTION_TAG: {action_tag}")
        )

    # P3D-02: Strict canonical module name validation
    allow_internal_tx = action_tag in (0x03, 0x20, 0x22)
    ok_mod, mod_err = validate_module_name(mod_name, allow_internal=allow_internal_tx)
    if not ok_mod:
        return _make_tx_response(
            _make_reject_verify_dict(export_profile, REJECT_SYNTAX_OR_CANONICAL, f"INVALID_MODULE_NAME: {mod_err}")
        )
    for dep in deps:
        dm = dep.get("mod_name") if isinstance(dep, dict) else None
        ok_dm, dm_err = validate_module_name(dm, allow_internal=False)
        if not ok_dm:
            return _make_tx_response(
                _make_reject_verify_dict(
                    export_profile, REJECT_SYNTAX_OR_CANONICAL, f"INVALID_DEP_MODULE_NAME: {dm_err}"
                )
            )
    for rdep in root_deps:
        rdm = rdep.get("mod_name") if isinstance(rdep, dict) else None
        ok_rdm, rdm_err = validate_module_name(rdm, allow_internal=False)
        if not ok_rdm:
            return _make_tx_response(
                _make_reject_verify_dict(
                    export_profile, REJECT_SYNTAX_OR_CANONICAL, f"INVALID_ROOT_DEP_MODULE_NAME: {rdm_err}"
                )
            )
    for gdep in goal_deps:
        gdm = gdep.get("mod_name") if isinstance(gdep, dict) else None
        ok_gdm, gdm_err = validate_module_name(gdm, allow_internal=False)
        if not ok_gdm:
            return _make_tx_response(
                _make_reject_verify_dict(
                    export_profile, REJECT_SYNTAX_OR_CANONICAL, f"INVALID_GOAL_DEP_MODULE_NAME: {gdm_err}"
                )
            )

    # P3D-01: Strict `GoalCloseSpec.target_decl` validation up front
    if action_tag == 0x01 and goal_close is not None:
        if not isinstance(goal_close, dict):
            return _make_tx_response(
                _make_reject_verify_dict(export_profile, REJECT_SYNTAX_OR_CANONICAL, "INVALID_GOAL_CLOSE_SPEC")
            )
        ok_td, td_err = validate_target_decl(goal_close.get("target_decl"))
        if not ok_td:
            return _make_tx_response(
                _make_reject_verify_dict(export_profile, REJECT_SYNTAX_OR_CANONICAL, f"INVALID_TARGET_DECL: {td_err}")
            )

    # P3D-05: `0x03 PROOF_PATCH` mandatory context & self-dependency guard
    if action_tag == 0x03:
        if not _is_hex64(patch_target_tx_cid) or not isinstance(root_stub_lean, str) or not root_stub_lean.strip():
            raise VerifierInfraError("0x03 PROOF_PATCH requires valid patch_target_tx_cid and root_stub_lean")
        for dep in deps:
            if dep.get("tx_cid") == patch_target_tx_cid or dep.get("active_cid") == patch_target_tx_cid:
                return _make_tx_response(
                    _make_reject_verify_dict(
                        export_profile,
                        REJECT_SYNTAX_OR_CANONICAL,
                        f"PATCH_SELF_DEPENDENCY_FORBIDDEN: {patch_target_tx_cid}",
                    )
                )

    # P3D-03: `0x22 GOAL_DECOMPOSE` mandatory context & subgoal count guard
    if action_tag == 0x22:
        if not isinstance(parent_goal_statement_utf8, str) or not parent_goal_statement_utf8.strip():
            raise VerifierInfraError("0x22 GOAL_DECOMPOSE requires parent_goal_statement_utf8")
        if (
            not isinstance(subgoals_utf8, list)
            or not (2 <= len(subgoals_utf8) <= 32)
            or not all(isinstance(s, str) for s in subgoals_utf8)
        ):
            return _make_tx_response(
                _make_reject_verify_dict(
                    export_profile,
                    REJECT_SYNTAX_OR_CANONICAL,
                    f"INVALID_SUBGOAL_COUNT: expected 2..=32 subgoals, got {len(subgoals_utf8) if isinstance(subgoals_utf8, list) else type(subgoals_utf8).__name__}",
                )
            )

    target = verifier.primary if isinstance(verifier, ShadowProofVerifier) else verifier

    try:
        with tempfile.TemporaryDirectory(prefix="lmr_tx_") as td:
            extra_arts, mod_to_cid, up_axioms, active_to_root = _compile_dep_stubs_if_supported(
                verifier, base_env_id, td, deps, use_bwrap, use_cgroup, deadline
            )

            def _map_used_cids(
                raw_cids: list[str] | tuple[str, ...],
                mapping: dict[str, str] | None = None,
            ) -> list[str]:
                m = mapping if mapping is not None else active_to_root
                return sorted({m.get(c, c) for c in raw_cids})

            # ==================================================================
            # 0x20 GOAL_CREATE (`action_tag == 32`)
            # ==================================================================
            if action_tag == 0x20:
                greq = GoalCreateRequest(
                    mod_name=mod_name,
                    source=source,
                    base_env_id=base_env_id,
                    export_profile=export_profile,
                    tx_cid=tx_cid,
                    budget_raw=budget_raw,
                    cu_declared=cu_declared,
                    extra_arts=extra_arts,
                    mod_to_cid=mod_to_cid,
                    up_axioms=up_axioms,
                    max_hb_cli=budget_raw if budget_raw > 0 else None,
                    node_id=node_id,
                    workdir=td,
                    use_bwrap=use_bwrap,
                    use_cgroup=use_cgroup,
                    wall_timeout_sec=_remaining_timeout(deadline),
                )
                out = verifier.verify_goal_create(greq)
                vdict = out.to_dict()
                if out.verdict_kind == VERDICT_PASS:
                    vdict["used_dep_cids"] = _map_used_cids(vdict["used_dep_cids"])
                    # P3D-10: Guarantee `exported_decls == []` for `0x20 GOAL_CREATE`
                    vdict["exported_decls"] = []
                return _make_tx_response(vdict, GOAL_MATCH_NONE, None, None)

            # ==================================================================
            # 0x22 GOAL_DECOMPOSE (`action_tag == 34`, SPEC-02 §6.1 / P3D-03)
            # ==================================================================
            if action_tag == 0x22:
                assert isinstance(subgoals_utf8, list)
                assert isinstance(parent_goal_statement_utf8, str)
                m = len(subgoals_utf8)
                enforce_ps = bool(getattr(target, "enforce_prescreen", True))

                # Step 1 (Priority 1): Prescreen EVERY subgoal + bridge, then check_subgoal_balance on EVERY subgoal
                if enforce_ps:
                    for idx, sg in enumerate(subgoals_utf8):
                        ok_ps, reason_ps, _ = ps.static_prescreen(sg)
                        if not ok_ps:
                            return _make_tx_response(
                                _make_reject_verify_dict(
                                    export_profile,
                                    REJECT_SYNTAX_OR_CANONICAL,
                                    f"SUBGOAL_{idx}_PRESCREEN_REJECT: {reason_ps}",
                                )
                            )
                    ok_bps, reason_bps, _ = ps.static_prescreen(source)
                    if not ok_bps:
                        return _make_tx_response(
                            _make_reject_verify_dict(
                                export_profile,
                                REJECT_SYNTAX_OR_CANONICAL,
                                f"BRIDGE_PRESCREEN_REJECT: {reason_bps}",
                            )
                        )

                for idx, sg in enumerate(subgoals_utf8):
                    bal = verifier.check_subgoal_balance(
                        SubgoalBalanceRequest(
                            tag=f"sg{idx}",
                            source=sg,
                            base_env_id=base_env_id,
                            tx_cid=tx_cid,
                            node_id=node_id,
                            workdir=td,
                            use_bwrap=use_bwrap,
                            use_cgroup=use_cgroup,
                            wall_timeout_sec=_remaining_timeout(deadline),
                        )
                    )
                    if bal.verdict_kind != VERDICT_PASS:
                        return _make_tx_response(
                            _make_reject_verify_dict(
                                export_profile,
                                bal.reject_kind,
                                f"SUBGOAL_{idx}_BALANCE_REJECT: {bal.error}",
                            )
                        )

                # Step 2: Verify each subgoal with `verify_goal_create`, honoring SPEC-02 §3.2 priority
                total_hb = 0
                used_dep_set: set[str] = set()
                axiom_set: set[str] = set()
                failures: list[tuple[int, int, str, tuple[str, ...]]] = []

                for idx, sg in enumerate(subgoals_utf8):
                    rem_sec = _remaining_timeout(deadline)
                    rem_budget = max(1, budget_raw - total_hb) if budget_raw > 0 else 0
                    sg_out = verifier.verify_goal_create(
                        GoalCreateRequest(
                            mod_name=f"LmrSubgoal_{idx}",
                            source=sg,
                            base_env_id=base_env_id,
                            export_profile=export_profile,
                            tx_cid=tx_cid,
                            budget_raw=rem_budget,
                            cu_declared=cu_declared,
                            extra_arts=extra_arts,
                            mod_to_cid=mod_to_cid,
                            up_axioms=up_axioms,
                            max_hb_cli=rem_budget if rem_budget > 0 else None,
                            node_id=node_id,
                            workdir=td,
                            use_bwrap=use_bwrap,
                            use_cgroup=use_cgroup,
                            wall_timeout_sec=rem_sec,
                        )
                    )
                    total_hb += sg_out.heartbeats_raw
                    if sg_out.verdict_kind != VERDICT_PASS:
                        if sg_out.reject_kind == REJECT_RESOURCE_LIMIT:
                            return _make_tx_response(
                                _make_reject_verify_dict(
                                    export_profile,
                                    REJECT_RESOURCE_LIMIT,
                                    f"SUBGOAL_{idx}_RESOURCE_LIMIT: {sg_out.error}",
                                    heartbeats_raw=total_hb,
                                )
                            )
                        failures.append(
                            (
                                _REJECT_PRIORITY.get(sg_out.reject_kind, 5),
                                sg_out.reject_kind,
                                f"SUBGOAL_{idx}_REJECT: {sg_out.error}",
                                sg_out.transitive_axioms,
                            )
                        )
                        if budget_raw > 0 and total_hb > budget_raw:
                            failures.append(
                                (
                                    _REJECT_PRIORITY[REJECT_HEARTBEAT_EXCEEDED],
                                    REJECT_HEARTBEAT_EXCEEDED,
                                    f"HEARTBEAT_EXCEEDED: {total_hb} > {budget_raw}",
                                    (),
                                )
                            )
                            break
                    else:
                        if budget_raw > 0 and total_hb > budget_raw:
                            failures.append(
                                (
                                    _REJECT_PRIORITY[REJECT_HEARTBEAT_EXCEEDED],
                                    REJECT_HEARTBEAT_EXCEEDED,
                                    f"HEARTBEAT_EXCEEDED: {total_hb} > {budget_raw}",
                                    (),
                                )
                            )
                            break
                        used_dep_set.update(sg_out.used_dep_cids)
                        axiom_set.update(sg_out.transitive_axioms)

                if failures:
                    failures.sort(key=lambda item: item[0])
                    _, top_rk, top_err, top_axs = failures[0]
                    return _make_tx_response(
                        _make_reject_verify_dict(
                            export_profile,
                            top_rk,
                            top_err,
                            heartbeats_raw=total_hb,
                            transitive_axioms=list(top_axs) if top_rk == REJECT_AXIOM_VIOLATION else [],
                        )
                    )

                # Step 3: Wrap & compile `ParentGoal`, `Subgoal_0..m-1`, verify & compile `Bridge`, run `check_bridge`
                try:
                    br_imps, br_body = split_module_header_and_body(source, allow_internal=False)
                except ValueError as exc:
                    return _make_tx_response(
                        _make_reject_verify_dict(
                            export_profile, REJECT_SYNTAX_OR_CANONICAL, str(exc), heartbeats_raw=total_hb
                        )
                    )

                injected_imps = ["public import LmrParentGoal"] + [f"public import LmrSubgoal_{i}" for i in range(m)]
                bridge_driver_imports = injected_imps + [ln for ln in br_imps if ln not in injected_imps]

                # R3D-03: Compile optional `goal_deps` into SEPARATE dicts merged with `extra_arts`
                # EXCLUSIVELY for `LmrParentGoal` & `LmrBridge` (NEVER exposed to subgoal `GoalCreateRequest`s!).
                goal_extra_arts, goal_mod_to_cid, goal_up_axioms, goal_active_to_root = _compile_dep_stubs_if_supported(
                    verifier,
                    base_env_id,
                    td,
                    goal_deps,
                    use_bwrap,
                    use_cgroup,
                    deadline,
                    existing_arts=extra_arts,
                    existing_mod_to_cid=mod_to_cid,
                    existing_up_axioms=up_axioms,
                    existing_active_to_root=active_to_root,
                )

                if isinstance(target, SandboxProofVerifier):
                    foundation, driver = target.registry.resolve(base_env_id)
                    if not hasattr(driver, "compile_module"):
                        raise VerifierInfraError(f"Driver for {base_env_id} lacks compile_module for 0x22")

                    br_arts = dict(goal_extra_arts)

                    try:
                        parent_wrapped = _wrap_goal_module(parent_goal_statement_utf8, "_LmrWrap.Parent", "ParentGoal")
                    except ValueError as exc:
                        raise VerifierInfraError(f"Invalid parent_goal_statement_utf8 header: {exc}") from exc

                    c_parent = driver.compile_module(
                        foundation,
                        workdir=td,
                        mod_name="LmrParentGoal",
                        source=parent_wrapped,
                        extra_arts=br_arts or None,
                        emit_olean=True,
                        use_bwrap=use_bwrap,
                        use_cgroup=use_cgroup,
                        timeout=_remaining_timeout(deadline),
                    )
                    if c_parent.get("timed_out") or c_parent.get("oom_killed"):
                        raise _WallResourceKilled("OOM_KILLED" if c_parent.get("oom_killed") else "WALL_CLOCK_KILLED")
                    if c_parent.get("rc", 1) != 0 or not c_parent.get("art"):
                        err_p = (c_parent.get("stdout", "") + "\n" + c_parent.get("stderr", "")).strip()
                        raise VerifierInfraError(f"Failed compiling wrapped parent goal: {err_p[:400]}")
                    br_arts.update(c_parent["art"])

                    for idx, sg in enumerate(subgoals_utf8):
                        try:
                            sg_wrapped = _wrap_goal_module(sg, f"_LmrWrap.Subgoal_{idx}", f"Subgoal_{idx}")
                        except ValueError as exc:
                            return _make_tx_response(
                                _make_reject_verify_dict(
                                    export_profile,
                                    REJECT_SYNTAX_OR_CANONICAL,
                                    f"SUBGOAL_{idx}_IMPORT_ERROR: {exc}",
                                    heartbeats_raw=total_hb,
                                )
                            )
                        c_sg = driver.compile_module(
                            foundation,
                            workdir=td,
                            mod_name=f"LmrSubgoal_{idx}",
                            source=sg_wrapped,
                            extra_arts=extra_arts or None,
                            emit_olean=True,
                            use_bwrap=use_bwrap,
                            use_cgroup=use_cgroup,
                            timeout=_remaining_timeout(deadline),
                        )
                        if c_sg.get("timed_out") or c_sg.get("oom_killed"):
                            raise _WallResourceKilled("OOM_KILLED" if c_sg.get("oom_killed") else "WALL_CLOCK_KILLED")
                        if c_sg.get("rc", 1) != 0 or not c_sg.get("art"):
                            err_sg = (c_sg.get("stdout", "") + "\n" + c_sg.get("stderr", "")).strip()
                            return _make_tx_response(
                                _make_reject_verify_dict(
                                    export_profile,
                                    REJECT_SYNTAX_OR_CANONICAL,
                                    f"SUBGOAL_{idx}_WRAP_COMPILE_ERROR: {err_sg[:300]}",
                                    heartbeats_raw=total_hb,
                                )
                            )
                        br_arts.update(c_sg["art"])

                    # Verify bridge source through Harness (heartbeats, policy, type check, full-module axiom sweep)
                    rem_budget = max(1, budget_raw - total_hb) if budget_raw > 0 else 0
                    br_vout = verifier.verify_file(
                        VerifyFileRequest(
                            mod_name="LmrGoalDecompose",
                            source=source,
                            base_env_id=base_env_id,
                            export_profile=export_profile,
                            emit_stub=False,
                            tx_cid=tx_cid,
                            budget_raw=rem_budget,
                            cu_declared=cu_declared,
                            own_exempt_cid="",
                            extra_arts=br_arts,
                            mod_to_cid=goal_mod_to_cid,
                            up_axioms=goal_up_axioms,
                            driver_imports=bridge_driver_imports,
                            max_hb_cli=rem_budget if rem_budget > 0 else None,
                            node_id=node_id,
                            workdir=td,
                            use_bwrap=use_bwrap,
                            use_cgroup=use_cgroup,
                            wall_timeout_sec=_remaining_timeout(deadline),
                        )
                    )
                    total_hb += br_vout.heartbeats_raw
                    if br_vout.verdict_kind != VERDICT_PASS:
                        return _make_tx_response(
                            _make_reject_verify_dict(
                                export_profile,
                                br_vout.reject_kind,
                                f"BRIDGE_VERIFY_REJECT: {br_vout.error}",
                                heartbeats_raw=total_hb,
                                transitive_axioms=list(br_vout.transitive_axioms)
                                if br_vout.reject_kind == REJECT_AXIOM_VIOLATION
                                else [],
                            )
                        )
                    if budget_raw > 0 and total_hb > budget_raw:
                        return _make_tx_response(
                            _make_reject_verify_dict(
                                export_profile,
                                REJECT_HEARTBEAT_EXCEEDED,
                                f"HEARTBEAT_EXCEEDED: {total_hb} > {budget_raw}",
                                heartbeats_raw=total_hb,
                            )
                        )
                    used_dep_set.update(br_vout.used_dep_cids)
                    axiom_set.update(br_vout.transitive_axioms)

                    # Compile bridge module and run kernel `Lemmarium.GoalCheck.runBridgeCheck`
                    bridge_full_src = "module\n" + "\n".join(bridge_driver_imports) + "\n" + br_body
                    c_br = driver.compile_module(
                        foundation,
                        workdir=td,
                        mod_name="LmrBridge",
                        source=bridge_full_src,
                        extra_arts=br_arts or None,
                        emit_olean=True,
                        use_bwrap=use_bwrap,
                        use_cgroup=use_cgroup,
                        timeout=_remaining_timeout(deadline),
                        max_hb_cli=rem_budget if rem_budget > 0 else None,
                    )
                    if c_br.get("timed_out") or c_br.get("oom_killed"):
                        raise _WallResourceKilled("OOM_KILLED" if c_br.get("oom_killed") else "WALL_CLOCK_KILLED")
                    if c_br.get("rc", 1) != 0 or not c_br.get("art"):
                        err_b = (c_br.get("stdout", "") + "\n" + c_br.get("stderr", "")).strip()
                        return _make_tx_response(
                            _make_reject_verify_dict(
                                export_profile,
                                REJECT_INVALID_GOAL_OR_BRIDGE,
                                f"BRIDGE_COMPILE_ERROR: {err_b[:300]}",
                                heartbeats_raw=total_hb,
                            )
                        )
                    br_arts.update(c_br["art"])

                    br_res = verifier.check_bridge(
                        BridgeCheckRequest(
                            tag="txbr",
                            bridge_mod="LmrBridge",
                            num_subgoals=m,
                            extra_arts=br_arts,
                            up_axioms=goal_up_axioms,
                            mod_to_cid=goal_mod_to_cid,
                            base_env_id=base_env_id,
                            tx_cid=tx_cid,
                            node_id=node_id,
                            workdir=td,
                            use_bwrap=use_bwrap,
                            use_cgroup=use_cgroup,
                            wall_timeout_sec=_remaining_timeout(deadline),
                        )
                    )
                else:
                    rem_budget = max(1, budget_raw - total_hb) if budget_raw > 0 else 0
                    br_vout = verifier.verify_file(
                        VerifyFileRequest(
                            mod_name="LmrGoalDecompose",
                            source=source,
                            base_env_id=base_env_id,
                            export_profile=export_profile,
                            emit_stub=False,
                            tx_cid=tx_cid,
                            budget_raw=rem_budget,
                            cu_declared=cu_declared,
                            own_exempt_cid="",
                            mod_to_cid=goal_mod_to_cid,
                            up_axioms=goal_up_axioms,
                            max_hb_cli=rem_budget if rem_budget > 0 else None,
                            node_id=node_id,
                            workdir=td,
                            use_bwrap=use_bwrap,
                            use_cgroup=use_cgroup,
                            wall_timeout_sec=_remaining_timeout(deadline),
                        )
                    )
                    total_hb += br_vout.heartbeats_raw
                    if br_vout.verdict_kind != VERDICT_PASS:
                        return _make_tx_response(
                            _make_reject_verify_dict(
                                export_profile,
                                br_vout.reject_kind,
                                f"BRIDGE_VERIFY_REJECT: {br_vout.error}",
                                heartbeats_raw=total_hb,
                                transitive_axioms=list(br_vout.transitive_axioms)
                                if br_vout.reject_kind == REJECT_AXIOM_VIOLATION
                                else [],
                            )
                        )
                    if budget_raw > 0 and total_hb > budget_raw:
                        return _make_tx_response(
                            _make_reject_verify_dict(
                                export_profile,
                                REJECT_HEARTBEAT_EXCEEDED,
                                f"HEARTBEAT_EXCEEDED: {total_hb} > {budget_raw}",
                                heartbeats_raw=total_hb,
                            )
                        )
                    used_dep_set.update(br_vout.used_dep_cids)
                    axiom_set.update(br_vout.transitive_axioms)
                    br_res = verifier.check_bridge(
                        BridgeCheckRequest(
                            tag="txbr",
                            bridge_mod="LmrBridge",
                            num_subgoals=m,
                            up_axioms=goal_up_axioms,
                            mod_to_cid=goal_mod_to_cid,
                            base_env_id=base_env_id,
                            tx_cid=tx_cid,
                            node_id=node_id,
                            workdir=td,
                            use_bwrap=use_bwrap,
                            use_cgroup=use_cgroup,
                            wall_timeout_sec=_remaining_timeout(deadline),
                        )
                    )

                if br_res.verdict_kind != VERDICT_PASS:
                    return _make_tx_response(
                        _make_reject_verify_dict(
                            export_profile,
                            br_res.reject_kind,
                            f"BRIDGE_REJECT: {br_res.message}",
                            heartbeats_raw=total_hb,
                            transitive_axioms=list(br_res.axioms)
                            if br_res.reject_kind == REJECT_AXIOM_VIOLATION
                            else [],
                        )
                    )

                axiom_set.update(br_res.axioms)
                final_axioms = sorted(axiom_set, key=lambda s: s.encode("utf-8"))[:16]
                final_deps = _map_used_cids(list(used_dep_set), goal_active_to_root)
                verify_dict = {
                    "schema_version": SCHEMA_VERSION,
                    "export_profile": export_profile,
                    "export_profile_label": PROFILE_LABELS.get(export_profile, "UNKNOWN"),
                    "verdict_kind": VERDICT_PASS,
                    "reject_kind": REJECT_NONE,
                    "error": "",
                    "heartbeats_raw": total_hb,
                    "exported_decls": [],
                    "attrs": [],
                    "raw_iface_hash": None,
                    "pe_iface_hash": None,
                    "transitive_axioms": final_axioms,
                    "used_dep_cids": final_deps,
                    "stub_bytes": 0,
                    "stub_sha256": "",
                }
                validate_verify_outcome_v1(verify_dict)
                return _make_tx_response(verify_dict, GOAL_MATCH_NONE, None, None)

            # ==================================================================
            # 0x01 PROOF_SUBMIT & 0x03 PROOF_PATCH
            # ==================================================================
            vreq = VerifyFileRequest(
                mod_name=mod_name,
                source=source,
                base_env_id=base_env_id,
                export_profile=export_profile,
                emit_stub=True,
                tx_cid=tx_cid,
                budget_raw=budget_raw,
                cu_declared=cu_declared,
                own_exempt_cid="",  # Untrusted user source NEVER receives own_exempt_cid!
                extra_arts=extra_arts,
                mod_to_cid=mod_to_cid,
                up_axioms=up_axioms,
                max_hb_cli=budget_raw if budget_raw > 0 else None,
                node_id=node_id,
                workdir=td,
                use_bwrap=use_bwrap,
                use_cgroup=use_cgroup,
                wall_timeout_sec=_remaining_timeout(deadline),
            )
            out = verifier.verify_file(vreq)
            verify_dict = out.to_dict()
            stub_text = out.stub_text if out.verdict_kind == VERDICT_PASS else None
            goal_match = GOAL_MATCH_NONE
            matched_decl = None

            if out.verdict_kind == VERDICT_PASS:
                verify_dict["used_dep_cids"] = _map_used_cids(verify_dict["used_dep_cids"])

            # P3D-05 / R2D-03b / R2D-03d: `0x03 PROOF_PATCH` independent root `StubInterfaceProjection` check
            if action_tag == 0x03 and out.verdict_kind == VERDICT_PASS:
                assert isinstance(patch_target_tx_cid, str)
                assert isinstance(root_stub_lean, str)
                # Compile optional `root_deps` into SEPARATE dicts ONLY for `LmrPatchRoot` (NEVER passed into `vreq`!)
                root_extra_arts, root_mod_to_cid, root_up_axioms, _ = _compile_dep_stubs_if_supported(
                    verifier,
                    base_env_id,
                    td,
                    root_deps,
                    use_bwrap,
                    use_cgroup,
                    deadline,
                    existing_arts=extra_arts,
                    existing_mod_to_cid=mod_to_cid,
                    existing_up_axioms=up_axioms,
                    existing_active_to_root=active_to_root,
                )
                if isinstance(target, SandboxProofVerifier):
                    foundation, driver = target.registry.resolve(base_env_id)
                    proj_driver = driver._frontend if hasattr(driver, "_frontend") else driver
                    root_req = VerifyFileRequest(
                        mod_name="LmrPatchRoot",
                        source=root_stub_lean,
                        base_env_id=base_env_id,
                        export_profile=export_profile,
                        emit_stub=False,
                        tx_cid=patch_target_tx_cid,
                        budget_raw=0,
                        cu_declared=1,
                        own_exempt_cid=patch_target_tx_cid,
                        extra_arts=root_extra_arts,
                        mod_to_cid=root_mod_to_cid,
                        up_axioms=root_up_axioms,
                        node_id=node_id,
                        workdir=td,
                        use_bwrap=use_bwrap,
                        use_cgroup=use_cgroup,
                        wall_timeout_sec=_remaining_timeout(deadline),
                    )
                    root_out = proj_driver.verify_file(foundation, root_req)
                else:
                    # Mock backend: compare exported decl names/kinds & synthetic iface projection
                    mock_proj = MockProofVerifier(enforce_prescreen=False)
                    root_req = VerifyFileRequest(
                        mod_name="LmrPatchRoot",
                        source=root_stub_lean,
                        base_env_id=base_env_id,
                        export_profile=export_profile,
                        emit_stub=False,
                        tx_cid=vreq.resolved_tx_cid(),
                        budget_raw=0,
                        cu_declared=1,
                        own_exempt_cid=patch_target_tx_cid,
                        mod_to_cid=root_mod_to_cid,
                        up_axioms=root_up_axioms,
                        node_id=node_id,
                        workdir=td,
                        use_bwrap=use_bwrap,
                        use_cgroup=use_cgroup,
                        wall_timeout_sec=_remaining_timeout(deadline),
                    )
                    root_out = mock_proj.verify_file(root_req)

                if root_out.verdict_kind != VERDICT_PASS:
                    if root_out.reject_kind == REJECT_RESOURCE_LIMIT:
                        return _make_tx_response(
                            _make_reject_verify_dict(
                                export_profile,
                                REJECT_RESOURCE_LIMIT,
                                f"PATCH_ROOT_REPROJECT_RESOURCE_LIMIT: {root_out.error}",
                                heartbeats_raw=out.heartbeats_raw,
                            )
                        )
                    raise VerifierInfraError(
                        f"Failed re-projecting root_stub_lean for 0x03 target {patch_target_tx_cid[:8]}: {root_out.error}"
                    )

                patch_decls = [(d.name, d.kind, d.pe_type_hash) for d in out.exported_decls]
                root_decls = [(d.name, d.kind, d.pe_type_hash) for d in root_out.exported_decls]
                if patch_decls != root_decls or not out.pe_iface_hash or out.pe_iface_hash != root_out.pe_iface_hash:
                    return _make_tx_response(
                        _make_reject_verify_dict(
                            export_profile,
                            REJECT_INVALID_GOAL_OR_BRIDGE,
                            f"PATCH_INTERFACE_MISMATCH: exported_decls or pe_iface_hash differs from root {patch_target_tx_cid[:8]}",
                            heartbeats_raw=out.heartbeats_raw,
                        )
                    )

            # Optional `0x01 GOAL_CLOSE` kernel `isDefEq` check (`Lemmarium.GoalCheck`)
            if action_tag == 0x01 and out.verdict_kind == VERDICT_PASS and goal_close is not None:
                target_decl = goal_close["target_decl"]
                stmt_utf8 = goal_close.get("statement_utf8") or goal_close.get("statement_lean")
                if not stmt_utf8:
                    raise VerifierInfraError(
                        f"Missing goal statement for goal_close '{goal_close.get('goal_id')}'"
                    )

                # P3D-04: Enforce `target_decl` exists in `verify_file`'s `exported_decls` with `kind == 1` (theorem)!
                if not any(d.name == target_decl and d.kind == 1 for d in out.exported_decls):
                    return _make_tx_response(
                        _make_reject_verify_dict(
                            export_profile,
                            REJECT_INVALID_GOAL_OR_BRIDGE,
                            f"GOAL_CLOSE_TARGET_NOT_EXPORTED_THEOREM: {target_decl}",
                            heartbeats_raw=out.heartbeats_raw,
                        )
                    )

                # R3D-03: Compile optional `goal_deps` into SEPARATE dicts merged with `extra_arts`
                # EXCLUSIVELY for `LmrGoalStmt` & `check_goal_close` (NEVER exposed to untrusted `vreq`!).
                goal_extra_arts, goal_mod_to_cid, goal_up_axioms, _ = _compile_dep_stubs_if_supported(
                    verifier,
                    base_env_id,
                    td,
                    goal_deps,
                    use_bwrap,
                    use_cgroup,
                    deadline,
                    existing_arts=extra_arts,
                    existing_mod_to_cid=mod_to_cid,
                    existing_up_axioms=up_axioms,
                    existing_active_to_root=active_to_root,
                )

                if isinstance(target, SandboxProofVerifier):
                    foundation, driver = target.registry.resolve(base_env_id)
                    if not hasattr(driver, "compile_module"):
                        raise VerifierInfraError(
                            f"Driver for {base_env_id} lacks compile_module for goal_close"
                        )
                    c_goal = driver.compile_module(
                        foundation,
                        workdir=td,
                        mod_name="LmrGoalStmt",
                        source=stmt_utf8,
                        extra_arts=goal_extra_arts or None,
                        emit_olean=True,
                        use_bwrap=use_bwrap,
                        use_cgroup=use_cgroup,
                        timeout=_remaining_timeout(deadline),
                    )
                    if c_goal.get("timed_out") or c_goal.get("oom_killed"):
                        raise _WallResourceKilled("OOM_KILLED" if c_goal.get("oom_killed") else "WALL_CLOCK_KILLED")
                    if c_goal.get("rc", 1) != 0 or not c_goal.get("art"):
                        err_g = (c_goal.get("stdout", "") + "\n" + c_goal.get("stderr", "")).strip()
                        raise VerifierInfraError(f"Failed compiling goal statement: {err_g[:400]}")

                    # Compile certified Stub.lean (instant, zero tactic re-execution!) with module-origin binding
                    sub_src = stub_text if stub_text else source
                    c_sub = driver.compile_module(
                        foundation,
                        workdir=td,
                        mod_name="LmrSubMod",
                        source=sub_src,
                        extra_arts=extra_arts or None,
                        emit_olean=True,
                        use_bwrap=use_bwrap,
                        use_cgroup=use_cgroup,
                        timeout=_remaining_timeout(deadline),
                    )
                    if c_sub.get("timed_out") or c_sub.get("oom_killed"):
                        raise _WallResourceKilled("OOM_KILLED" if c_sub.get("oom_killed") else "WALL_CLOCK_KILLED")
                    if c_sub.get("rc", 1) != 0 or not c_sub.get("art"):
                        err_s = (c_sub.get("stdout", "") + "\n" + c_sub.get("stderr", "")).strip()
                        raise VerifierInfraError(f"Failed compiling stub for goal_close: {err_s[:400]}")

                    gc_arts = dict(goal_extra_arts)
                    gc_arts.update(c_goal["art"])
                    gc_arts.update(c_sub["art"])
                    gc_mod_to_cid = dict(goal_mod_to_cid)
                    gc_up_axioms = {k: list(v) for k, v in goal_up_axioms.items()}
                    resolved_cid = vreq.resolved_tx_cid()
                    if stub_text:
                        gc_mod_to_cid["LmrSubMod"] = resolved_cid
                        gc_up_axioms[resolved_cid] = list(out.transitive_axioms)

                    gc_res = verifier.check_goal_close(
                        GoalCloseRequest(
                            tag="txgc",
                            goal_mod="LmrGoalStmt",
                            sub_mod="LmrSubMod",
                            target_decl=target_decl,
                            extra_arts=gc_arts,
                            up_axioms=gc_up_axioms,
                            mod_to_cid=gc_mod_to_cid,
                            base_env_id=base_env_id,
                            tx_cid=resolved_cid,
                            node_id=node_id,
                            workdir=td,
                            use_bwrap=use_bwrap,
                            use_cgroup=use_cgroup,
                            wall_timeout_sec=_remaining_timeout(deadline),
                        )
                    )
                else:
                    gc_res = verifier.check_goal_close(
                        GoalCloseRequest(
                            tag="txgc",
                            goal_mod="LmrGoalStmt",
                            sub_mod="LmrSubMod",
                            target_decl=target_decl,
                            up_axioms=goal_up_axioms,
                            mod_to_cid=goal_mod_to_cid,
                            base_env_id=base_env_id,
                            tx_cid=vreq.resolved_tx_cid(),
                            node_id=node_id,
                            workdir=td,
                            use_bwrap=use_bwrap,
                            use_cgroup=use_cgroup,
                            wall_timeout_sec=_remaining_timeout(deadline),
                        )
                    )

                if gc_res.verdict_kind == VERDICT_PASS:
                    goal_match = gc_res.goal_match
                    matched_decl = target_decl if goal_match != GOAL_MATCH_NONE else None
                    merged_axs = sorted(set(verify_dict["transitive_axioms"]) | set(gc_res.axioms), key=lambda s: s.encode("utf-8"))[:16]
                    verify_dict["transitive_axioms"] = merged_axs
                else:
                    verify_dict = _make_reject_verify_dict(
                        export_profile,
                        gc_res.reject_kind,
                        f"GOAL_CLOSE_REJECT: {gc_res.message}",
                        heartbeats_raw=out.heartbeats_raw,
                        transitive_axioms=list(gc_res.axioms) if gc_res.reject_kind == REJECT_AXIOM_VIOLATION else [],
                    )
                    stub_text = None

            return _make_tx_response(verify_dict, goal_match, matched_decl, stub_text)
    except _WallResourceKilled as exc:
        return _make_tx_response(
            _make_reject_verify_dict(export_profile, REJECT_RESOURCE_LIMIT, str(exc))
        )


def dispatch_json_request(verifier: ProofVerifier, payload: dict, stub_out: str | None = None) -> dict:
    sv = payload.get("schema_version")
    if sv is not None and sv != SCHEMA_VERSION:
        raise ValueError(f"Expected schema_version={SCHEMA_VERSION!r}, got {sv!r}")
    op = payload.get("op")
    if op == "verify_tx":
        return _dispatch_verify_tx(verifier, payload)
    if op == "verify_file":
        export_profile = int(payload.get("export_profile", 0))
        ok_m, m_err = validate_module_name(payload.get("mod_name"), allow_internal=False)
        if not ok_m:
            return _make_reject_verify_dict(export_profile, REJECT_SYNTAX_OR_CANONICAL, f"INVALID_MODULE_NAME: {m_err}")
        budget_raw = _resolve_budget_raw(payload)
        req = VerifyFileRequest(
            mod_name=payload["mod_name"],
            source=payload["source"],
            base_env_id=payload.get("base_env_id", "mathlib-v4.36.0"),
            export_profile=export_profile,
            emit_stub=payload.get("emit_stub", True),
            tx_cid=payload.get("tx_cid", ""),
            budget_raw=budget_raw,
            cu_declared=payload.get("cu_declared", 1),
            own_exempt_cid=payload.get("own_exempt_cid", ""),
            mod_to_cid=payload.get("mod_to_cid", {}),
            up_axioms=payload.get("up_axioms", {}),
            max_hb_cli=budget_raw if budget_raw > 0 else None,
            node_id=payload.get("node_id", ""),
            use_bwrap=payload.get("use_bwrap", False),
            use_cgroup=payload.get("use_cgroup", False),
            wall_timeout_sec=payload.get("wall_timeout_sec", 120),
        )
        res = verifier.verify_file(req)
        if stub_out and res.stub_text is not None:
            Path(stub_out).write_text(res.stub_text, encoding="utf-8", newline="\n")
        return res.to_dict()
    if op == "goal_create":
        export_profile = int(payload.get("export_profile", 0))
        ok_m, m_err = validate_module_name(payload.get("mod_name"), allow_internal=True)
        if not ok_m:
            return _make_reject_verify_dict(export_profile, REJECT_SYNTAX_OR_CANONICAL, f"INVALID_MODULE_NAME: {m_err}")
        budget_raw = _resolve_budget_raw(payload)
        req = GoalCreateRequest(
            mod_name=payload["mod_name"],
            source=payload["source"],
            base_env_id=payload.get("base_env_id", "mathlib-v4.36.0"),
            export_profile=export_profile,
            tx_cid=payload.get("tx_cid", ""),
            budget_raw=budget_raw,
            cu_declared=payload.get("cu_declared", 1),
            mod_to_cid=payload.get("mod_to_cid", {}),
            up_axioms=payload.get("up_axioms", {}),
            max_hb_cli=budget_raw if budget_raw > 0 else None,
            node_id=payload.get("node_id", ""),
            use_bwrap=payload.get("use_bwrap", False),
            use_cgroup=payload.get("use_cgroup", False),
            wall_timeout_sec=payload.get("wall_timeout_sec", 120),
        )
        return verifier.verify_goal_create(req).to_dict()
    if op == "subgoal_balance":
        req = SubgoalBalanceRequest(
            tag=payload.get("tag", "cli"),
            source=payload["source"],
            base_env_id=payload.get("base_env_id", "mathlib-v4.36.0"),
            tx_cid=payload.get("tx_cid", ""),
            node_id=payload.get("node_id", ""),
            use_bwrap=payload.get("use_bwrap", False),
            use_cgroup=payload.get("use_cgroup", False),
            wall_timeout_sec=payload.get("wall_timeout_sec", 30),
        )
        return verifier.check_subgoal_balance(req).to_dict()
    raise ValueError(f"Unsupported op: {op!r}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Lemmarium harness-protocol-v1 pluggable verifier CLI")
    ap.add_argument("--backend", choices=("mock", "sandbox", "shadow", "shadow-nanoda"), default="mock")
    ap.add_argument("--request-file", help="Path to v1 JSON request (defaults to stdin)")
    ap.add_argument("--stub-out", help="Optional sidecar file path to write emitted Stub.lean (for verify_file)")
    ap.add_argument("--no-prescreen", action="store_true")
    ap.add_argument("--ms-per-cu", type=float, default=0.0, help="Mock simulated work delay per CU (ms)")
    ap.add_argument("--node-id", default="", help="Optional node_id for Mock fault injection")
    args = ap.parse_args(argv)

    raw = Path(args.request_file).read_text(encoding="utf-8") if args.request_file else sys.stdin.read()
    payload = json.loads(raw)
    verifier = build_verifier(
        args.backend,
        enforce_prescreen=not args.no_prescreen,
        ms_per_cu=args.ms_per_cu,
        node_id=args.node_id,
    )
    try:
        out = dispatch_json_request(verifier, payload, stub_out=args.stub_out)
    except (VerifierInfraError, SeccompUnsupportedArchError) as exc:
        sys.stdout.write(json.dumps({"schema_version": SCHEMA_VERSION, "infra_error": str(exc)}, ensure_ascii=False) + "\n")
        return 2
    sys.stdout.write(json.dumps(out, indent=2, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
