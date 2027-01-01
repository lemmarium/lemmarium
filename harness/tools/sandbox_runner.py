#!/usr/bin/env python3
"""
Production Lemmarium Lean 4.36.0 Sandbox & Verifier Runner (`bwrap` + `seccomp-bpf` + `systemd-run` cgroup v2).

Supports both:
- `export_profile = 0` (`PROP_ONLY` — Mainnet Safe Baseline)
- `export_profile = 1` (`SLIM_ROUTE_C` — Option A Devnet Experimental / Track-2 LIP Target)

Provides host execution, `bwrap --unshare-all --die-with-parent --seccomp <FD>` sandbox + kernel
syscall-allowlist isolation, optional `systemd-run [--user] --scope` cgroup v2 (`MemoryMax=6G`,
`MemorySwapMax=0`, `TasksMax=48`, `OOMPolicy=kill`) with explicit `oom-kill` / `memory.events`
detection, and deterministic `LMR_VERDICT_V1` VerdictHash computation.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

try:
    import resource as _resource
except ImportError:  # pragma: no cover - Windows host CLI/tests
    _resource = None  # type: ignore[assignment]

from . import canonicalize as canon
from . import prescreen as ps
from .seccomp_profile import open_seccomp_bpf_fd

PROFILE_PROP_ONLY = 0
PROFILE_SLIM_ROUTE_C = 1

# SPEC-02 §2.2 / §3.1 deterministic stack & recursion-depth ceilings (Goldbach CI v4 sandbox parity):
# - `RLIMIT_STACK = 512 MiB` (lazily demand-paged on Linux: untouched virtual pages cost 0 B RSS)
# - `RLIMIT_CORE = 0` (never dump gigabyte core files on crash/OOM)
# - Lean `--tstack=400000` (~390.6 MiB worker thread stack)
# - `RUST_MIN_STACK = 128 MiB` for external Rust kernels (`nanoda_bin`, `con-ron`)
# - `-DmaxRecDepth=131072` (covers 99.4% of real Goldbach v4 proofs while deterministically hitting
#   Lean's `maximum recursion depth` error well before the 400 MiB thread stack guard page!)
DEFAULT_STACK_LIMIT_BYTES = 512 * 1024 * 1024
DEFAULT_LEAN_TSTACK_KIB = 400_000
DEFAULT_RUST_MIN_STACK_BYTES = 128 * 1024 * 1024
DEFAULT_MAX_REC_DEPTH = 131_072

# P3D-01 / P3D-02 / P3D-06 strict identifier & module-name policies
TARGET_DECL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_']*(?:\.[A-Za-z_][A-Za-z0-9_']*)*$")
MOD_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*$")
TAG_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
STRICT_IMPORT_LINE_RE = re.compile(r"^(?:public\s+)?import\s+([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*)$")
_IMPORT_PREFIX_RE = re.compile(r"^(?:public\s+)?(?:meta\s+)?import\b")

RESERVED_MOD_ROOTS = frozenset({
    "Lean", "Lake", "Init", "Std", "Mathlib", "Lemmarium", "LeanExport", "_LmrWrap",
    "__LMR_PROOF_ERASED__", "IO", "System",
})
_RESERVED_MOD_ROOTS_LOWER = frozenset(r.lower() for r in RESERVED_MOD_ROOTS)
FORBIDDEN_IMPORT_ROOTS = frozenset({
    "Lean", "Lake", "IO", "System", "Lemmarium", "LeanExport", "_LmrWrap",
    "BaseIO", "EIO", "EST", "RealWorld",
})
FORBIDDEN_IMPORT_PREFIXES = (
    "Init.System", "Init.System.IO", "Init.System.FilePath", "Init.System.Platform",
    "Std.Internal.UV", "Std.Net", "Std.Time", "Std.Process",
    "Mathlib.Tactic.RunTac", "Mathlib.Tactic.RunCmd",
)
MAX_CAPTURE_BYTES = 256 * 1024  # 256 KiB cap per stdout/stderr stream (R2D-07)
INTERNAL_RESERVED_MOD_PREFIXES = (
    "LmrGoalStmt", "LmrSubMod", "LmrParentGoal", "LmrSubgoal_",
    "LmrBridge", "LmrPatchRoot", "Drv_", "DrvGC_", "DrvBal_", "DrvBr_",
)
INTERNAL_TX_MOD_NAMES = frozenset({
    "LmrPatchMod", "LmrGoalCreate", "LmrGoalDecompose",
})


def validate_target_decl(target_decl: Any) -> tuple[bool, str]:
    """P3D-01: Strictly validate `GoalCloseSpec.target_decl` against ASCII Lean identifier grammar."""
    if not isinstance(target_decl, str) or not target_decl:
        return False, "empty or non-string target_decl"
    if len(target_decl.encode("utf-8")) > 256:
        return False, "target_decl exceeds 256 bytes"
    if not TARGET_DECL_RE.match(target_decl):
        return False, f"illegal characters in target_decl: {target_decl!r}"
    return True, "OK"


def validate_module_name(mod_name: Any, *, allow_internal: bool = False) -> tuple[bool, str]:
    """P3D-02: Strictly validate canonical Lean module name and reject reserved roots / path traversal."""
    if not isinstance(mod_name, str) or not mod_name:
        return False, "empty or non-string mod_name"
    if len(mod_name.encode("utf-8")) > 128:
        return False, "mod_name exceeds 128 bytes"
    if not MOD_NAME_RE.match(mod_name):
        return False, f"illegal characters in mod_name: {mod_name!r}"
    root = mod_name.split(".", 1)[0]
    if root in RESERVED_MOD_ROOTS or root.lower() in _RESERVED_MOD_ROOTS_LOWER:
        return False, f"reserved root module segment: {root!r}"
    if not allow_internal:
        if mod_name in INTERNAL_TX_MOD_NAMES:
            return False, f"reserved internal module name: {mod_name!r}"
        for pfx in INTERNAL_RESERVED_MOD_PREFIXES:
            if mod_name == pfx or mod_name.startswith(pfx):
                return False, f"reserved internal module prefix: {mod_name!r}"
    return True, "OK"


def _safe_work_path(workdir: str, filename: str) -> str:
    """P3D-02: Assert `filename` resolves strictly inside `workdir` before any host filesystem write."""
    if not filename or "/" in filename or "\\" in filename or ".." in filename or "\x00" in filename:
        raise ValueError(f"Unsafe workdir filename: {filename!r}")
    wd_resolved = Path(workdir).resolve()
    target = (wd_resolved / filename).resolve()
    if not target.is_relative_to(wd_resolved) or target == wd_resolved:
        raise ValueError(f"Path traversal blocked: {filename!r} escapes {wd_resolved}")
    return str(target)


def _safe_mod_stem(mod_name: str) -> str:
    """Map a validated module name to a safe flat workdir filename stem (opaque hash for dotted modules)."""
    ok, reason = validate_module_name(mod_name, allow_internal=True)
    if not ok:
        raise ValueError(f"INVALID_MODULE_NAME: {reason}")
    if "." not in mod_name:
        return mod_name
    return f"m_{canon.sha256_hex(mod_name.encode('utf-8'))[:16]}"


def _safe_tag_slug(tag: Any) -> str:
    if isinstance(tag, str) and TAG_RE.match(tag):
        return tag
    return f"t_{canon.sha256_hex(str(tag).encode('utf-8'))[:16]}"


def _validate_import_line(line: str, *, allow_internal: bool = False) -> str:
    """P3D-06: Strictly validate a single `import` / `public import` line before splicing into drivers."""
    t = line.strip()
    m = STRICT_IMPORT_LINE_RE.match(t)
    if not m:
        raise ValueError(f"INVALID_IMPORT_HEADER: {t!r}")
    mod = m.group(1)
    if len(mod.encode("utf-8")) > 128:
        raise ValueError(f"IMPORT_MOD_TOO_LONG: {mod!r}")
    if mod == "Mathlib":
        raise ValueError("FORBIDDEN_IMPORT: bare Mathlib")
    root = mod.split(".", 1)[0]
    if root in FORBIDDEN_IMPORT_ROOTS:
        raise ValueError(f"FORBIDDEN_IMPORT: {mod}")
    for fp in FORBIDDEN_IMPORT_PREFIXES:
        if mod == fp or mod.startswith(fp + "."):
            raise ValueError(f"FORBIDDEN_IMPORT: {mod}")
    if not allow_internal:
        if mod in INTERNAL_TX_MOD_NAMES:
            raise ValueError(f"FORBIDDEN_INTERNAL_IMPORT: {mod}")
        for pfx in INTERNAL_RESERVED_MOD_PREFIXES:
            if mod == pfx or mod.startswith(pfx):
                raise ValueError(f"FORBIDDEN_INTERNAL_IMPORT: {mod}")
    return f"public import {mod}" if t.startswith("public") else f"import {mod}"


def split_module_header_and_body(src: str, *, allow_internal: bool = False) -> tuple[list[str], str]:
    """Extract and strictly validate top-of-file imports and return `(imports, body_src)`."""
    lines = src.splitlines()
    imps: list[str] = []
    i = 0
    n = len(lines)
    while i < n:
        t = lines[i].strip()
        if t in ("module", ""):
            i += 1
            continue
        if t in ("public import", "import"):
            if i + 1 >= n:
                raise ValueError(f"INVALID_IMPORT_HEADER: truncated {t!r}")
            cand = f"{t} {lines[i + 1].strip()}"
            imps.append(_validate_import_line(cand, allow_internal=allow_internal))
            i += 2
            continue
        if _IMPORT_PREFIX_RE.match(t):
            imps.append(_validate_import_line(t, allow_internal=allow_internal))
            i += 1
            continue
        break
    body = "\n".join(lines[i:]).rstrip() + ("\n" if i < n else "")
    return imps, body


def extract_imports_header(src: str, *, allow_internal: bool = False) -> list[str]:
    """Extract and strictly validate top-of-file `import` / `public import` lines."""
    imps, _ = split_module_header_and_body(src, allow_internal=allow_internal)
    return imps


def _make_reject_verify_result(profile: int, reject_kind: int, error: str) -> dict[str, Any]:
    prof_label = "PROP_ONLY" if profile == 0 else ("SLIM_ROUTE_C" if profile == 1 else "UNKNOWN")
    return {
        "schema_version": "harness-protocol-v1",
        "export_profile": profile,
        "export_profile_label": prof_label,
        "verdict_kind": 2,
        "reject_kind": reject_kind,
        "error": error,
        "heartbeats_raw": 0,
        "exported_decls": [],
        "attrs": [],
        "raw_iface_hash": None,
        "pe_iface_hash": None,
        "transitive_axioms": [],
        "used_dep_cids": [],
        "stub_bytes": 0,
        "stub_sha256": "",
    }


def compute_verdict_hash(
    res: dict[str, Any],
    tx_cid_hex: str,
    network: int = 1,
    genesis_hash: bytes = b"\x00" * 32,
    foundation: str = "mathlib-v4.36.0",
    goal_match: int = 0,
    matched_decl_opt: str | None = None,
) -> str:
    """SPEC-01 §3.2 deterministic `LMR_VERDICT_V1` SHA-256 hash over Canonical CBOR."""
    from verifier.protocol import compute_verdict_hash_v1

    return compute_verdict_hash_v1(
        res,
        tx_cid_hex,
        network=network,
        genesis_hash=genesis_hash,
        foundation=foundation,
        goal_match=goal_match,
        matched_decl_opt=matched_decl_opt,
    )


def build_bwrap_base_cmd(
    toolchain_root: str,
    workdir: str,
    inner_cmd: list[str],
    extra_ro_binds: list[tuple[str, str]] | None = None,
    extra_rw_binds: list[tuple[str, str]] | None = None,
    seccomp_fd: int | None = None,
    extra_env: dict[str, str] | None = None,
) -> list[str]:
    """Build a hardened `bwrap --unshare-all --die-with-parent [--seccomp <FD>]` sandbox command (P3D-07 / R2D-01)."""
    cmd = [
        "bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--clearenv",
        "--cap-drop", "ALL",
        "--new-session",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind", "/lib64", "/lib64",
        "--ro-bind", "/bin", "/bin",
    ]
    if os.path.exists("/etc/ld.so.cache"):
        cmd.extend(["--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache"])
    cmd.extend(["--ro-bind", toolchain_root, "/ro_toolchain"])
    if extra_ro_binds:
        for src, dst in extra_ro_binds:
            cmd.extend(["--ro-bind", src, dst])
    cmd.extend(["--bind", workdir, "/work"])
    if extra_rw_binds:
        for src, dst in extra_rw_binds:
            cmd.extend(["--bind", src, dst])
    cmd.extend([
        "--size", "536870912",
        "--tmpfs", "/tmp",
        # Lean 4.36.0's C++ runtime (`lean::get_exe_location()`) and glibc `$ORIGIN` RPATH resolution
        # strictly require `/proc/self/exe`; non-deterministic `/proc` reads via `include_str` are blocked
        # at Layer 1 (`prescreen.py`) and Layer 2 (`Profile.lean` AST gate before elaboration).
        "--proc", "/proc",
        "--dev", "/dev",
        "--chdir", "/work",
        "--setenv", "PATH", "/ro_toolchain/bin:/usr/bin:/bin",
        "--setenv", "HOME", "/tmp",
        "--setenv", "LANG", "C.UTF-8",
    ])
    if extra_env:
        for k, v in extra_env.items():
            cmd.extend(["--setenv", str(k), str(v)])
    if seccomp_fd is not None:
        cmd.extend(["--seccomp", str(seccomp_fd)])
    cmd.extend(inner_cmd)
    return cmd


def _make_child_rlimit_preexec(stack_limit_bytes: int | None) -> Callable[[], None] | None:
    """Apply POSIX `RLIMIT_STACK` (512 MiB default, lazily demand-paged) & `RLIMIT_CORE = 0` before exec.

    Note: `systemd-run --scope` rejects `-p LimitSTACK=` (a `.service`-only property) and instead
    inherits the caller's `RLIMIT_STACK` cleanly across `systemd-run` -> `bwrap` -> `lean`/ext-kernel.
    """
    if _resource is None or os.name != "posix" or stack_limit_bytes is None:
        return None
    target_stack = max(8 * 1024 * 1024, int(stack_limit_bytes))

    def _apply() -> None:
        try:
            soft, hard = _resource.getrlimit(_resource.RLIMIT_STACK)
            if hard == _resource.RLIM_INFINITY:
                new_soft = target_stack
            else:
                new_soft = min(target_stack, hard)
            if soft == _resource.RLIM_INFINITY or soft < new_soft:
                _resource.setrlimit(_resource.RLIMIT_STACK, (new_soft, hard))
        except (ValueError, OSError):
            pass
        try:
            _resource.setrlimit(_resource.RLIMIT_CORE, (0, 0))
        except (ValueError, OSError):
            pass

    return _apply


def build_systemd_cgroup_prefix(
    mem_max: str = "6G",
    tasks_max: str = "48",
    unit_prefix: str = "lmr-verif",
) -> tuple[list[str], str, bool]:
    """Build `systemd-run [--user] --scope` cgroup v2 memory/tasks wrapper (P3D-07 / R2D-07)."""
    unit_name = f"{unit_prefix}-{uuid.uuid4().hex[:12]}"
    use_user_bus = os.geteuid() != 0
    sd_prefix = ["systemd-run"]
    if use_user_bus:
        sd_prefix.append("--user")
    sd_prefix += [
        "--scope",
        f"--unit={unit_name}",
        "-p", f"MemoryMax={mem_max}",
        "-p", "MemorySwapMax=0",
        "-p", f"TasksMax={tasks_max}",
        "-p", "OOMPolicy=kill",
        "-p", "MemoryAccounting=yes",
        "--quiet",
        "--",
    ]
    return sd_prefix, unit_name, use_user_bus


def run_bounded_subprocess(
    cmd: list[str],
    *,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    timeout: int | float = 120,
    max_capture_bytes: int = MAX_CAPTURE_BYTES,
    on_timeout: Callable[[], None] | None = None,
    pass_fds: tuple[int, ...] = (),
    stack_limit_bytes: int | None = DEFAULT_STACK_LIMIT_BYTES,
) -> tuple[int, str, str, bool]:
    """
    Execute `cmd` via `subprocess.Popen` with concurrent bounded stdout/stderr draining
    (capped at `max_capture_bytes` = 256 KiB per stream; remaining bytes drained and discarded
    so child never blocks on a full pipe and parent RAM stays strictly bounded — R2D-07).

    Returns `(returncode, stdout_str, stderr_str, timed_out)`.
    """
    effective_env = env
    if (
        os.name == "posix"
        and cmd
        and os.path.basename(cmd[0]) == "systemd-run"
        and hasattr(os, "geteuid")
        and os.geteuid() != 0
    ):
        base_env = dict(os.environ) if env is None else dict(env)
        if not base_env.get("XDG_RUNTIME_DIR"):
            runtime_dir = f"/run/user/{os.geteuid()}"
            bus_sock = f"{runtime_dir}/bus"
            if os.path.exists(bus_sock):
                base_env["XDG_RUNTIME_DIR"] = runtime_dir
                base_env.setdefault("DBUS_SESSION_BUS_ADDRESS", f"unix:path={bus_sock}")
                effective_env = base_env

    popen_kw: dict[str, Any] = {
        "cwd": cwd,
        "env": effective_env,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
    }
    if pass_fds:
        popen_kw["pass_fds"] = pass_fds
    preexec = _make_child_rlimit_preexec(stack_limit_bytes)
    if preexec is not None:
        popen_kw["preexec_fn"] = preexec
    proc = subprocess.Popen(cmd, **popen_kw)
    out_buf = bytearray()
    err_buf = bytearray()
    out_trunc = [False]
    err_trunc = [False]

    def _drain(stream: Any, buf: bytearray, trunc_flag: list[bool]) -> None:
        if stream is None:
            return
        try:
            while True:
                chunk = stream.read(16384)
                if not chunk:
                    break
                rem = max_capture_bytes - len(buf)
                if rem > 0:
                    buf.extend(chunk[:rem])
                    if len(chunk) > rem:
                        trunc_flag[0] = True
                else:
                    trunc_flag[0] = True
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_buf, out_trunc), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_buf, err_trunc), daemon=True)
    t_out.start()
    t_err.start()

    timed_out = False
    try:
        rc = proc.wait(timeout=max(1.0, float(timeout)))
    except subprocess.TimeoutExpired:
        timed_out = True
        if on_timeout is not None:
            try:
                on_timeout()
            except Exception:
                pass
        try:
            proc.kill()
        except Exception:
            pass
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
        rc = -9

    t_out.join(timeout=2.0)
    t_err.join(timeout=2.0)

    stdout_str = out_buf.decode("utf-8", errors="replace")
    stderr_str = err_buf.decode("utf-8", errors="replace")
    if out_trunc[0]:
        stdout_str += "\n...[TRUNCATED_AT_256KiB]"
    if err_trunc[0]:
        stderr_str += "\n...[TRUNCATED_AT_256KiB]"
    return rc, stdout_str, stderr_str, timed_out


def resolve_foundation_paths(
    *,
    foundation_dir: str | None = None,
    lean_bin: str | None = None,
    ro_mathlib: str | None = None,
    ro_harness: str | None = None,
    mathlib_arts_host: str | None = None,
    mathlib_arts_bwrap: str | None = None,
) -> dict[str, str]:
    """
    Single source of truth for resolving Lean 4.36.0 + Stripped Mathlib + Harness paths across
    `LemmariumRunner`, `tools.doctor`, and `verifier.lean_driver.create_default_lean436_registry`.

    Precedence:
      1. Explicit function arguments (`lean_bin`, `ro_mathlib`, `ro_harness`, `mathlib_arts_*`)
      2. Explicit per-path env vars (`LEMMARIUM_LEAN_BIN`, `LEMMARIUM_RO_MATHLIB`,
         `LEMMARIUM_RO_HARNESS`, `LEMMARIUM_MATHLIB_ARTS_HOST`, `LEMMARIUM_MATHLIB_ARTS_BWRAP`)
      3. Foundation root (`foundation_dir` arg -> `$LEMMARIUM_FOUNDATION_DIR` -> auto-discovered
         `/opt/lemmarium/foundation` -> `~/.local/share/lemmarium-runtime/foundation` ->
         `~/.lemmarium/foundation`)
      4. Legacy developer fallback (`~/lemmanet-m0-wsl`, `~/lemmanet-harness-build`,
         `~/.elan/toolchains/leanprover--lean4---v4.36.0/bin/lean`)
    """
    explicit_fdir = (foundation_dir or os.environ.get("LEMMARIUM_FOUNDATION_DIR", "")).strip()
    from_foundation = False
    if explicit_fdir:
        froot = os.path.expanduser(explicit_fdir)
        from_foundation = True
    else:
        froot = ""
        for cand in (
            "/opt/lemmarium/foundation",
            os.path.expanduser("~/.local/share/lemmarium-runtime/foundation"),
            os.path.expanduser("~/.lemmarium/foundation"),
        ):
            if os.path.isdir(cand):
                froot = cand
                from_foundation = True
                break
        if not froot:
            froot = os.path.expanduser("~/lemmanet-m0-wsl")

    default_ro_mathlib = os.path.join(froot, "ro_mathlib")
    default_ro_harness = (
        os.path.join(froot, "harness-build")
        if from_foundation
        else os.path.expanduser("~/lemmanet-harness-build")
    )
    default_arts_host = os.path.join(froot, "import_arts_host.json")
    default_arts_bwrap = os.path.join(froot, "import_arts_bwrap.json")

    env_lean = os.environ.get("LEMMARIUM_LEAN_BIN", "").strip()
    env_ro_mathlib = os.environ.get("LEMMARIUM_RO_MATHLIB", "").strip()
    env_ro_harness = os.environ.get("LEMMARIUM_RO_HARNESS", "").strip()
    env_arts_host = os.environ.get("LEMMARIUM_MATHLIB_ARTS_HOST", "").strip()
    env_arts_bwrap = os.environ.get("LEMMARIUM_MATHLIB_ARTS_BWRAP", "").strip()

    if lean_bin:
        resolved_lean = os.path.expanduser(lean_bin)
    elif env_lean:
        resolved_lean = os.path.expanduser(env_lean)
    else:
        resolved_lean = ""
        for cand in (
            "/opt/lemmarium/lean-v4.36.0/bin/lean",
            os.path.expanduser("~/.local/share/lemmarium-runtime/lean-v4.36.0/bin/lean"),
            os.path.expanduser("~/.elan/toolchains/leanprover--lean4---v4.36.0/bin/lean"),
        ):
            if os.path.isfile(cand):
                resolved_lean = cand
                break
        if not resolved_lean:
            resolved_lean = os.path.expanduser("~/.elan/toolchains/leanprover--lean4---v4.36.0/bin/lean")

    resolved_ro_mathlib = os.path.expanduser(ro_mathlib or env_ro_mathlib or default_ro_mathlib)
    resolved_ro_harness = os.path.expanduser(ro_harness or env_ro_harness or default_ro_harness)
    resolved_arts_host = os.path.expanduser(mathlib_arts_host or env_arts_host or default_arts_host)
    resolved_arts_bwrap = os.path.expanduser(mathlib_arts_bwrap or env_arts_bwrap or default_arts_bwrap)

    return {
        "foundation_root": os.path.expanduser(froot),
        "lean_bin": resolved_lean,
        "ro_mathlib": resolved_ro_mathlib,
        "ro_harness": resolved_ro_harness,
        "arts_host": resolved_arts_host,
        "arts_bwrap": resolved_arts_bwrap,
    }


class LemmariumRunner:
    def __init__(
        self,
        lean_bin: str | None = None,
        ro_mathlib: str | None = None,
        ro_harness: str | None = None,
        mathlib_arts_host: str | None = None,
        mathlib_arts_bwrap: str | None = None,
    ):
        paths = resolve_foundation_paths(
            lean_bin=lean_bin,
            ro_mathlib=ro_mathlib,
            ro_harness=ro_harness,
            mathlib_arts_host=mathlib_arts_host,
            mathlib_arts_bwrap=mathlib_arts_bwrap,
        )
        self.lean_bin = paths["lean_bin"]
        self.lean_real_root = os.path.realpath(os.path.dirname(os.path.dirname(self.lean_bin)))
        self.ro_mathlib = paths["ro_mathlib"]
        self.ro_harness = paths["ro_harness"]

        m_host_path = paths["arts_host"]
        m_bwrap_path = paths["arts_bwrap"]

        self.base_arts_host: dict = json.loads(Path(m_host_path).read_text(encoding="utf-8"))
        self.base_arts_bwrap: dict = json.loads(Path(m_bwrap_path).read_text(encoding="utf-8"))
        self.harness_arts_host: dict = json.loads(Path(self.ro_harness, "harness_arts_host.json").read_text(encoding="utf-8"))
        self.harness_arts_bwrap: dict = json.loads(Path(self.ro_harness, "harness_arts_bwrap.json").read_text(encoding="utf-8"))

        self.arts_host = dict(self.base_arts_host)
        self.arts_host.update(self.harness_arts_host)
        self.arts_bwrap = dict(self.base_arts_bwrap)
        self.arts_bwrap.update(self.harness_arts_bwrap)

    def _build_bwrap_cmd(
        self,
        workdir: str,
        lean_args: list[str],
        extra_ro_binds: list[tuple[str, str]] | None = None,
        extra_rw_binds: list[tuple[str, str]] | None = None,
        seccomp_fd: int | None = None,
    ) -> list[str]:
        ro_binds: list[tuple[str, str]] = [
            (self.ro_mathlib, "/ro_mathlib"),
            (self.ro_harness, "/ro_harness"),
        ]
        if extra_ro_binds:
            ro_binds.extend(extra_ro_binds)
        return build_bwrap_base_cmd(
            self.lean_real_root,
            workdir,
            ["/ro_toolchain/bin/lean", *lean_args],
            extra_ro_binds=ro_binds,
            extra_rw_binds=extra_rw_binds,
            seccomp_fd=seccomp_fd,
        )

    def _write_setup_and_args(
        self,
        workdir: str,
        mod_name: str,
        src_text: str,
        use_bwrap: bool = False,
        include_harness: bool = True,
        extra_arts: dict | None = None,
        extra_lean_args: list[str] | None = None,
        drv_dir: str | None = None,
        bwrap_drv_mount: str = "/ro_drv",
    ) -> list[str]:
        """Write `<stem>.lean` + `<stem>.setup.json` safely inside `drv_dir` (or `workdir`) and build `lean` CLI args."""
        target_dir = drv_dir if drv_dir is not None else workdir
        stem = _safe_mod_stem(mod_name)
        lp = _safe_work_path(target_dir, f"{stem}.lean")
        sp = _safe_work_path(target_dir, f"{stem}.setup.json")
        Path(lp).write_text(src_text, encoding="utf-8", newline="\n")
        if include_harness:
            base = self.arts_bwrap if use_bwrap else self.arts_host
        else:
            base = self.base_arts_bwrap if use_bwrap else self.base_arts_host
        arts = dict(base)
        if extra_arts:
            arts.update(extra_arts)
        Path(sp).write_text(
            json.dumps({"name": mod_name, "isModule": True, "importArts": arts, "dynlibs": [], "plugins": [], "options": {}}),
            encoding="utf-8",
        )
        if use_bwrap:
            mount_pfx = bwrap_drv_mount if drv_dir is not None else "/work"
            setup_arg = f"{mount_pfx}/{stem}.setup.json"
            root_arg = mount_pfx
            lean_file_arg = f"{mount_pfx}/{stem}.lean"
        else:
            setup_arg = sp
            root_arg = target_dir
            lean_file_arg = lp
        lean_args = [
            "-j", "1",
            f"--tstack={DEFAULT_LEAN_TSTACK_KIB}",
            "-DElab.async=false",
            f"-DmaxRecDepth={DEFAULT_MAX_REC_DEPTH}",
            f"--setup={setup_arg}",
            "-R", root_arg,
        ]
        if extra_lean_args:
            lean_args.extend(extra_lean_args)
        lean_args.append(lean_file_arg)
        return lean_args

    def _run_lean(
        self,
        workdir: str,
        lean_args: list[str],
        use_bwrap: bool = False,
        use_cgroup: bool = False,
        mem_max: str = "6G",
        tasks_max: str = "48",
        timeout: int = 120,
        extra_ro_binds: list[tuple[str, str]] | None = None,
        extra_rw_binds: list[tuple[str, str]] | None = None,
    ) -> dict[str, Any]:
        unit_name: str | None = None
        use_user_bus = False
        sd_prefix: list[str] = []
        if use_cgroup:
            sd_prefix, unit_name, use_user_bus = build_systemd_cgroup_prefix(
                mem_max=mem_max, tasks_max=tasks_max, unit_prefix="lmr-verif"
            )

        def _kill_scope() -> None:
            if unit_name:
                kcmd = ["systemctl"] + (["--user"] if use_user_bus else []) + ["kill", "--signal=SIGKILL", f"{unit_name}.scope"]
                subprocess.run(kcmd, capture_output=True)

        t0 = time.perf_counter()
        if use_bwrap:
            # SPEC-02 §2.2: `use_bwrap=True` unconditionally attaches the `lmr-seccomp-v1` syscall allowlist
            # via `--seccomp <FD>` (fail-closed on unsupported architectures; never silently omitted).
            with open_seccomp_bpf_fd() as seccomp_fd:
                cmd = sd_prefix + self._build_bwrap_cmd(
                    workdir,
                    lean_args,
                    extra_ro_binds=extra_ro_binds,
                    extra_rw_binds=extra_rw_binds,
                    seccomp_fd=seccomp_fd,
                )
                rc, stdout, stderr, timed_out = run_bounded_subprocess(
                    cmd,
                    cwd=workdir,
                    timeout=max(1, int(timeout)),
                    max_capture_bytes=MAX_CAPTURE_BYTES,
                    on_timeout=_kill_scope if unit_name else None,
                    pass_fds=(seccomp_fd,),
                )
        else:
            cmd = sd_prefix + [self.lean_bin, *lean_args]
            rc, stdout, stderr, timed_out = run_bounded_subprocess(
                cmd,
                cwd=workdir,
                timeout=max(1, int(timeout)),
                max_capture_bytes=MAX_CAPTURE_BYTES,
                on_timeout=_kill_scope if unit_name else None,
            )
        if timed_out:
            stdout, stderr = "", "WALL_CLOCK_KILLED"

        dt = round(time.perf_counter() - t0, 3)

        # P3D-07: Classify SIGKILL (`-9` / `137`) as `oom_killed` even without cgroup, PLUS explicit cgroup OOM check
        oom_killed = False
        if rc != 0 and not timed_out:
            if rc in (-9, 137):
                oom_killed = True
            elif unit_name:
                scmd = ["systemctl"] + (["--user"] if use_user_bus else []) + ["show", "-p", "Result", f"{unit_name}.scope"]
                sr = subprocess.run(scmd, capture_output=True, text=True)
                if "oom-kill" in sr.stdout:
                    oom_killed = True

        return {
            "rc": rc,
            "elapsed_sec": dt,
            "stdout": stdout,
            "stderr": stderr,
            "timed_out": timed_out,
            "oom_killed": oom_killed,
        }

    def verify_file(
        self,
        workdir: str,
        mod_name: str,
        src_text: str,
        profile: int = PROFILE_PROP_ONLY,
        emit_stub: bool = True,
        cid_hex: str = "",
        budget_raw: int = 0,
        own_exempt_cid: str = "",
        extra_arts: dict | None = None,
        mod_to_cid: dict | None = None,
        up_axioms: dict | None = None,
        driver_imports: list[str] | None = None,
        max_hb_cli: int | None = None,
        allow_goal_statement: bool = False,
        emit_ndjson: bool = False,
        use_bwrap: bool = False,
        use_cgroup: bool = False,
        mem_max: str = "6G",
        timeout: int = 120,
    ) -> dict[str, Any]:
        if not cid_hex:
            cid_hex = canon.sha256_hex(src_text.encode("utf-8"))

        # P3D-02: Validate module name strictly before touching workdir filesystem
        ok_mod, mod_reason = validate_module_name(mod_name, allow_internal=True)
        if not ok_mod:
            return {
                "rc": 0, "elapsed_sec": 0.0, "stdout": "", "stderr": "",
                "timed_out": False, "oom_killed": False,
                "result": _make_reject_verify_result(profile, 4, f"INVALID_MODULE_NAME: {mod_reason}"),
                "stub": None, "cid_hex": cid_hex, "ndjson_path": None, "trusted_axioms_path": None,
            }

        # P3D-06: Strictly validate every import line before splicing into `Drv_*.lean`
        try:
            if driver_imports is not None:
                validated_imps = [_validate_import_line(ln, allow_internal=True) for ln in driver_imports]
            else:
                validated_imps = extract_imports_header(src_text, allow_internal=False)
        except ValueError as exc:
            return {
                "rc": 0, "elapsed_sec": 0.0, "stdout": "", "stderr": "",
                "timed_out": False, "oom_killed": False,
                "result": _make_reject_verify_result(profile, 4, str(exc)),
                "stub": None, "cid_hex": cid_hex, "ndjson_path": None, "trusted_axioms_path": None,
            }

        safe_tag = f"v_{canon.sha256_hex(mod_name.encode('utf-8'))[:16]}"
        ondjson_dst = _safe_work_path(workdir, f"{safe_tag}.ndjson")
        ta_dst = _safe_work_path(workdir, f"{safe_tag}.ndjson.trusted_axioms.json")
        for stale in (ondjson_dst, ta_dst):
            if os.path.exists(stale):
                os.remove(stale)

        # R2D-01 / R3D-01 Layer 3: Isolate untrusted input in `--ro-bind` `/ro_in`, driver + setup in
        # `--ro-bind` `/ro_drv`, and verdict/stub/ndjson outputs in `/out` with a per-invocation 128-bit nonce.
        nonce = uuid.uuid4().hex
        with (
            tempfile.TemporaryDirectory(prefix="lmr_in_") as in_dir,
            tempfile.TemporaryDirectory(prefix="lmr_out_") as out_dir,
            tempfile.TemporaryDirectory(prefix="lmr_drv_") as drv_dir,
        ):
            upath = _safe_work_path(in_dir, f"{safe_tag}_in.lean")
            ojson = _safe_work_path(out_dir, f"{safe_tag}_{nonce}.json")
            ostub = _safe_work_path(out_dir, f"{safe_tag}_{nonce}_stub.lean")
            ondjson_tmp = _safe_work_path(out_dir, f"{safe_tag}_{nonce}.ndjson")
            ta_tmp = _safe_work_path(out_dir, f"{safe_tag}_{nonce}.ndjson.trusted_axioms.json")
            Path(upath).write_text(src_text, encoding="utf-8", newline="\n")

            w_in = f"/ro_in/{safe_tag}_in.lean" if use_bwrap else upath
            w_oj = f"/out/{safe_tag}_{nonce}.json" if use_bwrap else ojson
            w_os = f"/out/{safe_tag}_{nonce}_stub.lean" if use_bwrap else ostub
            w_nd = (f"/out/{safe_tag}_{nonce}.ndjson" if use_bwrap else ondjson_tmp) if emit_ndjson else ""

            imps = "\n".join(validated_imps)
            emit_lit = "true" if emit_stub else "false"
            goal_lit = "true" if allow_goal_statement else "false"
            drv = f"""module
{imps}
meta import Lemmarium.Harness

#eval Lemmarium.Harness.runVerifyFile
  {json.dumps(w_in)}
  {int(profile)}
  {emit_lit}
  {json.dumps(cid_hex)}
  {int(budget_raw)}
  {json.dumps(own_exempt_cid)}
  {json.dumps(json.dumps(mod_to_cid or {}))}
  {json.dumps(json.dumps(up_axioms or {}))}
  {json.dumps(w_oj)}
  {json.dumps(w_os)}
  {goal_lit}
  {json.dumps(w_nd)}
"""
            dname = f"Drv_{safe_tag}"
            effective_max_hb = max_hb_cli if max_hb_cli is not None else (budget_raw if budget_raw > 0 else None)
            extra_cli = [f"-DmaxHeartbeats={int(effective_max_hb)}"] if effective_max_hb is not None else None
            lean_args = self._write_setup_and_args(
                workdir, dname, drv, use_bwrap=use_bwrap, include_harness=True,
                extra_arts=extra_arts, extra_lean_args=extra_cli,
                drv_dir=drv_dir, bwrap_drv_mount="/ro_drv",
            )

            run = self._run_lean(
                workdir,
                lean_args,
                use_bwrap=use_bwrap,
                use_cgroup=use_cgroup,
                mem_max=mem_max,
                timeout=timeout,
                extra_ro_binds=[(in_dir, "/ro_in"), (drv_dir, "/ro_drv")] if use_bwrap else None,
                extra_rw_binds=[(out_dir, "/out")] if use_bwrap else None,
            )

            res = None
            stub = None
            nd_out: str | None = None
            ta_out: str | None = None
            if run["timed_out"] or run["oom_killed"]:
                res = _make_reject_verify_result(
                    profile, 6, "OOM_KILLED" if run["oom_killed"] else "WALL_CLOCK_KILLED"
                )
            elif run["rc"] == 0:
                if os.path.exists(ojson):
                    res = json.loads(Path(ojson).read_text(encoding="utf-8"))
                if os.path.exists(ostub):
                    stub = Path(ostub).read_text(encoding="utf-8")
                if emit_ndjson and os.path.exists(ondjson_tmp):
                    shutil.copy2(ondjson_tmp, ondjson_dst)
                    nd_out = ondjson_dst
                    if os.path.exists(ta_tmp):
                        shutil.copy2(ta_tmp, ta_dst)
                        ta_out = ta_dst

        run["result"] = res
        run["stub"] = stub
        run["cid_hex"] = cid_hex
        run["ndjson_path"] = nd_out
        run["trusted_axioms_path"] = ta_out
        return run

    def verify_goal_create(
        self,
        workdir: str,
        mod_name: str,
        src_text: str,
        profile: int = PROFILE_PROP_ONLY,
        cid_hex: str = "",
        budget_raw: int = 0,
        extra_arts: dict | None = None,
        mod_to_cid: dict | None = None,
        up_axioms: dict | None = None,
        max_hb_cli: int | None = None,
        use_bwrap: bool = False,
        use_cgroup: bool = False,
        timeout: int = 120,
    ) -> dict[str, Any]:
        return self.verify_file(
            workdir, mod_name, src_text,
            profile=profile, emit_stub=False, cid_hex=cid_hex, budget_raw=budget_raw,
            extra_arts=extra_arts, mod_to_cid=mod_to_cid, up_axioms=up_axioms,
            max_hb_cli=max_hb_cli, allow_goal_statement=True,
            use_bwrap=use_bwrap, use_cgroup=use_cgroup, timeout=timeout,
        )

    def compile_module(
        self,
        workdir: str,
        mod_name: str,
        src_text: str,
        extra_arts: dict | None = None,
        emit_olean: bool = True,
        use_bwrap: bool = False,
        use_cgroup: bool = False,
        mem_max: str = "6G",
        timeout: int = 60,
        max_hb_cli: int | None = None,
    ) -> dict[str, Any]:
        stem = _safe_mod_stem(mod_name)
        olean_host = _safe_work_path(workdir, f"{stem}.olean")
        extra_cli: list[str] = ["-DautoImplicit=false", "-DrelaxedAutoImplicit=false"]
        if max_hb_cli is not None:
            extra_cli.append(f"-DmaxHeartbeats={int(max_hb_cli)}")
        if emit_olean:
            extra_cli.extend(["-o", f"/work/{stem}.olean" if use_bwrap else olean_host])
        lean_args = self._write_setup_and_args(
            workdir, mod_name, src_text, use_bwrap=use_bwrap, include_harness=False,
            extra_arts=extra_arts, extra_lean_args=extra_cli,
        )
        run = self._run_lean(
            workdir, lean_args, use_bwrap=use_bwrap, use_cgroup=use_cgroup, mem_max=mem_max, timeout=timeout
        )
        art = None
        if emit_olean and run["rc"] == 0:
            pfx = "/work" if use_bwrap else workdir
            olean_files = [f"{pfx}/{stem}.olean", f"{pfx}/{stem}.olean.server"]
            if os.path.exists(_safe_work_path(workdir, f"{stem}.olean.private")):
                olean_files.append(f"{pfx}/{stem}.olean.private")
            art = {mod_name: [
                olean_files,
                [f"{pfx}/{stem}.ir.sig", f"{pfx}/{stem}.ir"],
            ]}
        run["art"] = art
        return run

    def check_goal_close(
        self,
        workdir: str,
        tag: str,
        goal_mod: str,
        sub_mod: str,
        target_decl: str,
        extra_arts: dict,
        up_axioms: dict | None = None,
        mod_to_cid: dict | None = None,
        use_bwrap: bool = False,
        use_cgroup: bool = False,
        mem_max: str = "6G",
        timeout: int = 60,
    ) -> dict[str, Any] | None:
        # P3D-01 / P3D-02: Strict validation before generating any driver code or writing files
        ok_td, td_reason = validate_target_decl(target_decl)
        if not ok_td:
            return {
                "schema_version": "harness-protocol-v1",
                "verdict_kind": 2,
                "reject_kind": 4,
                "goal_match": 0,
                "message": f"INVALID_TARGET_DECL: {td_reason}",
                "axioms": [],
            }
        ok_gm, gm_reason = validate_module_name(goal_mod, allow_internal=True)
        if not ok_gm:
            return {
                "schema_version": "harness-protocol-v1",
                "verdict_kind": 2,
                "reject_kind": 4,
                "goal_match": 0,
                "message": f"INVALID_GOAL_MOD: {gm_reason}",
                "axioms": [],
            }
        ok_sm, sm_reason = validate_module_name(sub_mod, allow_internal=True)
        if not ok_sm:
            return {
                "schema_version": "harness-protocol-v1",
                "verdict_kind": 2,
                "reject_kind": 4,
                "goal_match": 0,
                "message": f"INVALID_SUB_MOD: {sm_reason}",
                "axioms": [],
            }

        safe_tag = _safe_tag_slug(tag)
        nonce = uuid.uuid4().hex
        with (
            tempfile.TemporaryDirectory(prefix="lmr_out_") as out_dir,
            tempfile.TemporaryDirectory(prefix="lmr_drv_") as drv_dir,
        ):
            oj = _safe_work_path(out_dir, f"gc_{safe_tag}_{nonce}.json")
            w_oj = f"/out/gc_{safe_tag}_{nonce}.json" if use_bwrap else oj
            drv = f"""module
public import {goal_mod}
import all {sub_mod}
meta import Lemmarium.Harness
#eval Lemmarium.Harness.runGoalCloseCheck "GoalStatement" {json.dumps(sub_mod)} {json.dumps(target_decl)} {json.dumps(w_oj)} {json.dumps(json.dumps(up_axioms or {}))} {json.dumps(json.dumps(mod_to_cid or {}))}
"""
            lean_args = self._write_setup_and_args(
                workdir, f"DrvGC_{safe_tag}", drv, use_bwrap=use_bwrap, include_harness=True, extra_arts=extra_arts,
                drv_dir=drv_dir, bwrap_drv_mount="/ro_drv",
            )
            run = self._run_lean(
                workdir,
                lean_args,
                use_bwrap=use_bwrap,
                use_cgroup=use_cgroup,
                mem_max=mem_max,
                timeout=timeout,
                extra_ro_binds=[(drv_dir, "/ro_drv")] if use_bwrap else None,
                extra_rw_binds=[(out_dir, "/out")] if use_bwrap else None,
            )
            if run["timed_out"] or run["oom_killed"]:
                return {
                    "schema_version": "harness-protocol-v1",
                    "verdict_kind": 2,
                    "reject_kind": 6,
                    "goal_match": 0,
                    "message": "OOM_KILLED" if run["oom_killed"] else "WALL_CLOCK_KILLED",
                    "axioms": [],
                }
            if run["rc"] == 0 and os.path.exists(oj):
                return json.loads(Path(oj).read_text(encoding="utf-8"))
        return None

    def check_subgoal_balance(
        self,
        workdir: str,
        tag: str,
        raw_src: str,
        use_bwrap: bool = False,
        use_cgroup: bool = False,
        mem_max: str = "6G",
        timeout: int = 30,
    ) -> dict[str, Any] | None:
        safe_tag = _safe_tag_slug(tag)
        nonce = uuid.uuid4().hex
        with (
            tempfile.TemporaryDirectory(prefix="lmr_in_") as in_dir,
            tempfile.TemporaryDirectory(prefix="lmr_out_") as out_dir,
            tempfile.TemporaryDirectory(prefix="lmr_drv_") as drv_dir,
        ):
            up = _safe_work_path(in_dir, f"sgbal_{safe_tag}.lean")
            oj = _safe_work_path(out_dir, f"sgbal_{safe_tag}_{nonce}.json")
            Path(up).write_text(raw_src, encoding="utf-8", newline="\n")
            w_up = f"/ro_in/sgbal_{safe_tag}.lean" if use_bwrap else up
            w_oj = f"/out/sgbal_{safe_tag}_{nonce}.json" if use_bwrap else oj
            drv = f"""module
meta import Lemmarium.Harness
#eval Lemmarium.Harness.runCheckSubgoalBalance {json.dumps(w_up)} {json.dumps(w_oj)}
"""
            lean_args = self._write_setup_and_args(
                workdir, f"DrvBal_{safe_tag}", drv, use_bwrap=use_bwrap, include_harness=True,
                drv_dir=drv_dir, bwrap_drv_mount="/ro_drv",
            )
            run = self._run_lean(
                workdir,
                lean_args,
                use_bwrap=use_bwrap,
                use_cgroup=use_cgroup,
                mem_max=mem_max,
                timeout=timeout,
                extra_ro_binds=[(in_dir, "/ro_in"), (drv_dir, "/ro_drv")] if use_bwrap else None,
                extra_rw_binds=[(out_dir, "/out")] if use_bwrap else None,
            )
            if run["timed_out"] or run["oom_killed"]:
                return {
                    "schema_version": "harness-protocol-v1",
                    "verdict_kind": 2,
                    "reject_kind": 6,
                    "error": "OOM_KILLED" if run["oom_killed"] else "WALL_CLOCK_KILLED",
                }
            if run["rc"] == 0 and os.path.exists(oj):
                return json.loads(Path(oj).read_text(encoding="utf-8"))
        return None

    def check_bridge(
        self,
        workdir: str,
        tag: str,
        bridge_mod: str,
        num_subgoals: int,
        extra_arts: dict,
        up_axioms: dict | None = None,
        mod_to_cid: dict | None = None,
        use_bwrap: bool = False,
        use_cgroup: bool = False,
        mem_max: str = "6G",
        timeout: int = 60,
    ) -> dict[str, Any] | None:
        ok_bm, bm_reason = validate_module_name(bridge_mod, allow_internal=True)
        if not ok_bm:
            return {
                "schema_version": "harness-protocol-v1",
                "verdict_kind": 2,
                "reject_kind": 4,
                "message": f"INVALID_BRIDGE_MOD: {bm_reason}",
                "axioms": [],
            }
        if not isinstance(num_subgoals, int) or isinstance(num_subgoals, bool) or not (1 <= num_subgoals <= 64):
            return {
                "schema_version": "harness-protocol-v1",
                "verdict_kind": 2,
                "reject_kind": 4,
                "message": f"INVALID_NUM_SUBGOALS: {num_subgoals!r}",
                "axioms": [],
            }

        safe_tag = _safe_tag_slug(tag)
        nonce = uuid.uuid4().hex
        with (
            tempfile.TemporaryDirectory(prefix="lmr_out_") as out_dir,
            tempfile.TemporaryDirectory(prefix="lmr_drv_") as drv_dir,
        ):
            oj = _safe_work_path(out_dir, f"br_{safe_tag}_{nonce}.json")
            w_oj = f"/out/br_{safe_tag}_{nonce}.json" if use_bwrap else oj
            drv = f"""module
import all {bridge_mod}
meta import Lemmarium.Harness
#eval Lemmarium.Harness.runBridgeCheck {json.dumps(bridge_mod)} {int(num_subgoals)} {json.dumps(w_oj)} {json.dumps(json.dumps(up_axioms or {}))} {json.dumps(json.dumps(mod_to_cid or {}))}
"""
            lean_args = self._write_setup_and_args(
                workdir, f"DrvBr_{safe_tag}", drv, use_bwrap=use_bwrap, include_harness=True, extra_arts=extra_arts,
                drv_dir=drv_dir, bwrap_drv_mount="/ro_drv",
            )
            run = self._run_lean(
                workdir,
                lean_args,
                use_bwrap=use_bwrap,
                use_cgroup=use_cgroup,
                mem_max=mem_max,
                timeout=timeout,
                extra_ro_binds=[(drv_dir, "/ro_drv")] if use_bwrap else None,
                extra_rw_binds=[(out_dir, "/out")] if use_bwrap else None,
            )
            if run["timed_out"] or run["oom_killed"]:
                return {
                    "schema_version": "harness-protocol-v1",
                    "verdict_kind": 2,
                    "reject_kind": 6,
                    "message": "OOM_KILLED" if run["oom_killed"] else "WALL_CLOCK_KILLED",
                    "axioms": [],
                }
            if run["rc"] == 0 and os.path.exists(oj):
                return json.loads(Path(oj).read_text(encoding="utf-8"))
        return None

    def verify_e2e_with_self_recompile(
        self,
        workdir: str,
        mod_name: str,
        raw_src: str,
        profile: int = PROFILE_PROP_ONLY,
        driver_imports: list[str] | None = None,
        canonicalize_input: bool = True,
        run_prescreen: bool = False,
        use_bwrap: bool = False,
    ) -> dict[str, Any]:
        src = canon.canonicalize_lean_source(raw_src) if canonicalize_input else raw_src
        if run_prescreen:
            ok_ps, reason_ps, ms_ps = ps.static_prescreen(src)
            if not ok_ps:
                return {"prescreen_ok": False, "prescreen_reason": reason_ps, "prescreen_ms": ms_ps}
        r1 = self.verify_file(
            workdir, mod_name, src, profile=profile, emit_stub=True,
            driver_imports=driver_imports, use_bwrap=use_bwrap,
        )
        res1 = r1["result"]
        stub = r1["stub"]
        cid = r1["cid_hex"]
        if not res1 or res1["verdict_kind"] != 1 or not stub:
            return {
                "cid": cid, "source": src, "orig_sec": r1["elapsed_sec"],
                "orig_verdict": res1["verdict_kind"] if res1 else -1,
                "orig_reject": res1["reject_kind"] if res1 else -1,
                "orig_error": res1["error"] if res1 else (r1["stdout"] + r1["stderr"]),
                "stub": stub, "rech_verdict": None, "decls_eq": False, "pe_iface_eq": False,
                "res1": res1, "res2": None,
            }
        r2 = self.verify_file(
            workdir, f"{mod_name}_Rech", stub, profile=profile, emit_stub=False,
            cid_hex=cid, own_exempt_cid=cid, use_bwrap=use_bwrap,
        )
        res2 = r2["result"]
        d1 = [(x["name"], x["kind"], x["pe_type_hash"]) for x in res1["exported_decls"]]
        d2 = [(x["name"], x["kind"], x["pe_type_hash"]) for x in (res2["exported_decls"] if res2 else [])]
        return {
            "cid": cid, "source": src, "orig_sec": r1["elapsed_sec"], "rech_sec": r2["elapsed_sec"],
            "orig_verdict": res1["verdict_kind"],
            "orig_reject": res1["reject_kind"],
            "orig_error": res1["error"],
            "rech_verdict": res2["verdict_kind"] if res2 else -1,
            "rech_reject": res2["reject_kind"] if res2 else -1,
            "rech_error": res2["error"] if res2 else (r2["stdout"] + r2["stderr"]),
            "decls_eq": d1 == d2,
            "pe_iface_eq": (res1["pe_iface_hash"] == res2["pe_iface_hash"]) if res2 else False,
            "stub_bytes": res1["stub_bytes"],
            "stub_sha256": res1["stub_sha256"],
            "stub": stub,
            "verdict_hash": compute_verdict_hash(res1, cid),
            "res1": res1, "res2": res2,
        }
