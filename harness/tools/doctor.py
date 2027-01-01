#!/usr/bin/env python3
"""
SPEC-02 §2.2 & Operator Readiness Doctor for `lemmarium-harness`.

Verifies the full validator sandbox stack on Linux `x86_64` (native or WSL2):
  1. Host OS/arch (`x86_64-unknown-linux-gnu` certified fail-closed check)
  2. `RLIMIT_STACK` ceiling (`>= 512 MiB` or `unlimited`)
  3. `bwrap` binary & unprivileged userns execution
  4. `lmr-seccomp-v1` kernel `CONFIG_SECCOMP_FILTER` & live syscall allowlist probe
  5. `cgroup v2` + `systemd-run [--user] --scope` (`MemoryMax=6G`, `MemorySwapMax=0`, `TasksMax=48`, `OOMPolicy=kill`)
  6. Lean 4.36.0 toolchain version match (`lean-toolchain`)
  7. Stripped Mathlib store (`ro_mathlib` + `import_arts_{host,bwrap}.json` + zero `.olean.private` + optional manifest)
  8. `Lemmarium.Harness` compiled `.olean` integrity (`harness_manifest.json` SHA-256 vs source tree)
  9. End-to-end live Lean 4.36.0 verification smoke test inside `bwrap + seccomp + cgroup v2`
 10. Optional `--bench`: real Lean 4.36.0 single-core calibration benchmark measuring wall-clock `ms/CU`
     against the `SPEC-02 §2.2` `2,041 ms/CU` (`<= 8.0 s` anchor) guideline!

Emits a single JSON report to stdout (consumed by `lemmarium-node doctor` or operators directly).
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools import canonicalize as canon
from tools.build_harness import MODULES_TOPO
from tools.install_foundation import (
    verify_foundation_manifest_fast,
    verify_installed_foundation,
)
from tools.sandbox_runner import (
    DEFAULT_LEAN_TSTACK_KIB,
    DEFAULT_MAX_REC_DEPTH,
    DEFAULT_RUST_MIN_STACK_BYTES,
    DEFAULT_STACK_LIMIT_BYTES,
    PROFILE_PROP_ONLY,
    LemmariumRunner,
    build_bwrap_base_cmd,
    build_systemd_cgroup_prefix,
    resolve_foundation_paths,
    run_bounded_subprocess,
)
from tools.seccomp_profile import SeccompUnsupportedArchError, open_seccomp_bpf_fd
from verifier.lean_driver import create_default_lean436_registry

try:
    import resource as _resource
except ImportError:  # pragma: no cover - Windows host
    _resource = None  # type: ignore[assignment]


# Single-core calibration workload combining Mathlib algebraic normalization (`ring`)
# with Lean kernel evaluation (`decide +kernel`) to measure realistic ms/CU throughput.
BENCH_WORKLOAD_SRC = """module
public import Mathlib.Tactic.Ring
namespace U_0000000000000000

private def fibMod : Nat -> Nat -> Nat -> Nat
  | 0, a, _ => a
  | k + 1, a, b => fibMod k b ((a + b) % 1000000007)

private def sumMod : Nat -> Nat -> Nat
  | 0, acc => acc
  | k + 1, acc => sumMod k ((acc + fibMod (k % 97) 0 1) % 1000000007)

public theorem bench_poly_4 (a b c d : Int) :
    (a + b + c + d) ^ 4 =
      a ^ 4 + b ^ 4 + c ^ 4 + d ^ 4 +
      4 * (a ^ 3 * (b + c + d) + b ^ 3 * (a + c + d) + c ^ 3 * (a + b + d) + d ^ 3 * (a + b + c)) +
      6 * (a ^ 2 * b ^ 2 + a ^ 2 * c ^ 2 + a ^ 2 * d ^ 2 + b ^ 2 * c ^ 2 + b ^ 2 * d ^ 2 + c ^ 2 * d ^ 2) +
      12 * (a ^ 2 * b * c + a ^ 2 * b * d + a ^ 2 * c * d +
            b ^ 2 * a * c + b ^ 2 * a * d + b ^ 2 * c * d +
            c ^ 2 * a * b + c ^ 2 * a * d + c ^ 2 * b * d +
            d ^ 2 * a * b + d ^ 2 * a * c + d ^ 2 * b * c) +
      24 * a * b * c * d := by
  ring

public theorem bench_poly_5 (x y z : Int) :
    (x + y - z) ^ 5 =
      x ^ 5 + 5 * x ^ 4 * y - 5 * x ^ 4 * z + 10 * x ^ 3 * y ^ 2 - 20 * x ^ 3 * y * z +
      10 * x ^ 3 * z ^ 2 + 10 * x ^ 2 * y ^ 3 - 30 * x ^ 2 * y ^ 2 * z + 30 * x ^ 2 * y * z ^ 2 -
      10 * x ^ 2 * z ^ 3 + 5 * x * y ^ 4 - 20 * x * y ^ 3 * z + 30 * x * y ^ 2 * z ^ 2 -
      20 * x * y * z ^ 3 + 5 * x * z ^ 4 + y ^ 5 - 5 * y ^ 4 * z + 10 * y ^ 3 * z ^ 2 -
      10 * y ^ 2 * z ^ 3 + 5 * y * z ^ 4 - z ^ 5 := by
  ring

public theorem bench_poly_6 (u v w : Int) :
    (u + v + w) ^ 6 =
      u ^ 6 + 6 * u ^ 5 * v + 6 * u ^ 5 * w + 15 * u ^ 4 * v ^ 2 + 30 * u ^ 4 * v * w +
      15 * u ^ 4 * w ^ 2 + 20 * u ^ 3 * v ^ 3 + 60 * u ^ 3 * v ^ 2 * w + 60 * u ^ 3 * v * w ^ 2 +
      20 * u ^ 3 * w ^ 3 + 15 * u ^ 2 * v ^ 4 + 60 * u ^ 2 * v ^ 3 * w + 90 * u ^ 2 * v ^ 2 * w ^ 2 +
      60 * u ^ 2 * v * w ^ 3 + 15 * u ^ 2 * w ^ 4 + 6 * u * v ^ 5 + 30 * u * v ^ 4 * w +
      60 * u * v ^ 3 * w ^ 2 + 60 * u * v ^ 2 * w ^ 3 + 30 * u * v * w ^ 4 + 6 * u * w ^ 5 +
      v ^ 6 + 6 * v ^ 5 * w + 15 * v ^ 4 * w ^ 2 + 20 * v ^ 3 * w ^ 3 + 15 * v ^ 2 * w ^ 4 +
      6 * v * w ^ 5 + w ^ 6 := by
  ring

public theorem bench_kernel_compute : True := by
  have _ : sumMod 800 0 = sumMod 800 0 := by decide +kernel
  have _ : fibMod 2000 0 1 = fibMod 2000 0 1 := by decide +kernel
  exact trivial

end U_0000000000000000
"""


def _item(
    name: str,
    status: str,
    detail: str,
    *,
    fatal: bool = True,
    remediation: str = "",
    metrics: dict[str, Any] | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "name": name,
        "status": status,  # "OK" | "WARN" | "FAIL" | "SKIP"
        "fatal": fatal,
        "detail": detail,
    }
    if remediation:
        out["remediation"] = remediation
    if metrics:
        out["metrics"] = metrics
    return out


def _resolve_paths(foundation_dir: str | None, lean_bin: str | None) -> dict[str, str]:
    return resolve_foundation_paths(foundation_dir=foundation_dir, lean_bin=lean_bin)


def run_doctor(
    *,
    network: str = "devnet",
    require_bwrap: bool = True,
    require_cgroup: bool = True,
    foundation_dir: str | None = None,
    lean_bin: str | None = None,
    run_bench: bool = False,
    skip_smoke: bool = False,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    is_prod = network in ("mainnet", "testnet")
    sys_name = platform.system()
    machine = platform.machine().lower()
    is_linux_x86_64 = (sys_name == "Linux" and machine in ("x86_64", "amd64"))

    # 1. Architecture & OS check (SPEC-02 §2.2 / §2.2.1)
    if is_linux_x86_64:
        checks.append(_item("platform_arch", "OK", f"Linux {machine} (certified x86_64-unknown-linux-gnu)"))
    else:
        checks.append(
            _item(
                "platform_arch",
                "FAIL" if (is_prod or require_bwrap) else "WARN",
                f"{sys_name} {machine} (production validator requires x86_64 Linux; on Windows run inside WSL2 Ubuntu x86_64)",
                fatal=(is_prod or require_bwrap),
                remediation="Run lemmarium-node on native x86_64 Linux (Ubuntu 22.04/24.04, Debian 12/13) or WSL2 x86_64 Linux.",
            )
        )

    # 2. RLIMIT_STACK check (512 MiB target)
    if _resource is not None and os.name == "posix":
        soft, hard = _resource.getrlimit(_resource.RLIMIT_STACK)
        hard_ok = (hard == _resource.RLIM_INFINITY or hard >= DEFAULT_STACK_LIMIT_BYTES)
        if hard_ok:
            hard_label = "unlimited" if hard == _resource.RLIM_INFINITY else f"{hard // (1024 * 1024)} MiB"
            checks.append(
                _item(
                    "rlimit_stack",
                    "OK",
                    f"soft={soft // (1024 * 1024)} MiB, hard={hard_label} (sandbox raises to 512 MiB lazily)",
                    metrics={"soft_bytes": soft, "hard_bytes": hard},
                )
            )
        else:
            checks.append(
                _item(
                    "rlimit_stack",
                    "FAIL",
                    f"RLIMIT_STACK hard limit is {hard // (1024 * 1024)} MiB < 512 MiB required for --tstack={DEFAULT_LEAN_TSTACK_KIB}",
                    fatal=True,
                    remediation="Set `LimitSTACK=536870912` in systemd unit or raise stack hard limit in /etc/security/limits.conf.",
                )
            )
    else:
        checks.append(_item("rlimit_stack", "SKIP", "POSIX RLIMIT_STACK unavailable on this OS", fatal=False))

    # 3. bwrap & seccomp-bpf probe
    bwrap_path = shutil.which("bwrap")
    bwrap_ok = False
    if not is_linux_x86_64:
        checks.append(_item("bwrap_seccomp", "SKIP", "Linux x86_64 required for bwrap + lmr-seccomp-v1", fatal=False))
    elif not bwrap_path:
        checks.append(
            _item(
                "bwrap_seccomp",
                "FAIL" if (is_prod or require_bwrap) else "WARN",
                "bubblewrap (`bwrap`) not found in PATH",
                fatal=(is_prod or require_bwrap),
                remediation="Install bubblewrap: `sudo apt-get update && sudo apt-get install -y bubblewrap`",
            )
        )
    else:
        try:
            with tempfile.TemporaryDirectory(prefix="lmr_doc_bw_") as td, open_seccomp_bpf_fd() as sfd:
                probe_py = (
                    "import ctypes, errno, json, os, resource\n"
                    "ss, _ = resource.getrlimit(resource.RLIMIT_STACK)\n"
                    "cs, _ = resource.getrlimit(resource.RLIMIT_CORE)\n"
                    "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n"
                    "ctypes.set_errno(0)\n"
                    "r_sock = libc.syscall(41, 2, 1, 0)\n"
                    "e_sock = errno.errorcode.get(ctypes.get_errno(), str(ctypes.get_errno()))\n"
                    "print(json.dumps({'stack_soft': ss, 'core_soft': cs, 'socket_rc': r_sock, 'socket_errno': e_sock, 'rust_min_stack': os.environ.get('RUST_MIN_STACK')}))\n"
                )
                cmd = build_bwrap_base_cmd(
                    "/usr",
                    td,
                    [sys.executable, "-c", probe_py],
                    seccomp_fd=sfd,
                    extra_env={"RUST_MIN_STACK": str(DEFAULT_RUST_MIN_STACK_BYTES)},
                )
                rc, out, err, timed_out = run_bounded_subprocess(cmd, cwd=td, timeout=15, pass_fds=(sfd,))
            if rc == 0 and not timed_out and out.strip().startswith("{"):
                pdata = json.loads(out.strip())
                seccomp_blocked = (pdata.get("socket_rc") != 0 and pdata.get("socket_errno") == "EPERM")
                stack_ok = int(pdata.get("stack_soft", 0)) >= DEFAULT_STACK_LIMIT_BYTES
                core_ok = pdata.get("core_soft") == 0
                if seccomp_blocked and stack_ok and core_ok:
                    bwrap_ok = True
                    checks.append(
                        _item(
                            "bwrap_seccomp",
                            "OK",
                            f"bwrap={bwrap_path} + lmr-seccomp-v1 active (socket->EPERM, stack=512MiB, core=0, RUST_MIN_STACK=128MiB)",
                            metrics=pdata,
                        )
                    )
                else:
                    checks.append(
                        _item(
                            "bwrap_seccomp",
                            "FAIL",
                            f"bwrap probe assertions failed: {pdata}",
                            fatal=(is_prod or require_bwrap),
                        )
                    )
            else:
                checks.append(
                    _item(
                        "bwrap_seccomp",
                        "FAIL" if (is_prod or require_bwrap) else "WARN",
                        f"bwrap execution failed (rc={rc}, timed_out={timed_out}): {err.strip()[:220]}",
                        fatal=(is_prod or require_bwrap),
                        remediation="Check Ubuntu 24.04 AppArmor unprivileged userns policy (`kernel.apparmor_restrict_unprivileged_userns=0` or bwrap AppArmor profile).",
                    )
                )
        except SeccompUnsupportedArchError as exc:
            checks.append(_item("bwrap_seccomp", "FAIL", str(exc), fatal=True))
        except Exception as exc:
            checks.append(_item("bwrap_seccomp", "FAIL", f"bwrap/seccomp probe exception: {exc}", fatal=(is_prod or require_bwrap)))

    # 4. cgroup v2 & systemd-run --scope probe
    cgroup_ok = False
    if not is_linux_x86_64:
        checks.append(_item("cgroup_v2", "SKIP", "Linux required for cgroup v2", fatal=False))
    else:
        cg2_present = Path("/sys/fs/cgroup/cgroup.controllers").is_file()
        srun_path = shutil.which("systemd-run")
        if not cg2_present or not srun_path:
            checks.append(
                _item(
                    "cgroup_v2",
                    "FAIL" if (is_prod or require_cgroup) else "WARN",
                    f"cgroup2fs={cg2_present}, systemd-run={bool(srun_path)}",
                    fatal=(is_prod or require_cgroup),
                    remediation="Enable systemd + cgroup v2 (on WSL2 set `[boot]\\nsystemd=true` in `/etc/wsl.conf` and run `wsl --shutdown`).",
                )
            )
        else:
            sd_prefix, unit_name, use_user = build_systemd_cgroup_prefix(
                mem_max="6G", tasks_max="48", unit_prefix="lmr-doc"
            )
            rc, out, err, timed_out = run_bounded_subprocess(
                sd_prefix + ["/bin/true"], timeout=15
            )
            if rc == 0 and not timed_out:
                cgroup_ok = True
                bus = "user-bus" if use_user else "system-bus"
                checks.append(
                    _item(
                        "cgroup_v2",
                        "OK",
                        f"systemd-run ({bus}) --scope active (MemoryMax=6G, MemorySwapMax=0, TasksMax=48, OOMPolicy=kill)",
                    )
                )
            else:
                checks.append(
                    _item(
                        "cgroup_v2",
                        "FAIL" if (is_prod or require_cgroup) else "WARN",
                        f"systemd-run --scope failed (rc={rc}): {err.strip()[:220]}",
                        fatal=(is_prod or require_cgroup),
                        remediation="Verify `loginctl enable-linger $USER` (for non-root user bus) or systemd user session (`XDG_RUNTIME_DIR=/run/user/$(id -u)`).",
                    )
                )

    # 5. Paths, Lean 4.36.0 toolchain, Stripped Mathlib & Harness .olean integrity
    paths = _resolve_paths(foundation_dir, lean_bin)
    expected_tc = (REPO_ROOT / "lean-toolchain").read_text(encoding="utf-8").strip() if (REPO_ROOT / "lean-toolchain").is_file() else "leanprover/lean4:v4.36.0"
    expected_ver = expected_tc.split(":v")[-1] if ":v" in expected_tc else "4.36.0"

    lean_ok = False
    lean_exe = Path(paths["lean_bin"])
    if not lean_exe.is_file():
        checks.append(
            _item(
                "lean_toolchain",
                "FAIL",
                f"Lean binary not found: {lean_exe}",
                fatal=True,
                remediation=f"Install elan & toolchain: `elan toolchain install {expected_tc}` (or set LEMMARIUM_LEAN_BIN).",
            )
        )
    else:
        proc = subprocess.run([str(lean_exe), "--version"], capture_output=True, text=True, timeout=15)
        ver_line = (proc.stdout or proc.stderr or "").strip().splitlines()[0] if (proc.stdout or proc.stderr) else ""
        if proc.returncode == 0 and expected_ver in ver_line:
            lean_ok = True
            checks.append(_item("lean_toolchain", "OK", f"{ver_line} ({lean_exe})"))
        else:
            checks.append(
                _item(
                    "lean_toolchain",
                    "FAIL",
                    f"Lean version mismatch: got {ver_line!r}, expected {expected_ver!r}",
                    fatal=True,
                    remediation=f"Install exact toolchain `{expected_tc}` and point LEMMARIUM_LEAN_BIN to it.",
                )
            )

    # 6. Stripped Mathlib store check (zero `.olean.private`, valid JSON art maps, optional manifest)
    mathlib_ok = False
    ro_mathlib = Path(paths["ro_mathlib"])
    arts_host_p = Path(paths["arts_host"])
    arts_bwrap_p = Path(paths["arts_bwrap"])
    if not ro_mathlib.is_dir() or not arts_host_p.is_file() or not arts_bwrap_p.is_file():
        checks.append(
            _item(
                "stripped_mathlib",
                "FAIL",
                f"Missing Stripped Mathlib store: ro_mathlib={ro_mathlib.is_dir()} arts_host={arts_host_p.is_file()} arts_bwrap={arts_bwrap_p.is_file()}",
                fatal=True,
                remediation="Install the official foundation pack via `python3 tools/install_foundation.py ...` or set LEMMARIUM_FOUNDATION_DIR.",
            )
        )
    else:
        # Fast sample check for forbidden `.olean.private` + JSON parse check
        priv_found = next(ro_mathlib.rglob("*.olean.private"), None)
        if priv_found is not None:
            checks.append(
                _item(
                    "stripped_mathlib",
                    "FAIL",
                    f"SECURITY VIOLATION: found forbidden `.olean.private` inside ro_mathlib ({priv_found})",
                    fatal=True,
                    remediation="Reinstall clean Stripped Mathlib built by `tools/build_stripped_mathlib.py`.",
                )
            )
        else:
            ah = json.loads(arts_host_p.read_text(encoding="utf-8"))
            ab = json.loads(arts_bwrap_p.read_text(encoding="utf-8"))
            manifest_info = ""
            manifest_err: str | None = None
            fman = Path(paths["foundation_root"]) / "foundation-manifest.json"
            if fman.is_file():
                try:
                    mres = verify_foundation_manifest_fast(Path(paths["foundation_root"]))
                    if run_bench:
                        mres = verify_installed_foundation(
                            Path(paths["foundation_root"]),
                            expected_manifest_sha256=mres["mathlib_manifest_sha256"],
                        )
                        manifest_info = (
                            f", manifest_sha256={mres['mathlib_manifest_sha256'][:16]}... "
                            f"(full {mres['file_count']}-file Merkle verified)"
                        )
                    else:
                        manifest_info = (
                            f", manifest_sha256={mres['mathlib_manifest_sha256'][:16]}... "
                            "(pinned manifest verified)"
                        )
                except Exception as exc:
                    manifest_err = str(exc)
            if manifest_err is not None:
                checks.append(
                    _item(
                        "stripped_mathlib",
                        "FAIL",
                        f"SECURITY VIOLATION: foundation-manifest.json integrity check failed: {manifest_err}",
                        fatal=True,
                        remediation="Reinstall verified Stripped Mathlib foundation pack via `tools/install_foundation.py`.",
                    )
                )
            elif len(ah) > 1000 and len(ah) == len(ab):
                mathlib_ok = True
                checks.append(
                    _item(
                        "stripped_mathlib",
                        "OK",
                        f"{len(ah)} stripped modules (0 .olean.private) at {ro_mathlib}{manifest_info}",
                        metrics={"module_count": len(ah), "ro_mathlib": str(ro_mathlib)},
                    )
                )
            else:
                checks.append(
                    _item(
                        "stripped_mathlib",
                        "FAIL",
                        f"Incomplete Stripped Mathlib import maps: host={len(ah)}, bwrap={len(ab)}",
                        fatal=True,
                        remediation="Reinstall Stripped Mathlib foundation pack.",
                    )
                )

    # 7. Harness compiled `.olean` integrity check (`harness_manifest.json` vs live `Lemmarium/*.lean` SHA-256!)
    harness_ok = False
    ro_harness = Path(paths["ro_harness"])
    h_manifest_p = ro_harness / "harness_manifest.json"
    if not h_manifest_p.is_file():
        checks.append(
            _item(
                "harness_oleans",
                "FAIL",
                f"Missing compiled harness manifest: {h_manifest_p}",
                fatal=True,
                remediation=f"Build harness modules: `python3 {REPO_ROOT / 'tools/build_harness.py'} --build-dir {ro_harness}`",
            )
        )
    else:
        hm = json.loads(h_manifest_p.read_text(encoding="utf-8"))
        mods = hm.get("modules", {})
        stale: list[str] = []
        missing_ol: list[str] = []
        for mod in MODULES_TOPO:
            short = mod.split(".")[-1]
            src_f = REPO_ROOT / "Lemmarium" / f"{short}.lean"
            ol_f = ro_harness / "Lemmarium" / f"{short}.olean"
            if not ol_f.is_file() or mod not in mods:
                missing_ol.append(mod)
                continue
            if src_f.is_file() and canon.sha256_file(src_f) != mods[mod].get("src_sha256"):
                stale.append(mod)
            elif canon.sha256_file(ol_f) != mods[mod].get("olean_sha256"):
                stale.append(f"{mod}(olean_hash_mismatch)")
        if not missing_ol and not stale:
            harness_ok = True
            checks.append(
                _item(
                    "harness_oleans",
                    "OK",
                    f"8/8 Lemmarium.*.olean verified SHA-256 against source tree ({ro_harness})",
                )
            )
        else:
            checks.append(
                _item(
                    "harness_oleans",
                    "FAIL",
                    f"Harness .olean mismatch: missing={missing_ol}, stale={stale}",
                    fatal=True,
                    remediation=f"Rebuild harness modules: `python3 {REPO_ROOT / 'tools/build_harness.py'} --build-dir {ro_harness}`",
                )
            )

    # 8. Live E2E sandbox smoke test (verifies actual Lean 4.36.0 proof + Stub + KernelGate!)
    smoke_ok = False
    if skip_smoke:
        checks.append(_item("lean_sandbox_smoke", "SKIP", "Skipped by --skip-smoke", fatal=False))
    elif lean_ok and mathlib_ok and harness_ok:
        use_bw = require_bwrap and bwrap_ok
        use_cg = require_cgroup and cgroup_ok
        try:
            # Exercise the exact Layer-2 `FoundationRegistry` + `Lean436SetupJsonDriver` path
            # used by `verifier.cli` during live committee verification so `doctor` and committee
            # path resolution can never diverge.
            reg = create_default_lean436_registry(
                foundation_dir=foundation_dir,
                lean_bin=lean_bin,
            )
            fcfg, driver = reg.resolve("mathlib-v4.36.0")
            runner = driver._runner_for(fcfg)
            smoke_src = canon.canonicalize_lean_source(
                "module\nnamespace U_0000000000000000\n"
                "private def addOne : Nat -> Nat | 0 => 0 | n + 1 => addOne n + 1\n"
                "public theorem doctor_smoke : 2 + 2 = 4 := by\n"
                "  have _ : addOne 1000 = 1000 := rfl\n"
                "  rfl\nend U_0000000000000000\n"
            )
            with tempfile.TemporaryDirectory(prefix="lmr_doc_smoke_") as td:
                t0 = time.perf_counter()
                res = runner.verify_file(
                    td,
                    "U_0000000000000000.DoctorSmoke",
                    smoke_src,
                    profile=PROFILE_PROP_ONLY,
                    emit_stub=True,
                    budget_raw=40_000_000,
                    use_bwrap=use_bw,
                    use_cgroup=use_cg,
                    timeout=60,
                )
                dt = round(time.perf_counter() - t0, 2)
            ver = res.get("result") or {}
            if res["rc"] == 0 and ver.get("verdict_kind") == 1 and res.get("stub"):
                smoke_ok = True
                checks.append(
                    _item(
                        "lean_sandbox_smoke",
                        "OK",
                        f"Live Lean 4.36.0 verify PASS in {dt:.2f}s (bwrap={use_bw}, cgroup={use_cg}, maxRecDepth={DEFAULT_MAX_REC_DEPTH}, hb={ver.get('heartbeats_raw')})",
                        metrics={"wall_sec": dt, "heartbeats_raw": ver.get("heartbeats_raw")},
                    )
                )
            else:
                checks.append(
                    _item(
                        "lean_sandbox_smoke",
                        "FAIL",
                        f"Live Lean verify failed: rc={res['rc']} vk={ver.get('verdict_kind')} err={str(ver.get('error') or res.get('stderr'))[:200]}",
                        fatal=True,
                    )
                )
        except Exception as exc:
            checks.append(_item("lean_sandbox_smoke", "FAIL", f"Live Lean smoke exception: {exc}", fatal=True))
    else:
        checks.append(_item("lean_sandbox_smoke", "SKIP", "Skipped because Lean / Mathlib / Harness checks failed", fatal=False))

    # 9. Optional single-core S7+S9 calibration benchmark
    bench_report: dict[str, Any] | None = None
    if run_bench and smoke_ok:
        use_bw = require_bwrap and bwrap_ok
        use_cg = require_cgroup and cgroup_ok
        runner = LemmariumRunner(
            lean_bin=paths["lean_bin"],
            ro_mathlib=paths["ro_mathlib"],
            ro_harness=paths["ro_harness"],
            mathlib_arts_host=paths["arts_host"],
            mathlib_arts_bwrap=paths["arts_bwrap"],
        )
        bench_src = canon.canonicalize_lean_source(BENCH_WORKLOAD_SRC)
        with tempfile.TemporaryDirectory(prefix="lmr_doc_bench_") as td:
            t0 = time.perf_counter()
            bres = runner.verify_file(
                td,
                "U_0000000000000000.DoctorBench",
                bench_src,
                profile=PROFILE_PROP_ONLY,
                emit_stub=True,
                budget_raw=200_000_000,
                use_bwrap=use_bw,
                use_cgroup=use_cg,
                timeout=120,
            )
            dt = time.perf_counter() - t0
        bver = bres.get("result") or {}
        hb = int(bver.get("heartbeats_raw") or 0)
        cu = hb / 20_000_000.0
        ms_per_cu = (dt * 1000.0 / cu) if cu > 0.01 else 0.0
        passed = bres["rc"] == 0 and bver.get("verdict_kind") == 1
        # SPEC-02 baseline: 2_041 ms/CU (20% slack -> 2_449 ms/CU hard kill)
        if not passed:
            grade = "FAIL"
            detail = (
                f"Benchmark failed to PASS (rc={bres['rc']}, vk={bver.get('verdict_kind')}, "
                f"err={str(bver.get('error') or bres.get('stderr'))[:180]})"
            )
        else:
            grade = "OK" if ms_per_cu <= 2450.0 else "WARN"
            detail = (
                f"PASS wall={dt:.2f}s | {cu:.2f} CU | effective={ms_per_cu:.0f} ms/CU "
                "(SPEC-02 baseline 2041 ms/CU, hard cutoff 2449 ms/CU)"
            )
        bench_report = {
            "passed": passed,
            "wall_sec": round(dt, 3),
            "heartbeats_raw": hb,
            "cu_used": round(cu, 3),
            "effective_ms_per_cu": round(ms_per_cu, 1),
            "spec02_target_ms_per_cu": 2041,
            "spec02_hard_cutoff_ms_per_cu": 2449,
        }
        checks.append(
            _item(
                "single_core_bench",
                grade,
                detail,
                fatal=not passed,
                metrics=bench_report,
            )
        )

    fatal_failed = [c["name"] for c in checks if c["status"] == "FAIL" and c["fatal"]]
    return {
        "schema_version": "doctor-v1",
        "network": network,
        "ok": len(fatal_failed) == 0,
        "fatal_failures": fatal_failed,
        "paths": paths,
        "checks": checks,
        "benchmark": bench_report,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Lemmarium Harness & Sandbox Readiness Doctor")
    ap.add_argument("--network", choices=("devnet", "testnet", "mainnet"), default="devnet")
    ap.add_argument("--no-bwrap", action="store_true", help="Do not require bwrap+seccomp (devnet only)")
    ap.add_argument("--no-cgroup", action="store_true", help="Do not require cgroup v2 (devnet only)")
    ap.add_argument("--foundation-dir", default=None)
    ap.add_argument("--lean-bin", default=None)
    ap.add_argument("--bench", action="store_true", help="Run single-core Lean 4.36.0 ms/CU benchmark")
    ap.add_argument("--skip-smoke", action="store_true", help="Skip live Lean smoke verification")
    ap.add_argument("--json", action="store_true", help="Emit JSON output only")
    args = ap.parse_args(argv)

    rep = run_doctor(
        network=args.network,
        require_bwrap=not args.no_bwrap,
        require_cgroup=not args.no_cgroup,
        foundation_dir=args.foundation_dir,
        lean_bin=args.lean_bin,
        run_bench=args.bench,
        skip_smoke=args.skip_smoke,
    )
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"Lemmarium Harness Doctor (network={rep['network']}, ok={rep['ok']}):")
        for c in rep["checks"]:
            print(f"  [{c['status']:4s}] {c['name']:20s} | {c['detail']}")
            if c.get("remediation"):
                print(f"         -> Fix: {c['remediation']}")
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
