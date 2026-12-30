#!/usr/bin/env python3
"""
Build all 8 `Lemmarium.*` Lean 4.36.0 Harness modules in strict topological order
and emit `harness_arts_host.json`, `harness_arts_bwrap.json`, and `harness_manifest.json`.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

try:
    from .canonicalize import sha256_file
except ImportError:
    from canonicalize import sha256_file  # type: ignore[no-redef]

MODULES_TOPO = [
    "Lemmarium.Crypto",
    "Lemmarium.Profile",
    "Lemmarium.ExprHash",
    "Lemmarium.AxiomAudit",
    "Lemmarium.StubExporter",
    "Lemmarium.KernelGate",
    "Lemmarium.GoalCheck",
    "Lemmarium.Harness",
]


def build_harness(
    repo_root: Path,
    build_dir: Path,
    lean_bin: str,
    mathlib_arts_host_path: Path,
    bwrap_harness_mount: str = "/ro_harness",
) -> dict:
    base_arts = json.loads(mathlib_arts_host_path.read_text(encoding="utf-8"))
    lean_src_dir = repo_root / "Lemmarium"
    out_lean_dir = build_dir / "Lemmarium"
    out_lean_dir.mkdir(parents=True, exist_ok=True)

    # Copy Lean sources into build_dir (clean ext4 build on WSL/Linux, keeps source tree free of binaries)
    for mod in MODULES_TOPO:
        short = mod.split(".")[-1]
        src_file = lean_src_dir / f"{short}.lean"
        if not src_file.is_file():
            raise FileNotFoundError(f"Missing harness module source: {src_file}")
        shutil.copy2(src_file, out_lean_dir / f"{short}.lean")

    harness_arts_host: dict = {}
    harness_arts_bwrap: dict = {}
    # Register Lean 4.36.0's built-in `module`-native `LeanExport.Basic` for multi-kernel NDJSON export
    tc_root = Path(os.path.realpath(lean_bin)).parent.parent
    le_dir = tc_root / "lib" / "lean" / "LeanExport"
    if (le_dir / "Basic.olean").is_file():
        harness_arts_host["LeanExport.Basic"] = [
            [str(le_dir / "Basic.olean"), str(le_dir / "Basic.olean.server")],
            [str(le_dir / "Basic.ir.sig"), str(le_dir / "Basic.ir")],
        ]
        harness_arts_bwrap["LeanExport.Basic"] = [
            ["/ro_toolchain/lib/lean/LeanExport/Basic.olean", "/ro_toolchain/lib/lean/LeanExport/Basic.olean.server"],
            ["/ro_toolchain/lib/lean/LeanExport/Basic.ir.sig", "/ro_toolchain/lib/lean/LeanExport/Basic.ir"],
        ]
    manifest: dict[str, dict] = {}
    t_total = time.perf_counter()

    for mod in MODULES_TOPO:
        short = mod.split(".")[-1]
        src_file = out_lean_dir / f"{short}.lean"
        olean = out_lean_dir / f"{short}.olean"
        olean_srv = out_lean_dir / f"{short}.olean.server"
        ir_sig = out_lean_dir / f"{short}.ir.sig"
        ir_file = out_lean_dir / f"{short}.ir"
        setup_path = build_dir / f"setup_{short}.json"

        cur_arts = dict(base_arts)
        cur_arts.update(harness_arts_host)
        setup_path.write_text(
            json.dumps({
                "name": mod,
                "isModule": True,
                "importArts": cur_arts,
                "dynlibs": [],
                "plugins": [],
                "options": {},
            }),
            encoding="utf-8",
        )

        cmd = [
            lean_bin,
            "-j", "1",
            "--tstack=400000",
            "-DElab.async=false",
            f"--setup={setup_path}",
            "-R", str(build_dir),
            "-o", str(olean),
            str(src_file),
        ]
        t0 = time.perf_counter()
        proc = subprocess.run(cmd, cwd=str(build_dir), capture_output=True, text=True)
        dt = time.perf_counter() - t0
        if proc.returncode != 0:
            print(f"[FAIL] {mod} ({dt:.2f}s)", file=sys.stderr)
            if proc.stdout:
                print(proc.stdout, file=sys.stderr)
            if proc.stderr:
                print(proc.stderr, file=sys.stderr)
            raise RuntimeError(f"Failed building {mod} (rc={proc.returncode})")

        # Register artifacts (Lean 4.36.0 module format: [[olean, olean.server], [ir.sig, ir]])
        host_pair = [
            [str(olean), str(olean_srv)] if olean_srv.is_file() else [str(olean)],
            [str(ir_sig), str(ir_file)] if ir_sig.is_file() else [str(ir_file)],
        ]
        bwrap_pair = [
            [f"{bwrap_harness_mount}/Lemmarium/{short}.olean", f"{bwrap_harness_mount}/Lemmarium/{short}.olean.server"]
            if olean_srv.is_file() else [f"{bwrap_harness_mount}/Lemmarium/{short}.olean"],
            [f"{bwrap_harness_mount}/Lemmarium/{short}.ir.sig", f"{bwrap_harness_mount}/Lemmarium/{short}.ir"]
            if ir_sig.is_file() else [f"{bwrap_harness_mount}/Lemmarium/{short}.ir"],
        ]
        harness_arts_host[mod] = host_pair
        harness_arts_bwrap[mod] = bwrap_pair
        manifest[mod] = {
            "build_sec": round(dt, 3),
            "src_sha256": sha256_file(src_file),
            "olean_sha256": sha256_file(olean),
            "olean_bytes": olean.stat().st_size,
        }
        print(f"  [OK] {mod:26s} | {dt:5.2f}s | olean={olean.stat().st_size // 1024:4d} KiB", flush=True)

    (build_dir / "harness_arts_host.json").write_text(json.dumps(harness_arts_host, indent=2), encoding="utf-8")
    (build_dir / "harness_arts_bwrap.json").write_text(json.dumps(harness_arts_bwrap, indent=2), encoding="utf-8")
    summary = {
        "lean_version": "4.36.0",
        "total_build_sec": round(time.perf_counter() - t_total, 3),
        "modules": manifest,
    }
    (build_dir / "harness_manifest.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"Built {len(MODULES_TOPO)} modules into {build_dir} in {summary['total_build_sec']}s", flush=True)
    return summary


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description="Build Lemmarium Lean 4.36.0 Harness modules")
    ap.add_argument("--repo-root", default=str(repo_root))
    ap.add_argument("--build-dir", default=os.path.expanduser("~/lemmanet-harness-build"))
    ap.add_argument("--lean-bin", default=os.path.expanduser("~/.elan/toolchains/leanprover--lean4---v4.36.0/bin/lean"))
    ap.add_argument("--mathlib-arts-host", default=os.path.expanduser("~/lemmanet-m0-wsl/import_arts_host.json"))
    ap.add_argument("--bwrap-harness-mount", default="/ro_harness")
    args = ap.parse_args(argv)
    build_harness(
        Path(args.repo_root),
        Path(args.build_dir),
        args.lean_bin,
        Path(args.mathlib_arts_host),
        args.bwrap_harness_mount,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
