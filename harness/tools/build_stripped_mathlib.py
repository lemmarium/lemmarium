#!/usr/bin/env python3
"""
Build a Stripped Mathlib v4.36.0 Read-Only Artifact Store (`ro_mathlib`):
- Collects all `.olean`, `.olean.server`, `.ir`, and `.ir.sig` files from a built Mathlib + Lean
  toolchain library tree while STRIPPING every `.olean.private` file (zero private proof bodies!).
- Generates `import_arts_host.json`, `import_arts_bwrap.json`, and deterministic `manifest_sha256.json`.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
from pathlib import Path

try:
    from .canonicalize import sha256_file, sha256_hex
except ImportError:
    from canonicalize import sha256_file, sha256_hex  # type: ignore[no-redef]

KEEP_SUFFIXES = (".olean.server", ".ir.sig", ".olean", ".ir")


def build_stripped_store(
    source_lib_dirs: list[Path],
    dest_ro_dir: Path,
    out_meta_dir: Path,
    bwrap_mount: str = "/ro_mathlib",
    write_manifest: bool = False,
) -> dict:
    dest_ro_dir.mkdir(parents=True, exist_ok=True)
    out_meta_dir.mkdir(parents=True, exist_ok=True)

    modules: dict[str, dict[str, str]] = {}
    copied_files = 0
    skipped_private = 0

    for root in source_lib_dirs:
        if not root.is_dir():
            continue
        for dirpath, _, filenames in os.walk(root):
            dp = Path(dirpath)
            rel_dir = dp.relative_to(root)
            for fn in filenames:
                if fn.endswith(".olean.private"):
                    skipped_private += 1
                    continue
                matched_sfx = None
                for sfx in KEEP_SUFFIXES:
                    if fn.endswith(sfx):
                        matched_sfx = sfx
                        break
                if matched_sfx is None:
                    continue
                stem = fn[: -len(matched_sfx)]
                rel_mod_parts = list(rel_dir.parts) + [stem]
                mod_name = ".".join(p for p in rel_mod_parts if p and p != ".")
                src_p = dp / fn
                dst_p = dest_ro_dir / rel_dir / fn
                dst_p.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_p, dst_p)
                copied_files += 1
                modules.setdefault(mod_name, {})[matched_sfx] = str((rel_dir / fn).as_posix())

    # Verify zero `.olean.private` exist in dest_ro_dir
    leftover_priv = list(dest_ro_dir.rglob("*.olean.private"))
    if leftover_priv:
        raise RuntimeError(f"Found {len(leftover_priv)} .olean.private files in stripped store!")

    arts_host: dict = {}
    arts_bwrap: dict = {}
    for mod_name in sorted(modules):
        files = modules[mod_name]
        if ".olean" not in files:
            continue
        def mk_pair(prefix: str) -> list[list[str]]:
            g1 = [f"{prefix}/{files['.olean']}"]
            if ".olean.server" in files:
                g1.append(f"{prefix}/{files['.olean.server']}")
            g2: list[str] = []
            if ".ir.sig" in files:
                g2.append(f"{prefix}/{files['.ir.sig']}")
            if ".ir" in files:
                g2.append(f"{prefix}/{files['.ir']}")
            return [g1, g2] if g2 else [g1]

        arts_host[mod_name] = mk_pair(str(dest_ro_dir))
        arts_bwrap[mod_name] = mk_pair(bwrap_mount)

    (out_meta_dir / "import_arts_host.json").write_text(json.dumps(arts_host), encoding="utf-8")
    (out_meta_dir / "import_arts_bwrap.json").write_text(json.dumps(arts_bwrap), encoding="utf-8")

    summary = {
        "module_count": len(arts_host),
        "copied_files": copied_files,
        "skipped_olean_private": skipped_private,
        "dest_ro_dir": str(dest_ro_dir),
    }

    if write_manifest:
        file_hashes: dict[str, str] = {}
        for p in sorted(dest_ro_dir.rglob("*")):
            if p.is_file():
                file_hashes[p.relative_to(dest_ro_dir).as_posix()] = sha256_file(p)
        manifest_bytes = json.dumps(file_hashes, sort_keys=True, separators=(",", ":")).encode("utf-8")
        summary["manifest_root_sha256"] = sha256_hex(manifest_bytes)
        (out_meta_dir / "manifest_sha256.json").write_text(
            json.dumps({"root_sha256": summary["manifest_root_sha256"], "files": file_hashes}, indent=2),
            encoding="utf-8",
        )

    print(json.dumps(summary, indent=2), flush=True)
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build Stripped Mathlib v4.36.0 artifact store (zero .olean.private)")
    ap.add_argument("--src-lib", action="append", required=True, help="Source Lean/Mathlib build lib directory (repeatable)")
    ap.add_argument("--dest-ro-dir", required=True, help="Destination read-only artifact directory")
    ap.add_argument("--out-meta-dir", required=True, help="Directory to write import_arts_*.json")
    ap.add_argument("--bwrap-mount", default="/ro_mathlib")
    ap.add_argument("--write-manifest", action="store_true")
    args = ap.parse_args(argv)
    build_stripped_store(
        [Path(s) for s in args.src_lib],
        Path(args.dest_ro_dir),
        Path(args.out_meta_dir),
        args.bwrap_mount,
        args.write_manifest,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
