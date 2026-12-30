#!/usr/bin/env python3
"""
Deterministic Foundation Release Packager (`SPEC-04 §3.2`).

Packages a verified Stripped Mathlib (`ro_mathlib`, zero `.olean.private`), its portable
`import_arts_bwrap.json` / relative `import_arts_rel.json`, and precompiled `Lemmarium.*.olean`
harness artifacts into a single verifiable Zstd tarball:
  `lemmarium-foundation-<foundation>-x86_64-linux.tar.zst`
alongside a canonical `foundation-manifest.json` (sorted POSIX relative paths, exact sizes,
per-file SHA-256, `SPEC-01 §0.5` binary `files_merkle_root`, and `tarball_sha256`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unicodedata
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.canonicalize import enc_cbor, sha256_bytes, sha256_file, sha256_hex

TARGET_TRIPLE = "x86_64-unknown-linux-gnu"
MAX_FOUNDATION_FILES = 50_000
MAX_FOUNDATION_UNCOMPRESSED_BYTES = 6 * 1024 * 1024 * 1024  # 6 GiB (SPEC-04 §3.2)


def _merkle_root_spec01(items: list[tuple[bytes, bytes]]) -> bytes:
    """SPEC-01 §0.5 / SPEC-04 §3.2 flat binary Merkle root over sorted `(key, val)` pairs."""
    if not items:
        return sha256_bytes(b"LMR_EMPTY_TREE_V1")
    level = [sha256_bytes(b"\x00" + k + v) for k, v in items]
    while len(level) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(sha256_bytes(b"\x01" + left + right))
        level = nxt
    return level[0]


def validate_rel_posix_path(rel: str) -> None:
    """SPEC-04 §3.2 strict relative path safety validation."""
    if not rel or rel.startswith("/") or "\\" in rel or "\x00" in rel:
        raise ValueError(f"Unsafe relative path: {rel!r}")
    if any(ord(ch) < 0x20 for ch in rel):
        raise ValueError(f"Control char in relative path: {rel!r}")
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ValueError(f"Path traversal segment in relative path: {rel!r}")
    if unicodedata.normalize("NFC", rel) != rel:
        raise ValueError(f"Non-NFC Unicode relative path: {rel!r}")


def compute_tree_manifest(
    root_dir: Path,
    subdirs: tuple[str, ...],
    *,
    ignore_rel: frozenset[str] = frozenset(),
) -> tuple[list[dict], str, int]:
    """Scan `subdirs` under `root_dir`, enforcing zero symlinks, zero `.olean.private`, case-unique NFC paths."""
    records: list[dict] = []
    seen_lower: set[str] = set()
    total_bytes = 0

    for sub in subdirs:
        base = root_dir / sub
        if not base.exists():
            raise FileNotFoundError(f"Missing required directory/file in foundation tree: {base}")
        if base.is_symlink():
            raise ValueError(f"Symlink forbidden in foundation tree: {base}")
        if base.is_file():
            candidates = [base]
        else:
            candidates = sorted(base.rglob("*"))
        for p in candidates:
            if p.is_symlink():
                raise ValueError(f"Symlink forbidden in foundation tree: {p}")
            if not p.is_file():
                continue
            rel = p.relative_to(root_dir).as_posix()
            if rel in ignore_rel:
                continue
            if rel.endswith(".olean.private"):
                raise ValueError(f"SECURITY VIOLATION: `.olean.private` forbidden in foundation pack: {rel}")
            validate_rel_posix_path(rel)
            low = rel.lower()
            if low in seen_lower:
                raise ValueError(f"Case-colliding path forbidden (SPEC-04 §3.2): {rel}")
            seen_lower.add(low)
            sz = p.stat().st_size
            total_bytes += sz
            records.append({
                "path": rel,
                "size": sz,
                "sha256": sha256_file(p),
            })

    records.sort(key=lambda r: r["path"].encode("utf-8"))
    if len(records) > MAX_FOUNDATION_FILES:
        raise ValueError(f"Foundation file count {len(records)} exceeds SPEC-04 cap {MAX_FOUNDATION_FILES}")
    if total_bytes > MAX_FOUNDATION_UNCOMPRESSED_BYTES:
        raise ValueError(f"Foundation size {total_bytes} exceeds SPEC-04 cap {MAX_FOUNDATION_UNCOMPRESSED_BYTES}")

    merkle_items = [
        (r["path"].encode("utf-8"), enc_cbor([r["size"], bytes.fromhex(r["sha256"])]))
        for r in records
    ]
    root_hex = _merkle_root_spec01(merkle_items).hex()
    return records, root_hex, total_bytes


def _compress_tar_zstd(src_tar: Path, dst_zst: Path, level: int) -> None:
    """Compress `src_tar` -> `dst_zst` using `zstd` CLI (fastest multi-thread), Python 3.14 `compression.zstd`, or `zstandard`."""
    zstd_bin = shutil.which("zstd")
    if zstd_bin:
        lvl = int(level)
        cmd = [zstd_bin]
        if lvl > 19:
            cmd.append("--ultra")
            threads = min(4, os.cpu_count() or 1)
            cmd.append(f"-T{threads}")
        else:
            cmd.append("-T0")
        cmd.extend([f"-{lvl}", "--force", "-o", str(dst_zst), str(src_tar)])
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"zstd compression failed: {proc.stderr}")
        return
    try:
        from compression import zstd as py_zstd  # Python 3.14+ stdlib

        with src_tar.open("rb") as fin, py_zstd.open(dst_zst, "wb", level=int(level)) as fout:
            shutil.copyfileobj(fin, fout, length=1024 * 1024)
        return
    except ImportError:
        pass
    try:
        import zstandard as zstd_mod  # type: ignore[import-not-found]

        cctx = zstd_mod.ZstdCompressor(level=int(level))
        with src_tar.open("rb") as fin, dst_zst.open("wb") as fout:
            cctx.copy_stream(fin, fout)
        return
    except ImportError:
        pass
    raise RuntimeError(
        "No Zstd backend found: install `zstd` (`apt-get install zstd`), Python 3.14+, or `pip install zstandard`"
    )


def package_foundation(
    *,
    foundation: str,
    ro_mathlib: Path,
    arts_bwrap: Path,
    ro_harness: Path,
    out_dir: Path,
    mathlib_commit: str = "fc4f59e577feb1a4956671bc04ac18aaaf8cd842",
    zstd_level: int = 9,
) -> dict:
    ro_mathlib = ro_mathlib.resolve()
    arts_bwrap = arts_bwrap.resolve()
    ro_harness = ro_harness.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    lean_tc = (REPO_ROOT / "lean-toolchain").read_text(encoding="utf-8").strip()
    tarball_name = f"lemmarium-foundation-{foundation}-x86_64-linux.tar.zst"
    tarball_path = out_dir / tarball_name
    manifest_out = out_dir / f"foundation-manifest-{foundation}.json"

    with tempfile.TemporaryDirectory(prefix="lmr_pkg_found_") as tmp:
        stage = Path(tmp) / "foundation"
        stage.mkdir(parents=True, exist_ok=True)

        # Copy ro_mathlib & harness-build without symlinks (dereference source symlinks into real files)
        shutil.copytree(ro_mathlib, stage / "ro_mathlib", symlinks=False)
        dst_h = stage / "harness-build"
        (dst_h / "Lemmarium").mkdir(parents=True, exist_ok=True)
        for p in sorted((ro_harness / "Lemmarium").glob("*")):
            if p.is_file() and not p.name.endswith(".olean.private"):
                shutil.copy2(p, dst_h / "Lemmarium" / p.name)
        for meta_name in ("harness_arts_bwrap.json", "harness_manifest.json"):
            shutil.copy2(ro_harness / meta_name, dst_h / meta_name)
        shutil.copy2(arts_bwrap, stage / "import_arts_bwrap.json")

        records, files_root, total_bytes = compute_tree_manifest(
            stage,
            ("ro_mathlib", "harness-build", "import_arts_bwrap.json"),
        )

        # Write canonical foundation manifest inside the stage as well
        manifest = {
            "version": 1,
            "foundation": foundation,
            "target_triple": TARGET_TRIPLE,
            "loader_mode": "setup_json_v436",
            "lean_toolchain": lean_tc,
            "mathlib_git_commit": mathlib_commit,
            "file_count": len(records),
            "total_uncompressed_bytes": total_bytes,
            "files_merkle_root": files_root,
            "files": records,
        }
        # Compute canonical CBOR body hash matching SPEC-04 §3.1 projection
        manifest_cbor = enc_cbor([
            manifest["version"],
            manifest["foundation"],
            [],
            manifest["lean_toolchain"],
            manifest["mathlib_git_commit"],
            0,
            {
                TARGET_TRIPLE: [
                    manifest["loader_mode"],
                    bytes.fromhex(files_root),
                    [[r["path"], r["size"], bytes.fromhex(r["sha256"])] for r in records],
                ]
            },
        ])
        manifest["mathlib_manifest_sha256"] = sha256_hex(manifest_cbor)
        (stage / "foundation-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

        # Create deterministic tar stream (sorted paths, mtime=0, uid/gid=0) piped straight into zstd
        tmp_tar = Path(tmp) / "foundation.tar"
        with tarfile.open(tmp_tar, "w") as tf:
            all_paths = sorted(p for p in stage.rglob("*") if p.is_file())
            for p in all_paths:
                rel = p.relative_to(stage).as_posix()
                ti = tf.gettarinfo(str(p), arcname=rel)
                ti.uid = 0
                ti.gid = 0
                ti.uname = "root"
                ti.gname = "root"
                ti.mtime = 0
                ti.mode = 0o444
                with p.open("rb") as fobj:
                    tf.addfile(ti, fobj)

        _compress_tar_zstd(tmp_tar, tarball_path, zstd_level)

    tar_sha = sha256_file(tarball_path)
    tar_size = tarball_path.stat().st_size
    manifest["tarball_name"] = tarball_name
    manifest["tarball_bytes"] = tar_size
    manifest["tarball_sha256"] = tar_sha
    manifest_out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (out_dir / f"{tarball_name}.sha256").write_text(f"{tar_sha}  {tarball_name}\n", encoding="utf-8")

    summary = {
        "tarball": str(tarball_path),
        "tarball_bytes": tar_size,
        "tarball_sha256": tar_sha,
        "manifest": str(manifest_out),
        "mathlib_manifest_sha256": manifest["mathlib_manifest_sha256"],
        "files_merkle_root": files_root,
        "file_count": len(records),
        "total_uncompressed_bytes": total_bytes,
    }
    print(json.dumps(summary, indent=2), flush=True)
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Package Lemmarium Stripped Mathlib + Harness Foundation Bundle")
    ap.add_argument("--foundation", default="mathlib-v4.36.0")
    ap.add_argument("--ro-mathlib", default=os.path.expanduser("~/lemmanet-m0-wsl/ro_mathlib"))
    ap.add_argument("--arts-bwrap", default=os.path.expanduser("~/lemmanet-m0-wsl/import_arts_bwrap.json"))
    ap.add_argument("--ro-harness", default=os.path.expanduser("~/lemmanet-harness-build"))
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--zstd-level", type=int, default=9)
    args = ap.parse_args(argv)
    package_foundation(
        foundation=args.foundation,
        ro_mathlib=Path(args.ro_mathlib),
        arts_bwrap=Path(args.arts_bwrap),
        ro_harness=Path(args.ro_harness),
        out_dir=Path(args.out_dir),
        zstd_level=args.zstd_level,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
