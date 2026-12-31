#!/usr/bin/env python3
"""
Zero-Trust Atomic Foundation Bundle Installer & Verifier (`SPEC-04 §3.2`).

Downloads or reads a packaged `lemmarium-foundation-<foundation>-x86_64-linux.tar.zst`:
  1. Verifies tarball SHA-256 against `--expected-sha256` (if provided).
  2. Streams safely into `<dest>.staging` rejecting symlinks, `..`, absolute paths, and `.olean.private`.
  3. Verifies EVERY extracted file's size, SHA-256, zero extra files, and `files_merkle_root`
     against `foundation-manifest.json` (and optional `--expected-manifest-sha256`).
  4. Materializes local host absolute-path maps (`import_arts_host.json`, `harness-build/harness_arts_host.json`)
     from the portable `*_bwrap.json` maps so both host and `bwrap` modes work identically.
  5. Locks read-only (`chmod a-w` on artifact trees) and atomically swaps `<dest>.staging` -> `<dest>`!
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.canonicalize import enc_cbor, sha256_file, sha256_hex
from tools.package_foundation import (
    TARGET_TRIPLE,
    compute_tree_manifest,
    validate_rel_posix_path,
)


def _rewrite_bwrap_map_to_host(bwrap_map: dict, mount_prefix: str, host_root: Path, tc_root: Path | None = None) -> dict:
    host_prefix = str(host_root.resolve())
    out: dict = {}
    for mod, groups in bwrap_map.items():
        new_groups = []
        for grp in groups:
            new_grp = []
            for path_str in grp:
                if path_str.startswith(mount_prefix + "/"):
                    new_grp.append(host_prefix + path_str[len(mount_prefix):])
                elif tc_root is not None and path_str.startswith("/ro_toolchain/"):
                    new_grp.append(str(tc_root) + path_str[len("/ro_toolchain"):])
                else:
                    new_grp.append(path_str)
            new_groups.append(new_grp)
        out[mod] = new_groups
    return out


HOST_DERIVED_FILES = frozenset({"harness-build/harness_arts_host.json"})

# Official Cloudflare R2 zero-trust foundation mirrors (`SPEC-04 §3.2`).
# Every download is still strictly verified against both tarball SHA-256 and 36,583-file Merkle root.
DEFAULT_FOUNDATION_ID = "mathlib-v4.36.0"
OFFICIAL_FOUNDATIONS: dict[str, dict[str, str]] = {
    "mathlib-v4.36.0": {
        "url": "https://r2.lemmarium.org/mathlib/v4.36.0/lemmarium-foundation-mathlib-v4.36.0-x86_64-linux.tar.zst",
        "manifest_url": "https://r2.lemmarium.org/mathlib/v4.36.0/foundation-manifest-mathlib-v4.36.0.json",
        "tarball_sha256": "dce0392cfefadc7ce6628ebacd2fa1f76627392d8972ef89c87dd2565ac800c3",
        "manifest_sha256": "d6eb8e7211d2fe816e2fda3b84ad374cdcf4b90827a6a6829cf46e39619d5c8e",
    },
}


def _download_foundation(url: str, dst: Path) -> None:
    """Download a foundation archive using a Cloudflare-compatible User-Agent with retries."""
    curl = shutil.which("curl")
    if curl:
        cmd = [
            curl,
            "-fL",
            "--retry",
            "3",
            "--retry-delay",
            "2",
            "-A",
            "lemmarium-installer/1.0",
            "-o",
            str(dst),
        ]
        if sys.stderr.isatty():
            cmd.append("--progress-bar")
        else:
            cmd.append("-sS")
        cmd.append(url)
        subprocess.run(cmd, check=True)
        return

    req = urllib.request.Request(url, headers={"User-Agent": "lemmarium-installer/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp, dst.open("wb") as out_f:
        shutil.copyfileobj(resp, out_f, length=1024 * 1024)


def verify_installed_foundation(install_dir: Path, expected_manifest_sha256: str | None = None) -> dict:
    """Verify an already-installed foundation directory against its `foundation-manifest.json`."""
    install_dir = install_dir.resolve()
    man_path = install_dir / "foundation-manifest.json"
    if not man_path.is_file():
        raise FileNotFoundError(f"Missing foundation-manifest.json in {install_dir}")
    manifest = json.loads(man_path.read_text(encoding="utf-8"))
    records, files_root, total_bytes = compute_tree_manifest(
        install_dir,
        ("ro_mathlib", "harness-build", "import_arts_bwrap.json"),
        ignore_rel=HOST_DERIVED_FILES,
    )
    if files_root != manifest.get("files_merkle_root"):
        raise ValueError(
            f"files_merkle_root mismatch: computed={files_root}, manifest={manifest.get('files_merkle_root')}"
        )
    if len(records) != int(manifest.get("file_count", -1)):
        raise ValueError(f"file_count mismatch: computed={len(records)}, manifest={manifest.get('file_count')}")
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
    computed_msha = sha256_hex(manifest_cbor)
    if computed_msha != manifest.get("mathlib_manifest_sha256"):
        raise ValueError(
            f"mathlib_manifest_sha256 mismatch: computed={computed_msha}, manifest={manifest.get('mathlib_manifest_sha256')}"
        )
    if expected_manifest_sha256 and computed_msha != expected_manifest_sha256.lower().strip():
        raise ValueError(
            f"Pinned manifest mismatch: computed={computed_msha}, expected={expected_manifest_sha256}"
        )
    return {
        "ok": True,
        "install_dir": str(install_dir),
        "foundation": manifest["foundation"],
        "file_count": len(records),
        "total_uncompressed_bytes": total_bytes,
        "files_merkle_root": files_root,
        "mathlib_manifest_sha256": computed_msha,
    }


def _chmod_readonly_tree(root: Path) -> None:
    for dirpath, _, filenames in os.walk(root):
        for fn in filenames:
            p = Path(dirpath) / fn
            try:
                mode = p.stat().st_mode
                p.chmod(mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
            except OSError:
                pass


def _make_writable_for_rm(root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root):
        try:
            os.chmod(dirpath, 0o755)
        except OSError:
            pass
        for fn in filenames:
            try:
                os.chmod(os.path.join(dirpath, fn), 0o644)
            except OSError:
                pass


def _decompress_tar_zstd(src_zst: Path, dst_tar: Path) -> None:
    """Decompress `src_zst` -> `dst_tar` using `zstd` CLI, Python 3.14 `compression.zstd`, or `zstandard`."""
    zstd_bin = shutil.which("zstd")
    if zstd_bin:
        proc = subprocess.run(
            [zstd_bin, "-d", "--force", "-o", str(dst_tar), str(src_zst)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"zstd decompression failed: {proc.stderr}")
        return
    try:
        from compression import zstd as py_zstd  # Python 3.14+ stdlib

        with py_zstd.open(src_zst, "rb") as fin, dst_tar.open("wb") as fout:
            shutil.copyfileobj(fin, fout, length=1024 * 1024)
        return
    except ImportError:
        pass
    try:
        import zstandard as zstd_mod  # type: ignore[import-not-found]

        dctx = zstd_mod.ZstdDecompressor()
        with src_zst.open("rb") as fin, dst_tar.open("wb") as fout:
            dctx.copy_stream(fin, fout)
        return
    except ImportError:
        pass
    raise RuntimeError(
        "No Zstd backend found: install `zstd` (`apt-get install zstd`), Python 3.14+, or `pip install zstandard`"
    )


def install_foundation(
    *,
    source: str,
    dest_dir: Path,
    lean_bin: Path | None = None,
    expected_tarball_sha256: str | None = None,
    expected_manifest_sha256: str | None = None,
    lock_readonly: bool = True,
) -> dict:
    dest_dir = dest_dir.resolve()
    dest_dir.parent.mkdir(parents=True, exist_ok=True)
    staging = dest_dir.parent / f".{dest_dir.name}.staging.{os.getpid()}"
    if staging.exists():
        _make_writable_for_rm(staging)
        shutil.rmtree(staging)

    resolved_lean = lean_bin or Path(
        os.path.expanduser(
            os.environ.get("LEMMARIUM_LEAN_BIN", "~/.elan/toolchains/leanprover--lean4---v4.36.0/bin/lean")
        )
    )
    tc_root = Path(os.path.realpath(resolved_lean)).parent.parent if resolved_lean.exists() else None

    try:
        with tempfile.TemporaryDirectory(prefix="lmr_inst_found_") as dl_tmp:
            if source.startswith(("http://", "https://")):
                tar_zst = Path(dl_tmp) / "foundation.tar.zst"
                print(f"[foundation] Downloading {source} ...", file=sys.stderr, flush=True)
                _download_foundation(source, tar_zst)
            else:
                tar_zst = Path(source).resolve()
                if not tar_zst.is_file():
                    raise FileNotFoundError(f"Foundation archive not found: {tar_zst}")

            if expected_tarball_sha256:
                actual = sha256_file(tar_zst)
                if actual != expected_tarball_sha256.lower().strip():
                    raise ValueError(f"Tarball SHA-256 mismatch: got {actual}, expected {expected_tarball_sha256}")

            raw_tar = Path(dl_tmp) / "foundation.tar"
            _decompress_tar_zstd(tar_zst, raw_tar)

            staging.mkdir(parents=True, exist_ok=True)
            seen_members: set[str] = set()
            with tarfile.open(raw_tar, "r") as tf:
                for member in tf.getmembers():
                    if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                        raise ValueError(f"SECURITY VIOLATION: forbidden special tar entry: {member.name!r}")
                    if member.isdir():
                        continue
                    if not member.isfile():
                        raise ValueError(f"Unsupported tar entry type: {member.name!r}")
                    rel = member.name
                    while rel.startswith("./"):
                        rel = rel[2:]
                    validate_rel_posix_path(rel)
                    if rel in seen_members:
                        raise ValueError(f"SECURITY VIOLATION: duplicate archive entry: {rel!r}")
                    seen_members.add(rel)
                    if rel in HOST_DERIVED_FILES:
                        raise ValueError(f"SECURITY VIOLATION: host-derived file forbidden in archive: {rel!r}")
                    if rel.endswith(".olean.private"):
                        raise ValueError(f"SECURITY VIOLATION: `.olean.private` inside archive: {rel}")
                    dst = (staging / rel).resolve()
                    if not dst.is_relative_to(staging.resolve()):
                        raise ValueError(f"Path traversal blocked: {rel!r}")
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    src_f = tf.extractfile(member)
                    if src_f is None:
                        raise ValueError(f"Empty tar entry stream: {rel!r}")
                    with src_f, dst.open("wb") as out_f:
                        shutil.copyfileobj(src_f, out_f, length=262144)

        # Verify staging integrity BEFORE writing host-path maps or swapping!
        verified = verify_installed_foundation(staging, expected_manifest_sha256=expected_manifest_sha256)

        # Materialize local host import maps bound to FINAL `dest_dir` path (NOT staging!)
        bwrap_mathlib = json.loads((staging / "import_arts_bwrap.json").read_text(encoding="utf-8"))
        host_mathlib = _rewrite_bwrap_map_to_host(bwrap_mathlib, "/ro_mathlib", dest_dir / "ro_mathlib")
        (staging / "import_arts_host.json").write_text(json.dumps(host_mathlib), encoding="utf-8")

        bwrap_harness = json.loads((staging / "harness-build/harness_arts_bwrap.json").read_text(encoding="utf-8"))
        host_harness = _rewrite_bwrap_map_to_host(
            bwrap_harness, "/ro_harness", dest_dir / "harness-build", tc_root=tc_root
        )
        (staging / "harness-build/harness_arts_host.json").write_text(
            json.dumps(host_harness, indent=2), encoding="utf-8"
        )

        if lock_readonly:
            _chmod_readonly_tree(staging / "ro_mathlib")

        # Atomic swap (SPEC-04 §3.2): keep backup until new dir is in place
        backup = dest_dir.parent / f".{dest_dir.name}.old.{os.getpid()}"
        if dest_dir.exists():
            os.rename(dest_dir, backup)
        try:
            os.rename(staging, dest_dir)
        except Exception:
            if backup.exists() and not dest_dir.exists():
                os.rename(backup, dest_dir)
            raise
        if backup.exists():
            _make_writable_for_rm(backup)
            shutil.rmtree(backup, ignore_errors=True)

        verified["install_dir"] = str(dest_dir)
        print(json.dumps(verified, indent=2), flush=True)
        return verified
    except Exception:
        if staging.exists():
            _make_writable_for_rm(staging)
            shutil.rmtree(staging, ignore_errors=True)
        raise


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Zero-Trust Atomic Lemmarium Foundation Installer & Verifier")
    ap.add_argument(
        "--foundation",
        default=DEFAULT_FOUNDATION_ID,
        help=f"Official foundation ID used when --source is omitted (default: {DEFAULT_FOUNDATION_ID} from https://r2.lemmarium.org)",
    )
    ap.add_argument("--source", default=None, help="Local .tar.zst path or HTTPS URL (defaults to official R2 mirror for --foundation)")
    ap.add_argument("--dest", required=True, help="Target foundation installation directory (e.g. /var/lib/lemmarium/foundation)")
    ap.add_argument("--expected-sha256", default=None, help="Pinned SHA-256 of the .tar.zst archive (auto-pinned for official R2 mirror)")
    ap.add_argument("--expected-manifest-sha256", default=None, help="Pinned SPEC-04 mathlib_manifest_sha256 (auto-pinned for official R2 mirror)")
    ap.add_argument("--lean-bin", default=None)
    ap.add_argument("--verify-only", action="store_true", help="Verify an already-installed --dest directory")
    ap.add_argument("--no-readonly", action="store_true", help="Do not chmod a-w on ro_mathlib")
    args = ap.parse_args(argv)

    if args.verify_only:
        res = verify_installed_foundation(Path(args.dest), expected_manifest_sha256=args.expected_manifest_sha256)
        print(json.dumps(res, indent=2), flush=True)
        return 0
    source = args.source
    expected_sha256 = args.expected_sha256
    expected_manifest_sha256 = args.expected_manifest_sha256
    if not source:
        official = OFFICIAL_FOUNDATIONS.get(args.foundation)
        if official is None:
            ap.error(
                f"unknown --foundation {args.foundation!r} (known: {', '.join(sorted(OFFICIAL_FOUNDATIONS))}); pass --source explicitly"
            )
        source = official["url"]
        expected_sha256 = expected_sha256 or official["tarball_sha256"]
        expected_manifest_sha256 = expected_manifest_sha256 or official["manifest_sha256"]
    install_foundation(
        source=source,
        dest_dir=Path(args.dest),
        lean_bin=Path(args.lean_bin) if args.lean_bin else None,
        expected_tarball_sha256=expected_sha256,
        expected_manifest_sha256=expected_manifest_sha256,
        lock_readonly=not args.no_readonly,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
