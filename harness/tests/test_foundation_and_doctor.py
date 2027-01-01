"""Unit tests for Block 1 Foundation Packager, Zero-Trust Installer, and Harness Doctor."""
from __future__ import annotations

import io
import json
import os
import shutil
import stat
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HARNESS_ROOT = Path(__file__).resolve().parent.parent
if str(HARNESS_ROOT) not in sys.path:
    sys.path.insert(0, str(HARNESS_ROOT))

from tools.install_foundation import (
    _make_writable_for_rm,
    install_foundation,
    main as install_foundation_main,
    verify_foundation_manifest_fast,
    verify_installed_foundation,
)
from tools.package_foundation import (
    _compress_tar_zstd,
    package_foundation,
    validate_rel_posix_path,
)


def _has_zstd_backend() -> bool:
    if shutil.which("zstd"):
        return True
    try:
        from compression import zstd as _  # noqa: F401

        return True
    except ImportError:
        pass
    try:
        import zstandard as _  # noqa: F401

        return True
    except ImportError:
        return False


class FoundationPackagerInstallerTests(unittest.TestCase):
    def _make_mini_sources(self, root: Path) -> tuple[Path, Path, Path]:
        ro_mathlib = root / "src_ro_mathlib"
        (ro_mathlib / "Mathlib").mkdir(parents=True)
        (ro_mathlib / "Mathlib" / "Demo.olean").write_bytes(b"DEMO_OLEAN_BYTES_V1")
        (ro_mathlib / "Mathlib" / "Demo.ir").write_bytes(b"DEMO_IR_BYTES_V1")

        arts_bwrap = root / "import_arts_bwrap.json"
        arts_bwrap.write_text(
            json.dumps(
                {
                    "Mathlib.Demo": [
                        ["/ro_mathlib/Mathlib/Demo.olean"],
                        ["/ro_mathlib/Mathlib/Demo.ir"],
                    ]
                }
            ),
            encoding="utf-8",
        )

        ro_harness = root / "src_ro_harness"
        (ro_harness / "Lemmarium").mkdir(parents=True)
        (ro_harness / "Lemmarium" / "Profile.olean").write_bytes(b"PROFILE_OLEAN")
        # Deliberately drop a stray `.olean.private` in source harness dir — packager must skip it!
        (ro_harness / "Lemmarium" / "Profile.olean.private").write_bytes(b"PRIVATE_FORBIDDEN")
        (ro_harness / "harness_arts_bwrap.json").write_text(
            json.dumps({"Lemmarium.Profile": [["/ro_harness/Lemmarium/Profile.olean"]]}),
            encoding="utf-8",
        )
        (ro_harness / "harness_manifest.json").write_text(
            json.dumps({"lean_version": "4.36.0", "modules": {}}),
            encoding="utf-8",
        )
        return ro_mathlib, arts_bwrap, ro_harness

    def test_validate_rel_posix_path_rejects_traversal_and_absolute(self) -> None:
        validate_rel_posix_path("ro_mathlib/Mathlib/Demo.olean")
        for bad in ("", "/etc/passwd", "../evil", "a/../b", "a\\b", "a\x00b", "a/./b"):
            with self.assertRaises(ValueError):
                validate_rel_posix_path(bad)

    @unittest.skipUnless(_has_zstd_backend(), "zstd CLI or Python zstd backend required")
    def test_package_install_verify_and_tamper_rejection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="lmr_test_found_") as td:
            root = Path(td)
            ro_mathlib, arts_bwrap, ro_harness = self._make_mini_sources(root)
            out_dir = root / "dist"
            summary = package_foundation(
                foundation="mathlib-v4.36.0-mini",
                ro_mathlib=ro_mathlib,
                arts_bwrap=arts_bwrap,
                ro_harness=ro_harness,
                out_dir=out_dir,
                zstd_level=3,
            )
            tarball = Path(summary["tarball"])
            self.assertTrue(tarball.is_file())

            # 1. Clean atomic install + verify_only must pass even after host maps are materialized
            dest = root / "installed" / "foundation"
            try:
                inst = install_foundation(
                    source=str(tarball),
                    dest_dir=dest,
                    expected_tarball_sha256=summary["tarball_sha256"],
                    expected_manifest_sha256=summary["mathlib_manifest_sha256"],
                    lock_readonly=True,
                )
                self.assertTrue(inst["ok"])
                self.assertFalse((dest / "harness-build/Lemmarium/Profile.olean.private").exists())
                host_map = json.loads((dest / "import_arts_host.json").read_text(encoding="utf-8"))
                self.assertEqual(
                    host_map["Mathlib.Demo"][0][0],
                    str((dest / "ro_mathlib/Mathlib/Demo.olean").resolve()),
                )
                h_host_map = json.loads(
                    (dest / "harness-build/harness_arts_host.json").read_text(encoding="utf-8")
                )
                self.assertEqual(
                    h_host_map["Lemmarium.Profile"][0][0],
                    str((dest / "harness-build/Lemmarium/Profile.olean").resolve()),
                )

                # Both ro_mathlib AND harness-build must be locked read-only (0444 files / 0555 dirs)
                if os.name == "posix":
                    for tree_name in ("ro_mathlib", "harness-build"):
                        tree_root = dest / tree_name
                        for dirpath, _, filenames in os.walk(tree_root):
                            self.assertEqual(
                                stat.S_IMODE(os.stat(dirpath).st_mode),
                                0o555,
                                f"directory {dirpath} must be 0555 read-only",
                            )
                            for fn in filenames:
                                fpath = Path(dirpath) / fn
                                self.assertEqual(
                                    stat.S_IMODE(os.stat(fpath).st_mode),
                                    0o444,
                                    f"file {fpath} must be 0444 read-only",
                                )

                # verify_installed_foundation MUST pass after install (host-derived files ignored!)
                reverify = verify_installed_foundation(
                    dest, expected_manifest_sha256=summary["mathlib_manifest_sha256"]
                )
                self.assertTrue(reverify["ok"])

                # --verify-only CLI MUST fail closed on unknown foundation without explicit pin
                with self.assertRaises(ValueError) as unk_ctx:
                    install_foundation_main(["--verify-only", "--dest", str(dest)])
                self.assertIn("no built-in official pin", str(unk_ctx.exception))

                # --verify-only CLI MUST reject empty explicit pin
                with self.assertRaises(ValueError):
                    install_foundation_main(
                        ["--verify-only", "--dest", str(dest), "--expected-manifest-sha256", ""]
                    )

                # --verify-only CLI MUST succeed when explicit pin matches custom foundation
                with mock.patch("sys.stdout", new_callable=io.StringIO):
                    rc = install_foundation_main(
                        [
                            "--verify-only",
                            "--dest",
                            str(dest),
                            "--expected-manifest-sha256",
                            summary["mathlib_manifest_sha256"],
                        ]
                    )
                self.assertEqual(rc, 0)

                # 2. Tamper with a single byte inside ro_mathlib -> verify MUST fail!
                target_file = dest / "ro_mathlib/Mathlib/Demo.olean"
                os.chmod(target_file, 0o644)
                target_file.write_bytes(b"TAMPERED_BYTES")
                with self.assertRaises(ValueError) as ctx:
                    verify_installed_foundation(dest)
                self.assertIn("files_merkle_root mismatch", str(ctx.exception))

                # 3. Wrong expected tarball SHA-256 -> install MUST fail closed
                with self.assertRaises(ValueError):
                    install_foundation(
                        source=str(tarball),
                        dest_dir=root / "bad_sha_dest",
                        expected_tarball_sha256="0" * 64,
                    )
            finally:
                if dest.exists():
                    _make_writable_for_rm(dest)

    @unittest.skipUnless(_has_zstd_backend(), "zstd CLI or Python zstd backend required")
    def test_verify_only_enforces_official_pin_and_doctor_rejects_forged_manifest(self) -> None:
        from tools.doctor import run_doctor

        with tempfile.TemporaryDirectory(prefix="lmr_test_pin_") as td:
            root = Path(td)
            ro_mathlib, arts_bwrap, ro_harness = self._make_mini_sources(root)
            # Package a self-consistent forged bundle claiming the official "mathlib-v4.36.0" ID!
            out_dir = root / "dist"
            summary = package_foundation(
                foundation="mathlib-v4.36.0",
                ro_mathlib=ro_mathlib,
                arts_bwrap=arts_bwrap,
                ro_harness=ro_harness,
                out_dir=out_dir,
                zstd_level=3,
            )
            dest = root / "installed_forged"
            try:
                install_foundation(
                    source=summary["tarball"],
                    dest_dir=dest,
                    expected_tarball_sha256=summary["tarball_sha256"],
                    expected_manifest_sha256=summary["mathlib_manifest_sha256"],
                    lock_readonly=False,
                )

                # --verify-only without explicit pin MUST enforce OFFICIAL_FOUNDATIONS["mathlib-v4.36.0"] pin!
                with self.assertRaises(ValueError) as pin_ctx:
                    install_foundation_main(["--verify-only", "--dest", str(dest)])
                self.assertIn("Pinned manifest mismatch", str(pin_ctx.exception))

                # Fast verifier MUST also reject the forged official manifest
                with self.assertRaises(ValueError) as fast_ctx:
                    verify_foundation_manifest_fast(dest)
                self.assertIn("Pinned manifest mismatch", str(fast_ctx.exception))

                # doctor.py MUST detect the forged foundation-manifest.json and fail stripped_mathlib!
                rep = run_doctor(
                    network="devnet",
                    require_bwrap=False,
                    require_cgroup=False,
                    foundation_dir=str(dest),
                    skip_smoke=True,
                )
                self.assertFalse(rep["ok"])
                sm_check = next(c for c in rep["checks"] if c["name"] == "stripped_mathlib")
                self.assertEqual(sm_check["status"], "FAIL")
                self.assertTrue(sm_check["fatal"])
                self.assertIn("foundation-manifest.json", sm_check["detail"])

                # Also verify tampering foundation ID to an unknown custom name STILL fails doctor!
                man_p = dest / "foundation-manifest.json"
                man = json.loads(man_p.read_text(encoding="utf-8"))
                man["foundation"] = "forged-unknown-foundation"
                man_p.write_text(json.dumps(man), encoding="utf-8")
                rep2 = run_doctor(
                    network="devnet",
                    require_bwrap=False,
                    require_cgroup=False,
                    foundation_dir=str(dest),
                    skip_smoke=True,
                )
                sm_check2 = next(c for c in rep2["checks"] if c["name"] == "stripped_mathlib")
                self.assertEqual(sm_check2["status"], "FAIL")
                self.assertIn("no built-in official pin", sm_check2["detail"])
            finally:
                if dest.exists():
                    _make_writable_for_rm(dest)

    @unittest.skipUnless(_has_zstd_backend(), "zstd CLI or Python zstd backend required")
    def test_installer_rejects_traversal_symlink_and_private_olean(self) -> None:
        with tempfile.TemporaryDirectory(prefix="lmr_test_evil_") as td:
            root = Path(td)
            cases = [
                ("traversal", "../escape.txt", False),
                ("private", "ro_mathlib/Evil.olean.private", False),
                ("symlink", "ro_mathlib/link.olean", True),
            ]
            for label, arcname, is_sym in cases:
                tar_p = root / f"{label}.tar"
                zst_p = root / f"{label}.tar.zst"
                with tarfile.open(tar_p, "w") as tf:
                    if is_sym:
                        ti = tarfile.TarInfo(arcname)
                        ti.type = tarfile.SYMTYPE
                        ti.linkname = "/etc/passwd"
                        tf.addfile(ti)
                    else:
                        payload = root / f"{label}.bin"
                        payload.write_bytes(b"evil")
                        tf.add(payload, arcname=arcname)
                _compress_tar_zstd(tar_p, zst_p, level=3)
                with self.assertRaises(ValueError, msg=f"case {label} must fail"):
                    install_foundation(source=str(zst_p), dest_dir=root / f"dst_{label}")


class ShakeUnitTests(unittest.TestCase):
    def test_infer_umbrella_candidates_detects_tactics_and_filters_available(self) -> None:
        from tools.shake import _infer_umbrella_candidates

        body = "public theorem t (a b : Int) : (a + b) ^ 2 = a ^ 2 + 2 * a * b + b ^ 2 := by\n  ring\n"
        avail = {"Mathlib.Tactic.Ring", "Mathlib.Tactic.Linarith"}
        self.assertEqual(_infer_umbrella_candidates(body, avail), ["Mathlib.Tactic.Ring"])


class FoundationPathResolutionRegressionTests(unittest.TestCase):
    """Regression guard ensuring verifier.cli, doctor.py, and LemmariumRunner honor env & system paths."""

    _ENV_KEYS = (
        "HOME",
        "LEMMARIUM_FOUNDATION_DIR",
        "LEMMARIUM_LEAN_BIN",
        "LEMMARIUM_RO_MATHLIB",
        "LEMMARIUM_RO_HARNESS",
        "LEMMARIUM_MATHLIB_ARTS_HOST",
        "LEMMARIUM_MATHLIB_ARTS_BWRAP",
    )

    def _run_with_env(self, overrides: dict[str, str | None], fn):
        saved = {k: os.environ.get(k) for k in self._ENV_KEYS}
        try:
            for k in self._ENV_KEYS:
                os.environ.pop(k, None)
            for k, v in overrides.items():
                if v is not None:
                    os.environ[k] = v
            return fn()
        finally:
            for k in self._ENV_KEYS:
                os.environ.pop(k, None)
                if saved[k] is not None:
                    os.environ[k] = saved[k]

    def test_registry_and_doctor_respect_foundation_and_lean_env(self) -> None:
        from tools.doctor import _resolve_paths
        from verifier.external_kernel_driver import create_multikernel_registry
        from verifier.lean_driver import create_default_lean436_registry

        with tempfile.TemporaryDirectory(prefix="lmr_env_res_") as td:
            fdir = str(Path(td) / "opt_foundation")
            lean_bin = str(Path(td) / "opt_lean" / "bin" / "lean")

            def _check() -> None:
                reg = create_default_lean436_registry()
                cfg, _ = reg.resolve("mathlib-v4.36.0")
                doc = _resolve_paths(None, None)

                self.assertEqual(cfg.toolchain_bin, lean_bin)
                self.assertEqual(cfg.ro_mathlib_dir, os.path.join(fdir, "ro_mathlib"))
                self.assertEqual(cfg.ro_harness_dir, os.path.join(fdir, "harness-build"))
                self.assertEqual(cfg.mathlib_arts_host, os.path.join(fdir, "import_arts_host.json"))
                self.assertEqual(cfg.mathlib_arts_bwrap, os.path.join(fdir, "import_arts_bwrap.json"))

                # Must match doctor._resolve_paths identically and never reference legacy M0 dev paths
                self.assertEqual(doc["lean_bin"], cfg.toolchain_bin)
                self.assertEqual(doc["ro_mathlib"], cfg.ro_mathlib_dir)
                self.assertEqual(doc["ro_harness"], cfg.ro_harness_dir)
                self.assertEqual(doc["arts_host"], cfg.mathlib_arts_host)
                self.assertEqual(doc["arts_bwrap"], cfg.mathlib_arts_bwrap)
                for val in (
                    cfg.toolchain_bin,
                    cfg.ro_mathlib_dir,
                    cfg.ro_harness_dir,
                    cfg.mathlib_arts_host,
                    cfg.mathlib_arts_bwrap,
                ):
                    self.assertNotIn("lemmanet-m0-wsl", val)
                    self.assertNotIn("lemmanet-harness-build", val)
                    self.assertNotIn(".elan", val)

                # Multikernel registry (used by `verifier.cli --backend sandbox`) must propagate identically
                mreg = create_multikernel_registry()
                mcfg, _ = mreg.resolve("mathlib-v4.36.0")
                self.assertEqual(mcfg, cfg)
                ncfg, _ = mreg.resolve("mathlib-v4.36.0+nanoda_v436")
                self.assertEqual(ncfg.mathlib_arts_host, cfg.mathlib_arts_host)
                self.assertEqual(ncfg.toolchain_bin, cfg.toolchain_bin)

            self._run_with_env(
                {
                    "HOME": "/var/lib/lemmarium",
                    "LEMMARIUM_FOUNDATION_DIR": fdir,
                    "LEMMARIUM_LEAN_BIN": lean_bin,
                },
                _check,
            )

    def test_verifier_cli_defaults_to_sandbox_backend(self) -> None:
        import verifier.cli as vcli

        captured: dict[str, object] = {}

        def _fake_build(backend: str, **kwargs):
            captured["backend"] = backend
            return object()

        def _fake_dispatch(verifier, payload, stub_out=None):
            return {"ok": True}

        with (
            mock.patch.object(vcli, "build_verifier", side_effect=_fake_build),
            mock.patch.object(vcli, "dispatch_json_request", side_effect=_fake_dispatch),
            mock.patch("sys.stdin", io.StringIO('{"op": "verify_file"}')),
            mock.patch("sys.stdout", new_callable=io.StringIO),
        ):
            rc = vcli.main([])

        self.assertEqual(rc, 0)
        self.assertEqual(captured.get("backend"), "sandbox")


if __name__ == "__main__":
    unittest.main()
