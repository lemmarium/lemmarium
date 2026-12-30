#!/usr/bin/env python3
"""
Lemmarium Lean 4.36.0 Import Shaker (`lemmarium-cli shake --local`).

Adapts external Lean 4 / Mathlib files for minimal fast on-chain verification:
  1. Expands bare umbrella imports (`Mathlib`, `Mathlib.Tactic`) into targeted
     `public import Mathlib.*` candidates inferred from tactics & symbols present
     in the body, keeping only candidates that actually exist in `import_arts_host.json`.
  2. Compiles with real Lean 4.36.0 + Stripped Mathlib (`LemmariumRunner.compile_module`)
     and performs deterministic greedy delta-pruning over all `public import` lines
     to drop every unused import!
  3. Emits a single structured JSON summary to stdout.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools import canonicalize as canon
from tools.sandbox_runner import LemmariumRunner

UMBRELLA_IMPORTS = frozenset({
    "Mathlib",
    "Mathlib.Tactic",
    "Mathlib.Tactic.Common",
    "Mathlib.Algebra",
    "Mathlib.Analysis",
    "Mathlib.Data",
    "Mathlib.NumberTheory",
})

# High-signal body regex -> ordered candidate minimal Mathlib modules in v4.36.0
HINT_MODULES: list[tuple[re.Pattern[str], list[str]]] = [
    (re.compile(r"\bring(?:_nf|_nf!)?\b"), ["Mathlib.Tactic.Ring"]),
    (re.compile(r"\b(?:n)?linarith\b"), ["Mathlib.Tactic.Linarith"]),
    (re.compile(r"\bnorm_num\b"), ["Mathlib.Tactic.NormNum"]),
    (re.compile(r"\bfield_simp\b"), ["Mathlib.Tactic.FieldSimp"]),
    (re.compile(r"\bpositivity\b"), ["Mathlib.Tactic.Positivity"]),
    (re.compile(r"\bpush_neg\b"), ["Mathlib.Tactic.Push"]),
    (re.compile(r"\bgcongr\b"), ["Mathlib.Tactic.GCongr"]),
    (re.compile(r"\bfin_cases\b"), ["Mathlib.Tactic.FinCases"]),
    (re.compile(r"\binterval_cases\b"), ["Mathlib.Tactic.IntervalCases"]),
    (re.compile(r"\bpolyrith\b"), ["Mathlib.Tactic.Polyrith"]),
    (re.compile(r"\bFinset\b|∑|∏"), ["Mathlib.Algebra.BigOperators.Group.Finset.Basic"]),
    (re.compile(r"\bNat\.Prime\b|\bPrime\b"), ["Mathlib.Data.Nat.Prime.Basic"]),
    (re.compile(r"\bZMod\b"), ["Mathlib.Data.ZMod.Basic"]),
    (re.compile(r"\bPolynomial\b"), ["Mathlib.Algebra.Polynomial.Basic"]),
    (re.compile(r"\bReal\b|ℝ"), ["Mathlib.Data.Real.Basic"]),
    (re.compile(r"\bComplex\b|ℂ"), ["Mathlib.Data.Complex.Basic"]),
    (re.compile(r"\bRat\b|ℚ"), ["Mathlib.Data.Rat.Init", "Mathlib.Data.Rat.Defs"]),
    (re.compile(r"\btsum\b|∑'"), ["Mathlib.Topology.Algebra.InfiniteSum.Basic"]),
    (re.compile(r"\bFilter\b|\bTendsto\b"), ["Mathlib.Order.Filter.Basic"]),
    (re.compile(r"\bSet\b"), ["Mathlib.Data.Set.Basic"]),
    (re.compile(r"\bFintype\b"), ["Mathlib.Data.Fintype.Basic"]),
    (re.compile(r"\bNat\.choose\b|\bchoose\b"), ["Mathlib.Data.Nat.Choose.Basic"]),
]


def _extract_mod_name(imp_line: str) -> str:
    return imp_line.strip().rsplit(" ", 1)[-1]


def _infer_umbrella_candidates(body: str, available_mods: set[str]) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for pat, mods in HINT_MODULES:
        if pat.search(body):
            for m in mods:
                if m in available_mods and m not in seen:
                    seen.add(m)
                    found.append(m)
    return found


def _render_source(imports: list[str], body: str) -> str:
    parts = ["module"]
    parts.extend(imports)
    text = "\n".join(parts) + "\n" + body
    if not text.endswith("\n"):
        text += "\n"
    return text


def _split_tolerant_header(src: str) -> tuple[list[str], str]:
    """Tolerant top-of-file import splitter allowing bare `Mathlib` so `shake` can expand it."""
    lines = src.splitlines()
    imps: list[str] = []
    i = 0
    n = len(lines)
    while i < n:
        t = lines[i].strip()
        if t in ("module", ""):
            i += 1
            continue
        if t.startswith("public import "):
            mod = t[len("public import ") :].strip().split()[0]
            imps.append(f"public import {mod}")
            i += 1
            continue
        if t.startswith("import "):
            mod = t[len("import ") :].strip().split()[0]
            imps.append(f"public import {mod}")
            i += 1
            continue
        break
    body = "\n".join(lines[i:]).rstrip() + ("\n" if i < n else "")
    return imps, body


def shake_source(
    raw_source: str,
    *,
    mod_name: str = "U_0000000000000000.ShakeProbe",
    dep_stubs: list[tuple[str, str]] | None = None,
    foundation_dir: str | None = None,
    lean_bin: str | None = None,
    use_bwrap: bool = False,
    use_cgroup: bool = False,
    expand_umbrellas: bool = True,
    timeout_per_try: int = 45,
) -> dict[str, Any]:
    if foundation_dir:
        os.environ["LEMMARIUM_FOUNDATION_DIR"] = foundation_dir
    if lean_bin:
        os.environ["LEMMARIUM_LEAN_BIN"] = lean_bin

    runner = LemmariumRunner()
    available_mods = set(runner.base_arts_host.keys())
    warnings: list[str] = []

    try:
        canonical = canon.canonicalize_lean_source(raw_source)
    except Exception as exc:
        return {
            "ok": False,
            "compile_ok": False,
            "error": f"canonicalize_lean_source failed: {exc}",
            "original_imports": [],
            "shaken_imports": [],
            "removed_imports": [],
            "expanded_umbrellas": [],
            "adapted_source": raw_source,
            "warnings": warnings,
        }

    imp_lines, body = _split_tolerant_header(canonical)

    original_mods = [_extract_mod_name(ln) for ln in imp_lines]
    # Normalize all imports to `public import <Mod>`
    norm_imports: list[str] = []
    seen_mods: set[str] = set()
    for ln in imp_lines:
        m = _extract_mod_name(ln)
        if m not in seen_mods:
            seen_mods.add(m)
            norm_imports.append(f"public import {m}")

    with tempfile.TemporaryDirectory(prefix="lmr_shake_") as td:
        # Compile optional local upstream stubs first
        extra_arts: dict[str, Any] = {}
        dep_mod_set: set[str] = set()
        for dep_mod, dep_src in (dep_stubs or []):
            dep_mod_set.add(dep_mod)
            dres = runner.compile_module(
                td,
                dep_mod,
                dep_src,
                extra_arts=extra_arts or None,
                emit_olean=True,
                use_bwrap=use_bwrap,
                use_cgroup=use_cgroup,
                timeout=timeout_per_try,
            )
            if dres.get("rc") != 0 or not dres.get("art"):
                return {
                    "ok": False,
                    "compile_ok": False,
                    "error": f"Failed compiling --dep-stub {dep_mod}: {(dres.get('stdout', '') + dres.get('stderr', ''))[:300]}",
                    "original_imports": original_mods,
                    "shaken_imports": original_mods,
                    "removed_imports": [],
                    "expanded_umbrellas": [],
                    "adapted_source": canonical,
                    "warnings": warnings,
                }
            extra_arts.update(dres["art"])

        def _try_compile(cand_imports: list[str]) -> tuple[bool, str]:
            src = _render_source(cand_imports, body)
            with tempfile.TemporaryDirectory(dir=td, prefix="try_") as sub:
                res = runner.compile_module(
                    sub,
                    mod_name,
                    src,
                    extra_arts=extra_arts or None,
                    emit_olean=False,
                    use_bwrap=use_bwrap,
                    use_cgroup=use_cgroup,
                    timeout=timeout_per_try,
                )
            ok = res.get("rc") == 0 and not res.get("timed_out") and not res.get("oom_killed")
            err_msg = (res.get("stdout", "") + "\n" + res.get("stderr", "")).strip()
            return ok, err_msg

        expanded_umbrellas: list[str] = []
        working_imports = list(norm_imports)

        # Phase 1: Try replacing bare umbrella imports (e.g. `import Mathlib` / `import Mathlib.Tactic`)
        if expand_umbrellas:
            umbrellas_present = [ln for ln in working_imports if _extract_mod_name(ln) in UMBRELLA_IMPORTS]
            if umbrellas_present:
                inferred = _infer_umbrella_candidates(body, available_mods)
                non_umbrella = [ln for ln in working_imports if _extract_mod_name(ln) not in UMBRELLA_IMPORTS]
                cand_seen = {_extract_mod_name(ln) for ln in non_umbrella}
                cand_imports = list(non_umbrella)
                for m in inferred:
                    if m not in cand_seen:
                        cand_seen.add(m)
                        cand_imports.append(f"public import {m}")
                ok_exp, exp_err = _try_compile(cand_imports)
                if ok_exp:
                    expanded_umbrellas = [_extract_mod_name(ln) for ln in umbrellas_present]
                    working_imports = cand_imports
                else:
                    warnings.append(
                        "Automatic umbrella expansion did not cover all symbols in body; "
                        f"falling back to original imports ({exp_err.splitlines()[0] if exp_err else 'compile error'})"
                    )

        # Phase 2: Baseline compilation check
        base_ok, base_err = _try_compile(working_imports)
        if not base_ok:
            return {
                "ok": False,
                "compile_ok": False,
                "error": base_err[:600] or "Lean compilation failed on baseline imports",
                "original_imports": original_mods,
                "shaken_imports": [_extract_mod_name(ln) for ln in working_imports],
                "removed_imports": [],
                "expanded_umbrellas": expanded_umbrellas,
                "adapted_source": _render_source(working_imports, body),
                "warnings": warnings,
            }

        # Phase 3: Deterministic reverse greedy delta-pruning of unused imports
        removed: list[str] = []
        i = len(working_imports) - 1
        while i >= 0:
            candidate_mod = _extract_mod_name(working_imports[i])
            trial = working_imports[:i] + working_imports[i + 1 :]
            ok_trial, _ = _try_compile(trial)
            if ok_trial:
                working_imports = trial
                removed.append(candidate_mod)
            i -= 1
        removed.reverse()

        final_src = _render_source(working_imports, body)
        shaken_mods = [_extract_mod_name(ln) for ln in working_imports]
        return {
            "ok": True,
            "compile_ok": True,
            "error": "",
            "original_imports": original_mods,
            "shaken_imports": shaken_mods,
            "removed_imports": removed,
            "expanded_umbrellas": expanded_umbrellas,
            "adapted_source": final_src,
            "warnings": warnings,
        }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Lemmarium Lean 4.36.0 Import Shaker")
    ap.add_argument("--file", required=True, help="Input Lean source file")
    ap.add_argument("--mod-name", default="U_0000000000000000.ShakeProbe")
    ap.add_argument("--dep-stub", action="append", default=[], help="Repeatable MOD_NAME=PATH_TO_STUB.lean")
    ap.add_argument("--foundation-dir", default=None)
    ap.add_argument("--lean-bin", default=None)
    ap.add_argument("--use-bwrap", action="store_true")
    ap.add_argument("--use-cgroup", action="store_true")
    ap.add_argument("--no-expand-umbrella", action="store_true")
    ap.add_argument("--timeout", type=int, default=45)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    raw_src = Path(args.file).read_text(encoding="utf-8")
    dep_stubs: list[tuple[str, str]] = []
    for entry in args.dep_stub:
        if "=" not in entry:
            print(json.dumps({"ok": False, "error": f"Invalid --dep-stub {entry!r} (expected MOD=FILE)"}))
            return 2
        dm, fp = entry.split("=", 1)
        dep_stubs.append((dm.strip(), Path(fp.strip()).read_text(encoding="utf-8")))

    rep = shake_source(
        raw_src,
        mod_name=args.mod_name,
        dep_stubs=dep_stubs,
        foundation_dir=args.foundation_dir,
        lean_bin=args.lean_bin,
        use_bwrap=args.use_bwrap,
        use_cgroup=args.use_cgroup,
        expand_umbrellas=not args.no_expand_umbrella,
        timeout_per_try=args.timeout,
    )
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"shake ok={rep['ok']} | imports: {len(rep['original_imports'])} -> {len(rep['shaken_imports'])} (removed={rep['removed_imports']})")
        if rep.get("error"):
            print(f"error: {rep['error']}", file=sys.stderr)
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
