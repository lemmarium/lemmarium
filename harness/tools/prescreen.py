#!/usr/bin/env python3
"""
SPEC-02 §2.1 Hardened Lexer-Aware 10ms Static Pre-Screen.

- Full interpolation-stack + char-literal + guillemet-unwrapping scanner.
- Preserves `{...}` expression holes inside interpolated strings `s!"{...}"` as live code.
- Unwraps `«...»` guillemet identifiers so `public import «Lean»` and `Lemmarium.«Stub»` cannot hide.
- Token-stream scanning across newlines (eliminating line-anchored regex bypasses).
- Enforces forbidden tokens, namespaces, imports, `set_option`, and `<= 128` top-level declarations.
"""
from __future__ import annotations

import argparse
import re
import time
from pathlib import Path

from . import canonicalize as canon

FORBIDDEN_TOKENS = {
    "meta",
    "run_cmd", "run_tac", "run_elab", "run_meta", "run_io",
    "by_elab", "by_elabq", "include_str",
    "evalTerm", "evalExpr", "evalConst",
    "dbg_trace", "dbgTrace", "dbgTraceVal", "dbgSleep", "Task",
    "#eval", "#reduce", "#check", "#check_failure", "#check_tactic", "#check_simp",
    "#print", "#guard", "#guard_msgs", "#synth", "#exit",
    "#lint", "#find", "#help", "#where", "#align", "#explode", "#loogle",
    "#min_imports", "#count_heartbeats", "#version", "#show_term",
    "#discr_tree_simp_key", "#discr_tree_key", "#whnf", "#simp", "#conv",
    "#dsimp", "#aesop", "#norm_num", "#ring", "#omega", "#decide", "#time",
    "elab", "elab_rules", "macro", "macro_rules", "syntax", "declare_syntax_cat",
    "command_elab", "term_elab", "builtin_command_elab", "builtin_term_elab",
    "builtin_tactic", "builtin_macro", "macro_attr",
    "simproc", "dsimproc", "builtin_simproc", "builtin_dsimproc",
    "simproc_decl", "dsimproc_decl",
    "initialize", "builtin_initialize", "builtin_init",
    "register_simp_attr", "register_tactic_extension", "register_label_attr",
    "register_option", "register_linter_set", "register_error_explanation",
    "derive_handler", "delab", "app_delab", "unexpander", "app_unexpander",
    "widget_module", "linter",
    "csimp", "extern", "unsafe", "implemented_by",
    "partial", "local_elab",
    "axiom", "sorry", "sorryAx", "admit", "native_decide", "mutual",
    "__LMR_PROOF_ERASED__",
}
FORBIDDEN_ATTR_TOKENS = {
    "tactic", "init", "export", "macro", "elab", "command_elab", "term_elab",
    "builtin_command_elab", "builtin_term_elab", "builtin_tactic", "builtin_macro",
    "builtin_init", "macro_attr", "simproc", "dsimproc", "builtin_simproc",
    "builtin_dsimproc", "csimp", "extern", "implemented_by",
    "delab", "app_delab", "unexpander", "app_unexpander",
    "widget_module", "linter", "derive_handler",
}
FORBIDDEN_NS_PREFIXES = (
    "Lemmarium",
    "Lemmarium.Stub",
    "Lemmarium.Harness",
    "LeanExport",
    "_LmrWrap",
    "Lean",
    "Lean.Elab",
    "Lean.ofReduceBool",
    "Lean.trustCompiler",
    "IO",
    "IO.FS",
    "IO.Process",
    "IO.getEnv",
    "BaseIO",
    "EIO",
    "EST",
    "RealWorld",
    "Task",
    "System",
    "Lake",
    "Init.System",
    "Std.Internal.UV",
    "Std.Net",
    "Std.Time",
    "Std.Process",
    "Mathlib.Tactic.RunTac",
    "Mathlib.Tactic.RunCmd",
)
FORBIDDEN_IMPORTS = (
    "Lean",
    "Lake",
    "IO",
    "BaseIO",
    "EIO",
    "EST",
    "RealWorld",
    "System",
    "Lemmarium",
    "LeanExport",
    "_LmrWrap",
    "Init.System",
    "Init.System.IO",
    "Init.System.FilePath",
    "Init.System.Platform",
    "Std.Internal.UV",
    "Std.Net",
    "Std.Time",
    "Std.Process",
    "Mathlib.Tactic.RunTac",
    "Mathlib.Tactic.RunCmd",
)
def _is_safe_math_option(opt: str) -> bool:
    """Strict allowlist matching `Lemmarium.Profile.isSafeMathOption` & Rust `bundles.rs`."""
    return opt.startswith("linter.") or opt in ("quotPrecheck", "tactic.hygienic")


_COL0_HASH_CMD_RE = re.compile(r"(?m)^#[A-Za-z_][A-Za-z0-9_]*")
DECL_KEYWORDS = {
    "theorem", "lemma", "def", "abbrev", "structure", "inductive", "class", "instance", "example", "opaque",
}
_SCOPE_NON_NAME_KEYWORDS = {
    "public", "private", "protected", "noncomputable", "scoped", "local", "meta",
    "theorem", "lemma", "def", "abbrev", "structure", "inductive", "class", "instance",
    "example", "opaque", "axiom", "variable", "universe", "open", "include", "omit",
    "namespace", "section", "end", "set_option", "attribute", "import", "module",
    "infix", "infixl", "infixr", "prefix", "postfix", "notation", "mixfix",
    "macro", "macro_rules", "syntax", "elab", "elab_rules", "run_cmd", "where",
}
MAX_TOPLEVEL_DECLS = 128


def strip_protected_literals_for_prescreen(src: str) -> str:
    """Blank inert string/char/comment payloads while keeping `{...}` interp holes and unwrapping `«...»`."""
    out: list[str] = []
    i = 0
    n = len(src)

    def scan_interp() -> None:
        nonlocal i
        out.append(" ")
        while i < n:
            c = src[i]
            if c == "\\":
                i += 2
            elif c == '"':
                out.append(" ")
                i += 1
                return
            elif c == "{":
                out.append(" { ")
                i += 1
                scan_code(brace_stop=True)
                out.append(" } ")
            else:
                i += 1

    def scan_code(brace_stop: bool) -> None:
        nonlocal i
        brace_depth = 0
        while i < n:
            ch = src[i]
            # 1. Raw string r#*"..."#*
            if ch == "r" and (i == 0 or not canon.is_ident_cont(src[i - 1])):
                j = i + 1
                while j < n and src[j] == "#":
                    j += 1
                if j < n and src[j] == '"':
                    hashes = j - (i + 1)
                    close = '"' + ("#" * hashes)
                    ci = src.find(close, j + 1)
                    if ci != -1:
                        out.append(" ")
                        i = ci + len(close)
                        continue
            # 2. Interpolated string <ident>!"...{...}..."
            if ch == '"' and i >= 2 and src[i - 1] == "!" and canon.is_ident_cont(src[i - 2]):
                i += 1
                scan_interp()
                continue
            # 3. Normal string "..."
            if ch == '"':
                out.append(" ")
                i += 1
                while i < n:
                    if src[i] == "\\":
                        i += 2
                    elif src[i] == '"':
                        i += 1
                        break
                    else:
                        i += 1
                continue
            # 4. Char literal '...' (closed & valid only; Mathlib `''`, `∑'`, `∏'`, `⁻¹'`, `a[i]'h` fall through)
            j = canon.try_match_char_literal(src, i)
            if j is not None:
                out.append(" ")
                i = j + 1
                continue
            # 5. Guillemet identifier «...» -> UNWRAP delimiters so identifier text stays visible
            if ch == "\u00ab":
                j = src.find("\u00bb", i + 1)
                if j != -1:
                    out.append(src[i + 1 : j])
                    i = j + 1
                    continue
            # 6. Comments (defense-in-depth)
            if ch == "-" and i + 1 < n and src[i + 1] == "-":
                i += 2
                while i < n and src[i] != "\n":
                    i += 1
                continue
            if ch == "/" and i + 1 < n and src[i + 1] == "-":
                depth = 1
                i += 2
                while i < n and depth > 0:
                    if src[i] == "/" and i + 1 < n and src[i + 1] == "-":
                        depth += 1
                        i += 2
                    elif src[i] == "-" and i + 1 < n and src[i + 1] == "/":
                        depth -= 1
                        i += 2
                    else:
                        i += 1
                out.append(" ")
                continue
            # 7. Interpolation brace termination
            if brace_stop:
                if ch == "{":
                    brace_depth += 1
                    out.append(ch)
                    i += 1
                    continue
                if ch == "}":
                    if brace_depth == 0:
                        i += 1
                        return
                    brace_depth -= 1
                    out.append(ch)
                    i += 1
                    continue
            out.append(ch)
            i += 1

    scan_code(brace_stop=False)
    return "".join(out)


def _matches_forbidden_ns(name: str) -> bool:
    norm = name[7:] if name.startswith("_root_.") else name
    for pfx in FORBIDDEN_NS_PREFIXES:
        if norm == pfx or norm.startswith(pfx + "."):
            return True
    return False


def _iter_attr_blocks(code: str) -> list[str]:
    """Extract balanced `[...]` payloads from every `@[...]` and `attribute [...]` directive."""
    blocks: list[str] = []
    n = len(code)
    for m in re.finditer(r"@\s*\[|\battribute\s*\[", code):
        start = m.end()
        depth = 1
        j = start
        while j < n and depth > 0:
            if code[j] == "[":
                depth += 1
            elif code[j] == "]":
                depth -= 1
            j += 1
        blocks.append(code[start : j - 1 if depth == 0 else j])
    return blocks


def static_prescreen(raw_src: str) -> tuple[bool, str, float]:
    """Run SPEC-02 §2.1 static pre-screen; returns `(ok, reason, elapsed_ms)`."""
    t0 = time.perf_counter()
    try:
        canon.verify_canonical_source(raw_src.encode("utf-8"))
    except ValueError as exc:
        return False, f"NOT_CANONICAL: {exc}", (time.perf_counter() - t0) * 1000.0

    code = strip_protected_literals_for_prescreen(raw_src)

    # Reject dangerous metaprogramming attribute targets inside `@[...]` and `attribute [...]` (R2D-01)
    for blk in _iter_attr_blocks(code):
        attr_toks = re.findall(r"[A-Za-z_][A-Za-z0-9_']*(?:\.[A-Za-z_][A-Za-z0-9_']*)*", blk)
        for atok in attr_toks:
            anorm = atok[7:] if atok.startswith("_root_.") else atok
            alast = anorm.rsplit(".", 1)[-1]
            if anorm in FORBIDDEN_ATTR_TOKENS or alast in FORBIDDEN_ATTR_TOKENS:
                return False, f"FORBIDDEN_ATTRIBUTE: {atok}", (time.perf_counter() - t0) * 1000.0

    # Reject any column-0 top-level `#command` (unknown `#foo` commands at top level),
    # while permitting Mathlib cardinality prefix notation (`#S`, `#A`, `#T`, `#t`) inside expressions.
    # Known Lean/Mathlib `#` commands anywhere (including after `in` / `;`) are blocked via `FORBIDDEN_TOKENS`,
    # and Layer-2 `Profile.lean` enforces a strict command-kind allowlist before `elabCommand`.
    m_col0_hash = _COL0_HASH_CMD_RE.search(code)
    if m_col0_hash:
        return False, f"FORBIDDEN_HASH_COMMAND: {m_col0_hash.group(0)}", (time.perf_counter() - t0) * 1000.0

    tokens = re.findall(r"#[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_']*(?:\.[A-Za-z_][A-Za-z0-9_']*)*", code)

    n_tok = len(tokens)
    scope_stack: list[tuple[str, str]] = []

    def _active_ns() -> str:
        return ".".join(seg for kind, seg in scope_stack if kind == "ns")

    for idx, tok in enumerate(tokens):
        norm = tok[7:] if tok.startswith("_root_.") else tok
        if _matches_forbidden_ns(norm):
            return False, f"FORBIDDEN_NAMESPACE: {tok}", (time.perf_counter() - t0) * 1000.0
        if tok in FORBIDDEN_TOKENS or norm in FORBIDDEN_TOKENS:
            if tok.startswith("#"):
                return False, f"FORBIDDEN_HASH_COMMAND: {tok}", (time.perf_counter() - t0) * 1000.0
            return False, f"FORBIDDEN_TOKEN: {tok}", (time.perf_counter() - t0) * 1000.0
        last_seg = norm.rsplit(".", 1)[-1]
        if last_seg in (
            "sorryAx", "__LMR_PROOF_ERASED__", "ofReduceBool", "trustCompiler",
            "run_tac", "run_cmd", "run_elab", "run_meta", "run_io",
            "by_elab", "by_elabq", "include_str",
            "evalTerm", "evalExpr", "evalConst",
            "dbg_trace", "dbgTrace", "dbgTraceVal", "dbgSleep", "Task",
        ):
            return False, f"FORBIDDEN_TOKEN: {tok}", (time.perf_counter() - t0) * 1000.0

        # Track nested `namespace` / `section` / `end` scopes (P3D-06: catches split namespaces!)
        if tok == "namespace" and idx + 1 < n_tok:
            ns_tok = tokens[idx + 1]
            ns_norm = ns_tok[7:] if ns_tok.startswith("_root_.") else ns_tok
            for seg in ns_norm.split("."):
                if seg:
                    scope_stack.append(("ns", seg))
            cur_ns = _active_ns()
            if cur_ns and _matches_forbidden_ns(cur_ns):
                return False, f"FORBIDDEN_NAMESPACE: {cur_ns}", (time.perf_counter() - t0) * 1000.0
        elif tok == "section":
            if idx + 1 < n_tok and tokens[idx + 1] not in _SCOPE_NON_NAME_KEYWORDS and not tokens[idx + 1].startswith("#"):
                scope_stack.append(("sec", tokens[idx + 1]))
            else:
                scope_stack.append(("sec", ""))
        elif tok == "end":
            if idx + 1 < n_tok and tokens[idx + 1] not in _SCOPE_NON_NAME_KEYWORDS and not tokens[idx + 1].startswith("#"):
                end_segs = tokens[idx + 1].split(".")
                if len(end_segs) <= len(scope_stack) and [s for _, s in scope_stack[-len(end_segs):]] == end_segs:
                    del scope_stack[-len(end_segs):]
                elif scope_stack and scope_stack[-1][0] == "sec":
                    scope_stack.pop()
                elif scope_stack:
                    del scope_stack[-min(len(end_segs), len(scope_stack)):]
            elif scope_stack:
                scope_stack.pop()
        elif tok in DECL_KEYWORDS and idx + 1 < n_tok:
            cur_ns = _active_ns()
            if cur_ns:
                nxt_decl = tokens[idx + 1]
                if not nxt_decl.startswith("_root_.") and nxt_decl not in _SCOPE_NON_NAME_KEYWORDS:
                    cand_full = f"{cur_ns}.{nxt_decl}"
                    if _matches_forbidden_ns(cand_full):
                        return False, f"FORBIDDEN_NAMESPACE: {cand_full}", (time.perf_counter() - t0) * 1000.0

        # Hardened import screening: reject `meta import`, `import all`, bare `Mathlib`, and forbidden roots
        if tok == "import":
            if idx > 0 and tokens[idx - 1] == "meta":
                return False, "FORBIDDEN_IMPORT: meta import", (time.perf_counter() - t0) * 1000.0
            if idx + 1 < n_tok:
                nxt = tokens[idx + 1]
                if nxt == "all":
                    mod_after_all = tokens[idx + 2] if idx + 2 < n_tok else ""
                    if mod_after_all == "Mathlib":
                        return False, "FORBIDDEN_IMPORT: import all Mathlib", (time.perf_counter() - t0) * 1000.0
                    for fimp in FORBIDDEN_IMPORTS:
                        if mod_after_all == fimp or mod_after_all.startswith(fimp + "."):
                            return False, f"FORBIDDEN_IMPORT: import all {mod_after_all}", (time.perf_counter() - t0) * 1000.0
                    return False, "FORBIDDEN_IMPORT: import all", (time.perf_counter() - t0) * 1000.0
                if nxt == "meta":
                    return False, "FORBIDDEN_IMPORT: meta import", (time.perf_counter() - t0) * 1000.0
                mod = nxt
                if mod == "Mathlib":
                    return False, "FORBIDDEN_IMPORT: bare Mathlib", (time.perf_counter() - t0) * 1000.0
                for fimp in FORBIDDEN_IMPORTS:
                    if mod == fimp or mod.startswith(fimp + "."):
                        return False, f"FORBIDDEN_IMPORT: {mod}", (time.perf_counter() - t0) * 1000.0

        if tok == "set_option":
            opt = tokens[idx + 1] if idx + 1 < n_tok else ""
            if not opt or not _is_safe_math_option(opt):
                return False, f"FORBIDDEN_SET_OPTION: {opt or '<missing>'}", (time.perf_counter() - t0) * 1000.0

    # Token-stream declaration counting (catches indented and single-line packed declarations!)
    code_no_attrs = re.sub(r"(?:@|\battribute\s*)\[[^\]]*\]", " ", code)
    decl_tokens = re.findall(r"#[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_']*(?:\.[A-Za-z_][A-Za-z0-9_']*)*", code_no_attrs)
    decl_count = 0
    prev_tok = ""
    for dtok in decl_tokens:
        if dtok in DECL_KEYWORDS:
            if dtok == "inductive" and prev_tok == "class":
                pass  # `class inductive` is a single declaration
            else:
                decl_count += 1
        prev_tok = dtok
    if decl_count > MAX_TOPLEVEL_DECLS:
        return False, f"TOO_MANY_DECLS: {decl_count} > {MAX_TOPLEVEL_DECLS}", (time.perf_counter() - t0) * 1000.0

    return True, "OK", (time.perf_counter() - t0) * 1000.0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Lemmarium SPEC-02 §2.1 Static Pre-Screen")
    ap.add_argument("path", help="Canonical .lean file to screen")
    args = ap.parse_args(argv)
    src = Path(args.path).read_text(encoding="utf-8")
    ok, reason, ms = static_prescreen(src)
    print(f"{'PASS' if ok else 'REJECT'} ({ms:.3f} ms): {reason}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
