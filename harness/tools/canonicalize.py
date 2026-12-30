#!/usr/bin/env python3
"""
SPEC-02 §1 Reference Lean 4.36.0 Source Canonicalizer & RFC 8949 Canonical CBOR Helpers.

Bit-for-bit aligned with `specs/spec-vectors/verify_vectors.py`:
- Exact Lean 4.36.0 `Lean.isIdRest` (`isLetterLike`, `isSubScriptAlnum`, plus `»` U+00BB).
- Full interpolation-stack lexer handling raw strings `r#*"..."#*`, interpolated strings
  `<ident>!"...{...}..."`, normal strings `"..."`, char literals `'...'`, guillemet
  identifiers `«...»`, line comments `-- ...`, and layout-preserving nested block
  comments `/- ... -/`.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path


def cbor_head(major: int, n: int) -> bytes:
    if n < 0:
        raise ValueError(f"negative length/uint {n}")
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 256:
        return bytes([(major << 5) | 24, n])
    if n < 65536:
        return bytes([(major << 5) | 25]) + n.to_bytes(2, "big")
    if n < 2**32:
        return bytes([(major << 5) | 26]) + n.to_bytes(4, "big")
    if n < 2**64:
        return bytes([(major << 5) | 27]) + n.to_bytes(8, "big")
    raise OverflowError(n)


def enc_cbor(v) -> bytes:
    """RFC 8949 §4.2.1 Deterministic CBOR encoder matching `Lemmarium.Crypto.encCbor`."""
    if v is None:
        return b"\xf6"
    if isinstance(v, bool):
        return b"\xf5" if v else b"\xf4"
    if isinstance(v, int):
        if v >= 0:
            return cbor_head(0, v)
        return cbor_head(1, -1 - v)
    if isinstance(v, (bytes, bytearray)):
        return cbor_head(2, len(v)) + bytes(v)
    if isinstance(v, str):
        b = v.encode("utf-8")
        return cbor_head(3, len(b)) + b
    if isinstance(v, (list, tuple)):
        return cbor_head(4, len(v)) + b"".join(enc_cbor(x) for x in v)
    if isinstance(v, dict):
        pairs = sorted((enc_cbor(k), enc_cbor(val)) for k, val in v.items())
        return cbor_head(5, len(pairs)) + b"".join(k + val for k, val in pairs)
    raise TypeError(type(v))


def sha256_bytes(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_letter_like(cp: int) -> bool:
    """Exact Lean 4.36.0 `Lean.isLetterLike` character ranges (excludes `⟨`, `⟩`, `→`, `λ`, `Π`, `Σ`)."""
    return (
        (945 <= cp <= 969 and cp != 955)
        or (913 <= cp <= 937 and cp != 928 and cp != 931)
        or (970 <= cp <= 1019)
        or (7936 <= cp <= 8190)
        or (8448 <= cp <= 8527)
        or (119964 <= cp <= 120223)
        or (192 <= cp <= 255 and cp != 215 and cp != 247)
        or (256 <= cp <= 383)
    )


def _is_subscript_alnum(cp: int) -> bool:
    """Exact Lean 4.36.0 `Lean.isSubScriptAlnum` character ranges."""
    return (
        (0x2080 <= cp <= 0x2089)
        or (8336 <= cp <= 8348)
        or (7522 <= cp <= 7530)
        or cp == 11388
    )


def is_ident_cont(c: str) -> bool:
    """Exact Lean 4.36.0 `Lean.isIdRest` (+ closing guillemet `»` U+00BB)."""
    cp = ord(c)
    return (
        (c.isascii() and (c.isalnum() or c in ("_", "'", "?", "!")))
        or cp == 0x00BB
        or _is_letter_like(cp)
        or _is_subscript_alnum(cp)
    )


_CHAR_LIT_FORBIDDEN_PREV = frozenset(("]", "'", "\u2211", "\u220f", "\u00b9"))


def try_match_char_literal(src: str, i: int) -> int | None:
    """Return closing `'` index if `src[i]` starts a valid closed Lean 4 char literal, else `None`.

    Leaves Mathlib/Lean apostrophe operators (`f '' S`, `∑' n`, `∏' n`, `f ⁻¹' S`, `a[i]'h`) intact.
    """
    n = len(src)
    if i >= n or src[i] != "'":
        return None
    if i > 0:
        prev = src[i - 1]
        if is_ident_cont(prev) or prev in _CHAR_LIT_FORBIDDEN_PREV:
            return None
    j = i + 1
    if j >= n:
        return None
    hex_digits = "0123456789abcdefABCDEF"
    if src[j] == "\\":
        j += 1
        if j >= n:
            return None
        esc = src[j]
        if esc == "x":
            if j + 2 >= n or not all(c in hex_digits for c in src[j + 1 : j + 3]):
                return None
            j += 3
        elif esc == "u":
            if j + 4 >= n or not all(c in hex_digits for c in src[j + 1 : j + 5]):
                return None
            j += 5
        elif esc in ("\\", "n", "r", "t", "'", '"', "0"):
            j += 1
        else:
            return None
    else:
        if src[j] in ("\n", "'") or ord(src[j]) < 0x20:
            return None
        j += 1
    if j < n and src[j] == "'":
        return j
    return None


def canonicalize_lean_source(src: str) -> str:
    """Reference Lean 4.36.0 canonicalizer (SPEC-02 §1)."""
    if src.startswith("\ufeff"):
        src = src[1:]
    src = src.replace("\r\n", "\n").replace("\r", "\n")

    out: list[tuple[str, bool]] = []
    i = 0
    n = len(src)
    sep_chars = set(" \t\n()[]{},;")
    hex_digits = set("0123456789abcdefABCDEF")

    def line_col(pos: int) -> int:
        nl = src.rfind("\n", 0, pos)
        return pos - (nl + 1)

    def is_line_indent_prefix(pos: int) -> bool:
        nl = src.rfind("\n", 0, pos)
        return all(c == " " for c in src[nl + 1 : pos])

    def scan_interp_str() -> None:
        nonlocal i
        while i < n:
            c = src[i]
            if ord(c) < 0x20 and c not in ("\n", "\t"):
                raise ValueError("Control character inside interpolated string literal")
            if c == "\\":
                if i + 1 >= n:
                    raise ValueError("Unclosed escape in interpolated string literal")
                nxt = src[i + 1]
                if ord(nxt) < 0x20 and nxt not in ("\n", "\t"):
                    raise ValueError("Control character in interpolated string escape")
                out.append((c, True))
                out.append((nxt, True))
                i += 2
            elif c == '"':
                out.append((c, True))
                i += 1
                return
            elif c == "{":
                out.append((c, True))
                i += 1
                scan_code(brace_stop=True)
            else:
                out.append((c, True))
                i += 1
        raise ValueError("Unclosed interpolated string literal")

    def scan_code(brace_stop: bool) -> None:
        nonlocal i
        brace_depth = 0
        while i < n:
            ch = src[i]

            # 1. Raw string literal: r#*"..."#*
            if ch == "r" and (i == 0 or not is_ident_cont(src[i - 1])):
                j = i + 1
                while j < n and src[j] == "#":
                    j += 1
                if j < n and src[j] == '"':
                    hashes = j - (i + 1)
                    closing = '"' + ("#" * hashes)
                    close_idx = src.find(closing, j + 1)
                    if close_idx == -1:
                        raise ValueError("Unclosed raw string literal")
                    end_idx = close_idx + len(closing)
                    for c in src[i:end_idx]:
                        if ord(c) < 0x20 and c not in ("\n", "\t"):
                            raise ValueError("Control character inside raw string literal")
                        out.append((c, True))
                    i = end_idx
                    continue

            # 2. Interpolated string literal: <ident>!"...{...}..."
            if (
                ch == '"'
                and i >= 2
                and src[i - 1] == "!"
                and is_ident_cont(src[i - 2])
                and out
                and not out[-1][1]
                and out[-1][0] == "!"
            ):
                out.append((ch, True))
                i += 1
                scan_interp_str()
                continue

            # 3. Normal string literal: "..."
            if ch == '"':
                out.append((ch, True))
                i += 1
                closed = False
                while i < n:
                    c = src[i]
                    if ord(c) < 0x20 and c not in ("\n", "\t"):
                        raise ValueError("Control character inside string literal")
                    if c == "\\":
                        if i + 1 >= n:
                            raise ValueError("Unclosed escape in string literal")
                        nxt = src[i + 1]
                        if ord(nxt) < 0x20 and nxt not in ("\n", "\t"):
                            raise ValueError("Control character in string escape")
                        out.append((c, True))
                        out.append((nxt, True))
                        i += 2
                    elif c == '"':
                        out.append((c, True))
                        i += 1
                        closed = True
                        break
                    else:
                        out.append((c, True))
                        i += 1
                if not closed:
                    raise ValueError("Unclosed string literal")
                continue

            # 4. Char literal: '...' (closed & valid only; Mathlib `''`, `∑'`, `∏'`, `⁻¹'`, `a[i]'h` fall through)
            j = try_match_char_literal(src, i)
            if j is not None:
                for c in src[i : j + 1]:
                    out.append((c, True))
                i = j + 1
                continue

            # 5. Guillemet quoted identifier: «...»
            if ch == "\u00ab":
                j = i + 1
                while j < n and src[j] != "\u00bb":
                    if src[j] == "\n" or ord(src[j]) < 0x20:
                        raise ValueError("Newline or control char inside guillemet identifier")
                    j += 1
                if j >= n:
                    raise ValueError("Unclosed guillemet identifier")
                for c in src[i : j + 1]:
                    out.append((c, True))
                i = j + 1
                continue

            # 6. Line comment: -- ...
            if ch == "-" and i + 1 < n and src[i + 1] == "-":
                i += 2
                while i < n and src[i] != "\n":
                    i += 1
                continue

            # 7. Nested block comment: /- ... -/ (layout-preserving)
            if ch == "/" and i + 1 < n and src[i + 1] == "-":
                start_pos = i
                left_char = out[-1][0] if out else " "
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
                if depth != 0:
                    raise ValueError("Unclosed nested block comment '/-'")
                end_pos = i
                has_newline = "\n" in src[start_pos:end_pos]
                k = end_pos
                while k < n and src[k] == " ":
                    k += 1
                has_code_after_on_line = k < n and src[k] != "\n"
                if has_newline:
                    if has_code_after_on_line:
                        col = line_col(end_pos)
                        out.append(("\n", False))
                        for _ in range(col):
                            out.append((" ", False))
                else:
                    if is_line_indent_prefix(start_pos) and has_code_after_on_line:
                        for _ in range(end_pos - start_pos):
                            out.append((" ", False))
                    else:
                        right_char = src[end_pos] if end_pos < n else " "
                        if left_char not in sep_chars and right_char not in sep_chars:
                            out.append((" ", False))
                continue

            # 8. Brace nesting inside interpolated string expression hole { ... }
            if brace_stop:
                if ch == "{":
                    brace_depth += 1
                    out.append((ch, False))
                    i += 1
                    continue
                if ch == "}":
                    out.append((ch, True if brace_depth == 0 else False))
                    i += 1
                    if brace_depth == 0:
                        return
                    brace_depth -= 1
                    continue

            if ord(ch) < 0x20 and ch not in ("\n", "\t"):
                raise ValueError(f"Forbidden ASCII control character 0x{ord(ch):02x}")
            out.append((ch, False))
            i += 1

        if brace_stop:
            raise ValueError("Unclosed interpolation brace '{' in interpolated string")

    scan_code(brace_stop=False)

    logical_lines: list[list[tuple[str, bool]]] = [[]]
    for item in out:
        if item[0] == "\n" and not item[1]:
            logical_lines.append([])
        else:
            logical_lines[-1].append(item)

    cleaned_lines: list[str] = []
    for line in logical_lines:
        while line and not line[-1][1] and line[-1][0] in (" ", "\t"):
            line.pop()
        for c, prot in line:
            if not prot and c == "\t":
                raise ValueError("Tab character forbidden outside string literals")
        cleaned_lines.append("".join(c for c, _ in line))

    while cleaned_lines and cleaned_lines[0] == "":
        cleaned_lines.pop(0)
    while cleaned_lines and cleaned_lines[-1] == "":
        cleaned_lines.pop()
    if not cleaned_lines:
        raise ValueError("Empty canonical Lean source")

    collapsed: list[str] = []
    prev_empty = False
    for ln in cleaned_lines:
        if ln == "":
            if not prev_empty:
                collapsed.append("")
            prev_empty = True
        else:
            collapsed.append(ln)
            prev_empty = False
    return "\n".join(collapsed) + "\n"


def verify_canonical_source(raw_bytes: bytes) -> None:
    """Read-only SPEC-02 §1 canonical source validator."""
    if not raw_bytes:
        raise ValueError("empty source")
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise ValueError("UTF-8 BOM forbidden")
    if b"\r" in raw_bytes or b"\x00" in raw_bytes:
        raise ValueError("CR or NUL byte forbidden")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid UTF-8") from exc
    if canonicalize_lean_source(text) != text:
        raise ValueError("source is not canonical")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Lemmarium Lean 4.36.0 source canonicalizer (SPEC-02 §1)")
    ap.add_argument("path", help="Input .lean file")
    ap.add_argument("--check", action="store_true", help="Verify file is already canonical (exit 0/1)")
    ap.add_argument("-o", "--output", help="Write canonicalized output to file (default stdout)")
    args = ap.parse_args(argv)
    raw = Path(args.path).read_bytes()
    if args.check:
        try:
            verify_canonical_source(raw)
            print("CANONICAL")
            return 0
        except ValueError as exc:
            print(f"NON_CANONICAL: {exc}", file=sys.stderr)
            return 1
    out = canonicalize_lean_source(raw.decode("utf-8"))
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
