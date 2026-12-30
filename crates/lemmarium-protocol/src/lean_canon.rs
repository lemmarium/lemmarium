//! Exact Lean 4.36.0 interpolation-stack source canonicalizer (`SPEC-02 §1`, `L01 Option A`).
//!
//! Byte-for-byte parity with `specs/spec-vectors/verify_vectors.py::canonicalize_lean_source`
//! and `harness/tools/canonicalize.py`, including exact `Lean.isLetterLike` / `Lean.isSubScriptAlnum` / `Lean.isIdRest`
//! character classes so Unicode brackets (`⟨`, `⟩`) never break `'"'` or `r#"..."#`.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

/// Maximum allowed nested interpolated-string depth (`s!"{s!"{...}"}"`) before rejecting.
pub const MAX_INTERP_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanonicalSourceError {
    EmptySource,
    BomForbidden,
    CrOrNulForbidden,
    InvalidUtf8,
    NotCanonical,
    ControlChar,
    TabOutsideString,
    UnclosedString,
    UnclosedInterpString,
    UnclosedInterpBrace,
    InterpDepthExceeded,
    UnclosedRawString,
    UnclosedCharLiteral,
    InvalidCharEscape,
    UnclosedGuillemet,
    UnclosedBlockComment,
}

impl fmt::Display for CanonicalSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for CanonicalSourceError {}

#[inline]
fn is_letter_like(cp: u32) -> bool {
    ((945..=969).contains(&cp) && cp != 955)
        || ((913..=937).contains(&cp) && cp != 928 && cp != 931)
        || (970..=1019).contains(&cp)
        || (7936..=8190).contains(&cp)
        || (8448..=8527).contains(&cp)
        || (119_964..=120_223).contains(&cp)
        || ((192..=255).contains(&cp) && cp != 215 && cp != 247)
        || (256..=383).contains(&cp)
}

#[inline]
fn is_subscript_alnum(cp: u32) -> bool {
    (0x2080..=0x2089).contains(&cp)
        || (8336..=8348).contains(&cp)
        || (7522..=7530).contains(&cp)
        || cp == 11_388
}

#[inline]
pub(crate) fn is_ident_cont(c: char) -> bool {
    let cp = c as u32;
    (c.is_ascii() && (c.is_ascii_alphanumeric() || matches!(c, '_' | '\'' | '?' | '!')))
        || cp == 0x00BB
        || is_letter_like(cp)
        || is_subscript_alnum(cp)
}

#[inline]
fn is_sep(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';')
}

struct Lexer {
    chars: Vec<char>,
    i: usize,
    out: Vec<(char, bool)>, // (char, protected_literal)
}

enum LexFrame {
    Code { brace_stop: bool, brace_depth: usize },
    InterpStr,
}

impl Lexer {
    fn line_col(&self, pos: usize) -> usize {
        let mut p = pos;
        while p > 0 {
            if self.chars[p - 1] == '\n' {
                return pos - p;
            }
            p -= 1;
        }
        pos
    }

    fn is_line_indent_prefix(&self, pos: usize) -> bool {
        let mut p = pos;
        while p > 0 && self.chars[p - 1] != '\n' {
            p -= 1;
            if self.chars[p] != ' ' {
                return false;
            }
        }
        true
    }

    /// Iterative heap-stack lexer with explicit `MAX_INTERP_DEPTH` bound (eliminates unbounded
    /// mutual recursion between code and interpolated-string scanning).
    fn scan_all(&mut self) -> Result<(), CanonicalSourceError> {
        let n = self.chars.len();
        let mut stack: Vec<LexFrame> = vec![LexFrame::Code {
            brace_stop: false,
            brace_depth: 0,
        }];
        let mut interp_depth: usize = 0;

        while let Some(frame) = stack.last_mut() {
            match frame {
                LexFrame::InterpStr => {
                    if self.i >= n {
                        return Err(CanonicalSourceError::UnclosedInterpString);
                    }
                    let c = self.chars[self.i];
                    if (c as u32) < 0x20 && c != '\n' && c != '\t' {
                        return Err(CanonicalSourceError::ControlChar);
                    }
                    if c == '\\' {
                        if self.i + 1 >= n {
                            return Err(CanonicalSourceError::UnclosedInterpString);
                        }
                        let nxt = self.chars[self.i + 1];
                        if (nxt as u32) < 0x20 && nxt != '\n' && nxt != '\t' {
                            return Err(CanonicalSourceError::ControlChar);
                        }
                        self.out.push((c, true));
                        self.out.push((nxt, true));
                        self.i += 2;
                    } else if c == '"' {
                        self.out.push((c, true));
                        self.i += 1;
                        stack.pop();
                        interp_depth -= 1;
                    } else if c == '{' {
                        self.out.push((c, true));
                        self.i += 1;
                        stack.push(LexFrame::Code {
                            brace_stop: true,
                            brace_depth: 0,
                        });
                    } else {
                        self.out.push((c, true));
                        self.i += 1;
                    }
                }
                LexFrame::Code {
                    brace_stop,
                    brace_depth,
                } => {
                    if self.i >= n {
                        if *brace_stop {
                            return Err(CanonicalSourceError::UnclosedInterpBrace);
                        }
                        stack.pop();
                        continue;
                    }
                    let ch = self.chars[self.i];

                    // 1. Raw string literal: r#*"..."#*
                    if ch == 'r' && (self.i == 0 || !is_ident_cont(self.chars[self.i - 1])) {
                        let mut j = self.i + 1;
                        while j < n && self.chars[j] == '#' {
                            j += 1;
                        }
                        if j < n && self.chars[j] == '"' {
                            let hashes = j - (self.i + 1);
                            let mut search = j + 1;
                            let mut found_end = None;
                            while search < n {
                                if self.chars[search] == '"' && search + hashes < n {
                                    let mut all_hash = true;
                                    for k in 1..=hashes {
                                        if self.chars[search + k] != '#' {
                                            all_hash = false;
                                            break;
                                        }
                                    }
                                    if all_hash {
                                        found_end = Some(search + 1 + hashes);
                                        break;
                                    }
                                }
                                search += 1;
                            }
                            let Some(end_idx) = found_end else {
                                return Err(CanonicalSourceError::UnclosedRawString);
                            };
                            for &c in &self.chars[self.i..end_idx] {
                                if (c as u32) < 0x20 && c != '\n' && c != '\t' {
                                    return Err(CanonicalSourceError::ControlChar);
                                }
                                self.out.push((c, true));
                            }
                            self.i = end_idx;
                            continue;
                        }
                    }

                    // 2. Interpolated string literal: <ident>!"...{...}..."
                    if ch == '"'
                        && self.i >= 2
                        && self.chars[self.i - 1] == '!'
                        && is_ident_cont(self.chars[self.i - 2])
                        && self.out.last().is_some_and(|&(lc, prot)| !prot && lc == '!')
                    {
                        if interp_depth >= MAX_INTERP_DEPTH {
                            return Err(CanonicalSourceError::InterpDepthExceeded);
                        }
                        self.out.push((ch, true));
                        self.i += 1;
                        interp_depth += 1;
                        stack.push(LexFrame::InterpStr);
                        continue;
                    }

                    // 3. Normal string literal: "..."
                    if ch == '"' {
                        self.out.push((ch, true));
                        self.i += 1;
                        let mut closed = false;
                        while self.i < n {
                            let c = self.chars[self.i];
                            if (c as u32) < 0x20 && c != '\n' && c != '\t' {
                                return Err(CanonicalSourceError::ControlChar);
                            }
                            if c == '\\' {
                                if self.i + 1 >= n {
                                    return Err(CanonicalSourceError::UnclosedString);
                                }
                                let nxt = self.chars[self.i + 1];
                                if (nxt as u32) < 0x20 && nxt != '\n' && nxt != '\t' {
                                    return Err(CanonicalSourceError::ControlChar);
                                }
                                self.out.push((c, true));
                                self.out.push((nxt, true));
                                self.i += 2;
                            } else if c == '"' {
                                self.out.push((c, true));
                                self.i += 1;
                                closed = true;
                                break;
                            } else {
                                self.out.push((c, true));
                                self.i += 1;
                            }
                        }
                        if !closed {
                            return Err(CanonicalSourceError::UnclosedString);
                        }
                        continue;
                    }

                    // 4. Char literal: '...' (closed & valid only; Mathlib `''`, `∑'`, `∏'`, `⁻¹'`, `a[i]'h` fall through)
                    if let Some(j) = try_match_char_literal(&self.chars, self.i) {
                        for &c in &self.chars[self.i..=j] {
                            self.out.push((c, true));
                        }
                        self.i = j + 1;
                        continue;
                    }

                    // 5. Guillemet quoted identifier: «...»
                    if ch == '\u{00AB}' {
                        let mut j = self.i + 1;
                        while j < n && self.chars[j] != '\u{00BB}' {
                            let c = self.chars[j];
                            if c == '\n' || (c as u32) < 0x20 {
                                return Err(CanonicalSourceError::ControlChar);
                            }
                            j += 1;
                        }
                        if j >= n {
                            return Err(CanonicalSourceError::UnclosedGuillemet);
                        }
                        for &c in &self.chars[self.i..=j] {
                            self.out.push((c, true));
                        }
                        self.i = j + 1;
                        continue;
                    }

                    // 6. Line comment: -- ...
                    if ch == '-' && self.i + 1 < n && self.chars[self.i + 1] == '-' {
                        self.i += 2;
                        while self.i < n && self.chars[self.i] != '\n' {
                            self.i += 1;
                        }
                        continue;
                    }

                    // 7. Nested block comment: /- ... -/ (layout-preserving)
                    if ch == '/' && self.i + 1 < n && self.chars[self.i + 1] == '-' {
                        let start_pos = self.i;
                        let left_char = self.out.last().map(|&(c, _)| c).unwrap_or(' ');
                        let mut depth = 1usize;
                        self.i += 2;
                        while self.i < n && depth > 0 {
                            if self.chars[self.i] == '/'
                                && self.i + 1 < n
                                && self.chars[self.i + 1] == '-'
                            {
                                depth += 1;
                                self.i += 2;
                            } else if self.chars[self.i] == '-'
                                && self.i + 1 < n
                                && self.chars[self.i + 1] == '/'
                            {
                                depth -= 1;
                                self.i += 2;
                            } else {
                                self.i += 1;
                            }
                        }
                        if depth != 0 {
                            return Err(CanonicalSourceError::UnclosedBlockComment);
                        }
                        let end_pos = self.i;
                        let has_newline = self.chars[start_pos..end_pos].contains(&'\n');
                        let mut k = end_pos;
                        while k < n && self.chars[k] == ' ' {
                            k += 1;
                        }
                        let has_code_after_on_line = k < n && self.chars[k] != '\n';
                        if has_newline {
                            if has_code_after_on_line {
                                let col = self.line_col(end_pos);
                                self.out.push(('\n', false));
                                for _ in 0..col {
                                    self.out.push((' ', false));
                                }
                            }
                        } else if self.is_line_indent_prefix(start_pos) && has_code_after_on_line {
                            for _ in 0..(end_pos - start_pos) {
                                self.out.push((' ', false));
                            }
                        } else {
                            let right_char = if end_pos < n { self.chars[end_pos] } else { ' ' };
                            if !is_sep(left_char) && !is_sep(right_char) {
                                self.out.push((' ', false));
                            }
                        }
                        continue;
                    }

                    // 8. Brace nesting inside interpolated string expression hole `{ ... }`
                    if *brace_stop {
                        if ch == '{' {
                            *brace_depth += 1;
                            self.out.push((ch, false));
                            self.i += 1;
                            continue;
                        }
                        if ch == '}' {
                            let done = *brace_depth == 0;
                            self.out.push((ch, done));
                            self.i += 1;
                            if done {
                                stack.pop();
                            } else {
                                *brace_depth -= 1;
                            }
                            continue;
                        }
                    }

                    if (ch as u32) < 0x20 && ch != '\n' && ch != '\t' {
                        return Err(CanonicalSourceError::ControlChar);
                    }
                    self.out.push((ch, false));
                    self.i += 1;
                }
            }
        }
        Ok(())
    }
}

/// Canonicalize Lean 4.36.0 source text per `SPEC-02 §1 (L01 Option A)`.
pub fn canonicalize_lean_source(src: &str) -> Result<String, CanonicalSourceError> {
    let stripped = src.strip_prefix('\u{FEFF}').unwrap_or(src);
    let mut normalized = String::with_capacity(stripped.len());
    let mut it = stripped.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\r' {
            if it.peek() == Some(&'\n') {
                it.next();
            }
            normalized.push('\n');
        } else {
            normalized.push(c);
        }
    }

    let mut lexer = Lexer {
        chars: normalized.chars().collect(),
        i: 0,
        out: Vec::with_capacity(normalized.len()),
    };
    lexer.scan_all()?;

    let mut logical_lines: Vec<Vec<(char, bool)>> = vec![Vec::new()];
    for item in lexer.out {
        if item.0 == '\n' && !item.1 {
            logical_lines.push(Vec::new());
        } else {
            logical_lines.last_mut().unwrap().push(item);
        }
    }

    let mut cleaned_lines: Vec<String> = Vec::with_capacity(logical_lines.len());
    for mut line in logical_lines {
        while line
            .last()
            .is_some_and(|&(c, prot)| !prot && (c == ' ' || c == '\t'))
        {
            line.pop();
        }
        for &(c, prot) in &line {
            if !prot && c == '\t' {
                return Err(CanonicalSourceError::TabOutsideString);
            }
        }
        cleaned_lines.push(line.into_iter().map(|(c, _)| c).collect());
    }

    let start = cleaned_lines
        .iter()
        .position(|l| !l.is_empty())
        .ok_or(CanonicalSourceError::EmptySource)?;
    let end = cleaned_lines
        .iter()
        .rposition(|l| !l.is_empty())
        .ok_or(CanonicalSourceError::EmptySource)?;

    let mut collapsed = String::new();
    let mut prev_empty = false;
    for (idx, ln) in cleaned_lines[start..=end].iter().enumerate() {
        if ln.is_empty() {
            if !prev_empty {
                if idx > 0 {
                    collapsed.push('\n');
                }
                prev_empty = true;
            }
        } else {
            if !collapsed.is_empty() || prev_empty {
                collapsed.push('\n');
            }
            collapsed.push_str(ln);
            prev_empty = false;
        }
    }
    collapsed.push('\n');
    Ok(collapsed)
}

/// Read-only `SPEC-02 §1` canonical source validator for RPC/Checker/Archive.
pub fn verify_canonical_source(raw_bytes: &[u8]) -> Result<(), CanonicalSourceError> {
    if raw_bytes.is_empty() {
        return Err(CanonicalSourceError::EmptySource);
    }
    if raw_bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(CanonicalSourceError::BomForbidden);
    }
    if raw_bytes.contains(&b'\r') || raw_bytes.contains(&0x00) {
        return Err(CanonicalSourceError::CrOrNulForbidden);
    }
    let text = core::str::from_utf8(raw_bytes).map_err(|_| CanonicalSourceError::InvalidUtf8)?;
    let canonical = canonicalize_lean_source(text)?;
    if canonical != text {
        return Err(CanonicalSourceError::NotCanonical);
    }
    Ok(())
}

/// If `chars[i] == '\''` begins a valid, closed Lean 4 character literal (and does not follow an
/// identifier continuation or a Mathlib/Lean apostrophe-operator prefix such as `]`, `'`, `∑`, `∏`,
/// or `¹`), returns `Some(close_idx)` pointing to the closing `'`.
///
/// Unmatched apostrophes (e.g. Mathlib `f '' S`, `∑' n`, `∏' n`, `f ⁻¹' S`, `a[i]'h`) return
/// `None` so callers emit `'` as ordinary code instead of falsely rejecting valid Mathlib syntax.
#[inline]
pub(crate) fn try_match_char_literal(chars: &[char], i: usize) -> Option<usize> {
    let n = chars.len();
    if i >= n || chars[i] != '\'' {
        return None;
    }
    if i > 0 {
        let prev = chars[i - 1];
        if is_ident_cont(prev) || matches!(prev, ']' | '\'' | '\u{2211}' | '\u{220F}' | '\u{00B9}') {
            return None;
        }
    }
    let mut j = i + 1;
    if j >= n {
        return None;
    }
    if chars[j] == '\\' {
        j += 1;
        if j >= n {
            return None;
        }
        match chars[j] {
            'x' => {
                if j + 2 >= n || !chars[j + 1..j + 3].iter().all(|c| c.is_ascii_hexdigit()) {
                    return None;
                }
                j += 3;
            }
            'u' => {
                if j + 4 >= n || !chars[j + 1..j + 5].iter().all(|c| c.is_ascii_hexdigit()) {
                    return None;
                }
                j += 5;
            }
            '\\' | 'n' | 'r' | 't' | '\'' | '"' | '0' => {
                j += 1;
            }
            _ => return None,
        }
    } else {
        let c = chars[j];
        if c == '\n' || c == '\'' || (c as u32) < 0x20 {
            return None;
        }
        j += 1;
    }
    if j < n && chars[j] == '\'' {
        Some(j)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deep_interp_nesting_32768_rejects_without_stack_overflow() {
        let mut payload = String::with_capacity(4 * 32_768 + 16);
        payload.push_str("def x := ");
        for _ in 0..32_768 {
            payload.push_str("s!\"{");
        }
        assert_eq!(
            canonicalize_lean_source(&payload),
            Err(CanonicalSourceError::InterpDepthExceeded)
        );
        assert_eq!(
            verify_canonical_source(payload.as_bytes()),
            Err(CanonicalSourceError::InterpDepthExceeded)
        );
    }

    #[test]
    fn interp_depth_at_exact_limit_succeeds_and_above_rejects() {
        let build = |depth: usize| -> String {
            let mut s = String::from("def x := ");
            for _ in 0..depth {
                s.push_str("s!\"{");
            }
            s.push('1');
            for _ in 0..depth {
                s.push_str("}\"");
            }
            s.push('\n');
            s
        };
        let ok_src = build(MAX_INTERP_DEPTH);
        assert_eq!(canonicalize_lean_source(&ok_src).unwrap(), ok_src);
        let bad_src = build(MAX_INTERP_DEPTH + 1);
        assert_eq!(
            canonicalize_lean_source(&bad_src),
            Err(CanonicalSourceError::InterpDepthExceeded)
        );
    }

    #[test]
    fn mathlib_apostrophe_notations_and_char_literals_canonicalize_cleanly() {
        let src = concat!(
            "def t1 := ∑' n : ℕ, (1 : ℝ) / n ^ 3 -- strip me\n",
            "def t2 := ∏' n : ℕ, n\n",
            "def t3 (f : ℕ → ℕ) (S : Set ℕ) := f '' S\n",
            "def t4 (f : ℕ → ℕ) (S : Set ℕ) := f ⁻¹' S\n",
            "def t5 (a : Array ℕ) (h : 0 < a.size) (h' : 0 < a.size) := (a[0]'h, a[0]'h')\n",
            "def t6 : Char := '\"' -- real comment after quote char\n",
        );
        let canon = canonicalize_lean_source(src).expect("valid Mathlib apostrophe forms");
        assert!(canon.contains("∑' n"));
        assert!(canon.contains("∏' n"));
        assert!(canon.contains("f '' S"));
        assert!(canon.contains("f ⁻¹' S"));
        assert!(canon.contains("a[0]'h, a[0]'h'"));
        assert!(canon.contains("def t6 : Char := '\"'"));
        assert!(!canon.contains("strip me"));
        assert!(!canon.contains("real comment"));
        assert_eq!(verify_canonical_source(canon.as_bytes()), Ok(()));
    }
}
