//! Static Lean module namespace & escape pre-screening (`SPEC-02 §1 / SPEC-05 §2.3`).

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use lemmarium_crypto::WalletId;

use crate::lean_canon::{MAX_INTERP_DEPTH, is_ident_cont};
use crate::types::is_valid_lean_module_name;

// ---------------------------------------------------------------------------
// 4. Static Namespace & Escape Pre-Screening (`SPEC-02 §1 / SPEC-05 §2.3`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreflightStaticError {
    ForbiddenNamespace(String),
    BadNamespaceFormat(String),
    StaticEscape(String),
}

impl fmt::Display for PreflightStaticError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForbiddenNamespace(msg) => write!(f, "forbidden namespace: {msg}"),
            Self::BadNamespaceFormat(msg) => write!(f, "bad namespace format: {msg}"),
            Self::StaticEscape(msg) => write!(f, "static escape detected: {msg}"),
        }
    }
}

impl core::error::Error for PreflightStaticError {}

pub(super) fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Reserved Lean 4 / Lemmarium root namespaces (case-insensitive check, `R2B-06` / `R2C-13`).
pub const RESERVED_LEAN_ROOTS: &[&str] = &[
    "Lean",
    "Lake",
    "Init",
    "Std",
    "Mathlib",
    "Lemmarium",
    "LeanExport",
    "_LmrWrap",
    "__LMR_PROOF_ERASED__",
    "IO",
    "System",
];

/// Case-insensitive check whether a root segment (first dot-separated component of a module or
/// declaration name) collides with a reserved Lean 4 / Lemmarium namespace (`R2B-06` / `R2C-13`).
#[inline]
pub fn is_reserved_lean_root(seg: &str) -> bool {
    RESERVED_LEAN_ROOTS
        .iter()
        .any(|reserved| seg.eq_ignore_ascii_case(reserved))
}

/// Validate module name ownership (`U_<hex16>.*` personal namespace + case-insensitive reserved root blocking).
pub fn validate_module_namespace(
    module_name: &str,
    sender: &WalletId,
) -> Result<(), PreflightStaticError> {
    if module_name.is_empty() || module_name.len() > 128 {
        return Err(PreflightStaticError::BadNamespaceFormat(
            "module_name must be 1..=128 bytes".to_string(),
        ));
    }
    let first_seg = module_name.split('.').next().unwrap_or("");
    if is_reserved_lean_root(first_seg) {
        return Err(PreflightStaticError::ForbiddenNamespace(alloc::format!(
            "reserved namespace '{first_seg}' is forbidden"
        )));
    }
    if !is_valid_lean_module_name(module_name) {
        return Err(PreflightStaticError::BadNamespaceFormat(alloc::format!(
            "invalid Lean module_name '{module_name}'"
        )));
    }
    // Check personal `U_<hex16>.*` namespace ownership (`SPEC-01 §1.1`, `SPEC-02 §1`, `SPEC-05 §2.3`)
    if let Some(rest) = first_seg.strip_prefix("U_") {
        if !module_name.contains('.')
            || rest.len() != 16
            || !rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(PreflightStaticError::BadNamespaceFormat(
                "U_<hex16>.* prefix must have >= 2 segments with 16 lowercase hex chars"
                    .to_string(),
            ));
        }
        let sender_prefix = hex_encode_lower(&sender[..8]);
        if rest != sender_prefix {
            return Err(PreflightStaticError::ForbiddenNamespace(alloc::format!(
                "namespace 'U_{rest}' belongs to another wallet (expected 'U_{sender_prefix}')"
            )));
        }
    }
    Ok(())
}

enum EscapeLexFrame {
    Code { brace_stop: bool, brace_depth: usize },
    InterpStr,
}

/// Iterative Lean 4.36.0 lexical stripper mirroring `lean_canon.rs` (`R2B-07` / `SPEC-02 §2.1`):
/// blanks inert normal strings `"..."`, raw strings `r#*"..."#*`, char literals `'...'`,
/// line/nested block comments `--` / `/- ... -/`, scans `{...}` expression holes inside
/// `<ident>!"..."` interpolated strings as live code, and unwraps guillemets `«...»`.
fn strip_protected_literals_for_scan(source: &str) -> Result<String, &'static str> {
    if source.as_bytes().contains(&0) {
        return Err("NUL byte forbidden in Lean source");
    }
    let chars: Vec<char> = source.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    let mut out = String::with_capacity(source.len());
    let mut stack: Vec<EscapeLexFrame> = vec![EscapeLexFrame::Code {
        brace_stop: false,
        brace_depth: 0,
    }];
    let mut interp_depth = 0usize;

    while let Some(frame) = stack.last_mut() {
        match frame {
            EscapeLexFrame::InterpStr => {
                if i >= n {
                    return Err("unclosed interpolated string literal");
                }
                let c = chars[i];
                if c == '\\' {
                    if i + 1 >= n {
                        return Err("unclosed escape in interpolated string literal");
                    }
                    i += 2;
                } else if c == '"' {
                    out.push(' ');
                    i += 1;
                    stack.pop();
                    interp_depth -= 1;
                } else if c == '{' {
                    out.push_str(" { ");
                    i += 1;
                    stack.push(EscapeLexFrame::Code {
                        brace_stop: true,
                        brace_depth: 0,
                    });
                } else {
                    i += 1;
                }
            }
            EscapeLexFrame::Code {
                brace_stop,
                brace_depth,
            } => {
                if i >= n {
                    if *brace_stop {
                        return Err("unclosed '{' inside interpolated string literal");
                    }
                    stack.pop();
                    continue;
                }
                let ch = chars[i];

                // 1. Raw string literal: r#*"..."#*
                if ch == 'r' && (i == 0 || !is_ident_cont(chars[i - 1])) {
                    let mut j = i + 1;
                    while j < n && chars[j] == '#' {
                        j += 1;
                    }
                    if j < n && chars[j] == '"' {
                        let hashes = j - (i + 1);
                        let mut search = j + 1;
                        let mut found_end = None;
                        while search < n {
                            if chars[search] == '"' && search + hashes < n {
                                let mut all_hash = true;
                                for k in 1..=hashes {
                                    if chars[search + k] != '#' {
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
                            return Err("unclosed raw string literal");
                        };
                        out.push(' ');
                        i = end_idx;
                        continue;
                    }
                }

                // 2. Interpolated string literal: <ident>!"...{...}..."
                if ch == '"'
                    && i >= 2
                    && chars[i - 1] == '!'
                    && is_ident_cont(chars[i - 2])
                    && out.ends_with('!')
                {
                    if interp_depth >= MAX_INTERP_DEPTH {
                        return Err("interpolated string nesting depth exceeded");
                    }
                    out.push(' ');
                    i += 1;
                    interp_depth += 1;
                    stack.push(EscapeLexFrame::InterpStr);
                    continue;
                }

                // 3. Normal string literal: "..."
                if ch == '"' {
                    i += 1;
                    let mut closed = false;
                    while i < n {
                        let c = chars[i];
                        if c == '\\' {
                            if i + 1 >= n {
                                return Err("unclosed escape in string literal");
                            }
                            i += 2;
                        } else if c == '"' {
                            i += 1;
                            closed = true;
                            break;
                        } else {
                            i += 1;
                        }
                    }
                    if !closed {
                        return Err("unclosed string literal");
                    }
                    out.push(' ');
                    continue;
                }

                // 4. Char literal: '...' (closed & valid only; Mathlib `''`, `∑'`, `∏'`, `⁻¹'`, `a[i]'h` fall through)
                if let Some(j) = crate::lean_canon::try_match_char_literal(&chars, i) {
                    out.push(' ');
                    i = j + 1;
                    continue;
                }

                // 5. Guillemet quoted identifier: «...» -> UNWRAP delimiters so tokens are scanned
                if ch == '\u{00AB}' {
                    let mut j = i + 1;
                    while j < n && chars[j] != '\u{00BB}' {
                        let c = chars[j];
                        if c == '\n' || (c as u32) < 0x20 {
                            return Err("control character or newline inside guillemet identifier");
                        }
                        j += 1;
                    }
                    if j >= n {
                        return Err("unclosed guillemet identifier");
                    }
                    if out
                        .chars()
                        .next_back()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '\'')
                    {
                        out.push(' ');
                    }
                    for &c in &chars[i + 1..j] {
                        out.push(c);
                    }
                    if j + 1 < n
                        && (chars[j + 1].is_ascii_alphanumeric()
                            || chars[j + 1] == '_'
                            || chars[j + 1] == '\'')
                    {
                        out.push(' ');
                    }
                    i = j + 1;
                    continue;
                }

                // 6. Line comment: -- ...
                if ch == '-' && i + 1 < n && chars[i + 1] == '-' {
                    i += 2;
                    while i < n && chars[i] != '\n' {
                        i += 1;
                    }
                    out.push(' ');
                    continue;
                }

                // 7. Nested block comment: /- ... -/
                if ch == '/' && i + 1 < n && chars[i + 1] == '-' {
                    let mut depth = 1usize;
                    i += 2;
                    while i < n && depth > 0 {
                        if chars[i] == '/' && i + 1 < n && chars[i + 1] == '-' {
                            depth += 1;
                            i += 2;
                        } else if chars[i] == '-' && i + 1 < n && chars[i + 1] == '/' {
                            depth -= 1;
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                    if depth != 0 {
                        return Err("unclosed block comment");
                    }
                    out.push(' ');
                    continue;
                }

                // 8. Interpolation expression brace tracking
                if *brace_stop {
                    if ch == '{' {
                        *brace_depth += 1;
                        out.push(ch);
                        i += 1;
                        continue;
                    }
                    if ch == '}' {
                        if *brace_depth == 0 {
                            out.push_str(" } ");
                            i += 1;
                            stack.pop();
                        } else {
                            *brace_depth -= 1;
                            out.push(ch);
                            i += 1;
                        }
                        continue;
                    }
                }

                out.push(ch);
                i += 1;
            }
        }
    }

    Ok(out)
}

#[inline]
fn matches_dotted_prefix_ci(name: &str, prefix: &str) -> bool {
    if name.len() < prefix.len() {
        return false;
    }
    let Some(head) = name.get(..prefix.len()) else {
        return false;
    };
    if !head.eq_ignore_ascii_case(prefix) {
        return false;
    }
    name.len() == prefix.len() || name.as_bytes()[prefix.len()] == b'.'
}

fn tokenize_live_lean_code(code: &str) -> Vec<&str> {
    let bytes = code.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();
    while i < n {
        let b = bytes[i];
        if b == b'#'
            && i + 1 < n
            && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_')
        {
            let start = i;
            i += 2;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(&code[start..i]);
        } else if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < n {
                let c = bytes[i];
                if c.is_ascii_alphanumeric() || c == b'_' || c == b'\'' {
                    i += 1;
                } else if c == b'.'
                    && i + 1 < n
                    && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_')
                {
                    i += 2;
                } else {
                    break;
                }
            }
            tokens.push(&code[start..i]);
        } else {
            i += 1;
        }
    }
    tokens
}

/// Hardened lexical static escape screen for Lean 4.36.0 source (`SPEC-02 §2.1`, `SPEC-05 §3.2`, `R2B-07`, `R3D-01`).
pub fn scan_static_escapes(source: &str) -> Result<(), PreflightStaticError> {
    const FORBIDDEN_EXACT_TOKENS: &[&str] = &[
        "axiom",
        "unsafe",
        "partial",
        "sorry",
        "admit",
        "sorryAx",
        "native_decide",
        "meta",
        "extern",
        "implemented_by",
        "csimp",
        "command_elab",
        "term_elab",
        "simproc",
        "dsimproc",
        "initialize",
        "builtin_initialize",
        "run_cmd",
        "run_tac",
        "run_elab",
        "run_meta",
        "run_io",
        "by_elab",
        "by_elabq",
        "include_str",
        "evalTerm",
        "evalExpr",
        "evalConst",
        "dbg_trace",
        "dbgTrace",
        "dbgTraceVal",
        "dbgSleep",
        "Task",
        "#eval",
        "#guard",
        "#guard_msgs",
        "#print",
        "#check",
        "#check_failure",
        "#check_tactic",
        "#check_simp",
        "#reduce",
        "#synth",
        "#exit",
        "#lint",
        "#find",
        "#help",
        "#where",
        "#align",
        "#explode",
        "#loogle",
        "#min_imports",
        "#count_heartbeats",
        "#version",
        "#show_term",
        "#discr_tree_simp_key",
        "#discr_tree_key",
        "#whnf",
        "#simp",
        "#conv",
        "#dsimp",
        "#aesop",
        "#norm_num",
        "#ring",
        "#omega",
        "#decide",
        "#time",
        "elab",
        "elab_rules",
        "macro",
        "macro_rules",
        "syntax",
        "declare_syntax_cat",
        "local_elab",
        "mutual",
        "__LMR_PROOF_ERASED__",
        "_LmrWrap",
    ];
    const FORBIDDEN_NS_PREFIXES: &[&str] = &[
        "Lean.ofReduceBool",
        "Lean.trustCompiler",
        "Lemmarium.Harness",
        "Lemmarium.Stub",
        "LeanExport",
        "_LmrWrap",
        "Std.Internal.UV",
        "Std.Net",
        "Std.Time",
        "Std.Process",
        "Init.System",
    ];
    const FORBIDDEN_IMPORT_PREFIXES: &[&str] = &[
        "Lean",
        "Lake",
        "IO",
        "System",
        "Lemmarium",
        "Lemmarium.Harness",
        "LeanExport",
        "_LmrWrap",
        "Mathlib.Tactic.RunTac",
        "Mathlib.Tactic.RunCmd",
        "Init.System",
        "Std.Internal.UV",
        "Std.Net",
        "Std.Time",
        "Std.Process",
        "BaseIO",
        "EIO",
        "EST",
        "RealWorld",
        "Task",
    ];

    let live_code = strip_protected_literals_for_scan(source)
        .map_err(|msg| PreflightStaticError::StaticEscape(msg.to_string()))?;

    // Reject any unindented column-0 `#command` (matches `prescreen.py` `_COL0_HASH_CMD_RE`),
    // while permitting Mathlib cardinality prefix notation (`#S`, `#A`, `#T`, `#t`) inside expressions.
    for line in live_code.split('\n') {
        let lb = line.as_bytes();
        if lb.len() >= 2 && lb[0] == b'#' && (lb[1].is_ascii_alphabetic() || lb[1] == b'_') {
            let mut end = 2usize;
            while end < lb.len() && (lb[end].is_ascii_alphanumeric() || lb[end] == b'_') {
                end += 1;
            }
            let cmd = &line[..end];
            return Err(PreflightStaticError::StaticEscape(alloc::format!(
                "forbidden top-level hash command '{cmd}'"
            )));
        }
    }

    let tokens = tokenize_live_lean_code(&live_code);

    for (idx, &tok) in tokens.iter().enumerate() {
        let norm = tok.strip_prefix("_root_.").unwrap_or(tok);
        if FORBIDDEN_EXACT_TOKENS.contains(&tok) || FORBIDDEN_EXACT_TOKENS.contains(&norm) {
            return Err(PreflightStaticError::StaticEscape(alloc::format!(
                "forbidden token '{tok}'"
            )));
        }
        for &pfx in FORBIDDEN_NS_PREFIXES {
            if matches_dotted_prefix_ci(norm, pfx) {
                return Err(PreflightStaticError::StaticEscape(alloc::format!(
                    "forbidden primitive or namespace '{tok}'"
                )));
            }
        }
        let last_seg = norm.rsplit('.').next().unwrap_or(norm);
        if matches!(
            last_seg,
            "sorryAx"
                | "__LMR_PROOF_ERASED__"
                | "_LmrWrap"
                | "ofReduceBool"
                | "trustCompiler"
                | "by_elab"
                | "by_elabq"
                | "include_str"
                | "run_io"
                | "evalTerm"
                | "evalExpr"
                | "evalConst"
                | "dbg_trace"
                | "dbgTrace"
                | "dbgTraceVal"
                | "dbgSleep"
        ) || norm.split('.').any(|seg| {
            matches!(
                seg,
                "__LMR_PROOF_ERASED__"
                    | "_LmrWrap"
                    | "Task"
                    | "BaseIO"
                    | "EIO"
                    | "EST"
                    | "RealWorld"
            )
        }) {
            return Err(PreflightStaticError::StaticEscape(alloc::format!(
                "forbidden primitive '{tok}'"
            )));
        }

        if tok == "set_option" {
            let next_opt = tokens.get(idx + 1).copied().unwrap_or("");
            let is_safe = next_opt.starts_with("linter.")
                || next_opt == "quotPrecheck"
                || next_opt == "tactic.hygienic";
            if !is_safe {
                return Err(PreflightStaticError::StaticEscape(alloc::format!(
                    "forbidden set_option '{next_opt}'"
                )));
            }
        }

        if tok == "import"
            && let Some(&next_tok) = tokens.get(idx + 1)
        {
            if next_tok == "all" {
                return Err(PreflightStaticError::StaticEscape(
                    "forbidden 'import all'".to_string(),
                ));
            }
            let mod_name = next_tok.strip_prefix("_root_.").unwrap_or(next_tok);
            if mod_name.eq_ignore_ascii_case("Mathlib") {
                return Err(PreflightStaticError::StaticEscape(
                    "forbidden bare 'import Mathlib'".to_string(),
                ));
            }
            for &fimp in FORBIDDEN_IMPORT_PREFIXES {
                if matches_dotted_prefix_ci(mod_name, fimp) {
                    return Err(PreflightStaticError::StaticEscape(alloc::format!(
                        "forbidden import '{next_tok}'"
                    )));
                }
            }
        }
    }
    Ok(())
}
