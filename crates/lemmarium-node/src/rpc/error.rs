//! `SPEC-05 §2.3 & §2.4`: Unified JSON-RPC 2.0 Error Envelope (all 15 machine codes)
//! and `stderr_preview` ANSI / host-path sanitization (`<= 2,048 B`).

use serde_json::{Value, json};

use crate::bundles::BundleLookupError;
use crate::p2p::rpc_bridge::RpcTxError;

pub const CODE_PARSE_ERROR: i64 = -32700;
pub const CODE_INVALID_REQUEST: i64 = -32600;
pub const CODE_METHOD_NOT_FOUND: i64 = -32601;
pub const CODE_INVALID_PARAMS: i64 = -32602;
pub const CODE_INTERNAL_ERROR: i64 = -32603;
pub const CODE_BAD_TX_OR_SOURCE: i64 = -32001;
pub const CODE_INSUFFICIENT_FUNDS: i64 = -32002;
pub const CODE_FORBIDDEN_NAMESPACE: i64 = -32003;
pub const CODE_NOT_FOUND: i64 = -32004;
pub const CODE_SEQUENCE_CONFLICT: i64 = -32009;
pub const CODE_STATE_CONFLICT: i64 = -32010;
pub const CODE_PAYLOAD_TOO_LARGE: i64 = -32013;
pub const CODE_RATE_LIMITED: i64 = -32014;
pub const CODE_CHAIN_HALTED: i64 = -32015;
pub const CODE_FEATURE_DISABLED: i64 = -32016;

/// Canonical `SPEC-05 §2.3` JSON-RPC 2.0 error payload.
#[derive(Clone, Debug)]
pub struct RpcError {
    pub code: i64,
    pub error_code: &'static str,
    pub retryable: bool,
    pub message: String,
    pub details: Value,
}

impl RpcError {
    pub fn parse_error(msg: impl Into<String>) -> Self {
        Self {
            code: CODE_PARSE_ERROR,
            error_code: "PARSE_ERROR",
            retryable: false,
            message: msg.into(),
            details: json!({}),
        }
    }

    pub fn invalid_request(msg: impl Into<String>) -> Self {
        Self {
            code: CODE_INVALID_REQUEST,
            error_code: "INVALID_REQUEST",
            retryable: false,
            message: msg.into(),
            details: json!({}),
        }
    }

    pub fn method_not_found(method: &str) -> Self {
        Self {
            code: CODE_METHOD_NOT_FOUND,
            error_code: "METHOD_NOT_FOUND",
            retryable: false,
            message: format!("method '{method}' not found"),
            details: json!({ "method": method }),
        }
    }

    pub fn invalid_params(msg: impl Into<String>) -> Self {
        Self {
            code: CODE_INVALID_PARAMS,
            error_code: "INVALID_PARAMS",
            retryable: false,
            message: msg.into(),
            details: json!({}),
        }
    }

    pub fn internal_error(msg: impl Into<String>) -> Self {
        let raw = msg.into();
        Self {
            code: CODE_INTERNAL_ERROR,
            error_code: "INTERNAL_ERROR",
            retryable: true,
            message: sanitize_internal_error(&raw),
            details: json!({}),
        }
    }

    pub fn bad_tx_or_source(msg: impl Into<String>) -> Self {
        Self {
            code: CODE_BAD_TX_OR_SOURCE,
            error_code: "BAD_TX_OR_SOURCE",
            retryable: false,
            message: msg.into(),
            details: json!({}),
        }
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self {
            code: CODE_NOT_FOUND,
            error_code: "NOT_FOUND",
            retryable: false,
            message: msg.into(),
            details: json!({}),
        }
    }

    pub fn payload_too_large(msg: impl Into<String>) -> Self {
        Self {
            code: CODE_PAYLOAD_TOO_LARGE,
            error_code: "PAYLOAD_TOO_LARGE",
            retryable: false,
            message: msg.into(),
            details: json!({}),
        }
    }

    pub fn rate_limited(msg: impl Into<String>) -> Self {
        Self {
            code: CODE_RATE_LIMITED,
            error_code: "RATE_LIMITED",
            retryable: true,
            message: msg.into(),
            details: json!({}),
        }
    }

    pub fn feature_disabled(msg: impl Into<String>) -> Self {
        Self {
            code: CODE_FEATURE_DISABLED,
            error_code: "FEATURE_DISABLED",
            retryable: false,
            message: msg.into(),
            details: json!({}),
        }
    }

    pub fn to_error_object(&self) -> Value {
        json!({
            "code": self.code,
            "message": self.message,
            "data": {
                "error_code": self.error_code,
                "retryable": self.retryable,
                "details": self.details,
            }
        })
    }

    pub fn to_rpc_envelope(&self, id: Value) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": self.to_error_object(),
        })
    }
}

impl From<BundleLookupError> for RpcError {
    fn from(e: BundleLookupError) -> Self {
        match e {
            BundleLookupError::FeatureDisabled => {
                Self::feature_disabled("bundle serving disabled on this node")
            }
            BundleLookupError::NotFound => Self::not_found("bundle checkpoint or chunk not found"),
            BundleLookupError::Io(msg) => Self::internal_error(msg),
        }
    }
}

impl From<RpcTxError> for RpcError {
    fn from(e: RpcTxError) -> Self {
        match e {
            RpcTxError::BadTxOrSource {
                message,
                stderr_preview,
            } => Self {
                code: CODE_BAD_TX_OR_SOURCE,
                error_code: "BAD_TX_OR_SOURCE",
                retryable: false,
                message,
                details: match stderr_preview {
                    Some(p) => json!({ "stderr_preview": sanitize_stderr_preview(&p) }),
                    None => json!({}),
                },
            },
            RpcTxError::InsufficientFunds {
                required_lemma,
                balance_lemma,
                message,
            } => Self {
                code: CODE_INSUFFICIENT_FUNDS,
                error_code: "INSUFFICIENT_FUNDS",
                retryable: false,
                message,
                details: json!({
                    "required_lemma": required_lemma.to_string(),
                    "balance_lemma": balance_lemma.to_string(),
                }),
            },
            RpcTxError::ForbiddenNamespace(message) => Self {
                code: CODE_FORBIDDEN_NAMESPACE,
                error_code: "FORBIDDEN_NAMESPACE",
                retryable: false,
                message,
                details: json!({}),
            },
            RpcTxError::SequenceConflict {
                message,
                expected_seq,
                expires_at_block,
            } => Self {
                code: CODE_SEQUENCE_CONFLICT,
                error_code: "SEQUENCE_CONFLICT",
                retryable: false,
                message,
                details: json!({
                    "expected_seq": expected_seq.to_string(),
                    "expires_at_block": expires_at_block.map(|h| h.to_string()),
                }),
            },
            RpcTxError::StateConflict(message) => Self {
                code: CODE_STATE_CONFLICT,
                error_code: "STATE_CONFLICT",
                retryable: false,
                message,
                details: json!({}),
            },
            RpcTxError::PayloadTooLarge(message) => Self::payload_too_large(message),
            RpcTxError::RateLimited(message) => Self::rate_limited(message),
            RpcTxError::ChainHalted(message) => Self {
                code: CODE_CHAIN_HALTED,
                error_code: "CHAIN_HALTED",
                retryable: true,
                message,
                details: json!({}),
            },
            RpcTxError::Internal(message) => Self::internal_error(message),
        }
    }
}

/// Sanitize raw internal error strings (`-32603`) so SQLite internals, OS errors, and host
/// filesystem paths NEVER leak to public RPC callers (`P3C-09`).
pub fn sanitize_internal_error(raw: &str) -> String {
    let scrubbed = sanitize_stderr_preview(raw);
    let lower = scrubbed.to_ascii_lowercase();
    if lower.contains("sqlite")
        || lower.contains("rusqlite")
        || lower.contains("os error")
        || lower.contains("/work/")
        || lower.contains("permission denied")
        || lower.contains("no such file")
    {
        return "internal storage or system error".to_string();
    }
    let compact: String = scrubbed
        .chars()
        .map(|c| if c == '\n' { ' ' } else { c })
        .take(256)
        .collect();
    if compact.trim().is_empty() {
        "internal server error".to_string()
    } else {
        compact
    }
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
    )
}

/// Consume an ST-terminated (`ESC \` or C1 `0x9C` or BEL `0x07`) ANSI string escape sequence
/// (OSC, DCS, APC, PM, SOS).
fn consume_st_terminated(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(ch) = chars.next() {
        if ch == '\x07' || ch == '\u{009C}' {
            break;
        }
        if ch == '\x1b' && chars.peek() == Some(&'\\') {
            chars.next();
            break;
        }
    }
}

/// Sanitize local diagnostic `stderr_preview` (`SPEC-05 §2.4`, `P3C-09`):
/// 1. Strip all ANSI CSI / OSC / DCS / APC / PM / SOS escape sequences, control characters,
///    and Unicode BiDi override/isolate characters (preserving `\n` and `\t` -> space).
/// 2. Scrub host absolute & UNC paths (`/home/...`, `/Users/...`, `/tmp/...`, `/var/...`,
///    `/etc/...`, `/mnt/...`, `/root/...`, `/opt/...`, `\\server\share`, `\\?\...`, `C:\...`,
///    including paths containing spaces and bare user directories) to `/work/`.
/// 3. Truncate strictly on UTF-8 char boundaries to `<= 2,048` bytes.
pub fn sanitize_stderr_preview(raw: &str) -> String {
    // 1. Strip ANSI escapes, C1 controls, BiDi controls & other control characters
    let mut cleaned = String::with_capacity(raw.len().min(2048));
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    // CSI sequence ends at 0x40..=0x7E
                    for ch in chars.by_ref() {
                        if ('@'..='~').contains(&ch) {
                            break;
                        }
                    }
                }
                // OSC (`]`), DCS (`P`), APC (`_`), PM (`^`), SOS (`X`) end at ST (`ESC \`) or BEL
                Some(']' | 'P' | '_' | '^' | 'X') => {
                    chars.next();
                    consume_st_terminated(&mut chars);
                }
                Some('(' | ')' | '*' | '+') => {
                    chars.next();
                    let _ = chars.next();
                }
                Some(_) => {
                    chars.next();
                }
                None => break,
            }
            continue;
        }
        // Handle 8-bit C1 escape introducers (CSI=0x9B, DCS=0x90, SOS=0x98, OSC=0x9D, PM=0x9E, APC=0x9F)
        if c == '\u{009B}' {
            for ch in chars.by_ref() {
                if ('@'..='~').contains(&ch) {
                    break;
                }
            }
            continue;
        }
        if matches!(
            c,
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}'
        ) {
            consume_st_terminated(&mut chars);
            continue;
        }
        if c == '\n' {
            cleaned.push('\n');
        } else if c == '\t' {
            cleaned.push(' ');
        } else if !c.is_control() && !is_bidi_control(c) {
            cleaned.push(c);
        }
    }

    // 2. Scrub host absolute & UNC paths to `/work/`
    let scrubbed = scrub_host_paths(&cleaned);

    // 3. UTF-8 boundary-safe truncation at <= 2,048 bytes
    if scrubbed.len() <= 2_048 {
        return scrubbed;
    }
    let mut end = 2_048;
    while end > 0 && !scrubbed.is_char_boundary(end) {
        end -= 1;
    }
    scrubbed[..end].to_string()
}

const UNIX_SENSITIVE_PREFIXES: &[&str] = &[
    "/private/tmp/",
    "/private/var/",
    "/home/",
    "/Users/",
    "/root/",
    "/tmp/",
    "/var/",
    "/etc/",
    "/mnt/",
    "/opt/",
    "/run/",
    "/srv/",
    "/proc/",
];

fn is_path_hard_delim(b: u8) -> bool {
    matches!(
        b,
        b'\n' | b'\r' | b'"' | b'\'' | b')' | b']' | b'>' | b';' | b',' | b'`' | b'(' | b'[' | b'<'
    )
}

fn is_path_root_boundary(bytes: &[u8], i: usize) -> bool {
    if i == 0 {
        return true;
    }
    let prev = bytes[i - 1];
    prev.is_ascii_whitespace()
        || matches!(
            prev,
            b'"' | b'\'' | b'(' | b'[' | b'<' | b'=' | b':' | b',' | b';' | b'`' | b'@'
        )
}

fn starts_with_any_path_root(input: &str, idx: usize) -> bool {
    let bytes = input.as_bytes();
    if idx >= bytes.len() || !input.is_char_boundary(idx) {
        return false;
    }
    if idx + 2 < bytes.len()
        && bytes[idx].is_ascii_alphabetic()
        && bytes[idx + 1] == b':'
        && (bytes[idx + 2] == b'\\' || bytes[idx + 2] == b'/')
    {
        return true;
    }
    if idx + 2 < bytes.len()
        && bytes[idx] == b'\\'
        && bytes[idx + 1] == b'\\'
        && !bytes[idx + 2].is_ascii_whitespace()
        && bytes[idx + 2] != b'\\'
    {
        return true;
    }
    if bytes[idx] == b'/' {
        let rest = &input[idx..];
        return UNIX_SENSITIVE_PREFIXES.iter().any(|p| rest.starts_with(p));
    }
    false
}

fn has_file_line_suffix(seg: &str) -> bool {
    let last_part = seg.rsplit(['\\', '/']).next().unwrap_or(seg);
    if let Some((_, after_colon)) = last_part.split_once(':')
        && after_colon.bytes().next().is_some_and(|b| b.is_ascii_digit())
    {
        return true;
    }
    let trimmed = last_part.trim_end_matches(':');
    trimmed.ends_with(".lean")
        || trimmed.ends_with(".rs")
        || trimmed.ends_with(".py")
        || trimmed.ends_with(".sqlite")
        || trimmed.ends_with(".json")
}

/// Scan a path body starting at `start`, continuing across single spaces ONLY when another
/// directory separator (`allow_backslash`: `\` or `/`, else `/`) follows before any delimiter,
/// `=`, or new path root (handling e.g. `C:\Program Files\My App\Proof.lean` without swallowing prose).
fn scan_path_body_end(input: &str, start: usize, allow_backslash: bool) -> usize {
    let bytes = input.as_bytes();
    let mut pos = start;
    while pos < bytes.len() {
        while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() && !is_path_hard_delim(bytes[pos])
        {
            pos += 1;
        }
        if pos >= bytes.len() || bytes[pos] != b' ' {
            break;
        }
        if has_file_line_suffix(&input[start..pos]) {
            break;
        }
        // Look ahead past spaces for a continuing directory segment ending in a separator
        let mut look = pos + 1;
        let mut found_sep = false;
        let mut steps = 0usize;
        while look < bytes.len() && steps < 96 {
            let b = bytes[look];
            if is_path_hard_delim(b) || b == b'=' || b == b'\n' || b == b'\r' {
                break;
            }
            if starts_with_any_path_root(input, look) {
                break;
            }
            if (allow_backslash && b == b'\\') || b == b'/' {
                found_sep = true;
                break;
            }
            look += 1;
            steps += 1;
        }
        if found_sep {
            pos = look + 1;
        } else {
            break;
        }
    }
    pos
}

fn starts_with_users_dir(s: &str) -> bool {
    s.get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("users\\") || p.eq_ignore_ascii_case("users/"))
}

fn push_scrubbed_basename(out: &mut String, seg: &str, min_seps_to_keep_basename: usize) {
    out.push_str("/work/");
    let seps = seg.bytes().filter(|&b| b == b'\\' || b == b'/').count();
    if seps < min_seps_to_keep_basename {
        return;
    }
    if let Some(last) = seg.rsplit(['\\', '/']).next()
        && !last.is_empty()
    {
        out.push_str(last);
    }
}

fn scrub_host_paths(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        // 1. Match Windows UNC (`\\server\share...`) and extended-length (`\\?\...`, `\\.\...`) paths
        if i + 2 < bytes.len()
            && bytes[i] == b'\\'
            && bytes[i + 1] == b'\\'
            && !bytes[i + 2].is_ascii_whitespace()
            && bytes[i + 2] != b'\\'
            && is_path_root_boundary(bytes, i)
        {
            let rest = &input[i..];
            let (body_start, min_seps) = if rest.starts_with(r"\\?\UNC\") || rest.starts_with(r"\\?\unc\") {
                (i + 8, 2) // server\share\<file> -> need >= 2 seps so server & share never leak
            } else if rest.starts_with(r"\\?\") || rest.starts_with(r"\\.\") {
                let after = i + 4;
                if after + 2 < bytes.len()
                    && bytes[after].is_ascii_alphabetic()
                    && bytes[after + 1] == b':'
                    && (bytes[after + 2] == b'\\' || bytes[after + 2] == b'/')
                {
                    let body = after + 3;
                    let req = if starts_with_users_dir(&input[body..]) {
                        2
                    } else {
                        1
                    };
                    (body, req)
                } else {
                    (after, 2)
                }
            } else {
                // Standard UNC: `\\server\share[\dir\file]`
                (i + 2, 2)
            };
            let end = scan_path_body_end(input, body_start, true);
            push_scrubbed_basename(&mut out, &input[body_start..end], min_seps);
            i = end;
            continue;
        }

        // 2. Match Windows drive paths `X:\...` or `X:/...`
        if i + 2 < bytes.len()
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/')
            && is_path_root_boundary(bytes, i)
        {
            let body_start = i + 3;
            let end = scan_path_body_end(input, body_start, true);
            let seg = &input[body_start..end];
            // Never leak username in bare `C:\Users\<user>` (requires >= 2 seps under `Users\`)
            let min_seps = if starts_with_users_dir(seg) { 2 } else { 1 };
            push_scrubbed_basename(&mut out, seg, min_seps);
            i = end;
            continue;
        }

        // 3. Match Unix host prefixes (`/home/`, `/Users/`, `/root/`, `/tmp/`, `/var/`, `/etc/`, `/mnt/`, `/opt/`, ...)
        if bytes[i] == b'/' && is_path_root_boundary(bytes, i) {
            let mut matched = false;
            for p in UNIX_SENSITIVE_PREFIXES {
                if input[i..].starts_with(p) {
                    let body_start = i + p.len();
                    let end = scan_path_body_end(input, body_start, false);
                    let seg = &input[body_start..end];
                    // Require >= 1 further `/` so bare `/home/<user>`, `/Users/<user>`, `/etc/passwd`,
                    // `/tmp/secret` scrub completely to `/work/` without leaking the username/target!
                    push_scrubbed_basename(&mut out, seg, 1);
                    i = end;
                    matched = true;
                    break;
                }
            }
            if matched {
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_stderr_strips_ansi_scrubs_paths_and_caps_utf8() {
        let raw = "\x1b[31merror\x1b[0m at C:\\Users\\secret\\proj\\Proof.lean:1:0 and /home/alice/work/Bar.lean\x07";
        let clean = sanitize_stderr_preview(raw);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains("secret"));
        assert!(!clean.contains("alice"));
        assert!(clean.contains("/work/Proof.lean:1:0"));
        assert!(clean.contains("/work/Bar.lean"));

        let big = "中".repeat(1000); // 3000 bytes
        let trunc = sanitize_stderr_preview(&big);
        assert!(trunc.len() <= 2_048);
        assert!(std::str::from_utf8(trunc.as_bytes()).is_ok());
    }

    #[test]
    fn sanitize_stderr_hardened_escapes_bidi_spaces_unc_and_bare_dirs() {
        // DCS (`ESC P ... ESC \`), APC (`ESC _ ... ESC \`), OSC (`ESC ] ... ESC \`), BiDi controls
        let raw = "pre\x1bP1$r0m\x1b\\mid\x1b_Gsecret=1\x1b\\post\u{202E}evil\u{2066}\u{200F}\u{061C}end";
        let clean = sanitize_stderr_preview(raw);
        assert_eq!(clean, "premidpostevilend");

        // Bare `/home/<user>`, `/Users/<user>`, `/etc/passwd`, `/mnt/...`, spaces, UNC, `\\?\...`
        let paths = concat!(
            "bare1=/home/alice bare2=/Users/bob etc=/etc/shadow ",
            "mnt=/mnt/c/Users/carol/File.lean ",
            "sp1=/tmp/my secret dir/Main.lean:5:2 ",
            "sp2=C:\\Program Files\\Secret App\\Test.lean:9:1 ",
            "unc1=\\\\corp-srv\\private\\sub\\Lemma.lean ",
            "unc2=\\\\corp-srv\\private ",
            "ext=\\\\?\\C:\\Users\\dave\\My Docs\\Proof.lean ",
            "winuser=C:\\Users\\eve"
        );
        let scrubbed = sanitize_stderr_preview(paths);
        for forbidden in [
            "alice",
            "bob",
            "shadow",
            "carol",
            "my secret dir",
            "Program Files",
            "Secret App",
            "corp-srv",
            "private",
            "dave",
            "My Docs",
            "eve",
        ] {
            assert!(
                !scrubbed.contains(forbidden),
                "leaked '{forbidden}' in '{scrubbed}'"
            );
        }
        assert!(scrubbed.contains("/work/File.lean"));
        assert!(scrubbed.contains("/work/Main.lean:5:2"));
        assert!(scrubbed.contains("/work/Test.lean:9:1"));
        assert!(scrubbed.contains("/work/Lemma.lean"));
        assert!(scrubbed.contains("/work/Proof.lean"));
    }

    #[test]
    fn internal_error_redacts_sqlite_and_os_paths() {
        let e1 = RpcError::internal_error(
            "Sqlite(\"unable to open database file: /var/lib/lemmarium/state.sqlite\")",
        );
        assert!(!e1.message.contains("state.sqlite"));
        assert!(!e1.message.contains("/var/lib"));
        assert_eq!(e1.code, CODE_INTERNAL_ERROR);

        let e2 = RpcError::internal_error(
            "failed to read C:\\Users\\admin\\data\\chunk_0.bin (os error 2)",
        );
        assert!(!e2.message.contains("admin"));
        assert!(!e2.message.contains("chunk_0.bin"));
    }
}
