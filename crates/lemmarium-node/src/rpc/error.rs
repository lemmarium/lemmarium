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
        Self {
            code: CODE_INTERNAL_ERROR,
            error_code: "INTERNAL_ERROR",
            retryable: true,
            message: msg.into(),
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

/// Sanitize local diagnostic `stderr_preview` (`SPEC-05 §2.4`):
/// 1. Strip all ANSI CSI / OSC escape sequences and control characters (preserving `\n` and `\t` -> space).
/// 2. Scrub host absolute path prefixes (`/home/...`, `/Users/...`, `/tmp/...`, `/var/...`, `C:\...`, `D:\...`) to `/work/`.
/// 3. Truncate strictly on UTF-8 char boundaries to `<= 2,048` bytes.
pub fn sanitize_stderr_preview(raw: &str) -> String {
    // 1. Strip ANSI escapes & control characters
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
                Some(']') => {
                    chars.next();
                    // OSC sequence ends at BEL or ST (`ESC \`)
                    while let Some(ch) = chars.next() {
                        if ch == '\x07' {
                            break;
                        }
                        if ch == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => break,
            }
            continue;
        }
        if c == '\n' {
            cleaned.push('\n');
        } else if c == '\t' {
            cleaned.push(' ');
        } else if !c.is_control() {
            cleaned.push(c);
        }
    }

    // 2. Scrub host absolute paths to `/work/`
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

fn scrub_host_paths(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        // Match Windows drive paths `X:\...` or `X:/...`
        if i + 2 < bytes.len()
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/')
        {
            out.push_str("/work/");
            i += 3;
            // Skip up to last path separator of this path token
            let start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b'"' | b'\'' | b')' | b']' | b'>')
            {
                i += 1;
            }
            let seg = &input[start..i];
            if let Some(last) = seg.rsplit(['\\', '/']).next() {
                out.push_str(last);
            }
            continue;
        }
        // Match Unix host prefixes (`/home/`, `/Users/`, `/root/`, `/tmp/`, `/var/`, `/opt/`)
        let unix_prefixes = ["/home/", "/Users/", "/root/", "/tmp/", "/var/", "/opt/"];
        let mut matched = false;
        for p in unix_prefixes {
            if input[i..].starts_with(p) {
                out.push_str("/work/");
                i += p.len();
                let start = i;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(bytes[i], b'"' | b'\'' | b')' | b']' | b'>')
                {
                    i += 1;
                }
                let seg = &input[start..i];
                if let Some(last) = seg.rsplit('/').next() {
                    out.push_str(last);
                }
                matched = true;
                break;
            }
        }
        if matched {
            continue;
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
}
