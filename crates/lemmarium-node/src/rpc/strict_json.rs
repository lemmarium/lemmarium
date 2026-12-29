//! Strict JSON parser & `SPEC-05 §2.2` typed parameter decoders:
//! - Rejects duplicate JSON object keys at EVERY nesting depth (`-32700 PARSE_ERROR`)
//! - Globally forbids floating-point numbers (`.` or `e`/`E`) (`-32700 PARSE_ERROR`)
//! - Enforces maximum nesting depth (`<= 32`) & zero trailing bytes
//! - Enforces strict decimal `u64` strings without leading zeros (`"0"` or `[1-9][0-9]*`)
//! - Enforces lowercase hex without `0x` prefix and standard RFC 4648 padded Base64
//! - Enforces `deny_unknown_fields` on every JSON-RPC parameter object!

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use lemmarium_crypto::Hash32;
use serde_json::{Map, Number, Value};

use crate::rpc::error::RpcError;

const MAX_JSON_DEPTH: usize = 32;

struct StrictJsonParser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonParser<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self { src, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() {
            match self.src[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, RpcError> {
        if depth > MAX_JSON_DEPTH {
            return Err(RpcError::parse_error("JSON nesting depth exceeds 32"));
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| RpcError::parse_error("unexpected end of JSON input"))?;
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(Value::String),
            b't' => self.parse_literal(b"true", Value::Bool(true)),
            b'f' => self.parse_literal(b"false", Value::Bool(false)),
            b'n' => self.parse_literal(b"null", Value::Null),
            b'-' | b'0'..=b'9' => self.parse_integer(),
            _ => Err(RpcError::parse_error(format!(
                "unexpected byte 0x{b:02x} at offset {}",
                self.pos
            ))),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: Value) -> Result<Value, RpcError> {
        if self.src[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(RpcError::parse_error(format!(
                "invalid JSON literal at offset {}",
                self.pos
            )))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, RpcError> {
        self.pos += 1; // '{'
        let mut map = Map::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(RpcError::parse_error("expected object key string"));
            }
            let key = self.parse_string()?;
            if map.contains_key(&key) {
                return Err(RpcError::parse_error(format!(
                    "duplicate JSON object key '{key}' is forbidden"
                )));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(RpcError::parse_error("expected ':' after object key"));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                _ => return Err(RpcError::parse_error("expected ',' or '}' in object")),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, RpcError> {
        self.pos += 1; // '['
        let mut arr = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(arr));
        }
        loop {
            arr.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(arr));
                }
                _ => return Err(RpcError::parse_error("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, RpcError> {
        let start = self.pos;
        self.pos += 1; // '"'
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'\\' {
                self.pos += 2;
                if self.pos > self.src.len() {
                    return Err(RpcError::parse_error("unterminated string escape"));
                }
            } else if b == b'"' {
                self.pos += 1;
                let slice = &self.src[start..self.pos];
                return serde_json::from_slice::<String>(slice)
                    .map_err(|e| RpcError::parse_error(format!("invalid JSON string: {e}")));
            } else if b < 0x20 {
                return Err(RpcError::parse_error("unescaped control character in string"));
            } else {
                self.pos += 1;
            }
        }
        Err(RpcError::parse_error("unterminated JSON string"))
    }

    fn parse_integer(&mut self) -> Result<Value, RpcError> {
        let start = self.pos;
        let negative = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(RpcError::parse_error("leading zero in JSON number"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(RpcError::parse_error("invalid JSON number")),
        }
        // SPEC-05 §2.2 #8: Globally forbid floating-point numbers (`.` / `e` / `E`)!
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(RpcError::parse_error(
                "floating-point JSON numbers are strictly forbidden",
            ));
        }
        let s = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| RpcError::parse_error("non-UTF8 number"))?;
        if negative {
            let n = s
                .parse::<i64>()
                .map_err(|_| RpcError::parse_error("integer out of i64 range"))?;
            Ok(Value::Number(Number::from(n)))
        } else {
            let n = s
                .parse::<u64>()
                .map_err(|_| RpcError::parse_error("integer out of u64 range"))?;
            Ok(Value::Number(Number::from(n)))
        }
    }
}

/// Strictly parse raw UTF-8 JSON bytes rejecting duplicate keys, floats, and trailing garbage.
pub fn parse_strict_json(bytes: &[u8]) -> Result<Value, RpcError> {
    if std::str::from_utf8(bytes).is_err() {
        return Err(RpcError::parse_error("request body is not valid UTF-8"));
    }
    let mut parser = StrictJsonParser::new(bytes);
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != bytes.len() {
        return Err(RpcError::parse_error("trailing bytes after JSON document"));
    }
    Ok(val)
}

/// Enforce `deny_unknown_fields` on a JSON parameter object (`-32602 INVALID_PARAMS`).
pub fn deny_unknown_keys(map: &Map<String, Value>, allowed: &[&str]) -> Result<(), RpcError> {
    for k in map.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(RpcError::invalid_params(format!("unknown field '{k}'")));
        }
    }
    Ok(())
}

/// Parse strict `SPEC-05 §2.2 #2` `u64` decimal string without leading zeros (`"0"` or `[1-9][0-9]*`).
pub fn parse_strict_u64_str(s: &str, field: &str) -> Result<u64, String> {
    if s.is_empty()
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return Err(format!(
            "field '{field}' must be a canonical decimal u64 string without leading zeros"
        ));
    }
    s.parse::<u64>()
        .map_err(|_| format!("field '{field}' overflows u64"))
}

/// Parse strict `SPEC-05 §2.2 #2` `u64` decimal JSON string without leading zeros (`"0"` or `[1-9][0-9]*`).
pub fn parse_u64_dec_str(val: &Value, field: &str) -> Result<u64, RpcError> {
    let s = val.as_str().ok_or_else(|| {
        RpcError::invalid_params(format!("field '{field}' must be a decimal u64 string"))
    })?;
    parse_strict_u64_str(s, field).map_err(RpcError::invalid_params)
}

pub fn parse_u8_int(val: &Value, field: &str) -> Result<u8, RpcError> {
    let n = val.as_u64().ok_or_else(|| {
        RpcError::invalid_params(format!("field '{field}' must be an unsigned integer"))
    })?;
    u8::try_from(n).map_err(|_| RpcError::invalid_params(format!("field '{field}' out of u8 range")))
}

pub fn parse_u16_int(val: &Value, field: &str) -> Result<u16, RpcError> {
    let n = val.as_u64().ok_or_else(|| {
        RpcError::invalid_params(format!("field '{field}' must be an unsigned integer"))
    })?;
    u16::try_from(n)
        .map_err(|_| RpcError::invalid_params(format!("field '{field}' out of u16 range")))
}

pub fn parse_u32_int(val: &Value, field: &str) -> Result<u32, RpcError> {
    let n = val.as_u64().ok_or_else(|| {
        RpcError::invalid_params(format!("field '{field}' must be an unsigned integer"))
    })?;
    u32::try_from(n)
        .map_err(|_| RpcError::invalid_params(format!("field '{field}' out of u32 range")))
}

/// Parse strict lowercase hex string without `0x` prefix into bytes.
pub fn parse_hex_lower_bytes(val: &Value, field: &str) -> Result<Vec<u8>, RpcError> {
    let s = val.as_str().ok_or_else(|| {
        RpcError::invalid_params(format!("field '{field}' must be a lowercase hex string"))
    })?;
    if s.starts_with("0x") || s.starts_with("0X") || !s.len().is_multiple_of(2) {
        return Err(RpcError::invalid_params(format!(
            "field '{field}' must be lowercase hex without 0x prefix"
        )));
    }
    if !s
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(RpcError::invalid_params(format!(
            "field '{field}' contains non-lowercase-hex characters"
        )));
    }
    hex::decode(s).map_err(|e| RpcError::invalid_params(format!("field '{field}' invalid hex: {e}")))
}

/// Parse strict 64-char lowercase hex string (`[0-9a-f]{64}`, no `0x` prefix) into `Hash32`.
pub fn parse_hash32_str(raw: &str, field: &str) -> Result<Hash32, String> {
    if raw.starts_with("0x") || raw.starts_with("0X") {
        return Err(format!(
            "field '{field}' must be lowercase hex without 0x prefix"
        ));
    }
    if raw.len() != 64 {
        return Err(format!(
            "field '{field}' must be exactly 32 bytes (64 lowercase hex chars)"
        ));
    }
    if !raw
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "field '{field}' contains non-lowercase-hex characters"
        ));
    }
    let bytes = hex::decode(raw).map_err(|e| format!("field '{field}' invalid hex: {e}"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Parse strict 64-char lowercase hex JSON string into `Hash32`.
pub fn parse_hash32_hex(val: &Value, field: &str) -> Result<Hash32, RpcError> {
    let s = val.as_str().ok_or_else(|| {
        RpcError::invalid_params(format!("field '{field}' must be a lowercase hex string"))
    })?;
    parse_hash32_str(s, field).map_err(RpcError::invalid_params)
}

/// Parse strict RFC 4648 §4 padded Base64 string (`SPEC-05 §2.2 #7`).
pub fn parse_base64_standard(val: &Value, field: &str) -> Result<Vec<u8>, RpcError> {
    let s = val.as_str().ok_or_else(|| {
        RpcError::invalid_params(format!("field '{field}' must be a standard Base64 string"))
    })?;
    BASE64_STD
        .decode(s)
        .map_err(|e| RpcError::invalid_params(format!("field '{field}' invalid Base64: {e}")))
}

pub fn encode_base64_standard(bytes: &[u8]) -> String {
    BASE64_STD.encode(bytes)
}

pub fn req_field<'a>(map: &'a Map<String, Value>, key: &str) -> Result<&'a Value, RpcError> {
    map.get(key)
        .ok_or_else(|| RpcError::invalid_params(format!("missing required field '{key}'")))
}

pub fn req_str<'a>(map: &'a Map<String, Value>, key: &str) -> Result<&'a str, RpcError> {
    req_field(map, key)?
        .as_str()
        .ok_or_else(|| RpcError::invalid_params(format!("field '{key}' must be a string")))
}

pub fn req_bool(map: &Map<String, Value>, key: &str) -> Result<bool, RpcError> {
    req_field(map, key)?
        .as_bool()
        .ok_or_else(|| RpcError::invalid_params(format!("field '{key}' must be a boolean")))
}

pub fn opt_bool(map: &Map<String, Value>, key: &str, default: bool) -> Result<bool, RpcError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v
            .as_bool()
            .ok_or_else(|| RpcError::invalid_params(format!("field '{key}' must be a boolean"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_json_rejects_duplicates_floats_and_leading_zeros() {
        assert!(parse_strict_json(br#"{"a": 1, "a": 2}"#).is_err());
        assert!(parse_strict_json(br#"{"nested": {"k": 1, "k": 1}}"#).is_err());
        assert!(parse_strict_json(br#"{"x": 1.5}"#).is_err());
        assert!(parse_strict_json(br#"{"x": 1e3}"#).is_err());
        assert!(parse_strict_json(br#"{"x": 1}"#).is_ok());

        assert_eq!(parse_u64_dec_str(&Value::String("0".into()), "n").unwrap(), 0);
        assert_eq!(
            parse_u64_dec_str(&Value::String("18446744073709551615".into()), "n").unwrap(),
            u64::MAX
        );
        assert!(parse_u64_dec_str(&Value::String("01".into()), "n").is_err());
        assert!(parse_hash32_hex(&Value::String("0x".to_string() + &"00".repeat(32)), "h").is_err());
        assert!(parse_hash32_hex(&Value::String("AA".repeat(32)), "h").is_err());
        assert!(parse_hash32_hex(&Value::String("aa".repeat(32)), "h").is_ok());
    }
}
