//! Hand-written strict RFC 8949 §4.2.1 Canonical CBOR encoder & decoder (`SPEC-01 §0.2`).
//!
//! Wire profile hard rules:
//! - Permits ONLY `null` (`0xf6`), `bool` (`0xf4`/`0xf5`), major 0 (`u64`), major 2 (`bstr`),
//!   major 3 (`tstr` valid UTF-8), major 4 (definite `array`), major 5 (definite `map`).
//! - Globally forbids negative ints, floats, indefinite lengths, semantic tags, duplicate or
//!   non-RFC-8949-sorted map keys, non-shortest integer encodings, trailing garbage bytes,
//!   and nesting depth `> 16`.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use lemmarium_crypto::Hash32;

/// Hard maximum CBOR nesting depth for all wire & state objects (`SPEC-01 §0.2`).
pub const MAX_CBOR_DEPTH: usize = 16;

/// Global maximum decoded CBOR items per `decode_strict_cbor` invocation (anti-DoS heap cap).
pub const MAX_CBOR_ITEMS: usize = 1_048_576;

/// Hard cap on initial `Vec::with_capacity` pre-allocation when decoding arrays/maps.
const MAX_CBOR_PREALLOC: usize = 4_096;

/// Canonical CBOR value restricted to the Lemmarium wire profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CborValue {
    Null,
    Bool(bool),
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
}

impl CborValue {
    #[inline]
    pub fn uint(v: u64) -> Self {
        Self::Uint(v)
    }

    #[inline]
    pub fn bytes(b: impl Into<Vec<u8>>) -> Self {
        Self::Bytes(b.into())
    }

    #[inline]
    pub fn hash32(h: &Hash32) -> Self {
        Self::Bytes(h.to_vec())
    }

    #[inline]
    pub fn text(s: impl Into<String>) -> Self {
        Self::Text(s.into())
    }

    #[inline]
    pub fn opt<T, F: FnOnce(T) -> CborValue>(v: Option<T>, f: F) -> Self {
        match v {
            None => Self::Null,
            Some(inner) => f(inner),
        }
    }

    /// Build a CBOR Map from a `BTreeMap<String, Hash32>` (sorted canonically on encode).
    pub fn from_deps_lock(map: &BTreeMap<String, Hash32>) -> Self {
        Self::Map(
            map.iter()
                .map(|(k, v)| (Self::Text(k.clone()), Self::hash32(v)))
                .collect(),
        )
    }

    pub fn as_bool(&self) -> Result<bool, CborError> {
        match self {
            Self::Bool(b) => Ok(*b),
            _ => Err(CborError::TypeMismatch("expected bool")),
        }
    }

    pub fn as_u64(&self) -> Result<u64, CborError> {
        match self {
            Self::Uint(n) => Ok(*n),
            _ => Err(CborError::TypeMismatch("expected uint")),
        }
    }

    pub fn as_u32(&self) -> Result<u32, CborError> {
        u32::try_from(self.as_u64()?).map_err(|_| CborError::IntegerOverflow("u32"))
    }

    pub fn as_u16(&self) -> Result<u16, CborError> {
        u16::try_from(self.as_u64()?).map_err(|_| CborError::IntegerOverflow("u16"))
    }

    pub fn as_u8(&self) -> Result<u8, CborError> {
        u8::try_from(self.as_u64()?).map_err(|_| CborError::IntegerOverflow("u8"))
    }

    pub fn as_bytes(&self) -> Result<&[u8], CborError> {
        match self {
            Self::Bytes(b) => Ok(b),
            _ => Err(CborError::TypeMismatch("expected bstr")),
        }
    }

    pub fn as_hash32(&self) -> Result<Hash32, CborError> {
        let b = self.as_bytes()?;
        b.try_into()
            .map_err(|_| CborError::InvalidLength { expected: 32, actual: b.len() })
    }

    pub fn as_str(&self) -> Result<&str, CborError> {
        match self {
            Self::Text(s) => Ok(s),
            _ => Err(CborError::TypeMismatch("expected tstr")),
        }
    }

    pub fn as_array(&self) -> Result<&[CborValue], CborError> {
        match self {
            Self::Array(a) => Ok(a),
            _ => Err(CborError::TypeMismatch("expected array")),
        }
    }

    pub fn as_array_exact(&self, expected: usize) -> Result<&[CborValue], CborError> {
        let a = self.as_array()?;
        if a.len() != expected {
            return Err(CborError::InvalidLength {
                expected,
                actual: a.len(),
            });
        }
        Ok(a)
    }

    pub fn as_map(&self) -> Result<&[(CborValue, CborValue)], CborError> {
        match self {
            Self::Map(m) => Ok(m),
            _ => Err(CborError::TypeMismatch("expected map")),
        }
    }

    pub fn as_opt<T, F: FnOnce(&CborValue) -> Result<T, CborError>>(
        &self,
        f: F,
    ) -> Result<Option<T>, CborError> {
        match self {
            Self::Null => Ok(None),
            other => f(other).map(Some),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CborError {
    UnexpectedEof,
    ForbiddenMajorOrAdditional { major: u8, addl: u8 },
    NonCanonicalIntegerWidth,
    InvalidUtf8,
    NestingDepthExceeded(usize),
    ItemBudgetExceeded(usize),
    DuplicateOrUnsortedMapKey,
    TrailingBytes(usize),
    TypeMismatch(&'static str),
    IntegerOverflow(&'static str),
    InvalidLength { expected: usize, actual: usize },
    InvalidVariant(u64),
    DuplicateKeyOnEncode,
    ConstraintViolation(&'static str),
}

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => write!(f, "unexpected EOF decoding CBOR"),
            Self::ForbiddenMajorOrAdditional { major, addl } => {
                write!(f, "forbidden CBOR major={major} addl={addl}")
            }
            Self::NonCanonicalIntegerWidth => write!(f, "non-canonical CBOR integer width"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 in CBOR text string"),
            Self::NestingDepthExceeded(max) => write!(f, "CBOR nesting depth exceeds {max}"),
            Self::ItemBudgetExceeded(max) => write!(f, "CBOR decoded item budget exceeds {max}"),
            Self::DuplicateOrUnsortedMapKey => {
                write!(f, "duplicate or non-RFC-8949-sorted CBOR map key")
            }
            Self::TrailingBytes(n) => write!(f, "trailing garbage bytes in CBOR: {n}"),
            Self::TypeMismatch(msg) => write!(f, "CBOR type mismatch: {msg}"),
            Self::IntegerOverflow(ty) => write!(f, "CBOR integer overflow for {ty}"),
            Self::InvalidLength { expected, actual } => {
                write!(f, "CBOR invalid length: expected {expected}, got {actual}")
            }
            Self::InvalidVariant(v) => write!(f, "unknown CBOR enum discriminant {v}"),
            Self::DuplicateKeyOnEncode => write!(f, "duplicate map key during canonical encode"),
            Self::ConstraintViolation(msg) => write!(f, "CBOR constraint violation: {msg}"),
        }
    }
}

impl core::error::Error for CborError {}

/// Write the shortest RFC 8949 §4.2.1 major-type + unsigned argument header.
fn write_head(out: &mut Vec<u8>, major: u8, val: u64) {
    let prefix = major << 5;
    if val < 24 {
        out.push(prefix | (val as u8));
    } else if val <= u8::MAX as u64 {
        out.push(prefix | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(prefix | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(prefix | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

/// Encode a `CborValue` into deterministic RFC 8949 §4.2.1 Canonical CBOR bytes.
///
/// Maps are sorted by their encoded CBOR key bytes; panics only if a `CborValue::Map`
/// contains duplicate keys.
pub fn encode_cbor(v: &CborValue) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(v, &mut out).expect("canonical CBOR map contained duplicate keys");
    out
}

fn encode_into(v: &CborValue, out: &mut Vec<u8>) -> Result<(), CborError> {
    match v {
        CborValue::Null => out.push(0xf6),
        CborValue::Bool(false) => out.push(0xf4),
        CborValue::Bool(true) => out.push(0xf5),
        CborValue::Uint(n) => write_head(out, 0, *n),
        CborValue::Bytes(b) => {
            write_head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        CborValue::Text(s) => {
            write_head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        CborValue::Array(items) => {
            write_head(out, 4, items.len() as u64);
            for item in items {
                encode_into(item, out)?;
            }
        }
        CborValue::Map(pairs) => {
            let mut encoded_pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(pairs.len());
            for (k, val) in pairs {
                let mut kb = Vec::new();
                encode_into(k, &mut kb)?;
                let mut vb = Vec::new();
                encode_into(val, &mut vb)?;
                encoded_pairs.push((kb, vb));
            }
            encoded_pairs.sort_by(|a, b| a.0.cmp(&b.0));
            for w in encoded_pairs.windows(2) {
                if w[0].0 == w[1].0 {
                    return Err(CborError::DuplicateKeyOnEncode);
                }
            }
            write_head(out, 5, encoded_pairs.len() as u64);
            for (kb, vb) in encoded_pairs {
                out.extend_from_slice(&kb);
                out.extend_from_slice(&vb);
            }
        }
    }
    Ok(())
}

/// Strictly decode RFC 8949 §4.2.1 Canonical CBOR under the Lemmarium wire profile
/// (`max_depth = 16`, `max_items = 1_048_576`).
pub fn decode_strict_cbor(buf: &[u8]) -> Result<CborValue, CborError> {
    decode_strict_cbor_with_limits(buf, MAX_CBOR_DEPTH, MAX_CBOR_ITEMS)
}

/// Strictly decode Canonical CBOR with explicit nesting depth and decoded-item ceilings.
pub fn decode_strict_cbor_with_limits(
    buf: &[u8],
    max_depth: usize,
    max_items: usize,
) -> Result<CborValue, CborError> {
    let mut cursor = Decoder {
        buf,
        pos: 0,
        max_depth,
        max_items,
        items_decoded: 0,
    };
    let val = cursor.read(0)?;
    if cursor.pos != buf.len() {
        return Err(CborError::TrailingBytes(buf.len() - cursor.pos));
    }
    Ok(val)
}

struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
    max_depth: usize,
    max_items: usize,
    items_decoded: usize,
}

impl<'a> Decoder<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], CborError> {
        let end = self.pos.checked_add(count).ok_or(CborError::UnexpectedEof)?;
        if end > self.buf.len() {
            return Err(CborError::UnexpectedEof);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read(&mut self, depth: usize) -> Result<CborValue, CborError> {
        self.items_decoded = self
            .items_decoded
            .checked_add(1)
            .ok_or(CborError::ItemBudgetExceeded(self.max_items))?;
        if self.items_decoded > self.max_items {
            return Err(CborError::ItemBudgetExceeded(self.max_items));
        }
        let start = self.pos;
        let tag = self.take(1)?[0];
        match tag {
            0xf4 => return Ok(CborValue::Bool(false)),
            0xf5 => return Ok(CborValue::Bool(true)),
            0xf6 => return Ok(CborValue::Null),
            _ => {}
        }
        let major = tag >> 5;
        let addl = tag & 0x1f;
        if !matches!(major, 0 | 2 | 3 | 4 | 5) || addl > 27 {
            return Err(CborError::ForbiddenMajorOrAdditional { major, addl });
        }
        let val: u64 = match addl {
            0..=23 => addl as u64,
            24 => self.take(1)?[0] as u64,
            25 => u16::from_be_bytes(self.take(2)?.try_into().unwrap()) as u64,
            26 => u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as u64,
            27 => u64::from_be_bytes(self.take(8)?.try_into().unwrap()),
            _ => unreachable!(),
        };

        // Verify shortest canonical width per RFC 8949 §4.2.1
        let expected_len = if val < 24 {
            1
        } else if val <= u8::MAX as u64 {
            2
        } else if val <= u16::MAX as u64 {
            3
        } else if val <= u32::MAX as u64 {
            5
        } else {
            9
        };
        if self.pos - start != expected_len {
            return Err(CborError::NonCanonicalIntegerWidth);
        }

        match major {
            0 => Ok(CborValue::Uint(val)),
            2 => {
                let len = usize::try_from(val).map_err(|_| CborError::UnexpectedEof)?;
                Ok(CborValue::Bytes(self.take(len)?.to_vec()))
            }
            3 => {
                let len = usize::try_from(val).map_err(|_| CborError::UnexpectedEof)?;
                let raw = self.take(len)?;
                let s = core::str::from_utf8(raw).map_err(|_| CborError::InvalidUtf8)?;
                Ok(CborValue::Text(s.to_string()))
            }
            4 => {
                if depth >= self.max_depth {
                    return Err(CborError::NestingDepthExceeded(self.max_depth));
                }
                let count = usize::try_from(val).map_err(|_| CborError::UnexpectedEof)?;
                // Anti-DoS: each CBOR item consumes >= 1 byte and 1 item budget slot
                if count > self.buf.len() - self.pos {
                    return Err(CborError::UnexpectedEof);
                }
                if count > self.max_items - self.items_decoded {
                    return Err(CborError::ItemBudgetExceeded(self.max_items));
                }
                let mut items = Vec::with_capacity(count.min(MAX_CBOR_PREALLOC));
                for _ in 0..count {
                    items.push(self.read(depth + 1)?);
                }
                Ok(CborValue::Array(items))
            }
            5 => {
                if depth >= self.max_depth {
                    return Err(CborError::NestingDepthExceeded(self.max_depth));
                }
                let count = usize::try_from(val).map_err(|_| CborError::UnexpectedEof)?;
                // Anti-DoS: each map entry consumes >= 2 bytes and 2 item budget slots
                if count.saturating_mul(2) > self.buf.len() - self.pos {
                    return Err(CborError::UnexpectedEof);
                }
                if count.saturating_mul(2) > self.max_items - self.items_decoded {
                    return Err(CborError::ItemBudgetExceeded(self.max_items));
                }
                let mut pairs = Vec::with_capacity(count.min(MAX_CBOR_PREALLOC));
                let mut prev_key_bytes: Option<&'a [u8]> = None;
                for _ in 0..count {
                    let k_start = self.pos;
                    let k_val = self.read(depth + 1)?;
                    let k_bytes = &self.buf[k_start..self.pos];
                    if let Some(prev) = prev_key_bytes {
                        if k_bytes <= prev {
                            return Err(CborError::DuplicateOrUnsortedMapKey);
                        }
                    }
                    prev_key_bytes = Some(k_bytes);
                    let v_val = self.read(depth + 1)?;
                    pairs.push((k_val, v_val));
                }
                Ok(CborValue::Map(pairs))
            }
            _ => unreachable!(),
        }
    }
}

/// Trait implemented by protocol structs that have a canonical RFC 8949 tuple encoding.
pub trait CanonicalCbor: Sized {
    fn to_cbor(&self) -> CborValue;
    fn from_cbor(v: &CborValue) -> Result<Self, CborError>;

    fn encode_canonical(&self) -> Vec<u8> {
        encode_cbor(&self.to_cbor())
    }

    fn decode_canonical(bytes: &[u8]) -> Result<Self, CborError> {
        let v = decode_strict_cbor(bytes)?;
        Self::from_cbor(&v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn rfc8949_map_key_ordering_and_bitmap_edge_cases() {
        let m = CborValue::Map(vec![
            (CborValue::text("bb"), CborValue::uint(1)),
            (CborValue::text("a"), CborValue::uint(2)),
            (CborValue::text("aa"), CborValue::uint(3)),
            (CborValue::text("b"), CborValue::uint(4)),
        ]);
        let enc = encode_cbor(&m);
        // "a"(0x6161) < "b"(0x6162) < "aa"(0x626161) < "bb"(0x626262)
        assert_eq!(hex::encode(&enc), "a46161026162046261610362626201");
        decode_strict_cbor(&enc).unwrap();

        let bm = CborValue::Array(vec![
            CborValue::uint(0),
            CborValue::uint(0),
            CborValue::uint(2),
            CborValue::Null,
        ]);
        assert_eq!(hex::encode(encode_cbor(&bm)), "84000002f6");

        let bm64 = CborValue::Array(vec![
            CborValue::uint(0),
            CborValue::uint(0),
            CborValue::uint(1u64 << 63),
            CborValue::Null,
        ]);
        assert_eq!(
            hex::encode(encode_cbor(&bm64)),
            "8400001b8000000000000000f6"
        );
    }

    #[test]
    fn rejects_all_invalid_cbor_vectors() {
        let bad_hexes = [
            "1817",                 // non_shortest_uint_23
            "9f0102ff",             // indefinite_array
            "fb3ff0000000000000",   // float64_forbidden
            "a2616101616102",       // duplicate_map_keys
            "a262616101616202",     // unsorted_map_keys
            "810100",               // trailing_garbage_byte
            "20",                   // negative integer forbidden in profile
            "c06161",               // CBOR semantic tag forbidden
        ];
        for h in bad_hexes {
            let bytes = hex::decode(h).unwrap();
            assert!(decode_strict_cbor(&bytes).is_err(), "must reject {h}");
        }

        // Depth 16 accepted, depth 17 rejected
        let mut depth16 = vec![0x81u8; 16];
        depth16.push(0x00);
        decode_strict_cbor(&depth16).unwrap();

        let mut depth17 = vec![0x81u8; 17];
        depth17.push(0x00);
        assert_eq!(
            decode_strict_cbor(&depth17),
            Err(CborError::NestingDepthExceeded(16))
        );
    }

    #[test]
    fn rejects_item_budget_exceeded_without_oom() {
        // Array of 200 zeros with custom budget 100 -> rejected immediately
        let mut buf = vec![0x98u8, 200u8];
        buf.extend(core::iter::repeat_n(0x00u8, 200));
        assert_eq!(
            decode_strict_cbor_with_limits(&buf, MAX_CBOR_DEPTH, 100),
            Err(CborError::ItemBudgetExceeded(100))
        );
        // Exact budget 201 (1 array + 200 items) succeeds
        decode_strict_cbor_with_limits(&buf, MAX_CBOR_DEPTH, 201).unwrap();
    }
}
