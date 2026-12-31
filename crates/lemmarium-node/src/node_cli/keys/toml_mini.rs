//! Zero-Dependency Strict TOML Mini-Parser (`#![forbid(unsafe_code)]`).
//!
//! Supports comments (`#`), basic/literal strings, booleans, `u64` ints, arrays `[...]`,
//! inline tables `{ k = v, ... }`, and `[[array_of_tables]]` sections for `bootstrap.toml`,
//! `recovery.toml`, and `network-spec.toml`.

use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TomlValue {
    Str(String),
    Bool(bool),
    Int(u64),
    Array(Vec<TomlValue>),
    Table(BTreeMap<String, TomlValue>),
}

impl TomlValue {
    pub(crate) fn as_str(&self, ctx: &str) -> Result<&str, String> {
        match self {
            Self::Str(s) => Ok(s.as_str()),
            _ => Err(format!("TOML field '{ctx}' must be a string")),
        }
    }

    pub(crate) fn as_bool(&self, ctx: &str) -> Result<bool, String> {
        match self {
            Self::Bool(b) => Ok(*b),
            _ => Err(format!("TOML field '{ctx}' must be a boolean")),
        }
    }

    pub(crate) fn as_u64(&self, ctx: &str) -> Result<u64, String> {
        match self {
            Self::Int(n) => Ok(*n),
            _ => Err(format!("TOML field '{ctx}' must be a non-negative integer")),
        }
    }

    pub(crate) fn as_array(&self, ctx: &str) -> Result<&[TomlValue], String> {
        match self {
            Self::Array(a) => Ok(a.as_slice()),
            _ => Err(format!("TOML field '{ctx}' must be an array")),
        }
    }

    pub(crate) fn as_table(&self, ctx: &str) -> Result<&BTreeMap<String, TomlValue>, String> {
        match self {
            Self::Table(t) => Ok(t),
            _ => Err(format!("TOML field '{ctx}' must be a table")),
        }
    }
}

struct TomlParser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> TomlParser<'a> {
    fn new(input: &'a str) -> Self {
        let trimmed = input.strip_prefix('\u{feff}').unwrap_or(input);
        Self {
            src: trimmed.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws_and_comments(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else if b == b'#' {
                while let Some(c) = self.bump() {
                    if c == b'\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn skip_inline_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_bare_key(&mut self) -> Result<String, String> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected TOML key at byte {}", self.pos));
        }
        Ok(std::str::from_utf8(&self.src[start..self.pos])
            .unwrap()
            .to_string())
    }

    fn parse_key(&mut self) -> Result<String, String> {
        match self.peek() {
            Some(b'"') => self.parse_basic_string(),
            Some(b'\'') => self.parse_literal_string(),
            _ => self.parse_bare_key(),
        }
    }

    fn parse_basic_string(&mut self) -> Result<String, String> {
        if self.bump() != Some(b'"') {
            return Err("expected '\"'".into());
        }
        let mut out = String::new();
        while let Some(b) = self.bump() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self
                        .bump()
                        .ok_or_else(|| "unterminated escape in TOML string".to_string())?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        other => {
                            return Err(format!(
                                "unsupported escape '\\{}' in TOML string",
                                other as char
                            ));
                        }
                    }
                }
                b'\n' | b'\r' => return Err("unterminated TOML string before newline".into()),
                other => {
                    // Preserve multi-byte UTF-8 safely by slicing valid UTF-8 chunk
                    let start = self.pos - 1;
                    while let Some(&next) = self.src.get(self.pos) {
                        if next == b'"' || next == b'\\' || next == b'\n' || next == b'\r' {
                            break;
                        }
                        self.pos += 1;
                    }
                    let chunk = std::str::from_utf8(&self.src[start..self.pos])
                        .map_err(|e| format!("invalid UTF-8 in TOML string: {e}"))?;
                    let _ = other;
                    out.push_str(chunk);
                }
            }
        }
        Err("unterminated TOML basic string".into())
    }

    fn parse_literal_string(&mut self) -> Result<String, String> {
        if self.bump() != Some(b'\'') {
            return Err("expected '\''".into());
        }
        let start = self.pos;
        while let Some(b) = self.bump() {
            if b == b'\'' {
                let s = std::str::from_utf8(&self.src[start..self.pos - 1])
                    .map_err(|e| format!("invalid UTF-8 in TOML literal string: {e}"))?;
                return Ok(s.to_string());
            }
            if b == b'\n' || b == b'\r' {
                return Err("unterminated TOML literal string before newline".into());
            }
        }
        Err("unterminated TOML literal string".into())
    }

    fn parse_value(&mut self, depth: usize) -> Result<TomlValue, String> {
        if depth > 16 {
            return Err("TOML nesting too deep".into());
        }
        self.skip_inline_ws();
        match self.peek() {
            Some(b'"') => Ok(TomlValue::Str(self.parse_basic_string()?)),
            Some(b'\'') => Ok(TomlValue::Str(self.parse_literal_string()?)),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'{') => self.parse_inline_table(depth + 1),
            Some(b't') if self.src[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(TomlValue::Bool(true))
            }
            Some(b'f') if self.src[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(TomlValue::Bool(false))
            }
            Some(b) if b.is_ascii_digit() => {
                let start = self.pos;
                while let Some(c) = self.peek() {
                    if c.is_ascii_digit() || c == b'_' {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                let raw = std::str::from_utf8(&self.src[start..self.pos]).unwrap();
                let cleaned: String = raw.chars().filter(|&c| c != '_').collect();
                let val: u64 = cleaned
                    .parse()
                    .map_err(|e| format!("invalid TOML integer '{raw}': {e}"))?;
                Ok(TomlValue::Int(val))
            }
            other => Err(format!(
                "unexpected TOML value token {:?} at byte {}",
                other.map(|b| b as char),
                self.pos
            )),
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<TomlValue, String> {
        if self.bump() != Some(b'[') {
            return Err("expected '['".into());
        }
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(TomlValue::Array(items));
            }
            items.push(self.parse_value(depth)?);
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(TomlValue::Array(items));
                }
                other => {
                    return Err(format!(
                        "expected ',' or ']' in TOML array at byte {}, got {:?}",
                        self.pos,
                        other.map(|b| b as char)
                    ));
                }
            }
        }
    }

    fn parse_inline_table(&mut self, depth: usize) -> Result<TomlValue, String> {
        if self.bump() != Some(b'{') {
            return Err("expected '{'".into());
        }
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(TomlValue::Table(map));
            }
            let key = self.parse_key()?;
            self.skip_inline_ws();
            if self.bump() != Some(b'=') {
                return Err(format!(
                    "expected '=' after key '{key}' in TOML inline table"
                ));
            }
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate key '{key}' in TOML inline table"));
            }
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(TomlValue::Table(map));
                }
                other => {
                    return Err(format!(
                        "expected ',' or '}}' in TOML inline table at byte {}, got {:?}",
                        self.pos,
                        other.map(|b| b as char)
                    ));
                }
            }
        }
    }

    fn expect_end_of_line_or_comment(&mut self) -> Result<(), String> {
        self.skip_inline_ws();
        match self.peek() {
            None => Ok(()),
            Some(b'\n') | Some(b'\r') => Ok(()),
            Some(b'#') => {
                while let Some(c) = self.bump() {
                    if c == b'\n' {
                        break;
                    }
                }
                Ok(())
            }
            Some(other) => Err(format!(
                "unexpected trailing token '{}' at byte {}",
                other as char, self.pos
            )),
        }
    }
}

pub(crate) fn parse_toml_document(raw: &str) -> Result<BTreeMap<String, TomlValue>, String> {
    enum ActiveSection {
        Table(String, BTreeMap<String, TomlValue>),
        ArrayTable(String, BTreeMap<String, TomlValue>),
    }

    let mut parser = TomlParser::new(raw);
    let mut root: BTreeMap<String, TomlValue> = BTreeMap::new();
    let mut active_section: Option<ActiveSection> = None;

    let flush_active = |root: &mut BTreeMap<String, TomlValue>,
                        active: &mut Option<ActiveSection>|
     -> Result<(), String> {
        match active.take() {
            Some(ActiveSection::Table(tbl_name, tbl)) => {
                if root.contains_key(&tbl_name) {
                    return Err(format!("duplicate TOML table '[{tbl_name}]'"));
                }
                root.insert(tbl_name, TomlValue::Table(tbl));
            }
            Some(ActiveSection::ArrayTable(arr_name, tbl)) => match root.entry(arr_name.clone()) {
                std::collections::btree_map::Entry::Vacant(v) => {
                    v.insert(TomlValue::Array(vec![TomlValue::Table(tbl)]));
                }
                std::collections::btree_map::Entry::Occupied(mut o) => {
                    if let TomlValue::Array(items) = o.get_mut() {
                        items.push(TomlValue::Table(tbl));
                    } else {
                        return Err(format!(
                            "cannot append [[{arr_name}]] to non-array TOML key"
                        ));
                    }
                }
            },
            None => {}
        }
        Ok(())
    };

    loop {
        parser.skip_ws_and_comments();
        let Some(b) = parser.peek() else {
            break;
        };
        if b == b'[' {
            parser.pos += 1;
            let is_array = parser.peek() == Some(b'[');
            if is_array {
                parser.pos += 1;
            }
            parser.skip_inline_ws();
            let name = parser.parse_key()?;
            parser.skip_inline_ws();
            if is_array {
                if parser.bump() != Some(b']') || parser.bump() != Some(b']') {
                    return Err(format!("expected ']]' closing [[{name}]]"));
                }
            } else if parser.bump() != Some(b']') {
                return Err(format!("expected ']' closing [{name}]"));
            }
            parser.expect_end_of_line_or_comment()?;
            flush_active(&mut root, &mut active_section)?;
            active_section = Some(if is_array {
                ActiveSection::ArrayTable(name, BTreeMap::new())
            } else {
                ActiveSection::Table(name, BTreeMap::new())
            });
            continue;
        }
        let key = parser.parse_key()?;
        parser.skip_inline_ws();
        if parser.bump() != Some(b'=') {
            return Err(format!(
                "expected '=' after TOML key '{key}' at byte {}",
                parser.pos
            ));
        }
        let val = parser.parse_value(0)?;
        parser.expect_end_of_line_or_comment()?;
        match active_section {
            Some(ActiveSection::Table(_, ref mut tbl))
            | Some(ActiveSection::ArrayTable(_, ref mut tbl)) => {
                if tbl.insert(key.clone(), val).is_some() {
                    return Err(format!("duplicate TOML key '{key}' in section"));
                }
            }
            None => {
                if root.insert(key.clone(), val).is_some() {
                    return Err(format!("duplicate top-level TOML key '{key}'"));
                }
            }
        }
    }

    flush_active(&mut root, &mut active_section)?;
    Ok(root)
}
