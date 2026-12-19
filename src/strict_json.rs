use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub const MAX_JSON_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_JSON_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrictInt {
    Unsigned(u64),
    Negative(i64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrictValue {
    Null,
    Bool(bool),
    Int(StrictInt),
    Str(String),
    Array(Vec<StrictValue>),
    Object(BTreeMap<String, StrictValue>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrictJsonError {
    Io(String),
    PolicyViolation(String),
    Syntax(String),
}

impl fmt::Display for StrictJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StrictJsonError::Io(m) => write!(f, "IO error: {m}"),
            StrictJsonError::PolicyViolation(m) => write!(f, "{m}"),
            StrictJsonError::Syntax(m) => write!(f, "malformed JSON syntax: {m}"),
        }
    }
}

impl std::error::Error for StrictJsonError {}

impl StrictValue {
    pub fn to_serde_value(&self) -> serde_json::Value {
        match self {
            StrictValue::Null => serde_json::Value::Null,
            StrictValue::Bool(b) => serde_json::Value::Bool(*b),
            StrictValue::Int(StrictInt::Unsigned(u)) => serde_json::Value::Number((*u).into()),
            StrictValue::Int(StrictInt::Negative(i)) => serde_json::Value::Number((*i).into()),
            StrictValue::Str(s) => serde_json::Value::String(s.clone()),
            StrictValue::Array(items) => {
                serde_json::Value::Array(items.iter().map(Self::to_serde_value).collect())
            }
            StrictValue::Object(map) => {
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    out.insert(k.clone(), v.to_serde_value());
                }
                serde_json::Value::Object(out)
            }
        }
    }
}

pub fn read_bounded_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, StrictJsonError> {
    let file = File::open(path).map_err(|e| StrictJsonError::Io(e.to_string()))?;
    let limit = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| StrictJsonError::Io(e.to_string()))?;
    if buf.len() > max_bytes {
        return Err(StrictJsonError::PolicyViolation(format!(
            "file exceeds maximum allowed size of {max_bytes} bytes"
        )));
    }
    Ok(buf)
}

pub fn parse_strict_json_bytes(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<StrictValue, StrictJsonError> {
    if bytes.len() > max_bytes {
        return Err(StrictJsonError::PolicyViolation(format!(
            "input exceeds maximum allowed size of {max_bytes} bytes"
        )));
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(StrictJsonError::PolicyViolation(
            "UTF-8 BOM is rejected in strict canonical JSON".to_string(),
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|e| StrictJsonError::Syntax(format!("invalid UTF-8: {e}")))?;
    parse_strict_json_str(text, max_bytes)
}

pub fn parse_strict_json_str(
    input: &str,
    max_bytes: usize,
) -> Result<StrictValue, StrictJsonError> {
    if input.len() > max_bytes {
        return Err(StrictJsonError::PolicyViolation(format!(
            "input exceeds maximum allowed size of {max_bytes} bytes"
        )));
    }
    if input.starts_with('\u{FEFF}') {
        return Err(StrictJsonError::PolicyViolation(
            "UTF-8 BOM is rejected in strict canonical JSON".to_string(),
        ));
    }
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(StrictJsonError::PolicyViolation(format!(
            "trailing non-whitespace data after JSON value at byte offset {}",
            parser.pos
        )));
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<StrictValue, StrictJsonError> {
        let b = self
            .peek()
            .ok_or_else(|| StrictJsonError::Syntax("unexpected end of input".to_string()))?;
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(StrictValue::Str),
            b't' => {
                self.expect_bytes(b"true")?;
                Ok(StrictValue::Bool(true))
            }
            b'f' => {
                self.expect_bytes(b"false")?;
                Ok(StrictValue::Bool(false))
            }
            b'n' => {
                self.expect_bytes(b"null")?;
                Ok(StrictValue::Null)
            }
            b'-' | b'0'..=b'9' => self.parse_number().map(StrictValue::Int),
            _ => Err(StrictJsonError::Syntax(format!(
                "unexpected byte 0x{b:02x} at offset {}",
                self.pos
            ))),
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), StrictJsonError> {
        let end = self.pos.saturating_add(expected.len());
        if self.bytes.get(self.pos..end) == Some(expected) {
            self.pos = end;
            Ok(())
        } else {
            Err(StrictJsonError::Syntax(format!(
                "expected literal at offset {}",
                self.pos
            )))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<StrictValue, StrictJsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(StrictJsonError::PolicyViolation(format!(
                "JSON nesting depth exceeds maximum of {MAX_JSON_DEPTH}"
            )));
        }
        self.bump(); // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.bump();
            return Ok(StrictValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(StrictJsonError::Syntax(format!(
                    "expected string object key at offset {}",
                    self.pos
                )));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bump() != Some(b':') {
                return Err(StrictJsonError::Syntax(format!(
                    "expected ':' after object key at offset {}",
                    self.pos
                )));
            }
            self.skip_ws();
            let val = self.parse_value(depth)?;
            if map.contains_key(&key) {
                return Err(StrictJsonError::PolicyViolation(format!(
                    "duplicate object key '{key}' detected"
                )));
            }
            map.insert(key, val);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => return Ok(StrictValue::Object(map)),
                _ => {
                    return Err(StrictJsonError::Syntax(format!(
                        "expected ',' or '}}' in object at offset {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<StrictValue, StrictJsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(StrictJsonError::PolicyViolation(format!(
                "JSON nesting depth exceeds maximum of {MAX_JSON_DEPTH}"
            )));
        }
        self.bump(); // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.bump();
            return Ok(StrictValue::Array(items));
        }
        loop {
            self.skip_ws();
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => return Ok(StrictValue::Array(items)),
                _ => {
                    return Err(StrictJsonError::Syntax(format!(
                        "expected ',' or ']' in array at offset {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, StrictJsonError> {
        self.bump(); // '"'
        let mut out = String::new();
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    self.bump();
                    return Ok(out);
                }
                b'\\' => {
                    self.bump();
                    let esc = self.bump().ok_or_else(|| {
                        StrictJsonError::Syntax("unterminated escape sequence".to_string())
                    })?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
                                    return Err(StrictJsonError::Syntax(
                                        "lone high surrogate in JSON string".to_string(),
                                    ));
                                }
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(StrictJsonError::Syntax(
                                        "invalid low surrogate in JSON string".to_string(),
                                    ));
                                }
                                let combined = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(combined).ok_or_else(|| {
                                    StrictJsonError::Syntax(
                                        "invalid surrogate pair code point".to_string(),
                                    )
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(StrictJsonError::Syntax(
                                    "lone low surrogate in JSON string".to_string(),
                                ));
                            } else {
                                let ch = char::from_u32(code as u32).ok_or_else(|| {
                                    StrictJsonError::Syntax("invalid unicode escape".to_string())
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => {
                            return Err(StrictJsonError::Syntax(format!(
                                "invalid escape character '\\{}' at offset {}",
                                esc as char, self.pos
                            )));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(StrictJsonError::Syntax(format!(
                        "unescaped control character 0x{b:02x} in string at offset {}",
                        self.pos
                    )));
                }
                _ => {
                    // Valid UTF-8 slice guaranteed by parse_strict_json_str
                    let rest = &self.bytes[self.pos..];
                    let s = std::str::from_utf8(rest)
                        .map_err(|e| StrictJsonError::Syntax(format!("invalid UTF-8: {e}")))?;
                    let ch = s.chars().next().ok_or_else(|| {
                        StrictJsonError::Syntax("unterminated string".to_string())
                    })?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(StrictJsonError::Syntax(
            "unterminated JSON string".to_string(),
        ))
    }

    fn parse_hex4(&mut self) -> Result<u16, StrictJsonError> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| StrictJsonError::Syntax("incomplete \\uXXXX escape".to_string()))?;
        let s = std::str::from_utf8(slice)
            .map_err(|_| StrictJsonError::Syntax("non-UTF-8 \\uXXXX escape".to_string()))?;
        let val = u16::from_str_radix(s, 16)
            .map_err(|_| StrictJsonError::Syntax(format!("invalid hex escape '\\u{s}'")))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<StrictInt, StrictJsonError> {
        let start = self.pos;
        let negative = if self.peek() == Some(b'-') {
            self.bump();
            true
        } else {
            false
        };
        let first_digit = self
            .peek()
            .ok_or_else(|| StrictJsonError::Syntax("incomplete number".to_string()))?;
        match first_digit {
            b'0' => {
                self.bump();
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(StrictJsonError::Syntax(format!(
                        "leading zero in JSON number at offset {start}"
                    )));
                }
            }
            b'1'..=b'9' => {
                self.bump();
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.bump();
                }
            }
            _ => {
                return Err(StrictJsonError::Syntax(format!(
                    "invalid number syntax at offset {start}"
                )));
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(StrictJsonError::PolicyViolation(format!(
                "floating-point or exponential number is forbidden in strict manifest JSON at offset {start}"
            )));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| StrictJsonError::Syntax("invalid number encoding".to_string()))?;
        if negative {
            if raw == "-0" {
                return Err(StrictJsonError::PolicyViolation(
                    "negative zero (-0) is forbidden in strict canonical JSON".to_string(),
                ));
            }
            let val = raw.parse::<i64>().map_err(|_| {
                StrictJsonError::PolicyViolation(format!(
                    "negative integer out of i64 range at offset {start}"
                ))
            })?;
            Ok(StrictInt::Negative(val))
        } else {
            let val = raw.parse::<u64>().map_err(|_| {
                StrictJsonError::PolicyViolation(format!(
                    "unsigned integer out of u64 range at offset {start}"
                ))
            })?;
            Ok(StrictInt::Unsigned(val))
        }
    }
}

pub fn to_canonical_json(value: &StrictValue) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &StrictValue, out: &mut String) {
    match value {
        StrictValue::Null => out.push_str("null"),
        StrictValue::Bool(true) => out.push_str("true"),
        StrictValue::Bool(false) => out.push_str("false"),
        StrictValue::Int(StrictInt::Unsigned(u)) => out.push_str(&u.to_string()),
        StrictValue::Int(StrictInt::Negative(i)) => out.push_str(&i.to_string()),
        StrictValue::Str(s) => write_escaped_string(s, out),
        StrictValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        StrictValue::Object(map) => {
            out.push('{');
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_escaped_string(k, out);
                out.push(':');
                write_canonical(v, out);
            }
            out.push('}');
        }
    }
}

fn write_escaped_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Deterministic signing bytes: canonical sorted-key compact JSON of the manifest object
/// excluding the top-level `signatures` key.
pub fn manifest_signing_bytes(value: &StrictValue) -> Result<Vec<u8>, StrictJsonError> {
    let StrictValue::Object(map) = value else {
        return Err(StrictJsonError::Syntax(
            "manifest root JSON value must be an object".to_string(),
        ));
    };
    let mut unsigned = BTreeMap::new();
    for (k, v) in map {
        if k != "signatures" {
            unsigned.insert(k.clone(), v.clone());
        }
    }
    Ok(to_canonical_json(&StrictValue::Object(unsigned)).into_bytes())
}

/// Compute canonical signing bytes from raw JSON text (useful for tests/tooling).
pub fn canonical_signing_bytes_from_serde(
    value: &serde_json::Value,
) -> Result<Vec<u8>, StrictJsonError> {
    let serialized = serde_json::to_string(value)
        .map_err(|e| StrictJsonError::Syntax(format!("serialization error: {e}")))?;
    let strict = parse_strict_json_str(&serialized, MAX_JSON_BYTES)?;
    manifest_signing_bytes(&strict)
}
