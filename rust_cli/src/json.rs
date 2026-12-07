//! A tiny, strict JSON reader for the fixture and manifest files this tool
//! consumes.
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! Scope is deliberately narrow: integers, booleans, null, strings, arrays and
//! objects, plus the four escapes CycloneDX and the golden fixture can contain.
//! There are no floats (CONTRACTS §6/§7 forbid them), no duplicate-key merging
//! (a duplicate key is an error, because silently keeping one of two values is
//! how attestations get forged), and no recursion limit beyond an explicit depth
//! cap so a hostile file cannot blow the stack.
//!
//! Written by hand because the crate has no dependencies by contract, and a
//! reader is the smaller half of a serde replacement.

use std::collections::BTreeMap;

/// Maximum nesting depth accepted. The documents here are at most 4 deep.
pub const MAX_DEPTH: usize = 32;

/// A parsed JSON value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    /// Integers only; a fractional part is a syntax error.
    Int(i64),
    Str(String),
    Array(Vec<Value>),
    /// `BTreeMap` keeps keys sorted, so iteration is deterministic.
    Object(BTreeMap<String, Value>),
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Value::Object(o) => Some(o),
            _ => None,
        }
    }

    /// Object field lookup.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_object().and_then(|o| o.get(key))
    }

    /// Follow a path of object keys.
    pub fn path(&self, keys: &[&str]) -> Option<&Value> {
        let mut current = self;
        for key in keys {
            current = current.get(key)?;
        }
        Some(current)
    }

    /// Shorthand for a required string field, with the key name in the error.
    pub fn str_field(&self, key: &str) -> Result<&str, String> {
        self.get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing or non-string field {:?}", key))
    }

    /// Shorthand for an optional string field.
    pub fn opt_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(Value::as_str)
    }
}

/// Parse a complete JSON document.
pub fn parse(text: &str) -> Result<Value, String> {
    let mut p = Parser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    p.skip_ws();
    let value = p.value(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!(
            "trailing content at byte {} of {}",
            p.pos,
            p.bytes.len()
        ));
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, ch: u8) -> Result<(), String> {
        if self.peek() != Some(ch) {
            return Err(format!(
                "expected {:?} at byte {}, found {:?}",
                ch as char,
                self.pos,
                self.peek().map(|b| b as char)
            ));
        }
        self.pos += 1;
        Ok(())
    }

    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err(format!("nesting deeper than {} levels", MAX_DEPTH));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => self.string().map(Value::Str),
            Some(b't') => self.literal("true", Value::Bool(true)),
            Some(b'f') => self.literal("false", Value::Bool(false)),
            Some(b'n') => self.literal("null", Value::Null),
            Some(b'-') | Some(b'0'..=b'9') => self.integer().map(Value::Int),
            Some(other) => Err(format!(
                "unexpected {:?} at byte {}",
                other as char, self.pos
            )),
            None => Err("unexpected end of input".to_string()),
        }
    }

    fn literal(&mut self, word: &str, value: Value) -> Result<Value, String> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(format!("invalid literal at byte {}", self.pos))
        }
    }

    /// Integers only: no fraction, no exponent (CONTRACTS §6/§7 have no floats).
    fn integer(&mut self) -> Result<i64, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(format!("expected digits at byte {}", start));
        }
        if matches!(self.peek(), Some(b'.') | Some(b'e') | Some(b'E')) {
            return Err(format!(
                "floats are not part of the wire format (byte {})",
                self.pos
            ));
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "number is not UTF-8".to_string())?;
        text.parse::<i64>()
            .map_err(|_| format!("integer {:?} does not fit i64", text))
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let Some(byte) = self.peek() else {
                return Err("unterminated string".to_string());
            };
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(esc) = self.peek() else {
                        return Err("unterminated escape".to_string());
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'u' => {
                            let cp = self.hex4()?;
                            // Lone surrogates are not representable here; the
                            // documents this reads never use them.
                            if (0xd800..0xdc00).contains(&cp) {
                                return Err("UTF-16 surrogate pairs are not supported".to_string());
                            }
                            let ch = char::from_u32(cp as u32)
                                .ok_or_else(|| format!("invalid code point U+{:04X}", cp))?;
                            out.push(ch);
                        }
                        other => {
                            return Err(format!("unknown escape \\{}", other as char));
                        }
                    }
                }
                _ => {
                    // Copy one UTF-8 scalar.
                    let rest = &self.bytes[self.pos..];
                    let len = utf8_len(rest[0]);
                    if len == 0 || rest.len() < len {
                        return Err(format!("invalid UTF-8 at byte {}", self.pos));
                    }
                    let text = std::str::from_utf8(&rest[..len])
                        .map_err(|_| format!("invalid UTF-8 at byte {}", self.pos))?;
                    out.push_str(text);
                    self.pos += len;
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\u escape".to_string());
        }
        let text = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "\\u escape is not ASCII".to_string())?;
        let value = u32::from_str_radix(text, 16)
            .map_err(|_| format!("bad \\u escape {:?}", text))?;
        self.pos += 4;
        Ok(value)
    }

    fn array(&mut self, depth: usize) -> Result<Value, String> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                other => {
                    return Err(format!(
                        "expected ',' or ']' at byte {}, found {:?}",
                        self.pos,
                        other.map(|b| b as char)
                    ))
                }
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, String> {
        self.expect(b'{')?;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.string()?;
            self.skip_ws();
            self.expect(b':')?;
            let value = self.value(depth + 1)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(format!("duplicate key {:?}", key));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                other => {
                    return Err(format!(
                        "expected ',' or '}}' at byte {}, found {:?}",
                        self.pos,
                        other.map(|b| b as char)
                    ))
                }
            }
        }
    }
}

fn utf8_len(first: u8) -> usize {
    match first {
        0x00..=0x7f => 1,
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_golden_fixture_shape() {
        let text = r#"
        {
          "schema": 1,
          "sha256": [
            { "name": "empty", "digest": "e3b0", "msg_hex": "" },
            { "name": "abc", "digest": "ba78", "msg_hex": "616263" }
          ],
          "ed25519": [ { "valid": true, "msg_hex": "" } ]
        }
        "#;
        let value = parse(text).expect("parses");
        assert_eq!(value.get("schema").and_then(Value::as_i64), Some(1));
        let sha = value.get("sha256").and_then(Value::as_array).expect("array");
        assert_eq!(sha.len(), 2);
        assert_eq!(sha[1].str_field("name").unwrap(), "abc");
        assert_eq!(sha[1].str_field("msg_hex").unwrap(), "616263");
        assert_eq!(
            value.path(&["ed25519"]).and_then(Value::as_array).unwrap()[0]
                .get("valid")
                .and_then(Value::as_bool),
            Some(true)
        );
    }

    #[test]
    fn rejects_what_it_should() {
        for bad in [
            "",
            "{",
            "{\"a\":1,}",
            "{\"a\":1.5}",
            "{\"a\":1e3}",
            "{\"a\":}",
            "{a:1}",
            "[1,2",
            "\"unterminated",
            "{\"a\":1}{",
            "{\"a\":1,\"a\":2}",
            "tru",
            "{\"a\":01x}",
        ] {
            assert!(parse(bad).is_err(), "accepted {:?}", bad);
        }
    }

    #[test]
    fn escapes_and_strings() {
        let v = parse(r#"{"s":"a\"b\\c\n\t\/","u":"\u00e9"}"#).expect("parses");
        assert_eq!(v.str_field("s").unwrap(), "a\"b\\c\n\t/");
        assert_eq!(v.str_field("u").unwrap(), "é");
    }

    #[test]
    fn nesting_is_bounded() {
        let deep = "[".repeat(MAX_DEPTH + 2);
        assert!(parse(&deep).is_err());
    }

    #[test]
    fn roundtrips_a_cyclonedx_document() {
        let v = parse(
            r#"{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
                "components":[{"type":"application","hashes":[]}]}"#,
        )
        .expect("parses");
        assert_eq!(v.str_field("bomFormat").unwrap(), "CycloneDX");
        assert_eq!(v.str_field("specVersion").unwrap(), "1.5");
        let components = v.get("components").and_then(Value::as_array).unwrap();
        assert_eq!(components.len(), 1);
        assert_eq!(components[0].str_field("type").unwrap(), "application");
    }
}
