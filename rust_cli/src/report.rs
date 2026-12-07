//! Stable JSON emission for machine-readable CLI output.
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! No serde, so the shape is defined by hand. Two rules keep it stable enough to
//! diff and to assert in tests:
//!
//! * object keys are written in a fixed order, decided at each call site, never
//!   by a map's iteration order;
//! * numbers are integers only (CONTRACTS §6/§7 have no floats), and strings go
//!   through [`sbom::json_escape`], the single escaper in this crate.

/// Builder that emits one flat JSON object with ordered keys.
pub struct Object {
    buf: String,
    empty: bool,
}

impl Default for Object {
    fn default() -> Self {
        Self::new()
    }
}

impl Object {
    pub fn new() -> Object {
        Object {
            buf: String::from("{"),
            empty: true,
        }
    }

    fn key(&mut self, key: &str) {
        if !self.empty {
            self.buf.push(',');
        }
        self.empty = false;
        self.buf.push('"');
        self.buf.push_str(&crate::sbom::json_escape(key));
        self.buf.push_str("\":");
    }

    /// Integer field.
    pub fn int(&mut self, key: &str, value: i64) -> &mut Self {
        self.key(key);
        self.buf.push_str(&value.to_string());
        self
    }

    /// Unsigned integer field.
    pub fn uint(&mut self, key: &str, value: u64) -> &mut Self {
        self.key(key);
        self.buf.push_str(&value.to_string());
        self
    }

    /// Boolean field, `true`/`false` (never `1`/`0`).
    pub fn bool(&mut self, key: &str, value: bool) -> &mut Self {
        self.key(key);
        self.buf.push_str(if value { "true" } else { "false" });
        self
    }

    /// String field.
    pub fn str(&mut self, key: &str, value: &str) -> &mut Self {
        self.key(key);
        self.buf.push('"');
        self.buf.push_str(&crate::sbom::json_escape(value));
        self.buf.push('"');
        self
    }

    /// Pre-rendered JSON value (object, array, number). The caller owns validity.
    pub fn raw(&mut self, key: &str, value: &str) -> &mut Self {
        self.key(key);
        self.buf.push_str(value);
        self
    }

    /// Close the object and return the text.
    pub fn finish(self) -> String {
        let mut buf = self.buf;
        buf.push('}');
        buf
    }
}

/// Render an object whose values are all counters, sorted by key.
///
/// Sorting is what keeps `per_rule` and `verdicts` stable across runs and
/// across platforms.
pub fn counters(kv: &[(String, u64)]) -> String {
    let mut sorted: Vec<&(String, u64)> = kv.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::from("{");
    for (i, (key, value)) in sorted.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&crate::sbom::json_escape(key));
        out.push_str("\":");
        out.push_str(&value.to_string());
    }
    out.push('}');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_preserves_key_order() {
        let mut o = Object::new();
        o.str("ok", "yes").int("n", -3).uint("u", 7).bool("b", true);
        assert_eq!(
            o.finish(),
            "{\"ok\":\"yes\",\"n\":-3,\"u\":7,\"b\":true}"
        );
    }

    #[test]
    fn empty_object() {
        assert_eq!(Object::new().finish(), "{}");
    }

    #[test]
    fn counters_are_sorted() {
        let kv = vec![
            ("steer".to_string(), 3u64),
            ("at".to_string(), 1u64),
            ("zlp".to_string(), 2u64),
        ];
        assert_eq!(counters(&kv), "{\"at\":1,\"steer\":3,\"zlp\":2}");
    }

    #[test]
    fn strings_are_escaped() {
        let mut o = Object::new();
        o.str("k\"", "v\\");
        assert_eq!(o.finish(), "{\"k\\\"\":\"v\\\\\"}");
    }
}
