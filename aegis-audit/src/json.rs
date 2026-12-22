//! Canonical JSON: every value has exactly one spelling, and the parser refuses any other.
//!
//! The rules are those of `docs/FORMAT.md` in Tamper-Evident-Logging-System.

use std::collections::BTreeMap;
use std::fmt::Write;

/// Levels of objects and lists allowed in `metadata`, counting itself.
pub const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    /// Decimal digits, because the format has no size limit for integers.
    Int(String),
    Float(f64),
    Text(String),
    List(Vec<Json>),
    /// Rust compares text by its UTF-8 bytes, which is the order the format asks for.
    Object(BTreeMap<String, Json>),
}

impl From<&str> for Json {
    fn from(text: &str) -> Self {
        Json::Text(text.to_owned())
    }
}

impl From<String> for Json {
    fn from(text: String) -> Self {
        Json::Text(text)
    }
}

impl From<u64> for Json {
    fn from(number: u64) -> Self {
        Json::Int(number.to_string())
    }
}

impl From<bool> for Json {
    fn from(value: bool) -> Self {
        Json::Bool(value)
    }
}

impl<T: Into<Json>> From<Vec<T>> for Json {
    fn from(items: Vec<T>) -> Self {
        Json::List(items.into_iter().map(Into::into).collect())
    }
}

/// Builds an object: `object([("port", "1-2".into())])`.
pub fn object<const N: usize>(fields: [(&str, Json); N]) -> Json {
    Json::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

impl Json {
    pub fn to_canonical(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
            Json::Int(digits) => out.push_str(digits),
            Json::Float(value) => out.push_str(&float_text(*value)),
            Json::Text(text) => write_text(text, out),
            Json::List(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Json::Object(fields) => {
                out.push('{');
                for (i, (key, value)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_text(key, out);
                    out.push(':');
                    value.write(out);
                }
                out.push('}');
            }
        }
    }

    fn depth(&self) -> usize {
        match self {
            Json::List(items) => 1 + items.iter().map(Json::depth).max().unwrap_or(0),
            Json::Object(fields) => 1 + fields.values().map(Json::depth).max().unwrap_or(0),
            _ => 0,
        }
    }

    /// Whether `self` may be used as the metadata of an entry.
    pub fn is_valid_metadata(&self) -> bool {
        matches!(self, Json::Object(_)) && self.depth() <= MAX_DEPTH
    }
}

fn write_text(text: &str, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ' '..='~' => out.push(c),
            _ => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    // Writing to a String cannot fail.
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
        }
    }
    out.push('"');
}

/// A number as Python's `repr` writes it.
fn float_text(value: f64) -> String {
    let scientific = format!("{value:e}");
    let (mantissa, exponent) = scientific.split_once('e').expect("`e` format has an exponent");
    let exponent: i32 = exponent.parse().expect("`e` format has an integer exponent");
    if value != 0.0 && !(-4..16).contains(&exponent) {
        let sign = if exponent < 0 { '-' } else { '+' };
        return format!("{mantissa}e{sign}{:02}", exponent.abs());
    }
    let plain = format!("{value}");
    if plain.contains('.') { plain } else { format!("{plain}.0") }
}

/// Reads one value that takes up all of `input`.
pub fn parse(input: &[u8]) -> Result<Json, String> {
    let mut parser = Parser { input, at: 0 };
    let value = parser.value(0)?;
    if parser.at != input.len() {
        return Err(format!("unexpected data at byte {}", parser.at));
    }
    Ok(value)
}

struct Parser<'a> {
    input: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn peek(&self) -> u8 {
        // Zero is never valid outside of a string, so it can stand for the end.
        self.input.get(self.at).copied().unwrap_or(0)
    }

    fn fail<T>(&self, what: &str) -> Result<T, String> {
        Err(format!("{what} at byte {}", self.at))
    }

    fn expect(&mut self, token: &str) -> Result<(), String> {
        if self.input[self.at..].starts_with(token.as_bytes()) {
            self.at += token.len();
            Ok(())
        } else {
            self.fail(&format!("expected {token}"))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        // One more than for metadata, which is itself inside of a record.
        if depth > MAX_DEPTH + 1 {
            return self.fail("nested too deeply");
        }
        match self.peek() {
            b'n' => self.expect("null").map(|()| Json::Null),
            b't' => self.expect("true").map(|()| Json::Bool(true)),
            b'f' => self.expect("false").map(|()| Json::Bool(false)),
            b'"' => self.text().map(Json::Text),
            b'[' => self.list(depth),
            b'{' => self.object(depth),
            b'-' | b'0'..=b'9' => self.number(),
            _ => self.fail("expected a value"),
        }
    }

    fn list(&mut self, depth: usize) -> Result<Json, String> {
        self.expect("[")?;
        let mut items = Vec::new();
        if self.peek() == b']' {
            self.at += 1;
            return Ok(Json::List(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            if self.peek() == b',' {
                self.at += 1;
            } else {
                self.expect("]")?;
                return Ok(Json::List(items));
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Json, String> {
        self.expect("{")?;
        let mut fields = BTreeMap::new();
        if self.peek() == b'}' {
            self.at += 1;
            return Ok(Json::Object(fields));
        }
        loop {
            let key = self.text()?;
            if fields.last_key_value().is_some_and(|(last, _)| *last >= key) {
                return self.fail("keys are repeated or not sorted");
            }
            self.expect(":")?;
            let value = self.value(depth + 1)?;
            fields.insert(key, value);
            if self.peek() == b',' {
                self.at += 1;
            } else {
                self.expect("}")?;
                return Ok(Json::Object(fields));
            }
        }
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.at;
        while matches!(self.peek(), b'0'..=b'9' | b'-' | b'+' | b'.' | b'e') {
            self.at += 1;
        }
        let text = std::str::from_utf8(&self.input[start..self.at]).expect("only ASCII was read");
        let digits = text.strip_prefix('-').unwrap_or(text);
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            let canonical = !digits.starts_with('0') || text == "0";
            return if canonical {
                Ok(Json::Int(text.to_owned()))
            } else {
                self.fail("an integer is not in its canonical form")
            };
        }
        match text.parse::<f64>() {
            Ok(value) if value.is_finite() && float_text(value) == text => Ok(Json::Float(value)),
            _ => self.fail("a number is not in its canonical form"),
        }
    }

    fn text(&mut self) -> Result<String, String> {
        self.expect("\"")?;
        let mut out = String::new();
        loop {
            let c = self.peek();
            self.at += 1;
            match c {
                b'"' => return Ok(out),
                b'\\' => out.push(self.escape()?),
                b' '..=b'~' => out.push(c as char),
                _ => return self.fail("a character that must be escaped"),
            }
        }
    }

    fn escape(&mut self) -> Result<char, String> {
        let c = self.peek();
        self.at += 1;
        Ok(match c {
            b'"' => '"',
            b'\\' => '\\',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let first = self.unit()?;
                let units = if (0xd800..0xdc00).contains(&first) {
                    self.expect("\\u")?;
                    vec![first, self.unit()?]
                } else {
                    vec![first]
                };
                let text = match String::from_utf16(&units) {
                    Ok(text) => text,
                    Err(_) => return self.fail("half of a surrogate pair"),
                };
                let c = text.chars().next().expect("one character was decoded");
                if matches!(c, ' '..='~' | '\u{8}' | '\u{c}' | '\n' | '\r' | '\t') {
                    return self.fail("an unnecessary escape");
                }
                c
            }
            _ => return self.fail("an unknown escape"),
        })
    }

    fn unit(&mut self) -> Result<u16, String> {
        let digits = self.input.get(self.at..self.at + 4).unwrap_or_default();
        if digits.len() != 4 || !digits.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return self.fail("expected four lower-case hexadecimal digits");
        }
        self.at += 4;
        let text = std::str::from_utf8(digits).expect("only ASCII was read");
        Ok(u16::from_str_radix(text, 16).expect("four hexadecimal digits fit"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn floats_are_written_like_python() {
        for (value, text) in [
            (1.0, "1.0"),
            (0.1, "0.1"),
            (1e16, "1e+16"),
            (1e15, "1000000000000000.0"),
            (1.5e-7, "1.5e-07"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (-0.0, "-0.0"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
        ] {
            assert_eq!(float_text(value), text);
        }
    }

    #[test]
    fn only_the_canonical_spelling_is_accepted() {
        for text in [
            r#"{"a":1, "b":2}"#,
            r#"{"b":1,"a":2}"#,
            r#"{"a":1,"a":2}"#,
            "01",
            "-0",
            "1.00",
            "1e5",
            "1E+20",
            "NaN",
            "-",
            "+1",
            r#""\/""#,
            r#""\u0041""#,
            r#""\u000a""#,
            r#""\u00E9""#,
            r#""\ud800""#,
            r#""\ud800\u0041""#,
            r#""\udc00""#,
            "\"\u{e9}\"",
            "\"\n\"",
            "[1,]",
            "[1",
            "{\"a\"}",
            "\"",
            "\"\\",
            "\"\\u12",
            "",
            "1 ",
        ] {
            assert!(parse(text.as_bytes()).is_err(), "{text:?} was accepted");
        }
    }

    #[test]
    fn nesting_is_limited() {
        let nested = |levels: usize| format!("{}{}", "[".repeat(levels), "]".repeat(levels));
        assert!(parse(nested(MAX_DEPTH).as_bytes()).is_ok());
        assert!(parse(nested(100_000).as_bytes()).is_err());
        let deepest = (1..MAX_DEPTH).fold(Json::Null, |inner, _| Json::List(vec![inner]));
        assert!(object([("a", deepest.clone())]).is_valid_metadata());
        assert!(!object([("a", Json::List(vec![deepest]))]).is_valid_metadata());
    }

    fn any_json() -> impl Strategy<Value = Json> {
        let leaf = prop_oneof![
            Just(Json::Null),
            any::<bool>().prop_map(Json::Bool),
            any::<i64>().prop_map(|n| Json::Int(n.to_string())),
            any::<f64>().prop_filter("finite", |f| f.is_finite()).prop_map(Json::Float),
            any::<String>().prop_map(Json::Text),
        ];
        leaf.prop_recursive(4, 32, 6, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..6).prop_map(Json::List),
                prop::collection::btree_map(any::<String>(), inner, 0..6).prop_map(Json::Object),
            ]
        })
    }

    proptest! {
        #[test]
        fn what_is_written_can_be_read(value in any_json()) {
            prop_assert_eq!(parse(value.to_canonical().as_bytes()).unwrap(), value);
        }

        #[test]
        fn what_is_accepted_is_canonical(input in r#"[\[\]{}:,"\\ua-f0-9.e+\-n ]{0,24}"#) {
            if let Ok(value) = parse(input.as_bytes()) {
                prop_assert_eq!(value.to_canonical(), input);
            }
        }
    }
}
