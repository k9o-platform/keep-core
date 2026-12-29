//! L1 JSON-Schema validation — the structural gate in front of the deny scan.
//!
//! "Schema" here is the **L1 contract**: a tool-call / prompt payload arrives as a
//! JSON document, and the manifest declares the JSON-Schema that payload MUST
//! conform to (the tool's parameter schema). This module answers a single yes/no —
//! *does the input structurally satisfy its declared schema?* — which the engine
//! surfaces as `LocalVerdict.schema_valid` and, on failure, `Reason::SchemaInvalid`.
//!
//! ## Why hand-rolled instead of the `jsonschema` crate
//! This core is deliberately dependency-light, pure-Rust, `#![forbid(unsafe_code)]`,
//! C-FFI-free and wasm32-clean (see the Cargo.toml design notes: even blake3 runs
//! `pure` to keep native↔wasm parity and avoid a C toolchain). Pulling in the
//! `jsonschema` crate would drag a large transitive tree (regex engines, `url`,
//! `uuid`, `serde_json`, some with `cc` build-deps) that breaks that discipline and
//! the "compiled once, runs everywhere" wasm parity claim. A focused, zero-dep
//! draft-07 **subset** validator is the conservative choice: real validation, no
//! new supply-chain surface, no wasm risk. The supported keyword set below is the
//! structural core (types, `required`, `properties`, `additionalProperties`,
//! `items`, `enum`/`const`, and the numeric/string/array bounds); it is *not* a
//! complete draft implementation (no `$ref`, `allOf`/`anyOf`/`oneOf`, `pattern`,
//! `format`, `patternProperties`, `dependencies`). Fail-closed throughout: an
//! unparseable schema, an unparseable instance, or any unsatisfied keyword all
//! resolve to invalid.

use std::fmt;

/// A parsed JSON value. Objects keep insertion order (a `Vec` of pairs) so that
/// validation is duplicate-key-aware and allocation-frugal; lookups are linear,
/// which is fine for the small schemas/payloads this gate sees.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get<'a>(&'a self, key: &str) -> Option<&'a Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The JSON-Schema `type` name for this value. Note: an integral number
    /// reports `"number"`; the `integer` type is checked separately (a whole
    /// `number` also satisfies `integer`).
    fn type_name(&self) -> &'static str {
        match self {
            Json::Null => "null",
            Json::Bool(_) => "boolean",
            Json::Num(_) => "number",
            Json::Str(_) => "string",
            Json::Arr(_) => "array",
            Json::Obj(_) => "object",
        }
    }
}

/// Why validation could not conclude "valid".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaError {
    /// The declared schema text was not valid JSON.
    SchemaParse(String),
    /// The input payload text was not valid JSON.
    InstanceParse(String),
    /// The payload parsed but violated the schema. Carries a human-readable path
    /// + reason (audit aid only; the wire reason is the closed `Reason::SchemaInvalid`).
    Invalid(String),
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SchemaError::SchemaParse(m) => write!(f, "declared schema is not valid JSON: {m}"),
            SchemaError::InstanceParse(m) => write!(f, "input is not valid JSON: {m}"),
            SchemaError::Invalid(m) => write!(f, "schema violation: {m}"),
        }
    }
}

impl std::error::Error for SchemaError {}

/// Validate an input payload (`instance_src`, JSON text) against its declared
/// L1 JSON-Schema (`schema_src`, JSON text). `Ok(())` iff the payload structurally
/// conforms. Every failure mode — bad schema, bad payload, unmet keyword — is an
/// `Err` (fail-closed: the engine treats any `Err` as `schema_valid = false`).
pub fn validate_str(schema_src: &str, instance_src: &str) -> Result<(), SchemaError> {
    let schema = parse(schema_src).map_err(SchemaError::SchemaParse)?;
    let instance = parse(instance_src).map_err(SchemaError::InstanceParse)?;
    validate(&schema, &instance, "$").map_err(SchemaError::Invalid)
}

/// Validate an already-parsed instance against an already-parsed schema.
/// `path` is the JSON-pointer-ish location used only for error messages.
pub fn validate(schema: &Json, instance: &Json, path: &str) -> Result<(), String> {
    // A boolean schema: `true` accepts anything, `false` rejects everything
    // (JSON-Schema boolean schemas).
    match schema {
        Json::Bool(true) => return Ok(()),
        Json::Bool(false) => return Err(format!("{path}: schema `false` rejects all values")),
        Json::Obj(_) => {}
        _ => return Err(format!("{path}: schema must be an object or boolean")),
    }

    // ---- type ----
    if let Some(t) = schema.get("type") {
        check_type(t, instance, path)?;
    }

    // ---- const ----
    if let Some(c) = schema.get("const") {
        if instance != c {
            return Err(format!("{path}: value does not equal const"));
        }
    }

    // ---- enum ----
    if let Some(Json::Arr(options)) = schema.get("enum") {
        if !options.iter().any(|o| o == instance) {
            return Err(format!("{path}: value is not one of the enum options"));
        }
    }

    match instance {
        Json::Obj(_) => validate_object(schema, instance, path)?,
        Json::Arr(items) => validate_array(schema, items, path)?,
        Json::Str(s) => validate_string(schema, s, path)?,
        Json::Num(n) => validate_number(schema, *n, path)?,
        _ => {}
    }

    Ok(())
}

fn check_type(type_kw: &Json, instance: &Json, path: &str) -> Result<(), String> {
    let ok = |name: &str| -> bool {
        match name {
            "integer" => matches!(instance, Json::Num(n) if n.fract() == 0.0 && n.is_finite()),
            other => instance.type_name() == other,
        }
    };
    let matched = match type_kw {
        Json::Str(name) => ok(name),
        Json::Arr(names) => names
            .iter()
            .any(|n| matches!(n, Json::Str(s) if ok(s))),
        _ => return Err(format!("{path}: schema `type` must be a string or array of strings")),
    };
    if matched {
        Ok(())
    } else {
        Err(format!("{path}: expected type {type_kw:?}, got {}", instance.type_name()))
    }
}

fn validate_object(schema: &Json, instance: &Json, path: &str) -> Result<(), String> {
    let Json::Obj(pairs) = instance else { return Ok(()) };

    // required
    if let Some(Json::Arr(req)) = schema.get("required") {
        for r in req {
            if let Json::Str(name) = r {
                if instance.get(name).is_none() {
                    return Err(format!("{path}: missing required property `{name}`"));
                }
            }
        }
    }

    // properties
    let props = schema.get("properties");
    if let Some(Json::Obj(prop_schemas)) = props {
        for (name, value) in pairs {
            if let Some((_, subschema)) = prop_schemas.iter().find(|(k, _)| k == name) {
                validate(subschema, value, &format!("{path}.{name}"))?;
            }
        }
    }

    // additionalProperties
    match schema.get("additionalProperties") {
        Some(Json::Bool(false)) => {
            for (name, _) in pairs {
                let declared = matches!(props, Some(Json::Obj(ps)) if ps.iter().any(|(k, _)| k == name));
                if !declared {
                    return Err(format!("{path}: additional property `{name}` is not allowed"));
                }
            }
        }
        Some(sub @ (Json::Obj(_) | Json::Bool(true))) => {
            for (name, value) in pairs {
                let declared = matches!(props, Some(Json::Obj(ps)) if ps.iter().any(|(k, _)| k == name));
                if !declared {
                    validate(sub, value, &format!("{path}.{name}"))?;
                }
            }
        }
        _ => {}
    }

    // minProperties / maxProperties
    if let Some(Json::Num(min)) = schema.get("minProperties") {
        if (pairs.len() as f64) < *min {
            return Err(format!("{path}: fewer than {min} properties"));
        }
    }
    if let Some(Json::Num(max)) = schema.get("maxProperties") {
        if (pairs.len() as f64) > *max {
            return Err(format!("{path}: more than {max} properties"));
        }
    }

    Ok(())
}

fn validate_array(schema: &Json, items: &[Json], path: &str) -> Result<(), String> {
    if let Some(subschema) = schema.get("items") {
        for (i, item) in items.iter().enumerate() {
            validate(subschema, item, &format!("{path}[{i}]"))?;
        }
    }
    if let Some(Json::Num(min)) = schema.get("minItems") {
        if (items.len() as f64) < *min {
            return Err(format!("{path}: fewer than {min} items"));
        }
    }
    if let Some(Json::Num(max)) = schema.get("maxItems") {
        if (items.len() as f64) > *max {
            return Err(format!("{path}: more than {max} items"));
        }
    }
    if let Some(Json::Bool(true)) = schema.get("uniqueItems") {
        for i in 0..items.len() {
            for j in (i + 1)..items.len() {
                if items[i] == items[j] {
                    return Err(format!("{path}: items are not unique"));
                }
            }
        }
    }
    Ok(())
}

fn validate_string(schema: &Json, s: &str, path: &str) -> Result<(), String> {
    // Length bounds count Unicode scalar values (JSON-Schema counts code points).
    let len = s.chars().count() as f64;
    if let Some(Json::Num(min)) = schema.get("minLength") {
        if len < *min {
            return Err(format!("{path}: string shorter than minLength {min}"));
        }
    }
    if let Some(Json::Num(max)) = schema.get("maxLength") {
        if len > *max {
            return Err(format!("{path}: string longer than maxLength {max}"));
        }
    }
    Ok(())
}

fn validate_number(schema: &Json, n: f64, path: &str) -> Result<(), String> {
    if let Some(Json::Num(min)) = schema.get("minimum") {
        if n < *min {
            return Err(format!("{path}: {n} is less than minimum {min}"));
        }
    }
    if let Some(Json::Num(max)) = schema.get("maximum") {
        if n > *max {
            return Err(format!("{path}: {n} is greater than maximum {max}"));
        }
    }
    if let Some(Json::Num(ex)) = schema.get("exclusiveMinimum") {
        if n <= *ex {
            return Err(format!("{path}: {n} is not greater than exclusiveMinimum {ex}"));
        }
    }
    if let Some(Json::Num(ex)) = schema.get("exclusiveMaximum") {
        if n >= *ex {
            return Err(format!("{path}: {n} is not less than exclusiveMaximum {ex}"));
        }
    }
    if let Some(Json::Num(mult)) = schema.get("multipleOf") {
        if *mult > 0.0 {
            let q = n / mult;
            if (q.round() - q).abs() > 1e-9 {
                return Err(format!("{path}: {n} is not a multiple of {mult}"));
            }
        }
    }
    Ok(())
}

// ── minimal, allocation-frugal JSON parser (no external deps) ────────────────

/// Parse JSON text into a [`Json`] value, or return a human-readable error.
/// A recursive-descent parser covering the full JSON grammar (RFC 8259) with a
/// bounded nesting depth to keep it stack-safe under adversarial input.
pub fn parse(src: &str) -> Result<Json, String> {
    let mut p = Parser {
        bytes: src.as_bytes(),
        pos: 0,
        depth: 0,
    };
    p.skip_ws();
    let v = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!("trailing characters at byte {}", p.pos));
    }
    Ok(v)
}

/// Max nesting depth for arrays/objects. Bounds recursion so a deeply-nested
/// adversarial document cannot overflow the stack (this crate is `panic=abort`).
const MAX_DEPTH: usize = 128;

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Result<Json, String> {
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => Ok(Json::Str(self.parse_string()?)),
            Some(b't') => self.parse_lit("true", Json::Bool(true)),
            Some(b'f') => self.parse_lit("false", Json::Bool(false)),
            Some(b'n') => self.parse_lit("null", Json::Null),
            Some(c) if c == b'-' || c.is_ascii_digit() => self.parse_number(),
            Some(c) => Err(format!("unexpected byte {:?} at {}", c as char, self.pos)),
            None => Err("unexpected end of input".into()),
        }
    }

    fn parse_lit(&mut self, lit: &str, val: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(lit.as_bytes()) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<Json, String> {
        self.enter()?;
        self.pos += 1; // consume '{'
        let mut pairs: Vec<(String, Json)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Json::Obj(pairs));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected object key string at {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at {}", self.pos));
            }
            self.pos += 1;
            self.skip_ws();
            let val = self.parse_value()?;
            pairs.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Json::Obj(pairs));
                }
                _ => return Err(format!("expected ',' or '}}' at {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self) -> Result<Json, String> {
        self.enter()?;
        self.pos += 1; // consume '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Json::Arr(items));
        }
        loop {
            self.skip_ws();
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(format!("expected ',' or ']' at {}", self.pos)),
            }
        }
    }

    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(format!("nesting exceeds max depth {MAX_DEPTH}"));
        }
        Ok(())
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // consume opening quote
        let mut out = String::new();
        loop {
            match self.peek() {
                None => return Err("unterminated string".into()),
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.pos += 1;
                    match self.peek() {
                        Some(b'"') => out.push('"'),
                        Some(b'\\') => out.push('\\'),
                        Some(b'/') => out.push('/'),
                        Some(b'b') => out.push('\u{0008}'),
                        Some(b'f') => out.push('\u{000C}'),
                        Some(b'n') => out.push('\n'),
                        Some(b'r') => out.push('\r'),
                        Some(b't') => out.push('\t'),
                        Some(b'u') => {
                            let cp = self.parse_hex4()?;
                            // Handle UTF-16 surrogate pairs.
                            if (0xD800..=0xDBFF).contains(&cp) {
                                // high surrogate; expect a following \uXXXX low surrogate
                                if self.peek() == Some(b'\\') {
                                    self.pos += 1;
                                    if self.peek() == Some(b'u') {
                                        let low = self.parse_hex4()?;
                                        if (0xDC00..=0xDFFF).contains(&low) {
                                            let c = 0x10000
                                                + ((cp - 0xD800) << 10)
                                                + (low - 0xDC00);
                                            match char::from_u32(c) {
                                                Some(ch) => out.push(ch),
                                                None => return Err("invalid surrogate pair".into()),
                                            }
                                        } else {
                                            return Err("invalid low surrogate".into());
                                        }
                                    } else {
                                        return Err("expected low surrogate escape".into());
                                    }
                                } else {
                                    return Err("lone high surrogate".into());
                                }
                            } else {
                                match char::from_u32(cp) {
                                    Some(ch) => out.push(ch),
                                    None => return Err("invalid unicode escape".into()),
                                }
                            }
                            continue; // parse_hex4 already advanced pos past the 4 hex digits
                        }
                        _ => return Err(format!("invalid escape at {}", self.pos)),
                    }
                    self.pos += 1;
                }
                Some(c) if c < 0x20 => {
                    return Err(format!("control character in string at {}", self.pos))
                }
                Some(_) => {
                    // Copy one full UTF-8 code point.
                    let start = self.pos;
                    let width = utf8_width(self.bytes[start]);
                    let end = (start + width).min(self.bytes.len());
                    match std::str::from_utf8(&self.bytes[start..end]) {
                        Ok(s) => out.push_str(s),
                        Err(_) => return Err(format!("invalid UTF-8 in string at {start}")),
                    }
                    self.pos = end;
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u32, String> {
        self.pos += 1; // consume 'u'
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\u escape".into());
        }
        let hex = &self.bytes[self.pos..self.pos + 4];
        let mut cp: u32 = 0;
        for &b in hex {
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u32,
                b'a'..=b'f' => (b - b'a' + 10) as u32,
                b'A'..=b'F' => (b - b'A' + 10) as u32,
                _ => return Err("invalid hex digit in \\u escape".into()),
            };
            cp = cp * 16 + d;
        }
        self.pos += 4;
        Ok(cp)
    }

    fn parse_number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() || c == b'.' || c == b'e' || c == b'E' || c == b'+' || c == b'-' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid number bytes".to_string())?;
        s.parse::<f64>()
            .map(Json::Num)
            .map_err(|_| format!("invalid number `{s}` at {start}"))
    }
}

/// Byte-width of a UTF-8 code point from its leading byte.
fn utf8_width(lead: u8) -> usize {
    if lead < 0x80 {
        1
    } else if lead >> 5 == 0b110 {
        2
    } else if lead >> 4 == 0b1110 {
        3
    } else if lead >> 3 == 0b11110 {
        4
    } else {
        1 // invalid lead byte; consume one and let from_utf8 flag it
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scalars_and_containers() {
        assert_eq!(parse("null").unwrap(), Json::Null);
        assert_eq!(parse("true").unwrap(), Json::Bool(true));
        assert_eq!(parse("  42 ").unwrap(), Json::Num(42.0));
        assert_eq!(parse("-3.5e2").unwrap(), Json::Num(-350.0));
        assert_eq!(parse("\"hi\\n\"").unwrap(), Json::Str("hi\n".into()));
        assert_eq!(
            parse("[1, 2, 3]").unwrap(),
            Json::Arr(vec![Json::Num(1.0), Json::Num(2.0), Json::Num(3.0)])
        );
    }

    #[test]
    fn parses_unicode_escape_and_surrogate_pair() {
        assert_eq!(parse("\"\\u0041\"").unwrap(), Json::Str("A".into()));
        // U+1F600 grinning face as a surrogate pair
        assert_eq!(parse("\"\\uD83D\\uDE00\"").unwrap(), Json::Str("\u{1F600}".into()));
    }

    #[test]
    fn rejects_trailing_garbage_and_bad_literals() {
        assert!(parse("1 2").is_err());
        assert!(parse("nul").is_err());
        assert!(parse("{\"a\":}").is_err());
    }

    #[test]
    fn depth_bound_rejects_pathological_nesting() {
        let deep = "[".repeat(MAX_DEPTH + 5);
        assert!(parse(&deep).is_err());
    }

    #[test]
    fn type_required_and_properties() {
        let schema = r#"{
            "type": "object",
            "required": ["name", "age"],
            "properties": {
                "name": {"type": "string"},
                "age": {"type": "integer", "minimum": 0}
            }
        }"#;
        assert!(validate_str(schema, r#"{"name":"ada","age":36}"#).is_ok());
        // wrong type
        assert!(matches!(
            validate_str(schema, r#"{"name":"ada","age":"old"}"#),
            Err(SchemaError::Invalid(_))
        ));
        // missing required
        assert!(matches!(
            validate_str(schema, r#"{"name":"ada"}"#),
            Err(SchemaError::Invalid(_))
        ));
        // integer that is really a float
        assert!(validate_str(schema, r#"{"name":"ada","age":1.5}"#).is_err());
        // negative violates minimum
        assert!(validate_str(schema, r#"{"name":"ada","age":-1}"#).is_err());
    }

    #[test]
    fn additional_properties_false_rejects_extras() {
        let schema = r#"{"type":"object","properties":{"a":{"type":"string"}},"additionalProperties":false}"#;
        assert!(validate_str(schema, r#"{"a":"x"}"#).is_ok());
        assert!(validate_str(schema, r#"{"a":"x","b":1}"#).is_err());
    }

    #[test]
    fn enum_const_and_bounds() {
        assert!(validate_str(r#"{"enum":["a","b"]}"#, r#""a""#).is_ok());
        assert!(validate_str(r#"{"enum":["a","b"]}"#, r#""c""#).is_err());
        assert!(validate_str(r#"{"const":7}"#, "7").is_ok());
        assert!(validate_str(r#"{"const":7}"#, "8").is_err());
        assert!(validate_str(r#"{"type":"string","maxLength":3}"#, r#""abcd""#).is_err());
        assert!(validate_str(r#"{"type":"array","items":{"type":"number"},"minItems":2}"#, "[1]").is_err());
    }

    #[test]
    fn bad_schema_and_bad_instance_are_errors() {
        assert!(matches!(
            validate_str("{ not json", "1"),
            Err(SchemaError::SchemaParse(_))
        ));
        assert!(matches!(
            validate_str("{}", "not json"),
            Err(SchemaError::InstanceParse(_))
        ));
    }
}
