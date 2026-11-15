//! `modTool`: the client tool an event or report
//! came from, `{name, meta?}`.
//!
//! cairn reads it as an atproto data-model value and stores it once, as
//! canonical DAG-CBOR; the audit chain hashes those stored bytes and
//! responses decode them back to JSON. Stated tightenings over Ozone, which
//! stores any JSON:
//!
//! - `name` is a string of at most [`MAX_NAME_BYTES`] bytes; `meta`, when
//!   present, is a map;
//! - numbers are integers in the 53-bit safe range: a float (`1.5`, and
//!   also `1e2`, which is a float in JSON) is refused;
//! - the value must round-trip: parsed strictly into the data model and
//!   written back as JSON, it must equal the input (so a malformed or
//!   non-canonical `$bytes`/`$link` is refused, and well-formed ones are
//!   accepted as the data model allows);
//! - no string or map key holds U+0000 (the activity `meta` derived from it
//!   is `jsonb`, which cannot);
//! - the encoded bytes are at most [`MAX_ENCODED_BYTES`].
//!
//! JSON map keys are always strings, so the data model's "string keys only"
//! rule holds by construction. Every refusal is `400 InvalidRequest` with a
//! fixed message that names the field, never the value.

use proto_blue::lex_data::LexValue;
use proto_blue::lex_json::{LexParseOptions, json_to_lex_with, lex_to_json};
use serde_json::Value;

use crate::error::XrpcError;

/// The longest `modTool.name`, in bytes.
pub const MAX_NAME_BYTES: usize = 256;
/// The largest encoded `modTool`, in bytes (4 KiB).
pub const MAX_ENCODED_BYTES: usize = 4 * 1024;

/// A checked `modTool`: its canonical DAG-CBOR bytes and the JSON they
/// decode to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModTool {
    bytes: Vec<u8>,
    json: Value,
}

impl ModTool {
    /// The canonical DAG-CBOR bytes, as stored in `moderation_event.mod_tool`.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The bytes, by value.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// The value as JSON (what a response shows).
    pub fn json(&self) -> &Value {
        &self.json
    }

    /// `name`.
    pub fn name(&self) -> &str {
        self.json["name"].as_str().unwrap_or_default()
    }

    /// `meta`, when present.
    pub fn meta(&self) -> Option<&Value> {
        self.json.get("meta")
    }
}

fn invalid(message: &'static str) -> XrpcError {
    XrpcError::invalid_request(message)
}

fn has_nul(v: &Value) -> bool {
    match v {
        Value::String(s) => s.contains('\0'),
        Value::Array(a) => a.iter().any(has_nul),
        Value::Object(m) => m.iter().any(|(k, v)| k.contains('\0') || has_nul(v)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// Check a request's `modTool` and encode it.
///
/// # Errors
///
/// `400 InvalidRequest` for any of the module's refusals.
pub fn parse(value: &Value) -> Result<ModTool, XrpcError> {
    let Some(obj) = value.as_object() else {
        return Err(invalid("modTool must be an object"));
    };
    match obj.get("name").and_then(Value::as_str) {
        Some(name) if name.len() <= MAX_NAME_BYTES => {}
        _ => {
            return Err(invalid(
                "modTool.name must be a string of at most 256 bytes",
            ));
        }
    }
    if obj.get("meta").is_some_and(|m| !m.is_object()) {
        return Err(invalid("modTool.meta must be an object"));
    }
    if has_nul(value) {
        return Err(invalid("modTool must not contain U+0000"));
    }
    let lex = json_to_lex_with(value, LexParseOptions::strict())
        .map_err(|_| invalid("modTool must be an atproto data-model value (no floats; integers in the 53-bit safe range)"))?;
    if lex_to_json(&lex) != *value {
        return Err(invalid(
            "modTool must round-trip through the atproto data model",
        ));
    }
    let bytes = proto_blue::lex_cbor::encode(&lex)
        .map_err(|_| invalid("modTool must be an atproto data-model value"))?;
    if bytes.len() > MAX_ENCODED_BYTES {
        return Err(invalid("modTool must be at most 4 KiB when encoded"));
    }
    Ok(ModTool {
        bytes,
        json: value.clone(),
    })
}

/// `name` as the derived `mod_tool_name` column holds it: its longest prefix
/// of at most [`MAX_NAME_BYTES`] bytes that ends on a character boundary.
/// A name [`parse`] accepts is kept whole; only a name kept beside a
/// lossless `modTool` can be cut.
pub fn index_name(name: &str) -> &str {
    if name.len() <= MAX_NAME_BYTES {
        return name;
    }
    let mut end = MAX_NAME_BYTES;
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

/// The `mod_tool_name` of a `modTool` JSON value: its `name` through
/// [`index_name`] (a value that is not a string as its JSON text, as
/// Postgres's `->>` gives it); `None` without a name.
pub fn index_name_of(tool: &Value) -> Option<String> {
    match tool.get("name")? {
        Value::Null => None,
        Value::String(s) => Some(index_name(s).to_owned()),
        other @ (Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_)) => {
            Some(index_name(&other.to_string()).to_owned())
        }
    }
}

/// Decode stored `mod_tool` bytes to the JSON a response shows. `None` for
/// bytes that are not DAG-CBOR (an edited row; the chain reports it).
pub fn decode(bytes: &[u8]) -> Option<Value> {
    let lex: LexValue = proto_blue::lex_cbor::decode(bytes).ok()?;
    Some(lex_to_json(&lex))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn refused(v: Value) -> String {
        let e = parse(&v).expect_err("refused");
        assert_eq!(e.status().as_u16(), 400);
        assert_eq!(e.body().error, "InvalidRequest");
        e.body().message.clone().unwrap_or_default().into_owned()
    }

    fn parse_str(s: &str) -> Result<ModTool, XrpcError> {
        parse(&serde_json::from_str::<Value>(s).unwrap())
    }

    #[test]
    fn integers_are_stored_and_floats_refused() {
        let ok = parse_str(r#"{"name": "t", "meta": {"x": 100}}"#).unwrap();
        assert_eq!(ok.meta(), Some(&json!({"x": 100})));
        assert_eq!(ok.name(), "t");
        for bad in [
            r#"{"name": "t", "meta": {"x": 1e2}}"#,
            r#"{"name": "t", "meta": {"x": 1.5}}"#,
            r#"{"name": "t", "meta": {"x": 9007199254740992}}"#,
            r#"{"name": "t", "meta": {"x": [1, 2.0]}}"#,
        ] {
            assert!(parse_str(bad).is_err(), "{bad}");
        }
        assert!(parse_str(r#"{"name": "t", "meta": {"x": 9007199254740991}}"#).is_ok());
        assert!(parse_str(r#"{"name": "t", "meta": {"x": -9007199254740991}}"#).is_ok());
    }

    #[test]
    fn shape_and_bounds() {
        assert!(parse(&json!({"name": "a".repeat(256)})).is_ok());
        let m = refused(json!({"name": "a".repeat(257)}));
        assert!(m.contains("modTool.name"));
        refused(json!({"meta": {}}));
        refused(json!({"name": 3}));
        refused(json!("tool"));
        refused(json!({"name": "t", "meta": [1]}));
        refused(json!({"name": "t", "meta": null}));
        // 5 KiB meta.
        let m = refused(json!({"name": "t", "meta": {"x": "y".repeat(5 * 1024)}}));
        assert!(m.contains("4 KiB"), "{m}");
        // Just under the bound is kept.
        let ok = parse(&json!({"name": "t", "meta": {"x": "y".repeat(4000)}})).unwrap();
        assert!(ok.bytes().len() <= MAX_ENCODED_BYTES);
    }

    #[test]
    fn the_index_name_is_cut_on_a_character_boundary() {
        assert_eq!(index_name("tool"), "tool");
        let whole = "a".repeat(256);
        assert_eq!(index_name(&whole), whole);
        // 255 ASCII bytes and a 2-byte character: the character would end
        // at byte 257, so it is left out.
        let long = format!("{}é", "a".repeat(255));
        assert_eq!(index_name(&long), "a".repeat(255));
        assert_eq!(index_name_of(&json!({"name": long})), Some("a".repeat(255)));
        assert_eq!(index_name_of(&json!({"name": 7})), Some("7".into()));
        assert_eq!(index_name_of(&json!({"meta": {}})), None);
    }

    #[test]
    fn nul_anywhere_is_refused() {
        refused(json!({"name": "a\u{0}b"}));
        refused(json!({"name": "t", "meta": {"x": ["ok", "a\u{0}"]}}));
        refused(json!({"name": "t", "meta": {"k\u{0}": 1}}));
    }

    #[test]
    fn messages_never_echo_the_value() {
        for v in [
            json!({"name": "SECRET-NAME".repeat(30)}),
            json!({"name": "t", "meta": {"SECRET-KEY": 1.5}}),
            json!({"name": "t", "meta": {"x": "SECRET\u{0}"}}),
            json!({"name": "t", "meta": {"x": {"$bytes": "SECRET=="}}}),
        ] {
            assert!(!refused(v).contains("SECRET"));
        }
    }

    #[test]
    fn bytes_and_links_as_the_data_model_allows() {
        let cid = "bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a";
        let v = json!({"name": "t", "meta": {"b": {"$bytes": "AQID"}, "l": {"$link": cid}}});
        let ok = parse(&v).unwrap();
        assert_eq!(decode(ok.bytes()).unwrap(), v);
        // Padded base64 and malformed links do not round-trip.
        refused(json!({"name": "t", "meta": {"b": {"$bytes": "AQI="}}}));
        refused(json!({"name": "t", "meta": {"l": {"$link": "not-a-cid"}}}));
        refused(json!({"name": "t", "meta": {"b": {"$bytes": 7}}}));
    }

    #[test]
    fn bytes_to_json_to_bytes_is_identical() {
        let v = json!({
            "name": "automod",
            "meta": {"queueId": 3, "isAutomated": true, "nested": {"z": [1, "a", null], "a": false}}
        });
        let first = parse(&v).unwrap();
        let json = decode(first.bytes()).unwrap();
        assert_eq!(json, v);
        let again = parse(&json).unwrap();
        assert_eq!(again.bytes(), first.bytes());
        // Canonical: key order in the input does not change the bytes.
        let reordered: Value = serde_json::from_str(
            r#"{"meta": {"nested": {"a": false, "z": [1, "a", null]}, "isAutomated": true, "queueId": 3}, "name": "automod"}"#,
        )
        .unwrap();
        assert_eq!(parse(&reordered).unwrap().bytes(), first.bytes());
        assert_eq!(decode(b"\xff"), None);
    }
}
