//! A small lexicon validator for the answers cairn parses from prism (only a
//! 200 parsed against the E1 lexicon is used; the committed
//! `tools.cairn.appview.*` files are the contract).
//!
//! It loads the committed lexicon documents (compiled in from
//! `cairn-mod/lexicons/`) and checks a JSON value against a method's output
//! schema, or a query's parameters against its `params`. It covers the
//! lexicon types those documents use: `object` (`required`, `nullable`),
//! `array` (`minLength`, `maxLength`), `string` (`format`, `enum`,
//! `minLength`, `maxLength`), `boolean`, `integer` (`minimum`, `maximum`,
//! `enum`), `ref`, `union`, `unknown` (any object), `cid-link` and `bytes`.
//! Unknown object keys are allowed, as atproto allows them; `knownValues` are
//! open by definition and not enforced here (callers that need a closed set,
//! such as `publicScope`, check it themselves).
//!
//! An NSID the set does not hold fails validation: an answer for a stale
//! method name is never accepted.
//!
//! Errors name the schema path and the rule, never a value: answers can carry
//! record content.

use std::collections::HashMap;
use std::sync::OnceLock;

use serde_json::Value;

/// The committed `tools.cairn.appview.*` lexicons.
pub const APPVIEW_DOCS: [&str; 6] = [
    include_str!("../../lexicons/tools/cairn/appview/defs.json"),
    include_str!("../../lexicons/tools/cairn/appview/getMemberships.json"),
    include_str!("../../lexicons/tools/cairn/appview/getRecordVersions.json"),
    include_str!("../../lexicons/tools/cairn/appview/listKryphocronPosts.json"),
    include_str!("../../lexicons/tools/cairn/appview/getRestoreStates.json"),
    include_str!("../../lexicons/tools/cairn/appview/checkCommunityMembership.json"),
];

/// A validation failure: where and which rule. Carries no value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("lexicon: {path}: {rule}")]
pub struct LexError {
    /// The path in the value (`$.memberships[0].did`).
    pub path: String,
    /// The rule broken.
    pub rule: String,
}

fn err(path: &str, rule: impl Into<String>) -> LexError {
    LexError {
        path: path.to_owned(),
        rule: rule.into(),
    }
}

/// A set of lexicon documents, by NSID.
#[derive(Debug, Clone)]
pub struct Lexicons {
    docs: HashMap<String, Value>,
}

impl Lexicons {
    /// Load documents from their JSON text.
    ///
    /// # Errors
    ///
    /// A document that is not JSON or has no string `id`.
    pub fn from_docs(texts: &[&str]) -> Result<Self, String> {
        let mut docs = HashMap::new();
        for t in texts {
            let v: Value = serde_json::from_str(t).map_err(|e| format!("not JSON: {e}"))?;
            let id = v
                .get("id")
                .and_then(Value::as_str)
                .ok_or("a lexicon document without an id")?
                .to_owned();
            docs.insert(id, v);
        }
        Ok(Self { docs })
    }

    /// The committed `tools.cairn.appview.*` set.
    ///
    /// # Panics
    ///
    /// The committed files do not parse (a broken build; a test covers it).
    pub fn appview() -> &'static Self {
        static SET: OnceLock<Lexicons> = OnceLock::new();
        SET.get_or_init(|| Self::from_docs(&APPVIEW_DOCS).expect("committed lexicons parse"))
    }

    /// Whether the set defines `nsid`.
    pub fn has(&self, nsid: &str) -> bool {
        self.docs.contains_key(nsid)
    }

    fn main(&self, nsid: &str) -> Result<&Value, LexError> {
        self.docs
            .get(nsid)
            .and_then(|d| d.get("defs"))
            .and_then(|d| d.get("main"))
            .ok_or_else(|| err("$", format!("no lexicon for {nsid}")))
    }

    /// Check `value` against the output schema of method `nsid`.
    ///
    /// # Errors
    ///
    /// The first rule `value` breaks, or an NSID the set does not define.
    pub fn validate_output(&self, nsid: &str, value: &Value) -> Result<(), LexError> {
        let schema = self
            .main(nsid)?
            .get("output")
            .and_then(|o| o.get("schema"))
            .ok_or_else(|| err("$", format!("{nsid} has no output schema")))?;
        self.check(nsid, schema, value, "$")
    }

    /// Check a query's parameters (`key`, `value` pairs, a key repeated for
    /// an array) against method `nsid`'s `params`. Unknown keys are refused.
    ///
    /// # Errors
    ///
    /// The first rule broken, or an NSID the set does not define.
    pub fn validate_params(&self, nsid: &str, params: &[(String, String)]) -> Result<(), LexError> {
        let main = self.main(nsid)?;
        let empty = serde_json::Map::new();
        let schema = main.get("parameters");
        let props = schema
            .and_then(|p| p.get("properties"))
            .and_then(Value::as_object)
            .unwrap_or(&empty);
        let mut grouped: Vec<(&str, Vec<&str>)> = Vec::new();
        for (k, v) in params {
            match grouped.iter_mut().find(|(n, _)| n == k) {
                Some((_, vs)) => vs.push(v),
                None => grouped.push((k, vec![v])),
            }
        }
        for (k, vs) in &grouped {
            let path = format!("?{k}");
            let prop = props
                .get(*k)
                .ok_or_else(|| err(&path, "not a parameter of this method"))?;
            let value = if prop.get("type").and_then(Value::as_str) == Some("array") {
                let item = prop.get("items").unwrap_or(&Value::Null);
                Value::Array(
                    vs.iter()
                        .map(|v| param_value(item, v, &path))
                        .collect::<Result<_, _>>()?,
                )
            } else {
                if vs.len() > 1 {
                    return Err(err(&path, "repeated"));
                }
                param_value(prop, vs[0], &path)?
            };
            self.check(nsid, prop, &value, &path)?;
        }
        if let Some(required) = schema
            .and_then(|p| p.get("required"))
            .and_then(Value::as_array)
        {
            for r in required.iter().filter_map(Value::as_str) {
                if !grouped.iter().any(|(k, _)| *k == r) {
                    return Err(err(&format!("?{r}"), "required"));
                }
            }
        }
        Ok(())
    }

    /// Resolve a `ref` from inside document `ctx`: `#name`, `nsid#name` or
    /// `nsid` (its `main`). Returns the definition and its document's NSID.
    fn resolve<'a>(&'a self, ctx: &'a str, r: &'a str) -> Option<(&'a Value, &'a str)> {
        let (nsid, name) = match r.split_once('#') {
            Some(("", name)) => (ctx, name),
            Some((nsid, name)) => (nsid, name),
            None => (r, "main"),
        };
        let (id, doc) = self.docs.get_key_value(nsid)?;
        Some((doc.get("defs")?.get(name)?, id.as_str()))
    }

    fn check(&self, ctx: &str, schema: &Value, value: &Value, path: &str) -> Result<(), LexError> {
        let ty = schema.get("type").and_then(Value::as_str).unwrap_or("");
        match ty {
            "ref" => {
                let r = schema.get("ref").and_then(Value::as_str).unwrap_or("");
                let (def, doc) = self
                    .resolve(ctx, r)
                    .ok_or_else(|| err(path, format!("unresolved ref {r}")))?;
                self.check(doc, def, value, path)
            }
            "union" => {
                let refs: Vec<&str> = schema
                    .get("refs")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                let closed = schema
                    .get("closed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let t = value
                    .get("$type")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err(path, "a union member needs $type"))?;
                for r in refs {
                    let full = if r.starts_with('#') {
                        format!("{ctx}{r}")
                    } else {
                        r.to_owned()
                    };
                    let matches = full == t || full.strip_suffix("#main") == Some(t);
                    if matches {
                        let (def, doc) = self
                            .resolve(ctx, r)
                            .ok_or_else(|| err(path, format!("unresolved ref {r}")))?;
                        return self.check(doc, def, value, path);
                    }
                }
                if closed {
                    Err(err(path, "$type is not a member of the closed union"))
                } else {
                    Ok(())
                }
            }
            "object" => {
                let obj = value
                    .as_object()
                    .ok_or_else(|| err(path, "not an object"))?;
                let nullable: Vec<&str> = schema
                    .get("nullable")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                if let Some(required) = schema.get("required").and_then(Value::as_array) {
                    for r in required.iter().filter_map(Value::as_str) {
                        match obj.get(r) {
                            None => return Err(err(&format!("{path}.{r}"), "required")),
                            Some(Value::Null) if !nullable.contains(&r) => {
                                return Err(err(&format!("{path}.{r}"), "required, got null"));
                            }
                            _ => {}
                        }
                    }
                }
                if let Some(props) = schema.get("properties").and_then(Value::as_object) {
                    for (k, sub) in props {
                        match obj.get(k) {
                            None => {}
                            Some(Value::Null) if nullable.contains(&k.as_str()) => {}
                            Some(v) => self.check(ctx, sub, v, &format!("{path}.{k}"))?,
                        }
                    }
                }
                Ok(())
            }
            "array" => {
                let arr = value.as_array().ok_or_else(|| err(path, "not an array"))?;
                if let Some(max) = schema.get("maxLength").and_then(Value::as_u64)
                    && arr.len() as u64 > max
                {
                    return Err(err(path, format!("more than {max} items")));
                }
                if let Some(min) = schema.get("minLength").and_then(Value::as_u64)
                    && (arr.len() as u64) < min
                {
                    return Err(err(path, format!("fewer than {min} items")));
                }
                if let Some(items) = schema.get("items") {
                    for (i, v) in arr.iter().enumerate() {
                        self.check(ctx, items, v, &format!("{path}[{i}]"))?;
                    }
                }
                Ok(())
            }
            "string" => {
                let s = value.as_str().ok_or_else(|| err(path, "not a string"))?;
                if let Some(max) = schema.get("maxLength").and_then(Value::as_u64)
                    && s.len() as u64 > max
                {
                    return Err(err(path, format!("longer than {max} bytes")));
                }
                if let Some(min) = schema.get("minLength").and_then(Value::as_u64)
                    && (s.len() as u64) < min
                {
                    return Err(err(path, format!("shorter than {min} bytes")));
                }
                if let Some(allowed) = schema.get("enum").and_then(Value::as_array)
                    && !allowed.iter().any(|a| a.as_str() == Some(s))
                {
                    return Err(err(path, "not one of the enum values"));
                }
                match schema.get("format").and_then(Value::as_str) {
                    Some(f) if !format_ok(f, s) => Err(err(path, format!("not a valid {f}"))),
                    _ => Ok(()),
                }
            }
            "boolean" => value
                .is_boolean()
                .then_some(())
                .ok_or_else(|| err(path, "not a boolean")),
            "integer" => {
                let n = value.as_i64().ok_or_else(|| err(path, "not an integer"))?;
                if let Some(min) = schema.get("minimum").and_then(Value::as_i64)
                    && n < min
                {
                    return Err(err(path, format!("below the minimum {min}")));
                }
                if let Some(max) = schema.get("maximum").and_then(Value::as_i64)
                    && n > max
                {
                    return Err(err(path, format!("above the maximum {max}")));
                }
                if let Some(allowed) = schema.get("enum").and_then(Value::as_array)
                    && !allowed.iter().any(|a| a.as_i64() == Some(n))
                {
                    return Err(err(path, "not one of the enum values"));
                }
                Ok(())
            }
            // atproto: an `unknown` value is any object.
            "unknown" => value
                .is_object()
                .then_some(())
                .ok_or_else(|| err(path, "not an object")),
            "cid-link" => match value.get("$link").and_then(Value::as_str) {
                Some(l) if format_ok("cid", l) => Ok(()),
                _ => Err(err(path, "not a cid-link")),
            },
            "bytes" => match value.get("$bytes").and_then(Value::as_str) {
                Some(_) => Ok(()),
                None => Err(err(path, "not bytes")),
            },
            other => Err(err(path, format!("unsupported schema type {other:?}"))),
        }
    }
}

/// A query parameter's text as the JSON value its schema type expects.
fn param_value(schema: &Value, text: &str, path: &str) -> Result<Value, LexError> {
    match schema.get("type").and_then(Value::as_str) {
        Some("integer") => text
            .parse::<i64>()
            .map(Value::from)
            .map_err(|_| err(path, "not an integer")),
        Some("boolean") => match text {
            "true" => Ok(Value::Bool(true)),
            "false" => Ok(Value::Bool(false)),
            _ => Err(err(path, "not a boolean")),
        },
        _ => Ok(Value::String(text.to_owned())),
    }
}

/// Whether `s` is a valid string of lexicon format `format`. Formats this
/// set does not use are accepted.
pub fn format_ok(format: &str, s: &str) -> bool {
    match format {
        "did" => proto_blue::syntax::Did::new(s).is_ok(),
        "at-uri" => proto_blue::syntax::AtUri::new(s).is_ok(),
        "nsid" => proto_blue::syntax::Nsid::new(s).is_ok(),
        "cid" => s.parse::<proto_blue::lex_data::Cid>().is_ok(),
        "datetime" => chrono::DateTime::parse_from_rfc3339(s).is_ok(),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const CID: &str = "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm";
    const E1: &str = "tools.cairn.appview.getMemberships";
    const E5: &str = "tools.cairn.appview.getRecordVersions";
    const LIST: &str = "tools.cairn.appview.listKryphocronPosts";

    fn set() -> &'static Lexicons {
        Lexicons::appview()
    }

    #[test]
    fn the_committed_files_load() {
        for nsid in [E1, E5, LIST, "tools.cairn.appview.defs"] {
            assert!(set().has(nsid), "{nsid}");
        }
    }

    #[test]
    fn a_good_e1_answer_passes_and_each_broken_rule_fails() {
        let good = json!({
            "publicScope": "community",
            "memberships": [{"did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "status": "member"}]
        });
        set().validate_output(E1, &good).unwrap();
        // An unknown publicScope is a knownValues miss: valid lexicon, and the
        // E1 client refuses it itself.
        set()
            .validate_output(E1, &json!({"publicScope": "galaxy", "memberships": []}))
            .unwrap();

        let cases = [
            (json!({"memberships": []}), "$.publicScope"),
            (json!({"publicScope": "community"}), "$.memberships"),
            (
                json!({"publicScope": 3, "memberships": []}),
                "$.publicScope",
            ),
            (
                json!({"publicScope": "community", "memberships": [{"did": "nope", "status": "member"}]}),
                "$.memberships[0].did",
            ),
            (
                json!({"publicScope": "community", "memberships": [{"did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa"}]}),
                "$.memberships[0].status",
            ),
            (json!([]), "$"),
        ];
        for (body, path) in cases {
            let e = set().validate_output(E1, &body).unwrap_err();
            assert_eq!(e.path, path, "{e}");
        }
    }

    #[test]
    fn e5_answers_check_formats_and_the_one_version_cap() {
        let version =
            json!({"cid": CID, "indexedAt": "2026-11-01T00:00:00Z", "value": {"$type": "x"}});
        let live = json!({"cid": CID, "at": "2026-11-01T00:00:00Z"});
        let good = json!({"uri": "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/3k",
                          "versions": [version], "live": live, "degraded": false});
        set().validate_output(E5, &good).unwrap();

        let mut two = good.clone();
        two["versions"] = json!([version, version]);
        assert_eq!(
            set().validate_output(E5, &two).unwrap_err().rule,
            "more than 1 items"
        );
        let mut bad_cid = good.clone();
        bad_cid["live"]["cid"] = json!("Qm-not-a-cid");
        assert_eq!(
            set().validate_output(E5, &bad_cid).unwrap_err().path,
            "$.live.cid"
        );
        let mut bad_time = good.clone();
        bad_time["versions"][0]["indexedAt"] = json!("yesterday");
        assert_eq!(
            set().validate_output(E5, &bad_time).unwrap_err().path,
            "$.versions[0].indexedAt"
        );
        let mut scalar_value = good.clone();
        scalar_value["versions"][0]["value"] = json!("text");
        assert_eq!(
            set().validate_output(E5, &scalar_value).unwrap_err().path,
            "$.versions[0].value"
        );
        let mut no_live = good;
        no_live.as_object_mut().unwrap().remove("live");
        assert_eq!(
            set().validate_output(E5, &no_live).unwrap_err().path,
            "$.live"
        );
    }

    #[test]
    fn a_stale_nsid_fails_validation() {
        let body = json!({"publicScope": "community", "memberships": []});
        for stale in [
            "app.nearhorizon.moderation.getMemberships",
            "tools.cairn.appview.getMembership",
        ] {
            let e = set().validate_output(stale, &body).unwrap_err();
            assert!(e.rule.starts_with("no lexicon for"), "{e}");
        }
    }

    #[test]
    fn errors_never_carry_the_value() {
        let body = json!({"publicScope": "community",
                          "memberships": [{"did": "not a did secret-value-here", "status": "member"}]});
        let e = set().validate_output(E1, &body).unwrap_err();
        assert!(!e.to_string().contains("secret-value-here"), "{e}");
    }

    #[test]
    fn params_are_checked_by_type() {
        let p = |v: &[(&str, &str)]| {
            v.iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect::<Vec<_>>()
        };
        set().validate_params(E1, &p(&[])).unwrap();
        set()
            .validate_params(
                E1,
                &p(&[
                    ("dids", "did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
                    ("dids", "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa"),
                ]),
            )
            .unwrap();
        let many: Vec<(String, String)> = (0..101)
            .map(|i| ("dids".to_owned(), crate::testing::plc(&format!("a{i}"))))
            .collect();
        assert_eq!(
            set().validate_params(E1, &many).unwrap_err().rule,
            "more than 100 items"
        );
        assert_eq!(set().validate_params(E5, &p(&[])).unwrap_err().path, "?uri");
        set()
            .validate_params(
                LIST,
                &p(&[
                    ("author", "did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
                    ("limit", "25"),
                ]),
            )
            .unwrap();
        assert_eq!(
            set()
                .validate_params(LIST, &p(&[("limit", "26")]))
                .unwrap_err()
                .rule,
            "above the maximum 25"
        );
        assert_eq!(
            set()
                .validate_params(LIST, &p(&[("bogus", "1")]))
                .unwrap_err()
                .rule,
            "not a parameter of this method"
        );
    }
}
