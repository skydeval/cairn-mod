//! The inbox's takedown `policies` (, P11, decisions
//! log ; ).
//!
//! Each element of the takedown's stored `J.split(',')` resolves, in order,
//! to the instance `policyList` entry whose key is the element (Ozone's
//! lookup), else whose `name` equals it exactly, else whose key is the stock
//! UI's `nameToKey` of it; ties go to the smallest key by byte order. A
//! resolved entry is served once, at its first place, as `policyView {key,
//! displayName, link}`; a string that resolves to nothing is not served
//! (cairn, P11).

use serde_json::{Map, Value, json};

/// ECMAScript's `\s` (white space and line terminators).
fn is_js_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | ' ' | '\u{A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{3000}'
                | '\u{FEFF}'
    )
}

/// The stock UI's `nameToKey`: lowercased, each `\s` character replaced by
/// `-` (not runs).
pub fn name_to_key(name: &str) -> String {
    name.to_lowercase()
        .chars()
        .map(|c| if is_js_space(c) { '-' } else { c })
        .collect()
}

/// The key `p` resolves to in `list`, if any.
pub fn resolve_key<'a>(list: &'a Map<String, Value>, p: &str) -> Option<&'a str> {
    if let Some((k, _)) = list.get_key_value(p) {
        return Some(k.as_str());
    }
    let by_name = list
        .iter()
        .filter(|(_, v)| v.get("name").and_then(Value::as_str) == Some(p))
        .map(|(k, _)| k.as_str())
        .min();
    if by_name.is_some() {
        return by_name;
    }
    list.get_key_value(name_to_key(p).as_str())
        .map(|(k, _)| k.as_str())
}

fn absolute_uri(s: &str) -> bool {
    url::Url::parse(s).is_ok()
}

/// The `policies` of a takedown `actionView` for the stored `j`, against
/// `list`, links falling back to `default_url`. Empty: omit `policies`.
pub fn policy_views(list: &Map<String, Value>, j: Option<&str>, default_url: &str) -> Vec<Value> {
    let mut seen: Vec<&str> = Vec::new();
    let mut out = Vec::new();
    for p in crate::xrpc::moderation::split_policies(j) {
        let Some(key) = resolve_key(list, &p) else {
            continue;
        };
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        let entry = &list[key];
        let display = entry.get("name").and_then(Value::as_str).unwrap_or(key);
        let link = entry
            .get("url")
            .and_then(Value::as_str)
            .filter(|u| absolute_uri(u))
            .unwrap_or(default_url);
        out.push(json!({
            "$type": "tools.ozone.inbox.defs#policyView",
            "key": key,
            "displayName": display,
            "link": link,
        }));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// .
    #[test]
    fn resolution() {
        let list = json!({
            "harassment": {"name": "Anti-Harassment", "url": "https://rules.example/h"},
            "anti--harassment": {"name": "Harassment (strict)", "url": "not a uri"},
            "x": {"name": "A\u{A0}B"},
        });
        let list = list.as_object().unwrap();
        let d = "https://guide.example";
        let keys = |j: &str| -> Vec<(String, String, String)> {
            policy_views(list, Some(j), d)
                .iter()
                .map(|v| {
                    (
                        v["key"].as_str().unwrap().to_owned(),
                        v["displayName"].as_str().unwrap().to_owned(),
                        v["link"].as_str().unwrap().to_owned(),
                    )
                })
                .collect()
        };
        assert_eq!(
            keys("Anti-Harassment"),
            [(
                "harassment".into(),
                "Anti-Harassment".into(),
                "https://rules.example/h".into()
            )]
        );
        assert_eq!(
            keys("Anti  Harassment"),
            [(
                "anti--harassment".into(),
                "Harassment (strict)".into(),
                d.into()
            )],
            "nameToKey per character; a non-URI url falls back"
        );
        assert_eq!(keys("A\u{A0}B")[0].0, "x", "an exact name");
        assert!(keys("free text").is_empty());
        assert!(policy_views(list, Some(""), d).is_empty());
        assert!(policy_views(list, None, d).is_empty());
        assert_eq!(
            keys("harassment,Anti-Harassment,x").len(),
            2,
            "one entry served once, at its first place"
        );
        assert_eq!(name_to_key("A\tB C"), "a-b-c");
    }
}
