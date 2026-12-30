//! Text from outside made fit for a Postgres `text` or `jsonb` column.
//!
//! JSON and DAG-CBOR strings may hold U+0000; Postgres stores it in neither
//! type and refuses the whole statement, and with it the transaction. Text an
//! author controls (a DID document, a blob's declared type) is written beside
//! a report or a takedown, so it is cleaned here first and never refuses
//! them.

use std::borrow::Cow;

use serde_json::Value;

/// `s` with every U+0000 replaced by U+FFFD.
pub fn storable(s: &str) -> Cow<'_, str> {
    if s.contains('\0') {
        Cow::Owned(s.replace('\0', "\u{fffd}"))
    } else {
        Cow::Borrowed(s)
    }
}

/// [`storable`] over every key and string of a JSON value.
pub fn storable_json(v: Value) -> Value {
    match v {
        Value::String(s) if s.contains('\0') => Value::String(storable(&s).into_owned()),
        Value::Array(a) => Value::Array(a.into_iter().map(storable_json).collect()),
        Value::Object(m) => Value::Object(
            m.into_iter()
                .map(|(k, v)| (storable(&k).into_owned(), storable_json(v)))
                .collect(),
        ),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn nul_is_replaced_everywhere_and_nothing_else_changes() {
        assert_eq!(storable("plain é"), "plain é");
        assert_eq!(storable("a\0b"), "a\u{fffd}b");
        let clean = json!({"a": ["x", 1, null, true], "b": {"c": "d"}});
        assert_eq!(storable_json(clean.clone()), clean);
        assert_eq!(
            storable_json(json!({"k\u{0}": ["v\u{0}", {"n": "\u{0}"}]})),
            json!({"k\u{fffd}": ["v\u{fffd}", {"n": "\u{fffd}"}]})
        );
    }
}
