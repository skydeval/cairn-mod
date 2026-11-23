//! The per-kind test of an imported takedown, and the fixed code lists the
//! import and its checks share.

use serde_json::Value;

use crate::outbox::rows::TargetKind;

/// The item codes that say a source row was held whole in
/// `import_held_row`: each has exactly one held row, and no other code has
/// any.
pub const HELD_CODES: [&str; 7] = [
    "label_other_src",
    "outbox_target_not_configured",
    "outbox_subject_elsewhere",
    "outbox_subject_unenforceable",
    "outbox_blob_cid_noncanonical",
    "verification_unindexable",
    "report_stat_duplicate",
];

/// Whether `code` says a row was held.
pub fn is_held(code: &str) -> bool {
    HELD_CODES.contains(&code)
}

/// One answer to `com.atproto.admin.getSubjectStatus` that says the target
/// holds no such account: the status, the XRPC `error` and, when set, the
/// `message` it must equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotHeld {
    /// The HTTP status.
    pub status: u16,
    /// The XRPC error name.
    pub error: &'static str,
    /// The message, when only one message of that error means "not held".
    pub message: Option<&'static str>,
}

/// The answers that hold a moved account's rows: the two answers a PDS
/// gives a takedown push for an account it does not hold. Matched on the
/// raw answer; an `InvalidRequest` with another message never matches.
pub const NOT_HELD_ANSWERS: [NotHeld; 2] = [
    NotHeld {
        status: 400,
        error: "NotFound",
        message: None,
    },
    NotHeld {
        status: 400,
        error: "InvalidRequest",
        message: Some("Could not find account"),
    },
];

/// Whether an answer of `status` with body `body` is one of
/// [`NOT_HELD_ANSWERS`].
pub fn not_held(status: u16, body: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    let error = v.get("error").and_then(Value::as_str);
    let message = v.get("message").and_then(Value::as_str);
    NOT_HELD_ANSWERS.iter().any(|a| {
        a.status == status && error == Some(a.error) && a.message.is_none_or(|m| message == Some(m))
    })
}

/// A JSON value's JavaScript string form, as `${v}` gives it.
fn js_string(v: &Value) -> String {
    match v {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => js_number(n),
        Value::String(s) => s.clone(),
        // `Array.prototype.toString` joins its elements' forms with `,`,
        // null and undefined as empty.
        Value::Array(items) => items
            .iter()
            .map(|i| {
                if i.is_null() {
                    String::new()
                } else {
                    js_string(i)
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".to_owned(),
    }
}

fn js_number(n: &serde_json::Number) -> String {
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    if let Some(u) = n.as_u64() {
        return u.to_string();
    }
    let f = n.as_f64().unwrap_or(0.0);
    if f.fract() == 0.0 && f.abs() < 1e21 {
        format!("{f:.0}")
    } else {
        f.to_string()
    }
}

/// Whether JavaScript reads `v` as false.
fn js_falsy(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f == 0.0),
        Value::String(s) => s.is_empty(),
        Value::Array(_) | Value::Object(_) => false,
    }
}

/// Whether an imported takedown whose `meta` is `meta` allows rows of
/// target kind `k`, by Ozone's rule: an absent or false `targetServices` is
/// the empty set, which allows both; any other value is split on `,` from
/// its JavaScript string form, with no trimming, and allows `k` only when an
/// element is `pds` (for a PDS row) or `appview` (for an AppView row).
pub fn allows_kind(meta: &Value, k: TargetKind) -> bool {
    let Some(v) = meta.get("targetServices") else {
        return true;
    };
    if js_falsy(v) {
        return true;
    }
    let want = k.as_str();
    js_string(v).split(',').any(|s| s == want)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn allows_kind_reads_the_list_as_ozone_does() {
        let both = [
            json!({}),
            json!({"targetServices": null}),
            json!({"targetServices": ""}),
            json!({"targetServices": false}),
            json!({"targetServices": 0}),
        ];
        for m in &both {
            assert!(allows_kind(m, TargetKind::Pds), "{m}");
            assert!(allows_kind(m, TargetKind::Appview), "{m}");
        }
        let m = json!({"targetServices": "appview"});
        assert!(!allows_kind(&m, TargetKind::Pds));
        assert!(allows_kind(&m, TargetKind::Appview));
        let m = json!({"targetServices": "pds,appview"});
        assert!(allows_kind(&m, TargetKind::Pds) && allows_kind(&m, TargetKind::Appview));
        // No trimming or case folding.
        let m = json!({"targetServices": "pds, appview"});
        assert!(allows_kind(&m, TargetKind::Pds) && !allows_kind(&m, TargetKind::Appview));
        assert!(!allows_kind(
            &json!({"targetServices": "PDS"}),
            TargetKind::Pds
        ));
        // Naming neither: label-only.
        for m in [
            json!({"targetServices": "x"}),
            json!({"targetServices": 5}),
            json!({"targetServices": true}),
            json!({"targetServices": {}}),
            json!({"targetServices": []}),
        ] {
            assert!(!allows_kind(&m, TargetKind::Pds), "{m}");
            assert!(!allows_kind(&m, TargetKind::Appview), "{m}");
        }
        // An array's elements, joined.
        let m = json!({"targetServices": ["pds", "x"]});
        assert!(allows_kind(&m, TargetKind::Pds) && !allows_kind(&m, TargetKind::Appview));
    }

    #[test]
    fn the_not_held_answers_match_the_raw_answer() {
        assert!(not_held(400, br#"{"error":"NotFound"}"#));
        assert!(not_held(
            400,
            br#"{"error":"InvalidRequest","message":"Could not find account"}"#
        ));
        assert!(!not_held(
            400,
            br#"{"error":"InvalidRequest","message":"other"}"#
        ));
        assert!(!not_held(400, br#"{"error":"InvalidRequest"}"#));
        assert!(!not_held(404, br#"{"error":"NotFound"}"#));
        assert!(!not_held(400, b"not json"));
        assert!(is_held("label_other_src") && !is_held("outbox_record_elsewhere"));
        assert!(HELD_CODES.iter().all(|c| !c.starts_with("outbox_record_")));
    }
}
