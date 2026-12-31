//! The settings read, checked and matched as the stock UI does.

use serde_json::{Value, json};

use super::*;

const SPAM: &str = "tools.ozone.report.defs#reasonMisleadingSpam";
const OTHER: &str = "tools.ozone.report.defs#reasonOther";
const REVIEW: &str = "com.example.moderation.defs#reasonManualReview";
const FOLLOW: &str = "com.example.moderation.defs#reasonFollowUp";
const FOREVER: Target = Target {
    subject: ACCOUNT,
    hours: Some(0),
};

fn config(defaults: Value, global: Value) -> Value {
    json!({"version": 1, "global": global, "defaults": defaults})
}

fn fallback() -> Value {
    json!({
        "when": {
            "event": {"$type": TAKEDOWN},
            "subject": {"$type": ACCOUNT},
            "reportTypes": "all",
        },
        "no-actioned": {"includeAllOwned": false},
    })
}

fn exact() -> Value {
    json!({
        "when": {
            "event": {"$type": TAKEDOWN, "durationInHours": 0},
            "subject": {"$type": ACCOUNT},
            "reportTypes": [SPAM],
        },
        "actioned": {"subjectTypes": ["account", "record"]},
    })
}

fn with(mut v: Value, at: &str, to: Value) -> Value {
    let (parent, key) = at.rsplit_once('/').unwrap();
    v.pointer_mut(parent).unwrap()[key] = to;
    v
}

fn parsed(v: &Value) -> Config {
    Config::parse(v).unwrap_or_else(|e| panic!("{e}: {v}"))
}

fn found(c: &Config, on: Target, reason: &str, policy: Option<&str>) -> Option<Value> {
    c.find(TAKEDOWN, on, reason, policy)
        .map(|r| serde_json::to_value(r).unwrap())
}

#[test]
fn the_first_matching_rule_wins() {
    let c = parsed(&config(json!([exact(), fallback()]), json!({})));
    assert_eq!(found(&c, FOREVER, SPAM, None), Some(exact()));
    let day = Target {
        hours: Some(24),
        ..FOREVER
    };
    assert_eq!(found(&c, day, SPAM, None), Some(fallback()));
    assert_eq!(found(&c, FOREVER, OTHER, None), Some(fallback()));
    let record = Target {
        subject: RECORD,
        hours: Some(0),
    };
    assert_eq!(found(&c, record, SPAM, None), None);
    assert!(c.find(LABEL, FOREVER, SPAM, None).is_none());
    let c = parsed(&config(json!([fallback(), exact()]), json!({})));
    assert_eq!(found(&c, FOREVER, SPAM, None), Some(fallback()));
    // An appeal has no rule, even "all".
    for appeal in crate::model::events::APPEAL_REASONS {
        assert_eq!(found(&c, FOREVER, appeal, None), None);
    }
    // No reasons: off.
    let mut off = fallback();
    off["when"].as_object_mut().unwrap().remove("reportTypes");
    let c = parsed(&config(json!([off]), json!({})));
    assert_eq!(found(&c, FOREVER, SPAM, None), None);
}

#[test]
fn policies_match_by_key() {
    let policy = with(
        fallback(),
        "/when/policies",
        json!(["account-authenticity", "spam"]),
    );
    let c = parsed(&config(json!([policy, fallback()]), json!({})));
    for p in ["Account Authenticity", "Spam"] {
        assert_eq!(
            found(&c, FOREVER, SPAM, Some(p)),
            Some(policy.clone()),
            "{p}"
        );
    }
    for p in [Some("Another"), None] {
        assert_eq!(found(&c, FOREVER, SPAM, p), Some(fallback()));
    }
}

#[test]
fn global_fills_in_a_block_and_adds_exclusions() {
    let global = json!({
        "actioned": {"types": [SPAM]},
        "no-actioned": {"reportTypes": [OTHER], "excludedReportTypes": [REVIEW]},
    });
    let rule = with(
        exact(),
        "/no-actioned",
        json!({"reportTypes": [SPAM], "excludedReportTypes": [FOLLOW]}),
    );
    let c = parsed(&config(json!([rule]), global.clone()));
    let r = found(&c, FOREVER, SPAM, None).unwrap();
    assert_eq!(
        r["actioned"],
        json!({"types": [SPAM], "subjectTypes": ["account", "record"]})
    );
    assert_eq!(
        r["no-actioned"],
        json!({"reportTypes": [SPAM], "excludedReportTypes": [REVIEW, FOLLOW]})
    );
    // A block the rule leaves out stays out.
    let c = parsed(&config(json!([exact()]), global));
    assert!(
        found(&c, FOREVER, SPAM, None)
            .unwrap()
            .get("no-actioned")
            .is_none()
    );
}

#[test]
fn older_field_names_are_read() {
    let old = json!({
        "version": 1,
        "excludedReportTypes": [REVIEW],
        "defaults": [{
            "when": exact()["when"],
            "reportAction": exact()["actioned"],
            "closeReports": {"includeAllOwned": true},
        }],
    });
    let new = config(
        json!([with(
            exact(),
            "/no-actioned",
            json!({"includeAllOwned": true})
        )]),
        json!({"no-actioned": {"excludedReportTypes": [REVIEW]}}),
    );
    assert_eq!(serde_json::to_value(parsed(&old)).unwrap(), new);
    // Both names at once are not a rule.
    let both = with(exact(), "/reportAction", exact()["actioned"].clone());
    assert!(Config::parse(&config(json!([both]), json!({}))).is_err());
}

#[test]
fn what_the_stock_ui_refuses_is_refused() {
    let label = with(fallback(), "/when/event", json!({"$type": LABEL}));
    parsed(&config(json!([label]), json!({})));
    let rules = [
        with(fallback(), "/when/reportTypes", json!([])),
        with(fallback(), "/when/reportTypes", json!("*")),
        with(fallback(), "/when/reportTypes", json!(["all"])),
        with(fallback(), "/when/reportTypes", Value::Null),
        with(fallback(), "/when/policies", json!([])),
        with(fallback(), "/when/policies", json!(["Not A Key"])),
        with(
            fallback(),
            "/when/event",
            json!({"$type": LABEL, "durationInHours": 0}),
        ),
        with(fallback(), "/when/event/durationInHours", json!(-1)),
        with(fallback(), "/when/subject", json!({"$type": "account"})),
        with(fallback(), "/no-actioned", json!({"reportTypes": []})),
        with(exact(), "/actioned", json!({"types": []})),
        with(exact(), "/actioned", json!({"types": [SPAM, SPAM]})),
        with(exact(), "/actioned", json!({"types": ["Spam"]})),
        with(exact(), "/actioned", json!({"allOwned": true})),
        with(exact(), "/actioned", json!({"subjectTypes": ["posts"]})),
        // Across an account, but not a permanent takedown of it.
        with(fallback(), "/no-actioned", json!({"includeAllOwned": true})),
        with(label, "/no-actioned", json!({"includeAllOwned": true})),
        json!({"when": exact()["when"]}),
    ];
    for r in rules {
        let e = Config::parse(&config(json!([exact(), r]), json!({}))).expect_err(&r.to_string());
        assert!(e.starts_with("rule 2: "), "{e}");
    }
    for v in [
        json!([]),
        Value::Null,
        json!({"version": 2, "global": {}, "defaults": []}),
        json!({"version": 1, "defaults": []}),
        json!({"version": 1, "global": {}}),
        json!({"version": 1, "global": {}, "defaults": [], "extra": 1}),
        // A rule that is wide only through what it takes over.
        config(
            json!([with(fallback(), "/no-actioned", json!({}))]),
            json!({"no-actioned": {"includeAllOwned": true}}),
        ),
    ] {
        assert!(Config::parse(&v).is_err(), "{v}");
    }
    assert_eq!(
        serde_json::to_value(Config::default()).unwrap(),
        config(
            json!([]),
            json!({"no-actioned": {"excludedReportTypes": []}})
        )
    );
}
