use serde_json::json;

use super::*;

fn message(e: &XrpcError) -> String {
    assert_eq!(e.status().as_u16(), 400);
    assert_eq!(e.body().error, "InvalidRequest");
    e.body().message.clone().unwrap_or_default().into_owned()
}

#[test]
fn every_enum_value_round_trips_and_others_get_ozones_message() {
    for v in Pattern::ALL {
        assert_eq!(Pattern::parse(v.as_str()).unwrap(), *v);
    }
    for v in Action::ALL {
        assert_eq!(Action::parse(v.as_str()).unwrap(), *v);
    }
    for v in Reason::ALL {
        assert_eq!(Reason::parse(v.as_str()).unwrap(), *v);
    }
    for v in EventType::ALL {
        assert_eq!(EventType::parse(v.as_str()).unwrap(), *v);
    }
    let spellings: Vec<&str> = Pattern::ALL.iter().map(|v| v.as_str()).collect();
    assert_eq!(spellings, ["domain", "url"]);
    let spellings: Vec<&str> = Action::ALL.iter().map(|v| v.as_str()).collect();
    assert_eq!(spellings, ["block", "warn", "whitelist"]);
    let spellings: Vec<&str> = Reason::ALL.iter().map(|v| v.as_str()).collect();
    assert_eq!(spellings, ["csam", "spam", "phishing", "none"]);
    let spellings: Vec<&str> = EventType::ALL.iter().map(|v| v.as_str()).collect();
    assert_eq!(spellings, ["addRule", "updateRule", "removeRule"]);

    for bad in ["", "URL", "Domain", "regex", "url "] {
        assert_eq!(
            message(&Pattern::parse(bad).unwrap_err()),
            "Invalid safelink pattern type"
        );
    }
    for bad in ["", "Block", "allow"] {
        assert_eq!(
            message(&Action::parse(bad).unwrap_err()),
            "Invalid safelink action type"
        );
    }
    for bad in ["", "Spam", "malware"] {
        assert_eq!(
            message(&Reason::parse(bad).unwrap_err()),
            "Invalid safelink reason type"
        );
    }
}

#[test]
fn an_empty_filter_is_no_filter() {
    assert_eq!(filter(None, Pattern::parse).unwrap(), None);
    assert_eq!(filter(Some(""), Reason::parse).unwrap(), None);
    assert_eq!(
        filter(Some("domain"), Pattern::parse).unwrap(),
        Some(Pattern::Domain)
    );
    assert!(filter(Some("x"), Action::parse).is_err());
}

#[test]
fn url_source_and_nul_bounds() {
    assert!(check_url(&"a".repeat(2000)).is_ok());
    let m = message(&check_url(&"a".repeat(2001)).unwrap_err());
    assert!(!m.contains("aaa"), "{m}");
    // Bytes, not characters.
    assert!(check_url(&"é".repeat(1000)).is_ok());
    assert!(check_url(&format!("{}é", "a".repeat(1999))).is_err());
    assert!(check_url("https://a.example/\0").is_err());
    assert!(check_source(&"s".repeat(128)).is_ok());
    assert!(check_source(&"s".repeat(129)).is_err());
    assert!(check_source("ozone/\0").is_err());
    assert!(check_text("comment", "fine").is_ok());
    let m = message(&check_text("comment", "SECRET\0").unwrap_err());
    assert_eq!(m, "comment must not contain U+0000");
}

#[test]
fn limits_directions_and_strict_cursors() {
    assert_eq!(limit(None).unwrap(), 50);
    assert_eq!(limit(Some(1)).unwrap(), 1);
    assert_eq!(limit(Some(100)).unwrap(), 100);
    assert!(limit(Some(0)).is_err());
    assert!(limit(Some(101)).is_err());

    assert_eq!(SortDirection::parse(None).unwrap(), SortDirection::Desc);
    assert_eq!(
        SortDirection::parse(Some("asc")).unwrap(),
        SortDirection::Asc
    );
    assert_eq!(
        SortDirection::parse(Some("desc")).unwrap(),
        SortDirection::Desc
    );
    assert!(SortDirection::parse(Some("ASC")).is_err());
    assert!(SortDirection::parse(Some("")).is_err());

    assert_eq!(cursor(None).unwrap(), None);
    assert_eq!(cursor(Some("")).unwrap(), None);
    assert_eq!(cursor(Some("12")).unwrap(), Some(12));
    assert_eq!(cursor(Some("0")).unwrap(), Some(0));
    for bad in [
        "12abc",
        "-",
        "+1",
        " 1",
        "1.0",
        "9223372036854775808",
        "99999999999999999999",
    ] {
        let m = message(&cursor(Some(bad)).unwrap_err());
        assert_eq!(m, "cursor must be a decimal integer", "{bad}");
    }
    assert_eq!(cursor(Some("9223372036854775807")).unwrap(), Some(i64::MAX));
}

#[test]
fn views_match_the_lexicon_shapes() {
    let t = DateTime::from_timestamp(1_790_000_000, 5_000_000).unwrap();
    let rule = RuleRow {
        id: 77,
        url: "https://a.example/Path/".into(),
        pattern: "url".into(),
        action: "block".into(),
        reason: "phishing".into(),
        source: "ozone/default".into(),
        created_by: "did:plc:modzaaaaaaaaaaaaaaaaaaaa".into(),
        created_at: t,
        updated_at: t,
        comment: Some(String::new()),
    };
    let v = serde_json::to_value(RuleView::from(&rule)).unwrap();
    assert_eq!(
        v,
        json!({
            "url": "https://a.example/Path/",
            "pattern": "url",
            "action": "block",
            "reason": "phishing",
            "source": "ozone/default",
            "createdBy": "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
            "createdAt": "2026-09-21T14:13:20.005Z",
            "updatedAt": "2026-09-21T14:13:20.005Z",
        })
    );
    assert!(v.get("id").is_none(), "the internal id is never served");
    let with_comment = RuleRow {
        comment: Some("why".into()),
        ..rule
    };
    assert_eq!(
        serde_json::to_value(RuleView::from(&with_comment)).unwrap()["comment"],
        "why"
    );

    let event = EventRow {
        id: 9,
        event_type: "removeRule".into(),
        url: "a.example".into(),
        pattern: "domain".into(),
        action: "warn".into(),
        reason: "none".into(),
        source: "feed/x".into(),
        created_by: "did:plc:modzaaaaaaaaaaaaaaaaaaaa".into(),
        created_at: DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
        comment: None,
    };
    assert_eq!(
        serde_json::to_value(EventView::from(&event)).unwrap(),
        json!({
            "id": 9,
            "eventType": "removeRule",
            "url": "a.example",
            "pattern": "domain",
            "action": "warn",
            "reason": "none",
            "source": "feed/x",
            "createdBy": "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
            "createdAt": "2026-09-21T14:13:20.000Z",
        })
    );
}

#[test]
fn times_always_have_three_fractional_digits_and_z() {
    for nanos in [0, 1_000_000, 123_000_000, 999_999_999] {
        let s = time(DateTime::from_timestamp(0, nanos).unwrap());
        assert_eq!(s.len(), "1970-01-01T00:00:00.000Z".len(), "{s}");
        assert!(s.ends_with('Z'));
        assert_eq!(&s[19..20], ".");
    }
}
