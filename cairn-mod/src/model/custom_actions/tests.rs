use serde_json::{Value, json};

use super::*;

const ADMIN: &str = "tools.ozone.team.defs#roleAdmin";
const DID: &str = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
const POST: &str = "app.bsky.feed.post";

const FIXTURES: [&str; 3] = [
    include_str!("fixtures/settings.json"),
    include_str!("fixtures/examples.json"),
    include_str!("fixtures/mark-account-legitimate.json"),
];

fn comment(id: &str) -> Value {
    json!({"id": id, "type": "event", "target": "subject",
           "event": {"$type": "tools.ozone.moderation.defs#modEventComment", "comment": "x"}})
}

fn action() -> Value {
    json!({"id": "review", "name": "Review", "allowedRoles": [ADMIN],
           "subjectTypes": ["account", "record"], "actions": [comment("one")]})
}

/// `action()` with the value at `path` set, or taken out for `null`.
fn with(path: &str, v: Value) -> Value {
    let mut a = action();
    let (parent, key) = path.rsplit_once('/').unwrap();
    let o = a.pointer_mut(parent).unwrap().as_object_mut().unwrap();
    if v.is_null() {
        o.remove(key);
    } else {
        o.insert(key.to_owned(), v);
    }
    a
}

/// `action()` with `step` as its only step.
fn stepped(step: Value) -> Value {
    with("/actions", json!([step]))
}

/// A step that writes the event of type `kind` with `fields`.
fn event_step(kind: &str, fields: Value, more: Value) -> Value {
    let mut event = fields;
    event["$type"] = format!("tools.ozone.moderation.defs#{kind}").into();
    let mut s = json!({"id": "s", "type": "event", "target": "subject", "event": event});
    for (k, v) in more.as_object().unwrap() {
        s[k] = v.clone();
    }
    stepped(s)
}

#[track_caller]
fn passes(a: Value) -> CustomAction {
    read(&setting(vec![a])).unwrap().remove(0)
}

/// Refused, naming the action when it has an id.
#[track_caller]
fn refused(a: Value) {
    let text = a.to_string();
    let named = a["id"] == "review";
    let e = read(&setting(vec![a])).expect_err(&text);
    assert!(!named || e.contains("review"), "{e}: {text}");
}

/// What Ozone's own examples say is valid here, and is printed so that it
/// reads back the same.
#[test]
fn ozones_examples_pass_and_print_back() {
    for text in FIXTURES {
        let v = parse_text(text).unwrap();
        let n = read(&v).unwrap().len();
        assert_eq!(n, v["customActions"].as_array().unwrap().len());
        assert_eq!(parse_text(&pretty(&v)).unwrap(), v);
    }
    let v = parse_text(FIXTURES[0]).unwrap();
    let a = &read(&v).unwrap()[0];
    assert!(a.enabled && a.records && !a.accounts && a.when.is_empty());
    let StepKind::Event { reports, .. } = &a.steps[0].kind else {
        panic!("an event");
    };
    assert_eq!(*reports, Some(Reports::Current { note: None }));
    assert!(pretty(&v).starts_with("{\n  \"version\": 1,\n  \"customActions\": ["));
    let new = starter(&read(&setting(vec![starter(&[])])).unwrap());
    assert_eq!(new["id"], "new-action-2");
    assert!(!passes(new).enabled);
}

/// What the whole setting must be.
#[test]
fn the_setting_has_one_shape() {
    let two = |a: Value, b: Value| setting(vec![a, b]);
    for bad in [
        json!([]),
        json!({}),
        json!({"version": 1}),
        json!({"version": 2, "customActions": []}),
        json!({"version": 1, "customActions": {}}),
        json!({"version": 1, "customActions": [], "more": 1}),
        json!({"version": 1, "customActions": [1]}),
        two(action(), with("/name", json!("Other"))),
        two(action(), with("/id", json!("other"))),
    ] {
        assert!(read(&bad).is_err(), "{bad}");
    }
    assert!(read(&json!({"version": 1, "customActions": []})).is_ok());
    // An export of Ozone's options is taken by its first value.
    let export = json!({"options": [{"key": SETTING_KEY, "value": setting(vec![action()])}]});
    assert_eq!(unwrap_export(export), setting(vec![action()]));
    assert!(read(&unwrap_export(json!({"options": []}))).is_err());
}

/// Every rule on an action's own fields.
#[test]
fn an_actions_fields_are_checked() {
    for k in ["id", "name", "allowedRoles", "subjectTypes", "actions"] {
        refused(with(&format!("/{k}"), Value::Null));
    }
    let long = "a".repeat(65);
    for (k, bad) in [
        ("id", json!(["Review-x", "1review", "", "review me", long])),
        (
            "name",
            json!(["", " Review", "Review ", "Re\nview", "a\u{2028}b", 1]),
        ),
        ("name", json!(["\u{feff}Review"])),
        ("helpText", json!(["", " ", "\n\t", 1])),
        ("description", json!(["", "two\nlines"])),
        ("enabled", json!(["true", 1])),
        (
            "allowedRoles",
            json!([[], ["admin"], [ADMIN, ADMIN], ADMIN]),
        ),
        (
            "allowedModeratorDids",
            json!([
                [],
                [DID, DID],
                [""],
                ["mod.example"],
                ["did:"],
                ["did:plc:"],
                ["DID:plc:abc"],
                ["did:PLC:abc"],
                ["did:plc:has space"],
                ["did:web:example.com/path"],
                ["did:web:example.com#x"],
                ["did:web:example.com:"]
            ]),
        ),
        (
            "queueIds",
            json!([
                [],
                [0],
                [-2],
                [1.5],
                ["7"],
                [7, 7],
                [7.0],
                [null],
                [9_007_199_254_740_992_i64]
            ]),
        ),
        (
            "reportTypes",
            json!([[], [""], [" x"], ["x", "x"], [1], "x"]),
        ),
        (
            "subjectTypes",
            json!([[], ["message"], ["record", "record"]]),
        ),
        ("actions", json!([[], {}])),
        ("surprise", json!([1])),
    ] {
        for v in bad.as_array().unwrap() {
            refused(with(&format!("/{k}"), v.clone()));
        }
    }
    // A next-line control is no space to JavaScript.
    passes(with("/name", json!("\u{85}Review")));
    passes(with(
        "/helpText",
        json!("<b>Review</b>\n{{account}} **carefully**"),
    ));
    let a = passes(with("/queueIds", json!([7, 12, -1])));
    assert_eq!(a.queue_ids, Some(vec![7, 12, -1]));
    passes(with(
        "/allowedModeratorDids",
        json!([DID, "did:web:mod.example"]),
    ));

    // Collections go with records only.
    let of = |types: Value, collections: Value| {
        let mut a = with("/subjectTypes", types);
        a["collections"] = collections;
        a
    };
    passes(of(json!(["record"]), json!([POST])));
    refused(of(json!(["account", "record"]), json!([POST])));
    for bad in [
        json!([]),
        json!(["post"]),
        json!(["app.bsky"]),
        json!(["app.bsky.feed-post"]),
        json!(["app.-bsky.post"]),
        json!(["app.bsky-.post"]),
        json!(["1app.bsky.post"]),
        json!([POST, POST]),
    ] {
        refused(of(json!(["record"]), bad));
    }
}

/// Every rule on a condition, on the action and on a step.
#[test]
fn conditions_are_checked() {
    let on = |target: &str, k: &str, v: Value| json!({"target": target, k: v});
    for bad in [
        json!([]),
        json!([{"target": "subject"}]),
        json!([{"requiredTags": ["a"]}]),
        json!([on("report", "requiredTags", json!(["a"]))]),
        json!([on("subject", "requiredTags", json!([]))]),
        json!([on("subject", "requiredTags", json!(["a", "a"]))]),
        json!([on("subject", "requiredTags", json!([" a"]))]),
        json!([on("subject", "appealed", json!("yes"))]),
        json!([on("subject", "tags", json!(["a"]))]),
        json!([{"target": "subject", "requiredTags": ["a"], "absentTags": ["a"]}]),
        json!([
            on("account", "requiredLabels", json!(["a"])),
            on("account", "absentLabels", json!(["a"]))
        ]),
        json!([
            on("subject", "appealed", json!(true)),
            on("subject", "appealed", json!(false))
        ]),
    ] {
        refused(with("/when", bad.clone()));
        let mut s = comment("one");
        s["when"] = bad;
        refused(stepped(s));
    }
    // The subject and its account are two things, unless every subject is
    // an account.
    let both = json!([
        on("subject", "requiredTags", json!(["a"])),
        on("account", "absentTags", json!(["a"]))
    ]);
    passes(with("/when", both.clone()));
    let mut a = with("/when", both);
    a["subjectTypes"] = json!(["account"]);
    refused(a);
}

/// Every rule on a step.
#[test]
fn steps_are_checked() {
    let none = || json!({});
    let tag = |add: Value, remove: Value| json!({"add": add, "remove": remove});
    let label = |create: Value, negate: Value| json!({"createLabelVals": create, "negateLabelVals": negate});
    let good_tag = || tag(json!(["a"]), json!([]));
    let good_label = || label(json!(["a"]), json!([]));
    let current = || json!({"reportAction": {"scope": "current"}});
    let field = |mut e: Value, k: &str, v: Value| {
        e[k] = v;
        e
    };

    passes(event_step("modEventTag", good_tag(), none()));
    passes(event_step(
        "modEventTag",
        field(good_tag(), "durationInHours", json!(1)),
        none(),
    ));
    passes(event_step("modEventLabel", good_label(), current()));
    passes(event_step(
        "modEventLabel",
        good_label(),
        json!({"continueOnError": true}),
    ));
    passes(event_step("modEventTakedown", none(), current()));
    passes(event_step(
        "modEventTakedown",
        json!({"comment": "", "durationInHours": 24, "policies": ["spam"], "severityLevel": "sev",
               "targetServices": ["pds"], "strikeCount": 0,
               "strikeExpiresAt": "2027-02-28T10:00:00.5+01:00"}),
        none(),
    ));
    passes(event_step("modEventEscalate", none(), current()));
    passes(event_step(
        "modEventComment",
        json!({"sticky": true}),
        current(),
    ));
    passes(event_step("modEventResolveAppeal", none(), none()));
    let matching = passes(event_step(
        "modEventAcknowledge",
        none(),
        json!({"reportAction": {"scope": "matching", "types": ["x"], "includeCurrent": true}}),
    ));
    let StepKind::Event { reports, .. } = &matching.steps[0].kind else {
        panic!("an event");
    };
    assert!(matches!(
        reports,
        Some(Reports::Matching {
            include_current: true,
            ..
        })
    ));

    for (kind, fields) in [
        ("modEventTag", json!({"add": ["a"]})),
        ("modEventTag", tag(json!([]), json!([]))),
        ("modEventTag", tag(json!(["a"]), json!(["a"]))),
        ("modEventTag", tag(json!(["a", "a"]), json!([]))),
        (
            "modEventTag",
            field(good_tag(), "durationInHours", json!(0)),
        ),
        ("modEventTag", field(good_tag(), "comment", json!(1))),
        ("modEventLabel", json!({"createLabelVals": ["a"]})),
        ("modEventLabel", label(json!([]), json!([]))),
        ("modEventLabel", label(json!(["a"]), json!(["a"]))),
        ("modEventLabel", label(json!([""]), json!([]))),
        (
            "modEventTakedown",
            json!({"policies": ["a", "b", "c", "d", "e", "f"]}),
        ),
        ("modEventTakedown", json!({"policies": [""]})),
        ("modEventTakedown", json!({"targetServices": ["other"]})),
        ("modEventTakedown", json!({"strikeCount": -1})),
        ("modEventTakedown", json!({"durationInHours": 1.5})),
        ("modEventTakedown", json!({"durationInHours": 24.0})),
        ("modEventTakedown", json!({"strikeCount": 1.0})),
        (
            "modEventTakedown",
            json!({"strikeExpiresAt": "2027-02-30T10:00:00Z"}),
        ),
        (
            "modEventTakedown",
            json!({"strikeExpiresAt": "2027-02-28T10:00:00"}),
        ),
        ("modEventTakedown", json!({"strikeExpiresAt": "tomorrow"})),
        (
            "modEventTakedown",
            json!({"acknowledgeAccountSubjects": true}),
        ),
        ("modEventComment", json!({"sticky": "yes"})),
        // What a custom action never holds.
        ("modEventEmail", json!({"subjectLine": "x"})),
        ("modEventMute", json!({"durationInHours": 1})),
        ("modEventReverseTakedown", none()),
        ("modEventDivert", none()),
        ("revokeAccountCredentialsEvent", none()),
    ] {
        refused(event_step(kind, fields, none()));
    }
    for (kind, fields, more) in [
        ("modEventTag", good_tag(), current()),
        ("modEventResolveAppeal", none(), current()),
        (
            "modEventResolveAppeal",
            none(),
            json!({"continueOnError": false}),
        ),
        ("modEventTakedown", none(), json!({"continueOnError": true})),
        (
            "modEventLabel",
            good_label(),
            json!({"reportAction": {"scope": "all"}}),
        ),
        (
            "modEventLabel",
            good_label(),
            json!({"reportAction": {"scope": "current", "types": ["x"]}}),
        ),
        (
            "modEventLabel",
            good_label(),
            json!({"reportAction": {"scope": "matching"}}),
        ),
        (
            "modEventLabel",
            good_label(),
            json!({"reportAction": {"scope": "matching", "types": []}}),
        ),
        (
            "modEventLabel",
            good_label(),
            json!({"reportAction": {"scope": "current", "note": " x"}}),
        ),
        ("modEventLabel", good_label(), json!({"target": "report"})),
        (
            "modEventLabel",
            good_label(),
            json!({"webhook": "https://example.com"}),
        ),
    ] {
        refused(event_step(kind, fields, more));
    }

    let activity = |kind: &str, more: Value| {
        let mut s = json!({"id": "s", "type": "activity", "target": "report",
                           "activity": {"$type": format!("tools.ozone.report.defs#{kind}")}});
        for (k, v) in more.as_object().unwrap() {
            s[k] = v.clone();
        }
        stepped(s)
    };
    passes(activity("closeActivity", none()));
    passes(activity("reopenActivity", none()));
    passes(activity("escalationActivity", none()));
    passes(activity("noteActivity", json!({"publicNote": "x"})));
    refused(activity("noteActivity", none()));
    refused(activity("assignmentActivity", none()));
    refused(activity("closeActivity", json!({"target": "subject"})));
    refused(activity(
        "closeActivity",
        json!({"when": [{"target": "subject", "appealed": true}]}),
    ));

    let close = |types: Value, more: (&str, Value)| {
        stepped(
            json!({"id": "s", "type": "closeReports", "target": "account",
                       "reportTypes": types, more.0: more.1}),
        )
    };
    passes(close(json!(["x"]), ("internalNote", json!("x"))));
    refused(close(json!([]), ("internalNote", json!("x"))));
    refused(close(json!(["x", "x"]), ("internalNote", json!("x"))));
    refused(close(json!(["x"]), ("continueOnError", json!(true))));

    passes(stepped(
        json!({"id": "s", "type": "verify", "target": "account"}),
    ));
    refused(stepped(
        json!({"id": "s", "type": "verify", "target": "subject"}),
    ));
    refused(stepped(
        json!({"id": "s", "type": "script", "target": "subject"}),
    ));
    refused(with("/actions", json!([comment("one"), comment("one")])));
}

/// A key given twice is refused at any depth; the same key in two objects
/// is not.
#[test]
fn a_repeated_key_is_refused() {
    for bad in [
        r#"{"version":1,"version":1,"customActions":[]}"#,
        r#"{"a":{"x":1,"\u0078":2}}"#,
        r#"{"a":[{"x":1,"x":2}]}"#,
    ] {
        assert!(parse_text(bad).unwrap_err().contains("given twice"));
    }
    let v = parse_text(r#"[{"x":1.5},{"x":null},true,"a",-3]"#).unwrap();
    assert_eq!(v, json!([{"x": 1.5}, {"x": null}, true, "a", -3]));
    assert!(parse_text("{\"a\": 1,}").is_err());
}

/// Where an action is offered: every field narrows it.
#[test]
fn an_action_is_offered_where_it_fits() {
    let here = Place {
        role: ADMIN,
        did: DID,
        queue_id: 7,
        report_type: "spam",
        collection: Some(POST),
    };
    let at = |path: &str, v: Value| passes(with(path, v)).unavailable(&here).is_none();
    assert!(at("/id", json!("review")));
    assert!(!at("/enabled", json!(false)));
    assert!(!at(
        "/allowedRoles",
        json!(["tools.ozone.team.defs#roleTriage"])
    ));
    assert!(at("/allowedModeratorDids", json!([DID])));
    assert!(!at("/allowedModeratorDids", json!(["did:web:mod.example"])));
    assert!(at("/queueIds", json!([-1, 7])));
    assert!(!at("/queueIds", json!([-1, 8])));
    assert!(at("/reportTypes", json!(["spam"])));
    assert!(!at("/reportTypes", json!(["appeal"])));
    assert!(at("/subjectTypes", json!(["record"])));
    assert!(!at("/subjectTypes", json!(["account"])));
    let mut a = with("/subjectTypes", json!(["record"]));
    a["collections"] = json!(["app.bsky.feed.generator"]);
    assert!(passes(a).unavailable(&here).is_some());
    let account = Place {
        collection: None,
        ..here
    };
    assert!(
        passes(with("/subjectTypes", json!(["record"])))
            .unavailable(&account)
            .is_some()
    );
}

/// Every kind of condition, on the subject and on its account.
#[test]
fn conditions_read_the_right_subject() {
    let marks = |tag: &str, label: &str, appealed| Marks {
        tags: vec![tag.to_owned()],
        labels: vec![label.to_owned()],
        appealed,
    };
    let state = State {
        subject: marks("st", "sl", false),
        account: marks("at", "al", true),
    };
    let holds = |target: &str, k: &str, v: Value| {
        let a = passes(with("/when", json!([{"target": target, k: v}])));
        condition_error(&a.when, &state).is_none()
    };
    for (target, tag, label, other) in
        [("subject", "st", "sl", "at"), ("account", "at", "al", "st")]
    {
        assert!(holds(target, "requiredTags", json!([tag])));
        assert!(!holds(target, "requiredTags", json!([tag, other])));
        assert!(holds(target, "absentTags", json!([other])));
        assert!(!holds(target, "absentTags", json!([other, tag])));
        assert!(holds(target, "requiredLabels", json!([label])));
        assert!(!holds(target, "requiredLabels", json!([other])));
        assert!(holds(target, "absentLabels", json!([other])));
        assert!(!holds(target, "absentLabels", json!([label])));
    }
    assert!(
        holds("subject", "appealed", json!(false)) && !holds("subject", "appealed", json!(true))
    );
    assert!(
        holds("account", "appealed", json!(true)) && !holds("account", "appealed", json!(false))
    );
    let a = passes(with(
        "/when",
        json!([{"target": "account", "requiredTags": ["x", "y"]}]),
    ));
    assert_eq!(
        condition_error(&a.when, &state).as_deref(),
        Some("the account does not have the tags x, y")
    );
}
