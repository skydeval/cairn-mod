use serde_json::{Value, json};

use super::*;
use crate::model::events::EventType;

use ReportStatus::{Assigned, Closed, Escalated, Open, Queued};

/// Ozone's `VALID_TRANSITIONS`, written out independently of the code.
const ALLOWED: [(ReportStatus, ReportStatus); 14] = [
    (Open, Closed),
    (Open, Escalated),
    (Open, Queued),
    (Open, Assigned),
    (Closed, Open),
    (Escalated, Open),
    (Escalated, Closed),
    (Queued, Assigned),
    (Queued, Open),
    (Queued, Closed),
    (Assigned, Open),
    (Assigned, Closed),
    (Assigned, Escalated),
    (Assigned, Queued),
];

fn allowed(from: ReportStatus, to: ReportStatus) -> bool {
    ALLOWED.contains(&(from, to))
}

fn map(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        other => panic!("not an object: {other}"),
    }
}

#[test]
fn every_status_pair_follows_the_table() {
    for from in ReportStatus::ALL {
        for to in ReportStatus::ALL {
            let activity = match to {
                Open => ActivityType::Reopen,
                Queued => ActivityType::Queue,
                Assigned => ActivityType::Assignment,
                Escalated => ActivityType::Escalation,
                Closed => ActivityType::Close,
            };
            let got = transition(from, ReportAction::Activity(activity));
            let want = if to == Open && from != Closed {
                // reopenActivity is valid only from closed, checked before
                // the already-in-state test (`ACTIVITY_VALID_FROM_STATES`).
                Err(TransitionError::InvalidStateTransition { from, to })
            } else if from == to {
                Err(TransitionError::AlreadyInTargetState { status: from })
            } else if allowed(from, to) {
                Ok(Some(Transition { from, to, activity }))
            } else {
                Err(TransitionError::InvalidStateTransition { from, to })
            };
            assert_eq!(got, want, "{from:?} -> {to:?}");
        }
    }
}

#[test]
fn the_allowed_targets_are_ozones() {
    let mut n = 0;
    for from in ReportStatus::ALL {
        for to in ReportStatus::ALL {
            assert_eq!(
                from.allowed_targets().contains(&to),
                allowed(from, to),
                "{from:?} -> {to:?}"
            );
            n += usize::from(allowed(from, to));
        }
    }
    assert_eq!(n, 14);
}

#[test]
fn reopen_needs_closed() {
    assert_eq!(
        transition(Escalated, ReportAction::Activity(ActivityType::Reopen)),
        Err(TransitionError::InvalidStateTransition {
            from: Escalated,
            to: Open
        })
    );
    assert_eq!(
        transition(Open, ReportAction::Activity(ActivityType::Reopen)),
        Err(TransitionError::InvalidStateTransition {
            from: Open,
            to: Open
        }),
        "reopen of an open report is invalid, not already-in-state"
    );
    assert_eq!(
        transition(Closed, ReportAction::Activity(ActivityType::Reopen)),
        Ok(Some(Transition {
            from: Closed,
            to: Open,
            activity: ActivityType::Reopen
        }))
    );
}

#[test]
fn notes_and_unassignments_change_nothing_from_any_status() {
    for from in ReportStatus::ALL {
        for a in [ActivityType::Note, ActivityType::Unassignment] {
            assert_eq!(transition(from, ReportAction::Activity(a)), Ok(None));
        }
    }
}

#[test]
fn every_event_type_targets_its_status() {
    for e in EventType::ALL {
        let want = match e {
            EventType::Acknowledge
            | EventType::Takedown
            | EventType::Label
            | EventType::ReverseTakedown
            | EventType::Comment => Some((Closed, ActivityType::Close)),
            EventType::Escalate => Some((Escalated, ActivityType::Escalation)),
            _ => None,
        };
        assert_eq!(event_target(e), want, "{e:?}");
        for from in ReportStatus::ALL {
            let got = transition(from, ReportAction::Event(e));
            match want {
                None => assert_eq!(got, Ok(None), "{e:?} from {from:?}"),
                Some((to, _)) if from == to => assert_eq!(
                    got,
                    Err(TransitionError::AlreadyInTargetState { status: from })
                ),
                Some((to, activity)) if allowed(from, to) => {
                    assert_eq!(got, Ok(Some(Transition { from, to, activity })))
                }
                Some((to, _)) => assert_eq!(
                    got,
                    Err(TransitionError::InvalidStateTransition { from, to }),
                    "{e:?} from {from:?}"
                ),
            }
        }
    }
    // The case calls out: an escalation never reopens a closed report.
    assert_eq!(
        transition(Closed, ReportAction::Event(EventType::Escalate)),
        Err(TransitionError::InvalidStateTransition {
            from: Closed,
            to: Escalated
        })
    );
}

#[test]
fn routing_moves_only_open_to_queued() {
    for from in ReportStatus::ALL {
        let want = (from == Open).then_some(Transition {
            from: Open,
            to: Queued,
            activity: ActivityType::Queue,
        });
        assert_eq!(transition(from, ReportAction::Route), Ok(want), "{from:?}");
    }
}

#[test]
fn closed_at_is_set_on_close_and_cleared_on_open_and_event_moves() {
    for by_event in [false, true] {
        assert_eq!(closed_at_change(Closed, by_event), ClosedAtChange::Set);
        assert_eq!(closed_at_change(Open, by_event), ClosedAtChange::Clear);
    }
    assert_eq!(closed_at_change(Escalated, true), ClosedAtChange::Clear);
    for to in [Queued, Assigned, Escalated] {
        assert_eq!(closed_at_change(to, false), ClosedAtChange::Keep, "{to:?}");
    }
}

#[test]
fn caller_activity_types_with_and_without_the_prefix() {
    for t in ActivityType::ALL {
        let short = parse_caller_ok(t.as_str());
        let full = parse_caller_ok(&t.lexicon_type());
        if t == ActivityType::Unassignment {
            assert_eq!(short, None, "unassignment is internal only");
            assert_eq!(full, None);
        } else {
            assert_eq!(short, Some(t));
            assert_eq!(full, Some(t));
        }
        assert_eq!(ActivityType::from_stored(t.as_str()), Some(t));
    }
    for bad in [
        "",
        "tools.ozone.report.defs#",
        "tools.ozone.moderation.defs#noteActivity",
        "NoteActivity",
        "tools.ozone.report.defs#bogus",
    ] {
        let e = ActivityType::parse_caller(bad).expect_err(bad);
        assert_eq!(e.body().error, "InvalidActivityType");
        if !bad.is_empty() {
            let msg = e.body().message.clone().unwrap_or_default();
            assert!(
                !msg.contains(bad),
                "the message never echoes the value: {msg}"
            );
        }
    }
}

fn parse_caller_ok(s: &str) -> Option<ActivityType> {
    ActivityType::parse_caller(s).ok()
}

#[test]
fn transition_errors_are_ozones_names() {
    let e = TransitionError::AlreadyInTargetState { status: Closed }.to_xrpc();
    assert_eq!(e.status().as_u16(), 400);
    assert_eq!(e.body().error, "AlreadyInTargetState");
    let e = TransitionError::InvalidStateTransition {
        from: Closed,
        to: Escalated,
    }
    .to_xrpc();
    assert_eq!(e.body().error, "InvalidStateTransition");
}

#[test]
fn statuses_round_trip() {
    for s in ReportStatus::ALL {
        assert_eq!(ReportStatus::parse(s.as_str()), Some(s));
    }
    assert_eq!(ReportStatus::parse("pending"), None);
}

#[test]
fn lifecycle_keys_are_removed_and_empty_stays_empty() {
    let mut all = Map::new();
    for k in LIFECYCLE_KEYS {
        all.insert(k.into(), json!(1));
    }
    assert_eq!(activity_metadata(Some(&all)), Some(Map::new()));
    all.insert("keep".into(), json!("x"));
    assert_eq!(
        activity_metadata(Some(&all)),
        Some(map(json!({"keep": "x"})))
    );
    assert_eq!(activity_metadata(None), None);
}

const SPAM: &str = "com.atproto.moderation.defs#reasonSpam";

#[test]
fn manual_meta_follows_step_six() {
    // No meta, not a close: null.
    for a in ActivityType::ALL
        .into_iter()
        .filter(|a| *a != ActivityType::Close)
    {
        assert_eq!(manual_activity_meta(a, None, SPAM), None, "{a:?}");
    }
    // `{}` or only lifecycle keys on a non-close: `{}`.
    let empty = Map::new();
    assert_eq!(
        manual_activity_meta(ActivityType::Note, Some(&empty), SPAM),
        Some(json!({}))
    );
    let lifecycle = map(json!({"resolution": "linked", "status": "open"}));
    assert_eq!(
        manual_activity_meta(ActivityType::Note, Some(&lifecycle), SPAM),
        Some(json!({}))
    );
    // A non-close keeps the caller's other keys.
    let caller = map(json!({"ticket": "T-1", "actionEventId": 9}));
    assert_eq!(
        manual_activity_meta(ActivityType::Escalation, Some(&caller), SPAM),
        Some(json!({"ticket": "T-1"}))
    );
    // A close: noAction, the caller cannot override it.
    let caller = map(json!({"ticket": "T-1", "resolution": "linked", "appealOutcome": "granted"}));
    assert_eq!(
        manual_activity_meta(ActivityType::Close, Some(&caller), SPAM),
        Some(json!({"ticket": "T-1", "resolution": "noAction"}))
    );
    assert_eq!(
        manual_activity_meta(ActivityType::Close, None, SPAM),
        Some(json!({"resolution": "noAction"}))
    );
}

#[test]
fn both_appeal_tokens_close_as_denied() {
    for token in [
        "tools.ozone.report.defs#reasonAppeal",
        "com.atproto.moderation.defs#reasonAppeal",
    ] {
        assert!(is_appeal(token));
        assert_eq!(
            manual_activity_meta(ActivityType::Close, None, token),
            Some(json!({"resolution": "noAction", "appealOutcome": "denied"})),
            "{token}"
        );
        // Only a close records the outcome.
        assert_eq!(manual_activity_meta(ActivityType::Note, None, token), None);
    }
    assert!(!is_appeal(SPAM));
}

#[test]
fn linked_meta_follows_the_effect_rules() {
    // No modTool: a close stores just the two linked keys; anything else null.
    assert_eq!(
        linked_activity_meta(ActivityType::Close, None, 42),
        Some(json!({"resolution": "linked", "actionEventId": 42}))
    );
    assert_eq!(
        linked_activity_meta(ActivityType::Escalation, None, 42),
        None
    );

    // With modTool: its meta plus source, lifecycle keys removed.
    let meta = map(json!({"batch": 7, "status": "x", "resolution": "noAction"}));
    let tool = ModToolRef {
        name: "automod",
        meta: Some(&meta),
    };
    assert_eq!(
        linked_activity_meta(ActivityType::Close, Some(tool), 42),
        Some(json!({"batch": 7, "source": "automod", "resolution": "linked", "actionEventId": 42}))
    );
    assert_eq!(
        linked_activity_meta(ActivityType::Escalation, Some(tool), 42),
        Some(json!({"batch": 7, "source": "automod"}))
    );

    // meta.source wins over the name; a null source falls back to the name.
    let with_source = map(json!({"source": "rule-12"}));
    let tool = ModToolRef {
        name: "automod",
        meta: Some(&with_source),
    };
    assert_eq!(
        linked_activity_meta(ActivityType::Escalation, Some(tool), 1),
        Some(json!({"source": "rule-12"}))
    );
    let null_source = map(json!({"source": null}));
    let tool = ModToolRef {
        name: "automod",
        meta: Some(&null_source),
    };
    assert_eq!(
        linked_activity_meta(ActivityType::Escalation, Some(tool), 1),
        Some(json!({"source": "automod"}))
    );
    // A modTool with no meta.
    let tool = ModToolRef {
        name: "automod",
        meta: None,
    };
    assert_eq!(
        linked_activity_meta(ActivityType::Close, Some(tool), 5),
        Some(json!({"source": "automod", "resolution": "linked", "actionEventId": 5}))
    );
}

#[test]
fn caller_meta_is_a_bounded_object_without_nul() {
    assert!(check_caller_meta(&json!({"a": [1, "b", {"c": true}]})).is_ok());
    for bad in [json!("x"), json!([1]), json!(1), Value::Null] {
        let e = check_caller_meta(&bad).expect_err("not an object");
        assert_eq!(e.body().error, "InvalidRequest");
    }

    // The bound is on the JSON form: exactly 4096 bytes passes, 4097 fails.
    let overhead = serde_json::to_vec(&json!({"k": ""})).unwrap().len();
    let fits = json!({"k": "x".repeat(MAX_META_BYTES - overhead)});
    assert_eq!(serde_json::to_vec(&fits).unwrap().len(), MAX_META_BYTES);
    assert!(check_caller_meta(&fits).is_ok());
    let over = json!({"k": "x".repeat(MAX_META_BYTES - overhead + 1)});
    let e = check_caller_meta(&over).expect_err("4097 bytes");
    assert_eq!(e.body().error, "InvalidRequest");

    for nul in [
        json!({"k": "a\u{0}b"}),
        json!({"a\u{0}": 1}),
        json!({"k": [{"deep": "\u{0}"}]}),
    ] {
        let e = check_caller_meta(&nul).expect_err("U+0000");
        assert_eq!(e.body().error, "InvalidRequest");
    }
}

#[test]
fn caller_strings_refuse_nul_without_echoing_it() {
    assert!(check_no_nul("internalNote", "fine").is_ok());
    let e = check_no_nul("internalNote", "secret\u{0}text").expect_err("U+0000");
    assert_eq!(e.body().error, "InvalidRequest");
    let msg = e.body().message.clone().unwrap_or_default();
    assert!(msg.contains("internalNote"));
    assert!(!msg.contains("secret"));
    assert!(check_no_nul_all("reporterTags", &["a".into(), "b".into()]).is_ok());
    assert!(check_no_nul_all("reporterTags", &["a".into(), "\u{0}".into()]).is_err());
}
