// Row tuples read back in tests.
#![allow(clippy::type_complexity)]

use std::time::Duration;

use chrono::{DateTime, TimeDelta, TimeZone, Utc};
use sqlx::PgPool;

use super::*;
use crate::db::OrderedTx;
use crate::db::audit;
use crate::testing::skew;

const DID: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
const MOD: &str = "did:plc:moderatorzaaaaaaaaaaaaaa";
const SPAM: &str = "tools.ozone.report.defs#reasonSpam";
const APPEAL: &str = "tools.ozone.report.defs#reasonAppeal";

fn post() -> Subject {
    Subject::record(&format!("at://{DID}/app.bsky.feed.post/3kpost")).unwrap()
}

fn account() -> Subject {
    Subject::account(DID).unwrap()
}

fn ev(kind: EventType) -> Event {
    let mut e = Event::new(kind, post(), MOD);
    e.subject_cid = Some("bafyreicid1".into());
    e
}

fn t(min: i64) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap() + TimeDelta::minutes(min)
}

fn with(kind: EventType, f: impl FnOnce(&mut Event)) -> Event {
    let mut e = ev(kind);
    f(&mut e);
    e
}

fn row(state: ReviewState, appealed: Option<bool>) -> Status {
    let mut s = fold(None, &ev(EventType::Comment), t(0));
    s.review_state = state;
    s.appealed = appealed;
    s.last_reviewed_by = None;
    s.last_reviewed_at = None;
    s
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[test]
fn the_fourteen_types_parse_and_anything_else_is_unsupported() {
    assert_eq!(EventType::ALL.len(), 25, "the emitEvent union's count");
    for k in EventType::ALL {
        // Every stored type reads back; only the types cairn writes parse
        // from the wire.
        assert_eq!(EventType::from_action(k.action()), Some(k));
        if k.written_live() {
            assert_eq!(EventType::from_lexicon_type(&k.lexicon_type()).unwrap(), k);
        } else {
            let e = EventType::from_lexicon_type(&k.lexicon_type()).unwrap_err();
            assert_eq!(e.body().error, "UnsupportedEvent", "{}", k.action());
        }
    }
    for k in [
        "modEventPriorityScore",
        "modEventMuteReporter",
        "modEventUnmuteReporter",
        // Supported: not UnsupportedEvent.
        "modEventEmail",
        "modEventDivert",
    ] {
        assert!(EventType::from_action(k).is_some(), "{k}");
    }
    assert_eq!(
        EventType::from_lexicon_type("tools.ozone.moderation.defs#modEventDivert").unwrap(),
        EventType::Divert
    );
    for other in [
        "tools.ozone.moderation.defs#modEventDivert2",
        "modEventTakedown",
        "com.example.defs#modEventTakedown",
        "",
    ] {
        let e = EventType::from_lexicon_type(other).unwrap_err();
        assert_eq!(e.status().as_u16(), 400, "{other}");
        assert_eq!(e.body().error, "UnsupportedEvent", "{other}");
    }
}

#[test]
fn label_value_character_rule() {
    for bad in ["a b", "a,b", "a;b", "a'b", "a\"b"] {
        for negate in [false, true] {
            let e = with(EventType::Label, |e| {
                if negate {
                    e.negate_label_vals = vec![bad.into()];
                } else {
                    e.create_label_vals = vec!["ok".into(), bad.into()];
                }
            });
            let err = e.validate().unwrap_err();
            assert_eq!(err.body().error, "InvalidRequest", "{bad}");
        }
    }
    let ok = with(EventType::Label, |e| {
        e.create_label_vals = vec!["spam".into(), "!hide".into(), "rude-language".into()];
        e.negate_label_vals = vec!["porn".into()];
    });
    ok.validate().unwrap();
}

/// A duration past 1000 years is refused either side of zero, and so is a
/// tag no column holds.
#[test]
fn durations_and_tags_are_bounded() {
    for kind in [
        EventType::Label,
        EventType::Takedown,
        EventType::Mute,
        EventType::Tag,
        EventType::MuteReporter,
    ] {
        for (hours, ok) in [
            (MAX_DURATION_HOURS, true),
            (-MAX_DURATION_HOURS, true),
            (MAX_DURATION_HOURS + 1, false),
            (i32::MAX, false),
            (i32::MIN, false),
        ] {
            let e = with(kind, |e| e.duration_in_hours = Some(hours));
            assert_eq!(e.validate().is_ok(), ok, "{kind:?} {hours}");
        }
    }
    let end = t(0) + TimeDelta::hours(i64::from(MAX_DURATION_HOURS));
    assert!(!crate::model::labels::store::label_time(end).starts_with('+'));
    let tag = |t: String| with(EventType::Tag, |e| e.add_tags = vec![t]).validate();
    tag("x".repeat(MAX_TAG_BYTES)).unwrap();
    tag("x".repeat(MAX_TAG_BYTES + 1)).unwrap_err();
    tag("a\0".to_owned()).unwrap_err();
    with(EventType::Tag, |e| e.remove_tags = vec!["a\0".into()])
        .validate()
        .unwrap_err();
}

fn email(subject: Subject, f: impl FnOnce(&mut Event)) -> Event {
    let mut e = Event::new(EventType::Email, subject, MOD);
    e.email_subject_line = Some(String::new());
    f(&mut e);
    e
}

/// Each refusal is `400 InvalidRequest`
/// naming the field, never its value.
#[test]
fn email_shape_checks() {
    const SECRET: &str = "SECRET-TEXT-9f1";
    email(account(), |_| {}).validate().unwrap();
    // Without content any subject is accepted.
    email(post(), |_| {}).validate().unwrap();
    email(post(), |e| e.email_content = Some(String::new()))
        .validate()
        .unwrap();
    let cases: Vec<(Event, &str)> = vec![
        (Event::new(EventType::Email, account(), MOD), "subjectLine"),
        (
            email(account(), |e| {
                e.email_subject_line = Some(format!("{SECRET}{}", "x".repeat(2000)));
            }),
            "subjectLine",
        ),
        (
            email(account(), |e| {
                e.email_subject_line = Some(format!("{SECRET}\0"))
            }),
            "subjectLine",
        ),
        (
            email(account(), |e| {
                e.email_content = Some(format!("{SECRET}{}", "x".repeat(256 * 1024)));
            }),
            "content",
        ),
        (
            email(account(), |e| e.email_content = Some(format!("{SECRET}\0"))),
            "content",
        ),
        (
            email(post(), |e| e.email_content = Some(SECRET.into())),
            "repo subject",
        ),
        (
            email(account(), |e| e.strike_count = Some(1_000_001)),
            "strikeCount",
        ),
        (
            email(account(), |e| e.policies = vec!["p".into(); 6]),
            "policies",
        ),
    ];
    for (e, field) in cases {
        let err = e.validate().unwrap_err();
        assert_eq!(err.status().as_u16(), 400, "{field}");
        assert_eq!(err.body().error, "InvalidRequest", "{field}");
        let msg = err.body().message.clone().unwrap_or_default();
        assert!(msg.contains(field), "{field}: {msg}");
        assert!(!msg.contains(SECRET), "{field}: {msg}");
    }
    // Exactly at the bounds passes.
    email(account(), |e| {
        e.email_subject_line = Some("x".repeat(2000));
        e.email_content = Some("y".repeat(256 * 1024));
    })
    .validate()
    .unwrap();
}

/// An email folds only `updated_at`; a new row is
/// `none`; `appealed` and the review columns are untouched.
#[test]
fn email_fold_row() {
    let e = email(account(), |e| e.email_content = Some("hi".into()));
    let new = fold(None, &e, t(5));
    assert_eq!(new.review_state, ReviewState::None);
    assert_eq!(new.last_reviewed_by, None);
    assert_eq!(new.updated_at, t(5));
    for state in [
        ReviewState::Open,
        ReviewState::Escalated,
        ReviewState::Closed,
    ] {
        let before = row(state, Some(true));
        let after = fold(Some(&before), &e, t(9));
        assert_eq!(after.review_state, state);
        assert_eq!(after.appealed, Some(true));
        assert_eq!(after.takendown, before.takendown);
        assert_eq!(after.last_reviewed_by, before.last_reviewed_by);
        assert_eq!(after.updated_at, t(9));
        let mut expect = before.clone();
        expect.updated_at = t(9);
        assert_eq!(after, expect);
    }
}

/// `strikeCount > 0` is punitive, anything else
/// bookkeeping; what each needs on a tracked and an untracked account.
#[test]
fn email_scope_class() {
    use crate::model::scope::{Path, Requirement, emit_path, requirement};
    for (n, path) in [
        (Some(1), Path::Punitive),
        (Some(0), Path::Restorative),
        (Some(-1), Path::Restorative),
        (None, Path::Restorative),
    ] {
        let e = email(account(), |e| e.strike_count = n);
        assert_eq!(emit_path(&e), path, "{n:?}");
    }
    let punitive = emit_path(&email(account(), |e| e.strike_count = Some(2)));
    assert_eq!(requirement(punitive, true), Requirement::Membership);
    assert_eq!(requirement(punitive, false), Requirement::InScope);
    let plain = emit_path(&email(account(), |_| {}));
    assert_eq!(requirement(plain, true), Requirement::ModerableOnly);
    assert_eq!(requirement(plain, false), Requirement::InScope);
}

#[test]
fn a_mute_needs_a_duration() {
    assert_eq!(
        ev(EventType::Mute).validate().unwrap_err().body().error,
        "InvalidRequest"
    );
    with(EventType::Mute, |e| e.duration_in_hours = Some(24))
        .validate()
        .unwrap();
}

// ---------------------------------------------------------------------------
// The fold table, one test per row
// ---------------------------------------------------------------------------

#[test]
fn fold_report() {
    let e = with(EventType::Report, |e| e.report_type = Some(SPAM.into()));
    let s = fold(None, &e, t(1));
    assert_eq!(s.review_state, ReviewState::Open);
    assert_eq!(s.last_reported_at, Some(t(1)));
    assert_eq!(s.appealed, None);
    assert_eq!(s.last_reviewed_at, None);
    for (before, after) in [
        (ReviewState::None, ReviewState::Open),
        (ReviewState::Open, ReviewState::Open),
        (ReviewState::Closed, ReviewState::Open),
        (ReviewState::Escalated, ReviewState::Escalated),
    ] {
        let s = fold(Some(&row(before, None)), &e, t(2));
        assert_eq!(s.review_state, after, "{before:?}");
        assert_eq!(s.last_reported_at, Some(t(2)));
    }
}

#[test]
fn fold_appeal_report() {
    let e = with(EventType::Report, |e| e.report_type = Some(APPEAL.into()));
    assert!(e.is_appeal());
    let legacy = with(EventType::Report, |e| {
        e.report_type = Some("com.atproto.moderation.defs#reasonAppeal".into());
    });
    assert!(legacy.is_appeal());
    for current in [None, Some(row(ReviewState::Closed, Some(false)))] {
        let s = fold(current.as_ref(), &e, t(3));
        assert_eq!(s.review_state, ReviewState::Escalated);
        assert_eq!(s.appealed, Some(true));
        assert_eq!(s.last_appealed_at, Some(t(3)));
        assert_eq!(
            s.last_reported_at, None,
            "the table sets no last_reported_at"
        );
    }
}

#[test]
fn fold_acknowledge() {
    let e = ev(EventType::Acknowledge);
    let s = fold(Some(&row(ReviewState::Escalated, Some(true))), &e, t(4));
    assert_eq!(s.review_state, ReviewState::Closed);
    assert_eq!(s.last_reviewed_by.as_deref(), Some(MOD));
    assert_eq!(s.last_reviewed_at, Some(t(4)));
    // Divergence from Ozone: acknowledge answers a pending appeal.
    assert_eq!(s.appealed, Some(false));
    // true-only: null and false are left as they are.
    for a in [None, Some(false)] {
        assert_eq!(fold(Some(&row(ReviewState::Open, a)), &e, t(4)).appealed, a);
    }
    assert_eq!(fold(None, &e, t(4)).review_state, ReviewState::Closed);
}

#[test]
fn fold_escalate() {
    let e = ev(EventType::Escalate);
    for current in [None, Some(row(ReviewState::Closed, Some(true)))] {
        let s = fold(current.as_ref(), &e, t(5));
        assert_eq!(s.review_state, ReviewState::Escalated);
        assert_eq!(s.last_reviewed_at, Some(t(5)));
        // Escalate does not answer an appeal.
        assert_eq!(s.appealed, current.and_then(|c| c.appealed));
    }
}

#[test]
fn fold_takedown() {
    let timed = with(EventType::Takedown, |e| e.duration_in_hours = Some(48));
    let s = fold(Some(&row(ReviewState::Escalated, Some(true))), &timed, t(6));
    assert_eq!(s.review_state, ReviewState::Closed);
    assert!(s.takendown);
    assert_eq!(s.suspend_until, Some(t(6) + TimeDelta::hours(48)));
    assert_eq!(s.appealed, Some(false));
    assert_eq!(s.last_reviewed_by.as_deref(), Some(MOD));
    // Without a duration suspend_until is null, even if an earlier one was set.
    let mut before = row(ReviewState::Open, None);
    before.suspend_until = Some(t(100));
    let s = fold(Some(&before), &ev(EventType::Takedown), t(7));
    assert_eq!(s.suspend_until, None);
    assert_eq!(s.appealed, None);
}

/// `durationInHours` 0 (the stock UI's Permanent) is a
/// permanent takedown, never a zero-length suspension.
#[test]
fn fold_a_zero_duration_takedown_is_permanent() {
    for subject in [post(), account()] {
        let mut zero = Event::new(EventType::Takedown, subject, MOD);
        zero.duration_in_hours = Some(0);
        assert_eq!(zero.timed_hours(), None);
        let mut before = row(ReviewState::Open, None);
        before.suspend_until = Some(t(100));
        let s = fold(Some(&before), &zero, t(8));
        assert!(s.takendown);
        assert_eq!(s.suspend_until, None, "no suspend_until for 0");
    }
    let one = with(EventType::Takedown, |e| e.duration_in_hours = Some(1));
    assert_eq!(one.timed_hours(), Some(1));
    assert_eq!(
        fold(None, &one, t(8)).suspend_until,
        Some(t(8) + TimeDelta::hours(1))
    );
}

/// A reporter mute's 0 is permanent, stored as 0; one that gives no duration
/// is 24 hours, stored as 24; a negative one ends in the past.
#[test]
fn fold_a_reporter_mutes_duration() {
    let mute = |h| {
        let mut e = Event::new(EventType::MuteReporter, account(), MOD);
        e.duration_in_hours = h;
        let until = fold(None, &e, t(8)).mute_reporting_until.unwrap();
        (e.stored_hours(), until)
    };
    assert_eq!(mute(Some(0)), (Some(0), permanent_end()));
    assert!(is_permanent_end(permanent_end()));
    for (given, hours) in [(None, 24), (Some(6), 6), (Some(-1), -1)] {
        let (stored, until) = mute(given);
        assert_eq!(stored, Some(hours));
        assert_eq!(until, t(8) + TimeDelta::hours(i64::from(hours)));
        assert!(!is_permanent_end(until));
    }
    // The longest timed mute is still a timed one.
    let (_, longest) = mute(Some(MAX_DURATION_HOURS));
    assert!(!is_permanent_end(longest));
    // Only a reporter mute has the default.
    assert_eq!(ev(EventType::Takedown).stored_hours(), None);
}

/// The stored event keeps the 0 (permanent stays distinguishable from a
/// positive duration) with no `expires_at`; a positive one gets its end.
#[crate::testing::cairn_test]
async fn a_zero_duration_is_stored_as_permanent(pool: PgPool) {
    for (hours, did) in [
        (0, "did:plc:zerozaaaaaaaaaaaaaaaaaaa"),
        (6, "did:plc:sixzaaaaaaaaaaaaaaaaaaaa"),
    ] {
        let mut e = Event::new(EventType::Takedown, Subject::account(did).unwrap(), MOD);
        e.duration_in_hours = Some(hours);
        let mut tx = OrderedTx::begin(&pool).await.unwrap();
        let w = write_event(&mut tx, &e).await.unwrap();
        tx.commit().await.unwrap();
        let (stored, timed, suspend): (Option<i32>, bool, bool) = sqlx::query_as(
            "SELECT e.duration_in_hours,
                    e.expires_at IS NOT NULL AND e.expires_at = e.created_at + interval '6 hours',
                    s.suspend_until IS NOT NULL
             FROM moderation_event e
             JOIN moderation_subject_status s
               ON s.did = e.subject_did AND s.record_path = e.subject_record_path
             WHERE e.id = $1",
        )
        .bind(w.event_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(stored, Some(hours), "the stored event keeps {hours}");
        assert_eq!(timed, hours == 6, "expires_at for {hours}");
        assert_eq!(suspend, hours == 6, "suspend_until for {hours}");
    }
    let none: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM moderation_event WHERE duration_in_hours = 0 AND expires_at IS NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(none, 1);
}

#[test]
fn fold_reverse_takedown() {
    let mut before = row(ReviewState::Escalated, Some(true));
    before.takendown = true;
    before.suspend_until = Some(t(100));
    let s = fold(Some(&before), &ev(EventType::ReverseTakedown), t(8));
    assert_eq!(s.review_state, ReviewState::Closed);
    assert!(!s.takendown);
    assert_eq!(s.suspend_until, None);
    // Divergence from Ozone: reverseTakedown answers a pending appeal.
    assert_eq!(s.appealed, Some(false));
    assert_eq!(s.last_reviewed_at, Some(t(8)));
}

#[test]
fn fold_resolve_appeal() {
    let e = ev(EventType::ResolveAppeal);
    // New row: none, and appealed stays null (divergence: Ozone writes false).
    let s = fold(None, &e, t(9));
    assert_eq!(s.review_state, ReviewState::None);
    assert_eq!(s.appealed, None);
    // Existing: state kept, appealed true -> false, last_appealed_at untouched.
    let mut before = row(ReviewState::Escalated, Some(true));
    before.last_appealed_at = Some(t(1));
    let s = fold(Some(&before), &e, t(9));
    assert_eq!(s.review_state, ReviewState::Escalated);
    assert_eq!(s.appealed, Some(false));
    assert_eq!(s.last_appealed_at, Some(t(1)));
    assert_eq!(s.last_reviewed_at, None);
    // On a never-appealed or answered row it is a no-op on appealed.
    for a in [None, Some(false)] {
        assert_eq!(fold(Some(&row(ReviewState::Open, a)), &e, t(9)).appealed, a);
    }
}

#[test]
fn fold_mute_and_unmute() {
    let mute = with(EventType::Mute, |e| e.duration_in_hours = Some(3));
    let s = fold(None, &mute, t(10));
    assert_eq!(s.review_state, ReviewState::None);
    assert_eq!(s.mute_until, Some(t(10) + TimeDelta::hours(3)));
    assert_eq!(s.last_reviewed_at, Some(t(10)));
    let s2 = fold(Some(&row(ReviewState::Open, Some(true))), &mute, t(10));
    assert_eq!(s2.review_state, ReviewState::Open);
    assert_eq!(s2.appealed, Some(true), "a mute does not answer an appeal");

    let s = fold(Some(&s), &ev(EventType::Unmute), t(11));
    assert_eq!(s.mute_until, None);
    assert_eq!(s.review_state, ReviewState::None);
    assert_eq!(s.last_reviewed_at, Some(t(11)));
    assert_eq!(
        fold(None, &ev(EventType::Unmute), t(11)).review_state,
        ReviewState::None
    );
}

#[test]
fn fold_comment_sticky() {
    let sticky = with(EventType::Comment, |e| {
        e.comment = Some("keep an eye".into());
        e.sticky = true;
    });
    let s = fold(None, &sticky, t(12));
    assert_eq!(s.comment.as_deref(), Some("keep an eye"));
    assert_eq!(s.review_state, ReviewState::None);
    assert_eq!(s.last_reviewed_at, Some(t(12)));
    // A non-sticky comment never clears it.
    let plain = with(EventType::Comment, |e| e.comment = Some("other".into()));
    let s = fold(Some(&s), &plain, t(13));
    assert_eq!(s.comment.as_deref(), Some("keep an eye"));
    // A later sticky comment replaces it.
    let again = with(EventType::Comment, |e| {
        e.comment = Some("new".into());
        e.sticky = true;
    });
    assert_eq!(
        fold(Some(&s), &again, t(14)).comment.as_deref(),
        Some("new")
    );
}

#[test]
fn fold_tag() {
    let add = with(EventType::Tag, |e| {
        e.add_tags = vec!["a".into(), "b".into(), "a".into()];
    });
    let s = fold(None, &add, t(15));
    assert_eq!(s.tags, ["a", "b"]);
    assert_eq!(s.review_state, ReviewState::None);
    assert_eq!(s.last_reviewed_at, None);
    let mixed = with(EventType::Tag, |e| {
        e.add_tags = vec!["c".into(), "b".into()];
        e.remove_tags = vec!["a".into(), "c".into()];
    });
    // dedupe(current ++ add) - remove
    assert_eq!(fold(Some(&s), &mixed, t(16)).tags, ["b"]);
}

#[test]
fn fold_label() {
    let label = with(EventType::Label, |e| {
        e.create_label_vals = vec!["spam".into()]
    });
    let before = row(ReviewState::Escalated, Some(true));
    let s = fold(Some(&before), &label, t(17));
    assert_eq!(s.review_state, ReviewState::Escalated);
    assert_eq!(s.appealed, Some(true), "a label does not answer an appeal");
    assert_eq!(s.last_reviewed_at, None);
    assert_eq!(fold(None, &label, t(17)).review_state, ReviewState::None);
    // A negation does not answer it either.
    let neg = with(EventType::Label, |e| {
        e.negate_label_vals = vec!["spam".into()]
    });
    assert_eq!(fold(Some(&before), &neg, t(17)).appealed, Some(true));
}

// ---------------------------------------------------------------------------
// Post-rules
// ---------------------------------------------------------------------------

#[test]
fn escalated_is_sticky_until_a_closing_event() {
    let esc = row(ReviewState::Escalated, None);
    for kind in [
        EventType::Report,
        EventType::Escalate,
        EventType::ResolveAppeal,
        EventType::Mute,
        EventType::Unmute,
        EventType::Comment,
        EventType::Tag,
        EventType::Label,
    ] {
        let e = with(kind, |e| e.duration_in_hours = Some(1));
        assert_eq!(
            fold(Some(&esc), &e, t(1)).review_state,
            ReviewState::Escalated,
            "{kind:?}"
        );
    }
    for kind in [
        EventType::Acknowledge,
        EventType::Takedown,
        EventType::ReverseTakedown,
    ] {
        assert_eq!(
            fold(Some(&esc), &ev(kind), t(1)).review_state,
            ReviewState::Closed,
            "{kind:?}"
        );
    }
}

#[test]
fn an_existing_row_never_returns_to_none() {
    for state in [
        ReviewState::Open,
        ReviewState::Closed,
        ReviewState::Escalated,
    ] {
        for kind in EventType::ALL {
            let e = with(kind, |e| e.duration_in_hours = Some(1));
            assert_ne!(
                fold(Some(&row(state, None)), &e, t(1)).review_state,
                ReviewState::None,
                "{state:?} {kind:?}"
            );
        }
    }
}

#[test]
fn a_muted_subject_still_folds_reports() {
    let mut muted = row(ReviewState::Closed, None);
    muted.mute_until = Some(t(1000));
    let report = with(EventType::Report, |e| e.report_type = Some(SPAM.into()));
    let s = fold(Some(&muted), &report, t(2));
    assert_eq!(s.review_state, ReviewState::Open);
    assert_eq!(s.last_reported_at, Some(t(2)));
    assert_eq!(s.mute_until, Some(t(1000)));
}

#[test]
fn record_cid_keeps_the_first_and_blob_cids_only_a_non_empty_list() {
    let first = with(EventType::Label, |e| {
        e.subject_cid = Some("bafyfirst".into());
        e.blob_cids = vec!["bafkblob1".into()];
    });
    let s = fold(None, &first, t(1));
    assert_eq!(s.record_cid.as_deref(), Some("bafyfirst"));
    assert_eq!(s.blob_cids, ["bafkblob1"]);
    let later = with(EventType::Report, |e| {
        e.subject_cid = Some("bafysecond".into());
    });
    let s = fold(Some(&s), &later, t(2));
    assert_eq!(s.record_cid.as_deref(), Some("bafyfirst"));
    assert_eq!(s.blob_cids, ["bafkblob1"], "an empty list keeps it");
    let replace = with(EventType::Takedown, |e| {
        e.blob_cids = vec!["bafkblob2".into()]
    });
    assert_eq!(fold(Some(&s), &replace, t(3)).blob_cids, ["bafkblob2"]);
}

#[test]
fn created_at_is_kept_and_updated_at_is_the_event_time() {
    let s = fold(None, &ev(EventType::Comment), t(1));
    assert_eq!((s.created_at, s.updated_at), (t(1), t(1)));
    let s = fold(Some(&s), &ev(EventType::Escalate), t(5));
    assert_eq!((s.created_at, s.updated_at), (t(1), t(5)));
}

// ---------------------------------------------------------------------------
// The event write
// ---------------------------------------------------------------------------

async fn write(pool: &PgPool, e: &Event) -> Result<Written, EventError> {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    if let Some(uri) = e.subject.storage().uri {
        tx.lock_uri(&uri).await.unwrap();
    }
    let w = write_event(&mut tx, e).await?;
    tx.commit().await.unwrap();
    Ok(w)
}

fn refused(r: Result<Written, EventError>) -> String {
    match r {
        Err(EventError::Refused(x)) => {
            assert_eq!(x.status().as_u16(), 400);
            x.body().error.to_string()
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

async fn count(pool: &PgPool, table: &str) -> i64 {
    sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn stored(pool: &PgPool, s: &Subject) -> Option<Status> {
    let mut c = pool.acquire().await.unwrap();
    read_status(&mut c, crate::model::labeler::PRIMARY, s)
        .await
        .unwrap()
}

#[crate::testing::cairn_test]
async fn the_write_stores_event_fold_tracking_and_chain(pool: PgPool) {
    let report = with(EventType::Report, |e| {
        e.report_type = Some(SPAM.into());
        e.comment = Some("spammy".into());
        e.created_by = "did:plc:reporterzaaaaaaaaaaaaaaa".into();
    });
    let w1 = write(&pool, &report).await.unwrap();
    let w2 = write(
        &pool,
        &with(EventType::Takedown, |e| e.duration_in_hours = Some(24)),
    )
    .await
    .unwrap();
    assert!(w2.event_id > w1.event_id);

    // The stored row is exactly the fold's.
    let s = stored(&pool, &post()).await.unwrap();
    assert_eq!(s, w2.status);
    assert_eq!(s.review_state, ReviewState::Closed);
    assert!(s.takendown);
    assert_eq!(s.created_at, w1.created_at);
    assert_eq!(s.last_reported_at, Some(w1.created_at));

    let (action, uri, cid, report_type, by, created_at): (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
        DateTime<Utc>,
    ) = sqlx::query_as(
        "SELECT action, subject_uri, subject_cid, report_type, created_by, created_at
         FROM moderation_event WHERE id = $1",
    )
    .bind(w1.event_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(action, "modEventReport");
    assert_eq!(uri, post().storage().uri);
    assert_eq!(cid.as_deref(), Some("bafyreicid1"));
    assert_eq!(report_type.as_deref(), Some(SPAM));
    assert_eq!(by, "did:plc:reporterzaaaaaaaaaaaaaaa");
    assert_eq!(created_at, w1.created_at);

    let tracked: Vec<String> = sqlx::query_scalar("SELECT did FROM tracked_account")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(tracked, [DID]);
    let report = audit::verify(&pool).await.unwrap();
    assert!(report.is_clean() && report.rows == 2, "{report:?}");
}

#[crate::testing::cairn_test]
async fn an_event_clears_the_purge_marks(pool: PgPool) {
    sqlx::query(
        "INSERT INTO tracked_account (did, deleted_seen_at, deleted_confirmed_at, purging_at)
         VALUES ($1, clock_timestamp(), clock_timestamp(), clock_timestamp()),
                ('did:plc:otherzaaaaaaaaaaaaaaaaaa', NULL, NULL, clock_timestamp())",
    )
    .bind(DID)
    .execute(&pool)
    .await
    .unwrap();
    write(&pool, &ev(EventType::Comment)).await.unwrap();
    let marks: (
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
    ) = sqlx::query_as(
        "SELECT purging_at, purged_at, deleted_confirmed_at FROM tracked_account
             WHERE did = $1",
    )
    .bind(DID)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((marks.0, marks.1), (None, None));
    assert!(marks.2.is_some(), "only the purge marks are cleared");

    // purged_at alone is cleared too (the predicate names both).
    sqlx::query("UPDATE tracked_account SET purged_at = clock_timestamp() WHERE did = $1")
        .bind(DID)
        .execute(&pool)
        .await
        .unwrap();
    write(&pool, &Event::new(EventType::Comment, account(), MOD))
        .await
        .unwrap();
    let purged: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT purged_at FROM tracked_account WHERE did = $1")
            .bind(DID)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(purged, None);
    // Another DID's marks are untouched.
    let other: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT purging_at FROM tracked_account WHERE did = 'did:plc:otherzaaaaaaaaaaaaaaaaaa'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(other.is_some());
}

#[crate::testing::cairn_test]
async fn takedown_and_reverse_validity(pool: PgPool) {
    // Reverse on a subject with no row, then on a row not taken down.
    assert_eq!(
        refused(write(&pool, &ev(EventType::ReverseTakedown)).await),
        "InvalidRequest"
    );
    write(&pool, &ev(EventType::Comment)).await.unwrap();
    assert_eq!(
        refused(write(&pool, &ev(EventType::ReverseTakedown)).await),
        "InvalidRequest"
    );
    write(&pool, &ev(EventType::Takedown)).await.unwrap();
    let before = (
        count(&pool, "moderation_event").await,
        stored(&pool, &post()).await,
    );
    assert_eq!(
        refused(write(&pool, &ev(EventType::Takedown)).await),
        "InvalidRequest"
    );
    // Nothing written by the refusal.
    assert_eq!(
        (
            count(&pool, "moderation_event").await,
            stored(&pool, &post()).await
        ),
        before
    );
    assert_eq!(count(&pool, "inbox_notification").await, 1);
    write(&pool, &ev(EventType::ReverseTakedown)).await.unwrap();
    write(&pool, &ev(EventType::Takedown)).await.unwrap();
    assert!(audit::verify(&pool).await.unwrap().is_clean());
}

#[crate::testing::cairn_test]
async fn invalid_label_values_write_nothing(pool: PgPool) {
    let bad = with(EventType::Label, |e| {
        e.create_label_vals = vec!["a b".into()]
    });
    assert_eq!(refused(write(&pool, &bad).await), "InvalidRequest");
    for table in [
        "moderation_event",
        "moderation_subject_status",
        "tracked_account",
    ] {
        assert_eq!(count(&pool, table).await, 0, "{table}");
    }
}

/// Ozone's key, `(action, externalId, subjectDid)`: the same id on another
/// record or on the account of the same DID is a duplicate; another type
/// or another DID is not.
#[crate::testing::cairn_test]
async fn external_id_is_unique_per_type_and_did(pool: PgPool) {
    let tagged = |kind: EventType, subject: Subject| {
        let mut e = Event::new(kind, subject, MOD);
        e.external_id = Some("ext-1".into());
        e.add_tags = vec!["x".into()];
        e
    };
    let other_post = Subject::record(&format!("at://{DID}/app.bsky.feed.post/3kother")).unwrap();
    write(&pool, &tagged(EventType::Tag, post())).await.unwrap();
    for again in [post(), other_post, account()] {
        assert_eq!(
            refused(write(&pool, &tagged(EventType::Tag, again)).await),
            "DuplicateExternalId"
        );
    }
    write(&pool, &tagged(EventType::Comment, post()))
        .await
        .unwrap();
    write(
        &pool,
        &tagged(
            EventType::Tag,
            Subject::account("did:plc:someoneelsezaaaaaaaaaaaa").unwrap(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(count(&pool, "moderation_event").await, 3);
}

/// The notifications written since the last call, oldest first: `(reason,
/// section, target, source_key, created_at)`.
async fn notifications_after(
    pool: &PgPool,
    after: i64,
) -> Vec<(String, String, serde_json::Value, String, DateTime<Utc>)> {
    sqlx::query_as(
        "SELECT reason, section, target, source_key, created_at FROM inbox_notification
         WHERE id > $1 AND recipient_did = $2 ORDER BY id",
    )
    .bind(after)
    .bind(DID)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn last_notification(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT coalesce(max(id), 0) FROM inbox_notification")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The moderation-event producer's notifications,
/// one per event write, in the event's transaction at its time.
#[crate::testing::cairn_test]
async fn the_moderation_event_producer(pool: PgPool) {
    use serde_json::json;
    // (event, [(reason, section, target fields)]).
    let strong = json!({"$type": "com.atproto.repo.strongRef",
                        "uri": post().storage().uri.unwrap(), "cid": "bafyreicid1"});
    let repo = json!({"$type": "com.atproto.admin.defs#repoRef", "did": DID});
    let suspend = Event {
        duration_in_hours: Some(48),
        ..Event::new(EventType::Takedown, account(), MOD)
    };
    let zero = Event {
        duration_in_hours: Some(0),
        ..Event::new(EventType::Takedown, account(), MOD)
    };
    let mute = Event {
        duration_in_hours: Some(1),
        ..Event::new(EventType::Mute, account(), MOD)
    };
    let record_mute = with(EventType::Mute, |e| e.duration_in_hours = Some(1));
    let label = with(EventType::Label, |e| {
        e.create_label_vals = vec!["spam".into()]
    });
    let negation = with(EventType::Label, |e| {
        e.negate_label_vals = vec!["spam".into()]
    });
    let mut report = ev(EventType::Report);
    report.report_type = Some(SPAM.into());
    let cases: Vec<(Event, Vec<(&str, &str, serde_json::Value)>)> = vec![
        (ev(EventType::Comment), vec![]),
        (ev(EventType::Acknowledge), vec![]),
        (ev(EventType::Escalate), vec![]),
        (
            with(EventType::Tag, |e| e.add_tags = vec!["t".into()]),
            vec![],
        ),
        (record_mute, vec![]),
        (ev(EventType::ResolveAppeal), vec![]),
        (report, vec![]),
        (
            label,
            vec![(
                "actionTaken",
                "subjects",
                json!({"subject": strong, "actionType": "labelApplied"}),
            )],
        ),
        (
            negation,
            vec![(
                "actionReversed",
                "subjects",
                json!({"subject": strong, "actionType": "labelRemoved"}),
            )],
        ),
        (
            ev(EventType::Takedown),
            vec![(
                "actionTaken",
                "subjects",
                json!({"subject": strong, "actionType": "contentRemoved"}),
            )],
        ),
        (
            ev(EventType::ReverseTakedown),
            vec![(
                "actionReversed",
                "subjects",
                json!({"subject": strong, "actionType": "contentRestored"}),
            )],
        ),
        (
            suspend,
            vec![
                (
                    "actionTaken",
                    "subjects",
                    json!({"subject": repo, "actionType": "accountSuspended"}),
                ),
                (
                    "standingChanged",
                    "accountStatus",
                    json!({"standing": "atRisk", "previousStanding": "good"}),
                ),
            ],
        ),
        (
            Event::new(EventType::ReverseTakedown, account(), MOD),
            vec![
                (
                    "actionReversed",
                    "subjects",
                    json!({"subject": repo, "actionType": "accountRestored"}),
                ),
                (
                    "standingChanged",
                    "accountStatus",
                    json!({"standing": "good", "previousStanding": "atRisk"}),
                ),
            ],
        ),
        (
            mute,
            vec![(
                "standingChanged",
                "accountStatus",
                json!({"standing": "warning", "previousStanding": "good"}),
            )],
        ),
        (
            Event::new(EventType::Unmute, account(), MOD),
            vec![(
                "standingChanged",
                "accountStatus",
                json!({"standing": "good", "previousStanding": "warning"}),
            )],
        ),
        (
            zero,
            vec![
                (
                    "actionTaken",
                    "subjects",
                    json!({"subject": repo, "actionType": "accountTakedown"}),
                ),
                (
                    "standingChanged",
                    "accountStatus",
                    json!({"standing": "atRisk", "previousStanding": "good"}),
                ),
            ],
        ),
    ];
    for (i, (e, want)) in cases.into_iter().enumerate() {
        let after = last_notification(&pool).await;
        let w = write(&pool, &e).await.unwrap();
        let got = notifications_after(&pool, after).await;
        assert_eq!(got.len(), want.len(), "case {i} {:?}: {got:?}", e.kind);
        assert_eq!(w.notified, !want.is_empty(), "case {i}");
        for (g, (reason, section, fields)) in got.iter().zip(&want) {
            assert_eq!(
                (g.0.as_str(), g.1.as_str()),
                (*reason, *section),
                "case {i}"
            );
            assert_eq!(g.4, w.created_at, "case {i}: the event's time");
            let (ty, key) = if *reason == "standingChanged" {
                ("tools.ozone.inbox.defs#standingRef", "standing")
            } else {
                assert_eq!(g.2["actionId"], w.event_id, "case {i}");
                ("tools.ozone.inbox.defs#subjectRef", "action")
            };
            assert_eq!(g.2["$type"], ty, "case {i}");
            assert_eq!(g.3, format!("moderation-event:{}:{key}", w.event_id));
            for (k, v) in fields.as_object().unwrap() {
                assert_eq!(&g.2[k], v, "case {i} {k}");
            }
        }
    }
    // Replaying a written event id writes nothing new (source_key).
    let total = count(&pool, "inbox_notification").await;
    let id: i64 = sqlx::query_scalar("SELECT max(id) FROM moderation_event")
        .fetch_one(&pool)
        .await
        .unwrap();
    let mut c = pool.acquire().await.unwrap();
    let again = crate::model::inbox::producer::after_event(
        &mut c,
        &Event::new(EventType::Takedown, account(), MOD),
        id,
        t(0),
        Some(crate::model::inbox::standing::Standing::Good),
        None,
    )
    .await
    .unwrap();
    assert_eq!(again, 0);
    assert_eq!(count(&pool, "inbox_notification").await, total);
}

/// An injected notification failure rolls back the
/// event, its fold, the tracked row and the chain.
#[crate::testing::cairn_test]
async fn a_failed_notification_fails_the_event(pool: PgPool) {
    let did = "did:plc:failnotifyzaaaaaaaaaaaaa";
    crate::model::inbox::store::fail_for(did);
    let e = Event::new(EventType::Takedown, Subject::account(did).unwrap(), MOD);
    let err = write(&pool, &e).await.unwrap_err();
    assert!(matches!(err, EventError::Tx(_)), "{err:?}");
    for t in [
        "moderation_event",
        "moderation_subject_status",
        "tracked_account",
        "inbox_notification",
    ] {
        assert_eq!(count(&pool, t).await, 0, "{t}");
    }
    // A comment writes no notification, so it is not affected.
    let c = Event::new(EventType::Comment, Subject::account(did).unwrap(), MOD);
    write(&pool, &c).await.unwrap();
    assert!(audit::verify(&pool).await.unwrap().is_clean());
}

/// Fault injection: a failure at the last statement of the write (the
/// notification insert), or at the fold upsert, leaves no row of the
/// transaction behind and the audit chain untouched.
#[crate::testing::cairn_test]
async fn the_whole_write_is_one_transaction(pool: PgPool) {
    write(&pool, &ev(EventType::Comment)).await.unwrap();
    let base = (
        count(&pool, "moderation_event").await,
        stored(&pool, &post()).await,
    );
    sqlx::query(
        "CREATE FUNCTION fail_insert() RETURNS trigger AS $$
         BEGIN RAISE EXCEPTION 'injected fault'; END $$ LANGUAGE plpgsql",
    )
    .execute(&pool)
    .await
    .unwrap();
    for (table, kind) in [
        ("inbox_notification", EventType::Takedown),
        ("moderation_subject_status", EventType::Escalate),
    ] {
        let trigger = format!(
            "CREATE TRIGGER fault BEFORE INSERT OR UPDATE ON {table}
             FOR EACH ROW EXECUTE FUNCTION fail_insert()"
        );
        sqlx::query(&trigger).execute(&pool).await.unwrap();

        // A new DID too, so the tracked_account insert is part of what must
        // roll back.
        let other = Subject::account("did:plc:freshzaaaaaaaaaaaaaaaaaa").unwrap();
        for e in [ev(kind), Event::new(kind, other, MOD)] {
            let err = write(&pool, &e).await.unwrap_err();
            assert!(matches!(err, EventError::Tx(_)), "{err:?}");
        }
        assert_eq!(
            (
                count(&pool, "moderation_event").await,
                stored(&pool, &post()).await
            ),
            base,
            "{table}"
        );
        assert_eq!(count(&pool, "inbox_notification").await, 0);
        let fresh: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM tracked_account WHERE did = 'did:plc:freshzaaaaaaaaaaaaaaaaaa'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(fresh, 0, "{table}");
        let report = audit::verify(&pool).await.unwrap();
        assert!(report.is_clean() && report.rows == 1, "{report:?}");
        sqlx::query(&format!("DROP TRIGGER fault ON {table}"))
            .execute(&pool)
            .await
            .unwrap();
    }
    // With the faults gone the same writes succeed.
    write(&pool, &ev(EventType::Takedown)).await.unwrap();
    assert_eq!(count(&pool, "inbox_notification").await, 1);
}

#[crate::testing::cairn_test]
async fn two_events_in_one_transaction_share_the_clock_and_steps(pool: PgPool) {
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    let a = write_event(&mut tx, &Event::new(EventType::Acknowledge, account(), MOD))
        .await
        .unwrap();
    let b = write_event(&mut tx, &ev(EventType::Acknowledge))
        .await
        .unwrap();
    assert_eq!(a.created_at, b.created_at);
    // Another DID's tracked_account row cannot be taken after the chain tip.
    let other = Event::new(
        EventType::Comment,
        Subject::account("did:plc:otherzaaaaaaaaaaaaaaaaaa").unwrap(),
        MOD,
    );
    assert!(matches!(
        write_event(&mut tx, &other).await,
        Err(EventError::Tx(_))
    ));
    drop(tx);
    assert_eq!(count(&pool, "moderation_event").await, 0);
}

// ---------------------------------------------------------------------------
// One clock
// ---------------------------------------------------------------------------

async fn db_clock(pool: &PgPool) -> DateTime<Utc> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The fold's "now" is the event's `created_at`, so the duration ends are
/// exact, and every time written is that one read.
async fn check_one_clock(pool: &PgPool) {
    let before = db_clock(pool).await;
    let td = write(
        pool,
        &with(EventType::Takedown, |e| e.duration_in_hours = Some(72)),
    )
    .await
    .unwrap();
    let mute = write(
        pool,
        &with(EventType::Mute, |e| e.duration_in_hours = Some(5)),
    )
    .await
    .unwrap();
    let after = db_clock(pool).await;
    assert!(before <= td.created_at && mute.created_at <= after);

    let s = stored(pool, &post()).await.unwrap();
    assert_eq!(
        s.suspend_until.unwrap() - td.created_at,
        TimeDelta::hours(72)
    );
    assert_eq!(s.mute_until.unwrap() - mute.created_at, TimeDelta::hours(5));
    assert_eq!(s.created_at, td.created_at);
    assert_eq!(s.updated_at, mute.created_at);
    assert_eq!(s.last_reviewed_at, Some(mute.created_at));

    let rows: Vec<(DateTime<Utc>, Option<DateTime<Utc>>)> =
        sqlx::query_as("SELECT created_at, expires_at FROM moderation_event ORDER BY id")
            .fetch_all(pool)
            .await
            .unwrap();
    assert_eq!(rows[0], (td.created_at, s.suspend_until));
    assert_eq!(rows[1], (mute.created_at, s.mute_until));
    let notified: DateTime<Utc> = sqlx::query_scalar(
        "SELECT created_at FROM inbox_notification WHERE source_key LIKE '%:action'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(notified, td.created_at);

    // Read-time mute expiry on the database clock: an unexpired mute reads
    // muted; one whose end is a moment past on the database clock does not.
    let mut c = pool.acquire().await.unwrap();
    assert!(muted_now(&mut c, 1, &post()).await.unwrap());
    sqlx::query(
        "UPDATE moderation_subject_status SET mute_until = clock_timestamp() - interval '1 second'",
    )
    .execute(pool)
    .await
    .unwrap();
    assert!(!muted_now(&mut c, 1, &post()).await.unwrap());
    sqlx::query(
        "UPDATE moderation_subject_status SET mute_until = clock_timestamp() + interval '2 minutes'",
    )
    .execute(pool)
    .await
    .unwrap();
    assert!(muted_now(&mut c, 1, &post()).await.unwrap());
}

#[crate::testing::cairn_test]
async fn the_fold_uses_the_event_clock(pool: PgPool) {
    check_one_clock(&pool).await;
}

#[crate::testing::cairn_test]
async fn an_event_waiting_on_the_chain_tip_is_stamped_after_that_commit(pool: PgPool) {
    let mut t1 = OrderedTx::begin(&pool).await.unwrap();
    t1.lock_uri(&post().storage().uri.unwrap()).await.unwrap();
    write_event(&mut t1, &ev(EventType::Comment)).await.unwrap();

    let pool2 = pool.clone();
    // Another DID and URI, so the only lock T2 waits on is the chain tip.
    let other = Subject::record("at://did:plc:secondzaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3kother")
        .unwrap();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<DateTime<Utc>>();
    let t2 = tokio::spawn(async move {
        let mut t2 = OrderedTx::begin(&pool2).await.unwrap();
        t2.lock_uri(&other.storage().uri.unwrap()).await.unwrap();
        let before = db_clock(&pool2).await;
        started_tx.send(before).unwrap();
        let w = write_event(&mut t2, &{
            let mut e = Event::new(EventType::Takedown, other, MOD);
            e.duration_in_hours = Some(1);
            e
        })
        .await
        .unwrap();
        t2.commit().await.unwrap();
        w
    });
    let started = started_rx.await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let t1_end: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(t1.conn())
        .await
        .unwrap();
    t1.commit().await.unwrap();
    let w2 = t2.await.unwrap();
    assert!(started < t1_end);
    assert!(
        w2.created_at > t1_end,
        "{} waited behind the commit at {}",
        w2.created_at,
        t1_end
    );
    assert_eq!(
        w2.status.suspend_until,
        Some(w2.created_at + TimeDelta::hours(1))
    );
}

/// The same checks with the application host's clock
/// 5 minutes ahead of the database server's, then 5 minutes behind.
#[crate::testing::cairn_test]
async fn one_clock_on_a_skewed_host(pool: PgPool) {
    let url = crate::testing::db_url(&pool).await;
    for offset in skew::SKEWS {
        sqlx::query("TRUNCATE moderation_event, moderation_subject_status, inbox_notification, tracked_account CASCADE")
            .execute(&pool)
            .await
            .unwrap();
        skew::run_skewed("model::events::tests::skewed_child", offset, &url);
    }
}

#[tokio::test]
#[ignore = "run by one_clock_on_a_skewed_host in a child process"]
async fn skewed_child() {
    let Some((url, offset)) = skew::child_env() else {
        return;
    };
    let pool = crate::db::connect(&url).await.unwrap();
    skew::assert_skewed(&pool, offset).await;
    let before = db_clock(&pool).await;
    check_one_clock(&pool).await;
    let after = db_clock(&pool).await;
    let created: Vec<DateTime<Utc>> = sqlx::query_scalar("SELECT created_at FROM moderation_event")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(created.len(), 2);
    for c in created {
        skew::assert_db_time(c, before, after);
    }
    skew::ok();
}

// ---------------------------------------------------------------------------
// Chat subjects
// ---------------------------------------------------------------------------

fn convo(c: &str) -> Subject {
    Subject::convo(DID, c).unwrap()
}

/// `(convo_id, tags, review_state)` of every status row of [`DID`].
async fn statuses(pool: &PgPool) -> Vec<(String, Vec<String>, String)> {
    sqlx::query_as(
        "SELECT convo_id, tags, review_state FROM moderation_subject_status
         WHERE did = $1 ORDER BY convo_id",
    )
    .bind(DID)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// A conversation's event folds into the conversation's own status row,
/// never the account's, and is stored as a `convo` event with its id.
#[crate::testing::cairn_test]
async fn a_conversation_event_folds_into_its_own_status(pool: PgPool) {
    crate::testing::labelers::contract_uniqueness(&pool).await;
    let mut acct = Event::new(EventType::Tag, account(), MOD);
    acct.add_tags = vec!["a".into()];
    write(&pool, &acct).await.unwrap();
    let mut chat = Event::new(EventType::Tag, convo("c1"), MOD);
    chat.add_tags = vec!["c".into()];
    let w = write(&pool, &chat).await.unwrap();
    assert_eq!(w.status.key, convo("c1").status_key());
    assert_eq!(
        statuses(&pool).await,
        [
            ("".into(), vec!["a".into()], "none".into()),
            ("c1".into(), vec!["c".into()], "none".into()),
        ]
    );
    let (ty, path, convo_id, uri): (String, String, Option<String>, Option<String>) =
        sqlx::query_as(
            "SELECT subject_type, subject_record_path, subject_convo_id, subject_uri
             FROM moderation_event WHERE id = $1",
        )
        .bind(w.event_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        (ty.as_str(), path.as_str(), convo_id.as_deref(), uri),
        ("convo", "", Some("c1"), None)
    );
    // A message event folds into the message's status.
    let m = Subject::message(DID, "c1", "m1").unwrap();
    let w = write(&pool, &Event::new(EventType::Comment, m.clone(), MOD))
        .await
        .unwrap();
    assert_eq!(w.status.key, m.status_key());
}

/// A conversation's expiring tag expires off the conversation's status,
/// and the account's own tag of the same name stays.
#[crate::testing::cairn_test]
async fn a_conversation_tag_expires_off_the_conversation(pool: PgPool) {
    crate::testing::labelers::contract_uniqueness(&pool).await;
    let mut acct = Event::new(EventType::Tag, account(), MOD);
    acct.add_tags = vec!["t".into()];
    write(&pool, &acct).await.unwrap();
    let mut chat = Event::new(EventType::Tag, convo("c1"), MOD);
    chat.add_tags = vec!["t".into()];
    chat.duration_in_hours = Some(1);
    write(&pool, &chat).await.unwrap();
    let stored: Vec<String> = sqlx::query_scalar("SELECT convo_id FROM expiring_tag")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(stored, ["c1"]);
    sqlx::query("UPDATE expiring_tag SET expires_at = clock_timestamp() - interval '1 minute'")
        .execute(&pool)
        .await
        .unwrap();
    let (groups, _) = crate::model::expiring_tags::due_groups(&pool, None)
        .await
        .unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].key, convo("c1").status_key());
    let id = crate::model::expiring_tags::expire_group(&pool, &groups[0])
        .await
        .unwrap();
    assert!(id.is_some());
    let rows = statuses(&pool).await;
    assert_eq!(rows[0], ("".into(), vec!["t".into()], "none".into()));
    assert_eq!(rows[1].0, "c1");
    assert!(rows[1].1.is_empty(), "{rows:?}");
}

/// A message's expiring tag expires off the message's status (its rows are
/// kept by the message's key, not dropped as an unknown record).
#[crate::testing::cairn_test]
async fn a_message_tag_expires_off_the_message(pool: PgPool) {
    crate::testing::labelers::contract_uniqueness(&pool).await;
    let m = Subject::message(DID, "c1", "m1").unwrap();
    let mut tag = Event::new(EventType::Tag, m.clone(), MOD);
    tag.add_tags = vec!["t".into()];
    tag.duration_in_hours = Some(1);
    write(&pool, &tag).await.unwrap();
    sqlx::query("UPDATE expiring_tag SET expires_at = clock_timestamp() - interval '1 minute'")
        .execute(&pool)
        .await
        .unwrap();
    let (groups, _) = crate::model::expiring_tags::due_groups(&pool, None)
        .await
        .unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].key, m.status_key());
    assert!(
        crate::model::expiring_tags::expire_group(&pool, &groups[0])
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(stored(&pool, &m).await.unwrap().tags, Vec::<String>::new());
    assert_eq!(count(&pool, "expiring_tag").await, 0);
}

/// The acknowledge cascade takes the DID's conversation statuses too.
#[crate::testing::cairn_test]
async fn the_cascade_acknowledges_a_conversation(pool: PgPool) {
    crate::testing::labelers::contract_uniqueness(&pool).await;
    let mut report = Event::new(
        EventType::Report,
        convo("c1"),
        "did:plc:reporterzaaaaaaaaaaaaaaa",
    );
    report.report_type = Some(SPAM.into());
    write(&pool, &report).await.unwrap();
    assert_eq!(statuses(&pool).await[0].2, "open");
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    let mut trigger = Event::new(EventType::Acknowledge, account(), MOD);
    trigger.acknowledge_account_subjects = true;
    let w = write_event(&mut tx, &trigger).await.unwrap();
    let done = appeal::acknowledge_account_subjects(&mut tx, &trigger, w.event_id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].status.key, convo("c1").status_key());
    let rows = statuses(&pool).await;
    assert_eq!(rows[1].0, "c1");
    assert_eq!(rows[1].2, "closed");
}
