//! Reports a scheduled takedown closes, from `scheduleAction` to the fire,
//! the cancel or the failure, and what their reporters see.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::tests::{PAST, sched, scheduler};
use super::*;
use crate::auth::roles::Role;
use crate::auth::service::tests::Issuer;
use crate::config::Mode;
use crate::intake::tests::{AUTHOR, scoped};
use crate::model::labels::sequencer::HOLD_KEY;
use crate::model::reports::ActivityType;
use crate::testing::fixtures::{
    EventFixture, ReportFixture, TestSubject, bulk_reports, open_reported_records,
};
use crate::testing::log_capture::{Statements, measured};
use crate::xrpc::inbox::tests::{activity, filed};
use crate::xrpc::scheduled::tests::{MODERATOR, OTHER, Route, body, count, route, schedule};
use crate::xrpc::scheduled::{CANCEL_SCHEDULED_ACTIONS, LIST_SCHEDULED_ACTIONS};
use crate::xrpc::tests::{Env, env};

const LATER: &str = "2099-01-01T00:00:00Z";
const REPORTER: &str = "did:plc:closurereporterzaaaaaaaa";
const SPAM: &str = "tools.ozone.report.defs#reasonMisleadingSpam";
const RUDE: &str = "tools.ozone.report.defs#reasonRude";
const LIST_REPORTS: &str = "tools.ozone.inbox.listReports";
const GET_REPORT: &str = "tools.ozone.inbox.getReport";
const REVIEW: &str = "This report was reopened for review. Check the account's current status and \
                      retry or reschedule if appropriate.";

async fn setup(pool: &PgPool) -> (Env, Route, Issuer) {
    let e = env(pool).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let r = route(e.state.clone(), pool, scoped(Mode::Community));
    (e, r, m)
}

/// A `scheduleAction` body with a `reportAction`.
fn closing(dids: &[&str], at: &str, ra: Value) -> Value {
    let mut b = body(dids, json!({}), json!({"executeAt": at}));
    b["reportAction"] = ra;
    b
}

/// Schedule `did`'s takedown at `at`, closing `ra`'s reports: the schedule's
/// id and its event's.
async fn close_with(r: &Route, m: &Issuer, did: &str, at: &str, ra: Value) -> (i64, i64) {
    let out = schedule(r, m, &closing(&[did], at, ra)).await.unwrap();
    assert_eq!(out.succeeded, [did], "{:?}", out.failed);
    sqlx::query_as(
        "SELECT id, report_event_id FROM scheduled_action WHERE did = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(did)
    .fetch_one(&r.intake.pool)
    .await
    .unwrap()
}

async fn on_account(pool: &PgPool, did: &str, status: &'static str, reason: &str) -> i64 {
    ReportFixture::new(&TestSubject::account(did))
        .status(status)
        .reason(reason)
        .insert(pool)
        .await
        .0
}

async fn cancel(e: &Env, m: &Issuer, did: &str, comment: Option<&str>) -> Value {
    let mut b = json!({"subjects": [did]});
    if let Some(c) = comment {
        b["comment"] = c.into();
    }
    let (s, v) = e.post(CANCEL_SCHEDULED_ACTIONS, &b, Some(m)).await;
    assert_eq!(s, 200, "{v}");
    v
}

#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
struct Rep {
    status: String,
    action_event_ids: Option<Vec<i64>>,
    closing_schedule_id: Option<i64>,
    closed_at: Option<DateTime<Utc>>,
    updated_at: DateTime<Utc>,
    action_note: Option<String>,
}

async fn rep(pool: &PgPool, id: i64) -> Rep {
    sqlx::query_as(
        "SELECT status, action_event_ids, closing_schedule_id, closed_at, updated_at, action_note
         FROM report WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[derive(Debug, sqlx::FromRow)]
struct Act {
    activity_type: String,
    internal_note: Option<String>,
    public_note: Option<String>,
    meta: Value,
    is_automated: bool,
    created_by: String,
}

async fn last(pool: &PgPool, id: i64) -> Act {
    sqlx::query_as(
        "SELECT activity_type, internal_note, public_note, meta, is_automated, created_by
         FROM report_activity WHERE report_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn closed(pool: &PgPool) -> Vec<i64> {
    sqlx::query_scalar("SELECT id FROM report WHERE status = 'closed' ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// The report notices, oldest first.
async fn notices(pool: &PgPool) -> Vec<(String, String, DateTime<Utc>)> {
    sqlx::query_as(
        "SELECT reason, source_key, created_at FROM inbox_notification
         WHERE source_key LIKE 'report-activity:%' ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn state(pool: &PgPool, id: i64) -> String {
    sqlx::query_scalar("SELECT status FROM scheduled_action WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Only the account's own open reports close, never an appeal, by either
/// token; an id also closes one under review. The closure is linked to the
/// scheduling event and the schedule, and the schedule serves the event.
#[crate::testing::cairn_test]
async fn scheduling_closes_account_reports_only(pool: PgPool) {
    let (e, r, m) = setup(&pool).await;
    let open = on_account(&pool, AUTHOR, "open", SPAM).await;
    let assigned = on_account(&pool, AUTHOR, "assigned", SPAM).await;
    let rude = on_account(&pool, OTHER, "open", RUDE).await;
    let spam = on_account(&pool, OTHER, "open", SPAM).await;
    let mut appeals = Vec::new();
    for reason in crate::model::events::APPEAL_REASONS {
        appeals.push(on_account(&pool, AUTHOR, "open", reason).await);
    }
    ReportFixture::new(&TestSubject::public_post(AUTHOR, "1"))
        .insert(&pool)
        .await;
    let all = json!({"all": true, "note": "soon"});
    let (id, event) = close_with(&r, &m, AUTHOR, LATER, all).await;
    assert_eq!(closed(&pool).await, [open]);
    let got = rep(&pool, open).await;
    assert_eq!(
        (got.action_event_ids, got.closing_schedule_id),
        (Some(vec![event]), Some(id))
    );
    assert_eq!(got.action_note.as_deref(), Some("soon"));
    assert_eq!(got.closed_at, Some(got.updated_at));
    let a = last(&pool, open).await;
    assert_eq!(a.activity_type, "closeActivity");
    assert_eq!(a.public_note.as_deref(), Some("soon"));
    assert_eq!((a.is_automated, a.created_by.as_str()), (false, MODERATOR));
    assert_eq!(
        a.meta,
        json!({"resolution": "linked", "actionEventId": event, "scheduledActionId": id})
    );
    let q = json!({"statuses": ["pending"]});
    let (_, v) = e.post(LIST_SCHEDULED_ACTIONS, &q, Some(&m)).await;
    assert_eq!(v["actions"][0]["eventData"]["reportEventId"], event, "{v}");

    close_with(&r, &m, OTHER, LATER, json!({"types": [RUDE]})).await;
    assert_eq!(closed(&pool).await, [open, rude], "not {spam}");
    cancel(&e, &m, AUTHOR, None).await;
    close_with(&r, &m, AUTHOR, LATER, json!({"ids": [assigned]})).await;
    assert_eq!(rep(&pool, assigned).await.status, "closed");
    assert_eq!(rep(&pool, open).await.status, "open");
    for a in appeals {
        assert_eq!(rep(&pool, a).await.status, "open");
    }
}

/// An `ids` error fails its own DID, with no code, and nothing of that DID
/// is written: another account's report, an appeal's, a post's.
#[crate::testing::cairn_test]
async fn an_ids_error_fails_that_did_alone(pool: PgPool) {
    let (_e, r, m) = setup(&pool).await;
    let mine = on_account(&pool, AUTHOR, "open", SPAM).await;
    let b = closing(&[OTHER, AUTHOR], LATER, json!({"ids": [mine]}));
    let out = schedule(&r, &m, &b).await.unwrap().to_json();
    assert_eq!(
        out,
        json!({"succeeded": [AUTHOR], "failed": [{"subject": OTHER, "error":
            "No matching reports found for the specified report IDs on this subject"}]})
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM scheduled_action").await,
        1
    );
    let appeal = on_account(
        &pool,
        OTHER,
        "open",
        crate::model::events::APPEAL_REASONS[0],
    )
    .await;
    let spam = on_account(&pool, OTHER, "open", SPAM).await;
    let (post, _) = ReportFixture::new(&TestSubject::public_post(OTHER, "1"))
        .insert(&pool)
        .await;
    let ids = json!({"ids": [spam, appeal, post]});
    let out = schedule(&r, &m, &closing(&[OTHER], LATER, ids))
        .await
        .unwrap();
    assert_eq!(
        out.failed[0].error,
        format!(
            "Report IDs {appeal}, {post} do not exist, are already closed, do not belong to this \
             subject, or are excluded from this action"
        )
    );
    assert_eq!(out.failed[0].error_code, None);
    assert_eq!(rep(&pool, spam).await.status, "open");
}

/// The refusals of the whole request, each with its text, nothing written.
#[crate::testing::cairn_test]
async fn the_requests_refusals(pool: PgPool) {
    let (_e, r, m) = setup(&pool).await;
    let id = on_account(&pool, AUTHOR, "open", SPAM).await;
    let events = count(&pool, "SELECT count(*) FROM moderation_event").await;
    let umbrae =
        format!("at://{AUTHOR}/space/tools.umbrae.post/3kg/{AUTHOR}/tools.umbrae.post/3kp");
    const ONLY: &str = "Scheduled report closure supports account reports only";
    let mut cases: Vec<(Value, String)> = [
        (json!({}), "reportAction must specify ids, types, or all"),
        (
            json!({"allOwned": true}),
            "reportAction must specify ids, types, or all",
        ),
        (json!({"all": true, "allOwned": true}), ONLY),
        (json!({"all": true, "subjects": []}), ONLY),
        (json!({"all": true, "subjectTypes": []}), ONLY),
        (
            json!({"all": true, "every": 1}),
            "reportAction is malformed: unknown field every",
        ),
        (json!({"all": 1}), "reportAction is malformed"),
        (
            json!({"all": true, "note": "a\u{0}"}),
            "reportAction.note must not contain U+0000",
        ),
    ]
    .into_iter()
    .map(|(ra, want)| (closing(&[AUTHOR], LATER, ra), want.to_owned()))
    .collect();
    let mut b = closing(&[AUTHOR], LATER, json!({"all": true}));
    b["reportActions"] = json!({});
    cases.push((b, "Input: unknown field reportActions".into()));
    for (b, want) in cases {
        let err = schedule(&r, &m, &b).await.unwrap_err();
        assert_eq!(err.status(), 400);
        assert_eq!(err.body().message.as_deref(), Some(&*want), "{b}");
    }
    let note = closing(&[AUTHOR], LATER, json!({"all": true, "note": umbrae}));
    let mut comment = closing(&[AUTHOR], LATER, json!({"all": true}));
    comment["action"]["comment"] = umbrae.into();
    // A build without Umbrae support knows of no Umbrae post.
    for b in [note, comment]
        .into_iter()
        .filter(|_| cfg!(feature = "umbrae"))
    {
        let err = schedule(&r, &m, &b).await.unwrap_err();
        assert_eq!(&*err.body().error, "UmbraePostUriInText");
    }
    assert_eq!(rep(&pool, id).await.status, "open");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM scheduled_action").await,
        0
    );
    let now = count(&pool, "SELECT count(*) FROM moderation_event").await;
    assert_eq!(now, events);
    // `$type` is allowed, and so is anything inside `action`.
    let mut b = closing(&[AUTHOR], LATER, json!({"all": true, "$type": "x"}));
    b["$type"] = "x".into();
    b["action"]["meta"] = json!({"any": 1});
    assert_eq!(schedule(&r, &m, &b).await.unwrap().succeeded, [AUTHOR]);
}

/// A cancel opens the reports again, by who cancelled, with the exact note
/// and the schedule's tool.
#[crate::testing::cairn_test]
async fn cancel_reopens(pool: PgPool) {
    let (e, r, m) = setup(&pool).await;
    let other = e
        .member("did:plc:cancellerzaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    let id = on_account(&pool, AUTHOR, "open", SPAM).await;
    for (comment, first) in [
        (Some("not yet"), "Scheduled takedown cancelled: not yet"),
        (None, "Scheduled takedown cancelled."),
        (Some(""), "Scheduled takedown cancelled."),
    ] {
        let mut b = closing(&[AUTHOR], LATER, json!({"ids": [id]}));
        b["modTool"] = json!({"name": "bot", "meta": {"run": 7}});
        assert_eq!(schedule(&r, &m, &b).await.unwrap().succeeded, [AUTHOR]);
        let (schedule, event): (i64, i64) = sqlx::query_as(
            "SELECT id, report_event_id FROM scheduled_action WHERE status = 'pending'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        cancel(&e, &other, AUTHOR, comment).await;
        assert_eq!(state(&pool, schedule).await, "cancelled");
        let got = rep(&pool, id).await;
        assert_eq!(
            (got.status.as_str(), got.closed_at, got.closing_schedule_id),
            ("open", None, None)
        );
        let a = last(&pool, id).await;
        assert_eq!(a.activity_type, "reopenActivity");
        assert_eq!(
            a.internal_note.unwrap(),
            format!("{first}\n{REVIEW}\nOriginal scheduling event: {event}.")
        );
        assert_eq!(a.public_note, None);
        assert_eq!(
            (a.is_automated, a.created_by.as_str()),
            (true, "did:plc:cancellerzaaaaaaaaaaaaaa")
        );
        assert_eq!(
            a.meta,
            json!({"run": 7, "source": "bot", "scheduledActionId": schedule,
                   "schedulingEventId": event})
        );
    }
}

/// A failed fire opens them again, by the schedule's creator, with the
/// reason on the schedule's row.
#[crate::testing::cairn_test]
async fn failure_reopens(pool: PgPool) {
    let (_e, r, m) = setup(&pool).await;
    let id = on_account(&pool, AUTHOR, "open", SPAM).await;
    let (schedule, event) = close_with(&r, &m, AUTHOR, PAST, json!({"all": true})).await;
    taken_down(&pool).await;
    let report = scheduler(&r).pass().await.unwrap();
    assert_eq!(report.failed, [(schedule, ALREADY_TAKEN_DOWN.to_owned())]);
    let got = rep(&pool, id).await;
    assert_eq!((got.status.as_str(), got.closed_at), ("open", None));
    let a = last(&pool, id).await;
    assert_eq!(
        a.internal_note.unwrap(),
        format!(
            "Scheduled takedown failed: {ALREADY_TAKEN_DOWN}\n{REVIEW}\n\
             Original scheduling event: {event}."
        )
    );
    assert_eq!((a.is_automated, a.created_by.as_str()), (true, MODERATOR));
    assert_eq!(
        a.meta,
        json!({"scheduledActionId": schedule, "schedulingEventId": event,
               "failureReason": ALREADY_TAKEN_DOWN})
    );
    assert_eq!(notices(&pool).await, [], "never looked resolved");
}

/// The account taken down by hand.
async fn taken_down(pool: &PgPool) {
    let ev = Event::new(
        EventType::Takedown,
        Subject::account(AUTHOR).unwrap(),
        MODERATOR,
    );
    crate::xrpc::inbox::tests::act(pool, &ev).await;
}

/// A cancel's comment may not name an Umbrae post: nothing is cancelled and
/// nothing opens.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn a_cancel_comment_with_an_umbrae_uri_is_refused(pool: PgPool) {
    let (e, r, m) = setup(&pool).await;
    let id = on_account(&pool, AUTHOR, "open", SPAM).await;
    let (schedule, _) = close_with(&r, &m, AUTHOR, LATER, json!({"all": true})).await;
    let uri = format!("at://{AUTHOR}/space/tools.umbrae.post/3kg/{AUTHOR}/tools.umbrae.post/3kp");
    for (comment, error) in [
        (uri.as_str(), "UmbraePostUriInText"),
        ("a\u{0}", "InvalidRequest"),
    ] {
        let b = json!({"subjects": [AUTHOR], "comment": comment});
        let (s, v) = e.post(CANCEL_SCHEDULED_ACTIONS, &b, Some(&m)).await;
        assert_eq!((s, v["error"].as_str()), (400, Some(error)));
        assert!(!v.to_string().contains("3kp"), "{v}");
    }
    assert_eq!(state(&pool, schedule).await, "pending");
    assert_eq!(rep(&pool, id).await.status, "closed");
}

/// A fire that only waits leaves the reports closed.
#[crate::testing::cairn_test]
async fn a_deferral_reopens_nothing(pool: PgPool) {
    let (_e, r, m) = setup(&pool).await;
    let id = on_account(&pool, AUTHOR, "open", SPAM).await;
    close_with(&r, &m, AUTHOR, PAST, json!({"all": true})).await;
    let before = rep(&pool, id).await;
    let hold = async |v: &'static str| {
        sqlx::query(
            "INSERT INTO service_state (key, value, updated_at)
             VALUES ($1, $2::jsonb, clock_timestamp())
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        )
        .bind(HOLD_KEY)
        .bind(v)
        .execute(&pool)
        .await
        .unwrap();
    };
    hold("true").await;
    let report = scheduler(&r).pass().await.unwrap();
    assert_eq!(report.deferred.len(), 1);
    assert_eq!(rep(&pool, id).await, before);
    hold("false").await;
    assert_eq!(scheduler(&r).pass().await.unwrap().fired.len(), 1);
}

/// A report someone reopened has left its schedule, closed again or not: the
/// cancel, the failure and the fire leave it alone.
#[crate::testing::cairn_test]
async fn a_hand_reopened_report_is_left_alone(pool: PgPool) {
    let (e, r, m) = setup(&pool).await;
    for end in ["cancel", "fire", "failure"] {
        let opened = on_account(&pool, AUTHOR, "open", SPAM).await;
        let again = on_account(&pool, AUTHOR, "open", SPAM).await;
        let ids = json!({"ids": [opened, again]});
        close_with(&r, &m, AUTHOR, PAST, ids).await;
        activity(&pool, opened, ActivityType::Reopen, None).await;
        activity(&pool, again, ActivityType::Reopen, None).await;
        activity(&pool, again, ActivityType::Close, None).await;
        let before = (rep(&pool, opened).await, rep(&pool, again).await);
        assert_eq!(before.0.closing_schedule_id, None);
        assert_eq!(before.1.closing_schedule_id, None);
        match end {
            "cancel" => {
                cancel(&e, &m, AUTHOR, None).await;
            }
            "fire" => assert_eq!(scheduler(&r).pass().await.unwrap().fired.len(), 1),
            _ => assert_eq!(scheduler(&r).pass().await.unwrap().failed.len(), 1),
        }
        let after = (rep(&pool, opened).await, rep(&pool, again).await);
        assert_eq!(after, before, "{end}");
    }
}

/// A cancel and a fire at once: one of them settles the schedule and its
/// report, whichever came first.
#[crate::testing::cairn_test]
async fn cancel_and_fire_race(pool: PgPool) {
    let (e, r, m) = setup(&pool).await;
    let id = on_account(&pool, AUTHOR, "open", SPAM).await;
    let (schedule, _) = close_with(&r, &m, AUTHOR, PAST, json!({"all": true})).await;
    let s = scheduler(&r);
    let (cancelled, fired) = tokio::join!(cancel(&e, &m, AUTHOR, None), s.pass());
    let cancelled = cancelled["succeeded"].as_array().unwrap().len();
    let fired = fired.unwrap().fired.len();
    assert_eq!(cancelled + fired, 1, "one of them");
    let want = if fired == 1 {
        ("executed", "closed")
    } else {
        ("cancelled", "open")
    };
    let got = (state(&pool, schedule).await, rep(&pool, id).await.status);
    assert_eq!((got.0.as_str(), got.1.as_str()), want);
}

/// A cancel and a failure mark at once: the report opens once.
#[crate::testing::cairn_test]
async fn cancel_and_failure_race(pool: PgPool) {
    let (e, r, m) = setup(&pool).await;
    let id = on_account(&pool, AUTHOR, "open", SPAM).await;
    let (schedule, _) = close_with(&r, &m, AUTHOR, PAST, json!({"all": true})).await;
    let (cancelled, marked) = tokio::join!(
        cancel(&e, &m, AUTHOR, None),
        scheduled::mark_failed(&pool, schedule, "why")
    );
    let cancelled = !cancelled["succeeded"].as_array().unwrap().is_empty();
    assert_ne!(cancelled, marked.unwrap());
    assert_eq!(rep(&pool, id).await.status, "open");
    let reopened = "SELECT count(*) FROM report_activity WHERE activity_type = 'reopenActivity'";
    assert_eq!(count(&pool, reopened).await, 1);
}

/// An error while reopening leaves the schedule pending and the report
/// closed; the mark stops a running purge and leaves a finished one.
#[crate::testing::cairn_test]
async fn the_failure_mark_is_atomic(pool: PgPool) {
    let (_e, r, m) = setup(&pool).await;
    let id = on_account(&pool, AUTHOR, "open", SPAM).await;
    let (schedule, _) = close_with(&r, &m, AUTHOR, PAST, json!({"all": true})).await;
    let before = rep(&pool, id).await;
    sqlx::query(
        "UPDATE tracked_account SET purging_at = clock_timestamp(), purged_at = clock_timestamp()",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "ALTER TABLE report_activity ADD CONSTRAINT no_reopen
         CHECK (activity_type <> 'reopenActivity')",
    )
    .execute(&pool)
    .await
    .unwrap();
    scheduled::mark_failed(&pool, schedule, "why")
        .await
        .unwrap_err();
    assert_eq!(state(&pool, schedule).await, "pending");
    assert_eq!(rep(&pool, id).await, before);
    sqlx::query("ALTER TABLE report_activity DROP CONSTRAINT no_reopen")
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        scheduled::mark_failed(&pool, schedule, "why")
            .await
            .unwrap()
    );
    assert_eq!(state(&pool, schedule).await, "failed");
    assert_eq!(rep(&pool, id).await.status, "open");
    let marks: (bool, bool) = sqlx::query_as(
        "SELECT purging_at IS NULL, purged_at IS NOT NULL FROM tracked_account WHERE did = $1",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(marks, (true, true));
}

/// The fire's email joins no report.
#[crate::testing::cairn_test]
async fn the_fires_email_links_nothing(pool: PgPool) {
    let (_e, mut r, m) = setup(&pool).await;
    r.mailer = Some(Arc::new(
        crate::communication::send::fake::FakeMailer::default(),
    ));
    let id = on_account(&pool, AUTHOR, "open", SPAM).await;
    let mut b = closing(&[AUTHOR], PAST, json!({"all": true}));
    b["action"]["emailSubject"] = "s".into();
    b["action"]["emailContent"] = "c".into();
    schedule(&r, &m, &b).await.unwrap();
    let fired = scheduler(&r).pass().await.unwrap().fired;
    let emails = "SELECT count(*) FROM moderation_event WHERE action = 'modEventEmail'";
    assert_eq!(count(&pool, emails).await, 1);
    let ids = rep(&pool, id).await.action_event_ids.unwrap();
    assert_eq!((ids.len(), ids[1]), (2, fired[0].1));
}

/// A schedule that was not asked to close reports, as every one from before,
/// touches none: not even one whose `meta` a caller made name it.
#[crate::testing::cairn_test]
async fn rows_from_before_0045_behave_as_before(pool: PgPool) {
    let (e, r, m) = setup(&pool).await;
    let hand = on_account(&pool, AUTHOR, "open", SPAM).await;
    for end in ["cancel", "failure", "fire"] {
        let id = sched(&r, AUTHOR, json!({}), json!({"executeAt": PAST})).await;
        let event = count(
            &pool,
            "SELECT max(id) FROM moderation_event WHERE action = 'scheduleTakedownEvent'",
        )
        .await;
        // An older row's activity could hold what a caller sent.
        let b = json!({"reportId": hand, "meta": {"scheduledActionId": id, "kept": 1},
                       "activity": {"$type": "tools.ozone.report.defs#closeActivity"}});
        let (s, v) = e
            .post("tools.ozone.report.createActivity", &b, Some(&m))
            .await;
        assert_eq!(s, 200, "{v}");
        let meta = last(&pool, hand).await.meta;
        assert_eq!(meta, json!({"kept": 1, "resolution": "noAction"}));
        sqlx::query(
            "UPDATE report_activity SET meta = meta || $1
             WHERE id = (SELECT max(id) FROM report_activity)",
        )
        .bind(json!({"scheduledActionId": id, "actionEventId": event}))
        .execute(&pool)
        .await
        .unwrap();
        let before = rep(&pool, hand).await;
        match end {
            "cancel" => {
                cancel(&e, &m, AUTHOR, None).await;
            }
            "failure" => assert!(scheduled::mark_failed(&pool, id, "why").await.unwrap()),
            _ => assert_eq!(scheduler(&r).pass().await.unwrap().fired.len(), 1),
        }
        assert_eq!(rep(&pool, hand).await, before, "{end}");
        activity(&pool, hand, ActivityType::Reopen, None).await;
    }
}

/// The reporter's view of report `id`: its status, then whether each filter
/// lists it, then the resolution.
async fn seen(e: &Env, who: &Issuer, id: i64) -> (String, bool, bool, Value) {
    let (_, g) = e.get(GET_REPORT, &format!("id={id}"), Some(who)).await;
    let listed = async |filter: &str| {
        let (_, v) = e
            .get(LIST_REPORTS, &format!("filter={filter}"), Some(who))
            .await;
        v["reports"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == id)
    };
    (
        g["report"]["status"].as_str().unwrap().to_owned(),
        listed("pending").await,
        listed("resolved").await,
        g["resolution"].clone(),
    )
}

/// A reporter's report stays pending until the takedown happens. Then it is
/// resolved by the takedown, at the takedown's time, with one notice; a
/// report read in between is unread again. The real fire does it.
#[crate::testing::cairn_test]
async fn pending_until_executed(pool: PgPool) {
    let (e, r, m) = setup(&pool).await;
    let who = e.issuer(REPORTER);
    let id = filed(&pool, &TestSubject::account(AUTHOR), REPORTER, SPAM, None).await;
    let (schedule, _) = close_with(&r, &m, AUTHOR, PAST, json!({"all": true})).await;
    let pending = ("pending".to_owned(), true, false, Value::Null);
    assert_eq!(seen(&e, &who, id).await, pending);
    assert_eq!(notices(&pool).await, []);
    let (_, v) = e.get(LIST_REPORTS, "", Some(&who)).await;
    assert!(v["reports"][0].get("lastActionTaken").is_none(), "{v}");
    let (s, _) = e
        .post(
            "tools.ozone.inbox.updateSeen",
            &json!({"sections": ["reports"]}),
            Some(&who),
        )
        .await;
    assert_eq!(s, 200);
    let (_, v) = e.get(LIST_REPORTS, "", Some(&who)).await;
    assert_eq!(v["reports"][0]["isRead"], true);
    // Executed with no event to show for it is pending too.
    let status = async |s: &str| {
        sqlx::query("UPDATE scheduled_action SET status = $2 WHERE id = $1")
            .bind(schedule)
            .bind(s)
            .execute(&pool)
            .await
            .unwrap();
    };
    status("executed").await;
    assert_eq!(seen(&e, &who, id).await, pending);
    status("pending").await;

    let before = rep(&pool, id).await;
    let (_, event) = scheduler(&r).pass().await.unwrap().fired[0];
    let after = rep(&pool, id).await;
    assert_eq!(after.closed_at, before.closed_at, "the scheduling's");
    assert!(after.updated_at > before.updated_at);
    assert_eq!(after.closing_schedule_id, Some(schedule));
    let ids = after.action_event_ids.unwrap();
    assert_eq!((ids.len(), ids[1]), (2, event));
    let taken: DateTime<Utc> =
        sqlx::query_scalar("SELECT created_at FROM moderation_event WHERE id = $1")
            .bind(event)
            .fetch_one(&pool)
            .await
            .unwrap();
    let (state, in_pending, in_resolved, res) = seen(&e, &who, id).await;
    assert_eq!(
        (state.as_str(), in_pending, in_resolved),
        ("resolved", false, true)
    );
    assert_eq!(res["outcome"], "actionTaken");
    assert_eq!(res["resolvedAt"], crate::xrpc::inbox::time::serve(taken));
    let (_, v) = e.get(LIST_REPORTS, "", Some(&who)).await;
    assert_eq!(v["reports"][0]["isRead"], false, "unread again");
    assert_eq!(v["reports"][0]["lastActionTaken"], res["actionTaken"]);
    // One notice, at the execution, by the closing activity's id.
    let closing: i64 = sqlx::query_scalar("SELECT max(id) FROM report_activity")
        .fetch_one(&pool)
        .await
        .unwrap();
    let key = format!("report-activity:{closing}:reportResolved");
    let one = ("reportResolved".to_owned(), key, after.updated_at);
    assert_eq!(notices(&pool).await, [one]);
    // Reopened by hand after it: as any report.
    activity(&pool, id, ActivityType::Reopen, None).await;
    assert_eq!(notices(&pool).await.len(), 2);
    assert_eq!(seen(&e, &who, id).await.0, "pending");
}

/// Cancelled or failed: the reporter never saw a decision, and hears of
/// none. The same when a moderator reopens it before the takedown; closing
/// it by hand then does tell them.
#[crate::testing::cairn_test]
async fn no_notice_when_undone(pool: PgPool) {
    let (e, r, m) = setup(&pool).await;
    let who = e.issuer(REPORTER);
    let id = filed(&pool, &TestSubject::account(AUTHOR), REPORTER, SPAM, None).await;
    for end in ["cancel", "failure", "hand"] {
        let (schedule, _) = close_with(&r, &m, AUTHOR, LATER, json!({"all": true})).await;
        match end {
            "cancel" => {
                cancel(&e, &m, AUTHOR, None).await;
            }
            "failure" => {
                scheduled::mark_failed(&pool, schedule, "why")
                    .await
                    .unwrap();
            }
            _ => activity(&pool, id, ActivityType::Reopen, None).await,
        }
        assert_eq!(rep(&pool, id).await.status, "open", "{end}");
        assert_eq!(notices(&pool).await, [], "{end}");
        assert_eq!(seen(&e, &who, id).await.0, "pending");
    }
    activity(&pool, id, ActivityType::Close, None).await;
    let got = notices(&pool).await;
    assert_eq!((got.len(), got[0].0.as_str()), (1, "reportResolved"));
    assert_eq!(seen(&e, &who, id).await.0, "resolved");
}

/// An imported schedule gets back the reports its closure is the latest of,
/// by the highest id, and a cancel then opens them.
#[crate::testing::cairn_test]
async fn an_imported_schedule_reopens_its_reports(pool: PgPool) {
    let (e, _r, m) = setup(&pool).await;
    sqlx::query("INSERT INTO tracked_account (did) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(AUTHOR)
        .execute(&pool)
        .await
        .unwrap();
    let acct = TestSubject::account(AUTHOR);
    let event = EventFixture::new("scheduleTakedownEvent", &acct)
        .insert(&pool)
        .await;
    let row = async |did: &str, status: &str| -> i64 {
        sqlx::query_scalar(
            "INSERT INTO scheduled_action (action, did, execute_at, created_by, created_at,
                                           updated_at, status, report_event_id)
             VALUES ('takedown', $1, '2099-01-01', $2, clock_timestamp(), clock_timestamp(), $3,
                     $4)
             RETURNING id",
        )
        .bind(did)
        .bind(MODERATOR)
        .bind(status)
        .bind(event)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let pending = row(AUTHOR, "pending").await;
    let cancelled = row(AUTHOR, "cancelled").await;
    let by = |schedule: i64| json!({"scheduledActionId": schedule, "actionEventId": event});
    // Each report's closes, oldest id first; the later ids can be older.
    let mut reports = Vec::new();
    for (closes, linked) in [
        (vec![by(pending)], true),
        (vec![by(pending), json!({"resolution": "noAction"})], false),
        (vec![json!({"resolution": "noAction"}), by(pending)], true),
        (vec![by(cancelled)], false),
        (
            vec![json!({"scheduledActionId": pending, "actionEventId": event + 1})],
            false,
        ),
    ] {
        let id = on_account(&pool, AUTHOR, "closed", SPAM).await;
        for (n, meta) in closes.iter().enumerate() {
            sqlx::query(
                "INSERT INTO report_activity (report_id, activity_type, meta, is_automated,
                                              created_by, created_at)
                 VALUES ($1, 'closeActivity', $2, false, $3,
                         clock_timestamp() - $4 * interval '1 hour')",
            )
            .bind(id)
            .bind(meta)
            .bind(MODERATOR)
            .bind(i32::try_from(n).unwrap())
            .execute(&pool)
            .await
            .unwrap();
        }
        reports.push((id, linked));
    }
    let mut tx = crate::db::OrderedTx::begin(&pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    let tip = crate::db::audit::Tip {
        next_seq: 1,
        prev_hash: crate::db::audit::GENESIS,
    };
    let mut out = crate::import::map::Out::write(&mut tx, 1, tip, 0);
    let n = crate::import::map::finish::scheduled_closures(&mut out)
        .await
        .unwrap();
    drop(out);
    tx.commit().await.unwrap();
    assert_eq!(n, 2);
    for (id, linked) in &reports {
        let got = rep(&pool, *id).await.closing_schedule_id;
        assert_eq!(got, linked.then_some(pending), "{id}");
    }
    cancel(&e, &m, AUTHOR, None).await;
    for (id, linked) in reports {
        assert_eq!(rep(&pool, id).await.status == "open", linked, "{id}");
    }
}

/// A real fire of an account with 5,000 open reports on as many records and
/// 5,000 of its own that the schedule closed. The report rows go in batches;
/// the log line has the times.
#[crate::testing::cairn_test]
async fn a_large_fire_links_and_closes_in_batches(pool: PgPool) {
    large_fire(&pool, true).await;
}

/// The same fire of a schedule that doesn't ask for the cascade.
#[crate::testing::cairn_test]
async fn a_large_fire_without_the_cascade(pool: PgPool) {
    large_fire(&pool, false).await;
}

async fn large_fire(pool: &PgPool, cascade: bool) {
    let (_e, r, m) = setup(pool).await;
    let own = bulk_reports(pool, AUTHOR, 5000, false).await;
    let log = Statements::default();
    let guard = log.install();
    let mut b = closing(&[AUTHOR], PAST, json!({"all": true}));
    b["action"]["acknowledgeAccountSubjects"] = cascade.into();
    let start = std::time::Instant::now();
    assert_eq!(schedule(&r, &m, &b).await.unwrap().succeeded, [AUTHOR]);
    let scheduling = start.elapsed();
    let posts = bulk_reports(pool, AUTHOR, 5000, true).await;
    open_reported_records(pool, AUTHOR).await;
    let s = scheduler(&r);
    let start = std::time::Instant::now();
    let fired = s.pass().await.unwrap().fired;
    let total = start.elapsed();
    drop(guard);
    let (statements, rows) = log.between("report_rows_started", "report_rows_written")[0];
    let subjects = log
        .between("account_subjects_started", "account_subjects_written")
        .first()
        .map_or_else(
            || "no cascade".to_owned(),
            |(n, took)| format!("subjects {n} statements {took:?}"),
        );
    measured(&format!(
        "fire, 5000 reports on 5000 open records and 5000 closed by the schedule: report rows \
         {statements} statements {rows:?}, {subjects}, total {total:?}; the scheduling \
         {scheduling:?}"
    ));
    assert_eq!(fired.len(), 1);
    assert!(statements <= 150, "{statements}");
    let linked: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM report WHERE status = 'closed'
         AND action_event_ids[array_upper(action_event_ids, 1)] = $1 ORDER BY id",
    )
    .bind(fired[0].1)
    .fetch_all(pool)
    .await
    .unwrap();
    let want = if cascade { [own, posts].concat() } else { own };
    assert_eq!(linked, want);
    assert_eq!(notices(pool).await.len(), want.len());
}
