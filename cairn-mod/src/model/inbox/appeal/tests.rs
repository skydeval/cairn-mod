use chrono::{TimeDelta, TimeZone};
use serde_json::json;
use sqlx::PgPool;

use super::*;
use crate::db::OrderedTx;
use crate::model::events::{Event, EventType, write_event};
use crate::model::subject::Subject;

const AUTHOR: &str = "did:plc:appealauthorzaaaaaaaaaaa";
const PATH: &str = "app.bsky.feed.post/1";
const LEGACY: &str = "com.atproto.moderation.defs#reasonAppeal";

fn post() -> Subject {
    Subject::record(&format!("at://{AUTHOR}/{PATH}")).unwrap()
}

async fn write(pool: &PgPool, ev: &Event) -> i64 {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    if let Some(u) = ev.subject.uri() {
        tx.lock_uri(&u).await.unwrap();
    }
    let w = write_event(&mut tx, ev).await.unwrap();
    tx.commit().await.unwrap();
    w.event_id
}

async fn label(pool: &PgPool, create: &[&str], negate: &[&str]) -> i64 {
    let mut ev = Event::new(EventType::Label, post(), "did:plc:modzaaaaaaaaaaaaaaaaaaaa");
    ev.create_label_vals = create.iter().map(|s| (*s).to_owned()).collect();
    ev.negate_label_vals = negate.iter().map(|s| (*s).to_owned()).collect();
    write(pool, &ev).await
}

/// An appeal report event and its ticket row, `status` as given.
async fn ticket_row(pool: &PgPool, token: &str, status: &str) -> (i64, i64) {
    let mut ev = Event::new(EventType::Report, post(), AUTHOR);
    ev.report_type = Some(token.to_owned());
    let event = write(pool, &ev).await;
    // As if answered: the flag is the tests' own to set.
    sqlx::query("UPDATE moderation_subject_status SET appealed = false WHERE did = $1")
        .bind(AUTHOR)
        .execute(pool)
        .await
        .unwrap();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO report (event_id, queue_id, is_muted, status, report_type, did, record_path,
                             reporter_did, created_at, updated_at, closed_at)
         VALUES ($1, -1, false, $2, $3, $4, $5, $4, clock_timestamp(), clock_timestamp(),
                 CASE WHEN $2 = 'closed' THEN clock_timestamp() END)
         RETURNING id",
    )
    .bind(event)
    .bind(status)
    .bind(token)
    .bind(AUTHOR)
    .bind(PATH)
    .fetch_one(pool)
    .await
    .unwrap();
    (id, event)
}

async fn close_activity(
    pool: &PgPool,
    report: i64,
    meta: serde_json::Value,
    at: DateTime<Utc>,
) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO report_activity (report_id, activity_type, previous_status, meta,
                                      is_automated, created_by, created_at)
         VALUES ($1, 'closeActivity', 'open', $2, false, 'did:plc:modzaaaaaaaaaaaaaaaaaaaa', $3) RETURNING id",
    )
    .bind(report)
    .bind(meta)
    .bind(at)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn now(pool: &PgPool) -> DateTime<Utc> {
    crate::xrpc::compat::db_now(pool).await.unwrap()
}

async fn state(pool: &PgPool) -> AppealState {
    let n = now(pool).await;
    let mut c = pool.acquire().await.unwrap();
    derive(
        &mut c,
        1,
        &crate::model::subject::StatusKey::new(AUTHOR, PATH, ""),
        6,
        n,
    )
    .await
    .unwrap()
}

/// 31 August + 6 months is the last day of February.
#[test]
fn the_month_end_clamp() {
    let t = Utc.with_ymd_and_hms(2026, 8, 31, 12, 30, 0).unwrap();
    assert_eq!(
        window_end(t, 6),
        Utc.with_ymd_and_hms(2027, 2, 28, 12, 30, 0).unwrap()
    );
    let leap = Utc.with_ymd_and_hms(2027, 8, 31, 0, 0, 0).unwrap();
    assert_eq!(
        window_end(leap, 6),
        Utc.with_ymd_and_hms(2028, 2, 29, 0, 0, 0).unwrap()
    );
    let mid = Utc.with_ymd_and_hms(2026, 1, 15, 0, 0, 0).unwrap();
    assert_eq!(
        window_end(mid, 120),
        Utc.with_ymd_and_hms(2036, 1, 15, 0, 0, 0).unwrap()
    );
}

#[test]
fn exhaustion() {
    let t = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
    let none = Eligibility::default();
    assert!(!none.exhausted(None), "no history, no action");
    assert!(!none.exhausted(Some(t)));
    let active = Eligibility {
        has_active: true,
        ..Eligibility::default()
    };
    assert!(active.exhausted(Some(t)));
    let unknown = Eligibility {
        unknown_closure: true,
        ..Eligibility::default()
    };
    assert!(unknown.exhausted(Some(t)));
    let closed = Eligibility {
        last_closed_at: Some(t),
        ..Eligibility::default()
    };
    assert!(closed.exhausted(None));
    assert!(
        closed.exhausted(Some(t)),
        "an action at the close is not newer"
    );
    assert!(!closed.exhausted(Some(t + TimeDelta::microseconds(1))));
}

/// No ticket, an appealable event: offered; no appealable event: none and
/// not offered; a label with only blank values is not appealable.
#[crate::testing::cairn_test]
async fn offered_with_an_open_window(pool: PgPool) {
    label(&pool, &[""], &[]).await;
    let s = state(&pool).await;
    assert_eq!((s.state(), s.available_actions()), ("none", vec![]));
    assert_eq!(s.appealable_until, None);
    let id = label(&pool, &["spam"], &[]).await;
    let s = state(&pool).await;
    assert_eq!((s.state(), s.available_actions()), ("none", vec!["appeal"]));
    let at: DateTime<Utc> =
        sqlx::query_scalar("SELECT created_at FROM moderation_event WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(s.appealable_until, Some(window_end(at, 6)));
}

/// The window on the database clock: a back-dated action reads `expired`.
#[crate::testing::cairn_test]
async fn an_old_action_is_expired(pool: PgPool) {
    let id = label(&pool, &["spam"], &[]).await;
    sqlx::query(
        "UPDATE moderation_event SET created_at = clock_timestamp() - interval '7 months'
         WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let s = state(&pool).await;
    assert_eq!((s.state(), s.available_actions()), ("expired", vec![]));
}

/// The ticket: an open one by id first; else the latest closed (null
/// `closed_at` first); the legacy token counts.
#[crate::testing::cairn_test]
async fn ticket_selection(pool: PgPool) {
    label(&pool, &["spam"], &[]).await;
    let (a, _) = ticket_row(&pool, LEGACY, "closed").await;
    let s = state(&pool).await;
    assert_eq!(s.ticket.as_ref().map(|t| t.id), Some(a), "legacy token");
    assert_eq!(s.state(), "resolved");
    let (b, _) = ticket_row(&pool, INBOX_APPEAL_REASON, "closed").await;
    assert_eq!(state(&pool).await.ticket.map(|t| t.id), Some(b));
    sqlx::query("UPDATE report SET closed_at = NULL WHERE id = $1")
        .bind(a)
        .execute(&pool)
        .await
        .unwrap();
    let s = state(&pool).await;
    assert_eq!(
        s.ticket.as_ref().map(|t| t.id),
        Some(a),
        "null closed_at first"
    );
    assert!(s.eligibility.unknown_closure);
    let (c, _) = ticket_row(&pool, INBOX_APPEAL_REASON, "queued").await;
    let (d, _) = ticket_row(&pool, LEGACY, "open").await;
    let s = state(&pool).await;
    assert_eq!(
        s.ticket.as_ref().map(|t| t.id),
        Some(d),
        "newest open by id"
    );
    assert_ne!(c, d);
    assert_eq!((s.state(), s.available_actions()), ("pending", vec![]));
}

/// A closed ticket while the flag is still set reads `resolved` and
/// offers nothing; a pending account appeal empties a record's actions.
#[crate::testing::cairn_test]
async fn ticket_and_flag_disagree(pool: PgPool) {
    label(&pool, &["spam"], &[]).await;
    let (t, _) = ticket_row(&pool, INBOX_APPEAL_REASON, "closed").await;
    let id = label(&pool, &["rude"], &[]).await;
    let s = state(&pool).await;
    assert_eq!(
        (s.state(), s.available_actions()),
        ("resolved", vec!["appeal"])
    );
    sqlx::query("UPDATE moderation_subject_status SET appealed = true WHERE record_path = $1")
        .bind(PATH)
        .execute(&pool)
        .await
        .unwrap();
    let s = state(&pool).await;
    assert_eq!((s.state(), s.available_actions()), ("resolved", vec![]));
    sqlx::query("UPDATE moderation_subject_status SET appealed = false WHERE record_path = $1")
        .bind(PATH)
        .execute(&pool)
        .await
        .unwrap();
    // The account's pending appeal blocks the record.
    let mut acct = Event::new(EventType::Report, Subject::account(AUTHOR).unwrap(), AUTHOR);
    acct.report_type = Some(INBOX_APPEAL_REASON.to_owned());
    write(&pool, &acct).await;
    let s = state(&pool).await;
    assert!(s.flag_pending);
    assert_eq!(s.available_actions(), Vec::<&str>::new());
    assert!(t > 0 && id > 0);
}

/// The closing activity is the highest-id close, whatever its time; the
/// outcome reads its meta.
#[crate::testing::cairn_test]
async fn the_closing_activity_and_its_outcome(pool: PgPool) {
    let applied = label(&pool, &["spam"], &[]).await;
    let account = Subject::account(AUTHOR).unwrap();
    let elsewhere = write(&pool, &Event::new(EventType::Takedown, account, AUTHOR)).await;
    let (t, ev) = ticket_row(&pool, INBOX_APPEAL_REASON, "closed").await;
    let negation = label(&pool, &[], &["spam"]).await;
    let relabel = label(&pool, &["rude"], &[]).await;
    sqlx::query("UPDATE report SET action_event_ids = $2 WHERE id = $1")
        .bind(t)
        .bind(vec![negation, relabel])
        .execute(&pool)
        .await
        .unwrap();
    let base = now(&pool).await;
    // A later-stamped close with a lower id loses to the higher-id one.
    close_activity(
        &pool,
        t,
        json!({"resolution": "noAction", "appealOutcome": "denied"}),
        base + TimeDelta::hours(1),
    )
    .await;
    close_activity(
        &pool,
        t,
        json!({"resolution": "linked", "actionEventId": negation}),
        base,
    )
    .await;
    let s = state(&pool).await;
    assert_eq!(
        s.resolution,
        Some(Resolution {
            outcome: Outcome::Approved,
            action: Some("labelRemoved"),
        })
    );
    // What it appealed is an event from before it, on its own subject.
    assert_eq!(s.appealed_action, None);
    for (first, want) in [(applied, Some("label")), (elsewhere, None)] {
        sqlx::query("UPDATE report SET action_event_ids = $2 WHERE id = $1")
            .bind(t)
            .bind(vec![first, negation, relabel])
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(state(&pool).await.appealed_action, want);
    }
    let mut c = pool.acquire().await.unwrap();
    let ticket = ticket(
        &mut c,
        1,
        &crate::model::subject::ReportKey::record(AUTHOR, PATH),
    )
    .await
    .unwrap()
    .unwrap();
    let out = |meta: serde_json::Value| {
        let pool = pool.clone();
        let ticket = ticket.clone();
        async move {
            let mut c = pool.acquire().await.unwrap();
            outcome_of(&mut c, &ticket, Some(&meta)).await.unwrap()
        }
    };
    assert_eq!(
        out(json!({"actionEventId": relabel})).await,
        Some(Outcome::Denied)
    );
    assert_eq!(
        out(json!({"appealOutcome": "denied"})).await,
        Some(Outcome::Denied)
    );
    // Not in action_event_ids, or not above the ticket's event: unknown.
    assert_eq!(out(json!({"actionEventId": applied})).await, None);
    assert_eq!(out(json!({"actionEventId": ev})).await, None);
    assert_eq!(out(json!({"resolution": "noAction"})).await, None);
    assert_eq!(out(json!({"actionEventId": "7"})).await, None);
}

/// An appeal somebody files on their own chat message says how it ended, and
/// nothing of the message's takedown: Ozone says that of accounts and records
/// only.
#[crate::testing::cairn_test]
async fn an_appeal_of_a_message_names_no_action(pool: PgPool) {
    let message = Subject::message(AUTHOR, "c1", "m1").unwrap();
    let account = Subject::account(AUTHOR).unwrap();
    for (subject, shown) in [(message, false), (account, true)] {
        let of = |kind| Event::new(kind, subject.clone(), "did:plc:modzaaaaaaaaaaaaaaaaaaaa");
        let down = write(&pool, &of(EventType::Takedown)).await;
        let mut appeal = of(EventType::Report);
        appeal.report_type = Some(INBOX_APPEAL_REASON.to_owned());
        let event_id = write(&pool, &appeal).await;
        let up = write(&pool, &of(EventType::ReverseTakedown)).await;
        let at = Utc::now();
        let t = Ticket {
            id: 1,
            event_id,
            status: "closed".to_owned(),
            created_at: at,
            updated_at: at,
            closed_at: Some(at),
            action_event_ids: Some(vec![down, up]),
        };
        let mut c = pool.acquire().await.unwrap();
        let appealed = appealed_action(&mut c, &t).await.unwrap();
        assert_eq!(appealed, shown.then_some("takedown"));
        let r = resolution_of(&mut c, &t, Some(&json!({"actionEventId": up})))
            .await
            .unwrap();
        assert_eq!(
            r,
            Some(Resolution {
                outcome: Outcome::Approved,
                action: shown.then_some("takedownReversed"),
            })
        );
    }
}
