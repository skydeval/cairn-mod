//! A manual account reversal: it takes its takedown's active strikes off
//! (said before submit), and with its box ticked cancels the account's
//! pending scheduled takedowns through `cancelScheduledActions`' path; the
//! label-only note shows only while the subject is taken down and names
//! `!suspend` on a suspension; the takedown form's duration is a choice of
//! days in hours, with an "or hours" input that wins.

use sqlx::PgPool;

use super::*;
use crate::db::OrderedTx;
use crate::model::events::{Event, EventType, write_event};
use crate::model::subject::Subject;
use crate::ui::strikes::{self as rules, CANCEL_SCHEDULED, CANCEL_WITH_REVERSAL};

async fn write(pool: &PgPool, ev: &Event) -> i64 {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    let w = write_event(&mut tx, ev).await.unwrap();
    tx.commit().await.unwrap();
    w.event_id
}

/// A 168-hour account suspension of `did` carrying `strikes`.
async fn suspension(pool: &PgPool, did: &str, strikes: Option<i32>) -> i64 {
    let mut ev = Event::new(
        EventType::Takedown,
        Subject::account(did).unwrap(),
        OTHER_MOD,
    );
    ev.duration_in_hours = Some(168);
    ev.strike_count = strikes;
    write(pool, &ev).await
}

async fn pending_row(pool: &PgPool, did: &str) {
    sqlx::query("INSERT INTO tracked_account (did) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(did)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO scheduled_action
             (action, event_data, did, execute_at, created_by, created_at, updated_at, status)
         VALUES ('takedown', $1, $2, '2099-01-01T00:00:00Z', $3, clock_timestamp(),
                 clock_timestamp(), 'pending')",
    )
    .bind(serde_json::json!({"$type": crate::model::scheduled::TAKEDOWN_TYPE}))
    .bind(did)
    .bind(OTHER_MOD)
    .execute(pool)
    .await
    .unwrap();
}

async fn reversal_row(pool: &PgPool, did: &str) -> Option<i32> {
    sqlx::query_scalar(
        "SELECT strike_count FROM moderation_event
         WHERE subject_did = $1 AND subject_record_path = ''
           AND action = 'modEventReverseTakedown' ORDER BY id DESC LIMIT 1",
    )
    .bind(did)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The Reverse takedown drawer on a suspended account says its 3 strikes
/// come off and offers to cancel the pending scheduled takedown (checked);
/// the submit writes the reversal with −3 (the live total back to 0) and
/// cancels the schedule with its event, as the member.
#[crate::testing::cairn_test]
async fn an_account_reversal_takes_its_strikes_off_and_cancels_the_schedule(pool: PgPool) {
    let e = env(&pool, with_targets()).await;
    let (cookie, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    suspension(&pool, AUTHOR, Some(3)).await;
    pending_row(&pool, AUTHOR).await;
    assert_eq!(rules::live_active(&pool, 1, AUTHOR).await.unwrap(), 3);
    let page = e.screen(&cookie, AUTHOR).await;
    let rv = form(&page, "action-reverse");
    assert!(
        rv.contains("removes the takedown's 3 active strikes (3 active now)"),
        "{rv}"
    );
    assert!(
        !rv.contains("drops a tier"),
        "no tier step on an account: {rv}"
    );
    assert!(
        rv.contains(&format!(
            "name=\"{CANCEL_SCHEDULED}\" checked> Also cancel 1 scheduled takedown(s)"
        )),
        "{rv}"
    );
    let (status, _, body) = e
        .post(
            &cookie,
            &[
                ("csrf", csrf.as_str()),
                ("subject", AUTHOR),
                ("action", "modEventReverseTakedown"),
                (CANCEL_SCHEDULED, "on"),
            ],
        )
        .await;
    assert_eq!(status, 303, "{body}");
    assert_eq!(reversal_row(&pool, AUTHOR).await, Some(-3));
    assert_eq!(rules::live_active(&pool, 1, AUTHOR).await.unwrap(), 0);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM scheduled_action WHERE status = 'pending'"
        )
        .await,
        0,
        "the schedule is cancelled"
    );
    let cancel: (String, Option<String>) = sqlx::query_as(
        "SELECT created_by, comment FROM moderation_event
         WHERE action = 'cancelScheduledTakedownEvent'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        cancel,
        (MODERATOR.to_owned(), Some(CANCEL_WITH_REVERSAL.to_owned()))
    );

    // Unticked: the schedule stays.
    let other = "did:plc:keepschedulezaaaaaaaaaaa";
    suspension(&pool, other, None).await;
    pending_row(&pool, other).await;
    let (status, _, body) = e
        .post(
            &cookie,
            &[
                ("csrf", csrf.as_str()),
                ("subject", other),
                ("action", "modEventReverseTakedown"),
            ],
        )
        .await;
    assert_eq!(status, 303, "{body}");
    assert_eq!(reversal_row(&pool, other).await, None, "no strikes to take");
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM scheduled_action WHERE status = 'pending'"
        )
        .await,
        1
    );
    // A triage member is shown no box.
    let (tcookie, _) = sign_in(&pool, TRIAGE, Role::Triage).await;
    let page = e.screen(&tcookie, other).await;
    assert!(!page.contains(CANCEL_SCHEDULED), "triage sees no box");
}

/// The label-only note names `!suspend` on a suspended account and is gone
/// once the account is reversed.
#[crate::testing::cairn_test]
async fn the_label_only_note_follows_the_takedown(pool: PgPool) {
    let e = env(&pool, with_targets()).await;
    let (cookie, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let id = suspension(&pool, AUTHOR, None).await;
    sqlx::query(
        "INSERT INTO outbox_note (kind, did, event_id, pds_url, created_at)
         VALUES ('pds_target_unmatched', $1, $2, 'https://bsky.example', clock_timestamp())",
    )
    .bind(AUTHOR)
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let page = e.screen(&cookie, AUTHOR).await;
    assert!(
        page.contains("Taken down as a label only (<code>!suspend</code>)"),
        "{page}"
    );
    let (status, _, body) = e
        .post(
            &cookie,
            &[
                ("csrf", csrf.as_str()),
                ("subject", AUTHOR),
                ("action", "modEventReverseTakedown"),
            ],
        )
        .await;
    assert_eq!(status, 303, "{body}");
    let page = e.screen(&cookie, AUTHOR).await;
    assert!(
        !page.contains("Taken down as a label only"),
        "hidden after the reversal"
    );
}

/// The takedown form offers its durations as a select of hours; the select
/// posts its hours, and the "or hours" input wins when filled.
#[crate::testing::cairn_test]
async fn the_takedown_duration_select_posts_hours(pool: PgPool) {
    let e = env(&pool, with_targets()).await;
    let (cookie, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let page = e.screen(&cookie, AUTHOR).await;
    let td = form(&page, "action-takedown");
    assert!(
        td.contains("<select name=\"duration\" id=\"takedown-duration\"><option value=\"\">Permanent</option><option value=\"24\">1 day</option>"),
        "{td}"
    );
    assert!(
        td.contains("<option value=\"336\">14 days</option>"),
        "{td}"
    );
    assert!(td.contains("id=\"takedown-duration-custom\""), "{td}");
    // The handler's reading of each shape the form posts.
    let hours = |body: &str| {
        let f = crate::ui::actions::Fields::parse(body.as_bytes());
        crate::ui::actions::build(&f, MODERATOR)
            .unwrap()
            .0
            .duration_in_hours
    };
    let base = format!("action=modEventTakedown&subject={AUTHOR}");
    assert_eq!(
        hours(&format!("{base}&duration=168&duration_custom=")),
        Some(168)
    );
    assert_eq!(
        hours(&format!("{base}&duration=168&duration_custom=5")),
        Some(5)
    );
    assert_eq!(hours(&format!("{base}&duration=&duration_custom=")), None);
    assert_eq!(
        hours(&format!("{base}&duration=72")),
        Some(72),
        "an older post"
    );
    // And through the panel: the select's 7 days.
    let (status, _, body) = e
        .post(
            &cookie,
            &[
                ("csrf", csrf.as_str()),
                ("subject", AUTHOR),
                ("action", "modEventTakedown"),
                ("duration", "168"),
                ("duration_custom", ""),
            ],
        )
        .await;
    assert_eq!(status, 303, "{body}");
    let d: Option<i32> = sqlx::query_scalar(
        "SELECT duration_in_hours FROM moderation_event
         WHERE subject_did = $1 AND action = 'modEventTakedown'",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(d, Some(168));
}
