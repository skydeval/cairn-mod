//! The retry pass against the intake's fakes ( "Attempt when the
//! fallback opens", two workers one attempt, retry end, the
//! private-post fallback).

use std::time::Duration;

use sqlx::PgPool;
use tokio::time::Instant;

use super::*;
use crate::clients::pds::RecordAnswer;
use crate::config::Mode;
use crate::intake::tests::{
    FakeIntake, Index, cid_of, e5_version, e5_wrong_type, intake, live_cid, pds_version, priv_uri,
    report, scoped, value,
};
use crate::model::snapshot::chain::IndexAnswer;

fn pv(n: u32) -> serde_json::Value {
    value(POST_PRIVATE, n)
}

/// A report filed with every source failing: `unavailable`.
async fn unavailable_report(h: &FakeIntake) -> i64 {
    *h.index.answer.lock().unwrap() = Some(IndexAnswer::Failed("down".into()));
    let filed = h
        .file_report(
            &report(&priv_uri(), Some(cid_of(&pv(1)))),
            Instant::now() + Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert_eq!(
        filed.snapshot,
        Some(crate::intake::SnapshotStatus::Unavailable)
    );
    *h.pds.get_calls.lock().unwrap() = 0;
    filed.event_id
}

/// `(status, attempts, next_attempt_at, last_attempt_at, reported_at)`;
/// an infinite time reads as the epoch.
async fn row(pool: &PgPool) -> (String, i32, DateTime<Utc>, DateTime<Utc>, DateTime<Utc>) {
    sqlx::query_as(
        "SELECT r.status, r.attempts,
                CASE WHEN isfinite(r.next_attempt_at) THEN r.next_attempt_at
                     ELSE 'epoch'::timestamptz END,
                CASE WHEN isfinite(r.last_attempt_at) THEN r.last_attempt_at
                     ELSE 'epoch'::timestamptz END,
                e.created_at
         FROM report_snapshot r JOIN moderation_event e ON e.id = r.event_id",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn make_due(pool: &PgPool) {
    sqlx::query(
        "UPDATE report_snapshot SET next_attempt_at = clock_timestamp() - interval '1 second'",
    )
    .execute(pool)
    .await
    .unwrap();
}

/// Clear the URI's E5 clock (the intake's failure set it).
async fn clear_uri_clock(pool: &PgPool) {
    sqlx::query("UPDATE subject_record_state SET e5_failing_since = NULL")
        .execute(pool)
        .await
        .unwrap();
}

#[test]
fn the_schedule_is_1_5_15_60_240_minutes_then_daily_for_30_days() {
    let t = Utc::now();
    let m = |n| Some(t + TimeDelta::minutes(n));
    assert_eq!(next_slot(t, 0), m(1));
    assert_eq!(next_slot(t, 1), m(5));
    assert_eq!(next_slot(t, 2), m(15));
    assert_eq!(next_slot(t, 3), m(60));
    assert_eq!(next_slot(t, 4), m(240));
    assert_eq!(next_slot(t, 5), Some(t + TimeDelta::days(1)));
    assert_eq!(next_slot(t, 34), Some(t + TimeDelta::days(30)));
    assert_eq!(next_slot(t, 35), None, "the retry ends");
}

#[crate::testing::cairn_test]
async fn a_due_row_is_read_on_the_background_class_and_moves_to_its_next_slot(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    unavailable_report(&h).await;
    clear_uri_clock(&pool).await;
    let background = Index::default();
    // Not due yet: its first slot is a minute after the report.
    assert_eq!(h.retry_pass(&background).await.unwrap().attempted, 0);
    make_due(&pool).await;
    *background.answer.lock().unwrap() = Some(e5_version(&pv(1)));
    let r = h.retry_pass(&background).await.unwrap();
    assert_eq!((r.attempted, r.booked), (1, 1));
    assert_eq!(*background.calls.lock().unwrap(), 1, "the background class");
    let (status, attempts, next, last, reported) = row(&pool).await;
    assert_eq!(status, "matched", "re-evaluated by the completed read");
    assert_eq!(attempts, 1);
    assert_eq!(next, reported + TimeDelta::minutes(5));
    assert!(last > reported);
}

/// #296 on the worker: a retry whose E5 answer is a version of another
/// collection stores nothing and leaves the row and live state alone.
#[crate::testing::cairn_test]
async fn a_retry_reading_a_version_of_another_collection_changes_nothing(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    unavailable_report(&h).await;
    clear_uri_clock(&pool).await;
    make_due(&pool).await;
    let background = Index::default();
    *background.answer.lock().unwrap() = Some(e5_wrong_type(&priv_uri()));
    let r = h.retry_pass(&background).await.unwrap();
    assert_eq!(r.attempted, 1);
    assert_eq!(*background.calls.lock().unwrap(), 1);
    assert_eq!(row(&pool).await.0, "unavailable");
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM subject_snapshot")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 0, "nothing stored");
    assert_eq!(live_cid(&pool, &priv_uri()).await, None, "no live state");
}

#[crate::testing::cairn_test]
async fn a_failing_e5_is_not_followed_to_the_pds_until_the_fallback_opens(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    unavailable_report(&h).await;
    make_due(&pool).await;
    let background = Index::default();
    *background.answer.lock().unwrap() = Some(IndexAnswer::Failed("timeout".into()));
    *h.pds.answer.lock().unwrap() = Some(pds_version(&priv_uri(), &pv(1)));
    h.retry_pass(&background).await.unwrap();
    assert_eq!(
        *h.pds.get_calls.lock().unwrap(),
        0,
        "no PDS call before 30 minutes"
    );
    assert_eq!(row(&pool).await.0, "unavailable");
}

#[crate::testing::cairn_test]
async fn an_opened_fallback_gives_one_extra_attempt_before_the_next_slot(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    unavailable_report(&h).await;
    // The URI's clock set 31 minutes ago: the fallback is open. The row's
    // next slot is still an hour away.
    sqlx::query(
        "UPDATE subject_record_state SET e5_failing_since = clock_timestamp() - interval '31 minutes'",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE report_snapshot SET next_attempt_at = clock_timestamp() + interval '1 hour',
                                    attempts = 3, last_attempt_at = clock_timestamp() - interval '40 minutes'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (_, _, next_before, _, _) = row(&pool).await;
    let background = Index::default();
    *background.answer.lock().unwrap() = Some(IndexAnswer::Failed("timeout".into()));
    *h.pds.answer.lock().unwrap() = Some(pds_version(&priv_uri(), &pv(1)));
    let r = h.retry_pass(&background).await.unwrap();
    assert_eq!((r.attempted, r.booked), (1, 1));
    assert_eq!(
        *h.pds.get_calls.lock().unwrap(),
        1,
        "the flagged fallback read"
    );
    let (status, attempts, next, last, _) = row(&pool).await;
    assert_eq!(status, "matched");
    assert_eq!(attempts, 3, "the extra attempt is not a slot");
    assert_eq!(next, next_before, "the ordinary schedule continues");
    // Attempted since the opening: not due again.
    sqlx::query("UPDATE report_snapshot SET status = 'unavailable'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(h.retry_pass(&background).await.unwrap().attempted, 0);
    assert!(last > Utc::now() - TimeDelta::minutes(1));
}

#[crate::testing::cairn_test]
async fn two_workers_on_one_row_count_one_attempt(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    unavailable_report(&h).await;
    clear_uri_clock(&pool).await;
    make_due(&pool).await;
    let rows = h.due_rows().await.unwrap();
    assert_eq!(rows.len(), 1);
    let background = Index::default();
    *background.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
    let r = &rows[0];
    let outcome = h.ordinary_read(&r.uri, &r.did, &background).await.unwrap();
    let first = h
        .store_read(&r.uri, &r.did, &outcome, Some(r))
        .await
        .unwrap();
    let second = h
        .store_read(&r.uri, &r.did, &outcome, Some(r))
        .await
        .unwrap();
    assert!(first && !second);
    let (_, attempts, next, _, reported) = row(&pool).await;
    assert_eq!(attempts, 1);
    assert_eq!(next, reported + TimeDelta::minutes(5), "the slot is kept");
}

#[crate::testing::cairn_test]
async fn the_retry_ends_after_the_daily_attempts(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    unavailable_report(&h).await;
    clear_uri_clock(&pool).await;
    sqlx::query(
        "UPDATE report_snapshot SET attempts = 34, next_attempt_at = clock_timestamp() - interval '1 second'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let background = Index::default();
    *background.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
    assert_eq!(h.retry_pass(&background).await.unwrap().booked, 1);
    let ended: bool = sqlx::query_scalar(
        "SELECT next_attempt_at = 'infinity' AND attempts = 35 FROM report_snapshot",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(ended);
    assert_eq!(
        h.retry_pass(&background).await.unwrap().attempted,
        0,
        "never due again"
    );
    // A manual re-read still reads, and re-evaluates.
    *h.index.answer.lock().unwrap() = Some(e5_version(&pv(1)));
    let uri = priv_uri();
    h.reread(&uri, crate::intake::tests::AUTHOR).await.unwrap();
    assert_eq!(row(&pool).await.0, "matched");
}

#[crate::testing::cairn_test]
async fn a_deletion_learned_by_a_retry_moves_unavailable_to_gone(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    unavailable_report(&h).await;
    make_due(&pool).await;
    // The URI's clock is old enough: the fallback is open and the PDS
    // reports the deletion.
    sqlx::query(
        "UPDATE subject_record_state SET e5_failing_since = clock_timestamp() - interval '31 minutes'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let background = Index::default();
    *background.answer.lock().unwrap() = Some(IndexAnswer::Failed("timeout".into()));
    *h.pds.answer.lock().unwrap() = Some(RecordAnswer::NotFound);
    h.retry_pass(&background).await.unwrap();
    assert_eq!(row(&pool).await.0, "gone");
}

#[test]
fn the_refresh_gate_allows_one_read_per_five_minutes() {
    let r = Refresher::default();
    assert!(r.take("at://a"));
    assert!(!r.take("at://a"));
    assert!(r.take("at://b"));
}

/// The thread above a reported post: its parent, not yet held, is read and
/// stored; a held parent is not read again; the walk stops at two posts and
/// at a post that replies to nothing.
#[crate::testing::cairn_test]
async fn the_ancestors_of_a_reported_post_are_captured(pool: PgPool) {
    use crate::testing::fixtures::{TestSubject, VersionFixture};
    let h = intake(&pool, scoped(Mode::Community));
    let author = crate::intake::tests::AUTHOR;
    let parent = format!("at://{author}/{POST_PRIVATE}/3kparent");
    let strong = |u: &str| serde_json::json!({"uri": u, "cid": cid_of(&pv(9))});
    let mut reported = pv(1);
    reported["reply"] = serde_json::json!({"parent": strong(&parent), "root": strong(&parent)});
    let block = check_version_block(&reported);
    VersionFixture::new(
        &TestSubject::private_post(author, "3kp"),
        &cid_of(&reported),
    )
    .value(block)
    .insert(&pool)
    .await;
    // The parent replies to nothing: one post read, and the walk ends.
    let parent_value = pv(2);
    *h.index.answer.lock().unwrap() = Some(e5_version(&parent_value));
    assert_eq!(h.capture_ancestors(&priv_uri()).await.unwrap(), 1);
    assert_eq!(live_cid(&pool, &parent).await, Some(cid_of(&parent_value)));
    let held: i64 = sqlx::query_scalar("SELECT count(*) FROM subject_snapshot WHERE uri = $1")
        .bind(&parent)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(held, 1);
    // Held now: not read again.
    let calls = *h.index.calls.lock().unwrap();
    assert_eq!(h.capture_ancestors(&priv_uri()).await.unwrap(), 0);
    assert_eq!(*h.index.calls.lock().unwrap(), calls);
}

fn check_version_block(v: &serde_json::Value) -> Vec<u8> {
    crate::model::record::check_version(v, None).unwrap().block
}
