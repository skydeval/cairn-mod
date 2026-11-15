//! The four queries, the snapshot, the modes and the guarded write.

use std::time::Duration;

use chrono::{NaiveDate, TimeDelta};
use sqlx::PgPool;

use super::*;
use crate::stats::groups::{Group, report_type_groups};
use crate::stats::testkit::{
    R, activity, assign, at, close, day, db_now, db_today, event, minutes, queue, reopen, target,
};
use crate::testing::fixtures::TestSubject;
use crate::testing::skew;

const HARASS: &str = "tools.ozone.report.defs#reasonHarassmentTargeted";
const SPAM: &str = "tools.ozone.report.defs#reasonMisleadingSpam";
const MOD_A: &str = "did:plc:modazaaaaaaaaaaaaaaaaaaa";

fn find<'a>(rows: &'a [StatRow], g: &Group) -> &'a StatRow {
    rows.iter()
        .find(|r| r.group == *g)
        .unwrap_or_else(|| panic!("no row for {}", g.key()))
}

fn q(id: i32) -> Group {
    Group {
        queue_id: Some(id),
        ..Group::aggregate()
    }
}

fn m(did: &str) -> Group {
    Group {
        moderator_did: Some(did.to_owned()),
        ..Group::aggregate()
    }
}

fn named(name: &str) -> Group {
    let i = crate::stats::groups::REPORT_TYPE_GROUPS
        .iter()
        .position(|(n, _)| *n == name)
        .expect("group");
    report_type_groups()[i].clone()
}

async fn refresh_rows(pool: &PgPool, d: NaiveDate) -> Vec<StatRow> {
    compute_rows(pool, 1, d, &Mode::Refresh { queue_ids: vec![] })
        .await
        .unwrap()
        .1
}

/// The fixture day (module docs of `testkit`): every count and sum of the
/// aggregate, a queue, the unqueued reports, a type group and a moderator.
#[crate::testing::cairn_test]
async fn a_fixture_day_gives_every_count_and_sum(pool: PgPool) {
    crate::auth::roles::add_member(&pool, MOD_A, crate::auth::roles::Role::Moderator)
        .await
        .unwrap();
    let d = day();
    let qid = queue(&pool, "Q").await;
    let s = |n: &str| TestSubject::account(&crate::testing::plc(n));
    // r1: queue Q, harassment, assigned to A at 01:30, label close at 02:00,
    // target 120 min (met).
    let r1 = R::new(&s("a"), HARASS, at(d, 1, 0))
        .queue(qid)
        .insert(&pool)
        .await;
    assign(&pool, r1, MOD_A, at(d, 1, 30)).await;
    target(&pool, r1, 120).await;
    let label = event(&pool, "modEventLabel", &s("a")).await;
    close(&pool, r1, at(d, 2, 0), &[label], "linked").await;
    // r2: muted, takedown close at 05:00.
    let r2 = R::new(&s("b"), SPAM, at(d, 3, 0))
        .muted()
        .insert(&pool)
        .await;
    let takedown = event(&pool, "modEventTakedown", &s("b")).await;
    close(&pool, r2, at(d, 5, 0), &[takedown], "linked").await;
    // r3: a no-action close keeps its earlier link: acknowledged; target 5
    // min, closed after 10 (missed).
    let r3 = R::new(&s("c"), SPAM, at(d, 4, 0)).insert(&pool).await;
    target(&pool, r3, 5).await;
    let label3 = event(&pool, "modEventLabel", &s("c")).await;
    close(&pool, r3, at(d, 4, 10), &[label3], "noAction").await;
    // r4: open at the day's end, target 60 (overdue).
    let r4 = R::new(&s("d"), SPAM, at(d, 6, 0)).insert(&pool).await;
    target(&pool, r4, 60).await;
    // r5: muted and open: not pending.
    R::new(&s("e"), SPAM, at(d, 7, 0))
        .muted()
        .insert(&pool)
        .await;
    // r6: escalated twice on the day, open; and a tag on it links nothing.
    let r6 = R::new(&s("f"), SPAM, at(d, 8, 0)).insert(&pool).await;
    activity(&pool, r6, "escalationActivity", at(d, 9, 0), None).await;
    activity(&pool, r6, "escalationActivity", at(d, 10, 0), None).await;
    event(&pool, "modEventTag", &s("f")).await;
    // r7: created the day before at 20:00, closed on the day at 01:00, no
    // link: acknowledged.
    let r7 = R::new(&s("g"), SPAM, at(d - TimeDelta::days(1), 20, 0))
        .insert(&pool)
        .await;
    close(&pool, r7, at(d, 1, 0), &[], "noAction").await;
    // r8: the next day: nothing on D.
    R::new(&s("h"), SPAM, at(d + TimeDelta::days(1), 1, 0))
        .insert(&pool)
        .await;

    let rows = refresh_rows(&pool, d).await;
    let a = find(&rows, &Group::aggregate());
    assert_eq!(a.inbound_count, Some(4), "r1 r3 r4 r6");
    assert_eq!(a.closed_count, Some(4), "r1 r2 r3 r7");
    assert_eq!(a.actioned_count, Some(2));
    assert_eq!(a.acknowledged_count, Some(2));
    assert_eq!(a.label_action_count, Some(1));
    assert_eq!(a.takedown_action_count, Some(1));
    assert_eq!(a.tag_action_count, Some(0), "a tag never closes");
    assert_eq!(a.aht_duration_sec, Some(1800));
    assert_eq!(a.aht_sample_count, Some(1));
    assert_eq!(a.resolution_duration_sec, Some(3600 + 7200 + 600 + 18000));
    assert_eq!(a.resolution_sample_count, Some(4));
    assert_eq!(a.avg_resolution_time_sec, Some(7350));
    assert_eq!(a.avg_handling_time_sec, Some(1800));
    assert_eq!(a.action_rate, Some(50));
    assert_eq!(a.pending_count, Some(2), "r4 r6");
    assert_eq!(a.closure_target_overdue_count, Some(1), "r4");
    assert_eq!(a.closure_target_met_count, Some(1), "r1");
    assert_eq!(a.closure_target_missed_count, Some(1), "r3");
    assert_eq!(a.escalated_count, Some(2), "two activities on one report");

    let qr = find(&rows, &q(qid));
    assert_eq!(
        (qr.inbound_count, qr.closed_count, qr.pending_count),
        (Some(1), Some(1), Some(0))
    );
    let un = find(&rows, &q(-1));
    assert_eq!(
        (un.inbound_count, un.closed_count, un.pending_count),
        (Some(3), Some(3), Some(2))
    );
    let h = find(&rows, &named("Harassment"));
    assert_eq!((h.inbound_count, h.closed_count), (Some(1), Some(1)));
    let mis = find(&rows, &named("Misleading"));
    assert_eq!(
        (mis.inbound_count, mis.closed_count, mis.escalated_count),
        (Some(3), Some(3), Some(2))
    );
    let mr = find(&rows, &m(MOD_A));
    assert_eq!(
        (mr.closed_count, mr.actioned_count, mr.aht_sample_count),
        (Some(1), Some(1), Some(1))
    );
    assert_eq!(mr.pending_count, None, "a moderator group has no pending");
    assert_eq!(mr.closure_target_overdue_count, None);
}

/// Unassignment cleared `assigned_at` before the close: no handling sample.
#[crate::testing::cairn_test]
async fn an_unassigned_close_has_no_handling_sample(pool: PgPool) {
    let d = day();
    let s = TestSubject::account("did:plc:uzaaaaaaaaaaaaaaaaaaaaaa");
    let r = R::new(&s, SPAM, at(d, 1, 0)).insert(&pool).await;
    close(&pool, r, at(d, 2, 0), &[], "noAction").await;
    let a = refresh_rows(&pool, d).await;
    let a = find(&a, &Group::aggregate());
    assert_eq!((a.aht_sample_count, a.aht_duration_sec), (Some(0), Some(0)));
    assert_eq!(a.avg_handling_time_sec, None);
    assert_eq!(a.resolution_sample_count, Some(1));
}

/// Open at D's end and closed on D+1 is pending; closed on D and
/// reopened on D+1, or closed again on D+1, is not.
#[crate::testing::cairn_test]
async fn a_past_days_pending_is_rebuilt_from_later_transitions(pool: PgPool) {
    let d = day();
    let next = d + TimeDelta::days(1);
    let s = |n: &str| TestSubject::account(&crate::testing::plc(n));
    let a = R::new(&s("a"), SPAM, at(d, 1, 0)).insert(&pool).await;
    close(&pool, a, at(next, 3, 0), &[], "noAction").await;
    let b = R::new(&s("b"), SPAM, at(d, 1, 0)).insert(&pool).await;
    close(&pool, b, at(d, 2, 0), &[], "noAction").await;
    reopen(&pool, b, at(next, 3, 0)).await;
    let c = R::new(&s("c"), SPAM, at(d, 1, 0)).insert(&pool).await;
    close(&pool, c, at(d, 2, 0), &[], "noAction").await;
    reopen(&pool, c, at(next, 3, 0)).await;
    close(&pool, c, at(next, 4, 0), &[], "noAction").await;
    let rows = refresh_rows(&pool, d).await;
    assert_eq!(find(&rows, &Group::aggregate()).pending_count, Some(1));
}

/// Today: unmuted open reports; computed_at on the database clock,
/// truncated to milliseconds.
#[crate::testing::cairn_test]
async fn today_counts_open_unmuted_reports_at_the_snapshot(pool: PgPool) {
    let now = db_now(&pool).await;
    let s = |n: &str| TestSubject::account(&crate::testing::plc(n));
    let r = R::new(&s("a"), SPAM, now - minutes(90)).insert(&pool).await;
    target(&pool, r, 60).await;
    R::new(&s("b"), SPAM, now - minutes(90))
        .muted()
        .insert(&pool)
        .await;
    let before = db_now(&pool).await;
    let (t, rows) = compute_rows(&pool, 1, now.date_naive(), &Mode::Today)
        .await
        .unwrap();
    let after = db_now(&pool).await;
    assert!(before - minutes(0) <= t + TimeDelta::milliseconds(1) && t <= after);
    assert_eq!(t.timestamp_subsec_micros() % 1000, 0, "milliseconds");
    let a = find(&rows, &Group::aggregate());
    // A report created 90 minutes ago may fall on yesterday near midnight;
    // pending does not depend on the day.
    assert_eq!(a.pending_count, Some(1));
    assert_eq!(a.closure_target_overdue_count, Some(1));
    assert!(rows.iter().all(|r| r.computed_at == t));
}

/// One snapshot: a report committed after the snapshot is not seen by the
/// queries that run in it.
#[crate::testing::cairn_test]
async fn the_queries_run_in_one_snapshot(pool: PgPool) {
    let d = db_today(&pool).await;
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await
        .unwrap();
    let t: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT date_trunc('milliseconds', clock_timestamp())")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    R::new(
        &TestSubject::account("did:plc:latezaaaaaaaaaaaaaaaaaaa"),
        SPAM,
        db_now(&pool).await,
    )
    .insert(&pool)
    .await;
    let b = batched(&mut tx, 1, d, t).await.unwrap();
    tx.commit().await.unwrap();
    let agg = b.get(&StatKey::Aggregate).copied().unwrap_or_default();
    assert_eq!((agg.inbound, agg.pending), (0, 0));
}

/// The session time zone changes nothing: a report at 03:00 UTC counts on
/// its UTC day under America/Los_Angeles, and a duration across the
/// daylight-saving change is its real length.
#[crate::testing::cairn_test]
async fn days_and_durations_ignore_the_session_time_zone(pool: PgPool) {
    // sqlx starts every session in UTC; set the zone on each connection.
    let url = crate::testing::db_url(&pool).await;
    let la = sqlx::postgres::PgPoolOptions::new()
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::Executor::execute(&mut *conn, "SET timezone TO 'America/Los_Angeles'")
                    .await
                    .map(|_| ())
            })
        })
        .connect(&url)
        .await
        .unwrap();
    let tz: String = sqlx::query_scalar("SHOW timezone")
        .fetch_one(&la)
        .await
        .unwrap();
    assert_eq!(tz, "America/Los_Angeles");
    // 2026-03-08 is the change in Los Angeles (02:00 PST -> 03:00 PDT).
    let d = NaiveDate::from_ymd_opt(2026, 3, 8).unwrap();
    let s = TestSubject::account("did:plc:tzzaaaaaaaaaaaaaaaaaaaaa");
    let r = R::new(&s, SPAM, at(d, 9, 0)).insert(&la).await;
    close(&la, r, at(d, 11, 0), &[], "noAction").await;
    R::new(
        &TestSubject::account("did:plc:tz2zaaaaaaaaaaaaaaaaaaaa"),
        SPAM,
        at(d, 3, 0),
    )
    .insert(&la)
    .await;
    let rows = refresh_rows(&la, d).await;
    let a = find(&rows, &Group::aggregate());
    assert_eq!(a.inbound_count, Some(2));
    assert_eq!(a.resolution_duration_sec, Some(7200));
    let prev = refresh_rows(&la, d - TimeDelta::days(1)).await;
    assert_eq!(find(&prev, &Group::aggregate()).inbound_count, Some(0));
}

/// The application host's clock two hours off changes nothing.
#[crate::testing::cairn_test]
async fn a_skewed_host_computes_on_the_database_clock(pool: PgPool) {
    let url = crate::testing::db_url(&pool).await;
    for offset in [7200, -7200] {
        skew::run_skewed("stats::compute::tests::skewed_child", offset, &url);
    }
}

#[tokio::test]
#[ignore = "run by a_skewed_host_computes_on_the_database_clock in a child process"]
async fn skewed_child() {
    let Some((url, offset)) = skew::child_env() else {
        return;
    };
    let pool = crate::db::connect(&url).await.unwrap();
    skew::assert_skewed(&pool, offset).await;
    let before = skew::db_clock(&pool).await;
    let today = before.date_naive();
    let o = compute_date(&pool, 1, today, &Mode::Refresh { queue_ids: vec![] })
        .await
        .unwrap();
    let after = skew::db_clock(&pool).await;
    skew::assert_db_time(o.computed_at, before - TimeDelta::milliseconds(1), after);
    let live = crate::stats::read::live(&pool, 1, &Group::aggregate())
        .await
        .unwrap();
    assert!(live.is_some(), "today follows the database clock");
    skew::ok();
}

/// A non-forced computation of a day that is not its snapshot's day
/// writes nothing.
#[crate::testing::cairn_test]
async fn today_mode_writes_nothing_for_another_day(pool: PgPool) {
    let yesterday = db_today(&pool).await - TimeDelta::days(1);
    let o = compute_date(&pool, 1, yesterday, &Mode::Today)
        .await
        .unwrap();
    assert_eq!((o.computed, o.written), (0, 0));
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM report_stat")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

/// The TTL: groups younger than 15 minutes are skipped, older rewritten.
#[crate::testing::cairn_test]
async fn today_skips_rows_younger_than_the_ttl(pool: PgPool) {
    let today = db_today(&pool).await;
    let first = compute_date(&pool, 1, today, &Mode::Today).await.unwrap();
    assert!(first.written > 10);
    let again = compute_date(&pool, 1, today, &Mode::Today).await.unwrap();
    assert_eq!((again.computed, again.written), (0, 0));
    sqlx::query(
        "UPDATE report_stat SET computed_at = computed_at - interval '16 minutes'
         WHERE group_key = $1",
    )
    .bind(Group::aggregate().key())
    .execute(&pool)
    .await
    .unwrap();
    let third = compute_date(&pool, 1, today, &Mode::Today).await.unwrap();
    assert_eq!((third.computed, third.written), (1, 1));
    assert!(third.aggregate_written);
}

async fn stored(pool: &PgPool) -> Vec<(String, chrono::DateTime<chrono::Utc>, bool, i64)> {
    sqlx::query_as(
        "SELECT group_key, computed_at, finalized, id FROM report_stat ORDER BY group_key",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// An older computation committed after a newer one leaves the newer row;
/// a row keeps its id.
#[crate::testing::cairn_test]
async fn the_newer_computation_wins_per_group(pool: PgPool) {
    let d = day();
    let all = Mode::Refresh { queue_ids: vec![] };
    let (t1, old) = compute_rows(&pool, 1, d, &all).await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    let (t2, new) = compute_rows(&pool, 1, d, &all).await.unwrap();
    assert!(t2 > t1);
    write_rows(&pool, 1, new, false).await.unwrap();
    let ids: Vec<i64> = stored(&pool).await.iter().map(|r| r.3).collect();
    let (written, agg) = write_rows(&pool, 1, old, false).await.unwrap();
    assert_eq!((written, agg), (0, false));
    let after = stored(&pool).await;
    assert!(after.iter().all(|r| r.1 == t2), "{after:?}");
    assert_eq!(after.iter().map(|r| r.3).collect::<Vec<_>>(), ids);
}

/// Each labeler's computation counts only its own reports
/// and writes its own rows; the same group key is a row per labeler, and a
/// newer write of one labeler's row leaves the other's.
#[crate::testing::cairn_test]
async fn each_labeler_has_its_own_stats(pool: PgPool) {
    let l2 = crate::testing::labelers::second_moderation_labeler(&pool).await;
    let d = day();
    R::new(
        &TestSubject::account("did:plc:onezaaaaaaaaaaaaaaaaaaaa"),
        SPAM,
        at(d, 1, 0),
    )
    .insert(&pool)
    .await;
    for n in ["two", "three"] {
        let r = R::new(
            &TestSubject::account(&crate::testing::plc(n)),
            SPAM,
            at(d, 2, 0),
        )
        .insert(&pool)
        .await;
        sqlx::query("UPDATE report SET labeler_id = $2 WHERE id = $1")
            .bind(r)
            .bind(l2)
            .execute(&pool)
            .await
            .unwrap();
    }
    let all = Mode::Refresh { queue_ids: vec![] };
    compute_date(&pool, 1, d, &all).await.unwrap();
    compute_date(&pool, l2, d, &all).await.unwrap();
    let inbound = |l: i64| {
        let pool = pool.clone();
        async move {
            crate::stats::read::on_date(&pool, l, &Group::aggregate(), d)
                .await
                .unwrap()
                .unwrap()
                .inbound_count
        }
    };
    assert_eq!(inbound(1).await, Some(1));
    assert_eq!(inbound(l2).await, Some(2));
    // A second refresh of labeler 1 rewrites its rows only.
    let before: Vec<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
        "SELECT computed_at FROM report_stat WHERE labeler_id = $1 ORDER BY group_key",
    )
    .bind(l2)
    .fetch_all(&pool)
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    let o = compute_date(&pool, 1, d, &all).await.unwrap();
    assert!(o.aggregate_written);
    let after: Vec<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
        "SELECT computed_at FROM report_stat WHERE labeler_id = $1 ORDER BY group_key",
    )
    .bind(l2)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(before, after);
    assert_eq!(inbound(l2).await, Some(2));
}

/// `queueIds [9999, Q, Q]` writes those two groups once each.
#[crate::testing::cairn_test]
async fn listed_queue_ids_write_only_their_groups_once(pool: PgPool) {
    let qid = queue(&pool, "Q").await;
    let out = crate::stats::refresh::refresh(&pool, 1, day(), day(), &[9999, qid, qid])
        .await
        .unwrap();
    assert_eq!(out.written, 2);
    let keys: Vec<String> = stored(&pool).await.into_iter().map(|r| r.0).collect();
    let mut want = vec![q(9999).key(), q(qid).key()];
    want.sort();
    assert_eq!(keys, want);
}

/// The mark: only a finalization sets it; a refresh keeps it and never
/// sets it; a finalization that loses to a newer refresh leaves it unset.
#[crate::testing::cairn_test]
async fn only_finalization_sets_the_mark(pool: PgPool) {
    let d = day();
    let refresh = Mode::Refresh { queue_ids: vec![] };
    compute_date(&pool, 1, d, &refresh).await.unwrap();
    assert!(
        stored(&pool).await.iter().all(|r| !r.2),
        "a refresh never sets it"
    );
    let (t_fin, fin_rows) = compute_rows(&pool, 1, d, &Mode::Finalize).await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    compute_date(&pool, 1, d, &refresh).await.unwrap();
    let (written, agg) = write_rows(&pool, 1, fin_rows, true).await.unwrap();
    assert_eq!((written, agg), (0, false), "lost to the newer refresh");
    assert!(stored(&pool).await.iter().all(|r| !r.2 && r.1 > t_fin));
    let o = compute_date(&pool, 1, d, &Mode::Finalize).await.unwrap();
    assert!(o.aggregate_written);
    assert!(stored(&pool).await.iter().all(|r| r.2), "finalized");
    compute_date(&pool, 1, d, &refresh).await.unwrap();
    assert!(
        stored(&pool).await.iter().all(|r| r.2),
        "a refresh keeps the mark"
    );
}

/// Ten concurrent writers with shuffled queue ids: no deadlock and no
/// serialization error.
#[crate::testing::cairn_test]
async fn concurrent_writers_never_deadlock(pool: PgPool) {
    let mut ids = Vec::new();
    for i in 0..5 {
        ids.push(queue(&pool, &format!("Q{i}")).await);
    }
    let today = db_today(&pool).await;
    let mut tasks = Vec::new();
    for k in 0..10 {
        let pool = pool.clone();
        let mut list = ids.clone();
        list.rotate_left(k % 5);
        if k % 2 == 1 {
            list.reverse();
        }
        tasks.push(tokio::spawn(async move {
            if k % 3 == 0 {
                compute_date(&pool, 1, today, &Mode::Refresh { queue_ids: vec![] }).await
            } else {
                // Unsorted on purpose: the write sorts by key.
                compute_date(&pool, 1, today, &Mode::Refresh { queue_ids: list }).await
            }
        }));
    }
    for t in tasks {
        t.await.unwrap().unwrap();
    }
}

/// A report-layer write proceeds while a stats write holds its rows.
#[crate::testing::cairn_test]
async fn a_held_stats_write_blocks_no_report_write(pool: PgPool) {
    let d = day();
    let r = R::new(
        &TestSubject::account("did:plc:wzaaaaaaaaaaaaaaaaaaaaaa"),
        SPAM,
        at(d, 1, 0),
    )
    .insert(&pool)
    .await;
    compute_date(&pool, 1, d, &Mode::Refresh { queue_ids: vec![] })
        .await
        .unwrap();
    let mut held = pool.begin().await.unwrap();
    sqlx::query("UPDATE report_stat SET computed_at = computed_at WHERE date = $1")
        .bind(d)
        .execute(&mut *held)
        .await
        .unwrap();
    let write = sqlx::query(
        "UPDATE report SET status = 'closed', closed_at = clock_timestamp() WHERE id = $1",
    )
    .bind(r)
    .execute(&pool);
    tokio::time::timeout(Duration::from_secs(5), write)
        .await
        .expect("not blocked")
        .unwrap();
    held.rollback().await.unwrap();
}
