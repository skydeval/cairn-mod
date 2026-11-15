//! Reporter stats.

use chrono::TimeDelta;
use sqlx::PgPool;

use super::*;
use crate::stats::testkit::{R, close, db_now, event};
use crate::testing::fixtures::TestSubject;

const ME: &str = "did:plc:reporterlzaaaaaaaaaaaaaa";
const SPAM: &str = "tools.ozone.report.defs#reasonMisleadingSpam";

/// Three reports on one record (one linked to a takedown), one
/// muted account report linked to a label, one appeal of each token, one
/// report older than the window.
#[crate::testing::cairn_test]
async fn a_reporters_figures(pool: PgPool) {
    let now = db_now(&pool).await;
    let post = TestSubject::record(
        "did:plc:authorzaaaaaaaaaaaaaaaaa",
        "app.bsky.feed.post",
        "1",
    );
    let account = TestSubject::account("did:plc:otherzaaaaaaaaaaaaaaaaaa");
    let mut first = 0;
    for i in 0..3 {
        let r = R::new(&post, SPAM, now - TimeDelta::hours(1))
            .by(ME)
            .insert(&pool)
            .await;
        if i == 0 {
            first = r;
        }
    }
    let takedown = event(&pool, "modEventTakedown", &post).await;
    close(&pool, first, now, &[takedown], "linked").await;
    let acct = R::new(&account, SPAM, now - TimeDelta::hours(1))
        .by(ME)
        .muted()
        .insert(&pool)
        .await;
    let label = event(&pool, "modEventLabel", &account).await;
    close(&pool, acct, now, &[label], "linked").await;
    for appeal in [
        "tools.ozone.report.defs#reasonAppeal",
        "com.atproto.moderation.defs#reasonAppeal",
    ] {
        R::new(&account, appeal, now - TimeDelta::hours(1))
            .by(ME)
            .insert(&pool)
            .await;
    }
    // Older than 180 days.
    R::new(
        &TestSubject::account("did:plc:oldzaaaaaaaaaaaaaaaaaaaa"),
        SPAM,
        now - TimeDelta::days(181),
    )
    .by(ME)
    .insert(&pool)
    .await;

    let got = reporter_stats(
        &pool,
        1,
        &[ME.to_owned(), "did:plc:nobodyzaaaaaaaaaaaaaaaaa".to_owned()],
        180,
    )
    .await
    .unwrap();
    assert_eq!(
        got,
        [ReporterStats {
            did: ME.to_owned(),
            account_report_count: 1,
            record_report_count: 3,
            reported_account_count: 1,
            reported_record_count: 1,
            takendown_account_count: 0,
            takendown_record_count: 1,
            labeled_account_count: 1,
            labeled_record_count: 0,
        }]
    );
    // A window of 182 days takes the old report too.
    let wide = reporter_stats(&pool, 1, &[ME.to_owned()], 182)
        .await
        .unwrap();
    assert_eq!(wide[0].account_report_count, 2);
    assert_eq!(reporter_stats(&pool, 1, &[], 180).await.unwrap(), []);
    let v = got[0].view();
    assert_eq!(v["recordReportCount"], 3);
    assert_eq!(v["did"], ME);
    assert_eq!(v.as_object().unwrap().len(), 9);
}

/// A reversed takedown still counts.
#[crate::testing::cairn_test]
async fn a_reversed_takedown_still_counts(pool: PgPool) {
    let now = db_now(&pool).await;
    let account = TestSubject::account("did:plc:xzaaaaaaaaaaaaaaaaaaaaaa");
    let r = R::new(&account, SPAM, now).by(ME).insert(&pool).await;
    let takedown = event(&pool, "modEventTakedown", &account).await;
    close(&pool, r, now, &[takedown], "linked").await;
    event(&pool, "modEventReverseTakedown", &account).await;
    let got = reporter_stats(&pool, 1, &[ME.to_owned()], 180)
        .await
        .unwrap();
    assert_eq!(got[0].takendown_account_count, 1);
}

/// The read seeks the reporter index.
#[crate::testing::cairn_test]
async fn the_read_uses_the_reporter_index(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    sqlx::query("SET enable_seqscan = off")
        .execute(&mut *conn)
        .await
        .unwrap();
    let plan: Vec<(String,)> = sqlx::query_as(&format!("EXPLAIN {SQL}"))
        .bind(vec![ME.to_owned()])
        .bind(86_400_i64)
        .bind(1_i64)
        .fetch_all(&mut *conn)
        .await
        .unwrap();
    let text: String = plan.into_iter().map(|r| r.0).collect::<Vec<_>>().join("\n");
    // The reporter's (reporter_did, created_at) index, and linked events by
    // primary key.
    assert!(text.contains("Index Scan using report_reporter"), "{text}");
    assert!(text.contains("moderation_event_pkey"), "{text}");
}
