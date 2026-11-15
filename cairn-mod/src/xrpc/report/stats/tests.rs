//! The stats endpoints.

use chrono::TimeDelta;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::stats::testkit::{R, at, day, db_now, db_today, queue};
use crate::testing::fixtures::TestSubject;
use crate::xrpc::tests::env;

const SPAM: &str = "tools.ozone.report.defs#reasonMisleadingSpam";

async fn rows(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM report_stat")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// moderatorDid needs admin (403), refresh needs moderator (401,
/// nothing written), and a non-member is refused on all five.
#[crate::testing::cairn_test]
async fn roles(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:tzaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let m = e
        .member("did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    let a = e
        .member("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    let x = e.issuer("did:plc:xzaaaaaaaaaaaaaaaaaaaaaa");
    let q = "moderatorDid=did:plc:mzaaaaaaaaaaaaaaaaaaaaaa";
    for who in [&t, &m] {
        for nsid in [GET_LIVE_STATS, GET_HISTORICAL_STATS] {
            let (s, v) = e.get(nsid, q, Some(who)).await;
            assert_eq!(
                (s, &v["error"], &v["message"]),
                (403, &json!("Forbidden"), &json!("Unauthorized"))
            );
        }
    }
    for nsid in [GET_LIVE_STATS, GET_HISTORICAL_STATS] {
        let (s, v) = e.get(nsid, q, Some(&a)).await;
        assert_eq!(s, 200, "{v}");
    }
    let today = db_today(&pool).await.to_string();
    let body = json!({"startDate": today, "endDate": today});
    let (s, _) = e.post(REFRESH_STATS, &body, Some(&t)).await;
    assert_eq!(s, 401);
    assert_eq!(rows(&pool).await, 0, "a refused refresh writes nothing");
    for nsid in [
        GET_LIVE_STATS,
        GET_HISTORICAL_STATS,
        GET_REPORTER_STATS,
        GET_ACCOUNT_TIMELINE,
    ] {
        let (s, _) = e.get(nsid, "", Some(&x)).await;
        assert_eq!(s, 401, "{nsid}");
    }
    let (s, _) = e.post(REFRESH_STATS, &body, Some(&x)).await;
    assert_eq!(s, 401);
    let (s, v) = e.post(REFRESH_STATS, &body, Some(&m)).await;
    assert_eq!((s, v), (200, json!({})));
    assert!(rows(&pool).await > 0);
}

/// Live stats: `{stats: {}}` without a row; the row with `lastUpdated` in
/// `.mmmZ` form after a refresh; `finalized` never served; an unlisted
/// type array or queue + moderator matches no row.
#[crate::testing::cairn_test]
async fn live_stats(pool: PgPool) {
    let e = env(&pool).await;
    let a = e
        .member("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    let (s, v) = e.get(GET_LIVE_STATS, "", Some(&a)).await;
    assert_eq!((s, v), (200, json!({"stats": {}})));
    R::new(
        &TestSubject::account("did:plc:szaaaaaaaaaaaaaaaaaaaaaa"),
        SPAM,
        db_now(&pool).await,
    )
    .insert(&pool)
    .await;
    let today = db_today(&pool).await;
    crate::stats::refresh::refresh(&pool, 1, today, today, &[])
        .await
        .unwrap();
    let (_, v) = e.get(GET_LIVE_STATS, "", Some(&a)).await;
    let st = &v["stats"];
    assert_eq!(st["pendingCount"], 1);
    let lu = st["lastUpdated"].as_str().unwrap();
    assert!(lu.ends_with('Z') && lu.len() == 24, "{lu}");
    assert!(lu.starts_with(&today.to_string()));
    assert!(st.get("finalized").is_none());
    assert!(st.get("actionRate").is_none(), "null omitted");
    for q in [
        "reportTypes=tools.ozone.report.defs%23reasonMisleadingSpam",
        "queueId=-1&moderatorDid=did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        let (s, v) = e.get(GET_LIVE_STATS, q, Some(&a)).await;
        assert_eq!((s, v), (200, json!({"stats": {}})), "{q}");
    }
    let (_, v) = e.get(GET_LIVE_STATS, "queueId=-1", Some(&a)).await;
    assert_eq!(v["stats"]["pendingCount"], 1);
}

/// `refreshStats` on labeler 2's origin computes
/// labeler 2's rows; each origin's `getLiveStats` serves its own.
#[crate::testing::cairn_test]
async fn each_origin_serves_its_labelers_stats(pool: PgPool) {
    let e = env(&pool).await;
    let a = e
        .member("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    let l2 = e.second_labeler().await;
    let now = db_now(&pool).await;
    R::new(
        &TestSubject::account("did:plc:szaaaaaaaaaaaaaaaaaaaaaa"),
        SPAM,
        now,
    )
    .insert(&pool)
    .await;
    for n in ["t", "u"] {
        let r = R::new(&TestSubject::account(&crate::testing::plc(n)), SPAM, now)
            .insert(&pool)
            .await;
        sqlx::query("UPDATE report SET labeler_id = 2 WHERE id = $1")
            .bind(r)
            .execute(&pool)
            .await
            .unwrap();
    }
    let today = db_today(&pool).await.to_string();
    let body = json!({"startDate": today, "endDate": today});
    let (s, _) = l2.post(REFRESH_STATS, &body, Some(&a)).await;
    assert_eq!(s, 200);
    let labelers: Vec<i64> = sqlx::query_scalar("SELECT DISTINCT labeler_id FROM report_stat")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(labelers, [2], "only labeler 2's rows");
    let (_, v) = e.get(GET_LIVE_STATS, "", Some(&a)).await;
    assert_eq!(v, json!({"stats": {}}), "the primary has none yet");
    let (_, v) = l2.get(GET_LIVE_STATS, "", Some(&a)).await;
    assert_eq!(v["stats"]["pendingCount"], 2);
    let (s, _) = e.post(REFRESH_STATS, &body, Some(&a)).await;
    assert_eq!(s, 200);
    let (_, v) = e.get(GET_LIVE_STATS, "", Some(&a)).await;
    assert_eq!(v["stats"]["pendingCount"], 1);
    let (_, v) = l2.get(GET_LIVE_STATS, "", Some(&a)).await;
    assert_eq!(v["stats"]["pendingCount"], 2);
}

/// Limit-2 pages walk every row once by (computedAt, id) desc; two
/// rows sharing a computed_at page once each; bad cursors are 400.
#[crate::testing::cairn_test]
async fn historical_paging(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:tzaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let d = day();
    crate::stats::refresh::refresh(&pool, 1, d, d + TimeDelta::days(2), &[])
        .await
        .unwrap();
    // Two more aggregate rows sharing one computed_at, seeded directly.
    sqlx::query(
        "INSERT INTO report_stat (date, group_key, computed_at)
         SELECT d, 'null|null|null', '2026-02-01T00:00:00.123Z'
         FROM (VALUES ('2025-12-01'::date), ('2025-12-02'::date)) v(d)",
    )
    .execute(&pool)
    .await
    .unwrap();
    let mut seen: Vec<(String, String)> = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let q = match &cursor {
            None => "limit=2".to_owned(),
            Some(c) => format!("limit=2&cursor={c}"),
        };
        let (s, v) = e.get(GET_HISTORICAL_STATS, &q, Some(&t)).await;
        assert_eq!(s, 200, "{v}");
        let page = v["stats"].as_array().unwrap();
        if page.is_empty() {
            assert!(v.get("cursor").is_none());
            break;
        }
        for r in page {
            seen.push((
                r["computedAt"].as_str().unwrap().to_owned(),
                r["date"].as_str().unwrap().to_owned(),
            ));
        }
        cursor = Some(v["cursor"].as_str().unwrap().to_owned());
    }
    assert_eq!(seen.len(), 5, "{seen:?}");
    let mut sorted = seen.clone();
    sorted.sort_by(|a, b| b.0.cmp(&a.0));
    assert_eq!(
        seen.iter().map(|s| &s.0).collect::<Vec<_>>(),
        sorted.iter().map(|s| &s.0).collect::<Vec<_>>()
    );
    let mut dates: Vec<&str> = seen.iter().map(|s| s.1.as_str()).collect();
    dates.sort_unstable();
    dates.dedup();
    assert_eq!(dates.len(), 5, "each row once");
    // Date bounds, inclusive.
    let (_, v) = e
        .get(
            GET_HISTORICAL_STATS,
            "startDate=2026-01-10T12:00:00Z&endDate=2026-01-11T00:00:00Z",
            Some(&t),
        )
        .await;
    assert_eq!(v["stats"].as_array().unwrap().len(), 2);
    for c in [
        "abc::1",
        "1::x",
        "1",
        "1::2::3",
        "::1",
        "99999999999999999999::1",
    ] {
        let (s, v) = e
            .get(GET_HISTORICAL_STATS, &format!("cursor={c}"), Some(&t))
            .await;
        assert_eq!((s, &v["message"]), (400, &json!("Malformed cursor")), "{c}");
    }
    let (s, _) = e
        .get(GET_HISTORICAL_STATS, "startDate=junk", Some(&t))
        .await;
    assert_eq!(s, 400);
    let (s, _) = e.get(GET_HISTORICAL_STATS, "limit=101", Some(&t)).await;
    assert_eq!(s, 400);
}

/// Refresh errors and the reversed range.
#[crate::testing::cairn_test]
async fn refresh_rules(pool: PgPool) {
    let e = env(&pool).await;
    let m = e
        .member("did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    let today = db_today(&pool).await;
    let tomorrow = (today + TimeDelta::days(1)).to_string();
    let post = |s: &str, e2: &str| json!({"startDate": s, "endDate": e2});
    let (s, v) = e
        .post(
            REFRESH_STATS,
            &post(&today.to_string(), &tomorrow),
            Some(&m),
        )
        .await;
    assert_eq!(
        (s, &v["message"]),
        (400, &json!("Cannot refresh statistics for future dates"))
    );
    let old = (today - TimeDelta::days(101)).to_string();
    let y = (today - TimeDelta::days(1)).to_string();
    let (s, _) = e.post(REFRESH_STATS, &post(&old, &y), Some(&m)).await;
    assert_eq!(s, 400, "101 days");
    let (s, _) = e.post(REFRESH_STATS, &post("garbage", &y), Some(&m)).await;
    assert_eq!(s, 400);
    let (s, v) = e.post(REFRESH_STATS, &post(&y, &old), Some(&m)).await;
    assert_eq!((s, v), (200, json!({})));
    assert_eq!(rows(&pool).await, 0, "start after end writes nothing");
    // RFC 3339 values are taken as their UTC dates.
    let (s, _) = e
        .post(
            REFRESH_STATS,
            &post("2026-01-01T15:00:00Z", "2026-01-02T01:00:00+05:00"),
            Some(&m),
        )
        .await;
    assert_eq!(s, 200);
    let dates: Vec<chrono::NaiveDate> =
        sqlx::query_scalar("SELECT DISTINCT date FROM report_stat ORDER BY date")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        dates.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["2026-01-01"]
    );
    let (s, _) = e
        .post(REFRESH_STATS, &json!({"startDate": y}), Some(&m))
        .await;
    assert_eq!(s, 400, "endDate is required");
}

/// listQueues serves each queue's live row, `{}` for a queue with
/// none.
#[crate::testing::cairn_test]
async fn list_queues_serves_live_rows(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:tzaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let q1 = queue(&pool, "Q1").await;
    R::new(
        &TestSubject::account("did:plc:szaaaaaaaaaaaaaaaaaaaaaa"),
        "tools.ozone.report.defs#reasonHarassmentTargeted",
        db_now(&pool).await,
    )
    .queue(q1)
    .insert(&pool)
    .await;
    let today = db_today(&pool).await;
    crate::stats::refresh::refresh(&pool, 1, today, today, &[])
        .await
        .unwrap();
    let q2 = queue(&pool, "Q2").await;
    let (s, v) = e
        .get(crate::xrpc::report::queues::LIST_QUEUES, "", Some(&t))
        .await;
    assert_eq!(s, 200, "{v}");
    let by = |id: i32| -> Value {
        v["queues"]
            .as_array()
            .unwrap()
            .iter()
            .find(|q| q["id"] == id)
            .unwrap()["stats"]
            .clone()
    };
    let s1 = by(q1);
    assert_eq!(s1["pendingCount"], 1);
    assert!(s1["inboundCount"].as_i64().is_some());
    assert!(s1["lastUpdated"].is_string());
    assert_eq!(by(q2), json!({}));
}

/// Through XRPC: dids required, at most 100, DIDs only.
#[crate::testing::cairn_test]
async fn reporter_stats_params(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:tzaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let rep = "did:plc:repzaaaaaaaaaaaaaaaaaaaa";
    R::new(
        &TestSubject::account("did:plc:szaaaaaaaaaaaaaaaaaaaaaa"),
        SPAM,
        at(db_today(&pool).await, 0, 0),
    )
    .by(rep)
    .insert(&pool)
    .await;
    let (s, v) = e
        .get(
            GET_REPORTER_STATS,
            &format!("dids={rep}&dids=did:plc:nonezaaaaaaaaaaaaaaaaaaa"),
            Some(&t),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["stats"].as_array().unwrap().len(), 1);
    assert_eq!(v["stats"][0]["accountReportCount"], 1);
    let (s, _) = e.get(GET_REPORTER_STATS, "", Some(&t)).await;
    assert_eq!(s, 400);
    let many: Vec<String> = (0..101)
        .map(|i| format!("dids=did:plc:rzaaaaaaaaaaaaaaaaaaaaaa{i}"))
        .collect();
    let (s, _) = e.get(GET_REPORTER_STATS, &many.join("&"), Some(&t)).await;
    assert_eq!(s, 400);
    let (s, _) = e.get(GET_REPORTER_STATS, "dids=notadid", Some(&t)).await;
    assert_eq!(s, 400);
    // The service function answers none for an empty list (the UI's case).
    assert_eq!(
        reporter_stats_body(&e.state, &[]).await.unwrap(),
        json!({"stats": []})
    );
}

/// getAccountTimeline: did required; an unknown did:web answers `[]`.
#[crate::testing::cairn_test]
async fn timeline_params(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:tzaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let (s, _) = e.get(GET_ACCOUNT_TIMELINE, "", Some(&t)).await;
    assert_eq!(s, 400);
    let (s, _) = e.get(GET_ACCOUNT_TIMELINE, "did=nope", Some(&t)).await;
    assert_eq!(s, 400);
    let (s, v) = e
        .get(GET_ACCOUNT_TIMELINE, "did=did:web:nobody.example", Some(&t))
        .await;
    assert_eq!((s, v), (200, json!({"timeline": []})));
}

#[test]
fn cursors() {
    let (t, id) = parse_history_cursor("1700000000123::42").unwrap();
    assert_eq!((t.timestamp_millis(), id), (1_700_000_000_123, 42));
    assert!(parse_history_cursor("+1::2").is_err());
    assert!(parse_history_cursor("1:: 2").is_err());
}
