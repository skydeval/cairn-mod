//! `closeReports`, and its count invariant.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::xrpc::tests::env;

const RUDE: &str = "tools.ozone.report.defs#reasonRude";
const APPEAL: &str = "tools.ozone.report.defs#reasonAppeal";

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

async fn status(pool: &PgPool, id: i64) -> String {
    sqlx::query_scalar("SELECT status FROM report WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn ids(v: &Value) -> Vec<i64> {
    v["reportIds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i.as_i64().unwrap())
        .collect()
}

/// The scopes and the eligibility rule: an assigned, an escalated and a
/// permanently claimed report are skipped; a closed one is untouched;
/// `includeAllOwned` reaches the DID's records; types filter and exclude.
#[crate::testing::cairn_test]
async fn scope_and_eligibility(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let acct = TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
    let post = TestSubject::kryphocron_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
    let other = TestSubject::account("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa");
    let (open, _) = ReportFixture::new(&acct).insert(&pool).await;
    let (queued, _) = ReportFixture::new(&acct)
        .status("queued")
        .queue(3)
        .insert(&pool)
        .await;
    let (rude, _) = ReportFixture::new(&acct).reason(RUDE).insert(&pool).await;
    let (assigned, _) = ReportFixture::new(&acct)
        .status("assigned")
        .insert(&pool)
        .await;
    let (escalated, _) = ReportFixture::new(&acct)
        .status("escalated")
        .insert(&pool)
        .await;
    let (claimed, _) = ReportFixture::new(&acct).insert(&pool).await;
    sqlx::query(
        "INSERT INTO moderator_assignment (did, report_id, start_at, end_at)
         VALUES ('did:plc:mzaaaaaaaaaaaaaaaaaaaaaa', $1, clock_timestamp(), NULL)",
    )
    .bind(claimed)
    .execute(&pool)
    .await
    .unwrap();
    let (on_post, _) = ReportFixture::new(&post).insert(&pool).await;
    let (elsewhere, _) = ReportFixture::new(&other).insert(&pool).await;

    let close = |body: Value| {
        let e = &e;
        let t = &t;
        async move { e.post(CLOSE_REPORTS, &body, Some(t)).await }
    };
    // Types only.
    let (s, v) =
        close(json!({"subject": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "reportTypes": [RUDE]})).await;
    assert_eq!((s, ids(&v)), (200, vec![rude]));
    // Exclusions, then everything eligible on the account.
    let (_, v) = close(json!({"subject": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
                              "excludedReportTypes": ["tools.ozone.report.defs#reasonMisleadingSpam"]}))
    .await;
    assert_eq!(ids(&v), Vec::<i64>::new());
    let (s, v) =
        close(json!({"subject": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "internalNote": "bulk"})).await;
    assert_eq!((s, v["closedCount"].as_i64()), (200, Some(2)));
    assert_eq!(ids(&v), vec![open, queued]);
    for (id, want) in [
        (assigned, "assigned"),
        (escalated, "escalated"),
        (claimed, "open"),
        (on_post, "open"),
        (elsewhere, "open"),
    ] {
        assert_eq!(status(&pool, id).await, want, "{id}");
    }
    // The record's own reports by its AT-URI; includeAllOwned with a DID.
    let uri = post.uri().unwrap();
    let (s, v) = close(json!({"subject": uri, "includeAllOwned": true})).await;
    assert_eq!((s, v["error"].as_str()), (400, Some("InvalidRequest")));
    let (s, v) = close(json!({"subject": uri})).await;
    assert_eq!((s, ids(&v)), (200, vec![on_post]));
    let (_, r) = ReportFixture::new(&TestSubject::public_post(
        "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
        "9",
    ))
    .insert(&pool)
    .await;
    let _ = r;
    let (_, v) =
        close(json!({"subject": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "includeAllOwned": true}))
            .await;
    assert_eq!(v["closedCount"], 1, "the DID's record report");
    // Each close wrote one activity with the note and noAction.
    let rows: Vec<(Option<String>, Value, bool, String)> = sqlx::query_as(
        "SELECT internal_note, meta, is_automated, previous_status FROM report_activity
         WHERE report_id = ANY($1) ORDER BY report_id",
    )
    .bind(vec![open, queued])
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].0.as_deref(), Some("bulk"));
    assert_eq!(rows[0].1, json!({"resolution": "noAction"}));
    assert!(!rows[0].2);
    assert_eq!((rows[0].3.as_str(), rows[1].3.as_str()), ("open", "queued"));
    assert_eq!(
        count(&pool, "SELECT count(*) FROM report_activity").await,
        5,
        "closedCount = close activities written"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM moderation_event WHERE action <> 'modEventReport'"
        )
        .await,
        0,
        "no event"
    );
    for bad in [json!({"subject": "nope"}), json!({"subject": "at://x"})] {
        let (s, _) = close(bad).await;
        assert_eq!(s, 400);
    }
    // An appeal report closes as denied.
    let (appeal, _) = ReportFixture::new(&other)
        .reason(APPEAL)
        .insert(&pool)
        .await;
    let (_, v) = close(
        json!({"subject": "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa", "reportTypes": [APPEAL],
                              "isAutomated": true, "meta": {"k": 1, "status": "x"}}),
    )
    .await;
    assert_eq!(ids(&v), vec![appeal]);
    let (meta, auto): (Value, bool) =
        sqlx::query_as("SELECT meta, is_automated FROM report_activity WHERE report_id = $1")
            .bind(appeal)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        meta,
        json!({"k": 1, "resolution": "noAction", "appealOutcome": "denied"})
    );
    assert!(auto);
}

async fn bulk_reports(pool: &PgPool, did: &str, n: i64) -> Vec<i64> {
    let mut out = Vec::new();
    for _ in 0..n {
        out.push(
            ReportFixture::new(&TestSubject::account(did))
                .insert(pool)
                .await
                .0,
        );
    }
    out
}

/// 1 200 eligible reports close in three batches with the right total; a
/// failure in batch 2 leaves batch 1 closed, and a retry closes the rest.
#[crate::testing::cairn_test]
async fn batches_commit_separately(pool: PgPool) {
    let all = bulk_reports(&pool, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", 1200).await;
    let req = CloseRequest {
        key: crate::model::subject::ReportKey::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
        include_all_owned: false,
        report_id: None,
        action_event_id: None,
        report_types: Vec::new(),
        excluded_report_types: Vec::new(),
        internal_note: None,
        is_automated: false,
        meta: None,
    };
    // Fail on the 600th report's close activity (in batch 2).
    let fail = all[599];
    sqlx::query(&format!(
        "CREATE FUNCTION test_fail_close() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN IF NEW.report_id = {fail} THEN RAISE EXCEPTION 'injected'; END IF;
         RETURN NEW; END $$"
    ))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TRIGGER test_fail_close BEFORE INSERT ON report_activity
         FOR EACH ROW EXECUTE FUNCTION test_fail_close()",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        close_reports_as(&pool, 1, &req, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .is_err()
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM report WHERE status = 'closed'").await,
        500,
        "batch 1 stays closed"
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM report_activity").await,
        500
    );
    sqlx::query("DROP TRIGGER test_fail_close ON report_activity")
        .execute(&pool)
        .await
        .unwrap();
    let rest = close_reports_as(&pool, 1, &req, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa")
        .await
        .unwrap();
    assert_eq!(rest, all[500..].to_vec());
    assert_eq!(
        count(&pool, "SELECT count(*) FROM report WHERE status = 'closed'").await,
        1200
    );
    // Batches have their own clock reads.
    let times = count(
        &pool,
        "SELECT count(DISTINCT created_at) FROM report_activity",
    )
    .await;
    assert_eq!(times, 3, "batch 1, and the retry's two");
    assert!(
        close_reports_as(&pool, 1, &req, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap()
            .is_empty()
    );
}
