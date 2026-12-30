//! `deleteQueue`, `reassignQueue`, `routeReports`.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::xrpc::tests::env;

const SPAM: &str = "tools.ozone.report.defs#reasonMisleadingSpam";

async fn queue(pool: &PgPool, name: &str, tags: &[&str], enabled: bool) -> i32 {
    sqlx::query_scalar(
        "INSERT INTO report_queue
             (name, subject_types, report_types, account_tags, recommended_policies,
              recommended_labels, created_by, created_at, updated_at, enabled)
         VALUES ($1, '{account,record}', $2, $3, '{}', '{}', 'did:plc:adminzaaaaaaaaaaaaaaaaaa',
                 clock_timestamp(), clock_timestamp(), $4)
         RETURNING id",
    )
    .bind(name)
    .bind(vec![SPAM])
    .bind(tags)
    .bind(enabled)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn where_is(pool: &PgPool, id: i64) -> (i32, String, bool) {
    sqlx::query_as("SELECT queue_id, status, queued_at IS NOT NULL FROM report WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Delete with migration moves only non-closed reports, status unchanged;
/// a `queued` report moved to `-1` stays `queued`; self-migration and a
/// missing target are refused; more than one batch works.
#[crate::testing::cairn_test]
async fn deleting(pool: PgPool) {
    let a = queue(&pool, "A", &[], true).await;
    let b = queue(&pool, "B", &[], true).await;
    let s = TestSubject::account("did:plc:szaaaaaaaaaaaaaaaaaaaaaa");
    let (queued, _) = ReportFixture::new(&s)
        .status("queued")
        .queue(a)
        .insert(&pool)
        .await;
    let (escalated, _) = ReportFixture::new(&s)
        .status("escalated")
        .queue(a)
        .insert(&pool)
        .await;
    let (closed, _) = ReportFixture::new(&s)
        .status("closed")
        .queue(a)
        .insert(&pool)
        .await;
    for (q, target, err) in [
        (a, Some(a), "InvalidRequest"),
        (a, Some(999), "QueueNotFound"),
        (999, None, "QueueNotFound"),
    ] {
        let e = delete_queue_as(
            &pool,
            1,
            q,
            target,
            "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa",
            Role::Moderator,
        )
        .await
        .unwrap_err();
        assert_eq!(&*e.body().error, err);
    }
    let e = delete_queue_as(
        &pool,
        1,
        a,
        None,
        "did:plc:tzaaaaaaaaaaaaaaaaaaaaaa",
        Role::Triage,
    )
    .await
    .unwrap_err();
    assert_eq!(e.status().as_u16(), 401);
    assert_eq!(where_is(&pool, queued).await.0, a, "nothing moved");

    let n = delete_queue_as(
        &pool,
        1,
        a,
        Some(b),
        "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa",
        Role::Moderator,
    )
    .await
    .unwrap();
    assert_eq!(n, 2);
    assert_eq!(where_is(&pool, queued).await, (b, "queued".into(), true));
    assert_eq!(
        where_is(&pool, escalated).await,
        (b, "escalated".into(), true)
    );
    assert_eq!(where_is(&pool, closed).await.0, a, "closed reports stay");
    let deleted: bool =
        sqlx::query_scalar("SELECT deleted_at IS NOT NULL FROM report_queue WHERE id = $1")
            .bind(a)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(deleted);
    let e = delete_queue_as(
        &pool,
        1,
        a,
        None,
        "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa",
        Role::Moderator,
    )
    .await
    .unwrap_err();
    assert_eq!(&*e.body().error, "QueueNotFound", "already deleted");

    // To -1: a queued report stays queued; 1 100 reports in three batches.
    let mut many = Vec::new();
    for _ in 0..1100 {
        many.push(
            ReportFixture::new(&s)
                .status("queued")
                .queue(b)
                .insert(&pool)
                .await
                .0,
        );
    }
    let n = delete_queue_as(
        &pool,
        1,
        b,
        None,
        "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa",
        Role::Moderator,
    )
    .await
    .unwrap();
    assert_eq!(n, 1102);
    assert_eq!(where_is(&pool, many[0]).await, (-1, "queued".into(), false));
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM report WHERE queue_id = $1 AND status <> 'closed'",
    )
    .bind(b)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(left, 0, "no non-closed report remains in the deleted queue");
}

/// A strict queue hidden from the caller cannot be deleted.
#[crate::testing::cairn_test]
async fn a_hidden_queue_is_not_found(pool: PgPool) {
    let a = queue(&pool, "A", &[], true).await;
    sqlx::query("UPDATE report_queue SET strict_access = true WHERE id = $1")
        .bind(a)
        .execute(&pool)
        .await
        .unwrap();
    let e = delete_queue_as(
        &pool,
        1,
        a,
        None,
        "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa",
        Role::Moderator,
    )
    .await
    .unwrap_err();
    assert_eq!(&*e.body().error, "QueueNotFound");
    assert!(
        delete_queue_as(
            &pool,
            1,
            a,
            None,
            "did:plc:adminzaaaaaaaaaaaaaaaaaa",
            Role::Admin
        )
        .await
        .is_ok()
    );
}

/// `reassignQueue`'s error cases and status rule, through the router.
#[crate::testing::cairn_test]
async fn reassigning(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:tzaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let a = queue(&pool, "A", &[], true).await;
    let off = queue(&pool, "Off", &["x"], false).await;
    let s = TestSubject::account("did:plc:szaaaaaaaaaaaaaaaaaaaaaa");
    let (open, _) = ReportFixture::new(&s).insert(&pool).await;
    let (closed, _) = ReportFixture::new(&s).status("closed").insert(&pool).await;
    let post = |body: Value| {
        let e = &e;
        let t = &t;
        async move { e.post(REASSIGN_QUEUE, &body, Some(t)).await }
    };
    for (body, err) in [
        (json!({"reportId": open, "queueId": 999}), "QueueNotFound"),
        (json!({"reportId": open, "queueId": off}), "QueueDisabled"),
        (
            json!({"reportId": open + 99, "queueId": a}),
            "ReportNotFound",
        ),
        (json!({"reportId": closed, "queueId": a}), "ReportClosed"),
        (
            json!({"reportId": open, "queueId": -1}),
            "AlreadyInTargetQueue",
        ),
    ] {
        let (s, v) = post(body.clone()).await;
        assert_eq!((s, v["error"].as_str()), (400, Some(err)), "{body}");
    }
    let (s, v) = post(json!({"reportId": open, "queueId": a, "comment": "move"})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["report"]["status"], "queued");
    assert_eq!(v["report"]["queue"]["id"], a);
    assert_eq!(where_is(&pool, open).await, (a, "queued".into(), true));
    let (s, _) = post(json!({"reportId": open, "queueId": -1})).await;
    assert_eq!(s, 200);
    assert_eq!(where_is(&pool, open).await, (-1, "open".into(), false));
    let acts: Vec<(String, Option<String>, Option<String>, Value)> = sqlx::query_as(
        "SELECT activity_type, previous_status, internal_note, meta FROM report_activity
         WHERE report_id = $1 ORDER BY id",
    )
    .bind(open)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(acts.len(), 2);
    assert_eq!(acts[0].0, "queueActivity");
    assert_eq!(acts[0].1.as_deref(), Some("open"));
    assert_eq!(acts[0].2.as_deref(), Some("move"));
    assert_eq!(acts[0].3, json!({"fromQueueId": -1, "toQueueId": a}));
    assert_eq!(acts[1].3, json!({"fromQueueId": a, "toQueueId": -1}));
    // An escalated report keeps its status.
    let subj = TestSubject::account("did:plc:szaaaaaaaaaaaaaaaaaaaaaa");
    let (esc, _) = ReportFixture::new(&subj)
        .status("escalated")
        .insert(&pool)
        .await;
    post(json!({"reportId": esc, "queueId": a})).await;
    assert_eq!(where_is(&pool, esc).await, (a, "escalated".into(), true));
}

/// `routeReports`: range checks, re-resolving `-1` reports (open ones move
/// to `queued`), unmatched rows rewritten, a routing note for a tag match,
/// no `queueActivity`.
#[crate::testing::cairn_test]
async fn routing(pool: PgPool) {
    let s = TestSubject::account("did:plc:vipzaaaaaaaaaaaaaaaaaaaa");
    let (early, _) = ReportFixture::new(&s).insert(&pool).await;
    let (esc, _) = ReportFixture::new(&s)
        .status("escalated")
        .insert(&pool)
        .await;
    let (other, _) = ReportFixture::new(&TestSubject::account("did:plc:xzaaaaaaaaaaaaaaaaaaaaaa"))
        .reason("tools.ozone.report.defs#reasonRude")
        .insert(&pool)
        .await;
    let (closed, _) = ReportFixture::new(&s).status("closed").insert(&pool).await;
    for (a, b, err) in [
        (5, 4, "InvalidRequest"),
        (1, 5001, "OutOfRange"),
        // A span past what an `i64` holds.
        (i64::MIN, i64::MAX, "OutOfRange"),
        (-1, i64::MAX, "OutOfRange"),
        (i64::MIN, 0, "OutOfRange"),
    ] {
        let e = route_reports_as(&pool, 1, a, b, Role::Moderator, "did:web:svc")
            .await
            .unwrap_err();
        assert_eq!(&*e.body().error, err);
    }
    assert!(
        route_reports_as(&pool, 1, 1, 5000, Role::Moderator, "did:web:svc")
            .await
            .is_ok()
    );
    let e = route_reports_as(&pool, 1, 1, 2, Role::Triage, "did:web:svc")
        .await
        .unwrap_err();
    assert_eq!(e.status().as_u16(), 401);
    let q = queue(&pool, "VIP", &["vip"], true).await;
    sqlx::query(
        "INSERT INTO moderation_subject_status
             (did, record_path, review_state, tags, created_at, updated_at)
         VALUES ('did:plc:vipzaaaaaaaaaaaaaaaaaaaa', '', 'none', '{vip}', clock_timestamp(), clock_timestamp())",
    )
    .execute(&pool)
    .await
    .unwrap();
    let r = route_reports_as(&pool, 1, early, closed, Role::Moderator, "did:web:svc")
        .await
        .unwrap();
    assert_eq!(
        r,
        Routed {
            assigned: 2,
            unmatched: 1
        }
    );
    assert_eq!(where_is(&pool, early).await, (q, "queued".into(), true));
    assert_eq!(where_is(&pool, esc).await, (q, "escalated".into(), true));
    assert_eq!(where_is(&pool, other).await, (-1, "open".into(), false));
    assert_eq!(where_is(&pool, closed).await.0, -1, "closed untouched");
    let acts: Vec<(String, String)> =
        sqlx::query_as("SELECT activity_type, created_by FROM report_activity ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        acts,
        vec![
            ("noteActivity".to_owned(), "did:web:svc".to_owned()),
            ("noteActivity".to_owned(), "did:web:svc".to_owned())
        ],
        "routing notes, no queueActivity"
    );
}
