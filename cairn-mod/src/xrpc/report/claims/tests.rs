//! Report claims.

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::testing::skew;
use crate::xrpc::tests::env;

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

async fn report(pool: &PgPool, id: i64) -> (String, Option<String>) {
    sqlx::query_as("SELECT status, assigned_to FROM report WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn activities(pool: &PgPool, id: i64) -> Vec<(String, Option<String>, Option<Value>)> {
    sqlx::query_as(
        "SELECT activity_type, previous_status, meta FROM report_activity
         WHERE report_id = $1 ORDER BY id",
    )
    .bind(id)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn queue(pool: &PgPool, enabled: bool) -> i32 {
    sqlx::query_scalar(
        "INSERT INTO report_queue
             (name, subject_types, report_types, recommended_policies, recommended_labels,
              created_by, created_at, updated_at, enabled)
         VALUES (gen_random_uuid()::text, '{account}', '{}', '{}', '{}', 'did:plc:adminzaaaaaaaaaaaaaaaaaa',
                 clock_timestamp(), clock_timestamp(), $1)
         RETURNING id",
    )
    .bind(enabled)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Two members claim one report at the same moment: one claim row,
/// the other `AlreadyAssigned`; the holder extends its own.
#[crate::testing::cairn_test]
async fn simultaneous_temporary_claims(pool: PgPool) {
    let e = env(&pool).await;
    let a = e
        .member("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let b = e
        .member("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let (r, _) = ReportFixture::new(&TestSubject::account("did:plc:szaaaaaaaaaaaaaaaaaaaaaa"))
        .insert(&pool)
        .await;
    let body = json!({"reportId": r});
    let (ra, rb) = tokio::join!(
        e.post(ASSIGN_MODERATOR, &body, Some(&a)),
        e.post(ASSIGN_MODERATOR, &body, Some(&b))
    );
    let mut codes = [ra.0, rb.0];
    codes.sort_unstable();
    assert_eq!(codes, [200, 400], "{ra:?} {rb:?}");
    let loser = if ra.0 == 400 { &ra.1 } else { &rb.1 };
    assert_eq!(loser["error"], "AlreadyAssigned");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderator_assignment").await,
        1
    );
    let winner = if ra.0 == 200 { &a } else { &b };
    let won = if ra.0 == 200 { &ra.1 } else { &rb.1 };
    let first_end = won["endAt"].clone();
    let (s, v) = e.post(ASSIGN_MODERATOR, &body, Some(winner)).await;
    assert_eq!(s, 200);
    assert!(v["endAt"].as_str() >= first_end.as_str(), "extended");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderator_assignment").await,
        1
    );
    // A temporary claim writes no activity and touches no report column.
    assert!(activities(&pool, r).await.is_empty());
    assert_eq!(report(&pool, r).await, ("open".to_owned(), None));
}

/// A permanent claim sets `assigned_to`, writes an `assignmentActivity` and
/// moves `open → assigned`; one of an escalated report succeeds, leaves it
/// `escalated` and writes no activity; a temporary claim is upgraded;
/// another's permanent claim is `AlreadyAssigned`.
#[crate::testing::cairn_test]
async fn permanent_claims(pool: PgPool) {
    let e = env(&pool).await;
    let a = e
        .member("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let b = e
        .member("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let (r, _) = ReportFixture::new(&TestSubject::account("did:plc:szaaaaaaaaaaaaaaaaaaaaaa"))
        .insert(&pool)
        .await;
    // b's viewer claim, then a's permanent claim takes it over.
    let (s, _) = e
        .post(ASSIGN_MODERATOR, &json!({"reportId": r}), Some(&b))
        .await;
    assert_eq!(s, 200);
    let (s, v) = e
        .post(
            ASSIGN_MODERATOR,
            &json!({"reportId": r, "isPermanent": true}),
            Some(&a),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["did"], "did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
    assert!(v.get("endAt").is_none(), "permanent");
    assert_eq!(v["moderator"]["did"], "did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderator_assignment").await,
        1,
        "the temporary claim became the permanent one"
    );
    assert_eq!(
        report(&pool, r).await,
        (
            "assigned".to_owned(),
            Some("did:plc:azaaaaaaaaaaaaaaaaaaaaaa".to_owned())
        )
    );
    assert_eq!(
        activities(&pool, r).await,
        vec![(
            "assignmentActivity".to_owned(),
            Some("open".to_owned()),
            Some(json!({"assignedTo": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa"}))
        )]
    );
    // Again: kept, no new activity (already assigned).
    let (s, _) = e
        .post(
            ASSIGN_MODERATOR,
            &json!({"reportId": r, "isPermanent": true}),
            Some(&a),
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(activities(&pool, r).await.len(), 1);
    // Another's permanent claim, permanent or temporary.
    for perm in [true, false] {
        let (s, v) = e
            .post(
                ASSIGN_MODERATOR,
                &json!({"reportId": r, "isPermanent": perm}),
                Some(&b),
            )
            .await;
        assert_eq!((s, v["error"].as_str()), (400, Some("AlreadyAssigned")));
    }
    // An escalated report: claimed, stays escalated, no activity.
    let (esc, _) = ReportFixture::new(&TestSubject::account("did:plc:tzaaaaaaaaaaaaaaaaaaaaaa"))
        .status("escalated")
        .insert(&pool)
        .await;
    let (s, _) = e
        .post(
            ASSIGN_MODERATOR,
            &json!({"reportId": esc, "isPermanent": true}),
            Some(&b),
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(
        report(&pool, esc).await,
        (
            "escalated".to_owned(),
            Some("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa".to_owned())
        )
    );
    assert!(activities(&pool, esc).await.is_empty());
}

/// Another DID needs an admin (`403`, no row); a non-member's
/// claim, a missing report and a disabled queue are `400
/// InvalidAssignment`; an admin may claim for a member.
#[crate::testing::cairn_test]
async fn claim_refusals(pool: PgPool) {
    let e = env(&pool).await;
    let m = e
        .member("did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    let admin = e
        .member("did:plc:adminzaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    e.member("did:plc:otherzaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let (r, _) = ReportFixture::new(&TestSubject::account("did:plc:szaaaaaaaaaaaaaaaaaaaaaa"))
        .insert(&pool)
        .await;
    let off = queue(&pool, false).await;
    for (who, body, want) in [
        (
            &m,
            json!({"reportId": r, "did": "did:plc:otherzaaaaaaaaaaaaaaaaaa"}),
            (403, "Forbidden"),
        ),
        (
            &admin,
            json!({"reportId": r, "did": "did:plc:nobodyzaaaaaaaaaaaaaaaaa"}),
            (400, "InvalidAssignment"),
        ),
        (&m, json!({"reportId": r + 9}), (400, "InvalidAssignment")),
        (
            &m,
            json!({"reportId": r, "queueId": off}),
            (400, "InvalidAssignment"),
        ),
    ] {
        let (s, v) = e.post(ASSIGN_MODERATOR, &body, Some(who)).await;
        assert_eq!((s, v["error"].as_str()), (want.0, Some(want.1)), "{body}");
    }
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderator_assignment").await,
        0
    );
    let (s, v) = e
        .post(
            ASSIGN_MODERATOR,
            &json!({"reportId": r, "did": "did:plc:otherzaaaaaaaaaaaaaaaaaa", "isPermanent": true}),
            Some(&admin),
        )
        .await;
    assert_eq!(
        (s, v["did"].as_str()),
        (200, Some("did:plc:otherzaaaaaaaaaaaaaaaaaa"))
    );
    // The activity is the admin's.
    let by: String = sqlx::query_scalar("SELECT created_by FROM report_activity")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(by, "did:plc:adminzaaaaaaaaaaaaaaaaaa");
}

/// Unclaim of a queue claim requeues it with a `queueActivity`; of one
/// without a queue reopens it; triage can unclaim another's claim; no
/// active claim is `400 InvalidAssignment`.
#[crate::testing::cairn_test]
async fn unclaiming(pool: PgPool) {
    let e = env(&pool).await;
    let a = e
        .member("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    let t = e
        .member("did:plc:tzaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let q = queue(&pool, true).await;
    let (r, _) = ReportFixture::new(&TestSubject::account("did:plc:szaaaaaaaaaaaaaaaaaaaaaa"))
        .status("queued")
        .queue(q)
        .insert(&pool)
        .await;
    let (s, _) = e
        .post(
            ASSIGN_MODERATOR,
            &json!({"reportId": r, "queueId": q, "isPermanent": true}),
            Some(&a),
        )
        .await;
    assert_eq!(s, 200);
    let (s, v) = e
        .post(UNASSIGN_MODERATOR, &json!({"reportId": r}), Some(&t))
        .await;
    assert_eq!(s, 200, "{v}");
    assert!(v["endAt"].is_string(), "ended");
    assert_eq!(report(&pool, r).await, ("queued".to_owned(), None));
    let acts = activities(&pool, r).await;
    assert_eq!(acts.len(), 3, "{acts:?}");
    assert_eq!(acts[1].0, "queueActivity");
    assert_eq!(acts[1].1.as_deref(), Some("assigned"));
    assert_eq!(acts[2].0, "unassignmentActivity");
    assert_eq!(
        acts[2].2,
        Some(json!({"unassignedFrom": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "nextStatus": "queued"}))
    );
    let note: String = sqlx::query_scalar(
        "SELECT internal_note FROM report_activity WHERE activity_type = 'unassignmentActivity'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        note,
        "Report unassigned from did:plc:azaaaaaaaaaaaaaaaaaaaaaa."
    );
    let (s, v) = e
        .post(UNASSIGN_MODERATOR, &json!({"reportId": r}), Some(&t))
        .await;
    assert_eq!((s, v["error"].as_str()), (400, Some("InvalidAssignment")));
    let (s, v) = e
        .post(UNASSIGN_MODERATOR, &json!({"reportId": r + 9}), Some(&t))
        .await;
    assert_eq!((s, v["error"].as_str()), (400, Some("InvalidAssignment")));

    // Without a queue on the claim: back to open.
    let (r2, _) = ReportFixture::new(&TestSubject::account("did:plc:uzaaaaaaaaaaaaaaaaaaaaaa"))
        .insert(&pool)
        .await;
    e.post(
        ASSIGN_MODERATOR,
        &json!({"reportId": r2, "isPermanent": true}),
        Some(&a),
    )
    .await;
    e.post(UNASSIGN_MODERATOR, &json!({"reportId": r2}), Some(&a))
        .await;
    assert_eq!(report(&pool, r2).await, ("open".to_owned(), None));
    let acts = activities(&pool, r2).await;
    assert_eq!(
        acts.iter().map(|a| a.0.as_str()).collect::<Vec<_>>(),
        ["assignmentActivity", "unassignmentActivity"]
    );
    // An expired temporary claim is not active.
    let (r3, _) = ReportFixture::new(&TestSubject::account("did:plc:wzaaaaaaaaaaaaaaaaaaaaaa"))
        .insert(&pool)
        .await;
    sqlx::query(
        "INSERT INTO moderator_assignment (did, report_id, start_at, end_at)
         VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', $1, clock_timestamp() - interval '1 hour',
                 clock_timestamp() - interval '1 minute')",
    )
    .bind(r3)
    .execute(&pool)
    .await
    .unwrap();
    let (s, _) = e
        .post(UNASSIGN_MODERATOR, &json!({"reportId": r3}), Some(&t))
        .await;
    assert_eq!(s, 400);
    let (s, _) = e
        .post(ASSIGN_MODERATOR, &json!({"reportId": r3}), Some(&t))
        .await;
    assert_eq!(s, 200, "an expired claim does not block");
}

/// A permanent claim clears `purging_at`; a temporary one does not.
#[crate::testing::cairn_test]
async fn a_permanent_claim_stops_a_purge(pool: PgPool) {
    let e = env(&pool).await;
    let a = e
        .member("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let (r, _) = ReportFixture::new(&TestSubject::account("did:plc:gonezaaaaaaaaaaaaaaaaaaa"))
        .insert(&pool)
        .await;
    sqlx::query(
        "INSERT INTO tracked_account (did, purging_at) VALUES ('did:plc:gonezaaaaaaaaaaaaaaaaaaa', clock_timestamp())",
    )
    .execute(&pool)
    .await
    .unwrap();
    let purging = || async {
        sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
            "SELECT purging_at FROM tracked_account WHERE did = 'did:plc:gonezaaaaaaaaaaaaaaaaaaa'",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    e.post(ASSIGN_MODERATOR, &json!({"reportId": r}), Some(&a))
        .await;
    assert!(purging().await.is_some(), "a viewer claim holds nothing");
    e.post(
        ASSIGN_MODERATOR,
        &json!({"reportId": r, "isPermanent": true}),
        Some(&a),
    )
    .await;
    assert_eq!(purging().await, None);
}

/// `getAssignments`: `onlyActive` (default), `reportIds`, `dids`, the
/// 50-value bound, and keyset paging with permanent claims first.
#[crate::testing::cairn_test]
async fn listing_claims(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:tzaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let mut reports = Vec::new();
    for i in 0..7 {
        reports.push(
            ReportFixture::new(&TestSubject::account(&crate::testing::plc(&format!(
                "s{i}"
            ))))
            .insert(&pool)
            .await
            .0,
        );
    }
    for (i, r) in reports.iter().enumerate() {
        let end = match i % 3 {
            0 => "NULL",
            1 => "clock_timestamp() + interval '5 minutes'",
            _ => "clock_timestamp() - interval '5 minutes'",
        };
        sqlx::query(&format!(
            "INSERT INTO moderator_assignment (did, report_id, start_at, end_at)
             VALUES ($1, $2, clock_timestamp() - interval '1 hour', {end})"
        ))
        .bind(if i < 4 {
            "did:plc:xzaaaaaaaaaaaaaaaaaaaaaa"
        } else {
            "did:plc:yzaaaaaaaaaaaaaaaaaaaaaa"
        })
        .bind(r)
        .execute(&pool)
        .await
        .unwrap();
    }
    let ids = |v: &Value| -> Vec<i64> {
        v["assignments"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["reportId"].as_i64().unwrap())
            .collect()
    };
    let (_, v) = e.get(GET_ASSIGNMENTS, "", Some(&t)).await;
    let mut active = ids(&v);
    active.sort_unstable();
    let want: Vec<i64> = reports
        .iter()
        .enumerate()
        .filter(|(i, _)| i % 3 != 2)
        .map(|(_, r)| *r)
        .collect();
    assert_eq!(active, want);
    let (_, v) = e.get(GET_ASSIGNMENTS, "onlyActive=false", Some(&t)).await;
    assert_eq!(ids(&v).len(), 7);
    let (_, v) = e
        .get(
            GET_ASSIGNMENTS,
            "dids=did:plc:yzaaaaaaaaaaaaaaaaaaaaaa&onlyActive=false",
            Some(&t),
        )
        .await;
    assert_eq!(ids(&v).len(), 3);
    let (_, v) = e
        .get(
            GET_ASSIGNMENTS,
            &format!("reportIds={}&reportIds={}", reports[0], reports[2]),
            Some(&t),
        )
        .await;
    assert_eq!(ids(&v), vec![reports[0]], "the expired one is not active");
    let many: String = (0..51).map(|i| format!("&reportIds={i}")).collect();
    let (s, _) = e.get(GET_ASSIGNMENTS, &many[1..], Some(&t)).await;
    assert_eq!(s, 400);
    // Paging: permanent first, then by end_at descending, nothing lost.
    let mut got = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut q = "onlyActive=false&limit=2".to_owned();
        if let Some(c) = &cursor {
            q.push_str(&format!("&cursor={c}"));
        }
        let (s, v) = e.get(GET_ASSIGNMENTS, &q, Some(&t)).await;
        assert_eq!(s, 200, "{v}");
        got.extend(
            v["assignments"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| (a.get("endAt").is_none(), a["reportId"].as_i64().unwrap())),
        );
        match v["cursor"].as_str() {
            Some(c) => cursor = Some(c.to_owned()),
            None => break,
        }
    }
    assert_eq!(got.len(), 7);
    assert!(got[..3].iter().all(|(perm, _)| *perm), "{got:?}");
}

/// Expiry on the database clock with a skewed host: a temporary claim
/// lasts `report_claim_minutes` from the database's now.
#[crate::testing::cairn_test]
async fn claim_times_on_a_skewed_host(pool: PgPool) {
    let url = crate::testing::db_url(&pool).await;
    for offset in skew::SKEWS {
        skew::run_skewed("xrpc::report::claims::tests::skewed_child", offset, &url);
    }
}

#[tokio::test]
#[ignore = "run by claim_times_on_a_skewed_host in a child process"]
async fn skewed_child() {
    let Some((url, offset)) = skew::child_env() else {
        return;
    };
    let pool = crate::db::connect(&url).await.unwrap();
    skew::assert_skewed(&pool, offset).await;
    let (r, _) = ReportFixture::new(&TestSubject::account(&crate::testing::plc(&format!(
        "k{}",
        offset.abs()
    ))))
    .insert(&pool)
    .await;
    let c = Claim {
        report_id: r,
        did: "did:plc:azaaaaaaaaaaaaaaaaaaaaaa".into(),
        queue_id: None,
        permanent: false,
    };
    let before = skew::db_clock(&pool).await;
    let row = claim_as(&pool, &c, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", 5)
        .await
        .unwrap();
    let after = skew::db_clock(&pool).await;
    skew::assert_db_time(row.start_at, before, after);
    assert_eq!(row.end_at, Some(row.start_at + Duration::minutes(5)));
    skew::ok();
}
