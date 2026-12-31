//! The report layer's surface: every
//! report-layer NSID is routed, the stats calls are routed, every other
//! `tools.ozone.report.*` / `queue.*` NSID answers `501`, and
//! `listOnlineMembers` counts manual report activity.

use serde_json::json;
use sqlx::PgPool;

use crate::auth::roles::Role;
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::xrpc::tests::env;

/// The report-layer NSIDs, by method.
const QUERIES: [&str; 8] = [
    "tools.ozone.report.queryReports",
    "tools.ozone.report.getReport",
    "tools.ozone.report.getLatestReport",
    "tools.ozone.report.listActivities",
    "tools.ozone.report.queryActivities",
    "tools.ozone.report.getAssignments",
    "tools.ozone.queue.listQueues",
    "tools.ozone.queue.getAssignments",
];
const PROCEDURES: [&str; 12] = [
    "tools.ozone.report.createActivity",
    "tools.ozone.report.closeReports",
    "tools.ozone.report.closeReport",
    "tools.ozone.report.assignModerator",
    "tools.ozone.report.unassignModerator",
    "tools.ozone.report.reassignQueue",
    "tools.ozone.queue.createQueue",
    "tools.ozone.queue.updateQueue",
    "tools.ozone.queue.deleteQueue",
    "tools.ozone.queue.routeReports",
    "tools.ozone.queue.assignModerator",
    "tools.ozone.queue.unassignModerator",
];

#[crate::testing::cairn_test]
async fn every_report_layer_and_stats_nsid_is_routed_and_others_are_501(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:tzaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    for nsid in QUERIES {
        let (s, v) = e.get(nsid, "", Some(&t)).await;
        assert_ne!(s, 501, "{nsid}: {v}");
        assert_ne!(v["error"], "MethodNotImplemented", "{nsid}");
    }
    for nsid in PROCEDURES {
        let (s, v) = e.post(nsid, &json!({}), Some(&t)).await;
        assert_ne!(s, 501, "{nsid}: {v}");
        assert_ne!(v["error"], "MethodNotImplemented", "{nsid}");
    }
    // The stats calls are served.
    for nsid in [
        "tools.ozone.report.getLiveStats",
        "tools.ozone.report.getHistoricalStats",
        "tools.ozone.report.getStatGroupDetails",
        "tools.ozone.moderation.getReporterStats",
        "tools.ozone.moderation.getAccountTimeline",
    ] {
        let (s, v) = e.get(nsid, "", Some(&t)).await;
        assert_ne!(s, 501, "{nsid}: {v}");
    }
    let (s, v) = e
        .post("tools.ozone.report.refreshStats", &json!({}), Some(&t))
        .await;
    assert_ne!(s, 501, "refreshStats: {v}");
    for nsid in [
        "tools.ozone.queue.somethingElse",
        "tools.ozone.report.somethingElse",
    ] {
        let (s, v) = e.get(nsid, "", Some(&t)).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (501, Some("MethodNotImplemented")),
            "{nsid}"
        );
    }
}

/// Each moderation labeler's origin reads and
/// writes its own report layer: its reports and activities, its queues
/// (names unique per labeler), its claims; another labeler's ids answer as
/// missing ones do.
#[crate::testing::cairn_test]
async fn each_labelers_origin_sees_only_its_own_report_layer(pool: PgPool) {
    use serde_json::Value;
    let e = env(&pool).await;
    let l2 = e.second_labeler().await;
    let l2_id = l2.state.origin.labeler_id;
    let m = e
        .member("did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    let (r1, _) = ReportFixture::new(&TestSubject::account("did:plc:slzaaaaaaaaaaaaaaaaaaaaa"))
        .insert(&pool)
        .await;
    let (r2, ev2) = ReportFixture::new(&TestSubject::account("did:plc:s2zaaaaaaaaaaaaaaaaaaaaa"))
        .insert(&pool)
        .await;
    for (table, id) in [("report", r2), ("moderation_event", ev2)] {
        sqlx::query(&format!("UPDATE {table} SET labeler_id = $2 WHERE id = $1"))
            .bind(id)
            .bind(l2_id)
            .execute(&pool)
            .await
            .unwrap();
    }
    let ids = |v: &Value, key: &str| -> Vec<i64> {
        v[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_i64().unwrap())
            .collect()
    };
    let q = "tools.ozone.report.queryReports";
    let (s, v) = e.get(q, "status=open", Some(&m)).await;
    assert_eq!((s, ids(&v, "reports")), (200, vec![r1]), "{v}");
    let (s, v) = l2.get(q, "status=open", Some(&m)).await;
    assert_eq!((s, ids(&v, "reports")), (200, vec![r2]), "{v}");
    let (_, v) = l2
        .get("tools.ozone.report.getLatestReport", "", Some(&m))
        .await;
    assert_eq!(v["report"]["id"], r2);
    // getReport: another labeler's report is NotFound, as a missing one.
    let get = "tools.ozone.report.getReport";
    let (s, v) = l2.get(get, &format!("id={r1}"), Some(&m)).await;
    assert_eq!((s, v["error"].as_str()), (400, Some("NotFound")), "{v}");
    let (s, v) = e.get(get, &format!("id={r2}"), Some(&m)).await;
    assert_eq!((s, v["error"].as_str()), (400, Some("NotFound")), "{v}");
    let (s, v) = l2.get(get, &format!("id={r2}"), Some(&m)).await;
    assert_eq!((s, v["id"].as_i64()), (200, Some(r2)), "{v}");
    // createActivity on the other labeler's report writes nothing.
    let note = json!({
        "reportId": r1,
        "activity": {"$type": format!("{}noteActivity", crate::model::reports::ACTIVITY_TYPE_PREFIX)},
        "internalNote": "x",
    });
    let (s, v) = l2
        .post("tools.ozone.report.createActivity", &note, Some(&m))
        .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (400, Some("ReportNotFound")),
        "{v}"
    );
    let (s, _) = e
        .post("tools.ozone.report.createActivity", &note, Some(&m))
        .await;
    assert_eq!(s, 200);
    let (_, v) = l2
        .get("tools.ozone.report.queryActivities", "", Some(&m))
        .await;
    assert!(ids(&v, "activities").is_empty(), "{v}");
    // A claim of the other labeler's report is refused.
    let (s, v) = l2
        .post(
            "tools.ozone.report.assignModerator",
            &json!({"reportId": r1}),
            Some(&m),
        )
        .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (400, Some("InvalidAssignment")),
        "{v}"
    );
    // Queues: the same name in both labelers; each lists its own; another
    // labeler's queue is QueueNotFound.
    let queue = json!({
        "name": "Spam",
        "subjectTypes": ["account"],
        "reportTypes": ["tools.ozone.report.defs#reasonMisleadingSpam"],
    });
    let create = "tools.ozone.queue.createQueue";
    let (s, v1) = e.post(create, &queue, Some(&m)).await;
    assert_eq!(s, 200, "{v1}");
    let (s, v2) = l2.post(create, &queue, Some(&m)).await;
    assert_eq!(s, 200, "{v2}");
    let (q1, q2) = (
        v1["queue"]["id"].as_i64().unwrap(),
        v2["queue"]["id"].as_i64().unwrap(),
    );
    let owner: i64 = sqlx::query_scalar("SELECT labeler_id FROM report_queue WHERE id = $1")
        .bind(i32::try_from(q2).unwrap())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(owner, l2_id);
    let list = "tools.ozone.queue.listQueues";
    let (_, v) = e.get(list, "", Some(&m)).await;
    assert_eq!(ids(&v, "queues"), [q1]);
    let (_, v) = l2.get(list, "", Some(&m)).await;
    assert_eq!(ids(&v, "queues"), [q2]);
    let (s, v) = l2
        .post(
            "tools.ozone.queue.updateQueue",
            &json!({"queueId": q1, "enabled": false}),
            Some(&m),
        )
        .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (400, Some("QueueNotFound")),
        "{v}"
    );
    let (s, v) = l2
        .post(
            "tools.ozone.report.reassignQueue",
            &json!({"reportId": r2, "queueId": q1}),
            Some(&m),
        )
        .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (400, Some("QueueNotFound")),
        "{v}"
    );
    let (s, v) = l2
        .post(
            "tools.ozone.queue.assignModerator",
            &json!({"queueId": q1, "did": "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa"}),
            Some(&m),
        )
        .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (400, Some("InvalidAssignment")),
        "{v}"
    );
}

/// A member active only through a manual note is online; an automated
/// activity does not count.
#[crate::testing::cairn_test]
async fn online_members_count_manual_activity(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:tzaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    e.member("did:plc:noterzaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    e.member("did:plc:botzaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let (r, _) = ReportFixture::new(&TestSubject::account("did:plc:szaaaaaaaaaaaaaaaaaaaaaa"))
        .insert(&pool)
        .await;
    for (by, auto) in [
        ("did:plc:noterzaaaaaaaaaaaaaaaaaa", false),
        ("did:plc:botzaaaaaaaaaaaaaaaaaaaa", true),
    ] {
        sqlx::query(
            "INSERT INTO report_activity
                 (report_id, activity_type, is_automated, created_by, created_at)
             VALUES ($1, 'noteActivity', $2, $3, clock_timestamp())",
        )
        .bind(r)
        .bind(auto)
        .bind(by)
        .execute(&pool)
        .await
        .unwrap();
    }
    // An old manual note is outside the window.
    e.member("did:plc:oldzaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    sqlx::query(
        "INSERT INTO report_activity
             (report_id, activity_type, is_automated, created_by, created_at)
         VALUES ($1, 'noteActivity', false, 'did:plc:oldzaaaaaaaaaaaaaaaaaaaa',
                 clock_timestamp() - interval '1 hour')",
    )
    .bind(r)
    .execute(&pool)
    .await
    .unwrap();
    let (s, v) = e
        .get(crate::xrpc::team::LIST_ONLINE_MEMBERS, "", Some(&t))
        .await;
    assert_eq!(s, 200, "{v}");
    let dids: Vec<&str> = v["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["did"].as_str().unwrap())
        .collect();
    assert_eq!(dids, ["did:plc:noterzaaaaaaaaaaaaaaaaaa"]);
}

/// `queryModeratorActivity`: an admin's, `403` for a moderator; one
/// moderator's manual activities newest first, an automated one left out,
/// paged by its cursor; a start not before the end is `400`.
#[crate::testing::cairn_test]
async fn moderator_activity_lists_one_moderators_manual_history(pool: PgPool) {
    use crate::xrpc::report::moderator_activity::QUERY_MODERATOR_ACTIVITY as NSID;
    let e = env(&pool).await;
    let admin = e
        .member("did:plc:adminzaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    let m = e
        .member("did:plc:modzaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    let (r, _) = ReportFixture::new(&TestSubject::account("did:plc:szaaaaaaaaaaaaaaaaaaaaaa"))
        .insert(&pool)
        .await;
    for (n, auto) in [(1, false), (2, true), (3, false)] {
        sqlx::query(
            "INSERT INTO report_activity
                 (report_id, activity_type, is_automated, created_by, created_at)
             VALUES ($1, 'noteActivity', $2, 'did:plc:modzaaaaaaaaaaaaaaaaaaaa',
                     timestamptz '2026-11-20T10:00:00Z' + $3 * interval '1 minute')",
        )
        .bind(r)
        .bind(auto)
        .bind(f64::from(n))
        .execute(&pool)
        .await
        .unwrap();
    }
    let q = |extra: &str| {
        format!(
            "moderator=did:plc:modzaaaaaaaaaaaaaaaaaaaa&createdAfter=2026-11-20T00:00:00Z\
             &createdBefore=2026-11-21T00:00:00Z{extra}"
        )
    };
    let (s, v) = e.get(NSID, &q(""), Some(&m)).await;
    assert_eq!((s, v["error"].as_str()), (403, Some("Forbidden")), "{v}");
    let (s, v) = e.get(NSID, &q("&limit=1"), Some(&admin)).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["rows"].as_array().unwrap().len(), 1);
    assert_eq!(v["rows"][0]["source"], "activity");
    assert_eq!(v["rows"][0]["createdAt"], "2026-11-20T10:03:00.000Z");
    let cursor = v["cursor"].as_str().unwrap().to_owned();
    let (_, v) = e
        .get(NSID, &q(&format!("&limit=1&cursor={cursor}")), Some(&admin))
        .await;
    assert_eq!(v["rows"][0]["createdAt"], "2026-11-20T10:01:00.000Z");
    assert!(v.get("cursor").is_none(), "{v}");
    let (s, v) = e
        .get(
            NSID,
            "moderator=did:plc:modzaaaaaaaaaaaaaaaaaaaa&createdAfter=2026-11-21T00:00:00Z\
             &createdBefore=2026-11-20T00:00:00Z",
            Some(&admin),
        )
        .await;
    assert_eq!(s, 400, "{v}");
}

/// The calls that write to a report's ticket need `cases.triage`: a
/// verifier, and a role with `cases.view` alone, read reports and are
/// refused each write, with nothing written.
#[crate::testing::cairn_test]
async fn the_ticket_writes_need_triage(pool: PgPool) {
    let e = env(&pool).await;
    let verifier = e
        .member("did:plc:vzaaaaaaaaaaaaaaaaaaaaaa", Role::Verifier)
        .await;
    let viewer = "did:plc:rzaaaaaaaaaaaaaaaaaaaaaa";
    let reader = e.member(viewer, Role::Triage).await;
    let role: i64 = sqlx::query_scalar(
        "INSERT INTO role (name, rank, permissions, ozone_token, built_in, created_at, updated_at,
                           updated_by)
         VALUES ('Readers', (SELECT max(rank) + 1 FROM role), '{cases.view}',
                 'tools.ozone.team.defs#roleTriage', NULL, clock_timestamp(), clock_timestamp(),
                 'operator')
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE member_role SET role_id = $1 WHERE member_did = $2")
        .bind(role)
        .bind(viewer)
        .execute(&pool)
        .await
        .unwrap();
    let subject = "did:plc:slzaaaaaaaaaaaaaaaaaaaaa";
    let (id, _) = ReportFixture::new(&TestSubject::account(subject))
        .insert(&pool)
        .await;
    let writes = [
        (
            "tools.ozone.report.createActivity",
            json!({"reportId": id, "internalNote": "x",
                   "activity": {"$type": "tools.ozone.report.defs#noteActivity"}}),
        ),
        (
            "tools.ozone.report.closeReports",
            json!({"subject": subject}),
        ),
        ("tools.ozone.report.closeReport", json!({"reportId": id})),
        (
            "tools.ozone.report.assignModerator",
            json!({"reportId": id}),
        ),
        (
            "tools.ozone.report.unassignModerator",
            json!({"reportId": id}),
        ),
        (
            "tools.ozone.report.reassignQueue",
            json!({"reportId": id, "queueId": -1}),
        ),
    ];
    for who in [&verifier, &reader] {
        let (s, v) = e
            .get(
                "tools.ozone.report.getReport",
                &format!("id={id}"),
                Some(who),
            )
            .await;
        assert_eq!(s, 200, "{v}");
        for (nsid, body) in &writes {
            let (s, v) = e.post(nsid, body, Some(who)).await;
            assert_eq!(
                (s, v["error"].as_str()),
                (401, Some("AuthenticationRequired")),
                "{nsid}: {v}"
            );
        }
    }
    for table in ["report_activity", "moderator_assignment"] {
        let n: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 0, "{table}");
    }
    let status: String = sqlx::query_scalar("SELECT status FROM report WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "open");
}
