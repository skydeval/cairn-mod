//! The report layer's surface: every
//!  NSID is routed,  stats calls are routed, every other
//! `tools.ozone.report.*` / `queue.*` NSID answers `501`, and
//! `listOnlineMembers` counts manual report activity.

use serde_json::json;
use sqlx::PgPool;

use crate::auth::roles::Role;
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::xrpc::tests::env;

/// The NSIDs  serves, by method.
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
const PROCEDURES: [&str; 11] = [
    "tools.ozone.report.createActivity",
    "tools.ozone.report.closeReports",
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

#[sqlx::test]
async fn every_slice_2b_and_stats_nsid_is_routed_and_others_are_501(pool: PgPool) {
    let e = env(&pool).await;
    let t = e.member("did:plc:t", Role::Triage).await;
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
    //  serves the stats calls.
    for nsid in [
        "tools.ozone.report.getLiveStats",
        "tools.ozone.report.getHistoricalStats",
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

/// A member active only through a manual note is online; an automated
/// activity does not count.
#[sqlx::test]
async fn online_members_count_manual_activity(pool: PgPool) {
    let e = env(&pool).await;
    let t = e.member("did:plc:t", Role::Triage).await;
    e.member("did:plc:noter", Role::Triage).await;
    e.member("did:plc:bot", Role::Triage).await;
    let (r, _) = ReportFixture::new(&TestSubject::account("did:plc:s"))
        .insert(&pool)
        .await;
    for (by, auto) in [("did:plc:noter", false), ("did:plc:bot", true)] {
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
    e.member("did:plc:old", Role::Triage).await;
    sqlx::query(
        "INSERT INTO report_activity
             (report_id, activity_type, is_automated, created_by, created_at)
         VALUES ($1, 'noteActivity', false, 'did:plc:old',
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
    assert_eq!(dids, ["did:plc:noter"]);
}
