//! The Scheduled actions screen and the account screen's pending schedule.

use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::ui::reports_tests::{MODERATOR, TRIAGE, env, signed_in_as};

const DID: &str = "did:plc:scheduledauthorzaaaaaaaa";

async fn row(pool: &PgPool, did: &str, at: &str, status: &str) -> i64 {
    sqlx::query("INSERT INTO tracked_account (did) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(did)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query_scalar(
        "INSERT INTO scheduled_action
             (action, event_data, did, execute_at, created_by, created_at, updated_at, status,
              last_failure_reason)
         VALUES ('takedown', $1, $2, $3::timestamptz, $4, clock_timestamp(), clock_timestamp(),
                 $5, CASE WHEN $5 = 'failed' THEN 'Account is already taken down' END)
         RETURNING id",
    )
    .bind(serde_json::json!({
        "$type": scheduled::TAKEDOWN_TYPE, "comment": "SCHEDULE-COMMENT", "policies": ["spam"],
        "modTool": {"name": "cairn-ui/workspace", "meta": {"batchId": "b-77"}}
    }))
    .bind(did)
    .bind(at)
    .bind(MODERATOR)
    .bind(status)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[test]
fn distances() {
    let now = DateTime::parse_from_rfc3339("2030-01-01T00:00:00Z")
        .unwrap()
        .to_utc();
    let at = |m: i64| now + chrono::TimeDelta::minutes(m);
    assert_eq!(distance(at(5), now), "in 5m");
    assert_eq!(distance(at(-5), now), "5m ago");
    assert_eq!(distance(at(125), now), "in 2h 5m");
    assert_eq!(distance(at(60 * 24 * 2 + 180), now), "in 2d 3h");
    assert_eq!(distance(now, now), "in 0m");
}

/// Each status renders; a triage member sees no cancel control and a forged
/// cancel is `401`; a moderator's cancel cancels.
#[crate::testing::cairn_test]
async fn the_screen_and_its_cancel(pool: PgPool) {
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    row(&pool, DID, "2099-01-01T00:00:00Z", "pending").await;
    row(
        &pool,
        "did:plc:otherzaaaaaaaaaaaaaaaaaa",
        "2020-01-01T00:00:00Z",
        "failed",
    )
    .await;
    row(
        &pool,
        "did:plc:thirdzaaaaaaaaaaaaaaaaaa",
        "2020-01-01T00:00:00Z",
        "executed",
    )
    .await;
    let (s, body) = e.get(SCHEDULED_PATH, &m).await;
    assert_eq!(s, 200);
    for want in [
        "pending",
        "failed",
        "executed",
        "SCHEDULE-COMMENT",
        "spam",
        "Account is already taken down",
        "cairn-ui/workspace (batch b-77)",
        "Cancel selected",
        "at 2099-01-01T00:00:00.000Z",
    ] {
        assert!(body.contains(want), "{want}");
    }
    let (_, body) = e.get(SCHEDULED_PATH, &t).await;
    assert!(!body.contains("Cancel selected"));
    let (_, body) = e.get(&format!("{SCHEDULED_PATH}?status=failed"), &m).await;
    assert!(body.contains("did:plc:otherzaaaaaaaaaaaaaaaaaa") && !body.contains(DID));
    let (s, _, _) = e
        .post(CANCEL_PATH, &t, &[("csrf", t.csrf.as_str()), ("did", DID)])
        .await;
    assert_eq!(s, 401);
    let (s, _, _) = e.post(CANCEL_PATH, &m, &[("did", DID)]).await;
    assert_eq!(s, 403, "no CSRF");
    let (s, _, body) = e
        .post(
            CANCEL_PATH,
            &m,
            &[
                ("csrf", m.csrf.as_str()),
                ("did", DID),
                ("did", "did:plc:otherzaaaaaaaaaaaaaaaaaa"),
            ],
        )
        .await;
    assert_eq!(s, 200);
    assert!(body.contains("Cancelled 1"), "{body}");
    assert!(
        body.contains("did:plc:otherzaaaaaaaaaaaaaaaaaa"),
        "the failure is listed"
    );
    let status: String = sqlx::query_scalar("SELECT status FROM scheduled_action WHERE did = $1")
        .bind(DID)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "cancelled");
}

/// The deferred line appears only for a due pending row the scheduler
/// deferred.
#[crate::testing::cairn_test]
async fn the_deferred_line(pool: PgPool) {
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let due = row(&pool, DID, "2020-01-01T00:00:00Z", "pending").await;
    let (_, body) = e.get(SCHEDULED_PATH, &m).await;
    assert!(!body.contains("deferred since"));
    // A scheduler pass while labels are held after a restore defers it.
    let x = crate::xrpc::tests::env(&pool).await;
    let r = crate::xrpc::scheduled::tests::route(
        x.state.clone(),
        &pool,
        crate::intake::tests::scoped(crate::config::Mode::Community),
    );
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at) VALUES ($1, 'true', clock_timestamp())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
    )
    .bind(crate::model::labels::sequencer::HOLD_KEY)
    .execute(&pool)
    .await
    .unwrap();
    let report = crate::workers::scheduler::Scheduler::new(r)
        .pass()
        .await
        .unwrap();
    assert_eq!(report.deferred.len(), 1, "{report:?}");
    let (_, body) = e.get(SCHEDULED_PATH, &m).await;
    assert!(
        body.contains("deferred since") && body.contains("labels are held"),
        "{due}"
    );
}

/// The distance from now is the database clock's, with the host's
/// clock 5 minutes off either way.
#[crate::testing::cairn_test]
async fn distance_reads_the_database_clock_on_a_skewed_host(pool: PgPool) {
    let url = crate::testing::db_url(&pool).await;
    for offset in crate::testing::skew::SKEWS {
        sqlx::query("TRUNCATE scheduled_action, tracked_account CASCADE")
            .execute(&pool)
            .await
            .unwrap();
        crate::testing::skew::run_skewed("ui::scheduled::tests::skewed_child", offset, &url);
    }
}

#[tokio::test]
#[ignore = "run by distance_reads_the_database_clock_on_a_skewed_host in a child process"]
async fn skewed_child() {
    let Some((url, offset)) = crate::testing::skew::child_env() else {
        return;
    };
    let pool = crate::db::connect(&url).await.unwrap();
    crate::testing::skew::assert_skewed(&pool, offset).await;
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    sqlx::query(
        "INSERT INTO scheduled_action (action, did, execute_at, created_by, created_at,
                                       updated_at)
         VALUES ('takedown', $1, clock_timestamp() + interval '20 minutes', $2,
                 clock_timestamp(), clock_timestamp())",
    )
    .bind(DID)
    .bind(MODERATOR)
    .execute(&pool)
    .await
    .unwrap();
    let (s, body) = e.get(SCHEDULED_PATH, &m).await;
    assert_eq!(s, 200);
    assert!(
        body.contains("(in 19m)") || body.contains("(in 20m)"),
        "{body}"
    );
    crate::testing::skew::ok();
}

/// The account screen shows a pending schedule with Cancel for
/// moderators only; after the cancel it is gone and the tag removed.
#[crate::testing::cairn_test]
async fn the_account_screens_pending_schedule(pool: PgPool) {
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let path = format!("/ui/subject?subject={DID}");
    let (_, body) = e.get(&path, &m).await;
    assert!(!body.contains("Scheduled takedown"));
    assert!(body.contains("Add to workspace"));
    row(&pool, DID, "2099-01-01T00:00:00Z", "pending").await;
    let (_, body) = e.get(&path, &m).await;
    assert!(body.contains("Scheduled takedown") && body.contains("SCHEDULE-COMMENT"));
    assert!(body.contains("Cancel scheduled takedown"));
    let (_, body) = e.get(&path, &t).await;
    assert!(body.contains("Scheduled takedown"));
    assert!(!body.contains("Cancel scheduled takedown"));
    let (s, loc, _) = e
        .post(
            CANCEL_PATH,
            &m,
            &[("csrf", m.csrf.as_str()), ("did", DID), ("back", &path)],
        )
        .await;
    assert_eq!((s, loc.as_str()), (303, path.as_str()));
    let (_, body) = e.get(&path, &m).await;
    // The pending card is gone; the Events card names the cancellation.
    assert!(!body.contains("<h2>Scheduled takedown"));
    assert!(body.contains("Scheduled takedown cancelled"));
    let removed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM moderation_event
         WHERE action = 'modEventTag' AND 'scheduled-takedown' = ANY(removed_tags)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(removed, 1);
}
