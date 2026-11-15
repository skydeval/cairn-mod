//! Queue membership.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::model::queues::QueueAccess;
use crate::xrpc::tests::env;

async fn queue(pool: &PgPool, name: &str, strict: bool, enabled: bool) -> i32 {
    sqlx::query_scalar(
        "INSERT INTO report_queue
             (name, subject_types, report_types, recommended_policies, recommended_labels,
              created_by, created_at, updated_at, enabled, strict_access)
         VALUES ($1, '{account}', '{}', '{}', '{}', 'did:plc:adminzaaaaaaaaaaaaaaaaaa', clock_timestamp(),
                 clock_timestamp(), $2, $3)
         RETURNING id",
    )
    .bind(name)
    .bind(enabled)
    .bind(strict)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn memberships(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM moderator_assignment WHERE report_id IS NULL")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The error precedence and role rules, each writing nothing.
#[crate::testing::cairn_test]
async fn refusals(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:tzaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let m = e
        .member("did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    let admin = e
        .member("did:plc:adminzaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    let open = queue(&pool, "Open", false, true).await;
    let strict = queue(&pool, "Strict", true, true).await;
    let off = queue(&pool, "Off", false, false).await;
    for (who, body, want) in [
        (
            &t,
            json!({"queueId": open, "did": "not-a-did"}),
            (400, "InvalidRequest"),
        ),
        (
            &t,
            json!({"queueId": open, "did": "did:plc:tzaaaaaaaaaaaaaaaaaaaaaa"}),
            (403, "Forbidden"),
        ),
        (
            &m,
            json!({"queueId": open, "did": "did:plc:tzaaaaaaaaaaaaaaaaaaaaaa"}),
            (403, "Forbidden"),
        ),
        (
            &m,
            json!({"queueId": strict, "did": "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa"}),
            (403, "Forbidden"),
        ),
        (
            &m,
            json!({"queueId": off, "did": "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa"}),
            (400, "InvalidAssignment"),
        ),
        (
            &m,
            json!({"queueId": 999, "did": "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa"}),
            (400, "InvalidAssignment"),
        ),
        (
            &admin,
            json!({"queueId": open, "did": "did:plc:nobodyzaaaaaaaaaaaaaaaaa"}),
            (400, "InvalidAssignment"),
        ),
    ] {
        let (s, v) = e.post(QUEUE_ASSIGN_MODERATOR, &body, Some(who)).await;
        assert_eq!((s, v["error"].as_str()), (want.0, Some(want.1)), "{body}");
    }
    assert_eq!(memberships(&pool).await, 0);
    let (s, v) = e
        .post(
            QUEUE_UNASSIGN_MODERATOR,
            &json!({"queueId": open, "did": "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa"}),
            Some(&m),
        )
        .await;
    assert_eq!((s, v["error"].as_str()), (400, Some("InvalidAssignment")));
    let (s, _) = e
        .post(
            QUEUE_UNASSIGN_MODERATOR,
            &json!({"queueId": open, "did": "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa"}),
            Some(&t),
        )
        .await;
    assert_eq!(s, 403);
}

/// Joining (idempotent; a future-ending one made permanent), an admin
/// adding a member to a strict queue, which makes it visible to them, and
/// leaving with an empty body; `getAssignments` lists them.
#[crate::testing::cairn_test]
async fn joining_and_leaving(pool: PgPool) {
    let e = env(&pool).await;
    let m = e
        .member("did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    let admin = e
        .member("did:plc:adminzaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    let open = queue(&pool, "Open", false, true).await;
    let strict = queue(&pool, "Strict", true, true).await;
    let (s, v) = e
        .post(
            QUEUE_ASSIGN_MODERATOR,
            &json!({"queueId": open, "did": "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa"}),
            Some(&m),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["queue"]["id"], open);
    assert_eq!(v["moderator"]["did"], "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa");
    assert!(v.get("endAt").is_none());
    let first = v["id"].clone();
    let (_, v) = e
        .post(
            QUEUE_ASSIGN_MODERATOR,
            &json!({"queueId": open, "did": "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa"}),
            Some(&m),
        )
        .await;
    assert_eq!(v["id"], first, "returned as is");
    sqlx::query("UPDATE moderator_assignment SET end_at = clock_timestamp() + interval '1 hour'")
        .execute(&pool)
        .await
        .unwrap();
    let (_, v) = e
        .post(
            QUEUE_ASSIGN_MODERATOR,
            &json!({"queueId": open, "did": "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa"}),
            Some(&m),
        )
        .await;
    assert_eq!(v["id"], first);
    assert!(v.get("endAt").is_none(), "made permanent");
    assert_eq!(memberships(&pool).await, 1);

    assert!(
        !QueueAccess::for_caller(&pool, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
            .await
            .unwrap()
            .can_access(strict)
    );
    let (s, _) = e
        .post(
            QUEUE_ASSIGN_MODERATOR,
            &json!({"queueId": strict, "did": "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa"}),
            Some(&admin),
        )
        .await;
    assert_eq!(s, 200);
    assert!(
        QueueAccess::for_caller(&pool, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
            .await
            .unwrap()
            .can_access(strict),
        "membership makes a strict queue visible"
    );
    let ids = |v: &Value| -> Vec<i64> {
        let mut x: Vec<i64> = v["assignments"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["queue"]["id"].as_i64().unwrap())
            .collect();
        x.sort_unstable();
        x
    };
    let (_, v) = e.get(QUEUE_GET_ASSIGNMENTS, "", Some(&m)).await;
    assert_eq!(ids(&v), vec![i64::from(open), i64::from(strict)]);
    assert_eq!(v["assignments"][0]["queue"]["stats"]["pendingCount"], 0);
    // Leaving a strict queue needs no admin; the body is empty.
    let (s, v) = e
        .post(
            QUEUE_UNASSIGN_MODERATOR,
            &json!({"queueId": strict, "did": "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa"}),
            Some(&m),
        )
        .await;
    assert_eq!((s, v), (200, Value::Null));
    let (_, v) = e.get(QUEUE_GET_ASSIGNMENTS, "", Some(&m)).await;
    assert_eq!(ids(&v), vec![i64::from(open)]);
    let (_, v) = e
        .get(QUEUE_GET_ASSIGNMENTS, "onlyActive=false", Some(&m))
        .await;
    assert_eq!(ids(&v).len(), 2);
    let (_, v) = e
        .get(
            QUEUE_GET_ASSIGNMENTS,
            &format!("onlyActive=false&queueIds={strict}"),
            Some(&m),
        )
        .await;
    assert_eq!(ids(&v), vec![i64::from(strict)]);
    let (_, v) = e
        .get(
            QUEUE_GET_ASSIGNMENTS,
            "dids=did:plc:otherzaaaaaaaaaaaaaaaaaa",
            Some(&m),
        )
        .await;
    assert!(ids(&v).is_empty());
}
