//! Write notifications against the ledger ( A4, safety
//! invariant c): a write cairn made is matched and raises nothing; one it
//! did not make raises the status header's red banner and an audit row.

use askama::Template as _;
use serde_json::json;
use sqlx::PgPool;

use super::*;
use crate::model::labeler::registry::Side;
use crate::ui::status::{StatusTemplate, StatusView, released_accounts, unrequested_writes};

const DID: &str = "did:web:eu.labelers.test";
const PDS_DID: &str = "did:web:locus.example";

async fn unrequested(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM config_change WHERE kind = $1")
        .bind(WRITE_UNREQUESTED)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn header(pool: &PgPool) -> String {
    StatusTemplate {
        status: &StatusView {
            unrequested_writes: unrequested_writes(pool).await.unwrap(),
            released: released_accounts(pool).await.unwrap(),
            ..StatusView::default()
        },
    }
    .render()
    .unwrap()
}

#[crate::testing::cairn_test]
async fn a_write_cairn_made_matches_and_one_it_did_not_raises_the_alarm(pool: PgPool) {
    // A PDS cairn has never used the trust link with: refused, nothing kept.
    let notice = json!({"did": DID, "op": "put", "collection": "app.bsky.actor.profile",
                        "rkey": "self", "cid": "bafyreia", "at": "2026-11-12T10:00:00Z"});
    assert_eq!(record_written(&pool, PDS_DID, &notice).await.unwrap(), None);
    assert_eq!(unrequested(&pool).await, 0);

    // cairn asked that PDS for an account, and wrote a profile through it.
    setup::record_account_request(
        &pool,
        "did:plc:admin",
        1,
        Side::Public,
        DID,
        "eu.labelers.test",
        "https://locus.example",
        PDS_DID,
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO labeler_write_pending (did, pds_did, op, collection, cid, created_at)
         VALUES ($1, $2, 'put', 'app.bsky.actor.profile', NULL, clock_timestamp()),
                ($1, $2, 'blob', NULL, 'bafkreiblob', clock_timestamp())",
    )
    .bind(DID)
    .bind(PDS_DID)
    .execute(&pool)
    .await
    .unwrap();

    // Its notices match, a retried one again; no alarm.
    assert_eq!(
        record_written(&pool, PDS_DID, &notice).await.unwrap(),
        Some(true)
    );
    assert_eq!(
        record_written(&pool, PDS_DID, &notice).await.unwrap(),
        Some(true)
    );
    let blob =
        json!({"did": DID, "op": "blob", "cid": "bafkreiblob", "at": "2026-11-12T10:00:01Z"});
    assert_eq!(
        record_written(&pool, PDS_DID, &blob).await.unwrap(),
        Some(true)
    );
    assert_eq!(unrequested(&pool).await, 0);
    assert!(!header(&pool).await.contains("write-unrequested"));

    // A second put cairn did not make (its row is used up), a delete it never
    // asked for, a blob with another CID: each is the alarm.
    let again = json!({"did": DID, "op": "put", "collection": "app.bsky.actor.profile",
                       "rkey": "self", "cid": "bafyreib", "at": "2026-11-12T11:00:00Z"});
    let delete = json!({"did": DID, "op": "delete", "collection": "app.bsky.labeler.service",
                        "rkey": "self", "at": "2026-11-12T11:00:01Z"});
    let other =
        json!({"did": DID, "op": "blob", "cid": "bafkreiother", "at": "2026-11-12T11:00:02Z"});
    for n in [&again, &delete, &other] {
        assert_eq!(
            record_written(&pool, PDS_DID, n).await.unwrap(),
            Some(false),
            "{n}"
        );
    }
    assert_eq!(unrequested(&pool).await, 3);
    let h = header(&pool).await;
    assert_eq!(h.matches("banner write-unrequested bad").count(), 3, "{h}");
    assert!(h.contains(DID) && h.contains(PDS_DID), "{h}");
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());

    // A release: a notice, not the alarm.
    assert_eq!(
        account_released(
            &pool,
            PDS_DID,
            &json!({"did": DID, "at": "2026-11-12T12:00:00Z"})
        )
        .await
        .unwrap(),
        Some(())
    );
    let h = header(&pool).await;
    assert!(
        h.contains("banner account-released") && h.contains("no longer locked"),
        "{h}"
    );
}
