//! The contract step.

use sqlx::PgPool;

use super::*;
use crate::db::OrderedTx;
use crate::db::indexes::{SLICE9_INDEXES, build};
use crate::model::events::{Event, EventType, write_event};
use crate::model::labeler::registry::Kind;
use crate::model::labeler::setup::{self, SetupError};
use crate::model::subject::Subject;

const AUTHOR: &str = "did:plc:contractauthor";

async fn exists(pool: &PgPool, name: &str) -> bool {
    sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(name)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn backfilled(pool: &PgPool) {
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         VALUES ($1, 'true'::jsonb, clock_timestamp())",
    )
    .bind(BACKFILLED_KEY)
    .execute(pool)
    .await
    .unwrap();
}

async fn acknowledge(pool: &PgPool, labeler_id: i64) {
    let mut ev = Event::new(
        EventType::Acknowledge,
        Subject::account(AUTHOR).unwrap(),
        "did:plc:contractmod",
    );
    ev.labeler_id = labeler_id;
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    write_event(&mut tx, &ev).await.unwrap();
    tx.commit().await.unwrap();
}

/// step 4: refused before the backfill and before the indexes, with
/// nothing changed; then it drops every old uniqueness, swaps the primary
/// key, drops `parent_uris`, validates the foreign keys and sets its marker;
/// a second run changes nothing; `cairn serve`'s index check still passes.
#[sqlx::test]
async fn the_contract_step_waits_for_its_preconditions_and_is_idempotent(pool: PgPool) {
    assert!(matches!(
        contract(&pool).await,
        Err(ContractError::NotBackfilled)
    ));
    backfilled(&pool).await;
    match contract(&pool).await {
        Err(ContractError::IndexesNotReady(missing)) => {
            assert_eq!(missing.len(), SLICE9_INDEXES.len());
        }
        other => panic!("{other:?}"),
    }
    for d in CONTRACT_DROPS {
        assert!(exists(&pool, d.old).await, "{} kept", d.old);
    }
    build(&pool).await.unwrap();
    let mut conn = pool.acquire().await.unwrap();
    assert!(!setup::contracted(&mut conn).await.unwrap());

    let done = contract(&pool).await.unwrap();
    assert_eq!(done.dropped.len(), CONTRACT_DROPS.len());
    assert!(done.parent_uris_dropped);
    assert_eq!(done.validated.len(), NOT_VALID_FOREIGN_KEYS.len());
    for d in CONTRACT_DROPS {
        if d.kind == OldUniqueness::PrimaryKey {
            let pk: String = sqlx::query_scalar(
                "SELECT conname::text FROM pg_constraint
                 WHERE conrelid = to_regclass($1) AND contype = 'p'",
            )
            .bind(d.table)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(pk, d.replaced_by);
        } else {
            assert!(!exists(&pool, d.old).await, "{} dropped", d.old);
        }
    }
    let names: Vec<&str> = NOT_VALID_FOREIGN_KEYS.iter().map(|(_, c)| *c).collect();
    let unvalidated: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_constraint WHERE NOT convalidated AND conname = ANY($1)",
    )
    .bind(&names)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(unvalidated, 0);
    assert!(
        super::super::indexes::not_ready(&pool)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(setup::contracted(&mut conn).await.unwrap());
    // Again: nothing to do, and the index step leaves everything.
    assert!(contract(&pool).await.unwrap().is_noop());
    build(&pool).await.unwrap();
    assert!(contract(&pool).await.unwrap().is_noop());
}

/// After the contract step the wizard creates a second moderation labeler,
/// and the two labelers' cases on one subject stay separate.
#[sqlx::test]
async fn after_it_a_second_moderation_labelers_cases_are_its_own(pool: PgPool) {
    let refused = setup::create(&pool, "did:plc:admin", Kind::Moderation, "eu", "EU").await;
    assert!(
        matches!(&refused, Err(SetupError::Refused(m)) if m == setup::CONTRACT_NEEDED),
        "{refused:?}"
    );
    backfilled(&pool).await;
    build(&pool).await.unwrap();
    contract(&pool).await.unwrap();
    let eu = setup::create(&pool, "did:plc:admin", Kind::Moderation, "eu", "EU")
        .await
        .unwrap();
    acknowledge(&pool, 1).await;
    acknowledge(&pool, eu).await;
    acknowledge(&pool, eu).await;
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT labeler_id, review_state FROM moderation_subject_status
         WHERE did = $1 ORDER BY labeler_id",
    )
    .bind(AUTHOR)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!((rows[0].0, rows[1].0), (1, eu));
    let events: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT labeler_id, count(*) FROM moderation_event WHERE subject_did = $1
         GROUP BY labeler_id ORDER BY labeler_id",
    )
    .bind(AUTHOR)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(events, [(1, 1), (eu, 2)]);
}
