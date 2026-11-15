//! The contract step.

use sqlx::PgPool;

use super::*;
use crate::db::OrderedTx;
use crate::db::indexes::{LABELER_INDEXES, build};
use crate::model::events::{Event, EventType, write_event};
use crate::model::labeler::registry::Kind;
use crate::model::labeler::setup::{self, SetupError};
use crate::model::subject::Subject;

const AUTHOR: &str = "did:plc:contractauthorzaaaaaaaaa";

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
        "did:plc:contractmodzaaaaaaaaaaaa",
    );
    ev.labeler_id = labeler_id;
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    write_event(&mut tx, &ev).await.unwrap();
    tx.commit().await.unwrap();
}

/// Refused before the backfill and before the indexes, with
/// nothing changed; then it drops every old uniqueness, swaps the primary
/// key, drops `parent_uris`, validates the foreign keys and sets its marker;
/// a second run changes nothing; `cairn serve`'s index check still passes.
#[crate::testing::cairn_test]
async fn the_contract_step_waits_for_its_preconditions_and_is_idempotent(pool: PgPool) {
    assert!(matches!(
        contract(&pool).await,
        Err(ContractError::NotBackfilled)
    ));
    backfilled(&pool).await;
    match contract(&pool).await {
        Err(ContractError::IndexesNotReady(missing)) => {
            assert_eq!(missing.len(), LABELER_INDEXES.len());
        }
        other => panic!("{other:?}"),
    }
    // A key only an earlier index step built is absent on a database the
    // sqlx set alone migrated; every other is kept until the step runs.
    let held: Vec<_> = CONTRACT_DROPS
        .iter()
        .filter(|d| d.built_by == crate::db::indexes::BuiltBy::Migration)
        .collect();
    for d in CONTRACT_DROPS {
        assert_eq!(
            exists(&pool, d.old).await,
            held.contains(&d),
            "{} kept",
            d.old
        );
    }
    build(&pool).await.unwrap();
    let mut conn = pool.acquire().await.unwrap();
    assert!(!setup::contracted(&mut conn).await.unwrap());

    let done = contract(&pool).await.unwrap();
    assert_eq!(done.dropped.len(), held.len());
    assert!(done.parent_uris_dropped);
    assert_eq!(
        done.validated.len(),
        NOT_VALID_FOREIGN_KEYS.len() + NOT_VALID_CHECKS.len()
    );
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
    let names: Vec<&str> = NOT_VALID_FOREIGN_KEYS
        .iter()
        .chain(NOT_VALID_CHECKS)
        .map(|(_, c)| *c)
        .collect();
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

/// The contract step for an empty database: refused before the indexes and
/// on a database with data, nothing changed; on an empty one it drops every
/// old key and `member.role` without the backfill marker, and opens the
/// chat gate. A second run changes nothing.
#[crate::testing::cairn_test]
async fn the_empty_contract_needs_an_empty_database(pool: PgPool) {
    assert!(matches!(
        contract_empty(&pool).await,
        Err(ContractError::IndexesNotReady(_))
    ));
    build(&pool).await.unwrap();
    assert!(!chat_gate_open(&pool).await.unwrap(), "closed before");
    let done = contract_empty(&pool).await.unwrap();
    assert!(done.member_role_dropped, "no role import to wait for");
    assert!(chat_gate_open(&pool).await.unwrap(), "open after");
    let mut conn = pool.acquire().await.unwrap();
    assert!(setup::contracted(&mut conn).await.unwrap());
    drop(conn);
    assert!(contract_empty(&pool).await.unwrap().is_noop());
}

/// A database holding data is not contracted as an empty one.
#[crate::testing::cairn_test]
async fn the_empty_contract_refuses_a_database_with_data(pool: PgPool) {
    build(&pool).await.unwrap();
    acknowledge(&pool, 1).await;
    assert!(matches!(
        contract_empty(&pool).await,
        Err(ContractError::NotEmpty)
    ));
    assert!(!chat_gate_open(&pool).await.unwrap(), "nothing changed");
}

/// `member.role` goes only once the role import has run; then members are
/// still written and read without it, and a second run is a no-op.
#[crate::testing::cairn_test]
async fn member_role_is_dropped_after_the_role_import(pool: PgPool) {
    backfilled(&pool).await;
    build(&pool).await.unwrap();
    let done = contract(&pool).await.unwrap();
    assert!(!done.member_role_dropped, "the import has not run");
    let column = |pool: PgPool| async move {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM information_schema.columns
                            WHERE table_name = 'member' AND column_name = 'role')",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    assert!(column(pool.clone()).await);
    let mut conn = pool.acquire().await.unwrap();
    crate::model::labeler::import::import_members_in(&mut conn)
        .await
        .unwrap();
    drop(conn);
    let done = contract(&pool).await.unwrap();
    assert!(done.member_role_dropped);
    assert!(!column(pool.clone()).await);
    assert!(contract(&pool).await.unwrap().is_noop());
    crate::auth::roles::add_member(
        &pool,
        "did:plc:afterzaaaaaaaaaaaaaaaaaa",
        crate::auth::roles::Role::Moderator,
    )
    .await
    .unwrap();
    assert_eq!(
        crate::auth::roles::lookup(&pool, "did:plc:afterzaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap(),
        Some(crate::auth::roles::Role::Moderator.into())
    );
}

/// After the contract step the wizard creates a second moderation labeler,
/// and the two labelers' cases on one subject stay separate.
#[crate::testing::cairn_test]
async fn after_it_a_second_moderation_labelers_cases_are_its_own(pool: PgPool) {
    let refused = setup::create(
        &pool,
        "did:plc:adminzaaaaaaaaaaaaaaaaaa",
        Kind::Moderation,
        "eu",
        "EU",
    )
    .await;
    assert!(
        matches!(&refused, Err(SetupError::Refused(m)) if m == setup::CONTRACT_NEEDED),
        "{refused:?}"
    );
    backfilled(&pool).await;
    build(&pool).await.unwrap();
    contract(&pool).await.unwrap();
    let eu = setup::create(
        &pool,
        "did:plc:adminzaaaaaaaaaaaaaaaaaa",
        Kind::Moderation,
        "eu",
        "EU",
    )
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
