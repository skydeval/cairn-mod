use sqlx::PgPool;

use super::*;

/// The SQLSTATE and constraint of a failed statement.
fn violation(e: sqlx::Error) -> (String, String) {
    let d = e.as_database_error().expect("a database error");
    (
        d.code().unwrap_or_default().into_owned(),
        d.constraint().unwrap_or_default().to_owned(),
    )
}

const UNIQUE_VIOLATION: &str = "23505";

#[sqlx::test(migrations = false)]
async fn migrations_apply_on_an_empty_database_and_are_idempotent(pool: PgPool) {
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(version >= 140_000, "Postgres 14+ required, got {version}");

    let tables_before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(tables_before, 0, "the database starts empty");

    migrate(&pool).await.expect("first run");
    migrate(&pool).await.expect("second run is a no-op");

    let applied: i64 = sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(applied, MIGRATOR.iter().count() as i64);

    let mut tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables
         WHERE table_schema = 'public' AND table_name <> '_sqlx_migrations'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    tables.sort();
    let mut want = vec![
        "author_notification",
        "enforcement_outbox",
        "enforcement_target",
        "hosting_event",
        "jti_seen",
        "label",
        "label_negation_pending",
        "member",
        "moderation_event",
        "moderation_subject_status",
        "prism_reindex_check",
        "prism_reindex_note",
        "private_view",
        "relay_chain",
        "relay_gap",
        "report_snapshot",
        "service_state",
        "stored_did_document",
        "subject_blob",
        "subject_record_state",
        "subject_snapshot",
        "tracked_account",
        "ui_session",
    ];
    want.sort();
    assert_eq!(tables, want);

    let seq: i64 = sqlx::query_scalar("SELECT nextval('relay_gap_version')")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(seq, 1);
}

async fn insert_outbox(
    pool: &PgPool,
    kind: &str,
    did: &str,
    uri: Option<&str>,
    blob_cid: Option<&str>,
    record_cid: Option<&str>,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO enforcement_outbox
             (kind, target_did, target_url, did, uri, blob_cid, record_cid, ref, applied,
              created_at, updated_at)
         VALUES ($1, 'did:web:pds.example', 'https://pds.example', $2, $3, $4, $5,
                 'CAIRN-TAKEDOWN-0-1', true, clock_timestamp(), clock_timestamp())
         RETURNING id",
    )
    .bind(kind)
    .bind(did)
    .bind(uri)
    .bind(blob_cid)
    .bind(record_cid)
    .fetch_one(pool)
    .await
}

#[sqlx::test]
async fn outbox_rows_are_unique_per_kind(pool: PgPool) {
    let did = "did:plc:author";
    let uri = "at://did:plc:author/app.bsky.feed.post/1";
    let blob = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";

    // Account rows: the same (target_did, did) twice conflicts.
    insert_outbox(&pool, "account", did, None, None, None)
        .await
        .unwrap();
    let e = insert_outbox(&pool, "account", did, None, None, None)
        .await
        .expect_err("second account row");
    assert_eq!(
        violation(e),
        (
            UNIQUE_VIOLATION.into(),
            "enforcement_outbox_account_idx".into()
        )
    );

    // Record rows for the same DID do not collide with the account row, and
    // two record rows whose nullable columns differ (record_cid null vs set)
    // still conflict on their own index.
    insert_outbox(&pool, "record", did, Some(uri), None, None)
        .await
        .expect("record row beside the account row");
    let e = insert_outbox(&pool, "record", did, Some(uri), None, Some("bafyother"))
        .await
        .expect_err("second record row");
    assert_eq!(
        violation(e),
        (
            UNIQUE_VIOLATION.into(),
            "enforcement_outbox_record_idx".into()
        )
    );

    // Blob rows: (target_did, did, blob_cid).
    insert_outbox(&pool, "blob", did, None, Some(blob), None)
        .await
        .expect("blob row");
    let e = insert_outbox(&pool, "blob", did, None, Some(blob), None)
        .await
        .expect_err("second blob row");
    assert_eq!(
        violation(e),
        (
            UNIQUE_VIOLATION.into(),
            "enforcement_outbox_blob_idx".into()
        )
    );
    insert_outbox(&pool, "blob", "did:plc:other", None, Some(blob), None)
        .await
        .expect("the same blob of another DID is another row");

    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM enforcement_outbox")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 4);

    // Kind shapes are enforced.
    let e = insert_outbox(&pool, "record", did, None, None, None)
        .await
        .expect_err("a record row needs a uri");
    assert_eq!(violation(e).0, "23514");
}

#[sqlx::test]
async fn outbox_time_columns_default_to_minus_infinity(pool: PgPool) {
    let id = insert_outbox(&pool, "account", "did:plc:a", None, None, None)
        .await
        .unwrap();
    let all_minus_infinity: bool = sqlx::query_scalar(
        "SELECT pushed_confirmed_at = '-infinity'
            AND negation_released_unconfirmed_at = '-infinity'
            AND reversal_confirmed_after_release_at = '-infinity'
            AND claimed_until = '-infinity'
            AND uncertain_until = '-infinity'
            AND next_attempt_at = '-infinity'
            AND reconcile_next_at = '-infinity'
         FROM enforcement_outbox WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(all_minus_infinity);
}

#[sqlx::test]
async fn subject_status_is_unique_per_did_and_record_path(pool: PgPool) {
    let insert = |path: &'static str| {
        sqlx::query(
            "INSERT INTO moderation_subject_status
                 (did, record_path, review_state, created_at, updated_at)
             VALUES ('did:plc:a', $1, 'open', clock_timestamp(), clock_timestamp())",
        )
        .bind(path)
        .execute(&pool)
    };
    insert("").await.unwrap();
    insert("app.bsky.feed.post/1").await.unwrap();
    let e = insert("").await.expect_err("duplicate account status");
    assert_eq!(violation(e).0, UNIQUE_VIOLATION);
    let appealed: Option<bool> =
        sqlx::query_scalar("SELECT appealed FROM moderation_subject_status WHERE record_path = ''")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(appealed, None, "appealed starts null: never appealed");
}

#[sqlx::test]
async fn hosting_event_record_ops_are_unique_and_account_rows_are_not(pool: PgPool) {
    let record = || {
        sqlx::query(
            "INSERT INTO hosting_event (did, uri, kind, op, cid, rev, relay, seq, received_at)
             VALUES ('did:plc:a', 'at://did:plc:a/app.bsky.feed.post/1', 'record', 'delete', '',
                     '3l2', 'wss://relay.example', 1, clock_timestamp())",
        )
        .execute(&pool)
    };
    record().await.unwrap();
    let e = record().await.expect_err("duplicate record op");
    assert_eq!(
        violation(e),
        (
            UNIQUE_VIOLATION.into(),
            "hosting_event_record_op_idx".into()
        )
    );
    for _ in 0..2 {
        sqlx::query(
            "INSERT INTO hosting_event (did, kind, status, active, relay, seq, received_at)
             VALUES ('did:plc:a', 'account', 'deleted', false, 'wss://relay.example', 2,
                     clock_timestamp())",
        )
        .execute(&pool)
        .await
        .expect("account rows have no unique key");
    }
}

#[sqlx::test]
async fn external_id_is_unique_per_type_and_subject(pool: PgPool) {
    let insert = |action: &'static str, path: &'static str, seq: i64| {
        sqlx::query(
            "INSERT INTO moderation_event
                 (action, subject_type, subject_did, subject_record_path, subject_uri,
                  external_id, created_by, created_at, chain_seq, prev_hash, hash)
             VALUES ($1, 'record', 'did:plc:a', $2, 'at://did:plc:a/' || $2, 'ext-1',
                     'did:plc:mod', clock_timestamp(), $3, decode(repeat('00', 32), 'hex'),
                     decode(repeat('00', 32), 'hex'))",
        )
        .bind(action)
        .bind(path)
        .bind(seq)
        .execute(&pool)
    };
    insert("modEventComment", "app.bsky.feed.post/1", 1)
        .await
        .unwrap();
    // Another record of the same author: no collision.
    insert("modEventComment", "app.bsky.feed.post/2", 2)
        .await
        .unwrap();
    // Another event type: no collision.
    insert("modEventTag", "app.bsky.feed.post/1", 3)
        .await
        .unwrap();
    let e = insert("modEventComment", "app.bsky.feed.post/1", 4)
        .await
        .expect_err("repeat externalId");
    assert_eq!(
        violation(e),
        (
            UNIQUE_VIOLATION.into(),
            "moderation_event_external_id_idx".into()
        )
    );
}

/// The v85 label migration: it refuses a non-empty
/// `label` table, and adds `seq` with UNIQUE `(src, seq)`.
#[sqlx::test(migrations = false)]
async fn the_labeler_seq_migration_refuses_a_non_empty_label_table(pool: PgPool) {
    let migration = |v: i64| {
        MIGRATOR
            .iter()
            .find(|m| m.version == v)
            .expect("migration")
            .sql
            .to_string()
    };
    for v in [1, 2] {
        sqlx::raw_sql(&migration(v)).execute(&pool).await.unwrap();
    }
    sqlx::query(
        "INSERT INTO label (src, uri, val, cts, sig)
         VALUES ('did:web:mod.example', 'did:plc:a', 'spam', '2026-01-01T00:00:00.000Z', '\\x00')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let err = sqlx::raw_sql(&migration(3))
        .execute(&pool)
        .await
        .expect_err("a non-empty label table is refused");
    assert!(
        err.to_string().contains("only on an empty label table"),
        "{err}"
    );
    let has_seq: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.columns
                        WHERE table_name = 'label' AND column_name = 'seq')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!has_seq, "nothing was changed");

    // Empty: it applies.
    sqlx::query("DELETE FROM label")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::raw_sql(&migration(3)).execute(&pool).await.unwrap();
    let insert = |src: &'static str, seq: i64| {
        sqlx::query(
            "INSERT INTO label (src, seq, uri, val, cts, sig)
             VALUES ($1, $2, 'did:plc:a', 'spam', '2026-01-01T00:00:00.000Z', '\\x00')",
        )
        .bind(src)
        .bind(seq)
        .execute(&pool)
    };
    insert("did:web:mod.example", 1).await.unwrap();
    insert("did:web:labels-private.mod.example", 1)
        .await
        .expect("the same seq on the other labeler");
    let e = insert("did:web:mod.example", 1)
        .await
        .expect_err("a repeated (src, seq)");
    assert_eq!(
        violation(e),
        (UNIQUE_VIOLATION.into(), "label_src_seq_key".into())
    );
    let e = sqlx::query(
        "INSERT INTO label (src, uri, val, cts, sig)
         VALUES ('did:web:mod.example', 'did:plc:a', 'spam', '2026-01-01T00:00:00.000Z', '\\x00')",
    )
    .execute(&pool)
    .await
    .expect_err("seq is required");
    assert_eq!(violation(e).0, "23502");
}
