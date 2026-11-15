use sqlx::PgPool;

use super::*;

/// The listed indexes that replace no old key: the re-sign's read path, the
/// message key (new), and the prefix keys whose old keys stay until every
/// query of theirs states the prefix form, without which those queries
/// would lose their index.
const REPLACE_NOTHING: [&str; 12] = [
    "label_signed_by_key_idx",
    "moderation_event_message_left_idx",
    "moderation_event_subject_left_idx",
    "moderation_event_report_type_left_idx",
    "moderation_event_mod_tool_batch_id_left_idx",
    "label_uri_left_idx",
    "label_key_left_idx",
    "expiring_tag_subject_left_idx",
    "report_subject_left_idx",
    "report_appeal_subject_left_idx",
    "report_record_path_left_idx",
    "enforcement_outbox_record_left_idx",
];

async fn indexdef(pool: &PgPool, name: &str) -> Option<String> {
    sqlx::query_scalar("SELECT pg_get_indexdef(to_regclass($1))")
        .bind(name)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The step builds every index, each valid and ready; a second
/// run leaves them all; serve's check then passes.
#[crate::testing::cairn_test]
async fn the_step_builds_every_index_and_a_rerun_leaves_them(pool: PgPool) {
    assert_eq!(
        not_ready(&pool).await.unwrap(),
        LABELER_INDEXES.iter().map(|i| i.name).collect::<Vec<_>>(),
        "the sqlx set alone builds none of them"
    );
    let first = build(&pool).await.unwrap();
    assert!(first.iter().all(|(_, b)| *b == Built::Created), "{first:?}");
    assert!(not_ready(&pool).await.unwrap().is_empty());
    let second = build(&pool).await.unwrap();
    assert!(second.iter().all(|(_, b)| *b == Built::Left), "{second:?}");
    for idx in LABELER_INDEXES {
        let def = indexdef(&pool, idx.name).await.expect(idx.name);
        assert!(def.contains(&format!(" ON public.{} ", idx.table)), "{def}");
        let unique = idx.create.starts_with("CREATE UNIQUE INDEX");
        assert_eq!(def.starts_with("CREATE UNIQUE INDEX"), unique, "{def}");
        if unique {
            assert!(def.contains("(labeler_id, "), "labeler_id leads: {def}");
        }
    }
    // The subject lookup keys are not unique, and each subject prefix is
    // followed by its digest.
    let status = indexdef(&pool, "moderation_subject_status_subject_idx")
        .await
        .unwrap();
    assert!(
        status.ends_with(
            "(did, \"left\"(record_path, 64), cairn_key_digest(record_path), \
             \"left\"(convo_id, 64), cairn_key_digest(convo_id))"
        ),
        "{status}"
    );
    // The step's advisory lock went back with the step.
    let held: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = $1::oid
           AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
    )
    .bind(i64::from(locks::INDEX_STEP_CLASS))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(held, 0);
}

/// An index left INVALID by a failed concurrent build is named
/// by serve's check, then dropped and rebuilt by a re-run of the step, with
/// its real definition.
#[crate::testing::cairn_test]
async fn an_invalid_index_is_dropped_and_rebuilt(pool: PgPool) {
    build(&pool).await.unwrap();
    let name = "moderation_subject_status_subject_idx";
    sqlx::raw_sql(&format!("DROP INDEX CONCURRENTLY {name}"))
        .execute(&pool)
        .await
        .unwrap();
    for did in [
        "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
        "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        sqlx::query(
            "INSERT INTO moderation_subject_status (did, review_state, created_at, updated_at)
             VALUES ($1, 'open', clock_timestamp(), clock_timestamp())",
        )
        .bind(did)
        .execute(&pool)
        .await
        .unwrap();
    }
    // A concurrent build that fails (both rows have labeler_id 1) leaves an
    // INVALID index under the name, as a cancelled one does.
    let failed = sqlx::raw_sql(&format!(
        "CREATE UNIQUE INDEX CONCURRENTLY {name} ON moderation_subject_status (labeler_id)"
    ))
    .execute(&pool)
    .await;
    assert!(failed.is_err());
    let s: (bool, bool) = sqlx::query_as(
        "SELECT indisvalid, indisready FROM pg_index WHERE indexrelid = to_regclass($1)",
    )
    .bind(name)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!s.0, "the failed build left an invalid index");
    assert_eq!(not_ready(&pool).await.unwrap(), vec![name]);

    let out = build(&pool).await.unwrap();
    assert!(out.contains(&(name, Built::Rebuilt)), "{out:?}");
    assert!(
        out.iter()
            .filter(|(n, _)| *n != name)
            .all(|(_, b)| *b == Built::Left),
        "{out:?}"
    );
    assert!(not_ready(&pool).await.unwrap().is_empty());
    let def = indexdef(&pool, name).await.unwrap();
    assert!(
        def.contains("(did, \"left\"(record_path, 64)"),
        "the real definition: {def}"
    );
}

/// A step that fails names the index and leaves what it built; the next run
/// resumes from there.
#[crate::testing::cairn_test]
async fn a_failed_step_names_the_index_and_the_next_run_resumes(pool: PgPool) {
    // Two rows that the new index would refuse: possible only once the old
    // constraint is gone, so drop it for this test.
    sqlx::query("ALTER TABLE set_detail DROP CONSTRAINT set_detail_name_key")
        .execute(&pool)
        .await
        .unwrap();
    for _ in 0..2 {
        sqlx::query(
            "INSERT INTO set_detail (name, created_at, updated_at)
             VALUES ('dup', clock_timestamp(), clock_timestamp())",
        )
        .execute(&pool)
        .await
        .unwrap();
    }
    let e = build(&pool).await.unwrap_err();
    assert_eq!(e.index, "set_detail_labeler_name_idx");
    let missing = not_ready(&pool).await.unwrap();
    assert_eq!(missing[0], "set_detail_labeler_name_idx");
    assert!(
        !missing.contains(&"setting_labeler_did_scope_key_idx"),
        "built before the failure"
    );

    sqlx::query("DELETE FROM set_detail WHERE id = (SELECT max(id) FROM set_detail)")
        .execute(&pool)
        .await
        .unwrap();
    let out = build(&pool).await.unwrap();
    assert!(
        out.contains(&("set_detail_labeler_name_idx", Built::Rebuilt)),
        "{out:?}"
    );
    assert!(
        out.contains(&("setting_labeler_did_scope_key_idx", Built::Left)),
        "{out:?}"
    );
    assert!(not_ready(&pool).await.unwrap().is_empty());
}

/// Every old key the contract step drops is replaced by a listed index on
/// its table; one the migrations built exists under the listed name and
/// kind; one only an earlier index step built is absent here and no longer
/// listed; and every listed index replaces some entry, but those that
/// replace nothing.
#[crate::testing::cairn_test]
async fn the_contract_list_names_every_old_uniqueness(pool: PgPool) {
    for d in CONTRACT_DROPS {
        assert!(
            LABELER_INDEXES
                .iter()
                .any(|i| i.name == d.replaced_by && i.table == d.table),
            "{d:?}"
        );
        if d.built_by == BuiltBy::IndexStep {
            assert!(
                !LABELER_INDEXES.iter().any(|i| i.name == d.old),
                "{d:?} left the list"
            );
            let present: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
                .bind(d.old)
                .fetch_one(&pool)
                .await
                .unwrap();
            assert!(!present, "{d:?} is absent on the template");
            continue;
        }
        let contype: Option<String> = sqlx::query_scalar(
            "SELECT contype::text FROM pg_constraint
             WHERE conname = $1 AND conrelid = to_regclass($2)",
        )
        .bind(d.old)
        .bind(d.table)
        .fetch_optional(&pool)
        .await
        .unwrap();
        let unique_index: Option<bool> = sqlx::query_scalar(
            "SELECT indisunique FROM pg_index WHERE indexrelid = to_regclass($1)
               AND indrelid = to_regclass($2)",
        )
        .bind(d.old)
        .bind(d.table)
        .fetch_optional(&pool)
        .await
        .unwrap();
        match d.kind {
            OldUniqueness::Constraint => assert_eq!(contype.as_deref(), Some("u"), "{d:?}"),
            OldUniqueness::PrimaryKey => assert_eq!(contype.as_deref(), Some("p"), "{d:?}"),
            OldUniqueness::Index => {
                assert_eq!(contype, None, "{d:?} is no constraint");
                assert_eq!(unique_index, Some(true), "{d:?}");
            }
            OldUniqueness::PlainIndex => {
                assert_eq!(contype, None, "{d:?} is no constraint");
                assert_eq!(unique_index, Some(false), "{d:?}");
            }
        }
    }
    for i in LABELER_INDEXES {
        let replaces = CONTRACT_DROPS.iter().any(|d| d.replaced_by == i.name);
        assert_eq!(
            replaces,
            !REPLACE_NOTHING.contains(&i.name),
            "{} and the contract list",
            i.name
        );
    }
    // The foreign keys the contract validates are there, not yet valid.
    for (table, fk) in NOT_VALID_FOREIGN_KEYS {
        let valid: Option<bool> = sqlx::query_scalar(
            "SELECT convalidated FROM pg_constraint WHERE conname = $1 AND conrelid = to_regclass($2)",
        )
        .bind(fk)
        .bind(table)
        .fetch_optional(&pool)
        .await
        .unwrap();
        assert_eq!(valid, Some(false), "{table}.{fk}");
    }
}

/// A row written the old binary's way (no `labeler_id`)
/// belongs to labeler 1 and satisfies both the old and the new uniqueness.
#[crate::testing::cairn_test]
async fn an_old_binary_write_gets_labeler_1_under_both_keys(pool: PgPool) {
    build(&pool).await.unwrap();
    let insert = || {
        sqlx::query(
            "INSERT INTO moderation_subject_status (did, review_state, created_at, updated_at)
             VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'open', clock_timestamp(), clock_timestamp())",
        )
        .execute(&pool)
    };
    insert().await.unwrap();
    let id: i64 = sqlx::query_scalar("SELECT labeler_id FROM moderation_subject_status")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(id, 1);
    let e = insert().await.unwrap_err();
    assert_eq!(
        e.as_database_error().and_then(|d| d.code()).as_deref(),
        Some("23505")
    );
    // The old binary's own upsert target still exists.
    sqlx::query(
        "INSERT INTO moderation_subject_status (did, review_state, created_at, updated_at)
         VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'closed', clock_timestamp(), clock_timestamp())
         ON CONFLICT (did, record_path) DO UPDATE SET review_state = EXCLUDED.review_state",
    )
    .execute(&pool)
    .await
    .unwrap();
}
