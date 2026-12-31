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

/// A caller cancelled while `BEGIN` is on its way leaves no open transaction
/// on the pool's connections: every later statement on them commits.
#[crate::testing::cairn_test(migrations = false)]
async fn a_begin_cut_short_loses_no_later_write(pool: PgPool) {
    use sqlx::Connection as _;
    const N: i32 = 600;
    sqlx::query("CREATE TABLE written (n integer)")
        .execute(&pool)
        .await
        .unwrap();
    for n in 0..N {
        // Cancelled a little later each time, from before `BEGIN` is sent to
        // after it is answered.
        tokio::select! {
            biased;
            _ = begin(&pool) => {}
            () = async { for _ in 0..n { tokio::task::yield_now().await } } => {}
        }
        sqlx::query("INSERT INTO written VALUES ($1)")
            .bind(n)
            .execute(&pool)
            .await
            .unwrap();
    }
    // Counted from outside the pool: only what was committed.
    let mut other = sqlx::PgConnection::connect_with(&pool.connect_options())
        .await
        .unwrap();
    let written: i64 = sqlx::query_scalar("SELECT count(*) FROM written")
        .fetch_one(&mut other)
        .await
        .unwrap();
    assert_eq!(written, i64::from(N), "every write was committed");
}

#[crate::testing::cairn_test(migrations = false)]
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
         WHERE table_schema = 'public' AND table_name <> '_sqlx_migrations'
           AND table_type = 'BASE TABLE'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    tables.sort();
    let views: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.views WHERE table_schema = 'public'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(views, ["member_effective"], "the roles view (0023)");
    let mut want = vec![
        "account_strike",
        "communication_template",
        "expiring_tag",
        "set_detail",
        "set_value",
        "setting",
        "enforcement_outbox",
        "enforcement_target",
        "hosting_event",
        "inbox_notification",
        "inbox_notification_preference",
        "inbox_push_outbox",
        "inbox_seen",
        "jti_seen",
        "label",
        "label_negation_pending",
        "member",
        "moderation_event",
        "moderation_subject_status",
        "moderator_assignment",
        "outbox_note",
        "prism_reindex_check",
        "prism_reindex_note",
        "kryphocron_view",
        "relay_chain",
        "relay_gap",
        "relay_pending_verification",
        "relay_proof",
        "report",
        "report_activity",
        "report_queue",
        "report_snapshot",
        "report_stat",
        "safelink_event",
        "safelink_rule",
        "service_state",
        "stored_did_document",
        "subject_blob",
        "subject_record_state",
        "subject_snapshot",
        "tracked_account",
        "ui_session",
        // 0018.
        "scheduled_action",
        "ui_workspace",
        "ui_workspace_item",
        // 0021 on.
        "config_change",
        "label_action",
        "label_definition",
        "label_holding",
        "label_request",
        "label_request_post",
        "label_rule",
        "label_rule_match",
        "label_sig_history",
        "labeler",
        "labeler_account_deletion",
        "labeler_identity",
        "labeler_key",
        "labeler_publish",
        "labeler_profile",
        "labeler_profile_original",
        "labeler_twin_profile_served",
        "labeler_write_pending",
        "labeler_write_route",
        "member_role",
        "ozone_wire_default",
        "report_reason",
        "role",
        // Reveal (0028).
        "reveal_holders",
        // Per-member card layouts (0029).
        "ui_layout",
        // Ozone parity (0030).
        "age_assurance_detail",
        "cdn_invalidation",
        "import_held_row",
        "import_item",
        "import_run",
        "outside_call_intent",
        "verification",
        // Umbrae labelers (0031).
        "umbrae_evidence",
        "umbrae_flag",
        "umbrae_image",
        "umbrae_record",
        // UI preferences (0032).
        "ui_pin",
        "ui_preference",
        "ui_team_default",
        // The verifier set up in the UI (0034).
        "verifier_settings",
        // In-space labels (0037).
        "umbrae_space_label",
        // Umbrae twins' communities (0038).
        "umbrae_twin_community",
        // The client set in the UI (0039).
        "client_settings",
        // The posts reports opened (0043).
        "opened_post",
        // The openings log (0044).
        "post_opening",
    ];
    want.sort();
    assert_eq!(tables, want);

    let seq: i64 = sqlx::query_scalar("SELECT nextval('relay_gap_version')")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(seq, 1);

    // The report router's cursor row exists once, after two runs.
    let cursors: Vec<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM service_state WHERE key = 'report_router_cursor'")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(cursors, vec![serde_json::json!({"event_id": 0})]);
}

/// The inbox schema: the notification log's unique `source_key`, its
/// CHECKs, the seen and preference tables, the event columns and the
/// partial indexes.
#[crate::testing::cairn_test]
async fn the_inbox_schema(pool: PgPool) {
    let insert = |reason: &'static str, section: &'static str, key: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO inbox_notification
                     (recipient_did, reason, section, target, source_key, created_at)
                 VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', $1, $2, '{}', $3, clock_timestamp())",
            )
            .bind(reason)
            .bind(section)
            .bind(key)
            .execute(&pool)
            .await
        }
    };
    insert("actionTaken", "subjects", "moderation-event:1:action")
        .await
        .unwrap();
    let dup = insert("actionTaken", "subjects", "moderation-event:1:action")
        .await
        .unwrap_err();
    assert_eq!(
        violation(dup),
        (
            UNIQUE_VIOLATION.to_owned(),
            "inbox_notification_source_key_key".to_owned()
        )
    );
    // ON CONFLICT DO NOTHING is the producers' form.
    let n = sqlx::query(
        "INSERT INTO inbox_notification
             (recipient_did, reason, section, target, source_key, created_at)
         VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'actionTaken', 'subjects', '{}', 'moderation-event:1:action',
                 clock_timestamp())
         ON CONFLICT (source_key) DO NOTHING",
    )
    .execute(&pool)
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(n, 0);
    let bad_reason = insert("labelApplied", "subjects", "k2").await.unwrap_err();
    assert_eq!(violation(bad_reason).0, CHECK_VIOLATION);
    let bad_section = insert("actionTaken", "account", "k3").await.unwrap_err();
    assert_eq!(violation(bad_section).0, CHECK_VIOLATION);
    for (reason, section) in [
        ("reportResolved", "reports"),
        ("reportReopened", "reports"),
        ("actionReversed", "subjects"),
        ("appealResolved", "subjects"),
        ("standingChanged", "accountStatus"),
    ] {
        let key: &'static str = Box::leak(format!("k-{reason}").into_boxed_str());
        insert(reason, section, key)
            .await
            .unwrap_or_else(|e| panic!("{reason}: {e}"));
    }

    sqlx::query("INSERT INTO inbox_seen (did, section, seen_at) VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'reports', clock_timestamp())")
        .execute(&pool)
        .await
        .unwrap();
    let dup = sqlx::query("INSERT INTO inbox_seen (did, section, seen_at) VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'reports', clock_timestamp())")
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(violation(dup).0, UNIQUE_VIOLATION);
    let bad = sqlx::query("INSERT INTO inbox_seen (did, section, seen_at) VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'x', clock_timestamp())")
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(violation(bad).0, CHECK_VIOLATION);
    sqlx::query(
        "INSERT INTO inbox_notification_preference (did, labels) VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', false)",
    )
    .execute(&pool)
    .await
    .unwrap();

    let id = insert_report_event(&pool, 1).await;
    type Cols = (
        Option<String>,
        Option<i64>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let cols: Cols = sqlx::query_as(
        "SELECT appeal_action_type, appeal_action_id, appeal_label, appeal_submitted_by,
                    target_services
             FROM moderation_event WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(cols, (None, None, None, None, None), "all null by default");

    let mut indexes: Vec<String> = sqlx::query_scalar(
        "SELECT indexname::text FROM pg_indexes
         WHERE indexname IN ('moderation_event_public_idx', 'report_reporter_updated_idx',
                             'report_reporter_created_idx', 'report_appeal_subject_idx',
                             'inbox_notification_recipient_idx', 'inbox_notification_section_idx')",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    indexes.sort();
    assert_eq!(indexes.len(), 6, "{indexes:?}");
    let appeal_def: String = sqlx::query_scalar(
        "SELECT indexdef FROM pg_indexes WHERE indexname = 'report_appeal_subject_idx'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(appeal_def.contains("tools.ozone.report.defs#reasonAppeal"));
    assert!(appeal_def.contains("com.atproto.moderation.defs#reasonAppeal"));
}

/// Migration 0015's schema: the unique `(did, scope, key)` setting, the
/// unique set name and `(set_id, value)`, the CHECKs on scope and
/// `manager_role`, the three new event types, the new columns null by
/// default and the strike-expiry cursor row.
#[crate::testing::cairn_test]
async fn the_settings_sets_and_strikes_schema(pool: PgPool) {
    let setting = |scope: &'static str, role: Option<&'static str>| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO setting (key, did, value, manager_role, scope, created_by,
                                      last_updated_by, created_at, updated_at)
                 VALUES ('tools.ozone.setting.k', 'did:web:svc', '{}', $1, $2, 'did:web:svc',
                         'did:web:svc', clock_timestamp(), clock_timestamp())",
            )
            .bind(role)
            .bind(scope)
            .execute(&pool)
            .await
        }
    };
    setting("instance", Some("tools.ozone.team.defs#roleAdmin"))
        .await
        .unwrap();
    let dup = setting("instance", None).await.unwrap_err();
    assert_eq!(
        violation(dup),
        (
            UNIQUE_VIOLATION.to_owned(),
            "setting_did_scope_key_key".to_owned()
        )
    );
    setting("personal", None).await.unwrap();
    assert_eq!(
        violation(setting("global", None).await.unwrap_err()).0,
        CHECK_VIOLATION
    );
    sqlx::query("DELETE FROM setting")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        violation(setting("instance", Some("roleAdmin")).await.unwrap_err()).0,
        CHECK_VIOLATION
    );

    let set_id: i32 = sqlx::query_scalar(
        "INSERT INTO set_detail (name, created_at, updated_at)
         VALUES ('s1', clock_timestamp(), clock_timestamp()) RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let dup = sqlx::query(
        "INSERT INTO set_detail (name, created_at, updated_at)
         VALUES ('s1', clock_timestamp(), clock_timestamp())",
    )
    .execute(&pool)
    .await
    .unwrap_err();
    assert_eq!(
        violation(dup),
        (
            UNIQUE_VIOLATION.to_owned(),
            "set_detail_name_key".to_owned()
        )
    );
    let value = || {
        sqlx::query(
            "INSERT INTO set_value (set_id, value, created_at) VALUES ($1, 'v', clock_timestamp())",
        )
        .bind(set_id)
        .execute(&pool)
    };
    value().await.unwrap();
    assert_eq!(
        violation(value().await.unwrap_err()),
        (
            UNIQUE_VIOLATION.to_owned(),
            "set_value_set_id_value_key".to_owned()
        )
    );

    let id = insert_report_event(&pool, 1).await;
    type Cols = (
        Option<String>,
        Option<i32>,
        Option<chrono::DateTime<chrono::Utc>>,
        Option<String>,
        Option<i32>,
        Option<bool>,
    );
    let cols: Cols = sqlx::query_as(
        "SELECT severity_level, strike_count, strike_expires_at, policies, priority_score,
                reporter_muted
         FROM moderation_event WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(cols, (None, None, None, None, None, None));
    for (seq, action) in [
        (2, "modEventPriorityScore"),
        (3, "modEventMuteReporter"),
        (4, "modEventUnmuteReporter"),
    ] {
        sqlx::query(
            "INSERT INTO moderation_event
                 (action, subject_type, subject_did, created_by, created_at, chain_seq,
                  prev_hash, hash)
             VALUES ($1, 'account', 'did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'did:plc:mzaaaaaaaaaaaaaaaaaaaaaa', clock_timestamp(), $2,
                     decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex'))",
        )
        .bind(action)
        .bind(seq)
        .execute(&pool)
        .await
        .unwrap_or_else(|e| panic!("{action}: {e}"));
    }
    let bad = sqlx::query(
        "INSERT INTO moderation_event
             (action, subject_type, subject_did, created_by, created_at, chain_seq,
              prev_hash, hash)
         VALUES ('modEventNope', 'account', 'did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'did:plc:mzaaaaaaaaaaaaaaaaaaaaaa', clock_timestamp(), 9,
                 decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex'))",
    )
    .execute(&pool)
    .await
    .unwrap_err();
    assert_eq!(violation(bad).0, CHECK_VIOLATION);

    let cursor: serde_json::Value =
        sqlx::query_scalar("SELECT value FROM service_state WHERE key = 'strike_expiry_cursor'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(cursor.is_null());
    let mut indexes: Vec<String> = sqlx::query_scalar(
        "SELECT indexname::text FROM pg_indexes
         WHERE indexname IN ('moderation_event_strike_idx', 'moderation_event_strike_expiry_idx',
                             'moderation_event_reporter_idx',
                             'moderation_subject_status_priority_idx',
                             'account_strike_active_idx', 'expiring_tag_expires_idx',
                             'expiring_tag_subject_idx', 'set_value_order_idx')",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    indexes.sort();
    assert_eq!(indexes.len(), 8, "{indexes:?}");
}

/// Migration 0015 over a database at the schema before it holding rows:
/// each row keeps its hash and has the new columns null, so its chain
/// content is as written (`audit::tests` pins the hashes).
#[crate::testing::cairn_test(migrations = false)]
async fn the_0015_migration_applies_over_earlier_rows(pool: PgPool) {
    // Migration 0015, applied over the ones before it (later migrations
    // follow it).
    let last = 15;
    assert!(MIGRATOR.iter().any(|m| m.version == last));
    for m in MIGRATOR.iter().filter(|m| m.version < last) {
        sqlx::raw_sql(&migration_sql(m.version))
            .execute(&pool)
            .await
            .unwrap();
    }
    let id = insert_report_event(&pool, 1).await;
    sqlx::query(
        "INSERT INTO moderation_subject_status (did, record_path, review_state, created_at,
                                               updated_at)
         VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', '', 'open', clock_timestamp(), clock_timestamp())",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before: Vec<u8> = sqlx::query_scalar("SELECT hash FROM moderation_event")
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::raw_sql(&migration_sql(last))
        .execute(&pool)
        .await
        .unwrap();
    let (after, strike, muted): (Vec<u8>, Option<i32>, Option<bool>) = sqlx::query_as(
        "SELECT hash, strike_count, reporter_muted FROM moderation_event WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((after, strike, muted), (before, None, None));
    let (score, until): (i32, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
        "SELECT priority_score, mute_reporting_until FROM moderation_subject_status",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((score, until), (0, None));
}

/// Migration 0018: over a database at the schema
/// before it, rows keep their hashes; the back-fill derives `mod_tool_name`
/// and `mod_tool_batch_id` from the stored bytes (a string, an integer's
/// JSON text, a JSON null as none), is idempotent and resumes after an
/// interruption, and `queryEvents batchId` then finds the older rows;
/// editing a derived column does not break the chain.
#[crate::testing::cairn_test(migrations = false)]
async fn the_0018_migration_and_back_fill(pool: PgPool) {
    let mig = 18;
    assert!(MIGRATOR.iter().any(|m| m.version == mig));
    for m in MIGRATOR.iter().filter(|m| m.version < mig) {
        sqlx::raw_sql(&migration_sql(m.version))
            .execute(&pool)
            .await
            .unwrap();
    }
    let tool = |v: serde_json::Value| {
        crate::model::events::mod_tool::parse(&v)
            .unwrap()
            .into_bytes()
    };
    let rows = [
        tool(serde_json::json!({"name": "ozone-ui/workspace", "meta": {"batchId": "b-1"}})),
        tool(serde_json::json!({"name": "ozone-ui/workspace", "meta": {"batchId": 5}})),
        tool(serde_json::json!({"name": "automod", "meta": {"batchId": null}})),
        tool(serde_json::json!({"name": "other"})),
    ];
    let mut ids = Vec::new();
    for (i, bytes) in rows.iter().enumerate() {
        let seq = i64::try_from(i).unwrap() + 1;
        let id = insert_report_event(&pool, seq).await;
        sqlx::query("UPDATE moderation_event SET mod_tool = $2 WHERE id = $1")
            .bind(id)
            .bind(bytes)
            .execute(&pool)
            .await
            .unwrap();
        ids.push(id);
    }
    let before: Vec<Vec<u8>> = sqlx::query_scalar("SELECT hash FROM moderation_event ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    sqlx::raw_sql(&migration_sql(mig))
        .execute(&pool)
        .await
        .unwrap();
    // An interrupted run: only the first row done, its progress recorded.
    sqlx::query(
        "UPDATE moderation_event SET mod_tool_name = 'ozone-ui/workspace',
                                     mod_tool_batch_id = 'b-1' WHERE id = $1",
    )
    .bind(ids[0])
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE service_state SET value = $1 WHERE key = 'mod_tool_backfill'")
        .bind(serde_json::json!({"after": ids[0]}))
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(super::audit::backfill_mod_tool(&pool).await.unwrap(), 3);
    assert_eq!(super::audit::backfill_mod_tool(&pool).await.unwrap(), 0);
    let derived: Vec<(Option<String>, Option<String>)> =
        sqlx::query_as("SELECT mod_tool_name, mod_tool_batch_id FROM moderation_event ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    let s = |v: &str| Some(v.to_owned());
    assert_eq!(
        derived,
        [
            (s("ozone-ui/workspace"), s("b-1")),
            (s("ozone-ui/workspace"), s("5")),
            (s("automod"), None),
            (s("other"), None),
        ]
    );
    let after: Vec<Vec<u8>> = sqlx::query_scalar("SELECT hash FROM moderation_event ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(after, before);
    // The migrations after 0018, so `queryEvents` reads the current
    // schema (0019 adds event columns it selects).
    for m in MIGRATOR.iter().filter(|m| m.version > mig) {
        sqlx::raw_sql(&migration_sql(m.version))
            .execute(&pool)
            .await
            .unwrap();
    }
    let found = |q: &str| {
        let pool = pool.clone();
        let q = q.to_owned();
        async move {
            crate::xrpc::moderation::query_event_rows(
                &pool,
                crate::model::labeler::PRIMARY,
                &crate::xrpc::moderation::Params::parse(Some(&q)),
            )
            .await
            .unwrap()
            .0
            .iter()
            .map(|r| r.id)
            .collect::<Vec<_>>()
        }
    };
    assert_eq!(found("batchId=b-1").await, [ids[0]]);
    assert_eq!(found("batchId=5").await, [ids[1]]);
    assert_eq!(found("batchId=").await.len(), 4, "empty applies no filter");
    let mut by_tool = found("modTool=ozone-ui/workspace&modTool=other").await;
    by_tool.sort_unstable();
    assert_eq!(by_tool, [ids[0], ids[1], ids[3]]);
    assert_eq!(
        found("modTool=ozone-ui/workspace&batchId=5&types=modEventReport").await,
        [ids[1]]
    );
    assert!(
        found("batchId=5&types=modEventTakedown").await.is_empty(),
        "ANDed"
    );
    // A derived column is not chained: editing it changes no verdict (the
    // hand-made rows carry zero hashes, so compare before and after).
    let unedited = super::audit::verify(&pool).await.unwrap();
    sqlx::query("UPDATE moderation_event SET mod_tool_batch_id = 'edited'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(super::audit::verify(&pool).await.unwrap(), unedited);
}

/// Migration 0019 over a database holding earlier rows: each
/// row keeps its hash and has its email columns null (the chain content
/// is pinned in `audit::tests`), and the action CHECK takes the new type.
#[crate::testing::cairn_test(migrations = false)]
async fn the_0019_migration_applies_over_earlier_rows(pool: PgPool) {
    let mig = 19;
    assert!(MIGRATOR.iter().any(|m| m.version == mig));
    for m in MIGRATOR.iter().filter(|m| m.version < mig) {
        sqlx::raw_sql(&migration_sql(m.version))
            .execute(&pool)
            .await
            .unwrap();
    }
    let id = insert_report_event(&pool, 1).await;
    let before: Vec<u8> = sqlx::query_scalar("SELECT hash FROM moderation_event")
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::raw_sql(&migration_sql(mig))
        .execute(&pool)
        .await
        .unwrap();
    let (after, line, delivered): (Vec<u8>, Option<String>, Option<bool>) = sqlx::query_as(
        "SELECT hash, email_subject_line, email_is_delivered FROM moderation_event WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((after, line, delivered), (before, None, None));
    // The action CHECK accepts every type cairn writes after the last
    // migration: modEventEmail, and the two scheduling types, which 0018 added and
    // 0019 re-creates the constraint over. (The types a later migration adds,
    // 0030's divert, age-assurance, revocation and hosting types, are not in
    // 0019's CHECK.)
    let later = [
        "modEventDivert",
        "ageAssuranceEvent",
        "ageAssuranceOverrideEvent",
        "ageAssurancePurgeEvent",
        "revokeAccountCredentialsEvent",
        "accountEvent",
        "identityEvent",
        "recordEvent",
    ];
    for t in crate::model::events::EventType::ALL
        .into_iter()
        .filter(|t| t.written_live() && !later.contains(&t.action()))
    {
        sqlx::query("UPDATE moderation_event SET action = $2 WHERE id = $1")
            .bind(id)
            .bind(t.action())
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("{}: {e}", t.action()));
    }
    let refused = sqlx::query("UPDATE moderation_event SET action = 'modEventNope' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await;
    assert!(refused.is_err(), "the CHECK still refuses an unknown type");
}

/// `cairn migrate` refuses a server with pages under 8 KiB and a database
/// that is not UTF-8, the page size first; the test database passes.
#[crate::testing::cairn_test(migrations = false)]
async fn the_server_and_encoding_cairn_refuses(pool: PgPool) {
    use super::Unsupported;
    assert_eq!(Unsupported::of(8192, "UTF8"), None);
    assert_eq!(Unsupported::of(32768, "UTF8"), None);
    assert_eq!(
        Unsupported::of(4096, "LATIN1"),
        Some(Unsupported::BlockSize(4096))
    );
    assert_eq!(
        Unsupported::of(8192, "SQL_ASCII"),
        Some(Unsupported::Encoding("SQL_ASCII".into()))
    );
    assert_eq!(
        Unsupported::Encoding("LATIN1".into()).event(),
        "DatabaseEncodingUnsupported"
    );
    assert_eq!(super::server_unsupported(&pool).await.unwrap(), None);
}

/// Apply every embedded migration before `version`.
async fn migrate_before(pool: &PgPool, version: i64) {
    assert!(MIGRATOR.iter().any(|m| m.version == version));
    for m in MIGRATOR.iter().filter(|m| m.version < version) {
        sqlx::raw_sql(&migration_sql(m.version))
            .execute(pool)
            .await
            .unwrap();
    }
}

/// A built-in role's name and permissions.
async fn built_in(pool: &PgPool, built_in: &str) -> (String, Vec<String>) {
    sqlx::query_as("SELECT name, permissions FROM role WHERE built_in = $1")
        .bind(built_in)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The ids 0030 adds to the built-ins.
const NEW_PERMISSIONS: [&str; 7] = [
    "verification.manage",
    "privacy.view",
    "divert",
    "age_assurance.override",
    "age_assurance.purge",
    "credentials.revoke",
    "chat.context",
];

/// Migration 0030 over a database at 0029 holding an event: the event keeps
/// its hash, the replaced CHECKs are swapped by name and left `NOT VALID`
/// for the contract step, the `verifier` built-in and its wire default are
/// written after their CHECKs, the unedited built-ins gain the new
/// permissions, and the key digest is the SHA-256 of a text's bytes.
#[crate::testing::cairn_test(migrations = false)]
async fn the_0030_migration_applies_over_earlier_rows(pool: PgPool) {
    migrate_before(&pool, 30).await;
    let id = insert_report_event(&pool, 1).await;
    let before: Vec<u8> = sqlx::query_scalar("SELECT hash FROM moderation_event")
        .fetch_one(&pool)
        .await
        .unwrap();
    let max_rank: i32 = sqlx::query_scalar("SELECT max(rank) FROM role")
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::raw_sql(&migration_sql(30))
        .execute(&pool)
        .await
        .unwrap();

    let (after, msg, convo): (Vec<u8>, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT hash, subject_message_id, subject_convo_id FROM moderation_event WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((after, msg, convo), (before, None, None));

    // Every replacement and addition is NOT VALID until the contract step.
    for (table, check) in crate::db::indexes::NOT_VALID_CHECKS {
        let valid: Option<bool> = sqlx::query_scalar(
            "SELECT convalidated FROM pg_constraint
             WHERE conrelid = to_regclass($1) AND conname = $2",
        )
        .bind(table)
        .bind(check)
        .fetch_optional(&pool)
        .await
        .unwrap();
        assert_eq!(valid, Some(false), "{table}.{check}");
    }
    for gone in ["moderation_event_check", "moderation_event_check1"] {
        let left: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = $1)")
                .bind(gone)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(!left, "{gone} is replaced");
    }
    // The action CHECK takes all 25 types.
    for t in crate::model::events::EventType::ALL {
        sqlx::query("UPDATE moderation_event SET action = $2 WHERE id = $1")
            .bind(id)
            .bind(t.action())
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("{}: {e}", t.action()));
    }

    // The verifier built-in, one rank below the lowest, and its default.
    let (name, rank, perms, token): (String, i32, Vec<String>, String) = sqlx::query_as(
        "SELECT name, rank, permissions, ozone_token FROM role WHERE built_in = 'verifier'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(name, "verifier");
    assert_eq!(rank, max_rank + 1);
    assert_eq!(perms, ["cases.view", "verification.manage"]);
    assert_eq!(token, "tools.ozone.team.defs#roleVerifier");
    let default: Option<String> = sqlx::query_scalar(
        "SELECT r.built_in FROM ozone_wire_default w JOIN role r ON r.id = w.role_id
         WHERE w.token = 'tools.ozone.team.defs#roleVerifier'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(default.as_deref(), Some("verifier"));

    // The unedited built-ins gain their new permissions; triage none.
    for (role, gains) in [
        ("owner", &NEW_PERMISSIONS[..]),
        ("admin", &NEW_PERMISSIONS[..]),
        (
            "moderator",
            &[
                "divert",
                "age_assurance.override",
                "age_assurance.purge",
                "chat.context",
                "privacy.view",
            ][..],
        ),
    ] {
        let (_, perms) = built_in(&pool, role).await;
        for p in NEW_PERMISSIONS {
            assert_eq!(
                perms.iter().any(|q| q == p),
                gains.contains(&p),
                "{role} {p}"
            );
        }
    }
    let (_, triage) = built_in(&pool, "triage").await;
    assert!(
        NEW_PERMISSIONS
            .iter()
            .all(|p| !triage.iter().any(|q| q == p))
    );

    // The key digest hashes the text's UTF-8 bytes, a backslash included.
    let digest: Vec<u8> = sqlx::query_scalar("SELECT cairn_key_digest($1)")
        .bind("a\\b ü")
        .fetch_one(&pool)
        .await
        .unwrap();
    use sha2::Digest;
    assert_eq!(digest, sha2::Sha256::digest("a\\b ü".as_bytes()).to_vec());
}

/// Migration 0030 never fails on an operator's role named `verifier`: the
/// built-in takes the next free name. A built-in an operator has edited keeps
/// its permissions as they are.
#[crate::testing::cairn_test(migrations = false)]
async fn the_0030_migration_respects_an_operators_roles(pool: PgPool) {
    migrate_before(&pool, 30).await;
    for name in ["verifier", "verifier (built-in)"] {
        sqlx::query(
            "INSERT INTO role (name, rank, permissions, ozone_token, created_at, updated_at,
                               updated_by)
             VALUES ($1, (SELECT max(rank) + 1 FROM role), ARRAY['cases.view'],
                     'tools.ozone.team.defs#roleTriage', clock_timestamp(), clock_timestamp(),
                     'operator')",
        )
        .bind(name)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "UPDATE role SET permissions = array_remove(permissions, 'stats')
         WHERE built_in = 'moderator'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (_, moderator_before) = built_in(&pool, "moderator").await;
    sqlx::raw_sql(&migration_sql(30))
        .execute(&pool)
        .await
        .unwrap();
    let (name, _) = built_in(&pool, "verifier").await;
    assert_eq!(name, "verifier (built-in 2)");
    let (_, moderator) = built_in(&pool, "moderator").await;
    assert_eq!(moderator, moderator_before, "an edited built-in stands");
    let (_, admin) = built_in(&pool, "admin").await;
    assert!(NEW_PERMISSIONS.iter().all(|p| admin.iter().any(|q| q == p)));
}

/// Migration 0031 over a database at 0030 with a member: the member's row
/// takes its grant time as `created_at`, and a row written without one (as
/// the 0030 binary writes) gets its insert time. The unedited built-ins gain
/// `horizon.umbrae_posts`; an edited built-in, `verifier` and an operator's
/// role do not.
#[crate::testing::cairn_test(migrations = false)]
async fn the_0031_migration_applies_over_earlier_rows(pool: PgPool) {
    migrate_before(&pool, 31).await;
    sqlx::query(
        "INSERT INTO member (did, disabled, created_at, updated_at)
         VALUES ('did:plc:mzaaaaaaaaaaaaaaaaaaaaaa', false, clock_timestamp(), clock_timestamp()),
                ('did:plc:nzaaaaaaaaaaaaaaaaaaaaaa', false, clock_timestamp(), clock_timestamp())",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO member_role (member_did, labeler_id, role_id, disabled, granted_by, granted_at)
         SELECT 'did:plc:mzaaaaaaaaaaaaaaaaaaaaaa', 1, id, false, 'operator',
                '2020-01-02T03:04:05Z'::timestamptz FROM role WHERE built_in = 'moderator'",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE role SET permissions = array_remove(permissions, 'stats')
         WHERE built_in = 'triage'",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO role (name, rank, permissions, ozone_token, created_at, updated_at,
                           updated_by)
         VALUES ('helper', (SELECT max(rank) + 1 FROM role), ARRAY['cases.view'],
                 'tools.ozone.team.defs#roleTriage', clock_timestamp(), clock_timestamp(),
                 'operator')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::raw_sql(&migration_sql(31))
        .execute(&pool)
        .await
        .unwrap();

    let same: bool = sqlx::query_scalar(
        "SELECT created_at = granted_at FROM member_role
         WHERE member_did = 'did:plc:mzaaaaaaaaaaaaaaaaaaaaaa'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(same, "an existing row takes its grant time");
    let filled: bool = sqlx::query_scalar(
        "INSERT INTO member_role (member_did, labeler_id, role_id, disabled, granted_by, granted_at)
         VALUES ('did:plc:nzaaaaaaaaaaaaaaaaaaaaaa', 1, NULL, true, 'operator', clock_timestamp())
         RETURNING created_at IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(filled, "the default fills a row written without it");

    for (role, gains) in [
        ("owner", true),
        ("admin", true),
        ("moderator", true),
        ("triage", false),
        ("verifier", false),
    ] {
        let (_, perms) = built_in(&pool, role).await;
        assert_eq!(
            perms.iter().any(|p| p == "horizon.umbrae_posts"),
            gains,
            "{role}"
        );
    }
    let helper: Vec<String> =
        sqlx::query_scalar("SELECT permissions FROM role WHERE name = 'helper'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(helper, ["cases.view"], "an operator's role is left alone");
}

/// The SQL of one embedded migration.
fn migration_sql(version: i64) -> String {
    MIGRATOR
        .iter()
        .find(|m| m.version == version)
        .expect("migration")
        .sql
        .to_string()
}

/// A report event row, as the first schema writes one, at chain position `seq`.
async fn insert_report_event(pool: &PgPool, seq: i64) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO moderation_event
             (action, subject_type, subject_did, subject_record_path, subject_uri,
              report_type, created_by, created_at, chain_seq, prev_hash, hash)
         VALUES ('modEventReport', 'record', 'did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'app.bsky.feed.post/1',
                 'at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1',
                 'com.atproto.moderation.defs#reasonSpam', 'did:plc:reporterzaaaaaaaaaaaaaaa',
                 clock_timestamp(), $1, decode(repeat('00', 32), 'hex'),
                 decode(repeat('00', 32), 'hex'))
         RETURNING id",
    )
    .bind(seq)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The report-layer migration on a database at 0003 that holds
/// earlier rows: the rows are kept unchanged with a null `mod_tool`, the
/// cursor row is created, and a cursor row already present is not replaced.
#[crate::testing::cairn_test(migrations = false)]
async fn the_report_layer_migration_applies_over_earlier_rows(pool: PgPool) {
    for v in [1, 2, 3] {
        sqlx::raw_sql(&migration_sql(v))
            .execute(&pool)
            .await
            .unwrap();
    }
    let event = insert_report_event(&pool, 1).await;
    let hash_before: Vec<u8> = sqlx::query_scalar("SELECT hash FROM moderation_event")
        .fetch_one(&pool)
        .await
        .unwrap();

    sqlx::raw_sql(&migration_sql(4))
        .execute(&pool)
        .await
        .unwrap();

    let (mod_tool, hash_after): (Option<Vec<u8>>, Vec<u8>) =
        sqlx::query_as("SELECT mod_tool, hash FROM moderation_event WHERE id = $1")
            .bind(event)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        mod_tool, None,
        "an event written before migration 4 has no modTool"
    );
    assert_eq!(hash_after, hash_before);

    let (value, stamped): (serde_json::Value, bool) = sqlx::query_as(
        "SELECT value, updated_at > '-infinity' FROM service_state
         WHERE key = 'report_router_cursor'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(value, serde_json::json!({"event_id": 0}));
    assert!(stamped);

    // No report row was written by the SQL step: the router materializes.
    let reports: i64 = sqlx::query_scalar("SELECT count(*) FROM report")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(reports, 0);

    // A new event can carry mod_tool bytes.
    sqlx::query("UPDATE moderation_event SET mod_tool = '\\xa0' WHERE id = $1")
        .bind(event)
        .execute(&pool)
        .await
        .unwrap();
}

/// A report row for `event`, in `queue_id`, with `status`.
async fn insert_report(
    pool: &PgPool,
    event: i64,
    queue_id: i32,
    status: &str,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO report
             (event_id, queue_id, is_muted, status, report_type, did, record_path,
              reporter_did, created_at, updated_at)
         VALUES ($1, $2, false, $3, 'com.atproto.moderation.defs#reasonSpam', 'did:plc:azaaaaaaaaaaaaaaaaaaaaaa',
                 'app.bsky.feed.post/1', 'did:plc:reporterzaaaaaaaaaaaaaaa', clock_timestamp(),
                 clock_timestamp())
         RETURNING id",
    )
    .bind(event)
    .bind(queue_id)
    .bind(status)
    .fetch_one(pool)
    .await
}

#[crate::testing::cairn_test]
async fn a_report_event_has_at_most_one_report_row(pool: PgPool) {
    let event = insert_report_event(&pool, 1).await;
    let id = insert_report(&pool, event, -1, "open")
        .await
        .expect("-1 is a queue_id value with no queue row");
    let e = insert_report(&pool, event, -1, "open")
        .await
        .expect_err("a second row for the event");
    assert_eq!(
        violation(e),
        (UNIQUE_VIOLATION.into(), "report_event_id_key".into())
    );

    let e = insert_report(&pool, event + 100, -1, "open")
        .await
        .expect_err("an event that does not exist");
    assert_eq!(violation(e).0, "23503");

    let other = insert_report_event(&pool, 2).await;
    let e = insert_report(&pool, other, -1, "pending")
        .await
        .expect_err("a status outside the five");
    assert_eq!(violation(e).0, "23514");
    for status in ["open", "queued", "assigned", "escalated", "closed"] {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("UPDATE report SET status = $1 WHERE id = $2")
            .bind(status)
            .bind(id)
            .execute(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("{status}: {e}"));
        tx.rollback().await.unwrap();
    }

    let (is_automated, priority): (bool, Option<String>) =
        sqlx::query_as("SELECT is_automated, priority_level FROM report WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!is_automated);
    assert_eq!(priority, None);
}

#[crate::testing::cairn_test]
async fn activity_types_are_the_seven_and_rows_reference_a_report(pool: PgPool) {
    let event = insert_report_event(&pool, 1).await;
    let report = insert_report(&pool, event, -1, "open").await.unwrap();
    let insert = |report: i64, kind: &'static str| {
        sqlx::query(
            "INSERT INTO report_activity
                 (report_id, activity_type, is_automated, created_by, created_at)
             VALUES ($1, $2, false, 'did:plc:modzaaaaaaaaaaaaaaaaaaaa', clock_timestamp())",
        )
        .bind(report)
        .bind(kind)
        .execute(&pool)
    };
    for kind in [
        "queueActivity",
        "assignmentActivity",
        "escalationActivity",
        "closeActivity",
        "reopenActivity",
        "noteActivity",
        "unassignmentActivity",
    ] {
        insert(report, kind)
            .await
            .unwrap_or_else(|e| panic!("{kind}: {e}"));
    }
    let e = insert(report, "tools.ozone.report.defs#noteActivity")
        .await
        .expect_err("stored without the prefix");
    assert_eq!(violation(e).0, "23514");
    let e = insert(report + 1, "noteActivity")
        .await
        .expect_err("a report that does not exist");
    assert_eq!(violation(e).0, "23503");

    let claim = |report: Option<i64>| {
        sqlx::query(
            "INSERT INTO moderator_assignment (did, report_id, queue_id, start_at)
             VALUES ('did:plc:modzaaaaaaaaaaaaaaaaaaaa', $1, NULL, clock_timestamp())",
        )
        .bind(report)
        .execute(&pool)
    };
    claim(Some(report)).await.expect("a claim");
    claim(None).await.expect("a membership row needs no report");
    let e = claim(Some(report + 1))
        .await
        .expect_err("a claim on a report that does not exist");
    assert_eq!(violation(e).0, "23503");
}

#[crate::testing::cairn_test]
async fn a_queue_name_is_unique_among_live_queues(pool: PgPool) {
    let create = |name: &'static str| {
        sqlx::query_scalar::<_, i32>(
            "INSERT INTO report_queue
                 (name, subject_types, report_types, recommended_policies,
                  recommended_labels, created_by, created_at, updated_at, enabled)
             VALUES ($1, '{record}', '{com.atproto.moderation.defs#reasonSpam}', '{}', '{}',
                     'did:plc:modzaaaaaaaaaaaaaaaaaaaa', clock_timestamp(), clock_timestamp(), true)
             RETURNING id",
        )
        .bind(name)
        .fetch_one(&pool)
    };
    let first = create("Spam").await.unwrap();
    let e = create("Spam").await.expect_err("a live duplicate");
    assert_eq!(
        violation(e),
        (UNIQUE_VIOLATION.into(), "report_queue_live_name_idx".into())
    );
    create("Other").await.expect("another name");

    sqlx::query("UPDATE report_queue SET deleted_at = clock_timestamp() WHERE id = $1")
        .bind(first)
        .execute(&pool)
        .await
        .unwrap();
    let second = create("Spam")
        .await
        .expect("a deleted queue's name can be reused");
    assert!(second > first);
    let e = create("Spam")
        .await
        .expect_err("the new live queue holds it");
    assert_eq!(violation(e).0, UNIQUE_VIOLATION);

    let (tags, strict): (Vec<String>, bool) = sqlx::query_as(
        "SELECT reporter_tags || account_tags, strict_access FROM report_queue WHERE id = $1",
    )
    .bind(second)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(tags.is_empty());
    assert!(!strict);
}

#[crate::testing::cairn_test]
async fn the_report_layer_indexes_exist(pool: PgPool) {
    let mut names: Vec<String> = sqlx::query_scalar(
        "SELECT indexname::text FROM pg_indexes
         WHERE tablename IN ('report', 'report_activity', 'report_queue',
                             'moderator_assignment', 'moderation_event')",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    names.sort();
    for want in [
        "moderation_event_report_id_idx",
        "moderator_assignment_did_idx",
        "moderator_assignment_queue_idx",
        "moderator_assignment_report_idx",
        "report_activity_created_idx",
        "report_activity_member_idx",
        "report_activity_report_idx",
        "report_assigned_to_idx",
        "report_by_queue_idx",
        "report_queue_live_name_idx",
        "report_record_path_prefix_idx",
        "report_reporter_idx",
        "report_status_created_idx",
        "report_status_updated_idx",
        "report_subject_idx",
    ] {
        assert!(names.iter().any(|n| n == want), "missing {want}: {names:?}");
    }
    let def: String = sqlx::query_scalar(
        "SELECT indexdef FROM pg_indexes WHERE indexname = 'moderation_event_report_id_idx'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        def.contains("WHERE (action = 'modEventReport'::text)"),
        "{def}"
    );
}

/// Insert one safelink rule with the given enum values and source.
async fn insert_safelink_rule(
    pool: &PgPool,
    url: &str,
    pattern: &str,
    action: &str,
    reason: &str,
    source: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO safelink_rule
             (url, pattern, action, reason, source, created_by, created_at, updated_at)
         VALUES ($1, $2, $3, $4, COALESCE($5, 'ozone/default'), 'did:plc:modzaaaaaaaaaaaaaaaaaaaa',
                 clock_timestamp(), clock_timestamp())",
    )
    .bind(url)
    .bind(pattern)
    .bind(action)
    .bind(reason)
    .bind(source)
    .execute(pool)
    .await
    .map(|_| ())
}

/// Insert one safelink event with the given enum values and source.
async fn insert_safelink_event(
    pool: &PgPool,
    event_type: &str,
    pattern: &str,
    action: &str,
    reason: &str,
    source: &str,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO safelink_event
             (event_type, url, pattern, action, reason, source, created_by, created_at)
         VALUES ($1, 'a.example', $2, $3, $4, $5, 'did:plc:modzaaaaaaaaaaaaaaaaaaaa', clock_timestamp())
         RETURNING id",
    )
    .bind(event_type)
    .bind(pattern)
    .bind(action)
    .bind(reason)
    .bind(source)
    .fetch_one(pool)
    .await
}

const CHECK_VIOLATION: &str = "23514";

#[crate::testing::cairn_test]
async fn safelink_rule_checks_refuse_bad_values(pool: PgPool) {
    insert_safelink_rule(&pool, "a.example", "domain", "block", "spam", None)
        .await
        .expect("a valid rule");
    let (source, comment): (String, Option<String>) =
        sqlx::query_as("SELECT source, comment FROM safelink_rule")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(source, "ozone/default", "the default source");
    assert_eq!(comment, None);

    for (pattern, action, reason) in [
        ("host", "block", "spam"),
        ("url", "allow", "spam"),
        ("url", "block", "malware"),
    ] {
        let e = insert_safelink_rule(&pool, "b.example", pattern, action, reason, None)
            .await
            .expect_err("a bad enum value");
        assert_eq!(
            violation(e).0,
            CHECK_VIOLATION,
            "{pattern} {action} {reason}"
        );
    }
    let long = "s".repeat(129);
    let e = insert_safelink_rule(&pool, "b.example", "url", "warn", "none", Some(&long))
        .await
        .expect_err("a source over 128 bytes");
    assert_eq!(violation(e).0, CHECK_VIOLATION);
    // The bound is in bytes: 64 two-byte characters fit, 65 do not.
    insert_safelink_rule(
        &pool,
        "c.example",
        "url",
        "warn",
        "none",
        Some(&"é".repeat(64)),
    )
    .await
    .expect("128 bytes");
    let e = insert_safelink_rule(
        &pool,
        "d.example",
        "url",
        "warn",
        "none",
        Some(&"é".repeat(65)),
    )
    .await
    .expect_err("130 bytes");
    assert_eq!(violation(e).0, CHECK_VIOLATION);

    // (url, pattern) is unique across sources; the other pattern is another key.
    let e = insert_safelink_rule(&pool, "a.example", "domain", "warn", "none", Some("feedA"))
        .await
        .expect_err("same key, other source");
    assert_eq!(
        violation(e),
        (
            UNIQUE_VIOLATION.into(),
            "safelink_rule_url_pattern_key".into()
        )
    );
    insert_safelink_rule(&pool, "a.example", "url", "warn", "none", None)
        .await
        .expect("same url, other pattern");
    // url is stored exactly as sent: another spelling is another key.
    insert_safelink_rule(&pool, "A.example", "domain", "warn", "none", None)
        .await
        .expect("another spelling");

    // created_by references nothing: a DID that is no member is accepted.
    let members: i64 = sqlx::query_scalar("SELECT count(*) FROM member")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(members, 0);
}

#[crate::testing::cairn_test]
async fn safelink_event_checks_and_sequence(pool: PgPool) {
    let first = insert_safelink_event(&pool, "addRule", "url", "block", "csam", "ozone/default")
        .await
        .unwrap();
    for t in ["updateRule", "removeRule"] {
        insert_safelink_event(&pool, t, "domain", "whitelist", "phishing", "feedA")
            .await
            .unwrap_or_else(|e| panic!("{t}: {e}"));
    }
    let e = insert_safelink_event(&pool, "syncSource", "url", "block", "spam", "feedA")
        .await
        .expect_err("not an event type");
    assert_eq!(violation(e).0, CHECK_VIOLATION);
    for (pattern, action, reason) in [
        ("host", "block", "spam"),
        ("url", "allow", "spam"),
        ("url", "block", "malware"),
    ] {
        let e = insert_safelink_event(&pool, "addRule", pattern, action, reason, "feedA")
            .await
            .expect_err("a bad enum value");
        assert_eq!(
            violation(e).0,
            CHECK_VIOLATION,
            "{pattern} {action} {reason}"
        );
    }
    let e = insert_safelink_event(&pool, "addRule", "url", "block", "spam", &"s".repeat(129))
        .await
        .expect_err("a source over 128 bytes");
    assert_eq!(violation(e).0, CHECK_VIOLATION);

    let next = insert_safelink_event(&pool, "addRule", "url", "block", "spam", "feedA")
        .await
        .unwrap();
    assert!(next > first);

    let cache: i64 = sqlx::query_scalar(
        "SELECT cache_size FROM pg_sequences WHERE sequencename = 'safelink_event_id_seq'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(cache, 1, "the event id sequence is not cached");

    let fks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_constraint
         WHERE contype = 'f' AND conrelid IN ('safelink_rule'::regclass, 'safelink_event'::regclass)
           AND conname NOT LIKE '%labeler_id_fkey'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(fks, 0, "no foreign key: a former member's DID stays");

    let idx: Vec<String> = sqlx::query_scalar(
        "SELECT indexname::text FROM pg_indexes
         WHERE tablename IN ('safelink_rule', 'safelink_event') ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    for want in [
        "safelink_event_url_pattern_idx",
        "safelink_rule_action_idx",
        "safelink_rule_reason_idx",
        "safelink_rule_source_idx",
        "safelink_rule_url_pattern_key",
    ] {
        assert!(idx.iter().any(|n| n == want), "missing {want}: {idx:?}");
    }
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

#[crate::testing::cairn_test]
async fn outbox_rows_are_unique_per_kind(pool: PgPool) {
    let did = "did:plc:authorzaaaaaaaaaaaaaaaaa";
    let uri = "at://did:plc:authorzaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1";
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
    insert_outbox(
        &pool,
        "blob",
        "did:plc:otherzaaaaaaaaaaaaaaaaaa",
        None,
        Some(blob),
        None,
    )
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

#[crate::testing::cairn_test]
async fn outbox_time_columns_default_to_minus_infinity(pool: PgPool) {
    let id = insert_outbox(
        &pool,
        "account",
        "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let all_minus_infinity: bool = sqlx::query_scalar(
        "SELECT pushed_confirmed_at = '-infinity'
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

#[crate::testing::cairn_test]
async fn subject_status_is_unique_per_did_and_record_path(pool: PgPool) {
    let insert = |path: &'static str| {
        sqlx::query(
            "INSERT INTO moderation_subject_status
                 (did, record_path, review_state, created_at, updated_at)
             VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', $1, 'open', clock_timestamp(), clock_timestamp())",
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

#[crate::testing::cairn_test]
async fn hosting_event_record_ops_are_unique_and_account_rows_are_not(pool: PgPool) {
    let record = || {
        sqlx::query(
            "INSERT INTO hosting_event (did, uri, kind, op, cid, rev, relay, seq, received_at)
             VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1', 'record', 'delete', '',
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
             VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'account', 'deleted', false, 'wss://relay.example', 2,
                     clock_timestamp())",
        )
        .execute(&pool)
        .await
        .expect("account rows have no unique key");
    }
}

#[crate::testing::cairn_test]
async fn external_id_is_unique_per_type_and_subject(pool: PgPool) {
    let insert = |action: &'static str, path: &'static str, seq: i64| {
        sqlx::query(
            "INSERT INTO moderation_event
                 (action, subject_type, subject_did, subject_record_path, subject_uri,
                  external_id, created_by, created_at, chain_seq, prev_hash, hash)
             VALUES ($1, 'record', 'did:plc:azaaaaaaaaaaaaaaaaaaaaaa', $2, 'at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/' || $2, 'ext-1',
                     'did:plc:modzaaaaaaaaaaaaaaaaaaaa', clock_timestamp(), $3, decode(repeat('00', 32), 'hex'),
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
    // Another record of the same author: no collision (narrows Ozone).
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

/// The label seq migration (0003): it refuses a non-empty
/// `label` table, and adds `seq` with UNIQUE `(src, seq)`.
#[crate::testing::cairn_test(migrations = false)]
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
         VALUES ('did:web:mod.example', 'did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'spam', '2026-01-01T00:00:00.000Z', '\\x00')",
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
             VALUES ($1, $2, 'did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'spam', '2026-01-01T00:00:00.000Z', '\\x00')",
        )
        .bind(src)
        .bind(seq)
        .execute(&pool)
    };
    insert("did:web:mod.example", 1).await.unwrap();
    insert("did:web:labels-kryphocron.mod.example", 1)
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
         VALUES ('did:web:mod.example', 'did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'spam', '2026-01-01T00:00:00.000Z', '\\x00')",
    )
    .execute(&pool)
    .await
    .expect_err("seq is required");
    assert_eq!(violation(e).0, "23502");
}

/// The relay-verification migration
/// over a database at 0005 holding earlier relay rows. Every pre-existing
/// relay version reads unverified / not_checked, every record and sync
/// hosting row not_checked with evidence_at = received_at (an earlier
/// delete row stays evidence), account rows stay unclassed, and the
/// constraints refuse out-of-domain values.
#[crate::testing::cairn_test(migrations = false)]
async fn the_relay_verification_migration_applies_over_earlier_relay_rows(pool: PgPool) {
    for v in 1..=5 {
        sqlx::raw_sql(&migration_sql(v))
            .execute(&pool)
            .await
            .unwrap();
    }
    let at = "2026-11-01T00:00:00Z";
    for (op, cid, seq) in [("update", "bafyrelay", 1i64), ("delete", "", 2)] {
        sqlx::query(
            "INSERT INTO hosting_event (did, uri, kind, op, cid, rev, relay, seq, received_at)
             VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1', 'record', $1, $2,
                     '3kaaaaaaaaa43', 'wss://relay.example', $3, $4::timestamptz)",
        )
        .bind(op)
        .bind(cid)
        .bind(seq)
        .bind(at)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO hosting_event (did, kind, rev, relay, seq, received_at)
         VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'sync', '3kaaaaaaaaa44', 'wss://relay.example', 3, $1::timestamptz)",
    )
    .bind(at)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hosting_event (did, kind, status, active, relay, seq, received_at)
         VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'account', 'deactivated', false, 'wss://relay.example', 4,
                 $1::timestamptz)",
    )
    .bind(at)
    .execute(&pool)
    .await
    .unwrap();
    for (cid, source, relay) in [
        ("bafyrelay", "relay", Some("wss://relay.example")),
        ("bafypds", "pds", None),
    ] {
        sqlx::query(
            "INSERT INTO subject_snapshot (uri, did, cid, value_cbor, source, cid_source,
                 provenance, source_relay, fetched_at, observed_at)
             VALUES ('at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1', 'did:plc:azaaaaaaaaaaaaaaaaaaaaaa', $1, '\\xa0', $2,
                     'given', 'source_asserted', $3, clock_timestamp(), clock_timestamp())",
        )
        .bind(cid)
        .bind(source)
        .bind(relay)
        .execute(&pool)
        .await
        .unwrap();
    }

    sqlx::raw_sql(&migration_sql(6))
        .execute(&pool)
        .await
        .unwrap();

    type Hosting = (String, Option<String>, Option<String>, bool);
    let rows: Vec<Hosting> = sqlx::query_as(
        "SELECT kind, op, verification, evidence_at = received_at FROM hosting_event ORDER BY seq",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        rows,
        vec![
            (
                "record".into(),
                Some("update".into()),
                Some("not_checked".into()),
                true
            ),
            (
                "record".into(),
                Some("delete".into()),
                Some("not_checked".into()),
                true
            ),
            ("sync".into(), None, Some("not_checked".into()), true),
            ("account".into(), None, None, true),
        ]
    );
    let proofs: Vec<(String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT source, commit_proof, commit_proof_reason FROM subject_snapshot ORDER BY source",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        proofs,
        vec![
            ("pds".into(), None, None),
            (
                "relay".into(),
                Some("unverified".into()),
                Some("not_checked".into())
            ),
        ]
    );

    // The constraints refuse out-of-domain values.
    for sql in [
        "UPDATE hosting_event SET verification = 'bogus' WHERE seq = 1",
        "UPDATE hosting_event SET verification = 'verified' WHERE kind = 'account'",
        "UPDATE hosting_event SET verification = 'verified', signed_rev = '3kaaaaaaaaa43',
             signed_state = 'sideways' WHERE seq = 1",
        "UPDATE hosting_event SET signed_rev = '3kaaaaaaaaa43' WHERE seq = 1",
        "UPDATE hosting_event SET verification = 'verified', content_held = true WHERE seq = 2",
        "UPDATE subject_snapshot SET commit_proof = 'proved' WHERE source = 'relay'",
        "UPDATE subject_snapshot SET commit_proof = 'verified' WHERE source = 'relay'",
        "UPDATE subject_snapshot SET commit_proof_reason = 'bad_signature' WHERE source = 'relay'",
    ] {
        let e = sqlx::query(sql).execute(&pool).await.expect_err(sql);
        assert_eq!(violation(e).0, CHECK_VIOLATION, "{sql}");
    }
    sqlx::query(
        "UPDATE hosting_event SET verification = 'verified', content_held = true,
             signed_rev = rev, signed_state = 'newer' WHERE seq = 1",
    )
    .execute(&pool)
    .await
    .expect("a verified update row");
    sqlx::query(
        "UPDATE subject_snapshot SET commit_proof = 'verified', commit_proof_reason = NULL,
             commit_proof_rev = '3kaaaaaaaaa43', commit_proof_cid = 'bafycommit',
             commit_proof_at = clock_timestamp() WHERE source = 'relay'",
    )
    .execute(&pool)
    .await
    .expect("a verified proof");

    // relay_proof: one presence row per (uri, cid), one absence row per
    // (uri, rev), the source domain and the 64 KiB cap.
    let proof = |cid: &'static str, rev: &'static str| {
        sqlx::query(
            "INSERT INTO relay_proof (uri, cid, did, commit_cid, rev, key, proof_source,
                 proof_host, blocks, created_at)
             VALUES ('at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1', $1, 'did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'bafycommit', $2,
                     'zQ3s', 'relay', 'wss://relay.example', '\\x00', clock_timestamp())",
        )
        .bind(cid)
        .bind(rev)
        .execute(&pool)
    };
    proof("bafyrelay", "3kaaaaaaaaa43").await.unwrap();
    let e = proof("bafyrelay", "3kaaaaaaaaa44")
        .await
        .expect_err("one presence row per (uri, cid)");
    assert_eq!(
        violation(e),
        (UNIQUE_VIOLATION.into(), "relay_proof_presence_idx".into())
    );
    proof("", "3kaaaaaaaaa45").await.unwrap();
    proof("", "3kaaaaaaaaa46")
        .await
        .expect("a later absence gets its own row");
    let e = proof("", "3kaaaaaaaaa45")
        .await
        .expect_err("one absence row per (uri, rev)");
    assert_eq!(
        violation(e),
        (UNIQUE_VIOLATION.into(), "relay_proof_absence_idx".into())
    );
    for sql in [
        "INSERT INTO relay_proof (uri, cid, did, commit_cid, rev, key, proof_source, proof_host,
             blocks, created_at)
         VALUES ('u', 'c', 'd', 'x', 'r', 'k', 'gossip', 'h', '\\x00', clock_timestamp())",
        "INSERT INTO relay_proof (uri, cid, did, commit_cid, rev, key, proof_source, proof_host,
             blocks, created_at)
         VALUES ('u', 'c2', 'd', 'x', 'r', 'k', 'relay', 'h', decode(repeat('00', 65537), 'hex'),
                 clock_timestamp())",
    ] {
        let e = sqlx::query(sql).execute(&pool).await.expect_err(sql);
        assert_eq!(violation(e).0, CHECK_VIOLATION, "{sql}");
    }

    // relay_pending_verification.
    let hosting_id: i64 = sqlx::query_scalar("SELECT id FROM hosting_event WHERE seq = 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    let park = |lookup: &'static str, commit: &'static str| {
        sqlx::query(
            "INSERT INTO relay_pending_verification (relay, did, uri, op, cid, rev, seq,
                 commit_cid, hosting_event_id, bundle, bundle_bytes, lookup, created_at)
             VALUES ('wss://relay.example', 'did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1',
                     'update', 'bafyrelay', '3kaaaaaaaaa43', 1, $1, $2, '\\x00', 1, $3,
                     clock_timestamp())",
        )
        .bind(commit)
        .bind(hosting_id)
        .bind(lookup)
        .execute(&pool)
    };
    park("found:bafyrelay", "bafycommit").await.unwrap();
    let e = park("absent", "bafycommit")
        .await
        .expect_err("one bundle per (row, relay, commit)");
    assert_eq!(violation(e).0, UNIQUE_VIOLATION);
    park("mst_invalid", "bafyother").await.unwrap();
    let e = park("maybe", "bafythird").await.expect_err("lookup domain");
    assert_eq!(violation(e).0, CHECK_VIOLATION);
    let e = park("found:", "bafyfourth")
        .await
        .expect_err("found needs a CID");
    assert_eq!(violation(e).0, CHECK_VIOLATION);
    // Deleting the hosting row (the purge) takes its bundles with it.
    sqlx::query("DELETE FROM hosting_event WHERE id = $1")
        .bind(hosting_id)
        .execute(&pool)
        .await
        .unwrap();
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM relay_pending_verification")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0);

    // The new chain and state columns exist.
    for (table, column) in [
        ("relay_chain", "last_data"),
        ("subject_record_state", "relay_signed_rev"),
    ] {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.columns
                            WHERE table_name = $1 AND column_name = $2)",
        )
        .bind(table)
        .bind(column)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(exists, "{table}.{column}");
    }
}

async fn column_exists(pool: &PgPool, table: &str, column: &str) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.columns
                        WHERE table_name = $1 AND column_name = $2)",
    )
    .bind(table)
    .bind(column)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The restore-state migration over a database at
/// 0006 holding an outbox row and a re-index note: the removed stamps and
/// note columns are gone, the outbox row is kept, the check gains prism's
/// answer, its end and outcome, one row per subject of any kind, and the
/// constraints refuse out-of-domain values.
#[crate::testing::cairn_test(migrations = false)]
async fn the_restore_state_migration_applies_over_the_previous_head(pool: PgPool) {
    for v in 1..=6 {
        sqlx::raw_sql(&migration_sql(v))
            .execute(&pool)
            .await
            .unwrap();
    }
    insert_outbox(
        &pool,
        "account",
        "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
        None,
        None,
        None,
    )
    .await
    .unwrap();
    for cause in ["prism_not_reindexed", "reversal_confirmed_after_release"] {
        sqlx::query(
            "INSERT INTO prism_reindex_note (subject_did, cause, verified, event_id_at_write,
                                             created_at, concerns_account)
             VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', $1, true, 1, clock_timestamp(), true)",
        )
        .bind(cause)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::raw_sql(&migration_sql(7))
        .execute(&pool)
        .await
        .unwrap();

    for column in [
        "negation_released_unconfirmed_at",
        "negation_released_unconfirmed_uris",
        "suspended_during_prism_restore_event_id",
        "suspended_during_prism_restore_negation_id",
        "suspended_during_prism_restore_uris",
        "suspended_during_prism_restore_unverified",
        "reversal_confirmed_after_release_at",
        "reversal_confirmed_after_release_event_id",
    ] {
        assert!(
            !column_exists(&pool, "enforcement_outbox", column).await,
            "{column}"
        );
    }
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM enforcement_outbox")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 1, "the outbox row is kept");
    for column in ["uris", "concerns_account"] {
        assert!(
            !column_exists(&pool, "prism_reindex_note", column).await,
            "{column}"
        );
    }
    assert!(column_exists(&pool, "prism_reindex_note", "prism_last_answer").await);
    let causes: Vec<String> = sqlx::query_scalar("SELECT cause FROM prism_reindex_note")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(
        causes,
        ["prism_not_reindexed"],
        "removed causes go with them"
    );
    for column in [
        "negated_at",
        "pds_step",
        "prism_state",
        "prism_last_answer",
        "prism_changed_at",
        "prism_updated_at",
        "prism_waiting_since",
        "prism_next_attempt_at",
        "prism_read_at",
        "prism_failing_since",
        "prism_asked_at",
        "ended_at",
        "ended_by",
        "outcome",
        "follows_did",
    ] {
        assert!(
            column_exists(&pool, "prism_reindex_check", column).await,
            "{column}"
        );
    }

    // `extra` is one `column=value` set on the new row, or empty.
    let check = |did: &'static str, uri: Option<&'static str>, extra: &'static str| {
        let pool = pool.clone();
        let (col, val) = match extra.split_once('=') {
            Some((c, v)) => (format!(", {c}"), format!(", {v}")),
            None => (String::new(), String::new()),
        };
        async move {
            sqlx::query(&format!(
                "INSERT INTO prism_reindex_check
                     (subject_did, subject_uri, negation_label_id, negated_at, due_at{col})
                 VALUES ($1, $2, 1, clock_timestamp(), clock_timestamp(){val})"
            ))
            .bind(did)
            .bind(uri)
            .execute(&pool)
            .await
        }
    };
    let post = Some("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1");
    check("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", None, "")
        .await
        .expect("an account's check");
    check("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", post, "")
        .await
        .expect("a record's check");
    let e = check("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", None, "")
        .await
        .expect_err("one check per account");
    assert_eq!(
        violation(e),
        (
            UNIQUE_VIOLATION.into(),
            "prism_reindex_check_subject_idx".into()
        )
    );
    let e = check("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", post, "")
        .await
        .expect_err("one per record");
    assert_eq!(violation(e).0, UNIQUE_VIOLATION);
    for (did, extra) in [
        ("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa", "prism_state='pending'"),
        (
            "did:plc:czaaaaaaaaaaaaaaaaaaaaaa",
            "prism_last_answer='maybe'",
        ),
        ("did:plc:dzaaaaaaaaaaaaaaaaaaaaaa", "ended_by='operator'"),
        ("did:plc:ezaaaaaaaaaaaaaaaaaaaaaa", "outcome='lost'"),
        (
            "did:plc:fzaaaaaaaaaaaaaaaaaaaaaa",
            "ended_at=clock_timestamp()",
        ),
        ("did:plc:gzaaaaaaaaaaaaaaaaaaaaaa", "prism_state='active'"),
        ("did:plc:hzaaaaaaaaaaaaaaaaaaaaaa", "follows_did=true"),
    ] {
        let e = check(did, None, extra).await.expect_err(extra);
        assert_eq!(violation(e).0, CHECK_VIOLATION, "{extra}");
    }
    sqlx::query(
        "UPDATE prism_reindex_check
         SET prism_state = 'restored', prism_last_answer = 'notFound',
             prism_read_at = clock_timestamp(), ended_at = clock_timestamp(),
             ended_by = 'prism', outcome = 'note'
         WHERE subject_uri IS NOT NULL",
    )
    .execute(&pool)
    .await
    .expect("an ended check with prism's answer");
    let e = sqlx::query(
        "INSERT INTO prism_reindex_note (subject_did, cause, verified, event_id_at_write, created_at)
         VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'reversal_confirmed_after_release', true, 1, clock_timestamp())",
    )
    .execute(&pool)
    .await
    .expect_err("a removed cause");
    assert_eq!(violation(e).0, CHECK_VIOLATION);
    sqlx::query(
        "INSERT INTO prism_reindex_note (subject_did, cause, verified, prism_last_answer,
                                         event_id_at_write, created_at)
         VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', 'prism_abandoned', true, 'takedown', 1, clock_timestamp())",
    )
    .execute(&pool)
    .await
    .expect("an abandoned note with prism's answer");
}

/// Migration 0017's schema: `report_stat` is unique per (date, group_key),
/// no column defaults to a time, `finalized` defaults to false, and the
/// stats indexes exist.
#[crate::testing::cairn_test]
async fn the_report_stat_schema(pool: PgPool) {
    let insert = "INSERT INTO report_stat (date, group_key, computed_at)
                  VALUES ('2026-01-01', 'null|null|null', clock_timestamp())";
    sqlx::query(insert).execute(&pool).await.unwrap();
    let e = sqlx::query(insert).execute(&pool).await.unwrap_err();
    assert_eq!(
        e.as_database_error().and_then(|d| d.code()).as_deref(),
        Some("23505")
    );
    let finalized: bool = sqlx::query_scalar("SELECT finalized FROM report_stat")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!finalized);
    let time_defaults: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns
         WHERE table_name = 'report_stat' AND column_default IS NOT NULL
           AND column_name <> 'finalized' AND column_name <> 'id'
           AND column_name <> 'labeler_id'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(time_defaults, 0);
    for idx in [
        "report_stat_history_idx",
        "report_closed_at_idx",
        "report_created_at_idx",
        "report_activity_type_created_idx",
    ] {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_indexes WHERE indexname = $1")
            .bind(idx)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 1, "{idx}");
    }
}
