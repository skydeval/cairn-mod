//! Disabling, re-enabling and deleting labelers.

use sqlx::PgPool;

use super::*;
use crate::db::OrderedTx;
use crate::db::audit::{self, NewConfigChange, NewLabelAction};
use crate::model::labeler::publish::{ReadBack, RecordKind, store_read};
use crate::model::labeler::registry::{DocMode, Kind, Side};
use crate::model::labeler::setup::{self, IdentityInput};
use crate::testing::config_with;
use crate::testing::labelers::{
    NewIdentity, import_primary, insert_labeler, second_moderation_labeler,
};

const ADMIN: &str = "did:plc:lifecycleadminzaaaaaaaaa";

async fn n(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

fn refused_with<T: std::fmt::Debug>(r: Result<T, SetupError>) -> String {
    match r {
        Err(SetupError::Refused(m)) => m,
        other => panic!("not refused: {other:?}"),
    }
}

/// The primary can be neither disabled nor deleted; nothing
/// is written.
#[crate::testing::cairn_test]
async fn the_primary_cannot_be_disabled_or_deleted(pool: PgPool) {
    import_primary(&pool, &config_with("postgres://u@h/d", "/k", "").config).await;
    let changes = n(&pool, "SELECT count(*) FROM config_change").await;
    assert_eq!(refused_with(disable(&pool, ADMIN, 1).await), PRIMARY_FIXED);
    let dir = KeyDir::open(None);
    assert_eq!(
        refused_with(delete(&pool, &dir, ADMIN, 1).await),
        PRIMARY_FIXED
    );
    refused_with(enable(&pool, ADMIN, 1).await);
    assert_eq!(
        n(
            &pool,
            "SELECT count(*) FROM labeler WHERE id = 1 AND state = 'active' AND hidden_at IS NULL"
        )
        .await,
        1
    );
    assert_eq!(
        n(
            &pool,
            "SELECT count(*) FROM labeler_identity WHERE labeler_id = 1"
        )
        .await,
        2
    );
    assert_eq!(
        n(&pool, "SELECT count(*) FROM config_change").await,
        changes
    );
}

/// A draft is deleted as it is: its key files (an orphan's included) and
/// sidecars, then every row; its slug, DID and host are free again;
/// the registry drops it; the primary's chain still verifies.
#[crate::testing::cairn_test]
async fn a_draft_deletes_for_good(pool: PgPool) {
    let registry = import_primary(&pool, &config_with("postgres://u@h/d", "/k", "").config).await;
    let dir_path = crate::testing::key_dir();
    let dir = KeyDir::open(Some(&dir_path));
    let id = setup::create(&pool, ADMIN, Kind::LabelsOnly, "tags", "Tags")
        .await
        .unwrap();
    let input = IdentityInput {
        side: Side::Public,
        doc_mode: DocMode::CairnWeb,
        did: String::new(),
        host: "tags.example".into(),
    };
    let identity = setup::set_identity(&pool, &dir, ADMIN, id, &input)
        .await
        .unwrap();
    setup::generate_key(&pool, &dir, ADMIN, id, Side::Public)
        .await
        .unwrap();
    let uuid: String = sqlx::query_scalar("SELECT uuid::text FROM labeler_identity WHERE id = $1")
        .bind(identity)
        .fetch_one(&pool)
        .await
        .unwrap();
    let orphan = format!("{uuid}-2.key");
    sqlx::query(
        "INSERT INTO labeler_key (identity_id, n, file, state, created_at)
         VALUES ($1, 2, $2, 'generating', clock_timestamp())",
    )
    .bind(identity)
    .bind(&orphan)
    .execute(&pool)
    .await
    .unwrap();
    std::fs::write(dir_path.join(&orphan), b"half-written").unwrap();
    let files_of = || -> Vec<String> {
        std::fs::read_dir(&dir_path)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|f| f.starts_with(&uuid))
            .collect()
    };
    assert!(files_of().len() >= 3, "{:?}", files_of());

    // A delete the database refuses changes nothing: the key files stay.
    sqlx::raw_sql(
        "CREATE FUNCTION refuse_delete() RETURNS trigger LANGUAGE plpgsql AS
             $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
         CREATE TRIGGER refuse_delete BEFORE DELETE ON labeler FOR EACH ROW
             EXECUTE FUNCTION refuse_delete();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = files_of().len();
    delete(&pool, &dir, ADMIN, id).await.unwrap_err();
    assert_eq!(files_of().len(), before);
    sqlx::raw_sql("DROP TRIGGER refuse_delete ON labeler; DROP FUNCTION refuse_delete();")
        .execute(&pool)
        .await
        .unwrap();

    delete(&pool, &dir, ADMIN, id).await.unwrap();

    assert!(files_of().is_empty(), "left: {:?}", files_of());
    for sql in [
        format!("SELECT count(*) FROM labeler WHERE id = {id}"),
        format!("SELECT count(*) FROM labeler_identity WHERE labeler_id = {id}"),
        format!("SELECT count(*) FROM labeler_key WHERE identity_id = {identity}"),
        format!("SELECT count(*) FROM config_change WHERE labeler_id = {id}"),
    ] {
        assert_eq!(n(&pool, &sql).await, 0, "{sql}");
    }
    registry.reload(id).await.unwrap();
    assert!(registry.entry(id).is_none());
    assert!(audit::verify(&pool).await.unwrap().is_clean());
    // Its slug, DID and host are free again; a second delete finds nothing.
    let again = setup::create(&pool, ADMIN, Kind::LabelsOnly, "tags", "Tags")
        .await
        .unwrap();
    setup::set_identity(&pool, &dir, ADMIN, again, &input)
        .await
        .unwrap();
    assert_eq!(
        refused_with(delete(&pool, &dir, ADMIN, id).await),
        "No such labeler."
    );
}

/// Disable closes every way to act as it, re-enable restores it, and a used
/// labeler is deleted only once disabled and unpublished; a labeler
/// marked hidden is deleted the same way.
#[crate::testing::cairn_test]
async fn disable_enable_and_delete_a_used_labeler(pool: PgPool) {
    let registry = import_primary(&pool, &config_with("postgres://u@h/d", "/k", "").config).await;
    let id = insert_labeler(
        &pool,
        "eu",
        Kind::LabelsOnly,
        NewIdentity {
            did: "did:web:eu.example",
            origin: "https://eu.example",
            key: None,
        },
        None,
    )
    .await;
    crate::auth::roles::add_member(&pool, ADMIN, crate::auth::roles::Role::Admin)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE member SET instance_role_id = (SELECT id FROM role WHERE built_in = 'admin')
         WHERE did = $1",
    )
    .bind(ADMIN)
    .execute(&pool)
    .await
    .unwrap();
    let token = crate::ui::session::create(&pool, ADMIN).await.unwrap();
    let hash = crate::ui::session::token_hash(&token);
    sqlx::query("UPDATE ui_session SET labeler_id = $2 WHERE token_hash = $1")
        .bind(&hash)
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    let grants = |pool: PgPool| async move {
        let mut c = pool.acquire().await.unwrap();
        crate::auth::roles::grants_on(&mut c, ADMIN, id)
            .await
            .unwrap()
    };
    assert!(grants(pool.clone()).await.is_some());
    let dir = KeyDir::open(None);
    assert!(
        refused_with(delete(&pool, &dir, ADMIN, id).await).contains("Disable this labeler first")
    );

    disable(&pool, ADMIN, id).await.unwrap();
    registry.reload(id).await.unwrap();
    assert_eq!(registry.entry(id).unwrap().labeler.get().state, "retired");
    assert!(grants(pool.clone()).await.is_none(), "nobody acts as it");
    let on: i64 = sqlx::query_scalar("SELECT labeler_id FROM ui_session WHERE token_hash = $1")
        .bind(&hash)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(on, 1, "the session moved to the primary");
    refused_with(disable(&pool, ADMIN, id).await);
    enable(&pool, ADMIN, id).await.unwrap();
    assert!(grants(pool.clone()).await.is_some());

    // Delete: refused while a record is still published.
    disable(&pool, ADMIN, id).await.unwrap();
    let identity: i64 = sqlx::query_scalar("SELECT id FROM labeler_identity WHERE labeler_id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let found = ReadBack::Found {
        cid: "bafyx".into(),
        value: serde_json::json!({}),
    };
    store_read(
        &mut pool.acquire().await.unwrap(),
        identity,
        RecordKind::Service,
        &found,
    )
    .await
    .unwrap();
    let m = refused_with(delete(&pool, &dir, ADMIN, id).await);
    assert!(m.contains("Unpublish its records first"), "{m}");
    store_read(
        &mut pool.acquire().await.unwrap(),
        identity,
        RecordKind::Service,
        &ReadBack::Missing,
    )
    .await
    .unwrap();
    // Marked hidden.
    sqlx::query("UPDATE labeler SET hidden_at = clock_timestamp() WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    delete(&pool, &dir, ADMIN, id).await.unwrap();
    registry.reload(id).await.unwrap();
    assert!(registry.entry(id).is_none(), "its host is no longer served");
    assert_eq!(
        n(
            &pool,
            &format!("SELECT count(*) FROM config_change WHERE labeler_id = {id}")
        )
        .await,
        0
    );
    assert!(audit::verify(&pool).await.unwrap().is_clean());
}

/// The rows of every table naming labeler `id` (a `labeler_id` column, its
/// identities' keys and read-backs, the labels its DIDs signed and their
/// old signatures, the labeler row), by table.
async fn rows_naming(pool: &PgPool, id: i64, dids: &[String], keys: &[i64]) -> Vec<(String, i64)> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT c.table_name::text FROM information_schema.columns c
         JOIN information_schema.tables t
           ON t.table_schema = c.table_schema AND t.table_name = c.table_name
         WHERE c.table_schema = current_schema() AND c.column_name = 'labeler_id'
           AND t.table_type = 'BASE TABLE' ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut out = Vec::new();
    for t in tables {
        let c = n(
            pool,
            &format!("SELECT count(*) FROM {t} WHERE labeler_id = {id}"),
        )
        .await;
        out.push((t, c));
    }
    for (name, sql) in [
        ("labeler", "SELECT count(*) FROM labeler WHERE id = $1"),
        (
            "enforcement_outbox",
            "SELECT count(*) FROM enforcement_outbox WHERE $1 = ANY(holders)",
        ),
    ] {
        let c: i64 = sqlx::query_scalar(sql)
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap();
        out.push((name.to_owned(), c));
    }
    for (name, sql) in [
        (
            "labeler_key",
            "SELECT count(*) FROM labeler_key WHERE id = ANY($1)",
        ),
        (
            "labeler_publish",
            "SELECT count(*) FROM labeler_publish p JOIN labeler_key k
             ON k.identity_id = p.identity_id WHERE k.id = ANY($1)",
        ),
        (
            "label_sig_history",
            "SELECT count(*) FROM label_sig_history WHERE key_id = ANY($1)",
        ),
    ] {
        let c: i64 = sqlx::query_scalar(sql)
            .bind(keys)
            .fetch_one(pool)
            .await
            .unwrap();
        out.push((name.to_owned(), c));
    }
    let c: i64 = sqlx::query_scalar("SELECT count(*) FROM label WHERE src = ANY($1)")
        .bind(dids)
        .fetch_one(pool)
        .await
        .unwrap();
    out.push(("label".to_owned(), c));
    out
}

/// Rows of labeler `id` in the tables the delete touches: events (with a
/// report and its activity), its audit links, a role, a signed label with
/// an old signature, and a read-back.
async fn populate(pool: &PgPool, id: i64, did: &str, subject: &str) {
    use crate::model::events::{Event, EventType};
    use crate::model::subject::Subject;
    let mut e = Event::new(
        EventType::Comment,
        Subject::account(subject).unwrap(),
        "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
    );
    e.labeler_id = id;
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    let ev = crate::model::events::write_event(&mut tx, &e)
        .await
        .unwrap()
        .event_id;
    tx.commit().await.unwrap();
    let report: i64 = sqlx::query_scalar(
        "INSERT INTO report (event_id, queue_id, is_muted, status, report_type, did,
                             record_path, reporter_did, created_at, updated_at, labeler_id)
         VALUES ($1, -1, false, 'open', 'x', $2, '', 'did:plc:rzaaaaaaaaaaaaaaaaaaaaaa', clock_timestamp(),
                 clock_timestamp(), $3)
         RETURNING id",
    )
    .bind(ev)
    .bind(subject)
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO report_activity (report_id, activity_type, is_automated, created_by,
                                      created_at, labeler_id)
         VALUES ($1, 'noteActivity', false, 'did:plc:modzaaaaaaaaaaaaaaaaaaaa', clock_timestamp(), $2)",
    )
    .bind(report)
    .bind(id)
    .execute(pool)
    .await
    .unwrap();
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    audit::append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id: Some(id),
            actor: "operator".into(),
            kind: "definition_edited".into(),
            body: serde_json::json!({}),
        },
    )
    .await
    .unwrap();
    audit::append_label_action(
        &mut tx,
        &NewLabelAction {
            labeler_id: id,
            subject_did: subject.into(),
            identifier: "x".into(),
            source: "manual".into(),
            actor: "did:plc:modzaaaaaaaaaaaaaaaaaaaa".into(),
            label_id: 1,
            ..NewLabelAction::default()
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    sqlx::query(
        "INSERT INTO member_role (member_did, labeler_id, role_id, disabled, granted_by, granted_at)
         SELECT $1, $2, id, false, 'operator', clock_timestamp() FROM role WHERE built_in = 'moderator'
         ON CONFLICT DO NOTHING",
    )
    .bind(ADMIN)
    .bind(id)
    .execute(pool)
    .await
    .unwrap();
    let key: Option<i64> = sqlx::query_scalar(
        "SELECT k.id FROM labeler_key k JOIN labeler_identity i ON i.id = k.identity_id
         WHERE i.did = $1",
    )
    .bind(did)
    .fetch_optional(pool)
    .await
    .unwrap();
    let label: i64 = sqlx::query_scalar(
        "INSERT INTO label (src, uri, val, cts, sig, seq, signed_by_key)
         VALUES ($1, $2, 'x', '2026-01-01T00:00:00.000Z', '\\x00', 1, $3) RETURNING id",
    )
    .bind(did)
    .bind(subject)
    .bind(key)
    .fetch_one(pool)
    .await
    .unwrap();
    if let Some(key) = key {
        sqlx::query(
            "INSERT INTO label_sig_history (label_id, key_id, sig, replaced_at)
             VALUES ($1, $2, '\\x01', clock_timestamp())",
        )
        .bind(label)
        .bind(key)
        .execute(pool)
        .await
        .unwrap();
    }
    let identity: i64 = sqlx::query_scalar("SELECT id FROM labeler_identity WHERE did = $1")
        .bind(did)
        .fetch_one(pool)
        .await
        .unwrap();
    store_read(
        &mut pool.acquire().await.unwrap(),
        identity,
        RecordKind::Service,
        &ReadBack::Missing,
    )
    .await
    .unwrap();
}

/// Safety-critical: deleting labeler X (a moderation labeler
/// with a twin, rows in every table the delete orders, an account cairn
/// created through the Locus trust link) leaves no row naming it in any
/// table, frees its DIDs, queues only its Locus account, and leaves labeler
/// Y's and the primary's rows as they were, every chain still verifying
/// with Y's links untouched.
#[crate::testing::cairn_test]
async fn deleting_a_labeler_leaves_nothing_of_it_and_nothing_else_changes(pool: PgPool) {
    use crate::testing::labelers::{L2_DID, L2_KRYPHOCRON_TWIN_DID};
    import_primary(&pool, &config_with("postgres://u@h/d", "/k", "").config).await;
    crate::auth::roles::add_member(&pool, ADMIN, crate::auth::roles::Role::Admin)
        .await
        .unwrap();
    let x = second_moderation_labeler(&pool).await;
    let y_key = crate::auth::key::SigningKey::from_bytes([0x61; 32]);
    let y = insert_labeler(
        &pool,
        "tags",
        Kind::LabelsOnly,
        NewIdentity {
            did: "did:web:tags.example",
            origin: "https://tags.example",
            key: Some(&y_key),
        },
        None,
    )
    .await;
    populate(&pool, x, L2_DID, "did:plc:xzaaaaaaaaaaaaaaaaaaaaaa").await;
    populate(
        &pool,
        x,
        L2_KRYPHOCRON_TWIN_DID,
        "did:plc:x2zaaaaaaaaaaaaaaaaaaaaa",
    )
    .await;
    populate(
        &pool,
        y,
        "did:web:tags.example",
        "did:plc:yzaaaaaaaaaaaaaaaaaaaaaa",
    )
    .await;
    populate(
        &pool,
        1,
        "did:web:mod.example",
        "did:plc:pzaaaaaaaaaaaaaaaaaaaaaa",
    )
    .await;
    // cairn asked the trust link for X's public account.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    audit::append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id: Some(x),
            actor: ADMIN.into(),
            kind: setup::ACCOUNT_REQUESTED.into(),
            body: serde_json::json!({"side": "public", "did": L2_DID, "handle": "eu.mod.example",
                                     "pdsUrl": "https://locus.example", "pdsDid": "did:web:locus.example"}),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let token = crate::ui::session::create(&pool, ADMIN).await.unwrap();
    sqlx::query("UPDATE ui_session SET labeler_id = $2 WHERE token_hash = $1")
        .bind(crate::ui::session::token_hash(&token))
        .bind(x)
        .execute(&pool)
        .await
        .unwrap();

    let dids = vec![L2_DID.to_owned(), L2_KRYPHOCRON_TWIN_DID.to_owned()];
    let keys: Vec<i64> = sqlx::query_scalar(
        "SELECT k.id FROM labeler_key k JOIN labeler_identity i ON i.id = k.identity_id
         WHERE i.labeler_id = $1",
    )
    .bind(x)
    .fetch_all(&pool)
    .await
    .unwrap();
    let y_dids = vec!["did:web:tags.example".to_owned()];
    let y_keys: Vec<i64> = sqlx::query_scalar(
        "SELECT k.id FROM labeler_key k JOIN labeler_identity i ON i.id = k.identity_id
         WHERE i.labeler_id = $1",
    )
    .bind(y)
    .fetch_all(&pool)
    .await
    .unwrap();
    let before_x = rows_naming(&pool, x, &dids, &keys).await;
    for t in [
        "moderation_event",
        "report",
        "report_activity",
        "config_change",
        "label_action",
        "member_role",
        "labeler_identity",
        "label_definition",
        "report_reason",
        "ui_session",
    ] {
        assert!(
            before_x.iter().any(|(n, c)| n == t && *c > 0),
            "the fixture fills {t}: {before_x:?}"
        );
    }
    assert!(
        before_x
            .iter()
            .any(|(n, c)| n == "label_sig_history" && *c > 0)
    );
    let before_y = rows_naming(&pool, y, &y_dids, &y_keys).await;
    let before_p = rows_naming(&pool, 1, &[], &[]).await;
    let y_links: Vec<(i64, Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT chain_seq, prev_hash, hash FROM moderation_event WHERE labeler_id = $1
         UNION ALL SELECT chain_seq, prev_hash, hash FROM config_change WHERE labeler_id = $1
         UNION ALL SELECT chain_seq, prev_hash, hash FROM label_action WHERE labeler_id = $1
         ORDER BY 1",
    )
    .bind(y)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(audit::verify(&pool).await.unwrap().is_clean());

    // Active: refused; disabled: deleted.
    let dir = KeyDir::open(None);
    refused_with(delete(&pool, &dir, ADMIN, x).await);
    disable(&pool, ADMIN, x).await.unwrap();
    let d = delete(&pool, &dir, ADMIN, x).await.unwrap();
    assert!(d.rows > 0);

    let after_x = rows_naming(&pool, x, &dids, &keys).await;
    assert!(after_x.iter().all(|(_, c)| *c == 0), "{after_x:?}");
    assert_eq!(rows_naming(&pool, y, &y_dids, &y_keys).await, before_y);
    // The primary's rows: one more session (moved from X).
    let after_p = rows_naming(&pool, 1, &[], &[]).await;
    for ((t, b), (_, a)) in before_p.iter().zip(&after_p) {
        if t == "ui_session" {
            assert_eq!(*a, b + 1);
        } else {
            assert_eq!(a, b, "{t}");
        }
    }
    assert_eq!(
        n(
            &pool,
            "SELECT count(*) FROM labeler_identity WHERE did IN ('did:web:eu.mod.example',
                                                                 'did:web:eu-kryphocron.mod.example')"
        )
        .await,
        0,
        "its DIDs are free"
    );
    let queued: Vec<(String, String, i32)> =
        sqlx::query_as("SELECT did, pds_url, attempts FROM labeler_account_deletion")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        queued,
        [(L2_DID.to_owned(), "https://locus.example".to_owned(), 0)]
    );
    let report = audit::verify(&pool).await.unwrap();
    assert!(report.is_clean(), "{report:?}");
    assert!(!report.chains.contains_key(&x));
    assert!(report.chains.contains_key(&y));
    let y_after: Vec<(i64, Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT chain_seq, prev_hash, hash FROM moderation_event WHERE labeler_id = $1
         UNION ALL SELECT chain_seq, prev_hash, hash FROM config_change WHERE labeler_id = $1
         UNION ALL SELECT chain_seq, prev_hash, hash FROM label_action WHERE labeler_id = $1
         ORDER BY 1",
    )
    .bind(y)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(y_after, y_links, "Y's chain untouched");
}

/// Deleting a labeler closes the posts only its reports opened, the posts
/// above them included; a post another labeler's report opened stays open.
#[crate::testing::cairn_test]
async fn deleting_a_labeler_closes_the_posts_its_reports_alone_opened(pool: PgPool) {
    use crate::model::events::{Event, EventType, write_event};
    use crate::model::opened::{Reader, may_read};
    use crate::model::subject::Subject;
    import_primary(&pool, &config_with("postgres://u@h/d", "/k", "").config).await;
    crate::auth::roles::add_member(&pool, ADMIN, crate::auth::roles::Role::Admin)
        .await
        .unwrap();
    let x = second_moderation_labeler(&pool).await;
    let post = |rkey: &str| {
        Subject::record(&format!(
            "at://did:plc:authorzaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/{rkey}"
        ))
        .unwrap()
    };
    let (alone, both, above) = (post("3kalone"), post("3kboth"), post("3kabove"));
    let mut events = Vec::new();
    for (labeler, subject) in [(x, &alone), (x, &both), (1, &both)] {
        let mut ev = Event::new(
            EventType::Report,
            subject.clone(),
            "did:plc:reporterzaaaaaaaaaaaaaaa",
        );
        ev.labeler_id = labeler;
        ev.report_type = Some("tools.ozone.report.defs#reasonOther".into());
        let mut tx = OrderedTx::begin(&pool).await.unwrap();
        events.push(write_event(&mut tx, &ev).await.unwrap().event_id);
        tx.commit().await.unwrap();
    }
    sqlx::query(
        "INSERT INTO opened_post (uri, event_id, reported_uri, reason, hops, climb, next_at)
         VALUES ($1, $2, $3, 'above', 1, 'done', clock_timestamp())",
    )
    .bind(above.to_param())
    .bind(events[0])
    .bind(alone.to_param())
    .execute(&pool)
    .await
    .unwrap();
    let open = async |s: &Subject| {
        let mut c = pool.acquire().await.unwrap();
        may_read(&mut c, Reader::Member(ADMIN), s).await.unwrap()
    };
    for s in [&alone, &both, &above] {
        assert!(open(s).await, "{s:?}");
    }
    disable(&pool, ADMIN, x).await.unwrap();
    delete(&pool, &KeyDir::open(None), ADMIN, x).await.unwrap();
    assert!(!open(&alone).await);
    assert!(!open(&above).await);
    assert!(open(&both).await);
}
