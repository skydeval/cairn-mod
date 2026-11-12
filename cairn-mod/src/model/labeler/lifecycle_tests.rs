//! Disabling, re-enabling and deleting labelers.

use sqlx::PgPool;

use super::*;
use crate::model::labeler::publish::{ReadBack, RecordKind, store_read};
use crate::model::labeler::registry::{DocMode, Kind, Side};
use crate::model::labeler::setup::{self, IdentityInput};
use crate::testing::config_with;
use crate::testing::labelers::{NewIdentity, import_primary, insert_labeler};

const ADMIN: &str = "did:plc:lifecycleadmin";

async fn n(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

fn refused_with(r: Result<(), SetupError>) -> String {
    match r {
        Err(SetupError::Refused(m)) => m,
        other => panic!("not refused: {other:?}"),
    }
}

/// The primary can be neither disabled nor deleted; nothing is written.
#[crate::testing::cairn_test]
async fn the_primary_cannot_be_disabled_or_deleted(pool: PgPool) {
    import_primary(&pool, &config_with("postgres://u@h/d", "/k", "").config).await;
    let changes = n(&pool, "SELECT count(*) FROM config_change").await;
    assert_eq!(refused_with(disable(&pool, ADMIN, 1).await), PRIMARY_FIXED);
    assert_eq!(refused_with(hide(&pool, ADMIN, 1).await), PRIMARY_FIXED);
    let dir = KeyDir::open(None);
    assert_eq!(
        refused_with(delete_draft(&pool, &dir, ADMIN, 1).await),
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
        n(&pool, "SELECT count(*) FROM config_change").await,
        changes
    );
}

///: a draft that published nothing is deleted outright: its key
/// files (an orphan's included) and sidecars first, then its identity, key
/// and read-back rows and its roles; the labeler row stays as `deleted`
/// with its slug freed, so every audit row naming it still verifies; its
/// DID and host are free again.
#[crate::testing::cairn_test]
async fn a_draft_deletes_cleanly_and_the_audit_chain_still_verifies(pool: PgPool) {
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
    // An orphan `generating` row with its file.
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
    // A read-back row (nothing published) and a role on it.
    store_read(
        &mut pool.acquire().await.unwrap(),
        identity,
        RecordKind::Service,
        &ReadBack::Missing,
    )
    .await
    .unwrap();
    crate::auth::roles::add_member(&pool, ADMIN, crate::auth::roles::Role::Admin)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO member_role (member_did, labeler_id, role_id, disabled, granted_by, granted_at)
         SELECT $1, $2, id, false, 'operator', clock_timestamp() FROM role WHERE built_in = 'admin'",
    )
    .bind(ADMIN)
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let files_of = || -> Vec<String> {
        std::fs::read_dir(&dir_path)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|f| f.starts_with(&uuid))
            .collect()
    };
    assert!(
        files_of().len() >= 3,
        "two keys and a sidecar: {:?}",
        files_of()
    );
    let audit_rows = n(
        &pool,
        &format!("SELECT count(*) FROM config_change WHERE labeler_id = {id}"),
    )
    .await;
    assert!(audit_rows >= 2);
    assert_eq!(draft_delete_refusal(&pool, id).await.unwrap(), None);

    delete_draft(&pool, &dir, ADMIN, id).await.unwrap();

    assert!(files_of().is_empty(), "left: {:?}", files_of());
    for sql in [
        "SELECT count(*) FROM labeler_identity WHERE labeler_id > 1".to_owned(),
        format!("SELECT count(*) FROM labeler_key WHERE identity_id = {identity}"),
        format!("SELECT count(*) FROM labeler_publish WHERE identity_id = {identity}"),
    ] {
        assert_eq!(n(&pool, &sql).await, 0, "{sql}");
    }
    assert_eq!(
        n(
            &pool,
            &format!("SELECT count(*) FROM member_role WHERE labeler_id = {id}")
        )
        .await,
        0
    );
    let (state, slug): (String, String) =
        sqlx::query_as("SELECT state, slug FROM labeler WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(state, "deleted");
    assert_ne!(slug, "tags");
    // Every audit row naming it is kept, plus the delete's, and the chain
    // verifies.
    assert_eq!(
        n(
            &pool,
            &format!("SELECT count(*) FROM config_change WHERE labeler_id = {id}")
        )
        .await,
        audit_rows + 1
    );
    assert_eq!(
        n(
            &pool,
            &format!(
                "SELECT count(*) FROM config_change WHERE labeler_id = {id} AND kind = '{DELETED}'"
            )
        )
        .await,
        1
    );
    let report = crate::db::audit::verify(&pool).await.unwrap();
    assert!(report.is_clean(), "{report:?}");
    // Gone from the registry, and from the switcher's view.
    registry.reload(id).await.unwrap();
    assert!(registry.entry(id).is_none());
    assert_eq!(
        n(
            &pool,
            &format!("SELECT count(*) FROM member_effective WHERE labeler_id = {id}")
        )
        .await,
        0
    );
    // Its slug, DID and host are free again.
    let again = setup::create(&pool, ADMIN, Kind::LabelsOnly, "tags", "Tags")
        .await
        .unwrap();
    setup::set_identity(&pool, &dir, ADMIN, again, &input)
        .await
        .unwrap();
    // Deleting it twice is refused.
    refused_with(delete_draft(&pool, &dir, ADMIN, id).await);
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

/// A draft that has published (its DID is fixed) is not deleted outright.
#[crate::testing::cairn_test]
async fn a_used_draft_is_not_deleted_outright(pool: PgPool) {
    import_primary(&pool, &config_with("postgres://u@h/d", "/k", "").config).await;
    let id = setup::create(&pool, ADMIN, Kind::LabelsOnly, "tags", "Tags")
        .await
        .unwrap();
    let dir = KeyDir::open(None);
    let identity = setup::set_identity(
        &pool,
        &dir,
        ADMIN,
        id,
        &IdentityInput {
            side: Side::Public,
            doc_mode: DocMode::CairnWeb,
            did: String::new(),
            host: "tags.example".into(),
        },
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO labeler_publish (identity_id, record_kind, published_cid, published_at)
         VALUES ($1, 'service', 'bafyx', clock_timestamp())",
    )
    .bind(identity)
    .execute(&pool)
    .await
    .unwrap();
    let why = draft_delete_refusal(&pool, id).await.unwrap().unwrap();
    assert!(why.contains("disable this labeler instead"), "{why}");
    refused_with(delete_draft(&pool, &dir, ADMIN, id).await);
    assert_eq!(
        n(
            &pool,
            &format!("SELECT count(*) FROM labeler_identity WHERE labeler_id = {id}")
        )
        .await,
        1
    );
}

/// Disable closes every way to act as it (no grants, no
/// switcher row, sessions moved to the primary), re-enable restores it, and
/// a used labeler is deleted (hidden) only once disabled and unpublished.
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
    let switcher = format!("SELECT count(*) FROM member_effective WHERE labeler_id = {id}");
    assert_eq!(n(&pool, &switcher).await, 1);
    assert!(refused_with(hide(&pool, ADMIN, id).await).contains("Disable this labeler first"),);

    disable(&pool, ADMIN, id).await.unwrap();
    registry.reload(id).await.unwrap();
    assert_eq!(registry.entry(id).unwrap().labeler.get().state, "retired");
    assert!(grants(pool.clone()).await.is_none(), "nobody acts as it");
    assert_eq!(n(&pool, &switcher).await, 0, "out of the switcher");
    let on: i64 = sqlx::query_scalar("SELECT labeler_id FROM ui_session WHERE token_hash = $1")
        .bind(&hash)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(on, 1, "the session moved to the primary");
    refused_with(disable(&pool, ADMIN, id).await);

    enable(&pool, ADMIN, id).await.unwrap();
    registry.reload(id).await.unwrap();
    assert_eq!(registry.entry(id).unwrap().labeler.get().state, "active");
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
    let m = refused_with(hide(&pool, ADMIN, id).await);
    assert!(m.contains("Unpublish its records first"), "{m}");
    store_read(
        &mut pool.acquire().await.unwrap(),
        identity,
        RecordKind::Service,
        &ReadBack::Missing,
    )
    .await
    .unwrap();
    hide(&pool, ADMIN, id).await.unwrap();
    registry.reload(id).await.unwrap();
    let l = registry.entry(id).unwrap().labeler.get();
    assert!(
        l.hidden,
        "hidden, still in the registry (its host is served)"
    );
    assert_eq!(l.state, "retired");
    refused_with(enable(&pool, ADMIN, id).await);
    let kinds: Vec<String> =
        sqlx::query_scalar("SELECT kind FROM config_change WHERE labeler_id = $1 ORDER BY id")
            .bind(id)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(kinds, [DISABLED, ENABLED, DISABLED, HIDDEN]);
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}
