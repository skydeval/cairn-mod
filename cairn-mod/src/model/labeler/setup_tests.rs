//! Labeler setup writes.

use sqlx::PgPool;

use super::*;
use crate::auth::roles::{Role, add_member};
use crate::model::label_values::{Blurs, DefaultSetting, Severity};
use crate::model::labeler::keys::Sidecar;
use crate::testing::config_with;
use crate::testing::labelers::{contract_uniqueness, import_primary};

const ADMIN: &str = "did:plc:setupadminzaaaaaaaaaaaaa";
const MEMBER_A: &str = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
const MEMBER_B: &str = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
const FREE: &str = "did:plc:cccccccccccccccccccccccc";

async fn n(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

async fn primary(pool: &PgPool) {
    import_primary(pool, &config_with("postgres://u@h/d", "/k", "").config).await;
}

fn refused_with(r: Result<impl std::fmt::Debug, SetupError>) -> String {
    match r {
        Err(SetupError::Refused(m)) => m,
        other => panic!("not refused: {other:?}"),
    }
}

/// A second moderation labeler is refused, writing nothing,
/// until the contract step; a labels-only labeler needs none.
#[crate::testing::cairn_test]
async fn a_second_moderation_labeler_waits_for_the_contract_step(pool: PgPool) {
    primary(&pool).await;
    let changes = n(&pool, "SELECT count(*) FROM config_change").await;
    let m = refused_with(create(&pool, ADMIN, Kind::Moderation, "eu", "EU").await);
    assert_eq!(m, CONTRACT_NEEDED);
    assert_eq!(n(&pool, "SELECT count(*) FROM labeler").await, 1);
    assert_eq!(
        n(&pool, "SELECT count(*) FROM config_change").await,
        changes
    );
    let tags = create(&pool, ADMIN, Kind::LabelsOnly, "tags", "Tags")
        .await
        .unwrap();
    assert!(tags > 1);
    contract_uniqueness(&pool).await;
    let eu = create(&pool, ADMIN, Kind::Moderation, "eu", "EU")
        .await
        .unwrap();
    let (kind, state): (String, String) =
        sqlx::query_as("SELECT kind, state FROM labeler WHERE id = $1")
            .bind(eu)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((kind.as_str(), state.as_str()), ("moderation", "draft"));
    refused_with(create(&pool, ADMIN, Kind::LabelsOnly, "eu", "Again").await);
    refused_with(create(&pool, ADMIN, Kind::LabelsOnly, "Bad Slug", "x").await);
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

fn input(side: Side, doc_mode: DocMode, did: &str, host: &str) -> IdentityInput {
    IdentityInput {
        side,
        doc_mode,
        did: did.into(),
        host: host.into(),
    }
}

/// The identity step refuses a twin or labels-only
/// DID on the roster, a DID or host another identity uses, and a lost
/// identity's DID or host; a moderation public DID may be a member; a
/// draft's identity can be edited.
#[crate::testing::cairn_test]
async fn the_identity_step_refuses_what_it_must(pool: PgPool) {
    primary(&pool).await;
    contract_uniqueness(&pool).await;
    add_member(&pool, MEMBER_A, Role::Moderator).await.unwrap();
    add_member(&pool, MEMBER_B, Role::Triage).await.unwrap();
    let dir_path = crate::testing::key_dir();
    let dir = KeyDir::open(Some(&dir_path));
    let eu = create(&pool, ADMIN, Kind::Moderation, "eu", "EU")
        .await
        .unwrap();
    let tags = create(&pool, ADMIN, Kind::LabelsOnly, "tags", "Tags")
        .await
        .unwrap();
    let ids = "SELECT count(*) FROM labeler_identity WHERE labeler_id > 1";

    // A twin's DID on the roster.
    let m = refused_with(
        set_identity(
            &pool,
            &dir,
            ADMIN,
            eu,
            &input(Side::Kryphocron, DocMode::Plc, MEMBER_A, "twin.eu.example"),
        )
        .await,
    );
    assert!(m.contains("roster"), "{m}");
    // A labels-only labeler's DID on the roster.
    let m = refused_with(
        set_identity(
            &pool,
            &dir,
            ADMIN,
            tags,
            &input(Side::Public, DocMode::Plc, MEMBER_B, "tags.example"),
        )
        .await,
    );
    assert!(m.contains("roster"), "{m}");
    assert_eq!(n(&pool, ids).await, 0);
    // A moderation labeler's public DID may be a member (its service owner).
    let public = set_identity(
        &pool,
        &dir,
        ADMIN,
        eu,
        &input(Side::Public, DocMode::Plc, MEMBER_A, "eu.example"),
    )
    .await
    .unwrap();
    // Its sidecar was written.
    let uuid: String = sqlx::query_scalar("SELECT uuid::text FROM labeler_identity WHERE id = $1")
        .bind(public)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(dir.read_sidecar(&uuid).unwrap().unwrap().did, MEMBER_A);
    // The primary's DID, and its host, are taken.
    let (pdid, phost): (String, String) = sqlx::query_as(
        "SELECT did, host FROM labeler_identity WHERE labeler_id = 1 AND side = 'public'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    for (did, host, mode) in [
        (pdid.as_str(), "fresh.example", DocMode::ExternalWeb),
        (FREE, phost.as_str(), DocMode::Plc),
        (FREE, "eu.example", DocMode::Plc),
    ] {
        let m = refused_with(
            set_identity(
                &pool,
                &dir,
                ADMIN,
                tags,
                &input(Side::Public, mode, did, host),
            )
            .await,
        );
        assert!(m.contains("already uses"), "{m}");
    }
    // A lost identity's host (a sidecar the database does not know).
    dir.write_sidecar(&Sidecar {
        uuid: "0f0f0f0f-0000-4000-8000-000000000001".into(),
        did: "did:web:lost.example".into(),
        host: "lost.example".into(),
        keys: Vec::new(),
        forgotten: true,
    })
    .unwrap();
    let m = refused_with(
        set_identity(
            &pool,
            &dir,
            ADMIN,
            tags,
            &input(Side::Public, DocMode::CairnWeb, "", "lost.example"),
        )
        .await,
    );
    assert!(m.contains("lost identity"), "{m}");
    // A cairn-hosted did:web is the did:web of its host.
    refused_with(
        set_identity(
            &pool,
            &dir,
            ADMIN,
            tags,
            &input(
                Side::Public,
                DocMode::CairnWeb,
                "did:web:other.example",
                "tags.example",
            ),
        )
        .await,
    );
    assert_eq!(n(&pool, ids).await, 1);
    // A draft's identity is edited in place.
    let again = set_identity(
        &pool,
        &dir,
        ADMIN,
        eu,
        &input(Side::Public, DocMode::CairnWeb, "", "eu2.example"),
    )
    .await
    .unwrap();
    assert_eq!(again, public);
    assert_eq!(
        dir.read_sidecar(&uuid).unwrap().unwrap().did,
        "did:web:eu2.example"
    );
    // A labels-only labeler has no twin.
    refused_with(
        set_identity(
            &pool,
            &dir,
            ADMIN,
            tags,
            &input(
                Side::Kryphocron,
                DocMode::CairnWeb,
                "",
                "tags-kryphocron.example",
            ),
        )
        .await,
    );
}

/// The editor's writes, live, each with its audit row.
#[crate::testing::cairn_test]
async fn definitions_and_reasons_are_edited_live(pool: PgPool) {
    primary(&pool).await;
    contract_uniqueness(&pool).await;
    let registry = crate::model::labeler::Registry::load(&pool).await.unwrap();
    let eu = create(&pool, ADMIN, Kind::Moderation, "eu", "EU")
        .await
        .unwrap();
    start_lists(&pool, ADMIN, eu, ListSource::Empty)
        .await
        .unwrap();
    let spoiler = |severity| LabelDefinition {
        identifier: "spoiler".into(),
        severity,
        blurs: Blurs::Content,
        default_setting: DefaultSetting::Warn,
        adult_only: false,
        locales: parse_locales("en | Spoiler | Hides spoilers").unwrap(),
    };
    save_definition(&pool, ADMIN, eu, &spoiler(Severity::Alert))
        .await
        .unwrap();
    save_definition(&pool, ADMIN, eu, &spoiler(Severity::Inform))
        .await
        .unwrap();
    let mut bad = spoiler(Severity::Alert);
    bad.identifier = "Bad!".into();
    refused_with(save_definition(&pool, ADMIN, eu, &bad).await);
    let mut other = spoiler(Severity::None);
    other.identifier = "gore".into();
    save_definition(&pool, ADMIN, eu, &other).await.unwrap();
    reorder(&pool, ADMIN, eu, List::Definitions, "gore", true)
        .await
        .unwrap();
    registry.reload(eu).await.unwrap();
    let defs = registry.entry(eu).unwrap().definitions.get();
    assert_eq!(defs.identifiers(), ["gore", "spoiler"]);
    assert_eq!(defs.values[1].severity, Severity::Inform);
    assert_eq!(
        remove_definition(&pool, ADMIN, eu, "gore").await.unwrap(),
        0
    );
    registry.reload(eu).await.unwrap();
    assert_eq!(
        registry.entry(eu).unwrap().definitions.get().identifiers(),
        ["spoiler"]
    );
    // Reasons: the default list once, then an edit in a new group.
    default_reasons(&pool, ADMIN, eu).await.unwrap();
    refused_with(default_reasons(&pool, ADMIN, eu).await);
    save_reason(
        &pool,
        ADMIN,
        eu,
        &Reason {
            token: "tools.cairn.report.defs#reasonLocal".into(),
            group: "local".into(),
            locales: parse_locales("en | Local rule").unwrap(),
        },
        "Local",
    )
    .await
    .unwrap();
    registry.reload(eu).await.unwrap();
    let reasons = registry.entry(eu).unwrap().reasons.get();
    assert!(reasons.accepts("tools.cairn.report.defs#reasonLocal"));
    assert_eq!(reasons.groups.last().unwrap().id, "local");
    remove_reason(&pool, ADMIN, eu, "tools.cairn.report.defs#reasonLocal")
        .await
        .unwrap();
    let kinds: Vec<String> =
        sqlx::query_scalar("SELECT kind FROM config_change WHERE labeler_id = $1 ORDER BY id")
            .bind(eu)
            .fetch_all(&pool)
            .await
            .unwrap();
    for k in [
        "labeler_created",
        "labeler_lists_started",
        "definition_saved",
        "definitions_reordered",
        "definition_removed",
        "reasons_defaulted",
        "reason_saved",
        "reason_removed",
    ] {
        assert!(kinds.iter().any(|x| x == k), "{k} in {kinds:?}");
    }
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}
