//! Test labelers: the primary imported from a test configuration,
//! and further labelers written as registry rows, as the setup screens
//! write them.

use sqlx::PgPool;

use crate::auth::key::SigningKey;
use crate::config::{Config, NormalizedUrl};
use crate::model::label_values::LabelValues;
use crate::model::labeler::import::{self, Sources, doc_mode_of};
use crate::model::labeler::registry::Kind;
use crate::model::labeler::{Registry, notify};
use crate::model::reasons::ReasonList;

/// The test primary's public-labeler signing key (as `config_with`'s
/// callers use it).
pub fn primary_key() -> SigningKey {
    SigningKey::from_bytes([0x42; 32])
}

/// The test primary twin's key.
pub fn kryphocron_twin_key() -> SigningKey {
    SigningKey::from_bytes([0x43; 32])
}

/// Import labeler 1 from `config` with the test keys and the default lists,
/// as the first start does, and load the registry.
pub async fn import_primary(pool: &PgPool, config: &Config) -> Registry {
    let (public, kryphocron) = (primary_key(), kryphocron_twin_key());
    let definitions = LabelValues::default_set();
    let reasons = ReasonList::default_list();
    import::import(
        pool,
        &Sources::from_config(
            config,
            (Some(&public), Some(&kryphocron)),
            &definitions,
            &reasons,
        ),
    )
    .await
    .unwrap();
    Registry::load(pool).await.unwrap()
}

/// One identity to write: its DID, origin, and active key (none: no key
/// row).
#[derive(Debug, Clone, Copy)]
pub struct NewIdentity<'a> {
    /// The DID.
    pub did: &'a str,
    /// The origin (`https://host[:port]`).
    pub origin: &'a str,
    /// Its active key.
    pub key: Option<&'a SigningKey>,
}

/// Write an active labeler of `kind` with `public` and an optional `twin`
/// (a generated key file name for each key), and send the registry's change
/// notification. Returns its id.
pub async fn insert_labeler(
    pool: &PgPool,
    slug: &str,
    kind: Kind,
    public: NewIdentity<'_>,
    twin: Option<NewIdentity<'_>>,
) -> i64 {
    let mut tx = pool.begin().await.unwrap();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO labeler (slug, display_name, kind, state, created_at, created_by,
                              activated_at)
         VALUES ($1, $1, $2, 'active', clock_timestamp(), 'operator', clock_timestamp())
         RETURNING id",
    )
    .bind(slug)
    .bind(match kind {
        Kind::Moderation => "moderation",
        Kind::LabelsOnly => "labels_only",
    })
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    for (side, i) in std::iter::once(("public", public)).chain(twin.map(|t| ("kryphocron", t))) {
        let origin = NormalizedUrl::parse(i.origin).unwrap();
        let (identity, uuid): (i64, String) = sqlx::query_as(
            "INSERT INTO labeler_identity (uuid, labeler_id, side, did, origin, host, doc_mode,
                                           activated_at, created_at)
             VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6, clock_timestamp(),
                     clock_timestamp())
             RETURNING id, uuid::text",
        )
        .bind(id)
        .bind(side)
        .bind(i.did)
        .bind(origin.as_str())
        .bind(origin.authority())
        .bind(doc_mode_of(i.did, &origin).as_str())
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        if let Some(key) = i.key {
            sqlx::query(
                "INSERT INTO labeler_key (identity_id, n, file, public_key, state, created_at,
                                          activated_at)
                 VALUES ($1, 1, $2, $3, 'active', clock_timestamp(), clock_timestamp())",
            )
            .bind(identity)
            .bind(format!("{uuid}-1.key"))
            .bind(key.did_key())
            .execute(&mut *tx)
            .await
            .unwrap();
        }
    }
    notify(&mut tx, id).await.unwrap();
    tx.commit().await.unwrap();
    id
}

/// Give every member the role it holds on the primary on every other
/// moderation labeler too, where it holds none (roles are per
/// labeler): the fixtures' team, which moderates every labeler.
pub async fn same_roles_everywhere(pool: &PgPool) {
    sqlx::query(
        "INSERT INTO member_role (member_did, labeler_id, role_id, disabled, granted_by, granted_at)
         SELECT mr.member_did, l.id, mr.role_id, false, 'operator', clock_timestamp()
         FROM member_role mr
         JOIN labeler l ON l.id <> mr.labeler_id AND l.kind = 'moderation'
         WHERE mr.labeler_id = 1
         ON CONFLICT DO NOTHING",
    )
    .execute(pool)
    .await
    .unwrap();
}

/// The second test moderation labeler's public DID.
pub const L2_DID: &str = "did:web:eu.mod.example";
/// Its twin's DID.
pub const L2_KRYPHOCRON_TWIN_DID: &str = "did:web:eu-kryphocron.mod.example";

/// Labeler 2's public key.
pub fn l2_key() -> SigningKey {
    SigningKey::from_bytes([0x52; 32])
}

/// Labeler 2's twin key.
pub fn l2_kryphocron_twin_key() -> SigningKey {
    SigningKey::from_bytes([0x53; 32])
}

/// The contract step's uniqueness swap, which a
/// second moderation labeler's rows and chat subjects need: the index
/// step's indexes (a test database runs the sqlx files only), then every
/// old key of [`crate::db::indexes::CONTRACT_DROPS`] the database holds,
/// dropped as the contract step drops it ([`crate::db::contract::drop_entry`]).
pub async fn contract_uniqueness(pool: &PgPool) {
    use crate::db::indexes::{CONTRACT_DROPS, build};
    build(pool).await.unwrap();
    for d in CONTRACT_DROPS {
        crate::db::contract::drop_entry(pool, d).await.unwrap();
    }
}

/// Labeler 2: an active moderation labeler with a twin ([`L2_DID`],
/// [`L2_KRYPHOCRON_TWIN_DID`]), holding a copy of the primary's definitions and reasons
/// (when the primary was imported), after the contract swap. Returns its id.
pub async fn second_moderation_labeler(pool: &PgPool) -> i64 {
    let id = insert_labeler(
        pool,
        "eu",
        Kind::Moderation,
        NewIdentity {
            did: L2_DID,
            origin: "https://eu.mod.example",
            key: Some(&l2_key()),
        },
        Some(NewIdentity {
            did: L2_KRYPHOCRON_TWIN_DID,
            origin: "https://eu-kryphocron.mod.example",
            key: Some(&l2_kryphocron_twin_key()),
        }),
    )
    .await;
    for sql in [
        "INSERT INTO report_reason (labeler_id, token, group_id, group_position, group_locales,
                                    locales, position, state, updated_at, updated_by)
         SELECT $1, token, group_id, group_position, group_locales, locales, position, state,
                updated_at, updated_by
         FROM report_reason WHERE labeler_id = 1",
        "INSERT INTO label_definition (labeler_id, identifier, severity, blurs, default_setting,
                                       adult_only, locales, position, state, request_mode,
                                       updated_at, updated_by)
         SELECT $1, identifier, severity, blurs, default_setting, adult_only, locales, position,
                state, request_mode, updated_at, updated_by
         FROM label_definition WHERE labeler_id = 1",
    ] {
        sqlx::query(sql).bind(id).execute(pool).await.unwrap();
    }
    contract_uniqueness(pool).await;
    id
}

/// The test Umbrae labeler's name, which no answer to a member who does not
/// see it may carry.
pub const UMBRAE_NAME: &str = "Hidden Umbrae Circle";

/// An active Umbrae labeler of `kind` named [`UMBRAE_NAME`] with id
/// `umbrae_id`, written as a row (no identity, as every Umbrae labeler).
/// Returns its id.
pub async fn umbrae_labeler(pool: &PgPool, kind: Kind, slug: &str, umbrae_id: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO labeler (slug, display_name, kind, state, created_at, created_by,
                              activated_at, umbrae_id)
         VALUES ($1, $2, $3, 'active', clock_timestamp(), 'operator', clock_timestamp(), $4)
         RETURNING id",
    )
    .bind(slug)
    .bind(UMBRAE_NAME)
    .bind(match kind {
        Kind::Moderation => "moderation",
        Kind::LabelsOnly => "labels_only",
    })
    .bind(umbrae_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Give `did` the built-in role `built_in` on labeler `labeler_id`, creating
/// its roster row if needed.
pub async fn assign(pool: &PgPool, did: &str, labeler_id: i64, built_in: &str) {
    sqlx::query(
        "INSERT INTO member (did, disabled, last_updated_by, created_at, updated_at)
         VALUES ($1, false, 'operator', clock_timestamp(), clock_timestamp())
         ON CONFLICT (did) DO NOTHING",
    )
    .bind(did)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO member_role (member_did, labeler_id, role_id, disabled, granted_by, granted_at)
         SELECT $1, $2, id, false, 'operator', clock_timestamp() FROM role WHERE built_in = $3
         ON CONFLICT (member_did, labeler_id) DO UPDATE SET role_id = EXCLUDED.role_id",
    )
    .bind(did)
    .bind(labeler_id)
    .bind(built_in)
    .execute(pool)
    .await
    .unwrap();
}

/// `labelers` with labeler `id`'s keys loaded as [`second_moderation_labeler`]
/// wrote them.
pub fn with_second(
    labelers: crate::model::labels::Labelers,
    id: i64,
) -> crate::model::labels::Labelers {
    use std::sync::Arc;
    labelers.with_labeler(
        id,
        (L2_DID, Arc::new(l2_key())),
        Some((L2_KRYPHOCRON_TWIN_DID, Arc::new(l2_kryphocron_twin_key()))),
    )
}
