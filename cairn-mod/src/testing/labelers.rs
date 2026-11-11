//! Test labelers (): the primary imported from a test configuration,
//! and further labelers written as registry rows, as the setup screens will
//! write them.

use sqlx::PgPool;

use crate::auth::key::SigningKey;
use crate::config::{Config, NormalizedUrl};
use crate::model::label_values::LabelValues;
use crate::model::labeler::import::{self, Sources, doc_mode_of};
use crate::model::labeler::registry::Kind;
use crate::model::labeler::{Registry, notify};
use crate::model::reasons::ReasonList;

/// The test primary's public key (as `config_with`'s callers use it).
pub fn primary_key() -> SigningKey {
    SigningKey::from_bytes([0x42; 32])
}

/// The test primary twin's key.
pub fn twin_key() -> SigningKey {
    SigningKey::from_bytes([0x43; 32])
}

/// Import labeler 1 from `config` with the test keys and the default lists,
/// as the first start does, and load the registry.
pub async fn import_primary(pool: &PgPool, config: &Config) -> Registry {
    let (public, private) = (primary_key(), twin_key());
    let definitions = LabelValues::default_set();
    let reasons = ReasonList::default_list();
    import::import(
        pool,
        &Sources::from_config(
            config,
            (Some(&public), Some(&private)),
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
    for (side, i) in std::iter::once(("public", public)).chain(twin.map(|t| ("private", t))) {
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
