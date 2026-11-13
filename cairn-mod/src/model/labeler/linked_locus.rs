//! The linked Locus: the Aurora Locus PDS on which cairn
//! adds a managed account for a public identity that has none, or recreates
//! one whose account is gone, from the identity's Publish page
//! ([`super::account::add`]).
//!
//! **Where it comes from.** The Configure → Labelers setting "Linked Locus"
//! (`service_state` key [`KEY`], `{"url"}`), set with `instance.labelers`;
//! unset, the PDS of an identity that already has a trust-link account (one
//! whose record writes went through the trust link, else one cairn created
//! with `createLabelerAccount`). Either way it is offered only when it
//! answers `getLabelerAccess` `200 {registered: true}` for this cairn
//! ([`super::account::probe`]); a PDS that is not set, not reachable, has
//! not registered this cairn or has no such call is not.

use serde_json::json;
use sqlx::PgPool;

use super::setup::{self, SetupError};
use crate::db::audit::{NewConfigChange, append_config_change};

/// The setting's `service_state` key.
pub const KEY: &str = "linked_locus";
/// The audit kind of a change to it (instance-wide, no labeler).
pub const SET_KIND: &str = "linked_locus_set";

/// The setting, when set.
///
/// # Errors
///
/// A database error.
pub async fn configured(pool: &PgPool) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT value->>'url' FROM service_state WHERE key = $1")
        .bind(KEY)
        .fetch_optional(pool)
        .await
        .map(Option::flatten)
}

/// The default: the PDS of an identity whose record writes go through the
/// trust link, else of the identity whose account cairn last created there.
///
/// # Errors
///
/// A database error.
pub async fn derived(pool: &PgPool) -> Result<Option<String>, sqlx::Error> {
    let managed: Option<String> = sqlx::query_scalar(
        "SELECT r.pds_url FROM labeler_write_route r
         JOIN labeler_identity i ON i.id = r.identity_id AND i.pds_url = r.pds_url
         WHERE r.route = 'managed' ORDER BY r.at DESC LIMIT 1",
    )
    .fetch_optional(pool)
    .await?;
    if managed.is_some() {
        return Ok(managed);
    }
    sqlx::query_scalar(
        "SELECT i.pds_url FROM labeler_identity i
         JOIN config_change c ON c.kind = $1 AND c.body->>'did' = i.did
         WHERE i.pds_url IS NOT NULL ORDER BY c.id DESC LIMIT 1",
    )
    .bind(setup::ACCOUNT_REQUESTED)
    .fetch_optional(pool)
    .await
}

/// The linked Locus's URL (the setting, else [`derived`]), and whether it
/// is the setting.
///
/// # Errors
///
/// A database error.
pub async fn url(pool: &PgPool) -> Result<Option<(String, bool)>, sqlx::Error> {
    if let Some(u) = configured(pool).await? {
        return Ok(Some((u, true)));
    }
    Ok(derived(pool).await?.map(|u| (u, false)))
}

/// Set the linked Locus to `url` (empty: back to the default), with a
/// `linked_locus_set` audit row.
///
/// # Errors
///
/// [`SetupError::Refused`] for a URL that is not an `https` origin (as the
/// wizard's PDS URL); a database error.
pub async fn set(pool: &PgPool, actor: &str, url: &str) -> Result<(), SetupError> {
    let url = url.trim();
    let url = if url.is_empty() {
        None
    } else {
        Some(setup::pds_of(url)?)
    };
    let (mut tx, _) = setup::begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    match &url {
        Some(u) => {
            sqlx::query(
                "INSERT INTO service_state (key, value, updated_at)
                 VALUES ($1, $2, clock_timestamp())
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
                                                 updated_at = EXCLUDED.updated_at",
            )
            .bind(KEY)
            .bind(json!({"url": u}))
            .execute(&mut *conn)
            .await?;
        }
        None => {
            sqlx::query("DELETE FROM service_state WHERE key = $1")
                .bind(KEY)
                .execute(&mut *conn)
                .await?;
        }
    }
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id: None,
            actor: actor.to_owned(),
            kind: SET_KIND.to_owned(),
            body: json!({"url": url}),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
