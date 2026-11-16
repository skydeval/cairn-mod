//! The questions shared code asks about Umbrae labelers, in every build.
//!
//! Umbrae labelers are the `umbrae` cargo feature (`crate::private_labeler`,
//! which exists only with it). The schema and the config keys are the same
//! in every build, so a build without the feature can meet a database that
//! a build with it wrote, Umbrae labelers included. Such a build fails
//! closed: it treats an Umbrae labeler's row as absent ([`loadable`]), so
//! the registry never holds one, and nothing that reads labelers through
//! it can show, serve or route to one. It also refuses `[umbrae] enabled =
//! true` at config load (exit 78).
//!
//! Code shared by both builds asks here and never names the feature
//! itself. Each function that reaches `crate::private_labeler` does so only
//! in a build with the feature; without it, the Umbrae branch it stands for
//! cannot be reached (no Umbrae labeler loads, so
//! [`crate::model::labels::Labelers::umbrae_id`] is always `None`), and it
//! refuses rather than write anything.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;

use super::registry::Labeler;
use crate::db::txn::OrderedTx;
use crate::error::XrpcError;
use crate::model::events::{Event, Written};
use crate::model::labels::LabelError;

/// Whether this build supports Umbrae labelers (the `umbrae` feature).
pub const SUPPORTED: bool = cfg!(feature = "umbrae");

/// Whether `labeler` is an Umbrae labeler.
pub fn is_umbrae(labeler: &Labeler) -> bool {
    labeler.umbrae_id.is_some()
}

/// Whether this build may load a labeler row whose `labeler.umbrae_id` is
/// `umbrae_id`: every public labeler, and an Umbrae labeler only when the
/// build supports them. A row this refuses is treated as no row at all.
pub fn loadable(umbrae_id: Option<&str>) -> bool {
    umbrae_id.is_none() || SUPPORTED
}

/// Labeler `labeler_id`'s Umbrae id as the database holds it, in every
/// build (`None` for a public labeler or no labeler). Checks that must hold
/// even for a row this build does not load (no notification for an Umbrae
/// labeler, no scheduled takedown) read it here.
///
/// # Errors
///
/// A database error.
pub async fn umbrae_id_of(
    conn: &mut PgConnection,
    labeler_id: i64,
) -> Result<Option<String>, sqlx::Error> {
    Ok(
        sqlx::query_scalar::<_, Option<String>>("SELECT umbrae_id FROM labeler WHERE id = $1")
            .bind(labeler_id)
            .fetch_optional(conn)
            .await?
            .flatten(),
    )
}

/// `400 UmbraeLabelerCannotTakeDown`.
pub fn cannot_take_down() -> XrpcError {
    XrpcError::bad_request(
        "UmbraeLabelerCannotTakeDown",
        "an Umbrae labeler takes nothing down; flag the subject to a public labeler instead",
    )
}

/// `400 UmbraeLabelerNoEmail`.
pub fn no_email() -> XrpcError {
    XrpcError::bad_request("UmbraeLabelerNoEmail", "an Umbrae labeler sends no email")
}

/// `400 UmbraeLabelerUnsupported`.
pub fn unsupported() -> XrpcError {
    XrpcError::bad_request(
        "UmbraeLabelerUnsupported",
        "this action is not available on an Umbrae labeler",
    )
}

/// `400 UnknownAudience`.
pub fn unknown_audience() -> XrpcError {
    XrpcError::bad_request(
        "UnknownAudience",
        "the audience is not one of this labeler's audiences",
    )
}

/// The refusal of an audience on a public labeler's label.
pub fn audience_not_umbrae() -> XrpcError {
    XrpcError::invalid_request("an audience applies only to an Umbrae labeler's labels")
}

/// `400 HiddenPostUriInText`.
pub fn hidden_uri_in_text() -> XrpcError {
    XrpcError::bad_request(
        "HiddenPostUriInText",
        "the text names a hidden post, which a public labeler's text must not",
    )
}

/// Whether `text` names an Umbrae hidden post anywhere in it (Umbrae's own
/// test, which errs towards yes). A build without Umbrae support knows of no
/// hidden post and finds none.
pub fn contains_hidden_uri(text: &str) -> bool {
    #[cfg(feature = "umbrae")]
    {
        umbrae_core::uri::contains_space_uri(text)
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = text;
        false
    }
}

/// The check of text a public labeler stores where public moderators read
/// it through their PDS (an event's comment and tags, a report's reason, a
/// report activity's notes).
///
/// # Errors
///
/// `400 HiddenPostUriInText` when any of `texts` names a hidden post.
pub fn check_public_text<'a>(texts: impl IntoIterator<Item = &'a str>) -> Result<(), XrpcError> {
    if texts.into_iter().any(contains_hidden_uri) {
        Err(hidden_uri_in_text())
    } else {
        Ok(())
    }
}

/// The verification grant's and revocation's check of their acting labeler:
/// an Umbrae labeler verifies no one, before any write or outside call.
///
/// # Errors
///
/// `400 UmbraeLabelerUnsupported` for an Umbrae labeler.
pub fn refuse_verification(acting: &Labeler) -> Result<(), XrpcError> {
    if is_umbrae(acting) {
        Err(unsupported())
    } else {
        Ok(())
    }
}

/// Whether an Umbrae labeler may emit `ev` (`Intake::emit`'s first step):
/// no takedown, email, chat, age assurance or private post.
///
/// # Errors
///
/// The refusal; in a build without Umbrae support, always (no Umbrae
/// labeler can be reached there).
pub fn admit_event(ev: &Event) -> Result<(), XrpcError> {
    #[cfg(feature = "umbrae")]
    {
        crate::private_labeler::refuse::event(ev)
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = ev;
        Err(unsupported())
    }
}

/// The labels of the Umbrae labeler `umbrae_id`'s event `ev`, just written
/// in the same transaction (`private_labeler::store::emit_for_event`).
///
/// # Errors
///
/// As that function; in a build without Umbrae support, always.
pub async fn emit_labels(
    tx: &mut OrderedTx,
    umbrae_id: &str,
    ev: &Event,
    written: &Written,
    audience: Option<&str>,
) -> Result<(), LabelError> {
    #[cfg(feature = "umbrae")]
    {
        crate::private_labeler::store::emit_for_event(tx, umbrae_id, ev, written, audience)
            .await
            .map_err(LabelError::from)
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (tx, umbrae_id, ev, written, audience);
        Err(LabelError::Refused(unsupported()))
    }
}

/// One labels-only label of an Umbrae labeler; its record's `seq`
/// (`private_labeler::store::write_label`).
///
/// # Errors
///
/// As that function; in a build without Umbrae support, always.
#[allow(clippy::too_many_arguments)]
pub async fn write_label(
    tx: &mut OrderedTx,
    labeler_id: i64,
    umbrae_id: &str,
    uri: &str,
    val: &str,
    neg: bool,
    now: DateTime<Utc>,
    audience: Option<&str>,
) -> Result<i64, LabelError> {
    #[cfg(feature = "umbrae")]
    {
        crate::private_labeler::store::write_label(
            tx, labeler_id, umbrae_id, uri, val, neg, now, audience,
        )
        .await
        .map_err(LabelError::from)
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (tx, labeler_id, umbrae_id, uri, val, neg, now, audience);
        Err(LabelError::Refused(unsupported()))
    }
}

/// Whether `audience` names a live audience of labeler `labeler_id` (always
/// `false` in a build without Umbrae support).
///
/// # Errors
///
/// A database error.
pub async fn audience_live(
    conn: &mut PgConnection,
    labeler_id: i64,
    audience: &str,
) -> Result<bool, sqlx::Error> {
    #[cfg(feature = "umbrae")]
    {
        crate::private_labeler::store::audience_live(conn, labeler_id, audience).await
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (conn, labeler_id, audience);
        Ok(false)
    }
}

/// The live audiences of labeler `labeler_id`, as `(id, name)`, oldest
/// first (none in a build without Umbrae support).
///
/// # Errors
///
/// A database error.
pub async fn audience_choices(
    conn: &mut PgConnection,
    labeler_id: i64,
) -> Result<Vec<(String, String)>, sqlx::Error> {
    #[cfg(feature = "umbrae")]
    {
        Ok(crate::private_labeler::store::audiences(conn, labeler_id)
            .await?
            .into_iter()
            .map(|a| {
                let name = a.name.unwrap_or_else(|| format!("Audience {}", a.rkey));
                (a.rkey, name)
            })
            .collect())
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (conn, labeler_id);
        Ok(Vec::new())
    }
}

/// The values of the Umbrae labeler `labeler_id` in force on `uri`, by
/// Umbrae's current-label rule (none in a build without Umbrae support).
///
/// # Errors
///
/// A database error, or a stored label that fails its check.
pub async fn values_in_force(
    conn: &mut PgConnection,
    labeler_id: i64,
    umbrae_id: &str,
    uri: &str,
) -> Result<Vec<String>, sqlx::Error> {
    #[cfg(feature = "umbrae")]
    {
        crate::private_labeler::store::values_in_force(conn, labeler_id, umbrae_id, uri).await
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (conn, labeler_id, umbrae_id, uri);
        Ok(Vec::new())
    }
}

/// Why rebuilding an Umbrae labeler's singleton records failed.
#[derive(Debug, thiserror::Error)]
pub enum RebuildError {
    /// A record fails Umbrae's rules: the save is refused with this.
    #[error("{0}")]
    Refused(String),
    /// A database or lock-order error.
    #[error(transparent)]
    Tx(#[from] crate::db::txn::TxError),
}

/// After a definition or reason change of labeler `labeler_id`, in its
/// transaction under the chain-tip lock: rebuild an Umbrae labeler's
/// policies and reasons records. A public labeler, and every labeler in a
/// build without Umbrae support, has none to rebuild.
///
/// # Errors
///
/// [`RebuildError::Refused`] with the validator's message; a database error.
pub async fn rebuild_lists(
    tx: &mut OrderedTx,
    labeler_id: i64,
    now: DateTime<Utc>,
) -> Result<(), RebuildError> {
    #[cfg(feature = "umbrae")]
    {
        use super::registry::Kind;
        use crate::db::txn::TxError;
        use crate::private_labeler::store::{self, StoreError};
        let conn = tx.after_chain_tip().map_err(TxError::from)?;
        let row: Option<(Option<String>, String)> =
            sqlx::query_as("SELECT umbrae_id, kind FROM labeler WHERE id = $1")
                .bind(labeler_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(TxError::from)?;
        let Some((Some(umbrae_id), kind)) = row else {
            return Ok(());
        };
        let kind = if kind == "labels_only" {
            Kind::LabelsOnly
        } else {
            Kind::Moderation
        };
        store::rebuild_lists(tx, labeler_id, &umbrae_id, kind, now)
            .await
            .map_err(|e| match e {
                StoreError::Db(e) => RebuildError::Tx(TxError::Db(e)),
                StoreError::Order(e) => RebuildError::Tx(TxError::Order(e)),
                other => RebuildError::Refused(other.to_string()),
            })
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (tx, labeler_id, now);
        Ok(())
    }
}

/// The Umbrae labeler `labeler_id`'s profile, from its profile record
/// (empty in a build without Umbrae support).
///
/// # Errors
///
/// A database error.
pub async fn profile(
    conn: &mut PgConnection,
    labeler_id: i64,
) -> Result<super::profile::Profile, sqlx::Error> {
    #[cfg(feature = "umbrae")]
    {
        use super::profile::{Image, Profile};
        let p = crate::private_labeler::store::profile(conn, labeler_id).await?;
        let image = |i: Option<crate::private_labeler::store::StoredImage>| {
            i.map(|i| Image {
                cid: i.cid,
                mime: i.mime,
                size: i.size,
            })
        };
        Ok(Profile {
            display_name: p.display_name,
            description: p.description,
            avatar: image(p.avatar),
            banner: image(p.banner),
            updated_at: None,
        })
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (conn, labeler_id);
        Ok(super::profile::Profile::default())
    }
}

/// The Umbrae labeler `labeler_id`'s image `which`, its bytes and type, as
/// its profile record names it (none in a build without Umbrae support).
///
/// # Errors
///
/// A database error.
pub async fn profile_image(
    conn: &mut PgConnection,
    labeler_id: i64,
    which: super::profile::Which,
) -> Result<Option<(Vec<u8>, String)>, sqlx::Error> {
    let p = profile(conn, labeler_id).await?;
    match p.image(which) {
        #[cfg(feature = "umbrae")]
        Some(i) => crate::private_labeler::store::image(conn, labeler_id, &i.cid).await,
        #[cfg(not(feature = "umbrae"))]
        Some(_) => Ok(None),
        None => Ok(None),
    }
}

/// Save the Umbrae labeler `labeler_id`'s display name and description.
///
/// # Errors
///
/// As `private_labeler::settings::save_profile_text`; in a build without
/// Umbrae support, always refused.
pub async fn save_profile_text(
    pool: &sqlx::PgPool,
    actor: &str,
    labeler_id: i64,
    display_name: &str,
    description: &str,
) -> Result<(), super::setup::SetupError> {
    #[cfg(feature = "umbrae")]
    {
        crate::private_labeler::settings::save_profile_text(
            pool,
            actor,
            labeler_id,
            display_name,
            description,
        )
        .await
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (pool, actor, labeler_id, display_name, description);
        Err(super::setup::refused("This build has no Umbrae support."))
    }
}

/// Save the Umbrae labeler `labeler_id`'s image `which` (`None` removes it).
///
/// # Errors
///
/// As `private_labeler::settings::save_profile_image`; in a build without
/// Umbrae support, always refused.
pub async fn save_profile_image(
    pool: &sqlx::PgPool,
    actor: &str,
    labeler_id: i64,
    which: super::profile::Which,
    bytes: Option<&[u8]>,
) -> Result<(), super::setup::SetupError> {
    #[cfg(feature = "umbrae")]
    {
        crate::private_labeler::settings::save_profile_image(pool, actor, labeler_id, which, bytes)
            .await
    }
    #[cfg(not(feature = "umbrae"))]
    {
        let _ = (pool, actor, labeler_id, which, bytes);
        Err(super::setup::refused("This build has no Umbrae support."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A public labeler always loads; an Umbrae labeler only in a build
    /// with the feature.
    #[test]
    fn umbrae_rows_load_only_with_support() {
        assert!(loadable(None));
        assert_eq!(
            loadable(Some(
                "did:web:cairn.example:labeler:aaaaaaaaaaaaaaaaaaaaaaaaaa"
            )),
            cfg!(feature = "umbrae")
        );
    }

    /// A build without Umbrae support, on a database where an active
    /// labels-only Umbrae labeler exists, writes nothing for it: the
    /// routing labelers never know it (even when told), so its labels route
    /// nowhere and no `label` row or record is written; its notifications are
    /// still suppressed, read from the row.
    #[cfg(not(feature = "umbrae"))]
    #[crate::testing::cairn_test]
    async fn a_build_without_support_writes_nothing_for_an_umbrae_labeler(pool: sqlx::PgPool) {
        use std::sync::Arc;

        use crate::auth::key::SigningKey;
        use crate::model::label_values::LabelValues;
        use crate::model::labels::Labelers;
        use crate::model::labels::holding::{self, HoldSubject};
        const ID: &str = "did:web:cairn.example:labeler:abcdefghijklmnopqrstuvwxyz";
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO labeler (slug, display_name, kind, state, created_at, created_by,
                                  activated_at, umbrae_id)
             VALUES ('hidden', 'Hidden', 'labels_only', 'active', clock_timestamp(),
                     'operator', clock_timestamp(), $1)
             RETURNING id",
        )
        .bind(ID)
        .fetch_one(&pool)
        .await
        .unwrap();
        let defs = LabelValues::from_toml(
            "[[values]]\nidentifier = \"she-her\"\nseverity = \"inform\"\nblurs = \"none\"\n",
        )
        .unwrap();
        let mut conn = pool.acquire().await.unwrap();
        crate::model::labeler::store::insert_definitions(
            &mut conn,
            id,
            &defs,
            "operator",
            chrono::Utc::now(),
        )
        .await
        .unwrap();
        let k = Arc::new(SigningKey::from_bytes([1; 32]));
        let labelers = Labelers::new("did:web:a", k.clone(), "did:web:b", k).with_umbrae(id, ID);
        assert_eq!(labelers.umbrae_id(id), None);
        let s = HoldSubject::parse("did:plc:authorzaaaaaaaaaaaaaaaaa").unwrap();
        assert!(
            holding::apply(&pool, &labelers, id, &s, "she-her", None, "operator")
                .await
                .is_err()
        );
        for table in ["label", "umbrae_record", "label_action"] {
            let n: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(n, 0, "{table}");
        }
        assert_eq!(
            umbrae_id_of(&mut conn, id).await.unwrap().as_deref(),
            Some(ID)
        );
        assert!(!contains_hidden_uri(
            "at://did:plc:abc/space/tools.umbrae.space/x"
        ));
    }
}
