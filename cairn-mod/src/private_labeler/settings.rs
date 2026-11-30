//! An Umbrae labeler's settings saves: its profile and its audiences.
//!
//! Each save is one transaction under the chain-tip lock (the labeler
//! settings' own, `setup::begin`), writes its record through [`super::store`],
//! and ends as every labeler settings save does (`setup::finish`: the
//! policies and reasons records rebuilt, the change notified, a
//! `config_change` row). A record that fails Umbrae's rules refuses the save
//! with the validator's message and writes nothing.

use std::collections::BTreeSet;

use serde_json::json;
use sqlx::{PgConnection, PgPool};
use unicode_segmentation::UnicodeSegmentation;

use super::store::{self, ProfileEdit, StoreError};
use crate::model::labeler::profile::{
    self, MAX_DESCRIPTION, MAX_DISPLAY_NAME, MAX_IMAGE_BYTES, Which,
};
use crate::model::labeler::setup::{self, SetupError, refused};

/// The most members an audience has (the lexicon's bound).
pub const MAX_MEMBERS: usize = 5000;
/// An audience name's limits (the lexicon's).
pub const MAX_NAME: (usize, usize) = (64, 640);

fn store_error(e: StoreError) -> SetupError {
    match e {
        StoreError::Db(e) => SetupError::from(e),
        StoreError::Order(e) => SetupError::from(e),
        StoreError::UnknownAudience => refused("No such audience."),
        other => refused(other.to_string()),
    }
}

/// Labeler `labeler_id`'s Umbrae id, under the save's lock.
async fn umbrae_id(conn: &mut PgConnection, labeler_id: i64) -> Result<String, SetupError> {
    crate::model::labeler::umbrae_gate::umbrae_id_of(conn, labeler_id)
        .await?
        .ok_or_else(|| refused("No such Umbrae labeler."))
}

/// What an Umbrae twin's profile save is told: its profile follows its
/// labeler's.
pub const TWIN_PROFILE: &str = "The Umbrae layer's profile follows the labeler's own profile; \
     edit the labeler's profile instead.";

/// [`umbrae_id`], refusing an Umbrae twin, whose profile is its parent's.
async fn own_profile(conn: &mut PgConnection, labeler_id: i64) -> Result<String, SetupError> {
    if super::twin::of(&mut *conn, labeler_id).await?.is_some() {
        return Err(refused(TWIN_PROFILE));
    }
    umbrae_id(conn, labeler_id).await
}

/// Save the Umbrae labeler `labeler_id`'s display name and description
/// (empty clears).
///
/// # Errors
///
/// [`SetupError::Refused`]: not an Umbrae labeler, or too long.
pub async fn save_profile_text(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
    display_name: &str,
    description: &str,
) -> Result<(), SetupError> {
    let display_name = profile::checked("display name", display_name, MAX_DISPLAY_NAME)?;
    let description = profile::checked("description", description, MAX_DESCRIPTION)?;
    let (mut tx, at) = setup::begin(pool).await?;
    let id = own_profile(tx.after_chain_tip()?, labeler_id).await?;
    store::save_profile(
        &mut tx,
        labeler_id,
        &id,
        ProfileEdit::Text {
            display_name: display_name.as_deref(),
            description: description.as_deref(),
        },
        at,
    )
    .await
    .map_err(store_error)?;
    setup::finish(
        tx,
        labeler_id,
        actor,
        "labeler_profile_saved",
        json!({"umbrae": true, "displayName": display_name, "description": description}),
    )
    .await
}

/// Save the Umbrae labeler `labeler_id`'s image `which` (`None` removes it),
/// kept in `umbrae_image` by its blob CID.
///
/// # Errors
///
/// [`SetupError::Refused`]: not an Umbrae labeler, not a PNG or a JPEG, or
/// larger than [`MAX_IMAGE_BYTES`].
pub async fn save_profile_image(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
    which: Which,
    bytes: Option<&[u8]>,
) -> Result<(), SetupError> {
    let image = match bytes {
        None => None,
        Some(b) => {
            if b.len() > MAX_IMAGE_BYTES {
                return Err(refused(format!(
                    "The image is larger than {MAX_IMAGE_BYTES} bytes."
                )));
            }
            let mime =
                profile::sniff(b).ok_or_else(|| refused("The image is not a PNG or a JPEG."))?;
            Some((b, mime))
        }
    };
    let (mut tx, at) = setup::begin(pool).await?;
    let id = own_profile(tx.after_chain_tip()?, labeler_id).await?;
    store::save_profile(
        &mut tx,
        labeler_id,
        &id,
        ProfileEdit::Image {
            banner: which == Which::Banner,
            image,
        },
        at,
    )
    .await
    .map_err(store_error)?;
    let mut body = json!({"umbrae": true});
    body[which.as_str()] = image.map_or(
        serde_json::Value::Null,
        |(b, mime)| json!({"cid": profile::blob_cid(b), "mimeType": mime, "size": b.len()}),
    );
    setup::finish(tx, labeler_id, actor, "labeler_profile_saved", body).await
}

/// An audience's name, checked: trimmed, within [`MAX_NAME`]; empty is none.
///
/// # Errors
///
/// [`SetupError::Refused`] when it is too long.
pub fn audience_name(name: &str) -> Result<Option<String>, SetupError> {
    let t = name.trim();
    if t.is_empty() {
        return Ok(None);
    }
    if t.graphemes(true).count() > MAX_NAME.0 || t.len() > MAX_NAME.1 {
        return Err(refused(format!(
            "The name is longer than {} characters.",
            MAX_NAME.0
        )));
    }
    Ok(Some(t.to_owned()))
}

/// Save an audience of the Umbrae labeler `labeler_id`: a new one when
/// `rkey` is `None`, else the live audience `rkey`. `members` are DIDs,
/// resolved and de-duplicated by the caller. Returns its id.
///
/// # Errors
///
/// [`SetupError::Refused`]: not an Umbrae labeler, no such audience, a name
/// too long, more than [`MAX_MEMBERS`] members, or a record Umbrae's rules
/// refuse.
pub async fn save_audience(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
    rkey: Option<&str>,
    name: &str,
    members: &BTreeSet<String>,
) -> Result<String, SetupError> {
    let name = audience_name(name)?;
    if members.len() > MAX_MEMBERS {
        return Err(refused(format!(
            "An audience has at most {MAX_MEMBERS} members."
        )));
    }
    let (mut tx, at) = setup::begin(pool).await?;
    let id = umbrae_id(tx.after_chain_tip()?, labeler_id).await?;
    let saved = store::save_audience(&mut tx, labeler_id, &id, rkey, name.as_deref(), members, at)
        .await
        .map_err(store_error)?;
    setup::finish(
        tx,
        labeler_id,
        actor,
        "umbrae_audience_saved",
        json!({"audience": saved, "name": name, "members": members.len()}),
    )
    .await?;
    Ok(saved)
}

/// Delete the audience `rkey` of the Umbrae labeler `labeler_id` (its record
/// becomes a tombstone; its labels then show to nobody).
///
/// # Errors
///
/// [`SetupError::Refused`]: not an Umbrae labeler, or no such audience.
pub async fn delete_audience(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
    rkey: &str,
) -> Result<(), SetupError> {
    let (mut tx, at) = setup::begin(pool).await?;
    umbrae_id(tx.after_chain_tip()?, labeler_id).await?;
    store::delete_audience(&mut tx, labeler_id, rkey, at)
        .await
        .map_err(store_error)?;
    setup::finish(
        tx,
        labeler_id,
        actor,
        "umbrae_audience_deleted",
        json!({"audience": rkey}),
    )
    .await
}
