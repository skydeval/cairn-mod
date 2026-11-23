//! Labeler profiles: each identity's display name,
//! description, avatar and banner, as cairn holds them.
//!
//! - **Stored** in `labeler_profile`, the images' bytes with them (PNG or
//!   JPEG, at most [`MAX_IMAGE_BYTES`] each, the type read from the bytes),
//!   with each image's blob CID (CIDv1, raw codec, SHA-256, as an atproto
//!   blob's). The registry holds every identity's [`Profile`] without the
//!   bytes ([`super::registry::Entry::profiles`]).
//! - **Edited** by a member who holds `labeler.definitions` on the labeler:
//!   the permission of everything else a publish writes. Each save is a
//!   `config_change` row (`labeler_profile_saved`, no image bytes).
//! - **Published** (a public identity with an account): `app.bsky.actor.profile`
//!   at `self`, read, changed and written back ([`merged`]): cairn owns only
//!   the fields set here; every other field of the record (`pinnedPost`,
//!   `labels`, `joinedViaStarterPack`, `createdAt`, any unknown one) and any
//!   owned field left empty here are kept as the account has them. Drift
//!   compares the owned fields only ([`owned`]).
//! - **The original.** Before cairn's first profile write the account's
//!   record and its avatar and banner bytes are kept
//!   (`labeler_profile_original`): the PDS may drop a replaced blob, so the
//!   bytes are fetched then. An unpublish puts them back and drops the copy.
//! - **A twin's** is never published: it has no account,
//!   and it is served only to prism ([`crate::xrpc::labeler_profile`]).

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
use sqlx::{PgConnection, PgPool};
use unicode_segmentation::UnicodeSegmentation;

use super::setup::{self, SetupError, refused};

/// The profile record's collection.
pub const PROFILE_COLLECTION: &str = "app.bsky.actor.profile";
/// The largest image (Bluesky's limit).
pub const MAX_IMAGE_BYTES: usize = super::locus::MAX_BLOB_BYTES;
/// `displayName`'s limits (the lexicon's).
pub const MAX_DISPLAY_NAME: (usize, usize) = (64, 640);
/// `description`'s limits (the lexicon's).
pub const MAX_DESCRIPTION: (usize, usize) = (256, 2560);

/// One stored image, without its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    /// Its blob CID.
    pub cid: String,
    /// `image/png` or `image/jpeg`.
    pub mime: String,
    /// Its size in bytes.
    pub size: i64,
}

/// One identity's profile, without the image bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Profile {
    /// `displayName`.
    pub display_name: Option<String>,
    /// `description`.
    pub description: Option<String>,
    /// `avatar`.
    pub avatar: Option<Image>,
    /// `banner`.
    pub banner: Option<Image>,
    /// When it last changed.
    pub updated_at: Option<DateTime<Utc>>,
}

impl Profile {
    /// Whether nothing is set.
    pub fn is_empty(&self) -> bool {
        self.display_name.is_none()
            && self.description.is_none()
            && self.avatar.is_none()
            && self.banner.is_none()
    }

    /// The image `which`.
    pub fn image(&self, which: Which) -> Option<&Image> {
        match which {
            Which::Avatar => self.avatar.as_ref(),
            Which::Banner => self.banner.as_ref(),
        }
    }
}

/// Every identity's profile of a labeler, by identity id.
pub type Profiles = BTreeMap<i64, Profile>;

/// Which image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    /// `avatar`.
    Avatar,
    /// `banner`.
    Banner,
}

impl Which {
    /// Both.
    pub const ALL: [Self; 2] = [Self::Avatar, Self::Banner];

    /// The record field and the stored spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Avatar => "avatar",
            Self::Banner => "banner",
        }
    }

    /// From its spelling.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "avatar" => Some(Self::Avatar),
            "banner" => Some(Self::Banner),
            _ => None,
        }
    }
}

/// The image type `bytes` are, from their first bytes: PNG or JPEG only.
pub fn sniff(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else {
        None
    }
}

/// The blob CID of `bytes` (CIDv1, raw, SHA-256, base32).
pub fn blob_cid(bytes: &[u8]) -> String {
    proto_blue::lex_data::Cid::for_raw(bytes).to_string_base32()
}

/// An image as a record's blob reference.
pub fn blob_ref(img: &Image) -> Value {
    json!({"$type": "blob", "ref": {"$link": img.cid}, "mimeType": img.mime, "size": img.size})
}

/// The record fields cairn owns for `p` (only those set), or `None` when
/// nothing is set. `createdAt` and every other field are not cairn's.
pub fn local_record(p: &Profile) -> Option<Value> {
    if p.is_empty() {
        return None;
    }
    let mut o = Map::new();
    o.insert("$type".into(), PROFILE_COLLECTION.into());
    if let Some(d) = &p.display_name {
        o.insert("displayName".into(), d.clone().into());
    }
    if let Some(d) = &p.description {
        o.insert("description".into(), d.clone().into());
    }
    for w in Which::ALL {
        if let Some(img) = p.image(w) {
            o.insert(w.as_str().into(), blob_ref(img));
        }
    }
    Some(Value::Object(o))
}

/// A blob reference as drift compares it: its CID only (a PDS may answer
/// the size or type spelled its own way).
fn blob_key(v: &Value) -> Value {
    v.pointer("/ref/$link")
        .cloned()
        .map_or_else(|| v.clone(), |l| json!({"ref": l}))
}

/// `record` cut down to the fields `local` sets, blob references by CID:
/// what drift compares (both sides go through this).
pub fn owned(record: &Value, local: &Value) -> Value {
    let mut o = Map::new();
    if let Some(keys) = local.as_object() {
        for k in keys.keys() {
            if let Some(v) = record.get(k) {
                let v = if Which::parse(k).is_some() {
                    blob_key(v)
                } else {
                    v.clone()
                };
                o.insert(k.clone(), v);
            }
        }
    }
    Value::Object(o)
}

/// The record to write: `current` (the account's record, or a new one)
/// with the fields `local` sets replaced; everything else kept as it is.
pub fn merged(current: Option<&Value>, local: &Value) -> Value {
    let mut out = current
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| json!({"$type": PROFILE_COLLECTION}));
    if let (Some(o), Some(l)) = (out.as_object_mut(), local.as_object()) {
        for (k, v) in l {
            o.insert(k.clone(), v.clone());
        }
    }
    out
}

/// The blob references `record` carries in `avatar` and `banner`: `(which,
/// cid, mime)`.
pub fn blob_refs(record: &Value) -> Vec<(Which, String, String)> {
    Which::ALL
        .into_iter()
        .filter_map(|w| {
            let b = record.get(w.as_str())?;
            let cid = b.pointer("/ref/$link")?.as_str()?.to_owned();
            let mime = b
                .get("mimeType")
                .and_then(Value::as_str)
                .unwrap_or("image/jpeg")
                .to_owned();
            Some((w, cid, mime))
        })
        .collect()
}

type Row = (
    i64,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i32>,
    Option<String>,
    Option<String>,
    Option<i32>,
    DateTime<Utc>,
);

/// Labeler `labeler_id`'s profiles.
///
/// # Errors
///
/// A database error.
pub async fn load(conn: &mut PgConnection, labeler_id: i64) -> Result<Profiles, sqlx::Error> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT p.identity_id, p.display_name, p.description,
                p.avatar_cid, p.avatar_mime, octet_length(p.avatar),
                p.banner_cid, p.banner_mime, octet_length(p.banner), p.updated_at
         FROM labeler_profile p JOIN labeler_identity i ON i.id = p.identity_id
         WHERE i.labeler_id = $1",
    )
    .bind(labeler_id)
    .fetch_all(conn)
    .await?;
    let img = |cid: Option<String>, mime: Option<String>, size: Option<i32>| match (cid, mime, size)
    {
        (Some(cid), Some(mime), Some(size)) => Some(Image {
            cid,
            mime,
            size: i64::from(size),
        }),
        _ => None,
    };
    Ok(rows
        .into_iter()
        .map(|r| {
            (
                r.0,
                Profile {
                    display_name: r.1,
                    description: r.2,
                    avatar: img(r.3, r.4, r.5),
                    banner: img(r.6, r.7, r.8),
                    updated_at: Some(r.9),
                },
            )
        })
        .collect())
}

/// Identity `identity_id`'s image `which`: its bytes and type.
///
/// # Errors
///
/// A database error.
pub async fn image(
    pool: &PgPool,
    identity_id: i64,
    which: Which,
) -> Result<Option<(Vec<u8>, String)>, sqlx::Error> {
    let sql = match which {
        Which::Avatar => {
            "SELECT avatar, avatar_mime FROM labeler_profile
             WHERE identity_id = $1 AND avatar IS NOT NULL"
        }
        Which::Banner => {
            "SELECT banner, banner_mime FROM labeler_profile
             WHERE identity_id = $1 AND banner IS NOT NULL"
        }
    };
    let row: Option<(Vec<u8>, String)> = sqlx::query_as(sql)
        .bind(identity_id)
        .fetch_optional(pool)
        .await?;
    Ok(row)
}

/// The text, trimmed, within `(graphemes, bytes)`; empty is `None`.
pub(crate) fn checked(
    what: &str,
    text: &str,
    (graphemes, bytes): (usize, usize),
) -> Result<Option<String>, SetupError> {
    let t = text.trim();
    if t.is_empty() {
        return Ok(None);
    }
    if t.graphemes(true).count() > graphemes || t.len() > bytes {
        return Err(refused(format!(
            "The {what} is longer than {graphemes} characters."
        )));
    }
    Ok(Some(t.to_owned()))
}

/// The identity `identity_id` of labeler `labeler_id`, checked.
async fn identity_of(
    conn: &mut PgConnection,
    labeler_id: i64,
    identity_id: i64,
) -> Result<String, SetupError> {
    let did: Option<String> =
        sqlx::query_scalar("SELECT did FROM labeler_identity WHERE id = $1 AND labeler_id = $2")
            .bind(identity_id)
            .bind(labeler_id)
            .fetch_optional(conn)
            .await?;
    did.ok_or_else(|| refused("That identity is not this labeler's."))
}

/// Save identity `identity_id`'s display name and description (empty
/// clears).
///
/// # Errors
///
/// [`SetupError::Refused`]: not this labeler's identity, or too long.
pub async fn save_text(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
    identity_id: i64,
    display_name: &str,
    description: &str,
) -> Result<(), SetupError> {
    let display_name = checked("display name", display_name, MAX_DISPLAY_NAME)?;
    let description = checked("description", description, MAX_DESCRIPTION)?;
    let (mut tx, at) = setup::begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    let did = identity_of(conn, labeler_id, identity_id).await?;
    sqlx::query(
        "INSERT INTO labeler_profile (identity_id, display_name, description, updated_at,
                                      updated_by)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (identity_id) DO UPDATE
         SET display_name = EXCLUDED.display_name, description = EXCLUDED.description,
             updated_at = EXCLUDED.updated_at, updated_by = EXCLUDED.updated_by",
    )
    .bind(identity_id)
    .bind(&display_name)
    .bind(&description)
    .bind(at)
    .bind(actor)
    .execute(&mut *conn)
    .await?;
    setup::finish(
        tx,
        labeler_id,
        actor,
        "labeler_profile_saved",
        json!({"did": did, "displayName": display_name, "description": description}),
    )
    .await
}

/// Save identity `identity_id`'s image `which` (`None` removes it).
///
/// # Errors
///
/// [`SetupError::Refused`]: not this labeler's identity, not a PNG or
/// JPEG, or larger than [`MAX_IMAGE_BYTES`].
pub async fn save_image(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
    identity_id: i64,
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
            let mime = sniff(b).ok_or_else(|| refused("The image is not a PNG or a JPEG."))?;
            Some((b, mime, blob_cid(b)))
        }
    };
    let (mut tx, at) = setup::begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    let did = identity_of(conn, labeler_id, identity_id).await?;
    let sql = match which {
        Which::Avatar => {
            "INSERT INTO labeler_profile (identity_id, avatar, avatar_mime, avatar_cid, updated_at,
                                          updated_by)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (identity_id) DO UPDATE
             SET avatar = EXCLUDED.avatar, avatar_mime = EXCLUDED.avatar_mime,
                 avatar_cid = EXCLUDED.avatar_cid, updated_at = EXCLUDED.updated_at,
                 updated_by = EXCLUDED.updated_by"
        }
        Which::Banner => {
            "INSERT INTO labeler_profile (identity_id, banner, banner_mime, banner_cid, updated_at,
                                          updated_by)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (identity_id) DO UPDATE
             SET banner = EXCLUDED.banner, banner_mime = EXCLUDED.banner_mime,
                 banner_cid = EXCLUDED.banner_cid, updated_at = EXCLUDED.updated_at,
                 updated_by = EXCLUDED.updated_by"
        }
    };
    sqlx::query(sql)
        .bind(identity_id)
        .bind(image.as_ref().map(|i| i.0))
        .bind(image.as_ref().map(|i| i.1))
        .bind(image.as_ref().map(|i| i.2.clone()))
        .bind(at)
        .bind(actor)
        .execute(&mut *conn)
        .await?;
    let mut body = json!({"did": did});
    body[which.as_str()] = image.as_ref().map_or(
        Value::Null,
        |i| json!({"cid": i.2, "mimeType": i.1, "size": i.0.len()}),
    );
    setup::finish(tx, labeler_id, actor, "labeler_profile_saved", body).await
}

/// The account's profile as it was before cairn's first profile write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Original {
    /// The record (`None`: the account had none).
    pub record: Option<Value>,
    /// Its CID.
    pub record_cid: Option<String>,
    /// Its avatar's bytes and type.
    pub avatar: Option<(Vec<u8>, String)>,
    /// Its banner's bytes and type.
    pub banner: Option<(Vec<u8>, String)>,
}

impl Original {
    /// Image `which`.
    pub fn image(&self, which: Which) -> Option<&(Vec<u8>, String)> {
        match which {
            Which::Avatar => self.avatar.as_ref(),
            Which::Banner => self.banner.as_ref(),
        }
    }
}

type OriginalRow = (
    Option<Value>,
    Option<String>,
    Option<Vec<u8>>,
    Option<String>,
    Option<Vec<u8>>,
    Option<String>,
);

/// Identity `identity_id`'s kept original, if there is one.
///
/// # Errors
///
/// A database error.
pub async fn original(pool: &PgPool, identity_id: i64) -> Result<Option<Original>, sqlx::Error> {
    let row: Option<OriginalRow> = sqlx::query_as(
        "SELECT record, record_cid, avatar, avatar_mime, banner, banner_mime
         FROM labeler_profile_original WHERE identity_id = $1",
    )
    .bind(identity_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|r| Original {
        record: r.0,
        record_cid: r.1,
        avatar: r.2.zip(r.3),
        banner: r.4.zip(r.5),
    }))
}

/// Keep `o` as identity `identity_id`'s original, unless one is kept
/// already (the first write's wins). Returns whether it was kept.
///
/// # Errors
///
/// A database error.
pub async fn keep_original(
    pool: &PgPool,
    identity_id: i64,
    o: &Original,
) -> Result<bool, sqlx::Error> {
    let n = sqlx::query(
        "INSERT INTO labeler_profile_original (identity_id, record, record_cid, avatar,
                                               avatar_mime, banner, banner_mime, saved_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, clock_timestamp())
         ON CONFLICT (identity_id) DO NOTHING",
    )
    .bind(identity_id)
    .bind(&o.record)
    .bind(&o.record_cid)
    .bind(o.avatar.as_ref().map(|a| a.0.as_slice()))
    .bind(o.avatar.as_ref().map(|a| a.1.as_str()))
    .bind(o.banner.as_ref().map(|a| a.0.as_slice()))
    .bind(o.banner.as_ref().map(|a| a.1.as_str()))
    .execute(pool)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Drop identity `identity_id`'s original (it was put back).
///
/// # Errors
///
/// A database error.
pub async fn drop_original(pool: &PgPool, identity_id: i64) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM labeler_profile_original WHERE identity_id = $1")
        .bind(identity_id)
        .execute(pool)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// cairn's fields replace the account's; every other field, and an
    /// owned one cairn leaves empty, stays as it was.
    #[test]
    fn the_merge_keeps_every_field_cairn_does_not_own() {
        let current = json!({"$type": PROFILE_COLLECTION, "displayName": "White",
            "description": "kept: cairn sets no description",
            "avatar": {"$type": "blob", "ref": {"$link": "bafkold"}, "mimeType": "image/png", "size": 3},
            "pinnedPost": {"uri": "at://x/app.bsky.feed.post/1", "cid": "bafyp"},
            "labels": {"$type": "com.atproto.label.defs#selfLabels", "values": [{"val": "x"}]},
            "joinedViaStarterPack": {"uri": "at://y", "cid": "bafys"},
            "createdAt": "2024-01-01T00:00:00Z", "someFutureField": [1, 2]});
        let p = Profile {
            display_name: Some("Sword".into()),
            avatar: Some(Image {
                cid: "bafknew".into(),
                mime: "image/png".into(),
                size: 9,
            }),
            ..Profile::default()
        };
        let local = local_record(&p).unwrap();
        let m = merged(Some(&current), &local);
        assert_eq!(m["displayName"], "Sword");
        assert_eq!(m["avatar"]["ref"]["$link"], "bafknew");
        for k in [
            "description",
            "pinnedPost",
            "labels",
            "joinedViaStarterPack",
            "createdAt",
            "someFutureField",
        ] {
            assert_eq!(m[k], current[k], "{k}");
        }
        assert_eq!(m["$type"], PROFILE_COLLECTION);
        // Drift sees only the owned fields, the blob by its CID.
        assert_eq!(owned(&m, &local), owned(&local, &local));
        assert_ne!(owned(&current, &local), owned(&local, &local));
        // Nothing set: no record.
        assert!(local_record(&Profile::default()).is_none());
        assert_eq!(merged(None, &local)["$type"], PROFILE_COLLECTION);
    }

    #[test]
    fn only_png_and_jpeg_are_images_and_the_cid_is_a_raw_blob_cid() {
        assert_eq!(sniff(b"\x89PNG\r\n\x1a\nrest"), Some("image/png"));
        assert_eq!(sniff(&[0xff, 0xd8, 0xff, 0xe0]), Some("image/jpeg"));
        assert_eq!(sniff(b"GIF89a"), None);
        let cid = blob_cid(b"bytes");
        assert!(crate::model::cid::BlobCid::parse(&cid).is_ok(), "{cid}");
    }
}
