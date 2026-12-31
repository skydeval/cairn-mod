//! Blob facts (`subject_blob`).
//!
//! A row per `(did, cid)`, written only for a CID from a **stored record
//! value**: a `postPrivate`'s clear fields (`embedBlobs`, and blob refs in
//! non-lexicon top-level fields; its record-level `embed` as published
//! counts too, when a view of it is recorded) or any blob ref of a public
//! record. A CID known only from decode output is recorded nowhere.
//!
//! - The declared `mimeType` and size come from the first record that named
//!   the CID; later records never change them. A declared type that is not
//!   storable ([`MAX_MIME_BYTES`], no U+0000) is recorded as none.
//! - A proof (a whole check that passed, by a view or the worker's blob
//!   check) records the detected type, byte size and SHA-256 and sets
//!   `first_fetched_at` once; a view's proof clears `last_failure`.
//! - A view's failure updates `last_failure` and `last_failed_at`, except
//!   that it never replaces a proved `cap` or `type` (then only
//!   `last_failed_at`); a view's own `type` or `cap` failure proves nothing
//!   and updates only `last_failed_at`. Only the worker's check records
//!   `cap` or `type`. Under cairn's own takedown a refusal is
//!   `own_takedown`, never `gone`.
//!
//! Every time is the database clock.

use proto_blue::lex_data::LexValue;
use sqlx::{PgConnection, PgPool};

use super::fetch::Failure;
use super::kind::MediaType;
use crate::config::MediaConfig;
use crate::model::cid::BlobCid;
use crate::model::record::{Declared, blob_refs};
use crate::model::subject::{ReadTier, read_tier};

/// The longest declared `mimeType` recorded. The record's author writes it,
/// so it has no bound of its own.
pub const MAX_MIME_BYTES: usize = 255;

/// One `subject_blob` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, sqlx::FromRow)]
pub struct Row {
    /// The first declared `mimeType`.
    pub declared_mime_type: Option<String>,
    /// The first declared size.
    pub declared_size: Option<i64>,
    /// The detected type, once proved.
    pub detected_type: Option<String>,
    /// The byte size, once proved.
    pub byte_size: Option<i64>,
    /// The SHA-256, once proved.
    pub sha256: Option<Vec<u8>>,
    /// When first fetched (RFC 3339), if proved.
    pub first_fetched_at: Option<String>,
    /// When it last failed (RFC 3339).
    pub last_failed_at: Option<String>,
    /// The last failure's kind.
    pub last_failure: Option<String>,
}

impl Row {
    /// A proved `cap` or `type` (by the worker's check).
    pub fn proved_cap_or_type(&self) -> bool {
        self.sha256.is_some() && matches!(self.last_failure.as_deref(), Some("cap" | "type"))
    }
}

/// The clear-field blob refs of a stored value: every ref of a public
/// record; for a `postPrivate`, every ref outside its gated `text`,
/// `facets` and `embed` (and `encodedContent`, which the walk never
/// enters); for an Umbrae post, none, so no `subject_blob` row is
/// written and the blob check never fetches its media from a PDS or a
/// `[media] sources` host (its media is served only through prism).
pub fn clear_refs(uri: &str, value: &LexValue) -> std::collections::BTreeMap<BlobCid, Declared> {
    let tier = read_tier(uri);
    if tier == ReadTier::Umbrae {
        return std::collections::BTreeMap::new();
    }
    let kryphocron = tier == ReadTier::Kryphocron;
    match value {
        LexValue::Map(m) if kryphocron => {
            let mut clear = m.clone();
            for k in ["text", "facets", "embed"] {
                clear.remove(k);
            }
            blob_refs(&LexValue::Map(clear))
        }
        other => blob_refs(other),
    }
}

/// Note a newly stored version's clear-field blobs: a row with their
/// declared facts, unless one exists. Rows are written in canonical CID
/// order, so concurrent transactions take their row locks in one order.
///
/// # Errors
///
/// A database error.
pub async fn note_version(
    conn: &mut PgConnection,
    did: &str,
    uri: &str,
    value: &LexValue,
) -> Result<(), sqlx::Error> {
    for (cid, d) in clear_refs(uri, value) {
        insert_declared(&mut *conn, did, &cid, &d).await?;
    }
    Ok(())
}

/// The declared type to record: the first that a `text` column can hold and
/// is no longer than [`MAX_MIME_BYTES`].
fn declared_type(d: &Declared) -> Option<&str> {
    d.mime_types
        .iter()
        .map(String::as_str)
        .find(|m| m.len() <= MAX_MIME_BYTES && !m.contains('\0'))
}

async fn insert_declared(
    conn: &mut PgConnection,
    did: &str,
    cid: &BlobCid,
    d: &Declared,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO subject_blob (did, cid, declared_mime_type, declared_size)
         VALUES ($1, $2, $3, $4) ON CONFLICT (did, cid) DO NOTHING",
    )
    .bind(did)
    .bind(cid.canonical())
    .bind(declared_type(d))
    .bind(d.size)
    .execute(conn)
    .await?;
    Ok(())
}

/// The row of `(did, cid)`, times as RFC 3339 text (never a `-infinity`
/// into Rust: the column is a plain timestamp, read through `to_char`).
///
/// # Errors
///
/// A database error.
pub async fn row<'e, E: sqlx::PgExecutor<'e>>(
    ex: E,
    did: &str,
    cid: &BlobCid,
) -> Result<Option<Row>, sqlx::Error> {
    sqlx::query_as(
        "SELECT declared_mime_type, declared_size, detected_type, byte_size, sha256,
                CASE WHEN isfinite(first_fetched_at)
                     THEN to_char(first_fetched_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') END
                    AS first_fetched_at,
                CASE WHEN isfinite(last_failed_at)
                     THEN to_char(last_failed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') END
                    AS last_failed_at,
                last_failure
         FROM subject_blob WHERE did = $1 AND cid = $2",
    )
    .bind(did)
    .bind(cid.canonical())
    .fetch_optional(ex)
    .await
}

/// Record a proof: the bytes matched the CID. `last_failure` is set to
/// `outcome` (the worker's `type` or `cap`) or cleared (a view).
///
/// # Errors
///
/// A database error.
pub async fn record_proof(
    pool: &PgPool,
    did: &str,
    cid: &BlobCid,
    declared: &Declared,
    detected: Option<MediaType>,
    size: u64,
    outcome: Option<Failure>,
) -> Result<(), sqlx::Error> {
    let mut conn = pool.acquire().await?;
    insert_declared(&mut conn, did, cid, declared).await?;
    sqlx::query(
        "UPDATE subject_blob SET detected_type = $3, byte_size = $4, sha256 = $5,
             first_fetched_at = coalesce(first_fetched_at, clock_timestamp()),
             last_failure = $6
         WHERE did = $1 AND cid = $2",
    )
    .bind(did)
    .bind(cid.canonical())
    .bind(detected.map(MediaType::mime))
    .bind(i64::try_from(size).unwrap_or(i64::MAX))
    .bind(cid.digest().to_vec())
    .bind(outcome.map(Failure::column))
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Record a view's failure (see the module docs). `worker` marks the
/// worker's blob check, whose `cap` / `type` come only with a proof.
///
/// # Errors
///
/// A database error.
pub async fn record_failure(
    pool: &PgPool,
    did: &str,
    cid: &BlobCid,
    declared: &Declared,
    f: Failure,
) -> Result<(), sqlx::Error> {
    let mut conn = pool.acquire().await?;
    insert_declared(&mut conn, did, cid, declared).await?;
    let sets_kind = !matches!(f, Failure::Cap | Failure::Type);
    sqlx::query(
        "UPDATE subject_blob SET last_failed_at = clock_timestamp(),
             last_failure = CASE
                 WHEN NOT $3 THEN last_failure
                 WHEN sha256 IS NOT NULL AND last_failure IN ('cap', 'type') THEN last_failure
                 ELSE $4 END
         WHERE did = $1 AND cid = $2",
    )
    .bind(did)
    .bind(cid.canonical())
    .bind(sets_kind)
    .bind(f.column())
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// The refusal a row makes at once, with no fetch: a proved `type`; a
/// proved `cap` whose size is above the cap now in force for its detected
/// type; a proved size above `max_image_bytes` for a CID on the image path.
pub fn refusal_from_row(row: &Row, image_path: bool, cfg: &MediaConfig) -> Option<Failure> {
    row.sha256.as_ref()?;
    let size = u64::try_from(row.byte_size?).unwrap_or(0);
    let detected = row.detected_type.as_deref().and_then(MediaType::from_mime);
    match row.last_failure.as_deref() {
        Some("type") => return Some(Failure::Type),
        Some("cap") => {
            let cap = match detected {
                Some(t) if t.is_image() => cfg.max_image_bytes,
                _ => cfg.max_video_bytes,
            };
            if size > cap {
                return Some(Failure::Cap);
            }
        }
        _ => {}
    }
    let image = image_path || detected.is_some_and(MediaType::is_image);
    (image && size > cfg.max_image_bytes).then_some(Failure::Cap)
}

/// The panel's words for a failure kind.
pub fn words(kind: &str) -> &'static str {
    match kind {
        "unavailable" => {
            "Not available now: the source timed out, refused the connection, failed, or redirected somewhere cairn does not follow. Try again."
        }
        "gone" => {
            "No longer available: the source answered that the blob is not found or taken down."
        }
        "own_takedown" => {
            "Taken down at the author's PDS by cairn's takedown of a post that uses this media; viewable again after that takedown is reversed, or from a configured media source."
        }
        "cap" => "This media is larger than cairn shows and cannot be viewed in cairn.",
        "type" => "Media type not viewable.",
        "cid_mismatch" => "Not served: it failed its check against its CID.",
        "unverifiable" => "Not served: its CID is not verifiable.",
        _ => "",
    }
}

/// The recorded facts of a row, as one panel line.
pub fn facts_line(cid: &BlobCid, r: &Row) -> String {
    let mut out = format!("CID {}", cid.canonical());
    if let Some(t) = r
        .detected_type
        .as_deref()
        .or(r.declared_mime_type.as_deref())
    {
        out.push_str(&format!(" · type {t}"));
    }
    if let Some(n) = r.byte_size.or(r.declared_size) {
        out.push_str(&format!(" · {n} bytes"));
    }
    if let Some(h) = &r.sha256 {
        out.push_str(&format!(" · sha256 {}", hex::encode(h)));
    }
    if let Some(t) = &r.first_fetched_at {
        out.push_str(&format!(" · first fetched {t}"));
    }
    if let Some(k) = r.last_failure.as_deref() {
        out.push_str(&format!(" · {}", words(k)));
    }
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::model::record::value_from_json;

    const DID: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
    const BLOB: &str = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy";

    /// A declared type Postgres cannot hold, or an overlong one, is recorded
    /// as none and never fails the version's store.
    #[crate::testing::cairn_test]
    async fn an_unstorable_declared_type_is_recorded_as_none(pool: PgPool) {
        let uri = format!("at://{DID}/app.bsky.feed.post/3kmime");
        for mime in ["image/png\u{0}".to_owned(), "x".repeat(MAX_MIME_BYTES + 1)] {
            let value = value_from_json(&json!({
                "$type": "app.bsky.feed.post",
                "embed": {"$type": "app.bsky.embed.images", "images": [{"alt": "", "image": {
                    "$type": "blob", "ref": {"$link": BLOB}, "mimeType": mime, "size": 5}}]},
            }))
            .unwrap();
            let mut conn = pool.acquire().await.unwrap();
            sqlx::query("DELETE FROM subject_blob")
                .execute(&mut *conn)
                .await
                .unwrap();
            note_version(&mut conn, DID, &uri, &value).await.unwrap();
            let r = row(&mut *conn, DID, &BlobCid::parse(BLOB).unwrap())
                .await
                .unwrap()
                .expect("the blob is noted");
            assert_eq!(r.declared_mime_type, None);
            assert_eq!(r.declared_size, Some(5));
        }
    }
}
