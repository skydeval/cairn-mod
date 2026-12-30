//! Writing an Umbrae labeler's records (`umbrae_record`).
//!
//! **Only here.** Every row is written by `put` or `tombstone`, each with
//! a new change cursor, `nextval('umbrae_record_seq')`, taken inside a
//! transaction that holds the chain-tip lock to its commit: rows become
//! visible in `seq` order, and a `seq` is never reused (a rolled-back write
//! leaves a gap). Every value passes [`check`] first; one that fails is a
//! bug, and the write fails with the event or the save that asked for it.
//! A community labeler's every write, tombstones included, also needs its
//! policy to pass ([`super::community::gate`]); one that fails writes
//! nothing.
//!
//! - **Labels** are append-only: every apply and every negation is a new
//!   `tools.umbrae.label` record whose rkey is the TID of its `cts` with clock
//!   id `seq mod 1024`. An event's labels carry its id ([`emit_for_event`]); a
//!   labels-only write's carry none ([`write_label`]). No label carries a
//!   `cid` or a `sig`, and none is sequenced into `label` or sent on
//!   `pg_notify`: an Umbrae label never reaches a public stream.
//! - **Singletons** (profile, policies, reasons) are replaced in place at rkey
//!   `self`, each keeping its first save's `createdAt`; a save that changes
//!   nothing writes nothing ([`rebuild_lists`], [`save_profile`]).
//! - **Audiences** are replaced in place at their TID; a delete keeps the row
//!   as a tombstone so the pull reports it ([`save_audience`],
//!   [`delete_audience`]).

use std::collections::BTreeSet;

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::Value;
use sqlx::PgConnection;

use super::check::{RecordError, check};
use super::records::{self, Collection, SELF_RKEY};
use crate::db::txn::{LockOrderError, OrderedTx, TxError};
use crate::error::XrpcError;
use crate::model::events::{Event, EventType, Written};
use crate::model::label_values::{SUSPEND, TAKEDOWN};
use crate::model::labeler::registry::Kind;
use crate::model::labeler::umbrae_gate;
use crate::model::labels::LabelError;
use crate::model::reasons::ReasonList;
use crate::model::subject::UmbraeKind;

/// Why an Umbrae record was not written. Nothing was.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// A database error.
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    /// The transaction does not hold the chain-tip lock.
    #[error(transparent)]
    Order(#[from] LockOrderError),
    /// The record fails Umbrae's rules.
    #[error(transparent)]
    Record(#[from] RecordError),
    /// The audience named is not one of the labeler's live audiences.
    #[error("the audience is not one of this labeler's")]
    UnknownAudience,
    /// A takedown value or event reached the store (refused before it).
    #[error("an Umbrae labeler writes no takedown")]
    TakedownValue,
    /// A label on an Umbrae repost whose reposted post cairn can't name: it
    /// holds no version of the repost, or its versions disagree.
    #[error("no version of the repost is held")]
    RepostNotHeld,
    /// A community labeler's or an Umbrae twin's policy fails its check
    /// ([`super::community::gate`]).
    #[error(transparent)]
    Policy(#[from] super::community::PolicyRefused),
    /// A label of an Umbrae twin on anything but an Umbrae post or repost
    /// (refused before it).
    #[error("an Umbrae twin labels Umbrae posts and reposts only")]
    TwinSubject,
}

impl From<TxError> for StoreError {
    fn from(e: TxError) -> Self {
        match e {
            TxError::Db(e) => Self::Db(e),
            TxError::Order(e) => Self::Order(e),
        }
    }
}

impl From<StoreError> for LabelError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Db(e) => Self::Tx(TxError::Db(e)),
            StoreError::Order(e) => Self::Tx(TxError::Order(e)),
            StoreError::UnknownAudience => Self::Refused(umbrae_gate::unknown_audience()),
            StoreError::TakedownValue => Self::Refused(umbrae_gate::cannot_take_down()),
            StoreError::RepostNotHeld => Self::Refused(super::refuse::repost_not_held()),
            StoreError::TwinSubject => Self::Refused(super::refuse::twin_umbrae_only()),
            StoreError::Policy(e) => {
                tracing::debug!(event = "umbrae_policy_refused", error = %e);
                Self::Refused(super::refuse::policy_refused())
            }
            StoreError::Record(e) => {
                // An Umbrae labeler's line is logged at DEBUG, never above.
                tracing::debug!(event = "umbrae_record_refused", error = %e);
                Self::Refused(XrpcError::internal())
            }
        }
    }
}

async fn next_seq(conn: &mut PgConnection) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT nextval('umbrae_record_seq')")
        .fetch_one(conn)
        .await
}

/// Check `value` and store it at `collection`/`rkey` of labeler
/// `labeler_id` with change cursor `seq`, replacing what was there.
#[allow(clippy::too_many_arguments)]
async fn put(
    conn: &mut PgConnection,
    labeler_id: i64,
    umbrae_id: &str,
    collection: Collection,
    rkey: &str,
    value: &Value,
    seq: i64,
    event_id: Option<i64>,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let checked = check(umbrae_id, collection, rkey, value)?;
    super::community::gate(&mut *conn, labeler_id).await??;
    sqlx::query(
        "INSERT INTO umbrae_record
             (labeler_id, collection, rkey, value, cid, event_id, seq, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (labeler_id, collection, rkey) DO UPDATE
         SET value = EXCLUDED.value, cid = EXCLUDED.cid, event_id = EXCLUDED.event_id,
             seq = EXCLUDED.seq, updated_at = EXCLUDED.updated_at",
    )
    .bind(labeler_id)
    .bind(collection.nsid())
    .bind(rkey)
    .bind(value)
    .bind(&checked.cid)
    .bind(event_id)
    .bind(seq)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Make the live record at `collection`/`rkey` a tombstone, with a new
/// change cursor. Whether there was one.
async fn tombstone(
    conn: &mut PgConnection,
    labeler_id: i64,
    collection: Collection,
    rkey: &str,
    now: DateTime<Utc>,
) -> Result<bool, StoreError> {
    super::community::gate(&mut *conn, labeler_id).await??;
    let n = sqlx::query(
        "UPDATE umbrae_record
         SET value = NULL, cid = NULL, event_id = NULL,
             seq = nextval('umbrae_record_seq'), updated_at = $4
         WHERE labeler_id = $1 AND collection = $2 AND rkey = $3 AND value IS NOT NULL",
    )
    .bind(labeler_id)
    .bind(collection.nsid())
    .bind(rkey)
    .bind(now)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// The live record at `collection`/`rkey` of labeler `labeler_id`, if any.
///
/// # Errors
///
/// A database error.
pub async fn live(
    conn: &mut PgConnection,
    labeler_id: i64,
    collection: Collection,
    rkey: &str,
) -> Result<Option<Value>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT value FROM umbrae_record
         WHERE labeler_id = $1 AND collection = $2 AND rkey = $3 AND value IS NOT NULL",
    )
    .bind(labeler_id)
    .bind(collection.nsid())
    .bind(rkey)
    .fetch_optional(conn)
    .await
}

/// Whether `rkey` names a live audience record of labeler `labeler_id`.
///
/// # Errors
///
/// A database error.
pub async fn audience_live(
    conn: &mut PgConnection,
    labeler_id: i64,
    rkey: &str,
) -> Result<bool, sqlx::Error> {
    Ok(live(conn, labeler_id, Collection::Audience, rkey)
        .await?
        .is_some())
}

/// One label record, with a new change cursor and the TID of its `cts`.
/// Returns its `seq`.
///
/// A label on an Umbrae repost is shown only to people who may see the
/// repost and the post it reposts, which the label doesn't carry: it is
/// written only while cairn holds a version of the repost naming that post
/// ([`super::posts::reposted_post`]), so no label goes out that nobody
/// could be shown. A negation always goes out.
async fn label(
    conn: &mut PgConnection,
    labeler_id: i64,
    l: &records::Label<'_>,
    event_id: Option<i64>,
) -> Result<i64, StoreError> {
    // An Umbrae twin labels Umbrae posts and reposts only: never an account
    // or a public record, whoever asks.
    if super::twin::of(&mut *conn, labeler_id).await?.is_some() && !super::twin::umbrae_only(l.uri)
    {
        return Err(StoreError::TwinSubject);
    }
    let homes = super::community::homes(&mut *conn, labeler_id).await?;
    if (l.val == TAKEDOWN || l.val == SUSPEND) && !takes_down(&homes, l) {
        // A takedown made while its community was listed can still be
        // reversed once it is not.
        let reverses = l.neg
            && l.val == TAKEDOWN
            && l.audience.is_none()
            && super::in_space::known(&mut *conn, labeler_id, l.uri, l.val).await?;
        if !reverses {
            return Err(StoreError::TakedownValue);
        }
    }
    if !l.neg
        && super::subject::umbrae_kind(l.uri) == Some(UmbraeKind::Repost)
        && super::posts::reposted_post(conn, l.uri).await?.is_none()
    {
        return Err(StoreError::RepostNotHeld);
    }
    let seq = next_seq(conn).await?;
    let rkey = records::tid(l.cts, seq);
    put(
        conn,
        labeler_id,
        l.src,
        Collection::Label,
        &rkey,
        &records::label(l),
        seq,
        event_id,
        l.cts,
    )
    .await?;
    // A community labeler's (or a twin's) label on a post of a community it
    // writes in also goes into the post's Umbrae, through the outbox.
    for c in &homes {
        super::in_space::note(
            conn, labeler_id, c, l.uri, l.val, l.neg, l.audience, l.cts, l.exp, &rkey,
        )
        .await?;
    }
    // Nor does a copy outlive its label in a community no longer listed.
    if l.neg || l.audience.is_some() {
        super::in_space::unwant(conn, labeler_id, l.uri, l.val, l.cts, &rkey).await?;
    }
    Ok(seq)
}

/// Whether the `!takedown` or `!suspend` label `l` may be written: only an
/// unrestricted `!takedown` on a post or repost in the Umbrae of a
/// community whose app names this labeler (a community labeler's own, or
/// one listed for a twin), which Umbrae counts as the community's
/// takedown. No other Umbrae label takes anything down.
fn takes_down(homes: &[super::community::Community], l: &records::Label<'_>) -> bool {
    l.val == TAKEDOWN
        && l.audience.is_none()
        && homes
            .iter()
            .any(|c| super::in_space::home(l.uri, c).is_some())
}

/// Check that `audience`, when given, is a live audience of the labeler.
async fn check_audience(
    conn: &mut PgConnection,
    labeler_id: i64,
    audience: Option<&str>,
) -> Result<(), StoreError> {
    match audience {
        Some(a) if !audience_live(conn, labeler_id, a).await? => Err(StoreError::UnknownAudience),
        _ => Ok(()),
    }
}

/// The labels of an Umbrae labeler's event just written by
/// [`crate::model::events::write_event`] in the same transaction: one
/// `tools.umbrae.label` record per created value and one negation per
/// negated value, each with `src` the labeler's Umbrae id `umbrae_id`, `uri`
/// the subject's label URI, no `cid`, `cts` the event's `created_at` (with
/// microseconds), `exp` from `durationInHours` on a created value, the
/// event's id, and `audience` when given (which must name a live audience of
/// the labeler, checked here under the chain-tip lock). Other event types
/// write no label; a takedown or its reversal never reaches here.
///
/// # Errors
///
/// The chain-tip lock is not held; an unknown audience; a record that fails
/// its check; a database error.
pub async fn emit_for_event(
    tx: &mut OrderedTx,
    umbrae_id: &str,
    ev: &Event,
    written: &Written,
    audience: Option<&str>,
) -> Result<(), StoreError> {
    let conn = tx.after_chain_tip()?;
    // A community labeler's takedown of one of its community's posts is its
    // `!takedown` label there, and its reversal that label's negation
    // ([`takes_down`] refuses every other one).
    let takedown = matches!(ev.kind, EventType::Takedown | EventType::ReverseTakedown);
    if takedown && (audience.is_some() || ev.timed_hours().is_some()) {
        return Err(StoreError::TakedownValue);
    }
    if ev.kind != EventType::Label && !takedown {
        return Ok(());
    }
    check_audience(conn, ev.labeler_id, audience).await?;
    // A message is no label subject; a conversation labels its DID.
    let Some(uri) = ev.subject.label_target() else {
        return Ok(());
    };
    let now = written.created_at;
    if takedown {
        let l = records::Label {
            src: umbrae_id,
            uri: &uri,
            val: TAKEDOWN,
            neg: ev.kind == EventType::ReverseTakedown,
            cts: now,
            exp: None,
            audience: None,
        };
        label(conn, ev.labeler_id, &l, Some(written.event_id)).await?;
        return Ok(());
    }
    let exp = ev
        .timed_hours()
        .map(|h| now + TimeDelta::hours(i64::from(h)));
    let base = records::Label {
        src: umbrae_id,
        uri: &uri,
        val: "",
        neg: false,
        cts: now,
        exp: None,
        audience,
    };
    for val in &ev.create_label_vals {
        let l = records::Label {
            val: val.as_str(),
            exp,
            ..base
        };
        label(conn, ev.labeler_id, &l, Some(written.event_id)).await?;
    }
    for val in &ev.negate_label_vals {
        let l = records::Label {
            val: val.as_str(),
            neg: true,
            ..base
        };
        label(conn, ev.labeler_id, &l, Some(written.event_id)).await?;
    }
    Ok(())
}

/// One labels-only label of the Umbrae labeler `labeler_id`: `val` on `uri`,
/// negating when `neg`, stamped `now`, with no event, no `cid` and no `exp`
/// (a manual expiry is the negation the expiry tick writes), restricted to
/// `audience` when given (a live audience of the labeler). The transaction
/// must hold the chain-tip lock. Returns the record's `seq`.
///
/// # Errors
///
/// As [`emit_for_event`].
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
) -> Result<i64, StoreError> {
    let conn = tx.after_chain_tip()?;
    check_audience(conn, labeler_id, audience).await?;
    let l = records::Label {
        src: umbrae_id,
        uri,
        val,
        neg,
        cts: now,
        exp: None,
        audience,
    };
    label(conn, labeler_id, &l, None).await
}

/// The first save's `createdAt` of `existing`, or `now`'s.
fn created_at(existing: Option<&Value>, now: DateTime<Utc>) -> String {
    existing
        .and_then(|v| v.get("createdAt"))
        .and_then(Value::as_str)
        .map_or_else(|| records::datetime(now), str::to_owned)
}

/// Replace the singleton `collection` with `build(createdAt)`, keeping the
/// first save's `createdAt`. A value equal to the stored one writes nothing.
async fn put_singleton(
    conn: &mut PgConnection,
    labeler_id: i64,
    umbrae_id: &str,
    collection: Collection,
    now: DateTime<Utc>,
    build: impl FnOnce(&str) -> Value,
) -> Result<bool, StoreError> {
    let existing = live(conn, labeler_id, collection, SELF_RKEY).await?;
    let value = build(&created_at(existing.as_ref(), now));
    if existing.as_ref() == Some(&value) {
        return Ok(false);
    }
    let seq = next_seq(conn).await?;
    put(
        conn, labeler_id, umbrae_id, collection, SELF_RKEY, &value, seq, None, now,
    )
    .await?;
    Ok(true)
}

/// Rebuild the policies and reasons records of the Umbrae labeler
/// `labeler_id` of kind `kind` from its active definitions and reasons as
/// this transaction sees them (after a definition or reason save, in the
/// save's transaction, under its chain-tip lock). A labels-only labeler's
/// reasons record is empty.
///
/// # Errors
///
/// The chain-tip lock is not held; a record that fails its check (a name
/// past Umbrae's bounds: the save is refused with the validator's message);
/// a database error.
pub async fn rebuild_lists(
    tx: &mut OrderedTx,
    labeler_id: i64,
    umbrae_id: &str,
    kind: Kind,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let conn = tx.after_chain_tip()?;
    // An Umbrae twin's lists are its parent's.
    let twin = super::twin::of(&mut *conn, labeler_id).await?;
    let source = twin.as_ref().map_or(labeler_id, |t| t.parent);
    let definitions = crate::model::labeler::store::definitions(&mut *conn, source).await?;
    let reasons = match kind {
        Kind::Moderation => crate::model::labeler::store::reasons(&mut *conn, source).await?,
        Kind::LabelsOnly => ReasonList {
            groups: Vec::new(),
            reasons: Vec::new(),
        },
    };
    let umbrae_only = twin.is_some();
    put_singleton(
        conn,
        labeler_id,
        umbrae_id,
        Collection::Policies,
        now,
        |c| records::policies(kind, umbrae_only, &reasons, &definitions, c),
    )
    .await?;
    put_singleton(conn, labeler_id, umbrae_id, Collection::Reasons, now, |c| {
        records::reasons(&reasons, c)
    })
    .await?;
    Ok(())
}

/// One profile image as the profile record refers to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredImage {
    /// Its blob CID (its `umbrae_image` key).
    pub cid: String,
    /// `image/png` or `image/jpeg`.
    pub mime: String,
    /// Its size in bytes.
    pub size: i64,
}

/// What the profile record holds, as cairn's screens show it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredProfile {
    /// `displayName`.
    pub display_name: Option<String>,
    /// `description`.
    pub description: Option<String>,
    /// `avatar`.
    pub avatar: Option<StoredImage>,
    /// `banner`.
    pub banner: Option<StoredImage>,
}

fn image_ref(i: Option<&StoredImage>) -> Option<records::Image<'_>> {
    i.map(|i| records::Image {
        cid: &i.cid,
        mime: &i.mime,
        size: i.size,
    })
}

fn image_of(v: Option<&Value>) -> Option<StoredImage> {
    let v = v?;
    Some(StoredImage {
        cid: v.pointer("/ref/$link")?.as_str()?.to_owned(),
        mime: v.get("mimeType")?.as_str()?.to_owned(),
        size: v.get("size")?.as_i64()?,
    })
}

/// The Umbrae labeler `labeler_id`'s profile, from its record (empty when it
/// has none).
///
/// # Errors
///
/// A database error.
pub async fn profile(
    conn: &mut PgConnection,
    labeler_id: i64,
) -> Result<StoredProfile, sqlx::Error> {
    let Some(v) = live(conn, labeler_id, Collection::Profile, SELF_RKEY).await? else {
        return Ok(StoredProfile::default());
    };
    let text = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    Ok(StoredProfile {
        display_name: text("displayName"),
        description: text("description"),
        avatar: image_of(v.get("avatar")),
        banner: image_of(v.get("banner")),
    })
}

/// One change to a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileEdit<'a> {
    /// The display name and description (empty clears).
    Text {
        /// The display name.
        display_name: Option<&'a str>,
        /// The description.
        description: Option<&'a str>,
    },
    /// An image (`banner` when `banner`, else `avatar`): its bytes and type,
    /// or `None` to remove it.
    Image {
        /// Which: the banner, else the avatar.
        banner: bool,
        /// The bytes and their type.
        image: Option<(&'a [u8], &'a str)>,
    },
}

/// Apply `edit` to the Umbrae labeler `labeler_id`'s profile record, in a
/// transaction holding the chain-tip lock. A new image is kept in
/// `umbrae_image` by its blob CID; an image no longer referred to is dropped.
///
/// # Errors
///
/// The chain-tip lock is not held; a record that fails its check; a
/// database error.
pub async fn save_profile(
    tx: &mut OrderedTx,
    labeler_id: i64,
    umbrae_id: &str,
    edit: ProfileEdit<'_>,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let conn = tx.after_chain_tip()?;
    let mut p = profile(conn, labeler_id).await?;
    match edit {
        ProfileEdit::Text {
            display_name,
            description,
        } => {
            p.display_name = display_name.map(str::to_owned);
            p.description = description.map(str::to_owned);
        }
        ProfileEdit::Image { banner, image } => {
            let stored = match image {
                None => None,
                Some((bytes, mime)) => {
                    let cid = crate::model::labeler::profile::blob_cid(bytes);
                    sqlx::query(
                        "INSERT INTO umbrae_image (labeler_id, cid, mime, bytes)
                         VALUES ($1, $2, $3, $4) ON CONFLICT (labeler_id, cid) DO NOTHING",
                    )
                    .bind(labeler_id)
                    .bind(&cid)
                    .bind(mime)
                    .bind(bytes)
                    .execute(&mut *conn)
                    .await?;
                    Some(StoredImage {
                        cid,
                        mime: mime.to_owned(),
                        size: i64::try_from(bytes.len()).unwrap_or(i64::MAX),
                    })
                }
            };
            if banner {
                p.banner = stored;
            } else {
                p.avatar = stored;
            }
        }
    }
    let fields = records::Profile {
        display_name: p.display_name.as_deref(),
        description: p.description.as_deref(),
        avatar: image_ref(p.avatar.as_ref()),
        banner: image_ref(p.banner.as_ref()),
    };
    put_singleton(conn, labeler_id, umbrae_id, Collection::Profile, now, |c| {
        records::profile(&fields, c)
    })
    .await?;
    let kept: Vec<&str> = [&p.avatar, &p.banner]
        .into_iter()
        .flatten()
        .map(|i| i.cid.as_str())
        .collect();
    sqlx::query("DELETE FROM umbrae_image WHERE labeler_id = $1 AND NOT (cid = ANY ($2))")
        .bind(labeler_id)
        .bind(&kept)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// The largest image an Umbrae profile record names (`umbrae_image`'s
/// bound).
const MAX_UMBRAE_IMAGE: usize = 1_000_000;

/// Rebuild the Umbrae twin `twin`'s profile record from its parent's public
/// profile, in a transaction holding the chain-tip lock: the parent's
/// display name (its labeler name when its profile has none), description,
/// avatar and banner. An image Umbrae's profile can't hold (not PNG or
/// JPEG, or past its size) is left out, and a field past Umbrae's bounds
/// too, so a parent's save is never refused for its twin. Images no longer
/// named are dropped. A profile that changes nothing writes nothing.
///
/// # Errors
///
/// The chain-tip lock is not held; the twin's policy fails its check; a
/// database error.
pub async fn sync_twin_profile(
    tx: &mut OrderedTx,
    twin: &super::twin::Twin,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    type Row = (
        Option<String>,
        Option<String>,
        Option<Vec<u8>>,
        Option<String>,
        Option<Vec<u8>>,
        Option<String>,
    );
    let conn = tx.after_chain_tip()?;
    let name: Option<String> = sqlx::query_scalar("SELECT display_name FROM labeler WHERE id = $1")
        .bind(twin.parent)
        .fetch_optional(&mut *conn)
        .await?;
    let row: Option<Row> = sqlx::query_as(
        "SELECT p.display_name, p.description, p.avatar, p.avatar_mime, p.banner, p.banner_mime
         FROM labeler_profile p JOIN labeler_identity i ON i.id = p.identity_id
         WHERE i.labeler_id = $1 AND i.side = 'public'",
    )
    .bind(twin.parent)
    .fetch_optional(&mut *conn)
    .await?;
    let (display, description, avatar, avatar_mime, banner, banner_mime) =
        row.unwrap_or((None, None, None, None, None, None));
    use crate::model::labeler::profile::{MAX_DESCRIPTION, MAX_DISPLAY_NAME, checked};
    let display = display
        .or(name)
        .and_then(|d| checked("display name", &d, MAX_DISPLAY_NAME).ok().flatten());
    let description =
        description.and_then(|d| checked("description", &d, MAX_DESCRIPTION).ok().flatten());
    let mut kept: Vec<String> = Vec::new();
    let mut images: [Option<StoredImage>; 2] = [None, None];
    for (slot, (bytes, mime)) in images
        .iter_mut()
        .zip([(avatar, avatar_mime), (banner, banner_mime)])
    {
        let (Some(bytes), Some(mime)) = (bytes, mime) else {
            continue;
        };
        if bytes.len() > MAX_UMBRAE_IMAGE || !matches!(mime.as_str(), "image/png" | "image/jpeg") {
            continue;
        }
        let cid = crate::model::labeler::profile::blob_cid(&bytes);
        sqlx::query(
            "INSERT INTO umbrae_image (labeler_id, cid, mime, bytes)
             VALUES ($1, $2, $3, $4) ON CONFLICT (labeler_id, cid) DO NOTHING",
        )
        .bind(twin.id)
        .bind(&cid)
        .bind(&mime)
        .bind(&bytes)
        .execute(&mut *conn)
        .await?;
        kept.push(cid.clone());
        *slot = Some(StoredImage {
            cid,
            mime,
            size: i64::try_from(bytes.len()).unwrap_or(i64::MAX),
        });
    }
    let [avatar, banner] = images;
    let fields = records::Profile {
        display_name: display.as_deref(),
        description: description.as_deref(),
        avatar: image_ref(avatar.as_ref()),
        banner: image_ref(banner.as_ref()),
    };
    put_singleton(conn, twin.id, &twin.did, Collection::Profile, now, |c| {
        records::profile(&fields, c)
    })
    .await?;
    sqlx::query("DELETE FROM umbrae_image WHERE labeler_id = $1 AND NOT (cid = ANY ($2))")
        .bind(twin.id)
        .bind(&kept)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// A profile image's bytes and type, by its CID.
///
/// # Errors
///
/// A database error.
pub async fn image(
    conn: &mut PgConnection,
    labeler_id: i64,
    cid: &str,
) -> Result<Option<(Vec<u8>, String)>, sqlx::Error> {
    sqlx::query_as("SELECT bytes, mime FROM umbrae_image WHERE labeler_id = $1 AND cid = $2")
        .bind(labeler_id)
        .bind(cid)
        .fetch_optional(conn)
        .await
}

/// One live audience.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Audience {
    /// Its rkey (a TID): its id, which a label's `audience` names.
    pub rkey: String,
    /// Its name, if it has one.
    pub name: Option<String>,
    /// Its members' DIDs.
    pub members: Vec<String>,
}

/// The Umbrae labeler `labeler_id`'s live audiences, oldest first.
///
/// # Errors
///
/// A database error.
pub async fn audiences(
    conn: &mut PgConnection,
    labeler_id: i64,
) -> Result<Vec<Audience>, sqlx::Error> {
    let rows: Vec<(String, Value)> = sqlx::query_as(
        "SELECT rkey, value FROM umbrae_record
         WHERE labeler_id = $1 AND collection = $2 AND value IS NOT NULL
         ORDER BY rkey",
    )
    .bind(labeler_id)
    .bind(Collection::Audience.nsid())
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(rkey, v)| Audience {
            rkey,
            name: v.get("name").and_then(Value::as_str).map(str::to_owned),
            members: v
                .get("members")
                .and_then(Value::as_array)
                .map(|m| {
                    m.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
        })
        .collect())
}

/// Save an audience of the Umbrae labeler `labeler_id`: a new one when
/// `rkey` is `None` (its rkey the TID of `now` with this write's `seq`, its
/// `createdAt` now), else the live audience `rkey`, keeping its `createdAt`.
/// The transaction must hold the chain-tip lock. Returns its rkey.
///
/// # Errors
///
/// [`StoreError::UnknownAudience`] for an `rkey` that is not live; a record
/// that fails its check (a name or member list past the lexicon's bounds);
/// a database error.
pub async fn save_audience(
    tx: &mut OrderedTx,
    labeler_id: i64,
    umbrae_id: &str,
    rkey: Option<&str>,
    name: Option<&str>,
    members: &BTreeSet<String>,
    now: DateTime<Utc>,
) -> Result<String, StoreError> {
    let conn = tx.after_chain_tip()?;
    let seq = next_seq(conn).await?;
    let (rkey, created) = match rkey {
        None => (records::tid(now, seq), records::datetime(now)),
        Some(r) => {
            let Some(existing) = live(conn, labeler_id, Collection::Audience, r).await? else {
                return Err(StoreError::UnknownAudience);
            };
            (r.to_owned(), created_at(Some(&existing), now))
        }
    };
    let value = records::audience(name, members, &created);
    put(
        conn,
        labeler_id,
        umbrae_id,
        Collection::Audience,
        &rkey,
        &value,
        seq,
        None,
        now,
    )
    .await?;
    Ok(rkey)
}

/// Delete the live audience `rkey` of labeler `labeler_id`: its record
/// becomes a tombstone, and its labels show to nobody until they are
/// labeled again. The transaction must hold the chain-tip lock.
///
/// # Errors
///
/// [`StoreError::UnknownAudience`] for an `rkey` that is not live; a
/// database error.
pub async fn delete_audience(
    tx: &mut OrderedTx,
    labeler_id: i64,
    rkey: &str,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let conn = tx.after_chain_tip()?;
    if tombstone(conn, labeler_id, Collection::Audience, rkey, now).await? {
        Ok(())
    } else {
        Err(StoreError::UnknownAudience)
    }
}

/// The `service_state` key of the one-time issue of the old-form labels in
/// force ([`reissue_legacy_labels`]): null until it is done.
pub const REISSUE_KEY: &str = "umbrae_label_reissue";

/// Issue again, in the `at:space/` form, every Umbrae label cairn wrote on
/// the old spelling of an Umbrae URI that is still in force, once: Umbrae's
/// rules no longer read the old form, so prism drops those labels. Each
/// gets a new record with the same `val`, `exp`, `audience` and event, its
/// subject's new form, and `cts` now. The old records are kept and never
/// read again ([`super::labels::stored`]); none is negated.
///
/// In force by Umbrae's current-label rule over the old records alone: per
/// `(labeler, subject, val)` the latest by `cts` then rkey, not a negation,
/// not expired. A label whose audience is gone, or a repost's whose post
/// cairn no longer holds, shows to nobody and is not issued again. Done
/// under the chain-tip lock, with [`REISSUE_KEY`] set in the same
/// transaction, so a second start (or a second instance) issues nothing.
/// Returns how many labels were issued.
///
/// # Errors
///
/// A database error, or the chain-tip lock's.
pub async fn reissue_legacy_labels(pool: &sqlx::PgPool) -> Result<u64, StoreError> {
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_chain_tip().await?;
    let now = tx.db_now().await?;
    let state: Option<Value> = sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
        .bind(REISSUE_KEY)
        .fetch_optional(&mut *tx.after_chain_tip()?)
        .await?;
    if state.is_none_or(|v| !v.is_null()) {
        tx.rollback().await?;
        return Ok(0);
    }
    let conn = tx.after_chain_tip()?;
    let rows: Vec<(i64, String, Value, Option<i64>)> = sqlx::query_as(&format!(
        "SELECT DISTINCT ON (labeler_id, subject, value ->> 'val')
                labeler_id, subject, value, event_id
         FROM umbrae_record
         WHERE collection = $1 AND value IS NOT NULL AND {}
         ORDER BY labeler_id, subject, value ->> 'val', value ->> 'cts' DESC, rkey DESC",
        crate::model::subject::umbrae_uri::legacy_sql("subject")
    ))
    .bind(Collection::Label.nsid())
    .fetch_all(&mut *conn)
    .await?;
    let mut issued = 0u64;
    for (labeler_id, subject, value, event_id) in rows {
        fn field<'v>(v: &'v Value, k: &str) -> Option<&'v str> {
            v.get(k).and_then(Value::as_str)
        }
        let text = |k: &str| field(&value, k);
        if value.get("neg").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let exp = match text("exp") {
            None => None,
            Some(e) => match DateTime::parse_from_rfc3339(e) {
                Ok(e) if e.with_timezone(&Utc) > now => Some(e.with_timezone(&Utc)),
                _ => continue,
            },
        };
        let (Some(src), Some(val), Some(uri)) = (
            text("src"),
            text("val"),
            crate::model::subject::umbrae_uri::upgrade_legacy(&subject),
        ) else {
            continue;
        };
        let audience = text("audience");
        if let Some(a) = audience
            && !audience_live(conn, labeler_id, a).await?
        {
            continue;
        }
        let l = records::Label {
            src,
            uri: &uri,
            val,
            neg: false,
            cts: now,
            exp,
            audience,
        };
        match label(conn, labeler_id, &l, event_id).await {
            Ok(_) => issued += 1,
            Err(StoreError::Db(e)) => return Err(StoreError::Db(e)),
            Err(StoreError::Order(e)) => return Err(StoreError::Order(e)),
            // Shown to nobody now, or refused by Umbrae's rules: not issued.
            Err(e) => {
                tracing::debug!(event = "umbrae_label_not_reissued", labeler_id, error = %e);
            }
        }
    }
    sqlx::query(
        "UPDATE service_state SET value = jsonb_build_object('issued', $2::bigint), updated_at = $3
         WHERE key = $1",
    )
    .bind(REISSUE_KEY)
    .bind(i64::try_from(issued).unwrap_or(i64::MAX))
    .bind(now)
    .execute(&mut *tx.after_chain_tip()?)
    .await?;
    tx.commit().await?;
    Ok(issued)
}

/// The values of the Umbrae labeler `labeler_id` in force on `uri` now, by
/// Umbrae's current-label rule (the action panel's negation choices).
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
    let rows = super::labels::stored(conn, labeler_id, umbrae_id, Some(uri)).await?;
    let mut vals: Vec<String> = super::labels::current(&rows, Utc::now().timestamp_millis())
        .into_iter()
        .map(|l| l.val.clone())
        .collect();
    vals.sort();
    vals.dedup();
    Ok(vals)
}
