//! The compat read surface's shared parts: the one redaction
//! step every `tools.ozone.*` answer that carries a record value goes
//! through, and the Ozone views built from stored rows.
//!
//! **Redaction (the privacy invariant).** [`compat_value`] is the only way
//! a stored record value reaches a compat answer. For a kryphocron-tier
//! collection (`Tier::from_nsid` says `Kryphocron`), and for any value that
//! carries `encodedContent` whatever its collection, it removes the gated
//! fields (`text`, `facets`, `embed`, `encodedContent`) and puts one
//! `tools.cairn.moderation.defs#redacted` object, naming the removed
//! fields, under the key [`REDACTED_KEY`]. Clear fields stay.
//!
//! **No media.** `blobs`, `blobCids` (record views) and `subjectBlobs` are
//! always `[]`: the stock UI loads listed blobs from a CDN, outside cairn's
//! media gate.
//!
//! **Read only.** Nothing here writes a row or calls a record source; a
//! record view is built from stored versions alone.

#![deny(clippy::wildcard_enum_match_arm)]

use chrono::{DateTime, SecondsFormat, Utc};
use kryphocron_lexicons::Tier;
use proto_blue::syntax::Nsid;
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::model::opened::{self, Reader};
use crate::model::record::{ENCODED_CONTENT, decode_block, value_to_json};
use crate::model::snapshot::{StoredVersion, current_version};
use crate::model::subject::{StatusKey, Subject, SubjectKind, SubjectType};

/// The fields removed from a kryphocron-tier value.
pub const GATED_FIELDS: [&str; 4] = ["text", "facets", "embed", ENCODED_CONTENT];

/// The marker's lexicon type.
pub const REDACTED_TYPE: &str = "tools.cairn.moderation.defs#redacted";

/// The key the marker sits under in a redacted value.
pub const REDACTED_KEY: &str = "cairnRedacted";

/// The `$type` prefix of Ozone's moderation defs.
pub const DEFS: &str = "tools.ozone.moderation.defs";

/// The handle Ozone answers when none is known.
pub const INVALID_HANDLE: &str = "handle.invalid";

/// Whether `collection` is a kryphocron-tier collection.
pub fn is_kryphocron_collection(collection: &str) -> bool {
    Nsid::new(collection)
        .ok()
        .is_some_and(|n| matches!(Tier::from_nsid(&n), Ok(Tier::Private)))
}

/// The one serializer step: `value` (a record of `collection`) as a compat
/// answer may carry it.
pub fn compat_value(collection: &str, mut value: Value) -> Value {
    let kryphocron = is_kryphocron_collection(collection) || value.get(ENCODED_CONTENT).is_some();
    if !kryphocron {
        return value;
    }
    let Some(map) = value.as_object_mut() else {
        return Value::Object(serde_json::Map::new());
    };
    let removed: Vec<&str> = GATED_FIELDS
        .iter()
        .copied()
        .filter(|f| map.remove(*f).is_some())
        .collect();
    map.insert(
        REDACTED_KEY.to_owned(),
        json!({"$type": REDACTED_TYPE, "fields": removed}),
    );
    value
}

/// A time as Ozone writes it (RFC 3339, milliseconds, `Z`).
pub fn time(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// One read of the database clock: a request's "now" (one-clock rule).
///
/// # Errors
///
/// A database error.
pub async fn db_now(pool: &PgPool) -> Result<DateTime<Utc>, sqlx::Error> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await
}

/// `at://<did>/<collection>/<rkey>` split into its parts.
pub fn split_uri(uri: &str) -> Option<(&str, &str, &str)> {
    let rest = uri.strip_prefix("at://")?;
    let mut parts = rest.splitn(3, '/');
    let did = parts.next().filter(|d| d.starts_with("did:"))?;
    let collection = parts.next().filter(|c| !c.is_empty())?;
    let rkey = parts.next().filter(|r| !r.is_empty() && !r.contains('/'))?;
    Some((did, collection, rkey))
}

/// A subject as the lexicon's union carries it: `repoRef` for an account,
/// `strongRef` for a record (with `cid`, `''` when unknown),
/// `chat.bsky.convo.defs#messageRef` and `#convoRef` for chat subjects.
pub fn subject_lex(subject: &Subject, cid: Option<&str>) -> Value {
    match subject.kind() {
        // No `tools.ozone.*` answer carries an Umbrae post's URI: such a
        // subject, should one ever reach a wire view, shows as its author's
        // account.
        SubjectKind::Account | SubjectKind::Umbrae(_) => {
            json!({"$type": "com.atproto.admin.defs#repoRef", "did": subject.did()})
        }
        SubjectKind::Record(r) => json!({
            "$type": "com.atproto.repo.strongRef",
            "uri": format!("at://{}/{}", subject.did(), r.path()),
            "cid": cid.unwrap_or_default(),
        }),
        SubjectKind::Message {
            convo_id,
            message_id,
        } => json!({
            "$type": "chat.bsky.convo.defs#messageRef",
            "did": subject.did(),
            "convoId": convo_id,
            "messageId": message_id,
        }),
        SubjectKind::Convo { convo_id } => json!({
            "$type": "chat.bsky.convo.defs#convoRef",
            "did": subject.did(),
            "convoId": convo_id,
        }),
    }
}

/// A status row's subject reference, by the kind of its key.
pub fn subject_ref(key: &StatusKey, cid: Option<&str>) -> Value {
    subject_lex(&key.to_subject(), cid)
}

/// The review-state token for a stored state.
pub fn review_token(state: &str) -> String {
    let name = match state {
        "open" => "reviewOpen",
        "escalated" => "reviewEscalated",
        "closed" => "reviewClosed",
        _ => "reviewNone",
    };
    format!("{DEFS}#{name}")
}

/// The stored state for a review-state token.
pub fn review_state_of(token: &str) -> Option<&'static str> {
    match token.strip_prefix(DEFS)?.strip_prefix('#')? {
        "reviewOpen" => Some("open"),
        "reviewEscalated" => Some("escalated"),
        "reviewClosed" => Some("closed"),
        "reviewNone" => Some("none"),
        _ => None,
    }
}

/// A status row with the subject's stored handle.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct StatusRow {
    /// The row id.
    pub id: i64,
    /// The first event's CID.
    pub record_cid: Option<String>,
    /// The subject's blob CIDs.
    pub blob_cids: Vec<String>,
    /// `none`, `open`, `escalated` or `closed`.
    pub review_state: String,
    /// The sticky comment.
    pub comment: Option<String>,
    /// The mute's end.
    pub mute_until: Option<DateTime<Utc>>,
    /// The suspension's end.
    pub suspend_until: Option<DateTime<Utc>>,
    /// The last reviewer.
    pub last_reviewed_by: Option<String>,
    /// The last review.
    pub last_reviewed_at: Option<DateTime<Utc>>,
    /// The last report.
    pub last_reported_at: Option<DateTime<Utc>>,
    /// The last appeal.
    pub last_appealed_at: Option<DateTime<Utc>>,
    /// Taken down.
    pub takendown: bool,
    /// Null never, true pending, false answered.
    pub appealed: Option<bool>,
    /// Tags.
    pub tags: Vec<String>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
    /// The handle kept with the subject's snapshots.
    pub handle: Option<String>,
    /// A reporter mute's end.
    pub mute_reporting_until: Option<DateTime<Utc>>,
    /// The subject priority score.
    pub priority_score: i32,
    /// The DID's `account_strike` active count, when it has a row.
    pub active_strike_count: Option<i64>,
    /// Its total count.
    pub total_strike_count: Option<i64>,
    /// Its first strike.
    pub first_strike_at: Option<DateTime<Utc>>,
    /// Its last strike.
    pub last_strike_at: Option<DateTime<Utc>>,
    /// The age-assurance state.
    pub age_assurance_state: String,
    /// Who set it.
    pub age_assurance_updated_by: Option<String>,
    /// The hosting status the subject's hosting events fold to, `unknown`
    /// before any.
    pub hosting_status: String,
    /// The last hosting change.
    pub hosting_updated_at: Option<DateTime<Utc>>,
    /// When its host deleted it.
    pub hosting_deleted_at: Option<DateTime<Utc>>,
    /// When its host deactivated it.
    pub hosting_deactivated_at: Option<DateTime<Utc>>,
    /// When it was last reactivated.
    pub hosting_reactivated_at: Option<DateTime<Utc>>,
    /// The status key.
    #[sqlx(flatten)]
    pub key: crate::model::subject::StatusKey,
}

/// The [`StatusRow`] columns, over [`STATUS_FROM`].
pub const STATUS_COLUMNS: &str = "s.id, s.did, s.record_path, s.record_cid, s.blob_cids, \
     s.review_state, s.comment, s.mute_until, s.suspend_until, s.last_reviewed_by, \
     s.last_reviewed_at, s.last_reported_at, s.last_appealed_at, s.takendown, s.appealed, \
     s.tags, s.created_at, s.updated_at, d.handle, s.mute_reporting_until, s.priority_score, \
     ast.active_strike_count, ast.total_strike_count, ast.first_strike_at, ast.last_strike_at, \
     s.age_assurance_state, s.age_assurance_updated_by, s.hosting_status, \
     s.hosting_updated_at, s.hosting_deleted_at, s.hosting_deactivated_at, \
     s.hosting_reactivated_at, s.convo_id";

/// The status table with the stored handle and the DID's strike totals
/// (joined on DID only, on record and account rows alike, as Ozone), the
/// totals of the status row's own labeler. Callers filter
/// `s.labeler_id`.
pub const STATUS_FROM: &str = "moderation_subject_status s \
     LEFT JOIN stored_did_document d ON d.did = s.did \
     LEFT JOIN account_strike ast ON ast.did = s.did AND ast.labeler_id = s.labeler_id";

/// `subjectStatusView`, for a reader who may (`open`) or may not read its
/// subject ([`opened::may_read`]): a closed post's `subjectBlobCids` is empty,
/// as a takedown's list is read from the post cairn holds.
pub fn status_view(r: &StatusRow, open: bool) -> Value {
    // Ozone's rule: a status whose path is empty (an account or a
    // conversation) hosts as an account, every other as a record. Only an
    // account's hosting has deactivation times.
    let (def, deactivated, reactivated) = match r.key.kind() {
        SubjectType::Account | SubjectType::Convo => (
            "accountHosting",
            r.hosting_deactivated_at,
            r.hosting_reactivated_at,
        ),
        SubjectType::Record | SubjectType::Message => ("recordHosting", None, None),
    };
    let mut hosting = json!({"$type": format!("{DEFS}#{def}"), "status": r.hosting_status});
    for (k, t) in [
        ("updatedAt", r.hosting_updated_at),
        ("deletedAt", r.hosting_deleted_at),
        ("deactivatedAt", deactivated),
        ("reactivatedAt", reactivated),
    ] {
        if let Some(t) = t {
            hosting[k] = time(t).into();
        }
    }
    let mut v = json!({
        "id": r.id,
        "subject": subject_ref(&r.key, r.record_cid.as_deref()),
        "hosting": hosting,
        "subjectBlobCids": if open { r.blob_cids.as_slice() } else { &[] },
        "subjectRepoHandle": r.handle.as_deref().unwrap_or(INVALID_HANDLE),
        "createdAt": time(r.created_at),
        "updatedAt": time(r.updated_at),
        "reviewState": review_token(&r.review_state),
        "takendown": r.takendown,
        "tags": r.tags,
    });
    let mut opt = |k: &str, val: Option<Value>| {
        if let Some(val) = val {
            v[k] = val;
        }
    };
    opt("comment", r.comment.clone().map(Value::String));
    opt("muteUntil", r.mute_until.map(|t| time(t).into()));
    opt("suspendUntil", r.suspend_until.map(|t| time(t).into()));
    opt(
        "lastReviewedBy",
        r.last_reviewed_by.clone().map(Value::String),
    );
    opt("lastReviewedAt", r.last_reviewed_at.map(|t| time(t).into()));
    opt("lastReportedAt", r.last_reported_at.map(|t| time(t).into()));
    opt("lastAppealedAt", r.last_appealed_at.map(|t| time(t).into()));
    opt("appealed", r.appealed.map(Value::Bool));
    // Priority, reporter mute and strikes.
    v["priorityScore"] = r.priority_score.into();
    if let Some(t) = r.mute_reporting_until {
        v["muteReportingUntil"] = time(t).into();
    }
    if let (Some(active), Some(total)) = (r.active_strike_count, r.total_strike_count) {
        let mut s = json!({"activeStrikeCount": active, "totalStrikeCount": total});
        if let Some(t) = r.first_strike_at {
            s["firstStrikeAt"] = time(t).into();
        }
        if let Some(t) = r.last_strike_at {
            s["lastStrikeAt"] = time(t).into();
        }
        v["accountStrike"] = s;
    }
    // As `formatSubjectStatus`: the state always (the column's default is
    // `unknown`), the setter when set.
    v["ageAssuranceState"] = r.age_assurance_state.clone().into();
    if let Some(by) = &r.age_assurance_updated_by {
        v["ageAssuranceUpdatedBy"] = by.clone().into();
    }
    v
}

/// [`status_view`] of each of `rows`, for `reader`.
///
/// # Errors
///
/// A database error.
pub async fn status_views(
    pool: &PgPool,
    reader: Reader<'_>,
    rows: &[StatusRow],
) -> Result<Vec<Value>, sqlx::Error> {
    let subjects: Vec<Subject> = rows.iter().map(|r| r.key.to_subject()).collect();
    let mut c = pool.acquire().await?;
    let open = opened::may_read_subjects(&mut c, reader, &subjects).await?;
    Ok(rows
        .iter()
        .zip(&subjects)
        .map(|(r, s)| status_view(r, open.has_subject(s)))
        .collect())
}

/// Labeler `labeler_id`'s status row of `key`, if any (each labeler's own
/// case space).
///
/// # Errors
///
/// A database error.
pub async fn status_row(
    pool: &PgPool,
    labeler_id: i64,
    key: &StatusKey,
) -> Result<Option<StatusRow>, sqlx::Error> {
    let p = key.pred("s");
    p.bind(
        sqlx::query_as(&format!(
            "SELECT {STATUS_COLUMNS} FROM {STATUS_FROM}
             WHERE s.labeler_id = $1 AND {}",
            p.render(2)
        ))
        .bind(labeler_id),
    )
    .fetch_optional(pool)
    .await
}

/// The `moderation` of an account, or of a record the reader may read.
fn moderation(status: Option<&StatusRow>) -> Value {
    match status {
        Some(s) => json!({"subjectStatus": status_view(s, true)}),
        None => json!({}),
    }
}

/// The identity cairn keeps for `did`, whoever's work stored it: its stored
/// handle and when it was resolved. `None` when cairn keeps no DID document
/// for it. Only cairn's own UI reads it this way; the PDS-proxied methods
/// read [`stored_identity`].
///
/// # Errors
///
/// A database error.
pub async fn stored_identity_any(
    pool: &PgPool,
    did: &str,
) -> Result<Option<(Option<String>, DateTime<Utc>)>, sqlx::Error> {
    sqlx::query_as("SELECT handle, resolved_at FROM stored_did_document WHERE did = $1")
        .bind(did)
        .fetch_optional(pool)
        .await
}

/// The identity cairn keeps for `did`, as labeler `labeler_id`'s origin
/// answers it: only once that labeler has acted on the account (an event
/// whose subject is the DID or one of its records, or the case its events
/// opened) or the account has acted with it (an event it created there,
/// such as its report), with the time no earlier than the first of them. So an
/// identity another labeler's work stored (an Umbrae labeler's included)
/// changes no answer on this origin.
///
/// # Errors
///
/// A database error.
pub async fn stored_identity(
    pool: &PgPool,
    labeler_id: i64,
    did: &str,
) -> Result<Option<(Option<String>, DateTime<Utc>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.handle, greatest(d.resolved_at, f.first) FROM stored_did_document d
         CROSS JOIN LATERAL (SELECT least(
             (SELECT min(e.created_at) FROM moderation_event e
              WHERE e.labeler_id = $2 AND e.subject_did = d.did),
             (SELECT min(e.created_at) FROM moderation_event e
              WHERE e.labeler_id = $2 AND e.created_by = d.did),
             (SELECT min(s.created_at) FROM moderation_subject_status s
              WHERE s.labeler_id = $2 AND s.did = d.did)) AS first) f
         WHERE d.did = $1 AND f.first IS NOT NULL",
    )
    .bind(did)
    .bind(labeler_id)
    .fetch_optional(pool)
    .await
}

/// When labeler `labeler_id` first acted on the record `uri` or on its
/// account `did` (an event on either, or the case its events opened), if
/// it has.
async fn first_act_on_record(
    pool: &PgPool,
    labeler_id: i64,
    did: &str,
    uri: &str,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    use crate::model::subject::{Subject, sql};
    let account_events = sql::account_event_sql("e");
    let account_status = sql::account_status_sql("s");
    let Ok(record) = Subject::parse_stored(uri) else {
        return sqlx::query_scalar(&format!(
            "SELECT least(
                 (SELECT min(e.created_at) FROM moderation_event e
                  WHERE e.labeler_id = $1 AND e.subject_did = $2 AND {account_events}),
                 (SELECT min(s.created_at) FROM moderation_subject_status s
                  WHERE s.labeler_id = $1 AND s.did = $2 AND {account_status}))"
        ))
        .bind(labeler_id)
        .bind(did)
        .fetch_one(pool)
        .await;
    };
    let events = record.event_key();
    let ev = events.pred("e");
    let status = record.status_key();
    let st = status.pred("s");
    let ev_at = 3;
    let st_at = ev_at + ev.params();
    st.bind(
        ev.bind(
            sqlx::query_scalar(&format!(
                "SELECT least(
                     (SELECT min(e.created_at) FROM moderation_event e
                      WHERE e.labeler_id = $1 AND e.subject_did = $2 AND {account_events}),
                     (SELECT min(s.created_at) FROM moderation_subject_status s
                      WHERE s.labeler_id = $1 AND s.did = $2 AND {account_status}),
                     (SELECT min(e.created_at) FROM moderation_event e
                      WHERE e.labeler_id = $1 AND {}),
                     (SELECT min(s.created_at) FROM moderation_subject_status s
                      WHERE s.labeler_id = $1 AND {}))",
                ev.render(ev_at),
                st.render(st_at)
            ))
            .bind(labeler_id)
            .bind(did),
        ),
    )
    .fetch_one(pool)
    .await
}

/// The `labels` of a moderation view: the current labels on the subject `uri` of the
/// origin's moderation labeler, from its public identity and its twin (the
/// latest row per `(src, cid, val)` that is not negated and not expired, on
/// the database clock), each presented with `src` = its public DID (the
/// stock UI's `config.did`) and without `sig`; `uri`, `cid`, `val`, `cts`
/// and `exp` as stored. Other labelers' labels are not listed. Callers pass
/// the team role check first.
///
/// # Errors
///
/// A database error.
pub async fn subject_labels(
    pool: &PgPool,
    origin: &super::Origin,
    uri: &str,
) -> Result<Vec<Value>, sqlx::Error> {
    let srcs = origin.srcs();
    let service_did = origin.did.as_str();
    let p = crate::model::labels::keys::uri_sql("", uri);
    let rows: Vec<(String, String, String, Option<String>)> = p
        .bind(
            sqlx::query_as(&format!(
                "SELECT cid, val, cts, exp FROM (
                     SELECT DISTINCT ON (src, cid, val) cid, val, neg, cts, exp, id
                     FROM label
                     WHERE src = ANY($1) AND {}
                     ORDER BY src, cid, val, id DESC
                 ) latest
                 WHERE NOT neg AND (exp IS NULL OR {} > clock_timestamp())
                 ORDER BY id",
                p.render(2),
                crate::model::labels::store::exp_time_sql("exp")
            ))
            .bind(&srcs),
        )
        .fetch_all(pool)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(cid, val, cts, exp)| {
            crate::model::labels::label_json(&crate::model::labels::Label {
                ver: 1,
                src: service_did.to_owned(),
                uri: uri.to_owned(),
                cid: (!cid.is_empty()).then_some(cid),
                val,
                neg: false,
                cts,
                exp,
                sig: None,
            })
        })
        .collect())
}

/// `repoView` for `did` with `handle` and `indexed_at`, from stored rows; its
/// `moderation` is labeler `labeler_id`'s status.
///
/// # Errors
///
/// A database error.
pub async fn repo_view(
    pool: &PgPool,
    labeler_id: i64,
    did: &str,
    handle: Option<&str>,
    indexed_at: DateTime<Utc>,
) -> Result<Value, sqlx::Error> {
    let status = status_row(pool, labeler_id, &StatusKey::new(did, "", "")).await?;
    Ok(json!({
        "did": did,
        "handle": handle.unwrap_or(INVALID_HANDLE),
        "relatedRecords": [],
        "indexedAt": time(indexed_at),
        "moderation": moderation(status.as_ref()),
    }))
}

/// The stored version of `uri` a read answers with: `cid` if given (and
/// held), else the URI's current version.
///
/// # Errors
///
/// A database error.
pub async fn stored_version(
    pool: &PgPool,
    uri: &str,
    cid: Option<&str>,
) -> Result<Option<StoredVersion>, sqlx::Error> {
    match cid {
        Some(cid) => {
            type Row = (String, String, String, bool, DateTime<Utc>, Vec<u8>);
            let row: Option<Row> = sqlx::query_as(
                "SELECT cid, source, provenance, e5_fallback, observed_at, value_cbor
                 FROM subject_snapshot WHERE uri = $1 AND cid = $2",
            )
            .bind(uri)
            .bind(cid)
            .fetch_optional(pool)
            .await?;
            Ok(row.map(|r| StoredVersion {
                cid: r.0,
                source: r.1,
                provenance: r.2,
                e5_fallback: r.3,
                observed_at: r.4,
                value_cbor: r.5,
            }))
        }
        None => {
            let mut conn = pool.acquire().await?;
            current_version(&mut conn, uri).await
        }
    }
}

/// Whether a record view is the detail form (`recordViewDetail`, with
/// `blobs`) or the plain one (`recordView`, with `blobCids`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordForm {
    /// `recordViewDetail`.
    Detail,
    /// `recordView`.
    Plain,
}

/// Whether `reader` may read the record `uri` ([`opened::may_read_among`]).
///
/// # Errors
///
/// A database error.
pub async fn may_read(pool: &PgPool, reader: Reader<'_>, uri: &str) -> Result<bool, sqlx::Error> {
    if !opened::is_guarded(uri) {
        return Ok(true);
    }
    let mut c = pool.acquire().await?;
    Ok(opened::may_read_among(&mut c, reader, &[uri])
        .await?
        .has(uri))
}

/// The record view of `uri` (at `cid`, else its current version) from
/// stored rows, value redacted; its `moderation` (and its repo's) is labeler
/// `labeler_id`'s status. `None` when no such version is stored, and alike
/// for a post `reader` may not read ([`opened::may_read_among`]).
///
/// # Errors
///
/// A database error; a stored block that no longer decodes is an error too.
pub async fn record_view(
    pool: &PgPool,
    reader: Reader<'_>,
    labeler_id: i64,
    uri: &str,
    cid: Option<&str>,
    form: RecordForm,
) -> Result<Option<Value>, crate::error::Error> {
    let Some((did, collection, rkey)) = split_uri(uri) else {
        return Ok(None);
    };
    if !may_read(pool, reader, uri).await? {
        return Ok(None);
    }
    // A stored version is this origin's to answer only once its labeler has
    // acted on the record or its account, and then as of that first act:
    // another labeler's work (an Umbrae labeler's included) stored it.
    let Some(first) = first_act_on_record(pool, labeler_id, did, uri).await? else {
        return Ok(None);
    };
    let Some(mut version) = stored_version(pool, uri, cid).await? else {
        return Ok(None);
    };
    version.observed_at = version.observed_at.max(first);
    let value = decode_block(&version.value_cbor)
        .map_err(|_| crate::error::Error::Xrpc(crate::error::XrpcError::internal()))?;
    let value = compat_value(collection, value_to_json(&value));
    let at = version.observed_at;
    let v = view_of(
        pool,
        labeler_id,
        (did, collection, rkey),
        &version.cid,
        value,
        at,
        form,
    )
    .await?;
    Ok(Some(v))
}

/// The detail view of the public record `uri` at `cid` from a `value` just
/// fetched, already as [`compat_value`] gives it. `None` for what is not a
/// record's URI.
///
/// # Errors
///
/// A database error.
pub async fn fetched_record_view(
    pool: &PgPool,
    labeler_id: i64,
    uri: &str,
    cid: &str,
    value: Value,
) -> Result<Option<Value>, sqlx::Error> {
    let Some(parts) = split_uri(uri) else {
        return Ok(None);
    };
    let at = db_now(pool).await?;
    let v = view_of(pool, labeler_id, parts, cid, value, at, RecordForm::Detail).await?;
    Ok(Some(v))
}

/// The record view of one version of the record `(did, collection, rkey)`,
/// with labeler `labeler_id`'s statuses.
async fn view_of(
    pool: &PgPool,
    labeler_id: i64,
    (did, collection, rkey): (&str, &str, &str),
    cid: &str,
    value: Value,
    at: DateTime<Utc>,
    form: RecordForm,
) -> Result<Value, sqlx::Error> {
    let status = status_row(
        pool,
        labeler_id,
        &StatusKey::new(did, &format!("{collection}/{rkey}"), ""),
    )
    .await?;
    let identity = stored_identity(pool, labeler_id, did).await?;
    let repo = repo_view(
        pool,
        labeler_id,
        did,
        identity.as_ref().and_then(|i| i.0.as_deref()),
        identity.as_ref().map_or(at, |i| i.1),
    )
    .await?;
    let mut v = json!({
        "uri": format!("at://{did}/{collection}/{rkey}"),
        "cid": cid,
        "value": value,
        "indexedAt": time(at),
        "moderation": moderation(status.as_ref()),
        "repo": repo,
    });
    match form {
        RecordForm::Detail => v["blobs"] = json!([]),
        RecordForm::Plain => v["blobCids"] = json!([]),
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kryphocron_value_loses_every_gated_field_and_gets_the_marker() {
        let v = json!({
            "$type": "tools.kryphocron.feed.postPrivate",
            "text": "secret words",
            "facets": [{"x": 1}],
            "embed": {"$type": "app.bsky.embed.images"},
            "encodedContent": {"$bytes": "c2VjcmV0"},
            "encodedContentCodec": "laquna/0.2",
            "embedBlobs": ["bafkreia"],
            "createdAt": "2026-01-01T00:00:00Z"
        });
        let out = compat_value("tools.kryphocron.feed.postPrivate", v);
        for f in GATED_FIELDS {
            assert!(out.get(f).is_none(), "{f} kept");
        }
        assert_eq!(out[REDACTED_KEY]["$type"], REDACTED_TYPE);
        assert_eq!(
            out[REDACTED_KEY]["fields"],
            json!(["text", "facets", "embed", "encodedContent"])
        );
        assert_eq!(out["embedBlobs"], json!(["bafkreia"]), "clear fields stay");
        assert_eq!(out["encodedContentCodec"], "laquna/0.2");
        assert_eq!(out["createdAt"], "2026-01-01T00:00:00Z");
    }

    #[test]
    fn a_text_form_kryphocron_value_names_only_what_it_carried() {
        let out = compat_value(
            "tools.kryphocron.feed.postPrivate",
            json!({"text": "plain but private", "createdAt": "x"}),
        );
        assert!(out.get("text").is_none());
        assert_eq!(out[REDACTED_KEY]["fields"], json!(["text"]));
    }

    #[test]
    fn a_public_value_is_untouched_unless_it_carries_encoded_content() {
        let post = json!({"text": "hello", "embed": {"a": 1}});
        assert_eq!(compat_value("app.bsky.feed.post", post.clone()), post);
        let odd = compat_value(
            "app.bsky.feed.post",
            json!({"text": "t", "encodedContent": {"$bytes": "AA"}}),
        );
        assert!(odd.get("text").is_none() && odd.get(ENCODED_CONTENT).is_none());
        assert!(is_kryphocron_collection(
            "tools.kryphocron.feed.postPrivate"
        ));
        assert!(!is_kryphocron_collection("app.bsky.feed.post"));
        assert!(!is_kryphocron_collection("not an nsid"));
    }

    #[test]
    fn uris_and_review_tokens() {
        assert_eq!(
            split_uri("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3k"),
            Some((
                "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
                "app.bsky.feed.post",
                "3k"
            ))
        );
        for bad in [
            "at://alice.example/app.bsky.feed.post/3k",
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post",
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3k/x",
            "https://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/c/r",
        ] {
            assert_eq!(split_uri(bad), None, "{bad}");
        }
        for s in ["none", "open", "escalated", "closed"] {
            assert_eq!(review_state_of(&review_token(s)), Some(s));
        }
        assert_eq!(review_state_of("reviewOpen"), None);
    }
}
