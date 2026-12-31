//! The report layer's views, built as Ozone's report, activity, queue and
//! assignment services build them.
//!
//! **Privacy.** Every record, repo, status
//! and event view embedded here comes from the compat builders (`getRecord`'s
//! and `getRepo`'s detail builders in [`moderation`],
//! [`compat::status_view`], [`moderation::event_views`]), so a kryphocron
//! record's gated fields are replaced by the redaction marker, its encoded
//! bytes never appear and `blobs` is `[]`. Nothing here reads a snapshot any
//! other way, and nothing calls an author PDS, E5, prism or an appview:
//! [`AppState`] carries no client for any of them. The one network read is
//! the `getRepo` builder's DID resolution for a DID cairn keeps no DID
//! document for, as `getRepo` does.
//!
//! **`profile`** is built from stored data only: it
//! is present exactly when cairn keeps a DID document for the DID (what
//! account intake writes, its account snapshot), and is
//! `app.bsky.actor.defs#profileViewDetailed` `{did, handle, displayName?,
//! description?}`, the last two from a stored `app.bsky.actor.profile/self`
//! version when one is held. No avatar or banner: without an appview there
//! is no URL for them.
//!
//! **Times.** `resolutionTimeSec` and `priorityTargetMet` come from the
//! stored `created_at` and `closed_at` alone, as Ozone computes them.

#![deny(clippy::wildcard_enum_match_arm)]

use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
use sqlx::PgPool;

use crate::auth::privacy::Privacy;
use crate::error::Error;
use crate::model::opened::{self, Reader};
use crate::model::record::{decode_block, value_to_json};
use crate::model::reports::{ACTIVITY_TYPE_PREFIX, ActivityType};
use crate::model::subject::{Subject, SubjectKind, SubjectType};
use crate::xrpc::compat::{self, INVALID_HANDLE, time};
use crate::xrpc::{AppState, moderation, team};

#[cfg(test)]
mod tests;

/// The collection and rkey of an account's profile record.
pub const PROFILE_PATH: &str = "app.bsky.actor.profile/self";

/// One `report` row with its report event's comment.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ReportRow {
    /// The labeler row it is stored on.
    pub labeler_id: i64,
    /// The report id.
    pub id: i64,
    /// The report event.
    pub event_id: i64,
    /// A queue id, or `-1`.
    pub queue_id: i32,
    /// When it entered its current queue.
    pub queued_at: Option<DateTime<Utc>>,
    /// Linked action events, in append order.
    pub action_event_ids: Option<Vec<i64>>,
    /// The note sent to the reporter.
    pub action_note: Option<String>,
    /// Muted at creation.
    pub is_muted: bool,
    /// From automated tooling.
    pub is_automated: bool,
    /// The status.
    pub status: String,
    /// The reason type.
    pub report_type: String,
    /// Priority level (null on older rows).
    pub priority_level: Option<String>,
    /// Priority score (null on older rows).
    pub priority_score: Option<i32>,
    /// Priority target in minutes (null on older rows).
    pub priority_target_minutes: Option<i32>,
    /// The reporter.
    pub reporter_did: String,
    /// Created (the report event's time).
    pub created_at: DateTime<Utc>,
    /// Last updated.
    pub updated_at: DateTime<Utc>,
    /// Last closed.
    pub closed_at: Option<DateTime<Utc>>,
    /// The permanently assigned moderator.
    pub assigned_to: Option<String>,
    /// When.
    pub assigned_at: Option<DateTime<Utc>>,
    /// The reporter's comment, from the report event.
    pub comment: Option<String>,
    /// The report's subject key.
    #[sqlx(flatten)]
    pub key: crate::model::subject::ReportKey,
}

/// The [`ReportRow`] columns, over [`REPORT_FROM`].
pub const REPORT_COLUMNS: &str = "r.labeler_id, r.id, r.event_id, r.queue_id, r.queued_at, \
     r.action_event_ids, \
     r.action_note, r.is_muted, r.is_automated, r.status, r.report_type, r.priority_level, \
     r.priority_score, r.priority_target_minutes, r.did, r.record_path, r.reporter_did, \
     r.created_at, r.updated_at, r.closed_at, r.assigned_to, r.assigned_at, e.comment, \
     r.convo_id, r.subject_message_id";

/// The report table with its event.
pub const REPORT_FROM: &str = "report r JOIN moderation_event e ON e.id = r.event_id";

/// One `report_queue` row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct QueueRow {
    /// The queue id.
    pub id: i32,
    /// Its name.
    pub name: String,
    /// Accepted subject types.
    pub subject_types: Vec<String>,
    /// The record collection, or any.
    pub collection: Option<String>,
    /// Accepted reasons.
    pub report_types: Vec<String>,
    /// Reporter tag criteria.
    pub reporter_tags: Vec<String>,
    /// Account tag criteria.
    pub account_tags: Vec<String>,
    /// The description.
    pub description: Option<String>,
    /// Recommended policies.
    pub recommended_policies: Vec<String>,
    /// Recommended labels.
    pub recommended_labels: Vec<String>,
    /// The creator.
    pub created_by: String,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
    /// Enabled.
    pub enabled: bool,
    /// Strict access.
    pub strict_access: bool,
    /// Soft-deleted.
    pub deleted_at: Option<DateTime<Utc>>,
}

/// The [`QueueRow`] columns of `report_queue`.
pub const QUEUE_COLUMNS: &str = "id, name, subject_types, collection, report_types, \
     reporter_tags, account_tags, description, recommended_policies, recommended_labels, \
     created_by, created_at, updated_at, enabled, strict_access, deleted_at";

/// One `report_activity` row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ActivityRow {
    /// The activity id.
    pub id: i64,
    /// Its report.
    pub report_id: i64,
    /// The stored short type.
    pub activity_type: String,
    /// The status before it.
    pub previous_status: Option<String>,
    /// The internal note.
    pub internal_note: Option<String>,
    /// The public note.
    pub public_note: Option<String>,
    /// The meta.
    pub meta: Option<Value>,
    /// Automated.
    pub is_automated: bool,
    /// The creator.
    pub created_by: String,
    /// Created.
    pub created_at: DateTime<Utc>,
}

/// The [`ActivityRow`] columns of `report_activity`.
pub const ACTIVITY_COLUMNS: &str = "id, report_id, activity_type, previous_status, \
     internal_note, public_note, meta, is_automated, created_by, created_at";

/// One `moderator_assignment` row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AssignmentRow {
    /// The assignment id.
    pub id: i64,
    /// The moderator.
    pub did: String,
    /// The claimed report (a claim), or none (a membership).
    pub report_id: Option<i64>,
    /// The queue.
    pub queue_id: Option<i32>,
    /// Started.
    pub start_at: DateTime<Utc>,
    /// Ends; null = permanent.
    pub end_at: Option<DateTime<Utc>>,
}

/// The [`AssignmentRow`] columns of `moderator_assignment`.
pub const ASSIGNMENT_COLUMNS: &str = "id, did, report_id, queue_id, start_at, end_at";

/// Which `stats` a `queueView` carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueStats<'a> {
    /// Ozone's placeholder: every view outside
    /// `listQueues` (`reportView.queue`, `createQueue`, `updateQueue`,
    /// assignment views).
    Placeholder,
    /// `{}`.
    Empty,
    /// `listQueues`: the queue's row for today through
    /// `viewQueueStats`, `{}` without one.
    Live(Option<&'a crate::stats::view::StatRow>),
}

/// `tools.ozone.queue.defs#queueView`.
pub fn queue_view(q: &QueueRow, stats: QueueStats<'_>) -> Value {
    let mut v = json!({
        "id": q.id,
        "name": q.name,
        "subjectTypes": q.subject_types,
        "reportTypes": q.report_types,
        "reporterTags": q.reporter_tags,
        "accountTags": q.account_tags,
        "recommendedPolicies": q.recommended_policies,
        "recommendedLabels": q.recommended_labels,
        "createdBy": q.created_by,
        "createdAt": time(q.created_at),
        "updatedAt": time(q.updated_at),
        "enabled": q.enabled,
        "strictAccess": q.strict_access,
        "stats": match stats {
            QueueStats::Placeholder => json!({
                "pendingCount": 0,
                "actionedCount": 0,
                "escalatedCount": 0,
                "inboundCount": 0,
                "actionRate": 0,
            }),
            QueueStats::Empty => json!({}),
            QueueStats::Live(row) => crate::stats::view::queue_stats(row),
        },
    });
    if let Some(c) = &q.collection {
        v["collection"] = c.clone().into();
    }
    if let Some(d) = &q.description {
        v["description"] = d.clone().into();
    }
    if let Some(t) = q.deleted_at {
        v["deletedAt"] = time(t).into();
    }
    v
}

/// The queue `id`, deleted or not. A view's hydration of a queue id its own
/// (already labeler-scoped) row names: a report, a claim and a membership
/// name only queues of their own labeler.
///
/// # Errors
///
/// A database error.
pub async fn queue_by_id(pool: &PgPool, id: i32) -> Result<Option<QueueRow>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {QUEUE_COLUMNS} FROM report_queue WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// The report `id` in labeler `labeler_id`'s case space; another labeler's
/// report is `None`, as a missing one.
///
/// # Errors
///
/// A database error.
pub async fn report_by_id(
    pool: &PgPool,
    labeler_id: i64,
    id: i64,
) -> Result<Option<ReportRow>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {REPORT_COLUMNS} FROM {REPORT_FROM} WHERE r.id = $1 AND r.labeler_id = $2"
    ))
    .bind(id)
    .bind(labeler_id)
    .fetch_optional(pool)
    .await
}

/// `app.bsky.actor.defs#profileViewDetailed` from stored data only, as
/// labeler `labeler_id`'s origin answers it: `None` when cairn keeps no DID
/// document for `did` or the labeler has not acted on the account
/// ([`compat::stored_identity`]).
///
/// # Errors
///
/// A database error; a stored profile block that does not decode is an
/// error too.
pub async fn profile_view(
    pool: &PgPool,
    labeler_id: i64,
    did: &str,
) -> Result<Option<Value>, Error> {
    let Some((handle, _)) = compat::stored_identity(pool, labeler_id, did).await? else {
        return Ok(None);
    };
    let mut v = json!({
        "$type": "app.bsky.actor.defs#profileViewDetailed",
        "did": did,
        "handle": handle.as_deref().unwrap_or(INVALID_HANDLE),
    });
    let uri = format!("at://{did}/{PROFILE_PATH}");
    if let Some(version) = compat::stored_version(pool, &uri, None).await? {
        let value = decode_block(&version.value_cbor)
            .map_err(|_| Error::Xrpc(crate::error::XrpcError::internal()))?;
        // The one serializer step, as for every stored value.
        let value = compat::compat_value("app.bsky.actor.profile", value_to_json(&value));
        for key in ["displayName", "description"] {
            if let Some(s) = value.get(key).filter(|s| s.is_string()) {
                v[key] = s.clone();
            }
        }
    }
    Ok(Some(v))
}

/// `tools.ozone.moderation.defs#subjectView` of `subject`: its kind, its
/// subject string (a chat subject's synthetic URI), `repo` from the
/// `getRepo` builder, `record` (a record subject's current version) from the
/// `getRecord` builder, `profile` from stored data, and `status` from the
/// `queryStatuses` builder, the row of the subject's status key.
///
/// # Errors
///
/// A database error.
pub async fn subject_view(
    st: &AppState,
    reader: Reader<'_>,
    subject: &Subject,
) -> Result<Value, Error> {
    let status = compat::status_row(&st.pool, st.origin.labeler_id, &subject.status_key()).await?;
    subject_view_with(st, reader, subject, status.as_ref()).await
}

/// [`subject_view`] with the status row already read.
///
/// # Errors
///
/// A database error.
pub async fn subject_view_with(
    st: &AppState,
    reader: Reader<'_>,
    subject: &Subject,
    status: Option<&compat::StatusRow>,
) -> Result<Value, Error> {
    let did = subject.did();
    let kind = match subject.kind() {
        // Never an Umbrae post's URI on this surface: its author's account.
        SubjectKind::Account | SubjectKind::Umbrae(_) => SubjectType::Account,
        SubjectKind::Record(_) => SubjectType::Record,
        SubjectKind::Message { .. } => SubjectType::Message,
        SubjectKind::Convo { .. } => SubjectType::Convo,
    };
    let param = match subject.kind() {
        SubjectKind::Umbrae(_) => did.to_owned(),
        SubjectKind::Account
        | SubjectKind::Record(_)
        | SubjectKind::Message { .. }
        | SubjectKind::Convo { .. } => subject.to_param(),
    };
    let mut v = json!({
        "type": kind.queue_name(),
        "subject": param,
    });
    if let Some(repo) = moderation::repo_detail(st, did).await? {
        v["repo"] = repo;
    }
    if kind == SubjectType::Record
        && let Some(record) = moderation::record_detail(st, reader, &param, None).await?
    {
        v["record"] = record;
    }
    if let Some(profile) = profile_view(&st.pool, st.origin.labeler_id, did).await? {
        v["profile"] = profile;
    }
    if let Some(status) = status {
        let open = {
            let mut c = st.pool.acquire().await?;
            opened::may_read(&mut c, reader, subject).await?
        };
        v["status"] = compat::status_view(status, open);
    }
    Ok(v)
}

/// `resolutionTimeSec` and `priorityTargetMet` (Ozone's): from
/// the stored creation and last close only.
pub fn resolution(
    created_at: DateTime<Utc>,
    closed_at: Option<DateTime<Utc>>,
    target_minutes: Option<i32>,
) -> (Option<i64>, Option<bool>) {
    let Some(ms) = closed_at
        .map(|c| (c - created_at).num_milliseconds())
        .filter(|ms| *ms >= 0)
    else {
        return (None, None);
    };
    let met = target_minutes.map(|m| ms <= i64::from(m) * 60_000);
    (Some(ms / 1000), met)
}

/// `tools.ozone.report.defs#reportView` of `r`. `actions` (the linked
/// events as `modEventView`s, for a reader of that privacy) only when
/// `actions` is set (`getReport`, `reassignQueue`) and there are some.
///
/// # Errors
///
/// A database error.
pub async fn report_view(
    st: &AppState,
    reader: Reader<'_>,
    r: &ReportRow,
    actions: Option<Privacy>,
) -> Result<Value, Error> {
    let pool = &st.pool;
    let mut v = json!({
        "id": r.id,
        "eventId": r.event_id,
        "status": r.status,
        "subject": subject_view(st, reader, &r.key.to_subject()).await?,
        "reportType": r.report_type,
        "reportedBy": r.reporter_did,
        "reporter": subject_view(
            st,
            reader,
            &Subject::from_stored(SubjectType::Account, &r.reporter_did, "", None, None, None),
        )
        .await?,
        "createdAt": time(r.created_at),
        "updatedAt": time(r.updated_at),
        "isMuted": r.is_muted,
        "isAutomated": r.is_automated,
    });
    let mut opt = |k: &str, val: Option<Value>| {
        if let Some(val) = val {
            v[k] = val;
        }
    };
    opt("priorityLevel", r.priority_level.clone().map(Value::String));
    opt("priorityScore", r.priority_score.map(Value::from));
    opt(
        "priorityTargetMinutes",
        r.priority_target_minutes.map(Value::from),
    );
    let (secs, met) = resolution(r.created_at, r.closed_at, r.priority_target_minutes);
    opt("resolutionTimeSec", secs.map(Value::from));
    opt("priorityTargetMet", met.map(Value::Bool));
    opt("comment", r.comment.clone().map(Value::String));
    opt("queuedAt", r.queued_at.map(|t| time(t).into()));
    opt(
        "actionEventIds",
        r.action_event_ids.as_ref().map(|ids| json!(ids)),
    );
    opt("actionNote", r.action_note.clone().map(Value::String));
    if let (Some(did), Some(at)) = (&r.assigned_to, r.assigned_at) {
        let mut a = json!({"did": did, "assignedAt": time(at)});
        if let Some(m) = team::member_view_of(pool, did).await? {
            a["moderator"] = m;
        }
        v["assignment"] = a;
    }
    if r.queue_id > 0
        && let Some(q) = queue_by_id(pool, r.queue_id).await?
    {
        v["queue"] = queue_view(&q, QueueStats::Placeholder);
    }
    if let Some(privacy) = actions
        && let Some(ids) = r.action_event_ids.as_deref().filter(|i| !i.is_empty())
    {
        let rows = moderation::event_rows_by_ids(pool, ids).await?;
        if !rows.is_empty() {
            v["actions"] = moderation::event_views(pool, reader, &rows, privacy)
                .await?
                .into();
        }
    }
    Ok(v)
}

/// The `activity` union member of a `reportActivityView`
/// (Ozone's).
pub fn activity_object(
    activity_type: &str,
    previous_status: Option<&str>,
    meta: Option<&Value>,
) -> Value {
    let mut a = json!({"$type": format!("{ACTIVITY_TYPE_PREFIX}{activity_type}")});
    if let Some(p) = previous_status {
        a["previousStatus"] = p.into();
    }
    if ActivityType::from_stored(activity_type) == Some(ActivityType::Unassignment)
        && let Some(next) = meta
            .and_then(|m| m.get("nextStatus"))
            .filter(|n| n.is_string())
    {
        a["nextStatus"] = next.clone();
    }
    a
}

/// `tools.ozone.report.defs#reportActivityView` of `a`, with `moderator`
/// when its creator is a member, and its `report` when `with_report`
/// (`queryActivities`).
///
/// # Errors
///
/// A database error.
pub async fn activity_view(
    st: &AppState,
    reader: Reader<'_>,
    a: &ActivityRow,
    with_report: bool,
) -> Result<Value, Error> {
    let mut v = json!({
        "id": a.id,
        "reportId": a.report_id,
        "activity": activity_object(&a.activity_type, a.previous_status.as_deref(), a.meta.as_ref()),
        "isAutomated": a.is_automated,
        "createdBy": a.created_by,
        "createdAt": time(a.created_at),
    });
    if let Some(n) = &a.internal_note {
        v["internalNote"] = n.clone().into();
    }
    if let Some(n) = &a.public_note {
        v["publicNote"] = n.clone().into();
    }
    if let Some(m) = a.meta.as_ref().filter(|m| !m.is_null()) {
        v["meta"] = m.clone();
    }
    if let Some(m) = team::member_view_of(&st.pool, &a.created_by).await? {
        v["moderator"] = m;
    }
    if with_report
        && let Some(r) = report_by_id(&st.pool, st.origin.labeler_id, a.report_id).await?
    {
        v["report"] = report_view(st, reader, &r, None).await?;
    }
    Ok(v)
}

fn assignment_base(a: &AssignmentRow) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("id".into(), a.id.into());
    m.insert("did".into(), a.did.clone().into());
    m.insert("startAt".into(), time(a.start_at).into());
    if let Some(end) = a.end_at {
        m.insert("endAt".into(), time(end).into());
    }
    m
}

/// `tools.ozone.report.defs#assignmentView` of a claim: `moderator` when a member, `queue` when
/// the claim names one that exists.
///
/// # Errors
///
/// A database error.
pub async fn report_assignment_view(pool: &PgPool, a: &AssignmentRow) -> Result<Value, Error> {
    let mut m = assignment_base(a);
    m.insert("reportId".into(), a.report_id.unwrap_or_default().into());
    if let Some(member) = team::member_view_of(pool, &a.did).await? {
        m.insert("moderator".into(), member);
    }
    if let Some(qid) = a.queue_id
        && let Some(q) = queue_by_id(pool, qid).await?
    {
        m.insert("queue".into(), queue_view(&q, QueueStats::Placeholder));
    }
    Ok(Value::Object(m))
}

/// `tools.ozone.queue.defs#assignmentView` of a queue membership. `None`
/// when its queue is gone (Ozone fails the request: "Failed to hydrate
/// queue").
///
/// # Errors
///
/// A database error.
pub async fn queue_assignment_view(
    pool: &PgPool,
    a: &AssignmentRow,
) -> Result<Option<Value>, Error> {
    let Some(q) = (match a.queue_id {
        Some(id) => queue_by_id(pool, id).await?,
        None => None,
    }) else {
        return Ok(None);
    };
    let mut m = assignment_base(a);
    if let Some(member) = team::member_view_of(pool, &a.did).await? {
        m.insert("moderator".into(), member);
    }
    m.insert("queue".into(), queue_view(&q, QueueStats::Placeholder));
    Ok(Some(Value::Object(m)))
}
