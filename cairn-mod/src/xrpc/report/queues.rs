//! `tools.ozone.queue.listQueues`, `createQueue` and `updateQueue`
//! (,,, R12, ), ported
//! from `ozone/api/queue/{listQueues,createQueue,updateQueue}.ts` and
//! .
//!
//! - `listQueues` (triage+): live queues the caller can see,
//!   filtered by `enabled`, `subjectType`, `collection` (an NSID, else `400
//!   InvalidRequest`) and `reportTypes` (any overlap), ascending by
//!   `(created_at, id)`; each queue's `stats` is its row for today, read
//!   for the page in one query, `{}` without one.
//! - `createQueue` (moderator+, `401`; `strictAccess` needs an admin,
//!   `401`): subject types among `account`, `record`, `message`,
//!   `conversation` (`400 InvalidSubjectType`); a `collection` needs
//!   `record` (`400 InvalidCollection`); any NSID is accepted, whatever the
//!   mode; `recommendedPolicies` must be keys of the instance policy
//!   list, else `400 InvalidRecommendedPolicies`; then,
//!   under the queue-config advisory lock, `checkConflict` (`400
//!   ConflictingQueue`), and the new queue, enabled.
//! - `updateQueue` (moderator+; changing `strictAccess` needs an admin):
//!   at least one field; the queue-config lock, then the queue row's lock;
//!   missing, deleted or hidden is `400 QueueNotFound`; policies and the
//!   conflict check as above. Routing criteria cannot be changed.
//!
//! Every caller string refuses U+0000 before any transaction.

#[cfg(test)]
mod tests;

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgConnection, Postgres, QueryBuilder};

use super::reads::member;
use super::views::{QUEUE_COLUMNS, QueueRow, QueueStats, queue_view};
#[cfg(test)]
use crate::auth::roles::Role;
use crate::auth::roles::{Grants, Permission, require};
use crate::db::OrderedTx;
use crate::error::{Error, XrpcError};
use crate::intake::tx_error;
use crate::model::queues::QueueAccess;
use crate::model::reports::{check_no_nul, check_no_nul_all};
use crate::xrpc::AppState;
use crate::xrpc::input::{DEFAULT_JSON_LIMIT, read_json};
use crate::xrpc::moderation::{Params, cursor, parse_cursor};

/// `tools.ozone.queue.listQueues`.
pub const LIST_QUEUES: &str = "tools.ozone.queue.listQueues";
/// `tools.ozone.queue.createQueue`.
pub const CREATE_QUEUE: &str = "tools.ozone.queue.createQueue";
/// `tools.ozone.queue.updateQueue`.
pub const UPDATE_QUEUE: &str = "tools.ozone.queue.updateQueue";

/// The subject types a queue may name (the chat ones never match in cairn).
pub const SUBJECT_TYPES: [&str; 4] = ["account", "record", "message", "conversation"];

fn db(e: sqlx::Error) -> XrpcError {
    Error::from(e).to_xrpc()
}

fn conflicting(msg: String) -> XrpcError {
    XrpcError::bad_request("ConflictingQueue", msg)
}

/// Whether `s` is an NSID.
pub fn is_nsid(s: &str) -> bool {
    proto_blue::syntax::Nsid::new(s).is_ok()
}

/// `assertRecommendedPolicies` (; 
///): every key must be a key of the instance `policyList`; with no
/// list every non-empty list is refused (R12's behaviour until one is
/// configured). The instance rows are the service DID's alone (its DID
/// never changes), so the row is read by key, in labeler
/// `labeler_id`'s settings.
///
/// # Errors
///
/// `400 InvalidRecommendedPolicies` naming the unknown keys; a database
/// error.
pub async fn check_policies(
    conn: &mut PgConnection,
    labeler_id: i64,
    policies: &[String],
) -> Result<(), XrpcError> {
    if policies.is_empty() {
        return Ok(());
    }
    let list: Option<Value> = sqlx::query_scalar(
        "SELECT value FROM setting WHERE scope = 'instance' AND key = $1 AND labeler_id = $2",
    )
    .bind(crate::model::settings::POLICY_LIST)
    .bind(labeler_id)
    .fetch_optional(conn)
    .await
    .map_err(db)?;
    let keys = list.as_ref().and_then(Value::as_object);
    let unknown: Vec<&str> = policies
        .iter()
        .map(String::as_str)
        .filter(|p| !keys.is_some_and(|k| k.contains_key(*p)))
        .collect();
    if unknown.is_empty() {
        return Ok(());
    }
    Err(XrpcError::bad_request(
        "InvalidRecommendedPolicies",
        format!("Unknown recommended policy keys: {}", unknown.join(", ")),
    ))
}

/// The criteria `checkConflict` compares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Criteria<'a> {
    /// The name.
    pub name: &'a str,
    /// Subject types.
    pub subject_types: &'a [String],
    /// The collection.
    pub collection: Option<&'a str>,
    /// Reasons.
    pub report_types: &'a [String],
    /// Reporter tags.
    pub reporter_tags: &'a [String],
    /// Account tags.
    pub account_tags: &'a [String],
    /// Recommended labels.
    pub recommended_labels: &'a [String],
}

/// `checkConflict` against `existing` (the live queues but the one being
/// updated), ported verbatim ().
///
/// # Errors
///
/// `400 ConflictingQueue`.
pub fn check_conflict(c: &Criteria<'_>, existing: &[QueueRow]) -> Result<(), XrpcError> {
    for e in existing {
        if e.name == c.name {
            return Err(conflicting(
                "A queue with that name already exists".to_owned(),
            ));
        }
        let shared: Vec<&str> = c
            .recommended_labels
            .iter()
            .filter(|l| e.recommended_labels.contains(l))
            .map(String::as_str)
            .collect();
        if !shared.is_empty() {
            return Err(conflicting(format!(
                "Recommended labels already belong to queue {}: {}",
                e.name,
                shared.join(", ")
            )));
        }
        // Distinct tag roles may overlap; queue ids decide routing order.
        if c.reporter_tags.is_empty() != e.reporter_tags.is_empty()
            || (c.reporter_tags.is_empty()
                && c.account_tags.is_empty() != e.account_tags.is_empty())
        {
            continue;
        }
        let tagged = !c.reporter_tags.is_empty() || !c.account_tags.is_empty();
        let subject_types_overlap = c.subject_types.iter().any(|st| {
            e.subject_types.contains(st)
                && (!tagged
                    || st != "record"
                    || c.collection.is_none()
                    || e.collection.is_none()
                    || c.collection == e.collection.as_deref())
        });
        let collection_match = tagged || c.collection == e.collection.as_deref();
        let report_types_overlap = c.report_types.iter().any(|rt| e.report_types.contains(rt));
        if subject_types_overlap && collection_match && report_types_overlap {
            return Err(conflicting(format!(
                "Queue configuration conflicts with existing queue: {}",
                e.name
            )));
        }
    }
    Ok(())
}

/// Labeler `labeler_id`'s live queues but `except`: the conflict check
/// compares a labeler's queues with its own only.
async fn live_queues(
    conn: &mut PgConnection,
    labeler_id: i64,
    except: Option<i32>,
) -> Result<Vec<QueueRow>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {QUEUE_COLUMNS} FROM report_queue
         WHERE deleted_at IS NULL AND id IS DISTINCT FROM $1 AND labeler_id = $2 ORDER BY id"
    ))
    .bind(except)
    .bind(labeler_id)
    .fetch_all(conn)
    .await
}

/// Labeler `labeler_id`'s live queues `p` selects for a caller with
/// `access`, and the next cursor when more follow.
///
/// # Errors
///
/// A bad parameter or a database error.
pub async fn list_queue_rows(
    pool: &sqlx::PgPool,
    labeler_id: i64,
    p: &Params,
    access: &QueueAccess,
) -> Result<(Vec<QueueRow>, Option<String>), Error> {
    let limit = p.limit(50, 100)?;
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(format!(
        "SELECT {QUEUE_COLUMNS} FROM report_queue WHERE deleted_at IS NULL AND labeler_id = "
    ));
    qb.push_bind(labeler_id);
    if !access.hidden().is_empty() {
        qb.push(" AND NOT (id = ANY(")
            .push_bind(access.hidden().to_vec())
            .push("))");
    }
    if let Some(en) = p.bool("enabled")? {
        qb.push(" AND enabled = ").push_bind(en);
    }
    if let Some(st) = p.one("subjectType") {
        qb.push(" AND ")
            .push_bind(st.to_owned())
            .push(" = ANY(subject_types)");
    }
    if let Some(c) = p.one("collection") {
        if !is_nsid(c) {
            return Err(XrpcError::invalid_request("Invalid collection NSID").into());
        }
        qb.push(" AND collection = ").push_bind(c.to_owned());
    }
    let types = p.all("reportTypes");
    if !types.is_empty() {
        qb.push(" AND report_types && ").push_bind(types);
    }
    if let Some(c) = p.one("cursor") {
        let (t, id) = parse_cursor(c)?;
        let t = t.ok_or_else(|| XrpcError::invalid_request("Malformed cursor"))?;
        qb.push(" AND (created_at, id) > (")
            .push_bind(t)
            .push(", ")
            .push_bind(id)
            .push(")");
    }
    qb.push(" ORDER BY created_at, id LIMIT ")
        .push_bind(limit + 1);
    let mut rows: Vec<QueueRow> = qb.build_query_as().fetch_all(pool).await?;
    let more = rows.len() as i64 > limit;
    rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    let next = more
        .then(|| {
            rows.last()
                .map(|q| cursor(Some(q.created_at), i64::from(q.id)))
        })
        .flatten();
    Ok((rows, next))
}

/// `GET /xrpc/tools.ozone.queue.listQueues`.
pub async fn list_queues(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let (did, role) = match member(&st, &headers, LIST_QUEUES).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let p = Params::parse(q.as_deref());
    let r = async {
        let access = QueueAccess::for_caller(&st.pool, &did, role).await?;
        let (rows, next) = list_queue_rows(&st.pool, st.origin.labeler_id, &p, &access).await?;
        let ids: Vec<i32> = rows.iter().map(|q| q.id).collect();
        let stats = crate::stats::read::queues_today(&st.pool, st.origin.labeler_id, &ids).await?;
        let queues: Vec<Value> = rows
            .iter()
            .map(|q| {
                let row = stats.iter().find(|s| s.group.queue_id == Some(q.id));
                queue_view(q, QueueStats::Live(row))
            })
            .collect();
        let mut body = json!({"queues": queues});
        if let Some(c) = next {
            body["cursor"] = c.into();
        }
        Ok::<_, Error>(body)
    }
    .await;
    match r {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

/// A `createQueue` body.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NewQueue {
    /// The name.
    pub name: String,
    /// Subject types.
    #[serde(default)]
    pub subject_types: Vec<String>,
    /// The collection.
    #[serde(default)]
    pub collection: Option<String>,
    /// Reasons.
    #[serde(default)]
    pub report_types: Vec<String>,
    /// Reporter tags.
    #[serde(default)]
    pub reporter_tags: Vec<String>,
    /// Account tags.
    #[serde(default)]
    pub account_tags: Vec<String>,
    /// The description.
    #[serde(default)]
    pub description: Option<String>,
    /// Recommended policies.
    #[serde(default)]
    pub recommended_policies: Vec<String>,
    /// Recommended labels.
    #[serde(default)]
    pub recommended_labels: Vec<String>,
    /// Strict access.
    #[serde(default)]
    pub strict_access: bool,
}

fn check_strings(q: &NewQueue) -> Result<(), XrpcError> {
    check_no_nul("name", &q.name)?;
    if let Some(d) = &q.description {
        check_no_nul("description", d)?;
    }
    check_no_nul_all("recommendedLabels", &q.recommended_labels)?;
    check_no_nul_all("recommendedPolicies", &q.recommended_policies)?;
    check_no_nul_all("reportTypes", &q.report_types)?;
    check_no_nul_all("subjectTypes", &q.subject_types)?;
    check_no_nul_all("reporterTags", &q.reporter_tags)?;
    check_no_nul_all("accountTags", &q.account_tags)?;
    if let Some(c) = &q.collection {
        check_no_nul("collection", c)?;
    }
    Ok(())
}

/// Create `q` in labeler `labeler_id` by `created_by` with `role`.
///
/// # Errors
///
/// The refusals of the module docs, or `500`; nothing is written.
pub async fn create_queue_as(
    pool: &sqlx::PgPool,
    labeler_id: i64,
    q: &NewQueue,
    created_by: &str,
    role: impl Into<Grants>,
) -> Result<QueueRow, XrpcError> {
    let role = require(Some(role.into()), Permission::ReportsManage)?;
    if q.strict_access && !role.has(Permission::ReportsAdmin) {
        return Err(XrpcError::authentication_required());
    }
    check_strings(q)?;
    let bad: Vec<&str> = q
        .subject_types
        .iter()
        .map(String::as_str)
        .filter(|t| !SUBJECT_TYPES.contains(t))
        .collect();
    if !bad.is_empty() {
        return Err(XrpcError::bad_request(
            "InvalidSubjectType",
            format!(
                "Invalid subject types: {}. Allowed values: {}",
                bad.join(", "),
                SUBJECT_TYPES.join(", ")
            ),
        ));
    }
    if let Some(c) = &q.collection {
        if !is_nsid(c) {
            return Err(XrpcError::invalid_request("collection must be an NSID"));
        }
        if !q.subject_types.iter().any(|t| t == "record") {
            return Err(XrpcError::bad_request(
                "InvalidCollection",
                "collection can only be specified when subjectTypes includes \"record\"",
            ));
        }
    }
    let mut tx = OrderedTx::begin(pool).await.map_err(db)?;
    let r = async {
        check_policies(tx.conn(), labeler_id, &q.recommended_policies).await?;
        tx.lock_queue_config().await.map_err(tx_error)?;
        let existing = live_queues(tx.conn(), labeler_id, None).await.map_err(db)?;
        check_conflict(
            &Criteria {
                name: &q.name,
                subject_types: &q.subject_types,
                collection: q.collection.as_deref(),
                report_types: &q.report_types,
                reporter_tags: &q.reporter_tags,
                account_tags: &q.account_tags,
                recommended_labels: &q.recommended_labels,
            },
            &existing,
        )?;
        let now: DateTime<Utc> = tx.db_now().await.map_err(db)?;
        sqlx::query_as::<_, QueueRow>(&format!(
            "INSERT INTO report_queue
                 (name, subject_types, collection, report_types, reporter_tags, account_tags,
                  description, recommended_policies, recommended_labels, created_by,
                  created_at, updated_at, enabled, strict_access, labeler_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11, true, $12, $13)
             RETURNING {QUEUE_COLUMNS}"
        ))
        .bind(&q.name)
        .bind(&q.subject_types)
        .bind(&q.collection)
        .bind(&q.report_types)
        .bind(&q.reporter_tags)
        .bind(&q.account_tags)
        .bind(&q.description)
        .bind(&q.recommended_policies)
        .bind(&q.recommended_labels)
        .bind(created_by)
        .bind(now)
        .bind(q.strict_access)
        .bind(labeler_id)
        .fetch_one(tx.conn())
        .await
        .map_err(|e| match &e {
            // The live-name index as a backstop.
            sqlx::Error::Database(d) if d.code().as_deref() == Some("23505") => {
                conflicting("A queue with that name already exists".to_owned())
            }
            _ => db(e),
        })
    }
    .await;
    match r {
        Ok(row) => {
            tx.commit().await.map_err(db)?;
            Ok(row)
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

/// `POST /xrpc/tools.ozone.queue.createQueue`.
pub async fn create_queue(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let (did, role) = match member(&st, &headers, CREATE_QUEUE).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let q: NewQueue = match read_json(&body, DEFAULT_JSON_LIMIT) {
        Ok(q) => q,
        Err(e) => return e.into_response(),
    };
    match create_queue_as(&st.pool, st.origin.labeler_id, &q, &did, role).await {
        Ok(row) => {
            axum::Json(json!({"queue": queue_view(&row, QueueStats::Placeholder)})).into_response()
        }
        Err(e) => e.into_response(),
    }
}

/// An `updateQueue` body.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct QueueUpdate {
    /// The queue.
    pub queue_id: i32,
    /// A new name.
    #[serde(default)]
    pub name: Option<String>,
    /// Enable or disable.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Strict access (admin only).
    #[serde(default)]
    pub strict_access: Option<bool>,
    /// A new description.
    #[serde(default)]
    pub description: Option<String>,
    /// New recommended policies.
    #[serde(default)]
    pub recommended_policies: Option<Vec<String>>,
    /// New recommended labels.
    #[serde(default)]
    pub recommended_labels: Option<Vec<String>>,
}

/// Apply `u` to a queue of labeler `labeler_id` (another labeler's queue is
/// `400 QueueNotFound`, as a missing one) by a caller `did` with `role`.
///
/// # Errors
///
/// The refusals of the module docs, or `500`; nothing is written.
pub async fn update_queue_as(
    pool: &sqlx::PgPool,
    labeler_id: i64,
    u: &QueueUpdate,
    did: &str,
    role: impl Into<Grants>,
) -> Result<QueueRow, XrpcError> {
    let role = require(Some(role.into()), Permission::ReportsManage)?;
    if u.name.is_none()
        && u.enabled.is_none()
        && u.strict_access.is_none()
        && u.description.is_none()
        && u.recommended_policies.is_none()
        && u.recommended_labels.is_none()
    {
        return Err(XrpcError::invalid_request(
            "At least one queue property must be provided",
        ));
    }
    if u.strict_access.is_some() && !role.has(Permission::ReportsAdmin) {
        return Err(XrpcError::authentication_required());
    }
    if let Some(n) = &u.name {
        check_no_nul("name", n)?;
    }
    if let Some(d) = &u.description {
        check_no_nul("description", d)?;
    }
    if let Some(l) = &u.recommended_labels {
        check_no_nul_all("recommendedLabels", l)?;
    }
    if let Some(p) = &u.recommended_policies {
        check_no_nul_all("recommendedPolicies", p)?;
    }
    let access = QueueAccess::for_caller(pool, did, role).await.map_err(db)?;
    let mut tx = OrderedTx::begin(pool).await.map_err(db)?;
    let r = async {
        tx.lock_queue_config().await.map_err(tx_error)?;
        tx.lock_queue_rows(&[u.queue_id]).await.map_err(tx_error)?;
        let existing: QueueRow = sqlx::query_as(&format!(
            "SELECT {QUEUE_COLUMNS} FROM report_queue
             WHERE id = $1 AND deleted_at IS NULL AND labeler_id = $2"
        ))
        .bind(u.queue_id)
        .bind(labeler_id)
        .fetch_optional(tx.conn())
        .await
        .map_err(db)?
        .ok_or_else(|| {
            XrpcError::bad_request(
                "QueueNotFound",
                format!("Queue with id {} does not exist", u.queue_id),
            )
        })?;
        access.assert_queue(u.queue_id)?;
        if let Some(p) = &u.recommended_policies {
            check_policies(tx.conn(), labeler_id, p).await?;
        }
        let others = live_queues(tx.conn(), labeler_id, Some(u.queue_id))
            .await
            .map_err(db)?;
        check_conflict(
            &Criteria {
                name: u.name.as_deref().unwrap_or(&existing.name),
                subject_types: &existing.subject_types,
                collection: existing.collection.as_deref(),
                report_types: &existing.report_types,
                reporter_tags: &existing.reporter_tags,
                account_tags: &existing.account_tags,
                recommended_labels: u
                    .recommended_labels
                    .as_deref()
                    .unwrap_or(&existing.recommended_labels),
            },
            &others,
        )?;
        let now = tx.db_now().await.map_err(db)?;
        sqlx::query_as::<_, QueueRow>(&format!(
            "UPDATE report_queue SET
                 name = coalesce($2, name),
                 enabled = coalesce($3, enabled),
                 strict_access = coalesce($4, strict_access),
                 description = coalesce($5, description),
                 recommended_policies = coalesce($6, recommended_policies),
                 recommended_labels = coalesce($7, recommended_labels),
                 updated_at = $8
             WHERE id = $1 RETURNING {QUEUE_COLUMNS}"
        ))
        .bind(u.queue_id)
        .bind(&u.name)
        .bind(u.enabled)
        .bind(u.strict_access)
        .bind(&u.description)
        .bind(&u.recommended_policies)
        .bind(&u.recommended_labels)
        .bind(now)
        .fetch_one(tx.conn())
        .await
        .map_err(db)
    }
    .await;
    match r {
        Ok(row) => {
            tx.commit().await.map_err(db)?;
            Ok(row)
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

/// `POST /xrpc/tools.ozone.queue.updateQueue`.
pub async fn update_queue(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let (did, role) = match member(&st, &headers, UPDATE_QUEUE).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let u: QueueUpdate = match read_json(&body, DEFAULT_JSON_LIMIT) {
        Ok(u) => u,
        Err(e) => return e.into_response(),
    };
    match update_queue_as(&st.pool, st.origin.labeler_id, &u, &did, role).await {
        Ok(row) => {
            axum::Json(json!({"queue": queue_view(&row, QueueStats::Placeholder)})).into_response()
        }
        Err(e) => e.into_response(),
    }
}
