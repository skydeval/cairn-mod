//! Notifications, unread counts, seen markers and preferences
//! (`ozone/inbox/notifications.ts`, `seen.ts`, `preferences.ts`).
//!
//! - `listNotifications`: newest first by `(created_at, id)`; `section`,
//!   `reasons`, `unreadOnly` (newer than the notification's own section
//!   watermark; all with none), `limit` 1–100, cursor `<createdAt>::<id>`.
//!   `isRead` is `created_at` at or before its section's watermark, at
//!   millisecond precision.
//! - `getUnreadCount`: per section, the notifications newer than its
//!   watermark; `accountStatus` counts at most 1. `{unreadCounts: {total,
//!   reports, subjects, accountStatus}}`, or `{unreadCounts: {total}}` for one
//!   `section`.
//! - `updateSeen`: always the caller; each requested section's watermark
//!   becomes the later of its stored value and `seenAt` (default the
//!   database clock now; a future value clamped to it), stored truncated to
//!   milliseconds; one `GREATEST` upsert per section in a fixed order (no
//!   lock, no deadlock). The answer is the earliest resulting watermark.
//! - `get/putNotificationPreferences`: `{preferences: {reports, account,
//!   labels}}`, null reading true; `put` acts on the caller, needs at least
//!   one category and updates only those given; `get` takes the preview.
//!   Stored and served only.

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, QueryBuilder};

use super::seen::{Section, watermarks};
use super::time::{is_read, ms, serve};
use super::{
    GET_NOTIFICATION_PREFERENCES, GET_UNREAD_COUNT, LIST_NOTIFICATIONS,
    PUT_NOTIFICATION_PREFERENCES, UPDATE_SEEN, access, cursor, ids, internal, list_scope,
};
use crate::error::{Error, XrpcError};
use crate::model::inbox::start;
use crate::xrpc::AppState;
use crate::xrpc::compat::db_now;
use crate::xrpc::input::{DEFAULT_JSON_LIMIT, read_json};
use crate::xrpc::moderation::Params;

/// The six reasons.
pub const REASONS: [&str; 6] = [
    "reportResolved",
    "reportReopened",
    "actionTaken",
    "actionReversed",
    "appealResolved",
    "standingChanged",
];

/// The SQL test, on `inbox_notification n`, for "newer than its section's
/// watermark" (all with none), at millisecond precision.
const UNREAD_SQL: &str = "date_trunc('milliseconds', n.created_at) > coalesce(
     (SELECT s.seen_at FROM inbox_seen s
      WHERE s.did = n.recipient_did AND s.section = n.section), '-infinity')";

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    labeler_id: i64,
    reason: String,
    section: String,
    target: Value,
    created_at: DateTime<Utc>,
}

/// The `listNotifications` answer for `did` over the labelers `labelers`
/// (one newest-first stream, ties broken by labeler id then
/// row id).
///
/// # Errors
///
/// A bad parameter (`400`) or a database error.
pub async fn list(pool: &PgPool, labelers: &[i64], did: &str, p: &Params) -> Result<Value, Error> {
    let limit = p.limit(50, 100)?;
    let section = p.one("section").map(Section::parse_input).transpose()?;
    let reasons = p.all("reasons");
    let unread_only = match p.one("unreadOnly") {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => return Err(XrpcError::invalid_request("Invalid unreadOnly").into()),
    };
    let after = p.one("cursor").map(cursor::decode_in).transpose()?;
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "SELECT n.id, n.labeler_id, n.reason, n.section, n.target, n.created_at
         FROM inbox_notification n WHERE n.labeler_id = ANY(",
    );
    qb.push_bind(labelers.to_vec())
        .push(") AND n.recipient_did = ")
        .push_bind(did.to_owned());
    // None from before the inbox started.
    qb.push(format!(" AND {}", start::notification_filter_sql("n")));
    if let Some(s) = section {
        qb.push(" AND n.section = ").push_bind(s.as_str());
    }
    if !reasons.is_empty() {
        qb.push(" AND n.reason = ANY(").push_bind(reasons).push(")");
    }
    if unread_only {
        qb.push(format!(" AND {UNREAD_SQL}"));
    }
    if let Some((t, labeler, id)) = after {
        qb.push(" AND (n.created_at, n.labeler_id, n.id) < (")
            .push_bind(t)
            .push(", ")
            .push_bind(labeler)
            .push(", ")
            .push_bind(id)
            .push(")");
    }
    qb.push(" ORDER BY n.created_at DESC, n.labeler_id DESC, n.id DESC LIMIT ")
        .push_bind(limit + 1);
    let mut rows: Vec<Row> = qb.build_query_as().fetch_all(pool).await?;
    let more = rows.len() as i64 > limit;
    rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    let w = watermarks(pool, did).await?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            let wm = Section::parse(&r.section).and_then(|s| w.get(s));
            json!({
                "id": r.id,
                "reason": r.reason,
                "target": r.target,
                "isRead": is_read(r.created_at, wm),
                "createdAt": serve(r.created_at),
            })
        })
        .collect();
    let mut body = json!({"notifications": items});
    if more && let Some(last) = rows.last() {
        body["cursor"] = cursor::encode_in(last.created_at, last.labeler_id, last.id).into();
    }
    Ok(body)
}

/// The unread count of each section for `did` over the labelers
/// `labelers`: `(reports, subjects, accountStatus)`, the last capped at 1.
///
/// # Errors
///
/// A database error.
pub async fn unread_counts(
    pool: &PgPool,
    labelers: &[i64],
    did: &str,
) -> Result<(i64, i64, i64), sqlx::Error> {
    let rows: Vec<(String, i64)> = sqlx::query_as(&format!(
        "SELECT n.section, count(*) FROM inbox_notification n
         WHERE n.recipient_did = $1 AND n.labeler_id = ANY($2) AND {UNREAD_SQL} AND {}
         GROUP BY n.section",
        start::notification_filter_sql("n")
    ))
    .bind(did)
    .bind(labelers)
    .fetch_all(pool)
    .await?;
    let n = |s: Section| {
        rows.iter()
            .find(|(k, _)| k == s.as_str())
            .map_or(0, |(_, c)| *c)
    };
    Ok((
        n(Section::Reports),
        n(Section::Subjects),
        n(Section::AccountStatus).min(1),
    ))
}

/// The `getUnreadCount` answer for `did` over the labelers `labelers`.
///
/// # Errors
///
/// `400 InvalidRequest` ("Invalid section"), or a database error.
pub async fn unread(
    pool: &PgPool,
    labelers: &[i64],
    did: &str,
    p: &Params,
) -> Result<Value, Error> {
    let section = p.one("section").map(Section::parse_input).transpose()?;
    let (reports, subjects, account) = unread_counts(pool, labelers, did).await?;
    let counts = match section {
        None => json!({
            "total": reports + subjects + account,
            "reports": reports,
            "subjects": subjects,
            "accountStatus": account,
        }),
        Some(Section::Reports) => json!({"total": reports}),
        Some(Section::Subjects) => json!({"total": subjects}),
        Some(Section::AccountStatus) => json!({"total": account}),
    };
    Ok(json!({"unreadCounts": counts}))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SeenInput {
    sections: Vec<String>,
    #[serde(default)]
    seen_at: Option<String>,
}

/// `updateSeen` for `did` with the raw body (module docs).
///
/// # Errors
///
/// `400 InvalidRequest` (no sections, a bad section, a bad `seenAt`), or a
/// database error.
pub async fn update_seen_as(pool: &PgPool, did: &str, body: &[u8]) -> Result<Value, Error> {
    let input: SeenInput = read_json(body, DEFAULT_JSON_LIMIT)?;
    if input.sections.is_empty() {
        return Err(XrpcError::invalid_request("sections must not be empty").into());
    }
    let mut sections = input
        .sections
        .iter()
        .map(|s| Section::parse_input(s))
        .collect::<Result<Vec<_>, _>>()?;
    sections.sort();
    sections.dedup();
    let asked = input
        .seen_at
        .as_deref()
        .map(|t| {
            DateTime::parse_from_rfc3339(t)
                .map(|t| t.with_timezone(&Utc))
                .map_err(|_| XrpcError::invalid_request("Invalid seenAt"))
        })
        .transpose()?;
    let now = db_now(pool).await?;
    let seen = ms(asked.map_or(now, |t| t.min(now)));
    let mut earliest: Option<DateTime<Utc>> = None;
    for s in sections {
        let stored: DateTime<Utc> = sqlx::query_scalar(
            "INSERT INTO inbox_seen (did, section, seen_at) VALUES ($1, $2, $3)
             ON CONFLICT (did, section)
                 DO UPDATE SET seen_at = GREATEST(inbox_seen.seen_at, EXCLUDED.seen_at)
             RETURNING seen_at",
        )
        .bind(did)
        .bind(s.as_str())
        .bind(seen)
        .fetch_one(pool)
        .await?;
        earliest = Some(earliest.map_or(stored, |e| e.min(stored)));
    }
    Ok(json!({"seenAt": serve(earliest.unwrap_or(seen))}))
}

/// `did`'s preferences, nulls read as true.
///
/// # Errors
///
/// A database error.
pub async fn preferences(pool: &PgPool, did: &str) -> Result<Value, sqlx::Error> {
    let row: Option<(Option<bool>, Option<bool>, Option<bool>)> = sqlx::query_as(
        "SELECT reports, account, labels FROM inbox_notification_preference WHERE did = $1",
    )
    .bind(did)
    .fetch_optional(pool)
    .await?;
    let (r, a, l) = row.unwrap_or_default();
    Ok(json!({"preferences": {
        "reports": r.unwrap_or(true),
        "account": a.unwrap_or(true),
        "labels": l.unwrap_or(true),
    }}))
}

#[derive(Deserialize)]
struct PrefInput {
    #[serde(default)]
    reports: Option<bool>,
    #[serde(default)]
    account: Option<bool>,
    #[serde(default)]
    labels: Option<bool>,
}

/// `putNotificationPreferences` for `did` with the raw body.
///
/// # Errors
///
/// `400 InvalidRequest` with no category, or a database error.
pub async fn put_preferences_as(pool: &PgPool, did: &str, body: &[u8]) -> Result<Value, Error> {
    let input: PrefInput = read_json(body, DEFAULT_JSON_LIMIT)?;
    if input.reports.is_none() && input.account.is_none() && input.labels.is_none() {
        return Err(XrpcError::invalid_request("At least one preference must be provided").into());
    }
    sqlx::query(
        "INSERT INTO inbox_notification_preference (did, reports, account, labels)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (did) DO UPDATE SET
             reports = coalesce(EXCLUDED.reports, inbox_notification_preference.reports),
             account = coalesce(EXCLUDED.account, inbox_notification_preference.account),
             labels = coalesce(EXCLUDED.labels, inbox_notification_preference.labels)",
    )
    .bind(did)
    .bind(input.reports)
    .bind(input.account)
    .bind(input.labels)
    .execute(pool)
    .await?;
    Ok(preferences(pool, did).await?)
}

fn answer(r: Result<Value, Error>) -> Response {
    match r {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => internal(e),
    }
}

/// `GET /xrpc/tools.ozone.inbox.listNotifications`.
pub async fn list_notifications(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let p = Params::parse(q.as_deref());
    match access::viewer(&st, &headers, LIST_NOTIFICATIONS, &p).await {
        Ok(v) => answer(list(&st.pool, &ids(&list_scope(&st, &v)), &v.did, &p).await),
        Err(e) => e.into_response(),
    }
}

/// `GET /xrpc/tools.ozone.inbox.getUnreadCount`.
pub async fn get_unread_count(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let p = Params::parse(q.as_deref());
    match access::viewer(&st, &headers, GET_UNREAD_COUNT, &p).await {
        Ok(v) => answer(unread(&st.pool, &ids(&list_scope(&st, &v)), &v.did, &p).await),
        Err(e) => e.into_response(),
    }
}

/// `POST /xrpc/tools.ozone.inbox.updateSeen`.
pub async fn update_seen(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    match access::own(&st, &headers, UPDATE_SEEN).await {
        Ok(v) => answer(update_seen_as(&st.pool, &v.did, &body).await),
        Err(e) => e.into_response(),
    }
}

/// `GET /xrpc/tools.ozone.inbox.getNotificationPreferences`.
pub async fn get_notification_preferences(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let p = Params::parse(q.as_deref());
    match access::viewer(&st, &headers, GET_NOTIFICATION_PREFERENCES, &p).await {
        Ok(v) => answer(preferences(&st.pool, &v.did).await.map_err(Into::into)),
        Err(e) => e.into_response(),
    }
}

/// `POST /xrpc/tools.ozone.inbox.putNotificationPreferences`.
pub async fn put_notification_preferences(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match access::own(&st, &headers, PUT_NOTIFICATION_PREFERENCES).await {
        Ok(v) => answer(put_preferences_as(&st.pool, &v.did, &body).await),
        Err(e) => e.into_response(),
    }
}
