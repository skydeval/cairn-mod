//! The actioned-author inbox: `tools.ozone.inbox.
//! listActionedSubjects`, `getActionedSubject` and `getUnreadCount`, each
//! scoped to the caller as author. Any authenticated DID may call them,
//! member or not.
//!
//!  rebuilds these endpoints to Ozone's full shape (,
//!,).  builds the part needs, in that shape so slice
//! 3 extends it rather than replacing it:
//!
//! - **Whose subjects:** status rows whose DID is the caller with at least
//!   one public action other than a reversal: a takedown, or a label event
//!  . A subject only reported, acknowledged or commented on
//!   is not listed.
//! - **`subjectView`:** `src`, `subject` (`repoRef`, or `strongRef` with the
//!   status row's first CID), `enforcement`, `isRead`, `createdAt` (the
//!   first action), `updatedAt` (the newest public event, reversals
//!   included, or the status row's `updated_at` if later), `latestAction`,
//!   `actionCount`.  has no seen markers, so nothing is read (Ozone
//!   with no watermark); no appeal tickets, so no `appeal` or
//!   `availableActions`, and the `pending` and `resolved` filters match
//!   nothing.
//! - **`actionView`:** `{id, type, createdAt, expiresAt?, scope, labels?,
//!   reversedAt?}`; never a comment or any moderator note (
//!   #55). A reverseTakedown is not listed; it stamps `reversedAt` on the
//!   newest open takedown. A label removal is listed (`labelRemoved`) and
//!   stamps `reversedAt` on the newest earlier action that applied that
//!   value.
//! - **Scope**: `network` when the subject has an
//!   enforcement outbox row (a PDS push was written), else `app`.
//! - **No `record`** in `getActionedSubject` for any subject in 
//!   ( requires it absent for private-tier subjects;
//!    decides the public ones).
//! - **`getUnreadCount`:** the caller's `author_notification` rows (no
//!   watermark yet), all in `subjects`.
//! - A `did` parameter naming anyone but the caller is `403 Forbidden`
//!   (previews are ).
//!
//! Read-time "now" (running suspensions, label expiry) is one database
//! clock read per request ( S13). Nothing here writes a row or
//! calls out.

use std::collections::HashMap;

use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::compat::{self, STATUS_COLUMNS, STATUS_FROM, StatusRow, split_uri, time};
use super::moderation::{Params, cursor, parse_cursor};
use super::{AppState, caller};
use crate::error::{Error, XrpcError};
use crate::model::labels::identity::kind_for_uri;
use crate::model::labels::{LabelerKind, active_rows};

/// Both labelers' DIDs: the public one is also the service DID every view
/// names as `src`.
#[derive(Debug, Clone, Copy)]
pub struct Dids<'a> {
    /// The public labeler (the service DID).
    pub public: &'a str,
    /// The private labeler.
    pub private: &'a str,
}

impl<'a> Dids<'a> {
    fn of(st: &'a AppState) -> Self {
        Self {
            public: st.config.service.did.as_str(),
            private: st.config.private_labeler.did.as_str(),
        }
    }
}

/// `tools.ozone.inbox.listActionedSubjects`.
pub const LIST_ACTIONED_SUBJECTS: &str = "tools.ozone.inbox.listActionedSubjects";
/// `tools.ozone.inbox.getActionedSubject`.
pub const GET_ACTIONED_SUBJECT: &str = "tools.ozone.inbox.getActionedSubject";
/// `tools.ozone.inbox.getUnreadCount`.
pub const GET_UNREAD_COUNT: &str = "tools.ozone.inbox.getUnreadCount";

/// Label values never shown as labels (they are the takedown itself).
const ENFORCEMENT_VALUES: [&str; 2] = ["!takedown", "!suspend"];

/// One public event on a subject.
#[derive(Debug, Clone, sqlx::FromRow)]
struct PublicEvent {
    id: i64,
    action: String,
    create_label_vals: Vec<String>,
    negate_label_vals: Vec<String>,
    duration_in_hours: Option<i32>,
    created_at: DateTime<Utc>,
}

/// One listed action, before it is a view.
#[derive(Debug, Clone)]
struct Action {
    id: i64,
    kind: &'static str,
    created_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    labels: Vec<String>,
    is_takedown: bool,
    reversed_at: Option<DateTime<Utc>>,
}

fn visible(vals: &[String]) -> Vec<String> {
    vals.iter()
        .filter(|v| !v.trim().is_empty() && !ENFORCEMENT_VALUES.contains(&v.as_str()))
        .cloned()
        .collect()
}

/// The listed actions of a subject from its public events, oldest first,
/// with reversals paired.
fn actions(events: &[PublicEvent], account: bool) -> Vec<Action> {
    let mut out: Vec<Action> = Vec::new();
    // Per label value: the index of the newest open application.
    let mut open_label: HashMap<String, usize> = HashMap::new();
    for e in events {
        match e.action.as_str() {
            "modEventTakedown" => out.push(Action {
                id: e.id,
                kind: match (account, e.duration_in_hours) {
                    (false, _) => "contentRemoved",
                    (true, Some(d)) if d > 0 => "accountSuspended",
                    (true, _) => "accountTakedown",
                },
                created_at: e.created_at,
                expires_at: e
                    .duration_in_hours
                    .filter(|d| *d > 0)
                    .map(|d| e.created_at + TimeDelta::hours(i64::from(d))),
                labels: Vec::new(),
                is_takedown: true,
                reversed_at: None,
            }),
            "modEventReverseTakedown" => {
                if let Some(a) = out
                    .iter_mut()
                    .rev()
                    .find(|a| a.is_takedown && a.reversed_at.is_none())
                {
                    a.reversed_at = Some(e.created_at);
                }
            }
            "modEventLabel" => {
                let created = visible(&e.create_label_vals);
                let negated = visible(&e.negate_label_vals);
                for v in &negated {
                    if let Some(i) = open_label.remove(v) {
                        let a = &mut out[i];
                        a.reversed_at =
                            Some(a.reversed_at.map_or(e.created_at, |t| t.max(e.created_at)));
                    }
                }
                let (kind, labels) = if !created.is_empty() {
                    ("labelApplied", created)
                } else if !negated.is_empty() {
                    ("labelRemoved", negated)
                } else {
                    continue;
                };
                if kind == "labelApplied" {
                    for v in &labels {
                        open_label.insert(v.clone(), out.len());
                    }
                }
                out.push(Action {
                    id: e.id,
                    kind,
                    created_at: e.created_at,
                    expires_at: None,
                    labels,
                    is_takedown: false,
                    reversed_at: None,
                });
            }
            _ => {}
        }
    }
    out
}

fn action_view(a: &Action, takedown_scope: &str) -> Value {
    let mut v = json!({"id": a.id, "type": a.kind, "createdAt": time(a.created_at)});
    if a.is_takedown {
        v["scope"] = takedown_scope.into();
    } else {
        v["scope"] = "app".into();
        v["labels"] = json!(a.labels);
    }
    if let Some(t) = a.expires_at {
        v["expiresAt"] = time(t).into();
    }
    if let Some(t) = a.reversed_at {
        v["reversedAt"] = time(t).into();
    }
    v
}

/// What the inbox computes for one subject.
struct Subject {
    status: StatusRow,
    actions: Vec<Action>,
    newest_event: DateTime<Utc>,
    takedown_scope: &'static str,
    enforcement: Value,
}

impl Subject {
    fn created_at(&self) -> DateTime<Utc> {
        self.actions
            .first()
            .map_or(self.status.created_at, |a| a.created_at)
    }

    fn updated_at(&self) -> DateTime<Utc> {
        self.newest_event.max(self.status.updated_at)
    }

    fn base_view(&self, src: &str) -> Value {
        let s = &self.status;
        json!({
            "src": src,
            "subject": compat::subject_ref(&s.did, &s.record_path, s.record_cid.as_deref()),
            "enforcement": self.enforcement,
            "isRead": false,
            "createdAt": time(self.created_at()),
            "updatedAt": time(self.updated_at()),
        })
    }

    fn list_view(&self, src: &str) -> Value {
        let mut v = self.base_view(src);
        if let Some(a) = self.actions.last() {
            v["latestAction"] = action_view(a, self.takedown_scope);
        }
        v["actionCount"] = self.actions.len().into();
        v
    }
}

/// Load and compute one subject; `None` when it has no listed action.
async fn load_subject(
    pool: &PgPool,
    labelers: Dids<'_>,
    status: StatusRow,
    now: DateTime<Utc>,
) -> Result<Option<Subject>, sqlx::Error> {
    let events: Vec<PublicEvent> = sqlx::query_as(
        "SELECT id, action, create_label_vals, negate_label_vals, duration_in_hours, created_at
         FROM moderation_event
         WHERE subject_did = $1 AND subject_record_path = $2
           AND action IN ('modEventTakedown', 'modEventReverseTakedown', 'modEventLabel')
         ORDER BY created_at, id",
    )
    .bind(&status.did)
    .bind(&status.record_path)
    .fetch_all(pool)
    .await?;
    let account = status.record_path.is_empty();
    let acts = actions(&events, account);
    if acts.is_empty() {
        return Ok(None);
    }
    let newest_event = events.last().map_or(status.updated_at, |e| e.created_at);
    let pushed: bool = if account {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM enforcement_outbox WHERE kind = 'account' AND did = $1)",
        )
        .bind(&status.did)
        .fetch_one(pool)
        .await?
    } else {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM enforcement_outbox WHERE kind = 'record' AND uri = $1)",
        )
        .bind(format!("at://{}/{}", status.did, status.record_path))
        .fetch_one(pool)
        .await?
    };
    let takedown_scope = if pushed { "network" } else { "app" };
    let label_uri = if account {
        status.did.clone()
    } else {
        format!("at://{}/{}", status.did, status.record_path)
    };
    // The subject's labeler's rows: a private post's labels are
    // the private labeler's. Values only, never label objects.
    let src = match kind_for_uri(&label_uri) {
        LabelerKind::Public => labelers.public,
        LabelerKind::Private => labelers.private,
    };
    let mut conn = pool.acquire().await?;
    let mut labels: Vec<String> = active_rows(&mut conn, src, &label_uri, &[], Some(now))
        .await?
        .into_iter()
        .map(|(_, v)| v)
        .filter(|v| !ENFORCEMENT_VALUES.contains(&v.as_str()))
        .collect();
    labels.sort();
    labels.dedup();
    let running = status.suspend_until.filter(|t| *t > now);
    let state = if account && status.takendown && running.is_none() {
        "takendown"
    } else if account && running.is_some() {
        "suspended"
    } else if !account && (status.takendown || running.is_some()) {
        "removed"
    } else if !labels.is_empty() {
        "labeled"
    } else {
        "none"
    };
    let mut enforcement = json!({"state": state});
    match state {
        "labeled" => enforcement["scope"] = "app".into(),
        "none" => {}
        _ => enforcement["scope"] = takedown_scope.into(),
    }
    if !labels.is_empty() {
        enforcement["labels"] = json!(labels);
    }
    if let Some(t) = running {
        enforcement["expiresAt"] = time(t).into();
    }
    Ok(Some(Subject {
        status,
        actions: acts,
        newest_event,
        takedown_scope,
        enforcement,
    }))
}

/// The caller, admitted, and refusing a `did` preview of anyone else.
async fn author(
    st: &AppState,
    headers: &HeaderMap,
    nsid: &str,
    p: &Params,
) -> Result<String, Response> {
    let c = caller(st, headers, nsid)
        .await
        .map_err(IntoResponse::into_response)?;
    if p.one("did").is_some_and(|d| d != c.did) {
        return Err(XrpcError::new(
            axum::http::StatusCode::FORBIDDEN,
            "Forbidden",
            Some("Unauthorized"),
        )
        .into_response());
    }
    Ok(c.did)
}

fn internal(e: impl Into<Error>) -> Response {
    let e: Error = e.into();
    e.into_response()
}

/// The `listActionedSubjects` answer for `viewer`.
///
/// # Errors
///
/// A bad parameter (`400`) or a database error.
pub async fn list_page(
    pool: &PgPool,
    labelers: Dids<'_>,
    viewer: &str,
    p: &Params,
    now: DateTime<Utc>,
) -> Result<Value, Error> {
    let limit = p.limit(50, 100)?;
    let filter = p.one("filter").unwrap_or("all");
    if !matches!(filter, "all" | "pending" | "resolved" | "unread") {
        return Err(XrpcError::invalid_request("Invalid filter").into());
    }
    let by_created = match p.one("sortField").unwrap_or("updatedAt") {
        "updatedAt" => false,
        "createdAt" => true,
        _ => return Err(XrpcError::invalid_request("Invalid sortField").into()),
    };
    let asc = p.one("sortDirection") == Some("asc");
    let after = p.one("cursor").map(parse_cursor).transpose()?;
    //  has no appeal tickets: nothing is pending or resolved.
    if matches!(filter, "pending" | "resolved") {
        return Ok(json!({"subjects": []}));
    }
    let rows: Vec<StatusRow> = sqlx::query_as(&format!(
        "SELECT {STATUS_COLUMNS} FROM {STATUS_FROM} WHERE s.did = $1 ORDER BY s.id"
    ))
    .bind(viewer)
    .fetch_all(pool)
    .await?;
    let mut subjects = Vec::new();
    for row in rows {
        if let Some(s) = load_subject(pool, labelers, row, now).await? {
            subjects.push(s);
        }
    }
    let key = |s: &Subject| {
        (
            if by_created {
                s.created_at()
            } else {
                s.updated_at()
            },
            s.status.id,
        )
    };
    subjects.sort_by_key(key);
    if !asc {
        subjects.reverse();
    }
    if let Some((t, id)) = after {
        let t = t.ok_or_else(|| XrpcError::invalid_request("Invalid cursor"))?;
        subjects.retain(|s| {
            if asc {
                key(s) > (t, id)
            } else {
                key(s) < (t, id)
            }
        });
    }
    let more = subjects.len() > limit as usize;
    subjects.truncate(limit as usize);
    let mut body = json!({
        "subjects": subjects.iter().map(|s| s.list_view(labelers.public)).collect::<Vec<_>>()
    });
    if more && let Some(last) = subjects.last() {
        let (t, id) = key(last);
        body["cursor"] = cursor(Some(t), id).into();
    }
    Ok(body)
}

/// `GET /xrpc/tools.ozone.inbox.listActionedSubjects`.
pub async fn list_actioned_subjects(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let p = Params::parse(q.as_deref());
    let viewer = match author(&st, &headers, LIST_ACTIONED_SUBJECTS, &p).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let now = match compat::db_now(&st.pool).await {
        Ok(n) => n,
        Err(e) => return internal(e),
    };
    match list_page(&st.pool, Dids::of(&st), &viewer, &p, now).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => internal(e),
    }
}

/// The `getActionedSubject` answer for `viewer`.
///
/// # Errors
///
/// `400 NotFound` for a subject that is not the viewer's or has no action;
/// a bad parameter; a database error.
pub async fn detail(
    pool: &PgPool,
    labelers: Dids<'_>,
    viewer: &str,
    p: &Params,
    now: DateTime<Utc>,
) -> Result<Value, Error> {
    let not_found = || {
        XrpcError::bad_request(
            "NotFound",
            "No subject was found, or the authenticated account does not own the subject",
        )
    };
    let limit = p.limit(50, 100)? as usize;
    let subject = p
        .one("subject")
        .ok_or_else(|| XrpcError::invalid_request("subject is required"))?;
    let (did, path) = if subject.starts_with("did:") {
        (subject.to_owned(), String::new())
    } else {
        let (d, c, r) = split_uri(subject).ok_or_else(not_found)?;
        (d.to_owned(), format!("{c}/{r}"))
    };
    if did != viewer {
        return Err(not_found().into());
    }
    let status = compat::status_row(pool, &did, &path)
        .await?
        .ok_or_else(not_found)?;
    let s = load_subject(pool, labelers, status, now)
        .await?
        .ok_or_else(not_found)?;
    // Newest first; the cursor is `<createdAt>::<id>` of the last one sent.
    let mut page: Vec<&Action> = s.actions.iter().rev().collect();
    if let Some(c) = p.one("cursor") {
        let (t, id) = parse_cursor(c)?;
        let t = t.ok_or_else(|| XrpcError::invalid_request("Invalid cursor"))?;
        page.retain(|a| (a.created_at, a.id) < (t, id));
    }
    let more = page.len() > limit;
    page.truncate(limit);
    let mut v = s.base_view(labelers.public);
    v["actions"] = json!(
        page.iter()
            .map(|a| action_view(a, s.takedown_scope))
            .collect::<Vec<_>>()
    );
    if more && let Some(last) = page.last() {
        v["cursor"] = cursor(Some(last.created_at), last.id).into();
    }
    Ok(v)
}

/// `GET /xrpc/tools.ozone.inbox.getActionedSubject`.
pub async fn get_actioned_subject(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let p = Params::parse(q.as_deref());
    let viewer = match author(&st, &headers, GET_ACTIONED_SUBJECT, &p).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let now = match compat::db_now(&st.pool).await {
        Ok(n) => n,
        Err(e) => return internal(e),
    };
    match detail(&st.pool, Dids::of(&st), &viewer, &p, now).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => internal(e),
    }
}

/// `GET /xrpc/tools.ozone.inbox.getUnreadCount`.
pub async fn get_unread_count(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let p = Params::parse(q.as_deref());
    let viewer = match author(&st, &headers, GET_UNREAD_COUNT, &p).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let section = p.one("section");
    if !matches!(
        section,
        None | Some("reports" | "subjects" | "accountStatus")
    ) {
        return XrpcError::invalid_request("Invalid section").into_response();
    }
    let subjects: i64 =
        match sqlx::query_scalar("SELECT count(*) FROM author_notification WHERE author_did = $1")
            .bind(&viewer)
            .fetch_one(&st.pool)
            .await
        {
            Ok(n) => n,
            Err(e) => return internal(e),
        };
    let counts = match section {
        None => json!({"total": subjects, "reports": 0, "subjects": subjects, "accountStatus": 0}),
        Some("subjects") => json!({"total": subjects, "subjects": subjects}),
        Some(other) => {
            let mut m = serde_json::Map::new();
            m.insert("total".into(), 0.into());
            m.insert(other.to_owned(), 0.into());
            Value::Object(m)
        }
    };
    axum::Json(json!({"unreadCounts": counts})).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(id: i64, action: &str, create: &[&str], negate: &[&str], d: Option<i32>) -> PublicEvent {
        PublicEvent {
            id,
            action: action.to_owned(),
            create_label_vals: create.iter().map(|s| (*s).to_owned()).collect(),
            negate_label_vals: negate.iter().map(|s| (*s).to_owned()).collect(),
            duration_in_hours: d,
            created_at: DateTime::from_timestamp(1_700_000_000 + id * 60, 0).unwrap(),
        }
    }

    #[test]
    fn reversals_pair_with_the_newest_open_action_and_are_not_listed() {
        let events = [
            ev(1, "modEventTakedown", &[], &[], None),
            ev(2, "modEventReverseTakedown", &[], &[], None),
            ev(3, "modEventTakedown", &[], &[], Some(24)),
            ev(4, "modEventLabel", &["spam", "rude"], &[], None),
            ev(5, "modEventLabel", &[], &["spam"], None),
            ev(6, "modEventLabel", &["!takedown"], &[], None),
        ];
        let a = actions(&events, true);
        let kinds: Vec<_> = a.iter().map(|x| (x.id, x.kind)).collect();
        assert_eq!(
            kinds,
            [
                (1, "accountTakedown"),
                (3, "accountSuspended"),
                (4, "labelApplied"),
                (5, "labelRemoved"),
            ]
        );
        assert_eq!(a[0].reversed_at, Some(events[1].created_at));
        assert_eq!(a[1].reversed_at, None);
        assert_eq!(
            a[1].expires_at,
            Some(events[2].created_at + TimeDelta::hours(24))
        );
        assert_eq!(a[2].reversed_at, Some(events[4].created_at));
        assert_eq!(a[3].labels, ["spam"]);
        let record = actions(&events[..1], false);
        assert_eq!(record[0].kind, "contentRemoved");
    }
}
