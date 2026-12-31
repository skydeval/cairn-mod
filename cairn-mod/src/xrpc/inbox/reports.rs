//! The reporter inbox (Ozone's):
//! `tools.ozone.inbox.listReports` and
//! `getReport`.
//!
//! - **Whose reports:** `report` rows whose source event's `created_by` and
//!   whose `reporter_did` are the viewer, and that are not appeal reports
//!   (both tokens). A moderator's own `emitEvent` report counts.
//! - **`reportView`:** `src`, `id`, `isRead` (`updated_at` at or before the
//!   `reports` watermark, at ms), `reasonType`, `reason` (the viewer's own
//!   comment from the report event, when non-empty), `subject` (the report
//!   event's, with its reported CID), `status` (`resolved` when closed, else
//!   `pending`), `createdAt`, `updatedAt`; when closed and the closing
//!   activity (the highest-id `closeActivity`) has a numeric
//!   `meta.actionEventId` naming a public event, `lastActionTaken` and
//!   `scope` from that event alone, never a nearby one.
//! - **A report a scheduled takedown closed** stays `pending`, in the filters
//!   too, until the takedown happens; then the takedown is what the report
//!   shows, and its time is `resolvedAt`.
//! - **`getReport`:** `{report, resolution?}`; `report` without `isRead`,
//!   `lastActionTaken` and `scope`, plus `record` ([`super::record`]) and,
//!   for an account or a record, `accountStatus` and `subjectStatus`
//!   (`statuses`);
//!   `resolution` when closed with a `closed_at`: `outcome` `actionTaken`
//!   (a linked public action), `noAction` (no numeric `actionEventId`, or it
//!   names an acknowledge), else `other`; `actionTaken`, `scope`,
//!   `resolvedAt`. Another's id is `400 NotFound`.
//!
//! Reads only public columns: never a note, `action_note`, `mod_tool`, a
//! moderator's comment or another reporter. No label value reaches a
//! reporter: the action type is all they learn.

#![deny(clippy::wildcard_enum_match_arm)]

use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, QueryBuilder};

use super::seen::{Section, watermarks};
use super::subjects::takedown_scope;
use super::time::{is_read, ms_sql, serve};
use super::{
    GET_REPORT, InboxLabeler, LIST_REPORTS, access, cursor, ids, internal, list_scope, record,
};
use crate::error::{Error, XrpcError};
use crate::model::inbox::action::action_type_with;
use crate::model::inbox::appeal::{APPEAL_REPORT_SQL, action_event_id, closing_activity};
use crate::model::inbox::standing::Enforcement;
use crate::model::inbox::start;
use crate::model::reports::closing::PENDING_CLOSURE;
use crate::model::subject::keys::event_key_columns;
use crate::model::subject::{EventKey, StatusKey, SubjectKind, SubjectType};
use crate::xrpc::AppState;
use crate::xrpc::moderation::Params;

#[derive(Debug, Clone, sqlx::FromRow)]
struct Row {
    id: i64,
    labeler_id: i64,
    status: String,
    report_type: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    closed_at: Option<DateTime<Utc>>,
    comment: Option<String>,
    #[sqlx(flatten)]
    key: EventKey,
    meta: Value,
    subject_cid: Option<String>,
    closure_pending: bool,
    fired_id: Option<i64>,
    fired_at: Option<DateTime<Utc>>,
}

impl Row {
    /// Closed, and by nothing still to come.
    fn resolved(&self) -> bool {
        self.status == "closed" && !self.closure_pending
    }
}

/// The takedown of the schedule that closed the report (`fired`).
const FIRED: &str = "LEFT JOIN LATERAL (
        SELECT f.id, f.created_at FROM scheduled_action sa
        JOIN moderation_event f ON f.id = sa.execution_event_id
        WHERE sa.id = r.closing_schedule_id AND sa.status = 'executed') fired ON true";

fn columns() -> String {
    format!(
        "r.id, r.labeler_id, r.status, r.report_type, r.created_at, r.updated_at, \
         r.closed_at, e.comment, {}, e.meta, e.subject_cid, \
         {PENDING_CLOSURE} AS closure_pending, fired.id AS fired_id, \
         fired.created_at AS fired_at",
        event_key_columns("e")
    )
}

fn whose() -> String {
    format!(
        "FROM report r JOIN moderation_event e ON e.id = r.event_id {FIRED}
         WHERE NOT (r.{APPEAL_REPORT_SQL}) AND r.reporter_did = $1 AND e.created_by = $1
           AND r.labeler_id = $3 AND {}",
        start::visible_sql("r.created_at")
    )
}

/// What a closed report's closing activity (its highest-id
/// `closeActivity`) links through its numeric `meta.actionEventId`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Link {
    /// No linked event.
    None,
    /// A linked id that names no event.
    Missing,
    /// A linked event: its action and, when public, its type and scope.
    Event {
        action: String,
        public: Option<(&'static str, Option<&'static str>)>,
    },
}

async fn link(pool: &PgPool, r: &Row) -> Result<Link, sqlx::Error> {
    if !r.resolved() {
        return Ok(Link::None);
    }
    let mut c = pool.acquire().await?;
    let id = match r.fired_id {
        // Closed by a schedule: what it did, not the scheduling.
        Some(id) => id,
        None => {
            let Some((_, meta)) = closing_activity(&mut c, r.id).await? else {
                return Ok(Link::None);
            };
            match action_event_id(meta.as_ref()) {
                Some(id) => id,
                None => return Ok(Link::None),
            }
        }
    };
    type Ev = (
        String,
        SubjectType,
        Option<String>,
        Option<String>,
        Option<i32>,
        Vec<String>,
        Vec<String>,
        Option<String>,
    );
    let ev: Option<Ev> = sqlx::query_as(
        "SELECT action, subject_type, subject_uri, meta ->> 'ozoneSubjectType',
                duration_in_hours, create_label_vals, negate_label_vals, target_services
         FROM moderation_event WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&mut *c)
    .await?;
    let Some((action, ty, uri, ozone_type, duration, create, negate, targets)) = ev else {
        return Ok(Link::Missing);
    };
    // Ozone's `publicActionType`: a takedown removes content on every
    // subject but the account (an imported chat subject stored as the
    // account included); a reversal restores content when it has a URI. A
    // message's takedown is an action taken, with no scope, and its reversal
    // none.
    let removes = match ty {
        SubjectType::Account => ozone_type.is_some(),
        SubjectType::Record | SubjectType::Message | SubjectType::Convo => true,
    };
    let restores = uri.is_some();
    let message = ty == SubjectType::Message
        || ozone_type.as_deref() == Some("chat.bsky.convo.defs#messageRef");
    let public = action_type_with(
        &action, message, removes, restores, duration, &create, &negate,
    )
    .map(|t| {
        let scope = match action.as_str() {
            "modEventTakedown" if message => None,
            "modEventTakedown" => Some(takedown_scope(targets.as_deref())),
            "modEventLabel" => Some("app"),
            _ => None,
        };
        (t, scope)
    });
    Ok(Link::Event { action, public })
}

fn subject(r: &Row) -> Value {
    crate::xrpc::compat::subject_lex(&r.key.view_subject(&r.meta), r.subject_cid.as_deref())
}

fn base(src: &str, r: &Row) -> Value {
    let mut v = json!({
        "src": src,
        "id": r.id,
        "reasonType": r.report_type,
        "subject": subject(r),
        "status": if r.resolved() { "resolved" } else { "pending" },
        "createdAt": serve(r.created_at),
        "updatedAt": serve(r.updated_at),
    });
    if let Some(c) = r.comment.as_deref().filter(|c| !c.is_empty()) {
        v["reason"] = c.into();
    }
    v
}

/// The `listReports` answer for `did` over the labelers of `scope`:
/// one stream by the sort field, ties broken by labeler
/// id then report id, each report naming its labeler's public DID as `src`.
///
/// # Errors
///
/// A bad parameter (`400`) or a database error.
pub async fn list(
    pool: &PgPool,
    scope: &[InboxLabeler],
    did: &str,
    p: &Params,
) -> Result<Value, Error> {
    let limit = p.limit(50, 100)?;
    let filter = p.one("filter").unwrap_or("all");
    if !matches!(filter, "all" | "pending" | "resolved" | "unread") {
        return Err(XrpcError::invalid_request("Invalid filter").into());
    }
    let col = match p.one("sortField").unwrap_or("updatedAt") {
        "updatedAt" => "updated_at",
        "createdAt" => "created_at",
        _ => return Err(XrpcError::invalid_request("Invalid sortField").into()),
    };
    let asc = match p.one("sortDirection").unwrap_or("desc") {
        "desc" => false,
        "asc" => true,
        _ => return Err(XrpcError::invalid_request("Invalid sortDirection").into()),
    };
    let after = p.one("cursor").map(cursor::decode_in).transpose()?;
    let w = watermarks(pool, did).await?.get(Section::Reports);
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(format!(
        "SELECT {} FROM report r JOIN moderation_event e ON e.id = r.event_id {FIRED}
         WHERE NOT (r.{APPEAL_REPORT_SQL}) AND e.created_by = r.reporter_did
           AND {} AND r.labeler_id = ANY(",
        columns(),
        start::visible_sql("r.created_at")
    ));
    qb.push_bind(ids(scope))
        .push(") AND r.reporter_did = ")
        .push_bind(did.to_owned());
    match filter {
        "pending" => {
            qb.push(format!(" AND (r.status <> 'closed' OR {PENDING_CLOSURE})"));
        }
        "resolved" => {
            qb.push(format!(
                " AND r.status = 'closed' AND NOT {PENDING_CLOSURE}"
            ));
        }
        "unread" => {
            if let Some(w) = w {
                qb.push(format!(" AND {} > ", ms_sql("r.updated_at")))
                    .push_bind(w);
            }
        }
        _ => {}
    }
    let (cmp, dir) = if asc { (">", "ASC") } else { ("<", "DESC") };
    if let Some((t, labeler, id)) = after {
        qb.push(format!(" AND (r.{col}, r.labeler_id, r.id) {cmp} ("))
            .push_bind(t)
            .push(", ")
            .push_bind(labeler)
            .push(", ")
            .push_bind(id)
            .push(")");
    }
    qb.push(format!(
        " ORDER BY r.{col} {dir}, r.labeler_id {dir}, r.id {dir} LIMIT "
    ))
    .push_bind(limit + 1);
    let mut rows: Vec<Row> = qb.build_query_as().fetch_all(pool).await?;
    let more = rows.len() as i64 > limit;
    rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    let mut reports = Vec::with_capacity(rows.len());
    for r in &rows {
        let Some(l) = scope.iter().find(|l| l.id == r.labeler_id) else {
            continue;
        };
        let mut v = base(&l.public, r);
        v["isRead"] = is_read(r.updated_at, w).into();
        if let Link::Event {
            public: Some((t, scope)),
            action,
        } = link(pool, r).await?
        {
            v["lastActionTaken"] = t.into();
            if action != "modEventReverseTakedown"
                && let Some(s) = scope
            {
                v["scope"] = s.into();
            }
        }
        reports.push(v);
    }
    let mut body = json!({"reports": reports});
    if more && let Some(last) = rows.last() {
        let t = if col == "updated_at" {
            last.updated_at
        } else {
            last.created_at
        };
        body["cursor"] = cursor::encode_in(t, last.labeler_id, last.id).into();
    }
    Ok(body)
}

/// `400 NotFound` for a report that is not the viewer's.
pub fn not_found() -> XrpcError {
    XrpcError::bad_request(
        "NotFound",
        "No report was found, or the authenticated account did not submit it",
    )
}

/// Adds to `report` what labeler `labeler_id` holds now about the reported
/// account (`accountStatus`) and, for a record, the record
/// (`subjectStatus`), each left out without a status row. `viewer` is the
/// reporter. Nothing says whether a kryphocron post is removed or deleted to
/// anyone but its author, and nothing is said about an Umbrae post or its
/// author.
///
/// # Errors
///
/// A database error.
async fn statuses(
    pool: &PgPool,
    labeler_id: i64,
    viewer: &str,
    r: &Row,
    report: &mut Value,
) -> Result<(), sqlx::Error> {
    let subject = r.key.to_subject();
    let record = match subject.kind() {
        SubjectKind::Account => false,
        SubjectKind::Record(_) => !subject.is_kryphocron_post() || subject.did() == viewer,
        SubjectKind::Message { .. } | SubjectKind::Convo { .. } | SubjectKind::Umbrae(_) => {
            return Ok(());
        }
    };
    let now = crate::xrpc::compat::db_now(pool).await?;
    let account = StatusKey::new(subject.did(), "", "");
    if let Some(s) = crate::xrpc::compat::status_row(pool, labeler_id, &account).await? {
        let e = Enforcement::of(s.takendown, s.suspend_until, now);
        report["accountStatus"] = json!({"enforcement": e.as_str()});
        let hosting = match s.hosting_status.as_str() {
            "tombstoned" => Some("deleted"),
            h @ ("active" | "deleted" | "deactivated" | "suspended" | "takendown") => Some(h),
            _ => None,
        };
        if let Some(h) = hosting {
            report["accountStatus"]["hosting"] = h.into();
        }
    }
    if record
        && let Some(s) =
            crate::xrpc::compat::status_row(pool, labeler_id, &subject.status_key()).await?
    {
        let e = Enforcement::of(s.takendown, s.suspend_until, now);
        report["subjectStatus"] = json!({"takendown": e != Enforcement::None});
        match s.hosting_status.as_str() {
            "deleted" => report["subjectStatus"]["deleted"] = true.into(),
            "active" => report["subjectStatus"]["deleted"] = false.into(),
            _ => {}
        }
    }
    Ok(())
}

/// The `getReport` answer for `did` in labeler `labeler_id` (`src` its
/// public DID): another labeler's report is `400 NotFound`, as another
/// reporter's is (per-item calls answer for the origin).
///
/// # Errors
///
/// `400 NotFound`; a bad parameter; a database error.
pub async fn get(
    pool: &PgPool,
    labeler_id: i64,
    src: &str,
    did: &str,
    p: &Params,
) -> Result<Value, Error> {
    let id = p
        .int("id")?
        .ok_or_else(|| XrpcError::invalid_request("id is required"))?;
    let row: Option<Row> =
        sqlx::query_as(&format!("SELECT {} {} AND r.id = $2", columns(), whose()))
            .bind(did)
            .bind(id)
            .bind(labeler_id)
            .fetch_optional(pool)
            .await?;
    let r = row.ok_or_else(not_found)?;
    let mut report = base(src, &r);
    if let Some(uri) = r.key.record_uri()
        && let Some(rec) = record::record(pool, uri, r.subject_cid.as_deref()).await?
    {
        report["record"] = rec;
    }
    statuses(pool, labeler_id, did, &r, &mut report).await?;
    let mut body = json!({"report": report});
    if r.resolved()
        && let Some(closed) = r.fired_at.or(r.closed_at)
    {
        let mut res = json!({"resolvedAt": serve(closed)});
        match link(pool, &r).await? {
            Link::None => res["outcome"] = "noAction".into(),
            Link::Event { action, .. } if action == "modEventAcknowledge" => {
                res["outcome"] = "noAction".into();
            }
            Link::Event {
                public: Some((t, scope)),
                action,
            } => {
                res["outcome"] = "actionTaken".into();
                res["actionTaken"] = t.into();
                if action != "modEventReverseTakedown"
                    && let Some(s) = scope
                {
                    res["scope"] = s.into();
                }
            }
            Link::Event { public: None, .. } | Link::Missing => res["outcome"] = "other".into(),
        }
        body["resolution"] = res;
    }
    Ok(body)
}

/// `GET /xrpc/tools.ozone.inbox.listReports`.
pub async fn list_reports(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let p = Params::parse(q.as_deref());
    let v = match access::viewer(&st, &headers, LIST_REPORTS, &p).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    match list(&st.pool, &list_scope(&st, &v), &v.did, &p).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => internal(e),
    }
}

/// `GET /xrpc/tools.ozone.inbox.getReport`.
pub async fn get_report(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let p = Params::parse(q.as_deref());
    let v = match access::viewer(&st, &headers, GET_REPORT, &p).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    match get(&st.pool, st.origin.labeler_id, &st.origin.did, &v.did, &p).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => internal(e),
    }
}
