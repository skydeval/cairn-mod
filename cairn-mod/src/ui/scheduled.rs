//! The Scheduled actions screen and the account screen's pending schedule.
//!
//! - `GET /ui/scheduled-actions` ([`screen`]): the stock UI's filters
//!   (status, all four by default; subjects; starts after; ends before) over
//!   [`crate::model::scheduled::list`], one card per row: id, status, the
//!   account (by its verified handle), the policies, comment and email from
//!   `eventData` (the body only for a member holding `privacy.view`, else
//!   its length), the execution time or window and its distance from
//!   now (one database clock read per request), the creator, `updatedAt`
//!   (the stock UI shows `createdAt` there: a UI difference only), the
//!   failure reason, `modTool`, and for a due `pending` row the scheduler
//!   deferred, `deferred since <time>: <reason>`. Each card shows the account
//!   by avatar and handle, its status and time as pills, the creator,
//!   policies, failure and comment in a line, and the rest under Details.
//!   Moderators select pending
//!   rows and cancel them with an optional comment.
//! - `POST /ui/scheduled-actions/cancel` ([`cancel`], CSRF): moderator+
//!   (else `401`), [`crate::model::scheduled::cancel`] for the selected
//!   DIDs, listing the ones that failed.
//! - [`subject_section`]: the account screen's pending schedule (time or
//!   window, creator, comment) with Cancel for moderators, and the subject
//!   screen's "Add to workspace".
//!
//! Read only but for the cancel: no view writes a row or a notification.

#![deny(clippy::wildcard_enum_match_arm)]

use askama::Template;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgPool;

use super::actions::Fields;
use super::session::Session;
use super::status::StatusView;
use super::{UiState, csrf_field, csrf_refusal, no_store, page, render, see_other, signed_in};
use crate::auth::privacy::{self, Privacy};
use crate::auth::roles::Permission;
use crate::error::Error;
use crate::model::scheduled::{self, ListQuery, Row, STATUSES};
use crate::model::subject::{Subject, SubjectKind};
use crate::xrpc::compat::time;

/// The screen's path.
pub const SCHEDULED_PATH: &str = "/ui/scheduled-actions";
/// The cancel form's target.
pub const CANCEL_PATH: &str = "/ui/scheduled-actions/cancel";
/// Rows per page.
pub const PAGE: i64 = 50;

/// One status checkbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusOption {
    /// The status.
    pub value: &'static str,
    /// Checked.
    pub checked: bool,
}

/// One row's card.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Card {
    /// The row id.
    pub id: i64,
    /// Its status.
    pub status: String,
    /// The account's DID (shown by its handle, [`super::handles`]).
    pub did: String,
    /// The policies, joined.
    pub policies: String,
    /// The comment, or empty.
    pub comment: String,
    /// The email's subject, or empty.
    pub email_subject: String,
    /// The email's body, or `N characters, hidden` for a member without
    /// `privacy.view`, or empty.
    pub email: String,
    /// The execution time or window.
    pub when: String,
    /// Its distance from now.
    pub distance: String,
    /// The creator.
    pub created_by: String,
    /// `updatedAt`.
    pub updated_at: String,
    /// The failure reason, or empty.
    pub failure: String,
    /// `modTool`'s name (and batch id), or empty.
    pub tool: String,
    /// `deferred since <time>: <reason>`, or empty.
    pub deferred: String,
    /// The fired takedown's event id, or empty.
    pub event: String,
    /// Pending: a moderator may select it.
    pub pending: bool,
    /// The status pill's class.
    pub pill: &'static str,
    /// The account screen's link.
    pub link: String,
    /// The account's avatar, or empty (the screen's card).
    pub avatar: String,
}

/// The screen.
#[derive(Template)]
#[template(path = "scheduled_actions.html")]
pub struct ScheduledTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The status checkboxes.
    pub statuses: Vec<StatusOption>,
    /// The subjects filter, as typed.
    pub subjects: &'a str,
    /// The starts-after filter, as typed.
    pub starts_after: &'a str,
    /// The ends-before filter, as typed.
    pub ends_before: &'a str,
    /// The cards.
    pub cards: Vec<Card>,
    /// The member may cancel.
    pub can_cancel: bool,
    /// Some card is pending.
    pub any_pending: bool,
    /// The next page's link.
    pub next: Option<String>,
    /// The cancel form's target.
    pub cancel_path: &'static str,
}

/// The screen's query (repeated `status`).
#[derive(Debug, Clone, Default)]
pub struct ScheduledQuery {
    /// Checked statuses (none: all four).
    pub statuses: Vec<String>,
    /// DIDs, separated by spaces or commas.
    pub subjects: String,
    /// A datetime.
    pub starts_after: String,
    /// A datetime.
    pub ends_before: String,
    /// The page cursor.
    pub cursor: String,
}

impl ScheduledQuery {
    fn parse(q: Option<&str>) -> Self {
        let mut out = Self::default();
        for (k, v) in url::form_urlencoded::parse(q.unwrap_or("").as_bytes()) {
            let v = v.trim().to_owned();
            match k.as_ref() {
                "status" if !v.is_empty() => out.statuses.push(v),
                "subjects" => out.subjects = v,
                "starts_after" => out.starts_after = v,
                "ends_before" => out.ends_before = v,
                "cursor" => out.cursor = v,
                _ => {}
            }
        }
        out
    }
}

/// A typed datetime: RFC 3339, or a `datetime-local` value read as UTC.
fn typed_time(s: &str) -> Option<String> {
    if s.is_empty() {
        return None;
    }
    if DateTime::parse_from_rfc3339(s).is_ok() {
        return Some(s.to_owned());
    }
    let with_secs = if s.len() == 16 {
        format!("{s}:00Z")
    } else {
        format!("{s}Z")
    };
    DateTime::parse_from_rfc3339(&with_secs)
        .is_ok()
        .then_some(with_secs)
}

/// `t` from `now`, in days, hours and minutes ("in 2d 3h", "5m ago").
pub fn distance(t: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let d = t - now;
    let past = d < chrono::TimeDelta::zero();
    let m = d.num_minutes().abs();
    let (days, hours, mins) = (m / 1440, (m % 1440) / 60, m % 60);
    let mut parts = Vec::new();
    if days > 0 {
        parts.push(format!("{days}d"));
    }
    if hours > 0 {
        parts.push(format!("{hours}h"));
    }
    if days == 0 && (mins > 0 || hours == 0) {
        parts.push(format!("{mins}m"));
    }
    let span = parts.join(" ");
    if past {
        format!("{span} ago")
    } else {
        format!("in {span}")
    }
}

fn tool_text(v: Option<&Value>) -> String {
    let Some(t) = v.filter(|t| t.is_object()) else {
        return String::new();
    };
    let name = t.get("name").and_then(Value::as_str).unwrap_or_default();
    match t.pointer("/meta/batchId").and_then(Value::as_str) {
        Some(b) if !b.is_empty() => format!("{name} (batch {b})"),
        _ => name.to_owned(),
    }
}

/// A row's card at database time `now`, for a member of `privacy`: the email
/// body only with `privacy.view`.
pub fn card(pool: &PgPool, r: &Row, now: DateTime<Utc>, privacy: Privacy) -> Card {
    let data = r.event_data.clone().unwrap_or(Value::Null);
    let text = |k: &str| {
        data.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let body = text(privacy::SCHEDULED_EMAIL_CONTENT);
    let email = if body.is_empty() || privacy.shown() {
        body
    } else {
        privacy::hidden_note(&body)
    };
    let policies = data
        .get("policies")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    let start = r.execute_at.or(r.execute_after);
    let when = match (r.execute_at, r.execute_after, r.execute_until) {
        (Some(at), _, _) => format!("at {}", time(at)),
        (None, Some(a), Some(u)) => format!("between {} and {}", time(a), time(u)),
        (None, Some(a), None) => format!("from {} (within 30 s)", time(a)),
        _ => String::new(),
    };
    let pending = r.status == "pending";
    let deferred = if pending && start.is_some_and(|s| s <= now) {
        crate::workers::scheduler::deferral(pool, r.id)
            .map(|d| format!("deferred since {}: {}", time(d.since), d.reason))
            .unwrap_or_default()
    } else {
        String::new()
    };
    Card {
        id: r.id,
        status: r.status.clone(),
        did: r.did.clone(),
        policies,
        comment: text("comment"),
        email_subject: text("emailSubject"),
        email,
        when,
        distance: start.map(|s| distance(s, now)).unwrap_or_default(),
        created_by: r.created_by.clone(),
        updated_at: time(r.updated_at),
        failure: r.last_failure_reason.clone().unwrap_or_default(),
        tool: tool_text(data.get("modTool")),
        deferred,
        event: r
            .execution_event_id
            .map(|i| i.to_string())
            .unwrap_or_default(),
        pending,
        pill: match r.status.as_str() {
            "pending" => "amber",
            "executed" => "on",
            "failed" => "red",
            _ => "",
        },
        link: super::screens::href("/ui/subject", &[("subject", &r.did)]),
        avatar: String::new(),
    }
}

/// `GET /ui/scheduled-actions`.
pub async fn screen(
    State(st): State<UiState>,
    headers: HeaderMap,
    axum::extract::RawQuery(raw): axum::extract::RawQuery,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let q = ScheduledQuery::parse(raw.as_deref());
    let statuses: Vec<String> = if q.statuses.is_empty() {
        STATUSES.iter().map(|s| (*s).to_owned()).collect()
    } else {
        q.statuses.clone()
    };
    // A handle among the subjects: its DID, resolved both ways.
    let mut subjects = Vec::new();
    for typed in q.subjects.split([' ', ',']).filter(|s| !s.is_empty()) {
        subjects.push(
            super::handles::account_input(&st.flows, typed)
                .await
                .unwrap_or_else(|| typed.to_owned()),
        );
    }
    let raw_list = scheduled::RawList {
        statuses: statuses.clone(),
        subjects,
        starts_after: typed_time(&q.starts_after),
        ends_before: typed_time(&q.ends_before),
        limit: Some(PAGE),
        cursor: Some(q.cursor.clone()).filter(|c| !c.is_empty()),
    };
    let lq = match ListQuery::parse(&raw_list) {
        Ok(l) => l,
        Err(e) => {
            return no_store(page(
                StatusCode::BAD_REQUEST,
                "refused",
                e.body().message.as_deref().unwrap_or("bad filter"),
            ));
        }
    };
    let r = async {
        let status = StatusView::gather(&st.pool, &st.status).await?;
        let now = crate::xrpc::compat::db_now(&st.pool).await?;
        let (rows, cursor) = scheduled::list(&st.pool, s.labeler_id, &lq).await?;
        let privacy = Privacy::of(Some(s.role));
        let mut cards: Vec<Card> = rows
            .iter()
            .map(|r| card(&st.pool, r, now, privacy))
            .collect();
        // Each account's avatar, read once for the page.
        if !cards.is_empty() {
            let mut conn = st.pool.acquire().await?;
            let mut read: std::collections::HashMap<String, String> =
                std::collections::HashMap::new();
            for c in &mut cards {
                if let Some(a) = read.get(&c.did) {
                    c.avatar.clone_from(a);
                } else {
                    c.avatar = super::preview::avatar(&mut conn, &c.did).await?;
                    read.insert(c.did.clone(), c.avatar.clone());
                }
            }
        }
        let next = cursor.filter(|_| rows.len() as i64 == PAGE).map(|c| {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            for st in &statuses {
                ser.append_pair("status", st);
            }
            for (k, v) in [
                ("subjects", &q.subjects),
                ("starts_after", &q.starts_after),
                ("ends_before", &q.ends_before),
            ] {
                if !v.is_empty() {
                    ser.append_pair(k, v);
                }
            }
            ser.append_pair("cursor", &c);
            format!("{SCHEDULED_PATH}?{}", ser.finish())
        });
        let any_pending = cards.iter().any(|c| c.pending);
        Ok::<_, Error>(no_store(render(
            StatusCode::OK,
            &ScheduledTemplate {
                status: &status,
                did: &s.did,
                role: s.role.as_str(),
                csrf: &s.csrf,
                statuses: STATUSES
                    .iter()
                    .map(|v| StatusOption {
                        value: v,
                        checked: statuses.iter().any(|s| s == v),
                    })
                    .collect(),
                subjects: &q.subjects,
                starts_after: &q.starts_after,
                ends_before: &q.ends_before,
                cards,
                can_cancel: s.role.has(Permission::Scheduled),
                any_pending,
                next,
                cancel_path: CANCEL_PATH,
            },
        )))
    }
    .await;
    r.unwrap_or_else(IntoResponse::into_response)
}

/// `POST /ui/scheduled-actions/cancel` (CSRF): `did` (repeated), `comment`,
/// and an optional `back` path under `/ui/`.
pub async fn cancel(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    if !s.role.has(Permission::Scheduled) {
        tracing::warn!(event = "ui_cancel_scheduled_refused", did = %s.did, role = s.role.as_str());
        return no_store(page(
            StatusCode::UNAUTHORIZED,
            "refused",
            "Only a moderator or admin can cancel a scheduled action.",
        ));
    }
    let f = Fields::parse(&body);
    let dids = f.all("did");
    if dids.is_empty() {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Select a scheduled action to cancel.",
        ));
    }
    if dids.len() > scheduled::MAX_SUBJECTS || dids.iter().any(|d| Subject::account(d).is_err()) {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Up to 100 account DIDs.",
        ));
    }
    let comment = f.text("comment");
    let out =
        match scheduled::cancel(&st.pool, s.labeler_id, &s.did, &dids, comment.as_deref()).await {
            Ok(out) => out,
            Err(e) => {
                let why = e.body().message.clone().unwrap_or_default();
                return no_store(page(e.status(), "refused", &why));
            }
        };
    tracing::info!(event = "ui_cancel_scheduled", by = %s.did, cancelled = out.succeeded.len(), failed = out.failed.len());
    // Back where the form was (checked, else this screen); a cancel that
    // partly failed says which, in place, with the way back.
    let back = super::nav::return_to_or(f.get("back"), SCHEDULED_PATH);
    if out.failed.is_empty() {
        return no_store(see_other(back));
    }
    let msg = format!(
        "Cancelled {}. Failed: {}",
        out.succeeded.len(),
        out.failed
            .iter()
            .map(|f| format!("{} ({})", f.subject, f.error))
            .collect::<Vec<_>>()
            .join("; ")
    );
    no_store(super::note_page(
        "cancel",
        &msg,
        back,
        "Back to where you were",
    ))
}

/// The account screen's pending schedule and the subject screen's Add to
/// workspace.
#[derive(Template)]
#[template(path = "subject_schedule.html")]
pub struct SubjectScheduleTemplate<'a> {
    /// The CSRF token.
    pub csrf: &'a str,
    /// The subject (DID or at-URI).
    pub subject: &'a str,
    /// This screen's link.
    pub back: &'a str,
    /// The pending row's card, for an account with one.
    pub pending: Option<Card>,
    /// The member may cancel.
    pub can_cancel: bool,
    /// The subject is in the member's workspace.
    pub in_workspace: bool,
    /// The cancel form's target.
    pub cancel_path: &'static str,
    /// The workspace add form's target.
    pub add_path: &'static str,
}

/// [`SubjectScheduleTemplate`] for `subject`, rendered.
///
/// # Errors
///
/// A database error.
pub async fn subject_section(
    pool: &PgPool,
    s: &Session,
    subject: &Subject,
    back: &str,
) -> Result<String, Error> {
    // Scheduled actions are of accounts only.
    let pending = if matches!(subject.kind(), SubjectKind::Account) {
        match scheduled::pending_for(pool, s.labeler_id, subject.did()).await? {
            Some(r) => {
                let now = crate::xrpc::compat::db_now(pool).await?;
                Some(card(pool, &r, now, Privacy::of(Some(s.role))))
            }
            None => None,
        }
    } else {
        None
    };
    let item = subject.to_param();
    let in_workspace = super::workspace::contains(pool, &s.did, &item).await?;
    SubjectScheduleTemplate {
        csrf: &s.csrf,
        subject: &item,
        back,
        pending,
        can_cancel: s.role.has(Permission::Scheduled),
        in_workspace,
        cancel_path: CANCEL_PATH,
        add_path: super::workspace::ADD_PATH,
    }
    .render()
    .map_err(|_| Error::Xrpc(crate::error::XrpcError::internal()))
}

#[cfg(test)]
mod tests;
