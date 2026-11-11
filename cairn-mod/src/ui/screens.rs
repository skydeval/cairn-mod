//! The Queue, Events and Team screens, over the same service
//! layer as the XRPC reads (`queryStatuses`, `queryEvents`, the team
//! methods).
//!
//! - **Queue** (`GET /ui/queue`, every role): subjects whose review state is
//!   `open` or `escalated`, last reported first; muted subjects hidden (mute
//!   end judged at one database clock read per request,  S13).
//!   Filters: `collection`, `reason` (a report reason token: the subject
//!   has a `modEventReport` with it, joined from the report events since
//!   the status row carries no reason), `tag` (`&&` = and, as
//!   `queryStatuses`). 50 per page, keyset cursor. Each row also shows
//!   "claimed by": the permanent assignees of the subject's non-closed
//!   report tickets, a former member's marked, read for the
//!   whole page in one query ([`claims_by_subject`]).
//! - **Events** (`GET /ui/events`, every role): the global event log, newest
//!   first. Filters: `subject` (a DID also matches its records' events),
//!   `type`, `by`, `reason`, `label` (added), `tag` (added), `comment`.
//! - **Team** (`GET /ui/team`, every role): the member list. Admins get a
//!   role form per member, posted to `POST /ui/team/role` (CSRF; admin only,
//!   anyone else `403` with nothing changed; the service DID is never
//!   changed).
//!
//! The filter forms and paging links swap the results section with htmx
//! (`HX-Request`: the section alone); without script they are plain GETs.
//! htmx is vendored, served by cairn at [`HTMX_PATH`] and loaded with its
//! integrity hash.

use std::collections::HashMap;

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;

use super::status::StatusView;
use super::{UiState, csrf_field, csrf_refusal, no_store, page, render, see_other, signed_in};
use crate::auth::roles::Permission;
use crate::error::Error;
use crate::xrpc::compat;
use crate::xrpc::moderation::{self, EVENT_TYPES, EventRow, Params, QueueFilter};
use crate::xrpc::team;

/// Where cairn serves the vendored htmx.
pub const HTMX_PATH: &str = "/ui/static/htmx-2.0.4.min.js";
/// Its subresource-integrity hash (`screen.html` carries the same string).
pub const HTMX_INTEGRITY: &str =
    "sha384-HGfztofotfshcF7+8n44JQL2oJmowVChPTg48S+jvZoztPfvwD79OC/LTtG6dMp+";
/// htmx 2.0.4, `dist/htmx.min.js`, byte for byte.
pub static HTMX: &[u8] = include_bytes!("../../static/htmx-2.0.4.min.js");
/// Rows per page on the Queue and Events screens.
pub const PAGE: i64 = 50;
/// The review states the queue shows.
pub const QUEUE_STATES: [&str; 2] = ["open", "escalated"];

/// `GET /ui/static/htmx-2.0.4.min.js`: versioned, so cacheable.
pub async fn htmx() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        HTMX,
    )
        .into_response()
}

pub(crate) fn when(t: Option<DateTime<Utc>>) -> String {
    t.map_or_else(
        || "never".to_owned(),
        |t| t.to_rfc3339_opts(SecondsFormat::Secs, true),
    )
}

pub(crate) fn subject_text(did: &str, record_path: &str) -> String {
    if record_path.is_empty() {
        did.to_owned()
    } else {
        format!("at://{did}/{record_path}")
    }
}

/// A filter error is the member's to fix (`400` page); anything else is
/// cairn's (`500`, logged).
pub(crate) fn failed(e: Error) -> Response {
    match &e {
        Error::Xrpc(x) if x.status() == StatusCode::BAD_REQUEST => no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            x.body().message.as_deref().unwrap_or("bad filter"),
        )),
        _ => e.into_response(),
    }
}

/// Whether the request is an htmx swap (answer the results section alone).
/// A history restore wants the whole page.
pub(crate) fn is_swap(headers: &HeaderMap) -> bool {
    headers.contains_key("hx-request") && !headers.contains_key("hx-history-restore-request")
}

/// `path?k=v&…` with the non-empty pairs.
pub(crate) fn href(path: &str, pairs: &[(&str, &str)]) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs.iter().filter(|(_, v)| !v.is_empty()) {
        s.append_pair(k, v);
    }
    let q = s.finish();
    if q.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{q}")
    }
}

/// A reason in the queue's and log's reason select.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReasonOption {
    /// The token.
    pub token: String,
    /// Its display name.
    pub name: String,
    /// The current filter.
    pub selected: bool,
}

pub(crate) fn reason_options(st: &UiState, current: &str) -> Vec<ReasonOption> {
    st.reasons
        .get()
        .reasons
        .iter()
        .map(|r| ReasonOption {
            token: r.token.clone(),
            name: r
                .locales
                .first()
                .map_or_else(|| r.token.clone(), |l| l.name.clone()),
            selected: r.token == current,
        })
        .collect()
}

// ---- Queue ----

/// The queue's filters (the query string).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct QueueForm {
    /// An NSID: only records of it.
    pub collection: String,
    /// A report reason token.
    pub reason: String,
    /// A tag (`a&&b` = both).
    pub tag: String,
    /// Tags to exclude, comma-separated.
    pub exclude: String,
    /// The minimum priority score ().
    pub min_priority: String,
    /// The minimum active strikes ().
    pub min_strikes: String,
    /// `priority`: sort by priority score, highest first ().
    pub sort: String,
    /// `on`: muted subjects and muted reporters only ().
    pub muted: String,
    /// The page cursor.
    pub cursor: String,
}

/// One queue row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueLine {
    /// The DID or at-URI.
    pub subject: String,
    /// The stored handle, or empty.
    pub handle: String,
    /// `open` or `escalated`.
    pub state: String,
    /// When last reported.
    pub last_reported: String,
    /// Tags, comma-separated.
    pub tags: String,
    /// The permanent assignees of its non-closed report tickets
    ///, a former member's marked, comma-separated.
    pub claimed_by: String,
    /// The priority score ().
    pub priority: i32,
    /// Muted, or its reporting muted ().
    pub muted: bool,
    /// The DID's active strikes, when it has any recorded ().
    pub strikes: String,
}

/// The permanent assignees of the non-closed report tickets (`open`,
/// `queued`, `assigned`, `escalated`) of each subject in `subjects`
/// (`(did, record_path)`), in one read: each assignee with whether it is
/// still an active member, by DID; labeler `labeler_id`'s tickets only
///.
///
/// # Errors
///
/// A database error.
pub async fn claims_by_subject(
    pool: &sqlx::PgPool,
    labeler_id: i64,
    subjects: &[(String, String)],
) -> Result<HashMap<(String, String), Vec<(String, bool)>>, sqlx::Error> {
    let (dids, paths): (Vec<String>, Vec<String>) = subjects.iter().cloned().unzip();
    let rows: Vec<(String, String, String, bool)> = sqlx::query_as(
        "SELECT DISTINCT r.did, r.record_path, r.assigned_to, m.did IS NOT NULL
         FROM unnest($1::text[], $2::text[]) AS k(did, path)
         JOIN report r ON r.did = k.did AND r.record_path = k.path AND r.labeler_id = $3
         LEFT JOIN member_effective m ON m.did = r.assigned_to AND m.labeler_id = $3
         WHERE r.status <> 'closed' AND r.assigned_to IS NOT NULL
         ORDER BY r.did, r.record_path, r.assigned_to",
    )
    .bind(dids)
    .bind(paths)
    .bind(labeler_id)
    .fetch_all(pool)
    .await?;
    let mut out: HashMap<(String, String), Vec<(String, bool)>> = HashMap::new();
    for (did, path, by, active) in rows {
        out.entry((did, path)).or_default().push((by, active));
    }
    Ok(out)
}

/// A subject's claims as the queue row shows them.
fn claimed_text(claims: Option<&Vec<(String, bool)>>) -> String {
    claims
        .map(|c| {
            c.iter()
                .map(|(did, active)| {
                    if *active {
                        did.clone()
                    } else {
                        format!("{did} (former member)")
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default()
}

/// The queue's results section (the htmx swap target).
#[derive(Template)]
#[template(path = "queue_rows.html")]
pub struct QueueRowsTemplate<'a> {
    /// The rows.
    pub rows: &'a [QueueLine],
    /// The next page's link.
    pub next: Option<String>,
    /// The CSRF token ( Add to workspace).
    pub csrf: &'a str,
}

/// The Queue screen.
#[derive(Template)]
#[template(path = "queue.html")]
pub struct QueueTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token (sign-out form).
    pub csrf: &'a str,
    /// The current filters.
    pub filter: &'a QueueForm,
    /// The reason select.
    pub reasons: Vec<ReasonOption>,
    /// The rows.
    pub rows: &'a [QueueLine],
    /// The next page's link.
    pub next: Option<String>,
}

/// `GET /ui/queue`.
pub async fn queue(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(f): Query<QueueForm>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let now = match compat::db_now(&st.pool).await {
        Ok(n) => n,
        Err(e) => return Error::from(e).into_response(),
    };
    let mut p = vec![("limit".to_owned(), PAGE.to_string())];
    for (k, v) in [
        ("collections", &f.collection),
        ("tags", &f.tag),
        ("minPriorityScore", &f.min_priority),
        ("minStrikeCount", &f.min_strikes),
        ("cursor", &f.cursor),
    ] {
        if !v.trim().is_empty() {
            p.push((k.to_owned(), v.trim().to_owned()));
        }
    }
    // : the same `queryStatuses` parameters as XRPC.
    for t in f
        .exclude
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        p.push(("excludeTags".to_owned(), t.to_owned()));
    }
    if f.sort == "priority" {
        p.push(("sortField".to_owned(), "priorityScore".to_owned()));
        p.push(("sortDirection".to_owned(), "desc".to_owned()));
    }
    if f.muted == "on" {
        p.push(("onlyMuted".to_owned(), "true".to_owned()));
        p.push(("includeMuted".to_owned(), "true".to_owned()));
    }
    let extra = QueueFilter {
        review_states: QUEUE_STATES.to_vec(),
        reasons: if f.reason.is_empty() {
            Vec::new()
        } else {
            vec![f.reason.clone()]
        },
    };
    let (rows, next) = match moderation::query_status_rows(
        &st.pool,
        s.labeler_id,
        &Params::from_pairs(p),
        now,
        &extra,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => return failed(e),
    };
    let keys: Vec<(String, String)> = rows
        .iter()
        .map(|r| (r.did.clone(), r.record_path.clone()))
        .collect();
    let claims = match claims_by_subject(&st.pool, s.labeler_id, &keys).await {
        Ok(c) => c,
        Err(e) => return Error::from(e).into_response(),
    };
    let lines: Vec<QueueLine> = rows
        .iter()
        .map(|r| QueueLine {
            subject: subject_text(&r.did, &r.record_path),
            handle: r.handle.clone().unwrap_or_default(),
            state: r.review_state.clone(),
            last_reported: when(r.last_reported_at),
            tags: r.tags.join(", "),
            claimed_by: claimed_text(claims.get(&(r.did.clone(), r.record_path.clone()))),
            priority: r.priority_score,
            muted: r.mute_until.is_some_and(|t| t > now)
                || r.mute_reporting_until.is_some_and(|t| t > now),
            strikes: r
                .active_strike_count
                .map(|n| n.to_string())
                .unwrap_or_default(),
        })
        .collect();
    let next = next.map(|c| {
        href(
            "/ui/queue",
            &[
                ("collection", &f.collection),
                ("reason", &f.reason),
                ("tag", &f.tag),
                ("exclude", &f.exclude),
                ("min_priority", &f.min_priority),
                ("min_strikes", &f.min_strikes),
                ("sort", &f.sort),
                ("muted", &f.muted),
                ("cursor", &c),
            ],
        )
    });
    if is_swap(&headers) {
        return no_store(render(
            StatusCode::OK,
            &QueueRowsTemplate {
                rows: &lines,
                next,
                csrf: &s.csrf,
            },
        ));
    }
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    no_store(render(
        StatusCode::OK,
        &QueueTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            filter: &f,
            reasons: reason_options(&st, &f.reason),
            rows: &lines,
            next,
        },
    ))
}

// ---- Events ----

/// The event log's filters (the query string).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct EventsForm {
    /// A DID (its account and records) or an at-URI.
    pub subject: String,
    /// A short event type (`modEventTakedown`).
    #[serde(rename = "type")]
    pub kind: String,
    /// The creator's DID.
    pub by: String,
    /// A report reason token.
    pub reason: String,
    /// An added label.
    pub label: String,
    /// An added tag.
    pub tag: String,
    /// Comment text (`a||b` = either).
    pub comment: String,
    /// : a batch id.
    pub batch: String,
    /// : a `modTool` name.
    pub tool: String,
    /// : "Email not delivered" (a screen filter only).
    pub undelivered: String,
    /// The page cursor.
    pub cursor: String,
}

/// : the batch page of an event whose `modTool.meta.batchId`
/// is a non-empty string (as the stock UI's `ReportBatchLink`), else empty.
pub fn batch_link(mod_tool: Option<&[u8]>) -> String {
    mod_tool
        .and_then(crate::model::events::mod_tool::decode)
        .and_then(|v| {
            v.pointer("/meta/batchId")
                .and_then(serde_json::Value::as_str)
                .filter(|b| !b.is_empty())
                .map(|b| {
                    let enc: String = url::form_urlencoded::byte_serialize(b.as_bytes()).collect();
                    format!("/ui/events/batch/{}", enc.replace('+', "%20"))
                })
        })
        .unwrap_or_default()
}

/// One event line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventLine {
    /// The event id.
    pub id: i64,
    /// When.
    pub at: String,
    /// The short type, without `modEvent`.
    pub kind: String,
    /// The DID or at-URI.
    pub subject: String,
    /// The creator's handle, else its DID.
    pub by: String,
    /// The report reason, or empty.
    pub reason: String,
    /// Labels, tags and duration, or empty.
    pub detail: String,
    /// The comment, or empty.
    pub comment: String,
    /// : its batch page, or empty.
    pub batch: String,
    /// An email event's block, else `None`.
    pub email: Option<EmailLine>,
}

/// An email event as the history shows it: the subject line,
/// the stored content as escaped source text (never rendered: it is
/// caller-supplied HTML), the policies and strikes, and the badge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailLine {
    /// The subject line.
    pub subject_line: String,
    /// The stored content, shown as source text.
    pub content: Option<String>,
    /// `isDelivered`.
    pub delivered: bool,
    /// No content stored: "Logged only; nothing was sent by cairn".
    pub logged_only: bool,
    /// The policies, comma-separated, or empty.
    pub policies: String,
    /// The strike fields in words, or empty.
    pub strikes: String,
}

/// The badge of an email logged without content.
pub const LOGGED_ONLY: &str = "Logged only; nothing was sent by cairn";

/// An email event's block, from its row.
pub fn email_line(r: &EventRow) -> Option<EmailLine> {
    if r.action != "modEventEmail" {
        return None;
    }
    let mut strikes = Vec::new();
    if let Some(n) = r.strike_count {
        strikes.push(format!("{n} strikes"));
    }
    if let Some(s) = &r.severity_level {
        strikes.push(format!("severity {s}"));
    }
    if let Some(t) = r.strike_expires_at {
        strikes.push(format!("expire {}", when(Some(t))));
    }
    Some(EmailLine {
        subject_line: r.email_subject_line.clone().unwrap_or_default(),
        content: r.email_content.clone(),
        delivered: r.email_is_delivered.unwrap_or(false),
        logged_only: r.email_content.is_none(),
        policies: moderation::split_policies(r.policies.as_deref()).join(", "),
        strikes: strikes.join(", "),
    })
}

/// An event row as the screens list it.
pub fn event_line(r: &EventRow) -> EventLine {
    let mut detail = Vec::new();
    for (sign, vals) in [
        ("+", &r.create_label_vals),
        ("-", &r.negate_label_vals),
        ("+#", &r.added_tags),
        ("-#", &r.removed_tags),
    ] {
        detail.extend(vals.iter().map(|v| format!("{sign}{v}")));
    }
    match r.duration_in_hours {
        // `durationInHours` 0 is permanent.
        Some(0) if r.action != "modEventMute" => detail.push("permanent".to_owned()),
        Some(h) => detail.push(format!("{h}h")),
        None => {}
    }
    EventLine {
        id: r.id,
        at: when(Some(r.created_at)),
        kind: r
            .action
            .strip_prefix("modEvent")
            .unwrap_or(&r.action)
            .to_owned(),
        subject: subject_text(&r.subject_did, &r.subject_record_path),
        by: r
            .creator_handle
            .clone()
            .unwrap_or_else(|| r.created_by.clone()),
        reason: r.report_type.clone().unwrap_or_default(),
        detail: detail.join(" "),
        comment: r.comment.clone().unwrap_or_default(),
        batch: batch_link(r.mod_tool.as_deref()),
        email: email_line(r),
    }
}

/// An event type in the type select.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeOption {
    /// The short type.
    pub value: &'static str,
    /// The current filter.
    pub selected: bool,
}

/// The log's results section (the htmx swap target).
#[derive(Template)]
#[template(path = "events_rows.html")]
pub struct EventsRowsTemplate<'a> {
    /// The rows.
    pub rows: &'a [EventLine],
    /// The next page's link.
    pub next: Option<String>,
    /// The CSRF token ( Add to workspace).
    pub csrf: &'a str,
}

/// The Events screen.
#[derive(Template)]
#[template(path = "events.html")]
pub struct EventsTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token (sign-out form).
    pub csrf: &'a str,
    /// The current filters.
    pub filter: &'a EventsForm,
    /// The type select.
    pub types: Vec<TypeOption>,
    /// The reason select.
    pub reasons: Vec<ReasonOption>,
    /// The rows.
    pub rows: &'a [EventLine],
    /// The next page's link.
    pub next: Option<String>,
    /// : the batch page's id, or empty on the Events screen.
    pub batch_page: &'a str,
}

/// `GET /ui/events`.
pub async fn events(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(f): Query<EventsForm>,
) -> Response {
    events_screen(&st, &headers, f, "").await
}

/// `GET /ui/events/batch/<batchId>`: the Events screen
/// filtered by `batchId`.
pub async fn batch_events(
    State(st): State<UiState>,
    headers: HeaderMap,
    axum::extract::Path(batch): axum::extract::Path<String>,
    Query(mut f): Query<EventsForm>,
) -> Response {
    f.batch.clone_from(&batch);
    events_screen(&st, &headers, f, &batch).await
}

async fn events_screen(
    st: &UiState,
    headers: &HeaderMap,
    f: EventsForm,
    batch_page: &str,
) -> Response {
    let s = match signed_in(&st.pool, headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let mut p = vec![("limit".to_owned(), PAGE.to_string())];
    for (k, v) in [
        ("subject", &f.subject),
        ("types", &f.kind),
        ("createdBy", &f.by),
        ("reportTypes", &f.reason),
        ("addedLabels", &f.label),
        ("addedTags", &f.tag),
        ("comment", &f.comment),
        ("batchId", &f.batch),
        ("modTool", &f.tool),
        ("cursor", &f.cursor),
    ] {
        if !v.is_empty() {
            p.push((k.to_owned(), v.clone()));
        }
    }
    if f.subject.starts_with("did:") {
        p.push(("includeAllUserRecords".to_owned(), "true".to_owned()));
    }
    let ui = moderation::UiEventFilters {
        email_not_delivered: !f.undelivered.is_empty(),
    };
    let (rows, next) =
        match moderation::query_event_rows_with(&st.pool, s.labeler_id, &Params::from_pairs(p), ui)
            .await
        {
            Ok(r) => r,
            Err(e) => return failed(e),
        };
    let lines: Vec<EventLine> = rows.iter().map(event_line).collect();
    let next = next.map(|c| {
        href(
            "/ui/events",
            &[
                ("subject", &f.subject),
                ("type", &f.kind),
                ("by", &f.by),
                ("reason", &f.reason),
                ("label", &f.label),
                ("tag", &f.tag),
                ("comment", &f.comment),
                ("batch", &f.batch),
                ("tool", &f.tool),
                ("undelivered", &f.undelivered),
                ("cursor", &c),
            ],
        )
    });
    if is_swap(headers) {
        return no_store(render(
            StatusCode::OK,
            &EventsRowsTemplate {
                rows: &lines,
                next,
                csrf: &s.csrf,
            },
        ));
    }
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    let types = EVENT_TYPES
        .iter()
        .map(|t| TypeOption {
            value: t,
            selected: *t == f.kind,
        })
        .collect();
    no_store(render(
        StatusCode::OK,
        &EventsTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            filter: &f,
            types,
            reasons: reason_options(st, &f.reason),
            rows: &lines,
            next,
            batch_page,
        },
    ))
}

// ---- Team ----

/// A role in a member's role select.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleOption {
    /// The role's name.
    pub value: String,
    /// The member's current role.
    pub selected: bool,
}

/// One member line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberLine {
    /// The DID.
    pub did: String,
    /// The handle, or empty.
    pub handle: String,
    /// The role.
    pub role: String,
    /// Disabled.
    pub disabled: bool,
    /// Who last changed the row, or empty.
    pub by: String,
    /// When.
    pub updated: String,
    /// The service DID (never changed).
    pub service: bool,
    /// The role select.
    pub options: Vec<RoleOption>,
}

/// The Team screen.
#[derive(Template)]
#[template(path = "team.html")]
pub struct TeamTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token (sign-out and role forms).
    pub csrf: &'a str,
    /// Whether the viewer may change roles.
    pub admin: bool,
    /// The members.
    pub members: Vec<MemberLine>,
}

/// `GET /ui/team`: the roster and each member's role on the primary (the
/// Team tab proper is ).
pub async fn team(State(st): State<UiState>, headers: HeaderMap) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let members = match team::all_members(&st.pool).await {
        Ok(m) => m,
        Err(e) => return Error::from(e).into_response(),
    };
    let role_names: Vec<String> = match st.pool.acquire().await {
        Ok(mut c) => match crate::model::team::roles(&mut c).await {
            Ok(r) => r
                .into_iter()
                .filter(|r| !r.is_owner())
                .map(|r| r.name)
                .collect(),
            Err(e) => return Error::from(e).into_response(),
        },
        Err(e) => return Error::from(e).into_response(),
    };
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    let members = members
        .into_iter()
        .map(|m| MemberLine {
            options: role_names
                .iter()
                .map(|r| RoleOption {
                    value: r.clone(),
                    selected: *r == m.role,
                })
                .collect(),
            service: m.did == st.service_did,
            did: m.did,
            handle: m.handle.unwrap_or_default(),
            role: if m.instance_role.is_empty() {
                m.role
            } else if m.role.is_empty() {
                format!("{} (instance)", m.instance_role)
            } else {
                format!("{} ({} instance)", m.role, m.instance_role)
            },
            disabled: m.disabled,
            by: m.last_updated_by.unwrap_or_default(),
            updated: when(Some(m.updated_at)),
        })
        .collect();
    no_store(render(
        StatusCode::OK,
        &TeamTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            admin: s.role.has(Permission::TeamAssign),
            members,
        },
    ))
}

/// `POST /ui/team/role`: `csrf`, `did`, `role` (a role's name): the
/// member's role on the primary, by `team.assign` and the hierarchy
///.
pub async fn set_role(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    use crate::model::team::{self as service, Actor, LabelerChange};
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    if !s.role.has(Permission::TeamAssign) {
        tracing::warn!(event = "ui_role_change_refused", did = %s.did, role = s.role.as_str());
        return no_store(page(
            StatusCode::FORBIDDEN,
            "refused",
            "Your role cannot assign roles here.",
        ));
    }
    let field = |name: &str| {
        url::form_urlencoded::parse(&body)
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default()
    };
    let (did, name) = (field("did"), field("role"));
    if did == st.service_did {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "The service account's role is not changed.",
        ));
    }
    let mut tx = match service::begin(&st.pool).await {
        Ok(t) => t,
        Err(e) => return e.to_xrpc().into_response(),
    };
    let r = async {
        let role = service::role_by_name(tx.after_chain_tip()?, &name)
            .await?
            .ok_or_else(|| crate::error::XrpcError::invalid_request("Unknown role."))?;
        service::set_labeler(
            &mut tx,
            Actor::Member(&s.did),
            &did,
            s.labeler_id,
            LabelerChange {
                role: Some(Some(role.id)),
                ..LabelerChange::default()
            },
        )
        .await
    }
    .await;
    match service::finish(tx, r).await {
        Ok(()) => {
            tracing::info!(event = "ui_member_role_changed", member = %did, role = %name, by = %s.did);
            no_store(see_other("/ui/team"))
        }
        Err(service::TeamError::Refused(e)) => {
            let status = if e.body().error == "MemberNotFound" {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_REQUEST
            };
            no_store(page(
                status,
                "refused",
                e.body().message.as_deref().unwrap_or("Refused."),
            ))
        }
        Err(e) => e.to_xrpc().into_response(),
    }
}
