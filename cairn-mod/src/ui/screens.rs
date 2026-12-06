//! The Queue, Events and Team screens, over the same service
//! layer as the XRPC reads (`queryStatuses`, `queryEvents`, the team
//! methods).
//!
//! - **Queue** (`GET /ui/queue`, every role): subjects whose review state is
//!   `open` or `escalated`, last reported first; muted subjects hidden (mute
//!   end judged at one database clock read per request).
//!   Filters: `collection`, `reason` (a report reason token: the subject
//!   has a `modEventReport` with it, joined from the report events since
//!   the status row carries no reason), `tag` (`&&` = and, as
//!   `queryStatuses`), and the rest under "More filters"; the ones in use
//!   show as chips that remove them. 50 per page, keyset cursor. Each
//!   subject is a case card in the member's layout
//!   ([`super::subject_cards`]), linking to its subject screen: its state,
//!   layer, priority, mute and tags as chips; when last reported, its open
//!   reports ([`open_reports_by_subject`]), active strikes and "claimed
//!   by": the permanent assignees of its non-closed report tickets (a
//!   former member is marked as one), read for the whole page in one query
//!   ([`claims_by_subject`]). The Board's columns: new, claimed, escalated
//!   ([`QUEUE_COLUMNS`]).
//! - **Events** (`GET /ui/events`, every role): the global event log, newest
//!   first. Filters: `subject` (a DID also matches its records' events),
//!   `type`, `by`, `reason`, `label` (added), `tag` (added), `comment`,
//!   `batch`, `tool`, `age`, `undelivered`; subject, type and creator in a
//!   row, the rest under "More filters", the ones in use as chips that
//!   remove them. Every event is listed, reports and hosting events too,
//!   as the Activity screen's cards in the member's layout
//!   ([`super::activity::Laid`]).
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
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;

use super::status::StatusView;
use super::subject_cards::{Card, Chip, Column as CardColumn, Fact, Laid, Row};
use super::{UiState, no_store, page, render, signed_in};
use crate::auth::privacy::Privacy;
use crate::error::Error;
use crate::model::subject::{StatusKey, keys, sql};
use crate::xrpc::compat;
use crate::xrpc::moderation::{self, EVENT_TYPES, EventRow, Params, QueueFilter};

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
    /// The minimum priority score.
    pub min_priority: String,
    /// The minimum active strikes.
    pub min_strikes: String,
    /// `priority`: sort by priority score, highest first.
    pub sort: String,
    /// `on`: muted subjects and muted reporters only.
    pub muted: String,
    /// An age-assurance state (`queryStatuses`' `ageAssuranceState`).
    pub age: String,
    /// The page cursor.
    pub cursor: String,
}

/// The Queue's Board columns: open with no claim on a report of it, open
/// and claimed, escalated.
pub const QUEUE_COLUMNS: [&str; 3] = ["New", "Claimed", "Escalated"];

impl QueueForm {
    /// The filters as query pairs (the cursor left out).
    fn pairs(&self) -> [(&'static str, &str); 9] {
        [
            ("reason", &self.reason),
            ("tag", &self.tag),
            ("sort", &self.sort),
            ("collection", &self.collection),
            ("exclude", &self.exclude),
            ("min_priority", &self.min_priority),
            ("min_strikes", &self.min_strikes),
            ("age", &self.age),
            ("muted", &self.muted),
        ]
    }

    /// Whether a filter folded under "More filters" is in use.
    fn more_in_use(&self) -> bool {
        self.pairs()
            .iter()
            .any(|(k, v)| !matches!(*k, "reason" | "tag" | "sort") && !v.is_empty())
    }

    /// The filters in use, each with the link that removes it; a reason by
    /// its name in `reasons`.
    fn active(&self, reasons: &[ReasonOption]) -> Vec<ActiveFilter> {
        active_filters("/ui/queue", &self.pairs(), |key, v| {
            Some(match key {
                "reason" => ("Reason", reason_name(reasons, v)),
                "tag" => ("Tags", v.to_owned()),
                "sort" => ("Order", "priority".to_owned()),
                "collection" => ("Collection", v.to_owned()),
                "exclude" => ("Without tags", v.to_owned()),
                "min_priority" => ("Priority at least", v.to_owned()),
                "min_strikes" => ("Active strikes at least", v.to_owned()),
                "age" => ("Age assurance", v.to_owned()),
                _ => ("Muted only", String::new()),
            })
        })
    }
}

/// The open (non-closed) report tickets of each status in `subjects`, by
/// the report key of the status's kind, on labeler rows `labelers`, in one
/// read.
///
/// # Errors
///
/// A database error.
pub async fn open_reports_by_subject(
    pool: &sqlx::PgPool,
    labelers: &[i64],
    subjects: &[StatusKey],
) -> Result<HashMap<StatusKey, i64>, sqlx::Error> {
    let mut dids = Vec::with_capacity(subjects.len());
    let mut paths = Vec::with_capacity(subjects.len());
    let mut convos = Vec::with_capacity(subjects.len());
    for k in subjects {
        let [d, p, c] = k.columns();
        dids.push(d.to_owned());
        paths.push(p.to_owned());
        convos.push(c.to_owned());
    }
    // Each status key's place in `subjects` comes back as `n`.
    let rows: Vec<(i64, i64)> = sqlx::query_as(&format!(
        "SELECT k.n, count(*)
         FROM unnest($1::text[], $2::text[], $3::text[]) WITH ORDINALITY AS k({}, n)
         JOIN report r ON {} AND r.labeler_id = ANY($4)
         WHERE r.status <> 'closed'
         GROUP BY k.n",
        keys::STATUS_KEY_COLUMNS,
        sql::status_report_join("k", "r")
    ))
    .bind(dids)
    .bind(paths)
    .bind(convos)
    .bind(labelers)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(n, count)| {
            let key = usize::try_from(n - 1).ok().and_then(|i| subjects.get(i))?;
            Some((key.clone(), count))
        })
        .collect())
}

/// The permanent assignees of the non-closed report tickets (`open`,
/// `queued`, `assigned`, `escalated`) of each status in `subjects`, paired
/// with its reports by the report key of the status's kind, in one read:
/// each assignee with whether it is still an active member, by DID; the
/// tickets on labeler rows `labelers` only (a labeler's own and its Umbrae
/// layer's, whose team is the labeler's).
///
/// # Errors
///
/// A database error.
pub async fn claims_by_subject(
    pool: &sqlx::PgPool,
    labelers: &[i64],
    subjects: &[StatusKey],
) -> Result<HashMap<StatusKey, Vec<(String, bool)>>, sqlx::Error> {
    let mut dids = Vec::with_capacity(subjects.len());
    let mut paths = Vec::with_capacity(subjects.len());
    let mut convos = Vec::with_capacity(subjects.len());
    for k in subjects {
        let [d, p, c] = k.columns();
        dids.push(d.to_owned());
        paths.push(p.to_owned());
        convos.push(c.to_owned());
    }
    // Each status key's place in `subjects` comes back as `n`.
    let rows: Vec<(i64, String, bool)> = sqlx::query_as(&format!(
        "SELECT DISTINCT k.n, r.assigned_to, m.did IS NOT NULL
         FROM unnest($1::text[], $2::text[], $3::text[]) WITH ORDINALITY AS k({}, n)
         JOIN report r ON {} AND r.labeler_id = ANY($4)
         LEFT JOIN member_effective m ON m.did = r.assigned_to
              AND m.labeler_id = coalesce(
                  (SELECT t.umbrae_twin_of FROM labeler t WHERE t.id = r.labeler_id),
                  r.labeler_id)
         WHERE r.status <> 'closed' AND r.assigned_to IS NOT NULL
         ORDER BY k.n, r.assigned_to",
        keys::STATUS_KEY_COLUMNS,
        sql::status_report_join("k", "r")
    ))
    .bind(dids)
    .bind(paths)
    .bind(convos)
    .bind(labelers)
    .fetch_all(pool)
    .await?;
    let mut out: HashMap<StatusKey, Vec<(String, bool)>> = HashMap::new();
    for (n, by, active) in rows {
        let Some(key) = usize::try_from(n - 1).ok().and_then(|i| subjects.get(i)) else {
            continue;
        };
        out.entry(key.clone()).or_default().push((by, active));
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
    /// The shape's name ([`super::activity::Shape::as_str`]).
    pub shape: &'static str,
    /// The cards, in the list's order.
    pub cards: &'a [Card],
    /// The Board's columns (empty for another shape).
    pub columns: &'a [CardColumn],
    /// The filters in use.
    pub active: &'a [ActiveFilter],
    /// The queue with no filter.
    pub clear_all: &'a str,
    /// The next page's link.
    pub next: Option<String>,
    /// The CSRF token (Add to workspace).
    pub csrf: &'a str,
    /// This page of the queue, with its filters (where Add to workspace
    /// comes back to).
    pub add: &'a str,
    /// The section Add to workspace swaps.
    pub target: &'static str,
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
    /// The age-assurance state select.
    pub ages: Vec<TypeOption>,
    /// "More filters" starts open (one of its filters is in use).
    pub more_open: bool,
    /// The filters in use.
    pub active: &'a [ActiveFilter],
    /// The queue with no filter.
    pub clear_all: &'a str,
    /// The layout stylesheet, or empty.
    pub css: &'static str,
    /// The shape's name ([`super::activity::Shape::as_str`]).
    pub shape: &'static str,
    /// The cards, in the list's order.
    pub cards: &'a [Card],
    /// The Board's columns (empty for another shape).
    pub columns: &'a [CardColumn],
    /// The next page's link.
    pub next: Option<String>,
    /// This page, with its filters (where Add to workspace comes back to).
    pub add: &'a str,
    /// The section Add to workspace swaps.
    pub target: &'static str,
}

/// The queue's row `r` as a card's row, with its claims and open reports;
/// mutes judged at `now`.
fn queue_row(
    r: &compat::StatusRow,
    claims: Option<&Vec<(String, bool)>>,
    open_reports: i64,
    now: DateTime<Utc>,
) -> Row {
    let subject = r.key.to_subject();
    let escalated = r.review_state == "escalated";
    let state = if escalated {
        "state red"
    } else {
        "state amber"
    };
    let mut chips = vec![Chip::new(state, r.review_state.clone())];
    let layer = super::layer::mark(&subject);
    if !layer.is_empty() {
        chips.push(Chip::new("layer", layer));
    }
    if r.key.is_chat() {
        chips.push(Chip::new("chat", "chat"));
    }
    if r.priority_score > 0 {
        chips.push(Chip::new(
            "priority",
            format!("priority {}", r.priority_score),
        ));
    }
    if r.mute_until.is_some_and(|t| t > now) || r.mute_reporting_until.is_some_and(|t| t > now) {
        chips.push(Chip::new("muted", "muted"));
    }
    chips.extend(r.tags.iter().map(|t| Chip::new("tag", t.clone())));
    let age = r
        .last_reported_at
        .map(|t| super::reports::age(now, t))
        .unwrap_or_default();
    let mut facts = Vec::new();
    if !age.is_empty() {
        facts.push(Fact::new("age", "last reported", format!("{age} ago")));
    }
    facts.push(Fact::new(
        "reports",
        "",
        if open_reports == 1 {
            "1 open report".to_owned()
        } else {
            format!("{open_reports} open reports")
        },
    ));
    if let Some(n) = r.active_strike_count.filter(|n| *n > 0) {
        facts.push(Fact::new("strikes", "active strikes", n.to_string()));
    }
    let claimed = claimed_text(claims);
    let column = if escalated {
        2
    } else if claimed.is_empty() {
        0
    } else {
        1
    };
    if !claimed.is_empty() {
        facts.push(Fact::new("claimed", "claimed by", claimed));
    }
    Row {
        id: r.key.to_param(),
        href: super::nav::subject_link(&subject),
        open: format!("Open {}", super::case::what(&subject)),
        age,
        chips,
        facts,
        fields: String::new(),
        column,
        pick: false,
        subject,
    }
}

/// `GET /ui/queue`.
pub async fn queue(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(f): Query<QueueForm>,
) -> Response {
    // On the layer the member chose for the lists.
    let s = match super::layer::signed_in(&st.pool, &headers).await {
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
        ("ageAssuranceState", &f.age),
        ("cursor", &f.cursor),
    ] {
        if !v.trim().is_empty() {
            p.push((k.to_owned(), v.trim().to_owned()));
        }
    }
    // The same `queryStatuses` parameters as XRPC.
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
        s.rows(),
        &Params::from_pairs(p),
        now,
        &extra,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => return failed(e),
    };
    let keys: Vec<StatusKey> = rows.iter().map(|r| r.key.clone()).collect();
    let claims = match claims_by_subject(&st.pool, &s.row_ids(), &keys).await {
        Ok(c) => c,
        Err(e) => return Error::from(e).into_response(),
    };
    let open = match open_reports_by_subject(&st.pool, &s.row_ids(), &keys).await {
        Ok(c) => c,
        Err(e) => return Error::from(e).into_response(),
    };
    let lines: Vec<Row> = rows
        .iter()
        .map(|r| {
            queue_row(
                r,
                claims.get(&r.key),
                open.get(&r.key).copied().unwrap_or(0),
                now,
            )
        })
        .collect();
    // The same cards and layouts as the Reports, Activity and Events screens.
    let laid = match Laid::of(&st.pool, &s, lines, &QUEUE_COLUMNS, &headers).await {
        Ok(l) => l,
        Err(e) => return Error::from(e).into_response(),
    };
    let page_of = |cursor: &str| {
        let mut pairs = f.pairs().to_vec();
        pairs.push(("cursor", cursor));
        href("/ui/queue", &pairs)
    };
    let next = next.map(|c| page_of(&c));
    let back = page_of(&f.cursor);
    let reasons = reason_options(&st, &f.reason);
    let active = f.active(&reasons);
    let clear = "/ui/queue";
    if is_swap(&headers) {
        return no_store(render(
            StatusCode::OK,
            &QueueRowsTemplate {
                shape: laid.shape.as_str(),
                cards: &laid.cards,
                columns: &laid.columns,
                active: &active,
                clear_all: clear,
                next,
                csrf: &s.csrf,
                add: &back,
                target: "queue-results",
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
            reasons,
            ages: age_options(&f.age),
            more_open: f.more_in_use(),
            active: &active,
            clear_all: clear,
            css: laid.shape.css(),
            shape: laid.shape.as_str(),
            cards: &laid.cards,
            columns: &laid.columns,
            next,
            add: &back,
            target: "queue-results",
        },
    ))
}

// ---- Events ----

/// The event log's filters (the query string).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct EventsForm {
    /// A DID or handle (its account and records) or an at-URI.
    pub subject: String,
    /// A short event type (`modEventTakedown`).
    #[serde(rename = "type")]
    pub kind: String,
    /// The creator's DID or handle.
    pub by: String,
    /// A report reason token.
    pub reason: String,
    /// An added label.
    pub label: String,
    /// An added tag.
    pub tag: String,
    /// Comment text (`a||b` = either).
    pub comment: String,
    /// A batch id.
    pub batch: String,
    /// A `modTool` name.
    pub tool: String,
    /// "Email not delivered" (a screen filter only).
    pub undelivered: String,
    /// An age-assurance state (`queryEvents`' `ageAssuranceState`).
    pub age: String,
    /// The page cursor.
    pub cursor: String,
}

/// The batch page of an event whose `modTool.meta.batchId`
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
    /// The action's name on the event cards ([`super::case::story::action_name`]).
    pub name: String,
    /// When, shortly ("Dec 5, 14:03").
    pub at_short: String,
    /// What changed, one chip each: the report reason, labels and tags
    /// added or removed, the duration, the policies, an age-assurance
    /// event's detail.
    pub changes: Vec<Change>,
    /// Written from a client, through the direct moderation methods.
    pub client: bool,
    /// The DID or at-URI.
    pub subject: String,
    /// The creator's DID (shown by its handle, [`super::handles`]).
    pub by: String,
    /// The report reason, or empty.
    pub reason: String,
    /// Labels, tags and duration, or empty.
    pub detail: String,
    /// The comment, or empty.
    pub comment: String,
    /// Its batch page, or empty.
    pub batch: String,
    /// An email event's block, else `None`.
    pub email: Option<EmailLine>,
    /// A record takedown's CDN and video invalidations, one line each
    /// (`Bunny blob <cid>: done after 1 attempt`); filled on the subject
    /// screen only, empty elsewhere.
    pub cdn: Vec<String>,
}

/// One chip of an event card: what the event changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// Its kind, as classes (`label add`, `tag remove`, `reason`, `note`).
    pub class: &'static str,
    /// Its words.
    pub text: String,
}

/// The chips of event row `r` ([`Change`]).
fn changes(r: &EventRow) -> Vec<Change> {
    let chip = |class, text: String| Change { class, text };
    let mut out = Vec::new();
    if let Some(reason) = r.report_type.as_deref().filter(|t| !t.is_empty()) {
        out.push(chip("reason", super::case::story::short_reason(reason)));
    }
    for (class, sign, vals) in [
        ("label add", "+ ", &r.create_label_vals),
        ("label remove", "\u{2212} ", &r.negate_label_vals),
        ("tag add", "+ #", &r.added_tags),
        ("tag remove", "\u{2212} #", &r.removed_tags),
    ] {
        out.extend(vals.iter().map(|v| chip(class, format!("{sign}{v}"))));
    }
    match r.duration_in_hours {
        // A mute's 0 is no duration; anything else's is permanent.
        Some(0) if r.action == "modEventMute" => {}
        h @ Some(_) => out.push(chip("note", super::case::story::for_how_long(h))),
        None => {}
    }
    // An email's policies are in its own block.
    if r.action != "modEventEmail" {
        for p in moderation::split_policies(r.policies.as_deref()) {
            out.push(chip("note", format!("policy: {p}")));
        }
    }
    out.extend(age_assurance_detail(r).map(|d| chip("note", d)));
    out
}

/// One CDN invalidation as an event's history line shows it: its sender,
/// blob, state and attempts, and its last error while not done.
pub fn cdn_line(r: &crate::cdn::worker::RowView) -> String {
    let sender = crate::cdn::Sender::parse(&r.sender).map_or(r.sender.as_str(), |s| s.label());
    let tries = if r.attempts == 1 {
        "attempt"
    } else {
        "attempts"
    };
    let mut line = format!(
        "{sender} blob {}: {} after {} {tries}",
        r.blob_cid, r.state, r.attempts
    );
    if r.state != "done"
        && let Some(e) = &r.last_error
    {
        line.push_str(&format!(" (last error {e})"));
    }
    line
}

/// An email event as the history shows it: the subject line,
/// the stored content as escaped source text (never rendered: it is
/// caller-supplied HTML), the policies and strikes, and the badge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailLine {
    /// The subject line.
    pub subject_line: String,
    /// The stored content, shown as source text; `None` when none is
    /// stored or the member lacks `privacy.view`.
    pub content: Option<String>,
    /// In place of a stored body the member may not read: `N characters,
    /// umbrae`; else empty.
    pub hidden: String,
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

/// An email event's block, from its row, for a member of `privacy`: the
/// body only with `privacy.view`, else its length.
pub fn email_line(r: &EventRow, privacy: Privacy) -> Option<EmailLine> {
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
    let (content, hidden) = match &r.email_content {
        Some(c) if !privacy.shown() => (None, crate::auth::privacy::hidden_note(c)),
        c => (c.clone(), String::new()),
    };
    Some(EmailLine {
        subject_line: r.email_subject_line.clone().unwrap_or_default(),
        content,
        hidden,
        delivered: r.email_is_delivered.unwrap_or(false),
        logged_only: r.email_content.is_none(),
        policies: moderation::split_policies(r.policies.as_deref()).join(", "),
        strikes: strikes.join(", "),
    })
}

/// An age-assurance event's words in a list: an attempt's or an override's
/// status and access, or, for an attempt a purge removed the details of,
/// "details purged by event N". The IPs and user agents are never listed
/// (the subject's Age assurance card shows them to `privacy.view`).
fn age_assurance_detail(r: &EventRow) -> Option<String> {
    let status_access = |v: &serde_json::Value| {
        let s = |k: &str| v.get(k).and_then(serde_json::Value::as_str).unwrap_or("");
        if s("access").is_empty() {
            format!("status {}", s("status"))
        } else {
            format!("status {}, access {}", s("status"), s("access"))
        }
    };
    match r.action.as_str() {
        "ageAssuranceEvent" => match (&r.age_detail, r.detail_purged_by) {
            (_, Some(n)) => Some(format!("details purged by event {n}")),
            (Some(d), None) => Some(status_access(d)),
            (None, None) => None,
        },
        "ageAssuranceOverrideEvent" => Some(status_access(&r.meta)),
        _ => None,
    }
}

/// An event row as the screens list it, for a member of `privacy`.
pub fn event_line(r: &EventRow, privacy: Privacy) -> EventLine {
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
    detail.extend(age_assurance_detail(r));
    EventLine {
        id: r.id,
        at: when(Some(r.created_at)),
        kind: r
            .action
            .strip_prefix("modEvent")
            .unwrap_or(&r.action)
            .to_owned(),
        name: super::case::story::action_name(&r.action).to_owned(),
        at_short: r.created_at.format("%b %-d, %H:%M").to_string(),
        changes: changes(r),
        client: r.from_client == Some(true),
        subject: r.key.view_subject(&r.meta).to_param(),
        by: r.created_by.clone(),
        reason: r.report_type.clone().unwrap_or_default(),
        detail: detail.join(" "),
        comment: r.comment.clone().unwrap_or_default(),
        batch: batch_link(r.mod_tool.as_deref()),
        email: email_line(r, privacy),
        cdn: Vec::new(),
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

/// The age-assurance state select, `current` selected.
pub fn age_options(current: &str) -> Vec<TypeOption> {
    crate::model::age_assurance::STATES
        .into_iter()
        .map(|s| TypeOption {
            value: s,
            selected: s == current,
        })
        .collect()
}

/// One filter in use, as a chip that removes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveFilter {
    /// The filter's name ("Subject", "Label added").
    pub name: &'static str,
    /// Its value, or empty for a checkbox.
    pub value: String,
    /// The screen without this filter.
    pub clear: String,
}

/// The filters of `pairs` in use on screen `path`, each a chip whose link
/// keeps every other pair: `chip` gives a pair's name and shown value, or
/// `None` for a pair that is never a chip (a tab, the layer).
pub(crate) fn active_filters(
    path: &str,
    pairs: &[(&'static str, &str)],
    chip: impl Fn(&str, &str) -> Option<(&'static str, String)>,
) -> Vec<ActiveFilter> {
    pairs
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .filter_map(|&(key, v)| {
            let (name, value) = chip(key, v)?;
            let rest: Vec<(&str, &str)> =
                pairs.iter().filter(|(k, _)| *k != key).copied().collect();
            Some(ActiveFilter {
                name,
                value,
                clear: href(path, &rest),
            })
        })
        .collect()
}

/// Screen `path` with every filter of `pairs` cleared: only the pairs
/// `chip` makes no chip of (a tab, the layer) kept.
pub(crate) fn clear_all(
    path: &str,
    pairs: &[(&'static str, &str)],
    chip: impl Fn(&str, &str) -> Option<(&'static str, String)>,
) -> String {
    let kept: Vec<(&str, &str)> = pairs
        .iter()
        .filter(|(k, v)| v.is_empty() || chip(k, v).is_none())
        .copied()
        .collect();
    href(path, &kept)
}

/// A reason token by its name in `reasons`.
pub(crate) fn reason_name(reasons: &[ReasonOption], token: &str) -> String {
    reasons
        .iter()
        .find(|r| r.token == token)
        .map_or_else(|| token.to_owned(), |r| r.name.clone())
}

impl EventsForm {
    /// The filters as query pairs (the cursor left out).
    fn pairs(&self) -> [(&'static str, &str); 11] {
        [
            ("subject", &self.subject),
            ("type", &self.kind),
            ("by", &self.by),
            ("reason", &self.reason),
            ("label", &self.label),
            ("tag", &self.tag),
            ("comment", &self.comment),
            ("batch", &self.batch),
            ("tool", &self.tool),
            ("undelivered", &self.undelivered),
            ("age", &self.age),
        ]
    }

    /// Whether a filter folded under "More filters" is in use.
    fn more_in_use(&self) -> bool {
        self.pairs()
            .iter()
            .any(|(k, v)| !matches!(*k, "subject" | "type" | "by") && !v.is_empty())
    }

    /// The filters in use, each with the link that removes it; a reason by
    /// its name in `reasons`.
    fn active(&self, reasons: &[ReasonOption]) -> Vec<ActiveFilter> {
        active_filters("/ui/events", &self.pairs(), |key, v| {
            let name = match key {
                "subject" => "Subject",
                "type" => "Type",
                "by" => "By",
                "reason" => "Reason",
                "label" => "Label added",
                "tag" => "Tag added",
                "comment" => "Comment",
                "batch" => "Batch",
                "tool" => "Tool",
                "undelivered" => "Email not delivered",
                _ => "Age assurance",
            };
            let value = match key {
                "undelivered" => String::new(),
                "reason" => reason_name(reasons, v),
                _ => v.to_owned(),
            };
            Some((name, value))
        })
    }
}

/// The log's results section (the htmx swap target).
#[derive(Template)]
#[template(path = "events_rows.html")]
pub struct EventsRowsTemplate<'a> {
    /// The shape's name ([`super::activity::Shape::as_str`]).
    pub shape: &'static str,
    /// The cards, newest first.
    pub cards: &'a [super::activity::Card],
    /// The Board's columns (empty for another shape).
    pub columns: &'a [super::activity::Column],
    /// The filters in use.
    pub active: &'a [ActiveFilter],
    /// The next page's link.
    pub next: Option<String>,
    /// The Add to workspace form's return page (this page).
    pub add: &'a str,
    /// The CSRF token (Add to workspace).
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
    /// The age-assurance state select.
    pub ages: Vec<TypeOption>,
    /// "More filters" starts open (one of its filters is in use).
    pub more_open: bool,
    /// The filters in use.
    pub active: &'a [ActiveFilter],
    /// The layout stylesheet, or empty.
    pub css: &'static str,
    /// The shape's name ([`super::activity::Shape::as_str`]).
    pub shape: &'static str,
    /// The cards, newest first.
    pub cards: &'a [super::activity::Card],
    /// The Board's columns (empty for another shape).
    pub columns: &'a [super::activity::Column],
    /// The next page's link.
    pub next: Option<String>,
    /// The Add to workspace form's return page (this page).
    pub add: &'a str,
    /// The batch page's id, or empty on the Events screen.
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
    mut f: EventsForm,
    batch_page: &str,
) -> Response {
    let s = match signed_in(&st.pool, headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // A handle typed as the subject or the creator: its DID.
    for v in [&mut f.subject, &mut f.by] {
        if let Some(did) = super::handles::account_input(&st.flows, v.as_str()).await {
            *v = did;
        }
    }
    // An Umbrae post's history is on the labeler's Umbrae layer.
    let s = match super::subject::parse_shown(&f.subject, None) {
        Some(subject) => match super::layer::for_subject(&st.pool, &s, &subject).await {
            Ok(s) => s,
            Err(e) => return Error::from(e).into_response(),
        },
        None => s,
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
        ("ageAssuranceState", &f.age),
        ("cursor", &f.cursor),
    ] {
        if !v.is_empty() {
            p.push((k.to_owned(), v.clone()));
        }
    }
    if f.subject.starts_with("did:") {
        p.push(("includeAllUserRecords".to_owned(), "true".to_owned()));
    }
    // The log lists purged age-assurance attempts too, as purged.
    let ui = moderation::UiEventFilters {
        email_not_delivered: !f.undelivered.is_empty(),
        include_purged: true,
    };
    let (rows, next) =
        match moderation::query_event_rows_with(&st.pool, s.labeler_id, &Params::from_pairs(p), ui)
            .await
        {
            Ok(r) => r,
            Err(e) => return failed(e),
        };
    // The same cards, layouts and subject reading as the Activity screen.
    let laid = match super::activity::Laid::of(&st.pool, &s, &rows, headers).await {
        Ok(l) => l,
        Err(e) => return Error::from(e).into_response(),
    };
    let page_of = |cursor: &str| {
        let mut pairs = f.pairs().to_vec();
        pairs.push(("cursor", cursor));
        href("/ui/events", &pairs)
    };
    let next = next.map(|c| page_of(&c));
    let here = page_of(&f.cursor);
    let reasons = reason_options(st, &f.reason);
    let active = f.active(&reasons);
    if is_swap(headers) {
        return no_store(render(
            StatusCode::OK,
            &EventsRowsTemplate {
                shape: laid.shape.as_str(),
                cards: &laid.cards,
                columns: &laid.columns,
                active: &active,
                next,
                add: &here,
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
            reasons,
            ages: age_options(&f.age),
            more_open: f.more_in_use(),
            active: &active,
            css: laid.shape.css(),
            shape: laid.shape.as_str(),
            cards: &laid.cards,
            columns: &laid.columns,
            next,
            add: &here,
            batch_page,
        },
    ))
}
