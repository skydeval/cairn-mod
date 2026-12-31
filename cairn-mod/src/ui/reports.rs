//! The Reports screen: the report-centric queue, over the
//! same service layer as `queryReports` ([`query_report_rows`], with
//! `queryReports`' strict-access check on a chosen queue).
//!
//! `GET /ui/reports`, every role. Tabs by status (`open` by default);
//! filters: queue (the caller's visible live queues, "Unmatched" = `-1`, or
//! any), reason, subject type, collection, account (the reports it and its
//! records received, by handle or DID), "assigned to me" (`assignedTo` =
//! the member) and "show muted" (`isMuted` = true: as `queryReports`, the
//! muted reports instead of the others); sort by created or updated, newest
//! first. 50 per page, `queryReports`' keyset cursor; the filter form, tabs
//! and paging links swap the results section with htmx, as the Queue
//! screen does. Queue, reason and "assigned to me" sit in the bar, the
//! rest under "More filters"; the filters in use show as chips that remove
//! them (the tab and the layer kept).
//!
//! Each report is a case card in the member's layout
//! ([`super::subject_cards`]), linking to its detail with the list's
//! filters so the detail can step to the previous and next report: the
//! subject by avatar, handle and excerpt; status, layer (a kryphocron post
//! marked "kryphocron" where the labeler has one layer), reason and queue
//! as chips; age (the database clock, one read per request), reporter and
//! the permanent assignee (marked "former member" when the DID is no longer
//! an active member); under its IDs the subject and, for a record, its
//! current version's clear fields only, through the same compat serializer
//! as the subject header, so a kryphocron post's gated fields never reach
//! the page. The Board's columns are by what was reported ([`COLUMNS`]):
//! the status tabs already split by status. Every per-row read (queue
//! names, members, clear fields) is one query for the whole page, and each
//! subject's content is read once.

#![deny(clippy::wildcard_enum_match_arm)]

use std::collections::{HashMap, HashSet};

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use sqlx::PgPool;

use super::case::story::short_reason;
use super::screens::{
    ActiveFilter, ReasonOption, active_filters, clear_all, failed, href, is_swap, reason_name,
    reason_options,
};
use super::status::StatusView;
use super::subject_cards::{Card, Chip, Column, Fact, Laid, Row};
use super::{UiState, no_store, page, render};
use crate::error::Error;
use crate::model::opened::{self, Reader};
use crate::model::queues::QueueAccess;
use crate::model::reports::ReportStatus;
use crate::model::subject::{Subject, SubjectKind};
use crate::xrpc::compat::{self, is_kryphocron_collection};
use crate::xrpc::moderation::Params;
use crate::xrpc::report::queues::list_queue_rows;
use crate::xrpc::report::reads::query_report_rows;
use crate::xrpc::report::views::{QueueRow, ReportRow};

/// Where the screen is served.
pub const REPORTS_PATH: &str = "/ui/reports";
/// Rows per page.
pub const PAGE: i64 = 50;
/// The status tabs, in order.
pub const TABS: [ReportStatus; 5] = [
    ReportStatus::Open,
    ReportStatus::Queued,
    ReportStatus::Assigned,
    ReportStatus::Escalated,
    ReportStatus::Closed,
];
/// The mark on a claim by a DID that is no longer an active member.
pub const FORMER_MEMBER: &str = "former member";
/// The longest clear-field summary a row shows, in characters.
pub const SUMMARY_CHARS: usize = 200;

/// The list's filters (the query string). The detail screen carries them
/// too, for its previous and next links.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ReportsForm {
    /// The status tab (empty = `open`).
    pub status: String,
    /// A queue id, `-1` (unmatched), or empty (any).
    pub queue: String,
    /// A report reason token.
    pub reason: String,
    /// `account`, `record`, or empty.
    pub subject_type: String,
    /// An NSID.
    pub collection: String,
    /// An account: the reports it and its records received.
    pub account: String,
    /// "Assigned to me".
    pub mine: String,
    /// "Show muted".
    pub muted: String,
    /// `createdAt` (default) or `updatedAt`.
    pub sort: String,
    /// The page cursor.
    pub cursor: String,
    /// One layer of the labeler (`kryphocron`, `umbrae`), or empty for
    /// every layer ([`super::layer`]).
    pub layer: String,
}

fn on(v: &str) -> bool {
    matches!(v, "on" | "true" | "1")
}

impl ReportsForm {
    /// The status shown (`open` when none was chosen).
    pub fn status(&self) -> &str {
        if self.status.is_empty() {
            "open"
        } else {
            &self.status
        }
    }

    /// "Assigned to me" is checked.
    pub fn mine_on(&self) -> bool {
        on(&self.mine)
    }

    /// "Show muted" is checked.
    pub fn muted_on(&self) -> bool {
        on(&self.muted)
    }

    /// The sort is by update time.
    pub fn by_updated(&self) -> bool {
        self.sort == "updatedAt"
    }

    /// The `queryReports` parameters for member `me`, without the cursor
    /// and limit.
    pub fn filters(&self, me: &str) -> Vec<(String, String)> {
        let mut p = vec![("status".to_owned(), self.status().to_owned())];
        let mut push = |k: &str, v: &str| {
            if !v.is_empty() {
                p.push((k.to_owned(), v.to_owned()));
            }
        };
        push("queueId", &self.queue);
        push("reportTypes", &self.reason);
        push("subjectType", &self.subject_type);
        push("collections", &self.collection);
        push("did", &self.account);
        push(
            "sortField",
            if self.by_updated() { "updatedAt" } else { "" },
        );
        if self.mine_on() {
            push("assignedTo", me);
        }
        if self.muted_on() {
            push("isMuted", "true");
        }
        p
    }

    /// The form's pairs (without the cursor), for links.
    pub fn pairs(&self) -> Vec<(&'static str, &str)> {
        vec![
            ("status", self.status.as_str()),
            ("queue", self.queue.as_str()),
            ("reason", self.reason.as_str()),
            ("subject_type", self.subject_type.as_str()),
            ("collection", self.collection.as_str()),
            ("account", self.account.as_str()),
            ("mine", if self.mine_on() { "on" } else { "" }),
            ("muted", if self.muted_on() { "on" } else { "" }),
            ("sort", if self.by_updated() { "updatedAt" } else { "" }),
            (
                super::layer::PARAM,
                super::layer::Layer::parse(&self.layer).as_str(),
            ),
        ]
    }

    /// `path` with the form's filters (no cursor).
    pub fn link(&self, path: &str) -> String {
        href(path, &self.pairs())
    }

    /// Whether a filter folded under "More filters" is in use.
    fn more_in_use(&self) -> bool {
        !self.subject_type.is_empty()
            || !self.collection.is_empty()
            || !self.account.is_empty()
            || self.muted_on()
            || self.by_updated()
    }

    /// A filter's chip: its name and shown value, the queue by `queue`'s
    /// name and a reason by its name in `reasons`; `None` for the tab and
    /// the layer, which are never chips.
    fn chip(
        key: &str,
        v: &str,
        queue: &str,
        reasons: &[ReasonOption],
    ) -> Option<(&'static str, String)> {
        Some(match key {
            "queue" => ("Queue", queue.to_owned()),
            "reason" => ("Reason", reason_name(reasons, v)),
            "subject_type" => ("Subject type", v.to_owned()),
            "collection" => ("Collection", v.to_owned()),
            "account" => ("Received by", v.to_owned()),
            "mine" => ("Assigned to me", String::new()),
            "muted" => ("Muted", String::new()),
            "sort" => ("Order", "updated".to_owned()),
            _ => return None,
        })
    }
}

/// A queue in the selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueOption {
    /// The id.
    pub id: i32,
    /// The name.
    pub name: String,
    /// The current filter.
    pub selected: bool,
}

/// A status tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tab {
    /// The status.
    pub status: &'static str,
    /// Its link (the other filters kept).
    pub href: String,
    /// The tab shown.
    pub current: bool,
}

/// The Board's columns, by what was reported: accounts, posts (kryphocron
/// and Umbrae posts too), chat (messages and conversations), other records.
pub const COLUMNS: [&str; 4] = ["Accounts", "Posts", "Chat", "Other records"];

/// Which Board column subject `s` goes in (an index into [`COLUMNS`]).
fn column_of(s: &Subject) -> usize {
    match s.kind() {
        SubjectKind::Account => 0,
        SubjectKind::Record(r) => {
            if r.collection() == "app.bsky.feed.post" || s.is_kryphocron_post() {
                1
            } else {
                3
            }
        }
        SubjectKind::Umbrae(_) => 1,
        SubjectKind::Message { .. } | SubjectKind::Convo { .. } => 2,
    }
}

/// The chip class of report status `status`.
fn status_class(status: &str) -> &'static str {
    match status {
        "escalated" => "state red",
        "closed" => "state",
        "assigned" => "state info",
        _ => "state amber",
    }
}

/// The results section (the htmx swap target).
#[derive(Template)]
#[template(path = "reports_rows.html")]
pub struct ReportsRowsTemplate<'a> {
    /// The shape's name ([`super::activity::Shape::as_str`]).
    pub shape: &'static str,
    /// The cards, in the list's order.
    pub cards: &'a [Card],
    /// The Board's columns (empty for another shape).
    pub columns: &'a [Column],
    /// The filters in use.
    pub active: &'a [ActiveFilter],
    /// The tab with no filter.
    pub clear_all: &'a str,
    /// The next page's link.
    pub next: Option<String>,
    /// No Add to workspace form here.
    pub add: &'static str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The section a card's form swaps.
    pub target: &'static str,
}

/// The Reports screen.
#[derive(Template)]
#[template(path = "reports.html")]
pub struct ReportsTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token (sign-out form).
    pub csrf: &'a str,
    /// The current filters.
    pub filter: &'a ReportsForm,
    /// The status tabs.
    pub tabs: Vec<Tab>,
    /// The queue selector.
    pub queues: Vec<QueueOption>,
    /// The reason select.
    pub reasons: Vec<ReasonOption>,
    /// "More filters" starts open (one of its filters is in use).
    pub more_open: bool,
    /// The filters in use.
    pub active: &'a [ActiveFilter],
    /// The tab with no filter.
    pub clear_all: &'a str,
    /// The layout stylesheet, or empty.
    pub css: &'static str,
    /// The shape's name ([`super::activity::Shape::as_str`]).
    pub shape: &'static str,
    /// The cards, in the list's order.
    pub cards: &'a [Card],
    /// The Board's columns (empty for another shape).
    pub columns: &'a [Column],
    /// The next page's link.
    pub next: Option<String>,
    /// No Add to workspace form here.
    pub add: &'static str,
    /// The section a card's form swaps.
    pub target: &'static str,
}

/// Labeler `labeler_id`'s live queues `access` lets the caller see, every
/// page of `listQueues`' rows.
///
/// # Errors
///
/// A database error.
pub async fn visible_queues(
    pool: &PgPool,
    labeler_id: i64,
    access: &QueueAccess,
) -> Result<Vec<QueueRow>, Error> {
    let mut all = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut p = vec![("limit".to_owned(), "100".to_owned())];
        if let Some(c) = &cursor {
            p.push(("cursor".to_owned(), c.clone()));
        }
        let (rows, next) =
            list_queue_rows(pool, labeler_id, &Params::from_pairs(p), access).await?;
        all.extend(rows);
        match next {
            Some(c) => cursor = Some(c),
            None => return Ok(all),
        }
    }
}

/// "3m", "5h", "2d": how long before `now` `t` was.
pub fn age(now: DateTime<Utc>, t: DateTime<Utc>) -> String {
    let mins = (now - t).num_minutes().max(0);
    match mins {
        0 => "<1m".to_owned(),
        m if m < 60 => format!("{m}m"),
        m if m < 60 * 24 => format!("{}h", m / 60),
        m => format!("{}d", m / (60 * 24)),
    }
}

/// The names of `ids`' queues (deleted ones too).
///
/// # Errors
///
/// A database error.
pub async fn queue_names(pool: &PgPool, ids: &[i32]) -> Result<HashMap<i32, String>, sqlx::Error> {
    let rows: Vec<(i32, String, bool)> = sqlx::query_as(
        "SELECT id, name, deleted_at IS NOT NULL FROM report_queue WHERE id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, name, deleted)| {
            (
                id,
                if deleted {
                    format!("{name} (deleted)")
                } else {
                    name
                },
            )
        })
        .collect())
}

/// A queue id as a row shows it.
pub fn queue_label(names: &HashMap<i32, String>, id: i32) -> String {
    if id < 0 {
        return "Unmatched".to_owned();
    }
    names.get(&id).cloned().unwrap_or_else(|| format!("#{id}"))
}

/// Which of `dids` are active members of labeler `labeler_id`: an
/// effective assignment there (on its labeler, for an Umbrae layer's row,
/// whose team is its labeler's).
///
/// # Errors
///
/// A database error.
pub async fn active_members(
    pool: &PgPool,
    labeler_id: i64,
    dids: &[String],
) -> Result<HashSet<String>, sqlx::Error> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT did FROM member_effective WHERE did = ANY($1)
           AND labeler_id = coalesce(
               (SELECT t.umbrae_twin_of FROM labeler t WHERE t.id = $2), $2)",
    )
    .bind(dids)
    .bind(labeler_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

/// The current version's clear fields of each record URI in `uris` (the
/// current CID's version when held, else the newest), summarized: the
/// compat serializer's output, so a kryphocron post shows its clear fields
/// only, and only to a member who may read it ([`crate::model::opened`]).
///
/// # Errors
///
/// A database error.
pub async fn clear_summaries(
    pool: &PgPool,
    viewer: &str,
    uris: &[String],
) -> Result<HashMap<String, String>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let open = opened::may_read_among(&mut conn, Reader::Member(viewer), uris).await?;
    let uris: Vec<&str> = uris
        .iter()
        .map(String::as_str)
        .filter(|u| open.has(u))
        .collect();
    let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT DISTINCT ON (s.uri) s.uri, s.value_cbor
         FROM subject_snapshot s
         LEFT JOIN subject_record_state st ON st.uri = s.uri
         WHERE s.uri = ANY($1)
         ORDER BY s.uri, (s.cid = st.current_cid) DESC NULLS LAST, s.observed_at DESC, s.id DESC",
    )
    .bind(uris)
    .fetch_all(&mut *conn)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(uri, block)| {
            let collection = compat::split_uri(&uri).map(|(_, c, _)| c.to_owned())?;
            let (fields, _) = super::subject::version_fields(&collection, &block)?;
            let text = fields
                .iter()
                .map(|f| format!("{}: {}", f.name, f.value))
                .collect::<Vec<_>>()
                .join("; ");
            Some((uri, summarize(&text)))
        })
        .collect())
}

fn summarize(s: &str) -> String {
    if s.chars().count() <= SUMMARY_CHARS {
        return s.to_owned();
    }
    let cut: String = s.chars().take(SUMMARY_CHARS).collect();
    format!("{cut}…")
}

/// The rows as the screen's cards list them, with the list's filters on
/// each detail link, for the member `viewer`.
///
/// # Errors
///
/// A database error.
pub async fn lines(
    pool: &PgPool,
    labeler_id: i64,
    viewer: &str,
    rows: &[ReportRow],
    now: DateTime<Utc>,
    filter: &ReportsForm,
) -> Result<Vec<Row>, sqlx::Error> {
    let mut qids: Vec<i32> = rows.iter().map(|r| r.queue_id).filter(|q| *q > 0).collect();
    qids.sort_unstable();
    qids.dedup();
    let names = queue_names(pool, &qids).await?;
    let assignees: Vec<String> = rows.iter().filter_map(|r| r.assigned_to.clone()).collect();
    let active = active_members(pool, labeler_id, &assignees).await?;
    // A record report's collection, by the kind of the stored report.
    let record_of = |r: &ReportRow| match r.key.to_subject().kind() {
        SubjectKind::Record(p) => Some(p.collection().to_owned()),
        SubjectKind::Account
        | SubjectKind::Message { .. }
        | SubjectKind::Convo { .. }
        | SubjectKind::Umbrae(_) => None,
    };
    let uris: Vec<String> = rows
        .iter()
        .filter(|r| record_of(r).is_some())
        .map(|r| r.key.to_param())
        .collect();
    let fields = clear_summaries(pool, viewer, &uris).await?;
    Ok(rows
        .iter()
        .map(|r| {
            let subject = r.key.to_subject();
            let mut chips = vec![Chip::new(status_class(&r.status), r.status.clone())];
            let layer = super::layer::mark(&subject);
            if !layer.is_empty() {
                chips.push(Chip::new("layer", layer));
            } else if record_of(r).is_some_and(|c| is_kryphocron_collection(&c)) {
                chips.push(Chip::new("kryphocron", "kryphocron"));
            }
            chips.push(Chip::new("reason", short_reason(&r.report_type)));
            chips.push(Chip::new("queue", queue_label(&names, r.queue_id)));
            let age = age(now, r.created_at);
            let mut facts = vec![
                Fact::new("age", "reported", format!("{age} ago")),
                Fact::new("reporter", "by", r.reporter_did.clone()),
            ];
            if let Some(d) = &r.assigned_to {
                let claimed = if active.contains(d) {
                    d.clone()
                } else {
                    format!("{d} ({FORMER_MEMBER})")
                };
                facts.push(Fact::new("claimed", "claimed by", claimed));
            }
            Row {
                id: r.id.to_string(),
                href: filter.link(&format!("{REPORTS_PATH}/{}", r.id)),
                open: format!("Open report {}", r.id),
                age,
                chips,
                facts,
                fields: fields.get(&r.key.to_param()).cloned().unwrap_or_default(),
                column: column_of(&subject),
                pick: false,
                subject,
            }
        })
        .collect())
}

/// `GET /ui/reports`.
pub async fn reports(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(mut f): Query<ReportsForm>,
) -> Response {
    // On the layer the member chose for the lists.
    let s = match super::layer::signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // A handle: its DID.
    match super::handles::account_input(&st.flows, &f.account).await {
        Some(a) if a.is_empty() || a.starts_with("did:") => f.account = a,
        _ => {
            return no_store(page(
                StatusCode::BAD_REQUEST,
                "refused",
                "Account must be a DID or a handle that resolves.",
            ));
        }
    }
    let r = async {
        let access = QueueAccess::for_caller(&st.pool, &s.did, s.role).await?;
        let mut p = f.filters(&s.did);
        if let Some((_, q)) = p.iter().find(|(k, _)| k == "queueId") {
            // `queryReports`' strict-access check on a chosen queue.
            match q.parse::<i64>() {
                Ok(-1) => {}
                Ok(q) => access.assert_queue(i32::try_from(q).unwrap_or(i32::MIN))?,
                Err(_) => {
                    return Err(crate::error::XrpcError::invalid_request(
                        "queueId must be an integer",
                    )
                    .into());
                }
            }
        }
        p.push(("limit".to_owned(), PAGE.to_string()));
        if !f.cursor.is_empty() {
            p.push(("cursor".to_owned(), f.cursor.clone()));
        }
        let (rows, next) = query_report_rows(&st.pool, s.rows(), &Params::from_pairs(p)).await?;
        let now = compat::db_now(&st.pool).await?;
        let lines = lines(&st.pool, s.labeler_id, &s.did, &rows, now, &f).await?;
        // The chosen queue's name, for its filter chip.
        let queue = match f.queue.parse::<i32>() {
            Ok(q) if q > 0 => queue_label(&queue_names(&st.pool, &[q]).await?, q),
            Ok(q) => queue_label(&HashMap::new(), q),
            Err(_) => f.queue.clone(),
        };
        // The same cards and layouts as the Queue and Activity screens.
        let laid = Laid::of(&st.pool, &s, lines, &COLUMNS, &headers).await?;
        Ok::<_, Error>((access, laid, next, queue))
    }
    .await;
    let (access, laid, next, queue) = match r {
        Ok(x) => x,
        Err(e) => return failed(e),
    };
    let next = next.map(|c| {
        let mut pairs = f.pairs();
        pairs.push(("cursor", &c));
        href(REPORTS_PATH, &pairs)
    });
    let reasons = reason_options(&st, &f.reason);
    let pairs = f.pairs();
    let chip = |k: &str, v: &str| ReportsForm::chip(k, v, &queue, &reasons);
    let active = active_filters(REPORTS_PATH, &pairs, chip);
    let clear = clear_all(REPORTS_PATH, &pairs, chip);
    if is_swap(&headers) {
        return no_store(render(
            StatusCode::OK,
            &ReportsRowsTemplate {
                shape: laid.shape.as_str(),
                cards: &laid.cards,
                columns: &laid.columns,
                active: &active,
                clear_all: &clear,
                next,
                add: "",
                csrf: &s.csrf,
                target: "reports-results",
            },
        ));
    }
    let queues = match visible_queues(&st.pool, s.labeler_id, &access).await {
        Ok(q) => q,
        Err(e) => return e.into_response(),
    };
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    let tabs = TABS
        .iter()
        .map(|t| {
            let tab = ReportsForm {
                status: t.as_str().to_owned(),
                cursor: String::new(),
                ..f.clone()
            };
            Tab {
                status: t.as_str(),
                href: tab.link(REPORTS_PATH),
                current: t.as_str() == f.status(),
            }
        })
        .collect();
    let queues = queues
        .into_iter()
        .map(|q| QueueOption {
            selected: q.id.to_string() == f.queue,
            id: q.id,
            name: q.name,
        })
        .collect();
    no_store(render(
        StatusCode::OK,
        &ReportsTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            filter: &f,
            tabs,
            queues,
            reasons,
            more_open: f.more_in_use(),
            active: &active,
            clear_all: &clear,
            css: laid.shape.css(),
            shape: laid.shape.as_str(),
            cards: &laid.cards,
            columns: &laid.columns,
            next,
            add: "",
            target: "reports-results",
        },
    ))
}
