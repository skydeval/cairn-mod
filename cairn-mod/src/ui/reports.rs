//! The Reports screen: the report-centric queue, over the
//! same service layer as `queryReports` ([`query_report_rows`], with
//! `queryReports`' strict-access check on a chosen queue).
//!
//! `GET /ui/reports`, every role. Tabs by status (`open` by default);
//! filters: queue (the caller's visible live queues, "Unmatched" = `-1`, or
//! any), reason, subject type, collection, "assigned to me" (`assignedTo` =
//! the member) and "show muted" (`isMuted` = true: as `queryReports`, the
//! muted reports instead of the others); sort by created or updated, newest
//! first. 50 per page, `queryReports`' keyset cursor; the filter form, tabs
//! and paging links swap the results section with htmx, as the Queue
//! screen does.
//!
//! Each row: the report id (linking to its detail, with the list's filters
//! so the detail can step to the previous and next report), the subject
//! (DID or at-URI and, for a record, its current version's clear fields
//! only, through the same compat serializer as the subject header, so a
//! kryphocron post's gated fields never reach the page; a kryphocron post is
//! marked "kryphocron"), reason, reporter, status, queue, the permanent
//! assignee (marked "former member" when the DID is no longer an active
//! member) and age (the database clock, one read per request). Every
//! per-row read (queue names, members, clear fields) is one query for the
//! whole page.

#![deny(clippy::wildcard_enum_match_arm)]

use std::collections::{HashMap, HashSet};

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use sqlx::PgPool;

use super::screens::{ReasonOption, failed, href, is_swap, reason_options};
use super::status::StatusView;
use super::{UiState, no_store, render};
use crate::error::Error;
use crate::model::queues::QueueAccess;
use crate::model::reports::ReportStatus;
use crate::model::subject::SubjectKind;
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

/// One report row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportLine {
    /// The report id.
    pub id: i64,
    /// Its detail link.
    pub href: String,
    /// The DID or at-URI.
    pub subject: String,
    /// A kryphocron post.
    pub kryphocron: bool,
    /// Its layer's name, where the labeler has more than one
    /// ([`super::layer::mark`]); else empty.
    pub layer: &'static str,
    /// The current version's clear fields, summarized, or empty.
    pub fields: String,
    /// The reason token.
    pub reason: String,
    /// The reporter's DID.
    pub reporter: String,
    /// The status.
    pub status: String,
    /// The queue's name, "Unmatched", or `#id`.
    pub queue: String,
    /// The permanent assignee, or empty.
    pub claimed_by: String,
    /// The assignee is no longer an active member.
    pub former: bool,
    /// How long ago it was reported.
    pub age: String,
}

/// The results section (the htmx swap target).
#[derive(Template)]
#[template(path = "reports_rows.html")]
pub struct ReportsRowsTemplate<'a> {
    /// The rows.
    pub rows: &'a [ReportLine],
    /// The next page's link.
    pub next: Option<String>,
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
    /// The rows.
    pub rows: &'a [ReportLine],
    /// The next page's link.
    pub next: Option<String>,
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
/// only.
///
/// # Errors
///
/// A database error.
pub async fn clear_summaries(
    pool: &PgPool,
    uris: &[String],
) -> Result<HashMap<String, String>, sqlx::Error> {
    let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT DISTINCT ON (s.uri) s.uri, s.value_cbor
         FROM subject_snapshot s
         LEFT JOIN subject_record_state st ON st.uri = s.uri
         WHERE s.uri = ANY($1)
         ORDER BY s.uri, (s.cid = st.current_cid) DESC NULLS LAST, s.observed_at DESC, s.id DESC",
    )
    .bind(uris)
    .fetch_all(pool)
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

/// The rows as the screen lists them, with `back` (the list's filters)
/// on each detail link.
///
/// # Errors
///
/// A database error.
pub async fn lines(
    pool: &PgPool,
    labeler_id: i64,
    rows: &[ReportRow],
    now: DateTime<Utc>,
    filter: &ReportsForm,
) -> Result<Vec<ReportLine>, sqlx::Error> {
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
    let fields = clear_summaries(pool, &uris).await?;
    Ok(rows
        .iter()
        .map(|r| {
            let subject = r.key.to_param();
            ReportLine {
                id: r.id,
                href: filter.link(&format!("{REPORTS_PATH}/{}", r.id)),
                kryphocron: record_of(r).is_some_and(|c| is_kryphocron_collection(&c)),
                layer: super::layer::mark(&r.key.to_subject()),
                fields: fields.get(&subject).cloned().unwrap_or_default(),
                subject,
                reason: r.report_type.clone(),
                reporter: r.reporter_did.clone(),
                status: r.status.clone(),
                queue: queue_label(&names, r.queue_id),
                former: r.assigned_to.as_ref().is_some_and(|d| !active.contains(d)),
                claimed_by: r.assigned_to.clone().unwrap_or_default(),
                age: age(now, r.created_at),
            }
        })
        .collect())
}

/// `GET /ui/reports`.
pub async fn reports(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(f): Query<ReportsForm>,
) -> Response {
    // On the layer the member chose for the lists.
    let s = match super::layer::signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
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
        let lines = lines(&st.pool, s.labeler_id, &rows, now, &f).await?;
        Ok::<_, Error>((access, lines, next))
    }
    .await;
    let (access, lines, next) = match r {
        Ok(x) => x,
        Err(e) => return failed(e),
    };
    let next = next.map(|c| {
        let mut pairs = f.pairs();
        pairs.push(("cursor", &c));
        href(REPORTS_PATH, &pairs)
    });
    if is_swap(&headers) {
        return no_store(render(
            StatusCode::OK,
            &ReportsRowsTemplate { rows: &lines, next },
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
            reasons: reason_options(&st, &f.reason),
            rows: &lines,
            next,
        },
    ))
}
