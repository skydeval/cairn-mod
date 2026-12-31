//! The Openings log screen (`/ui/openings`): which member opened which
//! kryphocron or Umbrae post ([`crate::model::openings`]).
//!
//! - **Who.** A member whose instance role holds `openings.view` or
//!   `openings.manage`: only `owner` by default. For anyone else signed in,
//!   every route answers the bare `404` of an unknown path, and the menu has no
//!   entry ([`super::who::openings`]). The labeler the session works on plays
//!   no part.
//! - **What it lists**: each entry's time, member, post, report, whether the
//!   member filed a report that opened the post, how it was opened and its
//!   note, newest first. Never the post's content, so reading the log is no
//!   opening; following an entry to its post is.
//! - **Lists are left out at first**, with a line that says how many entries
//!   they have and a link that includes them.
//! - **With `openings.manage`**: Edit and Delete on an entry's own page
//!   ([`entry`]), Clear with one confirm step that carries the newest id it
//!   counted ([`confirm_clear`]), and Export of the current filter as CSV or
//!   JSON ([`export`]), a plain `GET` that changes nothing.
//! - Changes are not kept anywhere: the log is the owner's. A clear logs
//!   `openings_cleared` with its count.
//!
//! Times are UTC. Every form works without script.

#![deny(clippy::wildcard_enum_match_arm)]

use askama::Template;
use axum::body::Bytes;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Datelike, Days, NaiveDate, NaiveDateTime, SecondsFormat, Utc};
use serde::Deserialize;
use sqlx::{PgConnection, PgPool};

use super::actions::Fields;
use super::screens::{ActiveFilter, active_filters, clear_all, failed, href};
use super::session::Session;
use super::status::StatusView;
use super::{UiState, csrf_field, csrf_refusal, nav, no_store, page, render, see_other, signed_in};
use crate::auth::roles::{self, Permission};
use crate::error::Error;
use crate::model::opened::is_guarded;
use crate::model::openings::{self, Edit, Entry, Filter, How};
use crate::model::subject::umbrae_uri::is_valid_did;
use crate::model::subject::{Subject, is_umbrae_uri};

/// The screen, and the parent of its other routes.
pub const OPENINGS_PATH: &str = "/ui/openings";
/// Clear: the confirm step, and the clear itself.
pub const CLEAR_PATH: &str = "/ui/openings/clear";
/// Export.
pub const EXPORT_PATH: &str = "/ui/openings/export";

/// Entries a page.
const PAGE: usize = 50;
/// The most entries one export holds.
pub const EXPORT_MAX: i64 = 100_000;

/// What the screen says about reading in a client.
pub const CLIENT_WORDS: &str =
    "Reading a post in a client is not recorded here; cairn doesn't see it.";

/// What a member may do here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct May {
    /// Edit, delete, clear and export.
    manage: bool,
}

/// The signed-in member and what they may do with the log; else the sign-in
/// redirect, or the bare `404`. Both permissions are read from the instance
/// role alone.
async fn admitted(pool: &PgPool, headers: &HeaderMap) -> Result<(Session, May), Response> {
    let s = signed_in(pool, headers).await?;
    let grants = async {
        let mut conn = pool.acquire().await?;
        roles::instance_grants(&mut conn, &s.did).await
    };
    let g = grants.await.map_err(|e| failed(e.into()))?;
    let has = |p| g.is_some_and(|g| g.has(p));
    let manage = has(Permission::OpeningsManage);
    if manage || has(Permission::OpeningsView) {
        Ok((s, May { manage }))
    } else {
        Err(StatusCode::NOT_FOUND.into_response())
    }
}

/// [`admitted`], refused without `openings.manage`.
async fn managing(pool: &PgPool, headers: &HeaderMap) -> Result<Session, Response> {
    let (s, may) = admitted(pool, headers).await?;
    if may.manage {
        Ok(s)
    } else {
        Err(refused(
            StatusCode::FORBIDDEN,
            "Changing or exporting the openings log needs the openings.manage permission.",
        ))
    }
}

/// [`managing`] for a form post: its CSRF token checked too.
async fn changing(
    st: &UiState,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<(Session, Fields), Response> {
    let s = managing(&st.pool, headers).await?;
    if let Some(r) = csrf_refusal(&s, headers, csrf_field(body).as_deref()) {
        return Err(r);
    }
    Ok((s, Fields::parse(body)))
}

fn refused(status: StatusCode, why: &str) -> Response {
    no_store(page(status, "refused", why))
}

/// A query, read after [`admitted`] so that a malformed one tells nobody else
/// that the route exists.
fn query<T>(q: Result<Query<T>, QueryRejection>) -> Result<T, Response> {
    q.map(|Query(q)| q)
        .map_err(|e| refused(StatusCode::BAD_REQUEST, &e.body_text()))
}

/// The screen's query.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct OpeningsForm {
    /// A member's DID, or empty for all.
    pub member: String,
    /// Only the entries whose member filed a report that opened the post, when
    /// not empty.
    pub filed: String,
    /// The `list` entries too, when not empty.
    pub lists: String,
    /// From this day (UTC), or empty.
    pub from: String,
    /// Through this day (UTC), or empty.
    pub to: String,
    /// The entry the page starts after ([`cursor`]), or empty.
    pub before: String,
    /// An export's format: `csv` or `json`.
    pub format: String,
}

impl OpeningsForm {
    /// The filters as query pairs (the cursor left out).
    fn pairs(&self) -> [(&'static str, &str); 5] {
        [
            ("member", self.member.trim()),
            ("filed", on(&self.filed)),
            ("lists", on(&self.lists)),
            ("from", self.from.trim()),
            ("to", self.to.trim()),
        ]
    }

    /// The filter, or what is wrong with a date.
    fn filter(&self) -> Result<Filter, String> {
        let member = self.member.trim();
        Ok(Filter {
            member: (!member.is_empty()).then(|| member.to_owned()),
            filed: !self.filed.is_empty(),
            lists: !self.lists.is_empty(),
            from: day(&self.from)?.and_then(midnight),
            until: day(&self.to)?
                .and_then(|d| d.checked_add_days(Days::new(1)))
                .and_then(midnight),
        })
    }
}

fn on(v: &str) -> &'static str {
    if v.is_empty() { "" } else { "on" }
}

fn chip(key: &str, v: &str) -> Option<(&'static str, String)> {
    Some(match key {
        "member" => ("Member", v.to_owned()),
        "filed" => ("Filed a report that opened it", String::new()),
        "from" => ("From", v.to_owned()),
        "to" => ("Through", v.to_owned()),
        _ => return None,
    })
}

/// A `YYYY-MM-DD` day; none when empty.
fn day(v: &str) -> Result<Option<NaiveDate>, String> {
    let v = v.trim();
    if v.is_empty() {
        return Ok(None);
    }
    NaiveDate::parse_from_str(v, "%Y-%m-%d")
        .ok()
        .filter(|d| stored_year(d.year()))
        .map(Some)
        .ok_or_else(|| format!("{v:?} is not a date. Write it as 2026-01-31."))
}

/// Whether the database holds times of year `y`.
fn stored_year(y: i32) -> bool {
    (1..=9999).contains(&y)
}

fn midnight(d: NaiveDate) -> Option<DateTime<Utc>> {
    d.and_hms_opt(0, 0, 0).map(|t| t.and_utc())
}

/// An entry's place in the order, for the next page's link.
fn cursor(e: &Entry) -> String {
    format!("{}.{}", e.opened_at.timestamp_micros(), e.id)
}

/// The place [`cursor`] wrote; none for anything else (the first page).
fn after(v: &str) -> Option<(DateTime<Utc>, i64)> {
    let (at, id) = v.trim().split_once('.')?;
    let at = DateTime::from_timestamp_micros(at.parse().ok()?)?;
    Some((
        Some(at).filter(|t| stored_year(t.year()))?,
        id.parse().ok()?,
    ))
}

/// A time as the screen shows it.
fn shown(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M:%S").to_string()
}

/// A time as the edit form's field holds it (`datetime-local`).
fn field(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%S").to_string()
}

/// How a post was opened, in the screen's words.
#[must_use]
pub fn how_words(how: &str) -> &'static str {
    match How::parse(how) {
        Some(How::Case) => "Case, report or subject page",
        Some(How::List) => "List",
        Some(How::Image) => "Image or video",
        None => "",
    }
}

/// One entry as the table shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// Its id.
    pub id: i64,
    /// When, in UTC.
    pub at: String,
    /// The member's DID (shown by its handle).
    pub member: String,
    /// The post's screen.
    pub href: String,
    /// The post's address.
    pub uri: String,
    /// "Kryphocron post" or "Umbrae post".
    pub kind: &'static str,
    /// The post's author's DID.
    pub author: String,
    /// The report: its number, its event's when cairn no longer holds the
    /// report, or empty.
    pub report: String,
    /// The report's screen, when it is on the labeler the session works on.
    pub report_href: String,
    /// The member filed a report that opened the post.
    pub filed: bool,
    /// How ([`how_words`]).
    pub how: &'static str,
    /// The note.
    pub note: String,
    /// When it was edited, in UTC, or empty.
    pub edited: String,
    /// Its own page, for a member who may change it; else empty.
    pub edit: String,
}

/// `e` as a line for a session that may read the reports of labelers `own`.
fn line(e: &Entry, own: &[i64], manage: bool) -> Line {
    Line {
        id: e.id,
        at: shown(e.opened_at),
        member: e.member_did.clone(),
        href: nav::subject_href(&e.uri),
        uri: e.uri.clone(),
        kind: if is_umbrae_uri(&e.uri) {
            "Umbrae post"
        } else {
            "Kryphocron post"
        },
        author: super::preview::author_of(&e.uri),
        report: match (e.report_id, e.event_id) {
            (Some(id), _) => format!("#{id}"),
            (None, Some(ev)) => format!("event {ev}"),
            (None, None) => String::new(),
        },
        report_href: e
            .report_id
            .filter(|_| e.report_labeler.is_some_and(|l| own.contains(&l)))
            .map(|id| format!("/ui/reports/{id}"))
            .unwrap_or_default(),
        filed: e.own_report,
        how: how_words(&e.how),
        note: e.note.clone(),
        edited: e.edited_at.map(shown).unwrap_or_default(),
        edit: if manage {
            format!("{OPENINGS_PATH}/{}", e.id)
        } else {
            String::new()
        },
    }
}

/// The labeler rows whose reports the session opens: its own and its Umbrae
/// layer's.
async fn own_labelers(conn: &mut PgConnection, s: &Session) -> Result<Vec<i64>, sqlx::Error> {
    sqlx::query_scalar(&format!(
        "SELECT l.id FROM labeler l WHERE {}",
        super::layer::own_rows_sql("l.id", "$1")
    ))
    .bind(s.labeler_id)
    .fetch_all(conn)
    .await
}

/// One choice of a select.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    /// Its value.
    pub value: String,
    /// Its words.
    pub words: String,
    /// It is the current one.
    pub selected: bool,
}

/// The screen.
#[derive(Template)]
#[template(path = "openings.html")]
pub struct OpeningsTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The filters.
    pub form: &'a OpeningsForm,
    /// The member select.
    pub members: Vec<Choice>,
    /// The filters in use.
    pub active: Vec<ActiveFilter>,
    /// The screen without them.
    pub clear_all: String,
    /// Two or more people are on the moderation team.
    pub recording: bool,
    /// The page's entries.
    pub lines: Vec<Line>,
    /// The list entries that match while lists are left out.
    pub left_out: i64,
    /// The screen with them.
    pub with_lists: String,
    /// The older page's link, or empty.
    pub next: String,
    /// The first page.
    pub first: bool,
    /// The member may edit, delete, clear and export.
    pub manage: bool,
    /// How many entries an export of this filter holds.
    pub export: i64,
    /// They are too many for one export.
    pub too_many: bool,
}

/// `GET /ui/openings`.
pub async fn screen(
    State(st): State<UiState>,
    headers: HeaderMap,
    q: Result<Query<OpeningsForm>, QueryRejection>,
) -> Response {
    let (s, may) = match admitted(&st.pool, &headers).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let f = match query(q) {
        Ok(f) => f,
        Err(r) => return r,
    };
    let filter = match f.filter() {
        Ok(x) => x,
        Err(why) => return refused(StatusCode::BAD_REQUEST, &why),
    };
    match listed(&st, &s, may, &f, &filter).await {
        Ok(r) => r,
        Err(e) => failed(e),
    }
}

async fn listed(
    st: &UiState,
    s: &Session,
    may: May,
    f: &OpeningsForm,
    filter: &Filter,
) -> Result<Response, Error> {
    let status = StatusView::gather(&st.pool, &st.status).await?;
    let mut conn = st.pool.acquire().await?;
    let from = after(&f.before);
    let limit = i64::try_from(PAGE + 1).unwrap_or(i64::MAX);
    let mut entries = openings::read(&mut conn, filter, from, limit).await?;
    let more = entries.len() > PAGE;
    entries.truncate(PAGE);
    let (others, lists) = openings::count(&mut conn, filter).await?;
    let own = own_labelers(&mut conn, s).await?;
    let mut members = openings::members(&mut conn).await?;
    let member = f.member.trim();
    if !member.is_empty() && !members.iter().any(|m| m == member) {
        members.push(member.to_owned());
    }
    let recording = openings::is_on(&mut conn).await?;
    drop(conn);
    let pairs = f.pairs();
    let with = |k: &'static str, v: &str| {
        let mut p: Vec<(&str, &str)> = pairs.iter().filter(|(x, _)| *x != k).copied().collect();
        p.push((k, v));
        href(OPENINGS_PATH, &p)
    };
    let export = if filter.lists { others + lists } else { others };
    Ok(no_store(render(
        StatusCode::OK,
        &OpeningsTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            form: f,
            members: members
                .into_iter()
                .map(|m| Choice {
                    selected: m == member,
                    words: m.clone(),
                    value: m,
                })
                .collect(),
            active: active_filters(OPENINGS_PATH, &pairs, chip),
            clear_all: clear_all(OPENINGS_PATH, &pairs, chip),
            recording,
            next: entries
                .last()
                .filter(|_| more)
                .map(|e| with("before", &cursor(e)))
                .unwrap_or_default(),
            lines: entries.iter().map(|e| line(e, &own, may.manage)).collect(),
            left_out: if filter.lists { 0 } else { lists },
            with_lists: with("lists", "on"),
            first: from.is_none(),
            manage: may.manage,
            export,
            too_many: export > EXPORT_MAX,
        },
    )))
}

/// The edit form's fields, as typed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntryForm {
    /// When, in UTC.
    pub at: String,
    /// The member's DID.
    pub member: String,
    /// The post's address.
    pub post: String,
    /// The report's number, or empty.
    pub report: String,
    /// `case`, `list` or `image`.
    pub how: String,
    /// The member filed a report that opened the post.
    pub filed: bool,
    /// The note.
    pub note: String,
}

impl EntryForm {
    fn of(e: &Entry) -> Self {
        Self {
            at: field(e.opened_at),
            member: e.member_did.clone(),
            post: e.uri.clone(),
            report: e.report_id.map(|i| i.to_string()).unwrap_or_default(),
            how: e.how.clone(),
            filed: e.own_report,
            note: e.note.clone(),
        }
    }

    fn typed(f: &Fields) -> Self {
        let v = |k| f.get(k).trim().to_owned();
        Self {
            at: v("at"),
            member: v("member"),
            post: v("post"),
            report: v("report"),
            how: v("how"),
            filed: !f.get("filed").is_empty(),
            note: v("note"),
        }
    }
}

/// The page of one entry.
#[derive(Template)]
#[template(path = "opening.html")]
pub struct OpeningTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The entry's id.
    pub id: i64,
    /// The form.
    pub form: &'a EntryForm,
    /// The how select.
    pub hows: Vec<Choice>,
    /// The event of a report cairn no longer holds, or empty.
    pub gone_report: String,
    /// What is wrong with a value, or empty.
    pub error: &'a str,
}

const NO_ENTRY: &str = "No such entry. It may have been deleted.";

async fn entry_page(
    st: &UiState,
    s: &Session,
    e: &Entry,
    form: &EntryForm,
    error: &str,
) -> Response {
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return failed(e.into()),
    };
    let code = if error.is_empty() {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    no_store(render(
        code,
        &OpeningTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            id: e.id,
            form,
            hows: How::ALL
                .into_iter()
                .map(|h| Choice {
                    value: h.as_str().to_owned(),
                    words: how_words(h.as_str()).to_owned(),
                    selected: h.as_str() == form.how,
                })
                .collect(),
            gone_report: match (e.report_id, e.event_id) {
                (None, Some(ev)) => ev.to_string(),
                (Some(_), _) | (None, None) => String::new(),
            },
            error,
        },
    ))
}

/// The entry a path names.
async fn load(pool: &PgPool, id: &str) -> Result<Entry, Response> {
    let Ok(id) = id.parse::<i64>() else {
        return Err(refused(StatusCode::NOT_FOUND, NO_ENTRY));
    };
    let got = async {
        let mut conn = pool.acquire().await?;
        openings::get(&mut conn, id).await
    };
    match got.await {
        Ok(Some(e)) => Ok(e),
        Ok(None) => Err(refused(StatusCode::NOT_FOUND, NO_ENTRY)),
        Err(e) => Err(failed(e.into())),
    }
}

/// `GET /ui/openings/{id}`: one entry, to edit or delete.
pub async fn entry(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let s = match managing(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    match load(&st.pool, &id).await {
        Ok(e) => entry_page(&st, &s, &e, &EntryForm::of(&e), "").await,
        Err(r) => r,
    }
}

/// The typed form as an edit of `e`, or what is wrong with it.
async fn edit_of(
    st: &UiState,
    e: &Entry,
    f: &EntryForm,
) -> Result<Result<Edit, String>, sqlx::Error> {
    // The field holds whole seconds: a time left as it was keeps its own.
    let opened_at = if f.at == field(e.opened_at) {
        e.opened_at
    } else {
        let parsed = ["%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M"]
            .iter()
            .find_map(|p| NaiveDateTime::parse_from_str(&f.at.replacen(' ', "T", 1), p).ok());
        let Some(t) = parsed.filter(|t| stored_year(t.year())) else {
            return Ok(Err(format!(
                "{:?} is not a time. Write it as 2026-01-31T14:05:00, in UTC.",
                f.at
            )));
        };
        t.and_utc()
    };
    let mut conn = st.pool.acquire().await?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *conn)
        .await?;
    if opened_at > now {
        return Ok(Err("The time is in the future.".to_owned()));
    }
    if !is_valid_did(&f.member) {
        return Ok(Err(format!("{:?} is not a member's DID.", f.member)));
    }
    let uri = match Subject::parse_live(&f.post, None) {
        Ok(x) if is_guarded(&x.to_param()) => x.to_param(),
        Ok(_) | Err(_) => {
            return Ok(Err(format!(
                "{:?} is not the address of a kryphocron or Umbrae post.",
                f.post
            )));
        }
    };
    let event_id = if f.report == EntryForm::of(e).report {
        e.event_id
    } else if f.report.is_empty() {
        None
    } else {
        let number = f.report.trim_start_matches('#').parse::<i64>().ok();
        let event: Option<i64> = match number {
            Some(n) => {
                sqlx::query_scalar("SELECT event_id FROM report WHERE id = $1")
                    .bind(n)
                    .fetch_optional(&mut *conn)
                    .await?
            }
            None => None,
        };
        let Some(event) = event else {
            return Ok(Err(format!("{:?} is not a report's number.", f.report)));
        };
        Some(event)
    };
    let Some(how) = How::parse(&f.how) else {
        return Ok(Err("Choose how the post was opened.".to_owned()));
    };
    if f.note.contains('\0') {
        return Ok(Err(
            "The note holds a character cairn cannot store.".to_owned()
        ));
    }
    Ok(Ok(Edit {
        opened_at,
        member_did: f.member.clone(),
        uri,
        event_id,
        how,
        own_report: f.filed,
        note: f.note.clone(),
    }))
}

/// `POST /ui/openings/{id}/edit` (CSRF).
pub async fn edit(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let (s, f) = match changing(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let e = match load(&st.pool, &id).await {
        Ok(e) => e,
        Err(r) => return r,
    };
    let form = EntryForm::typed(&f);
    let new = match edit_of(&st, &e, &form).await {
        Ok(Ok(x)) => x,
        Ok(Err(why)) => return entry_page(&st, &s, &e, &form, &why).await,
        Err(e) => return failed(e.into()),
    };
    let done = async {
        let mut conn = st.pool.acquire().await?;
        openings::edit(&mut conn, e.id, &new).await
    };
    match done.await {
        Ok(true) => no_store(see_other(&nav::with_outcome(
            &format!("{OPENINGS_PATH}/{}", e.id),
            "saved",
        ))),
        Ok(false) => refused(StatusCode::NOT_FOUND, NO_ENTRY),
        Err(e) => failed(e.into()),
    }
}

/// `POST /ui/openings/{id}/delete` (CSRF).
pub async fn delete(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = changing(&st, &headers, &body).await {
        return r;
    }
    let e = match load(&st.pool, &id).await {
        Ok(e) => e,
        Err(r) => return r,
    };
    let done = async {
        let mut conn = st.pool.acquire().await?;
        openings::delete(&mut conn, e.id).await
    };
    match done.await {
        Ok(true) => no_store(see_other(&nav::with_outcome(OPENINGS_PATH, "deleted"))),
        Ok(false) => refused(StatusCode::NOT_FOUND, NO_ENTRY),
        Err(e) => failed(e.into()),
    }
}

/// The confirm step's query.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ClearForm {
    /// Clear the entries from before this day (UTC); empty for every one.
    pub before: String,
}

/// The confirm step.
#[derive(Template)]
#[template(path = "openings_clear.html")]
pub struct ClearTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The day, or empty.
    pub before: &'a str,
    /// The entries it deletes.
    pub count: i64,
    /// The newest id among them.
    pub newest: i64,
}

/// `GET /ui/openings/clear`: the count a clear would delete, to confirm.
pub async fn confirm_clear(
    State(st): State<UiState>,
    headers: HeaderMap,
    q: Result<Query<ClearForm>, QueryRejection>,
) -> Response {
    let s = match managing(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let q = match query(q) {
        Ok(q) => q,
        Err(r) => return r,
    };
    let before = match day(&q.before) {
        Ok(d) => d.and_then(midnight),
        Err(why) => return refused(StatusCode::BAD_REQUEST, &why),
    };
    let got = async {
        let mut conn = st.pool.acquire().await?;
        let (count, newest) = openings::to_clear(&mut conn, before).await?;
        drop(conn);
        let status = StatusView::gather(&st.pool, &st.status).await?;
        Ok::<_, sqlx::Error>((count, newest, status))
    };
    match got.await {
        Ok((count, newest, status)) => no_store(render(
            StatusCode::OK,
            &ClearTemplate {
                status: &status,
                did: &s.did,
                role: s.role.as_str(),
                csrf: &s.csrf,
                before: q.before.trim(),
                count,
                newest,
            },
        )),
        Err(e) => failed(e.into()),
    }
}

/// `POST /ui/openings/clear` (CSRF): delete what the confirm step counted.
pub async fn clear(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (_, f) = match changing(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let before = match day(f.get("before")) {
        Ok(d) => d.and_then(midnight),
        Err(why) => return refused(StatusCode::BAD_REQUEST, &why),
    };
    // Without the confirm step's id, nothing says what was agreed to.
    let Ok(newest) = f.get("newest").trim().parse::<i64>() else {
        return refused(
            StatusCode::BAD_REQUEST,
            "Clear the log from its confirm step.",
        );
    };
    let done = async {
        let mut conn = st.pool.acquire().await?;
        openings::clear(&mut conn, before, newest).await
    };
    match done.await {
        Ok(count) => {
            tracing::info!(event = "openings_cleared", count);
            no_store(see_other(&nav::with_outcome(OPENINGS_PATH, "deleted")))
        }
        Err(e) => failed(e.into()),
    }
}

/// The export's fields, in order.
const COLUMNS: [&str; 10] = [
    "id",
    "opened_at",
    "member",
    "post",
    "report",
    "event",
    "filed_a_report_that_opened_it",
    "how",
    "note",
    "edited_at",
];

/// `v` as a CSV cell. A leading `=`, `+`, `-`, `@`, tab or CR gets a `'`
/// before it, so that a spreadsheet does not run it.
fn cell(v: &str) -> String {
    let guard = if v.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        "'"
    } else {
        ""
    };
    format!("\"{guard}{}\"", v.replace('"', "\"\""))
}

fn stamp(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn csv(entries: &[Entry]) -> String {
    let opt = |v: Option<i64>| v.map(|i| i.to_string()).unwrap_or_default();
    let mut out = COLUMNS.join(",");
    out.push_str("\r\n");
    for e in entries {
        let cells = [
            e.id.to_string(),
            stamp(e.opened_at),
            e.member_did.clone(),
            e.uri.clone(),
            opt(e.report_id),
            opt(e.event_id),
            if e.own_report { "yes" } else { "no" }.to_owned(),
            e.how.clone(),
            e.note.clone(),
            e.edited_at.map(stamp).unwrap_or_default(),
        ];
        out.push_str(&cells.map(|c| cell(&c)).join(","));
        out.push_str("\r\n");
    }
    out
}

fn json(entries: &[Entry]) -> String {
    let rows: Vec<serde_json::Value> = entries
        .iter()
        .map(|e| {
            serde_json::json!({
                "id": e.id,
                "opened_at": stamp(e.opened_at),
                "member": e.member_did,
                "post": e.uri,
                "report": e.report_id,
                "event": e.event_id,
                "filed_a_report_that_opened_it": e.own_report,
                "how": e.how,
                "note": e.note,
                "edited_at": e.edited_at.map(stamp),
            })
        })
        .collect();
    serde_json::Value::Array(rows).to_string()
}

/// `GET /ui/openings/export?format=csv|json` with the screen's filters: a
/// file of the entries that match, newest first, at most [`EXPORT_MAX`].
pub async fn export(
    State(st): State<UiState>,
    headers: HeaderMap,
    q: Result<Query<OpeningsForm>, QueryRejection>,
) -> Response {
    if let Err(r) = managing(&st.pool, &headers).await {
        return r;
    }
    let f = match query(q) {
        Ok(f) => f,
        Err(r) => return r,
    };
    let filter = match f.filter() {
        Ok(x) => x,
        Err(why) => return refused(StatusCode::BAD_REQUEST, &why),
    };
    let got = async {
        let mut conn = st.pool.acquire().await?;
        openings::read(&mut conn, &filter, None, EXPORT_MAX + 1).await
    };
    let entries = match got.await {
        Ok(x) => x,
        Err(e) => return failed(e.into()),
    };
    if i64::try_from(entries.len()).unwrap_or(i64::MAX) > EXPORT_MAX {
        return refused(
            StatusCode::BAD_REQUEST,
            "More than 100000 entries match. Choose narrower dates and export again.",
        );
    }
    let (body, kind, name) = match f.format.as_str() {
        "csv" => (
            csv(&entries),
            "text/csv; charset=utf-8",
            "attachment; filename=\"openings-log.csv\"",
        ),
        "json" => (
            json(&entries),
            "application/json",
            "attachment; filename=\"openings-log.json\"",
        ),
        _ => return refused(StatusCode::BAD_REQUEST, "Export as csv or json."),
    };
    let mut r = body.into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    h.insert(header::CONTENT_DISPOSITION, HeaderValue::from_static(name));
    no_store(r)
}
