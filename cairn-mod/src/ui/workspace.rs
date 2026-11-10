//! The workspace (batch panel) (,,; decisions
//! log  T5; L23; L66).
//!
//! **The list.** Per team member on the server (`ui_workspace_item`, the
//! stock UI keeps it in the browser): subjects (DIDs and at-URIs) the member
//! adds from the queue, Events and subject screens, with `added_at` a
//! database clock read; remove one, or clear the list. The batch id
//! (`ui_workspace.batch_id`) is generated as the stock UI's, `<epoch
//! ms>-<uuid v4>` with the epoch from a database clock read; it is editable,
//! and regenerated on Clear and on demand. No cap on the list's size (the
//! design sets none); the screen pages it at [`PAGE`].
//!
//! **The action form** offers the stock UI's event types. A submit posts
//! the selected subjects one chunk at a time ([`chunk_size`]: 25 for a
//! takedown or reversal, 50 otherwise): each chunk is its
//! own request (T5 moves the email batch to per-chunk posts; #91 moves every
//! type), sized so its worst-case server time ([`chunk_bound_secs`]) stays
//! under the 200 s proxy timeout with [`BUDGET_MARGIN_SECS`] to spare,
//! under [`SUBMIT_PATH`], one of [`super::LONG_READ_ROUTES`]), and the
//! answer carries the next chunk as an htmx form that posts itself on load,
//! or, without htmx, a Continue button. Within a chunk the server runs at
//! most [`AT_ONCE`] calls at a time. Each event is its own service-layer
//! `emitEvent` with every check of its own, or, for Scheduled, one
//! `scheduleAction` per chunk, each carrying `modTool {name:
//! "cairn-ui/workspace", meta: {batchId, batchSize}}` with `batchSize` the
//! number selected. A refused subject is listed with its reason; the rest
//! proceed. Labels go to each subject's labeler.
//!
//! **Takedown** offers Permanent, Suspension (a duration) and Scheduled (in
//! 1, 3, 5, 7, 14 or 30 days, "Randomize execution time by +8 hours" checked
//! by default): `executeAt` is one database clock read for the request plus
//! the chosen hours, or `executeAfter` that and `executeUntil` 8 hours
//! later; a scheduled takedown from this form is permanent. A policy is
//! required when the instance lists policies. Strike fields follow 
//!; for Scheduled they come from the severity level's own
//! `strikeCount` and `expiryInDays` (one action per chunk), with
//! `strikeExpiresAt` measured from the execution time. Scheduled needs every
//! selected subject to be an account. The comment carries L23's warning when
//! the member revealed private content of a listed subject.

use askama::Template;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, TimeDelta, Utc};
use futures_util::StreamExt;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::actions::{COMMENT_WARNING, Fields, build, has_private_view};
use super::status::StatusView;
use super::subject::parse_subject;
use super::{
    UiState, csrf_field, csrf_refusal, no_store, page, render, screens::is_swap, see_other,
    signed_in,
};
use crate::auth::roles::{Capability, Role, require};
use crate::error::{Error, XrpcError};
use crate::model::events::{EventType, mod_tool};
use crate::model::scheduled::schedule::Request;
use crate::model::scheduled::{RawAction, Scheduling, TAKEDOWN_TYPE, TakedownAction};
use crate::xrpc::compat::time;

/// The screen's path.
pub const WORKSPACE_PATH: &str = "/ui/workspace";
/// Add a subject (CSRF): `subject`, optional `back`.
pub const ADD_PATH: &str = "/ui/workspace/add";
/// Remove subjects (CSRF): `subject` repeated.
pub const REMOVE_PATH: &str = "/ui/workspace/remove";
/// Clear the list and regenerate the batch id (CSRF).
pub const CLEAR_PATH: &str = "/ui/workspace/clear";
/// Set (`batch`) or regenerate (empty) the batch id (CSRF).
pub const BATCH_PATH: &str = "/ui/workspace/batch";
/// Submit one chunk (CSRF), under a long-read route.
pub const SUBMIT_PATH: &str = "/ui/workspace/run/submit";
/// The workspace's `modTool.name`.
pub const TOOL: &str = "cairn-ui/workspace";
/// Subjects per chunk (the stock UI's) for every type but the enforcing
/// ones ([`chunk_size`]).
pub const CHUNK: usize = 50;
/// Subjects per chunk of a takedown or reversal.
pub const ENFORCE_CHUNK: usize = 25;
/// Calls of one chunk run at once.
pub const AT_ONCE: usize = 8;
/// The proxy timeout a chunk must stay under ([`super::LONG_READ_TIMEOUT_SECS`]),
/// less this margin.
pub const BUDGET_MARGIN_SECS: u64 = 50;

/// The worst-case server time of one call, in seconds:
/// a takedown or reversal resolves its PDS target (5 s) and reads its
/// capture within the request budget (10 s), then its transaction (2 s);
/// every other event reads an untracked subject within the budget, then its
/// transaction; a scheduled chunk is one call whose snapshots share one
/// budget, then one short transaction per DID.
pub fn call_bound_secs(action: &str, mode: &str) -> u64 {
    match (action, mode) {
        ("modEventTakedown", "scheduled") => 10 + 2 * CHUNK as u64 / 5,
        ("modEventTakedown" | "modEventReverseTakedown", _) => 5 + 10 + 2,
        _ => 10 + 2,
    }
}

/// How many subjects one chunk of `action` (`mode` for a takedown) holds
///: small for the enforcing types, whose calls each
/// carry a capture and a PDS resolution, the stock UI's 50 for the rest, and
/// 50 for a scheduled takedown (one `scheduleAction` per chunk).
pub fn chunk_size(action: &str, mode: &str) -> usize {
    match (action, mode) {
        ("modEventTakedown", "scheduled") => CHUNK,
        ("modEventTakedown" | "modEventReverseTakedown", _) => ENFORCE_CHUNK,
        _ => CHUNK,
    }
}

/// A full chunk's worst-case server time: its calls in rounds of
/// [`AT_ONCE`] (one call for a scheduled chunk).
pub fn chunk_bound_secs(action: &str, mode: &str) -> u64 {
    let rounds = if (action, mode) == ("modEventTakedown", "scheduled") {
        1
    } else {
        chunk_size(action, mode).div_ceil(AT_ONCE) as u64
    };
    rounds * call_bound_secs(action, mode)
}
/// Items per page of the list.
pub const PAGE: i64 = 100;
/// The scheduled choices, in days.
pub const SCHEDULE_DAYS: [i64; 6] = [1, 3, 5, 7, 14, 30];
/// The randomized window's length.
pub const RANDOM_WINDOW_HOURS: i64 = 8;
/// The event types the form offers (the stock UI's workspace types).
pub const TYPES: [(&str, &str); 10] = [
    ("modEventAcknowledge", "Acknowledge"),
    ("modEventEscalate", "Escalate"),
    ("modEventComment", "Comment"),
    ("modEventLabel", "Label"),
    ("modEventTag", "Tag"),
    ("modEventMute", "Mute"),
    ("modEventUnmute", "Unmute"),
    ("modEventTakedown", "Takedown"),
    ("modEventReverseTakedown", "Reverse takedown"),
    ("modEventResolveAppeal", "Resolve appeal"),
];

/// A new batch id: `<epoch ms of a database clock read>-<uuid v4>`.
///
/// # Errors
///
/// A database error.
pub async fn new_batch_id(pool: &PgPool) -> Result<String, sqlx::Error> {
    let now = crate::xrpc::compat::db_now(pool).await?;
    let mut b = proto_blue::crypto::random_bytes(16);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(&b);
    Ok(format!(
        "{}-{}-{}-{}-{}-{}",
        now.timestamp_millis(),
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

/// `member`'s batch id, created when absent.
///
/// # Errors
///
/// A database error.
pub async fn batch_id(pool: &PgPool, member: &str) -> Result<String, sqlx::Error> {
    if let Some(b) = sqlx::query_scalar("SELECT batch_id FROM ui_workspace WHERE member_did = $1")
        .bind(member)
        .fetch_optional(pool)
        .await?
    {
        return Ok(b);
    }
    let fresh = new_batch_id(pool).await?;
    sqlx::query(
        "INSERT INTO ui_workspace (member_did, batch_id) VALUES ($1, $2)
         ON CONFLICT (member_did) DO NOTHING",
    )
    .bind(member)
    .bind(&fresh)
    .execute(pool)
    .await?;
    sqlx::query_scalar("SELECT batch_id FROM ui_workspace WHERE member_did = $1")
        .bind(member)
        .fetch_one(pool)
        .await
}

/// Set `member`'s batch id.
///
/// # Errors
///
/// A database error.
pub async fn set_batch_id(pool: &PgPool, member: &str, id: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO ui_workspace (member_did, batch_id) VALUES ($1, $2)
         ON CONFLICT (member_did) DO UPDATE SET batch_id = EXCLUDED.batch_id",
    )
    .bind(member)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Add `subject` to `member`'s list (once), `added_at` the database clock.
///
/// # Errors
///
/// A database error.
pub async fn add(pool: &PgPool, member: &str, subject: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO ui_workspace_item (member_did, subject, added_at)
         VALUES ($1, $2, clock_timestamp()) ON CONFLICT (member_did, subject) DO NOTHING",
    )
    .bind(member)
    .bind(subject)
    .execute(pool)
    .await?;
    Ok(())
}

/// Remove `subjects` from `member`'s list.
///
/// # Errors
///
/// A database error.
pub async fn remove(pool: &PgPool, member: &str, subjects: &[String]) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM ui_workspace_item WHERE member_did = $1 AND subject = ANY($2)")
        .bind(member)
        .bind(subjects)
        .execute(pool)
        .await?;
    Ok(())
}

/// Clear `member`'s list and regenerate the batch id.
///
/// # Errors
///
/// A database error.
pub async fn clear(pool: &PgPool, member: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM ui_workspace_item WHERE member_did = $1")
        .bind(member)
        .execute(pool)
        .await?;
    let fresh = new_batch_id(pool).await?;
    set_batch_id(pool, member, &fresh).await
}

/// Whether `subject` is in `member`'s list.
///
/// # Errors
///
/// A database error.
pub async fn contains(pool: &PgPool, member: &str, subject: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM ui_workspace_item WHERE member_did = $1 AND subject = $2)",
    )
    .bind(member)
    .bind(subject)
    .fetch_one(pool)
    .await
}

/// One page of `member`'s list, oldest first: `(subject, added_at)`, and
/// whether more follow.
///
/// # Errors
///
/// A database error.
pub async fn items(
    pool: &PgPool,
    member: &str,
    offset: i64,
) -> Result<(Vec<(String, DateTime<Utc>)>, bool), sqlx::Error> {
    let mut rows: Vec<(String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT subject, added_at FROM ui_workspace_item WHERE member_did = $1
         ORDER BY added_at, subject OFFSET $2 LIMIT $3",
    )
    .bind(member)
    .bind(offset)
    .bind(PAGE + 1)
    .fetch_all(pool)
    .await?;
    let more = rows.len() as i64 > PAGE;
    rows.truncate(usize::try_from(PAGE).unwrap_or(usize::MAX));
    Ok((rows, more))
}

/// One listed subject.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Item {
    /// The DID or at-URI.
    pub subject: String,
    /// When added.
    pub added: String,
    /// An account.
    pub account: bool,
    /// Its pending scheduled takedown, or empty.
    pub scheduled: String,
    /// Its screen's link.
    pub link: String,
}

/// An option of a select.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    /// The value.
    pub value: String,
    /// The text.
    pub text: String,
}

/// The screen.
#[derive(Template)]
#[template(path = "workspace.html")]
pub struct WorkspaceTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The batch id.
    pub batch: &'a str,
    /// The items.
    pub items: Vec<Item>,
    /// The next page's link.
    pub next: Option<String>,
    /// The event types.
    pub types: Vec<Choice>,
    /// The scheduled choices.
    pub days: Vec<Choice>,
    /// The instance policies.
    pub policies: Vec<String>,
    /// The instance severity levels.
    pub severities: Vec<String>,
    /// [`COMMENT_WARNING`], or empty.
    pub comment_warning: &'a str,
    /// The member may take enforcing actions.
    pub enforce: bool,
    /// Every listed subject is an account (Scheduled is offered).
    pub all_accounts: bool,
    /// The paths.
    pub paths: Paths,
}

/// The forms' targets.
#[derive(Debug, Clone, Copy)]
pub struct Paths {
    /// [`ADD_PATH`].
    pub add: &'static str,
    /// [`REMOVE_PATH`].
    pub remove: &'static str,
    /// [`CLEAR_PATH`].
    pub clear: &'static str,
    /// [`BATCH_PATH`].
    pub batch: &'static str,
    /// [`SUBMIT_PATH`].
    pub submit: &'static str,
}

const PATHS: Paths = Paths {
    add: ADD_PATH,
    remove: REMOVE_PATH,
    clear: CLEAR_PATH,
    batch: BATCH_PATH,
    submit: SUBMIT_PATH,
};

async fn instance_names(pool: &PgPool, key: &str, by_name: bool) -> Result<Vec<String>, Error> {
    let v: Option<Value> =
        sqlx::query_scalar("SELECT value FROM setting WHERE scope = 'instance' AND key = $1")
            .bind(key)
            .fetch_optional(pool)
            .await?;
    let map = v.and_then(|v| v.as_object().cloned()).unwrap_or_default();
    Ok(if by_name {
        map.values()
            .filter_map(|v| v.get("name").and_then(Value::as_str))
            .map(str::to_owned)
            .collect()
    } else {
        map.keys().cloned().collect()
    })
}

/// `GET /ui/workspace` (`?page=<n>`).
pub async fn screen(
    State(st): State<UiState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let page_no: i64 = url::form_urlencoded::parse(q.as_deref().unwrap_or("").as_bytes())
        .find(|(k, _)| k == "page")
        .and_then(|(_, v)| v.parse().ok())
        .filter(|n: &i64| *n >= 0)
        .unwrap_or(0);
    let r = async {
        let status = StatusView::gather(&st.pool, &st.status).await?;
        let batch = batch_id(&st.pool, &s.did).await?;
        let (rows, more) = items(&st.pool, &s.did, page_no * PAGE).await?;
        let now = crate::xrpc::compat::db_now(&st.pool).await?;
        let mut list = Vec::new();
        let mut warn = false;
        let mut conn = st.pool.acquire().await?;
        for (subject, added) in rows {
            let parsed = parse_subject(&subject);
            let account = parsed.as_ref().is_some_and(|p| !p.is_record());
            let mut scheduled = String::new();
            if account
                && let Some(r) = crate::model::scheduled::pending_for(&st.pool, &subject).await?
            {
                let c = super::scheduled::card(&st.pool, &r, now, None);
                scheduled = format!("scheduled takedown {} ({})", c.when, c.distance);
            }
            if let Some(p) = &parsed
                && has_private_view(&mut conn, &s.did, p).await?
            {
                warn = true;
            }
            list.push(Item {
                link: super::screens::href("/ui/subject", &[("subject", &subject)]),
                subject,
                added: time(added),
                account,
                scheduled,
            });
        }
        let all_accounts = !list.is_empty() && list.iter().all(|i| i.account);
        let policies = instance_names(&st.pool, crate::model::settings::POLICY_LIST, true).await?;
        let severities =
            instance_names(&st.pool, crate::model::settings::SEVERITY_LEVELS, false).await?;
        let next = more.then(|| format!("{WORKSPACE_PATH}?page={}", page_no + 1));
        Ok::<_, Error>(no_store(render(
            StatusCode::OK,
            &WorkspaceTemplate {
                status: &status,
                did: &s.did,
                role: s.role.as_str(),
                csrf: &s.csrf,
                batch: &batch,
                items: list,
                next,
                types: TYPES
                    .iter()
                    .map(|(v, t)| Choice {
                        value: (*v).to_owned(),
                        text: (*t).to_owned(),
                    })
                    .collect(),
                days: SCHEDULE_DAYS
                    .iter()
                    .map(|d| Choice {
                        value: d.to_string(),
                        text: if *d == 1 {
                            "in 1 day".to_owned()
                        } else {
                            format!("in {d} days")
                        },
                    })
                    .collect(),
                policies,
                severities,
                comment_warning: if warn { COMMENT_WARNING } else { "" },
                enforce: require(Some(s.role), Capability::Enforce).is_ok(),
                all_accounts,
                paths: PATHS,
            },
        )))
    }
    .await;
    r.unwrap_or_else(IntoResponse::into_response)
}

/// A safe redirect target: a path under `/ui/`, else the workspace.
fn back_to(f: &Fields) -> String {
    let b = f.get("back");
    if b.starts_with("/ui/") && !b.starts_with("//") {
        b.to_owned()
    } else {
        WORKSPACE_PATH.to_owned()
    }
}

macro_rules! member_post {
    ($st:ident, $headers:ident, $body:ident, $s:ident) => {
        let $s = match signed_in(&$st.pool, &$headers).await {
            Ok(s) => s,
            Err(r) => return r,
        };
        if let Some(r) = csrf_refusal(&$s, &$headers, csrf_field(&$body).as_deref()) {
            return r;
        }
    };
}

/// `POST /ui/workspace/add` (CSRF).
pub async fn add_post(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    member_post!(st, headers, body, s);
    let f = Fields::parse(&body);
    let Some(subject) = parse_subject(f.get("subject").trim()) else {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Not a DID or a record at-URI.",
        ));
    };
    match add(&st.pool, &s.did, &subject.label_uri()).await {
        Ok(()) => no_store(see_other(&back_to(&f))),
        Err(e) => Error::from(e).into_response(),
    }
}

/// `POST /ui/workspace/remove` (CSRF).
pub async fn remove_post(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    member_post!(st, headers, body, s);
    let f = Fields::parse(&body);
    match remove(&st.pool, &s.did, &f.all("subject")).await {
        Ok(()) => no_store(see_other(WORKSPACE_PATH)),
        Err(e) => Error::from(e).into_response(),
    }
}

/// `POST /ui/workspace/clear` (CSRF).
pub async fn clear_post(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    member_post!(st, headers, body, s);
    match clear(&st.pool, &s.did).await {
        Ok(()) => no_store(see_other(WORKSPACE_PATH)),
        Err(e) => Error::from(e).into_response(),
    }
}

/// `POST /ui/workspace/batch` (CSRF): `batch` sets it; empty regenerates.
pub async fn batch_post(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    member_post!(st, headers, body, s);
    let f = Fields::parse(&body);
    let r = async {
        let id = match f.text("batch") {
            Some(b) => b,
            None => new_batch_id(&st.pool).await?,
        };
        if id.len() > 128 || id.contains('\0') {
            return Ok(no_store(page(
                StatusCode::BAD_REQUEST,
                "refused",
                "A batch id has at most 128 bytes and no U+0000.",
            )));
        }
        set_batch_id(&st.pool, &s.did, &id).await?;
        Ok::<_, sqlx::Error>(no_store(see_other(WORKSPACE_PATH)))
    }
    .await;
    r.unwrap_or_else(|e| Error::from(e).into_response())
}

/// One subject's outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// The subject.
    pub subject: String,
    /// Written.
    pub ok: bool,
    /// The event id, or the refusal.
    pub text: String,
}

/// A chunk's results.
#[derive(Template)]
#[template(path = "workspace_results.html")]
pub struct ResultsTemplate<'a> {
    /// The outcomes.
    pub outcomes: &'a [Outcome],
    /// How many succeeded.
    pub succeeded: usize,
    /// The next chunk's fields, when any remain.
    pub next: Vec<(String, String)>,
    /// How many remain.
    pub remaining: usize,
    /// The submit path.
    pub submit: &'static str,
    /// Rendered inside the workspace (an htmx swap).
    pub fragment: bool,
}

/// A chunk's results as a page of their own (a submit without htmx).
#[derive(Template)]
#[template(
    source = "{% extends \"base.html\" %}{% block title %}workspace{% endblock %}{% block content %}<h1>Workspace</h1>{{ inner|safe }}<p><a href=\"/ui/workspace\">Back to the workspace</a></p>{% endblock %}",
    ext = "html"
)]
pub struct ResultsPage<'a> {
    /// The results fragment.
    pub inner: ResultsTemplate<'a>,
}

/// A refusal's line.
fn refusal_text(e: &XrpcError) -> String {
    let b = e.body();
    format!(
        "{}: {}",
        b.error,
        b.message.as_deref().unwrap_or(b.error.as_ref())
    )
}

/// The workspace `modTool` for `batch` of `size`, with `extra` meta merged
/// ( `strikeExpiryDays`).
fn tool(batch: &str, size: usize, extra: Option<&[u8]>) -> Option<Vec<u8>> {
    let mut meta = json!({"batchId": batch, "batchSize": size});
    if let Some(m) = extra
        .and_then(mod_tool::decode)
        .and_then(|v| v.get("meta").and_then(Value::as_object).cloned())
    {
        for (k, v) in m {
            meta[k] = v;
        }
    }
    mod_tool::parse(&json!({"name": TOOL, "meta": meta}))
        .ok()
        .map(mod_tool::ModTool::into_bytes)
}

/// The Scheduled action's strike fields from the severity level (
///, one action per chunk), with the expiry from `start`.
async fn scheduled_strikes(
    st: &UiState,
    f: &Fields,
    action: &mut RawAction,
    start: DateTime<Utc>,
) -> Result<Result<(), &'static str>, Error> {
    let mut c = st.pool.acquire().await?;
    let list = crate::model::settings::policy_list(&mut c, &st.service_did).await?;
    let policy = f.text("policy");
    if !list.is_empty() && policy.is_none() {
        return Ok(Err("Pick a policy for the takedown."));
    }
    action.policies = policy.map(|p| vec![p]);
    if let Some(name) = f.text("severity") {
        let levels = crate::model::settings::severity_levels(&mut c, &st.service_did).await?;
        let Some(sev) = levels.get(&name).map(super::strikes::Severity::of) else {
            return Ok(Err("Unknown severity level."));
        };
        action.severity_level = Some(name);
        action.strike_count = sev.strike_count;
        if sev.strike_count.unwrap_or(0) != 0
            && let Some(days) = sev.expiry_days.filter(|d| *d > 0)
        {
            action.strike_expires_at = Some(time(start + TimeDelta::days(days)));
        }
    }
    Ok(Ok(()))
}

/// A batch: its id and the number of subjects selected.
#[derive(Debug, Clone, Copy)]
struct Batch<'a> {
    id: &'a str,
    size: usize,
}

/// Run one chunk: `Ok(outcomes)`, or `Err` a fixed refusal for the whole
/// chunk.
async fn run_chunk(
    st: &UiState,
    svc: &dyn super::service::UiService,
    (role, member): (Role, &str),
    f: &Fields,
    chunk: &[String],
    b: Batch<'_>,
) -> Result<Result<Vec<Outcome>, &'static str>, Error> {
    let (batch, size) = (b.id, b.size);
    let kind = f.get("action");
    if !TYPES.iter().any(|(v, _)| *v == kind) {
        return Ok(Err("Unknown action."));
    }
    let mode = f.get("mode");
    if kind == "modEventTakedown" && mode == "scheduled" {
        if require(Some(role), Capability::Enforce).is_err() {
            return Ok(Err("Only a moderator or admin can schedule a takedown."));
        }
        if chunk
            .iter()
            .any(|s| parse_subject(s).is_none_or(|p| p.is_record()))
        {
            return Ok(Err(
                "Scheduled is offered only when every selected subject is an account.",
            ));
        }
        let days: i64 = f.get("days").parse().unwrap_or(0);
        if !SCHEDULE_DAYS.contains(&days) {
            return Ok(Err("Pick when the takedown runs."));
        }
        let base = crate::xrpc::compat::db_now(&st.pool).await?;
        let start = base + TimeDelta::hours(days * 24);
        let randomize = f.on("randomize");
        let mut raw = RawAction {
            kind: Some(TAKEDOWN_TYPE.to_owned()),
            comment: f.text("comment"),
            ..RawAction::default()
        };
        if let Err(m) = scheduled_strikes(st, f, &mut raw, start).await? {
            return Ok(Err(m));
        }
        let tool_json = mod_tool::decode(&tool(batch, size, None).unwrap_or_default());
        let action = match TakedownAction::parse(&raw, tool_json.as_ref()) {
            Ok(a) => a,
            Err(_) => return Ok(Err("The takedown's fields are not valid.")),
        };
        let scheduling = crate::model::scheduled::RawScheduling {
            execute_at: (!randomize).then(|| time(start)),
            execute_after: randomize.then(|| time(start)),
            execute_until: randomize.then(|| time(start + TimeDelta::hours(RANDOM_WINDOW_HOURS))),
        };
        let Ok(scheduling) = Scheduling::parse(&scheduling) else {
            return Ok(Err("Pick when the takedown runs."));
        };
        let req = Request {
            subjects: chunk.to_vec(),
            action,
            scheduling,
        };
        return Ok(Ok(match svc.schedule(member, req).await {
            Ok(out) => {
                let mut v: Vec<Outcome> = out
                    .succeeded
                    .iter()
                    .map(|s| Outcome {
                        subject: s.clone(),
                        ok: true,
                        text: "scheduled".to_owned(),
                    })
                    .collect();
                v.extend(out.failed.iter().map(|x| Outcome {
                    subject: x.subject.clone(),
                    ok: false,
                    text: match &x.error_code {
                        Some(c) => format!("{c}: {}", x.error),
                        None => x.error.clone(),
                    },
                }));
                v
            }
            Err(e) => chunk
                .iter()
                .map(|s| Outcome {
                    subject: s.clone(),
                    ok: false,
                    text: refusal_text(&e),
                })
                .collect(),
        }));
    }
    // Every other type: one service-layer emit per subject, at most
    // `AT_ONCE` at a time, each with every check of its own.
    let outcomes = futures_util::stream::iter(chunk.iter().cloned())
        .map(|subject| async move {
            let fields = f.clone().with("subject", &subject);
            let fields = if kind == "modEventTakedown" && mode != "suspension" {
                fields.with("duration", "")
            } else {
                fields
            };
            let (mut ev, blobs) = match build(&fields, member) {
                Ok(x) => x,
                Err(m) => {
                    return Ok(Outcome {
                        subject,
                        ok: false,
                        text: m.to_owned(),
                    });
                }
            };
            if ev.kind == EventType::Takedown && mode == "suspension" && ev.timed_hours().is_none()
            {
                return Ok(Outcome {
                    subject,
                    ok: false,
                    text: "A suspension needs a duration in hours.".to_owned(),
                });
            }
            match super::strikes::prepare(st, &fields, &mut ev).await? {
                Ok(_) => {}
                Err(m) => {
                    return Ok(Outcome {
                        subject,
                        ok: false,
                        text: m.to_owned(),
                    });
                }
            }
            ev.mod_tool = tool(batch, size, ev.mod_tool.as_deref());
            Ok::<_, Error>(match svc.emit(role, ev, blobs).await {
                Ok(id) => Outcome {
                    subject,
                    ok: true,
                    text: format!("event {id}"),
                },
                Err(e) => Outcome {
                    subject,
                    ok: false,
                    text: refusal_text(&e),
                },
            })
        })
        .buffered(AT_ONCE)
        .collect::<Vec<_>>()
        .await;
    Ok(Ok(outcomes.into_iter().collect::<Result<Vec<_>, _>>()?))
}

/// `POST /ui/workspace/run/submit` (CSRF): one chunk of the selected
/// `subject`s with the form's fields; `total` carries the batch size across
/// chunks.
pub async fn submit(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    member_post!(st, headers, body, s);
    let f = Fields::parse(&body);
    let selected = f.all("subject");
    if selected.is_empty() {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Select subjects first.",
        ));
    }
    let Some(svc) = st.service.clone() else {
        return no_store(page(
            StatusCode::SERVICE_UNAVAILABLE,
            "refused",
            "Events cannot be written here.",
        ));
    };
    let size = f
        .get("total")
        .parse::<usize>()
        .unwrap_or(selected.len())
        .max(selected.len());
    let size_of = chunk_size(f.get("action"), f.get("mode"));
    let (chunk, rest) = selected.split_at(selected.len().min(size_of));
    let r = async {
        let batch = batch_id(&st.pool, &s.did).await?;
        let b = Batch { id: &batch, size };
        let outcomes = match run_chunk(&st, svc.as_ref(), (s.role, &s.did), &f, chunk, b).await? {
            Ok(o) => o,
            Err(m) => return Ok(no_store(page(StatusCode::BAD_REQUEST, "refused", m))),
        };
        tracing::info!(
            event = "ui_workspace_chunk",
            by = %s.did,
            action = f.get("action"),
            subjects = chunk.len(),
            succeeded = outcomes.iter().filter(|o| o.ok).count(),
            remaining = rest.len()
        );
        let mut next: Vec<(String, String)> = Vec::new();
        if !rest.is_empty() {
            for (k, v) in f.pairs() {
                if k != "subject" && k != "total" {
                    next.push((k.clone(), v.clone()));
                }
            }
            next.push(("total".to_owned(), size.to_string()));
            for x in rest {
                next.push(("subject".to_owned(), x.clone()));
            }
        }
        let t = ResultsTemplate {
            succeeded: outcomes.iter().filter(|o| o.ok).count(),
            outcomes: &outcomes,
            next,
            remaining: rest.len(),
            submit: SUBMIT_PATH,
            fragment: is_swap(&headers),
        };
        Ok::<_, Error>(no_store(if t.fragment {
            render(StatusCode::OK, &t)
        } else {
            render(StatusCode::OK, &ResultsPage { inner: t })
        }))
    }
    .await;
    r.unwrap_or_else(IntoResponse::into_response)
}

#[cfg(test)]
mod tests;
