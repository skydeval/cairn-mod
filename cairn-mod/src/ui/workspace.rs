//! The workspace (batch panel).
//!
//! **The list.** Per team member on the server (`ui_workspace_item`, the
//! stock UI keeps it in the browser): subjects (DIDs and at-URIs) the member
//! adds from the queue, Activity and subject screens, with `added_at` a
//! database clock read; remove one, or clear the list. The batch id
//! (`ui_workspace.batch_id`) is generated as the stock UI's, `<epoch
//! ms>-<uuid v4>` with the epoch from a database clock read; it is editable,
//! and regenerated on Clear and on demand. No cap on the list's size;
//! the screen pages it at [`PAGE`]. Import and Export move a list in and out
//! ([`import_post`], [`export`]).
//!
//! **`no-action`.** While any subject of the whole list, or its account, is
//! tagged `no-action` ([`crate::model::no_action`]), a batch runs only
//! comments and escalations: every other type, Scheduled and Email included,
//! is refused before anything of its chunk is sent. The screen lists the
//! tagged subjects, with one button that takes them off the list. A Tag
//! batch that adds the tag is checked at its start alone, as it tags its own
//! subjects as it goes.
//!
//! **The action form** offers those of the stock UI's event types the
//! member's role may send. A submit posts
//! the selected subjects one chunk at a time ([`chunk_size`]: 25 for a
//! takedown or reversal, 50 otherwise): each chunk is its
//! own request, sized so its worst-case server time ([`chunk_bound_secs`]) stays
//! under the 200 s proxy timeout with [`BUDGET_MARGIN_SECS`] to spare
//! (it posts to [`SUBMIT_PATH`], one of [`super::LONG_READ_ROUTES`]), and the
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
//! required when the instance lists policies. Strike fields follow the
//! action panel's; for Scheduled they come from the severity level's own
//! `strikeCount` and `expiryInDays` (one action per chunk), with
//! `strikeExpiresAt` measured from the execution time. Scheduled can also
//! close the accounts' own open reports when it is made (`closing`). A takedown or
//! reversal sent as events also runs the action panel's strike-threshold
//! follow-ups: its chunk is grouped by DID, each
//! group's events in order, then one account follow-up per group
//! (`run_enforcing`); the chunk is cut so its worst case, follow-ups
//! included, fits the budget ([`enforce_chunk_len`]). Scheduled needs every
//! selected subject to be an account.
//!
//! **Email**, moderator+ only, for
//! account subjects only: the form's Email button posts to [`EMAIL_PATH`],
//! under `/ui/email/` (one of [`super::LONG_READ_ROUTES`]), one chunk of at
//! most [`EMAIL_CHUNK`] per post, its emails sent at once (the send path's
//! slots queue them), the next chunk carried as above. Each is
//! its own service-layer `modEventEmail` with only `subjectLine`, `content`
//! and `comment` (no strike fields, `policies` or `reportAction`), under
//! [`EMAIL_WARNING`]. Per recipient, every `{{handle}}` is replaced,
//! case-insensitively, with that account's handle, taken as `getRepos` takes
//! it ([`recipient_handle`]: the stored identity, else an identity
//! resolution that writes no row), then the markdown is rendered. Empty
//! content refuses the submit ([`NO_CONTENT`]); an account whose content
//! needs a handle it has none for is refused ([`NO_HANDLE`]); a record
//! subject is refused ([`EMAIL_REPO_ONLY`]). Each row says delivered, not
//! delivered, not attempted (`busy`, with **Send again**: that account alone,
//! posted the same way) or refused. A chunk's handle lookups run at once
//! beside nothing else, so they add at most one resolution's bound (about 5
//! s) to the whole-request bound (about 146 s): about 151 s, under the
//! 200 s proxy timeout.

#![deny(clippy::wildcard_enum_match_arm)]

mod transfer;

pub use transfer::{
    COLUMNS as EXPORT_COLUMNS, EXPORT_NAME, EXPORT_PATH, IMPORT_PATH, Imported, MAX_IMPORT,
    MAX_IMPORT_BYTES, export, import_post,
};

use askama::Template;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, TimeDelta, Utc};
use futures_util::StreamExt;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::actions::{CASCADE_ACKNOWLEDGES, CASCADE_CLOSES, Fields, build};
use super::compose::{EMAIL_WARNING, may_email};
use super::email::fill_handle_and_render;
use super::session::Session;
use super::status::StatusView;
use super::strikes::Follow;
use super::subject::parse_subject;
use super::subject_cards::{Card, Chip, Column, Fact, Laid, Row};
use super::{
    UiState, csrf_field, csrf_refusal, no_store, page, render, screens::is_swap, see_other,
    signed_in,
};
use crate::auth::roles::{Grants, Permission};
use crate::communication::send::{NotDelivered, Outcome as SendOutcome};
use crate::error::{Error, XrpcError};
use crate::model::events::{EMAIL_REPO_ONLY, Event, EventType, mod_tool};
use crate::model::no_action;
use crate::model::reports::action::ReportActionSpec;
use crate::model::scheduled::schedule::Request;
use crate::model::scheduled::{RawAction, Scheduling, TAKEDOWN_TYPE, TakedownAction};
use crate::model::strikes::Hours;
use crate::model::subject::{Subject, SubjectKind};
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
/// Submit one email chunk (CSRF), under `/ui/email/`.
pub const EMAIL_PATH: &str = "/ui/email/workspace";
/// Accounts per email chunk, sent at once (the stock UI's 25).
pub const EMAIL_CHUNK: usize = 25;
/// Empty content refuses the whole submit (the stock UI's words).
pub const NO_CONTENT: &str = "Email content is required for email events";
/// An account with no handle for a `{{handle}}` (the stock UI's words).
pub const NO_HANDLE: &str =
    "Email content has template placeholder but no handle account data found";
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

/// How many subjects one chunk of `action` (`mode` for a takedown) holds:
/// small for the enforcing types, whose calls each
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

/// The permission an event of the form's type `action` needs, as
/// `emitEvent` checks it (a `!` system label, or a feed generator's
/// takedown, needs more; that is each event's own check).
fn permission_of(action: &str) -> Permission {
    match action {
        "modEventLabel" => Permission::LabelsApply,
        "modEventMute" | "modEventUnmute" => Permission::Mutes,
        "modEventTakedown" | "modEventReverseTakedown" => Permission::Takedowns,
        _ => Permission::CasesTriage,
    }
}

/// The [`TYPES`] a member with `role` may send: the form offers no other.
fn types_for(role: Grants) -> impl Iterator<Item = (&'static str, &'static str)> {
    TYPES
        .into_iter()
        .filter(move |(v, _)| role.has(permission_of(v)))
}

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
    let mut rows = page_of(pool, member, offset, PAGE + 1).await?;
    let more = rows.len() as i64 > PAGE;
    rows.truncate(usize::try_from(PAGE).unwrap_or(usize::MAX));
    Ok((rows, more))
}

/// At most `limit` of `member`'s list from `offset`, oldest first.
async fn page_of(
    pool: &PgPool,
    member: &str,
    offset: i64,
    limit: i64,
) -> Result<Vec<(String, DateTime<Utc>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT subject, added_at FROM ui_workspace_item WHERE member_did = $1
         ORDER BY added_at, subject OFFSET $2 LIMIT $3",
    )
    .bind(member)
    .bind(offset)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// The subjects of `s`'s whole list, and of `also`, that are tagged
/// `no-action` or whose account is, in the list's order.
///
/// # Errors
///
/// A database error.
async fn no_action_subjects(
    pool: &PgPool,
    s: &Session,
    also: &[String],
) -> Result<Vec<String>, sqlx::Error> {
    let mut all: Vec<String> = sqlx::query_scalar(
        "SELECT subject FROM ui_workspace_item WHERE member_did = $1 ORDER BY added_at, subject",
    )
    .bind(&s.did)
    .fetch_all(pool)
    .await?;
    let listed: std::collections::HashSet<&String> = all.iter().collect();
    let extra: Vec<String> = also
        .iter()
        .filter(|a| !listed.contains(a))
        .cloned()
        .collect();
    all.extend(extra);
    let parsed: Vec<(String, Subject)> = all
        .into_iter()
        .filter_map(|a| parse_subject(&a).map(|p| (a, p)))
        .collect();
    let subjects: Vec<&Subject> = parsed.iter().map(|(_, p)| p).collect();
    let rows: Vec<i64> = std::iter::once(s.labeler_id).chain(s.umbrae).collect();
    let marked = no_action::marked(pool, &rows, &subjects).await?;
    Ok(parsed
        .into_iter()
        .zip(marked)
        .filter_map(|((a, _), m)| m.then_some(a))
        .collect())
}

/// The tagged subjects a refusal or the screen names; the rest are counted.
const TAGGED_SHOWN: usize = 20;

/// The refusal of a batch that [`no_action_subjects`] stop.
fn no_action_refusal(tagged: &[String], continued: bool) -> String {
    let named = tagged
        .iter()
        .take(TAGGED_SHOWN)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    let more = match tagged.len().saturating_sub(TAGGED_SHOWN) {
        0 => String::new(),
        n => format!(" and {n} more"),
    };
    let sent = if continued {
        "Nothing more was sent."
    } else {
        "Nothing was sent."
    };
    format!(
        "{sent} The workspace holds subjects tagged no-action, or whose account \
         is: {named}{more}. Remove them and check the rest of the list, then try again."
    )
}

/// Whether the form's action is a Tag event that adds `no-action`.
fn adds_no_action(f: &Fields) -> bool {
    f.get("action") == "modEventTag" && f.get("add").split(',').any(|t| t.trim() == no_action::TAG)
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
    /// It reads as a subject (shown as a card; else a plain line).
    pub parsed: bool,
}

/// The Board's columns.
pub const COLUMNS: [&str; 2] = ["Accounts", "Records"];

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
    /// The items (each one's Remove form, and those that are not cards).
    pub items: Vec<Item>,
    /// The layout stylesheet, or empty.
    pub css: &'static str,
    /// The shape's name ([`super::activity::Shape::as_str`]).
    pub shape: &'static str,
    /// The items as subject cards, in the list's order.
    pub cards: Vec<Card>,
    /// The Board's columns (empty for another shape).
    pub columns: Vec<Column>,
    /// No Add to workspace on the cards (they are in it).
    pub add: &'static str,
    /// The section the cards are in.
    pub target: &'static str,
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
    /// The member may take enforcing actions.
    pub enforce: bool,
    /// The member may schedule a takedown, on a labeler that is not an Umbrae
    /// labeler (it schedules none).
    pub schedule: bool,
    /// The words of the `acknowledgeAccountSubjects` box.
    pub cascade: &'a str,
    /// Every listed subject is an account (Scheduled is offered).
    pub all_accounts: bool,
    /// The member may send email (moderator+), on a labeler that is not an
    /// Umbrae labeler.
    pub email: bool,
    /// [`EMAIL_WARNING`].
    pub email_warning: &'a str,
    /// The first `TAGGED_SHOWN` subjects of the whole list tagged
    /// `no-action`, each with its screen's link.
    pub tagged: Vec<(String, String)>,
    /// All of them, for the button that takes them off the list.
    pub tagged_all: Vec<String>,
    /// What an import just did.
    pub imported: Option<Imported>,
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
    /// [`EMAIL_PATH`].
    pub email: &'static str,
    /// [`IMPORT_PATH`].
    pub import: &'static str,
    /// [`EXPORT_PATH`].
    pub export: &'static str,
}

const PATHS: Paths = Paths {
    add: ADD_PATH,
    remove: REMOVE_PATH,
    clear: CLEAR_PATH,
    batch: BATCH_PATH,
    submit: SUBMIT_PATH,
    email: EMAIL_PATH,
    import: IMPORT_PATH,
    export: EXPORT_PATH,
};

/// Labeler `labeler_id`'s instance setting `key` (instance
/// scope is the labeler), as names or keys.
async fn instance_names(
    pool: &PgPool,
    labeler_id: i64,
    key: &str,
    by_name: bool,
) -> Result<Vec<String>, Error> {
    let v: Option<Value> = sqlx::query_scalar(
        "SELECT value FROM setting WHERE scope = 'instance' AND key = $1 AND labeler_id = $2",
    )
    .bind(key)
    .bind(labeler_id)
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
    show(&st, &headers, &s, page_no, None).await
}

/// The screen at page `page_no`, with what an import just did.
async fn show(
    st: &UiState,
    headers: &HeaderMap,
    s: &Session,
    page_no: i64,
    imported: Option<Imported>,
) -> Response {
    let r = async {
        let status = StatusView::gather(&st.pool, &st.status).await?;
        let batch = batch_id(&st.pool, &s.did).await?;
        let (rows, more) = items(&st.pool, &s.did, page_no.saturating_mul(PAGE)).await?;
        let tagged_all = no_action_subjects(&st.pool, s, &[]).await?;
        let now = crate::xrpc::compat::db_now(&st.pool).await?;
        let mut list = Vec::new();
        let mut lines = Vec::new();
        for (n, (subject, added)) in rows.into_iter().enumerate() {
            let parsed = parse_subject(&subject);
            let account = parsed.as_ref().is_some_and(is_account);
            let mut scheduled = String::new();
            if account
                && let Some(r) =
                    crate::model::scheduled::pending_for(&st.pool, s.labeler_id, &subject).await?
            {
                // Only the time and distance are shown, never the email.
                let c = super::scheduled::card(
                    &st.pool,
                    &r,
                    now,
                    crate::auth::privacy::Privacy::of(Some(s.role)),
                );
                scheduled = format!("scheduled takedown {} ({})", c.when, c.distance);
            }
            let link = super::screens::href("/ui/subject", &[("subject", &subject)]);
            if let Some(p) = &parsed {
                let mut row = card_row(n + 1, p, &link, now, added, account, &scheduled);
                if tagged_all.contains(&subject) {
                    row.chips
                        .insert(0, Chip::new("state amber", "Tagged no-action"));
                }
                lines.push(row);
            }
            list.push(Item {
                link,
                subject,
                added: time(added),
                account,
                scheduled,
                parsed: parsed.is_some(),
            });
        }
        // The same cards and layouts as the Reports and Queue screens.
        let laid = Laid::of(&st.pool, s, lines, &COLUMNS, headers).await?;
        let all_accounts = !list.is_empty() && list.iter().all(|i| i.account);
        let policies = instance_names(
            &st.pool,
            s.labeler_id,
            crate::model::settings::POLICY_LIST,
            true,
        )
        .await?;
        let severities = instance_names(
            &st.pool,
            s.labeler_id,
            crate::model::settings::SEVERITY_LEVELS,
            false,
        )
        .await?;
        let next = more.then(|| format!("{WORKSPACE_PATH}?page={}", page_no + 1));
        // An Umbrae labeler schedules nothing and sends no email; the server
        // refuses both, so neither is offered.
        let umbrae = crate::model::labeler::umbrae_gate::is_umbrae_id(&st.pool, s.labeler_id).await;
        Ok::<_, Error>(no_store(render(
            StatusCode::OK,
            &WorkspaceTemplate {
                status: &status,
                did: &s.did,
                role: s.role.as_str(),
                csrf: &s.csrf,
                batch: &batch,
                items: list,
                css: laid.shape.css(),
                shape: laid.shape.as_str(),
                cards: laid.cards,
                columns: laid.columns,
                add: "",
                target: "workspace-list",
                next,
                types: types_for(s.role)
                    .map(|(v, t)| Choice {
                        value: v.to_owned(),
                        text: t.to_owned(),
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
                enforce: s.role.has(Permission::Takedowns),
                schedule: s.role.has(Permission::Scheduled) && !umbrae,
                cascade: if umbrae {
                    CASCADE_ACKNOWLEDGES
                } else {
                    CASCADE_CLOSES
                },
                all_accounts,
                email: may_email(s.role) && !umbrae,
                email_warning: EMAIL_WARNING,
                tagged: tagged_all
                    .iter()
                    .take(TAGGED_SHOWN)
                    .map(|t| {
                        let link = super::screens::href("/ui/subject", &[("subject", t)]);
                        (t.clone(), link)
                    })
                    .collect(),
                tagged_all,
                imported,
                paths: PATHS,
            },
        )))
    }
    .await;
    r.unwrap_or_else(IntoResponse::into_response)
}

/// Listed item `n` (from 1, its Remove form `rm-<n>`) as a subject card's
/// row: its layer and kind as chips, when it was added and its pending
/// scheduled takedown as facts.
fn card_row(
    n: usize,
    subject: &Subject,
    link: &str,
    now: DateTime<Utc>,
    added: DateTime<Utc>,
    account: bool,
    scheduled: &str,
) -> Row {
    let what = super::case::what(subject);
    let mut chips = Vec::new();
    let layer = super::layer::mark(subject);
    if !layer.is_empty() {
        chips.push(Chip::new("layer", layer));
    }
    chips.push(Chip::new("kind", what));
    let age = super::reports::age(now, added);
    let mut facts = vec![Fact::new("age", "added", format!("{age} ago"))];
    if !scheduled.is_empty() {
        facts.push(Fact::new("scheduled", "", scheduled));
    }
    Row {
        id: n.to_string(),
        subject: subject.clone(),
        href: link.to_owned(),
        open: format!("Open {what}"),
        age,
        chips,
        facts,
        fields: String::new(),
        column: usize::from(!account),
        pick: true,
    }
}

/// A safe redirect target: a path under `/ui/`, else the workspace.
fn back_to(f: &Fields) -> String {
    super::nav::return_to_or(f.get("back"), WORKSPACE_PATH).to_owned()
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

/// The longest subject string a workspace item takes.
pub const MAX_ITEM_BYTES: usize = 1323;

/// Whether `s` is an account.
fn is_account(s: &Subject) -> bool {
    matches!(s.kind(), SubjectKind::Account)
}

/// `POST /ui/workspace/add` (CSRF).
pub async fn add_post(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    member_post!(st, headers, body, s);
    let f = Fields::parse(&body);
    let typed = f.get("subject").trim();
    let subject = match parse_subject(typed) {
        Some(s) => Some(s),
        // A handle: its account, resolved both ways.
        None if !typed.is_empty()
            && !typed.starts_with("at://")
            && !crate::model::subject::is_umbrae_uri(typed) =>
        {
            match st.flows.account(typed).await {
                Ok(a) => parse_subject(&a.did),
                Err(_) => None,
            }
        }
        None => None,
    };
    let Some(subject) = subject else {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Not a DID, a handle that resolves, or a record at-URI.",
        ));
    };
    // The item key holds the subject string; past this length it would not
    // fit the workspace's key beside the member's DID.
    let item = subject.to_param();
    if item.len() > MAX_ITEM_BYTES {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "this subject cannot be added to a workspace",
        ));
    }
    match add(&st.pool, &s.did, &item).await {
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
    /// An email not attempted (`busy`): Send again's fields, that account
    /// alone; else empty.
    pub resend: Vec<(String, String)>,
}

impl Outcome {
    fn new(subject: String, ok: bool, text: String) -> Self {
        Self {
            subject,
            ok,
            text,
            resend: Vec::new(),
        }
    }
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
/// (`strikeExpiryDays`).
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

/// The Scheduled action's strike fields from labeler `labeler`'s severity
/// levels and policies (one action per chunk), with the expiry from
/// `start`.
async fn scheduled_strikes(
    st: &UiState,
    labeler: i64,
    f: &Fields,
    action: &mut RawAction,
    start: DateTime<Utc>,
) -> Result<Result<(), &'static str>, Error> {
    let mut c = st.pool.acquire().await?;
    let list = crate::model::settings::policy_list(&mut c, labeler, &st.service_did).await?;
    let policy = f.text("policy");
    if !list.is_empty() && policy.is_none() {
        return Ok(Err("Pick a policy for the takedown."));
    }
    action.policies = policy.map(|p| vec![p]);
    if let Some(name) = f.text("severity") {
        let levels =
            crate::model::settings::severity_levels(&mut c, labeler, &st.service_did).await?;
        let Some(sev) = levels.get(&name).map(super::strikes::Severity::of) else {
            return Ok(Err("Unknown severity level."));
        };
        action.severity_level = Some(name);
        action.strike_count = sev.strike_count;
        if sev.strike_count.unwrap_or(0) != 0
            && let Some(days) = sev.expiry_days.filter(|d| *d > 0)
        {
            action.strike_expires_at =
                Some(time(crate::model::settings::strike_expiry(start, days)));
        }
    }
    Ok(Ok(()))
}

/// A batch: its id, the number of subjects selected, and the labeler its
/// events and schedules are written on (the session's).
#[derive(Debug, Clone, Copy)]
struct Batch<'a> {
    id: &'a str,
    size: usize,
    labeler: i64,
}

/// Run one chunk: `Ok(outcomes)`, or `Err` a fixed refusal for the whole
/// chunk.
async fn run_chunk(
    st: &UiState,
    svc: &dyn super::service::UiService,
    (role, member): (Grants, &str),
    f: &Fields,
    chunk: &[String],
    b: Batch<'_>,
) -> Result<Result<Vec<Outcome>, &'static str>, Error> {
    let (batch, size) = (b.id, b.size);
    let kind = f.get("action");
    if !TYPES.iter().any(|(v, _)| *v == kind) {
        return Ok(Err("Unknown action."));
    }
    let report_action = match closing(f) {
        Ok(a) => a,
        Err(m) => return Ok(Err(m)),
    };
    let mode = f.get("mode");
    if kind == "modEventTakedown" && mode == "scheduled" {
        if !role.has(Permission::Scheduled) {
            return Ok(Err("Only a moderator or admin can schedule a takedown."));
        }
        if chunk
            .iter()
            .any(|s| !parse_subject(s).is_some_and(|p| is_account(&p)))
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
            acknowledge_account_subjects: f.on("cascade").then_some(true),
            ..RawAction::default()
        };
        if let Err(m) = scheduled_strikes(st, b.labeler, f, &mut raw, start).await? {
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
        let closing = report_action.is_some();
        let req = Request {
            subjects: chunk.to_vec(),
            action,
            scheduling,
            report_action,
        };
        return Ok(Ok(match svc.schedule(b.labeler, member, req).await {
            Ok(out) => {
                let mut v = Vec::new();
                for s in &out.succeeded {
                    let text = if closing {
                        scheduled_text(&st.pool, b.labeler, s).await
                    } else {
                        "scheduled".to_owned()
                    };
                    v.push(Outcome::new(s.clone(), true, text));
                }
                v.extend(out.failed.iter().map(|x| Outcome {
                    resend: Vec::new(),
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
                    resend: Vec::new(),
                    subject: s.clone(),
                    ok: false,
                    text: refusal_text(&e),
                })
                .collect(),
        }));
    }
    if enforcing(f) {
        return Ok(Ok(
            run_enforcing(st, svc, (role, member), f, chunk, b).await?
        ));
    }
    // Every other type: one service-layer emit per subject, at most
    // `AT_ONCE` at a time, each with every check of its own.
    let outcomes = futures_util::stream::iter(chunk.iter().cloned())
        .map(|subject| async move {
            Ok::<_, Error>(
                emit_subject(st, svc, (role, member), f, subject, b)
                    .await?
                    .0,
            )
        })
        .buffered(AT_ONCE)
        .collect::<Vec<_>>()
        .await;
    Ok(Ok(outcomes.into_iter().collect::<Result<Vec<_>, _>>()?))
}

/// What a schedule of `did` that closes reports says: how many it closed. It
/// is made whether or not they can be counted.
async fn scheduled_text(pool: &PgPool, labeler_id: i64, did: &str) -> String {
    let count = async {
        let Some(row) = crate::model::scheduled::pending_for(pool, labeler_id, did).await? else {
            return Ok(None);
        };
        let mut c = pool.acquire().await?;
        let closed = crate::model::reports::scheduled::closed_by(&mut c, row.id).await?;
        Ok::<_, sqlx::Error>(Some(closed.len()))
    };
    match count.await {
        Ok(Some(1)) => "scheduled; 1 report closed".to_owned(),
        Ok(Some(n)) => format!("scheduled; {n} reports closed"),
        Ok(None) => "scheduled".to_owned(),
        Err(e) => {
            tracing::warn!(event = "scheduled_closures_uncounted", error = %e);
            "scheduled; its closed reports could not be counted".to_owned()
        }
    }
}

/// The reports a form closes with a scheduled takedown, when it is made
/// (`close`: empty or `none`, `all`, or `types` with `close_types`; and
/// `close_note` to their reporters): the accounts' own, never an appeal, as
/// `scheduleAction`'s `reportAction` does. Fields that would do nothing are
/// refused, on every action of the form.
fn closing(f: &Fields) -> Result<Option<ReportActionSpec>, &'static str> {
    let types = f.list("close_types");
    let note = f.text("close_note");
    let mut spec = ReportActionSpec::default();
    match f.get("close") {
        "" | "none" if types.is_empty() && note.is_none() => return Ok(None),
        "" | "none" => return Err("Pick which reports close, or clear the reasons and the note."),
        _ if f.get("action") != "modEventTakedown" || f.get("mode") != "scheduled" => {
            return Err("Only a scheduled takedown closes reports from here.");
        }
        "all" if types.is_empty() => spec.all = true,
        "all" => return Err("Every open report closes: clear the reasons, or pick by reason."),
        "types" if types.is_empty() => return Err("List the reasons whose reports close."),
        "types" if types.iter().any(|t| crate::model::reports::is_appeal(t)) => {
            return Err(
                "An appeal is answered on its own report: take its reason out of the list.",
            );
        }
        "types"
            if !types
                .iter()
                .all(|t| crate::model::report_closure::is_reason_id(t)) =>
        {
            return Err("Write each reason as its full ID, such as \
                 tools.ozone.report.defs#reasonMisleadingSpam.");
        }
        "types" => spec.types = types,
        _ => return Err("Pick which reports close."),
    }
    spec.note = note;
    Ok(Some(spec))
}

/// Whether the form's action is a takedown or a reversal sent as events
/// (not Scheduled): the types whose chunks run by DID with the strike
/// follow-ups ([`run_enforcing`]).
fn enforcing(f: &Fields) -> bool {
    match f.get("action") {
        "modEventReverseTakedown" => true,
        "modEventTakedown" => f.get("mode") != "scheduled",
        _ => false,
    }
}

/// Whether `subject` of an [`enforcing`] form may bring an account
/// follow-up: a record, with a severity picked on a
/// takedown (the strikes, the crossing and `needsTakedown` all need one).
fn may_follow_up(f: &Fields, subject: &str) -> bool {
    parse_subject(subject).is_some_and(|p| !is_account(&p))
        && (f.get("action") == "modEventReverseTakedown" || f.text("severity").is_some())
}

/// The chunk's subjects grouped by DID in first-appearance order, each with
/// its place in the chunk; a string that is no subject is its own group.
fn by_did(chunk: &[String]) -> Vec<(String, Vec<(usize, String)>)> {
    let mut groups: Vec<(String, Vec<(usize, String)>)> = Vec::new();
    for (i, s) in chunk.iter().enumerate() {
        let key = parse_subject(s).map_or_else(|| s.clone(), |p| p.did().to_owned());
        match groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, g)) => g.push((i, s.clone())),
            None => groups.push((key, vec![(i, s.clone())])),
        }
    }
    groups
}

/// The calls one DID's group of a takedown or reversal chunk makes at
/// most: one per subject and, when one of them may bring a strike
/// follow-up, the account's (a reversal and a takedown).
pub fn group_calls(subjects: usize, follows: bool) -> u64 {
    subjects as u64 + if follows { 2 } else { 0 }
}

/// The worst-case server time of a takedown or reversal chunk whose DID groups
/// make `calls` calls each, every call within [`call_bound_secs`]: at most
/// [`AT_ONCE`] groups run at a time and a new one starts as one ends, so
/// the group that ends last started once the others' calls, shared over
/// [`AT_ONCE`], were done.
pub fn grouped_bound_secs(calls: &[u64]) -> u64 {
    let sum: u64 = calls.iter().sum();
    let max = calls.iter().copied().max().unwrap_or(0);
    ((sum - max).div_ceil(AT_ONCE as u64) + max) * call_bound_secs("modEventTakedown", "")
}

/// The [`group_calls`] of `subjects`, by DID, with `follows` per subject.
fn calls_of(subjects: &[String], follows: &impl Fn(&str) -> bool) -> Vec<u64> {
    by_did(subjects)
        .iter()
        .map(|(_, g)| group_calls(g.len(), g.iter().any(|(_, s)| follows(s))))
        .collect()
}

/// How many of `selected` the next takedown or reversal chunk takes (not
/// Scheduled; `follows` says which subjects may bring a strike follow-up):
/// the longest
/// prefix of at most [`ENFORCE_CHUNK`] whose [`grouped_bound_secs`] stays
/// under the proxy timeout less [`BUDGET_MARGIN_SECS`],
/// and at least one.
pub fn enforce_chunk_len(selected: &[String], follows: impl Fn(&str) -> bool) -> usize {
    let limit = super::LONG_READ_TIMEOUT_SECS - BUDGET_MARGIN_SECS;
    let most = selected.len().min(ENFORCE_CHUNK);
    let mut n = most.min(1);
    while n < most && grouped_bound_secs(&calls_of(&selected[..=n], &follows)) <= limit {
        n += 1;
    }
    n
}

/// A refused subject's outcome, with no event.
fn not_sent(subject: String, text: &str) -> (Outcome, Option<(Event, Follow)>) {
    (Outcome::new(subject, false, text.to_owned()), None)
}

/// One subject's event (every type but Scheduled and email): built from the
/// form, its strike fields prepared as the action panel's,
/// emitted through the service layer with every check of its own. With the
/// written event and what the panel would do after it.
async fn emit_subject(
    st: &UiState,
    svc: &dyn super::service::UiService,
    (role, member): (Grants, &str),
    f: &Fields,
    subject: String,
    b: Batch<'_>,
) -> Result<(Outcome, Option<(Event, Follow)>), Error> {
    let (kind, mode) = (f.get("action"), f.get("mode"));
    let fields = f.clone().with("subject", &subject);
    let fields = if kind == "modEventTakedown" && mode != "suspension" {
        fields
            .with("duration", "")
            .with(super::actions::DURATION_CUSTOM, "")
    } else {
        fields
    };
    let (mut ev, blobs) = match build(&fields, member) {
        Ok(x) => x,
        Err(m) => return Ok(not_sent(subject, m)),
    };
    // The session's labeler, before the strike fields read its policies.
    ev.labeler_id = b.labeler;
    if ev.kind == EventType::Takedown && mode == "suspension" && ev.timed_hours().is_none() {
        return Ok(not_sent(subject, "A suspension needs a duration in hours."));
    }
    let follow = match super::strikes::prepare(st, &fields, &mut ev).await? {
        Ok(x) => x,
        Err(m) => return Ok(not_sent(subject, m)),
    };
    ev.mod_tool = tool(b.id, b.size, ev.mod_tool.as_deref());
    Ok(match svc.emit(role, ev.clone(), blobs).await {
        Ok(id) => (
            Outcome::new(subject, true, format!("event {id}")),
            Some((ev, follow)),
        ),
        Err(e) => not_sent(subject, &refusal_text(&e)),
    })
}

/// The line that leads an account follow-up's row.
pub const FOLLOW_UP_LEAD: &str = "Strike thresholds:";

/// An [`enforcing`] chunk: its
/// subjects grouped by DID, at most [`AT_ONCE`] groups at a time, each
/// group's events in order, so each one's strike fields read the strikes
/// the ones before it wrote. Then, once per group, the action panel's
/// account follow-up for what the group's records did together: a crossing
/// (the last one, or `needsTakedown`'s permanent takedown when any record
/// had it), or, for reversals, the tier drop from the active total before
/// the first to the total after the last. The follow-up's steps are listed
/// as the account's row after the group's last subject.
async fn run_enforcing(
    st: &UiState,
    svc: &dyn super::service::UiService,
    who: (Grants, &str),
    f: &Fields,
    chunk: &[String],
    b: Batch<'_>,
) -> Result<Vec<Outcome>, Error> {
    let emitter = super::strikes::UiEmitter { svc, role: who.0 };
    let emitter = &emitter;
    let groups = futures_util::stream::iter(by_did(chunk))
        .map(|(did, group)| async move {
            let mut rows: Vec<(usize, u8, Outcome)> = Vec::new();
            let last = group.last().map_or(0, |(i, _)| *i);
            let mut crossed: Option<(Event, Hours)> = None;
            let mut reduced: Option<(Event, i64, i64)> = None;
            for (i, subject) in group {
                let (o, sent) = emit_subject(st, svc, who, f, subject, b).await?;
                rows.push((i, 0, o));
                match sent {
                    Some((ev, Follow::Crossed(h))) => {
                        if !matches!(crossed, Some((_, Hours::Infinite)))
                            || matches!(h, Hours::Infinite)
                        {
                            crossed = Some((ev, h));
                        }
                    }
                    Some((ev, Follow::Reduced { before, removed })) => {
                        reduced = Some(match reduced {
                            Some((_, first, sum)) => (ev, first, sum + removed),
                            None => (ev, before, removed),
                        });
                    }
                    _ => {}
                }
            }
            let follow = match (crossed, reduced) {
                (Some((ev, h)), _) => Some((ev, Follow::Crossed(h))),
                (None, Some((ev, before, removed))) => {
                    Some((ev, Follow::Reduced { before, removed }))
                }
                (None, None) => None,
            };
            if let Some((ev, follow)) = follow {
                let steps = super::strikes::follow_up(st, emitter, &ev, follow).await?;
                if !steps.lines.is_empty() {
                    let text = format!("{FOLLOW_UP_LEAD} {}", steps.lines.join(" "));
                    rows.push((last, 1, Outcome::new(did, !steps.failed, text)));
                }
            }
            Ok::<_, Error>(rows)
        })
        .buffer_unordered(AT_ONCE)
        .collect::<Vec<_>>()
        .await;
    let mut rows: Vec<(usize, u8, Outcome)> = Vec::new();
    for g in groups {
        rows.extend(g?);
    }
    rows.sort_by_key(|(i, k, _)| (*i, *k));
    Ok(rows.into_iter().map(|(_, _, o)| o).collect())
}

/// Whether `content` holds a `{{handle}}`, matched case-insensitively (a
/// cairn choice, to match the case-insensitive replacement).
pub fn needs_handle(content: &str) -> bool {
    content.to_ascii_lowercase().contains("{{handle}}")
}

/// `did`'s handle where `getRepos` takes it: the stored
/// identity when cairn has one (its handle, which may be none), else an
/// identity resolution through the service layer. Writes no row.
///
/// # Errors
///
/// A database error.
pub async fn recipient_handle(st: &UiState, did: &str) -> Result<Option<String>, Error> {
    if let Some((handle, _)) = crate::xrpc::compat::stored_identity_any(&st.pool, did).await? {
        return Ok(handle.filter(|h| !h.is_empty()));
    }
    Ok(match &st.service {
        Some(svc) => svc.resolve_handle(did).await,
        None => None,
    })
}

/// The fields that post `subject` alone with the same email (Send again).
fn resend_fields(f: &Fields, size: usize, subject: &str) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = f
        .pairs()
        .iter()
        .filter(|(k, _)| k != "subject" && k != "total")
        .cloned()
        .collect();
    v.push(("total".to_owned(), size.to_string()));
    v.push(("subject".to_owned(), subject.to_owned()));
    v
}

/// Run one email chunk: every account's email at once, each
/// its own service-layer `modEventEmail`.
async fn run_email_chunk(
    st: &UiState,
    svc: &dyn super::service::UiService,
    (role, member): (Grants, &str),
    f: &Fields,
    chunk: &[String],
    b: Batch<'_>,
) -> Result<Vec<Outcome>, Error> {
    let subject_line = f.get("subject_line");
    let content = f.get("content");
    let comment = f.text("comment");
    let needs = needs_handle(content);
    let outcomes = futures_util::stream::iter(chunk.iter().cloned())
        .map(|subject| {
            let comment = comment.clone();
            async move {
                let Some(account) = parse_subject(&subject) else {
                    return Ok(Outcome::new(
                        subject,
                        false,
                        "Not a DID or a record at-URI.".to_owned(),
                    ));
                };
                if !is_account(&account) {
                    return Ok(Outcome::new(subject, false, EMAIL_REPO_ONLY.to_owned()));
                }
                let handle = if needs {
                    match recipient_handle(st, account.did()).await? {
                        Some(h) => h,
                        None => return Ok(Outcome::new(subject, false, NO_HANDLE.to_owned())),
                    }
                } else {
                    String::new()
                };
                let mut ev = Event::new(EventType::Email, account, member);
                ev.labeler_id = b.labeler;
                ev.email_subject_line = Some(subject_line.to_owned());
                ev.email_content = Some(fill_handle_and_render(content, &handle));
                ev.comment = comment;
                ev.mod_tool = tool(b.id, b.size, None);
                Ok::<_, Error>(match svc.emit_email(role, ev).await {
                    Ok((id, sent)) => match sent {
                        Some(SendOutcome::Delivered) => {
                            Outcome::new(subject, true, format!("delivered (event {id})"))
                        }
                        Some(SendOutcome::NotDelivered(NotDelivered::Busy)) => {
                            let mut o = Outcome::new(
                                subject.clone(),
                                false,
                                format!("not attempted: cairn was too busy to send (event {id})"),
                            );
                            o.resend = resend_fields(f, b.size, &subject);
                            o
                        }
                        _ => Outcome::new(subject, false, format!("not delivered (event {id})")),
                    },
                    Err(e) => {
                        Outcome::new(subject, false, format!("refused: {}", refusal_text(&e)))
                    }
                })
            }
        })
        .buffered(EMAIL_CHUNK)
        .collect::<Vec<_>>()
        .await;
    outcomes.into_iter().collect()
}

/// `POST /ui/workspace/run/submit` (CSRF): one chunk of the selected
/// `subject`s with the form's fields; `total` carries the batch size across
/// chunks.
pub async fn submit(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    submit_chunk(st, headers, body, false).await
}

/// `POST /ui/email/workspace` (CSRF): one email chunk of the selected
/// `subject`s, as [`submit`].
pub async fn email_submit(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    submit_chunk(st, headers, body, true).await
}

async fn submit_chunk(st: UiState, headers: HeaderMap, body: Bytes, email: bool) -> Response {
    member_post!(st, headers, body, s);
    let f = Fields::parse(&body);
    if email {
        if !may_email(s.role) {
            tracing::info!(event = "ui_email_refused", did = %s.did, role = s.role.as_str());
            return no_store(page(
                StatusCode::FORBIDDEN,
                "refused",
                "Only a moderator or admin can send email.",
            ));
        }
        if f.get("content").trim().is_empty() {
            return no_store(page(StatusCode::BAD_REQUEST, "refused", NO_CONTENT));
        }
    }
    let selected = f.all("subject");
    if selected.is_empty() {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Select subjects first.",
        ));
    }
    // Every event and schedule of the batch is the session labeler's, so
    // it must be a moderation labeler, as on the action panel.
    let kind: Option<String> = match sqlx::query_scalar("SELECT kind FROM labeler WHERE id = $1")
        .bind(s.labeler_id)
        .fetch_optional(&st.pool)
        .await
    {
        Ok(k) => k,
        Err(e) => return Error::from(e).into_response(),
    };
    if kind.as_deref() != Some("moderation") {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Select a moderation labeler to act on a subject.",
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
    // Before anything of this chunk is sent: a failed read sends nothing.
    let continued = size > selected.len();
    if (email || no_action::stops(f.get("action"))) && !(continued && adds_no_action(&f)) {
        match no_action_subjects(&st.pool, &s, &selected).await {
            Ok(tagged) if tagged.is_empty() => {}
            Ok(tagged) => {
                tracing::info!(event = "ui_workspace_no_action", by = %s.did, tagged = tagged.len());
                return no_store(page(
                    StatusCode::BAD_REQUEST,
                    "refused",
                    &no_action_refusal(&tagged, continued),
                ));
            }
            Err(e) => return Error::from(e).into_response(),
        }
    }
    let size_of = if email {
        EMAIL_CHUNK
    } else if enforcing(&f) {
        enforce_chunk_len(&selected, |s| may_follow_up(&f, s))
    } else {
        chunk_size(f.get("action"), f.get("mode"))
    };
    let (chunk, rest) = selected.split_at(selected.len().min(size_of));
    let r = async {
        let batch = batch_id(&st.pool, &s.did).await?;
        let b = Batch {
            id: &batch,
            size,
            labeler: s.labeler_id,
        };
        let who = (s.role, s.did.as_str());
        let outcomes = if email {
            run_email_chunk(&st, svc.as_ref(), who, &f, chunk, b).await?
        } else {
            match run_chunk(&st, svc.as_ref(), who, &f, chunk, b).await? {
                Ok(o) => o,
                Err(m) => return Ok(no_store(page(StatusCode::BAD_REQUEST, "refused", m))),
            }
        };
        tracing::info!(
            event = "ui_workspace_chunk",
            by = %s.did,
            action = if email { "modEventEmail" } else { f.get("action") },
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
            submit: if email { EMAIL_PATH } else { SUBMIT_PATH },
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
