//! The email composer and the account screen's Communication section.
//!
//! **Where.** On an account's screen: "Email user" ([`Mode::Account`]:
//! subject line, content and internal comment only, as the stock
//! repository page's composer) and the action panel's Email form
//! ([`Mode::Panel`]: the same plus the policy and severity pickers,
//! the strike count from that subject's recommendation, as the stock action
//! panel). Moderator+ only; triage sees neither (the wire allows triage).
//! Every post is under `/ui/email/` ([`super::LONG_READ_ROUTES`]).
//!
//! **Flow.** Each step is its own request and answers a fragment that
//! replaces the composer's box:
//!
//! 1. `GET` [`COMPOSE_PATH`]: the composer, with the template picker
//!    (enabled templates, filtered by language and name, picked by id);
//!    picking one fills the subject (else [`DEFAULT_SUBJECT`]) and the
//!    content with `{{handle}}` replaced by the account's stored handle.
//!    `POST` to the same path puts the composer back with the values sent
//!    (Undo). Neither sends anything or writes a row.
//! 2. `POST` [`STAGE_PATH`]: the checks a send needs before its countdown
//!    (moderator+, CSRF, content present, the `###…###` placeholder guard,
//!    which must be confirmed), then the pending box: "Sending in 10 s —
//!    Undo". Nothing is sent or written by this step.
//! 3. The pending box's form posts [`SEND_PATH`] by itself when its 10 s
//!    have passed (`hx-trigger="load delay:10s"`); Undo swaps the box back
//!    to the composer first, which removes that form, and htmx issues no
//!    request for an element no longer on the page. So nothing reaches the
//!    send before the countdown ends. The send is an htmx-triggered
//!    request; the composer and the countdown need the vendored htmx, never
//!    inline script.
//! 4. [`SEND_PATH`]: the markdown rendered on the server (CommonMark, raw
//!    HTML dropped, [`super::email::render_markdown`]) and sent as one
//!    `modEventEmail` through the service layer; the result box says
//!    Delivered, Not delivered, or for `busy` Not attempted with **Send
//!    again**, which stages the same subject line and content as a new email
//!    with no strike fields, `policies` or `reportAction` (so the strikes
//!    count once) and goes through the countdown again. A Send again
//!    records a second email event, so the account is told twice that a
//!    message was sent ([`RESEND_NOTE`]).
//!
//! **Receive check** ([`can_receive`]): the account's stored DID document's
//! `#atproto_pds` endpoint host ends with an `[ui] email_pds_domains` entry
//! (the stock UI's suffix test; the server never reads the list). The
//! account composer is otherwise replaced by [`CANT_RECEIVE`] and **Send
//! anyway**; the panel form is not gated, as the stock panel, but shows the
//! sentence.
//!
//! **What cairn puts in an email.** Only a template's text, the
//! account's handle and, on the panel, the policy and severity picked; no
//! record text, decoded or not. [`EMAIL_WARNING`] is above the inputs,
//! always.

#![deny(clippy::wildcard_enum_match_arm)]

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use sqlx::PgPool;

use super::actions::Fields;
use super::email::{fill_placeholders, needs_confirmation, render_markdown};
use super::screens::{EmailLine, email_line, when};
use super::session::Session;
use super::strikes::{self, Severity};
use super::{UiState, csrf_field, csrf_refusal, no_store, page, signed_in};
use crate::auth::roles::{Grants, Permission};
use crate::clients::did;
use crate::communication::send::{NotDelivered, Outcome};
use crate::communication::templates::{self, Template as TemplateRow};
use crate::error::Error;
use crate::model::events::{Event, EventType, mod_tool};
use crate::model::subject::{Subject, SubjectKind};

#[cfg(test)]
mod tests;

/// The composer (GET: the picker and a fresh composer; POST: Undo).
pub const COMPOSE_PATH: &str = "/ui/email/compose";
/// The countdown's start.
pub const STAGE_PATH: &str = "/ui/email/stage";
/// The send, posted when the countdown ends.
pub const SEND_PATH: &str = "/ui/email/send";

/// The fixed warning above the inputs.
pub const EMAIL_WARNING: &str = "This email is sent to the account's email address through its \
     PDS, stored, and visible to every team member, triage included. Do not paste revealed \
     content from kryphocron posts.";
/// The receive check's sentence.
pub const CANT_RECEIVE: &str = "This account's PDS is not listed as accepting email from this \
     service; the account will only be told in its inbox that a message was sent.";
/// A picked template's subject when it has none (the stock UI's "Bluesky
/// Account Behavior", replaced).
pub const DEFAULT_SUBJECT: &str = "Account notice";
/// The countdown.
pub const SENDING: &str = "Sending in 10 s";
/// A delivered send.
pub const DELIVERED: &str = "Delivered";
/// A refused or failed send.
pub const NOT_DELIVERED: &str = "Not delivered: the account's PDS did not accept the email";
/// A `busy` send.
pub const NOT_ATTEMPTED: &str =
    "Not attempted: cairn was too busy to send. The email event was recorded with its strikes.";
/// Send again's note.
pub const RESEND_NOTE: &str = "Send again records a second email event (with no strikes), so the \
     account is told twice in its inbox that a message was sent.";
/// The guard's confirmation (the stock composer's `###…###` check).
pub const GUARD: &str = "The content still holds a ###…### placeholder. Tick the box to send it \
     as it is.";
/// The account screen's sentence when the latest email was not delivered.
pub const LAST_NOT_DELIVERED: &str = "The last email was not delivered. The account was told in \
     its inbox that a message was sent, but not what it said.";

/// Which composer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The account screen's "Email user".
    Account,
    /// The action panel's Email form, with the strike pickers.
    Panel,
    /// The automated strike email after a takedown: no strike
    /// fields (the takedown carries them), never gated (the form already
    /// passed the receive check).
    Auto,
}

impl Mode {
    /// The form value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::Panel => "panel",
            Self::Auto => "auto",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "panel" => Self::Panel,
            "auto" => Self::Auto,
            _ => Self::Account,
        }
    }
}

/// Whether the account's PDS endpoint passes `[ui] email_pds_domains`: its
/// host ends with an entry (the stock UI's suffix test). No endpoint, or
/// an empty list, fails.
pub fn can_receive(endpoint: Option<&url::Url>, domains: &[String]) -> bool {
    let Some(host) = endpoint.and_then(url::Url::host_str) else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    domains.iter().any(|d| host.ends_with(d.as_str()))
}

/// A template in the picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateOption {
    /// The id.
    pub id: i64,
    /// The name.
    pub name: String,
    /// The language, or empty.
    pub lang: String,
    /// The one picked.
    pub selected: bool,
}

/// A picker choice (policy or severity).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    /// The value.
    pub value: String,
    /// Picked.
    pub selected: bool,
}

/// The composer's values, carried through the countdown.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Draft {
    /// The account.
    pub did: String,
    /// The subject line.
    pub subject_line: String,
    /// The markdown content.
    pub content: String,
    /// The internal comment.
    pub comment: String,
    /// The policy (panel).
    pub policy: String,
    /// The severity (panel).
    pub severity: String,
    /// The `###…###` guard was confirmed.
    pub confirmed: bool,
    /// A Send again (no strike fields).
    pub resend: bool,
}

impl Draft {
    fn from_fields(f: &Fields) -> Self {
        Self {
            did: f.get("did").trim().to_owned(),
            subject_line: f.get("subject_line").to_owned(),
            content: f.get("content").to_owned(),
            comment: f.get("comment").to_owned(),
            policy: f.get("policy").to_owned(),
            severity: f.get("severity").to_owned(),
            confirmed: f.on("confirmed"),
            resend: f.on("resend"),
        }
    }
}

/// The composer box.
#[derive(Template)]
#[template(path = "email_composer.html")]
pub struct ComposerTemplate<'a> {
    /// Which composer.
    pub mode: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The values.
    pub draft: &'a Draft,
    /// The picker's options.
    pub templates: &'a [TemplateOption],
    /// The picker's language filter.
    pub lang: &'a str,
    /// The picker's name filter.
    pub name: &'a str,
    /// The languages of the enabled templates.
    pub langs: &'a [Choice],
    /// The account's PDS passes the receive check.
    pub receive: bool,
    /// Send anyway was chosen (or the panel, which is never gated).
    pub open: bool,
    /// The policies (panel).
    pub policies: &'a [Choice],
    /// The severities (panel).
    pub severities: &'a [Choice],
    /// The guard needs confirming.
    pub guard: bool,
    /// [`GUARD`].
    pub guard_text: &'a str,
    /// A refusal to show, or empty.
    pub error: &'a str,
    /// [`EMAIL_WARNING`].
    pub warning: &'a str,
    /// [`CANT_RECEIVE`].
    pub cant: &'a str,
}

/// The countdown box.
#[derive(Template)]
#[template(path = "email_pending.html")]
pub struct PendingTemplate<'a> {
    /// Which composer.
    pub mode: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The values.
    pub draft: &'a Draft,
    /// [`SENDING`].
    pub sending: &'a str,
}

/// The result box.
#[derive(Template)]
#[template(path = "email_result.html")]
pub struct ResultTemplate<'a> {
    /// Which composer.
    pub mode: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The values (Send again's).
    pub draft: &'a Draft,
    /// The event id.
    pub id: i64,
    /// The outcome's words.
    pub outcome: &'a str,
    /// Delivered.
    pub delivered: bool,
    /// `busy`: Send again is offered.
    pub busy: bool,
    /// [`RESEND_NOTE`].
    pub resend_note: &'a str,
}

/// The account screen's Communication section.
#[derive(Template)]
#[template(path = "communication_section.html")]
pub struct CommunicationTemplate<'a> {
    /// The account's email events, newest first.
    pub emails: &'a [(String, EmailLine)],
    /// [`LAST_NOT_DELIVERED`] when the latest one was not delivered, else
    /// empty.
    pub last: &'a str,
    /// The composer box, rendered, or empty (triage, a record).
    pub composer: &'a str,
}

/// The account screen's Communication section with the composer for `s`,
/// or empty for a record subject.
///
/// # Errors
///
/// A database error.
pub async fn section_for(st: &UiState, s: &Session, subject: &Subject) -> Result<String, Error> {
    if !matches!(subject.kind(), SubjectKind::Account) {
        return Ok(String::new());
    }
    let did = subject.did();
    let p = crate::xrpc::moderation::Params::from_pairs(vec![
        ("subject".to_owned(), did.to_owned()),
        ("types".to_owned(), "modEventEmail".to_owned()),
        ("limit".to_owned(), "25".to_owned()),
    ]);
    let (rows, _) = crate::xrpc::moderation::query_event_rows(&st.pool, s.labeler_id, &p).await?;
    let privacy = crate::auth::privacy::Privacy::of(Some(s.role));
    let emails: Vec<(String, EmailLine)> = rows
        .iter()
        .filter_map(|r| email_line(r, privacy).map(|l| (when(Some(r.created_at)), l)))
        .collect();
    let last = emails
        .first()
        .filter(|(_, l)| !l.logged_only && !l.delivered)
        .map_or("", |_| LAST_NOT_DELIVERED);
    // An Umbrae labeler sends no email (the server refuses it).
    let umbrae = crate::model::labeler::umbrae_gate::is_umbrae_id(&st.pool, s.labeler_id).await;
    let composer = if may_email(s.role) && !umbrae {
        let draft = Draft {
            did: did.to_owned(),
            ..Draft::default()
        };
        composer(st, s, Mode::Account, &draft, &Picker::default(), false, "").await?
    } else {
        String::new()
    };
    let html = CommunicationTemplate {
        emails: &emails,
        last,
        composer: &composer,
    }
    .render()
    .map_err(|_| crate::error::XrpcError::internal())?;
    Ok(html)
}

/// The action panel's Email form (an account, moderator+), rendered, or
/// empty.
///
/// # Errors
///
/// A database error.
pub async fn panel_for(st: &UiState, s: &Session, subject: &Subject) -> Result<String, Error> {
    if !matches!(subject.kind(), SubjectKind::Account)
        || !may_email(s.role)
        || crate::model::labeler::umbrae_gate::is_umbrae_id(&st.pool, s.labeler_id).await
    {
        return Ok(String::new());
    }
    let draft = Draft {
        did: subject.did().to_owned(),
        ..Draft::default()
    };
    composer(st, s, Mode::Panel, &draft, &Picker::default(), false, "").await
}

/// Moderator+: cairn's composer, as the stock UI's `canSendEmail`; `email`.
pub fn may_email(role: Grants) -> bool {
    role.has(Permission::Email)
}

/// The picker's query.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Picker {
    /// The account.
    pub did: String,
    /// Which composer.
    pub mode: String,
    /// The language filter.
    pub lang: String,
    /// The name filter.
    pub name: String,
    /// The picked template's id.
    pub template: String,
    /// Send anyway.
    pub anyway: String,
}

async fn stored_handle(pool: &PgPool, did: &str) -> Result<String, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, Option<String>>(
        "SELECT handle FROM stored_did_document WHERE did = $1",
    )
    .bind(did)
    .fetch_optional(pool)
    .await?
    .flatten()
    .unwrap_or_default())
}

/// The receive check on the stored DID document (no resolution).
async fn receives(st: &UiState, did: &str) -> Result<bool, sqlx::Error> {
    let doc = did::load_stored(&st.pool, did).await?;
    Ok(can_receive(
        doc.and_then(|d| d.pds_endpoint()).as_ref(),
        &st.panel.email_pds_domains,
    ))
}

async fn choices(
    st: &UiState,
    labeler_id: i64,
    draft: &Draft,
) -> Result<(Vec<Choice>, Vec<Choice>), sqlx::Error> {
    let mut c = st.pool.acquire().await?;
    let policies = policy_names(&mut c, labeler_id, &st.service_did)
        .await?
        .into_iter()
        .map(|p| Choice {
            selected: p == draft.policy,
            value: p,
        })
        .collect();
    let severities = crate::model::settings::severity_levels(&mut c, labeler_id, &st.service_did)
        .await?
        .keys()
        .map(|s| Choice {
            selected: *s == draft.severity,
            value: s.clone(),
        })
        .collect();
    Ok((policies, severities))
}

/// The instance policy names of labeler `labeler_id` (the takedown
/// picker's).
async fn policy_names(
    c: &mut sqlx::PgConnection,
    labeler_id: i64,
    service_did: &str,
) -> Result<Vec<String>, sqlx::Error> {
    Ok(
        crate::model::settings::policy_list(c, labeler_id, service_did)
            .await?
            .values()
            .filter_map(|v| v.get("name").and_then(serde_json::Value::as_str))
            .map(str::to_owned)
            .collect(),
    )
}

/// The composer box for `draft`, with the picker filtered by `pick` and,
/// when `pick.template` names an enabled template, the subject and content
/// filled from it.
pub(crate) async fn composer(
    st: &UiState,
    s: &Session,
    mode: Mode,
    draft: &Draft,
    pick: &Picker,
    guard: bool,
    error: &str,
) -> Result<String, Error> {
    let all: Vec<TemplateRow> = templates::list(&st.pool, s.labeler_id)
        .await?
        .into_iter()
        .filter(|t| !t.disabled)
        .collect();
    let mut lang_names: Vec<String> = all.iter().filter_map(|t| t.lang.clone()).collect();
    lang_names.sort();
    lang_names.dedup();
    let langs: Vec<Choice> = lang_names
        .into_iter()
        .map(|l| Choice {
            selected: l == pick.lang,
            value: l,
        })
        .collect();
    let picked = templates::parse_id(&pick.template).ok();
    let name = pick.name.trim().to_lowercase();
    let options: Vec<TemplateOption> = all
        .iter()
        .filter(|t| pick.lang.is_empty() || t.lang.as_deref() == Some(pick.lang.as_str()))
        .filter(|t| name.is_empty() || t.name.to_lowercase().contains(&name))
        .map(|t| TemplateOption {
            id: t.id,
            name: t.name.clone(),
            lang: t.lang.clone().unwrap_or_default(),
            selected: Some(t.id) == picked,
        })
        .collect();
    let mut draft = draft.clone();
    if let Some(t) = picked.and_then(|id| all.iter().find(|t| t.id == id)) {
        let handle = stored_handle(&st.pool, &draft.did).await?;
        draft.subject_line = t
            .subject
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_SUBJECT.to_owned());
        draft.content = if handle.is_empty() {
            t.content_markdown.clone()
        } else {
            fill_placeholders(&t.content_markdown, [("handle", handle.as_str())])
        };
    }
    let receive = receives(st, &draft.did).await?;
    let (policies, severities) = if mode == Mode::Panel {
        choices(st, s.labeler_id, &draft).await?
    } else {
        (Vec::new(), Vec::new())
    };
    let html = ComposerTemplate {
        mode: mode.as_str(),
        csrf: &s.csrf,
        draft: &draft,
        templates: &options,
        lang: &pick.lang,
        name: &pick.name,
        langs: &langs,
        receive,
        open: receive || mode != Mode::Account || !pick.anyway.is_empty(),
        policies: &policies,
        severities: &severities,
        guard,
        guard_text: GUARD,
        error,
        warning: EMAIL_WARNING,
        cant: CANT_RECEIVE,
    }
    .render()
    .map_err(|_| crate::error::XrpcError::internal())?;
    Ok(html)
}

fn fragment(html: String) -> Response {
    no_store((StatusCode::OK, axum::response::Html(html)).into_response())
}

fn refused(msg: &str) -> Response {
    no_store(page(StatusCode::FORBIDDEN, "refused", msg))
}

async fn moderator(st: &UiState, headers: &HeaderMap) -> Result<Session, Response> {
    let s = signed_in(&st.pool, headers).await?;
    if !may_email(s.role) {
        tracing::info!(event = "ui_email_refused", did = %s.did, role = s.role.as_str());
        return Err(refused("Only a moderator or admin can send email."));
    }
    Ok(s)
}

fn account(did: &str) -> Option<Subject> {
    Subject::account(did).ok()
}

/// `GET /ui/email/compose`: the composer box, filtered and filled by the
/// picker's query. Sends and writes nothing.
pub async fn compose(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<Picker>,
) -> Response {
    let s = match moderator(&st, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if account(&q.did).is_none() {
        return no_store(page(StatusCode::BAD_REQUEST, "refused", "Not a DID."));
    }
    let draft = Draft {
        did: q.did.clone(),
        ..Draft::default()
    };
    match composer(&st, &s, Mode::parse(&q.mode), &draft, &q, false, "").await {
        Ok(html) => fragment(html),
        Err(e) => e.into_response(),
    }
}

/// `POST /ui/email/compose` (Undo): the composer box with the values sent.
/// Sends and writes nothing.
pub async fn undo(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match moderator(&st, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let f = Fields::parse(&body);
    let draft = Draft::from_fields(&f);
    if account(&draft.did).is_none() {
        return no_store(page(StatusCode::BAD_REQUEST, "refused", "Not a DID."));
    }
    again(&st, &s, Mode::parse(f.get("mode")), &draft, false, "").await
}

/// The composer box again, with the values sent, the guard's box or a
/// refusal.
async fn again(
    st: &UiState,
    s: &Session,
    mode: Mode,
    draft: &Draft,
    guard: bool,
    error: &str,
) -> Response {
    let pick = Picker {
        anyway: "on".to_owned(),
        ..Picker::default()
    };
    match composer(st, s, mode, draft, &pick, guard, error).await {
        Ok(html) => fragment(html),
        Err(e) => e.into_response(),
    }
}

/// `POST /ui/email/stage`: the checks, then the countdown box. Sends and
/// writes nothing.
pub async fn stage(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match moderator(&st, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let f = Fields::parse(&body);
    let mode = Mode::parse(f.get("mode"));
    let mut draft = Draft::from_fields(&f);
    if draft.resend {
        // Send again: the same text, no strike fields.
        draft.policy.clear();
        draft.severity.clear();
    }
    if account(&draft.did).is_none() {
        return no_store(page(StatusCode::BAD_REQUEST, "refused", "Not a DID."));
    }
    if draft.content.trim().is_empty() {
        return again(&st, &s, mode, &draft, false, "Email content is required.").await;
    }
    if needs_confirmation(&draft.content) && !draft.confirmed {
        return again(&st, &s, mode, &draft, true, "").await;
    }
    let html = PendingTemplate {
        mode: mode.as_str(),
        csrf: &s.csrf,
        draft: &draft,
        sending: SENDING,
    }
    .render();
    match html {
        Ok(h) => fragment(h),
        Err(_) => crate::error::XrpcError::internal().into_response(),
    }
}

/// The panel's strike fields from the policy and severity picked (the
/// recommendation, as the takedown's): the strike count, its expiry
/// from the database clock and `modTool.meta.strikeExpiryDays`.
async fn panel_strikes(
    st: &UiState,
    draft: &Draft,
    ev: &mut Event,
) -> Result<Result<(), &'static str>, Error> {
    if !draft.policy.is_empty() {
        let mut c = st.pool.acquire().await?;
        let list = policy_names(&mut c, ev.labeler_id, &st.service_did).await?;
        if !list.contains(&draft.policy) {
            return Ok(Err("Unknown policy."));
        }
        ev.policies = vec![draft.policy.clone()];
    }
    if draft.severity.is_empty() {
        return Ok(Ok(()));
    }
    let mut c = st.pool.acquire().await?;
    let levels =
        crate::model::settings::severity_levels(&mut c, ev.labeler_id, &st.service_did).await?;
    let Some(sev) = levels.get(&draft.severity).map(Severity::of) else {
        return Ok(Err("Unknown severity level."));
    };
    ev.severity_level = Some(draft.severity.clone());
    let did = ev.subject.did().to_owned();
    let active = strikes::live_active(&st.pool, ev.labeler_id, &did).await?;
    let previous = if draft.policy.is_empty() {
        0
    } else {
        strikes::previous_occurrences(&st.pool, ev.labeler_id, &did, &draft.policy).await?
    };
    let rec = strikes::recommend(&sev, previous, active, &st.panel.thresholds);
    ev.strike_count = i32::try_from(rec.strikes).ok();
    if rec.strikes != 0
        && let Some(days) = sev.expiry_days.filter(|d| *d > 0)
    {
        let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&st.pool)
            .await?;
        ev.strike_expires_at = Some(crate::model::settings::strike_expiry(now, days));
        let tool = serde_json::json!({"name": strikes::TOOL, "meta": {"strikeExpiryDays": days}});
        ev.mod_tool = mod_tool::parse(&tool).ok().map(|t| t.into_bytes());
    }
    Ok(Ok(()))
}

/// `POST /ui/email/send`: one `modEventEmail` through the service layer,
/// then the result box.
pub async fn send(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match moderator(&st, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let f = Fields::parse(&body);
    let mode = Mode::parse(f.get("mode"));
    let mut draft = Draft::from_fields(&f);
    if draft.resend {
        draft.policy.clear();
        draft.severity.clear();
    }
    let Some(subject) = account(&draft.did) else {
        return no_store(page(StatusCode::BAD_REQUEST, "refused", "Not a DID."));
    };
    if draft.content.trim().is_empty() {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Email content is required.",
        ));
    }
    let Some(svc) = &st.service else {
        return no_store(page(
            StatusCode::SERVICE_UNAVAILABLE,
            "refused",
            "Email cannot be sent here.",
        ));
    };
    let mut ev = Event::new(EventType::Email, subject, &s.did);
    // The session's labeler, whose templates, policies and severity levels
    // the composer offered.
    ev.labeler_id = s.labeler_id;
    ev.email_subject_line = Some(draft.subject_line.clone());
    // The markdown, `{{handle}}` filled from the stored handle, rendered on
    // the server and sent as the content.
    let handle = match stored_handle(&st.pool, &draft.did).await {
        Ok(h) => h,
        Err(e) => return Error::from(e).into_response(),
    };
    let text = if handle.is_empty() {
        draft.content.clone()
    } else {
        fill_placeholders(&draft.content, [("handle", handle.as_str())])
    };
    ev.email_content = Some(render_markdown(&text));
    let comment = draft.comment.trim();
    if !comment.is_empty() {
        ev.comment = Some(comment.to_owned());
    }
    if mode == Mode::Panel && !draft.resend {
        match panel_strikes(&st, &draft, &mut ev).await {
            Ok(Ok(())) => {}
            Ok(Err(m)) => return no_store(page(StatusCode::BAD_REQUEST, "refused", m)),
            Err(e) => return e.into_response(),
        }
    }
    let (id, outcome) = match svc.emit_email(s.role, ev).await {
        Ok(x) => x,
        Err(e) => {
            tracing::info!(event = "ui_email_refused", by = %s.did, status = e.status().as_u16(), error = %e.body().error);
            let b = e.body();
            let msg = format!("{}: {}", b.error, b.message.as_deref().unwrap_or_default());
            return no_store(page(e.status(), "refused", &msg));
        }
    };
    tracing::info!(event = "ui_event_emitted", id, action = "modEventEmail", by = %s.did);
    let busy = matches!(outcome, Some(Outcome::NotDelivered(NotDelivered::Busy)));
    let delivered = outcome.as_ref().is_some_and(Outcome::is_delivered);
    let words = if delivered {
        DELIVERED
    } else if busy {
        NOT_ATTEMPTED
    } else {
        NOT_DELIVERED
    };
    // Send again carries the same text and no strike fields.
    let again = Draft {
        resend: true,
        confirmed: true,
        policy: String::new(),
        severity: String::new(),
        ..draft
    };
    match (ResultTemplate {
        mode: mode.as_str(),
        csrf: &s.csrf,
        draft: &again,
        id,
        outcome: words,
        delivered,
        busy,
        resend_note: RESEND_NOTE,
    })
    .render()
    {
        Ok(h) => fragment(h),
        Err(_) => crate::error::XrpcError::internal().into_response(),
    }
}

/// The routes, under `/ui/email/`.
pub fn routes(r: axum::Router<UiState>) -> axum::Router<UiState> {
    r.route(COMPOSE_PATH, axum::routing::get(compose).post(undo))
        .route(STAGE_PATH, axum::routing::post(stage))
        .route(SEND_PATH, axum::routing::post(send))
        .route(
            super::automated::AUTOMATED_PATH,
            axum::routing::get(super::automated::automated),
        )
}
