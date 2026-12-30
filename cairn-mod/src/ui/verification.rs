//! Verification in the UI: Configure → Verification, the Verifications
//! screen (Setup), and the Verification card on an account's subject
//! screen.
//!
//! - **Configure → Verification** (`/ui/configure/verification`): the
//!   verifier account (its DID, the login service and the PDS the records
//!   are written to), the write path in use and whether it works, the last
//!   login and managed write, which issuers are indexed (and how many issuers
//!   the reconcile lists, with its cycle in days), the jetstream and its
//!   cursor's age, the last reconcile and the repos it could not list,
//!   whether prism has read the verifier cairn names to it (confirmed or
//!   pending, with its last read and the value it was served), and the
//!   operator's note on who trusts the verifier. Read-only to a member
//!   holding `verification.manage` on any labeler; the note is edited with
//!   `labeler.setup` on the primary. The same members set the verifier up,
//!   change or remove it, and sign in or out as it ([`super::verifier`]);
//!   with `[verification]` in the file, the form shows the file's values,
//!   disabled.
//! - **Verifications** (`/ui/verifications`): the instance's list, with
//!   `listVerifications`' filters, "acted via" and the badge, each row's
//!   badge shown by its name and colour from prism's list (its raw id when
//!   prism no longer lists it), and a link to what the verifier has given;
//!   **Grant** (look the account up by handle or DID, choose one of prism's
//!   badges, the default one first; for the default badge the handle and
//!   display name prefilled from its current profile and editable, a note
//!   when they differ from it; any other badge names the profile's current
//!   ones; the acting labeler named, a confirmation), **Bulk grant** (one
//!   account per line, one badge for the batch, per-line results) and
//!   **Revoke** with a reason (any badge's record, from its collection),
//!   each for `verification.manage` on the switcher's labeler.
//! - **The card** on an account: its verifications and badges by the
//!   indexed issuers, each valid, stale (the handle or display name has
//!   changed since) or revoked, with Grant and Revoke for the permission.
//!   Only the verifier's own records can be revoked here; another issuer's
//!   are read-only.

use std::sync::Arc;

use askama::Template;
use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::Value;
use sqlx::PgPool;

use super::actions::Fields;
use super::session::Session;
use super::status::StatusView;
use super::verifier::{Resolved, VerifierSignIn};
use super::{UiState, csrf_field, csrf_refusal, nav, no_store, page, render, see_other, signed_in};
use crate::auth::roles::{self, Permission};
use crate::error::Error;
use crate::verification::badges::Listed;
use crate::verification::live::Live;
use crate::verification::record::DEFAULT_BADGE;
use crate::verification::store::{self, Filter, Row};
use crate::verification::write::{CallError, GrantInput};
use crate::verification::{Profiles, Verifier};

/// Configure → Verification.
pub const CONFIGURE_PATH: &str = "/ui/configure/verification";
/// The trust note's save.
pub const NOTE_PATH: &str = "/ui/configure/verification/note";
/// The Verifications screen.
pub const LIST_PATH: &str = "/ui/verifications";
/// A grant.
pub const GRANT_PATH: &str = "/ui/verifications/grant";
/// A bulk grant.
pub const BULK_PATH: &str = "/ui/verifications/bulk";
/// A revocation.
pub const REVOKE_PATH: &str = "/ui/verifications/revoke";
/// The most lines a bulk grant takes (the wire's limit).
pub const BULK_MAX: usize = 100;
/// One page of the list.
pub const PAGE: i64 = 50;
/// The issuers one reconcile run lists.
const RUN_ISSUERS: i64 = 2_000;

/// What the screens reach the verifier through (`cairn serve` adds it to
/// the UI routes as an extension; without it, no verifier is configured).
#[derive(Clone)]
pub struct VerificationUi {
    /// The instance's verifier in force (the file's, or the one set up on
    /// Configure → Verification).
    pub verifier: Arc<Live>,
    /// Where current profiles are read.
    pub profiles: Arc<dyn Profiles>,
    /// The kept OAuth session of the verifier ("Sign in as the verifier"),
    /// when this cairn can hold one.
    pub signin: Option<Arc<VerifierSignIn>>,
}

impl std::fmt::Debug for VerificationUi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerificationUi")
            .field("verifier", &self.verifier)
            .finish_non_exhaustive()
    }
}

/// The extension, when installed.
pub type Ext = Option<Extension<Arc<VerificationUi>>>;

fn verifier_of(ext: &Ext) -> Option<Arc<Verifier>> {
    ext.as_ref().and_then(|e| e.verifier.current())
}

/// Whether `did` holds `verification.manage` on some labeler it can act
/// on (Configure → Verification's read).
///
/// # Errors
///
/// A database error.
pub async fn manages_somewhere(pool: &PgPool, did: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM member m LEFT JOIN role ir ON ir.id = m.instance_role_id
             WHERE m.did = $1 AND NOT m.disabled
               AND ($2 = ANY(coalesce(ir.permissions, '{}'))
                    OR EXISTS (SELECT 1 FROM member_role mr
                               JOIN role lr ON lr.id = mr.role_id
                               JOIN labeler l ON l.id = mr.labeler_id
                               WHERE mr.member_did = m.did AND NOT mr.disabled
                                 AND l.state NOT IN ('retired', 'deleted')
                                 AND $2 = ANY(lr.permissions))))",
    )
    .bind(did)
    .bind(Permission::VerificationManage.id())
    .fetch_one(pool)
    .await
}

/// A time as the screens show it.
fn shown(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M UTC").to_string()
}

/// How long ago `t` was, in words.
fn ago(t: DateTime<Utc>) -> String {
    let s = (Utc::now() - t).num_seconds().max(0);
    match s {
        0..=89 => "just now".to_owned(),
        90..=5399 => format!("{} minutes ago", s / 60),
        5400..=129_599 => format!("{} hours ago", s / 3600),
        _ => format!("{} days ago", s / 86_400),
    }
}

fn parse_time(t: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(t)
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

// ---------------------------------------------------------------------------
// Configure → Verification
// ---------------------------------------------------------------------------

/// Configure → Verification.
#[derive(Template)]
#[template(path = "verification_configure.html")]
pub struct ConfigureTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// What the page shows.
    pub v: &'a ConfigureView,
}

/// What Configure → Verification shows.
#[derive(Debug, Clone, Default)]
pub struct ConfigureView {
    /// `[verification]` is set.
    pub configured: bool,
    /// The verifier's DID.
    pub verifier: String,
    /// The login service.
    pub login_url: String,
    /// The PDS the records are written to, or empty.
    pub pds: String,
    /// Why there is none (the banner), or empty.
    pub pds_problem: String,
    /// Whether an app password is configured.
    pub password: bool,
    /// The write path in use, in words.
    pub route: String,
    /// Whether it works, in words.
    pub route_state: String,
    /// The last login, in words, or empty.
    pub last_login: String,
    /// The last managed write, or empty.
    pub last_managed_write: String,
    /// Every issuer is indexed.
    pub every_issuer: bool,
    /// The listed issuers.
    pub listed: Vec<String>,
    /// The issuers holding a row.
    pub issuer_count: i64,
    /// The reconcile's cycle, in days.
    pub cycle_days: i64,
    /// The jetstream URL, or empty.
    pub jetstream: String,
    /// Its state, in words.
    pub jetstream_state: String,
    /// The cursor's age, or empty.
    pub cursor_age: String,
    /// The last reconcile, in words, or empty.
    pub reconcile: String,
    /// The repos it could not list.
    pub reconcile_failed: Vec<String>,
    /// The trust note.
    pub note: String,
    /// Whether the member may edit it.
    pub edit_note: bool,
    /// The DID named to prism now, or empty (none named).
    pub prism_value: String,
    /// Why none is named, when none is.
    pub prism_none: String,
    /// prism has read the current value.
    pub prism_confirmed: bool,
    /// When prism last read, or empty (never).
    pub prism_read_at: String,
    /// What that read was served: a DID, "no verifier", or empty (never).
    pub prism_read_value: String,
    /// `[verification]` in the file pins the verifier (the form is
    /// disabled).
    pub in_file: bool,
    /// The verifier was set up on this screen.
    pub from_settings: bool,
    /// The member may set the verifier up, change it, and sign in as it
    /// (`labeler.setup` on the primary).
    pub may_set_up: bool,
    /// The form can save here.
    pub can_set_up: bool,
    /// The verifier's handle, or empty.
    pub verifier_handle: String,
    /// Who saved the settings, or empty.
    pub set_by: String,
    /// When, or empty.
    pub set_at: String,
    /// The form's values: the listed issuers, one per line.
    pub form_issuers: String,
    /// The jetstream.
    pub form_jetstream: String,
    /// Publish to prism.
    pub form_publish: bool,
    /// The login service override (empty: the PDS).
    pub form_login: String,
    /// What the look-up typed.
    pub lookup: String,
    /// The account it found, shown before saving.
    pub resolved: Option<Resolved>,
    /// Why it found none, or empty.
    pub lookup_problem: String,
    /// A session as the verifier can be kept here.
    pub oauth_available: bool,
    /// Why it cannot, or empty.
    pub oauth_problem: String,
    /// A session as the verifier is held now.
    pub oauth_signed_in: bool,
    /// The session's state, in words, or empty.
    pub oauth_line: String,
    /// It expired: sign in again.
    pub oauth_expired: bool,
}

/// Configure → Verification's query: the setup form's look-up.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ConfigureQuery {
    /// A handle or DID to show before saving.
    pub account: String,
}

/// Configure → Verification's prism card: what this cairn names to prism
/// and whether prism has read it.
async fn prism_view(
    pool: &PgPool,
    v: &mut ConfigureView,
    ver: Option<&Verifier>,
) -> Result<(), sqlx::Error> {
    use crate::verification::trusted;
    let current = ver.and_then(|x| x.config().trusted_verifier());
    v.prism_value = current.unwrap_or_default().to_owned();
    if current.is_none() {
        v.prism_none = if ver.is_some() {
            "publish_to_prism is off".to_owned()
        } else {
            "no verifier is configured".to_owned()
        };
    }
    let read = match trusted::state(pool, current).await? {
        trusted::State::Confirmed(r) => {
            v.prism_confirmed = true;
            Some(r)
        }
        trusted::State::Pending(r) => r,
    };
    if let Some(r) = read {
        v.prism_read_at = r
            .read_at
            .map(|t| format!("{} ({})", shown(t), ago(t)))
            .unwrap_or_default();
        v.prism_read_value = r.verifier.unwrap_or_else(|| "no verifier".to_owned());
    }
    Ok(())
}

/// The setup form's and the sign-in card's part of the view.
async fn setup_view(
    st: &UiState,
    v: &mut ConfigureView,
    ext: &Ext,
    q: &ConfigureQuery,
) -> Result<(), Error> {
    let ui = ext.as_ref().map(|e| e.0.clone());
    v.in_file = ui.as_ref().is_some_and(|u| u.verifier.in_file());
    v.can_set_up = ui.as_ref().is_some_and(|u| u.verifier.can_set_up());
    v.form_publish = true;
    if !v.in_file
        && let Some(saved) = crate::verification::settings::load(&st.pool).await?
    {
        v.from_settings = true;
        v.set_by = saved.set_by.clone();
        v.set_at = shown(saved.set_at);
        v.form_issuers = saved.issuers_to_index.join("\n");
        v.form_jetstream = saved.jetstream_url.clone().unwrap_or_default();
        v.form_publish = saved.publish_to_prism;
        if saved.pds_seen.as_deref().map(|p| p.trim_end_matches('/'))
            != Some(saved.login_url.trim_end_matches('/'))
        {
            v.form_login = saved.login_url.clone();
        }
    }
    if v.may_set_up && v.can_set_up && !q.account.trim().is_empty() {
        v.lookup = q.account.trim().to_owned();
        match super::verifier::resolve(&st.flows, &v.lookup).await {
            Ok(r) => v.resolved = Some(r),
            Err(why) => v.lookup_problem = why,
        }
    }
    if let Some(signin) = ui.as_ref().and_then(|u| u.signin.clone()) {
        match signin.can_keep() {
            Ok(()) => v.oauth_available = true,
            Err(why) => v.oauth_problem = why,
        }
        if let Some(o) = signin.status().await? {
            v.oauth_signed_in = o.held && o.did == v.verifier;
            v.oauth_expired = o.expired.is_some();
            let since = o.since.map(shown).unwrap_or_default();
            let last = o.last_write.map_or_else(
                || "no write yet".to_owned(),
                |t| format!("the last write {}", ago(t)),
            );
            v.oauth_line = match (&o.expired, o.held) {
                (Some((at, why)), _) => format!(
                    "The session as {} expired at {}: {why}. Sign in again.",
                    o.did,
                    shown(*at)
                ),
                (None, true) if o.did == v.verifier => {
                    format!("Signed in as {} since {since}; {last}.", o.did)
                }
                (None, true) => format!(
                    "Signed in as {}, which is not the verifier now: sign out, then sign in as \
                     the verifier.",
                    o.did
                ),
                (None, false) => format!(
                    "The session as {} is not held (cairn restarted without its file). Sign in \
                     again.",
                    o.did
                ),
            };
        }
    } else {
        v.oauth_problem = "this cairn cannot keep a session".to_owned();
    }
    Ok(())
}

async fn configure_view(
    st: &UiState,
    s: &Session,
    ext: &Ext,
    q: &ConfigureQuery,
) -> Result<ConfigureView, Error> {
    let mut v = ConfigureView {
        note: store::trust_note(&st.pool).await?,
        ..ConfigureView::default()
    };
    let mut conn = st.pool.acquire().await?;
    v.edit_note = roles::grants_on(&mut conn, &s.did, roles::PRIMARY)
        .await?
        .is_some_and(|g| g.has(Permission::LabelerSetup));
    drop(conn);
    v.may_set_up = v.edit_note;
    let ver = verifier_of(ext);
    if let Some(x) = &ver {
        v.verifier = x.did().to_owned();
    }
    setup_view(st, &mut v, ext, q).await?;
    prism_view(&st.pool, &mut v, ver.as_deref()).await?;
    let Some(ver) = ver else {
        return Ok(v);
    };
    let c = ver.config();
    v.configured = true;
    v.verifier = ver.did().to_owned();
    v.login_url = c.login_url.as_str().to_owned();
    v.password = ver.has_password();
    if !v.in_file {
        v.form_publish = c.publish_to_prism;
    } else {
        v.form_issuers = c
            .issuers_to_index
            .iter()
            .map(|d| d.as_str().to_owned())
            .collect::<Vec<_>>()
            .join("\n");
        v.form_jetstream = c
            .jetstream_url
            .as_ref()
            .map(|j| j.as_str().to_owned())
            .unwrap_or_default();
        v.form_publish = c.publish_to_prism;
        v.form_login = c.login_url.as_str().to_owned();
    }
    match ver.check_document().await {
        Ok(u) => v.pds = u.as_str().to_owned(),
        Err(why) => v.pds_problem = why,
    }
    if let Ok(doc) = ver
        .resolver()
        .resolve(ver.did(), crate::clients::did::Freshness::Cached)
        .await
    {
        v.verifier_handle = doc.handle().unwrap_or_default().to_owned();
    }
    let h = ver.health();
    let route = store::state(&st.pool, store::ROUTE_KEY).await?;
    (v.route, v.route_state) = match route.as_ref().and_then(|r| r["route"].as_str()) {
        Some("locus") => (
            "The Locus trust link".to_owned(),
            "It worked at the last write.".to_owned(),
        ),
        Some(_) => (
            if ver.has_oauth() {
                "The verifier sign-in".to_owned()
            } else if v.password {
                "The app password".to_owned()
            } else {
                "None".to_owned()
            },
            format!(
                "The Locus trust link was not open for the verifier at {}: {}. It is tried again a day later.",
                route
                    .as_ref()
                    .and_then(|r| r["at"].as_str())
                    .unwrap_or_default(),
                route
                    .as_ref()
                    .and_then(|r| r["why"].as_str())
                    .unwrap_or_default()
            ),
        ),
        None => (
            "Not used yet".to_owned(),
            "The Locus trust link is tried first at the next grant or revocation, then the verifier sign-in, then the app password."
                .to_owned(),
        ),
    };
    if let Some((at, r)) = &h.last_login {
        v.last_login = match r {
            Ok(()) => format!("{} (it worked)", shown(*at)),
            Err(why) => format!("{} (refused: {why})", shown(*at)),
        };
    }
    if let Some(at) = h.last_managed_write {
        v.last_managed_write = shown(at);
    }
    v.every_issuer = c.every_issuer();
    v.listed = c
        .issuers_to_index
        .iter()
        .map(|d| d.as_str().to_owned())
        .collect();
    v.issuer_count = store::issuer_count(&st.pool, 100_000).await?;
    v.cycle_days = if v.every_issuer {
        (v.issuer_count / RUN_ISSUERS + i64::from(v.issuer_count % RUN_ISSUERS != 0)).max(1)
    } else {
        1
    };
    if let Some(j) = &c.jetstream_url {
        v.jetstream = j.as_str().to_owned();
        v.jetstream_state = if h.jetstream_connected {
            match h.jetstream_last_frame {
                Some(t) => format!("Connected; the last frame came {}.", ago(t)),
                None => "Connected; no frame yet.".to_owned(),
            }
        } else {
            match &h.jetstream_error {
                Some(e) => format!("Not connected: {e}. cairn reconnects on its own."),
                None => "Connecting.".to_owned(),
            }
        };
        if let Some(c) = store::cursor(&st.pool).await?
            && let Some(t) = DateTime::from_timestamp_micros(c)
        {
            v.cursor_age = format!("{} ({})", ago(t), shown(t));
        }
    }
    if let Some(r) = store::state(&st.pool, store::RECONCILE_KEY).await? {
        let at = r["at"]
            .as_str()
            .and_then(parse_time)
            .map(shown)
            .unwrap_or_default();
        v.reconcile = format!("{at}: {} repos listed.", r["listed"].as_u64().unwrap_or(0));
        v.reconcile_failed = r["failed"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
    }
    Ok(v)
}

/// `GET /ui/configure/verification` (`?account=` shows the setup form's
/// look-up before saving).
pub async fn configure(
    State(st): State<UiState>,
    ext: Ext,
    headers: HeaderMap,
    Query(q): Query<ConfigureQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let sets_up = match super::verifier::may_set_up(&st.pool, &s.did).await {
        Ok(b) => b,
        Err(e) => return Error::from(e).into_response(),
    };
    match manages_somewhere(&st.pool, &s.did).await {
        Ok(true) => {}
        Ok(false) if sets_up => {}
        Ok(false) => {
            return no_store(page(
                StatusCode::FORBIDDEN,
                "verification",
                "Configure → Verification is for members who hold verification.manage.",
            ));
        }
        Err(e) => return Error::from(e).into_response(),
    }
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    let v = match configure_view(&st, &s, &ext, &q).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    no_store(render(
        StatusCode::OK,
        &ConfigureTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            v: &v,
        },
    ))
}

/// `POST /ui/configure/verification/note` (CSRF, `labeler.setup` on the
/// primary): replace the trust note.
pub async fn save_note(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let held = async {
        let mut conn = st.pool.acquire().await?;
        roles::grants_on(&mut conn, &s.did, roles::PRIMARY).await
    }
    .await;
    match held {
        Ok(g) => {
            if let Err(e) = roles::require(g, Permission::LabelerSetup) {
                return e.into_response();
            }
        }
        Err(e) => return Error::from(e).into_response(),
    }
    let f = Fields::parse(&body);
    let note = f.get("note").trim();
    if note.chars().count() > 2_000 {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "The note is at most 2,000 characters.",
        ));
    }
    if let Err(e) = store::set_trust_note(&st.pool, &s.did, note).await {
        return e.into_response();
    }
    tracing::info!(event = "ui_verification_note_saved", did = %s.did);
    no_store(see_other(&nav::with_outcome(
        &format!("{CONFIGURE_PATH}#trust-note"),
        "saved",
    )))
}

// ---------------------------------------------------------------------------
// The Verifications screen
// ---------------------------------------------------------------------------

/// One row of the list or the card.
#[derive(Debug, Clone)]
pub struct Line {
    /// The record's URI.
    pub uri: String,
    /// The verified account.
    pub subject: String,
    /// The handle at grant.
    pub handle: String,
    /// The display name at grant.
    pub display_name: String,
    /// Who issued it.
    pub issuer: String,
    /// Its `createdAt`.
    pub created: String,
    /// `valid`, `stale` or `revoked`.
    pub state: &'static str,
    /// What the state means here (who revoked it, what changed), or empty.
    pub note: String,
    /// The labeler acted through, or empty.
    pub via: String,
    /// Whether the member may revoke it here.
    pub revocable: bool,
    /// The badge's name from prism's list, or its raw id when prism no
    /// longer lists it.
    pub badge: String,
    /// The badge's colour, `#RRGGBB` (checked), or empty.
    pub badge_color: String,
    /// The verified account's avatar, or empty (the screen's card).
    pub avatar: String,
}

/// One badge a grant can award.
#[derive(Debug, Clone)]
pub struct BadgeOption {
    /// Its id.
    pub id: String,
    /// Its name.
    pub name: String,
    /// What it means, or empty.
    pub description: String,
    /// The choice the form starts on.
    pub selected: bool,
}

/// The grant forms' badge choices, the default (or `chosen`) selected.
fn badge_options(l: &Listed, chosen: &str) -> Vec<BadgeOption> {
    let pick = if l.find(chosen).is_some() {
        chosen
    } else {
        l.default_id()
    };
    l.badges
        .iter()
        .map(|b| BadgeOption {
            id: b.id.clone(),
            name: b.name.clone(),
            description: b.description.clone(),
            selected: b.id == pick,
        })
        .collect()
}

/// A row's badge as the screens show it: its name and checked colour, or
/// the raw id.
fn badge_of(r: &Row, l: &Listed) -> (String, String) {
    match l.find(r.badge_id()) {
        Some(b) => (
            b.name.clone(),
            b.color
                .clone()
                .filter(|c| crate::verification::badges::valid_color(c))
                .unwrap_or_default(),
        ),
        None if r.badge.is_none() => ("Verified".to_owned(), String::new()),
        None => (r.badge_id().to_owned(), String::new()),
    }
}

/// The badge list: the verifier's, or the default badge alone.
async fn listed(ver: Option<&Verifier>) -> Listed {
    match ver {
        Some(v) => v.badges().list().await,
        None => {
            crate::verification::badges::Badges::fallback_only()
                .list()
                .await
        }
    }
}

/// One labeler of the "acted via" filter.
#[derive(Debug, Clone)]
pub struct Via {
    /// Its id.
    pub id: i64,
    /// Its name.
    pub name: String,
    /// The filter's choice.
    pub selected: bool,
}

/// The grant form, after a look-up.
#[derive(Debug, Clone, Default)]
pub struct GrantForm {
    /// The account's DID.
    pub subject: String,
    /// The handle the record will name.
    pub handle: String,
    /// The display name it will name.
    pub display_name: String,
    /// The handle the profile shows, or empty.
    pub profile_handle: String,
    /// The display name the profile shows.
    pub profile_name: String,
    /// Whether a profile answered.
    pub profiled: bool,
}

/// One bulk grant line's result.
#[derive(Debug, Clone)]
pub struct BulkLine {
    /// What was typed.
    pub typed: String,
    /// What happened.
    pub result: String,
    /// It was granted (or already was).
    pub ok: bool,
}

/// The Verifications screen.
#[derive(Template)]
#[template(path = "verifications.html")]
pub struct ListTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// What the screen shows.
    pub v: &'a ListView,
    /// The filters in use (`active_filters.html`).
    pub active: &'a [super::screens::ActiveFilter],
    /// The list with no filter.
    pub clear_all: &'a str,
}

/// What the Verifications screen shows.
#[derive(Debug, Clone, Default)]
pub struct ListView {
    /// `[verification]` is set.
    pub configured: bool,
    /// The verifier's DID.
    pub verifier: String,
    /// The member may grant and revoke on the switcher's labeler.
    pub manage: bool,
    /// The switcher's labeler, by name.
    pub acting: String,
    /// The rows.
    pub lines: Vec<Line>,
    /// The next page's link, or empty.
    pub next: String,
    /// The filters as typed.
    pub issuer: String,
    /// The subject filter as typed.
    pub subject: String,
    /// `all`, `valid` or `revoked`.
    pub state: String,
    /// The labelers of the "acted via" filter.
    pub vias: Vec<Via>,
    /// A filter that could not be used, or empty.
    pub problem: String,
    /// The grant form, after a look-up.
    pub grant: Option<GrantForm>,
    /// What the look-up typed.
    pub lookup: String,
    /// Why the look-up found nothing, or empty.
    pub lookup_problem: String,
    /// A bulk grant's results.
    pub bulk: Vec<BulkLine>,
    /// Where a form on this screen comes back to.
    pub here: String,
    /// The badges a grant can award (the default one selected).
    pub badges: Vec<BadgeOption>,
    /// Why only the default badge is offered (prism's list is not in use),
    /// or empty.
    pub badges_note: String,
    /// The badge filter's choices (`selected`: the filter's).
    pub badge_filters: Vec<BadgeOption>,
    /// The link to the badges the verifier has given, or empty.
    pub given_href: String,
    /// The filters in use, as chips that remove them.
    pub active: Vec<super::screens::ActiveFilter>,
    /// The list with no filter.
    pub clear_all: String,
    /// "More filters" starts open (the badge or labeler filter is in use).
    pub more_open: bool,
}

/// The screen's query.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ListQuery {
    /// An issuer: a handle or DID.
    pub issuer: String,
    /// A subject: a handle or DID.
    pub subject: String,
    /// `valid`, `revoked`, or all.
    pub state: String,
    /// An "acted via" labeler id.
    pub via: String,
    /// The page cursor.
    pub cursor: String,
    /// An account to grant: a handle or DID, looked up.
    pub grant: String,
    /// A badge id to list, or all.
    pub badge: String,
}

/// The labelers the member `did` sees, by id: what the "acted via" filter
/// offers and the rows name (a row acted via any other says nothing of it).
async fn labeler_names(pool: &PgPool, did: &str) -> Result<Vec<(i64, String)>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT l.id, l.display_name FROM labeler l
         WHERE l.state <> 'deleted' AND {}
         ORDER BY l.id",
        crate::model::labeler::umbrae_gate::sees_sql("l", "$1")
    ))
    .bind(did)
    .fetch_all(pool)
    .await
}

fn line_of(
    r: &Row,
    names: &[(i64, String)],
    verifier: Option<&str>,
    manage: bool,
    profile: Option<&crate::verification::Profile>,
    badges: &Listed,
) -> Line {
    let (badge, badge_color) = badge_of(r, badges);
    let (state, note) = if r.revoked_at.is_some() {
        let by = r.revoked_by.clone().unwrap_or_default();
        let why = r.revoke_reason.clone().unwrap_or_default();
        (
            "revoked",
            match (by.is_empty(), why.is_empty()) {
                (true, true) => String::new(),
                (false, true) => format!("by {by}"),
                (true, false) => why,
                (false, false) => format!("by {by}: {why}"),
            },
        )
    } else {
        match profile {
            Some(p) if p.handle.as_deref().is_some_and(|h| h != r.handle) => (
                "stale",
                format!(
                    "the handle is now {}",
                    p.handle.as_deref().unwrap_or_default()
                ),
            ),
            Some(p) if p.display_name != r.display_name => (
                "stale",
                format!("the display name is now \u{201c}{}\u{201d}", p.display_name),
            ),
            _ => ("valid", String::new()),
        }
    };
    Line {
        uri: r.uri.clone(),
        subject: r.subject.clone(),
        handle: r.handle.clone(),
        display_name: r.display_name.clone(),
        issuer: r.issuer.clone(),
        created: r.created_at.clone(),
        state,
        note,
        via: r
            .acted_via
            .and_then(|id| names.iter().find(|(i, _)| *i == id))
            .map(|(_, n)| n.clone())
            .unwrap_or_default(),
        revocable: manage && r.revoked_at.is_none() && verifier == Some(r.issuer.as_str()),
        badge,
        badge_color,
        avatar: String::new(),
    }
}

/// An account typed into a field: its DID, or why not.
async fn account(st: &UiState, typed: &str) -> Result<Option<String>, String> {
    let t = typed.trim();
    if t.is_empty() {
        return Ok(None);
    }
    match super::handles::account_input(&st.flows, t).await {
        Some(d) if d.starts_with("did:") => Ok(Some(d)),
        _ => Err(format!(
            "{t} is not a DID or a handle that resolves to one."
        )),
    }
}

async fn list_view(st: &UiState, s: &Session, ext: &Ext, q: &ListQuery) -> Result<ListView, Error> {
    let ver = verifier_of(ext);
    let names = labeler_names(&st.pool, &s.did).await?;
    let mut v = ListView {
        configured: ver.is_some(),
        verifier: ver.as_ref().map(|x| x.did().to_owned()).unwrap_or_default(),
        manage: ver.is_some() && s.role.has(Permission::VerificationManage),
        acting: names
            .iter()
            .find(|(i, _)| *i == s.labeler_id)
            .map(|(_, n)| n.clone())
            .unwrap_or_default(),
        issuer: q.issuer.clone(),
        subject: q.subject.clone(),
        state: if q.state.is_empty() {
            "all".to_owned()
        } else {
            q.state.clone()
        },
        here: nav::here(),
        ..ListView::default()
    };
    let badges = listed(ver.as_deref()).await;
    v.badges = badge_options(&badges, DEFAULT_BADGE);
    v.badges_note = if badges.from_prism {
        String::new()
    } else {
        badges.problem.clone()
    };
    v.badge_filters = badges
        .badges
        .iter()
        .map(|b| BadgeOption {
            id: b.id.clone(),
            name: b.name.clone(),
            description: String::new(),
            selected: q.badge == b.id,
        })
        .collect();
    if let Some(x) = &ver {
        v.given_href = nav::href(LIST_PATH, "issuer", x.did());
    }
    // A labeler the member does not see filters as an unknown id does.
    let via = match q.via.parse().ok() {
        Some(id) => Some(super::visibility::as_seen(&st.pool, &s.did, id).await?),
        None => None,
    };
    v.vias = names
        .iter()
        .map(|(id, name)| Via {
            id: *id,
            name: name.clone(),
            selected: via == Some(*id),
        })
        .collect();
    // The filters in use, as chips that remove them.
    let pairs = [
        ("issuer", q.issuer.as_str()),
        ("subject", q.subject.as_str()),
        ("state", q.state.as_str()),
        ("badge", q.badge.as_str()),
        ("via", q.via.as_str()),
    ];
    let chip = |k: &str, x: &str| -> Option<(&'static str, String)> {
        match k {
            "issuer" => Some(("Issuer", x.to_owned())),
            "subject" => Some(("Account", x.to_owned())),
            "state" if x == "valid" => Some(("State", "not revoked".to_owned())),
            "state" if x == "revoked" => Some(("State", "revoked".to_owned())),
            "badge" => Some((
                "Badge",
                badges
                    .find(x)
                    .map_or_else(|| x.to_owned(), |b| b.name.clone()),
            )),
            "via" => Some((
                "Acted via",
                names
                    .iter()
                    .find(|(i, _)| x.parse::<i64>().ok() == Some(*i))
                    .map_or_else(|| x.to_owned(), |(_, n)| n.clone()),
            )),
            _ => None,
        }
    };
    v.active = super::screens::active_filters(LIST_PATH, &pairs, chip);
    v.clear_all = super::screens::clear_all(LIST_PATH, &pairs, chip);
    v.more_open = !q.badge.is_empty() || !q.via.is_empty();
    let mut f = Filter {
        limit: PAGE,
        acted_via: via,
        is_revoked: match q.state.as_str() {
            "valid" => Some(false),
            "revoked" => Some(true),
            _ => None,
        },
        badge: (!q.badge.is_empty()).then(|| q.badge.clone()),
        ..Filter::default()
    };
    match account(st, &q.issuer).await {
        Ok(Some(d)) => f.issuers.push(d),
        Ok(None) => {}
        Err(p) => v.problem = p,
    }
    match account(st, &q.subject).await {
        Ok(Some(d)) => f.subjects.push(d),
        Ok(None) => {}
        Err(p) => v.problem = p,
    }
    if !q.cursor.is_empty() {
        f.after = crate::xrpc::verification::parse_cursor(&q.cursor).ok();
    }
    if v.problem.is_empty() {
        let (rows, next) = store::list(&st.pool, &f).await?;
        v.lines = rows
            .iter()
            .map(|r| {
                line_of(
                    r,
                    &names,
                    Some(v.verifier.as_str()),
                    v.manage,
                    None,
                    &badges,
                )
            })
            .collect();
        // Each verified account's avatar, read once for the page.
        if !v.lines.is_empty() {
            let mut conn = st.pool.acquire().await?;
            let mut read: std::collections::HashMap<String, String> =
                std::collections::HashMap::new();
            for l in &mut v.lines {
                if let Some(a) = read.get(&l.subject) {
                    l.avatar.clone_from(a);
                } else {
                    l.avatar = super::preview::avatar(&mut conn, &l.subject).await?;
                    read.insert(l.subject.clone(), l.avatar.clone());
                }
            }
        }
        if let Some((c, u)) = next {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            for (k, x) in [
                ("issuer", &q.issuer),
                ("subject", &q.subject),
                ("state", &q.state),
                ("via", &q.via),
                ("badge", &q.badge),
            ] {
                if !x.is_empty() {
                    ser.append_pair(k, x);
                }
            }
            ser.append_pair("cursor", &crate::xrpc::verification::cursor_of(&c, &u));
            v.next = format!("{LIST_PATH}?{}", ser.finish());
        }
    }
    if !q.grant.is_empty() {
        v.lookup = q.grant.clone();
        match account(st, &q.grant).await {
            Ok(Some(did)) => {
                let profile = match ext {
                    Some(e) => e.profiles.current(&did).await,
                    None => None,
                };
                v.grant = Some(match profile {
                    Some(p) => GrantForm {
                        handle: p.handle.clone().unwrap_or_default(),
                        display_name: p.display_name.clone(),
                        profile_handle: p.handle.unwrap_or_default(),
                        profile_name: p.display_name,
                        profiled: true,
                        subject: did,
                    },
                    None => GrantForm {
                        subject: did,
                        ..GrantForm::default()
                    },
                });
            }
            Ok(None) => {}
            Err(p) => v.lookup_problem = p,
        }
    }
    Ok(v)
}

async fn list_page(st: &UiState, s: &Session, v: &ListView) -> Response {
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(x) => x,
        Err(e) => return Error::from(e).into_response(),
    };
    no_store(render(
        StatusCode::OK,
        &ListTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            active: &v.active,
            clear_all: &v.clear_all,
            v,
        },
    ))
}

/// `GET /ui/verifications`.
pub async fn list(
    State(st): State<UiState>,
    ext: Ext,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    match list_view(&st, &s, &ext, &q).await {
        Ok(v) => list_page(&st, &s, &v).await,
        Err(e) => e.into_response(),
    }
}

/// A change's checks: signed in, its CSRF token, the verifier configured and
/// `verification.manage` on the switcher's labeler.
async fn may_change(
    st: &UiState,
    ext: &Ext,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(Session, Arc<Verifier>), Response> {
    let s = signed_in(&st.pool, headers).await?;
    if let Some(r) = csrf_refusal(&s, headers, csrf_field(body).as_deref()) {
        return Err(r);
    }
    let Some(v) = verifier_of(ext) else {
        return Err(no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "No verifier is configured: set one up on Configure → Verification.",
        )));
    };
    if let Err(e) = roles::require(Some(s.role), Permission::VerificationManage) {
        tracing::warn!(event = "ui_verification_refused", did = %s.did);
        return Err(e.into_response());
    }
    Ok((s, v))
}

/// Why a call failed, in words.
fn call_words(e: &CallError) -> String {
    let x = e.to_xrpc();
    x.body()
        .message
        .as_deref()
        .unwrap_or(x.body().error.as_ref())
        .to_owned()
}

fn call_refused(e: &CallError) -> Response {
    no_store(page(e.to_xrpc().status(), "refused", &call_words(e)))
}

/// `POST /ui/verifications/grant` (CSRF, `verification.manage` on the
/// switcher's labeler): one grant, as the form names it.
pub async fn grant(
    State(st): State<UiState>,
    ext: Ext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (s, v) = match may_change(&st, &ext, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let f = Fields::parse(&body);
    let subject = f.get("subject").trim().to_owned();
    let handle = f.get("handle").trim().trim_start_matches('@').to_owned();
    let display_name = f.get("display_name").trim().to_owned();
    if !subject.starts_with("did:") || handle.is_empty() {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "A grant names the account's DID and the handle the record will carry.",
        ));
    }
    if proto_blue::syntax::Handle::new(&handle).is_err() {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "That is not a handle.",
        ));
    }
    let item = GrantInput {
        subject,
        handle,
        display_name,
        created_at: None,
    };
    let badge = badge_choice(&f);
    let back = nav::return_to_or(f.get(nav::RETURN_TO), LIST_PATH).to_owned();
    match v
        .award(&s.did, s.labeler_id, &badge, std::slice::from_ref(&item))
        .await
    {
        Ok(done) if !done.granted.is_empty() => {
            tracing::info!(event = "ui_verification_granted", did = %s.did, subject = %item.subject, badge = %badge);
            no_store(see_other(&nav::with_outcome(
                &strip_grant(&back),
                "granted",
            )))
        }
        Ok(done) if !done.skipped.is_empty() => no_store(see_other(&nav::with_outcome(
            &strip_grant(&back),
            "already",
        ))),
        Ok(done) => {
            let why = done
                .failed
                .first()
                .map_or("The grant was not written.", |(_, w)| w.as_str())
                .to_owned();
            no_store(page(StatusCode::BAD_REQUEST, "refused", &why))
        }
        Err(e) => call_refused(&e),
    }
}

/// The badge a grant form chose (the default one when it names none).
fn badge_choice(f: &Fields) -> String {
    match f.get("badge").trim() {
        "" => DEFAULT_BADGE.to_owned(),
        b => b.to_owned(),
    }
}

/// `back` without its `grant` look-up (the form is done with).
fn strip_grant(back: &str) -> String {
    let (path, query) = back.split_once('?').unwrap_or((back, ""));
    let kept: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .filter(|(k, _)| k != "grant" && k != nav::OUTCOME)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if kept.is_empty() {
        return path.to_owned();
    }
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in &kept {
        ser.append_pair(k, v);
    }
    format!("{path}?{}", ser.finish())
}

/// `POST /ui/verifications/bulk` (CSRF, `verification.manage`): one account
/// per line (a handle or DID), each granted with its current profile's
/// handle and display name; the screen again with each line's result. When
/// a grant cannot be made at all (no path to the verifier's PDS, or the
/// database), the accounts after it are not tried, and every line says what
/// happened to it.
pub async fn bulk(
    State(st): State<UiState>,
    ext: Ext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (s, v) = match may_change(&st, &ext, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let f = Fields::parse(&body);
    let typed: Vec<String> = f
        .get("accounts")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    if typed.len() > BULK_MAX {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "A bulk grant takes at most 100 accounts.",
        ));
    }
    // One badge for the whole batch.
    let badge = badge_choice(&f);
    let mut results = Vec::new();
    let mut stopped = false;
    for t in typed {
        if stopped {
            results.push(BulkLine {
                typed: t,
                result: "Not tried.".into(),
                ok: false,
            });
            continue;
        }
        let did = match account(&st, &t).await {
            Ok(Some(d)) => d,
            Ok(None) => continue,
            Err(p) => {
                results.push(BulkLine {
                    typed: t,
                    result: p,
                    ok: false,
                });
                continue;
            }
        };
        let Some(p) = v.profiles().current(&did).await else {
            results.push(BulkLine {
                typed: t,
                result: "Its profile could not be read, so its handle and display name are not known. Grant it on its own.".into(),
                ok: false,
            });
            continue;
        };
        let Some(handle) = p.handle.clone() else {
            results.push(BulkLine {
                typed: t,
                result: "Its profile names no handle. Grant it on its own.".into(),
                ok: false,
            });
            continue;
        };
        let item = GrantInput {
            subject: did,
            handle,
            display_name: p.display_name,
            created_at: None,
        };
        let line = match v
            .award(&s.did, s.labeler_id, &badge, std::slice::from_ref(&item))
            .await
        {
            Ok(d) if !d.granted.is_empty() => BulkLine {
                typed: t,
                result: "Granted.".into(),
                ok: true,
            },
            Ok(d) if !d.skipped.is_empty() => BulkLine {
                typed: t,
                result: "Already holds it; nothing written.".into(),
                ok: true,
            },
            Ok(d) => BulkLine {
                typed: t,
                result: d
                    .failed
                    .first()
                    .map_or_else(|| "Not written.".to_owned(), |(_, w)| w.clone()),
                ok: false,
            },
            Err(e) => {
                stopped = true;
                BulkLine {
                    typed: t,
                    result: format!("The grant failed: {}", call_words(&e)),
                    ok: false,
                }
            }
        };
        results.push(line);
    }
    tracing::info!(event = "ui_verification_bulk", did = %s.did, lines = results.len());
    match list_view(&st, &s, &ext, &ListQuery::default()).await {
        Ok(mut view) => {
            view.bulk = results;
            list_page(&st, &s, &view).await
        }
        Err(e) => e.into_response(),
    }
}

/// `POST /ui/verifications/revoke` (CSRF, `verification.manage`): revoke
/// one of the verifier's records, with a reason.
pub async fn revoke(
    State(st): State<UiState>,
    ext: Ext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (s, v) = match may_change(&st, &ext, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let f = Fields::parse(&body);
    let uri = f.get("uri").trim().to_owned();
    let reason = f.text("reason");
    if reason.as_deref().is_some_and(|r| r.chars().count() > 1_000) {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "A reason is at most 1,000 characters.",
        ));
    }
    let back = nav::return_to_or(f.get(nav::RETURN_TO), LIST_PATH).to_owned();
    match v
        .remove(
            &s.did,
            s.labeler_id,
            std::slice::from_ref(&uri),
            reason.as_deref(),
        )
        .await
    {
        Ok(done) if !done.revoked.is_empty() => {
            tracing::info!(event = "ui_verification_revoked", did = %s.did, uri = %uri);
            no_store(see_other(&nav::with_outcome(
                &strip_grant(&back),
                "revoked",
            )))
        }
        Ok(done) => {
            let why = done
                .failed
                .first()
                .map_or("The record was not revoked.", |(_, w)| w.as_str())
                .to_owned();
            no_store(page(StatusCode::BAD_REQUEST, "refused", &why))
        }
        Err(e) => call_refused(&e),
    }
}

// ---------------------------------------------------------------------------
// The subject's card
// ---------------------------------------------------------------------------

/// The Verification card.
#[derive(Template)]
#[template(path = "verification_card.html")]
pub struct CardTemplate<'a> {
    /// The CSRF token.
    pub csrf: &'a str,
    /// The account.
    pub subject: &'a str,
    /// Its verifications.
    pub lines: &'a [Line],
    /// The member may grant and revoke.
    pub manage: bool,
    /// The Grant link.
    pub grant_href: &'a str,
    /// Where its forms come back to.
    pub here: &'a str,
}

/// The card for the account `did`, rendered; empty when there is nothing
/// to show (no verifier and no rows).
///
/// # Errors
///
/// A database error.
pub async fn card_for(st: &UiState, ext: &Ext, s: &Session, did: &str) -> Result<String, Error> {
    let ver = verifier_of(ext);
    let f = Filter {
        subjects: vec![did.to_owned()],
        limit: PAGE,
        ..Filter::default()
    };
    let (rows, _) = store::list(&st.pool, &f).await?;
    if rows.is_empty() && ver.is_none() {
        return Ok(String::new());
    }
    let profile = match (ext, rows.iter().any(|r| r.revoked_at.is_none())) {
        (Some(e), true) => e.profiles.current(did).await,
        _ => None,
    };
    let names = labeler_names(&st.pool, &s.did).await?;
    let manage = ver.is_some() && s.role.has(Permission::VerificationManage);
    let verifier = ver.as_ref().map(|v| v.did().to_owned());
    let badges = listed(ver.as_deref()).await;
    let lines: Vec<Line> = rows
        .iter()
        .map(|r| {
            line_of(
                r,
                &names,
                verifier.as_deref(),
                manage,
                profile.as_ref(),
                &badges,
            )
        })
        .collect();
    let grant_href = nav::href(LIST_PATH, "grant", did);
    let here = nav::here();
    CardTemplate {
        csrf: &s.csrf,
        subject: did,
        lines: &lines,
        manage,
        grant_href: &grant_href,
        here: &here,
    }
    .render()
    .map_err(|_| Error::Xrpc(crate::error::XrpcError::internal()))
}

#[cfg(test)]
mod tests;
