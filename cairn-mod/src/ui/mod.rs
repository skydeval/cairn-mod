//! The web UI: server-rendered screens under `/ui`, served by
//! the same binary. UI handlers call the same service layer as XRPC.
//!
//! - [`oauth`]: sign-in (atproto OAuth, confidential client);
//! - [`session`]: sessions and CSRF;
//! - [`status`]: the status header every signed-in screen carries;
//! - [`screens`]: the Queue and Team screens;
//! - [`reports`]: the Reports screen;
//! - [`report`]: the report detail screen;
//! - [`report_actions`]: its action form and No-action;
//! - [`resolve`]: the Resolve section, on the report detail and the
//!   Subject screen;
//! - [`queues`]: the Queues screen;
//! - [`analytics`]: the analytics overview, detail and recompute form
//!   (`/ui/analytics`);
//! - [`subject`]: the Subject screen;
//! - [`network`]: an account's or a public record's network pages (its
//!   followers, a post's versions), each read when it is opened;
//! - [`app_record`]: another app's record as text and links;
//! - [`actions`]: the Subject screen's action panels;
//! - [`capture`]: capturing a kryphocron post cairn does not hold yet;
//! - [`context`]: the Context section and the pages of an open post's
//!   thread;
//! - [`outbox`]: the Outbox screen and re-index note resolution;
//! - [`online`]: who on the team is online;
//! - [`openings`]: the Openings log screen, for the owner and whoever they
//!   give it to;
//! - [`labelers`]: Configure → Labelers, a labeler's pages and the
//!   new-labeler wizard, under `/ui/configure/labelers`
//!   and `/ui/labelers/`;
//! - [`profile`]: a labeler's Profile tab, each identity's name, bio,
//!   avatar and banner, under `/ui/labelers/{id}/profile`;
//! - [`lifecycle`]: a labeler's Disable or delete tab, under
//!   `/ui/labelers/{id}/disable`;
//! - [`publish`]: a labeler's Publish screen and its publish sessions,
//!   signed in as the labeler account, under
//!   `/ui/labelers/{id}/publish`, `/ui/oauth/publish-callback` and
//!   `/ui/publish/`;
//! - [`safelink`]: the Configure screen's Link safety tab;
//! - [`service`]: the service-layer calls that need the source clients;
//! - [`email`]: the email composer's markdown rendering and placeholders;
//! - [`compose`]: the email composer and the Communication section,
//!   every post under `/ui/email/`;
//! - [`communication`]: the message templates screen;
//! - [`assets`]: the stylesheet, the fonts and the security headers;
//! - [`live`]: live editing, a saved change updating its section in place;
//! - [`nav`]: the trail and back link on every screen, where each action
//!   lands, and the check on every return path;
//! - [`appearance`]: the look (the Preferences screen's Look section) and
//!   the theme on every page;
//! - [`prefs`]: each member's preferences (the Preferences screen and the
//!   case layouts' switcher), the team's defaults and the sections hidden
//!   from the menu;
//! - [`work`]: the case layouts, under `/ui/work`, and `/ui/work` itself,
//!   which opens the member's own;
//! - [`visibility`]: the labeler gate, which answers a member who does not
//!   see a labeler as for an unknown id;
//! - [`handles`]: every account on every screen shown by its verified
//!   handle, the DID as its tooltip;
//! - [`mod@verification`]: Configure → Verification, the Verifications
//!   screen and an account's Verification card.
//!
//! **Look:** the Aurora Locus admin layout: a sidebar
//! menu beside the page (`nav.html`), the status lines as banners at the top
//! of the page, and one stylesheet with self-hosted fonts ([`assets`]).
//! Signed-in screens extend `screen.html`, which loads htmx; the pages
//! before sign-in extend `base.html` alone and load no script.
//!
//! **Templates:** askama, compiled and type-checked with the crate, from
//! `cairn-mod/templates/`, HTML-escaped by default. No client framework;
//! partials (the status header at `/ui/partials/status`, the screens'
//! results sections) are plain HTML fragments for htmx swaps. htmx itself
//! is vendored (`cairn-mod/static/`) and served by cairn, never a CDN.
//!
//! Routes: `GET /ui/login` and `POST /ui/login` (start a sign-in),
//! `GET /ui/oauth/callback`, the client metadata and JWKS documents,
//! `POST /ui/logout`, `GET /ui` (signed in: the home screen, [`mod@home`]) with
//! `GET /ui/home/lanes`, `GET /ui/partials/status`,
//! `GET /ui/queue`, `GET /ui/activity` and `GET /ui/activity/batch/{batch}`
//! ([`activity`]) with a member's saved filters
//! (`POST /ui/activity/filters/save` and `POST /ui/activity/filters/delete`),
//! `GET /ui/team/online` ([`online`]), `GET /ui/reports`,
//! `GET /ui/reports/{id}` with its
//! `claim`, `unclaim`, `view`, `viewers`, `activity`, `reassign`, `action`,
//! `resolve`, `no-action` and `custom-action` routes, `POST /ui/custom-actions/run`
//! ([`custom_actions`]), `POST /ui/subject/resolve`, `GET /ui/queues` with its `create`, `update`,
//! `delete`, `route`, `join` and `leave` posts, `GET /ui/analytics`,
//! `GET /ui/analytics/detail`, `GET /ui/analytics/history`, `POST /ui/analytics/refresh`,
//! `GET /ui/events` and `GET /ui/events/batch/{batch}` (redirects to
//! Activity), `GET /ui/team`, `POST /ui/team/role`,
//! `GET /ui/subject`, `GET /ui/subject/network`,
//! `POST /ui/subject/network/add`, `GET /ui/subject/refresh`, `GET /ui/subject/chat`,
//! `POST /ui/subject/action`,
//! `GET /ui/subject/suspension-warning`, `GET /ui/subject/strike-preview`,
//! `POST /ui/subject/strike-retry`, `POST /ui/subject/reread`,
//! `POST /ui/capture`, `GET /ui/thread-above`, `GET /ui/outbox`,
//! `POST /ui/reindex-note/resolve`, `POST /ui/cdn/retry`, `GET /ui/openings`
//! with `GET /ui/openings/{id}`, its `edit` and `delete` posts,
//! `GET /ui/openings/clear`, `POST /ui/openings/clear` and
//! `GET /ui/openings/export`, `GET /ui/configure`
//! and the Link safety
//! routes under `/ui/configure/safelink` ([`safelink`]), the media routes
//! `GET /ui/media/kryphocron/<did>/<cid>` and `GET /ui/media/public/<did>/<cid>`
//! ([`crate::media::gate`]), the htmx script, the Link safety copy script,
//! the stylesheet and the fonts. Every `/ui` answer is `Cache-Control:
//! no-store`, except the two versioned scripts, the stylesheet and the
//! fonts, and carries the CSP and the security headers
//! ([`assets::security_headers`]).

pub mod actions;
pub mod activity;
pub mod age_assurance;
pub mod analytics;
pub mod app_record;
pub mod appearance;
pub mod assets;
pub mod automated;
pub mod capture;
pub mod case;
pub mod chat;
pub mod client;
pub mod closing_defaults;
pub mod closing_tab;
pub mod communication;
pub mod compose;
pub mod configure;
pub mod context;
pub mod csv;
pub mod custom_actions;
pub mod email;
pub mod flag;
pub mod handles;
pub mod home;
pub mod import_report;
pub mod inbox;
#[cfg(feature = "umbrae")]
pub mod label_writer;
pub mod labelers;
pub mod labels;
pub mod layer;
pub mod layout;
pub mod lifecycle;
pub mod live;
pub mod manual;
pub mod moment;
pub mod nav;
pub mod network;
pub mod oauth;
pub mod online;
pub mod openings;
pub mod outbox;
pub mod prefs;
pub mod preview;
pub mod profile;
pub mod proxy;
pub mod publish;
pub mod queues;
pub mod registry;
pub mod relay_words;
pub mod report;
pub mod report_actions;
pub mod reportable;
pub mod reports;
pub mod resolve;
pub mod roles_tab;
pub mod safelink;
pub mod scheduled;
pub mod screens;
pub mod search;
pub mod service;
pub mod session;
pub mod sort;
pub mod standing;
pub mod status;
pub mod strikes;
pub mod subject;
pub mod subject_cards;
pub mod team;
#[cfg(feature = "umbrae")]
pub mod times;
pub mod umbrae_audiences;
#[cfg(feature = "umbrae")]
pub mod umbrae_twin;
pub mod verification;
pub mod verifier;
pub mod visibility;
pub mod who;
pub mod work;
pub mod workspace;

use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;
use sqlx::PgPool;

pub use self::oauth::Flows;
use self::oauth::{CALLBACK_PATH, CLIENT_METADATA_PATH, JWKS_PATH, PUBLISH_CALLBACK_PATH};
use self::session::Session;
use self::status::{StatusSources, StatusTemplate, StatusView};
use crate::auth::roles;
use crate::model::labeler::Live;
use crate::model::reasons::ReasonList;

/// What the UI handlers share.
#[derive(Debug, Clone)]
pub struct UiState {
    /// The database.
    pub pool: PgPool,
    /// The sign-in flows.
    pub flows: Flows,
    /// The status header's sources.
    pub status: StatusSources,
    /// The report reasons (the reason filters' choices): the primary's,
    /// live.
    pub reasons: Live<ReasonList>,
    /// cairn's service DID (its member row is never changed).
    pub service_did: String,
    /// The kryphocron twin's DID: a label of its marks "kryphocron".
    pub kryphocron_labeler_did: String,
    /// `[snapshot] public_sources` (the re-read note's source test).
    pub public_sources: Arc<Vec<crate::config::PublicSource>>,
    /// The service layer with cairn's source clients (`None`: no reads, as
    /// in a test that needs none).
    pub service: Option<Arc<dyn service::UiService>>,
    /// The subject screen's refresh pace.
    pub refresh_gate: Arc<service::RefreshGate>,
    /// What the action panels read from the configuration.
    pub panel: Arc<actions::PanelConfig>,
    /// What serves a gated media request.
    pub media: crate::media::Media,
}

impl std::fmt::Debug for dyn service::UiService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UiService")
    }
}

#[derive(Template)]
#[template(path = "message.html")]
struct MessageTemplate<'a> {
    title: &'a str,
    message: &'a str,
    /// Where the page's back link goes (a fixed same-origin path).
    back: &'a str,
    back_label: &'a str,
    /// A success (a green banner), not a refusal.
    ok: bool,
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate;

/// A page or fragment as HTML; one that loads a script is marked for
/// [`assets::security_headers`] (askama escapes `<` in any text it carries,
/// so only a template's own `<script` tag matches).
fn render(status: StatusCode, t: &impl Template) -> Response {
    match t.render() {
        Ok(html) => {
            let scripted = html.contains("<script");
            let mut r = (status, Html(html)).into_response();
            if scripted {
                r.extensions_mut().insert(assets::Scripted);
            }
            r
        }
        Err(_) => crate::error::XrpcError::internal().into_response(),
    }
}

fn no_store(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn see_other(to: &str) -> Response {
    (StatusCode::SEE_OTHER, [(header::LOCATION, to.to_owned())]).into_response()
}

/// A `200` page that moves on to `to` at once (a meta refresh, with a link
/// as the fallback). `to` is a fixed same-origin path, never input.
fn continue_to(to: &'static str) -> Response {
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta http-equiv=\"refresh\" content=\"0;url={to}\">\
         <title>cairn: signed in</title></head>\
         <body><p><a href=\"{to}\">Continue to cairn</a></p></body></html>"
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        body,
    )
        .into_response()
}

/// A `200` page that leaves for the authorization server at `to` at once (a
/// meta refresh, with a link as the fallback). It answers a form post, so it
/// is not a `303`: the pages' `form-action 'self'` also covers where a form
/// post is redirected, and Chrome stops such a redirect to another site
/// without a word. A navigation that the answer page starts is not a form's.
fn leave_for(to: &url::Url) -> Response {
    if !matches!(to.scheme(), "https" | "http") {
        return page(
            StatusCode::BAD_GATEWAY,
            "sign in",
            "The authorization server's address is not a web address.",
        );
    }
    let to = live::escape(to.as_str());
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta http-equiv=\"refresh\" content=\"0;url={to}\">\
         <title>cairn: sign in</title></head>\
         <body><p><a href=\"{to}\">Continue to your account's sign-in page</a></p></body></html>"
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        body,
    )
        .into_response()
}

/// Where a [`leave_for`] page goes, or empty for any other page.
#[cfg(test)]
pub(crate) fn leaves_for(page: &str) -> String {
    page.split_once("http-equiv=\"refresh\" content=\"0;url=")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(to, _)| to.replace("&#x27;", "'").replace("&amp;", "&"))
        .unwrap_or_default()
}

/// A one-off message page. Its back link goes to the screen the request came
/// from ([`nav::referer`]), else to `/ui`.
fn page(status: StatusCode, title: &str, message: &str) -> Response {
    match nav::referer() {
        Some(back) => page_back(status, title, message, &back, "Back to where you were"),
        None => page_back(status, title, message, "/ui", "Back to cairn"),
    }
}

/// A `200` message page that is not a success (an action that partly
/// failed): live editing shows it in place as a refusal; without script it
/// links back to `back` (a checked same-origin path).
fn note_page(title: &str, message: &str, back: &str, back_label: &str) -> Response {
    let mut r = render(
        StatusCode::OK,
        &MessageTemplate {
            title,
            message,
            back,
            back_label,
            ok: false,
        },
    );
    r.extensions_mut().insert(live::Message {
        text: message.to_owned(),
        ok: false,
    });
    r
}

/// A `303` to `to` (a fixed same-origin path) at the section `anchor`, for
/// the browser without script ([`nav`]: a save lands where it was made).
fn see_other_at(to: &str, anchor: &str) -> Response {
    see_other(&format!("{to}#{anchor}"))
}

/// A one-off message page whose back link goes to `back` (a fixed
/// same-origin path), labelled `back_label`.
fn page_back(
    status: StatusCode,
    title: &str,
    message: &str,
    back: &str,
    back_label: &str,
) -> Response {
    let mut r = render(
        status,
        &MessageTemplate {
            title,
            message,
            back,
            back_label,
            ok: status.is_success(),
        },
    );
    // A live change shows it as a notice in place (`live`).
    r.extensions_mut().insert(live::Message {
        text: message.to_owned(),
        ok: status.is_success(),
    });
    r
}

async fn client_metadata(State(st): State<UiState>) -> Response {
    axum::Json(st.flows.client().metadata()).into_response()
}

async fn jwks(State(st): State<UiState>) -> Response {
    axum::Json(st.flows.client().jwks()).into_response()
}

async fn login_page() -> Response {
    no_store(render(StatusCode::OK, &LoginTemplate))
}

#[derive(Deserialize)]
struct LoginForm {
    who: String,
}

async fn login(
    State(st): State<UiState>,
    headers: HeaderMap,
    Form(f): Form<LoginForm>,
) -> Response {
    let from = crate::visitor::Visitor::of(&headers);
    match st.flows.start_with_state(&f.who, from).await {
        Ok((state, to)) => {
            let mut r = leave_for(&to);
            r.headers_mut().insert(
                header::SET_COOKIE,
                HeaderValue::from_str(&session::set_sign_in_cookie(&state))
                    .expect("a cookie value"),
            );
            no_store(r)
        }
        Err(e) => {
            tracing::warn!(event = "ui_sign_in_failed", stage = "start", error = %e);
            no_store(page(StatusCode::BAD_REQUEST, "sign in", &e.to_string()))
        }
    }
}

#[derive(Deserialize)]
struct Callback {
    state: Option<String>,
    code: Option<String>,
    iss: Option<String>,
    error: Option<String>,
}

async fn callback(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<Callback>,
) -> Response {
    // Read before the flow is taken, so a failed sign-in is logged with
    // whose it was.
    let who = q
        .state
        .as_deref()
        .and_then(|s| st.flows.pending_did(s))
        .unwrap_or_default();
    let (Some(state), Some(code), Some(iss)) = (q.state.as_deref(), q.code, q.iss) else {
        oauth::log_incomplete(oauth::FlowKind::SignIn, &who, q.error.as_deref());
        if let Some(s) = &q.state {
            st.flows.forget(s);
        }
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "sign in",
            "The sign-in was not completed.",
        ));
    };
    if st.flows.is_sign_in(state) && !session::started_here(&headers, state) {
        tracing::warn!(event = "ui_sign_in_refused", did = %who, reason = "another_browser");
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "sign in",
            "This sign-in was started in another browser, or a newer one was started in this one. Sign in again.",
        ));
    }
    let did = match st.flows.finish(state, &code, &iss).await {
        Ok(d) => d,
        Err(e @ oauth::OAuthError::WrongFlow) => {
            // A publish session's answer presented here:
            // refused, and that publish ended; nothing was exchanged.
            if let Some(p) = st.flows.publisher() {
                p.abandon_state(&st.flows, state).await;
            }
            tracing::warn!(event = "ui_sign_in_failed", stage = "finish", did = %who, error = %e);
            return no_store(page(StatusCode::BAD_REQUEST, "sign in", &e.to_string()));
        }
        Err(e) => {
            tracing::warn!(event = "ui_sign_in_failed", stage = "finish", did = %who, error = %e);
            return no_store(page(StatusCode::BAD_REQUEST, "sign in", &e.to_string()));
        }
    };
    // Sign-in needs an effective assignment on at least one labeler;
    // a DID not on the roster is refused.
    match roles::can_sign_in(&st.pool, &did).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!(event = "ui_sign_in_refused", did = %did, reason = "not_a_member");
            return no_store(page(
                StatusCode::FORBIDDEN,
                "sign in",
                "This account is not an active member of the team.",
            ));
        }
        Err(e) => return crate::error::Error::from(e).into_response(),
    }
    match session::create(&st.pool, &did).await {
        Ok(token) => {
            tracing::info!(event = "ui_signed_in", did = %did);
            // The callback is reached by a redirect from the authorization
            // server's site. A browser doesn't send a SameSite=Strict cookie
            // on a redirect chain that began on another site, so a 303 to
            // /ui would arrive without the session just set and bounce back
            // to sign-in. This page moves on to /ui itself, a navigation that
            // starts on cairn's own site, so the cookie goes with it.
            let mut r = continue_to("/ui");
            r.headers_mut().insert(
                header::SET_COOKIE,
                HeaderValue::from_str(&session::set_cookie(&token)).expect("a cookie value"),
            );
            no_store(r)
        }
        Err(e) => crate::error::Error::from(e).into_response(),
    }
}

/// The header the swipe script's posts carry (`static/swipe-2.js`).
const SWIPE_HEADER: &str = "x-cairn-swipe";

/// The signed-in session, or the redirect to the sign-in page (a `401` for
/// a post of the swipe script, which `x-cairn-swipe` marks).
///
/// # Errors
///
/// A response to return as is (a redirect, or a `500`).
pub async fn signed_in(pool: &PgPool, headers: &HeaderMap) -> Result<Session, Response> {
    match session::standing(pool, headers).await {
        Ok(session::Standing::Member(s)) => {
            // The sidebar's member line; a failure here only shows the DID.
            if let Err(e) = who::note(pool, &s).await {
                tracing::warn!(event = "member_line_failed", error = %crate::error::Error::from(e));
            }
            // The side menu's layer links; a failure here only leaves them out.
            if let Err(e) = layer::note(pool, &s).await {
                tracing::warn!(event = "layer_links_failed", error = %crate::error::Error::from(e));
            }
            Ok(s)
        }
        // The swipe script cannot tell this redirect from a written change's.
        Ok(session::Standing::None) if headers.contains_key(SWIPE_HEADER) => Err(no_store(page(
            StatusCode::UNAUTHORIZED,
            "signed out",
            "You are signed out. Nothing was changed.",
        ))),
        Ok(session::Standing::None) => Err(no_store(see_other("/ui/login"))),
        Ok(session::Standing::NoRoleHere) => Err(no_store(page(
            StatusCode::FORBIDDEN,
            "no role",
            "You hold no role on this labeler.",
        ))),
        Err(e) => Err(crate::error::Error::from(e).into_response()),
    }
}

/// The CSRF check every state-changing UI request makes: `None` when the
/// form field or the `X-CSRF-Token` header carries the session's token,
/// else the `403` to answer.
pub fn csrf_refusal(s: &Session, headers: &HeaderMap, form: Option<&str>) -> Option<Response> {
    let submitted = form.or_else(|| {
        headers
            .get(session::CSRF_HEADER)
            .and_then(|v| v.to_str().ok())
    });
    (!s.csrf_ok(submitted)).then(|| {
        no_store(page(
            StatusCode::FORBIDDEN,
            "refused",
            "The request is missing its CSRF token.",
        ))
    })
}

/// The `csrf` field of a form body, if any (the body may be empty when the
/// token comes in the header).
pub fn csrf_field(body: &[u8]) -> Option<String> {
    url::form_urlencoded::parse(body)
        .find(|(k, _)| k == "csrf")
        .map(|(_, v)| v.into_owned())
}

async fn logout(
    State(st): State<UiState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let csrf = csrf_field(&body);
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf.as_deref()) {
        return r;
    }
    if let Err(e) = session::end(&st.pool, &s).await {
        return crate::error::Error::from(e).into_response();
    }
    let mut r = see_other("/ui/login");
    r.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&session::clear_cookie()).expect("a cookie value"),
    );
    no_store(r)
}

async fn home(State(st): State<UiState>, headers: HeaderMap) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // The member's landing screen, when it is not this one.
    if let Some(to) = prefs::current().landing.redirect() {
        return no_store(see_other(to));
    }
    // What needs the member ([`home`]).
    home::page(&st, &s, &headers).await
}

async fn status_partial(State(st): State<UiState>, headers: HeaderMap) -> Response {
    if let Err(r) = signed_in(&st.pool, &headers).await {
        return r;
    }
    match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => no_store(render(StatusCode::OK, &StatusTemplate { status: &v })),
        Err(e) => crate::error::Error::from(e).into_response(),
    }
}

/// The UI routes, behind the labeler gate ([`visibility`]).
pub fn router(state: UiState) -> Router {
    let pool = state.pool.clone();
    let inner = routes(state);
    let ungated = inner.clone();
    inner.layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            visibility::gate(pool.clone(), ungated.clone(), req, next)
        },
    ))
}

/// The UI routes themselves.
fn routes(state: UiState) -> Router {
    let base = compose::routes(Router::new());
    let base = prefs::routes(base);
    let base = work::routes(base);
    // An Umbrae labeler's Audiences page, in a build with Umbrae support.
    #[cfg(feature = "umbrae")]
    let base = umbrae_audiences::routes(base);
    // A community labeler's sign-in as its account, for in-space labels.
    #[cfg(feature = "umbrae")]
    let base = label_writer::routes(base);
    // A moderation labeler's Umbrae layer card.
    #[cfg(feature = "umbrae")]
    let base = umbrae_twin::routes(base);
    base
        // The templates screen.
        .route(communication::TEMPLATES_PATH, get(communication::list))
        .route(
            "/ui/communication-templates/create",
            axum::routing::post(communication::create),
        )
        .route(
            "/ui/communication-templates/{id}",
            get(communication::edit_form),
        )
        .route(
            "/ui/communication-templates/{id}/edit",
            axum::routing::post(communication::edit),
        )
        .route(
            "/ui/communication-templates/{id}/delete",
            axum::routing::post(communication::delete),
        )
        .route("/ui", get(home))
        .route(home::LANES_PATH, get(home::lanes_partial))
        .route("/ui/partials/status", get(status_partial))
        .route("/ui/queue", get(screens::queue))
        .route(activity::ACTIVITY_PATH, get(activity::activity))
        .route(
            activity::filters::SAVE_PATH,
            axum::routing::post(activity::filters::save_post),
        )
        .route(
            activity::filters::DELETE_PATH,
            axum::routing::post(activity::filters::delete_post),
        )
        .route(online::ONLINE_PATH, get(online::online))
        .route(reports::REPORTS_PATH, get(reports::reports))
        .route("/ui/reports/{id}", get(report::report))
        .route("/ui/reports/{id}/claim", axum::routing::post(report::claim))
        .route(
            "/ui/reports/{id}/unclaim",
            axum::routing::post(report::unclaim),
        )
        .route("/ui/reports/{id}/view", axum::routing::post(report::view))
        .route("/ui/reports/{id}/viewers", get(report::viewers_partial))
        .route(
            "/ui/reports/{id}/activity",
            axum::routing::post(report::activity),
        )
        .route(
            "/ui/reports/{id}/reassign",
            axum::routing::post(report::reassign),
        )
        .route(
            "/ui/reports/{id}/action",
            axum::routing::post(report_actions::action),
        )
        .route(
            "/ui/reports/{id}/resolve",
            axum::routing::post(resolve::report_resolve),
        )
        .route("/ui/reports/{id}/closing", get(closing_defaults::fields))
        .route(
            "/ui/reports/{id}/no-action",
            axum::routing::post(report_actions::no_action),
        )
        .route(
            "/ui/reports/{id}/custom-action",
            get(custom_actions::preview),
        )
        .route(
            custom_actions::RUN_PATH,
            axum::routing::post(custom_actions::run),
        )
        .route(
            custom_actions::editor::PATH,
            get(custom_actions::editor::configure).post(custom_actions::editor::post),
        )
        .route(
            custom_actions::editor::EXPORT_PATH,
            get(custom_actions::editor::export),
        )
        .route(
            "/ui/reports/{id}/layout",
            axum::routing::post(report::layout_order),
        )
        .route(
            "/ui/reports/{id}/layout/reset",
            axum::routing::post(report::layout_reset),
        )
        .route(queues::QUEUES_PATH, get(queues::queues))
        .route("/ui/queues/create", axum::routing::post(queues::create))
        .route("/ui/queues/update", axum::routing::post(queues::update))
        .route("/ui/queues/delete", axum::routing::post(queues::delete))
        .route("/ui/queues/route", axum::routing::post(queues::route))
        .route("/ui/queues/join", axum::routing::post(queues::join))
        .route("/ui/queues/leave", axum::routing::post(queues::leave))
        .route(analytics::ANALYTICS_PATH, get(analytics::analytics))
        .route(analytics::DETAIL_PATH, get(analytics::detail))
        .route(analytics::HISTORY_PATH, get(analytics::history))
        .route(
            analytics::REFRESH_PATH,
            axum::routing::post(analytics::refresh),
        )
        // The Events screen's old addresses, and batches.
        .route("/ui/events", get(activity::events))
        .route("/ui/events/batch/{batch}", get(activity::events_batch))
        .route("/ui/activity/batch/{batch}", get(activity::batch))
        // Scheduled actions.
        .route(scheduled::SCHEDULED_PATH, get(scheduled::screen))
        .route(
            scheduled::CANCEL_PATH,
            axum::routing::post(scheduled::cancel),
        )
        .route(network::NETWORK_PATH, get(network::screen))
        .route(network::ADD_PATH, axum::routing::post(network::add))
        .route(search::SEARCH_PATH, get(search::screen))
        .route(search::ADD_PATH, axum::routing::post(search::add))
        .route(workspace::WORKSPACE_PATH, get(workspace::screen))
        .route(
            workspace::ADD_PATH,
            axum::routing::post(workspace::add_post),
        )
        // An import alone takes a body past the default limit.
        .route(
            workspace::IMPORT_PATH,
            axum::routing::post(workspace::import_post).layer(
                axum::extract::DefaultBodyLimit::max(workspace::MAX_IMPORT_BYTES),
            ),
        )
        .route(workspace::EXPORT_PATH, get(workspace::export))
        .route(
            workspace::REMOVE_PATH,
            axum::routing::post(workspace::remove_post),
        )
        .route(
            workspace::CLEAR_PATH,
            axum::routing::post(workspace::clear_post),
        )
        .route(
            workspace::BATCH_PATH,
            axum::routing::post(workspace::batch_post),
        )
        .route(
            workspace::SUBMIT_PATH,
            axum::routing::post(workspace::submit),
        )
        // The workspace's email chunks, under `/ui/email/`.
        .route(
            workspace::EMAIL_PATH,
            axum::routing::post(workspace::email_submit),
        )
        .route(team::TEAM_PATH, get(team::team))
        .route("/ui/team/add", axum::routing::post(team::add))
        .route("/ui/team/role", axum::routing::post(team::set_role))
        .route(
            "/ui/team/instance-role",
            axum::routing::post(team::set_instance_role),
        )
        .route("/ui/team/flag", axum::routing::post(team::set_flag))
        .route("/ui/team/roster", axum::routing::post(team::set_roster))
        .route("/ui/team/remove", axum::routing::post(team::remove))
        .route(team::SWITCH_PATH, get(team::switcher).post(team::switch))
        .route(client::PATH, get(client::configure).post(client::post))
        .route(proxy::PATH, get(proxy::configure).post(proxy::post))
        .route(
            closing_tab::PATH,
            get(closing_tab::configure).post(closing_tab::post),
        )
        .route(import_report::PATH, get(import_report::configure))
        .route(verification::CONFIGURE_PATH, get(verification::configure))
        .route(
            verification::NOTE_PATH,
            axum::routing::post(verification::save_note),
        )
        .route(verifier::SETUP_PATH, axum::routing::post(verifier::setup))
        .route(verifier::REMOVE_PATH, axum::routing::post(verifier::remove))
        .route(
            verifier::SIGN_IN_PATH,
            axum::routing::post(verifier::sign_in),
        )
        .route(
            verifier::CONTINUE_PATH,
            axum::routing::post(verifier::continue_post),
        )
        .route(
            verifier::SIGN_OUT_PATH,
            axum::routing::post(verifier::sign_out),
        )
        .route(oauth::VERIFIER_CALLBACK_PATH, get(verifier::callback))
        .route(verification::LIST_PATH, get(verification::list))
        .route(
            verification::GRANT_PATH,
            axum::routing::post(verification::grant),
        )
        .route(
            verification::BULK_PATH,
            axum::routing::post(verification::bulk),
        )
        .route(
            verification::REVOKE_PATH,
            axum::routing::post(verification::revoke),
        )
        .route(roles_tab::ROLES_PATH, get(roles_tab::screen))
        .route("/ui/roles/create", axum::routing::post(roles_tab::create))
        .route("/ui/roles/update", axum::routing::post(roles_tab::update))
        .route("/ui/roles/move", axum::routing::post(roles_tab::move_role))
        .route("/ui/roles/delete", axum::routing::post(roles_tab::delete))
        .route("/ui/roles/wire", axum::routing::post(roles_tab::wire))
        .route("/ui/subject", get(subject::subject))
        .route(manual::MANUAL_PATH, get(manual::manual))
        .route("/ui/subject/refresh", get(subject::refresh))
        .route(chat::CONTEXT_PATH, get(chat::context))
        .route(inbox::INBOX_PATH, get(inbox::inbox))
        .route(standing::STANDING_PATH, get(standing::standing))
        .route(inbox::APPEAL_PATH, axum::routing::post(inbox::appeal))
        .route(actions::ACTION_PATH, axum::routing::post(actions::action))
        .route(flag::FLAG_PATH, axum::routing::post(flag::flag))
        .route(
            resolve::SUBJECT_RESOLVE_PATH,
            axum::routing::post(resolve::subject_resolve),
        )
        .route(actions::SUSPENSION_PATH, get(actions::suspension_warning))
        .route(strikes::PREVIEW_PATH, get(strikes::preview))
        .route(strikes::RETRY_PATH, axum::routing::post(strikes::retry))
        .route(
            actions::REREAD_PATH,
            axum::routing::post(actions::manual_reread),
        )
        .route(capture::CAPTURE_PATH, axum::routing::post(capture::capture))
        .route(context::ABOVE_PATH, get(context::above))
        .route(labels::LABELS_PATH, get(labels::screen).post(labels::write))
        .route(outbox::OUTBOX_PATH, get(outbox::outbox))
        .route(openings::OPENINGS_PATH, get(openings::screen))
        .route(
            openings::CLEAR_PATH,
            get(openings::confirm_clear).post(openings::clear),
        )
        .route(openings::EXPORT_PATH, get(openings::export))
        .route("/ui/openings/{id}", get(openings::entry))
        .route(
            "/ui/openings/{id}/edit",
            axum::routing::post(openings::edit),
        )
        .route(
            "/ui/openings/{id}/delete",
            axum::routing::post(openings::delete),
        )
        .route(outbox::RESOLVE_PATH, axum::routing::post(outbox::resolve))
        .route(
            outbox::CDN_RETRY_PATH,
            axum::routing::post(outbox::cdn_retry),
        )
        .route(safelink::CONFIGURE_PATH, get(safelink::configure))
        .route(safelink::SAFELINK_PATH, get(safelink::rules_page))
        .route(
            safelink::RULES_PATH,
            axum::routing::post(safelink::rules_filtered),
        )
        .route(
            safelink::EVENTS_PATH,
            get(safelink::events_page).post(safelink::events_filtered),
        )
        .route(safelink::ADD_PATH, axum::routing::post(safelink::add))
        .route(
            "/ui/configure/safelink/rules/{id}",
            get(safelink::rule_page),
        )
        .route(
            "/ui/configure/safelink/rules/{id}/edit",
            axum::routing::post(safelink::edit),
        )
        .route(
            "/ui/configure/safelink/rules/{id}/remove",
            axum::routing::post(safelink::remove),
        )
        .route(safelink::COPY_SCRIPT_PATH, get(safelink::copy_script))
        .route(
            "/ui/configure/{tab}",
            get(configure::tab).post(configure::post),
        )
        .route(screens::HTMX_PATH, get(screens::htmx))
        .route(live::SCRIPT_PATH, get(live::script))
        .route(sort::SCRIPT_PATH, get(sort::script))
        .route(moment::SCRIPT_PATH, get(moment::script))
        .route(times::SCRIPT_PATH, get(times::script))
        .route(assets::css_href(), get(assets::css))
        .route("/ui/static/fonts/{name}", get(assets::font))
        .route(
            "/ui/media/kryphocron/{did}/{cid}",
            get(crate::media::gate::kryphocron_route).head(crate::media::gate::method_refused),
        )
        .route(
            "/ui/media/public/{did}/{cid}",
            get(crate::media::gate::public_route).head(crate::media::gate::method_refused),
        )
        .route(
            "/ui/media/umbrae/{did}/{cid}",
            get(crate::media::gate::umbrae_route).head(crate::media::gate::method_refused),
        )
        // Configure → Labelers, a labeler's pages and
        // the new-labeler wizard.
        .route(labelers::LIST_PATH, get(labelers::list))
        .route(
            "/ui/configure/labelers/locus",
            axum::routing::post(labelers::locus_post),
        )
        .route(
            labelers::NEW_PATH,
            get(labelers::new_page).post(labelers::new_post),
        )
        .route("/ui/labelers/{id}", get(labelers::overview))
        .route("/ui/labelers/{id}/setup", get(labelers::resume))
        .route(
            "/ui/labelers/{id}/setup/{step}",
            get(labelers::step_page).post(labelers::step_post),
        )
        .route(
            "/ui/labelers/{id}/definitions/check",
            axum::routing::post(labelers::definitions_check),
        )
        // Drag and drop (`sort-2.js`): a list's whole new order.
        .route(
            "/ui/labelers/{id}/definitions/order",
            axum::routing::post(labelers::definitions_order),
        )
        .route(
            "/ui/labelers/{id}/reasons/order",
            axum::routing::post(labelers::reasons_order),
        )
        // Each identity's profile; the image upload alone
        // takes a body past the default limit.
        .route(
            "/ui/labelers/{id}/profile",
            get(profile::tab).post(profile::post),
        )
        .route(
            "/ui/labelers/{id}/profile/image",
            axum::routing::post(profile::image_post).layer(axum::extract::DefaultBodyLimit::max(
                profile::IMAGE_BODY_LIMIT,
            )),
        )
        .route(
            "/ui/labelers/{id}/profile/image/{identity}/{which}",
            get(profile::image_get),
        )
        .route(
            "/ui/labelers/{id}/{tab}",
            get(labelers::tab_page).post(labelers::tab_post),
        )
        // The Publish screen and its session.
        .route(
            "/ui/labelers/{id}/publish",
            get(publish::screen).post(publish::start),
        )
        .route(
            "/ui/labelers/{id}/publish/refresh",
            axum::routing::post(publish::refresh),
        )
        .route(
            "/ui/labelers/{id}/publish/unpublish",
            axum::routing::post(publish::unpublish_start),
        )
        .route(
            "/ui/labelers/{id}/publish/account",
            axum::routing::post(publish::account_post),
        )
        // Disable, re-enable and delete a labeler.
        .route(
            "/ui/labelers/{id}/disable",
            get(lifecycle::screen).post(lifecycle::post),
        )
        .route(PUBLISH_CALLBACK_PATH, get(publish::callback))
        .route(
            publish::CONTINUE_PATH,
            axum::routing::post(publish::continue_post),
        )
        .route(publish::PLC_PATH, axum::routing::post(publish::plc_post))
        .route(
            publish::CANCEL_PATH,
            axum::routing::post(publish::cancel_post),
        )
        .route("/ui/login", get(login_page).post(login))
        .route("/ui/logout", axum::routing::post(logout))
        .route(CALLBACK_PATH, get(callback))
        .route(CLIENT_METADATA_PATH, get(client_metadata))
        .route(JWKS_PATH, get(jwks))
        .route(
            appearance::APPEARANCE_PATH,
            get(appearance::moved).post(appearance::save),
        )
        .route(appearance::LOOK_PATH, axum::routing::post(appearance::save))
        .layer(axum::middleware::from_fn(live::layer))
        // Every account shown by its handle, on whatever live editing sends.
        .layer(axum::middleware::from_fn({
            let (pool, kryphocron) = (state.pool.clone(), state.kryphocron_labeler_did.clone());
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                handles::layer(pool.clone(), kryphocron.clone(), req, next)
            }
        }))
        .layer(axum::middleware::from_fn(nav::scope))
        .layer(axum::middleware::from_fn({
            let offered = state.service.as_ref().is_some_and(|s| s.search_offered());
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                search::scope(offered, req, next)
            }
        }))
        // The member's preferences, for `<html>` and the menu.
        .layer(axum::middleware::from_fn({
            let pool = state.pool.clone();
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                prefs::scope(pool.clone(), req, next)
            }
        }))
        .layer(axum::middleware::from_fn(appearance::scope))
        .layer(axum::middleware::from_fn(assets::security_headers))
        .with_state(state)
}

/// The routes the shipped proxy templates (`Caddyfile`,
/// `deploy/nginx/cairn.conf`) give a read timeout of at least 200 s:
/// `emitEvent`, `emitEvents` and cairn's email form posts, and
/// `refreshStats` and cairn's stats refresh form, the workspace's
/// chunk posts, and a custom action's run ([`custom_actions::RUN_PATH`]). A trailing `/` is a prefix. cairn's email forms post under
/// `/ui/email/` ([`compose`]); the stats refresh form posts to
/// [`analytics::REFRESH_PATH`]; the workspace chunks post to
/// [`workspace::SUBMIT_PATH`].
pub const LONG_READ_ROUTES: [&str; 7] = [
    "/xrpc/tools.ozone.moderation.emitEvent",
    "/xrpc/tools.ozone.moderation.emitEvents",
    "/xrpc/tools.ozone.report.refreshStats",
    "/ui/email/",
    "/ui/analytics/refresh",
    "/ui/workspace/run/",
    "/ui/custom-actions/run",
];

/// The read timeout the templates set on [`LONG_READ_ROUTES`].
pub const LONG_READ_TIMEOUT_SECS: u64 = 200;

#[cfg(test)]
mod proxy_template_tests {
    use super::*;

    /// A template's active lines: comment lines (the commented per-labeler
    /// examples among them, `xrpc::proxy`) are left out.
    fn read(rel: &str) -> String {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("deploy");
        std::fs::read_to_string(root.join(rel))
            .unwrap_or_else(|e| panic!("{rel}: {e}"))
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .map(|l| format!("{l}\n"))
            .collect()
    }

    #[test]
    fn caddy_gives_the_long_routes_200_s_and_nothing_else() {
        let c = read("Caddyfile");
        let line = c
            .lines()
            .find(|l| l.trim_start().starts_with("@long path"))
            .expect("the @long matcher");
        for r in LONG_READ_ROUTES {
            let caddy = if r.ends_with('/') {
                format!("{r}*")
            } else {
                r.to_owned()
            };
            assert!(
                line.split_whitespace().any(|w| w == caddy),
                "{r} not in {line}"
            );
        }
        let t = format!("{LONG_READ_TIMEOUT_SECS}s");
        assert_eq!(c.matches(&format!("read_timeout {t}")).count(), 1);
        assert_eq!(
            c.matches(&format!("response_header_timeout {t}")).count(),
            1
        );
        // No other timeout is set: other routes keep Caddy's defaults.
        assert_eq!(c.matches("_timeout").count(), 2, "{c}");
    }

    /// The compose file pulls this version's image: a release that forgot it
    /// would have an operator's update change nothing.
    #[test]
    fn compose_names_this_versions_image() {
        let v = env!("CARGO_PKG_VERSION");
        let minor = &v[..v.rfind('.').unwrap()];
        let c = read("docker-compose.yml");
        let line = c
            .lines()
            .find(|l| l.trim_start().starts_with("image:") && l.contains("cairn-mod"))
            .expect("cairn's image");
        assert!(
            line.contains(&format!("cairn-mod:{minor}")),
            "{line} for {v}"
        );
    }

    #[test]
    fn nginx_gives_the_long_routes_200_s_and_nothing_else() {
        let n = read("nginx/cairn.conf");
        let t = format!("proxy_read_timeout {LONG_READ_TIMEOUT_SECS}s;");
        for r in LONG_READ_ROUTES {
            let loc = if r.ends_with('/') {
                format!("location {r} {{")
            } else {
                format!("location = {r} {{")
            };
            let at = n.find(&loc).unwrap_or_else(|| panic!("no {loc}"));
            let block = &n[at..at + n[at..].find('}').expect("block end")];
            assert!(block.contains(&t), "{r}: {block}");
            assert!(block.contains("proxy_pass http://cairn;"), "{r}");
        }
        assert_eq!(n.matches(&t).count(), LONG_READ_ROUTES.len());
        // The other read timeouts are the ones that were there: media and
        // the label stream (on each labeler's host).
        let others: Vec<&str> = n
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("proxy_read_timeout") && *l != t)
            .collect();
        assert_eq!(
            others,
            [
                "proxy_read_timeout 1h;",
                "proxy_read_timeout 180s;",
                "proxy_read_timeout 1h;"
            ]
        );
    }

    /// The kryphocron twin's routes: its DID document, the two
    /// `com.atproto.label.*` paths and its profile's two, nothing else.
    const KRYPHOCRON_PATHS: [&str; 5] = crate::xrpc::proxy::TWIN_PATHS;

    /// The text of the block opened by `open` (which ends in `{`), to its
    /// matching `}`.
    fn block<'a>(text: &'a str, open: &str) -> &'a str {
        let at = text.find(open).unwrap_or_else(|| panic!("no {open}"));
        let body = at + open.len();
        let mut depth = 1;
        for (i, ch) in text[body..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return &text[at..=body + i];
                    }
                }
                _ => {}
            }
        }
        panic!("unclosed {open}")
    }

    #[test]
    fn caddy_serves_both_labeler_hosts_and_restricts_the_kryphocron_one() {
        let c = read("Caddyfile");
        let kryphocron = block(
            &c,
            "{$CAIRN_KRYPHOCRON_DOMAIN:http://kryphocron-twin.invalid} {",
        );
        let public = block(&c, "{$CAIRN_DOMAIN} {");
        let matcher = kryphocron
            .lines()
            .find(|l| l.trim_start().starts_with("@labels path"))
            .expect("the kryphocron matcher");
        let mut paths: Vec<&str> = matcher.split_whitespace().skip(2).collect();
        paths.sort_unstable();
        assert_eq!(paths, KRYPHOCRON_PATHS);
        // Only the matched paths are proxied; everything else is 404.
        assert_eq!(kryphocron.matches("reverse_proxy").count(), 1);
        assert!(kryphocron.contains("respond 404"));
        // Host passes through as is, and no access log or credential
        // logging on either host.
        for site in [kryphocron, public] {
            assert!(!site.contains("header_up Host"), "{site}");
            assert!(!site.contains("log_credentials"), "{site}");
        }
        assert!(
            !c.lines()
                .any(|l| l.trim() == "log" || l.trim_start().starts_with("log {"))
        );
    }

    #[test]
    fn nginx_serves_both_labeler_hosts_and_restricts_the_kryphocron_one() {
        let n = read("nginx/cairn.conf");
        let at = n
            .find("server_name cairn-kry.example.com;")
            .expect("the kryphocron server");
        let start = n[..at].rfind("server {").unwrap();
        let kryphocron = block(&n[start..], "server {");
        // Exactly the five proxied locations, then 404 for the rest.
        let proxied: Vec<&str> = kryphocron
            .lines()
            .map(str::trim)
            .filter_map(|l| l.strip_prefix("location = "))
            .map(|l| l.trim_end_matches(" {"))
            .collect();
        assert_eq!(proxied, KRYPHOCRON_PATHS);
        assert_eq!(kryphocron.matches("proxy_pass http://cairn;").count(), 5);
        let rest = block(kryphocron, "location / {");
        assert!(rest.contains("return 404;") && !rest.contains("proxy_pass"));
        // The upgrade on the stream; Host passed through; no access log.
        let stream = block(
            kryphocron,
            "location = /xrpc/com.atproto.label.subscribeLabels {",
        );
        assert!(stream.contains("proxy_set_header Upgrade $http_upgrade;"));
        assert!(stream.contains("proxy_set_header Connection \"upgrade\";"));
        assert!(kryphocron.contains("proxy_set_header Host $host;"));
        // A location with its own proxy_set_header inherits none from the
        // server: every such location repeats Host, or cairn routes the
        // stream by the upstream's name and serves the primary's labels.
        let mut offset = 0;
        for line in n.split_inclusive('\n') {
            let at = offset;
            offset += line.len();
            let directive = line.trim_start_matches(['#', ' ', '\t']);
            if !directive.starts_with("location ") {
                continue;
            }
            let loc = block(&n[at..], "{");
            if loc.contains("proxy_set_header") {
                assert!(
                    loc.contains("proxy_set_header Host $host;"),
                    "a location sets headers without Host:\n{loc}"
                );
            }
        }
        assert!(kryphocron.contains("access_log off;"));
        // The public server passes Host too, and no log format names the
        // Authorization header.
        assert!(n.matches("proxy_set_header Host $host;").count() >= 2);
        assert!(!n.contains("log_format"));
        assert!(!n.to_ascii_lowercase().contains("$http_authorization"));
    }

    /// The media routes whose paths name a kryphocron or Umbrae post's blob.
    const UNLOGGED_MEDIA: [&str; 2] = [
        crate::media::kryphocron::KRYPHOCRON_PREFIX,
        crate::media::umbrae_blobs::UMBRAE_PREFIX,
    ];

    #[test]
    fn caddy_keeps_kryphocron_and_umbrae_media_out_of_the_access_log() {
        let c = read("Caddyfile");
        let public = block(&c, "{$CAIRN_DOMAIN} {");
        for p in UNLOGGED_MEDIA {
            let rule = format!("log_skip {p}*");
            assert_eq!(
                public.lines().filter(|l| l.trim() == rule).count(),
                1,
                "{rule}: {public}"
            );
        }
    }

    #[test]
    fn nginx_keeps_kryphocron_and_umbrae_media_out_of_the_access_log() {
        let n = read("nginx/cairn.conf");
        let media = block(&n, "location /ui/media/ {");
        for p in UNLOGGED_MEDIA {
            // Nested in /ui/media/ so it keeps the media settings, with its
            // own handler, and no access log.
            let loc = block(media, &format!("location {p} {{"));
            assert!(loc.contains("proxy_pass http://cairn;"), "{loc}");
            assert!(loc.contains("access_log off;"), "{loc}");
            assert_eq!(n.matches(&format!("location {p} {{")).count(), 1);
        }
    }
}

#[cfg(test)]
mod actions_tests;
#[cfg(test)]
mod activity_tests;
#[cfg(test)]
mod analytics_tests;
#[cfg(test)]
mod assets_tests;
#[cfg(test)]
mod chat_forms_tests;
#[cfg(test)]
mod claims_tests;
#[cfg(test)]
mod context_tests;
#[cfg(test)]
mod inbox_tests;
#[cfg(test)]
mod kryphocron_tests;
#[cfg(test)]
mod layout_tests;
#[cfg(test)]
mod media_tests;
#[cfg(test)]
mod open_rule_tests;
#[cfg(test)]
mod openings_tests;
#[cfg(test)]
mod outbox_tests;
#[cfg(test)]
mod queues_tests;
#[cfg(test)]
mod report_actions_tests;
#[cfg(test)]
mod report_sees_tests;
#[cfg(test)]
mod report_tests;
#[cfg(test)]
mod reports_tests;
#[cfg(test)]
mod resolve_tests;
#[cfg(test)]
mod screens_tests;
#[cfg(test)]
mod subject_tests;
#[cfg(test)]
mod tests;
