//! The web UI: server-rendered screens under `/ui`, served by
//! the same binary. UI handlers call the same service layer as XRPC.
//!
//! - [`oauth`]: sign-in;
//! - [`session`]: sessions and CSRF.
//!
//! Routes: `GET /ui/login` and `POST /ui/login` (start a sign-in),
//! `GET /ui/oauth/callback`, the client metadata and JWKS documents,
//! `POST /ui/logout`, and `GET /ui` (signed in). Every `/ui` answer is
//! `Cache-Control: no-store`.

pub mod oauth;
pub mod session;

use axum::Router;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;
use sqlx::PgPool;

pub use self::oauth::Flows;
use self::oauth::{CALLBACK_PATH, CLIENT_METADATA_PATH, JWKS_PATH};
use self::session::Session;
use crate::auth::roles;

/// What the UI handlers share.
#[derive(Debug, Clone)]
pub struct UiState {
    /// The database.
    pub pool: PgPool,
    /// The sign-in flows.
    pub flows: Flows,
}

fn no_store(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn see_other(to: &str) -> Response {
    (StatusCode::SEE_OTHER, [(header::LOCATION, to.to_owned())]).into_response()
}

fn page(status: StatusCode, title: &str, body: &str) -> Response {
    // Static text only; no caller-supplied value is interpolated.
    let html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>cairn: {title}</title></head><body>{body}</body></html>"
    );
    (status, Html(html)).into_response()
}

async fn client_metadata(State(st): State<UiState>) -> Response {
    axum::Json(st.flows.client().metadata()).into_response()
}

async fn jwks(State(st): State<UiState>) -> Response {
    axum::Json(st.flows.client().jwks()).into_response()
}

async fn login_page() -> Response {
    no_store(page(
        StatusCode::OK,
        "sign in",
        "<form method=\"post\" action=\"/ui/login\"><label>Handle or DID <input name=\"who\" required></label> <button>Sign in</button></form>",
    ))
}

#[derive(Deserialize)]
struct LoginForm {
    who: String,
}

async fn login(State(st): State<UiState>, Form(f): Form<LoginForm>) -> Response {
    match st.flows.start(&f.who).await {
        Ok(to) => no_store(see_other(to.as_str())),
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
}

async fn callback(State(st): State<UiState>, Query(q): Query<Callback>) -> Response {
    let (Some(state), Some(code), Some(iss)) = (q.state, q.code, q.iss) else {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "sign in",
            "The sign-in was not completed.",
        ));
    };
    let did = match st.flows.finish(&state, &code, &iss).await {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(event = "ui_sign_in_failed", stage = "finish", error = %e);
            return no_store(page(StatusCode::BAD_REQUEST, "sign in", &e.to_string()));
        }
    };
    match roles::lookup(&st.pool, &did).await {
        Ok(Some(_)) => {}
        Ok(None) => {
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
            let mut r = see_other("/ui");
            r.headers_mut().insert(
                header::SET_COOKIE,
                HeaderValue::from_str(&session::set_cookie(&token)).expect("a cookie value"),
            );
            no_store(r)
        }
        Err(e) => crate::error::Error::from(e).into_response(),
    }
}

/// The signed-in session, or the redirect to the sign-in page.
///
/// # Errors
///
/// A response to return as is (a redirect, or a `500`).
pub async fn signed_in(pool: &PgPool, headers: &HeaderMap) -> Result<Session, Response> {
    match session::current(pool, headers).await {
        Ok(Some(s)) => Ok(s),
        Ok(None) => Err(no_store(see_other("/ui/login"))),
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
    // The DID and role are cairn's own data; the CSRF token is base64url.
    no_store(page(
        StatusCode::OK,
        "home",
        &format!(
            "<p>Signed in as {} ({})</p><form method=\"post\" action=\"/ui/logout\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><button>Sign out</button></form>",
            s.did, s.role, s.csrf
        ),
    ))
}

/// The UI routes.
pub fn router(state: UiState) -> Router {
    Router::new()
        .route("/ui", get(home))
        .route("/ui/login", get(login_page).post(login))
        .route("/ui/logout", axum::routing::post(logout))
        .route(CALLBACK_PATH, get(callback))
        .route(CLIENT_METADATA_PATH, get(client_metadata))
        .route(JWKS_PATH, get(jwks))
        .with_state(state)
}

#[cfg(test)]
mod tests;
