//! The client the "Open in ..." links lead to, set from Configure → Client.
//!
//! - **What it is.** One https origin (`https://zenith.example.com`), a name for
//!   the links ("Open in Zenith"; the origin's host when none is given), and
//!   whether the client shows kryphocron and Umbrae posts.
//! - **Precedence.** The value saved here wins. `[service] horizon_url` in
//!   the configuration file is the default while nothing is saved here (named
//!   "Horizon", and taken to show kryphocron and Umbrae posts, as before this
//!   screen existed). Clearing the saved value returns to the file's, or to
//!   no client: then no link is shown.
//! - **Who.** A save or a clear needs `labeler.setup` on the primary labeler
//!   (an owner or an admin), the gate of the instance's other settings, and
//!   its CSRF token. Each is a `config_change` row on the instance's chain,
//!   written with the change in one transaction. Every member may read the
//!   screen.
//! - **Links.** A public post is `<origin>/profile/<did>/post/<rkey>` and an
//!   account `<origin>/profile/<did>`, the paths the common clients share. A
//!   kryphocron post is `<origin>/profile/<did>/ppost/<rkey>`, linked only
//!   when the client shows those posts. The setting is read at each render,
//!   so a change takes effect at once.

#![deny(clippy::wildcard_enum_match_arm)]

use askama::Template;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::json;
use sqlx::PgPool;

use super::actions::Fields;
use super::status::StatusView;
use super::{UiState, csrf_field, csrf_refusal, nav, no_store, page, render, see_other, signed_in};
use crate::db::audit::{NewConfigChange, append_config_change};
use crate::db::txn::{OrderedTx, TxError};
use crate::error::Error;
use crate::model::subject::{Subject, SubjectKind};
use crate::xrpc::compat;

/// `GET` the screen, `POST` a save or a clear.
pub const PATH: &str = "/ui/configure/client";
/// The audit kind of a saved client.
pub const SET: &str = "client_set";
/// The audit kind of a cleared client.
pub const CLEARED: &str = "client_cleared";
/// The longest display name, in characters.
pub const MAX_NAME: usize = 40;
/// The name of the client `[service] horizon_url` names.
const FILE_NAME: &str = "Horizon";

/// The client in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    /// Its https origin, without a trailing slash.
    pub url: String,
    /// The name its links show.
    pub name: String,
    /// It shows kryphocron and Umbrae posts.
    pub layers: bool,
}

/// The client as saved on the screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    /// Its https origin.
    pub url: String,
    /// The name given, if any.
    pub name: Option<String>,
    /// It shows kryphocron and Umbrae posts.
    pub layers: bool,
    /// Who saved it.
    pub set_by: String,
    /// When (RFC 3339).
    pub set_at: String,
}

/// The host of an origin [`normalise`] made (with its port, if any).
fn host_of(url: &str) -> &str {
    url.strip_prefix("https://").unwrap_or(url)
}

impl Stored {
    fn client(&self) -> Client {
        Client {
            url: self.url.clone(),
            name: self
                .name
                .clone()
                .unwrap_or_else(|| host_of(&self.url).to_owned()),
            layers: self.layers,
        }
    }
}

/// The origin a typed client address names: `zenith.example.com` and
/// `https://zenith.example.com/` are both `https://zenith.example.com`.
///
/// # Errors
///
/// The refusal, as the screen shows it: not an https address, or one with
/// sign-in details, a path, a query or a fragment.
pub fn normalise(typed: &str) -> Result<String, &'static str> {
    const NOT_HTTPS: &str =
        "The client is an https address, such as zenith.example.com or https://bsky.app.";
    let typed = typed.trim();
    if typed.is_empty() || typed.len() > 255 || typed.chars().any(char::is_whitespace) {
        return Err(NOT_HTTPS);
    }
    let full = if typed.contains("://") {
        typed.to_owned()
    } else {
        format!("https://{typed}")
    };
    let u = url::Url::parse(&full).map_err(|_| NOT_HTTPS)?;
    if u.scheme() != "https" || u.host_str().is_none_or(str::is_empty) {
        return Err(NOT_HTTPS);
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("The client address may not carry a user name or a password.");
    }
    if u.path() != "/" || u.query().is_some() || u.fragment().is_some() {
        return Err(
            "The client is the site's address only, with no path: https://zenith.example.com, not \
             https://zenith.example.com/profile.",
        );
    }
    Ok(u.origin().ascii_serialization())
}

/// The display name typed: `None` when empty (the host is shown).
///
/// # Errors
///
/// The refusal: too long, or a control character.
pub fn name(typed: &str) -> Result<Option<String>, &'static str> {
    let typed = typed.trim();
    if typed.is_empty() {
        return Ok(None);
    }
    if typed.chars().count() > MAX_NAME || typed.chars().any(char::is_control) {
        return Err("The client's name has at most 40 characters, on one line.");
    }
    Ok(Some(typed.to_owned()))
}

/// The client saved on the screen, if one is.
///
/// # Errors
///
/// A database error.
pub async fn stored(pool: &PgPool) -> Result<Option<Stored>, sqlx::Error> {
    let row: Option<(String, Option<String>, bool, String, String)> = sqlx::query_as(
        "SELECT url, name, layers, set_by,
                to_char(set_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')
         FROM client_settings WHERE id",
    )
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(url, name, layers, set_by, set_at)| Stored {
        url,
        name,
        layers,
        set_by,
        set_at,
    }))
}

/// The client `[service] horizon_url` names.
fn from_file(file: &str) -> Client {
    Client {
        url: file.trim_end_matches('/').to_owned(),
        name: FILE_NAME.to_owned(),
        layers: true,
    }
}

/// The client in force: the one saved on the screen, else the file's
/// `[service] horizon_url` (`file`), else none.
///
/// # Errors
///
/// A database error.
pub async fn effective(pool: &PgPool, file: Option<&str>) -> Result<Option<Client>, sqlx::Error> {
    Ok(match stored(pool).await? {
        Some(s) => Some(s.client()),
        None => file.map(from_file),
    })
}

/// `subject` in the client, or empty: no client, a subject the client has
/// no page for, or a kryphocron or Umbrae post in a client that does not
/// show them.
pub fn link(client: Option<&Client>, subject: &Subject) -> String {
    let Some(c) = client else {
        return String::new();
    };
    let did = subject.did();
    match subject.kind() {
        SubjectKind::Account => format!("{}/profile/{did}", c.url),
        SubjectKind::Record(path) => {
            let segment = if compat::is_kryphocron_collection(path.collection()) {
                if !c.layers {
                    return String::new();
                }
                "ppost"
            } else if path.collection() == "app.bsky.feed.post" {
                "post"
            } else {
                return String::new();
            };
            format!("{}/profile/{did}/{segment}/{}", c.url, path.rkey())
        }
        // An Umbrae post and a chat subject have no page cairn links to.
        SubjectKind::Umbrae(_) | SubjectKind::Message { .. } | SubjectKind::Convo { .. } => {
            String::new()
        }
    }
}

fn tx_error(e: TxError) -> Error {
    match e {
        TxError::Db(e) => Error::Database(e),
        TxError::Order(e) => Error::Config(e.to_string()),
    }
}

/// Save the client (set by `by` now) with its audit row, in one transaction.
///
/// # Errors
///
/// A database error; nothing was written.
pub async fn save(
    pool: &PgPool,
    by: &str,
    url: &str,
    name: Option<&str>,
    layers: bool,
) -> Result<(), Error> {
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_chain_tip().await.map_err(tx_error)?;
    let conn = tx.after_chain_tip().map_err(|e| tx_error(e.into()))?;
    let before: Option<String> = sqlx::query_scalar("SELECT url FROM client_settings WHERE id")
        .fetch_optional(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO client_settings (id, url, name, layers, set_by, set_at)
         VALUES (true, $1, $2, $3, $4, clock_timestamp())
         ON CONFLICT (id) DO UPDATE
           SET url = EXCLUDED.url, name = EXCLUDED.name, layers = EXCLUDED.layers,
               set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at",
    )
    .bind(url)
    .bind(name)
    .bind(layers)
    .bind(by)
    .execute(&mut *conn)
    .await?;
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id: None,
            actor: by.to_owned(),
            kind: SET.to_owned(),
            body: json!({"url": url, "name": name, "layers": layers, "previous": before}),
        },
    )
    .await
    .map_err(tx_error)?;
    tx.commit().await?;
    Ok(())
}

/// Clear the saved client, with its audit row: whether one was saved
/// (nothing is written when none was).
///
/// # Errors
///
/// A database error; nothing was written.
pub async fn clear(pool: &PgPool, by: &str) -> Result<bool, Error> {
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_chain_tip().await.map_err(tx_error)?;
    let conn = tx.after_chain_tip().map_err(|e| tx_error(e.into()))?;
    let gone: Option<String> =
        sqlx::query_scalar("DELETE FROM client_settings WHERE id RETURNING url")
            .fetch_optional(&mut *conn)
            .await?;
    let Some(url) = gone else {
        return Ok(false);
    };
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id: None,
            actor: by.to_owned(),
            kind: CLEARED.to_owned(),
            body: json!({"url": url}),
        },
    )
    .await
    .map_err(tx_error)?;
    tx.commit().await?;
    Ok(true)
}

/// Configure → Client.
#[derive(Template)]
#[template(path = "client_configure.html")]
struct ClientTemplate<'a> {
    /// The header.
    status: &'a StatusView,
    /// The member.
    did: &'a str,
    /// Its role.
    role: &'a str,
    /// The CSRF token.
    csrf: &'a str,
    /// The member may save and clear.
    edit: bool,
    /// The client in force.
    client: Option<Client>,
    /// The one saved here.
    stored: Option<&'a Stored>,
    /// `[service] horizon_url`, or empty.
    file: &'a str,
    /// The form's address: the saved one, or empty.
    form_url: &'a str,
    /// The form's name: the saved one, or empty.
    form_name: &'a str,
    /// The form's checkbox: the saved one, off for a new address.
    form_layers: bool,
}

/// `GET /ui/configure/client`.
pub async fn configure(State(st): State<UiState>, headers: HeaderMap) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let view = async {
        let edit = super::verifier::may_set_up(&st.pool, &s.did).await?;
        let status = StatusView::gather(&st.pool, &st.status).await?;
        let stored = stored(&st.pool).await?;
        Ok::<_, Error>((edit, status, stored))
    };
    let (edit, status, stored) = match view.await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let file = st.panel.horizon_url.as_deref();
    let client = match &stored {
        Some(s) => Some(s.client()),
        None => file.map(from_file),
    };
    no_store(render(
        StatusCode::OK,
        &ClientTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            edit,
            client,
            form_url: stored.as_ref().map_or("", |s| s.url.as_str()),
            form_name: stored
                .as_ref()
                .and_then(|s| s.name.as_deref())
                .unwrap_or_default(),
            form_layers: stored.as_ref().is_some_and(|s| s.layers),
            stored: stored.as_ref(),
            file: file.unwrap_or_default(),
        },
    ))
}

fn refused(message: &str) -> Response {
    no_store(page(StatusCode::BAD_REQUEST, "client", message))
}

/// `POST /ui/configure/client` (CSRF, `labeler.setup` on the primary): `op`
/// `clear` removes the saved client; anything else saves `url`, `name` and
/// `layers`.
pub async fn post(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    match super::verifier::may_set_up(&st.pool, &s.did).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!(event = "ui_client_refused", did = %s.did);
            return no_store(page(
                StatusCode::FORBIDDEN,
                "refused",
                "Setting the client is for members who set up the primary labeler (an owner or \
                 an admin).",
            ));
        }
        Err(e) => return Error::from(e).into_response(),
    }
    let f = Fields::parse(&body);
    if f.get("op") == "clear" {
        return match clear(&st.pool, &s.did).await {
            Ok(_) => {
                tracing::info!(event = "ui_client_cleared", did = %s.did);
                no_store(see_other(&nav::with_outcome(PATH, "removed")))
            }
            Err(e) => e.into_response(),
        };
    }
    let url = match normalise(f.get("url")) {
        Ok(u) => u,
        Err(m) => return refused(m),
    };
    let name = match name(f.get("name")) {
        Ok(n) => n,
        Err(m) => return refused(m),
    };
    match save(&st.pool, &s.did, &url, name.as_deref(), f.on("layers")).await {
        Ok(()) => {
            tracing::info!(event = "ui_client_saved", did = %s.did, url = %url);
            no_store(see_other(&nav::with_outcome(PATH, "saved")))
        }
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
mod tests;
