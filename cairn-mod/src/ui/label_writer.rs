//! A community labeler's kept OAuth session: "Sign in as the labeler
//! account to write labels into community posts", on the labeler's
//! Overview, and the writes the in-space outbox makes through it
//! ([`crate::umbrae_labeler::in_space`]).
//!
//! - **Who.** Every change here (sign in, sign out, retry) needs
//!   `labeler.setup` on the labeler and the CSRF token, and is audited on its
//!   chain. Only a community labeler has one.
//! - **Sign in** takes the labeler account (a handle or a DID) and runs an
//!   OAuth flow of its own kind ([`FlowKind::LabelWriter`],
//!   [`LABEL_WRITER_SCOPE`]). As with the verifier's, the callback only
//!   parks the code and shows a Continue page; its same-site POST carries
//!   the UI session that started it. Then the token answer is checked: its
//!   `sub` must be the account named, and its granted scope must hold the
//!   `space:` grant for label records ([`grants_space_labels`]) and the
//!   `rpc:` grant for `getCommunity` ([`grants_get_community`]). A PDS that
//!   drops either is refused, its tokens revoked, and "this PDS doesn't
//!   support Umbrae label writes" shown; nothing is kept.
//! - **Kept at rest** in the key directory as `label-writer-<id>.json`, one
//!   file per labeler (mode `0600`, written whole and renamed into place):
//!   the refresh token, the DPoP key and the authorization server. The
//!   access token is held in memory only. Never in the database, a page, a
//!   log or an audit row: the database holds only who is signed in, since
//!   when, the last write and whether it expired (`service_state`
//!   `umbrae_writer_oauth_<id>`), and the account (`labeler.umbrae_writer_did`,
//!   which prism reads to name it as the community's labeler).
//! - **Use** ([`Session`]): a call refreshes first when no access token is
//!   held, and once more on an expired token; a refresh the server refuses
//!   ends the session. No `com.atproto.space.*` call is made while the
//!   session's scope lacks the `space:` grant, a refreshed scope included.
//!   **Sign out** revokes the tokens, deletes the file and clears the
//!   account.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Router};
use chrono::Utc;
use futures_util::future::BoxFuture;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::time::Instant;
use url::Url;
use zeroize::Zeroizing;

use super::actions::Fields;
use super::labelers::{Perm, may};
use super::oauth::{
    FlowKind, Flows, Grant, LABEL_WRITER_CALLBACK_PATH, LABEL_WRITER_SCOPE, OAuthError,
    RefreshError, Tokens, grants_get_community, grants_space_labels,
};
use super::verifier::{Held, PARK_TTL, kept_text, random, read_kept, same, time_of, write_whole};
use super::{UiState, csrf_field, csrf_refusal, nav, no_store, page, render, see_other, signed_in};
use crate::clients::did::Freshness;
use crate::clients::http::Answer;
use crate::db::audit::{NewConfigChange, append_config_change};
use crate::db::txn::OrderedTx;
use crate::error::Error;
use crate::umbrae_labeler::in_space::{self, Session, Worker};
use crate::verification::{OAuthFail, store};

/// "Sign in as the labeler account".
pub const SIGN_IN_PATH: &str = "/ui/labelers/{id}/label-writer/sign-in";
/// "Sign out".
pub const SIGN_OUT_PATH: &str = "/ui/labelers/{id}/label-writer/sign-out";
/// "Retry now".
pub const RETRY_PATH: &str = "/ui/labelers/{id}/label-writer/retry";
/// The Continue page's POST.
pub const CONTINUE_PATH: &str = "/ui/labelers/label-writer/continue";

/// The refusal of a PDS whose token answer lacks the grants.
pub const NO_SUPPORT: &str = "This PDS doesn't support Umbrae label writes: it did not grant the \
     scope for writing labels into community posts. The sign-in was revoked and nothing was kept. \
     The labels still reach the community's app.";

const NOT_SIGNED_IN: &str = "nobody is signed in as the labeler account";
const EXPIRED: &str = "the labeler account's sign-in has expired; sign in again on the labeler's \
     Overview";
const NO_SPACE_SCOPE: &str = "the session was not granted the scope for writing label records, so \
     nothing is written into community posts";

/// The kept session's file of labeler `id`.
pub fn session_file(id: i64) -> String {
    format!("label-writer-{id}.json")
}

/// The `service_state` key of labeler `id`'s session state (no secret).
pub fn state_key(id: i64) -> String {
    format!("umbrae_writer_oauth_{id}")
}

fn overview(id: i64) -> String {
    format!("/ui/labelers/{id}")
}

/// A sign-in started from the Overview.
struct Pending {
    labeler_id: i64,
    token: String,
    ui_key: Vec<u8>,
    actor: String,
    did: String,
    state: String,
    started: Instant,
    parked: Option<(Grant, Zeroizing<String>, Instant)>,
}

/// The community labelers' kept sessions, the sign-ins in flight, and the
/// in-space writer.
pub struct LabelWriters {
    pool: PgPool,
    flows: Flows,
    key_dir: Option<PathBuf>,
    held: tokio::sync::Mutex<HashMap<i64, Held>>,
    /// Per labeler: the account and its granted scope, for the sync checks.
    holding: Mutex<HashMap<i64, (String, String)>>,
    pending: Mutex<HashMap<String, Pending>>,
    worker: Arc<Worker>,
}

impl std::fmt::Debug for LabelWriters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LabelWriters").finish_non_exhaustive()
    }
}

/// The routes' handle on the sessions (absent in a test that needs none).
pub type Ext = Option<Extension<Arc<LabelWriters>>>;

impl LabelWriters {
    /// The store over `flows`, keeping sessions in `key_dir`.
    pub fn new(pool: PgPool, flows: Flows, key_dir: Option<PathBuf>) -> Self {
        Self {
            worker: Arc::new(Worker::new(pool.clone())),
            pool,
            flows,
            key_dir,
            held: tokio::sync::Mutex::default(),
            holding: Mutex::default(),
            pending: Mutex::default(),
        }
    }

    /// The in-space writer.
    pub fn worker(&self) -> Arc<Worker> {
        self.worker.clone()
    }

    fn set_holding(&self, id: i64, h: Option<(String, String)>) {
        let mut m = self.holding.lock().unwrap_or_else(PoisonError::into_inner);
        match h {
            Some(h) => {
                m.insert(id, h);
            }
            None => {
                m.remove(&id);
            }
        }
    }

    fn file(&self, id: i64) -> Result<PathBuf, String> {
        let dir = crate::model::labeler::keys::KeyDir::open(self.key_dir.as_deref());
        match (dir.path(), dir.writable()) {
            (Some(p), true) => Ok(p.join(session_file(id))),
            (None, _) => Err(
                "[labelers] key_dir is not set, so cairn has nowhere to keep the labeler \
                 account's session"
                    .to_owned(),
            ),
            (Some(p), false) => Err(format!(
                "the key directory {} cannot be written (it must be mode 700 and owned by \
                 cairn's user)",
                p.display()
            )),
        }
    }

    /// Read every kept session back (at start). A file that breaks the
    /// rules is left alone, and logged.
    pub async fn load(&self) {
        let ids: Vec<i64> =
            match sqlx::query_scalar("SELECT id FROM labeler WHERE umbrae_writer_did IS NOT NULL")
                .fetch_all(&self.pool)
                .await
            {
                Ok(ids) => ids,
                Err(e) => {
                    tracing::warn!(event = "label_writer_load_failed", error = %Error::from(e));
                    return;
                }
            };
        for id in ids {
            let Ok(path) = self.file(id) else {
                return;
            };
            if !path.exists() {
                continue;
            }
            match read_kept(&path) {
                Ok(h) => {
                    tracing::debug!(event = "label_writer_loaded", labeler_id = id);
                    self.set_holding(id, Some((h.did.clone(), h.tokens.scope.clone())));
                    self.held.lock().await.insert(id, h);
                }
                Err(why) => {
                    tracing::warn!(event = "label_writer_unreadable", labeler_id = id, why = %why);
                }
            }
        }
    }

    fn delete_file(&self, id: i64) {
        if let Ok(p) = self.file(id) {
            match std::fs::remove_file(&p) {
                Ok(()) => {
                    if let Some(d) = p.parent()
                        && let Ok(f) = std::fs::File::open(d)
                    {
                        let _ = f.sync_all();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    tracing::warn!(event = "label_writer_delete_failed", labeler_id = id, kind = ?e.kind());
                }
            }
        }
    }

    async fn note_write(&self, id: i64) {
        if let Ok(Some(mut v)) = store::state(&self.pool, &state_key(id)).await {
            v["lastWrite"] = json!(Utc::now().to_rfc3339());
            let _ = store::set_state(&self.pool, &state_key(id), &v).await;
        }
    }

    /// Keep `tokens` as labeler `id`'s session for `did` at `pds`: written
    /// to the key directory first, then held, and the account set on the
    /// labeler. A session held before is revoked. On a failure the tokens are
    /// revoked and nothing is kept.
    async fn keep(&self, id: i64, did: &str, pds: Url, tokens: Tokens) -> Result<(), String> {
        let held = Held {
            did: did.to_owned(),
            pds,
            since: Utc::now(),
            tokens,
        };
        let written = match (self.file(id), kept_text(&held)) {
            (Ok(path), Some(text)) => write_whole(&path, text.as_bytes()),
            (Err(why), _) => Err(why),
            (_, None) => Err("the authorization server issued no refresh token".to_owned()),
        };
        if let Err(why) = written {
            self.flows.revoke(&held.tokens).await;
            return Err(why);
        }
        let since = held.since;
        self.set_holding(id, Some((did.to_owned(), held.tokens.scope.clone())));
        let old = self.held.lock().await.insert(id, held);
        if let Some(o) = old {
            self.flows.revoke(&o.tokens).await;
        }
        let saved = sqlx::query("UPDATE labeler SET umbrae_writer_did = $2 WHERE id = $1")
            .bind(id)
            .bind(did)
            .execute(&self.pool)
            .await;
        if let Err(e) = saved {
            let _ = self.sign_out(id).await;
            return Err(Error::from(e).to_string());
        }
        let _ = store::set_state(
            &self.pool,
            &state_key(id),
            &json!({"did": did, "since": since.to_rfc3339()}),
        )
        .await;
        Ok(())
    }

    /// End labeler `id`'s session: its tokens revoked, the file deleted, the
    /// state and the account cleared. The DID that was signed in and whether
    /// both revocations worked, when one was held.
    pub async fn sign_out(&self, id: i64) -> Option<(String, bool)> {
        let old = self.held.lock().await.remove(&id);
        self.set_holding(id, None);
        self.delete_file(id);
        let _ = sqlx::query("DELETE FROM service_state WHERE key = $1")
            .bind(state_key(id))
            .execute(&self.pool)
            .await;
        let _ = sqlx::query("UPDATE labeler SET umbrae_writer_did = NULL WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await;
        match old {
            Some(o) => {
                let revoked = self.flows.revoke(&o.tokens).await.ok();
                Some((o.did, revoked))
            }
            None => None,
        }
    }

    /// The session is over (a refused refresh): dropped, its file deleted,
    /// and the Overview told.
    async fn expire(&self, id: i64, slot: &mut HashMap<i64, Held>, why: &str) {
        let gone = slot.remove(&id);
        self.set_holding(id, None);
        self.delete_file(id);
        if let Some(h) = gone {
            tracing::warn!(event = "label_writer_expired", labeler_id = id);
            let mut v = store::state(&self.pool, &state_key(id))
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| json!({"did": h.did}));
            v["expiredAt"] = json!(Utc::now().to_rfc3339());
            v["why"] = json!(why);
            let _ = store::set_state(&self.pool, &state_key(id), &v).await;
        }
    }

    async fn refresh_in(&self, id: i64, slot: &mut HashMap<i64, Held>) -> Result<(), OAuthFail> {
        let Some(h) = slot.get_mut(&id) else {
            return Err(OAuthFail::Closed(NOT_SIGNED_IN.into()));
        };
        match self.flows.refresh(&mut h.tokens).await {
            Ok(()) => {
                let kept = match (self.file(id), kept_text(h)) {
                    (Ok(path), Some(text)) => write_whole(&path, text.as_bytes()),
                    (Err(why), _) => Err(why),
                    (_, None) => Err("no refresh token to keep".to_owned()),
                };
                if let Err(why) = kept {
                    tracing::warn!(event = "label_writer_keep_failed", labeler_id = id, why = %why);
                }
                let scope = h.tokens.scope.clone();
                let did = h.did.clone();
                self.set_holding(id, Some((did, scope)));
                Ok(())
            }
            Err(RefreshError::Over) => {
                self.expire(id, slot, "the authorization server refused the refresh")
                    .await;
                Err(OAuthFail::Closed(EXPIRED.into()))
            }
            Err(RefreshError::Unanswered) => Err(OAuthFail::Unanswered(
                "the authorization server did not answer the refresh".into(),
            )),
        }
    }

    /// One call through labeler `id`'s session: a `POST` of `body`, or a
    /// `GET` of `query` forwarded to `proxy`. `allowed` is checked against
    /// the session's scope before every try, a refreshed one included.
    async fn call(
        &self,
        id: i64,
        nsid: &str,
        body: Option<&Value>,
        query: &[(&str, &str)],
        proxy: Option<&str>,
        allowed: fn(&str) -> bool,
    ) -> Result<Answer, OAuthFail> {
        let mut slot = self.held.lock().await;
        if !slot.contains_key(&id) {
            return Err(OAuthFail::Closed(NOT_SIGNED_IN.into()));
        }
        let mut refreshed = false;
        if slot.get(&id).is_some_and(|h| !h.tokens.has_access()) {
            refreshed = true;
            self.refresh_in(id, &mut slot).await?;
        }
        loop {
            let Some(h) = slot.get_mut(&id) else {
                return Err(OAuthFail::Closed(NOT_SIGNED_IN.into()));
            };
            if !allowed(&h.tokens.scope) {
                return Err(OAuthFail::Closed(NO_SPACE_SCOPE.into()));
            }
            let mut url = crate::verification::session::xrpc(h.pds.as_str(), nsid)
                .ok_or_else(|| OAuthFail::Unanswered("the PDS URL is not usable".into()))?;
            let a = match body {
                Some(b) => self.flows.rs_post(&mut h.tokens, &url, b).await,
                None => {
                    url.query_pairs_mut().extend_pairs(query.iter().copied());
                    self.flows.rs_get(&mut h.tokens, &url, proxy).await
                }
            }
            .map_err(|e| OAuthFail::Unanswered(e.to_string()))?;
            if crate::verification::session::expired(&a) && !refreshed {
                refreshed = true;
                self.refresh_in(id, &mut slot).await?;
                continue;
            }
            drop(slot);
            if body.is_some() && (200..300).contains(&a.status) {
                self.note_write(id).await;
            }
            return Ok(a);
        }
    }

    fn add_pending(&self, pid: String, p: Pending) {
        let mut m = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        m.retain(|_, x| x.started.elapsed() < super::oauth::FLOW_TTL + PARK_TTL);
        m.insert(pid, p);
    }

    fn drop_state(&self, state: &str) {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, p| p.state != state);
    }

    fn park(
        &self,
        state: &str,
        grant: Grant,
        code: Zeroizing<String>,
    ) -> Option<(String, String, String)> {
        let mut m = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let (pid, p) = m.iter_mut().find(|(_, p)| p.state == state)?;
        p.parked = Some((grant, code, Instant::now()));
        Some((pid.clone(), p.token.clone(), p.did.clone()))
    }

    fn take_pending(&self, pid: &str) -> Option<Pending> {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(pid)
    }
}

/// Whether a `com.atproto.space.*` call may go out under `scope`.
fn space_allowed(scope: &str) -> bool {
    grants_space_labels(scope)
}

impl Session for LabelWriters {
    fn writer(&self, labeler_id: i64) -> Option<String> {
        let m = self.holding.lock().unwrap_or_else(PoisonError::into_inner);
        m.get(&labeler_id)
            .filter(|(_, scope)| grants_space_labels(scope) && grants_get_community(scope))
            .map(|(did, _)| did.clone())
    }

    fn post<'a>(
        &'a self,
        labeler_id: i64,
        nsid: &'a str,
        body: &'a Value,
    ) -> BoxFuture<'a, Result<Answer, OAuthFail>> {
        Box::pin(async move {
            let allowed: fn(&str) -> bool = if nsid.starts_with("com.atproto.space.") {
                space_allowed
            } else {
                |_| true
            };
            self.call(labeler_id, nsid, Some(body), &[], None, allowed)
                .await
        })
    }

    fn get<'a>(
        &'a self,
        labeler_id: i64,
        nsid: &'a str,
        query: &'a [(&'a str, &'a str)],
        proxy: &'a str,
    ) -> BoxFuture<'a, Result<Answer, OAuthFail>> {
        Box::pin(async move {
            self.call(
                labeler_id,
                nsid,
                None,
                query,
                Some(proxy),
                grants_get_community,
            )
            .await
        })
    }
}

pub use super::labelers::WriterView;

/// Labeler `id`'s card, from the database alone.
///
/// # Errors
///
/// A database error.
pub async fn view(pool: &PgPool, id: i64) -> Result<WriterView, sqlx::Error> {
    let did: Option<String> =
        sqlx::query_scalar("SELECT umbrae_writer_did FROM labeler WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await?
            .flatten();
    let state = store::state(pool, &state_key(id)).await?;
    let word = |k: &str| {
        state
            .as_ref()
            .and_then(|v| time_of(v, k))
            .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
            .unwrap_or_default()
    };
    let expired = state
        .as_ref()
        .filter(|v| v.get("expiredAt").is_some())
        .map(|v| {
            format!(
                "The sign-in ended at {}: {}. Sign in again to keep writing labels into \
                 community posts.",
                word("expiredAt"),
                v["why"].as_str().unwrap_or_default()
            )
        })
        .unwrap_or_default();
    let mut conn = pool.acquire().await?;
    let s = in_space::summary(&mut conn, id).await?;
    Ok(WriterView {
        did: did.unwrap_or_default(),
        since: word("since"),
        last_write: word("lastWrite"),
        expired,
        written: s.written,
        waiting: s.waiting,
        problem: s.problem.unwrap_or_default(),
    })
}

// ---------------------------------------------------------------------------
// The handlers
// ---------------------------------------------------------------------------

/// The routes, beside the labeler screens.
pub fn routes(r: Router<UiState>) -> Router<UiState> {
    r.route(SIGN_IN_PATH, axum::routing::post(sign_in))
        .route(SIGN_OUT_PATH, axum::routing::post(sign_out))
        .route(RETRY_PATH, axum::routing::post(retry))
        .route(CONTINUE_PATH, axum::routing::post(continue_post))
        .route(LABEL_WRITER_CALLBACK_PATH, axum::routing::get(callback))
}

fn refused(status: StatusCode, message: &str) -> Response {
    no_store(page(status, "labelers", message))
}

fn unavailable() -> Response {
    refused(
        StatusCode::SERVICE_UNAVAILABLE,
        "Writing labels into community posts is not available here.",
    )
}

/// A change's checks: signed in, its CSRF token, `labeler.setup` on the
/// labeler, and a community labeler.
async fn gate(st: &UiState, headers: &HeaderMap, body: &[u8], id: i64) -> Result<String, Response> {
    let s = signed_in(&st.pool, headers).await?;
    if let Some(r) = csrf_refusal(&s, headers, csrf_field(body).as_deref()) {
        return Err(r);
    }
    match may(&st.pool, &s.did, Perm::Setup, id).await {
        Ok(true) => {}
        Ok(false) => {
            return Err(refused(
                StatusCode::FORBIDDEN,
                "This needs the labeler.setup permission.",
            ));
        }
        Err(e) => return Err(Error::from(e).into_response()),
    }
    let layer = match st.pool.acquire().await {
        Ok(mut c) => crate::model::labeler::umbrae_gate::layer_of(&mut c, id).await,
        Err(e) => Err(e),
    };
    match layer {
        Ok(l) if l.twin || !l.communities.is_empty() => Ok(s.did),
        Ok(_) => Err(refused(
            StatusCode::BAD_REQUEST,
            "Only a community labeler or an Umbrae layer writes labels into community posts.",
        )),
        Err(e) => Err(Error::from(e).into_response()),
    }
}

/// What the Umbrae layer card says, and a sign-in is refused with, when
/// the labeler's account is on a PDS without Umbrae support, such as a Locus.
pub const LOCUS_NO_UMBRAE: &str = "This labeler's account is on a PDS without Umbrae \
     support, so it can't sign in to write labels into Umbrae communities. Its labels still \
     reach prism directly.";

/// For an Umbrae twin `id`: the account it must sign in as (its own public
/// DID, the authority of its labeler Umbrae), or why it can't (its account
/// is on Locus). `Ok(None)` for any other labeler.
///
/// # Errors
///
/// A database error.
pub async fn twin_account(
    pool: &PgPool,
    id: i64,
) -> Result<Option<Result<String, String>>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let Some(t) = crate::umbrae_labeler::twin::of(&mut conn, id).await? else {
        return Ok(None);
    };
    drop(conn);
    if on_locus(pool, t.parent).await? {
        return Ok(Some(Err(LOCUS_NO_UMBRAE.to_owned())));
    }
    Ok(Some(Ok(t.did)))
}

/// Whether labeler `parent`'s public account is on the linked Locus.
///
/// # Errors
///
/// A database error.
pub async fn on_locus(pool: &PgPool, parent: i64) -> Result<bool, sqlx::Error> {
    let pds: Option<Option<String>> = sqlx::query_scalar(
        "SELECT pds_url FROM labeler_identity WHERE labeler_id = $1 AND side = 'public'",
    )
    .bind(parent)
    .fetch_optional(pool)
    .await?;
    let Some(pds) = pds.flatten() else {
        return Ok(false);
    };
    let locus = crate::model::labeler::linked_locus::url(pool).await?;
    let norm = |u: &str| u.trim_end_matches('/').to_ascii_lowercase();
    Ok(locus.is_some_and(|(l, _)| norm(&l) == norm(&pds)))
}

/// One audit row on labeler `id`'s chain.
async fn audit(pool: &PgPool, id: i64, by: &str, kind: &str, body: Value) {
    let r: Result<(), Error> = async {
        let mut tx = OrderedTx::begin(pool).await?;
        tx.lock_chain_tip()
            .await
            .map_err(|e| Error::Config(e.to_string()))?;
        append_config_change(
            &mut tx,
            &NewConfigChange {
                labeler_id: Some(id),
                actor: by.to_owned(),
                kind: kind.to_owned(),
                body,
            },
        )
        .await
        .map_err(|e| Error::Config(e.to_string()))?;
        tx.commit().await?;
        Ok(())
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(event = "label_writer_audit_failed", kind, error = %e);
    }
}

/// `POST /ui/labelers/{id}/label-writer/sign-in` (CSRF, `labeler.setup`):
/// start a sign-in as the labeler account named in `account`.
pub async fn sign_in(
    State(st): State<UiState>,
    ext: Ext,
    Path(id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let actor = match gate(&st, &headers, &body, id).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(Extension(w)) = ext else {
        return unavailable();
    };
    let Ok(s) = signed_in(&st.pool, &headers).await else {
        return unavailable();
    };
    if let Err(why) = w.file(id) {
        return refused(
            StatusCode::CONFLICT,
            &format!("The session could not be kept: {why}."),
        );
    }
    let f = Fields::parse(&body);
    // An Umbrae twin signs in as its own account (its public DID), never
    // another, and not at all from Locus.
    let account = match twin_account(&st.pool, id).await {
        Ok(Some(Ok(did))) => did,
        Ok(Some(Err(why))) => return refused(StatusCode::CONFLICT, &why),
        Ok(None) => f.get("account").to_owned(),
        Err(e) => return Error::from(e).into_response(),
    };
    let r = match super::verifier::resolve(&st.flows, &account).await {
        Ok(r) => r,
        Err(why) => return refused(StatusCode::BAD_REQUEST, &why),
    };
    match st
        .flows
        .begin(
            FlowKind::LabelWriter,
            &r.did,
            LABEL_WRITER_SCOPE,
            Freshness::Fresh,
        )
        .await
    {
        Ok((state, to)) => {
            w.add_pending(
                random(24),
                Pending {
                    labeler_id: id,
                    token: random(24),
                    ui_key: s.key(),
                    actor,
                    did: r.did,
                    state,
                    started: Instant::now(),
                    parked: None,
                },
            );
            no_store(super::leave_for(&to))
        }
        Err(OAuthError::ScopeRefused) => refused(StatusCode::BAD_GATEWAY, NO_SUPPORT),
        Err(e) => refused(
            StatusCode::BAD_GATEWAY,
            &format!("The sign-in could not start: {e}."),
        ),
    }
}

/// The callback's query.
#[derive(Deserialize)]
pub struct Callback {
    state: Option<String>,
    code: Option<String>,
    iss: Option<String>,
    error: Option<String>,
}

#[derive(Template)]
#[template(path = "label_writer_continue.html")]
struct ContinueTemplate<'a> {
    did: &'a str,
    pid: &'a str,
    token: &'a str,
    action: &'a str,
}

/// `GET /ui/oauth/label-writer-callback`: park the code and show the
/// Continue page. No cookie is read or needed; nothing is exchanged here.
pub async fn callback(State(st): State<UiState>, ext: Ext, Query(q): Query<Callback>) -> Response {
    let Some(Extension(w)) = ext else {
        return unavailable();
    };
    let Some(state) = q.state else {
        return refused(StatusCode::BAD_REQUEST, "The sign-in was not completed.");
    };
    let (Some(code), Some(iss)) = (q.code, q.iss) else {
        let who = st.flows.pending_did(&state).unwrap_or_default();
        super::oauth::log_incomplete(FlowKind::LabelWriter, &who, q.error.as_deref());
        st.flows.forget(&state);
        w.drop_state(&state);
        return refused(
            StatusCode::BAD_REQUEST,
            "The sign-in was not completed; nothing was kept.",
        );
    };
    let code = Zeroizing::new(code);
    let grant = match st.flows.take(&state, FlowKind::LabelWriter, &iss) {
        Ok(g) => g,
        Err(e) => {
            w.drop_state(&state);
            tracing::warn!(event = "label_writer_callback_refused", error = %e);
            return refused(StatusCode::BAD_REQUEST, &format!("{e}; nothing was kept."));
        }
    };
    let Some((pid, token, did)) = w.park(&state, grant, code) else {
        return refused(
            StatusCode::BAD_REQUEST,
            "This sign-in expired or was not started here.",
        );
    };
    no_store(render(
        StatusCode::OK,
        &ContinueTemplate {
            did: &did,
            pid: &pid,
            token: &token,
            action: CONTINUE_PATH,
        },
    ))
}

/// `POST /ui/labelers/label-writer/continue` (`pid`, `token`, and the
/// cookie of the UI session that started it): exchange the parked code,
/// check the account and the grants, and keep the session.
pub async fn continue_post(
    State(st): State<UiState>,
    ext: Ext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    super::publish::to_its_end(run_continue(st, ext, headers, body)).await
}

async fn run_continue(st: UiState, ext: Ext, headers: HeaderMap, body: Bytes) -> Response {
    let Some(Extension(w)) = ext else {
        return unavailable();
    };
    let f = Fields::parse(&body);
    let Some(p) = w.take_pending(f.get("pid")) else {
        return refused(
            StatusCode::BAD_REQUEST,
            "This sign-in has ended or was not started here.",
        );
    };
    if !same(f.get("token"), &p.token) {
        return refused(
            StatusCode::FORBIDDEN,
            "Refused: the request's token is not the sign-in's. Nothing was kept.",
        );
    }
    match super::session::current(&st.pool, &headers).await {
        Ok(Some(u)) if u.key() == p.ui_key => {}
        Ok(_) => {
            return refused(
                StatusCode::FORBIDDEN,
                "Refused: the request did not carry the UI session that started the sign-in. \
                 Nothing was kept.",
            );
        }
        Err(e) => return Error::from(e).into_response(),
    }
    match may(&st.pool, &p.actor, Perm::Setup, p.labeler_id).await {
        Ok(true) => {}
        Ok(false) => {
            return refused(
                StatusCode::FORBIDDEN,
                "This needs the labeler.setup permission.",
            );
        }
        Err(e) => return Error::from(e).into_response(),
    }
    let Some((grant, code, at)) = p.parked else {
        return refused(
            StatusCode::CONFLICT,
            "This sign-in is not waiting to continue.",
        );
    };
    if at.elapsed() >= PARK_TTL {
        return refused(
            StatusCode::GONE,
            "The sign-in expired before Continue; nothing was kept. Sign in again.",
        );
    }
    let issuer = grant.server().issuer.clone();
    let grant_pds = grant.pds().clone();
    let grant_did = grant.did().to_owned();
    let Ok(tokens) = st.flows.exchange(grant, &code).await else {
        return refused(
            StatusCode::BAD_GATEWAY,
            "The authorization server did not issue tokens; nothing was kept.",
        );
    };
    drop(code);
    let id = p.labeler_id;
    // Only the account named.
    if tokens.sub != grant_did || tokens.sub != p.did {
        let revoked = st.flows.revoke(&tokens).await.ok();
        audit(
            &st.pool,
            id,
            &p.actor,
            "umbrae_writer_sign_in_refused",
            json!({"expected": p.did, "signedIn": tokens.sub, "revoked": revoked}),
        )
        .await;
        return refused(
            StatusCode::FORBIDDEN,
            &format!(
                "Signed in as {}, which is not the labeler account ({}). The sign-in was revoked \
                 and nothing was kept.",
                tokens.sub, p.did
            ),
        );
    }
    // The grants must be in the token answer itself: a PDS may drop a
    // scope it doesn't know without a word.
    if !grants_space_labels(&tokens.scope) || !grants_get_community(&tokens.scope) {
        let revoked = st.flows.revoke(&tokens).await.ok();
        audit(
            &st.pool,
            id,
            &p.actor,
            "umbrae_writer_sign_in_refused",
            json!({"did": grant_did, "reason": "scope not granted", "revoked": revoked}),
        )
        .await;
        return refused(StatusCode::BAD_GATEWAY, NO_SUPPORT);
    }
    match st.flows.discover(&grant_did, Freshness::Fresh).await {
        Ok((server, pds)) if server.issuer == issuer && pds == grant_pds => {}
        _ => {
            st.flows.revoke(&tokens).await;
            return refused(
                StatusCode::BAD_GATEWAY,
                "The authorization server is not the labeler account's. The sign-in was revoked \
                 and nothing was kept.",
            );
        }
    }
    if let Err(why) = w.keep(id, &grant_did, grant_pds, tokens).await {
        tracing::warn!(event = "label_writer_keep_failed", labeler_id = id, why = %why);
        return refused(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("The session could not be kept ({why}). It was revoked."),
        );
    }
    audit(
        &st.pool,
        id,
        &p.actor,
        "umbrae_writer_signed_in",
        json!({"did": grant_did, "issuer": issuer}),
    )
    .await;
    w.worker.forget(id);
    let _ = in_space::retry_now(&st.pool, id).await;
    tracing::debug!(event = "label_writer_signed_in", labeler_id = id);
    no_store(see_other(&nav::with_outcome(
        &overview(id),
        "writer-signed-in",
    )))
}

/// `POST /ui/labelers/{id}/label-writer/sign-out` (CSRF, `labeler.setup`):
/// revoke the kept session and delete it. Labels already written stay.
pub async fn sign_out(
    State(st): State<UiState>,
    ext: Ext,
    Path(id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let actor = match gate(&st, &headers, &body, id).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(Extension(w)) = ext else {
        return unavailable();
    };
    if let Some((did, revoked)) = w.sign_out(id).await {
        audit(
            &st.pool,
            id,
            &actor,
            "umbrae_writer_signed_out",
            json!({"did": did, "revoked": revoked}),
        )
        .await;
    }
    w.worker.forget(id);
    no_store(see_other(&nav::with_outcome(
        &overview(id),
        "writer-signed-out",
    )))
}

/// `POST /ui/labelers/{id}/label-writer/retry` (CSRF, `labeler.setup`):
/// every waiting label is due now, and the app is asked again.
pub async fn retry(
    State(st): State<UiState>,
    ext: Ext,
    Path(id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = gate(&st, &headers, &body, id).await {
        return r;
    }
    if let Some(Extension(w)) = ext {
        w.worker.forget(id);
    }
    if let Err(e) = in_space::retry_now(&st.pool, id).await {
        return Error::from(e).into_response();
    }
    no_store(see_other(&nav::with_outcome(&overview(id), "retrying")))
}

#[cfg(test)]
mod tests;
