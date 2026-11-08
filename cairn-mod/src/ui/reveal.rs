//! The reveal flow (, "Which snapshot a reveal
//! reads", "The reveal flow",; L4, L5, L13, L17, L27, L29, L31, L34).
//!
//! `POST /ui/reveal` (CSRF; every value in the body, never the URL) with
//! `uri` (a `tools.kryphocron.feed.postPrivate` record), `rationale` (1 to
//! 4096 bytes), and either `cid` (a held version; empty for the current
//! version,) or `fetch` (a reveal-time fetch). The server, in order:
//!
//! 1. the session is an active team member of any role, else `401
//!    AuthenticationRequired`; then the basis ([`own_basis`]): a
//!    `moderation_event` on R's subject key (record basis) or on R's
//!    author's account (account basis), read from the append-only log with
//!    no E1 call, no membership, no mode and no status field; neither is
//!    `403 NotRevealable`. The rationale is checked first (`400`);
//! 2. for a reveal-time fetch, reads R's versions outside any transaction
//!    ([`super::service::UiService::reveal_read`]: the worker's source order,
//!    not a capture read);
//! 3. one transaction: for a fetch, R's per-URI lock, the purge check, the
//!    read applied with each version stored `source = 'reveal_fetch'`, the
//!    live state and the re-evaluation; the chain-tip lock; for a fetch, the
//!    blob join to an applied takedown of R; the `private_view` row (moderator,
//!    URI, CID, basis, rationale) linked into the audit chain; commit;
//! 4. [`PrivateViewGrant::from_committed`] from the committed row;
//! 5. [`decode::reveal`] of the stored version the row names;
//! 6. the page, `Cache-Control: no-store`.
//!
//! **Refusals write nothing**: a refused basis, a bad rationale, a purged
//! version (`404 SnapshotPurged`, [`crate::purge::snapshot_purged`]) or a
//! version cairn does not hold (`404`). A fetch whose read failed, or that
//! stored no version (the post was deleted, or is under cairn's takedown),
//! writes no `private_view` row and decodes nothing; its read is still
//! applied in its own transaction under R's lock (a completed read's live
//! state and re-evaluation, a failed read's E5 failure clock), and the page
//! says why and offers the versions cairn holds. If the transaction fails,
//! nothing is decoded or rendered and no fetched version is kept.
//!
//! **Nothing decoded is stored, logged or traced.** The decode output
//! lives in this request only: it is rendered and dropped. Logs carry the
//! row id, the URI, the CID and the basis, never a value. The author is not
//! notified: nothing here writes a notification.
//!
//! The page also carries the action panels with the version's gated-field
//! blob CIDs added to the label and mute checkboxes (the covered set only),
//! marked gated, with the gated-field warning.

use std::sync::OnceLock;

use askama::Template;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::Value;
use sqlx::{PgConnection, PgPool};

use super::actions::{ActionPanel, ActionPanelTemplate, BlobChoice, GATED_CIDS_WARNING};
use super::session::{self, Session};
use super::status::StatusView;
use super::{UiState, csrf_field, csrf_refusal, no_store, page, render};
use crate::db::audit::{NewPrivateView, append_private_view};
use crate::db::{OrderedTx, TxError};
use crate::decode::{self, Form, PrivateViewGrant, Registry, Revealed};
use crate::error::{Error, XrpcError};
use crate::model::snapshot::chain::Applied;
use crate::model::snapshot::{current_version, live_state};
use crate::model::subject::Subject;

/// The reveal form's target.
pub const REVEAL_PATH: &str = "/ui/reveal";

/// The longest rationale, in bytes (kryphocron's `ModeratorRationale`).
pub const MAX_RATIONALE: usize = 4096;

/// The decoder registry: , built once.
fn registry() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(Registry::)
}

/// Why a post is revealable on its own ( (a), (b)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    /// An event on R's own subject key.
    Record,
    /// An event on R's author's account.
    Account,
}

impl Basis {
    /// The `private_view.basis` value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Record => "record",
            Self::Account => "account",
        }
    }
}

/// R's own basis, record before account: from the append-only event
/// log only, any event type, any creator.
///
/// # Errors
///
/// A database error.
pub async fn own_basis(
    conn: &mut PgConnection,
    subject: &Subject,
) -> Result<Option<Basis>, sqlx::Error> {
    if !subject.is_private_post() {
        return Ok(None);
    }
    let (record, account): (bool, bool) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM moderation_event
                        WHERE subject_did = $1 AND subject_record_path = $2),
                EXISTS (SELECT 1 FROM moderation_event
                        WHERE subject_did = $1 AND subject_record_path = '')",
    )
    .bind(subject.did())
    .bind(subject.status_path())
    .fetch_one(conn)
    .await?;
    Ok(if record {
        Some(Basis::Record)
    } else if account {
        Some(Basis::Account)
    } else {
        None
    })
}

/// A parsed reveal request.
#[derive(Debug, Clone)]
pub struct RevealRequest {
    /// R.
    pub subject: Subject,
    /// R's URI.
    pub uri: String,
    /// The held version asked for (`None`: the current version).
    pub cid: Option<String>,
    /// A reveal-time fetch.
    pub fetch: bool,
    /// The moderator's rationale.
    pub rationale: String,
}

fn get<'a>(fields: &'a [(String, String)], name: &str) -> &'a str {
    fields
        .iter()
        .find(|(k, _)| k == name)
        .map_or("", |(_, v)| v.as_str())
}

impl RevealRequest {
    /// Parse the form body.
    ///
    /// # Errors
    ///
    /// The `400`/`403` to answer: a rationale out of 1–4096 bytes, or a URI
    /// that is not a `postPrivate` record (never revealable).
    pub fn parse(body: &[u8]) -> Result<Self, XrpcError> {
        let fields: Vec<(String, String)> = url::form_urlencoded::parse(body)
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let rationale = get(&fields, "rationale").to_owned();
        if rationale.trim().is_empty() || rationale.len() > MAX_RATIONALE {
            return Err(XrpcError::bad_request(
                "InvalidRationale",
                "A reveal needs a rationale of 1 to 4096 bytes.",
            ));
        }
        let subject = Subject::record(get(&fields, "uri"))
            .ok()
            .filter(Subject::is_private_post)
            .ok_or_else(not_revealable)?;
        let uri = subject.uri().unwrap_or_default();
        let cid = Some(get(&fields, "cid").trim())
            .filter(|c| !c.is_empty())
            .map(str::to_owned);
        Ok(Self {
            subject,
            uri,
            cid,
            fetch: matches!(get(&fields, "fetch"), "1" | "on" | "true"),
            rationale,
        })
    }
}

/// `403 NotRevealable`.
pub fn not_revealable() -> XrpcError {
    XrpcError::new(
        StatusCode::FORBIDDEN,
        "NotRevealable",
        Some("this post has no basis for a reveal"),
    )
}

fn version_not_held() -> XrpcError {
    XrpcError::new(
        StatusCode::NOT_FOUND,
        "VersionNotFound",
        Some("cairn holds no such version of this post"),
    )
}

/// Why a reveal-time fetch revealed nothing: the page says why and
/// offers the versions cairn holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchRefusal {
    /// The read failed (a failed read, an answer for another URI or not a
    /// `postPrivate` record).
    ReadFailed,
    /// The author's PDS reported the post deleted.
    Deleted,
    /// The post is under cairn's takedown: prism removed it and the PDS
    /// refuses it.
    OwnTakedown,
    /// The read completed but no version passed the CID check.
    NoVersion,
}

impl FetchRefusal {
    /// The status and the page's words.
    pub fn answer(self) -> (StatusCode, &'static str, &'static str) {
        match self {
            Self::ReadFailed => (
                StatusCode::BAD_GATEWAY,
                "RevealFetchFailed",
                "The post could not be read from prism or the author's PDS.",
            ),
            Self::Deleted => (
                StatusCode::NOT_FOUND,
                "RecordDeleted",
                "The author's PDS reports this post deleted, so there is nothing new to read.",
            ),
            Self::OwnTakedown => (
                StatusCode::NOT_FOUND,
                "RecordTakenDown",
                "The post is under cairn's takedown: prism removed it and the author's PDS refuses it.",
            ),
            Self::NoVersion => (
                StatusCode::BAD_GATEWAY,
                "RevealFetchFailed",
                "No version read passed the CID check.",
            ),
        }
    }
}

/// How a reveal ended before decoding.
#[derive(Debug)]
enum Stop {
    /// A refusal page with this error.
    Refused(XrpcError),
    /// A fetch revealed nothing; the held versions are offered.
    Fetch(FetchRefusal),
}

impl From<XrpcError> for Stop {
    fn from(e: XrpcError) -> Self {
        Self::Refused(e)
    }
}

fn internal(e: impl std::fmt::Display) -> Stop {
    tracing::error!(event = "reveal_failed", error = %e);
    Stop::Refused(XrpcError::internal())
}

/// A committed `private_view` row.
#[derive(Debug, Clone, Copy)]
struct Committed {
    view_id: i64,
    basis: Basis,
}

/// Whether `(uri, cid)` is held.
async fn held(conn: &mut PgConnection, uri: &str, cid: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM subject_snapshot WHERE uri = $1 AND cid = $2)")
        .bind(uri)
        .bind(cid)
        .fetch_one(conn)
        .await
}

/// A version cairn does not hold: `404 SnapshotPurged` when the DID's data
/// is being or was purged, else `404 VersionNotFound`.
async fn missing(pool: &PgPool, did: &str) -> Stop {
    match crate::purge::marked(pool, did).await {
        Ok(true) => Stop::Refused(crate::purge::snapshot_purged()),
        Ok(false) => Stop::Refused(version_not_held()),
        Err(e) => internal(e),
    }
}

fn row(s: &Session, req: &RevealRequest, cid: &str, basis: Basis) -> NewPrivateView {
    NewPrivateView {
        moderator_did: s.did.clone(),
        subject_uri: req.uri.clone(),
        cid: cid.to_owned(),
        basis: basis.as_str().to_owned(),
        anchor_uri: None,
        relation: None,
        rationale: req.rationale.clone(),
    }
}

/// Steps 1 and 3 for a held version: the row, committed.
async fn reveal_held(
    st: &UiState,
    s: &Session,
    req: &RevealRequest,
    basis: Basis,
) -> Result<Committed, Stop> {
    let did = req.subject.did();
    let cid = {
        let mut c = st.pool.acquire().await.map_err(internal)?;
        match &req.cid {
            Some(cid) if held(&mut c, &req.uri, cid).await.map_err(internal)? => cid.clone(),
            Some(_) => return Err(missing(&st.pool, did).await),
            None => match current_version(&mut c, &req.uri).await.map_err(internal)? {
                Some(v) => v.cid,
                None => return Err(missing(&st.pool, did).await),
            },
        }
    };
    let mut tx = OrderedTx::begin(&st.pool).await.map_err(internal)?;
    let r = async {
        tx.lock_chain_tip().await?;
        // A purge may have removed the version since it was chosen.
        if !held(tx.conn(), &req.uri, &cid).await? {
            return Ok(None);
        }
        let a = append_private_view(&mut tx, &row(s, req, &cid, basis)).await?;
        Ok::<_, TxError>(Some(a.id))
    }
    .await;
    match r {
        Ok(Some(id)) => {
            tx.commit().await.map_err(internal)?;
            Ok(Committed { view_id: id, basis })
        }
        Ok(None) => {
            let _ = tx.rollback().await;
            Err(missing(&st.pool, did).await)
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(internal(e))
        }
    }
}

/// Why a fetch that stored no version revealed nothing.
async fn fetch_refusal(conn: &mut PgConnection, uri: &str, applied: &Applied) -> FetchRefusal {
    if applied.pds_own_takedown {
        return FetchRefusal::OwnTakedown;
    }
    if !applied.completed {
        return FetchRefusal::ReadFailed;
    }
    match live_state(conn, uri).await {
        Ok(Some(l)) if l.deleted_at.is_some() => FetchRefusal::Deleted,
        _ => FetchRefusal::NoVersion,
    }
}

/// Steps 2 and 3 for a reveal-time fetch: the read, then one transaction
/// with the versions and the row, committed.
async fn reveal_fetch(
    st: &UiState,
    s: &Session,
    req: &RevealRequest,
    basis: Basis,
) -> Result<Committed, Stop> {
    let did = req.subject.did();
    let Some(svc) = &st.service else {
        return Err(Stop::Refused(XrpcError::unavailable(
            "RevealFetchUnavailable",
            "cairn cannot read the post's sources here.",
        )));
    };
    // Nothing is read or written for a DID being purged or purged.
    if crate::purge::marked(&st.pool, did)
        .await
        .map_err(internal)?
    {
        return Err(Stop::Refused(crate::purge::snapshot_purged()));
    }
    let outcome = svc.reveal_read(&req.uri, did).await.map_err(internal)?;
    let mut tx = OrderedTx::begin(&st.pool).await.map_err(internal)?;
    enum Next {
        Purged,
        Refused(FetchRefusal),
        NotHeld,
        Row(i64),
    }
    let r = async {
        tx.lock_uri(&req.uri).await?;
        if crate::purge::marked(tx.conn(), did).await? {
            return Ok(Next::Purged);
        }
        let applied = svc.reveal_apply(tx.conn(), &req.uri, did, &outcome).await?;
        if applied.stored.is_empty() {
            return Ok(Next::Refused(
                fetch_refusal(tx.conn(), &req.uri, &applied).await,
            ));
        }
        let cid = match &req.cid {
            Some(c) if held(tx.conn(), &req.uri, c).await? => c.clone(),
            Some(_) => return Ok(Next::NotHeld),
            None => match current_version(tx.conn(), &req.uri).await? {
                Some(v) => v.cid,
                None => return Ok(Next::NotHeld),
            },
        };
        tx.lock_chain_tip().await?;
        crate::outbox::rows::join_uri(&mut tx, &req.uri, did).await?;
        let a = append_private_view(&mut tx, &row(s, req, &cid, basis)).await?;
        Ok::<_, TxError>(Next::Row(a.id))
    }
    .await;
    match r {
        Ok(Next::Row(id)) => {
            tx.commit().await.map_err(internal)?;
            Ok(Committed { view_id: id, basis })
        }
        // The read is still a read: its live state, re-evaluation or
        // failure clock commit; no version was stored and no row written.
        Ok(Next::Refused(why)) => {
            tx.commit().await.map_err(internal)?;
            Err(Stop::Fetch(why))
        }
        Ok(Next::Purged) => {
            let _ = tx.rollback().await;
            Err(Stop::Refused(crate::purge::snapshot_purged()))
        }
        Ok(Next::NotHeld) => {
            let _ = tx.rollback().await;
            Err(Stop::Refused(version_not_held()))
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(internal(e))
        }
    }
}

/// What the reveal page shows of one decoded version: plain data, built in
/// this request from [`decode::reveal`]'s output and dropped with it. Its
/// `Debug` prints nothing of the content.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RevealView {
    /// R's URI.
    pub uri: String,
    /// The version.
    pub cid: String,
    /// `record` or `account`.
    pub basis: String,
    /// The `private_view` row.
    pub view_id: i64,
    /// The record's shape.
    pub form: String,
    /// The text.
    pub text: String,
    /// The merged facets, as JSON text.
    pub facets: String,
    /// The merged embed, as JSON text.
    pub embed: String,
    /// Payload fields dropped for their type.
    pub dropped: Vec<String>,
    /// The re-derived clear fields disagree with the record's.
    pub clear_mismatch: bool,
    /// The accepted quote reference.
    pub quote_ref: String,
    /// A quote only in the payload.
    pub payload_quote: String,
    /// Every blob CID the stored value holds outside `encodedContent`.
    pub held_blobs: Vec<String>,
    /// The decode failed (cairn's own words), else empty.
    pub error: String,
}

impl std::fmt::Debug for RevealView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevealView")
            .field("uri", &self.uri)
            .field("cid", &self.cid)
            .field("view_id", &self.view_id)
            .finish_non_exhaustive()
    }
}

fn json_text(v: Option<&Value>) -> String {
    v.map(|v| serde_json::to_string_pretty(v).unwrap_or_default())
        .unwrap_or_default()
}

impl RevealView {
    fn from_revealed(base: Self, r: &Revealed) -> Self {
        Self {
            form: match r.form {
                Form::Text => "text form",
                Form::EncodedText => "encoded, text-form payload",
                Form::EncodedContent => "encoded, content-form payload",
            }
            .to_owned(),
            text: r.text.clone().unwrap_or_default(),
            facets: json_text(r.facets.as_ref()),
            embed: json_text(r.embed.as_ref()),
            dropped: r.dropped.iter().map(|d| (*d).to_owned()).collect(),
            clear_mismatch: r.clear_mismatch,
            quote_ref: r.quote_ref.clone().unwrap_or_default(),
            payload_quote: r.payload_quote.clone().unwrap_or_default(),
            held_blobs: r.held_blobs.clone(),
            ..base
        }
    }
}

/// The reveal page.
#[derive(Template)]
#[template(path = "reveal.html")]
pub struct RevealTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The revealed version.
    pub r: &'a RevealView,
    /// The action panels, rendered, with the gated choices.
    pub actions: &'a str,
}

/// A fetch that revealed nothing: why, and the versions cairn holds.
#[derive(Template)]
#[template(path = "reveal_refused.html")]
pub struct FetchRefusedTemplate<'a> {
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// R's URI.
    pub uri: &'a str,
    /// The error name.
    pub error: &'a str,
    /// Why.
    pub why: &'a str,
    /// The held versions, newest first.
    pub held: &'a [String],
}

/// The reveal forms on a private post's subject screen (when it has a basis
/// of its own).
#[derive(Template)]
#[template(path = "reveal_forms.html")]
pub struct RevealFormsTemplate<'a> {
    /// The CSRF token.
    pub csrf: &'a str,
    /// R's URI.
    pub uri: &'a str,
    /// The held versions, newest first.
    pub held: &'a [String],
    /// The live state says R was deleted: no "Reveal current version".
    pub deleted: bool,
}

/// The held versions of `uri`, newest first.
///
/// # Errors
///
/// A database error.
pub async fn held_versions(conn: &mut PgConnection, uri: &str) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT cid FROM subject_snapshot WHERE uri = $1 ORDER BY observed_at DESC, id DESC",
    )
    .bind(uri)
    .fetch_all(conn)
    .await
}

/// The reveal forms for `subject` (rendered), or empty when it is not a
/// private post revealable on its own.
///
/// # Errors
///
/// A database error.
pub async fn forms_for(
    pool: &PgPool,
    s: &Session,
    subject: &Subject,
) -> Result<String, sqlx::Error> {
    let Some(uri) = subject.uri() else {
        return Ok(String::new());
    };
    let mut c = pool.acquire().await?;
    if own_basis(&mut c, subject).await?.is_none() {
        return Ok(String::new());
    }
    let held = held_versions(&mut c, &uri).await?;
    let deleted = live_state(&mut c, &uri)
        .await?
        .is_some_and(|l| l.deleted_at.is_some());
    Ok(RevealFormsTemplate {
        csrf: &s.csrf,
        uri: &uri,
        held: &held,
        deleted,
    }
    .render()
    .unwrap_or_default())
}

fn refused(e: &XrpcError) -> Response {
    let b = e.body();
    let msg = b.message.as_deref().unwrap_or(b.error.as_ref());
    no_store(page(e.status(), "refused", &format!("{}: {msg}", b.error)))
}

/// The action panels with the version's gated-field CIDs of the covered set
/// added as gated checkboxes.
async fn panel_with_gated(
    st: &UiState,
    s: &Session,
    subject: &Subject,
    uri: &str,
    held_blobs: &[String],
) -> Result<String, sqlx::Error> {
    let mut panel = ActionPanel::gather(&st.pool, &st.panel, s, subject).await?;
    let covered = {
        let mut c = st.pool.acquire().await?;
        crate::outbox::rows::covered_set(&mut c, uri).await?
    };
    for cid in held_blobs {
        if covered.cids.contains(cid) && !panel.blob_choices.iter().any(|b| &b.cid == cid) {
            panel.blob_choices.push(BlobChoice {
                cid: cid.clone(),
                gated: true,
            });
        }
    }
    if panel.blob_choices.iter().any(|b| b.gated) {
        GATED_CIDS_WARNING.clone_into(&mut panel.choice_warning);
    }
    Ok(ActionPanelTemplate { panel: &panel }
        .render()
        .unwrap_or_default())
}

/// `POST /ui/reveal` (module docs).
pub async fn reveal(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    // Step 1: an active team member of any role.
    let s = match session::current(&st.pool, &headers).await {
        Ok(Some(s)) => s,
        Ok(None) => return refused(&XrpcError::authentication_required()),
        Err(e) => return Error::from(e).into_response(),
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let req = match RevealRequest::parse(&body) {
        Ok(r) => r,
        Err(e) => return refused(&e),
    };
    let basis = {
        let r = async {
            let mut c = st.pool.acquire().await?;
            own_basis(&mut c, &req.subject).await
        };
        match r.await {
            Ok(Some(b)) => b,
            Ok(None) => {
                tracing::info!(event = "reveal_refused", by = %s.did, uri = %req.uri, reason = "no_basis");
                return refused(&not_revealable());
            }
            Err(e) => return Error::from(e).into_response(),
        }
    };
    // Steps 2 and 3.
    let committed = if req.fetch {
        reveal_fetch(&st, &s, &req, basis).await
    } else {
        reveal_held(&st, &s, &req, basis).await
    };
    let committed = match committed {
        Ok(c) => c,
        Err(Stop::Refused(e)) => {
            tracing::info!(event = "reveal_refused", by = %s.did, uri = %req.uri, error = %e);
            return refused(&e);
        }
        Err(Stop::Fetch(why)) => return fetch_refused(&st, &s, &req, why).await,
    };
    tracing::info!(
        event = "private_view_written",
        id = committed.view_id,
        by = %s.did,
        uri = %req.uri,
        basis = committed.basis.as_str()
    );
    // Step 4: the grant, from the committed row only.
    let grant = match PrivateViewGrant::from_committed(&st.pool, committed.view_id).await {
        Ok(g) => g,
        Err(e) => return refused_internal(e),
    };
    // Step 5: the stored version the row names, decoded.
    let block: Option<Vec<u8>> = match sqlx::query_scalar(
        "SELECT value_cbor FROM subject_snapshot WHERE uri = $1 AND cid = $2",
    )
    .bind(grant.subject_uri())
    .bind(grant.cid())
    .fetch_optional(&st.pool)
    .await
    {
        Ok(b) => b,
        Err(e) => return refused_internal(e),
    };
    let Some(block) = block else {
        return refused(&crate::purge::snapshot_purged());
    };
    tracing::info!(event = "reveal_decode", id = grant.view_id());
    let base = RevealView {
        uri: grant.subject_uri().to_owned(),
        cid: grant.cid().to_owned(),
        basis: committed.basis.as_str().to_owned(),
        view_id: grant.view_id(),
        ..RevealView::default()
    };
    let view =
        match decode::reveal(&grant, registry(), grant.subject_uri(), grant.cid(), &block).await {
            Ok(r) => RevealView::from_revealed(base, &r),
            Err(e) => {
                tracing::info!(event = "reveal_decode_failed", id = grant.view_id(), error = %e);
                RevealView {
                    error: format!("The content could not be shown: {e}."),
                    ..base
                }
            }
        };
    // Step 6: render, no-store.
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    let actions = match panel_with_gated(&st, &s, &req.subject, &req.uri, &view.held_blobs).await {
        Ok(a) => a,
        Err(e) => return Error::from(e).into_response(),
    };
    no_store(render(
        StatusCode::OK,
        &RevealTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            r: &view,
            actions: &actions,
        },
    ))
}

fn refused_internal(e: impl std::fmt::Display) -> Response {
    tracing::error!(event = "reveal_failed", error = %e);
    refused(&XrpcError::internal())
}

async fn fetch_refused(
    st: &UiState,
    s: &Session,
    req: &RevealRequest,
    why: FetchRefusal,
) -> Response {
    let (status, error, words) = why.answer();
    tracing::info!(event = "reveal_refused", by = %s.did, uri = %req.uri, error);
    let held = {
        let r = async {
            let mut c = st.pool.acquire().await?;
            held_versions(&mut c, &req.uri).await
        };
        match r.await {
            Ok(h) => h,
            Err(e) => return Error::from(e).into_response(),
        }
    };
    no_store(render(
        status,
        &FetchRefusedTemplate {
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            uri: &req.uri,
            error,
            why: words,
            held: &held,
        },
    ))
}
