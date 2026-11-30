//! Capturing a kryphocron post cairn does not hold yet.
//!
//! cairn decodes every kryphocron post it captured where it shows it
//! ([`crate::decode`]); there is no per-view step. A post a listing names
//! that cairn has not captured (a direct reply or quoting post from prism,
//! one of an account's kryphocron posts, a parent or quote of a captured post)
//! is offered **Capture**: `POST /ui/capture` (CSRF; every value in the body)
//! with `uri` (a kryphocron-tier post) and, for a context entry, `anchor` and
//! `relation`. The server, in order:
//!
//! 1. the session is a member of the moderation team, any role, else
//!    `401`; then the basis: a `moderation_event` on R's subject key or on
//!    R's author's account ([`own_basis`], [`account_basis`]), or an anchor A
//!    with a basis of its own and the named edge (`parent`, `root` or
//!    `quote` on A's stored versions, a quote in A's decoded content
//!    included; `reply` or `quoted_by` on R's versions, the ones just read
//!    included); neither is `403 NotRevealable`;
//! 2. reads R's versions outside any transaction
//!    ([`super::service::UiService::reveal_read`]: the worker's source
//!    order, not a capture read);
//! 3. one transaction: R's per-URI lock, the purge check, the read applied
//!    with each version stored `source = 'reveal_fetch'`, the live state and
//!    the re-evaluation, the blob join to an applied takedown of R; commit;
//! 4. `303` to R's subject screen, where the version shows decoded.
//!
//! A read that stored no version (a failed read, the post deleted or under
//! cairn's takedown) still applies in its own transaction, and the page says
//! why. Nothing decoded is stored or logged, and nothing here writes
//! an audit row: showing a captured post is not an audited act.

use askama::Template;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::Value;
use sqlx::{PgConnection, PgPool};

use super::session::{self, Session};
use super::{UiState, csrf_field, csrf_refusal, no_store, page, render, see_other};
use crate::clients::pds::RecordAnswer;
use crate::db::{OrderedTx, TxError};
use crate::error::{Error, XrpcError};
use crate::model::context::{self, Relation};
use crate::model::record::{check_version, decode_block, value_to_json};
use crate::model::snapshot::chain::{Answer, Applied, IndexAnswer, ReadOutcome};
use crate::model::snapshot::live_state;
use crate::model::subject::{Subject, sql};

/// The capture form's target.
pub const CAPTURE_PATH: &str = "/ui/capture";

/// Why a post may be captured on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    /// An event on R's own subject key.
    Record,
    /// An event on R's author's account.
    Account,
}

/// R's own basis, record before account: from the append-only event
/// log only, any event type, any creator. R is a kryphocron post, or an open
/// Umbrae post or repost (its author's account is the account);
/// any other subject has none.
///
/// # Errors
///
/// A database error.
pub async fn own_basis(
    conn: &mut PgConnection,
    subject: &Subject,
) -> Result<Option<Basis>, sqlx::Error> {
    let umbrae = subject
        .umbrae_uri()
        .is_some_and(crate::model::subject::UmbraeUri::is_open);
    if !subject.is_kryphocron_post() && !umbrae {
        return Ok(None);
    }
    let key = subject.event_key();
    let er = key.pred("er");
    let (record, account): (bool, bool) = er
        .bind(
            sqlx::query_as(&format!(
                "SELECT EXISTS (SELECT 1 FROM moderation_event er WHERE {} AND {}),
                        EXISTS (SELECT 1 FROM moderation_event ea
                                WHERE ea.subject_did = $1 AND {} AND {})",
                er.render(2),
                crate::model::hosting::not_hosting_sql("er"),
                sql::account_event_sql("ea"),
                crate::model::hosting::not_hosting_sql("ea"),
            ))
            .bind(subject.did()),
        )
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

/// `403 NotRevealable`.
pub fn not_revealable() -> XrpcError {
    XrpcError::new(
        StatusCode::FORBIDDEN,
        "NotRevealable",
        Some("this post has no basis in cairn's log"),
    )
}

/// A parsed capture request.
#[derive(Debug, Clone)]
struct CaptureRequest {
    subject: Subject,
    uri: String,
    /// A context entry's anchor and relation.
    anchor: Option<(Subject, String, Relation)>,
}

fn get<'a>(fields: &'a [(String, String)], name: &str) -> &'a str {
    fields
        .iter()
        .find(|(k, _)| k == name)
        .map_or("", |(_, v)| v.as_str())
}

impl CaptureRequest {
    fn parse(body: &[u8]) -> Result<Self, XrpcError> {
        let fields: Vec<(String, String)> = url::form_urlencoded::parse(body)
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let subject = Subject::record(get(&fields, "uri"))
            .ok()
            .filter(Subject::is_kryphocron_post)
            .ok_or_else(not_revealable)?;
        let uri = subject.to_param();
        let anchor = match (
            Some(get(&fields, "anchor").trim()).filter(|a| !a.is_empty()),
            Relation::parse(get(&fields, "relation").trim()),
        ) {
            (Some(a), Some(relation)) => Some(
                Subject::record(a)
                    .ok()
                    .filter(Subject::is_kryphocron_post)
                    .map(|s| {
                        let u = s.to_param();
                        (s, u, relation)
                    })
                    .ok_or_else(not_revealable)?,
            ),
            _ => None,
        };
        Ok(Self {
            subject,
            uri,
            anchor,
        })
    }
}

/// Why a capture stored nothing: the page says why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchRefusal {
    /// The read failed (a failed read, an answer for another URI or not a
    /// kryphocron-tier record).
    ReadFailed,
    /// The author's PDS reported the post deleted.
    Deleted,
    /// The post is under cairn's takedown: prism removed it and the PDS
    /// refuses it.
    OwnTakedown,
    /// E5 answered without the post and the author's DID did not resolve,
    /// so the author's PDS could not be read.
    DidUnresolved,
    /// E5 answered without the post and the author's PDS read failed.
    PdsFailed,
    /// The read completed but no version passed the CID check.
    NoVersion,
}

impl FetchRefusal {
    /// The status and the page's words.
    pub fn answer(self) -> (StatusCode, &'static str, &'static str) {
        match self {
            Self::ReadFailed => (
                StatusCode::BAD_GATEWAY,
                "CaptureFailed",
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
            Self::DidUnresolved => (
                StatusCode::BAD_GATEWAY,
                "CaptureFailed",
                "The author's DID did not resolve, so the author's PDS could not be read.",
            ),
            Self::PdsFailed => (
                StatusCode::BAD_GATEWAY,
                "CaptureFailed",
                "prism does not hold the post and the author's PDS could not be read.",
            ),
            Self::NoVersion => (
                StatusCode::BAD_GATEWAY,
                "CaptureFailed",
                "No version read passed the CID check.",
            ),
        }
    }
}

/// `(cid, value)` of every stored version of `uri`.
async fn stored_values(
    conn: &mut PgConnection,
    uri: &str,
) -> Result<Vec<(Vec<u8>, Value)>, sqlx::Error> {
    let rows: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT value_cbor FROM subject_snapshot WHERE uri = $1")
            .bind(uri)
            .fetch_all(conn)
            .await?;
    Ok(rows
        .into_iter()
        .filter_map(|b| {
            let v = decode_block(&b).ok().map(|v| value_to_json(&v))?;
            Some((b, v))
        })
        .collect())
}

/// The anchor-side edges (`parent`, `root`, `quote`) on A's stored versions;
/// a quote counts from the clear `quote`, the record-level `embed` or the
/// decoded content.
async fn anchor_edge(
    conn: &mut PgConnection,
    a: &str,
    r: &str,
    relation: Relation,
) -> Result<bool, sqlx::Error> {
    for (block, v) in stored_values(&mut *conn, a).await? {
        let hit = match relation {
            Relation::Parent => context::reply_parent(&v) == Some(r),
            Relation::Root => context::reply_root(&v) == Some(r),
            Relation::Quote | Relation::ViaReveal => {
                context::quote_reference(&v).0.as_deref() == Some(r)
                    || match crate::decode::decode(crate::decode::registry(), a, &block).await {
                        Ok(d) => {
                            context::embed_quote(d.embed.as_ref()).as_deref() == Some(r)
                                || d.quote_ref.as_deref() == Some(r)
                        }
                        Err(_) => false,
                    }
            }
            _ => false,
        };
        if hit {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The R-side edges (`reply`, `quoted_by`) on `values` (V(R)).
fn r_edge<'a>(values: impl IntoIterator<Item = &'a Value>, a: &str, relation: Relation) -> bool {
    values.into_iter().any(|v| match relation {
        Relation::Reply => context::reply_parent(v) == Some(a),
        Relation::QuotedBy => context::quote_reference(v).0.as_deref() == Some(a),
        _ => false,
    })
}

/// The values a read gave that pass the CID check.
fn fetched_values(outcome: &ReadOutcome) -> Vec<Value> {
    let mut out = Vec::new();
    for a in &outcome.answers {
        match a {
            Answer::Index(IndexAnswer::Versions { versions, .. }) => {
                for v in versions {
                    if check_version(&v.value.0, Some(&v.cid)).is_ok() {
                        out.push(v.value.0.clone());
                    }
                }
            }
            Answer::Pds(read, _) => {
                if let RecordAnswer::Version(v) = &read.outcome
                    && check_version(&v.value.0, v.cid.as_deref()).is_ok()
                {
                    out.push(v.value.0.clone());
                }
            }
            _ => {}
        }
    }
    out
}

/// `outcome` without its versions: a refused context capture still applies
/// its completed read (live state, re-evaluation) but stores no version.
fn without_versions(outcome: &ReadOutcome) -> ReadOutcome {
    let mut o = outcome.clone();
    o.answers.retain(
        |a| !matches!(a, Answer::Pds(read, _) if matches!(read.outcome, RecordAnswer::Version(_))),
    );
    for a in &mut o.answers {
        if let Answer::Index(IndexAnswer::Versions { versions, .. }) = a {
            versions.clear();
        }
    }
    o
}

/// Why a read that stored no version captured nothing.
async fn fetch_refusal(
    conn: &mut PgConnection,
    uri: &str,
    outcome: &ReadOutcome,
    applied: &Applied,
) -> FetchRefusal {
    if applied.pds_own_takedown {
        return FetchRefusal::OwnTakedown;
    }
    if !applied.completed {
        return FetchRefusal::ReadFailed;
    }
    if let Ok(Some(l)) = live_state(conn, uri).await
        && l.deleted_at.is_some()
    {
        return FetchRefusal::Deleted;
    }
    let pds_failed = outcome.answers.iter().any(
        |a| matches!(a, Answer::Pds(read, _) if matches!(read.outcome, RecordAnswer::Failed(_))),
    );
    match (pds_failed, outcome.pds_host.is_none()) {
        (true, true) => FetchRefusal::DidUnresolved,
        (true, false) => FetchRefusal::PdsFailed,
        _ => FetchRefusal::NoVersion,
    }
}

/// Whether `did` has the account basis: an event on its account subject.
///
/// # Errors
///
/// A database error.
pub async fn account_basis(conn: &mut PgConnection, did: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(&format!(
        "SELECT EXISTS (SELECT 1 FROM moderation_event
                        WHERE subject_did = $1 AND {} AND {})",
        sql::account_event_sql(""),
        crate::model::hosting::not_hosting_sql(""),
    ))
    .bind(did)
    .fetch_one(conn)
    .await
}

/// What step 1 decided.
enum Decided {
    /// R has a basis of its own: no edge to check.
    Own,
    /// A context capture: the R-side edge (`reply`, `quoted_by`) is checked
    /// after the read; the anchor-side one already held.
    Context { r_side: bool },
}

async fn decide(pool: &PgPool, req: &CaptureRequest) -> Result<Decided, XrpcError> {
    let db = |e: sqlx::Error| {
        tracing::error!(event = "capture_failed", error = %e);
        XrpcError::internal()
    };
    let mut c = pool.acquire().await.map_err(db)?;
    if own_basis(&mut c, &req.subject).await.map_err(db)?.is_some() {
        return Ok(Decided::Own);
    }
    let Some((a, a_uri, relation)) = &req.anchor else {
        return Err(not_revealable());
    };
    if *a_uri == req.uri || own_basis(&mut c, a).await.map_err(db)?.is_none() {
        return Err(not_revealable());
    }
    match relation {
        Relation::Reply | Relation::QuotedBy => Ok(Decided::Context { r_side: true }),
        rel => {
            if anchor_edge(&mut c, a_uri, &req.uri, *rel)
                .await
                .map_err(db)?
            {
                Ok(Decided::Context { r_side: false })
            } else {
                Err(not_revealable())
            }
        }
    }
}

fn refused(e: &XrpcError) -> Response {
    let b = e.body();
    let msg = b.message.as_deref().unwrap_or(b.error.as_ref());
    no_store(page(e.status(), "refused", &format!("{}: {msg}", b.error)))
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!(event = "capture_failed", error = %e);
    refused(&XrpcError::internal())
}

/// A capture that stored nothing: why, and the versions cairn holds.
#[derive(Template)]
#[template(path = "capture_refused.html")]
pub struct CaptureRefusedTemplate<'a> {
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
}

fn fetch_refused(s: &Session, uri: &str, why: FetchRefusal) -> Response {
    let (status, error, words) = why.answer();
    tracing::info!(event = "capture_refused", by = %s.did, uri = %uri, error);
    no_store(render(
        status,
        &CaptureRefusedTemplate {
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            uri,
            error,
            why: words,
        },
    ))
}

/// `POST /ui/capture` (module docs).
pub async fn capture(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match session::current(&st.pool, &headers).await {
        Ok(Some(s)) => s,
        Ok(None) => return refused(&XrpcError::authentication_required()),
        Err(e) => return Error::from(e).into_response(),
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    match crate::auth::roles::on_moderation_team(&st.pool, &s.did).await {
        Ok(true) => {}
        Ok(false) => return refused(&XrpcError::authentication_required()),
        Err(e) => return Error::from(e).into_response(),
    }
    let req = match CaptureRequest::parse(&body) {
        Ok(r) => r,
        Err(e) => return refused(&e),
    };
    let decided = match decide(&st.pool, &req).await {
        Ok(d) => d,
        Err(e) => {
            tracing::info!(event = "capture_refused", by = %s.did, uri = %req.uri, error = %e);
            return refused(&e);
        }
    };
    let did = req.subject.did();
    let Some(svc) = &st.service else {
        return refused(&XrpcError::unavailable(
            "CaptureUnavailable",
            "cairn cannot read the post's sources here.",
        ));
    };
    // Nothing is read or written for a DID being purged or purged.
    match crate::purge::marked(&st.pool, did).await {
        Ok(false) => {}
        Ok(true) => return refused(&crate::purge::snapshot_purged()),
        Err(e) => return internal(e),
    }
    let outcome = match svc.reveal_read(&req.uri, did).await {
        Ok(o) => o,
        Err(e) => return internal(e),
    };
    let edge_holds = match (&decided, &req.anchor) {
        (Decided::Context { r_side: true }, Some((_, a_uri, relation))) => {
            let held = match st.pool.acquire().await {
                Ok(mut c) => match stored_values(&mut c, &req.uri).await {
                    Ok(h) => h,
                    Err(e) => return internal(e),
                },
                Err(e) => return internal(e),
            };
            let read = fetched_values(&outcome);
            r_edge(
                held.iter().map(|(_, v)| v).chain(read.iter()),
                a_uri,
                *relation,
            )
        }
        _ => true,
    };
    let outcome = if edge_holds {
        outcome
    } else {
        without_versions(&outcome)
    };
    enum Next {
        Purged,
        Refused(FetchRefusal),
        NoEdge,
        Stored,
    }
    let mut tx = match OrderedTx::begin(&st.pool).await {
        Ok(t) => t,
        Err(e) => return internal(e),
    };
    let r = async {
        tx.lock_uri(&req.uri).await?;
        if crate::purge::marked(tx.conn(), did).await? {
            return Ok(Next::Purged);
        }
        let applied = svc.reveal_apply(tx.conn(), &req.uri, did, &outcome).await?;
        if !edge_holds {
            return Ok(Next::NoEdge);
        }
        if applied.stored.is_empty() {
            return Ok(Next::Refused(
                fetch_refusal(tx.conn(), &req.uri, &outcome, &applied).await,
            ));
        }
        crate::outbox::rows::join_uri(&mut tx, &req.uri, did).await?;
        Ok::<_, TxError>(Next::Stored)
    }
    .await;
    match r {
        Ok(Next::Purged) => {
            let _ = tx.rollback().await;
            refused(&crate::purge::snapshot_purged())
        }
        Ok(next) => {
            if let Err(e) = tx.commit().await {
                return internal(e);
            }
            match next {
                Next::Stored => {
                    tracing::info!(event = "capture_stored", by = %s.did, uri = %req.uri);
                    no_store(see_other(&crate::ui::nav::subject_href(&req.uri)))
                }
                Next::Refused(why) => fetch_refused(&s, &req.uri, why),
                _ => refused(&not_revealable()),
            }
        }
        Err(e) => {
            let _ = tx.rollback().await;
            internal(e)
        }
    }
}
