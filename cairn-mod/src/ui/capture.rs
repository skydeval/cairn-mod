//! Capturing an open kryphocron post cairn does not hold yet.
//!
//! A kryphocron post a report opened ([`crate::model::opened`]) that cairn
//! has not captured is offered **Capture**: `POST /ui/capture` (CSRF) with
//! `uri`. The server, in order:
//!
//! 1. the session is a member of the moderation team, any role, else `401`;
//!    then the post is one the member may read, else `403 NotRevealable`,
//!    with nothing read or written;
//! 2. reads its versions outside any transaction
//!    ([`super::service::UiService::reveal_read`]: the worker's source
//!    order, not a capture read);
//! 3. one transaction: its per-URI lock, the purge check, the read applied
//!    with each version stored `source = 'reveal_fetch'`, the live state and
//!    the re-evaluation, the blob join to an applied takedown of it; commit;
//! 4. `303` to its subject screen, where the version shows decoded.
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
use sqlx::PgConnection;

use super::session::{self, Session};
use super::{UiState, csrf_field, csrf_refusal, no_store, page, render, see_other};
use crate::clients::pds::RecordAnswer;
use crate::db::{OrderedTx, TxError};
use crate::error::{Error, XrpcError};
use crate::model::opened::{self, Reader};
use crate::model::snapshot::chain::{Answer, Applied, ReadOutcome};
use crate::model::snapshot::live_state;
use crate::model::subject::Subject;

/// The capture form's target.
pub const CAPTURE_PATH: &str = "/ui/capture";

/// `403 NotRevealable`: the post is closed, or not a kryphocron post.
pub fn not_revealable() -> XrpcError {
    XrpcError::new(
        StatusCode::FORBIDDEN,
        "NotRevealable",
        Some(opened::CLOSED_WORDS),
    )
}

/// The kryphocron post a capture names.
fn named(body: &[u8]) -> Option<Subject> {
    let uri = url::form_urlencoded::parse(body)
        .find(|(k, _)| k == "uri")
        .map(|(_, v)| v.into_owned())?;
    Subject::record(&uri)
        .ok()
        .filter(Subject::is_kryphocron_post)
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
    let Some(subject) = named(&body) else {
        return refused(&not_revealable());
    };
    let open = async {
        let mut c = st.pool.acquire().await?;
        opened::may_read(&mut c, Reader::Member(&s.did), &subject).await
    };
    match open.await {
        Ok(true) => {}
        Ok(false) => {
            tracing::info!(event = "capture_refused", by = %s.did, error = "NotRevealable");
            return refused(&not_revealable());
        }
        Err(e) => return internal(e),
    }
    let uri = subject.to_param();
    let did = subject.did();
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
    let outcome = match svc.reveal_read(&uri, did).await {
        Ok(o) => o,
        Err(e) => return internal(e),
    };
    enum Next {
        Purged,
        Refused(FetchRefusal),
        Stored,
    }
    let mut tx = match OrderedTx::begin(&st.pool).await {
        Ok(t) => t,
        Err(e) => return internal(e),
    };
    let r = async {
        tx.lock_uri(&uri).await?;
        if crate::purge::marked(tx.conn(), did).await? {
            return Ok(Next::Purged);
        }
        let applied = svc.reveal_apply(tx.conn(), &uri, did, &outcome).await?;
        if applied.stored.is_empty() {
            return Ok(Next::Refused(
                fetch_refusal(tx.conn(), &uri, &outcome, &applied).await,
            ));
        }
        crate::outbox::rows::join_uri(&mut tx, &uri, did).await?;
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
                    tracing::info!(event = "capture_stored", by = %s.did, uri = %uri);
                    no_store(see_other(&crate::ui::nav::subject_href(&uri)))
                }
                Next::Refused(why) => fetch_refused(&s, &uri, why),
                Next::Purged => refused(&crate::purge::snapshot_purged()),
            }
        }
        Err(e) => {
            let _ = tx.rollback().await;
            internal(e)
        }
    }
}
