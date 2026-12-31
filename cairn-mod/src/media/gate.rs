//! The three media routes and their gates.
//!
//! - `GET /ui/media/kryphocron/<did>/<cid>`: a decoded kryphocron post's media.
//!   Served only to a member of the moderation team, for a CID that a stored
//!   version of an open kryphocron post of that DID references, held or decoded
//!   ([`super::kryphocron::kryphocron_refs`]).
//! - `GET /ui/media/public/<did>/<cid>`: served only for a CID that a stored
//!   version of an `app.bsky.*` record of that DID references anywhere in
//!   its value ([`public_refs`]). A `postPrivate` ref never qualifies.
//! - `GET /ui/media/umbrae/<did>/<cid>`: an Umbrae post's media. Served only
//!   to a member of the moderation team, for a CID that a stored version of
//!   an open Umbrae post by that DID references ([`umbrae_refs`]), and fetched
//!   from prism alone ([`umbrae_route`]).
//!
//! Order, on each: an HTTP/1.0 request is `505` with no body (a media body is
//! never close-delimited; a `stubs` build can switch this off for a
//! positive control test, `[dev] media_allow_http10`); `HEAD` and every
//! other method are `405` (an explicit `HEAD` handler, since axum's `get`
//! would answer it); then a
//! signed-in session of an active member, else `401`, before any lookup;
//! then the gate, else `404`. Only a request that passed its gate reaches
//! [`super::Serve`] (or, on the Umbrae route, prism), so no slot, fetch or
//! refusal that needs no fetch is reached by a request that would be
//! refused anyway. Refusals carry no body.
//!
//! The two guarded routes write the openings log's entry ([`log_opening`])
//! once the gate passed: the kryphocron route before it streams, the Umbrae
//! route once it holds the checked bytes.
//!
//! **Logging.** The request is logged by path prefix only
//! (`media_request`), with no token, DID, CID or byte count.

use std::collections::BTreeMap;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Version, header};
use axum::response::{IntoResponse, Response};
use sqlx::PgPool;
use tokio::time::Instant;

use super::kind::{HEAD_BYTES, MediaType};
use super::kryphocron::{KRYPHOCRON_PREFIX, kryphocron_refs};
use super::umbrae_blobs::{UMBRAE_PREFIX, umbrae_refs};
use super::{MediaRequest, PathKind};
use crate::clients::hydration::MediaUrl;
use crate::model::cid::BlobCid;
use crate::model::opened::Reader;
use crate::model::openings;
use crate::model::record::{Declared, blob_refs, decode_block};
use crate::ui::UiState;
use crate::ui::session;

/// The public route's prefix.
pub const PUBLIC_PREFIX: &str = "/ui/media/public/";

/// A refusal: `status`, no body, `no-store`.
pub fn refusal(status: StatusCode) -> Response {
    let mut r = status.into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `503` "busy", with `Retry-After`.
pub fn busy() -> Response {
    let mut r = refusal(StatusCode::SERVICE_UNAVAILABLE);
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
    r
}

/// Set every media response's headers: the detected type,
/// `nosniff`, an inline disposition (`<cid>.<ext>` on the public path,
/// `media.<ext>` on the kryphocron path, so no header carries a kryphocron CID), the
/// sandbox CSP, `same-origin` CORP and `no-store`.
pub fn set_headers(h: &mut HeaderMap, ty: MediaType, path: PathKind, cid: &BlobCid) {
    let name = match path {
        PathKind::Public => format!("{}.{}", cid.canonical(), ty.ext()),
        PathKind::Kryphocron | PathKind::Umbrae => format!("media.{}", ty.ext()),
    };
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ty.mime()));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!("inline; filename=\"{name}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

/// The refs to blobs in the stored `app.bsky.*` versions of `did`, with
/// their declared facts: the CIDs the public path serves for that DID.
///
/// # Errors
///
/// A database error.
pub async fn public_refs(
    pool: &PgPool,
    did: &str,
) -> Result<BTreeMap<BlobCid, Declared>, sqlx::Error> {
    let prefix = format!("at://{did}/app.bsky.");
    let rows: Vec<(String, Vec<u8>)> =
        sqlx::query_as("SELECT uri, value_cbor FROM subject_snapshot WHERE did = $1")
            .bind(did)
            .fetch_all(pool)
            .await?;
    let mut out: BTreeMap<BlobCid, Declared> = BTreeMap::new();
    for (uri, block) in rows {
        if !uri.starts_with(&prefix) {
            continue;
        }
        let Ok(value) = decode_block(&block) else {
            continue;
        };
        for (cid, d) in blob_refs(&value) {
            let e = out.entry(cid).or_default();
            e.mime_types.extend(d.mime_types);
            e.size = e.size.or(d.size);
        }
    }
    Ok(out)
}

/// How a hydrated view's media URL is shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shown {
    /// Rewritten to cairn's public path.
    Public(String),
    /// "media not shown here", with the CID when the URL names one.
    NotShown(Option<String>),
}

/// "media not shown here".
pub const NOT_SHOWN_HERE: &str = "media not shown here";

/// The public path of `(did, cid)`.
pub fn public_path(did: &str, cid: &BlobCid) -> String {
    format!("{PUBLIC_PREFIX}{did}/{}", cid.canonical())
}

/// Rewrite each media URL of a hydrated view by `did` (the view's author):
/// to the public path when its CID qualifies there (`qualifying`, from
/// [`public_refs`]), else "media not shown here". A URL is never rendered
/// as it came.
pub fn rewrite(
    media: &[MediaUrl],
    did: &str,
    qualifying: &BTreeMap<BlobCid, Declared>,
) -> Vec<(String, Shown)> {
    media
        .iter()
        .map(|m| {
            let cid = m.cid.as_deref().and_then(|c| BlobCid::parse(c).ok());
            let shown = match cid {
                Some(c) if qualifying.contains_key(&c) => Shown::Public(public_path(did, &c)),
                Some(c) => Shown::NotShown(Some(c.canonical())),
                None => Shown::NotShown(None),
            };
            (m.pointer.clone(), shown)
        })
        .collect()
}

fn log_request(path: PathKind) {
    let prefix = match path {
        PathKind::Kryphocron => KRYPHOCRON_PREFIX,
        PathKind::Public => PUBLIC_PREFIX,
        PathKind::Umbrae => UMBRAE_PREFIX,
    };
    tracing::info!(event = "media_request", path = prefix);
}

/// Whether `version` (below HTTP/1.1) is answered anyway: only HTTP/1.0,
/// only in a `stubs` build with `[dev] media_allow_http10`. A build
/// without the feature has no such switch.
#[cfg_attr(not(feature = "stubs"), allow(unused_variables))]
fn http10_allowed(st: &UiState, version: Version) -> bool {
    #[cfg(feature = "stubs")]
    if st.media.allow_http10 {
        return version == Version::HTTP_10;
    }
    false
}

/// The checks before any lookup: the protocol version and the session.
async fn pre_gate(
    st: &UiState,
    version: Version,
    headers: &HeaderMap,
) -> Result<session::Session, Response> {
    if version < Version::HTTP_11 && !http10_allowed(st, version) {
        return Err(refusal(StatusCode::HTTP_VERSION_NOT_SUPPORTED));
    }
    match session::current(&st.pool, headers).await {
        Ok(Some(s)) => Ok(s),
        Ok(None) => Err(refusal(StatusCode::UNAUTHORIZED)),
        Err(e) => {
            tracing::error!(event = "media_session_failed", error = %crate::error::Error::from(e));
            Err(refusal(StatusCode::INTERNAL_SERVER_ERROR))
        }
    }
}

/// Write the openings log's entry for media that `posts` name
/// ([`openings::image`]): most often none, as the page showing the media wrote
/// its own. A failed write is a `500`, and nothing is served.
async fn log_opening(pool: &PgPool, member: &str, posts: &[String]) -> Result<(), Response> {
    let wrote = async {
        let mut conn = pool.acquire().await?;
        openings::image(&mut conn, member, posts).await
    };
    wrote.await.map_err(|e| {
        tracing::error!(event = "media_opening_failed", error = %crate::error::Error::from(e));
        refusal(StatusCode::INTERNAL_SERVER_ERROR)
    })
}

fn range_of(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// `GET /ui/media/kryphocron/<did>/<cid>`.
pub async fn kryphocron_route(
    State(st): State<UiState>,
    Path((did, cid)): Path<(String, String)>,
    version: Version,
    headers: HeaderMap,
) -> Response {
    log_request(PathKind::Kryphocron);
    let s = match pre_gate(&st, version, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Ok(cid) = BlobCid::parse(&cid) else {
        return refusal(StatusCode::NOT_FOUND);
    };
    let gate = async {
        let reader = Reader::Member(&s.did);
        Ok::<_, sqlx::Error>(kryphocron_refs(&st.pool, reader, &did).await?.remove(&cid))
    };
    let r = match gate.await {
        Ok(Some(r)) => r,
        Ok(None) => return refusal(StatusCode::NOT_FOUND),
        Err(e) => {
            tracing::error!(event = "media_gate_failed", error = %crate::error::Error::from(e));
            return refusal(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    if let Err(r) = log_opening(&st.pool, &s.did, &r.posts).await {
        return r;
    }
    st.media
        .serve
        .serve(MediaRequest {
            did,
            cid,
            declared: r.declared,
            path: PathKind::Kryphocron,
            stored_value: r.stored_value,
            range: range_of(&headers),
            session: s.key(),
            hard_end: None,
            arrived: Instant::now(),
        })
        .await
}

/// `GET /ui/media/public/<did>/<cid>`.
pub async fn public_route(
    State(st): State<UiState>,
    Path((did, cid)): Path<(String, String)>,
    version: Version,
    headers: HeaderMap,
) -> Response {
    log_request(PathKind::Public);
    let s = match pre_gate(&st, version, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Ok(cid) = BlobCid::parse(&cid) else {
        return refusal(StatusCode::NOT_FOUND);
    };
    let refs = match public_refs(&st.pool, &did).await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(event = "media_gate_failed", error = %crate::error::Error::from(e));
            return refusal(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let Some(declared) = refs.get(&cid).cloned() else {
        return refusal(StatusCode::NOT_FOUND);
    };
    st.media
        .serve
        .serve(MediaRequest {
            did,
            cid,
            declared,
            path: PathKind::Public,
            stored_value: true,
            range: range_of(&headers),
            session: s.key(),
            hard_end: None,
            arrived: Instant::now(),
        })
        .await
}

/// `GET /ui/media/umbrae/<did>/<cid>`: an Umbrae post's media. The
/// kryphocron route's gate (a member of the moderation team), with the refs
/// of the stored versions of the DID's open Umbrae posts ([`umbrae_refs`]); `404` while
/// Umbrae-post reads are off. Its one fetch is prism's `getUmbraeBlob`
/// for a stored version that references the CID, the CID checked against
/// the bytes and the type against the allowlist. A whole response: no
/// range, and no other source.
pub async fn umbrae_route(
    State(st): State<UiState>,
    Path((did, cid)): Path<(String, String)>,
    version: Version,
    headers: HeaderMap,
) -> Response {
    log_request(PathKind::Umbrae);
    let s = match pre_gate(&st, version, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Ok(cid) = BlobCid::parse(&cid) else {
        return refusal(StatusCode::NOT_FOUND);
    };
    if !st.media.umbrae.reads() {
        return refusal(StatusCode::NOT_FOUND);
    }
    let gate = async {
        let reader = Reader::Member(&s.did);
        Ok::<_, sqlx::Error>(umbrae_refs(&st.pool, reader, &did).await?.remove(&cid))
    };
    let posts = match gate.await {
        Ok(Some(p)) => p,
        Ok(None) => return refusal(StatusCode::NOT_FOUND),
        Err(e) => {
            tracing::error!(event = "media_gate_failed", error = %crate::error::Error::from(e));
            return refusal(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    // prism serves the blobs of Umbrae posts only (a repost has none).
    let Some(uri) = posts
        .first()
        .and_then(|u| crate::model::subject::UmbraeUri::parse_post(u))
    else {
        return refusal(StatusCode::NOT_FOUND);
    };
    let Some(bytes) = st.media.umbrae.get(&uri, &cid).await else {
        return busy();
    };
    let digest: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&bytes).into();
    if &digest != cid.digest() {
        tracing::warn!(event = "blob_cid_mismatch", path = UMBRAE_PREFIX);
        return refusal(StatusCode::NOT_FOUND);
    }
    let Some(ty) = MediaType::detect(&bytes[..bytes.len().min(HEAD_BYTES)]) else {
        return refusal(StatusCode::NOT_FOUND);
    };
    if let Err(r) = log_opening(&st.pool, &s.did, &posts).await {
        return r;
    }
    let mut r = axum::body::Body::from(bytes).into_response();
    set_headers(r.headers_mut(), ty, PathKind::Umbrae, &cid);
    r
}

/// `HEAD` (and, through the method router, every method but `GET`): `405`.
pub async fn method_refused() -> Response {
    refusal(StatusCode::METHOD_NOT_ALLOWED)
}
