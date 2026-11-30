//! A twin's profile, served to prism alone. A twin
//! has no account, so its profile is never written to a PDS; it
//! is served from the twin's own origin, under the auth its label routes
//! use ([`super::kryphocron_twin_router`]: prism's service JWT, `aud` the twin). No
//! public route serves it. prism decides who sees it; prism converts this
//! answer to its own shape.
//!
//! - `GET /xrpc/tools.cairn.labeler.getKryphocronProfile` → `{did,
//!   displayName?, description?, avatar?: {cid, mimeType, size}, banner?,
//!   policies: {labelValues, labelValueDefinitions}, indexedAt}`.
//!   `policies` is what cairn would publish in the twin's service record
//!   (its labeler's definitions), so prism can explain the twin's labels.
//!   `indexedAt` changes only when the rest of the answer does; the answer
//!   carries an `ETag`, and `If-None-Match` with it is `304`.
//! - `GET /xrpc/tools.cairn.labeler.getKryphocronProfileBlob?cid=` → the image's
//!   bytes, its type, `no-store`; `404` for a CID the profile does not name.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use crate::auth::service::ServiceAuth;
use crate::cli::publish_service_record::kryphocron_service_record;
use crate::error::XrpcError;
use crate::model::labeler::Registry;
use crate::model::labeler::profile::{self, Which};

/// The profile's NSID.
pub const GET_KRYPHOCRON_PROFILE: &str = "tools.cairn.labeler.getKryphocronProfile";
/// The image's NSID.
pub const GET_KRYPHOCRON_PROFILE_BLOB: &str = "tools.cairn.labeler.getKryphocronProfileBlob";

/// One twin's profile routes.
#[derive(Clone)]
struct KryphocronTwin {
    pool: PgPool,
    registry: Registry,
    labeler: i64,
    identity: i64,
    auth: Arc<ServiceAuth>,
}

fn no_store(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// The answer without `indexedAt`: `None` when the twin is gone.
fn answer(t: &KryphocronTwin) -> Option<Value> {
    let entry = t.registry.entry(t.labeler)?;
    let l = entry.labeler.get();
    let twin = l.identities.iter().find(|i| i.id == t.identity)?;
    let p = entry
        .profiles
        .get()
        .get(&twin.id)
        .cloned()
        .unwrap_or_default();
    let mut o = Map::new();
    o.insert("did".into(), twin.did.clone().into());
    if let Some(d) = &p.display_name {
        o.insert("displayName".into(), d.clone().into());
    }
    if let Some(d) = &p.description {
        o.insert("description".into(), d.clone().into());
    }
    for w in Which::ALL {
        if let Some(img) = p.image(w) {
            o.insert(
                w.as_str().into(),
                json!({"cid": img.cid, "mimeType": img.mime, "size": img.size}),
            );
        }
    }
    let record = kryphocron_service_record(&entry.definitions.get(), "");
    o.insert("policies".into(), record["policies"].clone());
    Some(Value::Object(o))
}

/// The stable `indexedAt` of an answer whose hash is `etag`: kept while the
/// answer is the same, set to now when it changes.
async fn indexed_at(pool: &PgPool, identity: i64, etag: &str) -> Result<String, sqlx::Error> {
    let at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "INSERT INTO labeler_twin_profile_served (identity_id, etag, indexed_at)
         VALUES ($1, $2, clock_timestamp())
         ON CONFLICT (identity_id) DO UPDATE
         SET etag = EXCLUDED.etag,
             indexed_at = CASE WHEN labeler_twin_profile_served.etag = EXCLUDED.etag
                               THEN labeler_twin_profile_served.indexed_at
                               ELSE EXCLUDED.indexed_at END
         RETURNING indexed_at",
    )
    .bind(identity)
    .bind(etag)
    .fetch_one(pool)
    .await?;
    Ok(crate::model::labels::label_time(at))
}

async fn get_profile(State(t): State<KryphocronTwin>, headers: HeaderMap) -> Response {
    if let Some(r) = super::label::refused(Some(&t.auth), &headers, GET_KRYPHOCRON_PROFILE).await {
        return r;
    }
    let Some(mut body) = answer(&t) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let etag = format!(
        "\"{}\"",
        &hex::encode(Sha256::digest(body.to_string().as_bytes()))[..32]
    );
    let at = match indexed_at(&t.pool, t.identity, &etag).await {
        Ok(a) => a,
        Err(e) => {
            tracing::error!(event = "twin_profile_failed", error = %crate::error::Error::from(e));
            return XrpcError::internal().into_response();
        }
    };
    let tag = HeaderValue::from_str(&etag).expect("hex");
    let matches = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|e| e.trim() == etag || e.trim() == "*"));
    if matches {
        let mut r = no_store(StatusCode::NOT_MODIFIED.into_response());
        r.headers_mut().insert(header::ETAG, tag);
        return r;
    }
    body["indexedAt"] = at.into();
    let mut r = no_store(axum::Json(body).into_response());
    r.headers_mut().insert(header::ETAG, tag);
    r
}

#[derive(Deserialize)]
struct BlobQuery {
    cid: Option<String>,
}

async fn get_blob(
    State(t): State<KryphocronTwin>,
    headers: HeaderMap,
    Query(q): Query<BlobQuery>,
) -> Response {
    if let Some(r) =
        super::label::refused(Some(&t.auth), &headers, GET_KRYPHOCRON_PROFILE_BLOB).await
    {
        return r;
    }
    let not_found = || {
        no_store(
            (
                StatusCode::NOT_FOUND,
                axum::Json(json!({"error": "BlobNotFound", "message": "No such image"})),
            )
                .into_response(),
        )
    };
    let Some(cid) = q.cid else {
        return XrpcError::invalid_request("cid is required").into_response();
    };
    let Some(entry) = t.registry.entry(t.labeler) else {
        return not_found();
    };
    let p = entry
        .profiles
        .get()
        .get(&t.identity)
        .cloned()
        .unwrap_or_default();
    let Some(which) = Which::ALL
        .into_iter()
        .find(|w| p.image(*w).is_some_and(|i| i.cid == cid))
    else {
        return not_found();
    };
    match profile::image(&t.pool, t.identity, which).await {
        Ok(Some((bytes, mime))) if profile::blob_cid(&bytes) == cid => no_store(
            (
                [
                    (header::CONTENT_TYPE, mime),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_owned()),
                ],
                bytes,
            )
                .into_response(),
        ),
        Ok(_) => not_found(),
        Err(e) => {
            tracing::error!(event = "twin_profile_failed", error = %crate::error::Error::from(e));
            XrpcError::internal().into_response()
        }
    }
}

/// The two routes of twin `identity` of labeler `labeler`, under `auth`.
pub fn routes(
    pool: &PgPool,
    registry: &Registry,
    labeler: i64,
    identity: i64,
    auth: Arc<ServiceAuth>,
) -> Router {
    Router::new()
        .route(&format!("/xrpc/{GET_KRYPHOCRON_PROFILE}"), get(get_profile))
        .route(
            &format!("/xrpc/{GET_KRYPHOCRON_PROFILE_BLOB}"),
            get(get_blob),
        )
        .with_state(KryphocronTwin {
            pool: pool.clone(),
            registry: registry.clone(),
            labeler,
            identity,
            auth,
        })
}
