//! Two reads of the team on one moderation labeler's public origin,
//! served by every moderation labeler's public
//! origin (the primary's is the main origin), the surface its `emitEvent`
//! is on; never by a twin's or a labels-only labeler's. Each answers for
//! that origin's labeler, [`super::AppState::origin`].
//!
//! **`GET /xrpc/tools.cairn.team.getRevealHolders[?labeler=<public DID>]`**:
//! who may use Reveal in Horizon on the labeler's kryphocron posts. prism
//! reads it and keeps a copy, so Horizon's Reveal keeps working while cairn
//! is down.
//!
//! - **Auth.** prism's service JWT: `iss` exactly `[prism] did`, `aud` the
//!   labeler's public DID (bare or `#atproto_labeler`), `lxm` this method;
//!   the kryphocron-label verifier's checks otherwise
//!   ([`crate::auth::service::ServiceAuth::verify_header_to`]). No team role
//!   is asked of prism. Every refusal is `401 AuthenticationRequired`.
//! - **`labeler`** is optional; given, it must be the origin's labeler's
//!   public DID (not its twin's, not another labeler's), else `400
//!   InvalidRequest`, after the auth.
//! - **Answer.** `{labeler, twin?, holders, updatedAt}`: `holders` every
//!   member whose effective permissions on the labeler
//!   ([`roles::grants_on`]: the instance role's and the labeler role's,
//!   owners included, neither while the member or the labeler's flag is
//!   disabled) hold `horizon.reveal`, sorted, each once. `twin` the
//!   labeler's kryphocron twin DID, when it has one. `updatedAt` (RFC 3339)
//!   changes only when the holder list does: a hash of the list and the
//!   time it was first answered are stored per labeler (`reveal_holders`),
//!   so it is stable across restarts. A change is noticed at the next read.
//! - **Caching.** An `ETag` over the answer; `If-None-Match` with it is
//!   `304`. `Cache-Control: no-store` on both.
//!
//! **`GET /xrpc/tools.cairn.team.getMyPermissions`**: the caller's own
//! effective permissions on the labeler, for prism's "Check now". Any
//! caller's service JWT, verified as `emitEvent` verifies its callers
//! (`aud` the labeler's public DID, `lxm` this method); a bad token is `401
//! AuthenticationRequired`. Answer `{labeler, did, member, permissions}`:
//! the ids of [`roles::grants_on`]'s permissions, sorted; a non-member, a
//! disabled member, or a member whose flag on this labeler is set gets
//! `member: false` and `permissions: []`.
//!
//! cairn's own reveal is unchanged: every member of the moderation team may
//! reveal a kryphocron post in a cairn workflow. Nothing in cairn checks
//! `horizon.reveal`.

use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use super::AppState;
use super::moderation::Params;
use crate::auth::roles::{self, Permission};
use crate::error::{Error, XrpcError};

/// `tools.cairn.team.getRevealHolders`.
pub const GET_REVEAL_HOLDERS: &str = "tools.cairn.team.getRevealHolders";
/// `tools.cairn.team.getMyPermissions`.
pub const GET_MY_PERMISSIONS: &str = "tools.cairn.team.getMyPermissions";

fn db(e: sqlx::Error) -> XrpcError {
    Error::from(e).to_xrpc()
}

/// `r` with `Cache-Control: no-store`.
pub(crate) fn no_store(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// The request's `Authorization` header, when it is text.
pub(crate) fn authorization(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
}

/// The members whose effective permissions on labeler `labeler_id` hold
/// `horizon.reveal`, sorted, each once.
///
/// # Errors
///
/// The query failed.
pub async fn holders(pool: &PgPool, labeler_id: i64) -> Result<Vec<String>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let candidates: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT did FROM member_effective WHERE labeler_id = $1")
            .bind(labeler_id)
            .fetch_all(&mut *conn)
            .await?;
    let mut out = Vec::new();
    for did in candidates {
        let held = roles::grants_on(&mut conn, &did, labeler_id)
            .await?
            .is_some_and(|g| g.has(Permission::HorizonReveal));
        if held {
            out.push(did);
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// The stable `updatedAt` of labeler `labeler_id`'s list `holders`: kept
/// while the list is the same, now when it changes.
pub(crate) async fn updated_at(
    pool: &PgPool,
    labeler_id: i64,
    holders: &[String],
) -> Result<String, sqlx::Error> {
    let hash = hex::encode(Sha256::digest(holders.join("\n").as_bytes()));
    let at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "INSERT INTO reveal_holders (labeler_id, holders_hash, updated_at)
         VALUES ($1, $2, clock_timestamp())
         ON CONFLICT (labeler_id) DO UPDATE
         SET holders_hash = EXCLUDED.holders_hash,
             updated_at = CASE WHEN reveal_holders.holders_hash = EXCLUDED.holders_hash
                               THEN reveal_holders.updated_at
                               ELSE EXCLUDED.updated_at END
         RETURNING updated_at",
    )
    .bind(labeler_id)
    .bind(hash)
    .fetch_one(pool)
    .await?;
    Ok(crate::model::labels::label_time(at))
}

async fn reveal_holders(
    st: &AppState,
    headers: &HeaderMap,
    q: Option<&str>,
) -> Result<Response, XrpcError> {
    let origin = &st.origin;
    // prism alone (`[prism] did`), addressed to this origin's labeler.
    st.kryphocron_auth
        .verify_header_to(authorization(headers), GET_REVEAL_HOLDERS, &origin.did)
        .await
        .map_err(|_| XrpcError::authentication_required())?;
    if let Some(l) = Params::parse(q).one("labeler")
        && l != origin.did
    {
        return Err(XrpcError::invalid_request(
            "labeler must be this origin's labeler's public DID",
        ));
    }
    let list = holders(&st.pool, origin.labeler_id).await.map_err(db)?;
    let at = updated_at(&st.pool, origin.labeler_id, &list)
        .await
        .map_err(db)?;
    let mut body = json!({"labeler": origin.did, "holders": list, "updatedAt": at});
    if let Some(t) = &origin.twin {
        body["twin"] = Value::String(t.clone());
    }
    Ok(with_etag(headers, &body))
}

/// `body` as the answer, with an `ETag` over it; `If-None-Match` with that
/// tag (or `*`) answers `304` with no body.
pub(crate) fn with_etag(headers: &HeaderMap, body: &Value) -> Response {
    let etag = format!(
        "\"{}\"",
        &hex::encode(Sha256::digest(body.to_string().as_bytes()))[..32]
    );
    let tag = HeaderValue::from_str(&etag).expect("hex");
    let matches = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',')
                .map(|e| e.trim().trim_start_matches("W/"))
                .any(|e| e == etag || e == "*")
        });
    let mut r = if matches {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        axum::Json(body).into_response()
    };
    r.headers_mut().insert(header::ETAG, tag);
    r
}

/// `GET /xrpc/tools.cairn.team.getRevealHolders`.
pub async fn get_reveal_holders(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    no_store(
        reveal_holders(&st, &headers, q.as_deref())
            .await
            .unwrap_or_else(IntoResponse::into_response),
    )
}

async fn my_permissions(st: &AppState, headers: &HeaderMap) -> Result<Value, XrpcError> {
    let verified = st
        .auth
        .verify_header(authorization(headers), GET_MY_PERMISSIONS)
        .await
        .map_err(|e| e.to_xrpc())?;
    let mut conn = st.pool.acquire().await.map_err(db)?;
    let grants = roles::grants_on(&mut conn, &verified.iss, st.origin.labeler_id)
        .await
        .map_err(db)?;
    let mut ids: Vec<&str> = grants.map(|g| g.perms.ids()).unwrap_or_default();
    ids.sort_unstable();
    Ok(json!({
        "labeler": st.origin.did,
        "did": verified.iss,
        "member": grants.is_some(),
        "permissions": ids,
    }))
}

/// `GET /xrpc/tools.cairn.team.getMyPermissions`.
pub async fn get_my_permissions(State(st): State<AppState>, headers: HeaderMap) -> Response {
    no_store(match my_permissions(&st, &headers).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    })
}

#[cfg(test)]
#[path = "labeler_team_tests.rs"]
mod tests;
