//! **`GET /xrpc/tools.cairn.verification.getTrustedVerifier`**: the
//! verifier DID prism should trust, served by every moderation labeler's
//! public origin (never a twin's or a labels-only labeler's). Each answers
//! the instance's one value, so whichever origin a prism reads answers the
//! same.
//!
//! - **Auth.** As `getRevealHolders`: prism's service JWT, `iss` exactly
//!   `[prism] did`, `aud` the origin labeler's public DID (bare or
//!   `#atproto_labeler`), `lxm` this method
//!   ([`crate::auth::service::ServiceAuth::verify_header_to`]). No team role
//!   is asked of prism. Every refusal is `401 AuthenticationRequired`, and
//!   nothing is written.
//! - **Answer.** `{verifier?, updatedAt}`: `verifier` is the verifier in
//!   force (`[verification] did`, else the one set up in Configure →
//!   Verification) while its `publish_to_prism` is on, absent otherwise
//!   (this cairn names no trusted verifier). A change in the UI shows at the
//!   next read. `updatedAt` changes only when the value does
//!   ([`crate::verification::trusted::updated_at`]).
//! - **Caching.** An `ETag` over the answer; `If-None-Match` with it is
//!   `304`. `Cache-Control: no-store` on both.
//! - **Recorded.** Each authenticated read, `200` or `304`, is noted as
//!   prism's last read ([`crate::verification::trusted::record_read`]), for
//!   Configure → Verification's confirmed or pending.

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::AppState;
use super::labeler_team::{authorization, no_store, with_etag};
use crate::error::{Error, XrpcError};
use crate::verification::trusted;

/// `tools.cairn.verification.getTrustedVerifier`.
pub const GET_TRUSTED_VERIFIER: &str = "tools.cairn.verification.getTrustedVerifier";

fn db(e: sqlx::Error) -> XrpcError {
    Error::from(e).to_xrpc()
}

async fn answer(st: &AppState, headers: &HeaderMap) -> Result<Response, XrpcError> {
    st.kryphocron_auth
        .verify_header_to(authorization(headers), GET_TRUSTED_VERIFIER, &st.origin.did)
        .await
        .map_err(|_| XrpcError::authentication_required())?;
    let named = trusted::current_in_force(&st.config, &st.pool)
        .await
        .map_err(db)?;
    let verifier = named.as_deref();
    let at = trusted::updated_at(&st.pool, verifier).await.map_err(db)?;
    let mut body = json!({"updatedAt": at});
    if let Some(v) = verifier {
        body["verifier"] = json!(v);
    }
    let r = with_etag(headers, &body);
    trusted::record_read(&st.pool, verifier, &at)
        .await
        .map_err(db)?;
    Ok(r)
}

/// `GET /xrpc/tools.cairn.verification.getTrustedVerifier`.
pub async fn get_trusted_verifier(State(st): State<AppState>, headers: HeaderMap) -> Response {
    no_store(
        answer(&st, &headers)
            .await
            .unwrap_or_else(IntoResponse::into_response),
    )
}

#[cfg(test)]
#[path = "trusted_verifier_tests.rs"]
mod tests;
