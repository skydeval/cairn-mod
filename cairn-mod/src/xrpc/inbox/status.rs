//! `tools.ozone.inbox.getAccountStatus`.
//!
//! `{src, standing, hasActiveStrikes, enforcement, updatedAt, expiresAt?}`:
//! `enforcement` is what is in force on the account whatever its strikes say
//! (`{state: none|suspended|takendown, expiresAt?}`,
//! [`Enforcement`]); `updatedAt` the later of the
//! account status row's `updated_at` and the last strike,
//! or the Unix epoch with neither; `expiresAt` the
//! suspension's end, also past it until the suspension is reversed. Standing is judged on one database clock read.
//! The `did` preview applies ([`super::access`]).

use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::{GET_ACCOUNT_STATUS, access, internal, time};
use crate::model::inbox::standing::{Enforcement, account_state, derive, strike_terms, updated_at};
use crate::xrpc::AppState;
use crate::xrpc::moderation::Params;

/// The answer for `did` at `now` in labeler `labeler_id` (one standing per
/// labeler), with `src` its public DID.
///
/// # Errors
///
/// A database error.
pub async fn account_status(
    pool: &PgPool,
    labeler_id: i64,
    src: &str,
    did: &str,
    now: DateTime<Utc>,
) -> Result<Value, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let row = account_state(&mut conn, labeler_id, did).await?;
    let strikes = strike_terms(&mut conn, labeler_id, did).await?;
    let standing = derive(row.as_ref(), strikes, now);
    let updated = updated_at(row.as_ref(), strikes);
    let enforcement = row.as_ref().map_or(Enforcement::None, |r| {
        Enforcement::of(r.takendown, r.suspend_until, now)
    });
    let mut v = json!({
        "src": src,
        "standing": standing.as_str(),
        "hasActiveStrikes": strikes.count > 0,
        "enforcement": {"state": enforcement.as_str()},
        "updatedAt": time::serve(updated),
    });
    if let Some(t) = enforcement.expires_at() {
        v["enforcement"]["expiresAt"] = time::serve(t).into();
        v["expiresAt"] = time::serve(t).into();
    }
    Ok(v)
}

/// `GET /xrpc/tools.ozone.inbox.getAccountStatus`.
pub async fn get_account_status(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let p = Params::parse(q.as_deref());
    let v = match access::viewer(&st, &headers, GET_ACCOUNT_STATUS, &p).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let now = match crate::xrpc::compat::db_now(&st.pool).await {
        Ok(n) => n,
        Err(e) => return internal(e),
    };
    match account_status(&st.pool, st.origin.labeler_id, &st.origin.did, &v.did, now).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => internal(e),
    }
}
