//! `com.atproto.label.*`: public, no authentication.

use axum::Json;
use axum::extract::{RawQuery, State};
use axum::response::{IntoResponse, Response};
use sqlx::PgPool;

use crate::error::XrpcError;
use crate::model::labels::{QueryLabels, query_labels as query, query_labels_json};

/// `GET /xrpc/com.atproto.label.queryLabels`.
pub async fn query_labels(State(pool): State<PgPool>, RawQuery(q): RawQuery) -> Response {
    let params = match QueryLabels::from_query(q.as_deref().unwrap_or("")) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let mut conn = match pool.acquire().await {
        Ok(c) => c,
        Err(_) => return XrpcError::internal().into_response(),
    };
    match query(&mut conn, &params).await {
        Ok(page) => Json(query_labels_json(&page)).into_response(),
        Err(e) => e.into_response(),
    }
}
