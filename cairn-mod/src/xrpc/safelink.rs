//! `tools.ozone.safelink.*`: the six
//! link-safety calls, each a `POST` with a JSON body (the two queries are
//! procedures in the lexicons).
//!
//! | NSID | Role | Service |
//! |---|---|---|
//! | `addRule`, `updateRule`, `removeRule` | moderator+ | [`write`] |
//! | `syncSource` | moderator+ | [`sync`] |
//! | `queryRules`, `queryEvents` | any team member | [`read`] |
//!
//! **Order, as Ozone's:** the service JWT and admission ([`caller`]:
//! a non-member is `401` on all six), then the body ([`read_json`]: `413`
//! over the route's limit, a path-only `400` for a malformed body), then
//! the lexicon's bounds (`limit`, `source` length, `createdBy` as a DID),
//! then the role (`401`, Ozone's message), then the `pattern`/`action`/
//! `reason` values and cairn's own checks, then the service. `createdBy` is
//! checked and ignored: the author is the caller.
//!
//! **Body limits:** 5 MiB for `syncSource` (Ozone's
//! limit; the route raises axum's buffer
//! limit with [`route_body_limit`]), 100 KiB for the other five.
//!
//! No error answer is logged with its message (`RuleSourceConflict`'s names
//! sources); a database error is logged by SQLSTATE only. No safelink
//! path calls anything outbound, reads a subject or checks the mode.
//!
//! [`write`]: crate::model::safelink::write
//! [`sync`]: crate::model::safelink::sync
//! [`read`]: crate::model::safelink::read

#[cfg(test)]
mod tests;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::de::DeserializeOwned;
use serde_json::json;

use super::input::{DEFAULT_JSON_LIMIT, SYNC_SOURCE_JSON_LIMIT, read_json, route_body_limit};
use super::{AppState, Caller, caller};
use crate::error::{Error, XrpcError};
use crate::model::safelink::read::{self, EventsQuery, RulesQuery};
use crate::model::safelink::sync::{self, SyncInput};
use crate::model::safelink::write::{self, RemoveInput, RuleInput};
use crate::model::safelink::{EventView, RuleView};

/// `tools.ozone.safelink.addRule`.
pub const ADD_RULE: &str = "tools.ozone.safelink.addRule";
/// `tools.ozone.safelink.updateRule`.
pub const UPDATE_RULE: &str = "tools.ozone.safelink.updateRule";
/// `tools.ozone.safelink.removeRule`.
pub const REMOVE_RULE: &str = "tools.ozone.safelink.removeRule";
/// `tools.ozone.safelink.syncSource`.
pub const SYNC_SOURCE: &str = "tools.ozone.safelink.syncSource";
/// `tools.ozone.safelink.queryRules`.
pub const QUERY_RULES: &str = "tools.ozone.safelink.queryRules";
/// `tools.ozone.safelink.queryEvents`.
pub const QUERY_EVENTS: &str = "tools.ozone.safelink.queryEvents";

/// The six NSIDs.
pub const METHODS: [&str; 6] = [
    ADD_RULE,
    UPDATE_RULE,
    REMOVE_RULE,
    SYNC_SOURCE,
    QUERY_RULES,
    QUERY_EVENTS,
];

/// The safelink routes, before the `501` fallback.
pub fn routes(r: Router<AppState>) -> Router<AppState> {
    let x = |nsid: &str| format!("/xrpc/{nsid}");
    r.route(&x(ADD_RULE), post(add_rule))
        .route(&x(UPDATE_RULE), post(update_rule))
        .route(&x(REMOVE_RULE), post(remove_rule))
        .route(
            &x(SYNC_SOURCE),
            post(sync_source).layer(route_body_limit(SYNC_SOURCE_JSON_LIMIT)),
        )
        .route(&x(QUERY_RULES), post(query_rules))
        .route(&x(QUERY_EVENTS), post(query_events))
}

/// Admission, then the body under `limit`, then `lexicon`.
async fn admit<T: DeserializeOwned>(
    st: &AppState,
    headers: &HeaderMap,
    body: &Bytes,
    nsid: &str,
    limit: usize,
    lexicon: impl FnOnce(&T) -> Result<(), XrpcError>,
) -> Result<(Caller, T), XrpcError> {
    let c = caller(st, headers, nsid).await?;
    let input: T = read_json(body, limit)?;
    lexicon(&input)?;
    Ok((c, input))
}

fn answer<T>(r: Result<T, Error>, view: impl FnOnce(T) -> serde_json::Value) -> Response {
    match r {
        Ok(v) => axum::Json(view(v)).into_response(),
        Err(e) => e.into_response(),
    }
}

/// `POST /xrpc/tools.ozone.safelink.addRule`.
pub async fn add_rule(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let (c, input) = match admit(
        &st,
        &headers,
        &body,
        ADD_RULE,
        DEFAULT_JSON_LIMIT,
        RuleInput::lexicon,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    answer(
        write::add_rule(&st.pool, st.origin.labeler_id, &c.did, c.role, &input).await,
        |e| json!(EventView::from(&e)),
    )
}

/// `POST /xrpc/tools.ozone.safelink.updateRule`.
pub async fn update_rule(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let (c, input) = match admit(
        &st,
        &headers,
        &body,
        UPDATE_RULE,
        DEFAULT_JSON_LIMIT,
        RuleInput::lexicon,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    answer(
        write::update_rule(&st.pool, st.origin.labeler_id, &c.did, c.role, &input).await,
        |e| json!(EventView::from(&e)),
    )
}

/// `POST /xrpc/tools.ozone.safelink.removeRule`.
pub async fn remove_rule(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let (c, input) = match admit(
        &st,
        &headers,
        &body,
        REMOVE_RULE,
        DEFAULT_JSON_LIMIT,
        RemoveInput::lexicon,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    answer(
        write::remove_rule(&st.pool, st.origin.labeler_id, &c.did, c.role, &input).await,
        |e| json!(EventView::from(&e)),
    )
}

/// `POST /xrpc/tools.ozone.safelink.syncSource`.
pub async fn sync_source(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let (c, input) = match admit(
        &st,
        &headers,
        &body,
        SYNC_SOURCE,
        SYNC_SOURCE_JSON_LIMIT,
        SyncInput::lexicon,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    answer(
        sync::sync_source(&st.pool, st.origin.labeler_id, &c.did, c.role, &input).await,
        |r| json!(r),
    )
}

/// `POST /xrpc/tools.ozone.safelink.queryRules`.
pub async fn query_rules(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let (c, q) = match admit(
        &st,
        &headers,
        &body,
        QUERY_RULES,
        DEFAULT_JSON_LIMIT,
        RulesQuery::lexicon,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    answer(
        read::query_rules(&st.pool, st.origin.labeler_id, c.role, &q).await,
        |p| {
            let rules: Vec<RuleView> = p.rows.iter().map(RuleView::from).collect();
            let mut body = json!({"rules": rules});
            if let Some(cur) = p.cursor {
                body["cursor"] = cur.into();
            }
            body
        },
    )
}

/// `POST /xrpc/tools.ozone.safelink.queryEvents`.
pub async fn query_events(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let (c, q) = match admit(
        &st,
        &headers,
        &body,
        QUERY_EVENTS,
        DEFAULT_JSON_LIMIT,
        EventsQuery::lexicon,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    answer(
        read::query_events(&st.pool, st.origin.labeler_id, c.role, &q).await,
        |p| {
            let events: Vec<EventView> = p.rows.iter().map(EventView::from).collect();
            let mut body = json!({"events": events});
            if let Some(cur) = p.cursor {
                body["cursor"] = cur.into();
            }
            body
        },
    )
}
