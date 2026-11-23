//! The `chat.bsky.moderation.*` reads a moderation service serves
//! (`ozone/api/chat/*`), on every moderation labeler's public origin, for
//! members holding `cases.view`, each passed to the chat service
//! ([`crate::clients::chat`]):
//!
//! - `getMessageContext` only for a message with a `modEventReport` in this
//!   labeler's case space ("No report for requested message"), its
//!   `before` and `after` (default 5) capped at 5 with `chat.context` and 0
//!   without ([`roles::message_context_window`]);
//! - `getConvo`, `getConvos`, `getConvoMembers` and `getActorMetadata` as
//!   asked.
//!
//! Every cairn check runs before the call. Without `[chat]` each answers
//! `400 InvalidRequest` "No chat service configured"; a chat-service failure
//! is `502 UpstreamFailure`. Nothing an answer carries is stored or logged.

use axum::Router;
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use super::{AppState, caller};
use crate::auth::roles::{self, Grants, Permission, require};
use crate::clients::chat::{self, ChatClient, GET_MESSAGE_CONTEXT, PASSED_THROUGH};
use crate::error::XrpcError;
use crate::model::subject::sql;

/// `getMessageContext`'s `before` and `after` when the caller sends none
/// (the lexicon's default).
pub const DEFAULT_WINDOW: u32 = 5;

/// Whether message `message_id` has a report in labeler `labeler_id`'s
/// case space.
///
/// # Errors
///
/// A database error.
pub async fn message_reported(
    pool: &sqlx::PgPool,
    labeler_id: i64,
    message_id: &str,
) -> Result<bool, sqlx::Error> {
    let p = sql::message_report_event_sql("e", message_id);
    p.bind(
        sqlx::query_scalar(&format!(
            "SELECT EXISTS (SELECT 1 FROM moderation_event e
                            WHERE {} AND e.labeler_id = $1)",
            p.render(2)
        ))
        .bind(labeler_id),
    )
    .fetch_one(pool)
    .await
}

fn pairs(q: Option<&str>) -> Vec<(String, String)> {
    url::form_urlencoded::parse(q.unwrap_or_default().as_bytes())
        .into_owned()
        .collect()
}

fn param<'a>(p: &'a [(String, String)], key: &str) -> Option<&'a str> {
    p.iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty())
}

/// The parameters `getMessageContext` sends for a caller with `grants`:
/// the convo id when given, the message id, and the capped window.
///
/// # Errors
///
/// `400 InvalidRequest`: no `messageId`, or a window that is not a
/// non-negative integer.
pub fn context_params(
    grants: Grants,
    p: &[(String, String)],
) -> Result<(String, Vec<(String, String)>), XrpcError> {
    let message_id = param(p, "messageId")
        .ok_or_else(|| XrpcError::invalid_request("messageId is required"))?
        .to_owned();
    let side = |key: &str| -> Result<String, XrpcError> {
        let asked = match param(p, key) {
            None => DEFAULT_WINDOW,
            Some(v) => v
                .parse::<u32>()
                .map_err(|_| XrpcError::invalid_request(format!("{key} must be an integer")))?,
        };
        Ok(roles::message_context_window(grants, asked).to_string())
    };
    let mut out = Vec::new();
    if let Some(c) = param(p, "convoId") {
        out.push(("convoId".to_owned(), c.to_owned()));
    }
    out.push(("messageId".to_owned(), message_id.clone()));
    out.push(("before".to_owned(), side("before")?));
    out.push(("after".to_owned(), side("after")?));
    Ok((message_id, out))
}

/// The answer to `getMessageContext` for a caller with `grants` on
/// `st`'s labeler.
///
/// # Errors
///
/// The refusals of the module docs.
pub async fn message_context(
    st: &AppState,
    client: &ChatClient,
    grants: Grants,
    p: &[(String, String)],
) -> Result<serde_json::Value, XrpcError> {
    let (message_id, params) = context_params(grants, p)?;
    let reported = message_reported(&st.pool, st.origin.labeler_id, &message_id)
        .await
        .map_err(|e| {
            tracing::warn!(event = "chat_report_check_failed", error = %crate::error::Error::from(e));
            XrpcError::internal()
        })?;
    if !reported {
        return Err(XrpcError::invalid_request(
            "No report for requested message",
        ));
    }
    Ok(client.query(GET_MESSAGE_CONTEXT, &params).await?.0)
}

/// The caller's grants and the chat client, every check before the call.
async fn admit<'a>(
    st: &'a AppState,
    headers: &HeaderMap,
    nsid: &str,
) -> Result<(Grants, &'a ChatClient), XrpcError> {
    let c = caller(st, headers, nsid).await?;
    let grants = require(c.role, Permission::CasesView)?;
    let client = st.chat.as_ref().ok_or_else(chat::not_configured)?;
    Ok((grants, client))
}

async fn get_message_context(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let answer = async {
        let (grants, client) = admit(&st, &headers, GET_MESSAGE_CONTEXT).await?;
        message_context(&st, client, grants, &pairs(q.as_deref())).await
    };
    match answer.await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn pass_through(st: AppState, headers: HeaderMap, q: Option<String>, nsid: &str) -> Response {
    let answer = async {
        let (_, client) = admit(&st, &headers, nsid).await?;
        Ok::<_, XrpcError>(client.query(nsid, &pairs(q.as_deref())).await?.0)
    };
    match answer.await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

/// The five methods' routes.
pub fn routes() -> Router<AppState> {
    let mut r = Router::new().route(
        &format!("/xrpc/{GET_MESSAGE_CONTEXT}"),
        get(get_message_context),
    );
    for nsid in PASSED_THROUGH {
        r = r.route(
            &format!("/xrpc/{nsid}"),
            get(
                move |State(st): State<AppState>, headers: HeaderMap, RawQuery(q): RawQuery| {
                    pass_through(st, headers, q, nsid)
                },
            ),
        );
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::roles::Role;

    fn p(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    /// The window is 5 by default and capped at 5 with `chat.context`, and
    /// 0 without; a missing message id or a bad window is refused.
    #[test]
    fn the_window_is_capped_by_chat_context() {
        let (m, params) = context_params(
            Grants::from(Role::Moderator),
            &p(&[("messageId", "m1"), ("convoId", "c1"), ("before", "9")]),
        )
        .unwrap();
        assert_eq!(m, "m1");
        assert_eq!(
            params,
            p(&[
                ("convoId", "c1"),
                ("messageId", "m1"),
                ("before", "5"),
                ("after", "5")
            ])
        );
        let (_, params) = context_params(
            Grants::from(Role::Triage),
            &p(&[("messageId", "m1"), ("before", "2")]),
        )
        .unwrap();
        assert_eq!(
            params,
            p(&[("messageId", "m1"), ("before", "0"), ("after", "0")])
        );
        for bad in [
            p(&[]),
            p(&[("messageId", "")]),
            p(&[("messageId", "m1"), ("after", "-1")]),
            p(&[("messageId", "m1"), ("before", "x")]),
        ] {
            let e = context_params(Grants::from(Role::Moderator), &bad).unwrap_err();
            assert_eq!(e.body().error, "InvalidRequest", "{bad:?}");
        }
    }
}
