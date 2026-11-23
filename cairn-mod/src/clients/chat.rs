//! The chat service (`[chat]`): the `chat.bsky.moderation.*` reads a
//! moderation service makes, signed by cairn's service identity (`iss =
//! <service DID>#atproto_labeler`, `aud` the chat service's DID, `lxm` the
//! method), through the hardened client, 2 MiB and 10 s each.
//!
//! cairn stores nothing a call answers: the answer goes back to the caller
//! (an XRPC proxy, or a subject screen served `no-store`) and is never
//! logged.
//!
//! [`ChatClient::query`] sorts the answer three ways:
//!
//! - a `200` whose body is a JSON object is the answer;
//! - a `4xx` with an XRPC error body is the chat service's refusal, passed
//!   on with its status, error name and (shortened) message;
//! - anything else (no answer, a `5xx`, a body that does not parse, a
//!   `3xx`) is a failure: `502 UpstreamFailure`.

use std::time::Duration;

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use serde_json::Value;
use url::Url;

use super::http::{Answer, HttpClient, Limits};
use crate::auth::outbound::ServiceSigner;
use crate::error::XrpcError;
use crate::telemetry::Redacted;

/// One chat-service call's limits.
pub const LIMITS: Limits = Limits {
    timeout: Duration::from_secs(10),
    max_bytes: 2 * 1024 * 1024,
};

/// `chat.bsky.moderation.getMessageContext`.
pub const GET_MESSAGE_CONTEXT: &str = "chat.bsky.moderation.getMessageContext";
/// `chat.bsky.moderation.getConvo`.
pub const GET_CONVO: &str = "chat.bsky.moderation.getConvo";
/// `chat.bsky.moderation.getConvos`.
pub const GET_CONVOS: &str = "chat.bsky.moderation.getConvos";
/// `chat.bsky.moderation.getConvoMembers`.
pub const GET_CONVO_MEMBERS: &str = "chat.bsky.moderation.getConvoMembers";
/// `chat.bsky.moderation.getActorMetadata`.
pub const GET_ACTOR_METADATA: &str = "chat.bsky.moderation.getActorMetadata";

/// The four methods passed through as asked.
pub const PASSED_THROUGH: [&str; 4] =
    [GET_CONVO, GET_CONVOS, GET_CONVO_MEMBERS, GET_ACTOR_METADATA];

/// The longest refusal message passed on, in characters.
const MESSAGE_MAX: usize = 300;

/// `502 UpstreamFailure`: the chat service did not answer usably.
pub fn upstream_failure() -> XrpcError {
    XrpcError::new(
        axum::http::StatusCode::BAD_GATEWAY,
        "UpstreamFailure",
        Some("the chat service did not answer"),
    )
}

/// `400 InvalidRequest` "No chat service configured", as Ozone answers
/// without one.
pub fn not_configured() -> XrpcError {
    XrpcError::invalid_request("No chat service configured")
}

/// The chat service client. Cheap to clone.
#[derive(Debug, Clone)]
pub struct ChatClient {
    http: HttpClient,
    signer: ServiceSigner,
    url: Url,
    did: String,
}

/// Sort one answer ([module docs](self)).
///
/// # Errors
///
/// The refusal passed on, or [`upstream_failure`].
pub fn sort(answer: &Answer) -> Result<Redacted<Value>, XrpcError> {
    let body: Option<Value> = serde_json::from_slice(&answer.body).ok();
    match (answer.status, body) {
        (200, Some(v)) if v.is_object() => Ok(Redacted(v)),
        (status @ 400..=499, Some(v)) => {
            let Some(error) = v.get("error").and_then(Value::as_str) else {
                return Err(upstream_failure());
            };
            let code = axum::http::StatusCode::from_u16(status).map_err(|_| upstream_failure())?;
            let message = v
                .get("message")
                .and_then(Value::as_str)
                .map(|m| m.chars().take(MESSAGE_MAX).collect::<String>());
            Err(XrpcError::new(code, error.to_owned(), message))
        }
        _ => Err(upstream_failure()),
    }
}

impl ChatClient {
    /// A client for the chat service at `url` with DID `did`, signing with
    /// `signer`.
    pub fn new(http: HttpClient, signer: ServiceSigner, url: Url, did: &str) -> Self {
        Self {
            http,
            signer,
            url,
            did: did.to_owned(),
        }
    }

    /// The chat service's URL (`getConfig`'s `chat.url`).
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// `GET <url>/xrpc/<nsid>?<params>` with a token for the method.
    ///
    /// # Errors
    ///
    /// [`sort`]'s.
    pub async fn query(
        &self,
        nsid: &str,
        params: &[(String, String)],
    ) -> Result<Redacted<Value>, XrpcError> {
        let mut url = self
            .url
            .join(&format!("/xrpc/{nsid}"))
            .map_err(|_| upstream_failure())?;
        if !params.is_empty() {
            url.query_pairs_mut().extend_pairs(params);
        }
        let mut headers = HeaderMap::new();
        let bearer = HeaderValue::from_str(&self.signer.bearer(&self.did, nsid))
            .map_err(|_| XrpcError::internal())?;
        headers.insert(AUTHORIZATION, bearer);
        match self.http.get(&url, headers, LIMITS).await {
            Ok(a) => {
                let sorted = sort(&a);
                if sorted.is_err() {
                    tracing::debug!(
                        event = "chat_service_refused",
                        method = nsid,
                        status = a.status
                    );
                }
                sorted
            }
            Err(e) => {
                tracing::debug!(event = "chat_service_unreachable", method = nsid, error = %e);
                Err(upstream_failure())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::*;
    use crate::auth::key::SigningKey;
    use crate::clients::http::FetchPolicy;
    use crate::clock::SystemClock;
    use crate::testing::{Reply, StubServer};

    fn answer(status: u16, body: &[u8]) -> Answer {
        Answer {
            status,
            headers: HeaderMap::new(),
            body: body.to_vec(),
        }
    }

    #[test]
    fn answers_are_sorted() {
        assert_eq!(
            sort(&answer(200, br#"{"messages": []}"#)).unwrap().0,
            json!({"messages": []})
        );
        let e = sort(&answer(
            400,
            br#"{"error": "InvalidRequest", "message": "no such convo"}"#,
        ))
        .unwrap_err();
        assert_eq!(e.status().as_u16(), 400);
        assert_eq!(e.body().error, "InvalidRequest");
        assert_eq!(e.body().message.as_deref(), Some("no such convo"));
        let long = format!(r#"{{"error": "X", "message": "{}"}}"#, "m".repeat(500));
        let e = sort(&answer(404, long.as_bytes())).unwrap_err();
        assert_eq!(e.body().message.as_deref().map(str::len), Some(MESSAGE_MAX));
        for (status, body) in [
            (200, &b"[]"[..]),
            (200, b"not json"),
            (500, br#"{"error": "InternalServerError"}"#),
            (502, b""),
            (401, b"{}"),
            (302, b""),
        ] {
            let e = sort(&answer(status, body)).unwrap_err();
            assert_eq!(
                (e.status().as_u16(), e.body().error.as_ref()),
                (502, "UpstreamFailure"),
                "{status}"
            );
        }
    }

    /// The call carries a token for the chat DID and the method, and the
    /// parameters as given.
    #[tokio::test]
    async fn a_call_is_signed_for_the_chat_service() {
        let stub = StubServer::start().await;
        stub.script(
            "GET",
            &format!("/xrpc/{GET_CONVO}"),
            [Reply::json(200, &json!({"convo": {"id": "c1"}}))],
        );
        let signer = ServiceSigner::new(
            "did:web:mod.example",
            Arc::new(SigningKey::from_bytes([0x42; 32])),
            Arc::new(SystemClock),
        );
        let client = ChatClient::new(
            HttpClient::with_policy(FetchPolicy {
                allow_http: true,
                allow_private: true,
            }),
            signer,
            Url::parse(&stub.url()).unwrap(),
            "did:web:chat.example",
        );
        let got = client
            .query(GET_CONVO, &[("convoId".into(), "c1".into())])
            .await
            .unwrap();
        assert_eq!(got.0["convo"]["id"], "c1");
        let calls = stub.requests_to(&format!("/xrpc/{GET_CONVO}"));
        assert_eq!(calls[0].query_param("convoId").as_deref(), Some("c1"));
        let auth = calls[0].headers["authorization"].to_str().unwrap();
        let token = auth.strip_prefix("Bearer ").unwrap();
        let claims: Value = serde_json::from_slice(
            &base64::Engine::decode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                token.split('.').nth(1).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(claims["iss"], "did:web:mod.example#atproto_labeler");
        assert_eq!(claims["aud"], "did:web:chat.example");
        assert_eq!(claims["lxm"], GET_CONVO);
        // No answer at all is an upstream failure.
        let e = client.query(GET_CONVOS, &[]).await.unwrap_err();
        assert_eq!(e.status().as_u16(), 502);
    }
}
