//! `com.atproto.label.*`: one pair of endpoints per
//! labeler, each serving that labeler's rows only.
//!
//! - **Public labeler:** no authentication.
//! - **Kryphocron twin:** prism's service JWT on every request
//!   (`Authorization: Bearer`; a token in the query string is never read),
//!   checked by [`crate::auth::service::ServiceAuth::kryphocron_labels`]
//!   **before** the websocket upgrade and before any read of label rows or
//!   of the head. Every refusal, a missing header or a request that is not
//!   an upgrade included, is the one `401` of
//!   [`crate::error::XrpcError::service_auth_required`]; a refused caller
//!   learns nothing about the kryphocron sequence and is never listed as a
//!   connection.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use sqlx::PgPool;

use crate::auth::service::ServiceAuth;
use crate::error::XrpcError;
use crate::model::labels::LabelerKind;
use crate::model::labels::sequencer::{self, ClientEvent, Conn, Sequencer, StreamOf};
use crate::model::labels::{QueryLabels, query_labels as query, query_labels_json};
use crate::visitor::Visitor;

/// `com.atproto.label.subscribeLabels`.
pub const SUBSCRIBE_LABELS: &str = "com.atproto.label.subscribeLabels";
/// `com.atproto.label.queryLabels`.
pub const QUERY_LABELS: &str = "com.atproto.label.queryLabels";

/// The largest message or frame a subscriber may send (it has none to send).
pub const MAX_CLIENT_MESSAGE: usize = 4096;
/// The most connections one labeler's stream serves at once.
pub const MAX_SUBSCRIBERS: usize = 1000;
/// The most connections one visitor ([`Visitor`]) holds at once to the
/// public labelers' streams, all together.
pub const MAX_PER_VISITOR: usize = 50;
/// How long a subscriber may take to read one message.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(30);
/// How often a quiet connection is pinged, so one whose client is gone ends.
pub const PING_EVERY: Duration = Duration::from_secs(30);

/// The state `subscribeLabels` needs: one labeler's stream.
#[derive(Debug, Clone)]
pub struct LabelStream {
    /// The database.
    pub pool: PgPool,
    /// The process's sequencer.
    pub sequencer: Sequencer,
    /// The labeler's DID.
    pub src: String,
    /// Which labeler.
    pub kind: LabelerKind,
    /// The kryphocron twin's verifier; `None` for the public labeler.
    pub auth: Option<Arc<ServiceAuth>>,
}

/// The state `queryLabels` needs: the database and the labeler it answers
/// for (its origin's).
#[derive(Debug, Clone)]
pub struct LabelQuery {
    /// The database.
    pub pool: PgPool,
    /// The labeler's DID: only its rows are served.
    pub src: String,
    /// The kryphocron twin's verifier; `None` for the public labeler.
    pub auth: Option<Arc<ServiceAuth>>,
}

/// Check the kryphocron twin's token for `nsid`; `None` when it passed (or
/// there is nothing to check), else the refusal to send.
pub(crate) async fn refused(
    auth: Option<&ServiceAuth>,
    headers: &HeaderMap,
    nsid: &str,
) -> Option<Response> {
    let auth = auth?;
    let authorization = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    match auth.verify_header(authorization, nsid).await {
        Ok(_) => None,
        Err(_) => Some(auth.refusal().into_response()),
    }
}

struct Ws(WebSocket);

impl Ws {
    async fn put(&mut self, m: Message) -> bool {
        matches!(
            tokio::time::timeout(SEND_TIMEOUT, self.0.send(m)).await,
            Ok(Ok(()))
        )
    }
}

impl Conn for Ws {
    async fn send(&mut self, frame: Vec<u8>) -> bool {
        self.put(Message::Binary(frame.into())).await
    }

    async fn recv(&mut self) -> ClientEvent {
        let Ok(got) = tokio::time::timeout(PING_EVERY, self.0.recv()).await else {
            return if self.put(Message::Ping(Vec::new().into())).await {
                ClientEvent::Control
            } else {
                ClientEvent::Gone
            };
        };
        match got {
            None | Some(Err(_) | Ok(Message::Close(_))) => ClientEvent::Gone,
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => ClientEvent::Control,
            Some(Ok(Message::Text(_) | Message::Binary(_))) => ClientEvent::Data,
        }
    }

    async fn close(&mut self, code: u16, reason: &'static str) {
        let _ = self
            .put(Message::Close(Some(CloseFrame {
                code,
                reason: reason.into(),
            })))
            .await;
    }
}

/// `GET /xrpc/com.atproto.label.subscribeLabels` (WebSocket), for one
/// labeler.
///
/// On the kryphocron twin the token is checked first, before the upgrade
/// request is even judged. The live receiver is taken before the upgrade
/// answer, so a label committed after the client sees the upgrade is never
/// missed.
pub async fn subscribe_labels(
    State(st): State<LabelStream>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    if let Some(refusal) = refused(st.auth.as_deref(), &headers, SUBSCRIBE_LABELS).await {
        return refusal;
    }
    let ws = match ws {
        Ok(ws) => ws,
        Err(rejection) => return rejection.into_response(),
    };
    let cursor = url::form_urlencoded::parse(q.as_deref().unwrap_or("").as_bytes())
        .find(|(k, _)| k == "cursor")
        .map(|(_, v)| v.into_owned());
    let Some(rx) = st.sequencer.subscribe(&st.src) else {
        return XrpcError::internal().into_response();
    };
    // `rx` is counted.
    if st.sequencer.subscribers(&st.src) > MAX_SUBSCRIBERS {
        tracing::warn!(event = "subscribe_labels_full", labeler = st.kind.as_str());
        return XrpcError::unavailable("Unavailable", "too many connections to this stream")
            .into_response();
    }
    // Prism alone reads a kryphocron twin's.
    let mut share = None;
    if st.auth.is_none()
        && let Some(v) = Visitor::of(&headers)
    {
        share = st.sequencer.visitors.take(v, MAX_PER_VISITOR);
        if share.is_none() {
            tracing::warn!(
                event = "subscribe_labels_visitor_full",
                labeler = st.kind.as_str()
            );
            return XrpcError::unavailable("Unavailable", "too many connections from this address")
                .into_response();
        }
    }
    let Ok(head) = sequencer::head(&st.pool, &st.src).await else {
        return XrpcError::internal().into_response();
    };
    let ws = ws
        .max_message_size(MAX_CLIENT_MESSAGE)
        .max_frame_size(MAX_CLIENT_MESSAGE);
    ws.on_upgrade(move |socket| async move {
        let _share = share;
        let mut conn = Ws(socket);
        let of = StreamOf {
            src: &st.src,
            kind: st.kind,
        };
        let ended = sequencer::stream(&mut conn, &st.pool, of, rx, head, cursor.as_deref()).await;
        tracing::debug!(event = "subscribe_labels_ended", labeler = st.kind.as_str(), ended = ?ended);
    })
}

/// `GET /xrpc/com.atproto.label.queryLabels`: one labeler's labels.
pub async fn query_labels(
    State(st): State<LabelQuery>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    if let Some(refusal) = refused(st.auth.as_deref(), &headers, QUERY_LABELS).await {
        return refusal;
    }
    let params = match QueryLabels::from_query(q.as_deref().unwrap_or("")) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let mut conn = match st.pool.acquire().await {
        Ok(c) => c,
        Err(_) => return XrpcError::internal().into_response(),
    };
    match query(&mut conn, &st.src, &params).await {
        Ok(page) => Json(query_labels_json(&page)).into_response(),
        Err(e) => e.into_response(),
    }
}

/// The two label routes of one labeler.
pub fn routes(stream: LabelStream, query: LabelQuery) -> axum::Router {
    use axum::routing::get;
    axum::Router::new()
        .route(&format!("/xrpc/{QUERY_LABELS}"), get(query_labels))
        .with_state(query)
        .merge(
            axum::Router::new()
                .route(&format!("/xrpc/{SUBSCRIBE_LABELS}"), get(subscribe_labels))
                .with_state(stream),
        )
}
