//! `com.atproto.label.*`: public, no authentication.

use axum::Json;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{RawQuery, State};
use axum::response::{IntoResponse, Response};
use sqlx::PgPool;

use crate::error::XrpcError;
use crate::model::labels::sequencer::{self, ClientEvent, Conn, Sequencer};
use crate::model::labels::{QueryLabels, query_labels as query, query_labels_json};

/// The state `subscribeLabels` needs.
#[derive(Debug, Clone)]
pub struct LabelStream {
    /// The database.
    pub pool: PgPool,
    /// The process's sequencer.
    pub sequencer: Sequencer,
}

struct Ws(WebSocket);

impl Conn for Ws {
    async fn send(&mut self, frame: Vec<u8>) -> bool {
        self.0.send(Message::Binary(frame.into())).await.is_ok()
    }

    async fn recv(&mut self) -> ClientEvent {
        match self.0.recv().await {
            None | Some(Err(_) | Ok(Message::Close(_))) => ClientEvent::Gone,
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => ClientEvent::Control,
            Some(Ok(Message::Text(_) | Message::Binary(_))) => ClientEvent::Data,
        }
    }

    async fn close(&mut self, code: u16, reason: &'static str) {
        let _ = self
            .0
            .send(Message::Close(Some(CloseFrame {
                code,
                reason: reason.into(),
            })))
            .await;
    }
}

/// `GET /xrpc/com.atproto.label.subscribeLabels` (WebSocket).
///
/// The live receiver is taken before the upgrade answer, so a label
/// committed after the client sees the upgrade is never missed.
pub async fn subscribe_labels(
    ws: WebSocketUpgrade,
    State(st): State<LabelStream>,
    RawQuery(q): RawQuery,
) -> Response {
    let cursor = url::form_urlencoded::parse(q.as_deref().unwrap_or("").as_bytes())
        .find(|(k, _)| k == "cursor")
        .map(|(_, v)| v.into_owned());
    let rx = st.sequencer.subscribe();
    let Ok(head) = sequencer::head(&st.pool).await else {
        return XrpcError::internal().into_response();
    };
    ws.on_upgrade(move |socket| async move {
        let mut conn = Ws(socket);
        let ended = sequencer::stream(&mut conn, &st.pool, rx, head, cursor.as_deref()).await;
        tracing::debug!(event = "subscribe_labels_ended", ended = ?ended);
    })
}

/// The state `queryLabels` needs: the database and the labeler it answers
/// for.
#[derive(Debug, Clone)]
pub struct LabelQuery {
    /// The database.
    pub pool: PgPool,
    /// The labeler's DID: only its rows are served.
    pub src: String,
}

/// `GET /xrpc/com.atproto.label.queryLabels`: one labeler's labels.
pub async fn query_labels(State(st): State<LabelQuery>, RawQuery(q): RawQuery) -> Response {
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
