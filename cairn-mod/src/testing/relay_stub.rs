//! A relay stub: a `subscribeRepos` WebSocket server on a loopback port
//! that replays scripted frames after the client's cursor and records each
//! connection's cursor. Like a real relay, it upgrades only on
//! `/xrpc/com.atproto.sync.subscribeRepos` and answers 404 on any other
//! path (the root included).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use futures_util::{SinkExt, StreamExt};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;

use crate::relay::stream::SUBSCRIBE_PATH;

/// Scripted frames: `(seq, bytes)`.
type Frames = Arc<Mutex<Vec<(i64, Vec<u8>)>>>;

/// A running relay stub. Dropping it stops the server.
#[derive(Debug)]
pub struct RelayStub {
    addr: SocketAddr,
    frames: Frames,
    cursors: Arc<Mutex<Vec<Option<i64>>>>,
    task: JoinHandle<()>,
}

impl RelayStub {
    /// Start a stub serving `frames` (`seq`, bytes), in order.
    pub async fn start(frames: Vec<(i64, Vec<u8>)>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the relay stub");
        let addr = listener.local_addr().expect("address");
        let frames = Arc::new(Mutex::new(frames));
        let cursors = Arc::new(Mutex::new(Vec::new()));
        let (f, c) = (frames.clone(), cursors.clone());
        let task = tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let (f, c) = (f.clone(), c.clone());
                tokio::spawn(async move {
                    let mut cursor = None;
                    let cb = |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
                        if req.uri().path() != SUBSCRIBE_PATH {
                            let mut not_found = ErrorResponse::new(Some("not found".to_owned()));
                            *not_found.status_mut() = StatusCode::NOT_FOUND;
                            return Err(not_found);
                        }
                        cursor = req.uri().query().and_then(|q| {
                            url::form_urlencoded::parse(q.as_bytes())
                                .find(|(k, _)| k == "cursor")
                                .and_then(|(_, v)| v.parse::<i64>().ok())
                        });
                        Ok(resp)
                    };
                    let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(sock, cb).await else {
                        return;
                    };
                    c.lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(cursor);
                    let to_send: Vec<Vec<u8>> = f
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .iter()
                        .filter(|(seq, _)| cursor.is_none_or(|cur| *seq > cur))
                        .map(|(_, b)| b.clone())
                        .collect();
                    for b in to_send {
                        if ws.send(Message::Binary(b.into())).await.is_err() {
                            return;
                        }
                    }
                    // Hold the connection open until the client goes.
                    while let Some(Ok(_)) = ws.next().await {}
                });
            }
        });
        Self {
            addr,
            frames,
            cursors,
            task,
        }
    }

    /// The stub's `ws://` host root (configure this, as `[relays] urls`
    /// would name a relay; the stream lives under it).
    pub fn url(&self) -> String {
        format!("ws://{}", self.addr)
    }

    /// Add frames for later connections.
    pub fn push(&self, seq: i64, frame: Vec<u8>) {
        self.frames
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((seq, frame));
    }

    /// The cursor each connection asked for, in order.
    pub fn cursors(&self) -> Vec<Option<i64>> {
        self.cursors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for RelayStub {
    fn drop(&mut self) {
        self.task.abort();
    }
}
