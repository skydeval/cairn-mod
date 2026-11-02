//! The label sequencer and the `subscribeLabels` stream (,,
//!).
//!
//! - **Sequencer.** Every label insert also sends `NOTIFY cairn_label`,
//!   delivered on commit. One [`Sequencer`] per process listens, reads the
//!   rows above the last id it saw in id order, and fans each out to the
//!   connections. Because label rows are written only under the chain-tip
//!   lock, ids become visible in id order, so reading `id > last` never
//!   skips a row that commits later. A 5 s poll covers a lost notification.
//! - **A connection** ([`stream`]): no cursor streams live labels only; a
//!   cursor at or below the head replays `cursor < id <= head` in pages of
//!   500 and then streams live, skipping ids already sent; a cursor above
//!   the head is answered `FutureCursor` and closed; a cursor that is not an
//!   integer closes the connection (1008). The whole history is replayed:
//!   the table is append-only, negations are rows of their own.
//! - **A slow consumer** whose live buffer passes 500 labels is sent
//!   `ConsumerTooSlow` and closed.
//! - **Restore hold.** While `labels_held_after_restore` is set in
//!   `service_state`, each connection is recorded under
//!   `subscribe_connections_since_restore` with the cursor it presented and
//!   whether it was answered `FutureCursor`, for the operator (`cairn admin
//!   status`, the UI header).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use proto_blue::lex_data::LexValue;
use sqlx::PgPool;
use sqlx::postgres::PgListener;
use tokio::sync::broadcast;

use super::{Label, StoredLabel, wire_value};

/// The NOTIFY channel.
pub const CHANNEL: &str = "cairn_label";
/// Replay page size.
pub const PAGE: i64 = 500;
/// The most live labels a connection may have waiting.
pub const BUFFER: usize = 500;
/// The `service_state` key of the restore hold.
pub const HOLD_KEY: &str = "labels_held_after_restore";
/// The `service_state` key of the connection record during the hold.
pub const CONNECTIONS_KEY: &str = "subscribe_connections_since_restore";
/// The most connections recorded during one hold.
pub const MAX_RECORDED: i32 = 1000;

const POLL: Duration = Duration::from_secs(5);

/// The process's label fan-out.
#[derive(Debug, Clone)]
pub struct Sequencer {
    tx: broadcast::Sender<Arc<StoredLabel>>,
}

type Row = (
    i64,
    String,
    String,
    String,
    String,
    bool,
    String,
    Option<String>,
    Vec<u8>,
    Option<i64>,
);

fn from_row(r: Row) -> StoredLabel {
    StoredLabel {
        id: r.0,
        label: Label {
            ver: 1,
            src: r.1,
            uri: r.2,
            cid: (!r.3.is_empty()).then_some(r.3),
            val: r.4,
            neg: r.5,
            cts: r.6,
            exp: r.7,
            sig: r.8.try_into().ok(),
        },
        event_id: r.9,
    }
}

/// Rows with `after < id <= upto`, in id order, at most [`PAGE`].
async fn page(pool: &PgPool, after: i64, upto: i64) -> Result<Vec<StoredLabel>, sqlx::Error> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, src, uri, cid, val, neg, cts, exp, sig, event_id FROM label
         WHERE id > $1 AND id <= $2 ORDER BY id LIMIT $3",
    )
    .bind(after)
    .bind(upto)
    .bind(PAGE)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(from_row).collect())
}

/// The highest label id (0 when there is none).
///
/// # Errors
///
/// A database error.
pub async fn head(pool: &PgPool) -> Result<i64, sqlx::Error> {
    let h: Option<i64> = sqlx::query_scalar("SELECT max(id) FROM label")
        .fetch_one(pool)
        .await?;
    Ok(h.unwrap_or(0))
}

impl Sequencer {
    /// Start the sequencer task with the default buffer.
    ///
    /// # Errors
    ///
    /// The listener cannot connect.
    pub async fn start(pool: PgPool) -> Result<Self, sqlx::Error> {
        Self::start_with_buffer(pool, BUFFER).await
    }

    /// Start with a given per-connection buffer (tests use a small one).
    ///
    /// # Errors
    ///
    /// The listener cannot connect.
    pub async fn start_with_buffer(pool: PgPool, buffer: usize) -> Result<Self, sqlx::Error> {
        let mut listener = PgListener::connect_with(&pool).await?;
        listener.listen(CHANNEL).await?;
        let (tx, _) = broadcast::channel(buffer);
        let mut last = head(&pool).await?;
        let out = tx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    r = listener.recv() => {
                        if r.is_err() {
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                    () = tokio::time::sleep(POLL) => {}
                }
                // Drain everything committed above `last`.
                loop {
                    let rows = match page(&pool, last, i64::MAX).await {
                        Ok(r) => r,
                        Err(e) => {
                            tracing::warn!(event = "label_sequencer_read_failed", error = %crate::error::Error::from(e));
                            break;
                        }
                    };
                    let n = rows.len();
                    for row in rows {
                        last = row.id;
                        // No receivers is fine.
                        let _ = out.send(Arc::new(row));
                    }
                    if i64::try_from(n).unwrap_or(i64::MAX) < PAGE {
                        break;
                    }
                }
            }
        });
        Ok(Self { tx })
    }

    /// A receiver for live labels. Take it **before** reading the head, so
    /// nothing committed between the two is missed.
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<StoredLabel>> {
        self.tx.subscribe()
    }
}

fn header(op: i64, t: Option<&str>) -> LexValue {
    let mut m = BTreeMap::new();
    m.insert("op".to_owned(), LexValue::Integer(op));
    if let Some(t) = t {
        m.insert("t".to_owned(), LexValue::String(t.to_owned()));
    }
    LexValue::Map(m)
}

fn frame(h: LexValue, body: LexValue) -> Vec<u8> {
    let mut out = proto_blue::lex_cbor::encode(&h).expect("frame header encodes");
    out.extend(proto_blue::lex_cbor::encode(&body).expect("frame body encodes"));
    out
}

/// A `#labels` frame: header `{op: 1, t: "#labels"}`, body `{seq, labels:
/// [label]}`.
pub fn labels_frame(l: &StoredLabel) -> Option<Vec<u8>> {
    let mut body = BTreeMap::new();
    body.insert("seq".to_owned(), LexValue::Integer(l.id));
    body.insert(
        "labels".to_owned(),
        LexValue::Array(vec![wire_value(&l.label).ok()?]),
    );
    Some(frame(header(1, Some("#labels")), LexValue::Map(body)))
}

/// An error frame: header `{op: -1}`, body `{error, message?}`.
pub fn error_frame(error: &str, message: Option<&str>) -> Vec<u8> {
    let mut body = BTreeMap::new();
    body.insert("error".to_owned(), LexValue::String(error.to_owned()));
    if let Some(m) = message {
        body.insert("message".to_owned(), LexValue::String(m.to_owned()));
    }
    frame(header(-1, None), LexValue::Map(body))
}

/// What the client side of a connection did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEvent {
    /// Gone (closed, errored).
    Gone,
    /// A ping or pong: keep going.
    Control,
    /// Application data, which a subscriber must not send.
    Data,
}

/// A connection's transport: the WebSocket in production, a recorder in
/// tests.
pub trait Conn: Send {
    /// Send a binary frame; `false` when the client is gone.
    fn send(&mut self, frame: Vec<u8>) -> impl Future<Output = bool> + Send;
    /// Wait for the client's next message.
    fn recv(&mut self) -> impl Future<Output = ClientEvent> + Send;
    /// Close with a code and reason.
    fn close(&mut self, code: u16, reason: &'static str) -> impl Future<Output = ()> + Send;
}

/// Close codes (RFC 6455).
pub mod close {
    /// Normal closure.
    pub const NORMAL: u16 = 1000;
    /// Going away.
    pub const GOING_AWAY: u16 = 1001;
    /// Policy violation.
    pub const POLICY: u16 = 1008;
}

/// How a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// The client went away.
    ClientGone,
    /// The cursor was not an integer.
    MalformedCursor,
    /// Answered `FutureCursor`.
    FutureCursor,
    /// Dropped as too slow.
    ConsumerTooSlow,
    /// The client sent data.
    ClientData,
    /// The sequencer stopped, or the database failed.
    ServerSide,
}

/// Record a connection during a restore hold (no-op when no hold is set).
///
/// # Errors
///
/// A database error.
pub async fn record_connection(
    pool: &PgPool,
    cursor: Option<&str>,
    future_cursor: bool,
) -> Result<(), sqlx::Error> {
    let entry = serde_json::json!([{ "cursor": cursor, "futureCursor": future_cursor }]);
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         SELECT $1, jsonb_set($2::jsonb, '{0,at}', to_jsonb(clock_timestamp())), clock_timestamp()
         WHERE EXISTS (SELECT 1 FROM service_state WHERE key = $3 AND value = 'true'::jsonb)
         ON CONFLICT (key) DO UPDATE
             SET value = service_state.value || EXCLUDED.value, updated_at = EXCLUDED.updated_at
             WHERE jsonb_array_length(service_state.value) < $4",
    )
    .bind(CONNECTIONS_KEY)
    .bind(entry)
    .bind(HOLD_KEY)
    .bind(MAX_RECORDED)
    .execute(pool)
    .await?;
    Ok(())
}

/// Serve one connection. `rx` was taken from the [`Sequencer`] and then
/// `head` read with [`head`], both before the upgrade answer, so a label
/// committed after the client sees the upgrade has an id above `head` and
/// arrives on `rx`.
pub async fn stream<C: Conn>(
    conn: &mut C,
    pool: &PgPool,
    mut rx: broadcast::Receiver<Arc<StoredLabel>>,
    head: i64,
    cursor: Option<&str>,
) -> Ended {
    let parsed = match cursor.map(str::parse::<i64>) {
        None => None,
        Some(Ok(c)) => Some(c),
        Some(Err(_)) => {
            conn.close(close::POLICY, "invalid cursor").await;
            return Ended::MalformedCursor;
        }
    };
    let future = parsed.is_some_and(|c| c > head);
    if let Err(e) = record_connection(pool, cursor, future).await {
        tracing::warn!(event = "subscribe_connection_record_failed", error = %crate::error::Error::from(e));
    }
    if future {
        conn.send(error_frame(
            "FutureCursor",
            Some("cursor is ahead of the head"),
        ))
        .await;
        conn.close(close::NORMAL, "FutureCursor").await;
        return Ended::FutureCursor;
    }

    // Live only: everything up to the head read at join is not sent.
    let mut last = head;
    if let Some(c) = parsed {
        // Replay (c, head] in pages.
        last = c.max(0);
        while last < head {
            let Ok(rows) = page(pool, last, head).await else {
                conn.close(close::GOING_AWAY, "unavailable").await;
                return Ended::ServerSide;
            };
            if rows.is_empty() {
                break;
            }
            for r in rows {
                last = r.id;
                let Some(f) = labels_frame(&r) else { continue };
                if !conn.send(f).await {
                    return Ended::ClientGone;
                }
            }
        }
        last = last.max(head);
    }

    loop {
        tokio::select! {
            biased;
            r = rx.recv() => match r {
                Ok(l) => {
                    if l.id <= last {
                        continue;
                    }
                    last = l.id;
                    let Some(f) = labels_frame(&l) else { continue };
                    if !conn.send(f).await {
                        return Ended::ClientGone;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    conn.send(error_frame("ConsumerTooSlow", Some("the stream fell too far behind")))
                        .await;
                    conn.close(close::GOING_AWAY, "ConsumerTooSlow").await;
                    return Ended::ConsumerTooSlow;
                }
                Err(broadcast::error::RecvError::Closed) => {
                    conn.close(close::GOING_AWAY, "shutting down").await;
                    return Ended::ServerSide;
                }
            },
            ev = conn.recv() => match ev {
                ClientEvent::Gone => return Ended::ClientGone,
                ClientEvent::Control => {}
                ClientEvent::Data => {
                    conn.close(close::POLICY, "subscribers send no data").await;
                    return Ended::ClientData;
                }
            },
        }
    }
}
