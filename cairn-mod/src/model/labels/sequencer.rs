//! The label sequencer and the `subscribeLabels` stream.
//!
//! **One sequence per labeler.** Each labeler (`src`)
//! has its own gap-free `seq`; every head, page, cursor and frame here is
//! one labeler's, and a consumer is a consumer of one labeler.
//!
//! - **Sequencer.** Every label insert also sends `NOTIFY cairn_label`,
//!   delivered on commit. One [`Sequencer`] per process listens, reads each
//!   labeler's rows above the last `seq` it saw of that labeler, in `seq`
//!   order, and fans each out to that labeler's connections only. Because
//!   label rows are written only under the chain-tip lock, each labeler's
//!   `seq` values become visible in order, so reading `seq > last` never
//!   skips a row that commits later. A 5 s poll covers a lost notification.
//! - **A connection** ([`stream`]): no cursor streams live labels only; a
//!   cursor at or below the labeler's head replays `cursor < seq <= head` in
//!   pages of 500 and then streams live, skipping numbers already sent; a
//!   cursor above that head is answered `FutureCursor` and closed; a cursor
//!   that is not an integer closes the connection (1008). The whole history
//!   is replayed: the table is append-only, negations are rows of their own.
//! - **A slow consumer** whose live buffer passes 500 labels is sent
//!   `ConsumerTooSlow` and closed.
//! - **Restore hold.** While `labels_held_after_restore` is set in
//!   `service_state`, each connection is recorded under
//!   `subscribe_connections_since_restore` with its labeler, the cursor it
//!   presented and whether it was answered `FutureCursor`, for the operator
//!   (`cairn admin status`, the UI header). A kryphocron connection reaches
//!   [`stream`] only once its token passed, so a refused one is never
//!   listed.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use proto_blue::lex_data::LexValue;
use sqlx::PgPool;
use sqlx::postgres::PgListener;
use tokio::sync::broadcast;

use super::identity::LabelerKind;
use super::store::{LabelRow, from_row};
use super::{StoredLabel, wire_value};
use crate::model::labeler::{CONFIG_CHANNEL, PUBLISH_CHANNEL, Registry};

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

/// One labeler identity's fan-out channel.
type Channel = (String, broadcast::Sender<Arc<StoredLabel>>);

/// The process's label fan-out: one channel per labeler identity. With the
/// registry, an identity created after the start gets its channel on the
/// registry's change notification, before the registry reloads, so its
/// origin is never served before its stream exists.
#[derive(Debug, Clone)]
pub struct Sequencer {
    channels: Arc<std::sync::RwLock<Vec<Channel>>>,
    /// The connections each visitor holds, over every labeler's stream.
    pub visitors: crate::visitor::Shares,
}

/// Add a channel, starting at its head, for every identity in
/// `labeler_identity` that has none yet. Returns whether every one was read.
async fn add_identities(
    pool: &PgPool,
    channels: &std::sync::RwLock<Vec<Channel>>,
    lasts: &mut std::collections::HashMap<String, i64>,
    buffer: usize,
) -> bool {
    let dids: Vec<String> = match sqlx::query_scalar("SELECT did FROM labeler_identity")
        .fetch_all(pool)
        .await
    {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(event = "label_sequencer_read_failed", error = %crate::error::Error::from(e));
            return false;
        }
    };
    let mut ok = true;
    for did in dids {
        if lasts.contains_key(&did) {
            continue;
        }
        let h = match head(pool, &did).await {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!(event = "label_sequencer_read_failed", error = %crate::error::Error::from(e));
                ok = false;
                continue;
            }
        };
        lasts.insert(did.clone(), h);
        let (tx, _) = broadcast::channel(buffer);
        channels
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((did, tx));
    }
    ok
}

/// A new identity's stream, then every labeler read again. Returns whether
/// that is still to be done: a read failed.
async fn reload_all(
    pool: &PgPool,
    channels: &std::sync::RwLock<Vec<Channel>>,
    lasts: &mut std::collections::HashMap<String, i64>,
    buffer: usize,
    registry: &Registry,
) -> bool {
    !add_identities(pool, channels, lasts, buffer).await | !registry.on_notification("").await
}

/// `src`'s rows with `after < seq <= upto`, in `seq` order, at most
/// [`PAGE`].
async fn page(
    pool: &PgPool,
    src: &str,
    after: i64,
    upto: i64,
) -> Result<Vec<StoredLabel>, sqlx::Error> {
    let rows: Vec<LabelRow> = sqlx::query_as(
        "SELECT id, seq, src, uri, cid, val, neg, cts, exp, sig, event_id FROM label
         WHERE src = $1 AND seq > $2 AND seq <= $3 ORDER BY seq LIMIT $4",
    )
    .bind(src)
    .bind(after)
    .bind(upto)
    .bind(PAGE)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(from_row).collect())
}

/// The labeler `src`'s head: its highest `seq` (0 when it has none).
///
/// # Errors
///
/// A database error.
pub async fn head(pool: &PgPool, src: &str) -> Result<i64, sqlx::Error> {
    let h: Option<i64> = sqlx::query_scalar("SELECT max(seq) FROM label WHERE src = $1")
        .bind(src)
        .fetch_one(pool)
        .await?;
    Ok(h.unwrap_or(0))
}

impl Sequencer {
    /// Start the sequencer task for the labelers `srcs` (their DIDs), with
    /// the default buffer.
    ///
    /// # Errors
    ///
    /// The listener cannot connect.
    pub async fn start(pool: PgPool, srcs: &[&str]) -> Result<Self, sqlx::Error> {
        Self::start_with_buffer(pool, srcs, BUFFER).await
    }

    /// Start with a given per-connection buffer (tests use a small one).
    ///
    /// # Errors
    ///
    /// The listener cannot connect.
    pub async fn start_with_buffer(
        pool: PgPool,
        srcs: &[&str],
        buffer: usize,
    ) -> Result<Self, sqlx::Error> {
        Self::start_inner(pool, srcs, buffer, None).await
    }

    /// Start with the default buffer, also listening for the labeler
    /// registry's change notifications: each reloads its
    /// labeler's cache entry, and a lost connection reloads every labeler,
    /// since a notification sent while it was down is lost. A reload that
    /// fails is made again, every labeler with it, at the next poll. A published
    /// record's change ([`PUBLISH_CHANNEL`]) only touches the registry.
    ///
    /// # Errors
    ///
    /// The listener cannot connect.
    pub async fn start_with_registry(
        pool: PgPool,
        srcs: &[&str],
        registry: Registry,
    ) -> Result<Self, sqlx::Error> {
        Self::start_inner(pool, srcs, BUFFER, Some(registry)).await
    }

    async fn start_inner(
        pool: PgPool,
        srcs: &[&str],
        buffer: usize,
        registry: Option<Registry>,
    ) -> Result<Self, sqlx::Error> {
        let mut listener = PgListener::connect_with(&pool).await?;
        listener.listen(CHANNEL).await?;
        if registry.is_some() {
            listener.listen(CONFIG_CHANNEL).await?;
            listener.listen(PUBLISH_CHANNEL).await?;
        }
        let mut channels = Vec::with_capacity(srcs.len());
        let mut lasts = std::collections::HashMap::with_capacity(srcs.len());
        for src in srcs {
            if lasts.contains_key(*src) {
                continue;
            }
            let (tx, _) = broadcast::channel(buffer);
            channels.push(((*src).to_owned(), tx));
            lasts.insert((*src).to_owned(), head(&pool, src).await?);
        }
        let channels = Arc::new(std::sync::RwLock::new(channels));
        // Whether a labeler's configuration is still to be read again: a
        // reload failed, and its notification will not come twice.
        let mut stale =
            registry.is_some() && !add_identities(&pool, &channels, &mut lasts, buffer).await;
        let out = channels.clone();
        tokio::spawn(async move {
            loop {
                let retry = std::mem::take(&mut stale);
                tokio::select! {
                    r = listener.try_recv() => match r {
                        Ok(Some(n)) => {
                            if n.channel() == CONFIG_CHANNEL {
                                if let Some(registry) = &registry {
                                    // A new identity's stream first, then
                                    // the registry that serves its origin.
                                    stale = retry
                                        | !add_identities(&pool, &out, &mut lasts, buffer).await
                                        | !registry.on_notification(n.payload()).await;
                                }
                                // A configuration change commits no label.
                                continue;
                            }
                            if n.channel() == PUBLISH_CHANNEL {
                                if let Some(registry) = &registry {
                                    registry.touch();
                                }
                                stale = retry;
                                continue;
                            }
                        }
                        // The connection was lost (the next call
                        // reconnects): notifications sent meanwhile are
                        // gone, so reload every labeler.
                        Ok(None) => {
                            if let Some(registry) = &registry {
                                stale = reload_all(&pool, &out, &mut lasts, buffer, registry).await;
                            }
                        }
                        Err(_) => {
                            stale = retry;
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    },
                    () = tokio::time::sleep(POLL) => {
                        if retry && let Some(registry) = &registry {
                            stale = reload_all(&pool, &out, &mut lasts, buffer, registry).await;
                        }
                    }
                }
                // Drain everything committed above each labeler's `last`.
                // (The notification names the labeler; draining every one
                // is as cheap and also covers a lost one.)
                let snapshot: Vec<Channel> = out
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                for (src, tx) in &snapshot {
                    let Some(last) = lasts.get_mut(src) else {
                        continue;
                    };
                    loop {
                        let rows = match page(&pool, src, *last, i64::MAX).await {
                            Ok(r) => r,
                            Err(e) => {
                                tracing::warn!(event = "label_sequencer_read_failed", error = %crate::error::Error::from(e));
                                break;
                            }
                        };
                        let n = rows.len();
                        for row in rows {
                            *last = row.seq;
                            // No receivers is fine.
                            let _ = tx.send(Arc::new(row));
                        }
                        if i64::try_from(n).unwrap_or(i64::MAX) < PAGE {
                            break;
                        }
                    }
                }
            }
        });
        Ok(Self {
            channels,
            visitors: crate::visitor::Shares::default(),
        })
    }

    /// A receiver for the labeler `src`'s live labels (`None` for a DID that
    /// is not one of the labelers). Take it **before** reading the head, so
    /// nothing committed between the two is missed.
    pub fn subscribe(&self, src: &str) -> Option<broadcast::Receiver<Arc<StoredLabel>>> {
        self.channels
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|(s, _)| s == src)
            .map(|(_, tx)| tx.subscribe())
    }

    /// How many receivers the labeler `src`'s live labels have now.
    pub fn subscribers(&self, src: &str) -> usize {
        self.channels
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|(s, _)| s == src)
            .map_or(0, |(_, tx)| tx.receiver_count())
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
    body.insert("seq".to_owned(), LexValue::Integer(l.seq));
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

/// Record a connection to `labeler`'s stream during a restore hold (no-op
/// when no hold is set).
///
/// # Errors
///
/// A database error.
pub async fn record_connection(
    pool: &PgPool,
    labeler: LabelerKind,
    cursor: Option<&str>,
    future_cursor: bool,
) -> Result<(), sqlx::Error> {
    let entry = serde_json::json!([{
        "labeler": labeler.as_str(),
        "cursor": cursor,
        "futureCursor": future_cursor
    }]);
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

/// The labeler a connection consumes: its DID and which one it is.
#[derive(Debug, Clone, Copy)]
pub struct StreamOf<'a> {
    /// The labeler's DID.
    pub src: &'a str,
    /// Which labeler.
    pub kind: LabelerKind,
}

/// Serve one connection to `of`'s stream. `rx` was taken from the
/// [`Sequencer`] for that labeler and then `head` read with [`head`] for it,
/// both before the upgrade answer, so a label committed after the client
/// sees the upgrade has a `seq` above `head` and arrives on `rx`.
pub async fn stream<C: Conn>(
    conn: &mut C,
    pool: &PgPool,
    of: StreamOf<'_>,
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
    if let Err(e) = record_connection(pool, of.kind, cursor, future).await {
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
            let Ok(rows) = page(pool, of.src, last, head).await else {
                conn.close(close::GOING_AWAY, "unavailable").await;
                return Ended::ServerSide;
            };
            if rows.is_empty() {
                break;
            }
            for r in rows {
                last = r.seq;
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
                    // The channel is this labeler's; the check is a guard.
                    if l.label.src != of.src || l.seq <= last {
                        continue;
                    }
                    last = l.seq;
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
