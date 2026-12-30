//! One relay's stream.
//!
//! - **Connect:** to [`SUBSCRIBE_PATH`] under the configured host root
//!   ([`subscribe_url`]), `wss` only, to an address the SSRF rules allow (cairn
//!   resolves the host and connects the socket itself, then runs TLS over
//!   it), unauthenticated, frames capped at 5 MiB, resuming from the stored
//!   cursor.
//! - **Reconnect:** a relay that refuses, drops or stalls (no frame for
//!   60 s) is reconnected with backoff, 1 s doubling to 5 minutes (reset
//!   once a connection moves the stream forward by a frame, which an error
//!   frame does not). It never stops cairn.
//! - **Cursor:** written to `service_state` after the frame's rows commit,
//!   at most once a second, and never past the lowest `seq` still held for a
//!   pending subject or released and not yet applied ([`super::tracked`]).
//! - **A gap that cannot be written** ends the connection with the cursor
//!   where it was, so what it stands for is read again.
//! - **Metrics:** `cairn_relay_connected{relay}` and
//!   `cairn_relay_lag_seconds{relay}` (now minus the last frame's time).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use sqlx::PgPool;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use url::Url;

use super::apply::{
    AccountRow, SyncInput, apply_account, apply_commit, apply_sync, clear_cursor, load_cursor,
    save_cursor,
};
use super::chain::{self, GapKind};
use super::frame::{self, Frame, FrameError, MAX_FRAME_BYTES};
use super::tracked::{Class, TrackedSet};
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, is_blocked_ip};

/// No frame for this long is a stall.
pub const STALL: Duration = Duration::from_secs(60);
/// The first reconnect delay.
pub const BACKOFF_START: Duration = Duration::from_secs(1);
/// The longest reconnect delay.
pub const BACKOFF_MAX: Duration = Duration::from_secs(300);
/// The most often a cursor is written.
pub const CURSOR_EVERY: Duration = Duration::from_secs(1);
/// The connect budget (DNS, TCP, TLS and the upgrade).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long one address of a host may take to accept the connection before
/// the next one is tried, within [`CONNECT_TIMEOUT`].
pub const ADDRESS_TIMEOUT: Duration = Duration::from_secs(5);
/// The most the cursor moves past one frame over the cap.
const MAX_CAP_STEP: i64 = 1 << 20;
/// How many times a frame is applied before it is given up (a gap).
pub const APPLY_ATTEMPTS: u32 = 3;
/// The wait after a failed apply, times the attempt number.
pub const APPLY_RETRY: Duration = Duration::from_millis(250);
/// The XRPC path of the stream, under a relay's host root.
pub const SUBSCRIBE_PATH: &str = "/xrpc/com.atproto.sync.subscribeRepos";

/// The `subscribeRepos` endpoint for a configured relay URL. `[relays] urls`
/// name host roots (`wss://bsky.network`); the stream's path is appended to
/// the configured path. A URL that already ends in that path is taken as
/// it is, so the path is never doubled. A trailing `/` is dropped either way.
pub fn subscribe_url(configured: &Url) -> Url {
    let mut url = configured.clone();
    let base = url.path().trim_end_matches('/').to_owned();
    if base.ends_with(SUBSCRIBE_PATH) {
        url.set_path(&base);
    } else {
        url.set_path(&format!("{base}{SUBSCRIBE_PATH}"));
    }
    url
}

/// The UI's view of the relays (for the status header).
#[derive(Debug, Default)]
pub struct RelayStatus {
    /// `[relays] urls = []`: the relay log is off.
    pub disabled: bool,
    health: Mutex<HashMap<String, Health>>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Health {
    connected: bool,
    last_frame: Option<Instant>,
}

impl RelayStatus {
    /// A status for an enabled or disabled log.
    pub fn new(disabled: bool) -> Self {
        Self {
            disabled,
            health: Mutex::default(),
        }
    }

    fn update(&self, relay: &str, f: impl FnOnce(&mut Health)) {
        let mut h = self.health.lock().unwrap_or_else(PoisonError::into_inner);
        f(h.entry(relay.to_owned()).or_default());
    }

    /// Whether `relay` is connected.
    pub fn connected(&self, relay: &str) -> bool {
        self.health
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(relay)
            .is_some_and(|h| h.connected)
    }

    /// Whether some relay is connected now (never while the log is off):
    /// the takedown re-read note's "may never succeed" test.
    pub fn any_connected(&self) -> bool {
        !self.disabled
            && self
                .health
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .values()
                .any(|h| h.connected)
    }

    /// Whether no relay has delivered a frame within `within` (the header
    /// warns at 5 minutes). Never true while the log is off.
    pub fn silent_for(&self, within: Duration, since_start: Instant) -> bool {
        if self.disabled {
            return false;
        }
        let h = self.health.lock().unwrap_or_else(PoisonError::into_inner);
        let last = h.values().filter_map(|h| h.last_frame).max();
        last.unwrap_or(since_start).elapsed() >= within
    }
}

/// Why a connection could not be made.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    /// Not a `wss` URL (or `ws` where the policy allows it).
    #[error("only wss relay URLs are allowed")]
    NotWss,
    /// No usable host.
    #[error("the relay URL has no usable host")]
    BadUrl,
    /// Every address is a blocked address.
    #[error("the relay host is a blocked address")]
    Blocked,
    /// DNS, TCP or TLS failed.
    #[error("connect failed: {0}")]
    Io(std::io::ErrorKind),
    /// The upgrade failed.
    #[error("the WebSocket upgrade failed")]
    Upgrade,
}

/// A byte stream the WebSocket runs over (TCP, or TLS over TCP).
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// A connected relay stream.
pub type RelaySocket = WebSocketStream<Box<dyn Io>>;

fn tls_config() -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// Connect to `url` under `policy` (production: [`FetchPolicy::STRICT`],
/// `wss` and public addresses only).
///
/// # Errors
///
/// [`ConnectError`].
pub async fn connect(url: &Url, policy: FetchPolicy) -> Result<RelaySocket, ConnectError> {
    let tls = match url.scheme() {
        "wss" => true,
        "ws" if policy.allow_http => false,
        _ => return Err(ConnectError::NotWss),
    };
    let port = url.port_or_known_default().ok_or(ConnectError::BadUrl)?;
    let (name, addrs): (String, Vec<SocketAddr>) = match url.host() {
        Some(url::Host::Domain(d)) => (
            d.to_owned(),
            tokio::net::lookup_host((d, port))
                .await
                .map_err(|e| ConnectError::Io(e.kind()))?
                .collect(),
        ),
        Some(url::Host::Ipv4(v4)) => (v4.to_string(), vec![SocketAddr::new(IpAddr::V4(v4), port)]),
        Some(url::Host::Ipv6(v6)) => (v6.to_string(), vec![SocketAddr::new(IpAddr::V6(v6), port)]),
        None => return Err(ConnectError::BadUrl),
    };
    let allowed: Vec<SocketAddr> = addrs
        .into_iter()
        .filter(|a| policy.allow_private || !is_blocked_ip(a.ip()))
        .collect();
    if allowed.is_empty() {
        return Err(ConnectError::Blocked);
    }
    let mut last = std::io::ErrorKind::NotFound;
    let mut tcp = None;
    for a in allowed {
        match tokio::time::timeout(ADDRESS_TIMEOUT, tokio::net::TcpStream::connect(a)).await {
            Ok(Ok(s)) => {
                tcp = Some(s);
                break;
            }
            Ok(Err(e)) => last = e.kind(),
            Err(_) => last = std::io::ErrorKind::TimedOut,
        }
    }
    let tcp = tcp.ok_or(ConnectError::Io(last))?;
    let io: Box<dyn Io> = if tls {
        let server =
            rustls::pki_types::ServerName::try_from(name).map_err(|_| ConnectError::BadUrl)?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config()));
        Box::new(
            connector
                .connect(server, tcp)
                .await
                .map_err(|e| ConnectError::Io(e.kind()))?,
        )
    } else {
        Box::new(tcp)
    };
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME_BYTES))
        .max_frame_size(Some(MAX_FRAME_BYTES));
    let (ws, _) = tokio_tungstenite::client_async_with_config(url.as_str(), io, Some(config))
        .await
        .map_err(|_| ConnectError::Upgrade)?;
    Ok(ws)
}

/// One relay's consumer.
pub struct Consumer {
    pool: PgPool,
    /// The relay's normalized URL (the `relay` column and the cursor key).
    relay: String,
    url: Url,
    policy: FetchPolicy,
    tracked: Arc<TrackedSet>,
    status: Arc<RelayStatus>,
    /// The shared resolver: the consumer reads it only through its
    /// non-fetching accessors and records `#identity` in it; it never
    /// fetches.
    resolver: DidResolver,
    replay: mpsc::UnboundedReceiver<Arc<Frame>>,
    processed: Option<i64>,
    written: Option<i64>,
    last_write: Option<Instant>,
    /// How far the next frame over the cap moves the cursor: doubled each
    /// time one follows another with no usable frame between.
    cap_step: i64,
}

impl std::fmt::Debug for Consumer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Consumer")
            .field("relay", &self.relay)
            .finish()
    }
}

/// How a read loop ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// No frame for [`STALL`].
    Stalled,
    /// The relay closed or the socket failed.
    Closed,
    /// The relay sent an error frame.
    ErrorFrame,
}

impl Consumer {
    /// A consumer for `relay` (normalized) at `url`, the configured relay
    /// URL; it connects to [`subscribe_url`] of it.
    pub fn new(
        pool: PgPool,
        relay: &str,
        url: Url,
        policy: FetchPolicy,
        tracked: Arc<TrackedSet>,
        status: Arc<RelayStatus>,
        resolver: DidResolver,
    ) -> Self {
        let replay = tracked.register(relay);
        Self {
            pool,
            relay: relay.to_owned(),
            url: subscribe_url(&url),
            policy,
            tracked,
            status,
            resolver,
            replay,
            processed: None,
            written: None,
            last_write: None,
            cap_step: 1,
        }
    }

    fn gauge(&self, v: f64) {
        metrics::gauge!("cairn_relay_connected", "relay" => self.relay.clone()).set(v);
    }

    /// Decode and apply one frame. A database error is retried; a frame
    /// that still fails writes its DID's gap before the cursor passes it,
    /// and one whose gap cannot be written either ends the connection
    /// unprocessed, so it is read again (`apply_or_gap`).
    ///
    /// # Errors
    ///
    /// The relay sent an error frame, or a frame could be neither applied
    /// nor gapped, or a gap could not be written (the connection is
    /// dropped).
    pub async fn handle(&mut self, bytes: &[u8]) -> Result<(), Ended> {
        let frame = match frame::decode(bytes) {
            Ok(f) => f,
            Err(e) => {
                // An unusable frame whose DID can be read is a
                // DID gap (when tracked); one whose DID cannot is a relay
                // gap.
                tracing::warn!(event = "relay_frame_undecodable", relay = %self.relay, error = %e);
                let written = match e {
                    FrameError::Undecodable { did: Some(did) } => {
                        if self.tracked.did_class(&did) == Class::Untracked {
                            Ok(())
                        } else {
                            chain::gap_alone(&self.pool, &did, GapKind::Did)
                                .await
                                .map(|_| ())
                        }
                    }
                    _ => chain::relay_gap(&self.pool, &self.relay).await.map(|_| ()),
                };
                if let Err(e) = written {
                    tracing::warn!(event = "relay_gap_write_failed", relay = %self.relay, error = %e);
                    return Err(Ended::Closed);
                }
                return Ok(());
            }
        };
        if let Frame::Error { error } = &frame {
            tracing::warn!(event = "relay_error_frame", relay = %self.relay, error = %error);
            if error == "FutureCursor" || error == "OutdatedCursor" {
                // A cursor the relay rejects: a relay gap, and the next
                // connection starts from the relay's live stream.
                self.cursor_rejected().await;
            }
            return Err(Ended::ErrorFrame);
        }
        if let Frame::Info { name } = &frame {
            tracing::warn!(event = "relay_info", relay = %self.relay, name = %name);
            if name == "OutdatedCursor" {
                // The relay no longer holds our cursor: whatever it dropped
                // is a relay gap.
                if let Err(e) = chain::relay_gap(&self.pool, &self.relay).await {
                    tracing::warn!(event = "relay_gap_write_failed", relay = %self.relay, error = %e);
                    return Err(Ended::Closed);
                }
            }
            return Ok(());
        }
        let frame = Arc::new(frame);
        if !self.apply_or_gap(&frame).await {
            // Neither the frame nor its gap could be written: end the
            // connection, so the next one resumes from the cursor, which has
            // not passed this frame.
            return Err(Ended::Closed);
        }
        if let Some(seq) = frame.seq() {
            self.processed = Some(self.processed.map_or(seq, |p| p.max(seq)));
            self.cap_step = 1;
        }
        self.save_cursor(false).await;
        Ok(())
    }

    /// Apply a frame, retrying a database error [`APPLY_ATTEMPTS`] times.
    /// A frame that still fails is never passed silently: its DID
    /// (when tracked or pending) gets a DID gap, so its tracked URIs are
    /// re-read at the PDS. Returns false only when the gap could not be
    /// written either (the caller must not move the cursor past the frame).
    async fn apply_or_gap(&mut self, frame: &Arc<Frame>) -> bool {
        for attempt in 1..=APPLY_ATTEMPTS {
            if self.apply(frame).await {
                return true;
            }
            if attempt < APPLY_ATTEMPTS {
                tokio::time::sleep(APPLY_RETRY * attempt).await;
            }
        }
        let Some(did) = frame.did() else {
            return chain::relay_gap(&self.pool, &self.relay).await.is_ok();
        };
        if self.tracked.did_class(did) == Class::Untracked {
            return true;
        }
        tracing::warn!(
            event = "relay_frame_dropped",
            relay = %self.relay,
            did,
            seq = frame.seq(),
            "a frame failed to apply; its DID is gapped so its tracked URIs are re-read"
        );
        match chain::gap_alone(&self.pool, did, GapKind::Did).await {
            Ok(_) => true,
            Err(e) => {
                tracing::warn!(event = "relay_gap_write_failed", relay = %self.relay, error = %e);
                false
            }
        }
    }

    /// Apply a frame; false on a database error.
    async fn apply(&mut self, frame: &Arc<Frame>) -> bool {
        if let Some(t) = match &**frame {
            Frame::Commit(c) => c.time,
            Frame::Account { time, .. } | Frame::Identity { time, .. } => *time,
            _ => None,
        } {
            let lag = (chrono::Utc::now() - t).num_milliseconds() as f64 / 1000.0;
            metrics::gauge!("cairn_relay_lag_seconds", "relay" => self.relay.clone())
                .set(lag.max(0.0));
        }
        let result = match &**frame {
            Frame::Commit(c) => {
                match apply_commit(&self.pool, &self.relay, c, &self.tracked, &self.resolver).await
                {
                    Ok(applied) => {
                        if applied.hold {
                            self.tracked.hold(&self.relay, frame.clone());
                        }
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
            Frame::Account {
                seq,
                did,
                time,
                active,
                status,
            } => {
                let row = AccountRow {
                    kind: "account",
                    did,
                    active: Some(*active),
                    status: status.as_deref(),
                    handle: None,
                    seq: *seq,
                    time: *time,
                };
                self.account(frame, did, &row).await
            }
            Frame::Identity {
                seq,
                did,
                time,
                handle,
            } => {
                let row = AccountRow {
                    kind: "identity",
                    did,
                    active: None,
                    status: None,
                    handle: handle.as_deref(),
                    seq: *seq,
                    time: *time,
                };
                self.account(frame, did, &row).await
            }
            Frame::Sync {
                seq,
                did,
                rev,
                time,
                blocks,
            } => match self.tracked.did_class(did) {
                Class::Tracked => apply_sync(
                    &self.pool,
                    &self.relay,
                    &SyncInput {
                        did,
                        rev,
                        seq: *seq,
                        time: *time,
                        blocks,
                    },
                    &self.resolver,
                )
                .await
                .map(|_| ()),
                Class::Pending => {
                    self.tracked.hold(&self.relay, frame.clone());
                    Ok(())
                }
                Class::Untracked => Ok(()),
            },
            Frame::Info { .. } | Frame::Error { .. } | Frame::Other { .. } => Ok(()),
        };
        match result {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(event = "relay_apply_failed", relay = %self.relay, error = %e);
                false
            }
        }
    }

    async fn account(
        &self,
        frame: &Arc<Frame>,
        did: &str,
        row: &AccountRow<'_>,
    ) -> Result<(), crate::db::TxError> {
        match self.tracked.did_class(did) {
            Class::Tracked => {
                // Until a fetch that starts later,
                // this relay's frames for the DID have no current document.
                if row.kind == "identity" {
                    self.resolver.note_identity(&self.relay, did);
                }
                apply_account(&self.pool, &self.relay, row)
                    .await
                    .map(|_| ())
            }
            Class::Pending => {
                self.tracked.hold(&self.relay, frame.clone());
                Ok(())
            }
            Class::Untracked => Ok(()),
        }
    }

    /// The relay rejected the cursor: a relay gap, and the stored cursor is
    /// cleared so the next connection takes the live stream. A gap that
    /// cannot be written keeps the cursor, so the relay rejects it again.
    async fn cursor_rejected(&mut self) {
        if let Err(e) = chain::relay_gap(&self.pool, &self.relay).await {
            tracing::warn!(event = "relay_gap_write_failed", relay = %self.relay, error = %e);
            return;
        }
        if let Err(e) = clear_cursor(&self.pool, &self.relay).await {
            tracing::warn!(event = "relay_cursor_write_failed", relay = %self.relay, error = %crate::error::Error::from(e));
        }
        self.processed = None;
        self.written = None;
    }

    /// A frame over the 5 MiB cap ended the connection before cairn could
    /// read its DID: a relay gap, and the cursor moves past the last
    /// processed frame so the next connection does not ask for it again. Its
    /// `seq` is not known and need not be the next one, so the cursor moves
    /// twice as far each time the next connection meets it again (the gap
    /// covers what is passed over). A gap that cannot be written moves
    /// nothing.
    async fn over_cap(&mut self) {
        tracing::warn!(event = "relay_frame_over_cap", relay = %self.relay);
        if let Err(e) = chain::relay_gap(&self.pool, &self.relay).await {
            tracing::warn!(event = "relay_gap_write_failed", relay = %self.relay, error = %e);
            return;
        }
        let base = match self.storable_cursor() {
            Some(c) => Some(c),
            None => load_cursor(&self.pool, &self.relay).await.ok().flatten(),
        };
        if let Some(c) = base {
            self.processed = Some(c.saturating_add(self.cap_step));
            self.cap_step = self.cap_step.saturating_mul(2).min(MAX_CAP_STEP);
            self.save_cursor(true).await;
        }
    }

    /// The cursor that may be stored: the last processed `seq`, but never
    /// past a frame still held, or released and not yet applied.
    pub fn storable_cursor(&self) -> Option<i64> {
        let p = self.processed?;
        Some(match self.tracked.lowest_held(&self.relay) {
            Some(h) => p.min(h - 1),
            None => p,
        })
    }

    async fn save_cursor(&mut self, force: bool) {
        let Some(c) = self.storable_cursor() else {
            return;
        };
        if self.written == Some(c) {
            return;
        }
        if !force && self.last_write.is_some_and(|t| t.elapsed() < CURSOR_EVERY) {
            return;
        }
        match save_cursor(&self.pool, &self.relay, c).await {
            Ok(()) => {
                self.written = Some(c);
                self.last_write = Some(Instant::now());
            }
            Err(e) => {
                tracing::warn!(event = "relay_cursor_write_failed", relay = %self.relay, error = %crate::error::Error::from(e));
            }
        }
    }

    /// Apply one released frame, or hold it again when neither it nor its
    /// gap could be written. Whether it was dealt with.
    async fn apply_one_released(&mut self, frame: &Arc<Frame>) -> bool {
        let done = self.apply_or_gap(frame).await;
        if !done {
            self.tracked.hold(&self.relay, frame.clone());
        }
        self.tracked.applied(&self.relay, frame);
        done
    }

    /// Apply every held frame already released to this relay (their
    /// subjects committed), up to the first that cannot be written. Returns
    /// how many were applied.
    pub async fn apply_released(&mut self) -> usize {
        let mut n = 0;
        while let Ok(frame) = self.replay.try_recv() {
            if !self.apply_one_released(&frame).await {
                break;
            }
            n += 1;
        }
        self.save_cursor(false).await;
        n
    }

    /// Read one connection until it closes, stalls or sends an error.
    /// Returns how it ended and whether it moved the stream forward by a
    /// frame.
    pub async fn read(&mut self, ws: &mut RelaySocket) -> (Ended, bool) {
        let mut got = false;
        // The stall deadline moves only when the relay sends something; the
        // cursor tick and released frames do not move it.
        let mut stall_at = Instant::now() + STALL;
        let mut tick = tokio::time::interval(CURSOR_EVERY);
        let ended = loop {
            tokio::select! {
                msg = tokio::time::timeout_at(stall_at, ws.next()) => match msg {
                    Err(_) => break Ended::Stalled,
                    Ok(Some(Err(WsError::Capacity(_)))) => {
                        self.over_cap().await;
                        break Ended::Closed;
                    }
                    Ok(None | Some(Err(_))) => break Ended::Closed,
                    Ok(Some(Ok(Message::Binary(b)))) => {
                        stall_at = Instant::now() + STALL;
                        self.status.update(&self.relay, |h| h.last_frame = Some(Instant::now()));
                        let before = self.processed;
                        if let Err(e) = self.handle(&b).await {
                            break e;
                        }
                        got |= self.processed != before;
                    }
                    Ok(Some(Ok(Message::Ping(_)))) => {
                        stall_at = Instant::now() + STALL;
                        // The pong is queued by the read; send it.
                        let _ = ws.flush().await;
                    }
                    Ok(Some(Ok(Message::Close(_)))) => break Ended::Closed,
                    Ok(Some(Ok(_))) => stall_at = Instant::now() + STALL,
                },
                _ = tick.tick() => {
                    // The last processed frame is written within a second.
                    self.save_cursor(false).await;
                }
                Some(frame) = self.replay.recv() => {
                    // A held frame whose subject committed.
                    self.apply_one_released(&frame).await;
                    self.save_cursor(false).await;
                }
            }
        };
        // What was released meanwhile is applied now, not a backoff later.
        self.apply_released().await;
        self.save_cursor(true).await;
        (ended, got)
    }

    /// The URL to connect to, with the stored cursor.
    async fn resume_url(&self) -> Url {
        let mut url = self.url.clone();
        if let Ok(Some(c)) = load_cursor(&self.pool, &self.relay).await {
            url.query_pairs_mut().append_pair("cursor", &c.to_string());
        }
        url
    }

    /// Run for the life of the process.
    pub async fn run(mut self) {
        self.gauge(0.0);
        let mut backoff = BACKOFF_START;
        loop {
            let url = self.resume_url().await;
            match tokio::time::timeout(CONNECT_TIMEOUT, connect(&url, self.policy)).await {
                Ok(Ok(mut ws)) => {
                    tracing::info!(event = "relay_connected", relay = %self.relay);
                    self.gauge(1.0);
                    self.status.update(&self.relay, |h| h.connected = true);
                    let (ended, got) = self.read(&mut ws).await;
                    self.gauge(0.0);
                    self.status.update(&self.relay, |h| h.connected = false);
                    tracing::warn!(event = "relay_disconnected", relay = %self.relay, ended = ?ended);
                    if got {
                        backoff = BACKOFF_START;
                    }
                }
                Ok(Err(e)) => {
                    tracing::warn!(event = "relay_connect_failed", relay = %self.relay, error = %e);
                }
                Err(_) => {
                    tracing::warn!(event = "relay_connect_failed", relay = %self.relay, error = "timed out");
                }
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(BACKOFF_MAX);
        }
    }
}
