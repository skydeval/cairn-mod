//! The email send path: one function,
//! [`SendPath::send_email`], for `emitEvent`'s `modEventEmail` and the
//! scheduler's email.
//!
//! 1. **Resolve the PDS** once, in the usual order (a fresh resolution
//!    within 5 s, else the cached document however old, else the one stored
//!    with the account's snapshot), unless the request already resolved the
//!    DID ([`EmailRequest::resolved`]); its `#atproto_pds` endpoint, https
//!    only (`no_pds`, `pds_not_https`).
//! 2. **Check the PDS's identity:** `describeServer`'s `did` must be
//!    `did:web:<endpoint hostname>` (`pds_identity_mismatch`; `sendEmail` is
//!    never called).
//! 3. **Send** with `sendEmail`; `{sent: true}` is delivered, `{sent:
//!    false}` is `not_sent`.
//! 4. **Retry** steps 2–3 on 408, 425, 429, 500, 502, 503, 504, 522, 524, a
//!    timeout or a network failure: at most [`MAX_ATTEMPTS`] attempts,
//!    [`BACKOFF`] apart.
//!
//! **Slots.** At most [`PER_HOST_SLOTS`] sends in flight per PDS host and
//! [`GLOBAL_SLOTS`] in all ([`Slots`]). A send takes its host's slot first,
//! then a global one, each from a first-come queue (tokio's semaphores are
//! fair), so a send waiting on a busy host holds no global slot. The two
//! waits together are bounded by [`EmailRequest::wait`] ([`INTERACTIVE_WAIT`]
//! for `emitEvent`, [`SCHEDULER_WAIT`] for the scheduler); a send still
//! queued then is `busy` and never attempted. A send keeps its slots through
//! its backoff. The slots are a `Mutex<HashMap>` of per-host semaphores
//! beside one global semaphore; a host's entry is dropped when no send holds
//! or waits for it.
//!
//! **No transaction, no pooled connection.** The function runs outside every
//! transaction and takes no lock. The database is touched only by step 1's
//! stored-document fallback, a single query whose connection returns to the
//! pool before any slot wait or send, so a send never holds a pooled
//! connection while it waits or talks to a PDS.
//!
//! **Time.** Every bound here is elapsed time on tokio's monotonic clock;
//! nothing is stamped or compared with a stored time (the database-clock rule does not apply).
//!
//! **Logging.** Each non-delivery logs `event = "email_not_delivered"`
//! at warn with the recipient DID, the PDS host when known, and the reason
//! from the fixed set ([`NotDelivered`]); never the subject or the content.
//! The counter `cairn_email_send_total{outcome}` counts each outcome by its
//! fixed tag (`delivered`, or the reason without status or error name).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sqlx::PgPool;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use url::Url;

use crate::clients::did::{DidDocument, DidResolver};
use crate::clients::pds::email::{
    DescribeOutcome, EmailFailure, EmailInput, EmailSender, SendEmailOutcome,
};

#[cfg(test)]
pub mod fake;
#[cfg(test)]
mod tests;

/// Sends in flight per PDS host.
pub const PER_HOST_SLOTS: usize = 10;
/// Sends in flight in all.
pub const GLOBAL_SLOTS: usize = 32;
/// The slot wait of an interactive send (`emitEvent`).
pub const INTERACTIVE_WAIT: Duration = Duration::from_secs(60);
/// The slot wait of a scheduled send.
pub const SCHEDULER_WAIT: Duration = Duration::from_secs(10 * 60);
/// Attempts of steps 2–3, in all.
pub const MAX_ATTEMPTS: usize = 3;
/// The pauses before the second and the third attempt.
pub const BACKOFF: [Duration; 2] = [Duration::from_millis(200), Duration::from_millis(800)];
/// The statuses that are retried (Ozone's `retryHttp`).
pub const RETRY_STATUSES: [u16; 9] = [408, 425, 429, 500, 502, 503, 504, 522, 524];

/// Why an email was not delivered: the fixed reason set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotDelivered {
    /// No DID document, or no `#atproto_pds` endpoint in it.
    NoPds,
    /// The endpoint is not https.
    PdsNotHttps,
    /// `describeServer` named another DID.
    PdsIdentityMismatch,
    /// The PDS refused: its status and the bounded XRPC error name.
    Refused {
        /// The status.
        status: u16,
        /// The bounded error name (or `other`).
        error: String,
    },
    /// `200 {sent: false}`.
    NotSent,
    /// A call ran out of its time.
    Timeout,
    /// A call failed before an answer.
    Network,
    /// Still queued for a slot when the wait ended; never attempted.
    Busy,
    /// The server began to stop before the send was attempted; never
    /// attempted.
    Stopping,
}

impl NotDelivered {
    /// The fixed tag (the metric label): the reason without status or error
    /// name.
    pub fn tag(&self) -> &'static str {
        match self {
            Self::NoPds => "no_pds",
            Self::PdsNotHttps => "pds_not_https",
            Self::PdsIdentityMismatch => "pds_identity_mismatch",
            Self::Refused { .. } => "refused",
            Self::NotSent => "not_sent",
            Self::Timeout => "timeout",
            Self::Network => "network",
            Self::Busy => "busy",
            Self::Stopping => "stopping",
        }
    }
}

impl fmt::Display for NotDelivered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused { status, error } => write!(f, "refused {status} {error}"),
            other => f.write_str(other.tag()),
        }
    }
}

impl From<EmailFailure> for NotDelivered {
    fn from(f: EmailFailure) -> Self {
        match f {
            EmailFailure::Refused { status, error } => Self::Refused { status, error },
            EmailFailure::Timeout => Self::Timeout,
            EmailFailure::Network(_) => Self::Network,
        }
    }
}

/// A send's outcome. Anything but [`Outcome::Delivered`] is recorded as
/// `isDelivered: false`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// `200 {sent: true}`.
    Delivered,
    /// Not delivered, and why.
    NotDelivered(NotDelivered),
}

impl Outcome {
    /// Whether the email was delivered.
    pub fn is_delivered(&self) -> bool {
        matches!(self, Self::Delivered)
    }
}

/// Whether a failure is retried (step 4).
pub fn retryable(f: &EmailFailure) -> bool {
    match f {
        EmailFailure::Refused { status, .. } => RETRY_STATUSES.contains(status),
        EmailFailure::Timeout | EmailFailure::Network(_) => true,
    }
}

/// A send's two slots, released together when dropped.
#[derive(Debug)]
pub struct SlotGuard {
    _host: OwnedSemaphorePermit,
    _global: OwnedSemaphorePermit,
}

/// The send slots: per PDS host, and global.
#[derive(Debug)]
pub struct Slots {
    per_host: usize,
    global: Arc<Semaphore>,
    hosts: Mutex<HashMap<String, Arc<Semaphore>>>,
}

impl Default for Slots {
    fn default() -> Self {
        Self::with_limits(PER_HOST_SLOTS, GLOBAL_SLOTS)
    }
}

impl Slots {
    /// Slots with the given limits (tests use smaller ones).
    pub fn with_limits(per_host: usize, global: usize) -> Self {
        Self {
            per_host,
            global: Arc::new(Semaphore::new(global)),
            hosts: Mutex::default(),
        }
    }

    /// `host`'s semaphore. Entries no send holds or waits for (only the map
    /// keeps them) are dropped first.
    fn host(&self, host: &str) -> Arc<Semaphore> {
        let mut hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        hosts.retain(|h, s| h == host || Arc::strong_count(s) > 1);
        hosts
            .entry(host.to_owned())
            .or_insert_with(|| Arc::new(Semaphore::new(self.per_host)))
            .clone()
    }

    /// The number of hosts with an entry (tests).
    pub fn host_entries(&self) -> usize {
        self.hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Take `host`'s slot, then a global one, both by `deadline`. `None`
    /// when the deadline passed first; nothing is then held.
    pub async fn acquire(&self, host: &str, deadline: Instant) -> Option<SlotGuard> {
        self.acquire_until(host, deadline, &crate::outside::Stop::default())
            .await
            .ok()
    }

    /// [`Self::acquire`], each wait also ended by `stop` beginning:
    /// [`NotDelivered::Stopping`], holding no slot.
    ///
    /// # Errors
    ///
    /// [`NotDelivered::Busy`] (the deadline) or [`NotDelivered::Stopping`].
    pub async fn acquire_until(
        &self,
        host: &str,
        deadline: Instant,
        stop: &crate::outside::Stop,
    ) -> Result<SlotGuard, NotDelivered> {
        async fn wait(
            sem: Arc<Semaphore>,
            deadline: Instant,
            stop: &crate::outside::Stop,
        ) -> Result<OwnedSemaphorePermit, NotDelivered> {
            tokio::select! {
                p = tokio::time::timeout_at(deadline, sem.acquire_owned()) => {
                    p.ok().and_then(Result::ok).ok_or(NotDelivered::Busy)
                }
                () = stop.stopped() => Err(NotDelivered::Stopping),
            }
        }
        let host_permit = wait(self.host(host), deadline, stop).await?;
        let global = wait(self.global.clone(), deadline, stop).await?;
        Ok(SlotGuard {
            _host: host_permit,
            _global: global,
        })
    }
}

/// One email to send.
#[derive(Debug, Clone)]
pub struct EmailRequest<'a> {
    /// The subject account.
    pub recipient_did: &'a str,
    /// The subject line.
    pub subject: &'a str,
    /// The body.
    pub content: &'a str,
    /// The bound on the slot waits.
    pub wait: Duration,
    /// A resolution of `recipient_did` the request already made, reused.
    pub resolved: Option<Arc<DidDocument>>,
}

/// A send's outcome and the PDS host it went to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    /// The outcome.
    pub outcome: Outcome,
    /// The PDS host, when the endpoint was known.
    pub host: Option<String>,
}

/// The send path as the event path holds it: an object-safe seam over
/// [`SendPath`], so `emitEvent`'s route and the UI share one path (and its
/// slots) and tests can script outcomes.
pub trait Mailer: Send + Sync + fmt::Debug {
    /// Send one email, as [`SendPath::send_email_to_host`].
    fn send<'a>(
        &'a self,
        req: EmailRequest<'a>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Sent> + Send + 'a>>;
}

impl<S: EmailSender + fmt::Debug + 'static> Mailer for SendPath<S> {
    fn send<'a>(
        &'a self,
        req: EmailRequest<'a>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Sent> + Send + 'a>> {
        Box::pin(self.send_email_to_host(req))
    }
}

/// The send path's parts.
#[derive(Debug)]
pub struct SendPath<S> {
    sender: S,
    resolver: DidResolver,
    pool: PgPool,
    slots: Arc<Slots>,
    service_did: String,
    stop: crate::outside::Stop,
}

impl<S: EmailSender> SendPath<S> {
    /// The same path, sending nothing once `stop` has begun: a send still
    /// queued for a slot, or holding its slots and not yet attempted, ends
    /// [`NotDelivered::Stopping`].
    #[must_use]
    pub fn with_stop(mut self, stop: crate::outside::Stop) -> Self {
        self.stop = stop;
        self
    }

    /// A send path sending as `service_did` through `sender`.
    pub fn new(
        sender: S,
        resolver: DidResolver,
        pool: PgPool,
        slots: Arc<Slots>,
        service_did: impl Into<String>,
    ) -> Self {
        Self {
            sender,
            resolver,
            pool,
            slots,
            service_did: service_did.into(),
            stop: crate::outside::Stop::default(),
        }
    }

    /// The slots this path shares.
    pub fn slots(&self) -> &Arc<Slots> {
        &self.slots
    }

    /// Send one email. Logs and counts the outcome; never logs the
    /// subject or content.
    pub async fn send_email(&self, req: EmailRequest<'_>) -> Outcome {
        self.send_email_to_host(req).await.outcome
    }

    /// [`Self::send_email`], with the PDS host it went to (when known), for
    /// the caller's `email_sent_unrecorded` log.
    pub async fn send_email_to_host(&self, req: EmailRequest<'_>) -> Sent {
        let (host, outcome) = self.run(&req).await;
        match &outcome {
            Outcome::Delivered => {
                metrics::counter!("cairn_email_send_total", "outcome" => "delivered").increment(1);
            }
            Outcome::NotDelivered(reason) => {
                metrics::counter!("cairn_email_send_total", "outcome" => reason.tag()).increment(1);
                tracing::warn!(
                    event = "email_not_delivered",
                    did = req.recipient_did,
                    host = host.as_deref().unwrap_or(""),
                    reason = %reason,
                );
            }
        }
        Sent { outcome, host }
    }

    async fn endpoint(&self, req: &EmailRequest<'_>) -> Option<Url> {
        let doc = match &req.resolved {
            Some(doc) => doc.clone(),
            // The stored-document read releases its connection on return.
            None => match self
                .resolver
                .resolve_with_fallback(req.recipient_did, &self.pool)
                .await
            {
                Ok(Some((doc, _))) => doc,
                Ok(None) | Err(_) => return None,
            },
        };
        doc.pds_endpoint()
    }

    async fn run(&self, req: &EmailRequest<'_>) -> (Option<String>, Outcome) {
        let not = |r| Outcome::NotDelivered(r);
        let Some(endpoint) = self.endpoint(req).await else {
            return (None, not(NotDelivered::NoPds));
        };
        let Some(host) = endpoint.host_str().map(str::to_owned) else {
            return (None, not(NotDelivered::NoPds));
        };
        if !self.sender.admits_endpoint(&endpoint) {
            return (Some(host), not(NotDelivered::PdsNotHttps));
        }
        let deadline = Instant::now() + req.wait;
        let _slots = match self.slots.acquire_until(&host, deadline, &self.stop).await {
            Ok(s) => s,
            Err(r) => return (Some(host), not(r)),
        };
        // Holding both slots, nothing is sent once the stop has begun.
        if self.stop.is_stopping() {
            return (Some(host), not(NotDelivered::Stopping));
        }
        let expected = format!("did:web:{host}");
        let email = EmailInput {
            recipient_did: req.recipient_did,
            content: req.content,
            subject: req.subject,
            sender_did: &self.service_did,
        };
        let mut last = EmailFailure::Network(String::new());
        for attempt in 0..MAX_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(BACKOFF[attempt - 1]).await;
            }
            match self.sender.describe_server(&endpoint).await {
                DescribeOutcome::Did(did) if did == expected => {}
                DescribeOutcome::Did(_) => {
                    return (Some(host), not(NotDelivered::PdsIdentityMismatch));
                }
                DescribeOutcome::Failed(f) if retryable(&f) => {
                    last = f;
                    continue;
                }
                DescribeOutcome::Failed(f) => return (Some(host), not(f.into())),
            }
            match self.sender.send_email(&endpoint, &expected, &email).await {
                SendEmailOutcome::Sent => return (Some(host), Outcome::Delivered),
                SendEmailOutcome::NotSent => return (Some(host), not(NotDelivered::NotSent)),
                SendEmailOutcome::Failed(f) if retryable(&f) => last = f,
                SendEmailOutcome::Failed(f) => return (Some(host), not(f.into())),
            }
        }
        (Some(host), not(last.into()))
    }
}
