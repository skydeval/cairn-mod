//! Outside calls that cannot be undone (a blob divert's uploads, a
//! credential revocation, an email's send), and the stop that waits for
//! them.
//!
//! Every such call runs every check cairn would refuse it with first, then
//! writes an [`intent`] row in its own transaction, then makes the call,
//! then records it: the event and the row's `recorded` settlement commit
//! together. A call whose recording never commits leaves the row open or
//! settles it with what is known, so nothing done outside is lost without a
//! trace.
//!
//! **The stop** ([`Stop`]). The work from such a call to its recording runs
//! in a task on one [`tokio_util::task::TaskTracker`], so neither a client
//! that leaves nor a server stop cancels it:
//!
//! 1. at the shutdown signal the stopping flag is set ([`Stop::begin`]):
//!    from then on a request refuses a new call with `503 Unavailable` "the
//!    server is stopping" ([`Stop::refuse`]), the scheduler starts no fire,
//!    and a mail queued for a send slot is not sent; the tracker is closed;
//! 2. the untracked workers are aborted, as at every stop;
//! 3. the open connections get at most [`SERVER_DRAIN`];
//! 4. the tracked tasks get at most [`SHUTDOWN_DRAIN`]; a task still
//!    running then is dropped, and its intent row is what records it.
//!
//! The instance lock is checked through the whole stop. The flag is read
//! before a tracked unit is spawned and set before the tracker is closed,
//! so a unit that read it just before it was set is still waited for.

pub mod detach;
pub mod divert;
pub mod intent;
pub mod pds;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::sync::Notify;
use tokio_util::task::TaskTracker;

use crate::error::XrpcError;

/// How long a stop waits for the open connections.
pub const SERVER_DRAIN: Duration = Duration::from_secs(20);
/// How long a stop then waits for the tracked tasks.
pub const SHUTDOWN_DRAIN: Duration = Duration::from_secs(60);

/// The serve id of a [`Stop`] made outside `cairn serve` (tests, a
/// command that makes no outside call).
pub const NO_SERVE: &str = "00000000-0000-0000-0000-000000000000";

/// The stopping flag, its wake-up, the tracker of the tasks a stop waits
/// for, and this serve's id (the owner of its intent rows). Cheap to clone;
/// every clone is the same stop.
#[derive(Debug, Clone)]
pub struct Stop {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    stopping: AtomicBool,
    notify: Notify,
    tracker: TaskTracker,
    serve_id: OnceLock<String>,
}

impl Default for Stop {
    fn default() -> Self {
        Self {
            inner: Arc::new(Inner {
                stopping: AtomicBool::new(false),
                notify: Notify::new(),
                tracker: TaskTracker::new(),
                serve_id: OnceLock::new(),
            }),
        }
    }
}

/// `503 Unavailable` "the server is stopping": a new outside call refused
/// at the stop, nothing sent and nothing written.
pub fn stopping_error() -> XrpcError {
    XrpcError::unavailable("Unavailable", "the server is stopping")
}

impl Stop {
    /// A running (not stopping) stop for the serve `serve_id`.
    pub fn new(serve_id: impl Into<String>) -> Self {
        let stop = Self::default();
        stop.set_serve_id(serve_id);
        stop
    }

    /// Name the serve, once (`cairn serve` draws its id after it holds the
    /// instance lock, before it binds); a later call changes nothing.
    pub fn set_serve_id(&self, serve_id: impl Into<String>) {
        let _ = self.inner.serve_id.set(serve_id.into());
    }

    /// This serve's id, the owner of the intent rows it writes
    /// ([`NO_SERVE`] until it is named).
    pub fn serve_id(&self) -> &str {
        self.inner.serve_id.get().map_or(NO_SERVE, String::as_str)
    }

    /// Whether the stop has begun.
    pub fn is_stopping(&self) -> bool {
        self.inner.stopping.load(Ordering::SeqCst)
    }

    /// `Err(`[`stopping_error`]`)` once the stop has begun.
    ///
    /// # Errors
    ///
    /// `503 Unavailable`.
    pub fn refuse(&self) -> Result<(), XrpcError> {
        if self.is_stopping() {
            Err(stopping_error())
        } else {
            Ok(())
        }
    }

    /// Begin the stop: set the flag, wake every waiter of [`Self::stopped`],
    /// and close the tracker (a task spawned after this is still waited
    /// for).
    pub fn begin(&self) {
        self.inner.stopping.store(true, Ordering::SeqCst);
        self.inner.notify.notify_waiters();
        self.inner.tracker.close();
    }

    /// Resolves once the stop has begun (at once when it already has). No
    /// wake-up is missed: the waiter registers before it reads the flag.
    pub async fn stopped(&self) {
        loop {
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_stopping() {
                return;
            }
            notified.await;
        }
    }

    /// Spawn `fut` on the tracker: a stop waits for it (up to
    /// [`SHUTDOWN_DRAIN`]).
    pub fn spawn<F>(&self, fut: F) -> tokio::task::JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.inner.tracker.spawn(fut)
    }

    /// Wait at most `bound` for every tracked task, once the tracker is
    /// closed; whether they all finished.
    pub async fn drain(&self, bound: Duration) -> bool {
        tokio::time::timeout(bound, self.inner.tracker.wait())
            .await
            .is_ok()
    }

    /// The tracked tasks still running.
    pub fn running(&self) -> usize {
        self.inner.tracker.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_flag_wakes_its_waiters_and_the_drain_waits_for_a_task_spawned_late() {
        let stop = Stop::default();
        assert!(stop.refuse().is_ok());
        let waiter = tokio::spawn({
            let stop = stop.clone();
            async move { stop.stopped().await }
        });
        tokio::task::yield_now().await;
        stop.begin();
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("woken")
            .unwrap();
        assert_eq!(
            stop.refuse().unwrap_err().body().error.as_ref(),
            "Unavailable"
        );
        // Spawned after the close: still tracked, and waited for.
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        stop.spawn(async move {
            let _ = rx.await;
        });
        assert!(!stop.drain(Duration::from_millis(50)).await);
        assert_eq!(stop.running(), 1);
        tx.send(()).unwrap();
        assert!(stop.drain(Duration::from_secs(1)).await);
        // A waiter after the stop returns at once.
        tokio::time::timeout(Duration::from_millis(50), stop.stopped())
            .await
            .unwrap();
    }

    /// A mail queued for a send slot when the stop begins is woken by the
    /// flag and ends `stopping`, holding no slot; it is never sent.
    #[tokio::test]
    async fn a_mail_queued_for_a_slot_ends_stopping_at_the_signal() {
        use crate::communication::send::{NotDelivered, Slots};
        let slots = std::sync::Arc::new(Slots::with_limits(1, 1));
        let held = slots
            .acquire(
                "pds.example",
                tokio::time::Instant::now() + Duration::from_secs(1),
            )
            .await
            .expect("the one slot");
        let stop = Stop::default();
        let queued = tokio::spawn({
            let (slots, stop) = (slots.clone(), stop.clone());
            async move {
                slots
                    .acquire_until(
                        "pds.example",
                        tokio::time::Instant::now() + Duration::from_secs(600),
                        &stop,
                    )
                    .await
                    .map(|_| ())
            }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        stop.begin();
        let got = tokio::time::timeout(Duration::from_secs(1), queued)
            .await
            .expect("woken at the signal, not after the wait")
            .unwrap();
        assert_eq!(got, Err(NotDelivered::Stopping));
        drop(held);
    }
}
