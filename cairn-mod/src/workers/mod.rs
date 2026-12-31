//! Background workers: snapshot retries, re-reads, the
//! timed reverser, negation release and the other passes `cairn serve` runs.
//!
//! [`Worker`] is the snapshot worker: a list of named passes run in order
//! every [`POLL_INTERVAL`]. [`snapshot`] is the report-snapshot retry pass,
//! [`opened`] the climb from each reported post to the posts above it,
//! [`e5_reread`] the E5 re-read and [`takedown_reread`] the takedown
//! re-reads; the other passes (the re-index check, the blob check, the purge)
//! register the same way. A pass logs its own failures; one failing pass
//! never stops the others.

pub mod e5_reread;
pub mod hosting_events;
pub mod opened;
pub mod report_router;
pub mod reverser;
pub mod scheduler;
pub mod snapshot;
pub mod strike_expiry;
pub mod takedown_reread;

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

/// How often the worker runs its passes (15 s
/// keeps the 1-minute first retry within a quarter of its slot).
pub const POLL_INTERVAL: Duration = Duration::from_secs(15);

/// One run of a pass.
pub type PassFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A pass: called once per poll.
pub type Pass = Box<dyn Fn() -> PassFuture + Send + Sync>;

/// The worker: named passes, run in registration order.
#[derive(Default)]
pub struct Worker {
    passes: Vec<(&'static str, Pass)>,
}

impl std::fmt::Debug for Worker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.passes.iter().map(|(n, _)| n))
            .finish()
    }
}

impl Worker {
    /// An empty worker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a pass.
    pub fn register(
        &mut self,
        name: &'static str,
        pass: impl Fn() -> PassFuture + Send + Sync + 'static,
    ) {
        self.passes.push((name, Box::new(pass)));
    }

    /// The registered passes' names, in order.
    pub fn names(&self) -> Vec<&'static str> {
        self.passes.iter().map(|(n, _)| *n).collect()
    }

    /// Run every pass once, in order.
    pub async fn run_once(&self) {
        for (_, pass) in &self.passes {
            pass().await;
        }
    }

    /// Run every pass every `every`, forever (the first run at once).
    pub async fn run(self, every: Duration) {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            self.run_once().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[tokio::test]
    async fn passes_run_in_registration_order_each_poll() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut w = Worker::new();
        for name in ["first", "second"] {
            let log = log.clone();
            w.register(name, move || {
                let log = log.clone();
                Box::pin(async move { log.lock().unwrap().push(name) })
            });
        }
        assert_eq!(w.names(), ["first", "second"]);
        w.run_once().await;
        w.run_once().await;
        assert_eq!(*log.lock().unwrap(), ["first", "second", "first", "second"]);
    }
}
