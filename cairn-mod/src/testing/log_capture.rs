//! Log capture for tests that assert what was (or was not) logged.
//!
//! A [`Capture`] installs a formatting subscriber as the current thread's
//! default; `#[cairn_test]` and `#[tokio::test]` run the test body on one
//! thread, so everything the code under test logs lands in it.
//!
//! **Why a pinned process-wide subscriber.** tracing caches each callsite's
//! interest process-wide. When only one dispatcher is registered, tracing
//! computes a newly hit callsite's interest from the *registering thread's*
//! default alone. So while one test's capture was the only live dispatcher,
//! another test thread with no subscriber could hit a callsite first, cache
//! it as "never", and the capturing test's line was then dropped.
//! [`Capture::install`] first sets a process-wide subscriber that is
//! interested in every callsite and enables nothing. It stays registered for
//! the life of the process, so there are always at least two dispatchers
//! once a capture exists, and no callsite's interest is ever cached as
//! "never".

use std::sync::{Arc, Mutex, OnceLock};

use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::{DefaultGuard, Interest};
use tracing::{Event, Level, Metadata, Subscriber};

/// A test log capture: what the current thread logs while the guard from
/// [`Capture::install`] or [`Capture::install_at`] is held.
#[derive(Clone, Default)]
pub struct Capture(pub Arc<Mutex<Vec<u8>>>);

impl Capture {
    /// Capture this thread's logs at `INFO` and above until the guard drops.
    pub fn install(&self) -> DefaultGuard {
        self.install_at(Level::INFO)
    }

    /// Capture this thread's logs at `level` and above until the guard
    /// drops.
    pub fn install_at(&self, level: Level) -> DefaultGuard {
        pin_interest();
        let sub = tracing_subscriber::fmt()
            .with_writer(self.clone())
            .with_ansi(false)
            .with_max_level(level)
            .finish();
        tracing::subscriber::set_default(sub)
    }

    /// What was logged.
    pub fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Capture;
    fn make_writer(&'a self) -> Capture {
        self.clone()
    }
}

/// Set [`Pin`] as the process-wide subscriber, once.
fn pin_interest() {
    static PINNED: OnceLock<()> = OnceLock::new();
    PINNED.get_or_init(|| {
        // Another global subscriber already set is registered for good as
        // well, which serves the same purpose.
        let _ = tracing::subscriber::set_global_default(Pin);
    });
}

/// Interested in every callsite ("sometimes", so each event asks the
/// current thread's subscriber), enabling nothing itself.
struct Pin;

impl Subscriber for Pin {
    fn register_callsite(&self, _: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        false
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, _: &Event<'_>) {}
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

/// The statements sqlx runs on the current thread, and the named events
/// among them: enough to count and time a part of a transaction that marks
/// its own start and end in the log.
#[derive(Clone, Default)]
pub struct Statements(Arc<Mutex<Vec<(std::time::Instant, String)>>>);

/// What a statement is recorded as.
const STATEMENT: &str = "sqlx";

impl Statements {
    /// Record this thread's statements until the guard drops.
    pub fn install(&self) -> DefaultGuard {
        pin_interest();
        tracing::subscriber::set_default(self.clone())
    }

    /// Of each stretch between a `from` event and the next `to` event: how
    /// many statements ran in it and how long it took.
    pub fn between(&self, from: &str, to: &str) -> Vec<(usize, std::time::Duration)> {
        let mut out = Vec::new();
        let mut open: Option<(std::time::Instant, usize)> = None;
        for (at, what) in self.0.lock().unwrap().iter() {
            if what == from {
                open = Some((*at, 0));
            } else if what == to {
                if let Some((start, n)) = open.take() {
                    out.push((n, *at - start));
                }
            } else if what == STATEMENT
                && let Some((_, n)) = &mut open
            {
                *n += 1;
            }
        }
        out
    }
}

/// An event's `event` field.
#[derive(Default)]
struct EventName(Option<String>);

impl tracing::field::Visit for EventName {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "event" {
            self.0 = Some(value.to_owned());
        }
    }
    fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
}

impl Subscriber for Statements {
    fn register_callsite(&self, _: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }
    fn enabled(&self, m: &Metadata<'_>) -> bool {
        m.target() == "sqlx::query" || m.target().starts_with("cairn_mod")
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, e: &Event<'_>) {
        let what = if e.metadata().target() == "sqlx::query" {
            STATEMENT.to_owned()
        } else {
            let mut name = EventName::default();
            e.record(&mut name);
            match name.0 {
                Some(n) => n,
                None => return,
            }
        };
        self.0
            .lock()
            .unwrap()
            .push((std::time::Instant::now(), what));
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

/// Write a measurement to the test run's log, past the harness's capture of
/// a passing test's output.
pub fn measured(line: &str) {
    use std::io::Write as _;
    let _ = writeln!(std::io::stderr(), "measured: {line}");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// That race, made deterministic: with this thread's capture the
    /// only other dispatcher, a thread with no subscriber hits a callsite
    /// first; the capture still gets the line.
    #[test]
    fn a_callsite_first_hit_on_a_bare_thread_still_reaches_the_capture() {
        fn hit(n: u32) {
            tracing::info!(event = "log_capture_probe", n);
        }
        let cap = Capture::default();
        let _guard = cap.install();
        std::thread::spawn(|| hit(1)).join().unwrap();
        hit(2);
        let text = cap.text();
        assert!(text.contains("log_capture_probe"), "{text}");
        assert!(text.contains("n=2"), "{text}");
        assert!(!text.contains("n=1"), "the other thread is not captured");
    }
}
