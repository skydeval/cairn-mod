//! Tracing and metrics: `event = "snake_case"` log fields, the
//! Prometheus registry behind `/metrics`, and the log-hygiene rules.
//!
//! **Log rules.** Every log line names its event with an
//! `event = "snake_case"` field. No log field, span field, error message or
//! metric label ever carries:
//!
//! - decode output, or anything derived from it;
//! - a record value (a snapshot's stored value, a payload, a PDS answer
//!   body); wrap any value that must appear in a `Debug` dump in
//!   [`Redacted`];
//! - an upstream URL: HTTP client errors are passed through
//!   [`hygiene::scrub`] (`reqwest::Error::without_url`) or logged with
//!   [`hygiene::describe`]'s fixed text, because a fetch URL can name a CID
//!   known only from decode output.

pub mod hygiene;
pub mod metrics;

use tracing_subscriber::EnvFilter;

pub use self::hygiene::Redacted;
pub use self::metrics::Metrics;

/// Install the process-wide tracing subscriber: plain text to stderr,
/// filtered by `RUST_LOG` (default `info`). Call once, at startup.
pub fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    // A second call (tests) leaves the first subscriber in place.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}
