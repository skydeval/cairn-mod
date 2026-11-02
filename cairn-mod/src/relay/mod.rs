//! cairn's own relay log: `subscribeRepos` consumers for
//! tracked subjects.
//!
//! - [`frame`]: frame decoding (header and op list only) and the CAR block
//!   lookup;
//! - [`tracked`]: the in-memory tracked URIs and DIDs, with pre-adds;
//! - [`apply`]: the writes (`hosting_event`, relay versions, follow-up
//!   queue, the per-relay chain, the cursor);
//! - [`stream`]: one relay's connection, reconnects and cursor.
//!
//! [`start`] runs one consumer per `[relays] urls` entry. With `urls = []`
//! the log is off: a warning (`relay_log_disabled`), the
//! `cairn_relay_log_enabled` gauge at 0, and the status flag the UI banner
//! reads.

pub mod apply;
pub mod frame;
pub mod stream;
pub mod tracked;

use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use tokio::task::JoinHandle;
use url::Url;

use crate::clients::http::FetchPolicy;
use crate::config::NormalizedUrl;

pub use self::stream::{Consumer, RelayStatus};
pub use self::tracked::{PreAdd, TrackedSet};

/// How often the tracked set is reloaded from the database, besides the
/// additions the event paths make at commit.
pub const REFRESH_EVERY: Duration = Duration::from_secs(60);

/// Start the relay log: load the tracked set, then one consumer per relay
/// and the periodic refresh. Returns the status the UI reads and the tasks.
pub async fn start(
    pool: &PgPool,
    relays: &[NormalizedUrl],
    policy: FetchPolicy,
    tracked: &Arc<TrackedSet>,
) -> (Arc<RelayStatus>, Vec<JoinHandle<()>>) {
    let status = Arc::new(RelayStatus::new(relays.is_empty()));
    if relays.is_empty() {
        tracing::warn!(
            event = "relay_log_disabled",
            "[relays] urls is empty: the relay log is off; later edits are covered by the daily re-reads only"
        );
        metrics::gauge!("cairn_relay_log_enabled").set(0.0);
        return (status, Vec::new());
    }
    metrics::gauge!("cairn_relay_log_enabled").set(1.0);
    if let Err(e) = tracked.refresh(pool).await {
        tracing::warn!(event = "tracked_set_load_failed", error = %crate::error::Error::from(e));
    }
    let mut tasks = Vec::new();
    for r in relays {
        let Ok(url) = Url::parse(r.as_str()) else {
            continue;
        };
        let consumer = Consumer::new(
            pool.clone(),
            r.as_str(),
            url,
            policy,
            tracked.clone(),
            status.clone(),
        );
        tasks.push(tokio::spawn(consumer.run()));
    }
    let (pool, set) = (pool.clone(), tracked.clone());
    tasks.push(tokio::spawn(async move {
        loop {
            tokio::time::sleep(REFRESH_EVERY).await;
            if let Err(e) = set.refresh(&pool).await {
                tracing::warn!(event = "tracked_set_load_failed", error = %crate::error::Error::from(e));
            }
        }
    }));
    (status, tasks)
}

#[cfg(test)]
mod tests;
