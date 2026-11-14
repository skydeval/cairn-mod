//! cairn's own relay log: `subscribeRepos` consumers for
//! tracked subjects.
//!
//! - [`frame`]: frame decoding (header and op list, plus the fields relay
//!   verification reads) and an unhashed CAR block lookup;
//! - [`car_index`]: the per-frame hash-checked CAR block index;
//! - [`tracked`]: the in-memory tracked URIs and DIDs, with pre-adds;
//! - [`apply`]: the writes (`hosting_event`, relay versions, follow-up
//!   queue, the bounds, the cursor);
//! - [`chain`]: the per-relay chains, gaps and missing-rev deadlines;
//! - [`outcome`]: what a verification outcome writes (the hosting row's
//!   rules, stored blocks, proof rows, the signed-rev mark, parked bundles)
//!   and the settle of a parked bundle;
//! - [`deferral`]: the park bounds and the deferral worker (fetches,
//!   budgets, retries, the deadline, the failing-DID pool);
//! - [`followup`]: follow-up reads at the author's PDS and gap serving;
//! - [`backfill`]: `cairn admin relay-proof-backfill`, proving relay
//!   versions stored before verification from the author's PDS;
//! - [`stream`]: one relay's connection, reconnects and cursor;
//! - [`verify`]: commit verification's pure, panic-free core (the commit,
//!   signature and MST checks, and the classes);
//! - `signed_repo` (test builds and the `stubs` feature only): signed repos
//!   with real MSTs, the genuine and tampered frames the relay stubs send.
//!
//! [`start`] runs one consumer per `[relays] urls` entry, and
//! [`start_worker`] the passes that read the stored rows (missing-rev
//! deadlines, gap serving, follow-up reads) every [`WORKER_EVERY`];
//! [`start_verifier`] runs the deferral passes in a task of their own, so a
//! slow document fetch never delays those. With
//! `urls = []` the log is off: a warning (`relay_log_disabled`), the
//! `cairn_relay_log_enabled` gauge at 0, and the status flag the UI banner
//! reads.

pub mod apply;
pub mod backfill;
pub mod car_index;
pub mod chain;
pub mod deferral;
pub mod followup;
pub mod frame;
pub mod outcome;
#[cfg(any(test, feature = "stubs"))]
pub mod signed_repo;
pub mod stream;
pub mod tracked;
pub mod verify;

use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use tokio::task::JoinHandle;
use url::Url;

use self::followup::OwnTakedownCheck;
use crate::clients::did::DidResolver;
use crate::clients::http::FetchPolicy;
use crate::clients::pds::RecordSource;
use crate::config::NormalizedUrl;

/// How often the relay passes run.
pub const WORKER_EVERY: Duration = Duration::from_secs(15);
/// The most follow-up reads one pass makes.
pub const FOLLOWUPS_PER_PASS: i64 = 100;

/// Run the relay passes for the life of the process: expired missing revs
/// become gaps, gaps queue follow-up reads, due follow-up reads are made.
/// Parked bundles are settled by [`start_verifier`]'s task, not here.
pub fn start_worker<R, O>(pool: PgPool, resolver: DidResolver, pds: R, own: O) -> JoinHandle<()>
where
    R: RecordSource + 'static,
    O: OwnTakedownCheck + 'static,
{
    start_worker_every(pool, resolver, pds, own, WORKER_EVERY)
}

/// Run the deferral passes every
/// [`deferral::VERIFY_EVERY`] in their own task, each relay allowed
/// `fetches_per_minute` document fetches (`[relays]
/// verify_fetches_per_minute`).
pub fn start_verifier(
    pool: PgPool,
    resolver: DidResolver,
    fetches_per_minute: u32,
) -> JoinHandle<()> {
    deferral::start_every(
        deferral::Verifier::new(pool, resolver, fetches_per_minute),
        deferral::VERIFY_EVERY,
    )
}

/// [`start_worker`] with its period given (tests).
pub(crate) fn start_worker_every<R, O>(
    pool: PgPool,
    resolver: DidResolver,
    pds: R,
    own: O,
    every: Duration,
) -> JoinHandle<()>
where
    R: RecordSource + 'static,
    O: OwnTakedownCheck + 'static,
{
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(every).await;
            if let Err(e) = chain::expire_missing_once(&pool).await {
                tracing::warn!(event = "relay_worker_failed", pass = "missing_revs", error = %e);
            }
            if let Err(e) = followup::serve_gaps_once(&pool).await {
                tracing::warn!(event = "relay_worker_failed", pass = "gaps", error = %e);
            }
            if let Err(e) =
                followup::followup_once(&pool, &resolver, &pds, &own, FOLLOWUPS_PER_PASS).await
            {
                tracing::warn!(event = "relay_worker_failed", pass = "followup", error = %e);
            }
        }
    })
}

pub use self::stream::{Consumer, RelayStatus};
pub use self::tracked::{PreAdd, TrackedSet};

/// How often the tracked set is reloaded from the database, besides the
/// additions the event paths make at commit.
pub const REFRESH_EVERY: Duration = Duration::from_secs(60);

/// Start the relay log: load the tracked set, then one consumer per relay
/// and the periodic refresh. Returns the status the UI reads and the tasks.
/// `policy` gives each relay's connect policy (production: always
/// [`FetchPolicy::STRICT`]). Each consumer holds `resolver` (shared with the
/// worker) and reads it only through its non-fetching accessors.
pub async fn start(
    pool: &PgPool,
    relays: &[NormalizedUrl],
    policy: impl Fn(&NormalizedUrl) -> FetchPolicy,
    tracked: &Arc<TrackedSet>,
    resolver: &DidResolver,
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
            policy(r),
            tracked.clone(),
            status.clone(),
            resolver.clone(),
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
#[cfg(test)]
mod tests_ii;
#[cfg(test)]
mod tests_iii;
#[cfg(test)]
mod tests_iv;
#[cfg(test)]
mod tests_ix;
#[cfg(test)]
mod tests_v;
#[cfg(test)]
mod tests_vi;
#[cfg(test)]
mod tests_vii;
#[cfg(test)]
mod tests_viii;
