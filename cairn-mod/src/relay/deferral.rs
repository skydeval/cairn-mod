//! The deferral worker.
//!
//! - **Park bounds** ([`park_bound`], checked by the consumer's park path in
//!   its per-URI transaction): per relay at most [`RELAY_MAX_BUNDLES`]
//!   bundles and [`RELAY_MAX_BYTES`]; per DID within a relay
//!   [`DID_MAX_BUNDLES`] and [`DID_MAX_BYTES`]; per URI within a relay
//!   [`URI_MAX_BUNDLES`]; and the **failing-DID pool**: the bundles of DIDs
//!   whose last worker fetch failed with a failure that counts as an attempt
//!   hold at most [`POOL_MAX_BUNDLES`] and [`POOL_MAX_BYTES`] of each relay.
//!   Past any bound the op is `deferred_cap` (refused, logged, a DID gap). A
//!   replayed frame whose bundle is already parked parks nothing and uses no
//!   bound.
//! - **A DID is failing** while any of its bundles has `attempts > 0`: an
//!   attempt-counting failure raises the attempts of every bundle it was
//!   tried for, and a fetch that succeeds settles every bundle parked before
//!   it, so the DID stops failing exactly when a fetch succeeds (or when its
//!   last tried bundle settles by the retries or the deadline).
//! - **A pass** ([`Verifier::pass`], every [`VERIFY_EVERY`]): bundles at
//!   their 24-hour [`DEADLINE`] settle `identity_unavailable`; then the DIDs
//!   with due bundles (`next_at` reached), in the order of their oldest due
//!   bundle, are planned. A DID fetched by the worker less than
//!   [`FETCH_EVERY`] ago waits; otherwise its fetch is charged to the relay
//!   of its oldest due bundle, or, when that relay's
//!   `verify_fetches_per_minute` is spent, to the relay of its oldest due
//!   bundle from a relay with budget left; when none has budget the DID
//!   waits. Neither kind of wait is an attempt.
//! - **A fetch** ([`DidResolver::worker_fetch`]) runs in its own task, in
//!   its charged relay's lane (at most [`LANE_FETCHES`] at once per relay),
//!   so a slow document host holds only its own relay's lane, and the pass
//!   (and the relay worker's passes, which run in their own task) never wait
//!   on it. Its answer settles **every** bundle of the DID, from every relay,
//!   parked before the fetch started on the database clock (`created_at <`
//!   the fetch's `clock_timestamp()`); a bundle parked later waits for the
//!   next fetch. Each settle is [`outcome::settle_bundle`]: its own short
//!   transaction (the URI, the relay's chain row, the gap), `DELETE …
//!   RETURNING`, so a bundle a purge removed settles nothing.
//! - **A settle the database refuses** (something in the bundle it cannot
//!   hold) would be refused at every pass, so the bundle settles
//!   `deferred_cap` instead (nothing stored, a DID gap), and the pass goes
//!   on with the next one. A settle that failed another way (a lock
//!   conflict) is left for a later pass; only a database that cannot be
//!   reached ends the pass.
//! - **A failed fetch:** a `429` from plc.directory (a `did:plc` DID) is not
//!   an attempt and changes nothing. Any other failure (a `did:web` host's
//!   `429`, a `404`, a `410`, a `5xx`, a timeout, a bad document) is an
//!   attempt for each due bundle it was tried for: retried after
//!   [`RETRY_MINUTES`] (1, 5, 15, 60, 240 minutes), and after the last
//!   retry settled `identity_unavailable` (stored unverified, no gap). Then
//!   the failing-DID pool is enforced on every relay: past its quarter, the
//!   failing DIDs' oldest bundles there settle `deferred_cap` at once
//!   (nothing stored, a DID gap each).
//! - **Metric:** the gauge `cairn_relay_pending_verifications` (parked
//!   bundles), set every pass.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::{PgConnection, PgPool};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use super::outcome::{self, Bundle, SettleKey, Settled};
use crate::clients::did::{DidResolver, ResolveError, WorkerFetchError};
use crate::db::TxError;
use crate::verification::store::refused;

/// The most bundles parked per relay.
pub const RELAY_MAX_BUNDLES: i64 = 2_000;
/// The most bundle bytes parked per relay.
pub const RELAY_MAX_BYTES: i64 = 64 * 1024 * 1024;
/// The most bundles parked per DID within a relay (one sixteenth).
pub const DID_MAX_BUNDLES: i64 = 125;
/// The most bundle bytes parked per DID within a relay (one sixteenth).
pub const DID_MAX_BYTES: i64 = 4 * 1024 * 1024;
/// The most bundles parked per URI within a relay.
pub const URI_MAX_BUNDLES: i64 = 20;
/// The failing-DID pool's bundles per relay (a quarter of the relay's).
pub const POOL_MAX_BUNDLES: i64 = 500;
/// The failing-DID pool's bytes per relay (a quarter of the relay's).
pub const POOL_MAX_BYTES: i64 = 16 * 1024 * 1024;
/// The default `[relays] verify_fetches_per_minute`.
pub const DEFAULT_FETCHES_PER_MINUTE: u32 = 60;
/// The worker fetches a DID at most once in this long.
pub const FETCH_EVERY: Duration = Duration::from_secs(60);
/// After the n-th failed attempt the bundle is retried this many minutes
/// later; after the last, it settles `identity_unavailable`.
pub const RETRY_MINUTES: [i64; 5] = [1, 5, 15, 60, 240];
/// Every bundle settles within this long of being parked.
pub const DEADLINE: TimeDelta = TimeDelta::hours(24);
/// How often the deferral pass runs (the relay worker's period).
pub const VERIFY_EVERY: Duration = Duration::from_secs(15);
/// The most fetches in flight at once per relay lane.
pub const LANE_FETCHES: usize = 4;

/// The park bound a bundle would pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bound {
    /// The relay's bundles or bytes.
    Relay,
    /// The DID's bundles or bytes within the relay.
    Did,
    /// The URI's bundles within the relay.
    Uri,
    /// The failing-DID pool's bundles or bytes within the relay.
    FailingPool,
}

impl Bound {
    /// The name logged with `relay_deferred_cap`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Relay => "relay",
            Self::Did => "did",
            Self::Uri => "uri",
            Self::FailingPool => "failing_pool",
        }
    }
}

/// Whether bundle `b` is parked already (a frame replayed after a crash):
/// it then parks nothing and uses no bound.
///
/// # Errors
///
/// A database error.
pub async fn already_parked(conn: &mut PgConnection, b: &Bundle<'_>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM relay_pending_verification
                        WHERE hosting_event_id = $1 AND relay = $2 AND commit_cid = $3)",
    )
    .bind(b.hosting_event_id)
    .bind(b.relay)
    .bind(b.commit_cid)
    .fetch_one(conn)
    .await
}

type Room = (i64, i64, i64, i64, i64, i64, i64, bool);

/// The first park bound bundle `b` would pass on its relay, if any,
/// in the caller's transaction (the consumer's per-URI transaction; one consumer parks per relay).
///
/// # Errors
///
/// A database error.
pub async fn park_bound(
    conn: &mut PgConnection,
    b: &Bundle<'_>,
) -> Result<Option<Bound>, sqlx::Error> {
    let bytes = i64::try_from(b.car.len()).unwrap_or(i64::MAX);
    let (n, size, did_n, did_size, uri_n, pool_n, pool_size, failing): Room = sqlx::query_as(
        "WITH failing AS (SELECT DISTINCT did FROM relay_pending_verification WHERE attempts > 0)
         SELECT count(*),
                coalesce(sum(bundle_bytes), 0)::bigint,
                count(*) FILTER (WHERE did = $2),
                coalesce(sum(bundle_bytes) FILTER (WHERE did = $2), 0)::bigint,
                count(*) FILTER (WHERE uri = $3),
                count(*) FILTER (WHERE did IN (SELECT did FROM failing)),
                coalesce(sum(bundle_bytes) FILTER (WHERE did IN (SELECT did FROM failing)), 0)::bigint,
                EXISTS (SELECT 1 FROM failing WHERE did = $2)
         FROM relay_pending_verification WHERE relay = $1",
    )
    .bind(b.relay)
    .bind(b.did)
    .bind(b.uri)
    .fetch_one(conn)
    .await?;
    let over = |count: i64, max_n: i64, total: i64, max_bytes: i64| {
        count.saturating_add(1) > max_n || total.saturating_add(bytes) > max_bytes
    };
    Ok(if over(n, RELAY_MAX_BUNDLES, size, RELAY_MAX_BYTES) {
        Some(Bound::Relay)
    } else if over(did_n, DID_MAX_BUNDLES, did_size, DID_MAX_BYTES) {
        Some(Bound::Did)
    } else if uri_n.saturating_add(1) > URI_MAX_BUNDLES {
        Some(Bound::Uri)
    } else if failing && over(pool_n, POOL_MAX_BUNDLES, pool_size, POOL_MAX_BYTES) {
        Some(Bound::FailingPool)
    } else {
        None
    })
}

/// Whether a failed worker fetch of `did` counts as an attempt: a
/// `429` from plc.directory does not (cairn's own rate may provoke it); a
/// `429` from a `did:web` host (its owner's), a `404`, a `410` and every
/// other failure do.
pub fn counts_as_attempt(did: &str, e: &ResolveError) -> bool {
    !(did.starts_with("did:plc:") && matches!(e, ResolveError::Status(429)))
}

/// Per relay, the fetches charged in the last minute (process clock).
#[derive(Debug, Default)]
struct Budget {
    spent: HashMap<String, VecDeque<DateTime<Utc>>>,
}

impl Budget {
    /// Whether `relay` may be charged one more fetch at `now`.
    fn left(&mut self, relay: &str, now: DateTime<Utc>, per_minute: u32) -> bool {
        let window = TimeDelta::minutes(1);
        let spent = self.spent.entry(relay.to_owned()).or_default();
        while spent.front().is_some_and(|t| *t + window <= now) {
            spent.pop_front();
        }
        spent.len() < usize::try_from(per_minute).unwrap_or(usize::MAX)
    }

    fn charge(&mut self, relay: &str, now: DateTime<Utc>) {
        self.spent
            .entry(relay.to_owned())
            .or_default()
            .push_back(now);
    }
}

/// How one worker fetch ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchOutcome {
    /// A document was fetched; these bundles settled against it.
    Fetched(Vec<Settled>),
    /// The fetch failed with a failure that counts as an attempt: this many
    /// bundles had their retries advanced; these settled
    /// `identity_unavailable` past the last retry, and these were evicted
    /// from the failing-DID pool as `deferred_cap`.
    Failed {
        /// Bundles whose attempts were raised.
        retried: usize,
        /// Bundles settled `identity_unavailable` after the last retry.
        unavailable: Vec<Settled>,
        /// Bundles the failing-DID pool evicted (`deferred_cap`), any DID.
        evicted: Vec<Settled>,
    },
    /// The fetch failed with a failure that is not an attempt (a `429` from
    /// plc.directory): nothing changed.
    NotAnAttempt,
}

/// One planned worker fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetch {
    /// The DID.
    pub did: String,
    /// The relay the fetch is charged to.
    pub relay: String,
    /// How it ended (`None`: a database error, logged).
    pub outcome: Option<FetchOutcome>,
}

/// What one pass did.
#[derive(Debug, Default)]
pub struct Pass {
    /// Bundles settled `identity_unavailable` at their 24-hour deadline.
    pub deadline: Vec<Settled>,
    /// DIDs with due bundles that wait: fetched within [`FETCH_EVERY`], or
    /// no relay with a due bundle of theirs has budget left.
    pub waiting: Vec<String>,
    /// The fetches started, each in its own task (in its relay's lane).
    pub fetches: Vec<JoinHandle<Fetch>>,
}

/// What one pass did, its fetches finished ([`Verifier::run_once`]).
#[derive(Debug, Default)]
pub struct PassReport {
    /// Bundles settled at their deadline.
    pub deadline: Vec<Settled>,
    /// DIDs that waited.
    pub waiting: Vec<String>,
    /// The fetches, finished.
    pub fetches: Vec<Fetch>,
}

/// The deferral worker. Clones share its budgets, lanes and in-flight set.
#[derive(Debug, Clone)]
pub struct Verifier {
    pool: PgPool,
    resolver: DidResolver,
    per_minute: u32,
    budget: Arc<Mutex<Budget>>,
    /// DIDs whose fetch is planned or in flight (never planned twice).
    in_flight: Arc<Mutex<HashSet<String>>>,
    lanes: Arc<Mutex<HashMap<String, Arc<Semaphore>>>>,
    /// The failing-DID pool is enforced by one fetch at a time.
    evicting: Arc<tokio::sync::Mutex<()>>,
}

impl Verifier {
    /// A worker fetching through `resolver` (the relay log's shared one),
    /// each relay allowed `per_minute` fetches.
    pub fn new(pool: PgPool, resolver: DidResolver, per_minute: u32) -> Self {
        Self {
            pool,
            resolver,
            per_minute,
            budget: Arc::default(),
            in_flight: Arc::default(),
            lanes: Arc::default(),
            evicting: Arc::default(),
        }
    }

    fn lane(&self, relay: &str) -> Arc<Semaphore> {
        self.lanes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(relay.to_owned())
            .or_insert_with(|| Arc::new(Semaphore::new(LANE_FETCHES)))
            .clone()
    }

    /// Settle bundle `id` against `key` ([`outcome::settle_bundle`]), one
    /// bundle's failure kept from the others: see the module docs.
    ///
    /// # Errors
    ///
    /// The database cannot be reached.
    async fn settle(&self, id: i64, key: SettleKey<'_>) -> Result<Option<Settled>, TxError> {
        let error = match outcome::settle_bundle(&self.pool, id, key).await {
            Err(TxError::Db(e)) if crate::error::unavailable_sqlstate(&e).is_none() => e,
            r => return r,
        };
        let again = !refused(&error);
        tracing::warn!(event = "relay_settle_failed", bundle = id, again, error = %crate::error::Error::from(error));
        if again {
            return Ok(None);
        }
        if key != SettleKey::Capped {
            match outcome::settle_bundle(&self.pool, id, SettleKey::Capped).await {
                Err(TxError::Db(e)) if refused(&e) => {}
                Err(TxError::Db(e)) if crate::error::unavailable_sqlstate(&e).is_none() => {
                    return Ok(None);
                }
                r => return r,
            }
        }
        // Not even its refusal can be written: the bundle goes, so it is not
        // tried for good.
        tracing::error!(event = "relay_bundle_dropped", bundle = id);
        sqlx::query("DELETE FROM relay_pending_verification WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(None)
    }

    /// One pass: deadline settles, then the plan, each planned fetch started
    /// in its own task (not awaited). See the module docs.
    ///
    /// # Errors
    ///
    /// The database cannot be reached.
    pub async fn pass(&self) -> Result<Pass, TxError> {
        let mut out = Pass::default();
        let parked: i64 = sqlx::query_scalar("SELECT count(*) FROM relay_pending_verification")
            .fetch_one(&self.pool)
            .await?;
        metrics::gauge!("cairn_relay_pending_verifications").set(parked as f64);

        // Every bundle settles within 24 hours of being parked.
        let expired: Vec<i64> = sqlx::query_scalar(
            "SELECT id FROM relay_pending_verification
             WHERE created_at <= clock_timestamp() - make_interval(hours => $1)
             ORDER BY created_at, id",
        )
        .bind(i32::try_from(DEADLINE.num_hours()).unwrap_or(24))
        .fetch_all(&self.pool)
        .await?;
        for id in expired {
            if let Some(s) = self.settle(id, SettleKey::Unavailable).await? {
                tracing::info!(
                    event = "relay_verification_deadline",
                    relay = %s.relay,
                    did = %s.did
                );
                out.deadline.push(s);
            }
        }

        // The DIDs with due bundles, by their oldest due bundle; per DID its
        // relays by their oldest due bundle.
        let due: Vec<(String, String)> = sqlx::query_as(
            "SELECT did, relay FROM relay_pending_verification
             WHERE next_at <= clock_timestamp()
             GROUP BY did, relay
             ORDER BY min(created_at), did, relay",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut order: Vec<String> = Vec::new();
        let mut relays: HashMap<String, Vec<String>> = HashMap::new();
        for (did, relay) in due {
            let entry = relays.entry(did.clone()).or_default();
            if entry.is_empty() {
                order.push(did);
            }
            entry.push(relay);
        }
        let now = self.resolver.now();
        let every = TimeDelta::from_std(FETCH_EVERY).expect("fetch period");
        for did in order {
            if self
                .in_flight
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains(&did)
            {
                continue;
            }
            if self
                .resolver
                .last_fresh_at(&did)
                .is_some_and(|t| now - t < every)
            {
                out.waiting.push(did);
                continue;
            }
            let charged = {
                let mut budget = self.budget.lock().unwrap_or_else(PoisonError::into_inner);
                let relay = relays[&did]
                    .iter()
                    .find(|r| budget.left(r, now, self.per_minute))
                    .cloned();
                if let Some(r) = &relay {
                    budget.charge(r, now);
                }
                relay
            };
            let Some(relay) = charged else {
                tracing::info!(event = "relay_verify_budget_spent", did = %did);
                out.waiting.push(did);
                continue;
            };
            self.in_flight
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(did.clone());
            let lane = self.lane(&relay);
            let this = self.clone();
            out.fetches.push(tokio::spawn(async move {
                let _permit = lane.acquire_owned().await;
                let outcome = match this.fetch_and_settle(&did).await {
                    Ok(o) => Some(o),
                    Err(e) => {
                        tracing::warn!(event = "relay_worker_failed", pass = "verify", did = %did, error = %e);
                        None
                    }
                };
                this.in_flight
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&did);
                Fetch {
                    did,
                    relay,
                    outcome,
                }
            }));
        }
        Ok(out)
    }

    /// One pass with its fetches awaited.
    ///
    /// # Errors
    ///
    /// A database error before the fetches started.
    pub async fn run_once(&self) -> Result<PassReport, TxError> {
        let pass = self.pass().await?;
        let mut fetches = Vec::with_capacity(pass.fetches.len());
        for h in pass.fetches {
            if let Ok(f) = h.await {
                fetches.push(f);
            }
        }
        Ok(PassReport {
            deadline: pass.deadline,
            waiting: pass.waiting,
            fetches,
        })
    }

    /// Fetch `did` once and settle what its answer settles.
    async fn fetch_and_settle(&self, did: &str) -> Result<FetchOutcome, TxError> {
        // A failure is dated by a database-clock read just before the
        // fetch's own (a failed fetch carries none): the bundles parked
        // before it are a subset of those the fetch was tried for.
        let before: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&self.pool)
            .await?;
        let (fetched, db_started_at) = match self.resolver.worker_fetch(&self.pool, did).await {
            Ok(w) => (Ok(w.doc), w.db_started_at),
            Err(WorkerFetchError::Db(e)) => return Err(e.into()),
            Err(WorkerFetchError::Resolve(e)) => (Err(e), before),
        };
        match fetched {
            Ok(doc) => {
                let key = doc.verification_key("atproto");
                let ids: Vec<i64> = sqlx::query_scalar(
                    "SELECT id FROM relay_pending_verification
                     WHERE did = $1 AND created_at < $2 ORDER BY created_at, id",
                )
                .bind(did)
                .bind(db_started_at)
                .fetch_all(&self.pool)
                .await?;
                let mut settled = Vec::with_capacity(ids.len());
                for id in ids {
                    if let Some(s) = self.settle(id, SettleKey::Fetched(key)).await? {
                        settled.push(s);
                    }
                }
                tracing::info!(event = "relay_verify_fetch", did, settled = settled.len());
                Ok(FetchOutcome::Fetched(settled))
            }
            Err(e) if !counts_as_attempt(did, &e) => {
                tracing::info!(event = "relay_verify_fetch_failed", did, attempt = false, error = %e);
                Ok(FetchOutcome::NotAnAttempt)
            }
            Err(e) => {
                tracing::warn!(event = "relay_verify_fetch_failed", did, attempt = true, error = %e);
                self.failed_attempt(did, db_started_at).await
            }
        }
    }

    /// An attempt failed for `did`'s due bundles parked before `started`.
    async fn failed_attempt(
        &self,
        did: &str,
        started: DateTime<Utc>,
    ) -> Result<FetchOutcome, TxError> {
        let tried: Vec<(i64, i32)> = sqlx::query_as(
            "UPDATE relay_pending_verification
             SET attempts = attempts + 1,
                 next_at = clock_timestamp()
                     + make_interval(mins => ($3::int[])[least(attempts + 1, $4)])
             WHERE did = $1 AND created_at < $2 AND next_at <= clock_timestamp()
             RETURNING id, attempts",
        )
        .bind(did)
        .bind(started)
        .bind(
            RETRY_MINUTES
                .iter()
                .map(|m| i32::try_from(*m).unwrap_or(i32::MAX))
                .collect::<Vec<i32>>(),
        )
        .bind(i32::try_from(RETRY_MINUTES.len()).unwrap_or(5))
        .fetch_all(&self.pool)
        .await?;
        let retries = i32::try_from(RETRY_MINUTES.len()).unwrap_or(5);
        let mut unavailable = Vec::new();
        for (id, attempts) in &tried {
            if *attempts > retries
                && let Some(s) = self.settle(*id, SettleKey::Unavailable).await?
            {
                unavailable.push(s);
            }
        }
        let evicted = self.enforce_pool().await?;
        Ok(FetchOutcome::Failed {
            retried: tried.len(),
            unavailable,
            evicted,
        })
    }

    /// Bring the failing-DID pool back within its quarter on every relay:
    /// the failing DIDs' oldest bundles there settle `deferred_cap`.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn enforce_pool(&self) -> Result<Vec<Settled>, TxError> {
        let _one = self.evicting.lock().await;
        let rows: Vec<(i64, String, i32)> = sqlx::query_as(
            "SELECT id, relay, bundle_bytes FROM relay_pending_verification
             WHERE did IN (SELECT did FROM relay_pending_verification WHERE attempts > 0)
             ORDER BY relay, created_at, id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut totals: HashMap<&str, (i64, i64)> = HashMap::new();
        for (_, relay, bytes) in &rows {
            let t = totals.entry(relay.as_str()).or_default();
            t.0 += 1;
            t.1 += i64::from(*bytes);
        }
        let mut evict = Vec::new();
        for (id, relay, bytes) in &rows {
            let t = totals.get_mut(relay.as_str()).expect("counted above");
            if t.0 <= POOL_MAX_BUNDLES && t.1 <= POOL_MAX_BYTES {
                continue;
            }
            t.0 -= 1;
            t.1 -= i64::from(*bytes);
            evict.push(*id);
        }
        let mut evicted = Vec::with_capacity(evict.len());
        for id in evict {
            if let Some(s) = self.settle(id, SettleKey::Capped).await? {
                tracing::warn!(
                    event = "relay_deferred_cap",
                    relay = %s.relay,
                    did = %s.did,
                    bound = Bound::FailingPool.as_str()
                );
                evicted.push(s);
            }
        }
        Ok(evicted)
    }
}

/// Run the deferral pass every `every` for the life of the process, in its
/// own task: the relay worker's passes ([`super::start_worker`]) never wait
/// on a document fetch, and the fetches run in their own tasks.
pub fn start_every(verifier: Verifier, every: Duration) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(every).await;
            if let Err(e) = verifier.pass().await {
                tracing::warn!(event = "relay_worker_failed", pass = "verify", error = %e);
            }
        }
    })
}
