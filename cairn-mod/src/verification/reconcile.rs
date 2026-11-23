//! The daily reconcile: every repo cairn knows of listed
//! (`com.atproto.repo.listRecords` of both award collections, paged,
//! unauthenticated, at the `#atproto_pds` of each repo's DID document), its
//! missing rows added and the rows whose record is gone marked revoked, by
//! the listener's rules. It repairs a jetstream outage longer than the
//! jetstream's retention, a cairn without a jetstream, and rows another
//! service left unrevoked.
//!
//! - **Which repos:** the verifier's first, always whole. Listed mode: each
//!   listed issuer, every run. Every-issuer mode: the issuers holding a row
//!   (a loose index scan, one probe per issuer), at most
//!   [`Budget::issuers`] a run, in `issuer` order after
//!   `verification_reconcile_after`, wrapping to the start; it cannot find an
//!   issuer that has no row yet (a documented limit).
//! - **A listed record** is added only when it passes the listener's checks;
//!   one that does not is skipped with `verification_record_invalid` (the URI
//!   only), and the rest of the listing still applies.
//! - **A listing that fails part way** (a DID that does not resolve, an
//!   error page) changes nothing for that issuer this run
//!   (`verification_reconcile_failed`, the DID); the next run that reaches
//!   it lists it again.
//! - **The stop rule:** a run stops at [`Budget::duration`] (counted after
//!   the verifier's repo), checked between pages. The issuer the stop
//!   interrupts counts as a failed listing (applying part of it would revoke
//!   every unlisted row), is listed first next run, and
//!   `verification_reconcile_after` records the last issuer whose listing
//!   completed. An issuer interrupted three runs in a row is skipped for one
//!   run (`verification_reconcile_repo_too_large`, the DID).
//! - Repos are listed one at a time.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use axum::http::HeaderMap;
use chrono::Utc;
use serde_json::{Value, json};
use tokio::time::Instant;

use super::record::{self, COLLECTIONS};
use super::{Verifier, session, store};
use crate::clients::did::Freshness;

/// How often a reconcile runs.
pub const EVERY: Duration = Duration::from_secs(24 * 3600);
/// A listing page's size.
pub const PAGE: u32 = 100;
/// Interrupted this many runs in a row, an issuer is skipped for one run.
pub const INTERRUPTED_RUNS: u64 = 3;
/// The most pages one repo's listing reads.
pub const MAX_PAGES: usize = 100_000;

/// A run's bounds.
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    /// The most issuers besides the verifier a run lists (every-issuer
    /// mode).
    pub issuers: usize,
    /// When a run stops, counted after the verifier's repo.
    pub duration: Duration,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            issuers: 2_000,
            duration: Duration::from_secs(3600),
        }
    }
}

/// How one repo's listing ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listing {
    /// Completed and applied: rows added and revoked.
    Applied {
        /// Rows added.
        added: usize,
        /// Rows marked revoked.
        revoked: usize,
    },
    /// Failed part way: nothing applied.
    Failed(String),
    /// The stop interrupted it: nothing applied.
    Interrupted,
}

/// What a run did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Run {
    /// The repos listed and applied.
    pub listed: Vec<String>,
    /// The repos whose listing failed.
    pub failed: Vec<String>,
    /// The repo the stop interrupted.
    pub interrupted: Option<String>,
    /// Repos skipped as too large.
    pub skipped: Vec<String>,
}

/// List `did`'s records of `collection`, page by page; `deadline` (when
/// set) is checked between pages.
async fn list_repo(
    v: &Verifier,
    did: &str,
    collection: &str,
    deadline: Option<Instant>,
) -> Result<Vec<(String, String, Value)>, Listing> {
    let doc = v
        .resolver()
        .resolve(did, Freshness::Cached)
        .await
        .map_err(|e| Listing::Failed(format!("the DID does not resolve: {e}")))?;
    let pds = doc
        .pds_endpoint()
        .ok_or_else(|| Listing::Failed("the DID document names no #atproto_pds".into()))?;
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_PAGES {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(Listing::Interrupted);
        }
        let mut url = session::xrpc(pds.as_str(), "com.atproto.repo.listRecords")
            .ok_or_else(|| Listing::Failed("the PDS URL is not usable".into()))?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("repo", did)
                .append_pair("collection", collection)
                .append_pair("limit", &PAGE.to_string());
            if let Some(c) = &cursor {
                q.append_pair("cursor", c);
            }
        }
        let a = v
            .http()
            .get(&url, HeaderMap::new(), session::LIMITS)
            .await
            .map_err(|e| Listing::Failed(format!("the listing failed: {e}")))?;
        if a.status != 200 {
            return Err(Listing::Failed(format!(
                "the listing failed: {}",
                session::words(&a)
            )));
        }
        let body: Value = serde_json::from_slice(&a.body)
            .map_err(|_| Listing::Failed("the listing is not JSON".into()))?;
        let Some(records) = body["records"].as_array() else {
            return Err(Listing::Failed("the listing has no records".into()));
        };
        for r in records {
            let (Some(uri), cid) = (r["uri"].as_str(), r["cid"].as_str().unwrap_or_default())
            else {
                continue;
            };
            out.push((uri.to_owned(), cid.to_owned(), r["value"].clone()));
        }
        match body["cursor"].as_str() {
            Some(c) if !records.is_empty() && cursor.as_deref() != Some(c) => {
                cursor = Some(c.to_owned());
            }
            _ => return Ok(out),
        }
    }
    Err(Listing::Failed("the listing did not end".into()))
}

/// List and apply one repo: both collections listed before anything is
/// applied, so a failure in either changes nothing.
///
/// # Errors
///
/// A database error.
pub async fn reconcile_repo(
    v: &Verifier,
    did: &str,
    deadline: Option<Instant>,
) -> Result<Listing, sqlx::Error> {
    let mut listed = Vec::new();
    for collection in COLLECTIONS {
        match list_repo(v, did, collection, deadline).await {
            Ok(l) => listed.extend(l.into_iter().map(|r| (collection, r))),
            Err(end) => return Ok(end),
        }
    }
    let mut seen = HashSet::new();
    let mut added = 0;
    for (collection, (uri, cid, value)) in &listed {
        if !uri.starts_with(&format!("at://{did}/{collection}/")) {
            continue;
        }
        seen.insert(uri.clone());
        let fields = record::parse(collection, value);
        let (Some(fields), true, false) = (fields, record::strict_uri(uri), cid.is_empty()) else {
            tracing::warn!(event = "verification_record_invalid", uri = %uri);
            continue;
        };
        if store::insert_indexed(v.pool(), uri, cid, did, &fields).await? {
            added += 1;
        }
    }
    let mut revoked = 0;
    for uri in store::unrevoked_of(v.pool(), did).await? {
        if !seen.contains(&uri) && store::revoke_indexed(v.pool(), &uri, did).await? {
            revoked += 1;
        }
    }
    Ok(Listing::Applied { added, revoked })
}

/// The interrupted-run counts kept with the last run.
fn interrupted_counts(state: &Value) -> BTreeMap<String, u64> {
    state["interrupted"]
        .as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, n)| Some((k.clone(), n.as_u64()?)))
                .collect()
        })
        .unwrap_or_default()
}

/// The issuers this run lists after the verifier (every-issuer mode):
/// the one the last run's stop interrupted first, then up to the budget in
/// `issuer` order after `after`, wrapping once.
async fn every_issuer_order(
    v: &Verifier,
    after: &str,
    first: Option<&str>,
    budget: usize,
) -> Result<Vec<String>, sqlx::Error> {
    let cap = i64::try_from(budget).unwrap_or(i64::MAX);
    let mut order: Vec<String> = Vec::new();
    let push = |d: String, order: &mut Vec<String>| {
        if d != v.did() && !order.contains(&d) && order.len() < budget {
            order.push(d);
        }
    };
    if let Some(f) = first {
        push(f.to_owned(), &mut order);
    }
    for d in store::issuers_after(v.pool(), after, cap + 1).await? {
        push(d, &mut order);
    }
    if order.len() < budget && !after.is_empty() {
        for d in store::issuers_after(v.pool(), "", cap + 1).await? {
            if d.as_str() > after {
                break;
            }
            push(d, &mut order);
        }
    }
    Ok(order)
}

/// One run.
///
/// # Errors
///
/// A database error (the run stops; what it applied stays).
pub async fn run_once(v: &Verifier, budget: Budget) -> Result<Run, sqlx::Error> {
    let mut run = Run::default();
    let state = store::state(v.pool(), store::RECONCILE_KEY)
        .await?
        .unwrap_or(Value::Null);
    let mut counts = interrupted_counts(&state);
    // The verifier's own repo, never cut by the stop.
    match reconcile_repo(v, v.did(), None).await? {
        Listing::Applied { .. } => run.listed.push(v.did().to_owned()),
        Listing::Failed(why) => {
            tracing::warn!(event = "verification_reconcile_failed", did = %v.did(), why = %why);
            run.failed.push(v.did().to_owned());
        }
        Listing::Interrupted => {}
    }
    if v.config().every_issuer() {
        let after = store::state(v.pool(), store::AFTER_KEY)
            .await?
            .and_then(|a| a.as_str().map(str::to_owned))
            .unwrap_or_default();
        let first = state["interruptedLast"].as_str().map(str::to_owned);
        let order = every_issuer_order(v, &after, first.as_deref(), budget.issuers).await?;
        let deadline = Instant::now() + budget.duration;
        let mut last_done: Option<String> = None;
        for did in order {
            if counts.get(&did).copied().unwrap_or(0) >= INTERRUPTED_RUNS {
                tracing::warn!(event = "verification_reconcile_repo_too_large", did = %did);
                counts.remove(&did);
                run.skipped.push(did);
                continue;
            }
            match reconcile_repo(v, &did, Some(deadline)).await? {
                Listing::Applied { .. } => {
                    counts.remove(&did);
                    if first.as_deref() != Some(did.as_str()) {
                        last_done = Some(did.clone());
                    }
                    run.listed.push(did);
                }
                Listing::Failed(why) => {
                    tracing::warn!(event = "verification_reconcile_failed", did = %did, why = %why);
                    if first.as_deref() != Some(did.as_str()) {
                        last_done = Some(did.clone());
                    }
                    run.failed.push(did);
                }
                Listing::Interrupted => {
                    *counts.entry(did.clone()).or_default() += 1;
                    run.interrupted = Some(did);
                    break;
                }
            }
        }
        if let Some(d) = &last_done {
            store::set_state(v.pool(), store::AFTER_KEY, &json!(d)).await?;
        }
    } else {
        for d in &v.config().issuers_to_index {
            if d.as_str() == v.did() {
                continue;
            }
            match reconcile_repo(v, d.as_str(), None).await? {
                Listing::Applied { .. } => run.listed.push(d.as_str().to_owned()),
                Listing::Failed(why) => {
                    tracing::warn!(event = "verification_reconcile_failed", did = %d, why = %why);
                    run.failed.push(d.as_str().to_owned());
                }
                Listing::Interrupted => {}
            }
        }
    }
    store::set_state(
        v.pool(),
        store::RECONCILE_KEY,
        &json!({
            "at": record::time_string(Utc::now()),
            "listed": run.listed.len(),
            "failed": run.failed,
            "skipped": run.skipped,
            "interruptedLast": run.interrupted,
            "interrupted": counts,
        }),
    )
    .await?;
    tracing::info!(
        event = "verification_reconcile_done",
        listed = run.listed.len(),
        failed = run.failed.len()
    );
    Ok(run)
}

/// How long until the next run is due: a day after the last one, now when
/// there was none.
async fn first_delay(v: &Verifier) -> Duration {
    let last = store::state(v.pool(), store::RECONCILE_KEY)
        .await
        .ok()
        .flatten()
        .and_then(|s| s["at"].as_str().map(str::to_owned))
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(&t).ok());
    let Some(last) = last else {
        return Duration::from_secs(60);
    };
    let since = (Utc::now() - last.with_timezone(&Utc))
        .to_std()
        .unwrap_or_default();
    EVERY.saturating_sub(since).max(Duration::from_secs(60))
}

/// Run the reconcile for good: once a day.
pub async fn run(v: Arc<Verifier>) {
    tokio::time::sleep(first_delay(&v).await).await;
    loop {
        if let Err(e) = run_once(&v, Budget::default()).await {
            tracing::warn!(event = "verification_reconcile_stopped", error = %crate::error::Error::from(e));
        }
        tokio::time::sleep(EVERY).await;
    }
}
