//! The CDN invalidator (`cdn_invalidator`, in `cairn serve`): claims due
//! rows, sends each, and marks it `done`, schedules a retry, or marks it
//! `failed`.
//!
//! **Claims** ([`claim`]). `state = 'pending' AND next_attempt_at <= clock_timestamp()`,
//! oldest due first, `FOR UPDATE SKIP LOCKED`, a fresh claim token and a
//! 5-minute lease (the claim moves `next_attempt_at` to the lease's end, so
//! a row whose worker died is due again then). At most [`IN_FLIGHT`]
//! requests are in flight.
//!
//! **Requests**, through the hardened client (https only, no redirects;
//! the Bunny and CloudFront API hosts are fixed, the video URL is the
//! operator's):
//!
//! - **Bunny:** each stored purge URL, `POST` with `AccessKey`. The row is
//!   done when every URL answered `2xx`; `401`/`403` (a wrong key) and any
//!   other `4xx` but `408`/`429` fail it at once; `408`, `429`, `5xx` and
//!   network errors are retried, every URL again (purges are idempotent).
//! - **CloudFront:** one `CreateInvalidation` with the stored
//!   `CallerReference` and paths, signed with SigV4 (service `cloudfront`,
//!   region `us-east-1`). `2xx` is done. Errors are classed by the XML
//!   `Code`: `TooManyInvalidationsInProgress`, `Throttling`,
//!   `ServiceUnavailable`, any `5xx` and network errors are retried;
//!   `InvalidationBatchAlreadyExists` gets a new reference (stored) and is
//!   retried; any other `4xx` fails at once.
//! - **Video:** `POST <url>?did=…&cid=…` with `helper-key`, 90 s; `2xx`
//!   done, `4xx` but `408`/`429` failed at once, the rest retried.
//!
//! **Retries.** Backoff from 30 s, doubling, capped at 1 hour, at most
//! [`MAX_ATTEMPTS`] attempts; then `failed`. A restart resumes every row
//! not `done` or `failed`. A `failed` row logs `cdn_invalidation_failed`
//! (ids and status only). `done` rows older than 30 days are deleted once a
//! day. The `cairn_cdn_invalidations{sender,state}` gauge, the failed count
//! per labeler (the status header's banner) and each sender's last success
//! and failure (Configure → Integrations) are refreshed after every pass.
//!
//! **A manual retry** ([`retry`], `cairn admin cdn retry` and the Outbox
//! screen's Retry) is the one place the configuration is read again: a
//! failed image row's paths are recomputed from the current `[cdn]`
//! templates and endpoint, and a CloudFront row whose paths changed gets a
//! new `CallerReference`; then `attempts` is reset and the row is pending.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};
use sqlx::PgPool;
use url::Url;
use zeroize::Zeroizing;

use super::secrets::{CredentialsFile, SecretError, read_key_file};
use super::{CLOUDFRONT_API, CLOUDFRONT_VERSION, Sender, sigv4};
use crate::clients::http::{Answer, FetchError, HttpClient, Limits};
use crate::config::CdnConfig;

/// The claim's lease.
pub const LEASE_SECS: i32 = 300;
/// A row is `failed` after this many attempts.
pub const MAX_ATTEMPTS: i32 = 12;
/// The most requests in flight.
pub const IN_FLIGHT: usize = 4;
/// The worker's poll.
pub const POLL: Duration = Duration::from_secs(5);
/// How long `done` rows are kept.
pub const DONE_KEPT_DAYS: i32 = 30;
/// The Bunny and CloudFront requests' limit.
pub const API_TIMEOUT: Duration = Duration::from_secs(30);
/// The video request's limit (Ozone's).
pub const VIDEO_TIMEOUT: Duration = Duration::from_secs(90);
/// The gauge of rows by sender and state.
pub const GAUGE: &str = "cairn_cdn_invalidations";
/// The `service_state` key of the failed rows per labeler (`{"<id>": n}`).
pub const FAILED_KEY: &str = "cdn_invalidations_failed";
/// The `service_state` key of each sender's last success and failure.
pub const SENDERS_KEY: &str = "cdn_senders";
/// The SigV4 region CloudFront is signed for.
pub const CLOUDFRONT_REGION: &str = "us-east-1";
/// The SigV4 service name.
pub const CLOUDFRONT_SERVICE: &str = "cloudfront";

/// Where the fixed APIs are (their real hosts, except in tests).
#[derive(Debug, Clone)]
pub struct Endpoints {
    /// Bunny's API origin.
    pub bunny: Url,
    /// CloudFront's API origin.
    pub cloudfront: Url,
}

impl Default for Endpoints {
    fn default() -> Self {
        Self {
            bunny: Url::parse(super::BUNNY_API).expect("a fixed URL"),
            cloudfront: Url::parse(CLOUDFRONT_API).expect("a fixed URL"),
        }
    }
}

/// The senders' secrets, read at start under the key-file rules.
pub struct Secrets {
    bunny: Option<Zeroizing<String>>,
    video: Option<(String, Zeroizing<String>)>,
    cloudfront: Option<(String, CredentialsFile)>,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secrets").finish_non_exhaustive()
    }
}

impl Secrets {
    /// Read every configured sender's file.
    ///
    /// # Errors
    ///
    /// The first file refused, naming its key (`cairn serve` exits 78).
    pub fn load(cfg: &CdnConfig) -> Result<Self, SecretError> {
        let bunny = cfg
            .bunny
            .as_ref()
            .map(|b| read_key_file("[cdn.bunny] access_key_file", &b.access_key_file))
            .transpose()?;
        let video = cfg
            .video
            .as_ref()
            .map(|v| read_key_file("[cdn.video] key_file", &v.key_file).map(|k| (v.url.clone(), k)))
            .transpose()?;
        let cloudfront = cfg
            .cloudfront
            .as_ref()
            .map(|c| {
                CredentialsFile::open(&c.credentials_file, &c.profile)
                    .map(|f| (c.distribution_id.clone(), f))
            })
            .transpose()?;
        Ok(Self {
            bunny,
            video,
            cloudfront,
        })
    }

    /// Secrets given directly (tests).
    #[cfg(test)]
    pub fn of(
        bunny: Option<&str>,
        video: Option<(&str, &str)>,
        cloudfront: Option<(&str, CredentialsFile)>,
    ) -> Self {
        Self {
            bunny: bunny.map(|k| Zeroizing::new(k.to_owned())),
            video: video.map(|(u, k)| (u.to_owned(), Zeroizing::new(k.to_owned()))),
            cloudfront: cloudfront.map(|(d, f)| (d.to_owned(), f)),
        }
    }
}

/// A claimed row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Claimed {
    /// The row id.
    pub id: i64,
    /// The takedown event.
    pub event_id: i64,
    /// `bunny`, `cloudfront` or `video`.
    pub sender: String,
    /// The author's DID.
    pub did: String,
    /// The blob CID.
    pub blob_cid: String,
    /// The stored request items (none for video).
    pub paths: Option<Vec<String>>,
    /// The stored `CallerReference` (CloudFront).
    pub caller_ref: Option<String>,
    /// The claim token.
    pub token: String,
}

/// Claim up to `n` due rows.
///
/// # Errors
///
/// A database error.
pub async fn claim(pool: &PgPool, n: usize) -> Result<Vec<Claimed>, sqlx::Error> {
    sqlx::query_as(
        "WITH c AS (
             SELECT d.id FROM cdn_invalidation d
             WHERE d.state = 'pending' AND d.next_attempt_at <= clock_timestamp()
             ORDER BY d.next_attempt_at
             LIMIT $1
             FOR UPDATE SKIP LOCKED)
         UPDATE cdn_invalidation i
         SET claim_token = gen_random_uuid(),
             claimed_until = clock_timestamp() + $2 * interval '1 second',
             next_attempt_at = clock_timestamp() + $2 * interval '1 second'
         FROM c WHERE i.id = c.id
         RETURNING i.id, i.event_id, i.sender, i.did, i.blob_cid, i.paths, i.caller_ref,
                   i.claim_token::text AS token",
    )
    .bind(i64::try_from(n).unwrap_or(i64::MAX))
    .bind(LEASE_SECS)
    .fetch_all(pool)
    .await
}

/// How one attempt ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Sent and accepted.
    Done,
    /// Not done; try again later (`last_error`).
    Retry(String),
    /// Not done, and never will be as it stands (`last_error`).
    Permanent(String),
    /// CloudFront refused the reference as used with another batch: a new
    /// one (stored), then a retry.
    NewReference(String, String),
}

fn status_error(status: u16, code: Option<&str>) -> String {
    match code {
        Some(c) => format!("status {status} {c}"),
        None => format!("status {status}"),
    }
}

fn network_error(e: &FetchError) -> String {
    format!("network: {e}")
}

/// Bunny's answer to one purge.
pub fn bunny_outcome(r: &Result<Answer, FetchError>) -> Outcome {
    match r {
        Ok(a) if (200..300).contains(&a.status) => Outcome::Done,
        Ok(a) if matches!(a.status, 408 | 429) || a.status >= 500 => {
            Outcome::Retry(status_error(a.status, None))
        }
        Ok(a) if (400..500).contains(&a.status) => Outcome::Permanent(status_error(a.status, None)),
        Ok(a) => Outcome::Retry(status_error(a.status, None)),
        Err(e) => Outcome::Retry(network_error(e)),
    }
}

/// The video service's answer.
pub fn video_outcome(r: &Result<Answer, FetchError>) -> Outcome {
    bunny_outcome(r)
}

/// The first `<Code>` of an AWS XML error, letters and digits only.
pub fn xml_code(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let start = text.find("<Code>")? + "<Code>".len();
    let end = text[start..].find("</Code>")? + start;
    let code: String = text[start..end]
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(64)
        .collect();
    (!code.is_empty()).then_some(code)
}

/// The CloudFront errors that are retried at any status.
pub const CLOUDFRONT_RETRIED: [&str; 3] = [
    "TooManyInvalidationsInProgress",
    "Throttling",
    "ServiceUnavailable",
];

/// CloudFront's answer, classed by its XML `Code` (`new_ref`: the
/// reference a reuse gets).
pub fn cloudfront_outcome(
    r: &Result<Answer, FetchError>,
    new_ref: impl FnOnce() -> String,
) -> Outcome {
    match r {
        Ok(a) if (200..300).contains(&a.status) => Outcome::Done,
        Ok(a) => {
            let code = xml_code(&a.body);
            let err = status_error(a.status, code.as_deref());
            match code.as_deref() {
                Some(c) if CLOUDFRONT_RETRIED.contains(&c) => Outcome::Retry(err),
                Some("InvalidationBatchAlreadyExists") => Outcome::NewReference(new_ref(), err),
                _ if a.status >= 500 => Outcome::Retry(err),
                _ if (400..500).contains(&a.status) => Outcome::Permanent(err),
                _ => Outcome::Retry(err),
            }
        }
        Err(e) => Outcome::Retry(network_error(e)),
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#x0D;"),
            '\n' => out.push_str("&#x0A;"),
            c => out.push(c),
        }
    }
    out
}

/// The `CreateInvalidation` body, as the AWS SDK writes it.
pub fn invalidation_batch(caller_ref: &str, paths: &[String]) -> String {
    let items: String = paths
        .iter()
        .map(|p| format!("<Path>{}</Path>", xml_escape(p)))
        .collect();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><InvalidationBatch xmlns=\"http://cloudfront.amazonaws.com/doc/{CLOUDFRONT_VERSION}/\">\
         <Paths><Quantity>{}</Quantity><Items>{items}</Items></Paths>\
         <CallerReference>{}</CallerReference></InvalidationBatch>",
        paths.len(),
        xml_escape(caller_ref)
    )
}

/// The video request's URL: `url` with `did` and `cid` set as
/// `URLSearchParams.set` sets them (the first of each replaced and the
/// rest dropped, or appended), the query serialized again as it does.
pub fn video_url(url: &str, did: &str, cid: &str) -> Option<Url> {
    let mut u = Url::parse(url).ok()?;
    let mut pairs: Vec<(String, String)> = u.query_pairs().into_owned().collect();
    for (k, v) in [("did", did), ("cid", cid)] {
        match pairs.iter().position(|(n, _)| n == k) {
            Some(i) => {
                pairs[i].1 = v.to_owned();
                let mut seen = false;
                pairs.retain(|(n, _)| {
                    if n != k {
                        return true;
                    }
                    let keep = !seen;
                    seen = true;
                    keep
                });
            }
            None => pairs.push((k.to_owned(), v.to_owned())),
        }
    }
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in &pairs {
        s.append_pair(k, v);
    }
    u.set_query(Some(&s.finish()));
    Some(u)
}

/// `url`'s path and query on the origin `base` (a fixed API reached
/// elsewhere in tests); `None` unless `url` is on `fixed`.
fn rebase(url: &str, fixed: &str, base: &Url) -> Option<Url> {
    let rest = url.strip_prefix(fixed)?;
    if !rest.starts_with('/') {
        return None;
    }
    Url::parse(&format!("{}{rest}", base.as_str().trim_end_matches('/'))).ok()
}

fn header(name: &'static str, value: &str, sensitive: bool) -> Option<(HeaderName, HeaderValue)> {
    let mut v = HeaderValue::from_str(value).ok()?;
    v.set_sensitive(sensitive);
    Some((HeaderName::from_static(name), v))
}

/// A sender's last success and failure, for Configure → Integrations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Health {
    success: Option<DateTime<Utc>>,
    failure: Option<DateTime<Utc>>,
}

/// What a pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PassReport {
    /// Rows sent.
    pub sent: usize,
    /// Rows done.
    pub done: usize,
    /// Rows that ended `failed`.
    pub failed: usize,
}

/// The worker.
#[derive(Debug, Clone)]
pub struct Worker {
    /// The database.
    pub pool: PgPool,
    /// The hardened client.
    pub http: HttpClient,
    /// The senders' secrets.
    pub secrets: Arc<Secrets>,
    /// The fixed APIs' origins.
    pub endpoints: Endpoints,
    /// The process clock (SigV4's date).
    pub clock: Arc<dyn crate::clock::Clock>,
    /// The Bunny and CloudFront requests' limit ([`API_TIMEOUT`]).
    pub api_timeout: Duration,
    /// The video request's limit ([`VIDEO_TIMEOUT`]).
    pub video_timeout: Duration,
    health: Arc<Mutex<BTreeMap<String, Health>>>,
    published: Arc<Mutex<Option<(Value, Value)>>>,
}

impl Worker {
    /// A worker over `pool`.
    pub fn new(
        pool: PgPool,
        http: HttpClient,
        secrets: Arc<Secrets>,
        endpoints: Endpoints,
        clock: Arc<dyn crate::clock::Clock>,
    ) -> Self {
        Self {
            pool,
            http,
            secrets,
            endpoints,
            clock,
            api_timeout: API_TIMEOUT,
            video_timeout: VIDEO_TIMEOUT,
            health: Arc::default(),
            published: Arc::default(),
        }
    }

    /// Run a pass every [`POLL`], and the sweep of old `done` rows once a
    /// day, until the stop begins.
    pub async fn run(self, stop: crate::outside::Stop) {
        let mut last_sweep: Option<tokio::time::Instant> = None;
        loop {
            if stop.is_stopping() {
                return;
            }
            if let Err(e) = self.pass().await {
                tracing::warn!(event = "cdn_pass_failed", error = %crate::error::Error::from(e));
            }
            if last_sweep.is_none_or(|t| t.elapsed() >= Duration::from_secs(86_400)) {
                match sweep(&self.pool).await {
                    Ok(_) => last_sweep = Some(tokio::time::Instant::now()),
                    Err(e) => {
                        tracing::warn!(event = "cdn_sweep_failed", error = %crate::error::Error::from(e));
                    }
                }
            }
            tokio::select! {
                () = tokio::time::sleep(POLL) => {}
                () = stop.stopped() => return,
            }
        }
    }

    /// One pass: every due row, at most [`IN_FLIGHT`] at a time, then the
    /// gauges and summaries.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn pass(&self) -> Result<PassReport, sqlx::Error> {
        let mut report = PassReport::default();
        loop {
            let rows = claim(&self.pool, IN_FLIGHT).await?;
            if rows.is_empty() {
                break;
            }
            let outcomes = futures_util::future::join_all(rows.iter().map(|r| self.send(r))).await;
            for (row, outcome) in rows.iter().zip(outcomes) {
                report.sent += 1;
                match self.finish(row, &outcome).await? {
                    Some(State::Done) => report.done += 1,
                    Some(State::Failed) => report.failed += 1,
                    _ => {}
                }
            }
        }
        self.publish().await?;
        Ok(report)
    }

    /// Send one row.
    pub async fn send(&self, row: &Claimed) -> Outcome {
        match Sender::parse(&row.sender) {
            Some(Sender::Bunny) => self.bunny(row).await,
            Some(Sender::Cloudfront) => self.cloudfront(row).await,
            Some(Sender::Video) => self.video(row).await,
            None => Outcome::Permanent("unknown sender".to_owned()),
        }
    }

    async fn bunny(&self, row: &Claimed) -> Outcome {
        let Some(key) = &self.secrets.bunny else {
            return Outcome::Retry("[cdn.bunny] is not configured".to_owned());
        };
        let mut headers = HeaderMap::new();
        if let Some((n, v)) = header("accesskey", key, true) {
            headers.insert(n, v);
        } else {
            return Outcome::Permanent("the access key is not a header value".to_owned());
        }
        let limits = Limits {
            timeout: self.api_timeout,
            max_bytes: 64 * 1024,
        };
        for stored in row.paths.as_deref().unwrap_or_default() {
            let Some(url) = rebase(stored, super::BUNNY_API, &self.endpoints.bunny) else {
                return Outcome::Permanent("a stored purge URL is not Bunny's".to_owned());
            };
            let r = self.http.post_empty(&url, headers.clone(), limits).await;
            let o = bunny_outcome(&r);
            if o != Outcome::Done {
                return o;
            }
        }
        Outcome::Done
    }

    async fn cloudfront(&self, row: &Claimed) -> Outcome {
        let Some((distribution, file)) = &self.secrets.cloudfront else {
            return Outcome::Retry("[cdn.cloudfront] is not configured".to_owned());
        };
        let (Some(paths), Some(reference)) = (&row.paths, &row.caller_ref) else {
            return Outcome::Permanent("the row has no paths or reference".to_owned());
        };
        let creds = file.current();
        let body = invalidation_batch(reference, paths);
        let path = format!("/{CLOUDFRONT_VERSION}/distribution/{distribution}/invalidation");
        let Ok(url) = self.endpoints.cloudfront.join(&path) else {
            return Outcome::Permanent("the distribution id is not usable".to_owned());
        };
        let host = match (url.host_str(), url.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_owned(),
            _ => return Outcome::Permanent("the CloudFront URL has no host".to_owned()),
        };
        let amz_date = sigv4::amz_date(self.clock.now());
        let payload_hash = sigv4::sha256_hex(body.as_bytes());
        let mut signed = vec![
            ("content-type".to_owned(), "application/xml".to_owned()),
            ("host".to_owned(), host),
            ("x-amz-content-sha256".to_owned(), payload_hash.clone()),
            ("x-amz-date".to_owned(), amz_date.clone()),
        ];
        if let Some(t) = &creds.session_token {
            signed.push(("x-amz-security-token".to_owned(), t.to_string()));
        }
        let request = sigv4::Request {
            method: "POST",
            path: url.path(),
            query: url.query(),
            headers: &signed,
            payload_hash: &payload_hash,
        };
        let auth = sigv4::authorization(
            &creds.access_key_id,
            &creds.secret_access_key,
            &amz_date,
            CLOUDFRONT_REGION,
            CLOUDFRONT_SERVICE,
            &request,
        );
        let mut headers = HeaderMap::new();
        let wanted = [
            header("x-amz-content-sha256", &payload_hash, false),
            header("x-amz-date", &amz_date, false),
            header("authorization", &auth, true),
            creds
                .session_token
                .as_ref()
                .and_then(|t| header("x-amz-security-token", t, true)),
        ];
        for (n, v) in wanted.into_iter().flatten() {
            headers.insert(n, v);
        }
        let r = self
            .http
            .post_bytes(
                &url,
                headers,
                "application/xml",
                body.into_bytes(),
                Limits {
                    timeout: self.api_timeout,
                    max_bytes: 64 * 1024,
                },
            )
            .await;
        let cid = row.blob_cid.clone();
        let now = self.clock.now();
        cloudfront_outcome(&r, || super::caller_ref(&cid, now))
    }

    async fn video(&self, row: &Claimed) -> Outcome {
        let Some((base, key)) = &self.secrets.video else {
            return Outcome::Retry("[cdn.video] is not configured".to_owned());
        };
        let Some(url) = video_url(base, &row.did, &row.blob_cid) else {
            return Outcome::Permanent("the video URL is not usable".to_owned());
        };
        let mut headers = HeaderMap::new();
        match header("helper-key", key, true) {
            Some((n, v)) => {
                headers.insert(n, v);
            }
            None => return Outcome::Permanent("the key is not a header value".to_owned()),
        }
        let r = self
            .http
            .post_empty(
                &url,
                headers,
                Limits {
                    timeout: self.video_timeout,
                    max_bytes: 64 * 1024,
                },
            )
            .await;
        video_outcome(&r)
    }

    /// Record an attempt, keyed on the claim token; the row's new state
    /// (`None`: the claim was lost).
    async fn finish(&self, row: &Claimed, o: &Outcome) -> Result<Option<State>, sqlx::Error> {
        let now = self.clock.now();
        {
            let mut h = self.health.lock().unwrap_or_else(PoisonError::into_inner);
            let e = h.entry(row.sender.clone()).or_default();
            if *o == Outcome::Done {
                e.success = Some(now);
            } else {
                e.failure = Some(now);
            }
        }
        let (permanent, error, new_ref) = match o {
            Outcome::Permanent(e) => (true, e.clone(), None),
            Outcome::Retry(e) => (false, e.clone(), None),
            Outcome::NewReference(r, e) => (false, e.clone(), Some(r.clone())),
            Outcome::Done => {
                let done = sqlx::query(
                    "UPDATE cdn_invalidation
                     SET state = 'done', done_at = clock_timestamp(), attempts = attempts + 1,
                         last_error = NULL, claim_token = NULL, claimed_until = NULL
                     WHERE id = $1 AND claim_token = $2::uuid",
                )
                .bind(row.id)
                .bind(&row.token)
                .execute(&self.pool)
                .await?;
                return Ok((done.rows_affected() == 1).then_some(State::Done));
            }
        };
        let ended: Option<(String, i32)> = sqlx::query_as(
            "UPDATE cdn_invalidation SET
                 attempts = attempts + 1,
                 state = CASE WHEN $3 OR attempts + 1 >= $4 THEN 'failed' ELSE 'pending' END,
                 next_attempt_at = CASE WHEN $3 OR attempts + 1 >= $4 THEN next_attempt_at
                     ELSE clock_timestamp()
                          + least(3600, 30 * power(2, attempts)) * interval '1 second' END,
                 caller_ref = coalesce($5, caller_ref),
                 last_error = $6, claim_token = NULL, claimed_until = NULL
             WHERE id = $1 AND claim_token = $2::uuid
             RETURNING state, attempts",
        )
        .bind(row.id)
        .bind(&row.token)
        .bind(permanent)
        .bind(MAX_ATTEMPTS)
        .bind(new_ref)
        .bind(&error)
        .fetch_optional(&self.pool)
        .await?;
        Ok(match ended {
            Some((state, attempts)) if state == "failed" => {
                tracing::error!(
                    event = "cdn_invalidation_failed",
                    row = row.id,
                    event_id = row.event_id,
                    sender = %row.sender,
                    attempts,
                    error = %error
                );
                Some(State::Failed)
            }
            Some(_) => {
                tracing::info!(
                    event = "cdn_invalidation_retry",
                    row = row.id,
                    sender = %row.sender,
                    error = %error
                );
                Some(State::Pending)
            }
            None => None,
        })
    }

    /// The gauges, the failed count per labeler and each sender's health,
    /// the last two written only when they changed.
    async fn publish(&self) -> Result<(), sqlx::Error> {
        let counts: Vec<(i64, String, String, i64)> = sqlx::query_as(
            "SELECT labeler_id, sender, state, count(*) FROM cdn_invalidation
             GROUP BY labeler_id, sender, state",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut by: BTreeMap<(&str, &str), i64> = BTreeMap::new();
        let mut failed: BTreeMap<String, i64> = BTreeMap::new();
        for (labeler, sender, state, n) in &counts {
            *by.entry((sender.as_str(), state.as_str())).or_default() += n;
            if state == "failed" {
                *failed.entry(labeler.to_string()).or_default() += n;
            }
        }
        #[allow(clippy::cast_precision_loss)]
        {
            for s in Sender::ALL {
                for state in ["pending", "done", "failed"] {
                    let n = by.get(&(s.as_str(), state)).copied().unwrap_or(0);
                    metrics::gauge!(GAUGE, "sender" => s.as_str(), "state" => state).set(n as f64);
                }
            }
        }
        let failed = json!(failed);
        let health: Value = {
            let h = self.health.lock().unwrap_or_else(PoisonError::into_inner);
            Value::Object(
                h.iter()
                    .map(|(k, v)| {
                        let at = |t: Option<DateTime<Utc>>| {
                            t.map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
                        };
                        (
                            k.clone(),
                            json!({"lastSuccess": at(v.success), "lastFailure": at(v.failure)}),
                        )
                    })
                    .collect(),
            )
        };
        let unchanged = self
            .published
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|(f, h)| *f == failed && *h == health);
        if unchanged {
            return Ok(());
        }
        sqlx::query(
            "INSERT INTO service_state (key, value, updated_at) VALUES ($1, $2, clock_timestamp())
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
        )
        .bind(FAILED_KEY)
        .bind(&failed)
        .execute(&self.pool)
        .await?;
        // Each sender's entry replaced; another's (an earlier serve's) kept.
        if health.as_object().is_some_and(|m| !m.is_empty()) {
            sqlx::query(
                "INSERT INTO service_state (key, value, updated_at) VALUES ($1, $2, clock_timestamp())
                 ON CONFLICT (key) DO UPDATE SET value = service_state.value || EXCLUDED.value,
                                                 updated_at = EXCLUDED.updated_at",
            )
            .bind(SENDERS_KEY)
            .bind(&health)
            .execute(&self.pool)
            .await?;
        }
        *self
            .published
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some((failed, health));
        Ok(())
    }
}

/// A row's state after an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Due again later.
    Pending,
    /// Delivered.
    Done,
    /// Given up.
    Failed,
}

/// Delete `done` rows older than 30 days (delivery receipts, not history).
///
/// # Errors
///
/// A database error.
pub async fn sweep(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let r = sqlx::query(
        "DELETE FROM cdn_invalidation
         WHERE state = 'done' AND done_at < clock_timestamp() - $1 * interval '1 day'",
    )
    .bind(DONE_KEPT_DAYS)
    .execute(pool)
    .await?;
    Ok(r.rows_affected())
}

/// The failed rows per labeler, as the worker last counted them.
///
/// # Errors
///
/// A database error.
pub async fn failed_counts(
    conn: &mut sqlx::PgConnection,
) -> Result<BTreeMap<i64, i64>, sqlx::Error> {
    let v: Option<Value> = sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
        .bind(FAILED_KEY)
        .fetch_optional(conn)
        .await?;
    Ok(v.and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(k, n)| Some((k.parse().ok()?, n.as_i64()?)))
        .filter(|(_, n)| *n > 0)
        .collect())
}

/// Each sender's last success and failure, as the worker last wrote them:
/// `{"bunny": {"lastSuccess": …, "lastFailure": …}, …}`.
///
/// # Errors
///
/// A database error.
pub async fn sender_health(pool: &PgPool) -> Result<Value, sqlx::Error> {
    Ok(
        sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
            .bind(SENDERS_KEY)
            .fetch_optional(pool)
            .await?
            .unwrap_or_else(|| json!({})),
    )
}

/// The columns of a [`RowView`], over `cdn_invalidation i`.
pub const ROW_VIEW_COLUMNS: &str = "i.id, i.labeler_id, i.event_id, i.did, i.blob_cid, i.sender, i.state, i.attempts, \
     i.last_error, i.created_at, i.done_at";

/// One row as the Outbox screen and the commands show it.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct RowView {
    /// The row id.
    pub id: i64,
    /// The labeler whose takedown it is.
    pub labeler_id: i64,
    /// The takedown event.
    pub event_id: i64,
    /// The author's DID.
    pub did: String,
    /// The blob CID.
    pub blob_cid: String,
    /// The sender.
    pub sender: String,
    /// `pending`, `done` or `failed`.
    pub state: String,
    /// Attempts made.
    pub attempts: i32,
    /// The last error: a status and code.
    pub last_error: Option<String>,
    /// When it was written.
    pub created_at: DateTime<Utc>,
    /// When it was delivered.
    pub done_at: Option<DateTime<Utc>>,
}

/// The rows not `done` (pending first, then failed), newest first within
/// each, at most `limit`, on the labelers `labelers` (all when `None`).
///
/// # Errors
///
/// A database error.
pub async fn open_rows(
    pool: &PgPool,
    labelers: Option<&[i64]>,
    limit: i64,
) -> Result<Vec<RowView>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {ROW_VIEW_COLUMNS} FROM cdn_invalidation i
         WHERE i.state <> 'done' AND ($1::bigint[] IS NULL OR i.labeler_id = ANY($1))
         ORDER BY i.state DESC, i.id DESC LIMIT $2"
    ))
    .bind(labelers)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// A row a manual retry reads: state, sender, DID, CID and stored paths.
type RetryRow = (String, String, String, String, Option<Vec<String>>);

/// What a manual retry did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retried {
    /// Requeued (`recomputed`: its paths changed).
    Requeued {
        /// The paths were recomputed to something new.
        recomputed: bool,
    },
    /// No such row.
    NotFound,
    /// The row is not `failed`.
    NotFailed,
}

/// A failed row requeued: its paths recomputed from `cfg` (a Bunny row's
/// purge URLs, a CloudFront row's prefixed paths), a CloudFront row whose
/// paths changed given a new `CallerReference` (`now`), `attempts` reset,
/// due at once. Logs `cdn_invalidation_retry_requested`.
///
/// # Errors
///
/// A database error.
pub async fn retry(
    pool: &PgPool,
    cfg: &CdnConfig,
    id: i64,
    now: DateTime<Utc>,
) -> Result<Retried, sqlx::Error> {
    let mut tx = crate::db::begin(pool).await?;
    let row: Option<RetryRow> = sqlx::query_as(
        "SELECT state, sender, did, blob_cid, paths FROM cdn_invalidation WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((state, sender, did, cid, old)) = row else {
        return Ok(Retried::NotFound);
    };
    if state != "failed" {
        return Ok(Retried::NotFailed);
    }
    let sender = Sender::parse(&sender);
    let new_paths = match sender {
        Some(Sender::Bunny) => Some(super::bunny_urls(cfg, &did, &cid)),
        Some(Sender::Cloudfront) => Some(super::cloudfront_paths(cfg, &did, &cid)),
        _ => None,
    };
    // A sender since unconfigured, or with no templates left, keeps what it
    // had (its paths cannot be empty).
    let new_paths = new_paths.filter(|p| !p.is_empty());
    let recomputed = new_paths.is_some() && new_paths != old;
    let reference =
        (recomputed && sender == Some(Sender::Cloudfront)).then(|| super::caller_ref(&cid, now));
    sqlx::query(
        "UPDATE cdn_invalidation SET
             paths = CASE WHEN $2 THEN $3 ELSE paths END,
             caller_ref = coalesce($4, caller_ref),
             state = 'pending', attempts = 0, next_attempt_at = clock_timestamp(),
             claim_token = NULL, claimed_until = NULL
         WHERE id = $1",
    )
    .bind(id)
    .bind(recomputed)
    .bind(new_paths)
    .bind(reference)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    tracing::info!(
        event = "cdn_invalidation_retry_requested",
        row = id,
        recomputed
    );
    Ok(Retried::Requeued { recomputed })
}

/// Every failed row (of `labelers`, all when `None`) requeued as [`retry`]
/// does; the ids requeued.
///
/// # Errors
///
/// A database error.
pub async fn retry_failed(
    pool: &PgPool,
    cfg: &CdnConfig,
    labelers: Option<&[i64]>,
    now: DateTime<Utc>,
) -> Result<Vec<i64>, sqlx::Error> {
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM cdn_invalidation
         WHERE state = 'failed' AND ($1::bigint[] IS NULL OR labeler_id = ANY($1)) ORDER BY id",
    )
    .bind(labelers)
    .fetch_all(pool)
    .await?;
    let mut done = Vec::with_capacity(ids.len());
    for id in ids {
        if let Retried::Requeued { .. } = retry(pool, cfg, id, now).await? {
            done.push(id);
        }
    }
    Ok(done)
}
