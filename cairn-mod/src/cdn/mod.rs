//! CDN and video invalidation after a record takedown, delivered durably.
//!
//! **The trigger.** A committed `modEventTakedown` of a record, through
//! any path that writes one (`emitEvent`, a divert's follow-up, the UI).
//! Not account takedowns, suspensions, reversals or anything else; the
//! caller's `targetServices` does not narrow it; an imported event never
//! triggers it.
//!
//! **Which blobs.** The takedown's blob set: every blob of every stored
//! version of the record, whatever the author's PDS. A takedown whose set
//! is empty writes nothing.
//!
//! **Rows, in the takedown's transaction** ([`write_rows`]). For each blob
//! and each configured sender (`bunny`, `cloudfront`, `video`), one
//! `cdn_invalidation` row, after the event row. Each image row stores the
//! exact request items it will send ([`bunny_urls`], [`cloudfront_paths`]),
//! and a CloudFront row its `CallerReference` ([`caller_ref`]), so a retry
//! sends the batch that reference was first used with. Only a manual retry
//! ([`worker::retry`]) recomputes them from the current configuration.
//!
//! **Paths.** Templates are kept verbatim and substituted as Ozone does
//! ([`substitute`]): the first `%s` is the author's DID, the next the CID.
//! A Bunny URL is the endpoint followed by the path, purged through
//! `https://api.bunny.net/purge?async=true&url=…`. A CloudFront path is the
//! endpoint's URL path followed by the path, with one `/` where both bring
//! one (Ozone's join would give `//img/…`, which purges nothing).
//!
//! **Delivery** ([`worker`]): claimed, sent, and marked `done`, retried
//! with backoff, or `failed`. A failure never touches the takedown, its
//! labels or its outbox rows.

pub mod secrets;
pub mod sigv4;
pub mod worker;

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use sqlx::PgConnection;

use crate::config::CdnConfig;

/// Bunny's API origin (fixed).
pub const BUNNY_API: &str = "https://api.bunny.net";
/// Bunny's purge path.
pub const BUNNY_PURGE: &str = "/purge";
/// CloudFront's API origin (fixed, global).
pub const CLOUDFRONT_API: &str = "https://cloudfront.amazonaws.com";
/// The CloudFront API version.
pub const CLOUDFRONT_VERSION: &str = "2020-05-31";

/// One sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Sender {
    /// Bunny's purge API.
    Bunny,
    /// CloudFront's `CreateInvalidation`.
    Cloudfront,
    /// A video invalidation service.
    Video,
}

impl Sender {
    /// Every sender, in the column's order.
    pub const ALL: [Self; 3] = [Self::Bunny, Self::Cloudfront, Self::Video];

    /// The `sender` column value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bunny => "bunny",
            Self::Cloudfront => "cloudfront",
            Self::Video => "video",
        }
    }

    /// Parse the column value.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|x| x.as_str() == s)
    }

    /// The name shown to the team.
    pub fn label(self) -> &'static str {
        match self {
            Self::Bunny => "Bunny",
            Self::Cloudfront => "CloudFront",
            Self::Video => "Video",
        }
    }

    /// Whether `cfg` turns this sender on.
    pub fn on(self, cfg: &CdnConfig) -> bool {
        match self {
            Self::Bunny => cfg.bunny.is_some(),
            Self::Cloudfront => cfg.cloudfront.is_some(),
            Self::Video => cfg.video.is_some(),
        }
    }
}

/// The senders `cfg` turns on.
pub fn senders(cfg: &CdnConfig) -> Vec<Sender> {
    Sender::ALL.into_iter().filter(|s| s.on(cfg)).collect()
}

/// Ozone's substitution, `template.replace('%s', did).replace('%s', cid)`:
/// JavaScript's string `replace` swaps the first occurrence only, so the
/// first `%s` is the DID, the next (in what the first left) the CID, and
/// any further `%s` stays.
pub fn substitute(template: &str, did: &str, cid: &str) -> String {
    template.replacen("%s", did, 1).replacen("%s", cid, 1)
}

/// The templates with no `%s`, which purge one fixed path on every
/// takedown (logged `cdn_path_without_placeholder` at start; still used).
pub fn templates_without_placeholder(cfg: &CdnConfig) -> Vec<&str> {
    cfg.paths
        .iter()
        .filter(|p| !p.contains("%s"))
        .map(String::as_str)
        .collect()
}

/// WHATWG `application/x-www-form-urlencoded` pairs, as `URLSearchParams`
/// serializes them.
fn form(pairs: &[(&str, &str)]) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        s.append_pair(k, v);
    }
    s.finish()
}

/// A Bunny purge URL for one CDN URL: `async` set before `url`, as Ozone
/// builds it.
pub fn bunny_purge_url(cdn_url: &str) -> String {
    format!(
        "{BUNNY_API}{BUNNY_PURGE}?{}",
        form(&[("async", "true"), ("url", cdn_url)])
    )
}

/// A Bunny row's purge URLs for `(did, cid)`: per template, the endpoint
/// followed by the substituted path (Ozone's `urlPrefix + path`).
pub fn bunny_urls(cfg: &CdnConfig, did: &str, cid: &str) -> Vec<String> {
    let prefix = cfg.image_uri_endpoint.as_deref().unwrap_or_default();
    cfg.paths
        .iter()
        .map(|t| bunny_purge_url(&format!("{prefix}{}", substitute(t, did, cid))))
        .collect()
}

/// CloudFront's path prefix: the endpoint's URL path, `''` without an
/// endpoint (as Ozone computes `pathPrefix`).
pub fn cloudfront_prefix(cfg: &CdnConfig) -> String {
    cfg.image_uri_endpoint
        .as_deref()
        .and_then(|e| url::Url::parse(e).ok())
        .map(|u| u.path().to_owned())
        .unwrap_or_default()
}

/// `prefix` joined to `path`: one `/` where the prefix ends with one and
/// the path starts with one; Ozone's plain concatenation otherwise.
pub fn join_prefix(prefix: &str, path: &str) -> String {
    match (prefix.strip_suffix('/'), path.starts_with('/')) {
        (Some(p), true) => format!("{p}{path}"),
        _ => format!("{prefix}{path}"),
    }
}

/// A CloudFront row's paths for `(did, cid)`.
pub fn cloudfront_paths(cfg: &CdnConfig, did: &str, cid: &str) -> Vec<String> {
    let prefix = cloudfront_prefix(cfg);
    cfg.paths
        .iter()
        .map(|t| join_prefix(&prefix, &substitute(t, did, cid)))
        .collect()
}

/// A CloudFront `CallerReference`: `cf-invalidator-<cid>-<ms>`, the time
/// in milliseconds since the epoch.
pub fn caller_ref(cid: &str, at: DateTime<Utc>) -> String {
    format!("cf-invalidator-{cid}-{}", at.timestamp_millis())
}

/// A row's request items for `sender`: `(paths, caller_ref)` (video has
/// neither).
pub fn request_items(
    cfg: &CdnConfig,
    sender: Sender,
    did: &str,
    cid: &str,
    at: DateTime<Utc>,
) -> (Option<Vec<String>>, Option<String>) {
    match sender {
        Sender::Bunny => (Some(bunny_urls(cfg, did, cid)), None),
        Sender::Cloudfront => (
            Some(cloudfront_paths(cfg, did, cid)),
            Some(caller_ref(cid, at)),
        ),
        Sender::Video => (None, None),
    }
}

/// Write a record takedown's rows: for each CID of its blob set `cids` and
/// each sender `cfg` turns on, one pending row due at `now` (the database
/// clock), in the takedown's transaction after its event row. A row already
/// there (the same event, CID and sender) is kept. Returns how many rows
/// were written.
///
/// # Errors
///
/// A database error.
pub async fn write_rows(
    conn: &mut PgConnection,
    cfg: &CdnConfig,
    labeler_id: i64,
    event_id: i64,
    did: &str,
    cids: &BTreeSet<String>,
    now: DateTime<Utc>,
) -> Result<usize, sqlx::Error> {
    let on = senders(cfg);
    let mut written = 0;
    if on.is_empty() {
        return Ok(0);
    }
    for cid in cids {
        for sender in &on {
            let (paths, reference) = request_items(cfg, *sender, did, cid, now);
            let done = sqlx::query(
                "INSERT INTO cdn_invalidation
                     (labeler_id, event_id, did, blob_cid, sender, paths, caller_ref,
                      next_attempt_at, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)
                 ON CONFLICT (event_id, blob_cid, sender) DO NOTHING",
            )
            .bind(labeler_id)
            .bind(event_id)
            .bind(did)
            .bind(cid)
            .bind(sender.as_str())
            .bind(paths)
            .bind(reference)
            .bind(now)
            .execute(&mut *conn)
            .await?;
            written += usize::try_from(done.rows_affected()).unwrap_or(0);
        }
    }
    Ok(written)
}

/// The rows of one event, for the subject screen and the retry command
/// (`id`, sender, CID, state, attempts, last error).
///
/// # Errors
///
/// A database error.
pub async fn rows_of_event(
    conn: &mut PgConnection,
    event_id: i64,
) -> Result<Vec<worker::RowView>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {} FROM cdn_invalidation i WHERE i.event_id = $1 ORDER BY i.blob_cid, i.sender",
        worker::ROW_VIEW_COLUMNS
    ))
    .bind(event_id)
    .fetch_all(conn)
    .await
}

#[cfg(test)]
mod tests;
