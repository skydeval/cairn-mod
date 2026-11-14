//! The snapshot worker's **blob check**.
//!
//! After a snapshot stores a version, its clear-field blobs have a
//! `subject_blob` row with declared facts only
//! ([`super::facts::note_version`]); each pass checks up to [`BATCH`] such
//! rows that were never fetched and never failed, and every
//! `own_takedown` row with no proof once the own-takedown rule no longer holds for it
//! (a confirmed reversal, or the restore window's end).
//!
//! The check is a **hash pass**: a whole request (no `Range`), every byte
//! hashed as it arrives, only the head and one read chunk held, nothing
//! served. It is the only path that proves `cap` or `type`: a head outside
//! the allowlist or a body past its type's cap is hashed on to the end, up
//! to [`MAX_BYTES`] in all or [`MAX_TIME`]. The pass reaching the end with a
//! matching hash proves the blob (size, SHA-256, and `type` / `cap` when
//! so); a mismatch or an early end is that source failed, and the next is
//! tried, with nothing recorded about the size. It runs one blob at a time
//! on one stream slot, shares nothing with views, and never writes the
//! view failure memory.

use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::time::Instant;

use super::facts;
use super::fetch::{Failure, Fetcher, STALL, Source};
use super::kind::MediaType;
use super::{MediaRequest, PathKind};
use crate::model::cid::BlobCid;
use crate::model::record::Declared;

/// The most a hash pass reads.
pub const MAX_BYTES: u64 = 2_000_000_000;
/// The longest a hash pass runs.
pub const MAX_TIME: Duration = Duration::from_secs(300);
/// Rows checked per pass.
pub const BATCH: i64 = 20;

/// A proved blob: its detected type, size and the kind it proves (`type`,
/// `cap`, or none).
type Proved = (Option<MediaType>, u64, Option<Failure>);

/// A row to check: did, cid, declared type and size, last failure.
type CheckRow = (String, String, Option<String>, Option<i64>, Option<String>);

impl Fetcher {
    /// One pass of the blob check. Returns the rows checked.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn blob_check_pass(&self) -> Result<usize, sqlx::Error> {
        let inner = &self.inner;
        let rows: Vec<CheckRow> = sqlx::query_as(
            "SELECT did, cid, declared_mime_type, declared_size, last_failure FROM subject_blob
                 WHERE (first_fetched_at IS NULL AND last_failed_at IS NULL)
                    OR (last_failure = 'own_takedown' AND sha256 IS NULL)
                 ORDER BY did, cid LIMIT $1",
        )
        .bind(BATCH)
        .fetch_all(&inner.pool)
        .await?;
        let mut checked = 0;
        for (did, cid, mime, size, last) in rows {
            let Ok(cid) = BlobCid::parse(&cid) else {
                continue;
            };
            let mut declared = Declared::default();
            declared.mime_types.extend(mime);
            declared.size = size;
            let req = MediaRequest {
                did,
                cid,
                declared,
                path: PathKind::Public,
                stored_value: true,
                range: None,
                session: Vec::new(),
                hard_end: None,
                arrived: Instant::now(),
            };
            let sources = inner.sources(&req).await;
            let pds = sources
                .iter()
                .find_map(|s| s.endpoint.clone())
                .map(|e| (e, chrono::Utc::now()));
            if last.as_deref() == Some("own_takedown")
                && inner.own_takedown(&req, pds.clone()).await
            {
                // Still down: checked again once the rule lifts.
                continue;
            }
            checked += 1;
            match self.hash_pass(&req, &sources).await {
                Some(Ok((ty, n, outcome))) => {
                    facts::record_proof(
                        &inner.pool,
                        &req.did,
                        &req.cid,
                        &req.declared,
                        ty,
                        n,
                        outcome,
                    )
                    .await?;
                }
                Some(Err(mut f)) => {
                    if f == Failure::Gone && inner.own_takedown(&req, pds).await {
                        f = Failure::OwnTakedown;
                    }
                    facts::record_failure(&inner.pool, &req.did, &req.cid, &req.declared, f)
                        .await?;
                }
                // No stream slot: left for the next pass.
                None => checked -= 1,
            }
        }
        Ok(checked)
    }

    /// The hash pass over `sources`, in order; `None` when no stream slot
    /// was free.
    async fn hash_pass(
        &self,
        req: &MediaRequest,
        sources: &[Source],
    ) -> Option<Result<Proved, Failure>> {
        let mut worst: Option<Failure> = None;
        for s in sources {
            let slot = self
                .inner
                .limits
                .stream(&s.host, Instant::now() + Duration::from_secs(30))
                .await?;
            let r = self.hash_one(req, s).await;
            drop(slot);
            match r {
                Ok(p) => return Some(Ok(p)),
                Err(f) => worst = worst.max(Some(f)),
            }
        }
        Some(Err(worst.unwrap_or(Failure::Unavailable)))
    }

    async fn hash_one(&self, req: &MediaRequest, s: &Source) -> Result<Proved, Failure> {
        let inner = &self.inner;
        let mut resp = inner
            .http
            .open(
                &s.url,
                reqwest::header::HeaderMap::new(),
                super::fetch::FIRST_BYTE,
            )
            .await
            .map_err(|_| Failure::Unavailable)?;
        match resp.status().as_u16() {
            200 => {}
            400 | 404 | 410 => return Err(Failure::Gone),
            _ => return Err(Failure::Unavailable),
        }
        let expect = resp
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        let deadline = Instant::now() + MAX_TIME;
        let (head, mut ended) = super::fetch::read_head(&mut resp).await?;
        let ty = super::fetch::head_type(&head);
        let mut hasher = Sha256::new();
        hasher.update(&head);
        let mut n = head.len() as u64;
        drop(head);
        while !ended {
            let until = (Instant::now() + STALL).min(deadline);
            match tokio::time::timeout_at(until, crate::clients::http::HttpClient::chunk(&mut resp))
                .await
            {
                Ok(Ok(Some(c))) => {
                    n += c.len() as u64;
                    if n > MAX_BYTES || expect.is_some_and(|e| n > e) {
                        return Err(Failure::Unavailable);
                    }
                    hasher.update(&c);
                }
                Ok(Ok(None)) => ended = true,
                _ => return Err(Failure::Unavailable),
            }
        }
        if expect.is_some_and(|e| n < e) {
            return Err(Failure::Unavailable);
        }
        let got: [u8; 32] = hasher.finalize().into();
        if &got != req.cid.digest() {
            return Err(Failure::Mismatch);
        }
        let cap = match ty {
            Some(t) if t.is_image() || req.declared.declares_image() => inner.cfg.max_image_bytes,
            Some(_) => inner.cfg.max_video_bytes,
            None => return Ok((None, n, Some(Failure::Type))),
        };
        Ok((ty, n, (n > cap).then_some(Failure::Cap)))
    }
}
