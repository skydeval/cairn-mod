//! The takedown re-read pass.
//!
//! - **Due.** A flagged URI (`takedown_reread_next_at` not `-infinity`)
//!   whose `takedown_reread_next_at` has come.
//! - **Whether it still runs** ([`takedown_reread::continues`]): the record
//!   row while one was written, else the label; for a URI an account
//!   takedown captured, the account row, else the account's label. When
//!   nothing governs it any more the flag ends (`takedown_reread_ended`).
//! - **The read** runs with no lock held, within [`READ_BUDGET`], and never
//!   reads prism (prism holds nothing of a taken-down subject): a
//!   `postPrivate` is read from the author's PDS alone (the account check,
//!   `getRepoStatus` then `getLatestCommit`, then `getRecord`), a public
//!   record from `public_sources` without `"prism"`.
//!   A PDS read is an ordinary reading, not the E5 fallback: it sets no
//!   `e5_reread_due`.
//! - **The write** takes the URI's lock and applies the read as any path
//!   does ([`chain::apply_read`]: the own-takedown rule, the versions, the
//!   failing mark), then books the attempt with a conditional update on the
//!   `takedown_reread_next_at` it selected: the next read 5, 15, 60 and 240
//!   minutes after the takedown, then daily ([`takedown_reread::step_after`]),
//!   never in the past.
//!
//! A pass is bounded in time and passes over a slow account's other URIs, as
//! the snapshot worker's is.
//!
//! **One clock.** Every due comparison and every time written
//! is the database's `clock_timestamp()`; the next slot is the selected
//! (database) time plus its step.

use chrono::{DateTime, Utc};
use tokio::time::Instant;

use super::snapshot::{PASS_LIMIT, Pace, PassReport, READ_BUDGET, split};
use crate::clients::pds::RecordSource;
use crate::config::PublicSource;
use crate::db::{OrderedTx, TxError};
use crate::intake::{AuthorResolver, Intake};
use crate::model::scope::MembershipSource;
use crate::model::snapshot::chain::{self, AppviewSource, ChainInput, IndexSource};
use crate::model::snapshot::{deletion_stands, takedown_reread};
use crate::model::subject::{ReadTier, read_tier};

/// One due URI, as selected.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct FlaggedRow {
    /// The URI.
    pub uri: String,
    /// Its author.
    pub did: String,
    /// `takedown_reread_next_at` as selected.
    pub next_at: DateTime<Utc>,
    /// `takedown_reread_attempts` as selected.
    pub attempts: i32,
}

impl<M, I, R, A, D> Intake<M, I, R, A, D>
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver,
{
    /// The flagged URIs due for a re-read now, earliest first, no lock
    /// taken.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn takedown_reread_rows(&self) -> Result<Vec<FlaggedRow>, sqlx::Error> {
        sqlx::query_as(
            "SELECT uri, did, takedown_reread_next_at AS next_at,
                    takedown_reread_attempts AS attempts
             FROM subject_record_state
             WHERE takedown_reread_next_at <> '-infinity'
               AND takedown_reread_next_at <= clock_timestamp()
             ORDER BY takedown_reread_next_at, uri
             LIMIT $1",
        )
        .bind(PASS_LIMIT)
        .fetch_all(&self.pool)
        .await
    }

    /// One takedown re-read pass: each due URI read and stored on its own,
    /// or its flag ended when nothing governs it any more.
    ///
    /// # Errors
    ///
    /// A database error selecting the rows or putting one off; a URI's own
    /// failure is logged and tried again 5 minutes later.
    pub async fn takedown_reread_pass(&self) -> Result<PassReport, sqlx::Error> {
        let mut report = PassReport::default();
        let mut pace = Pace::start();
        for row in self.takedown_reread_rows().await? {
            if pace.spent() {
                break;
            }
            if pace.is_slow(&row.did) {
                self.put_off_reread(&row).await?;
                continue;
            }
            let began = Instant::now();
            let done = async {
                let runs = {
                    let mut c = self.pool.acquire().await?;
                    takedown_reread::continues(&mut c, &self.own, &row.uri, &row.did).await?
                };
                if !runs {
                    self.end_flag(&row).await?;
                    return Ok(None);
                }
                self.takedown_reread_one(&row).await.map(Some)
            };
            match done.await {
                Ok(None) => {}
                Ok(Some(booked)) => {
                    report.attempted += 1;
                    report.booked += usize::from(booked);
                }
                Err(e) => {
                    let e: TxError = e;
                    tracing::warn!(event = "takedown_reread_failed", uri = %row.uri, error = %e);
                    // Put off, or it would be first in every pass.
                    self.put_off_reread(&row).await?;
                }
            }
            pace.note(&row.did, began);
        }
        Ok(report)
    }

    /// Put a due URI off for 5 minutes, no attempt counted.
    async fn put_off_reread(&self, row: &FlaggedRow) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE subject_record_state
             SET takedown_reread_next_at = clock_timestamp() + interval '5 minutes'
             WHERE uri = $1 AND takedown_reread_next_at = $2",
        )
        .bind(&row.uri)
        .bind(row.next_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// End `row`'s flag: nothing governs its re-reads any more.
    async fn end_flag(&self, row: &FlaggedRow) -> Result<(), TxError> {
        let mut tx = OrderedTx::begin(&self.pool).await?;
        tx.lock_uri(&row.uri).await?;
        if crate::purge::marked(tx.conn(), &row.did).await? {
            tx.rollback().await?;
            return Ok(());
        }
        let ended = sqlx::query(
            "UPDATE subject_record_state
             SET takedown_reread_next_at = '-infinity', takedown_reread_attempts = 0,
                 takedown_reread_failing = NULL
             WHERE uri = $1 AND takedown_reread_next_at = $2",
        )
        .bind(&row.uri)
        .bind(row.next_at)
        .execute(tx.conn())
        .await?
        .rows_affected()
            > 0;
        tx.commit().await?;
        if ended {
            tracing::info!(event = "takedown_reread_ended", uri = %row.uri);
        }
        Ok(())
    }

    /// One re-read (module docs). Returns whether it was booked.
    async fn takedown_reread_one(&self, row: &FlaggedRow) -> Result<bool, TxError> {
        let (uri, did) = (row.uri.as_str(), row.did.as_str());
        let (collection, rkey) = split(uri);
        let tier = read_tier(uri);
        let kryphocron = tier == ReadTier::Kryphocron;
        let stands = {
            let mut c = self.pool.acquire().await?;
            deletion_stands(&mut c, uri).await?
        };
        // prism is never a source while the takedown stands: E5 is treated
        // as absent, so `"prism"` is skipped; a kryphocron post is read from
        // the author's PDS as an ordinary reading.
        let pds_only = [PublicSource::Pds];
        let sources: &[PublicSource] = if kryphocron {
            &pds_only
        } else {
            &self.config.snapshot.public_sources
        };
        let mut read = ChainInput::new(uri, did, collection, rkey, sources);
        // A kryphocron post is read as an ordinary public reading of its
        // author's PDS; an Umbrae post keeps its tier, which with E5 absent
        // reads nothing at all.
        if kryphocron {
            read.tier = ReadTier::Public;
        }
        read.e5_absent = true;
        read.deletion_stands = stands;
        read.deadline = Some(Instant::now() + READ_BUDGET);
        let resolver = &self.resolver;
        let resolve = async {
            resolver
                .resolve_author(did)
                .await
                .and_then(|d| d.pds_endpoint())
        };
        let outcome =
            chain::read_sources_resolving(&read, &*self.index, &*self.pds, &*self.appview, resolve)
                .await;

        let input = ChainInput::new(
            uri,
            did,
            collection,
            rkey,
            &self.config.snapshot.public_sources,
        );
        let mut tx = OrderedTx::begin(&self.pool).await?;
        tx.lock_uri(uri).await?;
        // Nothing is written for a DID being purged or purged.
        if crate::purge::marked(tx.conn(), did).await? {
            tx.rollback().await?;
            return Ok(false);
        }
        chain::apply_read(tx.conn(), &input, &outcome, false, &*self.own).await?;
        // What the re-read stored joins the takedown's covered blobs.
        crate::outbox::rows::join_uri(&mut tx, uri, did).await?;
        let next = row.next_at + takedown_reread::step_after(row.attempts + 1);
        let booked = sqlx::query(
            "UPDATE subject_record_state
             SET takedown_reread_attempts = takedown_reread_attempts + 1,
                 takedown_reread_next_at = greatest($3::timestamptz, clock_timestamp())
             WHERE uri = $1 AND takedown_reread_next_at = $2",
        )
        .bind(uri)
        .bind(row.next_at)
        .bind(next)
        .execute(tx.conn())
        .await?
        .rows_affected()
            == 1;
        tx.commit().await?;
        Ok(booked)
    }
}

#[cfg(test)]
mod tests;
