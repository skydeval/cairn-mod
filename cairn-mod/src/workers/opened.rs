//! The posts above a reported kryphocron or Umbrae post
//! ([`crate::model::opened`]).
//!
//! A report writes a row for its own post only; this worker adds every row
//! above it, for new reports, for a version that arrives late by any path,
//! for evidence and after a restart. For each waiting row that is due:
//!
//! 1. **Claim.** A statement of its own moves the row ahead, so no lock is
//!    held through a read. A purged author's row is done.
//! 2. **Read**, when the row has no version chosen and the one it names is
//!    not held: once, on the background E5 class, in the ordinary source
//!    order. While cairn holds no version at all it is tried again after 1, 5
//!    and 30 minutes, then every 6 hours, for 30 days.
//! 3. **Choose** the version to climb from, once.
//! 4. **Climb.** The post it replies to, when it may open, gets its own row,
//!    and this one is done. Where the climb ends at a public post, that post
//!    and a public one above it are read if cairn does not hold them.
//!
//! **A pass** takes one row per reporter before a second for anyone, makes
//! at most [`MAX_READS`] reads, and goes on through rows that need none until
//! the pass's time is spent. It first opens the posts of the reports filed
//! before the table existed, a batch at a time.

use std::time::Duration;

use tokio::time::Instant;

use super::snapshot::{PASS_LIMIT, Pace};
use crate::clients::pds::RecordSource;
use crate::db::TxError;
use crate::intake::{AuthorResolver, Intake};
use crate::model::opened::{self, Claimed, Next};
use crate::model::scope::MembershipSource;
use crate::model::snapshot::chain::{AppviewSource, IndexSource};
use crate::model::subject::Subject;

/// How often a pass runs.
pub const EVERY: Duration = Duration::from_secs(5);
/// The most reads one pass makes.
pub const MAX_READS: usize = 10;
/// How long a row waits when its pass has no read left for it.
const NO_READ_LEFT: Duration = Duration::from_secs(5);
/// How long a row of an account found slow waits.
const SLOW_WAIT: Duration = Duration::from_secs(5 * 60);

/// What one pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpenedReport {
    /// Older reports' posts taken up.
    pub older: usize,
    /// Reads made.
    pub reads: usize,
    /// Posts opened above others.
    pub opened: usize,
}

impl<M, I, R, A, D> Intake<M, I, R, A, D>
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver,
{
    /// One pass (module docs) with `index`, the background E5 class.
    ///
    /// # Errors
    ///
    /// A database error choosing the rows; a row's own failure is logged and
    /// tried again when its claim runs out.
    pub async fn opened_pass(&self, index: &I) -> Result<OpenedReport, sqlx::Error> {
        let mut done = OpenedReport::default();
        match opened::backfill(&self.pool).await {
            Ok(n) => done.older = n,
            // The newer reports' threads do not wait for the older ones.
            Err(e) => {
                tracing::warn!(event = "opened_backfill_failed", error = %crate::error::Error::from(e));
            }
        }
        let mut pace = Pace::start();
        loop {
            let due = opened::due(&self.pool, done.reads < MAX_READS, PASS_LIMIT).await?;
            let mut claimed = false;
            for d in &due {
                if pace.spent() {
                    return Ok(done);
                }
                if d.needs_read && done.reads >= MAX_READS {
                    continue;
                }
                let Some(row) = opened::claim(&self.pool, d).await? else {
                    continue;
                };
                claimed = true;
                if let Err(e) = self
                    .climb(index, &row, d.needs_read, &mut pace, &mut done)
                    .await
                {
                    // The author's DID only: an Umbrae URI is never logged.
                    tracing::warn!(event = "opened_climb_failed", did = row.did(), error = %e);
                }
            }
            if !claimed {
                return Ok(done);
            }
        }
    }

    /// Steps 1 to 4 for one claimed row.
    async fn climb(
        &self,
        index: &I,
        row: &Claimed,
        needs_read: bool,
        pace: &mut Pace,
        done: &mut OpenedReport,
    ) -> Result<(), TxError> {
        if crate::purge::marked(&self.pool, row.did()).await? {
            opened::finish(&self.pool, row, &Next::End).await?;
            return Ok(());
        }
        if needs_read {
            if pace.is_slow(row.did()) {
                opened::put_off(&self.pool, row, SLOW_WAIT).await?;
                return Ok(());
            }
            opened::note_read(&self.pool, row).await?;
            self.background_read(index, &row.uri, row.did(), pace, done)
                .await?;
        }
        let Some(cid) = opened::pin(&self.pool, row).await? else {
            opened::retry_later(&self.pool, row).await?;
            return Ok(());
        };
        let next = opened::above(&self.pool, row, &cid).await?;
        if let Next::Public(first) = &next
            && let Some(wait) = self.public_posts(index, first, pace, done).await?
        {
            opened::put_off(&self.pool, row, wait).await?;
            return Ok(());
        }
        done.opened += usize::from(opened::finish(&self.pool, row, &next).await?);
        Ok(())
    }

    /// The public post `first` and the public post above it, each read when
    /// cairn does not hold it. Stops at a post it cannot read and at any
    /// kryphocron or Umbrae post, unread. Returns how long to wait when one of
    /// them is not to be read now: the pass has no read left, or its account
    /// was found slow.
    async fn public_posts(
        &self,
        index: &I,
        first: &str,
        pace: &mut Pace,
        done: &mut OpenedReport,
    ) -> Result<Option<Duration>, TxError> {
        let mut next = Some(first.to_owned());
        for _ in 0..opened::PUBLIC_ABOVE {
            let Some(uri) = next else { break };
            let Ok(subject) = Subject::record(&uri) else {
                break;
            };
            if !opened::held(&self.pool, &uri).await? {
                if crate::purge::marked(&self.pool, subject.did()).await? {
                    break;
                }
                if pace.is_slow(subject.did()) {
                    return Ok(Some(SLOW_WAIT));
                }
                if done.reads >= MAX_READS {
                    return Ok(Some(NO_READ_LEFT));
                }
                self.background_read(index, &uri, subject.did(), pace, done)
                    .await?;
            }
            let mut c = self.pool.acquire().await?;
            next = opened::stored_public_parent(&mut c, &uri).await?;
        }
        Ok(None)
    }

    async fn background_read(
        &self,
        index: &I,
        uri: &str,
        did: &str,
        pace: &mut Pace,
        done: &mut OpenedReport,
    ) -> Result<(), TxError> {
        let began = Instant::now();
        done.reads += 1;
        let read = async {
            let outcome = self.ordinary_read(uri, did, index).await?;
            self.store_read(uri, did, &outcome, None).await
        }
        .await;
        pace.note(did, began);
        read.map(|_| ())
    }
}

#[cfg(test)]
mod tests;
