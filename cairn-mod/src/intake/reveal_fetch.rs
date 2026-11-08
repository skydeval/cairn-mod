//! The reveal-time fetch's reads and writes ( "Which snapshot a
//! reveal reads", L27, L52, L58).
//!
//! - [`Intake::reveal_read`] reads R's versions from the private-post
//!   sources exactly as the snapshot worker does
//!   ([`Intake::ordinary_read`]): the version E5 holds, the author's PDS
//!   only when E5 has no record or as the flagged fallback once it is open,
//!   through "Reading the author's PDS" (the account check first, L67). It
//!   is not a capture read. It runs with no lock held and records its
//!   E5 answer on the instance clock.
//! - [`Intake::apply_reveal_fetch`] stores that read under R's lock, in the
//!   reveal's own transaction, as any read is applied
//!   ([`chain::apply_read`]: versions, live state, the URI's E5 failure
//!   clock, the re-evaluation of R's `report_snapshot` rows), each version
//!   labelled `source = 'reveal_fetch'` with its provenance (`index` or
//!   `author_pds`). Versions are stored as the author published them; this
//!   path never decodes.

use sqlx::PgConnection;

use super::{AuthorResolver, Intake};
use crate::clients::pds::RecordSource;
use crate::model::scope::MembershipSource;
use crate::model::snapshot::chain::{
    self, Applied, AppviewSource, ChainInput, IndexSource, ReadOutcome,
};
use crate::model::subject::POST_PRIVATE;
use crate::workers::snapshot::split;

impl<M, I, R, A, D> Intake<M, I, R, A, D>
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver,
{
    /// The reveal-time fetch's read of the `postPrivate` `uri` by `did`
    /// (module docs), with the interactive E5 client.
    ///
    /// # Errors
    ///
    /// A database error (the clocks, the deletion check).
    pub async fn reveal_read(&self, uri: &str, did: &str) -> Result<ReadOutcome, sqlx::Error> {
        self.ordinary_read(uri, did, &self.index).await
    }

    /// Apply a reveal-time fetch's `outcome` for `uri` in the caller's
    /// transaction, which holds the URI's lock (module docs).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn apply_reveal_fetch(
        &self,
        conn: &mut PgConnection,
        uri: &str,
        did: &str,
        outcome: &ReadOutcome,
    ) -> Result<Applied, sqlx::Error> {
        let (collection, rkey) = split(uri);
        let input = ChainInput {
            reveal_fetch: true,
            ..ChainInput::new(
                uri,
                did,
                collection,
                rkey,
                collection == POST_PRIVATE,
                &self.config.snapshot.public_sources,
            )
        };
        chain::apply_read(conn, &input, outcome, false, &*self.own).await
    }
}
