//! Report queues.
//!
//! [`QueueAccess`] is strict access, ported from `ozone/queue/access.ts`: a
//! queue with `strictAccess` is **hidden** from a caller who is not an admin
//! and holds no active membership of it (a `moderator_assignment` with only
//! its `queue_id`, started, and permanent or ending later). "Now" is one
//! read of the database clock per request. Strict access is a listing
//! filter, not a read gate: it never decides who can reveal.

use sqlx::PgPool;

use crate::auth::roles::{Grants, Permission};
use crate::error::XrpcError;

/// The queues hidden from one caller, for one request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueueAccess {
    hidden: Vec<i32>,
}

impl QueueAccess {
    /// The access of `did` with `role`: a holder of `reports.admin` (an
    /// admin) sees every queue; anyone else has every strict queue they are
    /// not an active member of hidden (deleted ones included, as in Ozone).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn for_caller(
        pool: &PgPool,
        did: &str,
        role: impl Into<Grants>,
    ) -> Result<Self, sqlx::Error> {
        let role: Grants = role.into();
        if role.has(Permission::ReportsAdmin) {
            return Ok(Self::default());
        }
        let hidden: Vec<i32> = sqlx::query_scalar(
            "WITH now AS (SELECT clock_timestamp() AS t)
             SELECT q.id FROM report_queue q, now
             WHERE q.strict_access
               AND NOT EXISTS (
                   SELECT 1 FROM moderator_assignment m
                   WHERE m.queue_id = q.id AND m.report_id IS NULL AND m.did = $1
                     AND m.start_at <= now.t AND (m.end_at IS NULL OR m.end_at > now.t))
             ORDER BY q.id",
        )
        .bind(did)
        .fetch_all(pool)
        .await?;
        Ok(Self { hidden })
    }

    /// The hidden queue ids, ascending.
    pub fn hidden(&self) -> &[i32] {
        &self.hidden
    }

    /// Whether the caller may see queue `id` (`-1` always).
    pub fn can_access(&self, id: i32) -> bool {
        !self.hidden.contains(&id)
    }

    /// `assertQueue`.
    ///
    /// # Errors
    ///
    /// `400 QueueNotFound` for a hidden queue.
    pub fn assert_queue(&self, id: i32) -> Result<(), XrpcError> {
        if self.can_access(id) {
            Ok(())
        } else {
            Err(queue_not_found())
        }
    }
}

/// `400 QueueNotFound`.
pub fn queue_not_found() -> XrpcError {
    XrpcError::bad_request("QueueNotFound", "Queue not found")
}
