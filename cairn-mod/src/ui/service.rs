//! The service-layer calls the UI makes that need cairn's source clients
//!. The
//! intake is generic over its clients; [`UiService`] erases them so
//! [`super::UiState`] stays one type, and a test can stand in its own.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;
use tokio::time::Instant;

use crate::clients::pds::RecordSource;
use crate::error::XrpcError;
use crate::intake::{AuthorResolver, Intake};
use crate::model::scope::MembershipSource;
use crate::model::snapshot::chain::{AppviewSource, IndexSource};
use crate::model::snapshot::e5::RequestBudget;
use crate::model::subject::Subject;

/// The subject screen refreshes a subject from its sources at most this
/// often.
pub const REFRESH_EVERY: Duration = Duration::from_secs(300);

/// What the UI asks of the service layer.
pub trait UiService: Send + Sync + 'static {
    /// A completed read of `subject`'s sources, applied as on any path
    /// ([`Intake::refresh`]); whether it completed.
    fn refresh<'a>(&'a self, subject: &'a Subject) -> BoxFuture<'a, Result<bool, XrpcError>>;
}

impl<M, I, R, A, D> UiService for Intake<M, I, R, A, D>
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + 'static,
{
    fn refresh<'a>(&'a self, subject: &'a Subject) -> BoxFuture<'a, Result<bool, XrpcError>> {
        Box::pin(
            async move { Intake::refresh(self, subject, RequestBudget::start().deadline()).await },
        )
    }
}

/// The once-per-5-minutes gate of the subject screen's refresh, per
/// subject, on the process's monotonic clock (an in-memory pace, never
/// stored or compared with a stored time).
#[derive(Debug, Default)]
pub struct RefreshGate {
    last: Mutex<HashMap<String, Instant>>,
}

impl RefreshGate {
    /// Whether `key` may be refreshed now; when it may, the time is taken.
    pub fn take(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        last.retain(|_, t| now.duration_since(*t) < REFRESH_EVERY);
        if last.contains_key(key) {
            return false;
        }
        last.insert(key.to_owned(), now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_subject_refreshes_at_most_once_per_five_minutes() {
        let g = RefreshGate::default();
        assert!(g.take("at://did:plc:a/c/k"));
        assert!(!g.take("at://did:plc:a/c/k"), "again at once");
        assert!(g.take("did:plc:a"), "another subject is its own");
        tokio::time::advance(REFRESH_EVERY - Duration::from_secs(1)).await;
        assert!(!g.take("at://did:plc:a/c/k"));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(g.take("at://did:plc:a/c/k"), "five minutes later");
    }
}
