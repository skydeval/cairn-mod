//! Failure memory and the running-response registry ( "Failure
//! memory", "Concurrency"; L46).
//!
//! In memory only, keyed by `(did, cid)` and source: it holds no bytes, is
//! never written out or logged, and holds a decode-only CID only in memory,
//! like the token map.
//!
//! - A source that failed for a blob is skipped for [`FAILED_FOR`]; only
//!   source failures are remembered, never a refusal for want of a slot or a
//!   grant, or past the 120 s wait.
//! - A **proved mismatch** (a body that reached its end and did not hash to
//!   the CID, however found) is skipped for [`PROVED_FOR`], or
//!   [`PROVED_FOR_PUBLIC`] when the proving request was on the public path,
//!   for every moderator's requests, partial ranges included; and every
//!   partial response for the same key still running is aborted at once.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::task::AbortHandle;
use tokio::time::Instant;

use super::fetch::Failure;
use crate::model::cid::BlobCid;

/// How long an ordinary source failure is remembered.
pub const FAILED_FOR: Duration = Duration::from_secs(60);
/// How long a proved mismatch is remembered.
pub const PROVED_FOR: Duration = Duration::from_secs(3600);
/// The same, when the proof was made on the public path.
pub const PROVED_FOR_PUBLIC: Duration = Duration::from_secs(600);

/// `(did, cid, source index)`.
pub type Key = (String, BlobCid, usize);

#[derive(Default)]
struct State {
    failed: HashMap<Key, (Instant, Failure)>,
    partials: HashMap<Key, Vec<(u64, AbortHandle)>>,
    next: u64,
}

/// The registry.
#[derive(Default)]
pub struct Memory {
    state: Mutex<State>,
}

impl std::fmt::Debug for Memory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Memory").finish_non_exhaustive()
    }
}

impl Memory {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The remembered failure of `key`, if still in force.
    pub fn failed(&self, key: &Key) -> Option<Failure> {
        let mut s = self.lock();
        match s.failed.get(key) {
            Some((until, f)) if *until > Instant::now() => Some(*f),
            Some(_) => {
                s.failed.remove(key);
                None
            }
            None => None,
        }
    }

    /// Remember a source failure of `key`. A proved mismatch is kept longer
    /// and aborts the key's running partial responses.
    pub fn remember(&self, key: &Key, f: Failure, public: bool) {
        let now = Instant::now();
        let mut s = self.lock();
        s.failed.retain(|_, (until, _)| *until > now);
        let for_ = match f {
            Failure::Mismatch if public => PROVED_FOR_PUBLIC,
            Failure::Mismatch => PROVED_FOR,
            _ => FAILED_FOR,
        };
        // A shorter memory never replaces a longer one in force.
        let until = now + for_;
        let e = s.failed.entry(key.clone()).or_insert((until, f));
        if until >= e.0 {
            *e = (until, f);
        }
        if f == Failure::Mismatch
            && let Some(running) = s.partials.remove(key)
        {
            for (_, h) in running {
                h.abort();
            }
        }
    }

    /// An id for a partial response about to start.
    pub fn reserve(&self) -> u64 {
        let mut s = self.lock();
        s.next += 1;
        s.next
    }

    /// Register the running partial response `id` (unless it already
    /// ended); [`Self::partial_ended`] removes it.
    pub fn partial(&self, key: &Key, id: u64, handle: AbortHandle) {
        if handle.is_finished() {
            return;
        }
        self.lock()
            .partials
            .entry(key.clone())
            .or_default()
            .push((id, handle));
    }

    /// The partial `id` of `key` ended.
    pub fn partial_ended(&self, key: &Key, id: u64) {
        let mut s = self.lock();
        if let Some(v) = s.partials.get_mut(key) {
            v.retain(|(i, _)| *i != id);
            if v.is_empty() {
                s.partials.remove(key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto_blue::lex_data::Cid;

    fn key(n: usize) -> Key {
        (
            "did:plc:a".into(),
            BlobCid::from_cid(&Cid::for_raw(b"x")).unwrap(),
            n,
        )
    }

    #[tokio::test(start_paused = true)]
    async fn failures_last_60_s_and_proofs_an_hour_or_ten_minutes() {
        let m = Memory::default();
        m.remember(&key(0), Failure::Unavailable, false);
        m.remember(&key(1), Failure::Mismatch, false);
        m.remember(&key(2), Failure::Mismatch, true);
        assert_eq!(m.failed(&key(0)), Some(Failure::Unavailable));
        tokio::time::advance(Duration::from_secs(61)).await;
        assert_eq!(m.failed(&key(0)), None);
        tokio::time::advance(Duration::from_secs(9 * 60 - 61)).await;
        assert_eq!(m.failed(&key(2)), Some(Failure::Mismatch), "9 minutes");
        tokio::time::advance(Duration::from_secs(2 * 60)).await;
        assert_eq!(m.failed(&key(2)), None, "11 minutes");
        tokio::time::advance(Duration::from_secs(48 * 60)).await;
        assert_eq!(m.failed(&key(1)), Some(Failure::Mismatch), "59 minutes");
        tokio::time::advance(Duration::from_secs(2 * 60)).await;
        assert_eq!(m.failed(&key(1)), None, "61 minutes");
    }

    #[tokio::test(start_paused = true)]
    async fn a_stall_does_not_shorten_a_proof() {
        let m = Memory::default();
        m.remember(&key(0), Failure::Mismatch, false);
        m.remember(&key(0), Failure::Unavailable, false);
        tokio::time::advance(Duration::from_secs(120)).await;
        assert_eq!(m.failed(&key(0)), Some(Failure::Mismatch));
    }

    #[tokio::test]
    async fn a_proof_aborts_running_partials_of_its_key_only() {
        let m = Memory::default();
        let a = tokio::spawn(std::future::pending::<()>());
        let b = tokio::spawn(std::future::pending::<()>());
        m.partial(&key(0), m.reserve(), a.abort_handle());
        m.partial(&key(1), m.reserve(), b.abort_handle());
        m.remember(&key(0), Failure::Mismatch, false);
        assert!(a.await.unwrap_err().is_cancelled());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!b.is_finished());
        b.abort();
    }
}
