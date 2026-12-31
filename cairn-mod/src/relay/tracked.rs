//! The tracked set: the record URIs and
//! DIDs the relay consumer keeps frames for, in memory.
//!
//! - **Tracked URIs:** every record URI with a `moderation_event` or a
//!   `report_snapshot` row, except a kryphocron post cairn does not read by itself
//!   ([`crate::model::opened::followed_sql`]). **Tracked DIDs:** every DID with a
//!   `moderation_event` on its account or any of its records.
//! - **Refresh:** [`TrackedSet::refresh`] reloads both from the database;
//!   [`TrackedSet::committed`] adds a subject at once when an event
//!   transaction commits (the event paths call it after their commit).
//! - **Pre-add:** before a report intake read or a capture read,
//!   [`TrackedSet::pre_add`] marks the URI and DID as pending, so a commit
//!   that lands between that read and the event's commit is kept. A frame
//!   that matches only pending entries is held in memory
//!   (untracked-until-commit). When the event commits ([`PreAdd::committed`])
//!   the entries become tracked and the held frames go back to their relay's
//!   consumer to be applied; when it fails (the guard is dropped) the entries
//!   go and the held frames no other entry matches are discarded.
//! - A relay's stored cursor never passes the lowest `seq` it still holds
//!   ([`TrackedSet::lowest_held`]). A released frame counts as held until
//!   the consumer says it is applied ([`TrackedSet::applied`]), so one
//!   released just before the connection or the process ends is read again.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use sqlx::PgPool;
use tokio::sync::mpsc;

use super::frame::Frame;

/// How a subject stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Tracked: frames are applied.
    Tracked,
    /// Pre-added for an event not yet committed: frames are held.
    Pending,
    /// Neither: frames are dropped.
    Untracked,
}

#[derive(Debug)]
struct Held {
    relay: String,
    seq: i64,
    frame: Arc<Frame>,
}

#[derive(Debug, Default)]
struct Inner {
    uris: HashSet<String>,
    dids: HashSet<String>,
    pending: HashMap<u64, (Option<String>, String)>,
    next: u64,
    held: Vec<Held>,
    /// Frames released to their relay's consumer and not yet applied: the
    /// relay and the `seq`.
    released: Vec<(String, i64)>,
    replay: HashMap<String, mpsc::UnboundedSender<Arc<Frame>>>,
}

impl Inner {
    fn pending_uri(&self, uri: &str) -> bool {
        self.pending
            .values()
            .any(|(u, _)| u.as_deref() == Some(uri))
    }

    fn pending_did(&self, did: &str) -> bool {
        self.pending.values().any(|(_, d)| d == did)
    }

    /// Whether a held frame still has a pending subject.
    fn still_pending(&self, frame: &Frame) -> bool {
        let Some(did) = frame.did() else {
            return false;
        };
        if self.pending_did(did) {
            return true;
        }
        match frame {
            Frame::Commit(c) => c.ops.iter().any(|o| self.pending_uri(&o.uri(did))),
            _ => false,
        }
    }
}

/// Whether a record URI can be tracked: its authority is within the
/// subject-DID bound ([`crate::model::subject::did_in_subject_bound`]), so
/// the relay's record-level rows, keyed by the URI, fit. A URI of an
/// imported account on a longer DID is never tracked; the DID still is.
pub fn trackable_uri(uri: &str) -> bool {
    uri.strip_prefix("at://")
        .and_then(|rest| rest.split('/').next())
        .is_some_and(crate::model::subject::did_in_subject_bound)
}

/// The tracked set, shared by every relay consumer and the event paths.
#[derive(Debug, Default)]
pub struct TrackedSet {
    inner: Mutex<Inner>,
}

/// A pre-added subject. Drop it to discard the entry (the event failed), or
/// call [`PreAdd::committed`].
#[derive(Debug)]
pub struct PreAdd {
    set: Arc<TrackedSet>,
    id: u64,
    done: bool,
}

impl PreAdd {
    /// The event committed: the subject is tracked, and frames held for it
    /// are applied.
    pub fn committed(mut self) {
        let mut inner = self.set.lock();
        if let Some((uri, did)) = inner.pending.remove(&self.id) {
            if let Some(u) = uri {
                inner.uris.insert(u);
            }
            inner.dids.insert(did);
        }
        TrackedSet::release(&mut inner);
        drop(inner);
        self.done = true;
    }
}

impl Drop for PreAdd {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let mut inner = self.set.lock();
        inner.pending.remove(&self.id);
        TrackedSet::release(&mut inner);
    }
}

impl TrackedSet {
    /// An empty set.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Load the tracked URIs and DIDs from the database (adding to the set).
    /// Pending entries are kept.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn refresh(&self, pool: &PgPool) -> Result<(), sqlx::Error> {
        let uris: Vec<String> = sqlx::query_scalar(&format!(
            "SELECT e.subject_uri FROM moderation_event e
             WHERE e.subject_uri IS NOT NULL AND {}
             UNION SELECT uri FROM report_snapshot",
            crate::model::opened::followed_sql("e")
        ))
        .fetch_all(pool)
        .await?;
        let dids: Vec<String> =
            sqlx::query_scalar("SELECT DISTINCT subject_did FROM moderation_event")
                .fetch_all(pool)
                .await?;
        // Events are never deleted, so a subject once tracked stays tracked:
        // the refresh only adds (and cannot undo a `committed` that raced
        // its read).
        let mut inner = self.lock();
        inner
            .uris
            .extend(uris.into_iter().filter(|u| trackable_uri(u)));
        inner.dids.extend(dids);
        Self::release(&mut inner);
        Ok(())
    }

    /// An event on `uri` (a record subject) or the account `did` committed.
    pub fn committed(&self, uri: Option<&str>, did: &str) {
        let mut inner = self.lock();
        if let Some(u) = uri.filter(|u| trackable_uri(u)) {
            inner.uris.insert(u.to_owned());
        }
        inner.dids.insert(did.to_owned());
        Self::release(&mut inner);
    }

    /// Pre-add `uri` (if a record) and `did` before a read.
    pub fn pre_add(self: &Arc<Self>, uri: Option<&str>, did: &str) -> PreAdd {
        let mut inner = self.lock();
        let id = inner.next;
        inner.next += 1;
        inner
            .pending
            .insert(id, (uri.map(str::to_owned), did.to_owned()));
        PreAdd {
            set: self.clone(),
            id,
            done: false,
        }
    }

    /// How `uri` stands.
    pub fn uri_class(&self, uri: &str) -> Class {
        if !trackable_uri(uri) {
            return Class::Untracked;
        }
        let inner = self.lock();
        if inner.uris.contains(uri) {
            Class::Tracked
        } else if inner.pending_uri(uri) {
            Class::Pending
        } else {
            Class::Untracked
        }
    }

    /// How `did` stands. A DID outside the subject-DID bound is still
    /// tracked: its account-level rows are keyed by the DID alone.
    pub fn did_class(&self, did: &str) -> Class {
        let inner = self.lock();
        if inner.dids.contains(did) {
            Class::Tracked
        } else if inner.pending_did(did) {
            Class::Pending
        } else {
            Class::Untracked
        }
    }

    /// Hold `frame` from `relay` until its pending subjects commit or fail.
    pub fn hold(&self, relay: &str, frame: Arc<Frame>) {
        let Some(seq) = frame.seq() else {
            return;
        };
        self.lock().held.push(Held {
            relay: relay.to_owned(),
            seq,
            frame,
        });
    }

    /// The lowest `seq` held for `relay`, or released to its consumer and
    /// not yet applied.
    pub fn lowest_held(&self, relay: &str) -> Option<i64> {
        let inner = self.lock();
        let held = inner.held.iter().map(|h| (h.relay.as_str(), h.seq));
        let released = inner.released.iter().map(|(r, seq)| (r.as_str(), *seq));
        held.chain(released)
            .filter(|(r, _)| *r == relay)
            .map(|(_, seq)| seq)
            .min()
    }

    /// `relay`'s consumer is done with a released frame: it applied it,
    /// gapped it, or holds it again.
    pub fn applied(&self, relay: &str, frame: &Frame) {
        let Some(seq) = frame.seq() else {
            return;
        };
        let mut inner = self.lock();
        if let Some(i) = inner
            .released
            .iter()
            .position(|(r, s)| r == relay && *s == seq)
        {
            inner.released.swap_remove(i);
        }
    }

    /// Register `relay`'s consumer: held frames released for it arrive on
    /// the returned channel.
    pub fn register(&self, relay: &str) -> mpsc::UnboundedReceiver<Arc<Frame>> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.lock().replay.insert(relay.to_owned(), tx);
        rx
    }

    /// Release every held frame with no pending subject left: frames whose
    /// subjects are now tracked go to their relay's consumer; the rest are
    /// discarded.
    fn release(inner: &mut Inner) {
        let held = std::mem::take(&mut inner.held);
        for h in held {
            if inner.still_pending(&h.frame) {
                inner.held.push(h);
                continue;
            }
            let tracked = h.frame.did().is_some_and(|d| inner.dids.contains(d));
            if tracked
                && let Some(tx) = inner.replay.get(&h.relay)
                && tx.send(h.frame).is_ok()
            {
                inner.released.push((h.relay, h.seq));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::frame::{Action, Commit, Op};

    fn commit(seq: i64, did: &str, rkey: &str) -> Arc<Frame> {
        Arc::new(Frame::Commit(Commit {
            seq,
            repo: did.into(),
            rev: "3k".into(),
            since: None,
            time: None,
            ops: vec![Op {
                action: Action::Delete,
                collection: "app.bsky.feed.post".into(),
                rkey: rkey.into(),
                cid: None,
                prev: None,
            }],
            blocks: vec![],
            commit: None,
            prev_data: None,
            too_big: false,
        }))
    }

    #[test]
    fn a_pre_added_subject_holds_its_frames_until_commit() {
        let set = TrackedSet::new();
        let mut rx = set.register("wss://r");
        let uri = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1";
        assert_eq!(set.uri_class(uri), Class::Untracked);
        let guard = set.pre_add(Some(uri), "did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(set.uri_class(uri), Class::Pending);
        assert_eq!(
            set.did_class("did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
            Class::Pending
        );
        set.hold(
            "wss://r",
            commit(7, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1"),
        );
        set.hold(
            "wss://r",
            commit(9, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1"),
        );
        assert_eq!(set.lowest_held("wss://r"), Some(7));
        assert_eq!(set.lowest_held("wss://other"), None);
        // Another event's commit releases nothing still pending.
        set.committed(None, "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa");
        assert!(rx.try_recv().is_err());
        guard.committed();
        assert_eq!(set.uri_class(uri), Class::Tracked);
        // Released is not applied: each holds the cursor until it is.
        assert_eq!(set.lowest_held("wss://r"), Some(7));
        let first = rx.try_recv().unwrap();
        assert_eq!(first.seq(), Some(7));
        assert_eq!(set.lowest_held("wss://r"), Some(7));
        set.applied("wss://r", &first);
        assert_eq!(set.lowest_held("wss://r"), Some(9));
        let second = rx.try_recv().unwrap();
        assert_eq!(second.seq(), Some(9));
        set.applied("wss://r", &second);
        assert_eq!(set.lowest_held("wss://r"), None);
    }

    /// A URI whose DID is outside the subject-DID bound is never tracked,
    /// whatever committed it; its DID is.
    #[test]
    fn a_long_dids_uris_are_untracked() {
        let set = TrackedSet::new();
        let did = format!("did:web:{}", "a".repeat(1900));
        let uri = format!("at://{did}/app.bsky.feed.post/1");
        set.committed(Some(&uri), &did);
        assert_eq!(set.uri_class(&uri), Class::Untracked);
        assert_eq!(set.did_class(&did), Class::Tracked);
        assert!(!trackable_uri(&uri));
        assert!(trackable_uri(
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1"
        ));
    }

    #[test]
    fn a_failed_event_drops_its_entries_and_held_frames() {
        let set = TrackedSet::new();
        let mut rx = set.register("wss://r");
        let uri = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1";
        let guard = set.pre_add(Some(uri), "did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
        set.hold(
            "wss://r",
            commit(7, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1"),
        );
        drop(guard);
        assert_eq!(set.uri_class(uri), Class::Untracked);
        assert!(rx.try_recv().is_err(), "discarded");
        assert_eq!(set.lowest_held("wss://r"), None);
    }

    #[test]
    fn two_pre_adds_hold_until_both_settle() {
        let set = TrackedSet::new();
        let mut rx = set.register("wss://r");
        let a = set.pre_add(
            Some("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1"),
            "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
        );
        let b = set.pre_add(
            Some("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/2"),
            "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
        );
        set.hold(
            "wss://r",
            commit(5, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1"),
        );
        a.committed();
        assert!(rx.try_recv().is_err(), "the DID is still pending for b");
        drop(b);
        assert_eq!(rx.try_recv().unwrap().seq(), Some(5), "tracked through a");
    }

    /// A comment or a tag on a kryphocron post nobody reported has the relay
    /// follow nothing: not at the refresh, nor in the reads after a gap. A
    /// report, a label or a takedown does, and so does a report that opened it from
    /// below.
    #[crate::testing::cairn_test]
    async fn a_comment_on_an_unreported_kryphocron_post_is_not_followed(pool: PgPool) {
        use crate::testing::fixtures::{EventFixture, TestSubject};
        let did = crate::testing::plc("followedauthor");
        let uri = |rkey: &str| format!("at://{did}/tools.kryphocron.feed.postPrivate/{rkey}");
        for (rkey, action) in [
            ("3kcomment", "modEventComment"),
            ("3ktag", "modEventTag"),
            ("3kreport", "modEventReport"),
            ("3klabel", "modEventLabel"),
            ("3ktakedown", "modEventTakedown"),
        ] {
            EventFixture::new(action, &TestSubject::kryphocron_post(&did, rkey))
                .insert(&pool)
                .await;
        }
        let above = EventFixture::new(
            "modEventComment",
            &TestSubject::kryphocron_post(&did, "3kabove"),
        )
        .insert(&pool)
        .await;
        sqlx::query(
            "INSERT INTO opened_post (uri, event_id, reported_uri, reason, hops, climb, next_at)
             VALUES ($1, $2, $1, 'above', 1, 'done', clock_timestamp())",
        )
        .bind(uri("3kabove"))
        .bind(above)
        .execute(&pool)
        .await
        .unwrap();
        let set = TrackedSet::new();
        set.refresh(&pool).await.unwrap();
        for (rkey, class) in [
            ("3kabove", Class::Tracked),
            ("3kcomment", Class::Untracked),
            ("3ktag", Class::Untracked),
            ("3kreport", Class::Tracked),
            ("3klabel", Class::Tracked),
            ("3ktakedown", Class::Tracked),
        ] {
            assert_eq!(set.uri_class(&uri(rkey)), class, "{rkey}");
        }
        assert_eq!(set.did_class(&did), Class::Tracked, "the account still is");
        assert_eq!(
            crate::relay::followup::tracked_uris_of(&pool, &did)
                .await
                .unwrap(),
            [
                uri("3kabove"),
                uri("3klabel"),
                uri("3kreport"),
                uri("3ktakedown")
            ]
        );
    }
}
