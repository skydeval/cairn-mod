use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::telemetry::metrics::Metrics;

const MEMBER: &str = "did:plc:member";
const REINDEXING: &str = "did:plc:reindexing";
const INDEXING: &str = "did:plc:indexing";
const OUTSIDER: &str = "did:plc:outsider";

/// A scripted E1.
struct FakeE1 {
    /// `None`: every read fails.
    scope: Mutex<Option<Mode>>,
    delay: Mutex<Duration>,
    calls: AtomicUsize,
    request_calls: AtomicUsize,
}

impl FakeE1 {
    fn new(scope: Option<Mode>) -> Arc<Self> {
        Arc::new(Self {
            scope: Mutex::new(scope),
            delay: Mutex::new(Duration::ZERO),
            calls: AtomicUsize::new(0),
            request_calls: AtomicUsize::new(0),
        })
    }
    fn set(&self, scope: Option<Mode>) {
        *self.scope.lock().unwrap() = scope;
    }
}

impl MembershipSource for FakeE1 {
    async fn memberships(
        &self,
        dids: &[String],
        caller: E1Caller,
    ) -> Result<Memberships, E1Failed> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if caller == E1Caller::Request {
            self.request_calls.fetch_add(1, Ordering::SeqCst);
        }
        let delay = *self.delay.lock().unwrap();
        tokio::time::sleep(delay).await;
        let scope = (*self.scope.lock().unwrap()).ok_or(E1Failed)?;
        let statuses = dids
            .iter()
            .map(|d| {
                let s = match d.as_str() {
                    MEMBER => MemberStatus::Member,
                    REINDEXING => MemberStatus::Reindexing,
                    INDEXING => MemberStatus::Indexing,
                    _ => MemberStatus::NotMember,
                };
                (d.clone(), s)
            })
            .collect();
        Ok(Memberships { scope, statuses })
    }
}

fn scoped(m: Mode) -> ModeView {
    ModeView::Scoped {
        effective: m,
        observed: m,
        ceiling: None,
        confirmed_at: Utc::now(),
    }
}

fn private(did: &str) -> Subject {
    Subject::record(&format!("at://{did}/tools.kryphocron.feed.postPrivate/3k")).unwrap()
}

fn public(did: &str) -> Subject {
    Subject::record(&format!("at://{did}/app.bsky.feed.post/3k")).unwrap()
}

fn account(did: &str) -> Subject {
    Subject::account(did).unwrap()
}

async fn err(
    mode: &ModeView,
    path: Path,
    s: &Subject,
    tracked: bool,
    e1: &FakeE1,
) -> Option<(u16, String)> {
    enforce(mode, path, s, tracked, e1)
        .await
        .err()
        .map(|e| (e.status().as_u16(), e.body().error.to_string()))
}

fn oos() -> Option<(u16, String)> {
    Some((400, "SubjectOutOfScope".into()))
}
fn e1_down() -> Option<(u16, String)> {
    Some((503, "MembershipUnavailable".into()))
}

#[test]
fn the_table() {
    use Requirement::*;
    for (path, tracked, want) in [
        (Path::CreateReport { appeal: false }, false, InScope),
        (Path::CreateReport { appeal: false }, true, InScope),
        (Path::CreateReport { appeal: true }, true, ModerableOnly),
        (Path::CreateReport { appeal: true }, false, InScope),
        (Path::ModeratorReport, false, InScope),
        (Path::ModeratorReport, true, InScope),
        (Path::Punitive, false, InScope),
        (Path::Punitive, true, Membership),
        (Path::Restorative, true, ModerableOnly),
        (Path::Restorative, false, InScope),
    ] {
        assert_eq!(
            requirement(path, tracked),
            want,
            "{path:?} tracked={tracked}"
        );
    }
}

#[test]
fn event_paths() {
    let s = account(MEMBER);
    let path = |kind, f: fn(&mut Event)| {
        let mut e = Event::new(kind, s.clone(), "did:plc:m");
        f(&mut e);
        emit_path(&e)
    };
    assert_eq!(path(EventType::Report, |_| {}), Path::ModeratorReport);
    assert_eq!(path(EventType::Takedown, |_| {}), Path::Punitive);
    assert_eq!(path(EventType::Mute, |_| {}), Path::Punitive);
    assert_eq!(
        path(EventType::Label, |e| e.create_label_vals = vec!["x".into()]),
        Path::Punitive
    );
    assert_eq!(
        path(EventType::Label, |e| e.negate_label_vals = vec!["x".into()]),
        Path::Restorative,
        "a negation-only label is restorative"
    );
    for k in [
        EventType::ReverseTakedown,
        EventType::Unmute,
        EventType::Acknowledge,
        EventType::Escalate,
        EventType::Comment,
        EventType::Tag,
        EventType::ResolveAppeal,
    ] {
        assert_eq!(path(k, |_| {}), Path::Restorative, "{k:?}");
    }
}

/// Rows 1 and 3, 4 and 5 (in scope): mode collections and membership.
#[tokio::test]
async fn in_scope_paths() {
    let e1 = FakeE1::new(Some(Mode::Community));
    let ko = scoped(Mode::KryphocronOnly);
    let co = scoped(Mode::Community);
    let full = scoped(Mode::Full);
    for path in [
        Path::CreateReport { appeal: false },
        Path::CreateReport { appeal: true }, // untracked appeal: as a report
        Path::ModeratorReport,
        Path::Punitive,
        Path::Restorative,
    ] {
        let tracked_too = matches!(
            path,
            Path::CreateReport { appeal: false } | Path::ModeratorReport
        );
        for tracked in [false, true] {
            if tracked && !tracked_too {
                continue;
            }
            // kryphocron_only: members' postPrivate and accounts only.
            assert_eq!(err(&ko, path, &private(MEMBER), tracked, &e1).await, None);
            assert_eq!(err(&ko, path, &account(MEMBER), tracked, &e1).await, None);
            assert_eq!(err(&ko, path, &public(MEMBER), tracked, &e1).await, oos());
            assert_eq!(
                err(&ko, path, &private(OUTSIDER), tracked, &e1).await,
                oos()
            );
            assert_eq!(
                err(&ko, path, &account(OUTSIDER), tracked, &e1).await,
                oos()
            );
            // community: members' records in every moderable collection.
            assert_eq!(err(&co, path, &public(MEMBER), tracked, &e1).await, None);
            assert_eq!(err(&co, path, &public(OUTSIDER), tracked, &e1).await, oos());
            // reindexing is a member, indexing is not.
            assert_eq!(
                err(&co, path, &public(REINDEXING), tracked, &e1).await,
                None
            );
            assert_eq!(err(&co, path, &public(INDEXING), tracked, &e1).await, oos());
            // full: anyone, no E1 call.
            let before = e1.calls.load(Ordering::SeqCst);
            assert_eq!(
                err(&full, path, &public(OUTSIDER), tracked, &e1).await,
                None
            );
            assert_eq!(
                err(&full, path, &account(OUTSIDER), tracked, &e1).await,
                None
            );
            assert_eq!(e1.calls.load(Ordering::SeqCst), before);
        }
    }
    e1.set(None);
    assert_eq!(
        err(&co, Path::Punitive, &public(MEMBER), false, &e1).await,
        e1_down()
    );
}

/// Row 2 and the restorative rows: tracked subjects need a moderable
/// collection only, with no E1 call, in every mode and after a narrowing.
#[tokio::test]
async fn tracked_appeals_and_restorative_events_need_no_membership() {
    let e1 = FakeE1::new(None); // E1 down
    for mode in [Mode::KryphocronOnly, Mode::Community, Mode::Full] {
        for path in [Path::CreateReport { appeal: true }, Path::Restorative] {
            for s in [public(OUTSIDER), private(OUTSIDER), account(OUTSIDER)] {
                assert_eq!(err(&scoped(mode), path, &s, true, &e1).await, None);
            }
        }
    }
    assert_eq!(e1.calls.load(Ordering::SeqCst), 0);
}

/// Punitive on a tracked subject: moderable collection (not mode
/// collection) and membership.
#[tokio::test]
async fn punitive_on_a_tracked_subject() {
    let e1 = FakeE1::new(Some(Mode::KryphocronOnly));
    let ko = scoped(Mode::KryphocronOnly);
    // After a narrowing a member's tracked public post can still be actioned.
    assert_eq!(
        err(&ko, Path::Punitive, &public(MEMBER), true, &e1).await,
        None
    );
    assert_eq!(
        err(&ko, Path::Punitive, &public(OUTSIDER), true, &e1).await,
        oos()
    );
    assert_eq!(
        err(
            &scoped(Mode::Full),
            Path::Punitive,
            &public(OUTSIDER),
            true,
            &e1
        )
        .await,
        None
    );
    e1.set(None);
    assert_eq!(
        err(&ko, Path::Punitive, &private(MEMBER), true, &e1).await,
        e1_down()
    );
}

#[tokio::test(start_paused = true)]
async fn a_slow_e1_is_membership_unavailable_after_5_s() {
    let e1 = FakeE1::new(Some(Mode::Community));
    *e1.delay.lock().unwrap() = Duration::from_secs(6);
    let start = tokio::time::Instant::now();
    assert_eq!(
        err(
            &scoped(Mode::Community),
            Path::CreateReport { appeal: false },
            &public(MEMBER),
            false,
            &e1
        )
        .await,
        e1_down()
    );
    assert_eq!(start.elapsed(), MEMBERSHIP_BUDGET);
}

#[tokio::test]
async fn unscoped_admits_no_new_subject() {
    let e1 = FakeE1::new(Some(Mode::Full));
    let u = ModeView::Unscoped;
    let unavailable = Some((503, "ScopeUnavailable".to_owned()));
    for path in [
        Path::CreateReport { appeal: false },
        Path::CreateReport { appeal: true },
        Path::ModeratorReport,
        Path::Punitive,
        Path::Restorative,
    ] {
        assert_eq!(
            err(&u, path, &private(MEMBER), false, &e1).await,
            unavailable
        );
    }
    // Tracked: restorative and appeals allowed; punitive 503.
    assert_eq!(
        err(&u, Path::Restorative, &private(MEMBER), true, &e1).await,
        None
    );
    assert_eq!(
        err(
            &u,
            Path::CreateReport { appeal: true },
            &private(MEMBER),
            true,
            &e1
        )
        .await,
        None
    );
    assert_eq!(
        err(&u, Path::Punitive, &private(MEMBER), true, &e1).await,
        e1_down()
    );
    assert_eq!(e1.calls.load(Ordering::SeqCst), 0);
}

// ---------------------------------------------------------------------------
// The watcher
// ---------------------------------------------------------------------------

fn effective(h: &ScopeHandle) -> Option<Mode> {
    h.current().mode.effective()
}

#[crate::testing::cairn_test]
async fn startup_reads_persists_and_publishes(pool: PgPool) {
    let e1 = FakeE1::new(Some(Mode::Community));
    let (mut w, h) = ScopeWatcher::new(pool.clone(), e1.clone(), None);
    assert_eq!(h.current().mode, ModeView::Unscoped);
    w.startup().await;
    assert_eq!(effective(&h), Some(Mode::Community));
    let v: serde_json::Value =
        sqlx::query_scalar("SELECT value FROM service_state WHERE key = 'observed_scope'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(v["scope"], "community");
    assert!(v["at"].is_string());
}

#[crate::testing::cairn_test]
async fn the_ceiling_clamps_and_unclamps(pool: PgPool) {
    let (recorder, metrics) = Metrics::unregistered();
    let e1 = FakeE1::new(Some(Mode::Community));
    let (mut w, h) = ScopeWatcher::new(pool.clone(), e1.clone(), Some(Mode::Full));
    // Clamped: runs at prism's narrower scope, never exits.
    let at = Utc::now();
    metrics::with_local_recorder(&recorder, || w.publish(Mode::Community, at));
    let s = h.current();
    assert_eq!(s.mode.effective(), Some(Mode::Community));
    assert!(s.mode.clamped());
    assert!(
        metrics
            .render()
            .contains("cairn_mode_clamped{ceiling=\"full\",observed=\"community\"} 1"),
        "{}",
        metrics.render()
    );
    // Same state again: no change.
    metrics::with_local_recorder(&recorder, || w.publish(Mode::Community, at));
    // prism widens to the ceiling: unclamped, gauge 0.
    metrics::with_local_recorder(&recorder, || w.publish(Mode::Full, at));
    let s = h.current();
    assert_eq!(s.mode.effective(), Some(Mode::Full));
    assert!(!s.mode.clamped());
    assert!(
        metrics
            .render()
            .contains("cairn_mode_clamped{ceiling=\"full\",observed=\"community\"} 0")
    );
    // A narrower ceiling is the effective mode, unclamped.
    let (mut w2, h2) = ScopeWatcher::new(pool, e1, Some(Mode::KryphocronOnly));
    w2.publish(Mode::Full, at);
    assert_eq!(effective(&h2), Some(Mode::KryphocronOnly));
    assert!(!h2.current().mode.clamped());
}

#[test]
fn effective_mode_is_the_narrower() {
    use Mode::*;
    for (o, c, e) in [
        (Full, None, Full),
        (Community, Some(Full), Community),
        (Full, Some(Community), Community),
        (KryphocronOnly, Some(Community), KryphocronOnly),
    ] {
        assert_eq!(effective_mode(o, c), e);
    }
}

#[crate::testing::cairn_test]
async fn first_boot_with_e1_down_is_unscoped_until_a_read(pool: PgPool) {
    let e1 = FakeE1::new(None);
    let (mut w, h) = ScopeWatcher::new(pool.clone(), e1.clone(), Some(Mode::Community));
    w.startup().await;
    assert_eq!(h.current().mode, ModeView::Unscoped);
    assert!(h.current().drift.is_empty(), "no registry: no drift");
    assert!(!w.tick().await);
    assert_eq!(h.current().mode, ModeView::Unscoped);
    e1.set(Some(Mode::Full));
    assert!(w.tick().await);
    let s = h.current();
    assert_eq!(s.mode.effective(), Some(Mode::Community));
    assert!(!s.mode.clamped());
}

#[crate::testing::cairn_test]
async fn a_restart_with_e1_down_uses_the_persisted_scope(pool: PgPool) {
    let e1 = FakeE1::new(Some(Mode::Community));
    let (mut w, _h) = ScopeWatcher::new(pool.clone(), e1.clone(), Some(Mode::Full));
    w.startup().await;
    let first = match _h.current().mode {
        ModeView::Scoped { confirmed_at, .. } => confirmed_at,
        ModeView::Unscoped => panic!("scoped"),
    };
    // Restart: E1 is down.
    e1.set(None);
    let (mut w2, h2) = ScopeWatcher::new(pool, e1.clone(), Some(Mode::Full));
    w2.startup().await;
    match h2.current().mode {
        ModeView::Scoped {
            effective,
            observed,
            confirmed_at,
            ..
        } => {
            assert_eq!((effective, observed), (Mode::Community, Mode::Community));
            assert_eq!(confirmed_at, first, "shows when it was last confirmed");
        }
        ModeView::Unscoped => panic!("persisted scope used"),
    }
    assert!(
        h2.current().mode.clamped(),
        "clamped from the persisted value too"
    );
    // A failed tick while running keeps it.
    assert!(!w2.tick().await);
    assert_eq!(effective(&h2), Some(Mode::Community));
}

#[crate::testing::cairn_test]
async fn only_the_watcher_changes_the_mode(pool: PgPool) {
    let e1 = FakeE1::new(Some(Mode::KryphocronOnly));
    let (mut w, h) = ScopeWatcher::new(pool, e1.clone(), None);
    w.startup().await;
    // prism widens; a membership answer carries the new scope.
    e1.set(Some(Mode::Full));
    let view = h.current().mode;
    assert_eq!(
        err(&view, Path::Punitive, &public(MEMBER), false, &e1).await,
        oos(),
        "the request uses the mode it read"
    );
    assert_eq!(
        effective(&h),
        Some(Mode::KryphocronOnly),
        "a membership answer changes nothing"
    );
    assert!(
        e1.request_calls.load(Ordering::SeqCst) == 0,
        "refused before E1 on the collection"
    );
    let _ = err(&view, Path::Punitive, &private(MEMBER), false, &e1).await;
    assert_eq!(e1.request_calls.load(Ordering::SeqCst), 1);
    assert_eq!(effective(&h), Some(Mode::KryphocronOnly));
    // The watcher's tick does.
    w.tick().await;
    assert_eq!(effective(&h), Some(Mode::Full));
}

/// , T11: drift is the read-back diff per labeler; a mode
/// change shows as drift in the moderation labeler's `subjectCollections`
/// at the next tick, not in its twin's record; unscoped, the twin's drift is
/// still computed.
#[crate::testing::cairn_test]
async fn drift_is_the_read_back_diff_per_labeler(pool: PgPool) {
    use crate::model::labeler::publish::{self, ReadBack};
    let loaded = crate::testing::config_with("postgres://u@h/d", "/k", "");
    let registry = crate::testing::labelers::import_primary(&pool, &loaded.config).await;
    let e1 = FakeE1::new(Some(Mode::Community));
    let (w, h) = ScopeWatcher::new(pool.clone(), e1.clone(), None);
    let mut w = w.with_registry(registry.clone());
    w.startup().await;
    assert!(h.current().drift.is_empty(), "never read back: not drift");
    // The published records are what cairn writes for community.
    let entry = registry.primary().unwrap();
    let l = entry.labeler.get();
    let (d, r) = (entry.definitions.get(), entry.reasons.get());
    for i in &l.identities {
        for (kind, rec) in publish::local_records(
            &l,
            i,
            (&*d, &*r),
            Some(Mode::Community),
            "2026-01-01T00:00:00Z",
        ) {
            let read = ReadBack::Found {
                cid: "bafyreadback".into(),
                value: rec.unwrap(),
            };
            let mut c = pool.acquire().await.unwrap();
            publish::store_read(&mut c, i.id, kind, &read)
                .await
                .unwrap();
        }
    }
    w.tick().await;
    assert!(h.current().drift.is_empty(), "{:?}", h.current().drift);
    // full declares the same collections as community.
    e1.set(Some(Mode::Full));
    w.tick().await;
    assert!(h.current().drift.is_empty());
    e1.set(Some(Mode::KryphocronOnly));
    w.tick().await;
    let drift = h.current().drift;
    assert_eq!(drift.len(), 1, "{drift:?}");
    assert_eq!(drift[0].did, "did:web:mod.example");
    assert_eq!(drift[0].record, "app.bsky.labeler.service");
    assert_eq!(drift[0].state, "drift");
    // The twin's record drifts in every mode, unscoped included.
    let twin = l
        .identity(crate::model::labeler::registry::Side::Private)
        .unwrap();
    let mut c = pool.acquire().await.unwrap();
    publish::store_read(
        &mut c,
        twin.id,
        publish::RecordKind::Service,
        &ReadBack::Missing,
    )
    .await
    .unwrap();
    e1.set(None);
    let (w2, h2) = ScopeWatcher::new(pool.clone(), e1.clone(), None);
    sqlx::query("DELETE FROM service_state WHERE key = 'observed_scope'")
        .execute(&pool)
        .await
        .unwrap();
    let mut w2 = w2.with_registry(registry);
    w2.startup().await;
    assert_eq!(h2.current().mode, ModeView::Unscoped);
    let drift = h2.current().drift;
    assert_eq!(drift.len(), 1, "{drift:?}");
    assert_eq!(drift[0].did, "did:web:labels-private.mod.example");
    assert_eq!(drift[0].state, "missing");
}

/// A labeler disabled, re-enabled or deleted on a running server, and its
/// records unpublished or published: the status header's drift follows each
/// change as it commits, through the registry `cairn serve` shares with the
/// watcher and the sequencer's `LISTEN` connection; no restart, and no wait
/// for the watcher's minute tick (none comes during the test).
#[crate::testing::cairn_test]
async fn a_disabled_labelers_drift_leaves_without_a_restart(pool: PgPool) {
    use crate::model::labeler::lifecycle;
    use crate::model::labeler::publish::{self, ReadBack, RecordKind};
    use crate::model::labeler::registry::Kind;
    use crate::model::labels::sequencer::Sequencer;
    use crate::testing::labelers::{NewIdentity, import_primary, insert_labeler};
    let loaded = crate::testing::config_with("postgres://u@h/d", "/k", "");
    let registry = import_primary(&pool, &loaded.config).await;
    // As `cairn serve` wires it: one registry, the sequencer's listener
    // reloading it, the watcher reading it.
    let _sequencer = Sequencer::start_with_registry(pool.clone(), &[], registry.clone())
        .await
        .unwrap();
    let id = insert_labeler(
        &pool,
        "cairn-ii",
        Kind::LabelsOnly,
        NewIdentity {
            did: "did:web:two.example",
            origin: "https://two.example",
            key: None,
        },
        None,
    )
    .await;
    let state = |want: &'static str| {
        let registry = registry.clone();
        async move {
            for _ in 0..100 {
                if registry
                    .entry(id)
                    .is_some_and(|e| e.labeler.get().state == want)
                {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            false
        }
    };
    assert!(
        state("active").await,
        "the new labeler reached the registry"
    );
    let identity: i64 = sqlx::query_scalar("SELECT id FROM labeler_identity WHERE labeler_id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let mut c = pool.acquire().await.unwrap();
    publish::store_read(&mut c, identity, RecordKind::Service, &ReadBack::Missing)
        .await
        .unwrap();
    drop(c);
    let e1 = FakeE1::new(Some(Mode::Community));
    let (w, h) = ScopeWatcher::new(pool.clone(), e1.clone(), None);
    let mut w = w.with_registry(registry.clone());
    w.startup().await;
    let drift = h.current().drift;
    assert_eq!(drift.len(), 1, "{drift:?}");
    assert_eq!(
        (drift[0].did.as_str(), drift[0].state),
        ("did:web:two.example", "missing")
    );
    let reads = e1.calls.load(Ordering::SeqCst);
    let watcher = tokio::spawn(w.run());
    // The header's drift lines, once they settle on `n` (10 s at most).
    let lines = |n: usize| {
        let h = h.clone();
        async move {
            for _ in 0..100 {
                if h.current().drift.len() == n {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            false
        }
    };

    // Disabled: gone.
    lifecycle::disable(&pool, "did:plc:admin", id)
        .await
        .unwrap();
    assert!(lines(0).await, "{:?}", h.current().drift);
    // Re-enabled: back.
    lifecycle::enable(&pool, "did:plc:admin", id).await.unwrap();
    assert!(lines(1).await, "{:?}", h.current().drift);
    // Unpublished, from another connection (the CLI's or the UI's): a
    // missing record cairn deleted is not drift.
    let mut c = pool.acquire().await.unwrap();
    publish::store_unpublished(&mut c, identity, RecordKind::Service)
        .await
        .unwrap();
    drop(c);
    assert!(lines(0).await, "{:?}", h.current().drift);
    // Published again (still read back missing): drift again.
    let mut c = pool.acquire().await.unwrap();
    let who = publish::Publisher {
        by: "operator",
        via: "cli",
        plan_hash: None,
    };
    publish::store_published(&mut c, identity, RecordKind::Service, "bafyx", who, None)
        .await
        .unwrap();
    drop(c);
    assert!(lines(1).await, "{:?}", h.current().drift);
    // Disabled and deleted: gone, and stays gone.
    lifecycle::disable(&pool, "did:plc:admin", id)
        .await
        .unwrap();
    let dir = crate::model::labeler::keys::KeyDir::open(None);
    lifecycle::delete(&pool, &dir, "did:plc:admin", id)
        .await
        .unwrap();
    assert!(lines(0).await, "{:?}", h.current().drift);
    let mut gone = false;
    for _ in 0..100 {
        if registry.entry(id).is_none() {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(gone);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(h.current().drift.is_empty(), "{:?}", h.current().drift);
    assert_eq!(
        e1.calls.load(Ordering::SeqCst),
        reads,
        "no tick ran: each change alone recomputed the drift"
    );
    watcher.abort();
}

#[tokio::test(start_paused = true)]
async fn the_startup_read_gives_up_after_10_s() {
    // Only the read is exercised; the pool is never used.
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(10))
        .connect_lazy("postgres://nobody@127.0.0.1:1/none")
        .unwrap();
    let e1 = FakeE1::new(Some(Mode::Full));
    *e1.delay.lock().unwrap() = Duration::from_secs(11);
    let (w, _h) = ScopeWatcher::new(pool, e1, None);
    let start = tokio::time::Instant::now();
    assert_eq!(w.read(STARTUP_TIMEOUT).await, None);
    assert_eq!(start.elapsed(), STARTUP_TIMEOUT);
}
