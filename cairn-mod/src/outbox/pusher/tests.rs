//! The pusher and reconcile against a scripted PDS (dead after 10,
//! `429` defers, T1/R1/T2 ordering, lease and late apply, reconcile stops,
//! no stall; retrying a failed row).

use std::collections::VecDeque;
use std::sync::Mutex;

use chrono::TimeDelta;
use sqlx::PgPool;
use tokio::sync::Semaphore;

use super::*;
use crate::clients::pds::Read;
use crate::clock::ManualClock;
use crate::db::OrderedTx;
use crate::model::events::lock_for_event;
use crate::outbox::rows::write_reversal_rows;
use crate::testing::log_capture::Capture;
use crate::testing::{EventFixture, OutboxFixture, TestSubject};

const AUTHOR: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
const T_DID: &str = "did:web:pds.example";

/// One call the PDS saw.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
    Push {
        host: String,
        aud: String,
        subject: AdminSubject,
        takedown: Takedown,
    },
    Status {
        aud: String,
        subject: AdminSubject,
    },
}

/// A scripted PDS: queued answers (then a default), an optional gate each
/// push waits on, and the PDS's own takedown state per subject (what a
/// successful push leaves applied).
struct FakePds {
    calls: Mutex<Vec<Call>>,
    pushes: Mutex<VecDeque<PushOutcome>>,
    push_default: Mutex<PushOutcome>,
    statuses: Mutex<VecDeque<StatusOutcome>>,
    gate: Mutex<Option<Arc<Semaphore>>>,
    entered: Notify,
    /// The last applied push (what the PDS holds), when a push answered
    /// success or a late apply.
    holds: Mutex<Option<Takedown>>,
}

impl Default for FakePds {
    fn default() -> Self {
        Self {
            calls: Mutex::default(),
            pushes: Mutex::default(),
            push_default: Mutex::new(PushOutcome::Success),
            statuses: Mutex::default(),
            gate: Mutex::default(),
            entered: Notify::new(),
            holds: Mutex::default(),
        }
    }
}

impl PdsAdmin for FakePds {
    async fn update_subject_status(
        &self,
        host: &Url,
        target_did: &str,
        subject: &AdminSubject,
        takedown: &Takedown,
    ) -> Read<PushOutcome> {
        self.calls.lock().unwrap().push(Call::Push {
            host: host.as_str().to_owned(),
            aud: target_did.to_owned(),
            subject: subject.clone(),
            takedown: takedown.clone(),
        });
        self.entered.notify_one();
        let gate = self.gate.lock().unwrap().clone();
        if let Some(g) = gate {
            g.acquire().await.unwrap().forget();
        }
        let outcome = self
            .pushes
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| self.push_default.lock().unwrap().clone());
        if outcome == PushOutcome::Success {
            *self.holds.lock().unwrap() = Some(takedown.clone());
        }
        Read {
            sent_at: Utc::now(),
            host: host.clone(),
            outcome,
        }
    }

    async fn get_subject_status(
        &self,
        host: &Url,
        target_did: &str,
        subject: &AdminSubject,
    ) -> Read<StatusOutcome> {
        self.calls.lock().unwrap().push(Call::Status {
            aud: target_did.to_owned(),
            subject: subject.clone(),
        });
        let outcome = self
            .statuses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| {
                StatusOutcome::Status(self.holds.lock().unwrap().clone().unwrap_or(Takedown {
                    applied: false,
                    r#ref: None,
                }))
            });
        Read {
            sent_at: Utc::now(),
            host: host.clone(),
            outcome,
        }
    }
}

fn pusher(pool: &PgPool, pds: Arc<FakePds>, clock: ManualClock) -> Pusher<FakePds> {
    Pusher {
        pool: pool.clone(),
        pds,
        clock: Arc::new(clock),
        handle: PusherHandle::new(),
    }
}

fn setup(pool: &PgPool) -> (Pusher<FakePds>, Arc<FakePds>, ManualClock) {
    let pds = Arc::new(FakePds::default());
    let clock = ManualClock::at(Utc::now());
    (pusher(pool, pds.clone(), clock.clone()), pds, clock)
}

fn post() -> TestSubject {
    TestSubject::public_post(AUTHOR, "p")
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct State {
    generation: i64,
    pushed_generation: i64,
    pushed_applied: bool,
    applied: bool,
    attempts: i32,
    dead: bool,
    reconcile_attempts: i32,
    reconcile_failed: bool,
    uncertain: bool,
    claimed: bool,
}

async fn state(pool: &PgPool, id: i64) -> State {
    sqlx::query_as(
        "SELECT generation, pushed_generation, pushed_applied, applied, attempts, dead,
                reconcile_attempts, reconcile_failed, uncertain_until <> '-infinity' AS uncertain,
                claim_token IS NOT NULL AS claimed
         FROM enforcement_outbox WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Bump a row's desired state as an event would.
async fn set_desired(pool: &PgPool, id: i64, applied: bool) {
    sqlx::query(
        "UPDATE enforcement_outbox SET applied = $2, generation = generation + 1, attempts = 0,
             reconcile_attempts = 0, dead = false, reconcile_failed = false
         WHERE id = $1",
    )
    .bind(id)
    .bind(applied)
    .execute(pool)
    .await
    .unwrap();
}

/// Make a row's reconcile read due now.
async fn make_due(pool: &PgPool, id: i64) {
    sqlx::query(
        "UPDATE enforcement_outbox SET uncertain_until = clock_timestamp() - interval '1 second'
         WHERE id = $1",
    )
    .bind(id)
    .execute(pool)
    .await
    .unwrap();
}

fn pushes(pds: &FakePds) -> Vec<Call> {
    pds.calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| matches!(c, Call::Push { .. }))
        .cloned()
        .collect()
}

fn statuses(pds: &FakePds) -> usize {
    pds.calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| matches!(c, Call::Status { .. }))
        .count()
}

/// A push goes to the row's stored URL with `aud` = its stored target DID,
/// in the row's subject form; success records the generation, the state
/// and `pushed_confirmed_at` from the process clock. A blob push carries
/// the `recordUri` of the event its ref names.
#[crate::testing::cairn_test]
async fn a_push_goes_to_the_stored_target_and_records_the_confirmation(pool: PgPool) {
    let (p, pds, clock) = setup(&pool);
    clock.set(Utc::now() - TimeDelta::days(400));
    let ev = EventFixture::new("modEventTakedown", &post())
        .insert(&pool)
        .await;
    let rec = OutboxFixture::record(&post(), "bafyrecord")
        .target("did:web:old.example", "https://old.example")
        .insert(&pool)
        .await;
    let blob = OutboxFixture::blob(&post(), "bafkreiblob")
        .insert(&pool)
        .await;
    sqlx::query("UPDATE enforcement_outbox SET ref = $2 WHERE id = $1")
        .bind(blob)
        .bind(format!("CAIRN-TAKEDOWN-0-{ev}"))
        .execute(&pool)
        .await
        .unwrap();
    let r = p.pass().await.unwrap();
    assert_eq!((r.pushed, r.confirmed), (2, 2));
    let calls = pushes(&pds);
    assert_eq!(
        calls[0],
        Call::Push {
            host: "https://old.example/".into(),
            aud: "did:web:old.example".into(),
            subject: AdminSubject::Record {
                uri: post().uri().unwrap(),
                cid: "bafyrecord".into()
            },
            takedown: Takedown {
                applied: true,
                r#ref: Some("CAIRN-TAKEDOWN-0-0".into())
            },
        }
    );
    let Call::Push { subject, .. } = &calls[1] else {
        panic!()
    };
    assert_eq!(
        subject,
        &AdminSubject::Blob {
            did: AUTHOR.into(),
            cid: "bafkreiblob".into(),
            record_uri: post().uri()
        }
    );
    let s = state(&pool, rec).await;
    assert_eq!(
        (s.pushed_generation, s.pushed_applied, s.claimed),
        (1, true, false)
    );
    let at: DateTime<Utc> =
        sqlx::query_scalar("SELECT pushed_confirmed_at FROM enforcement_outbox WHERE id = $1")
            .bind(rec)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(at.timestamp(), clock.now().timestamp(), "the process clock");
    // Nothing more to do: no further call.
    p.pass().await.unwrap();
    assert_eq!(pds.calls.lock().unwrap().len(), 2);
}

/// Dead after 10 counted attempts, one per pass; a dead row is never
/// claimed again by itself; `cairn admin retry` makes it claimable.
#[crate::testing::cairn_test]
async fn a_failing_push_ends_dead_after_ten_attempts(pool: PgPool) {
    let (p, pds, _) = setup(&pool);
    *pds.push_default.lock().unwrap() = PushOutcome::Failure("400".into());
    let id = OutboxFixture::account(AUTHOR).insert(&pool).await;
    for n in 1..=10 {
        assert_eq!(p.pass().await.unwrap().pushed, 1, "one attempt per pass");
        assert_eq!(state(&pool, id).await.attempts, n);
    }
    assert!(state(&pool, id).await.dead);
    assert_eq!(p.pass().await.unwrap().pushed, 0);
    assert_eq!(pushes(&pds).len(), 10);

    *pds.push_default.lock().unwrap() = PushOutcome::Success;
    assert_eq!(retry_row(&pool, id, false).await.unwrap(), Retry::Retried);
    let s = state(&pool, id).await;
    assert_eq!((s.dead, s.attempts), (false, 0));
    p.pass().await.unwrap();
    assert_eq!(state(&pool, id).await.pushed_generation, 1);
    assert_eq!(retry_row(&pool, id, false).await.unwrap(), Retry::NotFailed);
    assert_eq!(
        retry_row(&pool, 9999, false).await.unwrap(),
        Retry::NotFound
    );
}

/// A `429` defers every row of that target without counting an attempt,
/// reconcile reads included; the limit is only ever raised. Another
/// target's rows go on.
#[crate::testing::cairn_test]
async fn a_429_defers_the_whole_target_without_counting(pool: PgPool) {
    let (p, pds, _) = setup(&pool);
    let reset = Utc::now() + TimeDelta::hours(1);
    pds.pushes
        .lock()
        .unwrap()
        .push_back(PushOutcome::RateLimited { reset: Some(reset) });
    let a = OutboxFixture::account(AUTHOR).insert(&pool).await;
    let b = OutboxFixture::record(&post(), "bafyrecord")
        .insert(&pool)
        .await;
    let c = OutboxFixture::account("did:plc:otherzaaaaaaaaaaaaaaaaaa")
        .target("did:web:else.example", "https://else.example")
        .insert(&pool)
        .await;
    let due = OutboxFixture::account("did:plc:thirdzaaaaaaaaaaaaaaaaaa")
        .confirmed(1, true)
        .insert(&pool)
        .await;
    make_due(&pool, due).await;
    p.pass().await.unwrap();
    let s = state(&pool, a).await;
    assert_eq!((s.attempts, s.pushed_generation), (0, 0), "not counted");
    assert_eq!(state(&pool, b).await.pushed_generation, 0, "deferred");
    assert_eq!(state(&pool, c).await.pushed_generation, 1, "another target");
    assert_eq!(statuses(&pds), 0, "the reconcile read is deferred too");
    let until: DateTime<Utc> = sqlx::query_scalar(
        "SELECT rate_limited_until FROM enforcement_target WHERE target_did = $1",
    )
    .bind(T_DID)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(until.timestamp(), reset.timestamp());
    // A later, shorter 429 never lowers it.
    p.rate_limit(T_DID, Some(Utc::now() + TimeDelta::minutes(1)))
        .await
        .unwrap();
    let again: DateTime<Utc> = sqlx::query_scalar(
        "SELECT rate_limited_until FROM enforcement_target WHERE target_did = $1",
    )
    .bind(T_DID)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(again, until);
    // Once it passes, the rows go.
    sqlx::query("UPDATE enforcement_target SET rate_limited_until = '-infinity'")
        .execute(&pool)
        .await
        .unwrap();
    p.pass().await.unwrap();
    assert_eq!(state(&pool, a).await.pushed_generation, 1);
    assert_eq!(state(&pool, b).await.pushed_generation, 1);
    assert_eq!(statuses(&pds), 1);
}

/// Ordering and no stall: with takedown T1's push held, a reversal (R1)
/// commits at once (its row write waits on no push), then a re-takedown
/// (T2); T1's completion misses (its generation is gone), the release
/// frees the row at once, and the next push sends T2: the PDS ends taken
/// down, matching the row.
#[crate::testing::cairn_test]
async fn t1_r1_t2_ends_taken_down_and_a_held_push_stalls_nothing(pool: PgPool) {
    let (p, pds, _) = setup(&pool);
    let gate = Arc::new(Semaphore::new(0));
    *pds.gate.lock().unwrap() = Some(gate.clone());
    let id = OutboxFixture::account(AUTHOR).insert(&pool).await;
    let pass = p.pass();
    let events = async {
        pds.entered.notified().await;
        // R1, through the reversal's own row write, while T1 is held.
        let r1 = tokio::time::timeout(Duration::from_secs(5), async {
            let mut tx = OrderedTx::begin(&pool).await.unwrap();
            lock_for_event(&mut tx, AUTHOR).await.unwrap();
            write_reversal_rows(
                &mut tx,
                crate::model::labeler::PRIMARY,
                &crate::model::subject::Enforceable::from_enforcement_row(AUTHOR, None),
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        })
        .await;
        assert!(r1.is_ok(), "the reversal committed while the push was held");
        set_desired(&pool, id, true).await; // T2
        *pds.gate.lock().unwrap() = None;
        gate.add_permits(1);
    };
    let (r, ()) = tokio::join!(pass, events);
    r.unwrap();
    let s = state(&pool, id).await;
    assert_eq!(s.generation, 3);
    assert_eq!(s.pushed_generation, 0, "T1's completion missed");
    assert!(!s.claimed, "released at once");
    p.pass().await.unwrap();
    let s = state(&pool, id).await;
    assert_eq!(
        (s.pushed_generation, s.pushed_applied, s.applied),
        (3, true, true)
    );
    assert!(pds.holds.lock().unwrap().as_ref().unwrap().applied);
}

/// Lease and late apply: T1 times out (may have been applied), so the row
/// is uncertain; R1 arrives meanwhile, so the timeout's failure does not
/// count against the new generation; R1 is pushed; then the PDS turns out
/// to hold T1 (a late apply): the reconcile read finds cairn's own
/// takedown against `applied = false`, bumps and re-pushes, and the PDS
/// ends matching cairn.
#[crate::testing::cairn_test]
async fn a_late_apply_is_found_by_reconcile_and_repushed(pool: PgPool) {
    let (p, pds, _) = setup(&pool);
    let gate = Arc::new(Semaphore::new(0));
    *pds.gate.lock().unwrap() = Some(gate.clone());
    pds.pushes
        .lock()
        .unwrap()
        .push_back(PushOutcome::MayHaveApplied("timeout".into()));
    let id = OutboxFixture::account(AUTHOR).insert(&pool).await;
    let pass = p.pass();
    let r1 = async {
        pds.entered.notified().await;
        set_desired(&pool, id, false).await;
        *pds.gate.lock().unwrap() = None;
        gate.add_permits(1);
    };
    let (r, ()) = tokio::join!(pass, r1);
    r.unwrap();
    let s = state(&pool, id).await;
    assert!(s.uncertain, "the uncertain mark holds across generations");
    assert_eq!(s.attempts, 0, "not counted against the new generation");
    // R1 is pushed (applied = false), and the PDS applies T1 late.
    p.pass().await.unwrap();
    assert_eq!(state(&pool, id).await.pushed_generation, 2);
    *pds.holds.lock().unwrap() = Some(Takedown {
        applied: true,
        r#ref: Some("CAIRN-TAKEDOWN-0-1".into()),
    });
    make_due(&pool, id).await;
    p.pass().await.unwrap();
    let s = state(&pool, id).await;
    assert_eq!(
        (s.generation, s.reconcile_attempts),
        (3, 1),
        "mismatch bumps"
    );
    assert!(s.uncertain, "the next read is deferred");
    // The re-push of applied = false; then the read matches.
    p.pass().await.unwrap();
    assert!(!pds.holds.lock().unwrap().as_ref().unwrap().applied);
    make_due(&pool, id).await;
    p.pass().await.unwrap();
    let s = state(&pool, id).await;
    assert_eq!(
        (s.pushed_generation, s.generation, s.uncertain),
        (3, 3, false)
    );
}

/// Reconcile stops: a matching read clears `uncertain_until` and the PDS
/// sees no further read; a takedown with a foreign ref on a reversed
/// account is not undone (no push), and is logged.
#[crate::testing::cairn_test]
async fn a_matching_or_foreign_read_stops_reconcile(pool: PgPool) {
    let logs = Capture::default();
    let _g = logs.install();
    let (p, pds, _) = setup(&pool);
    let id = OutboxFixture::account(AUTHOR)
        .applied(false)
        .confirmed(2, false)
        .insert(&pool)
        .await;
    make_due(&pool, id).await;
    pds.statuses
        .lock()
        .unwrap()
        .push_back(StatusOutcome::Status(Takedown {
            applied: true,
            r#ref: Some("OTHER-7".into()),
        }));
    p.pass().await.unwrap();
    let s = state(&pool, id).await;
    assert!(!s.uncertain);
    assert!(!s.pushed_applied, "cairn's own takedown is not held");
    assert_eq!(s.generation, 2, "the foreign takedown is not undone");
    assert!(logs.text().contains("pds_foreign_takedown"));
    p.pass().await.unwrap();
    assert_eq!(statuses(&pds), 1);
    assert!(pushes(&pds).is_empty());
}

/// With every reconcile read failing (or always mismatching), the row is
/// `reconcile_failed` after 10 reads, not due again, and not bumped by the
/// last mismatch; the read is deferred `30 s × 2^n`, at most 1 h. Retry
/// makes it reconcile-due.
#[crate::testing::cairn_test]
async fn ten_failed_reads_end_reconcile_failed(pool: PgPool) {
    let (p, pds, _) = setup(&pool);
    let id = OutboxFixture::account(AUTHOR)
        .confirmed(1, true)
        .insert(&pool)
        .await;
    for n in 1..=10 {
        make_due(&pool, id).await;
        pds.statuses
            .lock()
            .unwrap()
            .push_back(StatusOutcome::Failed(
                crate::clients::pds::ReadFailure::Status(500),
            ));
        p.pass().await.unwrap();
        let s = state(&pool, id).await;
        assert_eq!(s.reconcile_attempts, n);
        if n == 1 {
            let wait: f64 = sqlx::query_scalar(
                "SELECT extract(epoch FROM uncertain_until - clock_timestamp())::float8
                 FROM enforcement_outbox WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert!((25.0..=31.0).contains(&wait), "{wait}");
        }
    }
    let s = state(&pool, id).await;
    assert!(s.reconcile_failed && !s.uncertain);
    assert_eq!(s.generation, 1);
    p.pass().await.unwrap();
    assert_eq!(statuses(&pds), 10, "not due again");
    assert_eq!(retry_row(&pool, id, false).await.unwrap(), Retry::Retried);
    p.pass().await.unwrap();
    assert_eq!(statuses(&pds), 11, "retry made it reconcile-due");

    // A row mismatching at its limit is not bumped.
    let m = OutboxFixture::account("did:plc:mzaaaaaaaaaaaaaaaaaaaaaa")
        .confirmed(1, true)
        .insert(&pool)
        .await;
    sqlx::query("UPDATE enforcement_outbox SET reconcile_attempts = 9 WHERE id = $1")
        .bind(m)
        .execute(&pool)
        .await
        .unwrap();
    make_due(&pool, m).await;
    pds.statuses
        .lock()
        .unwrap()
        .push_back(StatusOutcome::Status(Takedown {
            applied: false,
            r#ref: None,
        }));
    p.pass().await.unwrap();
    let s = state(&pool, m).await;
    assert!(s.reconcile_failed);
    assert_eq!(s.generation, 1, "no bump at the limit");
}

/// `cairn admin retry` refuses a frozen row, and inside the restore window
/// a row whose desired state is `applied = false` unless forced; `--target`
/// retries every other failed row of the target.
#[crate::testing::cairn_test]
async fn retry_refuses_frozen_rows_and_lifts_in_the_window(pool: PgPool) {
    let frozen = OutboxFixture::account(AUTHOR).insert(&pool).await;
    let lift = OutboxFixture::account("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa")
        .applied(false)
        .insert(&pool)
        .await;
    let down = OutboxFixture::account("did:plc:czaaaaaaaaaaaaaaaaaaaaaa")
        .insert(&pool)
        .await;
    sqlx::query("UPDATE enforcement_outbox SET dead = true, attempts = 10")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE enforcement_outbox SET restore_frozen = true WHERE id = $1")
        .bind(frozen)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         VALUES ('restore_at', to_jsonb((clock_timestamp() - interval '1 day')::text),
                 clock_timestamp())",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(retry_row(&pool, frozen, true).await.unwrap(), Retry::Frozen);
    assert_eq!(
        retry_row(&pool, lift, false).await.unwrap(),
        Retry::RestoreWindow
    );
    let t = retry_target(&pool, T_DID, false).await.unwrap();
    assert_eq!(t.retried, vec![down]);
    assert_eq!((t.frozen, t.restore_window), (1, 1));
    let logs = Capture::default();
    let _g = logs.install();
    assert_eq!(retry_row(&pool, lift, true).await.unwrap(), Retry::Retried);
    assert!(logs.text().contains("outbox_retry"));
    assert!(logs.text().contains("forced=true"), "{}", logs.text());
    // Past the window, no force is needed.
    sqlx::query(
        "UPDATE service_state SET value = to_jsonb((clock_timestamp() - interval '8 days')::text)
         WHERE key = 'restore_at'",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE enforcement_outbox SET dead = true WHERE id = $1")
        .bind(lift)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(retry_row(&pool, lift, false).await.unwrap(), Retry::Retried);
}

/// A claimed row is not claimed again within its lease; a claim whose lease
/// passed (a crashed worker) is claimable.
#[crate::testing::cairn_test]
async fn the_lease_keeps_a_row_to_one_worker(pool: PgPool) {
    let id = OutboxFixture::account(AUTHOR).insert(&pool).await;
    let first = claim(&pool, &[]).await.unwrap().unwrap();
    assert_eq!(first.id, id);
    assert!(claim(&pool, &[]).await.unwrap().is_none());
    sqlx::query(
        "UPDATE enforcement_outbox SET claimed_until = clock_timestamp() - interval '1 second'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let second = claim(&pool, &[]).await.unwrap().unwrap();
    assert_ne!(first.token, second.token);
    // The first worker's late completion misses: its token is gone.
    let (p, _, _) = setup(&pool);
    p.release(&first).await.unwrap();
    assert!(state(&pool, id).await.claimed, "the stale release missed");
}
