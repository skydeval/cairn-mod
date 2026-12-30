//! The timed reverser, including a skewed host clock.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use sqlx::PgPool;

use super::*;
use crate::auth::key::SigningKey;
use crate::model::labels::{active_rows, emit_for_event};
use crate::model::snapshot::takedown_reread;
use crate::outbox::rows::{CoveredSet, Takedown, Target, TargetMatch, write_takedown_rows};
use crate::testing::log_capture::Capture;
use crate::testing::skew;

const PUB: &str = "did:web:mod.example";
const PRIV: &str = "did:web:labels-kryphocron.mod.example";
const SERVICE: &str = "did:web:mod.example";
const AUTHOR: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
const MOD: &str = "did:plc:moderatorzaaaaaaaaaaaaaa";
const MUTER: &str = "did:plc:muterzaaaaaaaaaaaaaaaaaa";

fn labelers() -> Labelers {
    Labelers::new(
        PUB,
        Arc::new(SigningKey::from_bytes([7; 32])),
        PRIV,
        Arc::new(SigningKey::from_bytes([9; 32])),
    )
}

fn reverser(pool: &PgPool) -> Reverser {
    Reverser {
        pool: pool.clone(),
        labelers: labelers(),
        service_did: SERVICE.to_owned(),
        pusher: None,
    }
}

fn account() -> Subject {
    Subject::account(AUTHOR).unwrap()
}

/// An event on the normal path: event, labels and (for a takedown at a
/// target) the account row.
async fn event(
    pool: &PgPool,
    kind: EventType,
    by: &str,
    duration: Option<i32>,
    target: Option<&TargetMatch>,
) {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    let mut ev = Event::new(kind, account(), by);
    ev.duration_in_hours = duration;
    let w = write_event(&mut tx, &ev).await.unwrap();
    emit_for_event(&mut tx, &labelers(), &ev, &w).await.unwrap();
    if let Some(t) = target {
        write_takedown_rows(
            &mut tx,
            t,
            &[],
            &Takedown {
                labeler_id: crate::model::labeler::PRIMARY,
                subject: &crate::model::subject::Enforceable::from_enforcement_row(AUTHOR, None),
                record_cid: None,
                event_id: w.event_id,
                suspend: duration.is_some(),
                covered: &CoveredSet::default(),
            },
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
}

async fn expire(pool: &PgPool) {
    sqlx::query(
        "UPDATE moderation_subject_status
         SET suspend_until = CASE WHEN suspend_until IS NOT NULL
                                  THEN clock_timestamp() - interval '1 second' END,
             mute_until = CASE WHEN mute_until IS NOT NULL
                               THEN clock_timestamp() - interval '1 second' END",
    )
    .execute(pool)
    .await
    .unwrap();
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct St {
    takendown: bool,
    suspend_until: Option<DateTime<Utc>>,
    mute_until: Option<DateTime<Utc>>,
}

async fn status(pool: &PgPool) -> St {
    sqlx::query_as(
        "SELECT takendown, suspend_until, mute_until FROM moderation_subject_status
         WHERE did = $1 AND record_path = ''",
    )
    .bind(AUTHOR)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// `(action, created_by, comment)` of every event, in order.
async fn events(pool: &PgPool) -> Vec<(String, String, Option<String>)> {
    sqlx::query_as("SELECT action, created_by, comment FROM moderation_event ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

async fn active(pool: &PgPool) -> Vec<String> {
    let mut c = pool.acquire().await.unwrap();
    active_rows(&mut c, PUB, AUTHOR, &[], None)
        .await
        .unwrap()
        .into_iter()
        .map(|(_, val)| val)
        .collect()
}

/// A takedown with `durationInHours` 0 is permanent, so
/// the reverser never reverses it; and as the originator of a timed
/// reversal it never counts as "a takedown that carried a duration".
#[crate::testing::cairn_test]
async fn a_zero_duration_takedown_is_never_reversed(pool: PgPool) {
    event(&pool, EventType::Takedown, MOD, Some(0), None).await;
    assert_eq!(active(&pool).await, ["!takedown"]);
    assert_eq!(status(&pool).await.suspend_until, None);
    expire(&pool).await;
    let r = reverser(&pool);
    assert_eq!(r.pass().await.unwrap(), ReverserReport::default());
    assert!(status(&pool).await.takendown, "still taken down");
    assert_eq!(events(&pool).await.len(), 1);

    // Under an older row with a due `suspend_until` (none can be written now),
    // the 0-hour takedown is not taken as its originator: the orphan path.
    sqlx::query(
        "UPDATE moderation_subject_status SET suspend_until = clock_timestamp() - interval '1 minute'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let report = r.pass().await.unwrap();
    assert_eq!((report.reversed, report.orphans), (1, 1));
    let last = events(&pool).await.pop().unwrap();
    assert_eq!(
        (last.0.as_str(), last.1.as_str()),
        ("modEventReverseTakedown", SERVICE)
    );
}

/// A 1 h takedown and a mute on one subject, both expired, are both
/// reversed on the next tick, each as its own originator and through the
/// normal path (the `!suspend` negated on the public labeler); the pass
/// after finds nothing.
#[crate::testing::cairn_test]
async fn an_expired_suspension_and_mute_are_both_reversed(pool: PgPool) {
    event(&pool, EventType::Mute, MUTER, Some(24), None).await;
    event(&pool, EventType::Takedown, MOD, Some(1), None).await;
    assert_eq!(active(&pool).await, ["!suspend"]);
    let r = reverser(&pool);
    assert_eq!(
        r.pass().await.unwrap(),
        ReverserReport::default(),
        "not yet due"
    );
    expire(&pool).await;
    let report = r.pass().await.unwrap();
    assert_eq!((report.reversed, report.unmuted, report.orphans), (1, 1, 0));
    assert_eq!(
        status(&pool).await,
        St {
            takendown: false,
            suspend_until: None,
            mute_until: None
        }
    );
    let ev = events(&pool).await;
    assert_eq!(
        ev[2..],
        [
            (
                "modEventReverseTakedown".to_owned(),
                MOD.to_owned(),
                Some(COMMENT.to_owned())
            ),
            ("modEventUnmute".to_owned(), MUTER.to_owned(), None),
        ]
    );
    assert!(
        active(&pool).await.is_empty(),
        "the suspension's label is negated"
    );
    assert_eq!(r.pass().await.unwrap(), ReverserReport::default());
}

/// A suspension that ends on its own has served its term: the timed
/// reversal carries no strike fields, and the takedown's strikes stay
/// active (only a manual reversal takes them off).
#[crate::testing::cairn_test]
async fn a_timed_reversal_keeps_the_takedowns_strikes(pool: PgPool) {
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    let mut ev = Event::new(EventType::Takedown, account(), MOD);
    ev.duration_in_hours = Some(168);
    ev.strike_count = Some(3);
    let w = write_event(&mut tx, &ev).await.unwrap();
    emit_for_event(&mut tx, &labelers(), &ev, &w).await.unwrap();
    tx.commit().await.unwrap();
    expire(&pool).await;
    assert_eq!(reverser(&pool).pass().await.unwrap().reversed, 1);
    assert!(!status(&pool).await.takendown);
    let rev: Option<i32> = sqlx::query_scalar(
        "SELECT strike_count FROM moderation_event WHERE action = 'modEventReverseTakedown'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(rev, None, "no strike fields on the timed reversal");
    assert_eq!(
        crate::ui::strikes::live_active(&pool, crate::model::labeler::PRIMARY, AUTHOR)
            .await
            .unwrap(),
        3,
        "the strikes stay"
    );
}

/// A later permanent takedown (after the timed one was lifted by hand)
/// leaves `suspend_until` null: never reversed.
#[crate::testing::cairn_test]
async fn a_later_permanent_takedown_is_not_reversed(pool: PgPool) {
    event(&pool, EventType::Takedown, MOD, Some(1), None).await;
    event(&pool, EventType::ReverseTakedown, MOD, None, None).await;
    event(&pool, EventType::Takedown, MOD, None, None).await;
    assert_eq!(status(&pool).await.suspend_until, None);
    expire(&pool).await;
    assert_eq!(reverser(&pool).pass().await.unwrap().reversed, 0);
    assert!(status(&pool).await.takendown);
}

/// No originating takedown with a duration: the service DID reverses it,
/// logged `scheduled_reversal_orphan`; the expired value is not left.
#[crate::testing::cairn_test]
async fn an_orphan_is_reversed_as_the_service(pool: PgPool) {
    let cap = Capture::default();
    let _g = cap.install();
    event(&pool, EventType::Takedown, MOD, None, None).await;
    sqlx::query(
        "UPDATE moderation_subject_status SET suspend_until = clock_timestamp() - interval '1 minute'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let report = reverser(&pool).pass().await.unwrap();
    assert_eq!((report.reversed, report.orphans), (1, 1));
    assert!(cap.text().contains("scheduled_reversal_orphan"));
    assert_eq!(events(&pool).await[1].1, SERVICE);
    assert!(!status(&pool).await.takendown);
}

/// While `timed_reversals_held_after_restore` is set nothing is reversed;
/// once cleared the due reversal runs on the next tick.
#[crate::testing::cairn_test]
async fn the_timed_hold_stops_the_reverser(pool: PgPool) {
    event(&pool, EventType::Takedown, MOD, Some(1), None).await;
    expire(&pool).await;
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at) VALUES ($1, 'true'::jsonb, clock_timestamp())",
    )
    .bind(TIMED_HOLD_KEY)
    .execute(&pool)
    .await
    .unwrap();
    let r = reverser(&pool);
    assert!(r.pass().await.unwrap().held);
    assert!(status(&pool).await.takendown);
    sqlx::query("DELETE FROM service_state WHERE key = $1")
        .bind(TIMED_HOLD_KEY)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(r.pass().await.unwrap().reversed, 1);
}

/// With a PDS target (any mode) the timed reversal delivers the PDS
/// reversal: the account row's desired state is lifted and the negation
/// waits for its push, and the pusher is kicked.
#[crate::testing::cairn_test]
async fn a_suspension_at_a_target_reverses_its_account_row(pool: PgPool) {
    let target = TargetMatch::Matched(Target {
        url: "https://pds.example".into(),
        did: "did:web:pds.example".into(),
    });
    event(&pool, EventType::Takedown, MOD, Some(1), Some(&target)).await;
    sqlx::query(
        "UPDATE enforcement_outbox SET pushed_generation = generation, pushed_applied = true",
    )
    .execute(&pool)
    .await
    .unwrap();
    expire(&pool).await;
    let mut r = reverser(&pool);
    let handle = PusherHandle::new();
    r.pusher = Some(handle.clone());
    assert_eq!(r.pass().await.unwrap().reversed, 1);
    let (applied, gen_ahead): (bool, bool) = sqlx::query_as(
        "SELECT applied, generation > pushed_generation FROM enforcement_outbox WHERE kind = 'account'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (applied, gen_ahead),
        (false, true),
        "a reversal push is due"
    );
    let pending: i64 = sqlx::query_scalar("SELECT count(*) FROM label_negation_pending")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(pending, 1, "the negation waits for the PDS");
    assert_eq!(active(&pool).await, ["!suspend"]);
}

const POST: &str = "at://did:plc:authorzaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3kreverse2222";
const CID: &str = "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm";

fn matched() -> TargetMatch {
    TargetMatch::Matched(Target {
        url: "https://pds.example".into(),
        did: "did:web:pds.example".into(),
    })
}

/// A 1 h takedown of `subject` at a matched target, covering [`CID`] for a
/// record, with `flag_uri` re-read flagged as its takedown would.
async fn timed_takedown(pool: &PgPool, subject: &Subject, flag_uri: &str) {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    let uri = subject.uri();
    if let Some(u) = &uri {
        tx.lock_uri(u).await.unwrap();
    }
    let mut ev = Event::new(EventType::Takedown, subject.clone(), MOD);
    ev.duration_in_hours = Some(1);
    let covered = if uri.is_some() {
        ev.blob_cids = vec![CID.to_owned()];
        CoveredSet {
            versions: 1,
            cids: [CID.to_owned()].into(),
        }
    } else {
        CoveredSet::default()
    };
    let w = write_event(&mut tx, &ev).await.unwrap();
    emit_for_event(&mut tx, &labelers(), &ev, &w).await.unwrap();
    write_takedown_rows(
        &mut tx,
        &matched(),
        &[],
        &Takedown {
            labeler_id: crate::model::labeler::PRIMARY,
            subject: &crate::model::subject::Enforceable::from_enforcement_row(
                AUTHOR,
                uri.as_deref(),
            ),
            record_cid: None,
            event_id: w.event_id,
            suspend: uri.is_none(),
            covered: &covered,
        },
    )
    .await
    .unwrap();
    let conn = tx.after_chain_tip().unwrap();
    takedown_reread::flag(conn, flag_uri, AUTHOR, true)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn flagged(pool: &PgPool, uri: &str) -> bool {
    let mut c = pool.acquire().await.unwrap();
    takedown_reread::flag_state(&mut c, uri)
        .await
        .unwrap()
        .is_some()
}

/// A timed record reversal runs emitEvent's reversal steps: its event
/// carries the CIDs of the blob rows listing the URI, the blob row is
/// lifted, and the URI's takedown re-read flag is cleared.
#[crate::testing::cairn_test]
async fn a_timed_record_reversal_carries_its_blob_cids_and_clears_its_flag(pool: PgPool) {
    let subject = Subject::record(POST).unwrap();
    timed_takedown(&pool, &subject, POST).await;
    assert!(flagged(&pool, POST).await);
    expire(&pool).await;
    assert_eq!(reverser(&pool).pass().await.unwrap().reversed, 1);
    let cids: Vec<String> = sqlx::query_scalar(
        "SELECT subject_blob_cids FROM moderation_event WHERE action = 'modEventReverseTakedown'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(cids, [CID], "the reversal's own subjectBlobCids");
    let status_cids: Vec<String> = sqlx::query_scalar(
        "SELECT blob_cids FROM moderation_subject_status WHERE did = $1 AND record_path <> ''",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(status_cids, [CID]);
    let blob_applied: bool =
        sqlx::query_scalar("SELECT applied FROM enforcement_outbox WHERE kind = 'blob'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!blob_applied, "the blob row is lifted");
    assert!(!flagged(&pool, POST).await, "the re-read flag is cleared");
}

/// A timed account reversal clears the re-read flags its takedown
/// set (`clear_account`), and its event carries no blob list.
#[crate::testing::cairn_test]
async fn a_timed_account_reversal_clears_its_reread_flags(pool: PgPool) {
    timed_takedown(&pool, &account(), POST).await;
    assert!(flagged(&pool, POST).await);
    expire(&pool).await;
    assert_eq!(reverser(&pool).pass().await.unwrap().reversed, 1);
    let cids: Vec<String> = sqlx::query_scalar(
        "SELECT subject_blob_cids FROM moderation_event WHERE action = 'modEventReverseTakedown'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(cids.is_empty());
    assert!(!flagged(&pool, POST).await, "the re-read flag is cleared");
}

/// With the app host's clock 5 minutes off either
/// way, expiry fires at the database-clock instant.
#[crate::testing::cairn_test]
async fn expiry_follows_the_database_clock_on_a_skewed_host(pool: PgPool) {
    let url = crate::testing::db_url(&pool).await;
    for offset in skew::SKEWS {
        sqlx::query("TRUNCATE moderation_event, moderation_subject_status, inbox_notification, tracked_account, label CASCADE")
            .execute(&pool)
            .await
            .unwrap();
        skew::run_skewed("workers::reverser::tests::skewed_child", offset, &url);
    }
}

#[tokio::test]
#[ignore = "run by expiry_follows_the_database_clock_on_a_skewed_host in a child process"]
async fn skewed_child() {
    let Some((url, offset)) = skew::child_env() else {
        return;
    };
    let pool = crate::db::connect(&url).await.unwrap();
    skew::assert_skewed(&pool, offset).await;
    event(&pool, EventType::Takedown, MOD, Some(1), None).await;
    sqlx::query(
        "UPDATE moderation_subject_status SET suspend_until = clock_timestamp() + interval '2 seconds'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let r = reverser(&pool);
    assert_eq!(
        r.pass().await.unwrap().reversed,
        0,
        "not yet on the database clock"
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        r.pass().await.unwrap().reversed,
        1,
        "due on the database clock"
    );
    skew::ok();
}

/// More rows than one page that always fail do not keep a later one from
/// being reversed in the same pass.
#[crate::testing::cairn_test]
async fn rows_that_fail_hold_up_no_later_one(pool: PgPool) {
    sqlx::raw_sql(
        "CREATE FUNCTION refuse_stuck() RETURNS trigger LANGUAGE plpgsql AS
             $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
         CREATE TRIGGER refuse_stuck BEFORE INSERT ON moderation_event
             FOR EACH ROW WHEN (NEW.subject_did LIKE 'did:plc:stuck%')
             EXECUTE FUNCTION refuse_stuck();",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO moderation_subject_status
             (did, review_state, takendown, suspend_until, created_at, updated_at)
         SELECT 'did:plc:stuck' || lpad(translate(n::text, '0189', 'abcd'), 19, 'z'), 'closed',
                true, clock_timestamp(), clock_timestamp(), clock_timestamp()
         FROM generate_series(1, $1) n",
    )
    .bind(BATCH + 5)
    .execute(&pool)
    .await
    .unwrap();
    event(&pool, EventType::Takedown, MOD, Some(1), None).await;
    expire(&pool).await;
    let report = reverser(&pool).pass().await.unwrap();
    assert_eq!(report.reversed, 1);
    assert!(!status(&pool).await.takendown);
}
