//! The reversal order, the negation release and the author-account hold.

use sqlx::PgPool;

use super::*;
use crate::auth::key::SigningKey;
use crate::model::events::{EventType, write_event};
use crate::model::labels::active_rows;
use crate::outbox::rows::{
    CoveredSet, Takedown, Target, TargetMatch, write_reversal_rows, write_takedown_rows,
};
use crate::testing::OutboxFixture;
use crate::testing::log_capture::Capture;

const PUB: &str = "did:web:mod.example";
const PRIV: &str = "did:web:labels-kryphocron.mod.example";
const AUTHOR: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
const MOD: &str = "did:plc:moderatorzaaaaaaaaaaaaaa";

fn labelers() -> Labelers {
    Labelers::new(
        PUB,
        Arc::new(SigningKey::from_bytes([7; 32])),
        PRIV,
        Arc::new(SigningKey::from_bytes([9; 32])),
    )
}

fn post_uri() -> String {
    format!("at://{AUTHOR}/app.bsky.feed.post/3kpost")
}

fn kryphocron_uri() -> String {
    format!("at://{AUTHOR}/tools.kryphocron.feed.postPrivate/3kpriv")
}

fn matched() -> TargetMatch {
    TargetMatch::Matched(Target {
        url: "https://pds.example".into(),
        did: "did:web:pds.example".into(),
    })
}

/// A takedown on the event path: event, labels, rows, pending deleted.
async fn takedown(pool: &PgPool, subject: &Subject, target: &TargetMatch, duration: Option<i32>) {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    if let Some(u) = subject.uri() {
        tx.lock_uri(&u).await.unwrap();
    }
    let mut ev = Event::new(EventType::Takedown, subject.clone(), MOD);
    ev.duration_in_hours = duration;
    if subject.is_record() {
        ev.subject_cid = Some("bafyreicid".into());
    }
    let w = write_event(&mut tx, &ev).await.unwrap();
    let labels = emit_for_event(&mut tx, &labelers(), &ev, &w).await.unwrap();
    let covered = CoveredSet::default();
    write_takedown_rows(
        &mut tx,
        target,
        &[],
        &Takedown {
            labeler_id: crate::model::labeler::PRIMARY,
            subject: &subject.enforceable().unwrap(),
            record_cid: ev.subject_cid.as_deref(),
            event_id: w.event_id,
            suspend: duration.is_some() && !subject.is_record(),
            covered: &covered,
        },
    )
    .await
    .unwrap();
    delete_for_takedown(
        &mut tx,
        crate::model::labeler::PRIMARY,
        &subject.enforceable().unwrap(),
        &labels[0].label.src,
        duration.is_none() || subject.is_record(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

/// A reversal on the event path.
async fn reverse(pool: &PgPool, subject: &Subject) -> (i64, Reversal) {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    if let Some(u) = subject.uri() {
        tx.lock_uri(&u).await.unwrap();
    }
    let ev = Event::new(EventType::ReverseTakedown, subject.clone(), MOD);
    let w = write_event(&mut tx, &ev).await.unwrap();
    let e = subject.enforceable().unwrap();
    let rows = write_reversal_rows(&mut tx, crate::model::labeler::PRIMARY, &e)
        .await
        .unwrap();
    let r = defer_or_negate(&mut tx, &labelers(), &ev, &e, &w, &rows)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    (w.event_id, r)
}

async fn active(pool: &PgPool, src: &str, uri: &str) -> Vec<String> {
    let mut c = pool.acquire().await.unwrap();
    active_rows(&mut c, src, uri, &[], None)
        .await
        .unwrap()
        .into_iter()
        .map(|(_, v)| v)
        .collect()
}

async fn pending(pool: &PgPool) -> Vec<(String, i64)> {
    sqlx::query_as("SELECT kind, outbox_row_id FROM label_negation_pending ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// Confirm every row of the DID at its generation with `applied`.
async fn confirm(pool: &PgPool, did: &str) {
    sqlx::query(
        "UPDATE enforcement_outbox SET pushed_generation = generation, pushed_applied = applied
         WHERE did = $1",
    )
    .bind(did)
    .execute(pool)
    .await
    .unwrap();
}

async fn note(pool: &PgPool, subject: &Subject) -> Option<PendingNote> {
    let mut c = pool.acquire().await.unwrap();
    pending_note(&mut c, &subject.enforceable().unwrap())
        .await
        .unwrap()
}

/// A reversal that bumps a row defers its negation: the status reads
/// reversed, a pending entry exists, `!takedown` stays active, and the
/// panel says so. A confirmed-but-uncertain row is not released; once
/// confirmed, the negation is written (stamped by the release's own clock)
/// and the entry is gone.
#[crate::testing::cairn_test]
async fn a_bumping_reversal_waits_for_the_pds(pool: PgPool) {
    let subject = Subject::record(&post_uri()).unwrap();
    takedown(&pool, &subject, &matched(), None).await;
    confirm(&pool, AUTHOR).await;
    let (rev, r) = reverse(&pool, &subject).await;
    assert_eq!(r, Reversal::Deferred(1));
    let takendown: bool = sqlx::query_scalar(
        "SELECT takendown FROM moderation_subject_status WHERE record_path <> ''",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!takendown, "the status reads reversed");
    assert_eq!(active(&pool, PUB, &post_uri()).await, ["!takedown"]);
    assert_eq!(note(&pool, &subject).await, Some(PendingNote::WaitsForPds));
    assert_eq!(PendingNote::WaitsForPds.text(), WAITS_FOR_PDS);

    // Not yet pushed: waiting.
    assert!(release_pass(&pool, &labelers()).await.unwrap().is_empty());
    // Confirmed, but an earlier push may still land: waiting.
    confirm(&pool, AUTHOR).await;
    sqlx::query(
        "UPDATE enforcement_outbox SET uncertain_until = clock_timestamp() + interval '1 minute'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(release_pass(&pool, &labelers()).await.unwrap().is_empty());
    sqlx::query("UPDATE enforcement_outbox SET uncertain_until = '-infinity'")
        .execute(&pool)
        .await
        .unwrap();
    let before: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let done = release_pass(&pool, &labelers()).await.unwrap();
    assert_eq!(done.len(), 1);
    let (
        id,
        Released::Negated {
            labels,
            unconfirmed,
        },
    ) = &done[0]
    else {
        panic!("{done:?}")
    };
    assert_eq!(*id, rev);
    assert!(!unconfirmed);
    assert_eq!(labels.len(), 1);
    assert!(labels[0].label.neg);
    assert_eq!(labels[0].event_id, Some(rev));
    let cts = chrono::DateTime::parse_from_rfc3339(&labels[0].label.cts).unwrap();
    assert!(
        cts >= before - chrono::TimeDelta::milliseconds(1),
        "the release's clock"
    );
    assert!(active(&pool, PUB, &post_uri()).await.is_empty());
    assert!(pending(&pool).await.is_empty());
    assert_eq!(note(&pool, &subject).await, None);
    // The released negation opened the post's re-index check, at
    // the negation's label time.
    let check: (
        Option<String>,
        i64,
        chrono::DateTime<chrono::Utc>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT subject_uri, negation_label_id, negated_at, outcome FROM prism_reindex_check",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (check.0.as_deref(), check.1, check.3),
        (Some(post_uri().as_str()), labels[0].id, None)
    );
    assert_eq!(check.2, cts.with_timezone(&chrono::Utc));
}

/// A re-takedown before the confirmation deletes the pending entry and no
/// negation is written; a release that finds a later takedown deletes the
/// entries and negates nothing.
#[crate::testing::cairn_test]
async fn a_later_takedown_supersedes_the_pending_negation(pool: PgPool) {
    let subject = Subject::record(&post_uri()).unwrap();
    takedown(&pool, &subject, &matched(), None).await;
    reverse(&pool, &subject).await;
    assert_eq!(pending(&pool).await.len(), 1);
    takedown(&pool, &subject, &matched(), None).await;
    assert!(pending(&pool).await.is_empty(), "the takedown deleted it");
    confirm(&pool, AUTHOR).await;
    assert!(release_pass(&pool, &labelers()).await.unwrap().is_empty());
    assert_eq!(active(&pool, PUB, &post_uri()).await, ["!takedown"]);

    // The re-check inside the release itself.
    let (rev, _) = reverse(&pool, &subject).await;
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_uri(&post_uri()).await.unwrap();
    let ev = Event::new(EventType::Takedown, subject.clone(), MOD);
    write_event(&mut tx, &ev).await.unwrap();
    tx.commit().await.unwrap();
    confirm(&pool, AUTHOR).await;
    assert_eq!(
        release(&pool, &labelers(), rev).await.unwrap(),
        Released::Superseded
    );
    assert!(pending(&pool).await.is_empty());
}

/// A push that goes `dead` releases the negation with
/// `negation_released_unconfirmed`, and the panel says the PDS did not
/// confirm. A reversal with no row, or of a row already lifted, negates in
/// its own transaction.
#[crate::testing::cairn_test]
async fn dead_releases_unconfirmed_and_label_only_negates_at_once(pool: PgPool) {
    let logs = Capture::default();
    let _g = logs.install();
    let subject = Subject::record(&post_uri()).unwrap();
    takedown(&pool, &subject, &matched(), None).await;
    reverse(&pool, &subject).await;
    sqlx::query("UPDATE enforcement_outbox SET dead = true")
        .execute(&pool)
        .await
        .unwrap();
    let done = release_pass(&pool, &labelers()).await.unwrap();
    assert!(matches!(
        done[0].1,
        Released::Negated {
            unconfirmed: true,
            ..
        }
    ));
    assert!(logs.text().contains("negation_released_unconfirmed"));
    assert_eq!(note(&pool, &subject).await, Some(PendingNote::Unconfirmed));

    // Label-only (no row): negated at once, no entry.
    let other = Subject::record(&format!("at://{AUTHOR}/app.bsky.feed.post/3other")).unwrap();
    takedown(
        &pool,
        &other,
        &TargetMatch::Unmatched { pds_url: None },
        None,
    )
    .await;
    let (_, r) = reverse(&pool, &other).await;
    assert!(matches!(r, Reversal::Negated(ref l) if l.len() == 1));
    assert!(pending(&pool).await.is_empty());
}

/// A reversal that bumped account rows at two targets is released only once
/// both are releasable; an account reversal's `!suspend` waits the same way.
#[crate::testing::cairn_test]
async fn every_entry_must_be_releasable(pool: PgPool) {
    let account = Subject::account(AUTHOR).unwrap();
    takedown(&pool, &account, &matched(), Some(24)).await;
    OutboxFixture::account(AUTHOR)
        .target("did:web:old.example", "https://old.example")
        .confirmed(1, true)
        .insert(&pool)
        .await;
    confirm(&pool, AUTHOR).await;
    let (_, r) = reverse(&pool, &account).await;
    assert_eq!(r, Reversal::Deferred(2));
    sqlx::query(
        "UPDATE enforcement_outbox SET pushed_generation = generation, pushed_applied = false
         WHERE target_did = 'did:web:pds.example'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(release_pass(&pool, &labelers()).await.unwrap().is_empty());
    assert_eq!(active(&pool, PUB, AUTHOR).await, ["!suspend"]);
    confirm(&pool, AUTHOR).await;
    assert_eq!(release_pass(&pool, &labelers()).await.unwrap().len(), 1);
    assert!(active(&pool, PUB, AUTHOR).await.is_empty());
}

/// A record reversal while its author's account is suspended at a
/// target (a `!suspend`, no `!takedown` on the DID) is held behind the
/// account row, whatever its own row did; the hold stays while the account
/// row is `dead` with desired `applied = true`, and ends when the account
/// row is confirmed lifted. With the DID carrying an active `!takedown`
/// nothing holds. A kryphocron record's hold reads the DID on the public
/// labeler.
#[crate::testing::cairn_test]
async fn a_record_reversal_waits_for_the_authors_account_restriction(pool: PgPool) {
    let account = Subject::account(AUTHOR).unwrap();
    let kryphocron = Subject::record(&kryphocron_uri()).unwrap();
    takedown(&pool, &account, &matched(), Some(24)).await;
    takedown(
        &pool,
        &kryphocron,
        &TargetMatch::Unmatched { pds_url: None },
        None,
    )
    .await;
    let (_, r) = reverse(&pool, &kryphocron).await;
    assert_eq!(r, Reversal::Deferred(1));
    assert_eq!(pending(&pool).await[0].0, "author_account");
    assert_eq!(
        note(&pool, &kryphocron).await,
        Some(PendingNote::WaitsForAccount)
    );
    assert_eq!(active(&pool, PRIV, &kryphocron_uri()).await, ["!takedown"]);
    sqlx::query("UPDATE enforcement_outbox SET dead = true WHERE kind = 'account'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        release_pass(&pool, &labelers()).await.unwrap().is_empty(),
        "a dead suspension still stands"
    );
    // The suspension is reversed and confirmed lifted.
    sqlx::query("UPDATE enforcement_outbox SET dead = false WHERE kind = 'account'")
        .execute(&pool)
        .await
        .unwrap();
    reverse(&pool, &account).await;
    confirm(&pool, AUTHOR).await;
    let done = release_pass(&pool, &labelers()).await.unwrap();
    assert_eq!(done.len(), 2, "the account's and the record's");
    assert!(active(&pool, PRIV, &kryphocron_uri()).await.is_empty());

    // With an active !takedown on the DID, a record reversal is not held.
    let post = Subject::record(&post_uri()).unwrap();
    takedown(&pool, &account, &matched(), None).await;
    takedown(
        &pool,
        &post,
        &TargetMatch::Unmatched { pds_url: None },
        None,
    )
    .await;
    let (_, r) = reverse(&pool, &post).await;
    assert!(matches!(r, Reversal::Negated(_)), "{r:?}");
}

/// The same with a PDS-target record: while the record's own push is
/// unconfirmed the panel waits for the PDS; once it confirms and only the
/// author's suspension holds, the panel names the account restriction.
#[crate::testing::cairn_test]
async fn a_confirmed_record_held_by_the_suspension_names_the_account(pool: PgPool) {
    let account = Subject::account(AUTHOR).unwrap();
    let post = Subject::record(&post_uri()).unwrap();
    takedown(&pool, &post, &matched(), None).await;
    takedown(&pool, &account, &matched(), Some(168)).await;
    confirm(&pool, AUTHOR).await;
    let (_, r) = reverse(&pool, &post).await;
    assert_eq!(r, Reversal::Deferred(2));
    assert_eq!(note(&pool, &post).await, Some(PendingNote::WaitsForPds));
    sqlx::query(
        "UPDATE enforcement_outbox SET pushed_generation = generation, pushed_applied = applied
         WHERE kind = 'record'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(release_pass(&pool, &labelers()).await.unwrap().is_empty());
    assert_eq!(note(&pool, &post).await, Some(PendingNote::WaitsForAccount));
    assert_eq!(PendingNote::WaitsForAccount.text(), WAITS_FOR_ACCOUNT);
}

/// A pending entry about a stored subject no live constructor takes (a
/// record of an excluded collection on a 1 900-byte `did:web`) is rebuilt
/// as stored and released, not refused and retried.
#[crate::testing::cairn_test]
async fn a_stored_subjects_entry_is_released(pool: PgPool) {
    let did = format!("did:web:{}", "a".repeat(1900));
    let s = crate::testing::TestSubject::record(&did, "app.nearhorizon.feed.post", "1");
    let reversal = crate::testing::EventFixture::new("modEventReverseTakedown", &s)
        .by(MOD)
        .insert(&pool)
        .await;
    sqlx::query(
        "INSERT INTO label_negation_pending
             (kind, subject_did, subject_uri, reversal_event_id, outbox_row_id,
              generation_at_reversal, created_at, labeler_id)
         VALUES ('own', $1, $2, $3, 0, 1, clock_timestamp(), 1)",
    )
    .bind(&did)
    .bind(format!("at://{did}/app.nearhorizon.feed.post/1"))
    .bind(reversal)
    .execute(&pool)
    .await
    .unwrap();
    let out = release(&pool, &labelers(), reversal).await.unwrap();
    assert!(matches!(out, Released::Negated { .. }), "{out:?}");
    assert!(pending(&pool).await.is_empty());
}
