//! Takedown re-reads at the relay consumer ( "takedown
//! re-reads", "Which relay rows are evidence", "The flag's floor";
//! "the relay stub then comes back and replays B's commit", "the
//! relay stub delivering the commit without its block", "deleted under a
//! takedown"): every relay copy written runs the failing-mark hook.

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::PgPool;

use super::apply::apply_commit;
use super::chain::tid_at;
use super::frame::Action;
use super::tests::verifying_resolver;
use super::tests::{DID, R1, author, idle_resolver, path, post, track, tracked_set, uri};
use super::tracked::TrackedSet;
use crate::clients::did::DidResolver;
use crate::model::snapshot::takedown_reread::{self as tr, Note};

/// A rev `secs` from now, on the author's clock.
fn rev(secs: i64) -> String {
    tid_at(Utc::now() + TimeDelta::seconds(secs))
}

/// The author's commit of one op on `rkey` at `rev`, carrying `block`.
async fn deliver(
    pool: &PgPool,
    set: &TrackedSet,
    resolver: &DidResolver,
    seq: i64,
    rev: &str,
    op: (Action, &str, Option<&(proto_blue::lex_data::Cid, Vec<u8>)>),
    carry: bool,
) {
    let (action, rkey, block) = op;
    let cid = block.map(|(c, _)| c.clone());
    let records: Vec<_> = block.filter(|_| carry).cloned().into_iter().collect();
    let f = author(DID)
        .commit(rev, &[(action, path(rkey), cid)], &records)
        .frame(seq);
    apply_commit(pool, R1, &f.decoded(), set, resolver)
        .await
        .unwrap();
}

/// Flag `uri` as a takedown whose capture failed.
async fn flag_failed(pool: &PgPool, uri: &str) -> DateTime<Utc> {
    let mut c = pool.acquire().await.unwrap();
    tr::flag(&mut c, uri, DID, false).await.unwrap();
    sqlx::query_scalar(
        "UPDATE subject_record_state SET takedown_capture = 'failed' WHERE uri = $1
         RETURNING takedown_reread_failing",
    )
    .bind(uri)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn state(pool: &PgPool, uri: &str) -> (Option<DateTime<Utc>>, Option<String>, bool) {
    sqlx::query_as(
        "SELECT takedown_reread_failing, takedown_capture, deleted_at IS NOT NULL
         FROM subject_record_state WHERE uri = $1",
    )
    .bind(uri)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn note(pool: &PgPool, uri: &str) -> Option<Note> {
    let mut c = pool.acquire().await.unwrap();
    tr::note(
        &mut c,
        uri,
        DID,
        "app.bsky.feed.post",
        &[crate::config::PublicSource::Prism],
        false,
    )
    .await
    .unwrap()
}

/// /the relay delivers the edit without its block (content not
/// held, no capture: the mark stays), then with it (a verified capture past
/// the floor: the mark clears, and the failed capture is `captured_late`).
#[crate::testing::cairn_test]
async fn a_relay_capture_clears_the_mark_and_content_not_held_does_not(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let resolver = verifying_resolver(&pool).await;
    let u = uri("a");
    let since = flag_failed(&pool, &u).await;

    let b = post("image B");
    deliver(
        &pool,
        &set,
        &resolver,
        1,
        &rev(0),
        (Action::Update, "a", Some(&b)),
        false,
    )
    .await;
    let held: Option<bool> =
        sqlx::query_scalar("SELECT content_held FROM hosting_event WHERE uri = $1")
            .bind(&u)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(held, Some(false));
    assert_eq!(
        state(&pool, &u).await,
        (Some(since), Some("failed".into()), false)
    );

    let b2 = post("image B again");
    let r2 = rev(1);
    deliver(
        &pool,
        &set,
        &resolver,
        2,
        &r2,
        (Action::Update, "a", Some(&b2)),
        true,
    )
    .await;
    assert_eq!(
        state(&pool, &u).await,
        (None, Some("captured_late".into()), false)
    );
    // #294: cleared by the relay row alone, the note says so, by its class.
    let n = note(&pool, &u).await;
    assert_eq!(
        n,
        Some(Note::LastSeenViaRelay {
            at: super::chain::tid_time(&r2).unwrap(),
            verified: true
        })
    );
    let text = n.unwrap().text();
    assert!(
        text.contains("(in the author's signed repo; author's clock)"),
        "{text}"
    );
    assert!(!text.contains("unverified"), "{text}");

    // A read that ends with a version answer clears the marker: no note.
    let mut c = pool.acquire().await.unwrap();
    tr::note_read(&mut c, &u, true).await.unwrap();
    drop(c);
    assert_eq!(note(&pool, &u).await, None, "a version answer since");
}

/// A frame signed before cairn started failing to read (more than 5
/// minutes before the mark) is no evidence of what was added since: the
/// mark stays, though the content is held. A pending op (no current
/// document) counts for nothing until it settles.
#[crate::testing::cairn_test]
async fn a_capture_signed_before_the_mark_or_still_pending_leaves_it(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let u = uri("a");
    let since = flag_failed(&pool, &u).await;

    let p = post("pending edit");
    deliver(
        &pool,
        &set,
        &idle_resolver(),
        1,
        &rev(0),
        (Action::Update, "a", Some(&p)),
        true,
    )
    .await;
    let class: String = sqlx::query_scalar("SELECT verification FROM hosting_event")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(class, "pending");
    assert_eq!(state(&pool, &u).await.0, Some(since));

    // The mark is moved later than the frame's signing time plus slack.
    sqlx::query(
        "UPDATE subject_record_state
         SET takedown_reread_failing = clock_timestamp() + interval '10 minutes'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let late: DateTime<Utc> = state(&pool, &u).await.0.unwrap();
    let resolver = verifying_resolver(&pool).await;
    let v = post("verified edit");
    deliver(
        &pool,
        &set,
        &resolver,
        2,
        &rev(2),
        (Action::Update, "a", Some(&v)),
        true,
    )
    .await;
    assert_eq!(
        state(&pool, &u).await.0,
        Some(late),
        "dated before the mark"
    );
}

/// relay-verification: every outcome is counted in
/// `cairn_relay_verification_total{relay, class}`, by its relay and class.
#[crate::testing::cairn_test]
async fn each_outcome_is_counted_by_relay_and_class(pool: PgPool) {
    let (recorder, metrics) = crate::telemetry::Metrics::unregistered();
    let _local = metrics::set_default_local_recorder(&recorder);
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let resolver = verifying_resolver(&pool).await;
    let v = post("verified");
    deliver(
        &pool,
        &set,
        &resolver,
        1,
        &rev(0),
        (Action::Update, "a", Some(&v)),
        true,
    )
    .await;
    let p = post("pending");
    let f = author(DID)
        .commit(
            &rev(1),
            &[(Action::Update, path("a"), Some(p.0.clone()))],
            std::slice::from_ref(&p),
        )
        .frame(2);
    apply_commit(
        &pool,
        super::tests::R2,
        &f.decoded(),
        &set,
        &idle_resolver(),
    )
    .await
    .unwrap();
    let text = metrics.render();
    let line = |relay: &str, class: &str| {
        text.lines().any(|l| {
            l.starts_with("cairn_relay_verification_total{")
                && l.contains(&format!("relay=\"{relay}\""))
                && l.contains(&format!("class=\"{class}\""))
                && l.ends_with(" 1")
        })
    };
    assert!(line(R1, "verified"), "{text}");
    assert!(line(super::tests::R2, "pending"), "{text}");
    assert!(!line(R1, "pending"), "{text}");
}

/// "Deleted under a takedown": the relay delivers the delete. It is a relay
/// deletion: the mark clears, `deleted_at` stays null (no PDS reading), and
/// the note says the relay log shows no record in the author's signed repo,
/// not confirmed by the PDS.
#[crate::testing::cairn_test]
async fn a_relay_deletion_clears_the_mark_and_is_the_note(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let resolver = verifying_resolver(&pool).await;
    let u = uri("a");
    flag_failed(&pool, &u).await;
    let r = rev(0);
    deliver(
        &pool,
        &set,
        &resolver,
        1,
        &r,
        (Action::Delete, "a", None),
        false,
    )
    .await;
    let (failing, capture, deleted) = state(&pool, &u).await;
    assert_eq!(failing, None);
    assert_eq!(
        capture.as_deref(),
        Some("failed"),
        "a deletion captures nothing"
    );
    assert!(!deleted);
    assert_eq!(
        note(&pool, &u).await,
        Some(Note::RelayDeleteUnconfirmed {
            at: super::chain::tid_time(&r).unwrap(),
            verified: true
        })
    );
}
