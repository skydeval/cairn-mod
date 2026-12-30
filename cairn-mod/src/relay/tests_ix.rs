//! A DID whose first frame arrives before its DID document exists.
//! Every later op of the DID writes its hosting row, both relays' chains
//! advance to the last rev, and once the document resolves the worker
//! settles every parked bundle. And a frame that cannot be applied is never
//! passed silently: its DID is gapped, or the cursor stays before it.

use std::sync::Arc;

use chrono::{TimeDelta, Utc};
use proto_blue::lex_data::Cid;
use sqlx::PgPool;

use super::chain::tid_at;
use super::deferral::Verifier;
use super::frame::Action;
use super::signed_repo::{CommitFrame, Repo};
use super::stream::Consumer;
use super::tests::{DID, R1, R2, author, consumer_with, count, last_rev, path, post, track};
use super::tracked::TrackedSet;
use crate::clock::ManualClock;
use crate::testing::Reply;
use crate::testing::identity::Identity;

/// A record block: its CID and bytes.
type Block = (Cid, Vec<u8>);

/// Increasing revs, half an hour ago plus a millisecond each.
fn revs(n: usize) -> Vec<String> {
    let base = Utc::now() - TimeDelta::minutes(30);
    (0..n)
        .map(|i| tid_at(base + TimeDelta::milliseconds(i64::try_from(i).unwrap())))
        .collect()
}

/// `repo`'s commit of `ops` at `rev` as frame `seq`, with the record blocks
/// its creates and updates name.
fn frame(repo: &Repo, seq: i64, rev: &str, ops: &[(Action, &str, Option<Block>)]) -> CommitFrame {
    let list: Vec<(Action, String, Option<Cid>)> = ops
        .iter()
        .map(|(a, rkey, b)| (*a, path(rkey), b.as_ref().map(|(c, _)| c.clone())))
        .collect();
    let blocks: Vec<(Cid, Vec<u8>)> = ops.iter().filter_map(|(_, _, b)| b.clone()).collect();
    repo.commit(rev, &list, &blocks).frame(seq)
}

/// The case's frames after the first: delete f1, update e1, delete e1, then
/// three updates of s1.
fn later(repo: &Repo, revs: &[String]) -> Vec<CommitFrame> {
    vec![
        frame(repo, 29, &revs[1], &[(Action::Delete, "f1", None)]),
        frame(
            repo,
            30,
            &revs[2],
            &[(Action::Update, "e1", Some(post("e1 edited")))],
        ),
        frame(repo, 31, &revs[3], &[(Action::Delete, "e1", None)]),
        frame(
            repo,
            32,
            &revs[4],
            &[(Action::Update, "s1", Some(post("s1 two")))],
        ),
        frame(
            repo,
            33,
            &revs[5],
            &[(Action::Update, "s1", Some(post("s1 three")))],
        ),
        frame(
            repo,
            34,
            &revs[6],
            &[(Action::Update, "s1", Some(post("s1 four")))],
        ),
    ]
}

fn first(repo: &Repo, revs: &[String]) -> CommitFrame {
    frame(
        repo,
        26,
        &revs[0],
        &[
            (Action::Create, "f1", Some(post("f1"))),
            (Action::Create, "e1", Some(post("e1"))),
            (Action::Create, "s1", Some(post("s1"))),
        ],
    )
}

async fn rows(pool: &PgPool) -> i64 {
    count(
        pool,
        "SELECT count(*) FROM hosting_event WHERE kind = 'record' AND did = 'did:plc:trackedauthorzaaaaaaaaaa'",
    )
    .await
}

/// Both relays deliver `frames`; each consumer applies what was released.
async fn deliver(cs: &mut [Consumer], frames: &[CommitFrame]) {
    for f in frames {
        let bytes = f.encode();
        for c in cs.iter_mut() {
            c.handle(&bytes).await.unwrap();
            c.apply_released().await;
        }
    }
}

/// After every frame: one row per op, both chains at the last rev; then the
/// document resolves and the worker settles every bundle, verified.
async fn settles(pool: &PgPool, id: &Identity, repo: &Repo, revs: &[String]) {
    assert_eq!(rows(pool).await, 9, "one hosting row per op");
    for relay in [R1, R2] {
        assert_eq!(
            last_rev(pool, relay, DID).await.as_deref(),
            Some(revs[6].as_str()),
            "{relay}'s chain advanced"
        );
    }
    id.serve(repo);
    let report = Verifier::new(pool.clone(), id.resolver.clone(), 60)
        .run_once()
        .await
        .unwrap();
    assert_eq!(report.fetches.len(), 1);
    assert_eq!(
        count(
            pool,
            "SELECT count(*) FROM relay_pending_verification WHERE did = 'did:plc:trackedauthorzaaaaaaaaaa'"
        )
        .await,
        0,
        "every bundle settled"
    );
    assert_eq!(
        count(
            pool,
            "SELECT count(*) FROM hosting_event
             WHERE kind = 'record' AND did = 'did:plc:trackedauthorzaaaaaaaaaa' AND verification = 'verified'"
        )
        .await,
        9
    );
    assert_eq!(
        count(pool, "SELECT count(*) FROM relay_gap").await,
        0,
        "nothing was skipped"
    );
}

/// The DID and its records are tracked before the first frame, which
/// arrives while the PLC directory has no document for it yet.
#[crate::testing::cairn_test]
async fn ops_after_a_first_frame_parked_for_the_document_are_kept(pool: PgPool) {
    for rkey in ["f1", "e1", "s1"] {
        track(&pool, rkey).await;
    }
    let set = TrackedSet::new();
    set.refresh(&pool).await.unwrap();
    let clock = ManualClock::at(Utc::now());
    let id = Identity::start_with_clock(Arc::new(clock.clone())).await;
    id.answer(DID, [Reply::status(404)]);
    let repo = author(DID);
    let revs = revs(7);
    let mut cs = [
        consumer_with(&pool, R1, &set, id.resolver.clone()),
        consumer_with(&pool, R2, &set, id.resolver.clone()),
    ];
    deliver(&mut cs, &[first(&repo, &revs)]).await;
    // The worker tries the document: none yet.
    Verifier::new(pool.clone(), id.resolver.clone(), 60)
        .run_once()
        .await
        .unwrap();
    clock.advance(TimeDelta::seconds(61));
    deliver(&mut cs, &later(&repo, &revs)).await;
    settles(&pool, &id, &repo, &revs).await;
}

/// The live order: the first frame parks, the document is published (both
/// relays send `#identity`), the worker's fetch settles the first frame, and
/// the later ops then verify at once, relay A stripping s1's blocks and
/// relay B sending each frame after A.
#[crate::testing::cairn_test]
async fn ops_verified_after_the_first_frame_settles_are_kept(pool: PgPool) {
    use std::collections::BTreeMap;

    use proto_blue::lex_data::LexValue;

    use super::frame::encode_frame;

    for rkey in ["f1", "e1", "s1"] {
        track(&pool, rkey).await;
    }
    let set = TrackedSet::new();
    set.refresh(&pool).await.unwrap();
    let id = Identity::start().await;
    id.answer(DID, [Reply::status(404)]);
    let repo = author(DID);
    let revs = revs(7);
    let mut cs = [
        consumer_with(&pool, R1, &set, id.resolver.clone()),
        consumer_with(&pool, R2, &set, id.resolver.clone()),
    ];
    deliver(&mut cs, &[first(&repo, &revs)]).await;
    assert_eq!(rows(&pool).await, 3, "parked, pending");
    id.serve(&repo);
    let identity = encode_frame(
        "#identity",
        &LexValue::Map(BTreeMap::from([
            ("seq".to_owned(), LexValue::Integer(27)),
            ("did".to_owned(), LexValue::String(DID.to_owned())),
        ])),
    );
    for c in &mut cs {
        c.handle(&identity).await.unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    Verifier::new(pool.clone(), id.resolver.clone(), 60)
        .run_once()
        .await
        .unwrap();
    for f in later(&repo, &revs) {
        let mut stripped = f.clone();
        if f.ops.iter().any(|o| o.path.ends_with("/s1")) {
            stripped
                .blocks
                .retain(|(c, _)| f.ops.iter().all(|o| o.cid.as_ref() != Some(c)));
        }
        cs[0].handle(&stripped.encode()).await.unwrap();
        cs[1].handle(&f.encode()).await.unwrap();
    }
    assert_eq!(rows(&pool).await, 9, "one hosting row per op");
    for relay in [R1, R2] {
        assert_eq!(
            last_rev(&pool, relay, DID).await.as_deref(),
            Some(revs[6].as_str()),
            "{relay}'s chain advanced"
        );
    }
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM hosting_event
             WHERE kind = 'record' AND did = 'did:plc:trackedauthorzaaaaaaaaaa' AND verification = 'verified'"
        )
        .await,
        9
    );
}

/// A frame that keeps failing to apply is never passed silently: its DID
/// is gapped (its tracked URIs re-read), and when even the gap cannot be
/// written the connection ends with the cursor before the frame.
#[crate::testing::cairn_test]
async fn a_frame_that_cannot_be_applied_gaps_its_did_or_stops_the_cursor(pool: PgPool) {
    use super::stream::Ended;

    track(&pool, "f1").await;
    let set = TrackedSet::new();
    set.refresh(&pool).await.unwrap();
    let id = Identity::start().await;
    let repo = author(DID);
    let revs = revs(3);
    let mut c = consumer_with(&pool, R1, &set, id.resolver.clone());
    let ddl = |sql: &'static str| {
        let pool = pool.clone();
        async move { sqlx::query(sql).execute(&pool).await.unwrap() }
    };
    let f = |seq, rev: &str, text: &str| {
        frame(&repo, seq, rev, &[(Action::Update, "f1", Some(post(text)))]).encode()
    };
    // The hosting log cannot be written: the frame is retried, then gapped.
    ddl("ALTER TABLE hosting_event RENAME TO hosting_event_off").await;
    c.handle(&f(5, &revs[0], "one")).await.unwrap();
    ddl("ALTER TABLE hosting_event_off RENAME TO hosting_event").await;
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM relay_gap WHERE did = 'did:plc:trackedauthorzaaaaaaaaaa'"
        )
        .await,
        1,
        "the lost frame's DID is gapped"
    );
    assert_eq!(c.storable_cursor(), Some(5));
    // Nor can the gap: the connection ends and the cursor stays put.
    ddl("ALTER TABLE hosting_event RENAME TO hosting_event_off").await;
    ddl("ALTER TABLE relay_gap RENAME TO relay_gap_off").await;
    let six = f(6, &revs[1], "two");
    assert_eq!(c.handle(&six).await, Err(Ended::Closed));
    // Nor is an unreadable frame, or a cursor the relay no longer holds,
    // passed without its gap.
    assert_eq!(c.handle(&[0xff]).await, Err(Ended::Closed));
    let info = super::frame::encode_frame(
        "#info",
        &proto_blue::lex_data::LexValue::Map(
            [(
                "name".to_owned(),
                proto_blue::lex_data::LexValue::String("OutdatedCursor".into()),
            )]
            .into(),
        ),
    );
    assert_eq!(c.handle(&info).await, Err(Ended::Closed));
    ddl("ALTER TABLE relay_gap_off RENAME TO relay_gap").await;
    ddl("ALTER TABLE hosting_event_off RENAME TO hosting_event").await;
    assert_eq!(c.storable_cursor(), Some(5), "not past the unwritten frame");
    // Read again, it applies.
    c.handle(&six).await.unwrap();
    assert_eq!(rows(&pool).await, 1);
    assert_eq!(c.storable_cursor(), Some(6));
}

/// The records are reported while the first frame arrives (pre-added, so
/// the frame is held), and the reports commit before the later ops.
#[crate::testing::cairn_test]
async fn ops_after_a_first_frame_held_for_its_reports_are_kept(pool: PgPool) {
    let set = TrackedSet::new();
    set.refresh(&pool).await.unwrap();
    let id = Identity::start().await;
    id.answer(DID, [Reply::status(404)]);
    let repo = author(DID);
    let revs = revs(7);
    let mut cs = [
        consumer_with(&pool, R1, &set, id.resolver.clone()),
        consumer_with(&pool, R2, &set, id.resolver.clone()),
    ];
    let guards: Vec<_> = ["f1", "e1", "s1"]
        .iter()
        .map(|rkey| set.pre_add(Some(&super::tests::uri(rkey)), DID))
        .collect();
    deliver(&mut cs, &[first(&repo, &revs)]).await;
    assert_eq!(rows(&pool).await, 0, "held while the reports run");
    for rkey in ["f1", "e1", "s1"] {
        track(&pool, rkey).await;
    }
    for g in guards {
        g.committed();
    }
    for c in &mut cs {
        c.apply_released().await;
    }
    assert_eq!(rows(&pool).await, 3, "the held frame applied");
    deliver(&mut cs, &later(&repo, &revs)).await;
    settles(&pool, &id, &repo, &revs).await;
}
