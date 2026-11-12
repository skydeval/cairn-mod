//! the flag, note and latest-relay-op parts of
//! relay-verification items 14, 15, 15c, 15h and 15k, end to end at the
//! consumer and the settle. Each asserts the
//! stored flag, the note and the row's class, not only the call's result.

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::PgPool;

use super::apply::apply_commit;
use super::chain::tid_at;
use super::frame::Action;
use super::outcome::{SettleKey, settle_bundle};
use super::tests::{
    DID, R1, R2, author, idle_resolver, path, post, track, tracked_set, uri, verifying_resolver,
};
use super::tracked::TrackedSet;
use crate::clients::did::DidResolver;
use crate::model::snapshot::takedown_reread::{self as tr, Note};

fn rev(secs: i64) -> String {
    tid_at(Utc::now() + TimeDelta::seconds(secs))
}

async fn apply(
    pool: &PgPool,
    relay: &str,
    set: &TrackedSet,
    resolver: &DidResolver,
    f: &super::signed_repo::CommitFrame,
) {
    apply_commit(pool, relay, &f.decoded(), set, resolver)
        .await
        .unwrap();
}

/// Flag `uri` as a takedown whose capture failed; the mark's time.
async fn flag_failed(pool: &PgPool, uri: &str) -> DateTime<Utc> {
    let mut c = pool.acquire().await.unwrap();
    tr::flag(&mut c, uri, DID, false).await.unwrap();
    sqlx::query_scalar("SELECT takedown_reread_failing FROM subject_record_state WHERE uri = $1")
        .bind(uri)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn failing(pool: &PgPool, uri: &str) -> Option<DateTime<Utc>> {
    sqlx::query_scalar("SELECT takedown_reread_failing FROM subject_record_state WHERE uri = $1")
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

async fn classes(pool: &PgPool, uri: &str) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT rev, verification FROM hosting_event WHERE kind = 'record' AND uri = $1
         ORDER BY id",
    )
    .bind(uri)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn bundle(pool: &PgPool, relay: &str) -> i64 {
    sqlx::query_scalar("SELECT id FROM relay_pending_verification WHERE relay = $1")
        .bind(relay)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// : a replayed old genuine commit carrying a made-up delete is
/// verified older state: under a flagged takedown it neither clears the
/// mark nor becomes the note's relay delete.
#[crate::testing::cairn_test]
async fn item_14_a_replayed_delete_is_older_state_and_leaves_flag_and_note(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let resolver = verifying_resolver(&pool).await;
    let u = uri("a");
    let repo = author(DID);
    // The old commit is signed first; the current state is delivered first.
    let old = repo
        .commit(&rev(-120), &[(Action::Delete, path("a"), None)], &[])
        .frame(1);
    let (v, b) = post("current");
    let current = repo
        .commit(
            &rev(-30),
            &[(Action::Create, path("a"), Some(v.clone()))],
            &[(v, b)],
        )
        .frame(2);
    apply(&pool, R1, &set, &resolver, &current).await;
    let since = flag_failed(&pool, &u).await;
    apply(&pool, R2, &set, &resolver, &old).await;
    let state: (String, Option<String>) = sqlx::query_as(
        "SELECT verification, signed_state FROM hosting_event WHERE uri = $1 AND op = 'delete'",
    )
    .bind(&u)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(state, ("verified".into(), Some("older".into())));
    assert_eq!(failing(&pool, &u).await, Some(since), "the mark stays");
    assert_eq!(
        note(&pool, &u).await,
        Some(Note::CouldNotReread {
            since,
            may_never_succeed: true
        }),
        "an older-state delete is not the note's relay delete"
    );
}

/// : a forged delete (a signature that does not verify) under a
/// takedown: `pending`, then `bad_signature` once its bundle settles; the
/// mark and the note never move.
#[crate::testing::cairn_test]
async fn item_15_a_forged_delete_leaves_flag_and_note(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let resolver = verifying_resolver(&pool).await;
    let u = uri("a");
    let since = flag_failed(&pool, &u).await;
    let before = note(&pool, &u).await;
    let forged = author(DID)
        .commit(&rev(0), &[(Action::Delete, path("a"), None)], &[])
        .flipped_sig()
        .frame(1);
    apply(&pool, R1, &set, &resolver, &forged).await;
    assert_eq!(classes(&pool, &u).await[0].1, "pending");
    assert_eq!(failing(&pool, &u).await, Some(since));
    assert_eq!(note(&pool, &u).await, before);
    let key = author(DID).key().multibase();
    let id = bundle(&pool, R1).await;
    settle_bundle(&pool, id, SettleKey::Fetched(Some(&key)))
        .await
        .unwrap()
        .expect("settled");
    assert_eq!(classes(&pool, &u).await[0].1, "bad_signature");
    assert_eq!(failing(&pool, &u).await, Some(since), "the mark stays");
    assert_eq!(note(&pool, &u).await, before, "the note is unchanged");
}

/// : after a rotation (to a p256 key), a commit signed with the
/// old k256 key settles `bad_signature` against the fetched document: no
/// version stored, and a DID gap written.
#[crate::testing::cairn_test]
async fn item_6_an_old_key_commit_after_rotation_is_bad_signature(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let u = uri("a");
    let repo = author(DID);
    let old = repo.key();
    let new = super::signed_repo::AuthorKey::p256(7);
    repo.rotate(new.clone());
    let (v, b) = post("signed with the old key");
    let f = repo
        .commit(
            &rev(0),
            &[(Action::Create, path("a"), Some(v.clone()))],
            &[(v.clone(), b)],
        )
        .signed_by(&old)
        .frame(1);
    apply(&pool, R1, &set, &idle_resolver(), &f).await;
    assert_eq!(classes(&pool, &u).await[0].1, "pending");
    sqlx::query("DELETE FROM relay_gap")
        .execute(&pool)
        .await
        .unwrap();
    let id = bundle(&pool, R1).await;
    settle_bundle(&pool, id, SettleKey::Fetched(Some(&new.multibase())))
        .await
        .unwrap()
        .expect("settled");
    assert_eq!(classes(&pool, &u).await[0].1, "bad_signature");
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM subject_snapshot WHERE uri = $1")
        .bind(&u)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 0, "not stored");
    let gaps: i64 = sqlx::query_scalar("SELECT count(*) FROM relay_gap WHERE did = $1")
        .bind(DID)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(gaps > 0, "a DID gap");
}

/// r9 N8, end to end on a p256 author: an honest `#identity` from relay A
/// makes A's next frame for the DID wait for a fetch (`pending`); after the
/// fetch it settles `verified`. Relay B's frame verifies at once.
#[crate::testing::cairn_test]
async fn an_honest_identity_frame_defers_only_its_relay_then_verifies(pool: PgPool) {
    use std::collections::BTreeMap;

    use proto_blue::lex_data::LexValue;

    use crate::clients::did::Freshness;
    use crate::testing::identity::Identity;

    const P_DID: &str = "did:plc:p256author";
    let p_uri = |rkey: &str| format!("at://{P_DID}/app.bsky.feed.post/{rkey}");
    for rkey in ["a", "b"] {
        crate::testing::EventFixture::new(
            "modEventReport",
            &crate::testing::TestSubject::public_post(P_DID, rkey),
        )
        .insert(&pool)
        .await;
    }
    sqlx::query("INSERT INTO tracked_account (did) VALUES ($1)")
        .bind(P_DID)
        .execute(&pool)
        .await
        .unwrap();
    let set = tracked_set(&pool).await;
    let repo = super::signed_repo::Repo::new(P_DID, super::signed_repo::AuthorKey::p256(3));
    let id = Identity::start().await;
    id.make_current(&repo).await.unwrap();
    let mut a = super::tests::consumer_with(&pool, R1, &set, id.resolver.clone());
    let mut b = super::tests::consumer_with(&pool, R2, &set, id.resolver.clone());
    a.handle(&super::frame::encode_frame(
        "#identity",
        &LexValue::Map(BTreeMap::from([
            ("seq".to_owned(), LexValue::Integer(1)),
            ("did".to_owned(), LexValue::String(P_DID.to_owned())),
        ])),
    ))
    .await
    .unwrap();
    let (v1, b1) = post("via A after its #identity");
    a.handle(
        &repo
            .commit(
                &rev(-2),
                &[(Action::Create, path("a"), Some(v1.clone()))],
                &[(v1, b1)],
            )
            .frame(2)
            .encode(),
    )
    .await
    .unwrap();
    let (v2, b2) = post("via B");
    b.handle(
        &repo
            .commit(
                &rev(0),
                &[(Action::Update, path("b"), Some(v2.clone()))],
                &[(v2, b2)],
            )
            .frame(1)
            .encode(),
    )
    .await
    .unwrap();
    let class = |rkey: &'static str| {
        let pool = pool.clone();
        let u = p_uri(rkey);
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT verification FROM hosting_event WHERE kind = 'record' AND uri = $1",
            )
            .bind(u)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(class("a").await, "pending", "A's frame waits for a fetch");
    assert_eq!(class("b").await, "verified", "B is unaffected");
    // The fetch (the worker's), then the settle against it.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    id.resolver.resolve(P_DID, Freshness::Fresh).await.unwrap();
    let key = repo.key().multibase();
    settle_bundle(
        &pool,
        bundle(&pool, R1).await,
        SettleKey::Fetched(Some(&key)),
    )
    .await
    .unwrap()
    .expect("settled");
    assert_eq!(class("a").await, "verified");
}

/// #338, standing in for r9 N7 across the takedown path and the worker:
/// with one resolver shared by the relay log and the intake (as `serve`
/// wires it), a takedown's fresh target resolution refreshes the relay
/// log's cache. A slow worker fetch that started first and answers the
/// rotated-away key finishes last and does not replace it; a frame signed
/// with the new key then verifies at once, one signed with the old key
/// waits (`pending`). The takedown's fetch settles nothing: `last_fresh_at`
/// stays the worker's.
#[crate::testing::cairn_test]
async fn a_takedown_fetch_refreshes_the_relay_logs_cache_newest_start_wins(pool: PgPool) {
    use std::time::Duration;

    use crate::config::{Did, PdsIdentity, PdsTarget, normalize_url};
    use crate::outbox::rows::{TargetMatch, resolve_target};
    use crate::relay::signed_repo::{AuthorKey, Repo, document};
    use crate::testing::Reply;
    use crate::testing::identity::Identity;

    const P_DID: &str = "did:plc:rotatedauthor";
    let p_uri = |rkey: &str| format!("at://{P_DID}/app.bsky.feed.post/{rkey}");
    for rkey in ["a", "b"] {
        crate::testing::EventFixture::new(
            "modEventReport",
            &crate::testing::TestSubject::public_post(P_DID, rkey),
        )
        .insert(&pool)
        .await;
    }
    sqlx::query("INSERT INTO tracked_account (did) VALUES ($1)")
        .bind(P_DID)
        .execute(&pool)
        .await
        .unwrap();
    let set = tracked_set(&pool).await;
    let (k1, k2) = (AuthorKey::p256(5), AuthorKey::p256(6));
    let repo = Repo::new(P_DID, k1.clone());
    let id = Identity::start().await;
    id.make_current(&repo).await.unwrap();
    let resolver = id.resolver.clone();
    let mut a = super::tests::consumer_with(&pool, R1, &set, resolver.clone());
    let mut b = super::tests::consumer_with(&pool, R2, &set, resolver.clone());

    // The author rotates to K2. The worker's fetch starts first and is
    // answered (slowly) with the old document; the takedown's starts later
    // and gets the new one.
    repo.rotate(k2.clone());
    id.answer(
        P_DID,
        [
            Reply::json(
                200,
                &document(P_DID, &k1.multibase(), "https://pds.example"),
            )
            .delay(Duration::from_millis(500)),
            Reply::json(200, &repo.document()),
        ],
    );
    let worker = {
        let (r, pool) = (resolver.clone(), pool.clone());
        tokio::spawn(async move { r.worker_fetch(&pool, P_DID).await })
    };
    while id.fetches(P_DID) < 2 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(5)).await;
    let targets = vec![PdsTarget {
        current: PdsIdentity {
            url: normalize_url("https://pds.example").unwrap(),
            did: Did::parse("did:web:pds.example").unwrap(),
        },
        previous: Vec::new(),
    }];
    // The intake's takedown path, through the same resolver.
    let target = resolve_target(&targets, &resolver, &pool, P_DID)
        .await
        .unwrap();
    assert!(matches!(target, TargetMatch::Matched(_)));
    let current = |r: &crate::clients::did::DidResolver| {
        r.current(P_DID)
            .unwrap()
            .doc
            .verification_key("atproto")
            .map(str::to_owned)
    };
    assert_eq!(current(&resolver), Some(k2.multibase()), "refreshed");
    let w = worker.await.unwrap().unwrap();
    assert_eq!(
        w.doc.verification_key("atproto"),
        Some(k1.multibase().as_str()),
        "the older fetch finished last"
    );
    assert_eq!(
        current(&resolver),
        Some(k2.multibase()),
        "the newer fetch's start wins"
    );
    assert_eq!(
        resolver.last_fresh_at(P_DID),
        Some(w.started_at),
        "the takedown's fetch does not count as the worker's"
    );
    assert_eq!(id.fetches(P_DID), 3, "the consumers never fetched");

    // B's frame under K2 verifies at once; A's under the rotated-away K1
    // waits for a fetch.
    let (v1, b1) = post("under K2, via B");
    b.handle(
        &repo
            .commit(
                &rev(-2),
                &[(Action::Update, path("b"), Some(v1.clone()))],
                &[(v1, b1)],
            )
            .frame(1)
            .encode(),
    )
    .await
    .unwrap();
    let (v2, b2) = post("under K1, via A");
    a.handle(
        &repo
            .commit(
                &rev(0),
                &[(Action::Create, path("a"), Some(v2.clone()))],
                &[(v2, b2)],
            )
            .signed_by(&k1)
            .frame(1)
            .encode(),
    )
    .await
    .unwrap();
    let class = |rkey: &'static str| {
        let pool = pool.clone();
        let u = p_uri(rkey);
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT verification FROM hosting_event WHERE kind = 'record' AND uri = $1",
            )
            .bind(u)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(class("b").await, "verified", "K2 verifies at once");
    assert_eq!(class("a").await, "pending", "K1 is not accepted");
}

/// item 15c: a  delete row (`not_checked`, from the migration)
/// still drives "The relay log reports a delete" after the upgrade, and a
/// later forged copy of the same op leaves the row `not_checked`.
#[crate::testing::cairn_test]
async fn item_15c_a_slice_1_delete_still_drives_the_note(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let u = uri("a");
    flag_failed(&pool, &u).await;
    let r = rev(0);
    let arrived: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO hosting_event (did, uri, kind, op, cid, rev, relay, seq, received_at,
             verification, evidence_at)
         VALUES ($1, $2, 'record', 'delete', '', $3, $4, 1, clock_timestamp(), 'not_checked',
                 clock_timestamp())
         RETURNING evidence_at",
    )
    .bind(DID)
    .bind(&u)
    .bind(&r)
    .bind
    .fetch_one(&pool)
    .await
    .unwrap();
    let expected = Some(Note::RelayDeleteUnconfirmed {
        at: arrived,
        verified: false,
    });
    assert_eq!(note(&pool, &u).await, expected);
    assert!(
        note(&pool, &u)
            .await
            .unwrap()
            .text()
            .contains("The relay log reports a delete")
    );
    // A forged copy of the op, from the other relay, settling bad_signature.
    let forged = author(DID)
        .commit(&r, &[(Action::Delete, path("a"), None)], &[])
        .flipped_sig()
        .frame(2);
    apply(&pool, R2, &set, &verifying_resolver(&pool).await, &forged).await;
    if let Ok(id) =
        sqlx::query_scalar::<_, i64>("SELECT id FROM relay_pending_verification WHERE relay = $1")
            .bind
            .fetch_one(&pool)
            .await
    {
        let key = author(DID).key().multibase();
        settle_bundle(&pool, id, SettleKey::Fetched(Some(&key)))
            .await
            .unwrap();
    }
    assert_eq!(
        classes(&pool, &u).await,
        [(r.clone(), "not_checked".to_owned())],
        "one row, still not_checked"
    );
    assert_eq!(note(&pool, &u).await, expected);
}

/// item 15h: a frame pending when the mark is set, which settles
/// `identity_unavailable` later, is dated by its arrival: its version is
/// stored and the mark stays. A frame received after the mark that settles
/// the same way clears it.
#[crate::testing::cairn_test]
async fn item_15h_a_late_settle_is_dated_by_arrival(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let u = uri("a");
    let (v1, b1) = post("pending before the mark");
    let early = author(DID)
        .commit(
            &rev(-5),
            &[(Action::Update, path("a"), Some(v1.clone()))],
            &[(v1.clone(), b1)],
        )
        .frame(1);
    apply(&pool, R1, &set, &idle_resolver(), &early).await;
    let early_id = bundle(&pool, R1).await;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let since = flag_failed(&pool, &u).await;
    settle_bundle(&pool, early_id, SettleKey::Unavailable)
        .await
        .unwrap()
        .expect("settled");
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM subject_snapshot WHERE uri = $1 AND cid = $2")
            .bind(&u)
            .bind(v1.to_string_base32())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored, 1, "the version is stored");
    assert_eq!(
        failing(&pool, &u).await,
        Some(since),
        "arrived before the mark"
    );

    let (v2, b2) = post("pending after the mark");
    let late = author(DID)
        .commit(
            &rev(1),
            &[(Action::Update, path("a"), Some(v2.clone()))],
            &[(v2, b2)],
        )
        .frame(2);
    apply(&pool, R2, &set, &idle_resolver(), &late).await;
    let late_id = bundle(&pool, R2).await;
    assert_eq!(
        failing(&pool, &u).await,
        Some(since),
        "pending counts for nothing"
    );
    settle_bundle(&pool, late_id, SettleKey::Unavailable)
        .await
        .unwrap()
        .expect("settled");
    assert_eq!(failing(&pool, &u).await, None, "arrived after the mark");

    // #294: cleared by a stored-unverified row alone, the note says
    // "(unverified)", dated by the row's arrival.
    let arrived: DateTime<Utc> = sqlx::query_scalar(
        "SELECT coalesce(evidence_at, received_at) FROM hosting_event
         WHERE kind = 'record' AND uri = $1 AND relay = $2",
    )
    .bind(&u)
    .bind
    .fetch_one(&pool)
    .await
    .unwrap();
    let n = note(&pool, &u).await;
    assert_eq!(
        n,
        Some(Note::LastSeenViaRelay {
            at: arrived,
            verified: false
        })
    );
    assert!(
        n.unwrap()
            .text()
            .starts_with("Last seen via the relay log (unverified) at ")
    );
    // A failed read sets the mark again and clears the marker; a later
    // takedown's flag (with a version answer) leaves no note either.
    let mut c = pool.acquire().await.unwrap();
    tr::note_read(&mut c, &u, false).await.unwrap();
    assert!(matches!(
        note(&pool, &u).await,
        Some(Note::CouldNotReread { .. })
    ));
    tr::flag(&mut c, &u, DID, true).await.unwrap();
    assert_eq!(note(&pool, &u).await, None, "the marker went with the read");
    let marker: Option<i64> = sqlx::query_scalar(
        "SELECT takedown_reread_relay_cleared FROM subject_record_state WHERE uri = $1",
    )
    .bind(&u)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(marker, None);
}

/// item 15k: "the latest relay op" is by arrival. A  delete row
/// whose rev is a non-TID string, and an `identity_unavailable` delete with
/// a far-future TID, are each outranked by a later-arriving verified op.
#[crate::testing::cairn_test]
async fn item_15k_the_latest_relay_op_is_by_arrival(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let u = uri("a");
    flag_failed(&pool, &u).await;
    for (rev, class) in [
        ("zzzzzzzzzzzzz", "not_checked"),
        (
            super::signed_repo::far_future_rev().as_str(),
            "identity_unavailable",
        ),
    ] {
        sqlx::query(
            "INSERT INTO hosting_event (did, uri, kind, op, cid, rev, relay, seq, received_at,
                 verification, evidence_at)
             VALUES ($1, $2, 'record', 'delete', '', $3, $4, 1,
                     clock_timestamp() - interval '1 minute', $5,
                     clock_timestamp() - interval '1 minute')",
        )
        .bind(DID)
        .bind(&u)
        .bind(rev)
        .bind
        .bind(class)
        .execute(&pool)
        .await
        .unwrap();
        assert!(
            matches!(
                note(&pool, &u).await,
                Some(Note::RelayDeleteUnconfirmed {
                    verified: false,
                    ..
                })
            ),
            "{class}: the delete is the latest op so far"
        );
    }
    let (v, b) = post("verified edit");
    let edit = author(DID)
        .commit(
            &rev(0),
            &[(Action::Update, path("a"), Some(v.clone()))],
            &[(v, b)],
        )
        .frame(3);
    apply(&pool, R2, &set, &verifying_resolver(&pool).await, &edit).await;
    assert!(
        !matches!(
            note(&pool, &u).await,
            Some(Note::RelayDeleteUnconfirmed { .. })
        ),
        "a later-arriving verified op is the latest: {:?}",
        note(&pool, &u).await
    );
}
