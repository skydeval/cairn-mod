use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use proto_blue::lex_cbor;
use proto_blue::lex_data::{Cid, LexValue};
use sqlx::PgPool;
use url::Url;

use super::frame::{Action, encode_frame};
use super::signed_repo::{AuthorKey, CommitFrame, Curve, Repo, assert_genuine};
use super::*;
use crate::testing::identity::Identity;
use crate::testing::relay_stub::RelayStub;
use crate::testing::{EventFixture, TestSubject};

pub(super) const DID: &str = "did:plc:trackedauthorzaaaaaaaaaa";
pub(super) const R1: &str = "wss://relay-one.example";
pub(super) const R2: &str = "wss://relay-two.example";
const MARKER: &str = "RELAYMARKER7f3a";
pub(super) const STUB: FetchPolicy = FetchPolicy {
    allow_http: true,
    allow_private: true,
};

pub(super) fn uri(rkey: &str) -> String {
    format!("at://{DID}/app.bsky.feed.post/{rkey}")
}

pub(super) async fn track(pool: &PgPool, rkey: &str) {
    EventFixture::new("modEventReport", &TestSubject::public_post(DID, rkey))
        .insert(pool)
        .await;
    sqlx::query("INSERT INTO tracked_account (did) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(DID)
        .execute(pool)
        .await
        .unwrap();
}

pub(super) fn post(text: &str) -> (Cid, Vec<u8>) {
    let v = LexValue::Map(BTreeMap::from([
        (
            "$type".to_owned(),
            LexValue::String("app.bsky.feed.post".into()),
        ),
        ("text".to_owned(), LexValue::String(text.into())),
        (
            "createdAt".to_owned(),
            LexValue::String("2026-11-02T00:00:00Z".into()),
        ),
    ]));
    let b = lex_cbor::encode(&v).unwrap();
    (Cid::for_cbor(&b), b)
}

struct C {
    seq: i64,
    did: &'static str,
    rev: &'static str,
    ops: Vec<(Action, String, Option<Cid>)>,
    blocks: Vec<(Cid, Vec<u8>)>,
}

thread_local! {
    /// The authors' repos this test builds frames from. Each test runs on
    /// its own thread, so each starts from empty repos; frames stay genuine
    /// whatever history a repo already holds.
    static AUTHORS: RefCell<HashMap<String, Repo>> = RefCell::new(HashMap::new());
    /// The curve this test's authors sign with ([`use_curve`]).
    static CURVE: std::cell::Cell<Curve> = const { std::cell::Cell::new(Curve::K256) };
}

/// Sign this test's authors' commits on `curve` (k256 unless set). Set it
/// before the first [`author`] call; [`both_curves!`] does.
pub(super) fn use_curve(curve: Curve) {
    CURVE.with(|c| c.set(curve));
}

/// The curve this test's authors sign with.
pub(super) fn curve() -> Curve {
    CURVE.with(std::cell::Cell::get)
}

/// `did`'s repo for this test (its stable key on [`curve`]).
pub(super) fn author(did: &str) -> Repo {
    AUTHORS.with(|a| {
        a.borrow_mut()
            .entry(did.to_owned())
            .or_insert_with(|| Repo::new(did, AuthorKey::for_did(curve(), did)))
            .clone()
    })
}

/// Runs each named `async fn(PgPool)` as two `cairn_test`s, `<name>::k256`
/// and `<name>::p256`, its authors signing on that curve: every signing
/// case runs for both curves atproto allows.
macro_rules! both_curves {
    ($($name:ident),* $(,)?) => {$(
        mod $name {
            use $crate::relay::signed_repo::Curve;

            #[crate::testing::cairn_test]
            async fn k256(pool: sqlx::PgPool) {
                $crate::relay::tests::use_curve(Curve::K256);
                super::$name(pool).await;
            }

            #[crate::testing::cairn_test]
            async fn p256(pool: sqlx::PgPool) {
                $crate::relay::tests::use_curve(Curve::P256);
                super::$name(pool).await;
            }
        }
    )*};
}
pub(super) use both_curves;

/// A genuine `#commit` of `ops` at `rev` from `did`'s repo, carrying
/// `blocks` as its record blocks (as given: forged, duplicated or none),
/// with `since` as given (unsigned; the chain reads it) and the
/// builder's `prevData`. Every frame whose rev is a valid TID is checked
/// through the verifier: its signature and every op verify. A frame signed
/// over a non-TID rev is `commit_invalid` by definition and is checked to
/// be that.
pub(super) fn signed_frame(
    seq: i64,
    did: &str,
    rev: &str,
    since: Option<&str>,
    ops: &[(Action, String, Option<Cid>)],
    blocks: &[(Cid, Vec<u8>)],
) -> CommitFrame {
    let repo = author(did);
    let mut f = repo.commit(rev, ops, blocks).frame(seq);
    f.since = since.map(str::to_owned);
    let bytes = f.encode();
    if verify::is_valid_tid(rev) {
        assert_genuine(&bytes, &repo.key().multibase());
    } else {
        assert_eq!(
            signed_repo::check_frame(&bytes, Some(&repo.key().multibase()), true),
            signed_repo::Verdict::Refused(verify::Class::CommitInvalid)
        );
    }
    f
}

fn commit(c: C) -> Vec<u8> {
    signed_frame(c.seq, c.did, c.rev, None, &c.ops, &c.blocks).encode()
}

pub(super) fn path(rkey: &str) -> String {
    format!("app.bsky.feed.post/{rkey}")
}

thread_local! {
    /// The identity stubs of the test on this thread, keyed by its database
    /// (one per `cairn_test`), so a resolver never outlives its test.
    static IDENTITY: RefCell<Option<(String, Identity)>> = const { RefCell::new(None) };
}

/// A resolver holding a current document for [`DID`]'s repo (its key as
/// `#atproto`), reached the way production's is
/// ([`Identity::make_current`]): the consumer verifies its frames at once.
pub(super) async fn verifying_resolver(pool: &PgPool) -> DidResolver {
    let db: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(pool)
        .await
        .unwrap();
    let held = IDENTITY.with(|i| {
        i.borrow()
            .as_ref()
            .filter(|(d, _)| *d == db)
            .map(|(_, id)| id.resolver.clone())
    });
    if let Some(r) = held {
        return r;
    }
    let id = Identity::start().await;
    id.make_current(&author(DID)).await.unwrap();
    let r = id.resolver.clone();
    IDENTITY.with(|i| *i.borrow_mut() = Some((db, id)));
    r
}

/// A consumer whose frames of [`DID`] verify at once
/// ([`verifying_resolver`]).
pub(super) async fn verifying_consumer(
    pool: &PgPool,
    relay: &str,
    tracked: &Arc<TrackedSet>,
) -> Consumer {
    consumer_with(pool, relay, tracked, verifying_resolver(pool).await)
}

/// A resolver nothing in the consumer tests may fetch through (its PLC
/// directory is a closed port): no document is ever current, so every
/// tracked op whose keyless checks pass is `pending` (parked).
pub(super) fn idle_resolver() -> DidResolver {
    DidResolver::with(
        crate::clients::http::HttpClient::with_policy(STUB),
        Url::parse("http://127.0.0.1:9").unwrap(),
        Arc::new(crate::clock::SystemClock),
    )
}

pub(super) fn consumer(pool: &PgPool, relay: &str, tracked: &Arc<TrackedSet>) -> Consumer {
    consumer_with(pool, relay, tracked, idle_resolver())
}

pub(super) fn consumer_with(
    pool: &PgPool,
    relay: &str,
    tracked: &Arc<TrackedSet>,
    resolver: DidResolver,
) -> Consumer {
    Consumer::new(
        pool.clone(),
        relay,
        Url::parse("ws://127.0.0.1:9").unwrap(),
        STUB,
        tracked.clone(),
        Arc::new(RelayStatus::new(false)),
        resolver,
    )
}

pub(super) async fn tracked_set(pool: &PgPool) -> Arc<TrackedSet> {
    let t = TrackedSet::new();
    t.refresh(pool).await.unwrap();
    t
}

pub(super) async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

pub(super) async fn last_rev(pool: &PgPool, relay: &str, did: &str) -> Option<String> {
    sqlx::query_scalar("SELECT last_rev FROM relay_chain WHERE relay = $1 AND did = $2")
        .bind(relay)
        .bind(did)
        .fetch_optional(pool)
        .await
        .unwrap()
        .flatten()
}

#[crate::testing::cairn_test]
async fn only_tracked_subjects_write_rows_and_an_untracked_record_moves_the_chain(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    // A current document, so the tracked op verifies and its block is
    // stored at once (with none it would be parked, `pending`).
    let mut c1 = verifying_consumer(&pool, R1, &set).await;
    let (cid, block) = post("a");
    c1.handle(&commit(C {
        seq: 1,
        did: DID,
        rev: "3kaaaaaaaaa43",
        ops: vec![(Action::Create, path("a"), Some(cid.clone()))],
        blocks: vec![(cid, block)],
    }))
    .await
    .unwrap();
    let (cid_b, block_b) = post("b");
    c1.handle(&commit(C {
        seq: 2,
        did: DID,
        rev: "3kaaaaaaaaa44",
        ops: vec![(Action::Create, path("b"), Some(cid_b.clone()))],
        blocks: vec![(cid_b, block_b)],
    }))
    .await
    .unwrap();
    let (cid_x, block_x) = post("x");
    c1.handle(&commit(C {
        seq: 3,
        did: "did:plc:strangerzaaaaaaaaaaaaaaa",
        rev: "3kaaaaaaaaa4d",
        ops: vec![(
            Action::Create,
            "app.bsky.feed.post/x".into(),
            Some(cid_x.clone()),
        )],
        blocks: vec![(cid_x, block_x)],
    }))
    .await
    .unwrap();

    assert_eq!(count(&pool, "SELECT count(*) FROM hosting_event").await, 1);
    let row_uri: String = sqlx::query_scalar("SELECT uri FROM hosting_event")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(row_uri, uri("a"));
    assert_eq!(
        last_rev(&pool, R1, DID).await.as_deref(),
        Some("3kaaaaaaaaa44"),
        "the untracked record's commit advanced the chain"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM relay_chain WHERE did = 'did:plc:strangerzaaaaaaaaaaaaaaa'"
        )
        .await,
        0
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM subject_snapshot").await,
        1,
        "only the tracked record's block"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM hosting_event WHERE verification = 'verified' AND content_held"
        )
        .await,
        1
    );
    assert_eq!(c1.storable_cursor(), Some(3));
}

#[crate::testing::cairn_test]
async fn the_same_commit_from_both_relays_writes_one_row_and_each_chain_is_its_own(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let mut fast = consumer(&pool, R1, &set);
    let mut slow = consumer(&pool, R2, &set);
    let (cid1, b1) = post("v1");
    let (cid2, b2) = post("v2");
    let first = commit(C {
        seq: 10,
        did: DID,
        rev: "3kaaaaaaaab23",
        ops: vec![(Action::Create, path("a"), Some(cid1.clone()))],
        blocks: vec![(cid1, b1)],
    });
    let second = commit(C {
        seq: 11,
        did: DID,
        rev: "3kaaaaaaaab24",
        ops: vec![(Action::Update, path("a"), Some(cid2.clone()))],
        blocks: vec![(cid2, b2)],
    });
    fast.handle(&first).await.unwrap();
    fast.handle(&second).await.unwrap();
    assert_eq!(count(&pool, "SELECT count(*) FROM hosting_event").await, 2);
    // The follow-up queued by the fast relay's ops is served (cleared) ...
    sqlx::query("UPDATE subject_record_state SET relay_followup_due = '-infinity'")
        .execute(&pool)
        .await
        .unwrap();
    // ... and the slow relay's copies write no row and queue no read.
    slow.handle(&first).await.unwrap();
    assert_eq!(count(&pool, "SELECT count(*) FROM hosting_event").await, 2);
    assert_eq!(
        last_rev(&pool, R1, DID).await.as_deref(),
        Some("3kaaaaaaaab24")
    );
    assert_eq!(
        last_rev(&pool, R2, DID).await.as_deref(),
        Some("3kaaaaaaaab23"),
        "the slow relay's chain moves on its own stream"
    );
    slow.handle(&second).await.unwrap();
    assert_eq!(count(&pool, "SELECT count(*) FROM hosting_event").await, 2);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM subject_record_state WHERE relay_followup_due <> '-infinity'"
        )
        .await,
        0,
        "copies queue no follow-up read"
    );
    assert_eq!(
        last_rev(&pool, R2, DID).await.as_deref(),
        Some("3kaaaaaaaab24")
    );
    // A replay of an older commit never moves a chain back.
    fast.handle(&first).await.unwrap();
    assert_eq!(
        last_rev(&pool, R1, DID).await.as_deref(),
        Some("3kaaaaaaaab24")
    );
    assert_eq!(count(&pool, "SELECT count(*) FROM hosting_event").await, 2);
    // No current document (the idle resolver), so each op is pending:
    // one bundle per (row, relay, commit), and the replay parks nothing new;
    // nothing is stored until a bundle settles.
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM hosting_event WHERE verification = 'pending'"
        )
        .await,
        2
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM relay_pending_verification").await,
        4
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM subject_snapshot").await,
        0
    );
}

pub(super) use crate::testing::log_capture::Capture;

#[crate::testing::cairn_test]
async fn an_update_with_its_block_is_stored_as_relay_evidence_and_never_live(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();

    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let mut c1 = verifying_consumer(&pool, R1, &set).await;
    let (cid, block) = post(MARKER);
    c1.handle(&commit(C {
        seq: 5,
        did: DID,
        rev: "3kaaaaaaaac23",
        ops: vec![(Action::Update, path("a"), Some(cid.clone()))],
        blocks: vec![(cid.clone(), block)],
    }))
    .await
    .unwrap();
    let (source, provenance, relay): (String, String, Option<String>) = sqlx::query_as(
        "SELECT source, provenance, source_relay FROM subject_snapshot WHERE uri = $1 AND cid = $2",
    )
    .bind(uri("a"))
    .bind(cid.to_string_base32())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (source.as_str(), provenance.as_str(), relay.as_deref()),
        ("relay", "source_asserted", Some(R1))
    );
    let (current, state_at, due): (
        Option<String>,
        Option<chrono::DateTime<chrono::Utc>>,
        chrono::DateTime<chrono::Utc>,
    ) = sqlx::query_as(
        "SELECT current_cid, state_at, relay_followup_due FROM subject_record_state WHERE uri = $1",
    )
    .bind(uri("a"))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(current, None, "no live state from a relay");
    assert_eq!(state_at, None);
    assert!(
        due > chrono::DateTime::<chrono::Utc>::MIN_UTC,
        "a follow-up read is queued"
    );

    // A block whose content does not hash to the op's CID: dropped and
    // logged; the op is still written.
    let (claimed, _) = post("the genuine edit");
    let (_, forged) = post("a forged body");
    c1.handle(&commit(C {
        seq: 6,
        did: DID,
        rev: "3kaaaaaaaac24",
        ops: vec![(Action::Update, path("a"), Some(claimed.clone()))],
        blocks: vec![(claimed.clone(), forged)],
    }))
    .await
    .unwrap();
    assert_eq!(
        count(
            &pool,
            &format!(
                "SELECT count(*) FROM subject_snapshot WHERE cid = '{}'",
                claimed.to_string_base32()
            )
        )
        .await,
        0
    );
    assert_eq!(count(&pool, "SELECT count(*) FROM hosting_event").await, 2);
    let log = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("snapshot_cid_unverified"), "{log}");
    // The signed tree holds the claimed CID, so the op is verified,
    // without content.
    let held: Option<bool> = sqlx::query_scalar(
        "SELECT content_held FROM hosting_event WHERE cid = $1 AND verification = 'verified'",
    )
    .bind(claimed.to_string_base32())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(held, Some(false));

    // Nothing the consumer writes outside the snapshot, or logs, holds
    // record content (proof rows hold only the commit and MST nodes).
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT row_to_json(h)::text FROM hosting_event h
         UNION ALL SELECT encode(blocks, 'escape') FROM relay_proof",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 4, "two rows, two proof rows");
    assert!(rows.iter().all(|r| !r.contains(MARKER)));
    assert!(!log.contains(MARKER));
    let state: String =
        sqlx::query_scalar("SELECT row_to_json(s)::text FROM subject_record_state s")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!state.contains(MARKER));
}

#[crate::testing::cairn_test]
async fn account_and_identity_frames_of_tracked_dids_only(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let mut c1 = consumer(&pool, R1, &set);
    let m = |pairs: Vec<(&str, LexValue)>| {
        LexValue::Map(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
    };
    let s = |v: &str| LexValue::String(v.to_owned());
    for (seq, did) in [(1, DID), (2, "did:plc:strangerzaaaaaaaaaaaaaaa")] {
        c1.handle(&encode_frame(
            "#account",
            &m(vec![
                ("seq", LexValue::Integer(seq)),
                ("did", s(did)),
                ("active", LexValue::Bool(false)),
                ("status", s("deactivated")),
            ]),
        ))
        .await
        .unwrap();
        c1.handle(&encode_frame(
            "#identity",
            &m(vec![
                ("seq", LexValue::Integer(seq + 10)),
                ("did", s(did)),
                ("handle", s("new.example")),
            ]),
        ))
        .await
        .unwrap();
    }
    type Row = (String, String, Option<String>, Option<bool>, Option<String>);
    let rows: Vec<Row> =
        sqlx::query_as("SELECT did, kind, status, active, handle FROM hosting_event ORDER BY seq")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        rows,
        vec![
            (
                DID.to_owned(),
                "account".to_owned(),
                Some("deactivated".to_owned()),
                Some(false),
                None
            ),
            (
                DID.to_owned(),
                "identity".to_owned(),
                None,
                None,
                Some("new.example".to_owned())
            ),
        ]
    );
}

/// The consumer holds the resolver and
/// never fetches through it; `#identity` of a tracked DID from relay A makes
/// no document current for A until a later-started fetch, relay B and an
/// untracked DID unaffected.
#[crate::testing::cairn_test]
async fn an_identity_frame_defers_only_its_relay_and_the_consumer_never_fetches(pool: PgPool) {
    use crate::clients::did::Freshness;
    use crate::testing::{Reply, StubServer};

    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let plc = StubServer::start().await;
    let doc = |did: &str| {
        serde_json::json!({"id": did, "service": [{"id": "#atproto_pds",
            "type": "AtprotoPersonalDataServer", "serviceEndpoint": "https://pds.example"}]})
    };
    plc.script("GET", &format!("/{DID}"), [Reply::json(200, &doc(DID))]);
    plc.script(
        "GET",
        "/did:plc:strangerzaaaaaaaaaaaaaaa",
        [Reply::json(200, &doc("did:plc:strangerzaaaaaaaaaaaaaaa"))],
    );
    let resolver = DidResolver::with(
        crate::clients::http::HttpClient::with_policy(STUB),
        Url::parse(&plc.url()).unwrap(),
        Arc::new(crate::clock::SystemClock),
    );
    for did in [DID, "did:plc:strangerzaaaaaaaaaaaaaaa"] {
        resolver.resolve(did, Freshness::Fresh).await.unwrap();
    }
    let fetches = plc.requests().len();
    let mut c1 = consumer_with(&pool, R1, &set, resolver.clone());
    for (seq, did) in [(1, DID), (2, "did:plc:strangerzaaaaaaaaaaaaaaa")] {
        c1.handle(&encode_frame(
            "#identity",
            &LexValue::Map(BTreeMap::from([
                ("seq".to_owned(), LexValue::Integer(seq)),
                ("did".to_owned(), LexValue::String(did.to_owned())),
            ])),
        ))
        .await
        .unwrap();
    }
    assert!(
        resolver.current_for_relay(R1, DID).is_none(),
        "deferred for R1"
    );
    assert!(
        resolver.current_for_relay(R2, DID).is_some(),
        "R2 unaffected"
    );
    assert!(
        resolver
            .current_for_relay(R1, "did:plc:strangerzaaaaaaaaaaaaaaa")
            .is_some(),
        "an untracked DID's #identity records nothing"
    );
    assert_eq!(
        plc.requests().len(),
        fetches,
        "the consumer fetched nothing"
    );
    // A fetch that starts later makes it current for R1 again.
    tokio::time::sleep(Duration::from_millis(5)).await;
    resolver.resolve(DID, Freshness::Fresh).await.unwrap();
    assert!(resolver.current_for_relay(R1, DID).is_some());
}

#[crate::testing::cairn_test]
async fn a_commit_between_the_intake_read_and_the_commit_is_kept(pool: PgPool) {
    let set = tracked_set(&pool).await;
    let mut c1 = consumer(&pool, R1, &set);
    let target = uri("new");
    let guard = set.pre_add(Some(&target), DID);
    let (cid, block) = post("edited during intake");
    c1.handle(&commit(C {
        seq: 40,
        did: DID,
        rev: "3kaaaaaaaad23",
        ops: vec![(Action::Update, path("new"), Some(cid.clone()))],
        blocks: vec![(cid, block)],
    }))
    .await
    .unwrap();
    assert_eq!(count(&pool, "SELECT count(*) FROM hosting_event").await, 0);
    assert_eq!(
        c1.storable_cursor(),
        Some(39),
        "the cursor never passes a held frame"
    );
    // The event commits (its rows exist), then the held frame applies.
    track(&pool, "new").await;
    guard.committed();
    assert_eq!(
        c1.storable_cursor(),
        Some(39),
        "released is not applied: a crash now reads the frame again"
    );
    assert_eq!(c1.apply_released().await, 1);
    assert_eq!(count(&pool, "SELECT count(*) FROM hosting_event").await, 1);
    assert_eq!(c1.storable_cursor(), Some(40));

    // A failed event's held frames are dropped.
    let other = uri("failed");
    let guard = set.pre_add(Some(&other), "did:plc:failingzaaaaaaaaaaaaaaaa");
    c1.handle(&commit(C {
        seq: 41,
        did: "did:plc:failingzaaaaaaaaaaaaaaaa",
        rev: "3kaaaaaaaad24",
        ops: vec![(Action::Delete, "app.bsky.feed.post/failed".into(), None)],
        blocks: vec![],
    }))
    .await
    .unwrap();
    drop(guard);
    assert_eq!(c1.apply_released().await, 0);
    assert_eq!(c1.storable_cursor(), Some(41));
    assert_eq!(count(&pool, "SELECT count(*) FROM hosting_event").await, 1);
}

#[crate::testing::cairn_test]
async fn a_relay_stream_resumes_from_its_cursor_without_duplicates(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let (cid1, b1) = post("one");
    let (cid2, b2) = post("two");
    let frames = vec![
        (
            1,
            commit(C {
                seq: 1,
                did: DID,
                rev: "3kaaaaaaaae23",
                ops: vec![(Action::Create, path("a"), Some(cid1.clone()))],
                blocks: vec![(cid1, b1)],
            }),
        ),
        (
            2,
            commit(C {
                seq: 2,
                did: DID,
                rev: "3kaaaaaaaae24",
                ops: vec![(Action::Update, path("a"), Some(cid2.clone()))],
                blocks: vec![(cid2, b2)],
            }),
        ),
    ];
    let stub = RelayStub::start(frames).await;
    let relay = "wss://stub.example";
    let status = Arc::new(RelayStatus::new(false));
    // The stub upgrades only on the subscribeRepos path: the first run is
    // configured with the host root (the path is appended), the restart
    // with a URL already carrying the path (not doubled).
    let run = |status: Arc<RelayStatus>, configured: String| {
        let c = Consumer::new(
            pool.clone(),
            relay,
            Url::parse(&configured).unwrap(),
            STUB,
            set.clone(),
            status,
            idle_resolver(),
        );
        tokio::spawn(c.run())
    };
    let task = run(status.clone(), stub.url());
    let mut cursor = None;
    for _ in 0..100 {
        cursor = apply::load_cursor(&pool, relay).await.unwrap();
        if cursor == Some(2) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(cursor, Some(2), "the cursor follows the processed frames");
    assert!(status.connected(relay));
    assert_eq!(count(&pool, "SELECT count(*) FROM hosting_event").await, 2);
    task.abort();

    // Restarted: resumes from the stored cursor; nothing is written twice.
    let task = run(
        Arc::new(RelayStatus::new(false)),
        format!("{}{}/", stub.url(), stream::SUBSCRIBE_PATH),
    );
    for _ in 0..100 {
        if stub.cursors().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(stub.cursors(), vec![None, Some(2)]);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(count(&pool, "SELECT count(*) FROM hosting_event").await, 2);
    task.abort();
}

#[test]
fn configured_relay_urls_get_the_subscribe_path_once() {
    let full = |u: &str| stream::subscribe_url(&Url::parse(u).unwrap()).to_string();
    let want = "wss://bsky.network/xrpc/com.atproto.sync.subscribeRepos";
    // The defaults are host roots.
    assert_eq!(full("wss://bsky.network"), want);
    assert_eq!(full("wss://bsky.network/"), want);
    assert_eq!(
        full("wss://relay.fire.hose.cam"),
        "wss://relay.fire.hose.cam/xrpc/com.atproto.sync.subscribeRepos"
    );
    // Already carrying the path: accepted, never doubled.
    assert_eq!(full(want), want);
    assert_eq!(full(&format!("{want}/")), want);
    // A root under a path prefix keeps the prefix; the port is kept.
    assert_eq!(
        full("wss://relay.example:8443/base/"),
        "wss://relay.example:8443/base/xrpc/com.atproto.sync.subscribeRepos"
    );
}

#[tokio::test]
async fn the_relay_stub_upgrades_only_on_the_subscribe_path() {
    let stub = RelayStub::start(Vec::new()).await;
    for wrong in [
        stub.url(),
        format!("{}/", stub.url()),
        format!(
            "{}/xrpc/com.atproto.sync.subscribeRepos/xrpc/com.atproto.sync.subscribeRepos",
            stub.url()
        ),
    ] {
        let Err(e) = tokio_tungstenite::connect_async(wrong.as_str()).await else {
            panic!("{wrong} upgraded");
        };
        assert!(
            matches!(&e, tokio_tungstenite::tungstenite::Error::Http(r) if r.status() == 404),
            "{wrong}: {e}"
        );
    }
    let right = format!("{}{}", stub.url(), stream::SUBSCRIBE_PATH);
    tokio_tungstenite::connect_async(right.as_str())
        .await
        .expect("the subscribe path upgrades");
    for _ in 0..100 {
        if !stub.cursors().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Only the one upgraded connection was recorded.
    assert_eq!(stub.cursors(), vec![None]);
}

#[tokio::test]
async fn plain_ws_and_private_addresses_are_refused_in_production() {
    let Err(err) = stream::connect(
        &Url::parse("ws://relay.example/xrpc/x").unwrap(),
        FetchPolicy::STRICT,
    )
    .await
    else {
        panic!("plain ws refused");
    };
    assert!(matches!(err, stream::ConnectError::NotWss), "{err}");
    for u in ["wss://127.0.0.1:9/x", "wss://[::1]:9/x", "wss://10.0.0.1/x"] {
        let Err(err) = stream::connect(&Url::parse(u).unwrap(), FetchPolicy::STRICT).await else {
            panic!("{u} refused");
        };
        assert!(matches!(err, stream::ConnectError::Blocked), "{u}: {err}");
    }
}

#[crate::testing::cairn_test]
async fn an_empty_relay_list_turns_the_log_off(pool: PgPool) {
    let set = TrackedSet::new();
    let (status, tasks) = start(&pool, &[], |_| STUB, &set, &idle_resolver()).await;
    assert!(status.disabled);
    assert!(tasks.is_empty());
    assert!(
        !status.silent_for(Duration::ZERO, tokio::time::Instant::now()),
        "no silence warning while the log is off"
    );
}
