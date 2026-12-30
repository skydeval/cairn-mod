//! The remaining relay cases: per-relay chains, gaps, bounds, block
//! stripping, forged revs and follow-up reads.

use std::sync::Arc;

use chrono::{DateTime, TimeDelta, Utc};
use proto_blue::lex_data::Cid;
use serde_json::json;
use sqlx::PgPool;
use url::Url;

use super::apply::{CommitApplied, CommitLevel, apply_commit};
use super::chain::{self, GapKind, tid_at};
use super::followup::{self, AccountChecks, FollowupOutcome, OwnTakedownCheck};
use super::frame::{Action, Commit, Op, encode_frame};
use super::tests::{
    Capture, DID, R1, R2, author, consumer, count, last_rev, post, signed_frame, track,
    tracked_set, uri, verifying_consumer, verifying_resolver,
};
use super::tracked::TrackedSet;
use super::verify::Class;
use crate::auth::key::SigningKey;
use crate::auth::outbound::ServiceSigner;
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clients::pds::PdsClient;
use crate::clock::ManualClock;
use crate::model::record::check_version;
use crate::model::snapshot::chain::{
    ChainInput, IndexAnswer, IndexLive, IndexVersion, ReadOutcome, apply_read,
};
use crate::telemetry::Redacted;
use crate::testing::{EventFixture, Reply, StubServer, TestSubject};

/// A rev `secs` after a fixed point an hour ago.
fn rev(secs: i64) -> String {
    static BASE: std::sync::OnceLock<DateTime<Utc>> = std::sync::OnceLock::new();
    let base = *BASE.get_or_init(|| Utc::now() - TimeDelta::hours(1));
    tid_at(base + TimeDelta::seconds(secs))
}

fn op(action: Action, rkey: &str, cid: Option<&Cid>) -> Op {
    Op {
        action,
        collection: "app.bsky.feed.post".into(),
        rkey: rkey.into(),
        cid: cid.cloned(),
        prev: None,
    }
}

/// A genuine signed commit of `ops` at `rev` from the test's author repo
/// (`tests::signed_frame`: checked through the verifier), as decoded.
fn mk(seq: i64, rev: &str, since: Option<&str>, ops: Vec<Op>, blocks: &[(Cid, Vec<u8>)]) -> Commit {
    let ops: Vec<(Action, String, Option<Cid>)> = ops
        .iter()
        .map(|o| {
            (
                o.action,
                format!("{}/{}", o.collection, o.rkey),
                o.cid.clone(),
            )
        })
        .collect();
    let mut f = signed_frame(seq, DID, rev, since, &ops, blocks);
    f.time = None;
    f.decoded()
}

/// Apply `c` with a current document for the author (genuine frames
/// verify at once, so their blocks are stored as unverified ones were).
async fn apply(pool: &PgPool, relay: &str, set: &TrackedSet, c: &Commit) -> CommitApplied {
    let resolver = verifying_resolver(pool).await;
    apply_commit(pool, relay, c, set, &resolver).await.unwrap()
}

async fn missing(pool: &PgPool, relay: &str) -> Vec<String> {
    let v: serde_json::Value =
        sqlx::query_scalar("SELECT missing_revs FROM relay_chain WHERE relay = $1 AND did = $2")
            .bind(relay)
            .bind(DID)
            .fetch_one(pool)
            .await
            .unwrap();
    v.as_array()
        .unwrap()
        .iter()
        .map(|m| m["rev"].as_str().unwrap().to_owned())
        .collect()
}

async fn gap_version(pool: &PgPool) -> Option<i64> {
    sqlx::query_scalar("SELECT version FROM relay_gap WHERE did = $1")
        .bind(DID)
        .fetch_optional(pool)
        .await
        .unwrap()
}

#[crate::testing::cairn_test]
async fn per_relay_chains_remember_a_skipped_rev_and_raise_it_once(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let (r1, r2, r3) = (rev(1), rev(2), rev(3));
    let e = |r: &str, s: Option<&str>| mk(1, r, s, vec![op(Action::Delete, "a", None)], &[]);
    // The fast relay delivers all three; the slow one skips r2.
    for c in [e(&r1, None), e(&r2, Some(&r1)), e(&r3, Some(&r2))] {
        assert!(!apply(&pool, R1, &set, &c).await.gap);
    }
    assert!(!apply(&pool, R2, &set, &e(&r1, None)).await.gap);
    assert!(!apply(&pool, R2, &set, &e(&r3, Some(&r2))).await.gap);
    assert_eq!(missing(&pool, R2).await, vec![r2.clone()]);
    assert!(
        missing(&pool, R1).await.is_empty(),
        "the other chain is unaffected"
    );
    assert_eq!(last_rev(&pool, R2, DID).await.as_deref(), Some(r3.as_str()));
    assert_eq!(gap_version(&pool).await, None);

    // The fast relay's copy of r2 never fills the slow relay's entry.
    apply(&pool, R1, &set, &e(&r2, Some(&r1))).await;
    assert_eq!(missing(&pool, R2).await, vec![r2.clone()]);

    // Not yet 60 s: nothing raised. Past it: one gap, the entry removed,
    // and never raised again.
    assert_eq!(chain::expire_missing_once(&pool).await.unwrap(), 0);
    sqlx::query(
        "UPDATE relay_chain SET missing_revs = jsonb_set(missing_revs, '{0,first_seen_at}',
             to_jsonb(clock_timestamp() - interval '61 seconds'))
         WHERE relay = $1",
    )
    .bind(R2)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(chain::expire_missing_once(&pool).await.unwrap(), 1);
    assert!(gap_version(&pool).await.is_some());
    assert!(missing(&pool, R2).await.is_empty());
    assert_eq!(chain::expire_missing_once(&pool).await.unwrap(), 0);
}

#[crate::testing::cairn_test]
async fn a_late_commit_fills_its_own_relays_missing_rev(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let (r1, r2, r3) = (rev(1), rev(2), rev(3));
    let e = |r: &str, s: Option<&str>| mk(1, r, s, vec![op(Action::Delete, "a", None)], &[]);
    apply(&pool, R2, &set, &e(&r1, None)).await;
    apply(&pool, R2, &set, &e(&r3, Some(&r2))).await;
    assert_eq!(missing(&pool, R2).await, vec![r2.clone()]);
    let late = apply(&pool, R2, &set, &e(&r2, Some(&r1))).await;
    assert!(!late.gap, "a replay below last_rev never makes a gap");
    assert!(missing(&pool, R2).await.is_empty(), "filled");
    assert_eq!(last_rev(&pool, R2, DID).await.as_deref(), Some(r3.as_str()));
}

#[crate::testing::cairn_test]
async fn a_stripped_block_is_filled_by_the_honest_copy_and_a_forged_cid_is_written_beside(
    pool: PgPool,
) {
    let cap = Capture::default();
    let _guard = cap.install();
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let (cid, block) = post("genuine");
    let r1 = rev(10);
    // The fast relay strips the block.
    let stripped = mk(1, &r1, None, vec![op(Action::Update, "a", Some(&cid))], &[]);
    let a = apply(&pool, R1, &set, &stripped).await;
    assert_eq!((a.written, a.stored), (1, 0));
    // The slow relay's honest copy: no new row, but the block is stored.
    let honest = mk(
        1,
        &r1,
        None,
        vec![op(Action::Update, "a", Some(&cid))],
        &[(cid.clone(), block)],
    );
    let b = apply(&pool, R2, &set, &honest).await;
    assert_eq!((b.written, b.copies, b.stored), (0, 1, 1));
    assert_eq!(
        count(&pool, "SELECT count(*) FROM subject_snapshot").await,
        1
    );
    // A forged op at the same rev with another CID is a different op:
    // written beside, and logged.
    let (fcid, fblock) = post("forged");
    let forged = mk(
        2,
        &r1,
        None,
        vec![op(Action::Update, "a", Some(&fcid))],
        &[(fcid.clone(), fblock)],
    );
    assert_eq!(apply(&pool, R1, &set, &forged).await.written, 1);
    assert_eq!(count(&pool, "SELECT count(*) FROM hosting_event").await, 2);
    assert!(cap.text().contains("relay_conflicting_op"));
}

#[crate::testing::cairn_test]
async fn bounds_on_versions_ops_and_blocks_hold_per_relay(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    // 21 forged versions from one relay: 20 kept.
    let mut prev: Option<String> = None;
    for i in 0..21 {
        let (cid, block) = post(&format!("forged {i}"));
        let r = rev(100 + i);
        apply(
            &pool,
            R1,
            &set,
            &mk(
                i,
                &r,
                prev.as_deref(),
                vec![op(Action::Update, "a", Some(&cid))],
                &[(cid.clone(), block)],
            ),
        )
        .await;
        prev = Some(r);
    }
    let forged = count(
        &pool,
        &format!("SELECT count(*) FROM subject_snapshot WHERE source_relay = '{R1}'"),
    )
    .await;
    assert_eq!(forged, 20);
    assert!(cap.text().contains("relay_version_cap"));
    // The honest relay's version is still stored.
    let (cid, block) = post("honest edit");
    let honest = apply(
        &pool,
        R2,
        &set,
        &mk(
            1,
            &rev(200),
            None,
            vec![op(Action::Update, "a", Some(&cid))],
            &[(cid, block)],
        ),
    )
    .await;
    assert_eq!(honest.stored, 1);

    // Past 10,000 ops a day the forging relay's ops are counted, not
    // written, and a DID gap is written; the honest relay's still are.
    sqlx::query(
        "UPDATE relay_chain SET ops_day = (clock_timestamp() AT TIME ZONE 'UTC')::date,
             ops_count = 9999 WHERE relay = $1",
    )
    .bind(R1)
    .execute(&pool)
    .await
    .unwrap();
    let before = count(&pool, "SELECT count(*) FROM hosting_event").await;
    let over = mk(
        50,
        &rev(300),
        prev.as_deref(),
        vec![op(Action::Delete, "a", None), op(Action::Delete, "a", None)],
        &[],
    );
    let o = apply(&pool, R1, &set, &over).await;
    assert!(o.capped && o.gap);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM hosting_event").await,
        before
    );
    assert!(cap.text().contains("relay_op_cap"));
    // So are those of a frame with more ops than a commit may have, however
    // few came before it that day.
    sqlx::query("UPDATE relay_chain SET ops_count = 0 WHERE relay = $1")
        .bind(R1)
        .execute(&pool)
        .await
        .unwrap();
    let ops = (0..=super::apply::MAX_COMMIT_OPS)
        .map(|_| op(Action::Delete, "a", None))
        .collect();
    let o = apply(&pool, R1, &set, &mk(51, &rev(302), None, ops, &[])).await;
    assert!(o.capped && o.gap);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM hosting_event").await,
        before
    );
    let ok = apply(
        &pool,
        R2,
        &set,
        &mk(
            2,
            &rev(301),
            Some(&rev(200)),
            vec![op(Action::Delete, "a", None)],
            &[],
        ),
    )
    .await;
    assert_eq!(ok.written, 1);

    // A block over 2 MiB is refused.
    let (big_cid, big) = post(&"x".repeat(2 * 1024 * 1024 + 1));
    let b = apply(
        &pool,
        R2,
        &set,
        &mk(
            3,
            &rev(302),
            Some(&rev(301)),
            vec![op(Action::Update, "a", Some(&big_cid))],
            &[(big_cid.clone(), big)],
        ),
    )
    .await;
    assert_eq!(b.dropped, 1);
    assert!(cap.text().contains("relay_block_too_large"));
}

#[crate::testing::cairn_test]
async fn a_followup_is_queued_at_most_once_per_5_minutes_per_uri(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    // A read was just made.
    sqlx::query(
        "INSERT INTO subject_record_state (uri, did, relay_followup_last_at)
         VALUES ($1, $2, clock_timestamp())",
    )
    .bind(uri("a"))
    .bind(DID)
    .execute(&pool)
    .await
    .unwrap();
    apply(
        &pool,
        R1,
        &set,
        &mk(1, &rev(1), None, vec![op(Action::Delete, "a", None)], &[]),
    )
    .await;
    let (due, last): (DateTime<Utc>, DateTime<Utc>) = sqlx::query_as(
        "SELECT relay_followup_due, relay_followup_last_at FROM subject_record_state WHERE uri = $1",
    )
    .bind(uri("a"))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        due,
        last + TimeDelta::minutes(5),
        "not before the 5-minute bound"
    );
    // A merge never moves a due time later.
    sqlx::query("UPDATE subject_record_state SET relay_followup_due = $2 WHERE uri = $1")
        .bind(uri("a"))
        .bind(last + TimeDelta::minutes(1))
        .execute(&pool)
        .await
        .unwrap();
    apply(
        &pool,
        R2,
        &set,
        &mk(
            1,
            &rev(2),
            None,
            vec![op(Action::Update, "a", Some(&post("e").0))],
            &[],
        ),
    )
    .await;
    let due2: DateTime<Utc> =
        sqlx::query_scalar("SELECT relay_followup_due FROM subject_record_state WHERE uri = $1")
            .bind(uri("a"))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(due2, last + TimeDelta::minutes(1));
}

// Follow-up reads against a PDS stub.

const PRIV: &str = "tools.kryphocron.feed.postPrivate";

pub(super) struct Pds {
    pub(super) stub: StubServer,
    pub(super) resolver: DidResolver,
    pub(super) client: PdsClient,
}

/// A PDS stub serving [`DID`]'s document, repo status and latest commit,
/// with a resolver and a client reading it.
pub(super) async fn pds() -> Pds {
    let stub = StubServer::start().await;
    stub.script(
        "GET",
        &format!("/{DID}"),
        [Reply::json(
            200,
            &json!({"id": DID, "service": [{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer",
                                             "serviceEndpoint": stub.url()}]}),
        )],
    );
    // `getRepoStatus` and `getLatestCommit`: active by default.
    stub.script(
        "GET",
        "/xrpc/com.atproto.sync.getRepoStatus",
        [Reply::json(200, &json!({"did": DID, "active": true}))],
    );
    stub.script(
        "GET",
        "/xrpc/com.atproto.sync.getLatestCommit",
        [Reply::json(
            200,
            &json!({"cid": "bafyreicommit", "rev": rev(0)}),
        )],
    );
    let http = HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    });
    let clock = Arc::new(ManualClock::at(Utc::now()));
    let resolver = DidResolver::with(
        http.clone(),
        Url::parse(&stub.url()).unwrap(),
        clock.clone(),
    );
    let signer = ServiceSigner::new(
        "did:web:mod.example",
        Arc::new(SigningKey::from_bytes([0x42; 32])),
        clock.clone(),
    );
    Pds {
        resolver,
        client: PdsClient::new(http, signer, clock, Default::default()),
        stub,
    }
}

fn priv_uri(rkey: &str) -> String {
    format!("at://{DID}/{PRIV}/{rkey}")
}

fn priv_value(n: u32) -> serde_json::Value {
    json!({"$type": PRIV, "encodedContent": {"$bytes": "AAEC"}, "encodedContentCodec": "laquna/0.2",
           "createdAt": "2026-11-02T00:00:00Z", "n": n})
}

fn cid_of(v: &serde_json::Value) -> String {
    check_version(v, None).unwrap().cid.canonical()
}

async fn track_priv(pool: &PgPool, rkey: &str) -> i64 {
    let id = EventFixture::new("modEventReport", &TestSubject::kryphocron_post(DID, rkey))
        .insert(pool)
        .await;
    sqlx::query("INSERT INTO tracked_account (did) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(DID)
        .execute(pool)
        .await
        .unwrap();
    id
}

async fn queue_now(pool: &PgPool, uri: &str) {
    sqlx::query(
        "INSERT INTO subject_record_state (uri, did, relay_followup_due) VALUES ($1, $2, clock_timestamp())
         ON CONFLICT (uri) DO UPDATE SET relay_followup_due = clock_timestamp()",
    )
    .bind(uri)
    .bind(DID)
    .execute(pool)
    .await
    .unwrap();
}

type Live = (Option<String>, Option<DateTime<Utc>>, bool);

async fn live(pool: &PgPool, uri: &str) -> Live {
    sqlx::query_as(
        "SELECT current_cid, deleted_at, live_from_fallback FROM subject_record_state WHERE uri = $1",
    )
    .bind(uri)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn run_followups(pool: &PgPool, p: &Pds) -> usize {
    followup::followup_once(
        pool,
        &p.resolver,
        &p.client,
        &crate::testing::own_takedown_rule(),
        10,
    )
    .await
    .unwrap()
}

#[crate::testing::cairn_test]
async fn a_forged_update_is_never_current_and_the_followup_sets_the_real_version(pool: PgPool) {
    let set = TrackedSet::new();
    track_priv(&pool, "p").await;
    set.refresh(&pool).await.unwrap();
    let p = pds().await;
    // An invented block hashing to its own CID, from one relay.
    let forged = priv_value(666);
    let fblock = crate::model::record::encode_block(
        &crate::model::record::value_from_json(&forged).unwrap(),
    )
    .unwrap();
    let fcid = Cid::for_cbor(&fblock);
    let c = mk(
        1,
        &rev(1),
        None,
        vec![Op {
            action: Action::Update,
            collection: PRIV.into(),
            rkey: "p".into(),
            cid: Some(fcid.clone()),
            prev: None,
        }],
        &[(fcid.clone(), fblock)],
    );
    assert_eq!(apply(&pool, R1, &set, &c).await.stored, 1);
    assert_eq!(live(&pool, &priv_uri("p")).await.0, None, "never current");

    // The follow-up reads the PDS (no E5 client is involved at all) and
    // sets the real current version.
    let real = priv_value(1);
    p.stub.script(
        "GET",
        "/xrpc/com.atproto.repo.getRecord",
        [Reply::json(
            200,
            &json!({"uri": priv_uri("p"), "cid": cid_of(&real), "value": real}),
        )],
    );
    assert_eq!(run_followups(&pool, &p).await, 1);
    let (current, deleted, marker) = live(&pool, &priv_uri("p")).await;
    assert_eq!(current.as_deref(), Some(cid_of(&real).as_str()));
    assert!(deleted.is_none());
    assert!(
        marker,
        "a kryphocron post's PDS live state carries the marker"
    );
    let (src, prov): (String, String) =
        sqlx::query_as("SELECT source, provenance FROM subject_snapshot WHERE cid = $1")
            .bind(cid_of(&real))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((src.as_str(), prov.as_str()), ("pds", "author_pds"));
    let forged_prov: String =
        sqlx::query_scalar("SELECT provenance FROM subject_snapshot WHERE cid = $1")
            .bind(fcid.to_string_base32())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(forged_prov, "source_asserted");
    // The queue entry is served.
    assert_eq!(run_followups(&pool, &p).await, 0);
}

#[crate::testing::cairn_test]
async fn the_followup_raises_a_relay_version_to_author_pds(pool: PgPool) {
    let set = TrackedSet::new();
    track_priv(&pool, "p").await;
    set.refresh(&pool).await.unwrap();
    let p = pds().await;
    let v = priv_value(7);
    let block =
        crate::model::record::encode_block(&crate::model::record::value_from_json(&v).unwrap())
            .unwrap();
    let cid = Cid::for_cbor(&block);
    let c = mk(
        1,
        &rev(1),
        None,
        vec![Op {
            action: Action::Update,
            collection: PRIV.into(),
            rkey: "p".into(),
            cid: Some(cid.clone()),
            prev: None,
        }],
        &[(cid.clone(), block)],
    );
    apply(&pool, R1, &set, &c).await;
    p.stub.script(
        "GET",
        "/xrpc/com.atproto.repo.getRecord",
        [Reply::json(
            200,
            &json!({"uri": priv_uri("p"), "cid": cid_of(&v), "value": v}),
        )],
    );
    run_followups(&pool, &p).await;
    let (src, prov): (String, String) =
        sqlx::query_as("SELECT source, provenance FROM subject_snapshot WHERE cid = $1")
            .bind(cid.to_string_base32())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (src.as_str(), prov.as_str()),
        ("relay", "author_pds"),
        "first writer kept, provenance raised"
    );
    assert_eq!(
        p.stub.requests_to("/xrpc/com.atproto.repo.getRecord").len(),
        1
    );
}

#[crate::testing::cairn_test]
async fn a_false_relay_delete_is_corrected_and_no_report_moves_to_gone(pool: PgPool) {
    let set = TrackedSet::new();
    let event = track_priv(&pool, "p").await;
    set.refresh(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO report_snapshot (event_id, uri, reported_cid, status) VALUES ($1, $2, 'bafyreinone', 'unavailable')",
    )
    .bind(event)
    .bind(priv_uri("p"))
    .execute(&pool)
    .await
    .unwrap();
    let p = pds().await;
    let c = mk(
        1,
        &rev(1),
        None,
        vec![Op {
            action: Action::Delete,
            collection: PRIV.into(),
            rkey: "p".into(),
            cid: None,
            prev: None,
        }],
        &[],
    );
    apply(&pool, R1, &set, &c).await;
    assert_eq!(
        live(&pool, &priv_uri("p")).await.1,
        None,
        "a relay delete sets no deleted_at"
    );
    let real = priv_value(1);
    p.stub.script(
        "GET",
        "/xrpc/com.atproto.repo.getRecord",
        [Reply::json(
            200,
            &json!({"uri": priv_uri("p"), "cid": cid_of(&real), "value": real}),
        )],
    );
    run_followups(&pool, &p).await;
    let (current, deleted, _) = live(&pool, &priv_uri("p")).await;
    assert!(current.is_some() && deleted.is_none(), "kept live");
    let status: String = sqlx::query_scalar("SELECT status FROM report_snapshot")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_ne!(status, "gone");
}

#[crate::testing::cairn_test]
async fn an_edit_then_delete_stays_deleted_against_a_lagging_e5(pool: PgPool) {
    track_priv(&pool, "p").await;
    let p = pds().await;
    queue_now(&pool, &priv_uri("p")).await;
    p.stub.script(
        "GET",
        "/xrpc/com.atproto.repo.getRecord",
        [Reply::xrpc_error(400, "RecordNotFound", "gone")],
    );
    run_followups(&pool, &p).await;
    let (_, deleted, marker) = live(&pool, &priv_uri("p")).await;
    assert!(deleted.is_some() && marker, "deleted, from the PDS");
    // A lagging E5 serving the edit with a newer live.at leaves it deleted.
    let edit = priv_value(2);
    let the_uri = priv_uri("p");
    let input = ChainInput::new(&the_uri, DID, PRIV, "p", &[]);
    let outcome = ReadOutcome {
        answers: vec![crate::model::snapshot::chain::Answer::Index(
            IndexAnswer::Versions {
                versions: vec![IndexVersion {
                    cid: cid_of(&edit),
                    indexed_at: Utc::now(),
                    value: Redacted(edit.clone()),
                }],
                live: Some(IndexLive {
                    cid: cid_of(&edit),
                    at: Utc::now() + TimeDelta::minutes(1),
                    tracking: None,
                }),
                degraded: false,
            },
        )],
        completed: true,
        degraded: false,
        pds_host: None,
        account: None,
        e5_sent_at: None,
    };
    let mut conn = pool.acquire().await.unwrap();
    apply_read(
        &mut conn,
        &input,
        &outcome,
        false,
        &crate::testing::own_takedown_rule(),
    )
    .await
    .unwrap();
    let (current, deleted, _) = live(&pool, &priv_uri("p")).await;
    assert!(deleted.is_some() && current.is_none(), "still deleted");
}

/// The follow-up judges the shared rule for the host it read: an
/// account row of cairn's at that host makes a version `source_asserted`
/// with no live state; a row at another host holds nothing, so a
/// `RecordNotFound` there is the author's deletion.
#[crate::testing::cairn_test]
async fn the_followup_uses_the_shared_rule_for_the_host_it_read(pool: PgPool) {
    track_priv(&pool, "v").await;
    track_priv(&pool, "n").await;
    let p = pds().await;
    let here = crate::config::normalize_url(&p.stub.url()).unwrap();
    for target in [here.as_str(), "https://elsewhere.example"] {
        sqlx::query(
            "INSERT INTO enforcement_outbox (kind, target_did, target_url, did, ref, applied,
                                             created_at, updated_at)
             VALUES ('account', $3, $2, $1, 'r', $4, clock_timestamp(), clock_timestamp())",
        )
        .bind(DID)
        .bind(target)
        .bind(format!("did:web:t{}.example", target.len()))
        .bind(true)
        .execute(&pool)
        .await
        .unwrap();
    }
    // A version under the applied account row at the stub.
    let real = priv_value(77);
    p.stub.script(
        "GET",
        "/xrpc/com.atproto.repo.getRecord",
        [Reply::json(
            200,
            &json!({"uri": priv_uri("v"), "cid": cid_of(&real), "value": real}),
        )],
    );
    queue_now(&pool, &priv_uri("v")).await;
    assert_eq!(run_followups(&pool, &p).await, 1);
    let prov: String = sqlx::query_scalar("SELECT provenance FROM subject_snapshot WHERE cid = $1")
        .bind(cid_of(&real))
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(prov, "source_asserted", "under an account row");
    assert_eq!(live(&pool, &priv_uri("v")).await.0, None, "no live state");

    // The stub's row settles (reversed, confirmed long ago); only the other
    // host's applied row is left, which does not hold for this read.
    sqlx::query(
        "UPDATE enforcement_outbox SET applied = false, generation = 2, pushed_generation = 2,
             pushed_applied = false WHERE target_url = $1",
    )
    .bind(here.as_str())
    .execute(&pool)
    .await
    .unwrap();
    p.stub.script(
        "GET",
        "/xrpc/com.atproto.repo.getRecord",
        [Reply::xrpc_error(400, "RecordNotFound", "gone")],
    );
    queue_now(&pool, &priv_uri("n")).await;
    assert_eq!(run_followups(&pool, &p).await, 1);
    assert!(
        live(&pool, &priv_uri("n")).await.1.is_some(),
        "a deletion: no row for this host may be applied"
    );
}

#[crate::testing::cairn_test]
async fn a_pds_not_found_under_cairns_own_row_is_a_failed_read_and_retried(pool: PgPool) {
    track_priv(&pool, "p").await;
    let p = pds().await;
    // The row is for the host the read is sent to (the stub PDS).
    let host = crate::config::normalize_url(&p.stub.url()).unwrap();
    sqlx::query(
        "INSERT INTO enforcement_outbox (kind, target_did, target_url, did, uri, ref, applied, created_at, updated_at)
         VALUES ('record', 'did:web:pds.example', $3, $1, $2, 'r', true, clock_timestamp(), clock_timestamp())",
    )
    .bind(DID)
    .bind(priv_uri("p"))
    .bind(host.as_str())
    .execute(&pool)
    .await
    .unwrap();
    queue_now(&pool, &priv_uri("p")).await;
    p.stub.script(
        "GET",
        "/xrpc/com.atproto.repo.getRecord",
        [Reply::xrpc_error(400, "RecordNotFound", "taken down")],
    );
    let (due, att): (DateTime<Utc>, i32) = sqlx::query_as(
        "SELECT relay_followup_due, relay_followup_attempts FROM subject_record_state WHERE uri = $1",
    )
    .bind(priv_uri("p"))
    .fetch_one(&pool)
    .await
    .unwrap();
    let r = followup::followup(
        &pool,
        &p.resolver,
        &p.client,
        &crate::testing::own_takedown_rule(),
        &mut AccountChecks::new(),
        &priv_uri("p"),
        due,
        att,
    )
    .await
    .unwrap();
    assert_eq!(r, FollowupOutcome::Retry);
    let (_, deleted, _) = live(&pool, &priv_uri("p")).await;
    assert!(deleted.is_none(), "not a deletion");
    let (due2, att2, last): (DateTime<Utc>, i32, DateTime<Utc>) = sqlx::query_as(
        "SELECT relay_followup_due, relay_followup_attempts, relay_followup_last_at
         FROM subject_record_state WHERE uri = $1",
    )
    .bind(priv_uri("p"))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(att2, 1);
    assert_eq!(due2, last + TimeDelta::minutes(5), "the 1-minute step is 5");
    // After the last retry it is dropped and the count reset.
    let r = followup::followup(
        &pool,
        &p.resolver,
        &p.client,
        &crate::testing::own_takedown_rule(),
        &mut AccountChecks::new(),
        &priv_uri("p"),
        due2,
        5,
    )
    .await
    .unwrap();
    // (The selected attempts do not match the row's 1, so bookkeeping keeps
    // the row's entry; a matching selection drops it.)
    assert_eq!(r, FollowupOutcome::Dropped);
    sqlx::query("UPDATE subject_record_state SET relay_followup_attempts = 5 WHERE uri = $1")
        .bind(priv_uri("p"))
        .execute(&pool)
        .await
        .unwrap();
    followup::followup(
        &pool,
        &p.resolver,
        &p.client,
        &crate::testing::own_takedown_rule(),
        &mut AccountChecks::new(),
        &priv_uri("p"),
        due2,
        5,
    )
    .await
    .unwrap();
    let (cleared, att3): (bool, i32) = sqlx::query_as(
        "SELECT relay_followup_due = '-infinity', relay_followup_attempts
         FROM subject_record_state WHERE uri = $1",
    )
    .bind(priv_uri("p"))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(cleared, "dropped");
    assert_eq!(att3, 0, "the drop resets the attempts");
}

#[crate::testing::cairn_test]
async fn gaps_are_persisted_served_and_merged_by_version(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    track(&pool, "a").await;
    track(&pool, "b").await;
    let set = tracked_set(&pool).await;
    let mut c1 = consumer(&pool, R1, &set);

    // OutdatedCursor: a relay gap per tracked DID.
    c1.handle(&encode_frame(
        "#info",
        &proto_blue::lex_data::LexValue::Map(
            [(
                "name".to_owned(),
                proto_blue::lex_data::LexValue::String("OutdatedCursor".into()),
            )]
            .into(),
        ),
    ))
    .await
    .unwrap();
    let kind: String = sqlx::query_scalar("SELECT kind FROM relay_gap WHERE did = $1")
        .bind(DID)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(kind, "relay");

    // Served: a follow-up for each tracked record and the profile, then
    // deleted at the version read.
    assert_eq!(followup::serve_gaps_once(&pool).await.unwrap(), 1);
    assert_eq!(gap_version(&pool).await, None);
    let queued: Vec<String> = sqlx::query_scalar(
        "SELECT uri FROM subject_record_state WHERE relay_followup_due <> '-infinity' ORDER BY uri",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        queued,
        vec![
            format!("at://{DID}/app.bsky.actor.profile/self"),
            uri("a"),
            uri("b")
        ]
    );
    assert!(cap.text().contains("relay_gap"));

    // A gap merged while the worker serves keeps its row.
    let mut conn = pool.acquire().await.unwrap();
    let v1 = chain::write_gap(&mut conn, DID, GapKind::Did)
        .await
        .unwrap();
    let v2 = chain::write_gap(&mut conn, DID, GapKind::Did)
        .await
        .unwrap();
    assert_ne!(v1, v2);
    let deleted = sqlx::query("DELETE FROM relay_gap WHERE did = $1 AND version = $2")
        .bind(DID)
        .bind(v1)
        .execute(&pool)
        .await
        .unwrap()
        .rows_affected();
    assert_eq!(deleted, 0, "the stale version deletes nothing");
    assert_eq!(followup::serve_gaps_once(&pool).await.unwrap(), 1);
    assert_eq!(gap_version(&pool).await, None);

    // #sync resets the delivering relay's chain and writes a gap.
    // Only a verified #sync resets, so it is the
    // author's signed #sync, read with a current document.
    let e = |r: &str, s: Option<&str>| mk(1, r, s, vec![op(Action::Delete, "a", None)], &[]);
    apply(&pool, R1, &set, &e(&rev(1), None)).await;
    apply(&pool, R1, &set, &e(&rev(3), Some(&rev(2)))).await;
    assert_eq!(missing(&pool, R1).await.len(), 1);
    let sync = author(DID).sync(&rev(50)).sync_frame(9).encode();
    let mut c2 = verifying_consumer(&pool, R1, &set).await;
    c2.handle(&sync).await.unwrap();
    assert_eq!(last_rev(&pool, R1, DID).await, Some(rev(50)));
    assert!(missing(&pool, R1).await.is_empty());
    assert!(gap_version(&pool).await.is_some());
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM hosting_event WHERE kind = 'sync'"
        )
        .await,
        1
    );
}

/// A gap that cannot be served stays, and holds up no other.
#[crate::testing::cairn_test]
async fn a_gap_that_fails_holds_up_no_other(pool: PgPool) {
    const STUCK: &str = "did:plc:2222stuckaaaaaaaaaaaaaaa";
    track(&pool, "a").await;
    let mut conn = pool.acquire().await.unwrap();
    for did in [STUCK, DID] {
        chain::write_gap(&mut conn, did, GapKind::Did)
            .await
            .unwrap();
    }
    sqlx::raw_sql(
        "CREATE FUNCTION refuse_gap() RETURNS trigger LANGUAGE plpgsql AS
             $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
         CREATE TRIGGER refuse_gap BEFORE DELETE ON relay_gap
             FOR EACH ROW WHEN (OLD.did LIKE '%stuck%') EXECUTE FUNCTION refuse_gap();",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(followup::serve_gaps_once(&pool).await.unwrap(), 1);
    assert_eq!(gap_version(&pool).await, None, "the later gap was served");
    let left: Vec<String> = sqlx::query_scalar("SELECT did FROM relay_gap")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(left, [STUCK]);
}

#[crate::testing::cairn_test]
async fn a_forgers_gaps_never_delay_an_honest_gap_beyond_5_minutes(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    // The forger's gap is served and its read made at t.
    let mut conn = pool.acquire().await.unwrap();
    chain::write_gap(&mut conn, DID, GapKind::Did)
        .await
        .unwrap();
    followup::serve_gaps_once(&pool).await.unwrap();
    sqlx::query(
        "UPDATE subject_record_state SET relay_followup_due = '-infinity',
             relay_followup_last_at = clock_timestamp() WHERE uri = $1",
    )
    .bind(uri("a"))
    .execute(&pool)
    .await
    .unwrap();
    // More forged gaps, then the honest relay's gap: due within 5 minutes
    // of the last read, whatever the forger does.
    for _ in 0..5 {
        chain::write_gap(&mut conn, DID, GapKind::Did)
            .await
            .unwrap();
        followup::serve_gaps_once(&pool).await.unwrap();
    }
    let honest = apply(
        &pool,
        R2,
        &set,
        &mk(1, &rev(5), None, vec![op(Action::Delete, "a", None)], &[]),
    )
    .await;
    assert_eq!(honest.written, 1);
    let (due, last): (DateTime<Utc>, DateTime<Utc>) = sqlx::query_as(
        "SELECT relay_followup_due, relay_followup_last_at FROM subject_record_state WHERE uri = $1",
    )
    .bind(uri("a"))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(due <= last + TimeDelta::minutes(5));
}

#[crate::testing::cairn_test]
async fn forged_revs_never_move_a_chain_or_switch_off_gap_detection(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let e = |r: &str, s: Option<&str>| mk(1, r, s, vec![op(Action::Delete, "a", None)], &[]);
    let r1 = rev(1);
    apply(&pool, R1, &set, &e(&r1, None)).await;
    // A rev a year ahead, chained on last_rev: last_rev unchanged, a gap.
    let year = tid_at(Utc::now() + TimeDelta::days(365));
    let f = apply(&pool, R1, &set, &e(&year, Some(&r1))).await;
    assert!(f.gap);
    assert_eq!(last_rev(&pool, R1, DID).await, Some(r1.clone()));
    assert!(cap.text().contains("relay_future_rev"));
    // The honest relay is applied as before.
    apply(&pool, R2, &set, &e(&rev(2), None)).await;
    assert_eq!(last_rev(&pool, R2, DID).await, Some(rev(2)));

    // Forgeries 4 minutes ahead, chained on their own revs, move only the
    // forging relay's chain; the honest relay's edit is applied, stored and
    // followed up, and its own gaps still found.
    let ahead = |m: i64| tid_at(Utc::now() + TimeDelta::minutes(4) + TimeDelta::seconds(m));
    let mut prev = r1.clone();
    for m in 0..3 {
        let r = ahead(m);
        assert!(!apply(&pool, R1, &set, &e(&r, Some(&prev))).await.gap);
        prev = r;
    }
    let (cid, block) = post("honest edit");
    let h = apply(
        &pool,
        R2,
        &set,
        &mk(
            2,
            &rev(3),
            Some(&rev(2)),
            vec![op(Action::Update, "a", Some(&cid))],
            &[(cid, block)],
        ),
    )
    .await;
    assert_eq!((h.written, h.stored, h.gap), (1, 1, false));
    let skip = apply(&pool, R2, &set, &e(&rev(6), Some(&rev(5)))).await;
    assert!(!skip.gap);
    assert_eq!(missing(&pool, R2).await, vec![rev(5)]);

    // Above last_rev with an older since, or none: a gap. The same shapes
    // at or below last_rev: none.
    assert!(apply(&pool, R2, &set, &e(&rev(8), Some(&rev(1)))).await.gap);
    assert!(apply(&pool, R2, &set, &e(&rev(9), None)).await.gap);
    assert!(!apply(&pool, R2, &set, &e(&rev(7), Some(&rev(1)))).await.gap);
    assert!(!apply(&pool, R2, &set, &e(&rev(7), None)).await.gap);
}

/// The follow-up path runs the PDS-read order. With the account taken down
/// or deactivated (at getRepoStatus, or at getLatestCommit while
/// getRepoStatus says active), no
/// getRecord is sent (so the appview pass-through version is never stored),
/// the read fails and is retried, no deleted_at is set, and with no cairn
/// row for the DID `pds_account_inactive` is logged.
#[crate::testing::cairn_test]
async fn an_inactive_account_on_the_followup_path_sends_no_get_record(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    let status = "/xrpc/com.atproto.sync.getRepoStatus";
    let commit = "/xrpc/com.atproto.sync.getLatestCommit";
    let cases: Vec<(&str, Reply, Option<Reply>, &str)> = vec![
        (
            "step 1 takendown",
            Reply::json(
                200,
                &json!({"did": DID, "active": false, "status": "takendown"}),
            ),
            None,
            "takendown",
        ),
        (
            "step 1 deactivated",
            Reply::json(
                200,
                &json!({"did": DID, "active": false, "status": "deactivated"}),
            ),
            None,
            "deactivated",
        ),
        (
            "step 2 RepoTakendown while step 1 says active",
            Reply::json(200, &json!({"did": DID, "active": true})),
            Some(Reply::xrpc_error(400, "RepoTakendown", "x")),
            "takendown",
        ),
    ];
    for (i, (name, s1, s2, state)) in cases.into_iter().enumerate() {
        let rkey = format!("in{i}");
        track_priv(&pool, &rkey).await;
        let p = pds().await;
        p.stub.script("GET", status, [s1]);
        if let Some(r) = s2 {
            p.stub.script("GET", commit, [r]);
        }
        // What getRecord would answer: the appview's version.
        let v = priv_value(50 + u32::try_from(i).unwrap());
        p.stub.script(
            "GET",
            "/xrpc/com.atproto.repo.getRecord",
            [Reply::json(
                200,
                &json!({"uri": priv_uri(&rkey), "cid": cid_of(&v), "value": v}),
            )],
        );
        queue_now(&pool, &priv_uri(&rkey)).await;
        assert_eq!(run_followups(&pool, &p).await, 1, "{name}");
        assert!(
            p.stub
                .requests_to("/xrpc/com.atproto.repo.getRecord")
                .is_empty(),
            "{name}: no getRecord"
        );
        let (current, deleted, _) = live(&pool, &priv_uri(&rkey)).await;
        assert!(
            current.is_none() && deleted.is_none(),
            "{name}: nothing set"
        );
        let stored: i64 =
            sqlx::query_scalar("SELECT count(*) FROM subject_snapshot WHERE uri = $1")
                .bind(priv_uri(&rkey))
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(stored, 0, "{name}: no pass-through version stored");
        let attempts: i32 = sqlx::query_scalar(
            "SELECT relay_followup_attempts FROM subject_record_state WHERE uri = $1",
        )
        .bind(priv_uri(&rkey))
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(attempts, 1, "{name}: a failed read, retried");
        assert!(cap.text().contains("pds_account_inactive"), "{name}");
        assert!(cap.text().contains(state), "{name}");
    }
}

/// A repo the host no longer has is that PDS's RecordNotFound on the
/// follow-up path (outside the own-takedown rule): marked deleted, with no
/// getRecord.
#[crate::testing::cairn_test]
async fn a_gone_repo_on_the_followup_path_marks_the_record_deleted(pool: PgPool) {
    track_priv(&pool, "g").await;
    let p = pds().await;
    p.stub.script(
        "GET",
        "/xrpc/com.atproto.sync.getRepoStatus",
        [Reply::xrpc_error(400, "RepoNotFound", "x")],
    );
    queue_now(&pool, &priv_uri("g")).await;
    run_followups(&pool, &p).await;
    let (_, deleted, _) = live(&pool, &priv_uri("g")).await;
    assert!(deleted.is_some());
    assert!(
        p.stub
            .requests_to("/xrpc/com.atproto.repo.getRecord")
            .is_empty()
    );
}

/// A gap re-reading 5 URIs of one DID makes one getRepoStatus and one
/// getLatestCommit, and five getRecord, in that order.
#[crate::testing::cairn_test]
async fn a_gaps_rereads_of_one_did_share_the_account_check(pool: PgPool) {
    let p = pds().await;
    let mut values = Vec::new();
    for i in 0..5u32 {
        let rkey = format!("g{i}");
        track_priv(&pool, &rkey).await;
        queue_now(&pool, &priv_uri(&rkey)).await;
        values.push((rkey, priv_value(60 + i)));
    }
    // getRecord answers whatever URI it is asked for with a version of it.
    let replies: Vec<Reply> = values
        .iter()
        .map(|(rkey, v)| {
            Reply::json(
                200,
                &json!({"uri": priv_uri(rkey), "cid": cid_of(v), "value": v}),
            )
        })
        .collect();
    p.stub
        .script("GET", "/xrpc/com.atproto.repo.getRecord", replies);
    assert_eq!(run_followups(&pool, &p).await, 5);
    let paths: Vec<String> = p
        .stub
        .requests()
        .into_iter()
        .map(|r| r.path)
        .filter(|path| path.starts_with("/xrpc/"))
        .collect();
    assert_eq!(
        paths
            .iter()
            .filter(|x| x.ends_with("getRepoStatus"))
            .count(),
        1
    );
    assert_eq!(
        paths
            .iter()
            .filter(|x| x.ends_with("getLatestCommit"))
            .count(),
        1
    );
    assert_eq!(paths.iter().filter(|x| x.ends_with("getRecord")).count(), 5);
    assert!(paths[0].ends_with("getRepoStatus") && paths[1].ends_with("getLatestCommit"));
}

/// Records the send time the own-takedown rule is asked about.
#[derive(Default)]
struct RecordingOwn(std::sync::Mutex<Vec<DateTime<Utc>>>);

impl OwnTakedownCheck for RecordingOwn {
    async fn judge(
        &self,
        _conn: &mut sqlx::PgConnection,
        _host: &Url,
        _covered: crate::outbox::own_takedown::Covered<'_>,
        sent_at: DateTime<Utc>,
    ) -> Result<crate::outbox::own_takedown::Judgment, sqlx::Error> {
        self.0.lock().unwrap().push(sent_at);
        Ok(crate::outbox::own_takedown::Judgment::default())
    }

    async fn under_prism_takedown(
        &self,
        _conn: &mut sqlx::PgConnection,
        _uri: &str,
        _did: &str,
    ) -> Result<bool, sqlx::Error> {
        Ok(false)
    }
}

/// The own-takedown rule on the follow-up path is judged with the
/// getRepoStatus send time; a check the pass already made for the DID is reused.
#[crate::testing::cairn_test]
async fn the_followup_judges_the_rule_with_step_ones_send_time(pool: PgPool) {
    track_priv(&pool, "t").await;
    let p = pds().await;
    p.stub.script(
        "GET",
        "/xrpc/com.atproto.repo.getRecord",
        [Reply::xrpc_error(400, "RecordNotFound", "x")],
    );
    let t0 = Utc::now() - TimeDelta::hours(1);
    let host = Url::parse(&p.stub.url()).unwrap();
    let mut accounts = AccountChecks::new();
    accounts.insert(
        DID.to_owned(),
        crate::clients::pds::AccountRead {
            sent_at: t0,
            latest_commit_sent_at: Some(t0),
            host,
            outcome: crate::clients::pds::AccountStep::State(
                crate::clients::pds::AccountState::Active,
            ),
        },
    );
    queue_now(&pool, &priv_uri("t")).await;
    let (due, att): (DateTime<Utc>, i32) = sqlx::query_as(
        "SELECT relay_followup_due, relay_followup_attempts FROM subject_record_state WHERE uri = $1",
    )
    .bind(priv_uri("t"))
    .fetch_one(&pool)
    .await
    .unwrap();
    let own = RecordingOwn::default();
    followup::followup(
        &pool,
        &p.resolver,
        &p.client,
        &own,
        &mut accounts,
        &priv_uri("t"),
        due,
        att,
    )
    .await
    .unwrap();
    let asked = own.0.lock().unwrap().clone();
    assert!(
        !asked.is_empty() && asked.iter().all(|t| *t == t0),
        "step 1's send time: {asked:?}"
    );
    assert!(
        p.stub
            .requests_to("/xrpc/com.atproto.sync.getRepoStatus")
            .is_empty(),
        "the pass's check was reused"
    );
    assert_eq!(
        p.stub.requests_to("/xrpc/com.atproto.repo.getRecord").len(),
        1
    );
}

/// A rev with the TID's top bit set (first character `c`–`z`) sorts
/// above every genuine rev as a string. It is not a TID, so it never moves
/// `last_rev` (a gap, `relay_invalid_rev`), and a later genuine rev still
/// moves the chain; nor can a `#sync` carrying one reset the chain.
#[crate::testing::cairn_test]
async fn a_top_bit_rev_from_a_hostile_relay_never_pins_last_rev(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let e = |r: &str, s: Option<&str>| mk(1, r, s, vec![op(Action::Delete, "a", None)], &[]);
    let r1 = rev(1);
    apply(&pool, R1, &set, &e(&r1, None)).await;
    // `d` followed by a current TID's suffix: the masked decoder read a
    // present-day time from it.
    let hostile = format!("d{}", &tid_at(Utc::now())[1..]);
    assert!(hostile.as_str() > rev(1_000_000).as_str(), "sorts above");
    let f = apply(&pool, R1, &set, &e(&hostile, Some(&r1))).await;
    assert!(f.gap);
    assert_eq!(last_rev(&pool, R1, DID).await, Some(r1.clone()));
    assert!(cap.text().contains("relay_invalid_rev"));
    // A commit signed over a rev that is not a TID is `commit_invalid`:
    // refused, its row carries the class, and a DID gap.
    assert_eq!(f.commit, Some(CommitLevel::Failed(Class::CommitInvalid)));
    let class: String = sqlx::query_scalar("SELECT verification FROM hosting_event WHERE rev = $1")
        .bind(&hostile)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(class, "commit_invalid");
    // The genuine next rev still moves the chain.
    let g = apply(&pool, R1, &set, &e(&rev(2), Some(&r1))).await;
    assert!(!g.gap);
    assert_eq!(last_rev(&pool, R1, DID).await, Some(rev(2)));
    // A first commit on another relay with such a rev is no start either.
    assert!(apply(&pool, R2, &set, &e(&hostile, None)).await.gap);
    assert_eq!(last_rev(&pool, R2, DID).await, None);
    // A #sync with it writes its row and gap but no reset (signed over
    // a rev that is not a TID, it is `commit_invalid`).
    let resolver = verifying_resolver(&pool).await;
    let sync = |r: &str, seq: i64| author(DID).sync(r).sync_frame(seq).encode();
    let s = apply_sync_bytes(&pool, &resolver, &sync(&hostile, 9)).await;
    assert_eq!((s.class, s.reset), (Class::CommitInvalid, false));
    assert_eq!(last_rev(&pool, R1, DID).await, Some(rev(2)));
    // A genuine #sync still resets.
    let s = apply_sync_bytes(&pool, &resolver, &sync(&rev(5), 10)).await;
    assert_eq!((s.class, s.reset), (Class::Verified, true));
    assert_eq!(last_rev(&pool, R1, DID).await, Some(rev(5)));
}

/// Apply an encoded `#sync` from [`R1`].
pub(super) async fn apply_sync_bytes(
    pool: &PgPool,
    resolver: &DidResolver,
    bytes: &[u8],
) -> super::apply::SyncApplied {
    apply_sync_from(pool, R1, resolver, bytes).await
}

/// Apply an encoded `#sync` from `relay`.
pub(super) async fn apply_sync_from(
    pool: &PgPool,
    relay: &str,
    resolver: &DidResolver,
    bytes: &[u8],
) -> super::apply::SyncApplied {
    let super::frame::Frame::Sync {
        seq,
        did,
        rev,
        time,
        blocks,
    } = super::frame::decode(bytes).unwrap()
    else {
        panic!("a #sync");
    };
    super::apply::apply_sync(
        pool,
        relay,
        &super::apply::SyncInput {
            did: &did,
            rev: &rev,
            seq,
            time,
            blocks: &blocks,
        },
        resolver,
    )
    .await
    .unwrap()
    .unwrap()
}

/// The record block is taken through
/// the hash-checked index. A corrupt copy under the op's CID placed before
/// the good one does not win; a CAR carrying only a corrupt copy is still dropped and
/// logged.
#[crate::testing::cairn_test]
async fn a_corrupt_copy_before_the_good_block_does_not_win(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let (cid, good) = post("the genuine edit");
    let (_, corrupt) = post("a forged body");
    let a = apply(
        &pool,
        R1,
        &set,
        &mk(
            1,
            &rev(1),
            None,
            vec![op(Action::Update, "a", Some(&cid))],
            &[(cid.clone(), corrupt.clone()), (cid.clone(), good)],
        ),
    )
    .await;
    assert_eq!((a.stored, a.dropped), (1, 0));
    let held: i64 = sqlx::query_scalar("SELECT count(*) FROM subject_snapshot WHERE cid = $1")
        .bind(cid.to_string_base32())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(held, 1);

    let (cid2, _) = post("another edit");
    let b = apply(
        &pool,
        R1,
        &set,
        &mk(
            2,
            &rev(2),
            Some(&rev(1)),
            vec![op(Action::Update, "a", Some(&cid2))],
            &[(cid2.clone(), corrupt)],
        ),
    )
    .await;
    assert_eq!((b.stored, b.dropped), (0, 1));
    assert!(cap.text().contains("snapshot_cid_unverified"));
}

#[crate::testing::cairn_test]
async fn sixteen_missing_revs_are_remembered_and_the_rest_gap_at_once(pool: PgPool) {
    track(&pool, "a").await;
    let set = tracked_set(&pool).await;
    let e = |r: &str, s: Option<&str>| mk(1, r, s, vec![op(Action::Delete, "a", None)], &[]);
    apply(&pool, R1, &set, &e(&rev(0), None)).await;
    let mut gaps = 0;
    // Twenty commits, each skipping the rev before it.
    for i in 1..=20 {
        let r = rev(i * 2);
        let skipped = rev(i * 2 - 1);
        if apply(&pool, R1, &set, &e(&r, Some(&skipped))).await.gap {
            gaps += 1;
        }
    }
    assert_eq!(missing(&pool, R1).await.len(), 16);
    assert_eq!(gaps, 4);
}
