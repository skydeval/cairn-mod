#![allow(clippy::type_complexity)]

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::Mutex;

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::PgPool;
use url::Url;

use super::chain::*;
use super::*;
use crate::clients::pds::{
    AccountRead, AccountState, AccountStep, Read, ReadFailure, RecordAnswer, RecordRef, Version,
};
use crate::config::{NormalizedUrl, PublicSource};
use crate::model::record::check_version;
use crate::telemetry::Redacted;

const DID: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";

fn priv_uri() -> String {
    format!("at://{DID}/tools.kryphocron.feed.postPrivate/3kp")
}
fn pub_uri(collection: &str) -> String {
    format!("at://{DID}/{collection}/3kq")
}

fn value(collection: &str, n: u32) -> serde_json::Value {
    serde_json::json!({"$type": collection, "createdAt": "2026-01-01T00:00:00.000Z", "n": n})
}

fn cid_of(v: &serde_json::Value) -> String {
    check_version(v, None).unwrap().cid.canonical()
}

fn nv<'a>(
    uri: &'a str,
    v: &'a serde_json::Value,
    source: SourceKind,
    prov: Provenance,
) -> NewVersion<'a> {
    NewVersion {
        uri,
        did: DID,
        given_cid: None,
        value: v,
        source,
        provenance: prov,
        e5_fallback: false,
        source_relay: None,
        indexed_at: None,
        intake: false,
    }
}

async fn row(pool: &PgPool, uri: &str, cid: &str) -> (String, String, bool, String, Vec<u8>) {
    sqlx::query_as(
        "SELECT source, provenance, e5_fallback, cid_source, value_cbor FROM subject_snapshot
         WHERE uri = $1 AND cid = $2",
    )
    .bind(uri)
    .bind(cid)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

// ---------------------------------------------------------------------------
// What is stored
// ---------------------------------------------------------------------------

#[crate::testing::cairn_test]
async fn one_row_per_uri_and_cid_and_the_first_writer_source(pool: PgPool) {
    let mut c = pool.acquire().await.unwrap();
    let uri = priv_uri();
    let v = value("tools.kryphocron.feed.postPrivate", 1);
    let cid = cid_of(&v);
    let first = store_version(
        &mut c,
        nv(&uri, &v, SourceKind::PrismIndex, Provenance::Index),
    )
    .await
    .unwrap();
    assert_eq!(
        first,
        Stored::Version {
            cid: cid.clone(),
            new: true
        }
    );
    let again = store_version(
        &mut c,
        NewVersion {
            given_cid: Some(&cid),
            ..nv(&uri, &v, SourceKind::Pds, Provenance::AuthorPds)
        },
    )
    .await
    .unwrap();
    assert_eq!(
        again,
        Stored::Version {
            cid: cid.clone(),
            new: false
        }
    );
    let r = row(&pool, &uri, &cid).await;
    assert_eq!((r.0.as_str(), r.1.as_str()), ("prism_index", "index"));
    assert_eq!(r.3, "computed", "the first writer gave no CID");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM subject_snapshot").await,
        1
    );
}

#[crate::testing::cairn_test]
async fn provenance_is_raised_never_lowered(pool: PgPool) {
    let mut c = pool.acquire().await.unwrap();
    let uri = pub_uri("app.bsky.feed.post");
    let v = value("app.bsky.feed.post", 1);
    let cid = cid_of(&v);
    store_version(
        &mut c,
        nv(
            &uri,
            &v,
            SourceKind::RecordCache,
            Provenance::SourceAsserted,
        ),
    )
    .await
    .unwrap();
    assert_eq!(row(&pool, &uri, &cid).await.1, "source_asserted");
    store_version(&mut c, nv(&uri, &v, SourceKind::Pds, Provenance::AuthorPds))
        .await
        .unwrap();
    let r = row(&pool, &uri, &cid).await;
    assert_eq!((r.0.as_str(), r.1.as_str()), ("record_cache", "author_pds"));
    store_version(
        &mut c,
        nv(&uri, &v, SourceKind::Appview, Provenance::SourceAsserted),
    )
    .await
    .unwrap();
    store_version(
        &mut c,
        nv(&uri, &v, SourceKind::PrismIndex, Provenance::Index),
    )
    .await
    .unwrap();
    assert_eq!(
        row(&pool, &uri, &cid).await.1,
        "author_pds",
        "never lowered or swapped"
    );
}

#[crate::testing::cairn_test]
async fn e5_clears_the_fallback_flag_and_intake_relabels_a_reveal_fetch(pool: PgPool) {
    let mut c = pool.acquire().await.unwrap();
    let uri = priv_uri();
    let v = value("tools.kryphocron.feed.postPrivate", 2);
    let cid = cid_of(&v);
    store_version(
        &mut c,
        NewVersion {
            e5_fallback: true,
            ..nv(&uri, &v, SourceKind::Pds, Provenance::AuthorPds)
        },
    )
    .await
    .unwrap();
    assert!(row(&pool, &uri, &cid).await.2);
    // A PDS read again keeps it; E5 serving it clears it.
    store_version(&mut c, nv(&uri, &v, SourceKind::Pds, Provenance::AuthorPds))
        .await
        .unwrap();
    assert!(row(&pool, &uri, &cid).await.2);
    store_version(
        &mut c,
        nv(&uri, &v, SourceKind::PrismIndex, Provenance::Index),
    )
    .await
    .unwrap();
    assert!(!row(&pool, &uri, &cid).await.2);

    let v2 = value("tools.kryphocron.feed.postPrivate", 3);
    let cid2 = cid_of(&v2);
    store_version(
        &mut c,
        nv(&uri, &v2, SourceKind::RevealFetch, Provenance::Index),
    )
    .await
    .unwrap();
    // A non-intake writer keeps the reveal_fetch label.
    store_version(
        &mut c,
        nv(&uri, &v2, SourceKind::PrismIndex, Provenance::Index),
    )
    .await
    .unwrap();
    assert_eq!(row(&pool, &uri, &cid2).await.0, "reveal_fetch");
    store_version(
        &mut c,
        NewVersion {
            intake: true,
            ..nv(&uri, &v2, SourceKind::PrismIndex, Provenance::Index)
        },
    )
    .await
    .unwrap();
    assert_eq!(row(&pool, &uri, &cid2).await.0, "prism_index");
}

/// An E5 version, with prism's `indexedAt` as every E5 store has.
fn e5v<'a>(uri: &'a str, v: &'a serde_json::Value) -> NewVersion<'a> {
    NewVersion {
        indexed_at: Some(Utc::now()),
        ..nv(uri, v, SourceKind::PrismIndex, Provenance::Index)
    }
}

/// A version the author's PDS served, unflagged by its caller.
fn pds<'a>(uri: &'a str, v: &'a serde_json::Value) -> NewVersion<'a> {
    nv(uri, v, SourceKind::Pds, Provenance::AuthorPds)
}

/// Every `author_pds` store of a `postPrivate`
/// whose CID E5 has not served flags it, on insert and on a later store,
/// whatever the caller says; E5 serving the CID clears it for good.
#[crate::testing::cairn_test]
async fn an_author_pds_store_of_a_kryphocron_post_flags_it_until_e5_serves_it(pool: PgPool) {
    let mut c = pool.acquire().await.unwrap();
    let uri = priv_uri();

    // The ordinary "E5 has no record" read (unflagged by its caller).
    let v1 = value(PP, 21);
    store_version(&mut c, pds(&uri, &v1)).await.unwrap();
    assert!(row(&pool, &uri, &cid_of(&v1)).await.2, "flagged on insert");

    // A relay capture is unflagged; a later PDS store of the same CID (a
    // relay follow-up read) raises it and flags it.
    let v2 = value(PP, 22);
    store_version(
        &mut c,
        NewVersion {
            source_relay: Some("wss://relay.example"),
            ..nv(&uri, &v2, SourceKind::Relay, Provenance::SourceAsserted)
        },
    )
    .await
    .unwrap();
    assert!(!row(&pool, &uri, &cid_of(&v2)).await.2);
    store_version(&mut c, pds(&uri, &v2)).await.unwrap();
    let r = row(&pool, &uri, &cid_of(&v2)).await;
    assert_eq!(
        (r.0.as_str(), r.1.as_str(), r.2),
        ("relay", "author_pds", true)
    );

    // E5 serves v2: the flag clears, and a later PDS store keeps it clear.
    store_version(&mut c, e5v(&uri, &v2)).await.unwrap();
    assert!(!row(&pool, &uri, &cid_of(&v2)).await.2);
    store_version(
        &mut c,
        NewVersion {
            e5_fallback: true,
            ..pds(&uri, &v2)
        },
    )
    .await
    .unwrap();
    assert!(
        !row(&pool, &uri, &cid_of(&v2)).await.2,
        "E5 has served it: never flagged again"
    );

    // E5 first: a PDS store of the CID is not flagged.
    let v3 = value(PP, 23);
    store_version(&mut c, e5v(&uri, &v3)).await.unwrap();
    store_version(&mut c, pds(&uri, &v3)).await.unwrap();
    assert!(!row(&pool, &uri, &cid_of(&v3)).await.2);

    // A PDS version taken as asserted (an account row of cairn's) is not
    // an `author_pds` store.
    let v4 = value(PP, 24);
    store_version(
        &mut c,
        nv(&uri, &v4, SourceKind::Pds, Provenance::SourceAsserted),
    )
    .await
    .unwrap();
    assert!(!row(&pool, &uri, &cid_of(&v4)).await.2);

    // fallback_version_held sees v1 (never served).
    assert!(fallback_version_held(&mut c, &uri).await.unwrap());
}

/// A public `app.bsky.feed.post` is unaffected: the first store's
/// flag is kept, a later store does not raise it, E5 clears it.
#[crate::testing::cairn_test]
async fn a_public_posts_flag_is_still_its_first_stores(pool: PgPool) {
    let mut c = pool.acquire().await.unwrap();
    let uri = pub_uri("app.bsky.feed.post");
    let v1 = value("app.bsky.feed.post", 31);
    store_version(&mut c, pds(&uri, &v1)).await.unwrap();
    assert!(!row(&pool, &uri, &cid_of(&v1)).await.2, "unflagged insert");
    store_version(
        &mut c,
        NewVersion {
            e5_fallback: true,
            ..pds(&uri, &v1)
        },
    )
    .await
    .unwrap();
    assert!(!row(&pool, &uri, &cid_of(&v1)).await.2, "never raised");

    let v2 = value("app.bsky.feed.post", 32);
    store_version(
        &mut c,
        NewVersion {
            e5_fallback: true,
            ..pds(&uri, &v2)
        },
    )
    .await
    .unwrap();
    assert!(row(&pool, &uri, &cid_of(&v2)).await.2, "a read flags it");
    store_version(&mut c, e5v(&uri, &v2)).await.unwrap();
    assert!(!row(&pool, &uri, &cid_of(&v2)).await.2, "E5 clears it");
    assert!(!fallback_version_held(&mut c, &uri).await.unwrap());
}

use crate::testing::log_capture::Capture;

#[crate::testing::cairn_test]
async fn a_cid_mismatch_is_dropped_and_logged(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();

    let mut c = pool.acquire().await.unwrap();
    let uri = priv_uri();
    let v = value("tools.kryphocron.feed.postPrivate", 4);
    let other = cid_of(&value("tools.kryphocron.feed.postPrivate", 5));
    let r = store_version(
        &mut c,
        NewVersion {
            given_cid: Some(&other),
            ..nv(&uri, &v, SourceKind::Pds, Provenance::AuthorPds)
        },
    )
    .await
    .unwrap();
    assert_eq!(r, Stored::Dropped);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM subject_snapshot").await,
        0
    );
    let log = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("snapshot_cid_unverified"), "{log}");
    assert!(!log.contains("\"n\""), "no value in the log");
    // A fixture record's given CID passes and is 'given'.
    let fixture: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/records/post.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let furi = fixture["uri"].as_str().unwrap();
    let fcid = fixture["cid"].as_str().unwrap();
    let r = store_version(
        &mut c,
        NewVersion {
            did: "did:plc:examplerecordsaaaaaaaaaa",
            given_cid: Some(fcid),
            ..nv(
                furi,
                &fixture["value"],
                SourceKind::Pds,
                Provenance::AuthorPds,
            )
        },
    )
    .await
    .unwrap();
    assert_eq!(
        r,
        Stored::Version {
            cid: fcid.to_owned(),
            new: true
        }
    );
    assert_eq!(row(&pool, furi, fcid).await.3, "given");
}

// ---------------------------------------------------------------------------
// Live state
// ---------------------------------------------------------------------------

async fn state(pool: &PgPool, uri: &str) -> LiveState {
    let mut c = pool.acquire().await.unwrap();
    live_state(&mut c, uri).await.unwrap().unwrap()
}

async fn db_now(pool: &PgPool) -> DateTime<Utc> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[crate::testing::cairn_test]
async fn the_state_at_rule(pool: PgPool) {
    let mut c = pool.acquire().await.unwrap();
    let uri = pub_uri("app.bsky.feed.post");
    let now = db_now(&pool).await;
    let e5 = |at| LiveSource::PrismIndex {
        at,
        degraded: false,
    };
    assert_eq!(
        apply_live(
            &mut c,
            &uri,
            DID,
            &LiveFact::Current("bafyb".into()),
            e5(now),
            false
        )
        .await
        .unwrap(),
        LiveOutcome::Written
    );
    // An older fact is ignored.
    assert_eq!(
        apply_live(
            &mut c,
            &uri,
            DID,
            &LiveFact::Current("bafya".into()),
            e5(now - TimeDelta::minutes(5)),
            false
        )
        .await
        .unwrap(),
        LiveOutcome::Older
    );
    assert_eq!(
        state(&pool, &uri).await.current_cid.as_deref(),
        Some("bafyb")
    );
    // A PDS deletion (cairn's time, later) sets deleted and clears current.
    apply_live(
        &mut c,
        &uri,
        DID,
        &LiveFact::Deleted,
        LiveSource::Pds,
        false,
    )
    .await
    .unwrap();
    let s = state(&pool, &uri).await;
    assert_eq!(s.current_cid, None);
    assert!(s.deleted_at.is_some());
    assert_eq!(s.source.as_deref(), Some("pds"));
    assert!(!s.live_from_fallback, "a public record sets no marker");
    // A later current version clears the deletion.
    let later = db_now(&pool).await + TimeDelta::seconds(1);
    apply_live(
        &mut c,
        &uri,
        DID,
        &LiveFact::Current("bafyc".into()),
        e5(later),
        false,
    )
    .await
    .unwrap();
    let s = state(&pool, &uri).await;
    assert_eq!(
        (s.current_cid.as_deref(), s.deleted_at),
        (Some("bafyc"), None)
    );
    assert!(s.checked_at.is_some());
}

#[crate::testing::cairn_test]
async fn a_pds_state_of_a_kryphocron_post_holds_off_a_disagreeing_e5(pool: PgPool) {
    let mut c = pool.acquire().await.unwrap();
    let uri = priv_uri();
    apply_live(&mut c, &uri, DID, &LiveFact::Deleted, LiveSource::Pds, true)
        .await
        .unwrap();
    assert!(state(&pool, &uri).await.live_from_fallback);
    // A newer E5 fact that disagrees (a catching-up index) is not applied.
    let later = db_now(&pool).await + TimeDelta::minutes(1);
    assert_eq!(
        apply_live(
            &mut c,
            &uri,
            DID,
            &LiveFact::Current("bafyold".into()),
            LiveSource::PrismIndex {
                at: later,
                degraded: false
            },
            true
        )
        .await
        .unwrap(),
        LiveOutcome::HeldByFallback
    );
    let s = state(&pool, &uri).await;
    assert!(s.deleted_at.is_some() && s.current_cid.is_none());
    // PDS reports a version; E5 agreeing clears the marker.
    apply_live(
        &mut c,
        &uri,
        DID,
        &LiveFact::Current("bafynew".into()),
        LiveSource::Pds,
        true,
    )
    .await
    .unwrap();
    let later = db_now(&pool).await + TimeDelta::minutes(1);
    assert_eq!(
        apply_live(
            &mut c,
            &uri,
            DID,
            &LiveFact::Current("bafynew".into()),
            LiveSource::PrismIndex {
                at: later,
                degraded: false
            },
            true
        )
        .await
        .unwrap(),
        LiveOutcome::Agreed
    );
    assert!(!state(&pool, &uri).await.live_from_fallback);
    // Now E5 applies normally.
    let later2 = later + TimeDelta::minutes(1);
    assert_eq!(
        apply_live(
            &mut c,
            &uri,
            DID,
            &LiveFact::Current("bafyedit".into()),
            LiveSource::PrismIndex {
                at: later2,
                degraded: false
            },
            true
        )
        .await
        .unwrap(),
        LiveOutcome::Written
    );
}

// ---------------------------------------------------------------------------
// Current version and re-evaluation
// ---------------------------------------------------------------------------

#[crate::testing::cairn_test]
async fn the_current_version(pool: PgPool) {
    let mut c = pool.acquire().await.unwrap();
    let uri = pub_uri("app.bsky.feed.post");
    let weak = value("app.bsky.feed.post", 1);
    let strong_old = value("app.bsky.feed.post", 2);
    let strong_new = value("app.bsky.feed.post", 3);
    store_version(
        &mut c,
        nv(&uri, &strong_old, SourceKind::Pds, Provenance::AuthorPds),
    )
    .await
    .unwrap();
    store_version(
        &mut c,
        nv(&uri, &strong_new, SourceKind::Pds, Provenance::AuthorPds),
    )
    .await
    .unwrap();
    store_version(
        &mut c,
        nv(&uri, &weak, SourceKind::Appview, Provenance::SourceAsserted),
    )
    .await
    .unwrap();
    // Strongest provenance, then latest observed_at (the weak one is
    // newest but loses).
    assert_eq!(
        current_version(&mut c, &uri).await.unwrap().unwrap().cid,
        cid_of(&strong_new)
    );
    // current_cid wins when held.
    apply_live(
        &mut c,
        &uri,
        DID,
        &LiveFact::Current(cid_of(&strong_old)),
        LiveSource::Pds,
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        current_version(&mut c, &uri).await.unwrap().unwrap().cid,
        cid_of(&strong_old)
    );
    // A current_cid not held falls back to provenance order; so does a
    // deletion.
    apply_live(
        &mut c,
        &uri,
        DID,
        &LiveFact::Current("bafynotheld".into()),
        LiveSource::Pds,
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        current_version(&mut c, &uri).await.unwrap().unwrap().cid,
        cid_of(&strong_new)
    );
    apply_live(
        &mut c,
        &uri,
        DID,
        &LiveFact::Deleted,
        LiveSource::Pds,
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        current_version(&mut c, &uri).await.unwrap().unwrap().cid,
        cid_of(&strong_new)
    );
    assert!(
        current_version(
            &mut c,
            "at://did:plc:nonezaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/x"
        )
        .await
        .unwrap()
        .is_none()
    );
}

async fn report_row(pool: &PgPool, event_id: i64, uri: &str, cid: &str, status: &str) {
    sqlx::query(
        "INSERT INTO report_snapshot (event_id, uri, reported_cid, status) VALUES ($1, $2, $3, $4)",
    )
    .bind(event_id)
    .bind(uri)
    .bind(cid)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
}

async fn statuses(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT status FROM report_snapshot ORDER BY event_id")
        .fetch_all(pool)
        .await
        .unwrap()
}

#[crate::testing::cairn_test]
async fn reevaluation(pool: PgPool) {
    let mut c = pool.acquire().await.unwrap();
    let uri = priv_uri();
    let a = value("tools.kryphocron.feed.postPrivate", 1);
    let b = value("tools.kryphocron.feed.postPrivate", 2);
    report_row(&pool, 1, &uri, &cid_of(&a), "unavailable").await;
    report_row(&pool, 2, &uri, &cid_of(&b), "unavailable").await;
    report_row(&pool, 3, &uri, "bafyother", "matched").await; // never moved
    assert_eq!(reevaluate(&mut c, &uri).await.unwrap(), 0);
    // A deletion learned: unavailable -> gone.
    apply_live(&mut c, &uri, DID, &LiveFact::Deleted, LiveSource::Pds, true)
        .await
        .unwrap();
    reevaluate(&mut c, &uri).await.unwrap();
    assert_eq!(statuses(&pool).await, ["gone", "gone", "matched"]);
    // A version stored: its row matched, the other not_found (gone moves too).
    store_version(&mut c, nv(&uri, &a, SourceKind::Pds, Provenance::AuthorPds))
        .await
        .unwrap();
    assert_eq!(reevaluate(&mut c, &uri).await.unwrap(), 2);
    assert_eq!(statuses(&pool).await, ["matched", "not_found", "matched"]);
    store_version(
        &mut c,
        nv(&uri, &b, SourceKind::Appview, Provenance::SourceAsserted),
    )
    .await
    .unwrap();
    reevaluate(&mut c, &uri).await.unwrap();
    assert_eq!(statuses(&pool).await, ["matched", "matched", "matched"]);
}

#[crate::testing::cairn_test]
async fn a_gone_row_becomes_not_found_on_another_version(pool: PgPool) {
    let mut c = pool.acquire().await.unwrap();
    let uri = priv_uri();
    report_row(&pool, 1, &uri, "bafyreported", "gone").await;
    apply_live(&mut c, &uri, DID, &LiveFact::Deleted, LiveSource::Pds, true)
        .await
        .unwrap();
    let v = value("tools.kryphocron.feed.postPrivate", 9);
    store_version(
        &mut c,
        nv(&uri, &v, SourceKind::PrismIndex, Provenance::Index),
    )
    .await
    .unwrap();
    reevaluate(&mut c, &uri).await.unwrap();
    assert_eq!(statuses(&pool).await, ["not_found"]);
}

// ---------------------------------------------------------------------------
// The source chain
// ---------------------------------------------------------------------------

#[derive(Default)]
struct FakeIndex {
    answers: Mutex<VecDeque<IndexAnswer>>,
    calls: Mutex<Vec<String>>,
}

impl IndexSource for FakeIndex {
    async fn get_record_versions(&self, uri: &str) -> IndexAnswer {
        self.calls.lock().unwrap().push(uri.to_owned());
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(IndexAnswer::Failed("unscripted".into()))
    }
}

/// Answers per host; records the hosts asked. The account check answers
/// `account` (active when unset), stamped `account_sent_at` (now when
/// unset), and is counted.
#[derive(Default)]
struct FakeRecords {
    answers: Mutex<HashMap<String, RecordAnswer>>,
    calls: Mutex<Vec<String>>,
    account: Mutex<Option<AccountStep>>,
    account_sent_at: Mutex<Option<DateTime<Utc>>>,
    account_calls: Mutex<usize>,
}

impl RecordSource for FakeRecords {
    async fn get_record(
        &self,
        host: &Url,
        _r: &RecordRef<'_>,
        _cid: Option<&str>,
    ) -> Read<RecordAnswer> {
        let h = host.as_str().trim_end_matches('/').to_owned();
        self.calls.lock().unwrap().push(h.clone());
        let outcome = self
            .answers
            .lock()
            .unwrap()
            .get(&h)
            .cloned()
            .unwrap_or(RecordAnswer::Failed(ReadFailure::Status(502)));
        Read {
            sent_at: Utc::now(),
            host: host.clone(),
            outcome,
        }
    }

    async fn account_state(&self, host: &Url, _did: &str) -> AccountRead {
        *self.account_calls.lock().unwrap() += 1;
        AccountRead {
            sent_at: self
                .account_sent_at
                .lock()
                .unwrap()
                .unwrap_or_else(Utc::now),
            latest_commit_sent_at: None,
            host: host.clone(),
            outcome: self
                .account
                .lock()
                .unwrap()
                .clone()
                .unwrap_or(AccountStep::State(AccountState::Active)),
        }
    }
}

#[derive(Default)]
struct FakeAppview {
    answer: Mutex<Option<AppviewAnswer>>,
    calls: Mutex<usize>,
}

impl AppviewSource for FakeAppview {
    async fn get_record(&self, _host: &Url, _uri: &str) -> AppviewAnswer {
        *self.calls.lock().unwrap() += 1;
        self.answer
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(AppviewAnswer::Failed("x".into()))
    }

    async fn author_feed_langs(&self, _host: &Url, _did: &str) -> Option<Vec<Vec<String>>> {
        None
    }
}

const PDS: &str = "https://pds.example";
const CACHE: &str = "https://cache.example";
const APPVIEW: &str = "https://appview.example";

fn version(uri: &str, v: &serde_json::Value) -> RecordAnswer {
    RecordAnswer::Version(Version {
        uri: uri.to_owned(),
        cid: Some(cid_of(v)),
        value: Redacted(v.clone()),
    })
}

fn index_version(v: &serde_json::Value, live: bool) -> IndexAnswer {
    let at = Utc::now() - TimeDelta::hours(1);
    IndexAnswer::Versions {
        versions: vec![IndexVersion {
            cid: cid_of(v),
            indexed_at: at,
            value: Redacted(v.clone()),
        }],
        live: live.then(|| IndexLive {
            cid: cid_of(v),
            at,
            tracking: None,
        }),
        degraded: false,
    }
}

struct Fixture {
    index: FakeIndex,
    records: FakeRecords,
    appview: FakeAppview,
    host: Url,
    sources: Vec<PublicSource>,
}

impl Fixture {
    fn new() -> Self {
        Self {
            index: FakeIndex::default(),
            records: FakeRecords::default(),
            appview: FakeAppview::default(),
            host: Url::parse(PDS).unwrap(),
            sources: vec![
                PublicSource::Prism,
                PublicSource::Pds,
                PublicSource::RecordCache(NormalizedUrl::https(CACHE).unwrap()),
                PublicSource::Appview(NormalizedUrl::https(APPVIEW).unwrap()),
            ],
        }
    }

    fn input<'a>(&'a self, uri: &'a str, collection: &'a str, kryphocron: bool) -> ChainInput<'a> {
        ChainInput {
            uri,
            did: DID,
            collection,
            rkey: uri.rsplit('/').next().unwrap(),
            tier: if kryphocron {
                crate::model::subject::ReadTier::Kryphocron
            } else {
                crate::model::subject::ReadTier::Public
            },
            public_sources: &self.sources,
            pds_host: Some(&self.host),
            ..ChainInput::new(
                uri,
                DID,
                collection,
                uri.rsplit('/').next().unwrap(),
                &self.sources,
            )
        }
    }

    async fn run(&self, pool: &PgPool, input: &ChainInput<'_>) -> (ReadOutcome, Applied) {
        let sent = db_now(pool).await;
        let mut outcome = read_sources(input, &self.index, &self.records, &self.appview).await;
        outcome.e5_sent_at = Some(sent);
        let mut tx = crate::db::OrderedTx::begin(pool).await.unwrap();
        tx.lock_uri(input.uri).await.unwrap();
        let applied = apply_read(
            tx.conn(),
            input,
            &outcome,
            true,
            &crate::testing::own_takedown_rule(),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        (outcome, applied)
    }
}

const PP: &str = "tools.kryphocron.feed.postPrivate";

#[crate::testing::cairn_test]
async fn kryphocron_post_from_e5_reads_no_pds(pool: PgPool) {
    let f = Fixture::new();
    let uri = priv_uri();
    let v = value(PP, 1);
    f.index
        .answers
        .lock()
        .unwrap()
        .push_back(index_version(&v, true));
    let (o, a) = f.run(&pool, &f.input(&uri, PP, true)).await;
    assert!(o.completed);
    assert_eq!(a.stored, [cid_of(&v)]);
    assert!(f.records.calls.lock().unwrap().is_empty());
    let r = row(&pool, &uri, &cid_of(&v)).await;
    assert_eq!(
        (r.0.as_str(), r.1.as_str(), r.2),
        ("prism_index", "index", false)
    );
    let s = state(&pool, &uri).await;
    assert_eq!(
        (s.current_cid, s.source.as_deref()),
        (Some(cid_of(&v)), Some("prism_index"))
    );
}

#[crate::testing::cairn_test]
async fn kryphocron_post_e5_no_record_goes_to_the_pds(pool: PgPool) {
    let f = Fixture::new();
    let uri = priv_uri();
    let v = value(PP, 2);
    f.index
        .answers
        .lock()
        .unwrap()
        .push_back(IndexAnswer::NotFound { degraded: false });
    f.records
        .answers
        .lock()
        .unwrap()
        .insert(PDS.into(), version(&uri, &v));
    report_row(&pool, 1, &uri, &cid_of(&v), "unavailable").await;
    let (o, a) = f.run(&pool, &f.input(&uri, PP, true)).await;
    assert!(o.completed);
    assert_eq!(a.reevaluated, 1);
    assert_eq!(statuses(&pool).await, ["matched"]);
    let r = row(&pool, &uri, &cid_of(&v)).await;
    assert_eq!(
        (r.0.as_str(), r.1.as_str(), r.2),
        ("pds", "author_pds", true),
        "not the fallback, but flagged: E5 has not served it"
    );
    assert!(
        state(&pool, &uri).await.live_from_fallback,
        "a PDS live state of a kryphocron post"
    );
}

/// An account whose membership ended: a read whose author's
/// DID did not resolve (no PDS host) is a failed PDS read that keeps the
/// live state and stamps `pds_unresolved_at`; a read that reaches the PDS
/// clears it; a read that never tries the PDS leaves it.
#[crate::testing::cairn_test]
async fn a_did_that_no_longer_resolves_is_marked_until_a_pds_read(pool: PgPool) {
    let f = Fixture::new();
    let uri = priv_uri();
    let v = value(PP, 7);
    f.records
        .answers
        .lock()
        .unwrap()
        .insert(PDS.into(), version(&uri, &v));
    let unresolved = |pool: PgPool, uri: String| async move {
        sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
            "SELECT pds_unresolved_at FROM subject_record_state WHERE uri = $1",
        )
        .bind(&uri)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let not_found = || IndexAnswer::NotFound { degraded: false };
    f.index.answers.lock().unwrap().push_back(not_found());
    f.run(&pool, &f.input(&uri, PP, true)).await;
    assert_eq!(unresolved(pool.clone(), uri.clone()).await, None);

    f.index.answers.lock().unwrap().push_back(not_found());
    let gone = ChainInput {
        pds_host: None,
        ..f.input(&uri, PP, true)
    };
    let (o, a) = f.run(&pool, &gone).await;
    assert!(a.stored.is_empty() && o.pds_host.is_none());
    let first = unresolved(pool.clone(), uri.clone()).await;
    assert!(first.is_some(), "marked");
    assert_eq!(
        state(&pool, &uri).await.current_cid,
        Some(cid_of(&v)),
        "the live state stays as last learned"
    );
    f.index.answers.lock().unwrap().push_back(not_found());
    f.run(&pool, &gone).await;
    assert_eq!(
        unresolved(pool.clone(), uri.clone()).await,
        first,
        "kept from the first"
    );

    // E5 serving the version: the PDS is not read, so the mark stays.
    f.index
        .answers
        .lock()
        .unwrap()
        .push_back(index_version(&v, true));
    f.run(&pool, &gone).await;
    assert_eq!(unresolved(pool.clone(), uri.clone()).await, first);

    f.index.answers.lock().unwrap().push_back(not_found());
    f.run(&pool, &f.input(&uri, PP, true)).await;
    assert_eq!(unresolved(pool.clone(), uri.clone()).await, None, "cleared");
}

/// A read of the author's PDS with the account taken down or
/// deactivated there: `getRecord` is never sent (so the version the
/// PDS would pass through from its appview is never stored), the read is
/// failed, no `deleted_at` is set, `pds_account_inactive` is logged with
/// the status, and the caller gets the account state.
#[crate::testing::cairn_test]
async fn an_inactive_account_sends_no_get_record_and_deletes_nothing(pool: PgPool) {
    for state_ in [AccountState::Takendown, AccountState::Deactivated] {
        let cap = Capture::default();
        let _guard = cap.install();
        let f = Fixture::new();
        let uri = priv_uri();
        let v = value(PP, 40);
        f.index
            .answers
            .lock()
            .unwrap()
            .push_back(IndexAnswer::NotFound { degraded: false });
        // What a getRecord would answer: the appview's pass-through version.
        f.records
            .answers
            .lock()
            .unwrap()
            .insert(PDS.into(), version(&uri, &v));
        *f.records.account.lock().unwrap() = Some(AccountStep::State(state_));
        let (o, a) = f.run(&pool, &f.input(&uri, PP, true)).await;
        assert!(f.records.calls.lock().unwrap().is_empty(), "no getRecord");
        assert_eq!(*f.records.account_calls.lock().unwrap(), 1);
        assert!(matches!(
            &o.answers[1],
            Answer::Pds(r, _)
                if r.outcome == RecordAnswer::Failed(ReadFailure::AccountInactive(state_))
        ));
        assert_eq!(
            o.account.as_ref().map(|a| a.outcome.clone()),
            Some(AccountStep::State(state_)),
            "the caller gets the account state"
        );
        assert!(a.stored.is_empty(), "no pass-through version is stored");
        assert_eq!(
            count(&pool, "SELECT count(*) FROM subject_snapshot").await,
            0
        );
        let deleted: Option<Option<DateTime<Utc>>> =
            sqlx::query_scalar("SELECT deleted_at FROM subject_record_state WHERE uri = $1")
                .bind(&uri)
                .fetch_optional(&pool)
                .await
                .unwrap();
        assert_eq!(deleted.flatten(), None, "not a deletion");
        let log = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
        assert!(log.contains("pds_account_inactive"), "{log}");
        assert!(log.contains(state_.as_str()), "{log}");
    }
}

/// A repo the host no longer has (`RepoNotFound`) is that PDS's
/// `RecordNotFound`: the record is marked deleted, with no `getRecord`.
#[crate::testing::cairn_test]
async fn a_gone_repo_marks_the_record_deleted_as_record_not_found_would(pool: PgPool) {
    let f = Fixture::new();
    let uri = priv_uri();
    f.index
        .answers
        .lock()
        .unwrap()
        .push_back(IndexAnswer::NotFound { degraded: false });
    *f.records.account.lock().unwrap() = Some(AccountStep::State(AccountState::Gone));
    let (o, _) = f.run(&pool, &f.input(&uri, PP, true)).await;
    assert!(o.completed);
    assert!(f.records.calls.lock().unwrap().is_empty(), "no getRecord");
    assert!(state(&pool, &uri).await.deleted_at.is_some());
}

/// The answer carries step 1's send time (the own-takedown rule's
/// timing test uses it), and a check the request already made at that host
/// is used instead of a new one.
#[crate::testing::cairn_test]
async fn the_answer_carries_step_ones_send_time_and_a_shared_check_is_reused(pool: PgPool) {
    let f = Fixture::new();
    let uri = priv_uri();
    let v = value(PP, 41);
    let t0 = Utc::now() - TimeDelta::minutes(3);
    *f.records.account_sent_at.lock().unwrap() = Some(t0);
    f.records
        .answers
        .lock()
        .unwrap()
        .insert(PDS.into(), version(&uri, &v));
    f.index
        .answers
        .lock()
        .unwrap()
        .push_back(IndexAnswer::NotFound { degraded: false });
    let (o, _) = f.run(&pool, &f.input(&uri, PP, true)).await;
    let Answer::Pds(r, _) = &o.answers[1] else {
        panic!("a PDS answer")
    };
    assert_eq!(r.sent_at, t0, "step 1's send time, not getRecord's");
    assert!(matches!(r.outcome, RecordAnswer::Version(_)));
    assert_eq!(*f.records.account_calls.lock().unwrap(), 1);

    // The same request's second read of the DID shares steps 1–2.
    let shared = o.account.clone().unwrap();
    f.index
        .answers
        .lock()
        .unwrap()
        .push_back(IndexAnswer::NotFound { degraded: false });
    let input = ChainInput {
        account: Some(&shared),
        ..f.input(&uri, PP, true)
    };
    f.run(&pool, &input).await;
    assert_eq!(
        *f.records.account_calls.lock().unwrap(),
        1,
        "no second account check"
    );
    assert_eq!(f.records.calls.lock().unwrap().len(), 2);
}

/// A record cache is not the author's PDS: no account check before
/// it, and an inactive author account does not stop it.
#[crate::testing::cairn_test]
async fn a_record_cache_read_has_no_account_check(pool: PgPool) {
    let f = Fixture::new();
    let uri = pub_uri("app.bsky.feed.post");
    let v = value("app.bsky.feed.post", 42);
    f.index
        .answers
        .lock()
        .unwrap()
        .push_back(IndexAnswer::NotFound { degraded: false });
    *f.records.account.lock().unwrap() = Some(AccountStep::State(AccountState::Takendown));
    f.records
        .answers
        .lock()
        .unwrap()
        .insert(CACHE.into(), version(&uri, &v));
    let (_, a) = f
        .run(&pool, &f.input(&uri, "app.bsky.feed.post", false))
        .await;
    assert_eq!(a.stored, [cid_of(&v)]);
    assert_eq!(
        *f.records.account_calls.lock().unwrap(),
        1,
        "the PDS's only"
    );
    assert_eq!(*f.records.calls.lock().unwrap(), [CACHE.to_owned()]);
}

#[crate::testing::cairn_test]
async fn kryphocron_post_e5_failed(pool: PgPool) {
    let f = Fixture::new();
    let uri = priv_uri();
    let v = value(PP, 3);
    f.records
        .answers
        .lock()
        .unwrap()
        .insert(PDS.into(), version(&uri, &v));
    report_row(&pool, 1, &uri, &cid_of(&v), "unavailable").await;
    // Fallback closed: no PDS read, not a completed read, nothing changes.
    f.index
        .answers
        .lock()
        .unwrap()
        .push_back(IndexAnswer::Failed("503".into()));
    let (o, a) = f.run(&pool, &f.input(&uri, PP, true)).await;
    assert!(!o.completed);
    assert!(f.records.calls.lock().unwrap().is_empty());
    assert_eq!(a, Applied::default());
    assert_eq!(statuses(&pool).await, ["unavailable"]);
    // Fallback open: the flagged PDS version.
    f.index
        .answers
        .lock()
        .unwrap()
        .push_back(IndexAnswer::Failed("503".into()));
    let input = ChainInput {
        fallback_open: true,
        ..f.input(&uri, PP, true)
    };
    let (o, _) = f.run(&pool, &input).await;
    assert!(o.completed);
    let r = row(&pool, &uri, &cid_of(&v)).await;
    assert_eq!((r.0.as_str(), r.2), ("pds", true));
    assert_eq!(statuses(&pool).await, ["matched"]);
}

#[crate::testing::cairn_test]
async fn a_pds_deletion_stands_against_e5_record_not_found(pool: PgPool) {
    let f = Fixture::new();
    let uri = priv_uri();
    f.index
        .answers
        .lock()
        .unwrap()
        .push_back(IndexAnswer::NotFound { degraded: false });
    f.records
        .answers
        .lock()
        .unwrap()
        .insert(PDS.into(), RecordAnswer::NotFound);
    report_row(&pool, 1, &uri, "bafyreported", "unavailable").await;
    f.run(&pool, &f.input(&uri, PP, true)).await;
    assert_eq!(statuses(&pool).await, ["gone"]);
    let mut c = pool.acquire().await.unwrap();
    assert!(deletion_stands(&mut c, &uri).await.unwrap());
    let before = state(&pool, &uri).await;
    f.records.calls.lock().unwrap().clear();
    // Now an E5 RecordNotFound ends the read: no PDS read, nothing stored,
    // the live state unchanged, still a completed read. E5 has not served
    // the URI since the deletion was read, so "not held" does not yet agree
    // with it and the marker stays.
    assert!(before.live_from_fallback);
    f.index
        .answers
        .lock()
        .unwrap()
        .push_back(IndexAnswer::NotFound { degraded: false });
    let input = ChainInput {
        deletion_stands: true,
        ..f.input(&uri, PP, true)
    };
    let (o, _) = f.run(&pool, &input).await;
    assert!(o.completed);
    assert!(f.records.calls.lock().unwrap().is_empty());
    assert_eq!(state(&pool, &uri).await, before);
    // Public: the same, the later sources are not read.
    let puri = pub_uri("app.bsky.feed.post");
    f.index
        .answers
        .lock()
        .unwrap()
        .push_back(IndexAnswer::NotFound { degraded: false });
    let input = ChainInput {
        deletion_stands: true,
        ..f.input(&puri, "app.bsky.feed.post", false)
    };
    let (o, _) = f.run(&pool, &input).await;
    assert!(o.completed);
    assert!(f.records.calls.lock().unwrap().is_empty());
    assert_eq!(*f.appview.calls.lock().unwrap(), 0);
}

#[crate::testing::cairn_test]
async fn public_sources_in_order(pool: PgPool) {
    let f = Fixture::new();
    let uri = pub_uri("app.bsky.feed.post");
    let v = value("app.bsky.feed.post", 1);
    // prism fails, the PDS says deleted, the cache has it: stop there.
    f.index
        .answers
        .lock()
        .unwrap()
        .push_back(IndexAnswer::Failed("x".into()));
    f.records
        .answers
        .lock()
        .unwrap()
        .insert(PDS.into(), RecordAnswer::NotFound);
    f.records
        .answers
        .lock()
        .unwrap()
        .insert(CACHE.into(), version(&uri, &v));
    let (o, a) = f
        .run(&pool, &f.input(&uri, "app.bsky.feed.post", false))
        .await;
    assert!(o.completed);
    assert_eq!(a.stored, [cid_of(&v)]);
    assert_eq!(*f.records.calls.lock().unwrap(), [PDS, CACHE]);
    assert_eq!(
        *f.appview.calls.lock().unwrap(),
        0,
        "stopped at the first source that has it"
    );
    let r = row(&pool, &uri, &cid_of(&v)).await;
    assert_eq!(
        (r.0.as_str(), r.1.as_str()),
        ("record_cache", "source_asserted")
    );
    // The cache sets no live state; the PDS deletion stands.
    let s = state(&pool, &uri).await;
    assert!(s.deleted_at.is_some() && s.current_cid.is_none());
}

#[crate::testing::cairn_test]
async fn prism_is_skipped_for_feed_generators_and_appviews_serve_two_collections(pool: PgPool) {
    let f = Fixture::new();
    // feed.generator: no E5 call, no appview call.
    let uri = pub_uri("app.bsky.feed.generator");
    f.run(&pool, &f.input(&uri, "app.bsky.feed.generator", false))
        .await;
    assert!(f.index.calls.lock().unwrap().is_empty());
    assert_eq!(*f.appview.calls.lock().unwrap(), 0);
    assert_eq!(*f.records.calls.lock().unwrap(), [PDS, CACHE]);
    // starterpack: the appview is read and its version stored.
    let uri = pub_uri("app.bsky.graph.starterpack");
    let v = value("app.bsky.graph.starterpack", 1);
    *f.appview.answer.lock().unwrap() = Some(AppviewAnswer::Version {
        cid: cid_of(&v),
        value: Redacted(v.clone()),
    });
    let (_, a) = f
        .run(&pool, &f.input(&uri, "app.bsky.graph.starterpack", false))
        .await;
    assert_eq!(a.stored, [cid_of(&v)]);
    assert_eq!(*f.appview.calls.lock().unwrap(), 1);
    assert_eq!(row(&pool, &uri, &cid_of(&v)).await.0, "appview");
    // profile: no appview.
    let uri = pub_uri("app.bsky.actor.profile");
    f.run(&pool, &f.input(&uri, "app.bsky.actor.profile", false))
        .await;
    assert_eq!(*f.appview.calls.lock().unwrap(), 1);
    assert!(appview_serves("app.bsky.feed.post"));
    assert!(!appview_serves("app.bsky.graph.list"));
}

#[crate::testing::cairn_test]
async fn a_dropped_pds_version_sets_no_live_state(pool: PgPool) {
    let f = Fixture::new();
    let uri = priv_uri();
    let v = value(PP, 7);
    let mut bad = version(&uri, &v);
    if let RecordAnswer::Version(x) = &mut bad {
        x.cid = Some(cid_of(&value(PP, 8)));
    }
    f.index
        .answers
        .lock()
        .unwrap()
        .push_back(IndexAnswer::NotFound { degraded: false });
    f.records.answers.lock().unwrap().insert(PDS.into(), bad);
    let (_, a) = f.run(&pool, &f.input(&uri, PP, true)).await;
    assert_eq!(a.dropped, 1);
    let mut c = pool.acquire().await.unwrap();
    // The row holds only E5 bookkeeping: live state not known.
    let s = live_state(&mut c, &uri).await.unwrap().unwrap();
    assert_eq!(
        (s.current_cid, s.deleted_at, s.state_at),
        (None, None, None)
    );
}

/// Nothing on the snapshot path decodes kryphocron content, and no path in
/// the crate deletes a stored version.
#[test]
fn no_decode_and_no_version_delete() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![root.join("model/snapshot.rs")];
    for e in std::fs::read_dir(root.join("model/snapshot")).unwrap() {
        let p = e.unwrap().path();
        if p.is_file() {
            files.push(p);
        }
    }
    assert!(files.len() >= 3, "{files:?}");
    for f in &files {
        if f.file_name().is_some_and(|n| n == "tests.rs") {
            continue;
        }
        let text = std::fs::read_to_string(f).unwrap();
        assert!(!text.contains("decode::"), "{}", f.display());
        assert!(!text.contains("kryphocron::"), "{}", f.display());
    }
    fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    let mut all = Vec::new();
    walk(&root, &mut all);
    // The deleted-account purge is the one exception to never deleting a
    // stored version.
    let purge = root.join("purge");
    for f in all.into_iter().filter(|f| !f.starts_with(&purge)) {
        let text = std::fs::read_to_string(&f).unwrap().to_ascii_lowercase();
        assert!(
            !text.contains(&["delete from ", "subject_snapshot"].concat()),
            "{}",
            f.display()
        );
    }
}
