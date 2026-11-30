//! Outbox rows, the covered set and the blob CID rules (the
//! takedown-CID cases: whole post, earlier version, shared blob, two
//! spellings, stored later, no deadlock; the caller-list refusals).
//!
//! The takedown and reversal here run the event path's steps: the
//! per-URI lock, the covered set and the caller check under it, the event
//! write (chain-tip lock), then the rows.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use sha2::Digest;
use sqlx::PgPool;
use tokio::time::Instant;

use super::*;
use crate::clients::did::Service;
use crate::config::Mode;
use crate::config::{Did, PdsIdentity};
use crate::db::txn::LockOrderError;
use crate::intake::tests::{intake, pds_version, report, scoped};
use crate::model::events::{Event, EventError, lock_for_event, write_event};
use crate::model::snapshot::{NewVersion, Provenance, SourceKind, Stored, store_version};
use crate::model::subject::{POST_PRIVATE, Subject};
use crate::testing::OutboxFixture;
use crate::testing::TestSubject;
use crate::testing::log_capture::Capture;

const AUTHOR: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
const MODERATOR: &str = "did:plc:moderatorzaaaaaaaaaaaaaa";
const T_URL: &str = "https://pds.example";
const T_DID: &str = "did:web:pds.example";
const POST: &str = "app.bsky.feed.post";

/// The raw bytes of a blob CIDv1 (raw codec, sha2-256) over `[n]`.
fn blob_bytes(n: u16) -> Vec<u8> {
    let mut b = vec![0x01, 0x55, 0x12, 0x20];
    b.extend_from_slice(&sha2::Sha256::digest(n.to_be_bytes()));
    b
}

/// Blob `n`, canonical (base32).
fn blob(n: u16) -> String {
    multibase::encode(multibase::Base::Base32Lower, blob_bytes(n))
}

/// Blob `n` in base58btc.
fn blob58(n: u16) -> String {
    multibase::encode(multibase::Base::Base58Btc, blob_bytes(n))
}

fn blob_ref(cid: &str) -> Value {
    json!({"$type": "blob", "ref": {"$link": cid}, "mimeType": "image/jpeg", "size": 10})
}

/// A public post naming `cids` in an images embed.
fn public_value(n: u32, cids: &[&str]) -> Value {
    let images: Vec<Value> = cids
        .iter()
        .map(|c| json!({"alt": "", "image": blob_ref(c)}))
        .collect();
    json!({
        "$type": POST,
        "text": "post",
        "createdAt": "2026-01-01T00:00:00.000Z",
        "n": n,
        "embed": {"$type": "app.bsky.embed.images", "images": images},
    })
}

fn uri(collection: &str, rkey: &str) -> String {
    format!("at://{AUTHOR}/{collection}/{rkey}")
}

fn matched() -> TargetMatch {
    TargetMatch::Matched(Target {
        url: T_URL.to_owned(),
        did: T_DID.to_owned(),
    })
}

fn refused(e: EventError) -> XrpcError {
    match e {
        EventError::Refused(x) => x,
        other => panic!("{other}"),
    }
}

/// Store `v` as a version of `uri` in a snapshot transaction (no chain-tip
/// lock) that joins right after storing, as every snapshot path does.
/// Returns the version's CID and how many blobs joined.
async fn store(pool: &PgPool, uri: &str, v: &Value) -> (String, usize) {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    tx.lock_uri(uri).await.unwrap();
    let cid = match store_version(tx.conn(), version(uri, v)).await.unwrap() {
        Stored::Version { cid, .. } => cid,
        Stored::Dropped => panic!("dropped"),
    };
    let joined = join_uri(&mut tx, uri, AUTHOR).await.unwrap();
    tx.commit().await.unwrap();
    (cid, joined)
}

fn version<'a>(uri: &'a str, v: &'a Value) -> NewVersion<'a> {
    NewVersion {
        uri,
        did: AUTHOR,
        given_cid: None,
        value: v,
        source: SourceKind::Pds,
        provenance: Provenance::AuthorPds,
        e5_fallback: false,
        source_relay: None,
        indexed_at: None,
        intake: false,
    }
}

/// What a takedown did.
#[derive(Debug)]
struct Done {
    event_id: i64,
    rows: RowsWritten,
    list: Vec<String>,
}

/// A takedown of `uri` (or the account) on the event path.
async fn takedown(
    pool: &PgPool,
    target: &TargetMatch,
    uri: Option<&str>,
    subject_cid: Option<&str>,
    caller: &[String],
) -> Result<Done, XrpcError> {
    let subject = match uri {
        Some(u) => Subject::record(u).unwrap(),
        None => Subject::account(AUTHOR).unwrap(),
    };
    let caller = caller_blob_cids(EventType::Takedown, subject.is_record(), caller)?;
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    let covered = match uri {
        Some(u) => {
            tx.lock_uri(u).await.unwrap();
            covered_set(tx.conn(), u).await.unwrap()
        }
        None => CoveredSet::default(),
    };
    check_caller_cids(&caller, &covered)?;
    let mut ev = Event::new(EventType::Takedown, subject, MODERATOR);
    ev.subject_cid = subject_cid.map(str::to_owned);
    ev.blob_cids = takedown_blob_cids(target, &covered);
    let w = write_event(&mut tx, &ev).await.map_err(refused)?;
    let rows = write_takedown_rows(
        &mut tx,
        target,
        &[],
        &Takedown {
            labeler_id: crate::model::labeler::PRIMARY,
            subject: &crate::model::subject::Enforceable::from_enforcement_row(AUTHOR, uri),
            record_cid: subject_cid,
            event_id: w.event_id,
            suspend: false,
            covered: &covered,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    Ok(Done {
        event_id: w.event_id,
        rows,
        list: ev.blob_cids,
    })
}

/// A reversal of `uri` (or the account) on the event path.
async fn reverse(pool: &PgPool, uri: Option<&str>) -> Done {
    let subject = match uri {
        Some(u) => Subject::record(u).unwrap(),
        None => Subject::account(AUTHOR).unwrap(),
    };
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    if let Some(u) = uri {
        tx.lock_uri(u).await.unwrap();
    }
    lock_for_event(&mut tx, AUTHOR).await.unwrap();
    let list = match uri {
        Some(u) => reversal_blob_cids(tx.conn(), crate::model::labeler::PRIMARY, AUTHOR, u)
            .await
            .unwrap(),
        None => Vec::new(),
    };
    let mut ev = Event::new(EventType::ReverseTakedown, subject, MODERATOR);
    ev.blob_cids = list;
    let w = write_event(&mut tx, &ev).await.unwrap();
    let rows = write_reversal_rows(
        &mut tx,
        crate::model::labeler::PRIMARY,
        &crate::model::subject::Enforceable::from_enforcement_row(AUTHOR, uri),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    Done {
        event_id: w.event_id,
        rows,
        list: ev.blob_cids,
    }
}

/// One outbox row as stored.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
struct Row {
    id: i64,
    kind: String,
    target_did: String,
    target_url: String,
    uri: Option<String>,
    blob_cid: Option<String>,
    record_cid: Option<String>,
    parent_uris: Vec<String>,
    reference: String,
    applied: bool,
    generation: i64,
}

async fn rows(pool: &PgPool) -> Vec<Row> {
    sqlx::query_as(
        "SELECT id, kind, target_did, target_url, uri, blob_cid, record_cid,
                ARRAY(SELECT substr(p, strpos(p, ' ') + 1)
                      FROM unnest(parents) WITH ORDINALITY AS t (p, n) ORDER BY n)
                    AS parent_uris,
                ref AS reference, applied, generation
         FROM enforcement_outbox ORDER BY kind DESC, target_did, uri, blob_cid",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn blob_row(pool: &PgPool, cid: &str) -> Option<Row> {
    rows(pool)
        .await
        .into_iter()
        .find(|r| r.blob_cid.as_deref() == Some(cid))
}

async fn record_row(pool: &PgPool, uri: &str) -> Row {
    rows(pool)
        .await
        .into_iter()
        .find(|r| r.kind == "record" && r.uri.as_deref() == Some(uri))
        .expect("record row")
}

async fn event_list(pool: &PgPool, id: i64) -> Vec<String> {
    sqlx::query_scalar("SELECT subject_blob_cids FROM moderation_event WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn status_list(pool: &PgPool, uri: &str) -> Vec<String> {
    let s = Subject::record(uri).unwrap();
    sqlx::query_scalar(
        "SELECT blob_cids FROM moderation_subject_status WHERE did = $1 AND record_path = $2",
    )
    .bind(s.did())
    .bind(s.status_path())
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn count(pool: &PgPool, table: &str) -> i64 {
    sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
        .fetch_one(pool)
        .await
        .unwrap()
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

// ---------------------------------------------------------------------------
// Target matching
// ---------------------------------------------------------------------------

fn ident(url: &str, did: &str) -> PdsIdentity {
    PdsIdentity {
        url: normalize_url(url).unwrap(),
        did: Did::parse(did).unwrap(),
    }
}

fn targets() -> Vec<PdsTarget> {
    vec![PdsTarget {
        current: ident(T_URL, T_DID),
        previous: vec![ident("https://old.example", "did:web:old.example")],
    }]
}

fn doc(pds: Option<&str>) -> DidDocument {
    DidDocument {
        id: AUTHOR.to_owned(),
        also_known_as: Vec::new(),
        verification_method: Vec::new(),
        service: pds
            .map(|p| Service {
                id: "#atproto_pds".to_owned(),
                kind: "AtprotoPersonalDataServer".to_owned(),
                service_endpoint: json!(p),
            })
            .into_iter()
            .collect(),
    }
}

/// A resolver that answers one scripted document and counts its calls.
struct FakeResolver {
    doc: Option<DidDocument>,
    calls: Mutex<usize>,
}

impl TargetResolver for FakeResolver {
    async fn resolve_for_target(
        &self,
        _did: &str,
        _pool: &PgPool,
    ) -> Result<Option<Arc<DidDocument>>, sqlx::Error> {
        *self.calls.lock().unwrap() += 1;
        Ok(self.doc.clone().map(Arc::new))
    }
}

fn resolver(pds: Option<Option<&str>>) -> FakeResolver {
    FakeResolver {
        doc: pds.map(doc),
        calls: Mutex::new(0),
    }
}

#[crate::testing::cairn_test]
async fn the_target_is_matched_by_normalized_url_or_a_previous_one(pool: PgPool) {
    let current = Target {
        url: T_URL.to_owned(),
        did: T_DID.to_owned(),
    };
    // Normalized: case, default port and trailing slash.
    let r = resolver(Some(Some("HTTPS://PDS.Example:443/")));
    assert_eq!(
        resolve_target(&targets(), &r, &pool, AUTHOR).await.unwrap(),
        TargetMatch::Matched(current.clone())
    );
    // A `previous` URL matches, and the row stores the current identity.
    let r = resolver(Some(Some("https://old.example")));
    assert_eq!(
        resolve_target(&targets(), &r, &pool, AUTHOR).await.unwrap(),
        TargetMatch::Matched(current)
    );
    // Another PDS: label-only.
    let r = resolver(Some(Some("https://bsky.social/")));
    let m = resolve_target(&targets(), &r, &pool, AUTHOR).await.unwrap();
    assert_eq!(
        m,
        TargetMatch::Unmatched {
            pds_url: Some("https://bsky.social".to_owned())
        }
    );
    assert!(!m.writes_rows());
    // A document naming no PDS: label-only.
    let r = resolver(Some(None));
    assert_eq!(
        resolve_target(&targets(), &r, &pool, AUTHOR).await.unwrap(),
        TargetMatch::Unmatched { pds_url: None }
    );
    // No document at all: 503, retryable.
    let r = resolver(None);
    let e = resolve_target(&targets(), &r, &pool, AUTHOR)
        .await
        .unwrap_err();
    assert_eq!(e.status().as_u16(), 503);
    assert_eq!(e.body().error, "PdsResolutionUnavailable");
    // No target configured: nothing is resolved, never refused.
    let r = resolver(None);
    assert_eq!(
        resolve_target(&[], &r, &pool, AUTHOR).await.unwrap(),
        TargetMatch::NoTargets
    );
    assert_eq!(*r.calls.lock().unwrap(), 0);
}

// ---------------------------------------------------------------------------
// The caller's list: which CIDs are accepted
// ---------------------------------------------------------------------------

#[test]
fn a_callers_list_is_accepted_only_where_the_design_allows_and_never_echoed() {
    let a = blob(1);
    let list = vec![blob58(1), a.clone()];
    // Any spelling, canonicalized and deduplicated.
    for kind in [
        EventType::Label,
        EventType::Takedown,
        EventType::Mute,
        EventType::Unmute,
        EventType::Divert,
    ] {
        assert_eq!(
            caller_blob_cids(kind, true, &list).unwrap(),
            vec![a.clone()]
        );
    }
    // Empty is accepted on every type and subject kind.
    for kind in EventType::ALL {
        assert!(caller_blob_cids(kind, false, &[]).unwrap().is_empty());
        assert!(caller_blob_cids(kind, true, &[]).unwrap().is_empty());
    }
    // A non-empty list elsewhere: 400 InvalidRequest, a reversal included.
    let refusals = [
        caller_blob_cids(EventType::ReverseTakedown, true, &list),
        caller_blob_cids(EventType::Comment, true, &list),
        caller_blob_cids(EventType::Takedown, false, &list),
        // A CIDv0, a record CID and junk.
        caller_blob_cids(
            EventType::Takedown,
            true,
            &["QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG".to_owned()],
        ),
        caller_blob_cids(
            EventType::Label,
            true,
            &["bafyreigyyom43xdqbfiynts3lbxstm6tfujv5hjwtwlsu55scocys7iwae".to_owned()],
        ),
        caller_blob_cids(EventType::Mute, true, &["not a cid".to_owned()]),
    ];
    for r in refusals {
        let e = r.unwrap_err();
        assert_eq!(e.status().as_u16(), 400);
        assert_eq!(e.body().error, "InvalidRequest");
        let text = format!("{:?}", e.body());
        for leaked in [a.as_str(), list[0].as_str(), "Qm", "bafyrei", "not a cid"] {
            assert!(!text.contains(leaked), "{text}");
        }
    }
    // The covered-set check: RecordNotRead with no version, BlobNotInRecord
    // outside the set; never the CID.
    let none = CoveredSet::default();
    let e = check_caller_cids(std::slice::from_ref(&a), &none).unwrap_err();
    assert_eq!(e.body().error, "RecordNotRead");
    assert!(check_caller_cids(&[], &none).is_ok());
    let set = CoveredSet {
        versions: 1,
        cids: [blob(2)].into_iter().collect(),
    };
    let e = check_caller_cids(std::slice::from_ref(&a), &set).unwrap_err();
    assert_eq!(e.body().error, "BlobNotInRecord");
    assert!(!format!("{:?}", e.body()).contains(&a));
    assert!(check_caller_cids(&[blob(2)], &set).is_ok());
}

#[test]
fn refs_carry_the_epoch_and_the_event() {
    assert_eq!(takedown_ref("0", 42, false), "CAIRN-TAKEDOWN-0-42");
    assert_eq!(takedown_ref("77", 9, true), "CAIRN-SUSPEND-77-9");
}

// ---------------------------------------------------------------------------
// Takedowns and the covered set
// ---------------------------------------------------------------------------

/// Whole post: a `postPrivate`'s `embedBlobs`, its record-level
/// `embed` and a blob ref in a field outside the lexicon are all covered;
/// what `encodedContent` holds is never read. The event's list is the
/// covered set whatever the caller sent, the fold makes it the status row's
/// `blob_cids`, and each blob gets a row under the record's ref.
#[crate::testing::cairn_test]
async fn a_post_takedown_covers_every_blob_its_record_names(pool: PgPool) {
    let (a, b, c) = (blob(1), blob(2), blob(3));
    let p = uri(POST_PRIVATE, "p1");
    let v = json!({
        "$type": POST_PRIVATE,
        "createdAt": "2026-01-01T00:00:00.000Z",
        "encodedContent": {"$bytes": "AAEC"},
        "embedBlobs": [blob_ref(&a)],
        "embed": {"$type": "app.bsky.embed.images", "images": [{"alt": "", "image": blob_ref(&b)}]},
        "extra": {"avatar": {"cid": c, "mimeType": "image/png"}},
    });
    let (cid, joined) = store(&pool, &p, &v).await;
    assert_eq!(joined, 0, "nothing joins without an applied record row");
    // The stock UI's empty list and a list naming one blob cover the same.
    let done = takedown(&pool, &matched(), Some(&p), Some(&cid), &[blob58(1)])
        .await
        .unwrap();
    let all = sorted(vec![a.clone(), b.clone(), c.clone()]);
    assert_eq!(done.list, all);
    assert_eq!(event_list(&pool, done.event_id).await, all);
    assert_eq!(status_list(&pool, &p).await, all);
    assert!(done.rows.wrote);
    assert_eq!(done.rows.changed.len(), 4, "the record row and three blobs");

    let reference = format!("CAIRN-TAKEDOWN-0-{}", done.event_id);
    let rec = record_row(&pool, &p).await;
    assert!(rec.applied);
    assert_eq!(rec.record_cid.as_deref(), Some(cid.as_str()));
    assert_eq!(rec.reference, reference);
    assert_eq!(
        (rec.target_did.as_str(), rec.target_url.as_str()),
        (T_DID, T_URL)
    );
    for x in [&a, &b, &c] {
        let r = blob_row(&pool, x).await.expect("blob row");
        assert!(r.applied);
        assert_eq!(r.parent_uris, vec![p.clone()]);
        assert_eq!(r.reference, reference);
        assert_eq!(r.generation, 1);
    }

    // The epoch, once a restore set one, is in every ref.
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         VALUES ('restore_epoch', '9001', clock_timestamp())",
    )
    .execute(&pool)
    .await
    .unwrap();
    let q = uri(POST, "q1");
    let (qcid, _) = store(&pool, &q, &public_value(1, &[])).await;
    let done = takedown(&pool, &matched(), Some(&q), Some(&qcid), &[])
        .await
        .unwrap();
    assert!(done.list.is_empty(), "a record with no blob covers none");
    assert_eq!(
        record_row(&pool, &q).await.reference,
        format!("CAIRN-TAKEDOWN-9001-{}", done.event_id)
    );
}

/// Earlier version: a blob only an earlier stored version names is covered,
/// whatever CID the takedown names.
#[crate::testing::cairn_test]
async fn an_earlier_versions_blob_is_covered(pool: PgPool) {
    let p = uri(POST, "p1");
    store(&pool, &p, &public_value(1, &[&blob(1)])).await;
    let (v2, _) = store(&pool, &p, &public_value(2, &[&blob(2)])).await;
    let done = takedown(&pool, &matched(), Some(&p), Some(&v2), &[])
        .await
        .unwrap();
    assert_eq!(done.list, sorted(vec![blob(1), blob(2)]));
    assert!(blob_row(&pool, &blob(1)).await.unwrap().applied);
}

/// A made-up CID is refused `BlobNotInRecord`; an untracked record whose
/// sources failed refuses a non-empty list `RecordNotRead` and accepts `[]`,
/// after which a version stored later joins its blobs. Refusals write no
/// row and log no submitted CID.
#[crate::testing::cairn_test]
async fn caller_lists_are_checked_in_the_event_transaction(pool: PgPool) {
    let logs = Capture::default();
    let _guard = logs.install_at(tracing::Level::DEBUG);
    let p = uri(POST, "p1");
    store(&pool, &p, &public_value(1, &[&blob(1)])).await;
    let made_up = blob(99);
    let e = takedown(
        &pool,
        &matched(),
        Some(&p),
        None,
        std::slice::from_ref(&made_up),
    )
    .await
    .unwrap_err();
    assert_eq!(e.body().error, "BlobNotInRecord");
    assert_eq!(count(&pool, "moderation_event").await, 0);
    assert_eq!(count(&pool, "enforcement_outbox").await, 0);
    // The embedBlobs CID is accepted.
    takedown(&pool, &matched(), Some(&p), None, &[blob(1)])
        .await
        .unwrap();

    let q = uri(POST, "untracked");
    let e = takedown(&pool, &matched(), Some(&q), None, &[blob58(2)])
        .await
        .unwrap_err();
    assert_eq!(e.body().error, "RecordNotRead");
    assert!(
        rows(&pool)
            .await
            .iter()
            .all(|r| r.uri.as_deref() != Some(&q))
    );
    let done = takedown(&pool, &matched(), Some(&q), None, &[])
        .await
        .unwrap();
    assert!(done.list.is_empty());
    assert!(record_row(&pool, &q).await.applied);
    let (_, joined) = store(&pool, &q, &public_value(1, &[&blob(2)])).await;
    assert_eq!(joined, 1);
    assert_eq!(
        blob_row(&pool, &blob(2)).await.unwrap().parent_uris,
        vec![q.clone()]
    );
    let text = logs.text();
    for leaked in [made_up, blob58(2)] {
        assert!(!text.contains(&leaked), "a submitted CID was logged");
    }
}

/// One CID, two spellings, and a shared blob: P names A in
/// base32 and Q in base58btc. There is one row for A, in base32; reversing
/// P leaves it down (no re-push) until Q is reversed too; a third record
/// naming A that is not taken down holds nothing. Each reversal's list is
/// the CIDs its rows covered.
#[crate::testing::cairn_test]
async fn a_shared_blob_has_one_row_and_stays_down_until_every_record_is_reversed(pool: PgPool) {
    let a = blob(1);
    let (p, q, r) = (uri(POST, "p"), uri(POST, "q"), uri(POST, "r"));
    let (pc, _) = store(&pool, &p, &public_value(1, &[&a, &blob(2)])).await;
    let legacy = json!({
        "$type": POST,
        "text": "q",
        "createdAt": "2026-01-01T00:00:00.000Z",
        "embed": {"image": {"cid": blob58(1), "mimeType": "image/png"}},
    });
    let (qc, _) = store(&pool, &q, &legacy).await;
    store(&pool, &r, &public_value(3, &[&a])).await;

    takedown(&pool, &matched(), Some(&p), Some(&pc), &[])
        .await
        .unwrap();
    let done = takedown(&pool, &matched(), Some(&q), Some(&qc), &[])
        .await
        .unwrap();
    assert_eq!(done.list, vec![a.clone()], "stored in base32");
    let blobs: Vec<Row> = rows(&pool)
        .await
        .into_iter()
        .filter(|r| r.kind == "blob")
        .collect();
    assert_eq!(blobs.len(), 2, "one row for A, one for P's other blob");
    let row_a = blob_row(&pool, &a).await.unwrap();
    assert_eq!(
        sorted(row_a.parent_uris.clone()),
        sorted(vec![p.clone(), q.clone()])
    );
    assert_eq!(row_a.generation, 1, "covering an applied blob is no change");
    assert_eq!(done.rows.changed.len(), 1, "only Q's record row changed");

    let rev = reverse(&pool, Some(&p)).await;
    assert_eq!(rev.list, sorted(vec![a.clone(), blob(2)]));
    assert_eq!(event_list(&pool, rev.event_id).await, rev.list);
    assert_eq!(status_list(&pool, &p).await, rev.list);
    let row_a = blob_row(&pool, &a).await.unwrap();
    assert!(row_a.applied, "Q still covers A");
    assert_eq!(row_a.parent_uris, vec![q.clone()]);
    assert_eq!(row_a.generation, 1, "no re-push");
    assert!(!blob_row(&pool, &blob(2)).await.unwrap().applied);
    assert!(!record_row(&pool, &p).await.applied);
    assert_eq!(rev.rows.changed.len(), 2, "P's record row and blob 2");

    let rev = reverse(&pool, Some(&q)).await;
    assert_eq!(rev.list, vec![a.clone()]);
    let row_a = blob_row(&pool, &a).await.unwrap();
    assert!(!row_a.applied);
    assert!(row_a.parent_uris.is_empty());
    assert_eq!(row_a.generation, 2);
}

/// Stored later: a version stored while the takedown is
/// in force joins its new blob (with the record row's ref, logged and noted,
/// `blob_cids` unchanged); the reversal lifts joined blobs too and names
/// them; after it, a stored version joins nothing.
#[crate::testing::cairn_test]
async fn a_version_stored_later_joins_and_the_reversal_lifts_it(pool: PgPool) {
    let logs = Capture::default();
    let _guard = logs.install();
    let p = uri(POST, "p");
    let (a, c, d) = (blob(1), blob(3), blob(4));
    let (v1, _) = store(&pool, &p, &public_value(1, &[&a])).await;
    let done = takedown(&pool, &matched(), Some(&p), Some(&v1), &[])
        .await
        .unwrap();
    let (_, joined) = store(&pool, &p, &public_value(2, &[&a, &c])).await;
    assert_eq!(joined, 1);
    let row_c = blob_row(&pool, &c).await.unwrap();
    assert!(row_c.applied);
    assert_eq!(row_c.parent_uris, vec![p.clone()]);
    assert_eq!(
        row_c.reference,
        format!("CAIRN-TAKEDOWN-0-{}", done.event_id)
    );
    assert_eq!(row_c.generation, 1);
    assert!(
        logs.text().contains("takedown_blob_joined"),
        "{}",
        logs.text()
    );
    assert!(logs.text().contains(&c));
    let mut c2 = pool.acquire().await.unwrap();
    let (n, latest) = notes(&mut c2, NoteKind::TakedownBlobJoined, 5)
        .await
        .unwrap();
    assert_eq!(n, 1);
    assert_eq!(latest[0].uri.as_deref(), Some(p.as_str()));
    assert_eq!(latest[0].blob_cid.as_deref(), Some(c.as_str()));
    assert_eq!(
        status_list(&pool, &p).await,
        vec![a.clone()],
        "a join writes no event"
    );
    // Storing the same version again joins nothing more.
    assert_eq!(store(&pool, &p, &public_value(2, &[&a, &c])).await.1, 0);

    let rev = reverse(&pool, Some(&p)).await;
    assert_eq!(rev.list, sorted(vec![a.clone(), c.clone()]));
    assert!(!blob_row(&pool, &a).await.unwrap().applied);
    assert!(!blob_row(&pool, &c).await.unwrap().applied);
    assert_eq!(store(&pool, &p, &public_value(3, &[&d])).await.1, 0);
    assert!(blob_row(&pool, &d).await.is_none());
}

/// The stored-later race: a refresh storing a new version and the takedown
/// run concurrently on one URI; the new blob is covered either way.
#[crate::testing::cairn_test]
async fn a_refresh_racing_the_takedown_is_covered_either_way(pool: PgPool) {
    for i in 0..20u16 {
        let p = uri(POST, &format!("race{i}"));
        let (old, new) = (blob(1000 + i), blob(2000 + i));
        let (v1, _) = store(&pool, &p, &public_value(1, &[&old])).await;
        let v2 = public_value(2, &[&old, &new]);
        let m = matched();
        let (_, done) = tokio::join!(
            store(&pool, &p, &v2),
            takedown(&pool, &m, Some(&p), Some(&v1), &[])
        );
        done.unwrap();
        let row = blob_row(&pool, &new)
            .await
            .expect("the new blob is covered");
        assert!(row.applied);
        assert_eq!(row.parent_uris, vec![p.clone()]);
    }
}

/// The join on an event path (intake) runs after the chain-tip lock: a
/// report whose read stores a new version of a taken-down post joins it.
#[crate::testing::cairn_test]
async fn a_report_storing_a_version_under_a_takedown_joins_it(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let p = uri(POST, "3kq");
    let (v1, _) = store(&pool, &p, &public_value(1, &[&blob(1)])).await;
    takedown(&pool, &matched(), Some(&p), Some(&v1), &[])
        .await
        .unwrap();
    let v2 = public_value(2, &[&blob(1), &blob(5)]);
    *h.pds.answer.lock().unwrap() = Some(pds_version(&p, &v2));
    h.file_report(&report(&p, None), Instant::now() + Duration::from_secs(10))
        .await
        .unwrap();
    let row = blob_row(&pool, &blob(5)).await.expect("joined");
    assert_eq!(row.parent_uris, vec![p]);
}

/// The lock order: no outbox row before the chain-tip lock in a
/// transaction that takes it; rows of a takedown need the chain-tip lock.
#[crate::testing::cairn_test]
async fn outbox_rows_follow_the_lock_order(pool: PgPool) {
    let p = uri(POST, "p");
    let (v1, _) = store(&pool, &p, &public_value(1, &[&blob(1)])).await;
    takedown(&pool, &matched(), Some(&p), Some(&v1), &[])
        .await
        .unwrap();
    // A join before the chain-tip lock forbids taking it afterwards.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_uri(&p).await.unwrap();
    store_version(tx.conn(), version(&p, &public_value(2, &[&blob(2)])))
        .await
        .unwrap();
    assert_eq!(join_uri(&mut tx, &p, AUTHOR).await.unwrap(), 1);
    assert!(matches!(
        tx.lock_chain_tip().await,
        Err(TxError::Order(
            LockOrderError::OutOfOrder { .. } | LockOrderError::AfterClock(_)
        ))
    ));
    tx.rollback().await.unwrap();
    // Takedown rows without the chain-tip lock are refused.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    let covered = CoveredSet::default();
    let r = write_takedown_rows(
        &mut tx,
        &matched(),
        &[],
        &Takedown {
            labeler_id: crate::model::labeler::PRIMARY,
            subject: &crate::model::subject::Enforceable::from_enforcement_row(AUTHOR, None),
            record_cid: None,
            event_id: 1,
            suspend: false,
            covered: &covered,
        },
    )
    .await;
    assert!(matches!(
        r,
        Err(TxError::Order(LockOrderError::NeedsChainTip))
    ));
}

/// Label-only: a takedown whose author's PDS matches no target writes
/// and updates no row (an earlier row at a target the author left stays as
/// it was), carries `[]` (the fold keeps `blob_cids`), logs
/// `pds_target_unmatched` and is counted for the Outbox screen. With no
/// target configured nothing is counted. A label-only takedown never joins.
#[crate::testing::cairn_test]
async fn label_only_takedowns_write_no_rows_and_are_counted(pool: PgPool) {
    let logs = Capture::default();
    let _guard = logs.install();
    let p = uri(POST, "p");
    let subject = TestSubject::public_post(AUTHOR, "p");
    let old = OutboxFixture::record(&subject, "bafyold")
        .target("did:web:left.example", "https://left.example")
        .applied(false)
        .insert(&pool)
        .await;
    let (v1, _) = store(&pool, &p, &public_value(1, &[&blob(1)])).await;
    let unmatched = TargetMatch::Unmatched {
        pds_url: Some("https://bsky.social".to_owned()),
    };
    let done = takedown(&pool, &unmatched, Some(&p), Some(&v1), &[])
        .await
        .unwrap();
    assert!(done.list.is_empty());
    assert!(!done.rows.wrote);
    let all = rows(&pool).await;
    assert_eq!(all.len(), 1);
    assert_eq!(
        (all[0].id, all[0].applied, all[0].generation),
        (old, false, 1)
    );
    assert!(status_list(&pool, &p).await.is_empty());
    assert!(
        logs.text().contains("pds_target_unmatched"),
        "{}",
        logs.text()
    );
    let mut c = pool.acquire().await.unwrap();
    let (n, latest) = notes(&mut c, NoteKind::PdsTargetUnmatched, 5)
        .await
        .unwrap();
    assert_eq!(n, 1);
    assert_eq!(latest[0].event_id, Some(done.event_id));
    assert_eq!(latest[0].pds_url.as_deref(), Some("https://bsky.social"));
    assert_eq!(store(&pool, &p, &public_value(2, &[&blob(2)])).await.1, 0);
    assert!(blob_row(&pool, &blob(2)).await.is_none());

    // With no target at all: label-only and not counted.
    takedown(&pool, &TargetMatch::NoTargets, None, None, &[])
        .await
        .unwrap();
    assert_eq!(
        notes(&mut c, NoteKind::PdsTargetUnmatched, 5)
            .await
            .unwrap()
            .0,
        1
    );
}

/// Every change of desired state bumps the generation and resets the
/// attempt counters, `dead`, `reconcile_failed` and `restore_frozen`, and
/// never the claim; a reversal of a row already lifted is a no-op. An
/// account suspension's ref is `CAIRN-SUSPEND-…`; an account reversal lifts
/// the account row at every target.
#[crate::testing::cairn_test]
async fn a_change_of_desired_state_resets_the_counters_and_keeps_the_claim(pool: PgPool) {
    let p = uri(POST, "p");
    let subject = TestSubject::public_post(AUTHOR, "p");
    let id = OutboxFixture::record(&subject, "bafyold")
        .target(T_DID, T_URL)
        .applied(false)
        .confirmed(3, false)
        .insert(&pool)
        .await;
    sqlx::query(
        "UPDATE enforcement_outbox SET attempts = 10, dead = true, reconcile_attempts = 10,
             reconcile_failed = true, restore_frozen = true,
             claim_token = '00000000-0000-0000-0000-000000000001',
             claimed_until = clock_timestamp() + interval '1 minute',
             uncertain_until = clock_timestamp() + interval '2 minutes'
         WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    // A reversal of a row already lifted changes nothing.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    lock_for_event(&mut tx, AUTHOR).await.unwrap();
    let r = write_reversal_rows(
        &mut tx,
        crate::model::labeler::PRIMARY,
        &crate::model::subject::Enforceable::from_enforcement_row(AUTHOR, Some(&p)),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(r.changed.is_empty());
    assert_eq!(record_row(&pool, &p).await.generation, 3);

    let (v, _) = store(&pool, &p, &public_value(1, &[])).await;
    let done = takedown(&pool, &matched(), Some(&p), Some(&v), &[])
        .await
        .unwrap();
    assert_eq!(
        done.rows.changed,
        vec![Changed {
            id,
            generation: 4,
            blob: false
        }]
    );
    type Flags = (i32, bool, i32, bool, bool, bool, bool, bool, String);
    let f: Flags = sqlx::query_as(
        "SELECT attempts, dead, reconcile_attempts, reconcile_failed, restore_frozen,
                claim_token IS NOT NULL, claimed_until > clock_timestamp(),
                uncertain_until > clock_timestamp(), record_cid
         FROM enforcement_outbox WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((f.0, f.1, f.2, f.3, f.4), (0, false, 0, false, false));
    assert!(f.5 && f.6, "the claim is untouched");
    assert!(f.7, "uncertain_until is untouched");
    assert_eq!(
        f.8, v,
        "a re-takedown at a new CID updates the strongRef cid"
    );

    // An account suspension, and its reversal at every target.
    OutboxFixture::account(AUTHOR)
        .target("did:web:other.example", "https://other.example")
        .insert(&pool)
        .await;
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    lock_for_event(&mut tx, AUTHOR).await.unwrap();
    let covered = CoveredSet::default();
    write_takedown_rows(
        &mut tx,
        &matched(),
        &[],
        &Takedown {
            labeler_id: crate::model::labeler::PRIMARY,
            subject: &crate::model::subject::Enforceable::from_enforcement_row(AUTHOR, None),
            record_cid: None,
            event_id: 77,
            suspend: true,
            covered: &covered,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let accounts: Vec<Row> = rows(&pool)
        .await
        .into_iter()
        .filter(|r| r.kind == "account")
        .collect();
    let ours = accounts.iter().find(|r| r.target_did == T_DID).unwrap();
    assert_eq!(ours.reference, "CAIRN-SUSPEND-0-77");
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    lock_for_event(&mut tx, AUTHOR).await.unwrap();
    let r = write_reversal_rows(
        &mut tx,
        crate::model::labeler::PRIMARY,
        &crate::model::subject::Enforceable::from_enforcement_row(AUTHOR, None),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(r.changed.len(), 2);
    assert!(
        rows(&pool)
            .await
            .iter()
            .filter(|r| r.kind == "account")
            .all(|r| !r.applied)
    );
}

/// With several labelers, a join adds the newly named blob for **every** holder of
/// the record row, so each labeler's takedown covers it on its own; a later
/// version naming the same blob joins nothing more.
#[crate::testing::cairn_test]
async fn a_join_adds_every_holder(pool: PgPool) {
    let p = uri(POST, "3kjoin");
    OutboxFixture::record(&TestSubject::public_post(AUTHOR, "3kjoin"), "bafyr")
        .holders(&[1, 2])
        .insert(&pool)
        .await;
    let (_, joined) = store(&pool, &p, &public_value(1, &[&blob(7)])).await;
    assert_eq!(joined, 1, "one blob row");
    let parents: Vec<String> =
        sqlx::query_scalar("SELECT parents FROM enforcement_outbox WHERE kind = 'blob'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(parents, vec![format!("1 {p}"), format!("2 {p}")]);
    assert!(blob_row(&pool, &blob(7)).await.unwrap().applied);
    let (_, again) = store(&pool, &p, &public_value(2, &[&blob(7)])).await;
    assert_eq!(again, 0);
}

/// No deadlock: post B is taken down naming Y; its next version names Y and X,
/// which post A also names. B's join (on an event path, after the chain-tip
/// lock, and on a snapshot path, without it) runs concurrently with a
/// takedown of A, and again with A's reversal, 100 times each: every
/// transaction commits (a deadlock would fail one of them).
#[crate::testing::cairn_test]
async fn joins_and_takedowns_never_deadlock(pool: PgPool) {
    for i in 0..100u16 {
        let (a, b) = (uri(POST, &format!("a{i}")), uri(POST, &format!("b{i}")));
        let (x, y, z) = (blob(3 * i), blob(3 * i + 1), blob(3 * i + 2));
        let (av, _) = store(&pool, &a, &public_value(1, &[&x, &z])).await;
        let (bv, _) = store(&pool, &b, &public_value(1, &[&y])).await;
        takedown(&pool, &matched(), Some(&b), Some(&bv), &[])
            .await
            .unwrap();
        let next = public_value(2, &[&y, &x, &z]);
        let event_path = i % 2 == 0;
        let m = matched();
        let join_b = async {
            let mut tx = OrderedTx::begin(&pool).await.unwrap();
            tx.lock_uri(&b).await.unwrap();
            store_version(tx.conn(), version(&b, &next)).await.unwrap();
            if event_path {
                lock_for_event(&mut tx, AUTHOR).await.unwrap();
            }
            join_uri(&mut tx, &b, AUTHOR).await.unwrap();
            tx.commit().await.unwrap();
        };
        let (_, done) = tokio::join!(join_b, takedown(&pool, &m, Some(&a), Some(&av), &[]));
        done.unwrap();
        let row_x = blob_row(&pool, &x).await.unwrap();
        assert_eq!(
            sorted(row_x.parent_uris),
            sorted(vec![a.clone(), b.clone()])
        );

        // Again against A's reversal, with a fresh version of B naming one
        // more blob A covers.
        let w = blob(5000 + i);
        let b2 = uri(POST, &format!("b2-{i}"));
        let (b2v, _) = store(&pool, &b2, &public_value(1, &[&y])).await;
        takedown(&pool, &matched(), Some(&b2), Some(&b2v), &[])
            .await
            .unwrap();
        let next2 = public_value(3, &[&x, &z, &w]);
        let join_b2 = async {
            let mut tx = OrderedTx::begin(&pool).await.unwrap();
            tx.lock_uri(&b2).await.unwrap();
            store_version(tx.conn(), version(&b2, &next2))
                .await
                .unwrap();
            if !event_path {
                lock_for_event(&mut tx, AUTHOR).await.unwrap();
            }
            join_uri(&mut tx, &b2, AUTHOR).await.unwrap();
            tx.commit().await.unwrap();
        };
        let (_, rev) = tokio::join!(join_b2, reverse(&pool, Some(&a)));
        assert!(rev.event_id > 0);
        let row_x = blob_row(&pool, &x).await.unwrap();
        assert!(row_x.applied, "B and B2 still cover X");
        assert!(!row_x.parent_uris.contains(&a));
        assert!(row_x.parent_uris.contains(&b2));
    }
}

/// The record key is a lookup, not a unique index: a takedown, its
/// reversal and a second takedown of one record keep one row per
/// (target, URI), found again by its prefix, digest and value.
#[crate::testing::cairn_test]
async fn a_records_row_is_written_once_per_target(pool: PgPool) {
    let p = format!("at://{AUTHOR}/{POST}/3kone");
    takedown(&pool, &matched(), Some(&p), None, &[])
        .await
        .unwrap();
    reverse(&pool, Some(&p)).await;
    let again = takedown(&pool, &matched(), Some(&p), None, &[])
        .await
        .unwrap();
    assert!(again.rows.wrote);
    let rows: Vec<(i64, bool)> = sqlx::query_as(
        "SELECT id, applied FROM enforcement_outbox
         WHERE kind = 'record' AND target_did = $1 AND uri = $2",
    )
    .bind(T_DID)
    .bind(&p)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0].1);
}
