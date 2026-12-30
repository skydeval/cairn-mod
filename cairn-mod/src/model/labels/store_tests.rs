#![allow(clippy::type_complexity)]

use std::path::Path;

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::PgPool;

use super::*;
use crate::auth::key::SigningKey;
use crate::db::OrderedTx;
use crate::model::events::{Event, EventType, Written, write_event};
use crate::model::subject::Subject;
use crate::testing::skew;

const SRC: &str = "did:web:mod.example";
const PRIV: &str = "did:web:labels-kryphocron.mod.example";
const DID: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
const MOD: &str = "did:plc:moderatorzaaaaaaaaaaaaaa";

fn key() -> SigningKey {
    SigningKey::from_bytes([7; 32])
}

fn private_key() -> SigningKey {
    SigningKey::from_bytes([9; 32])
}

fn labelers() -> Labelers {
    Labelers::new(
        SRC,
        std::sync::Arc::new(key()),
        PRIV,
        std::sync::Arc::new(private_key()),
    )
}

fn post() -> Subject {
    Subject::record(&format!("at://{DID}/app.bsky.feed.post/3kpost")).unwrap()
}

fn kryphocron_post() -> Subject {
    Subject::record(&format!(
        "at://{DID}/tools.kryphocron.feed.postPrivate/3kpriv"
    ))
    .unwrap()
}

fn account() -> Subject {
    Subject::account(DID).unwrap()
}

fn on(kind: EventType, subject: Subject, cid: Option<&str>) -> Event {
    let mut e = Event::new(kind, subject, MOD);
    e.subject_cid = cid.map(str::to_owned);
    e
}

async fn act(pool: &PgPool, ev: &Event) -> (Written, Vec<StoredLabel>) {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    if let Some(uri) = ev.subject.uri() {
        tx.lock_uri(&uri).await.unwrap();
    }
    let w = write_event(&mut tx, ev).await.unwrap();
    let labels = emit_for_event(&mut tx, &labelers(), ev, &w).await.unwrap();
    tx.commit().await.unwrap();
    (w, labels)
}

async fn active(pool: &PgPool, uri: &str) -> Vec<(Option<String>, String)> {
    let mut c = pool.acquire().await.unwrap();
    active_rows(&mut c, SRC, uri, &[], None).await.unwrap()
}

fn verify(l: &StoredLabel) {
    verify_label(&key().public_multibase(), &l.label).expect("signature verifies");
}

#[crate::testing::cairn_test]
async fn account_takedown_and_suspension_labels(pool: PgPool) {
    let (w, labels) = act(&pool, &on(EventType::Takedown, account(), None)).await;
    assert_eq!(labels.len(), 1);
    let l = &labels[0].label;
    assert_eq!(
        (l.uri.as_str(), l.val.as_str(), &l.cid, &l.exp, l.neg),
        (DID, "!takedown", &None, &None, false)
    );
    assert_eq!(l.src, SRC);
    assert_eq!(l.cts, label_time(w.created_at));
    assert_eq!(labels[0].event_id, Some(w.event_id));
    verify(&labels[0]);

    act(&pool, &on(EventType::ReverseTakedown, account(), None)).await;
    let mut timed = on(EventType::Takedown, account(), None);
    timed.duration_in_hours = Some(24);
    let (_, labels) = act(&pool, &timed).await;
    let l = &labels[0].label;
    assert_eq!(
        (l.val.as_str(), &l.cid, &l.exp),
        ("!suspend", &None, &None),
        "a suspension carries no exp"
    );
    verify(&labels[0]);
}

/// An account takedown with `durationInHours` 0 is the
/// stock UI's Permanent: `!takedown`, never `!suspend`; a label event's 0
/// sets no `exp`.
#[crate::testing::cairn_test]
async fn a_zero_duration_is_permanent(pool: PgPool) {
    let mut zero = on(EventType::Takedown, account(), None);
    zero.duration_in_hours = Some(0);
    let (_, labels) = act(&pool, &zero).await;
    assert_eq!(labels.len(), 1);
    let l = &labels[0].label;
    assert_eq!(
        (l.uri.as_str(), l.val.as_str(), &l.exp),
        (DID, "!takedown", &None)
    );
    let mut label = on(EventType::Label, post(), Some("bafyreicid1"));
    label.create_label_vals = vec!["spam".into()];
    label.duration_in_hours = Some(0);
    let (_, labels) = act(&pool, &label).await;
    assert_eq!(labels[0].label.exp, None, "a 0-hour label never expires");
}

#[crate::testing::cairn_test]
async fn record_takedown_label_carries_the_strong_ref_cid(pool: PgPool) {
    let mut ev = on(EventType::Takedown, post(), Some("bafyreicid1"));
    ev.duration_in_hours = Some(5); // a record takedown is !takedown either way
    let (_, labels) = act(&pool, &ev).await;
    let l = &labels[0].label;
    assert_eq!(l.uri, post().uri().unwrap());
    assert_eq!(l.val, "!takedown");
    assert_eq!(l.cid.as_deref(), Some("bafyreicid1"));
    assert_eq!(l.exp, None);
    verify(&labels[0]);
}

#[crate::testing::cairn_test]
async fn a_label_event_duration_sets_exp(pool: PgPool) {
    let mut ev = on(EventType::Label, post(), Some("bafyreicid1"));
    ev.create_label_vals = vec!["spam".into(), "rude".into()];
    ev.duration_in_hours = Some(6);
    let (w, labels) = act(&pool, &ev).await;
    assert_eq!(labels.len(), 2);
    for l in &labels {
        assert_eq!(
            l.label.exp.as_deref(),
            Some(label_time(w.created_at + TimeDelta::hours(6)).as_str())
        );
        assert_eq!(l.label.cid.as_deref(), Some("bafyreicid1"));
        verify(l);
    }
    // Without a duration, no exp.
    let mut ev = on(EventType::Label, account(), None);
    ev.create_label_vals = vec!["spam".into()];
    let (_, labels) = act(&pool, &ev).await;
    assert_eq!((&labels[0].label.exp, &labels[0].label.cid), (&None, &None));
}

/// A label stored with a year past 9999 is in force, is read, and can be
/// negated.
#[crate::testing::cairn_test]
async fn a_stored_five_digit_expiry_does_not_stop_the_reads(pool: PgPool) {
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    let src_key = key();
    let now = tx.db_now().await.unwrap();
    let label = Label {
        ver: 1,
        src: SRC.into(),
        uri: DID.into(),
        cid: None,
        val: "spam".into(),
        neg: false,
        cts: label_time(now),
        exp: Some("+013434-01-01T00:00:00.000Z".into()),
        sig: None,
    };
    let labeler = Labeler {
        src: SRC,
        key: &src_key,
        ring: None,
    };
    super::store::insert(&mut tx, labeler, label, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(active(&pool, DID).await, [(None, "spam".to_owned())]);
    let mut c = pool.acquire().await.unwrap();
    let current = current_labels(&mut c, SRC, DID).await.unwrap();
    assert!(current.len() == 1 && current[0].active);
    let mut ev = on(EventType::Label, account(), None);
    ev.negate_label_vals = vec!["spam".into()];
    act(&pool, &ev).await;
    assert!(active(&pool, DID).await.is_empty());
}

#[crate::testing::cairn_test]
async fn a_reversal_negates_the_original_cid_after_a_cid_change(pool: PgPool) {
    let uri = post().uri().unwrap();
    act(&pool, &on(EventType::Takedown, post(), Some("bafyold"))).await;
    // The post was edited; the reversal names the current CID.
    let (w, labels) = act(
        &pool,
        &on(EventType::ReverseTakedown, post(), Some("bafynew")),
    )
    .await;
    assert_eq!(labels.len(), 1);
    let n = &labels[0].label;
    assert!(n.neg);
    assert_eq!(n.cid.as_deref(), Some("bafyold"), "negated at its own CID");
    assert_eq!(n.cts, label_time(w.created_at));
    verify(&labels[0]);
    assert!(active(&pool, &uri).await.is_empty());
}

#[crate::testing::cairn_test]
async fn a_reversal_negates_every_active_row_and_only_those(pool: PgPool) {
    // Two !takedown rows on the DID-level subject at different times, a
    // !suspend, and an unrelated value.
    sqlx::query(
        "INSERT INTO label (src, seq, uri, cid, val, neg, cts, exp, sig) VALUES
         ($1, 1, $2, '', '!suspend', false, '2026-01-01T00:00:00.000Z', NULL, '\\x00'),
         ($1, 2, $2, '', 'spam', false, '2026-01-01T00:00:00.000Z', NULL, '\\x00'),
         ($1, 3, $2, '', 'old', false, '2026-01-01T00:00:00.000Z', '2026-01-02T00:00:00.000Z', '\\x00')",
    )
    .bind(SRC)
    .bind(DID)
    .execute(&pool)
    .await
    .unwrap();
    act(&pool, &on(EventType::Takedown, account(), None)).await;
    let (_, labels) = act(&pool, &on(EventType::ReverseTakedown, account(), None)).await;
    let mut vals: Vec<&str> = labels.iter().map(|l| l.label.val.as_str()).collect();
    vals.sort_unstable();
    assert_eq!(vals, ["!suspend", "!takedown"]);
    assert!(labels.iter().all(|l| l.label.neg));
    assert_eq!(active(&pool, DID).await, [(None, "spam".to_owned())]);
}

#[crate::testing::cairn_test]
async fn label_event_negations(pool: PgPool) {
    let uri = post().uri().unwrap();
    let mut create = on(EventType::Label, post(), Some("bafyv1"));
    create.create_label_vals = vec!["spam".into()];
    act(&pool, &create).await;
    // A negation after an edit negates the row at its own CID.
    let mut neg = on(EventType::Label, post(), Some("bafyv2"));
    neg.negate_label_vals = vec!["spam".into()];
    let (_, labels) = act(&pool, &neg).await;
    assert_eq!(labels.len(), 1);
    assert_eq!(labels[0].label.cid.as_deref(), Some("bafyv1"));
    assert!(active(&pool, &uri).await.is_empty());
    // Nothing active: one negation at the event's CID.
    let mut neg2 = on(EventType::Label, post(), Some("bafyv2"));
    neg2.negate_label_vals = vec!["porn".into()];
    let (_, labels) = act(&pool, &neg2).await;
    assert_eq!(labels.len(), 1);
    assert!(labels[0].label.neg);
    assert_eq!(labels[0].label.cid.as_deref(), Some("bafyv2"));
}

/// Each labeler's `seq` is its own gap-free sequence from 1,
/// and a rolled-back insert leaves no gap.
#[crate::testing::cairn_test]
async fn each_labeler_has_its_own_gap_free_seq(pool: PgPool) {
    let write = |subject: Subject, commit: bool| {
        let pool = pool.clone();
        async move {
            let mut ev = on(EventType::Label, subject, Some("bafyv1"));
            ev.create_label_vals = vec!["spam".into()];
            let mut tx = OrderedTx::begin(&pool).await.unwrap();
            if let Some(uri) = ev.subject.uri() {
                tx.lock_uri(&uri).await.unwrap();
            }
            let w = write_event(&mut tx, &ev).await.unwrap();
            emit_for_event(&mut tx, &labelers(), &ev, &w).await.unwrap();
            if commit {
                tx.commit().await.unwrap();
            }
        }
    };
    for (subject, commit) in [
        (account(), true),
        (kryphocron_post(), true),
        (post(), false), // rolled back
        (post(), true),
        (kryphocron_post(), true),
        (kryphocron_post(), true),
    ] {
        write(subject, commit).await;
    }
    let rows: Vec<(String, i64)> = sqlx::query_as("SELECT src, seq FROM label ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    let of = |s: &str| -> Vec<i64> {
        rows.iter()
            .filter(|(src, _)| src == s)
            .map(|(_, q)| *q)
            .collect()
    };
    assert_eq!(of(SRC), [1, 2]);
    assert_eq!(of(PRIV), [1, 2, 3]);
}

/// Routing: a `tools.kryphocron.*` record's labels are signed and
/// sequenced by the kryphocron twin; an `app.bsky.*` record's and every
/// account's (even over kryphocron posts) by the public one. The same value on
/// both kinds goes to each subject's labeler.
#[crate::testing::cairn_test]
async fn labels_route_to_the_subjects_labeler(pool: PgPool) {
    let (_, l) = act(
        &pool,
        &on(EventType::Takedown, kryphocron_post(), Some("bafypriv")),
    )
    .await;
    assert_eq!((l[0].label.src.as_str(), l[0].seq), (PRIV, 1));
    verify_label(&private_key().public_multibase(), &l[0].label).expect("the private key");
    assert!(verify_label(&key().public_multibase(), &l[0].label).is_err());

    let (_, l) = act(&pool, &on(EventType::Takedown, account(), None)).await;
    assert_eq!((l[0].label.src.as_str(), l[0].seq), (SRC, 1));
    verify(&l[0]);

    for (subject, want) in [(kryphocron_post(), PRIV), (post(), SRC)] {
        let mut ev = on(EventType::Label, subject, Some("bafyv1"));
        ev.create_label_vals = vec!["!hide".into()];
        let (_, l) = act(&pool, &ev).await;
        assert_eq!(l[0].label.src, want);
    }

    // A reversal finds and negates the kryphocron rows on the kryphocron twin.
    let (_, l) = act(
        &pool,
        &on(
            EventType::ReverseTakedown,
            kryphocron_post(),
            Some("bafynew"),
        ),
    )
    .await;
    assert_eq!(l.len(), 1);
    assert!(l[0].label.neg);
    assert_eq!(
        (l[0].label.src.as_str(), l[0].label.cid.as_deref()),
        (PRIV, Some("bafypriv"))
    );
    // So does the release path's entry point, routed by the URI.
    let uri = kryphocron_post().uri().unwrap();
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_uri(&uri).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    let n = negate_active(
        &mut tx,
        &labelers(),
        crate::model::labeler::PRIMARY,
        &uri,
        &["!hide"],
        Utc::now(),
        None,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(n.len(), 1);
    assert_eq!(n[0].label.src, PRIV);
    let mut c = pool.acquire().await.unwrap();
    assert!(
        active_rows(&mut c, PRIV, &uri, &[], None)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        active_rows(&mut c, SRC, DID, &[], None).await.unwrap(),
        [(None, "!takedown".to_owned())]
    );
}

#[crate::testing::cairn_test]
async fn other_event_types_write_no_labels(pool: PgPool) {
    for kind in [
        EventType::Comment,
        EventType::Acknowledge,
        EventType::Escalate,
    ] {
        let (_, labels) = act(&pool, &on(kind, post(), Some("bafyv1"))).await;
        assert!(labels.is_empty());
    }
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM label")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

#[crate::testing::cairn_test]
async fn labels_need_the_chain_tip(pool: PgPool) {
    let labelers = labelers();
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    let fake = Written {
        event_id: 1,
        created_at: Utc::now(),
        status: crate::model::events::fold(
            None,
            &on(EventType::Takedown, account(), None),
            Utc::now(),
        ),
        notified: false,
    };
    let err = emit_for_event(
        &mut tx,
        &labelers,
        &on(EventType::Takedown, account(), None),
        &fake,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, LabelError::Tx(_)), "{err:?}");
    let err = negate_active(
        &mut tx,
        &labelers,
        crate::model::labeler::PRIMARY,
        DID,
        &["!takedown"],
        Utc::now(),
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, LabelError::Tx(_)), "{err:?}");
}

/// The only `INSERT INTO label` in the sources is the store's.
#[test]
fn no_label_insert_outside_the_store() {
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
    let mut files = Vec::new();
    walk(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    let mut found = Vec::new();
    for f in &files {
        let text = std::fs::read_to_string(f).unwrap().to_ascii_lowercase();
        let mut from = 0;
        while let Some(i) = text[from..].find("insert into label") {
            let at = from + i + "insert into label".len();
            let next = text[at..].chars().next();
            if !next.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
                found.push(f.clone());
            }
            from = at;
        }
    }
    found.sort();
    found.dedup();
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let names: Vec<String> = found
        .iter()
        .map(|p| p.strip_prefix(&src).unwrap().to_string_lossy().into_owned())
        .collect();
    // The store, this test's own fixture insert, the schema test of the
    // two-labeler migration (raw rows, no store), the labeler delete's test
    // (a raw signed row with its key, to see it purged), and the test
    // harness's raw label fixture (test builds only), and the import's tests,
    // whose rows go into an Ozone-shaped source database's own `label`
    // table, never cairn's.
    assert_eq!(
        names,
        [
            "db/tests.rs",
            "import/tests.rs",
            "model/labeler/lifecycle_tests.rs",
            "model/labels/store.rs",
            "model/labels/store_tests.rs",
            "testing/fixtures.rs"
        ],
        "{found:?}"
    );
}

// ---------------------------------------------------------------------------
// queryLabels
// ---------------------------------------------------------------------------

async fn q(pool: &PgPool, query: &str) -> Result<QueryLabelsPage, crate::error::XrpcError> {
    q_on(pool, SRC, query).await
}

async fn q_on(
    pool: &PgPool,
    src: &str,
    query: &str,
) -> Result<QueryLabelsPage, crate::error::XrpcError> {
    let mut c = pool.acquire().await.unwrap();
    query_labels(&mut c, src, &QueryLabels::from_query(query)?).await
}

/// Each origin's `queryLabels` serves its own labeler's rows only,
/// whatever `sources` or `uriPatterns` ask; the cursor is that labeler's
/// `seq`.
#[crate::testing::cairn_test]
async fn query_labels_never_crosses_labelers(pool: PgPool) {
    // Interleaved: public, kryphocron, public, kryphocron, public.
    let label = |s: Subject| {
        let mut ev = on(EventType::Label, s, Some("bafyv1"));
        ev.create_label_vals = vec!["spam".into()];
        ev
    };
    let a = Subject::record(&format!("at://{DID}/app.bsky.feed.post/a")).unwrap();
    let b = Subject::record(&format!("at://{DID}/app.bsky.feed.post/b")).unwrap();
    let p = Subject::record(&format!("at://{DID}/tools.kryphocron.feed.postPrivate/p")).unwrap();
    let p2 = Subject::record(&format!("at://{DID}/tools.kryphocron.feed.postPrivate/p2")).unwrap();
    for s in [a, p.clone(), b, p2] {
        act(&pool, &label(s)).await;
    }
    act(&pool, &label(account())).await;

    let srcs = |page: &QueryLabelsPage| -> Vec<(String, i64)> {
        page.labels
            .iter()
            .map(|l| (l.label.src.clone(), l.seq))
            .collect()
    };
    let all = q(&pool, "uriPatterns=*").await.unwrap();
    assert_eq!(
        srcs(&all),
        [(SRC.into(), 1), (SRC.into(), 2), (SRC.into(), 3)],
        "the public labeler's rows only, in seq order"
    );
    let kryphocron = q_on(&pool, PRIV, "uriPatterns=*").await.unwrap();
    assert_eq!(srcs(&kryphocron), [(PRIV.into(), 1), (PRIV.into(), 2)]);

    // The public origin, asked for the kryphocron twin's rows.
    for query in [
        format!("uriPatterns=*&sources={PRIV}"),
        format!("uriPatterns={}", urlenc(&p.uri().unwrap())),
        format!(
            "uriPatterns={}",
            urlenc(&format!("at://{DID}/tools.kryphocron.*"))
        ),
    ] {
        let page = q(&pool, &query).await.unwrap();
        assert!(page.labels.is_empty(), "{query}");
    }
    // And the kryphocron origin, asked for public rows.
    for query in [
        format!("uriPatterns=*&sources={SRC}"),
        format!("uriPatterns={DID}"),
    ] {
        let page = q_on(&pool, PRIV, &query).await.unwrap();
        assert!(page.labels.is_empty(), "{query}");
    }
    // sources naming its own labeler is allowed (it narrows nothing), and
    // naming both returns this origin's rows only.
    let page = q(&pool, &format!("uriPatterns=*&sources={SRC}"))
        .await
        .unwrap();
    assert_eq!(page.labels.len(), 3);
    let page = q(
        &pool,
        &format!("uriPatterns=*&sources={PRIV}&sources={SRC}"),
    )
    .await
    .unwrap();
    assert_eq!(srcs(&page), srcs(&all));

    // The cursor is the seq.
    let p1 = q(&pool, "uriPatterns=*&limit=2").await.unwrap();
    assert_eq!(p1.cursor.as_deref(), Some("2"));
    let p2 = q(&pool, "uriPatterns=*&limit=2&cursor=2").await.unwrap();
    assert_eq!(srcs(&p2), [(SRC.into(), 3)]);
    assert_eq!(p2.cursor, None);
    let json = query_labels_json(&p2);
    assert!(
        !json.to_string().contains("\"seq\""),
        "no row id or seq in a label"
    );
}

#[crate::testing::cairn_test]
async fn query_labels_returns_the_latest_row_per_key(pool: PgPool) {
    let uri = post().uri().unwrap();
    let mut l = on(EventType::Label, post(), Some("bafyv1"));
    l.create_label_vals = vec!["spam".into()];
    act(&pool, &l).await;
    act(&pool, &on(EventType::Takedown, post(), Some("bafyv1"))).await;
    let mut n = on(EventType::Label, post(), Some("bafyv1"));
    n.negate_label_vals = vec!["spam".into()];
    act(&pool, &n).await;

    let page = q(&pool, &format!("uriPatterns={}", urlenc(&uri)))
        .await
        .unwrap();
    let got: Vec<(&str, bool)> = page
        .labels
        .iter()
        .map(|l| (l.label.val.as_str(), l.label.neg))
        .collect();
    // id order: !takedown (2nd row), then spam's negation (3rd); the first
    // spam row is superseded.
    assert_eq!(got, [("!takedown", false), ("spam", true)]);
    assert_eq!(page.cursor, None);
    let json = query_labels_json(&page);
    assert_eq!(json["labels"][1]["neg"], true);
    assert!(json["labels"][0]["sig"]["$bytes"].is_string());
    assert!(json["labels"][0].get("neg").is_none());
}

fn urlenc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[crate::testing::cairn_test]
async fn query_labels_patterns(pool: PgPool) {
    let a = Subject::record(&format!("at://{DID}/app.bsky.feed.post/a")).unwrap();
    let b = Subject::record(&format!("at://{DID}/app.bsky.feed.post/b")).unwrap();
    let other =
        Subject::record("at://did:plc:otherzaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/a").unwrap();
    for s in [a.clone(), b, other] {
        let mut ev = on(EventType::Label, s, Some("bafyv1"));
        ev.create_label_vals = vec!["spam".into()];
        act(&pool, &ev).await;
    }
    let mut ev = on(EventType::Label, account(), None);
    ev.create_label_vals = vec!["spam".into()];
    act(&pool, &ev).await;

    let count = |p: &QueryLabelsPage| p.labels.len();
    // Exact.
    let page = q(&pool, &format!("uriPatterns={}", urlenc(&a.uri().unwrap())))
        .await
        .unwrap();
    assert_eq!(count(&page), 1);
    // Trailing wildcard: the author's records and DID, not the other's.
    let page = q(
        &pool,
        &format!("uriPatterns={}", urlenc(&format!("at://{DID}/*"))),
    )
    .await
    .unwrap();
    assert_eq!(count(&page), 2);
    let page = q(
        &pool,
        &format!("uriPatterns={}", urlenc(&format!("{DID}*"))),
    )
    .await
    .unwrap();
    assert_eq!(count(&page), 1, "the DID itself");
    // Two patterns.
    let page = q(
        &pool,
        &format!(
            "uriPatterns={}&uriPatterns={}",
            urlenc(&format!("at://{DID}/*")),
            urlenc(DID)
        ),
    )
    .await
    .unwrap();
    assert_eq!(count(&page), 3);
    // `_` and `%` are literal, not LIKE wildcards.
    let page = q(
        &pool,
        &format!(
            "uriPatterns={}",
            urlenc("at://did:plc:authzaaaaaaaaaaaaaaaaaaa_r/*")
        ),
    )
    .await
    .unwrap();
    assert_eq!(count(&page), 0);
    let page = q(&pool, &format!("uriPatterns={}", urlenc("at://%")))
        .await
        .unwrap();
    assert_eq!(count(&page), 0);
    // Sources.
    let page = q(&pool, "uriPatterns=*&sources=did:web:else.example")
        .await
        .unwrap();
    assert_eq!(count(&page), 0);
    let page = q(&pool, &format!("uriPatterns=*&sources={SRC}"))
        .await
        .unwrap();
    assert_eq!(count(&page), 4);
    // Paging.
    let p1 = q(&pool, "uriPatterns=*&limit=3").await.unwrap();
    assert_eq!(count(&p1), 3);
    let c = p1.cursor.clone().unwrap();
    let p2 = q(&pool, &format!("uriPatterns=*&limit=3&cursor={c}"))
        .await
        .unwrap();
    assert_eq!(count(&p2), 1);
    assert_eq!(p2.cursor, None);
    assert!(p2.labels[0].id > p1.labels[2].id);
    // Refusals.
    for bad in [
        "",
        "uriPatterns=at://*/x",
        "uriPatterns=**",
        "uriPatterns=a&limit=0",
        "uriPatterns=a&limit=251",
        "uriPatterns=a&limit=x",
        "uriPatterns=a&cursor=x",
    ] {
        let e = q(&pool, bad).await.unwrap_err();
        assert_eq!(e.body().error, "InvalidRequest", "{bad}");
    }
}

#[crate::testing::cairn_test]
async fn query_labels_over_http(pool: PgPool) {
    let mut ev = on(EventType::Label, account(), None);
    ev.create_label_vals = vec!["spam".into()];
    act(&pool, &ev).await;
    let app = axum::Router::new()
        .route(
            "/xrpc/com.atproto.label.queryLabels",
            axum::routing::get(crate::xrpc::label::query_labels),
        )
        .with_state(crate::xrpc::label::LabelQuery {
            pool: pool.clone(),
            src: SRC.into(),
            auth: None,
        });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let base = format!("http://{addr}/xrpc/com.atproto.label.queryLabels");
    let ok: serde_json::Value = reqwest::get(format!("{base}?uriPatterns={DID}"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ok["labels"][0]["val"], "spam");
    assert_eq!(ok["labels"][0]["src"], SRC);
    let bad = reqwest::get(format!("{base}?uriPatterns=a*b"))
        .await
        .unwrap();
    assert_eq!(bad.status().as_u16(), 400);
}

// ---------------------------------------------------------------------------
// One clock: `exp` is judged on the database clock
// ---------------------------------------------------------------------------

async fn db_clock(pool: &PgPool) -> DateTime<Utc> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn check_exp_on_db_clock(pool: &PgPool) {
    let mut ev = on(EventType::Label, account(), None);
    ev.create_label_vals = vec!["spam".into()];
    ev.duration_in_hours = Some(1);
    let before = db_clock(pool).await;
    let (w, labels) = act(pool, &ev).await;
    let after = db_clock(pool).await;
    assert!(before <= w.created_at && w.created_at <= after);
    assert_eq!(labels[0].label.cts, label_time(w.created_at));
    assert_eq!(
        labels[0].label.exp,
        Some(label_time(w.created_at + TimeDelta::hours(1)))
    );
    let mut c = pool.acquire().await.unwrap();
    assert!(is_active(&mut c, SRC, DID, "spam").await.unwrap());
    // Set exp just past, then two minutes ahead, on the database clock: a
    // skewed host clock would read each the other way.
    for (offset, want) in [(-1_i64, false), (120, true)] {
        let exp = label_time(db_clock(pool).await + TimeDelta::seconds(offset));
        sqlx::query("UPDATE label SET exp = $1")
            .bind(&exp)
            .execute(pool)
            .await
            .unwrap();
        assert_eq!(
            is_active(&mut c, SRC, DID, "spam").await.unwrap(),
            want,
            "exp {exp}"
        );
    }
}

#[crate::testing::cairn_test]
async fn exp_is_judged_on_the_database_clock(pool: PgPool) {
    check_exp_on_db_clock(&pool).await;
}

#[crate::testing::cairn_test]
async fn exp_on_a_skewed_host(pool: PgPool) {
    let url = crate::testing::db_url(&pool).await;
    for offset in skew::SKEWS {
        sqlx::query("TRUNCATE label, moderation_event, moderation_subject_status, inbox_notification, tracked_account CASCADE")
            .execute(&pool)
            .await
            .unwrap();
        skew::run_skewed("model::labels::store_tests::skewed_child", offset, &url);
    }
}

#[tokio::test]
#[ignore = "run by exp_on_a_skewed_host in a child process"]
async fn skewed_child() {
    let Some((url, offset)) = skew::child_env() else {
        return;
    };
    let pool = crate::db::connect(&url).await.unwrap();
    skew::assert_skewed(&pool, offset).await;
    let before = db_clock(&pool).await;
    check_exp_on_db_clock(&pool).await;
    let after = db_clock(&pool).await;
    let cts: String = sqlx::query_scalar("SELECT cts FROM label")
        .fetch_one(&pool)
        .await
        .unwrap();
    let cts: DateTime<Utc> = cts.parse().unwrap();
    // cts has millisecond precision; widen the lower bound by 1 ms.
    skew::assert_db_time(cts, before - TimeDelta::milliseconds(1), after);
    skew::ok();
}
