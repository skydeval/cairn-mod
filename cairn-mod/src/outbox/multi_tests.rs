//! Several moderation labelers on one subject: the primary (labeler 1) and labeler 2, each with a
//! public identity and a kryphocron twin, on the event path's order (the event,
//! its rows, its labels, the pending entries), with the PDS's confirmations
//! written by hand where the pusher would.

use std::collections::BTreeSet;
use std::sync::Arc;

use chrono::{TimeDelta, Utc};
use serde_json::json;
use sqlx::PgPool;
use url::Url;

use crate::auth::key::SigningKey;
use crate::auth::outbound::ServiceSigner;
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clients::prism::PrismClient;
use crate::clients::prism::e6::E6Client;
use crate::clock::ManualClock;
use crate::config::Mode;
use crate::db::OrderedTx;
use crate::model::events::{Event, EventType, write_event};
use crate::model::labels::{Labelers, active_rows, emit_for_event};
use crate::model::subject::Subject;
use crate::outbox::release::{self, Released, Reversal, Reversed, after_reversal};
use crate::outbox::rows::{
    Changed, CoveredSet, Takedown, Target, TargetMatch, write_takedown_rows,
};
use crate::reindex::probe::{self, Probe};
use crate::reindex::worker::Restore;
use crate::stubs::Ctl;
use crate::testing::{LabelFixture, Reply, StubServer};

const P_PUB: &str = "did:web:mod.example";
const P_PRIV: &str = "did:web:labels-kryphocron.mod.example";
const L2_PUB: &str = "did:web:eu.mod.example";
const L2_PRIV: &str = "did:web:eu-kryphocron.mod.example";
const L3_PUB: &str = "did:web:notwin.mod.example";
const AUTHOR: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
const MOD: &str = "did:plc:moderatorzaaaaaaaaaaaaaa";
const PRISM: &str = "did:plc:prismzaaaaaaaaaaaaaaaaaa";
const P: i64 = 1;
const L2: i64 = 2;

fn key(b: u8) -> Arc<SigningKey> {
    Arc::new(SigningKey::from_bytes([b; 32]))
}

/// The primary pair, labeler 2 with a twin, labeler 3 without one.
fn labelers() -> Labelers {
    Labelers::new(P_PUB, key(7), P_PRIV, key(9))
        .with_labeler(L2, (L2_PUB, key(11)), Some((L2_PRIV, key(13))))
        .with_labeler(3, (L3_PUB, key(15)), None)
}

fn post() -> Subject {
    Subject::record(&format!("at://{AUTHOR}/app.bsky.feed.post/3kpost")).unwrap()
}

fn kryphocron_post() -> Subject {
    Subject::record(&format!(
        "at://{AUTHOR}/tools.kryphocron.feed.postPrivate/3kpriv"
    ))
    .unwrap()
}

fn account() -> Subject {
    Subject::account(AUTHOR).unwrap()
}

fn matched() -> TargetMatch {
    TargetMatch::Matched(Target {
        url: "https://pds.example".into(),
        did: "did:web:pds.example".into(),
    })
}

/// Labelers 2 and 3 and every identity's row (as the import and the wizard
/// write them), and the contract step's swap of the status uniqueness
/// which a second moderation labeler's status row needs.
async fn setup(pool: &PgPool) {
    for (id, slug) in [(2_i64, "eu"), (3, "notwin")] {
        sqlx::query(
            "INSERT INTO labeler (id, slug, display_name, kind, state, created_at, created_by)
             VALUES ($1, $2, $2, 'moderation', 'active', clock_timestamp(), 'operator')",
        )
        .bind(id)
        .bind(slug)
        .execute(pool)
        .await
        .unwrap();
    }
    for (labeler, side, did) in [
        (P, "public", P_PUB),
        (P, "kryphocron", P_PRIV),
        (L2, "public", L2_PUB),
        (L2, "kryphocron", L2_PRIV),
        (3, "public", L3_PUB),
    ] {
        let host = did.trim_start_matches("did:web:");
        sqlx::query(
            "INSERT INTO labeler_identity (uuid, labeler_id, side, did, origin, host, doc_mode,
                                           created_at)
             VALUES (gen_random_uuid(), $1, $2, $3, 'https://' || $4, $4, 'cairn_web',
                     clock_timestamp())",
        )
        .bind(labeler)
        .bind(side)
        .bind(did)
        .bind(host)
        .execute(pool)
        .await
        .unwrap();
    }
    // The contracted status key, as production has it after the contract
    // step.
    crate::testing::labelers::contract_uniqueness(pool).await;
}

/// Mark identities confirmed at prism.
async fn confirm(pool: &PgPool, dids: &[&str]) {
    sqlx::query(
        "UPDATE labeler_identity SET prism_confirmed_at = clock_timestamp() WHERE did = ANY($1)",
    )
    .bind(dids)
    .execute(pool)
    .await
    .unwrap();
}

async fn identity(pool: &PgPool, did: &str) -> i64 {
    sqlx::query_scalar("SELECT id FROM labeler_identity WHERE did = $1")
        .bind(did)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A takedown by `labeler` on emitEvent's order. Returns the rows whose
/// desired state changed (a push for each).
async fn takedown(
    pool: &PgPool,
    labeler: i64,
    subject: &Subject,
    target: &TargetMatch,
    duration: Option<i32>,
    covered: &CoveredSet,
) -> Vec<Changed> {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    if let Some(u) = subject.uri() {
        tx.lock_uri(&u).await.unwrap();
    }
    let mut ev = Event::new(EventType::Takedown, subject.clone(), MOD);
    ev.labeler_id = labeler;
    ev.duration_in_hours = duration;
    if subject.is_record() {
        ev.subject_cid = Some("bafyreicid".into());
    }
    let w = write_event(&mut tx, &ev).await.unwrap();
    let suspend = ev.timed_hours().is_some() && !subject.is_record();
    let uri = subject.uri();
    let rows = write_takedown_rows(
        &mut tx,
        target,
        &[],
        &Takedown {
            labeler_id: labeler,
            subject: &crate::model::subject::Enforceable::from_enforcement_row(
                subject.did(),
                uri.as_deref(),
            ),
            record_cid: ev.subject_cid.as_deref(),
            event_id: w.event_id,
            suspend,
            covered,
        },
    )
    .await
    .unwrap();
    let labels = emit_for_event(&mut tx, &labelers(), &ev, &w).await.unwrap();
    let e = subject.enforceable().unwrap();
    release::delete_for_takedown(&mut tx, labeler, &e, &labels[0].label.src, !suspend)
        .await
        .unwrap();
    if !suspend {
        crate::reindex::delete_for_takedown(&mut tx, &e)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    rows.changed
}

/// A reversal by `labeler` on emitEvent's order.
async fn reverse(pool: &PgPool, labeler: i64, subject: &Subject) -> Reversed {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    if let Some(u) = subject.uri() {
        tx.lock_uri(&u).await.unwrap();
    }
    let mut ev = Event::new(EventType::ReverseTakedown, subject.clone(), MOD);
    ev.labeler_id = labeler;
    release::set_reversal_cids(tx.conn(), &mut ev)
        .await
        .unwrap();
    let w = write_event(&mut tx, &ev).await.unwrap();
    let r = after_reversal(
        &mut tx,
        &labelers(),
        &ev,
        &subject.enforceable().unwrap(),
        &w,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    r
}

/// The PDS confirms every row at its desired state (the pusher's work).
async fn pds_confirms(pool: &PgPool) {
    sqlx::query(
        "UPDATE enforcement_outbox SET pushed_generation = generation, pushed_applied = applied,
             pushed_confirmed_at = clock_timestamp()",
    )
    .execute(pool)
    .await
    .unwrap();
}

/// An outbox row of `kind`: (applied, holders, parents, generation, ref).
async fn row(pool: &PgPool, kind: &str) -> (bool, Vec<i64>, Vec<String>, i64, String) {
    sqlx::query_as(
        "SELECT applied, holders, parents, generation, ref FROM enforcement_outbox
         WHERE kind = $1",
    )
    .bind(kind)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Every re-index check: (subject, ask_as).
async fn checks(pool: &PgPool) -> Vec<(String, Vec<i64>)> {
    sqlx::query_as(
        "SELECT coalesce(subject_uri, subject_did), ask_as FROM prism_reindex_check ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Every pending entry: (kind, labeler, confirm_applied).
async fn pending(pool: &PgPool) -> Vec<(String, i64, bool)> {
    sqlx::query_as(
        "SELECT kind, labeler_id, confirm_applied FROM label_negation_pending ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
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

async fn release_pass(pool: &PgPool) -> Vec<(i64, Released)> {
    release::release_pass(pool, &labelers()).await.unwrap()
}

/// The routing function per labeler, refused before any write: a
/// kryphocron post needs the labeler's twin; the primary routes as before.
#[crate::testing::cairn_test]
async fn each_labeler_signs_with_its_own_identity(pool: PgPool) {
    setup(&pool).await;
    takedown(
        &pool,
        L2,
        &kryphocron_post(),
        &TargetMatch::NoTargets,
        None,
        &CoveredSet::default(),
    )
    .await;
    takedown(
        &pool,
        P,
        &kryphocron_post(),
        &TargetMatch::NoTargets,
        None,
        &CoveredSet::default(),
    )
    .await;
    takedown(
        &pool,
        L2,
        &post(),
        &TargetMatch::NoTargets,
        None,
        &CoveredSet::default(),
    )
    .await;
    let pp = kryphocron_post().label_uri();
    assert_eq!(active(&pool, L2_PRIV, &pp).await, ["!takedown"]);
    assert_eq!(active(&pool, P_PRIV, &pp).await, ["!takedown"]);
    assert_eq!(
        active(&pool, L2_PUB, &post().label_uri()).await,
        ["!takedown"]
    );
    assert!(active(&pool, P_PUB, &post().label_uri()).await.is_empty());
    // Each labeler's own status row (its case space).
    let statuses: Vec<(i64, String, bool)> = sqlx::query_as(
        "SELECT labeler_id, record_path, takendown FROM moderation_subject_status
         ORDER BY labeler_id, record_path",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(statuses.len(), 3, "{statuses:?}");
    assert!(statuses.iter().all(|s| s.2));
    // The events record their labeler.
    let events: Vec<i64> =
        sqlx::query_scalar("SELECT labeler_id FROM moderation_event ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(events, [L2, P, L2]);
    // Labeler 3 has no twin: its label store refuses a kryphocron post.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_uri(&kryphocron_post().uri().unwrap())
        .await
        .unwrap();
    let mut ev = Event::new(EventType::Label, kryphocron_post(), MOD);
    ev.labeler_id = 3;
    ev.create_label_vals = vec!["spam".into()];
    let w = write_event(&mut tx, &ev).await.unwrap();
    let err = emit_for_event(&mut tx, &labelers(), &ev, &w)
        .await
        .unwrap_err();
    assert!(
        matches!(err, crate::model::labels::LabelError::Route(_)),
        "{err:?}"
    );
    tx.rollback().await.unwrap();
}

/// A labeler's compat views list only its own labels (its
/// public identity's and its twin's), presented with its public DID.
#[crate::testing::cairn_test]
async fn compat_views_list_only_the_labelers_own_labels(pool: PgPool) {
    let uri = post().label_uri();
    let now = Utc::now();
    LabelFixture::new(P_PUB, &uri, "spam", now)
        .insert(&pool)
        .await;
    LabelFixture::new(L2_PUB, &uri, "rude", now)
        .insert(&pool)
        .await;
    let vals = |v: Vec<serde_json::Value>| -> Vec<(String, String)> {
        v.iter()
            .map(|l| {
                (
                    l["val"].as_str().unwrap().to_owned(),
                    l["src"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    };
    let origin = |labeler_id: i64, did: &str, twin: &str| crate::xrpc::Origin {
        labeler_id,
        did: did.to_owned(),
        url: format!("https://{}", did.trim_start_matches("did:web:")),
        twin: Some(twin.to_owned()),
    };
    let p = origin(P, P_PUB, P_PRIV);
    let l = origin(L2, L2_PUB, L2_PRIV);
    let primary = crate::xrpc::compat::subject_labels(&pool, &p, &uri)
        .await
        .unwrap();
    assert_eq!(vals(primary), [("spam".to_owned(), P_PUB.to_owned())]);
    let l2 = crate::xrpc::compat::subject_labels(&pool, &l, &uri)
        .await
        .unwrap();
    assert_eq!(vals(l2), [("rude".to_owned(), L2_PUB.to_owned())]);
    // A twin's label is its labeler's, under the public DID.
    let pp = kryphocron_post().label_uri();
    LabelFixture::new(L2_PRIV, &pp, "!hide", now)
        .insert(&pool)
        .await;
    let l2 = crate::xrpc::compat::subject_labels(&pool, &l, &pp)
        .await
        .unwrap();
    assert_eq!(vals(l2), [("!hide".to_owned(), L2_PUB.to_owned())]);
    assert!(
        crate::xrpc::compat::subject_labels(&pool, &p, &pp)
            .await
            .unwrap()
            .is_empty()
    );
}

/// Two labelers on one subject at a target: the outbox pushes
/// once and lifts only when both have reversed; the first reversal's
/// negation is written at once (the other's prism-removing takedown keeps
/// prism's copy removed) and opens no check; the last one opens one check
/// asking as both identities.
#[crate::testing::cairn_test]
async fn two_labelers_push_once_and_lift_after_both_reverse(pool: PgPool) {
    setup(&pool).await;
    confirm(&pool, &[P_PUB, L2_PUB]).await;
    let none = CoveredSet::default();
    assert_eq!(
        takedown(&pool, P, &post(), &matched(), None, &none)
            .await
            .len(),
        1
    );
    let (applied, holders, _, generation, reference) = row(&pool, "record").await;
    assert!(applied);
    assert_eq!(holders, [P]);
    assert!(
        takedown(&pool, L2, &post(), &matched(), None, &none)
            .await
            .is_empty(),
        "no second push"
    );
    let after = row(&pool, "record").await;
    assert_eq!(after.1, [P, L2]);
    assert_eq!(
        (after.3, after.4.as_str()),
        (generation, reference.as_str()),
        "ref kept"
    );
    pds_confirms(&pool).await;

    let r1 = reverse(&pool, P, &post()).await;
    assert!(r1.changed.is_empty(), "the row stays held: no lift");
    assert!(
        matches!(&r1.labels, Reversal::Negated(l) if l.len() == 1),
        "{r1:?}"
    );
    let held = row(&pool, "record").await;
    assert!(held.0);
    assert_eq!((held.1.as_slice(), held.3), (&[L2][..], generation));
    let uri = post().label_uri();
    assert!(active(&pool, P_PUB, &uri).await.is_empty());
    assert_eq!(active(&pool, L2_PUB, &uri).await, ["!takedown"]);
    assert!(
        checks(&pool).await.is_empty(),
        "L2's takedown keeps the overlap open"
    );

    let r2 = reverse(&pool, L2, &post()).await;
    assert_eq!(r2.changed.len(), 1, "the lift");
    assert_eq!(r2.labels, Reversal::Deferred(1));
    let lifted = row(&pool, "record").await;
    assert!(!lifted.0);
    assert!(lifted.1.is_empty());
    assert!(release_pass(&pool).await.is_empty(), "waits for the PDS");
    pds_confirms(&pool).await;
    let done = release_pass(&pool).await;
    assert!(
        matches!(done.as_slice(), [(_, Released::Negated { .. })]),
        "{done:?}"
    );
    assert!(active(&pool, L2_PUB, &uri).await.is_empty());
    let mut want = vec![identity(&pool, P_PUB).await, identity(&pool, L2_PUB).await];
    want.sort_unstable();
    assert_eq!(
        checks(&pool).await,
        [(uri, want)],
        "one check, asking as both"
    );
}

/// A pending negation and another labeler's takedown: the primary
/// reverses (its negation pending), then labeler 2 takes the subject down
/// before the PDS confirms. With labeler 2 confirmed at prism the
/// primary's entry waits for the PDS to confirm labeler 2's push, then
/// releases and opens no check.
#[crate::testing::cairn_test]
async fn a_pending_negation_waits_for_the_other_labelers_push(pool: PgPool) {
    setup(&pool).await;
    confirm(&pool, &[P_PUB, L2_PUB]).await;
    let none = CoveredSet::default();
    takedown(&pool, P, &post(), &matched(), None, &none).await;
    pds_confirms(&pool).await;
    assert_eq!(
        reverse(&pool, P, &post()).await.labels,
        Reversal::Deferred(1)
    );
    assert_eq!(
        takedown(&pool, L2, &post(), &matched(), None, &none)
            .await
            .len(),
        1
    );
    assert_eq!(pending(&pool).await, [("own".to_owned(), P, true)]);
    assert!(
        release_pass(&pool).await.is_empty(),
        "labeler 2's push is not confirmed"
    );
    pds_confirms(&pool).await;
    let done = release_pass(&pool).await;
    assert!(
        matches!(done.as_slice(), [(_, Released::Negated { .. })]),
        "{done:?}"
    );
    assert!(active(&pool, P_PUB, &post().label_uri()).await.is_empty());
    assert!(
        checks(&pool).await.is_empty(),
        "labeler 2 keeps the overlap open"
    );
}

/// The same with labeler 2 not confirmed at prism: the primary's entry
/// turns into `other_holder` and waits until the row is lifted and
/// confirmed; then a check opens.
#[crate::testing::cairn_test]
async fn a_pending_negation_behind_an_unconfirmed_labeler_waits_as_other_holder(pool: PgPool) {
    setup(&pool).await;
    confirm(&pool, &[P_PUB]).await;
    let none = CoveredSet::default();
    takedown(&pool, P, &post(), &matched(), None, &none).await;
    pds_confirms(&pool).await;
    reverse(&pool, P, &post()).await;
    takedown(&pool, L2, &post(), &matched(), None, &none).await;
    assert_eq!(
        pending(&pool).await,
        [("other_holder".to_owned(), P, false)]
    );
    pds_confirms(&pool).await;
    assert!(
        release_pass(&pool).await.is_empty(),
        "the row is applied again"
    );
    assert_eq!(
        reverse(&pool, L2, &post()).await.labels,
        Reversal::Deferred(1)
    );
    pds_confirms(&pool).await;
    assert_eq!(release_pass(&pool).await.len(), 2);
    assert!(pending(&pool).await.is_empty());
    assert_eq!(checks(&pool).await.len(), 1);
}

/// With prism: a label-only takedown by labeler 2 of a
/// `postPrivate`, then a takedown and reversal by the primary: the
/// primary's negation opens no check and writes no note; when labeler 2
/// reverses too, one check opens asking as both twins.
#[crate::testing::cairn_test]
async fn label_only_takedowns_overlap_and_the_last_negation_opens_the_check(pool: PgPool) {
    setup(&pool).await;
    confirm(&pool, &[P_PRIV, L2_PRIV]).await;
    let none = CoveredSet::default();
    let pp = kryphocron_post();
    takedown(&pool, L2, &pp, &TargetMatch::NoTargets, None, &none).await;
    takedown(&pool, P, &pp, &TargetMatch::NoTargets, None, &none).await;
    let r = reverse(&pool, P, &pp).await;
    assert!(matches!(&r.labels, Reversal::Negated(l) if l.len() == 1));
    assert!(checks(&pool).await.is_empty());
    let notes: i64 = sqlx::query_scalar("SELECT count(*) FROM prism_reindex_note")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(notes, 0);
    reverse(&pool, L2, &pp).await;
    let mut want = vec![
        identity(&pool, P_PRIV).await,
        identity(&pool, L2_PRIV).await,
    ];
    want.sort_unstable();
    assert_eq!(checks(&pool).await, [(pp.label_uri(), want)]);
}

/// A negation from an identity not confirmed at prism opens a check as any
/// negation would, even while another's takedown stands.
#[crate::testing::cairn_test]
async fn an_unconfirmed_identitys_negation_opens_a_check(pool: PgPool) {
    setup(&pool).await;
    confirm(&pool, &[L2_PRIV]).await;
    let none = CoveredSet::default();
    let pp = kryphocron_post();
    takedown(&pool, L2, &pp, &TargetMatch::NoTargets, None, &none).await;
    takedown(&pool, P, &pp, &TargetMatch::NoTargets, None, &none).await;
    reverse(&pool, P, &pp).await;
    assert_eq!(checks(&pool).await.len(), 1);
}

/// Blobs: both labelers take down a post with an image at a
/// target; the primary reverses: the blob row keeps labeler 2's pair and
/// stays applied, and no blob lift is pushed.
#[crate::testing::cairn_test]
async fn a_blob_row_keeps_the_other_labelers_pair(pool: PgPool) {
    setup(&pool).await;
    confirm(&pool, &[P_PUB, L2_PUB]).await;
    let covered = CoveredSet {
        versions: 1,
        cids: BTreeSet::from(["bafkreiblob".to_owned()]),
    };
    let first = takedown(&pool, P, &post(), &matched(), None, &covered).await;
    assert_eq!(first.len(), 2, "record and blob rows");
    assert!(
        takedown(&pool, L2, &post(), &matched(), None, &covered)
            .await
            .is_empty()
    );
    let uri = post().uri().unwrap();
    let blob = row(&pool, "blob").await;
    assert_eq!(blob.2, [format!("1 {uri}"), format!("2 {uri}")]);
    pds_confirms(&pool).await;
    let r = reverse(&pool, P, &post()).await;
    assert!(r.changed.is_empty(), "no lift, of the record or the blob");
    let after = row(&pool, "blob").await;
    assert!(after.0);
    assert_eq!(after.2, [format!("2 {uri}")]);
    assert_eq!(after.3, blob.3, "no push");
    // Labeler 2's reversal lifts both.
    let r = reverse(&pool, L2, &post()).await;
    assert_eq!(r.changed.len(), 2);
    assert!(!row(&pool, "blob").await.0);
}

/// Suspension behind: the primary's permanent account takedown
/// and labeler 2's timed suspension hold one account row; the primary
/// reverses: its `!takedown` negation waits as `other_holder` until labeler
/// 2's suspension ends (the timed reverser, in labeler 2's case space) and
/// the PDS lift is confirmed; only then is a check opened.
#[crate::testing::cairn_test]
async fn a_suspension_behind_holds_the_negation_as_other_holder(pool: PgPool) {
    setup(&pool).await;
    confirm(&pool, &[P_PUB, L2_PUB]).await;
    let none = CoveredSet::default();
    takedown(&pool, P, &account(), &matched(), None, &none).await;
    assert!(
        takedown(&pool, L2, &account(), &matched(), Some(24), &none)
            .await
            .is_empty()
    );
    assert_eq!(active(&pool, L2_PUB, AUTHOR).await, ["!suspend"]);
    pds_confirms(&pool).await;
    let r = reverse(&pool, P, &account()).await;
    assert_eq!(r.labels, Reversal::Deferred(1));
    assert_eq!(
        pending(&pool).await,
        [("other_holder".to_owned(), P, false)]
    );
    assert!(release_pass(&pool).await.is_empty());
    assert_eq!(
        active(&pool, P_PUB, AUTHOR).await,
        ["!takedown"],
        "still in force"
    );
    // Labeler 2's suspension ends: the timed reverser reverses it as labeler
    // 2, which lifts the row.
    sqlx::query(
        "UPDATE moderation_subject_status
         SET suspend_until = clock_timestamp() - interval '1 minute' WHERE labeler_id = 2",
    )
    .execute(&pool)
    .await
    .unwrap();
    let reverser = crate::workers::reverser::Reverser {
        pool: pool.clone(),
        labelers: labelers(),
        service_did: P_PUB.to_owned(),
        pusher: None,
    };
    assert_eq!(reverser.pass().await.unwrap().reversed, 1);
    let by: Vec<(i64, String)> =
        sqlx::query_as("SELECT labeler_id, action FROM moderation_event ORDER BY id DESC LIMIT 1")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(by, [(L2, "modEventReverseTakedown".to_owned())]);
    assert!(!row(&pool, "account").await.0, "lifted");
    assert!(
        release_pass(&pool).await.is_empty(),
        "the lift is not confirmed"
    );
    assert!(checks(&pool).await.is_empty());
    pds_confirms(&pool).await;
    assert_eq!(release_pass(&pool).await.len(), 2);
    assert!(active(&pool, P_PUB, AUTHOR).await.is_empty());
    assert!(active(&pool, L2_PUB, AUTHOR).await.is_empty());
    assert_eq!(
        checks(&pool).await.len(),
        1,
        "the `!takedown` negation's check"
    );
}

/// The E6 stub with the primary listed, and its DID document's host.
struct Prism {
    ctl: Ctl,
    plc: StubServer,
}

async fn prism() -> Prism {
    let mut state = crate::stubs::prism::initial();
    state["publicLabeler"] = json!(P_PUB);
    state["kryphocronLabeler"] = json!(P_PRIV);
    let ctl = Ctl::new(state);
    let (addr, _task) = crate::stubs::spawn(
        crate::stubs::prism::router(ctl.clone()),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await;
    let plc = StubServer::start().await;
    plc.script(
        "GET",
        &format!("/{PRISM}"),
        [Reply::json(
            200,
            &json!({"id": PRISM, "service": [{"id": "#bsky_appview", "type": "BskyAppView",
                                              "serviceEndpoint": format!("http://{addr}")}]}),
        )],
    );
    Prism { ctl, plc }
}

impl Prism {
    /// An E6 client signed as `did` (key seed `seed`), its own bucket.
    fn client(&self, did: &str, seed: u8) -> E6Client {
        let clock = ManualClock::at(Utc::now());
        let http = HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        });
        let resolver = DidResolver::with(
            http.clone(),
            Url::parse(&self.plc.url()).unwrap(),
            Arc::new(clock.clone()),
        );
        let signer = ServiceSigner::new(did, key(seed), Arc::new(clock));
        E6Client::new(Arc::new(PrismClient::kryphocron_labeler(
            http, resolver, signer, PRISM, None,
        )))
    }
}

/// Unconfirmed identity: labeler 2 before prism lists it holds
/// the row; the primary's reversal waits as `other_holder`. The probe
/// refuses labeler 2 until prism lists it; once it succeeds, the waiting
/// negation is released on the next pass, with no action by labeler 2, and
/// opens no check (labeler 2's takedown now keeps prism's copy removed).
#[crate::testing::cairn_test]
async fn an_unconfirmed_identity_holds_the_row_until_its_probe_succeeds(pool: PgPool) {
    setup(&pool).await;
    confirm(&pool, &[P_PUB]).await;
    let none = CoveredSet::default();
    takedown(&pool, P, &post(), &matched(), None, &none).await;
    takedown(&pool, L2, &post(), &matched(), None, &none).await;
    pds_confirms(&pool).await;
    assert_eq!(
        reverse(&pool, P, &post()).await.labels,
        Reversal::Deferred(1)
    );
    assert_eq!(
        pending(&pool).await,
        [("other_holder".to_owned(), P, false)]
    );
    assert!(release_pass(&pool).await.is_empty());

    let p = prism().await;
    let l2 = p.client(L2_PUB, 11);
    assert_eq!(
        probe::probe(&pool, L2_PUB, &l2).await.unwrap(),
        Probe::Refused
    );
    assert!(release_pass(&pool).await.is_empty(), "still not listed");
    p.ctl
        .update(|s| s["labelers"] = json!({ L2_PUB: "public" }));
    assert_eq!(
        probe::probe(&pool, L2_PUB, &l2).await.unwrap(),
        Probe::Confirmed
    );
    let (confirmed, probed): (bool, bool) = sqlx::query_as(
        "SELECT prism_confirmed_at IS NOT NULL, prism_probe_at IS NOT NULL
         FROM labeler_identity WHERE did = $1",
    )
    .bind(L2_PUB)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(confirmed && probed);
    let done = release_pass(&pool).await;
    assert!(
        matches!(done.as_slice(), [(_, Released::Negated { .. })]),
        "{done:?}"
    );
    assert!(active(&pool, P_PUB, &post().label_uri()).await.is_empty());
    assert!(checks(&pool).await.is_empty());
    // Delisted again: the next probe clears the flag.
    p.ctl
        .update(|s| s["labelers"] = json!({ "did:web:other.example": "public" }));
    assert_eq!(
        probe::probe(&pool, L2_PUB, &l2).await.unwrap(),
        Probe::Refused
    );
    let confirmed: bool = sqlx::query_scalar(
        "SELECT prism_confirmed_at IS NOT NULL FROM labeler_identity WHERE did = $1",
    )
    .bind(L2_PUB)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!confirmed);
}

/// A check asks prism as every identity in its `ask_as`, each
/// with its own client, and uses an answer other than `none` from any.
#[crate::testing::cairn_test]
async fn a_check_asks_as_every_identity_of_its_overlap(pool: PgPool) {
    setup(&pool).await;
    let ids = vec![identity(&pool, P_PUB).await, identity(&pool, L2_PUB).await];
    let uri = post().uri().unwrap();
    sqlx::query(
        "INSERT INTO prism_reindex_check
             (subject_did, subject_uri, negation_label_id, negated_at, due_at, ask_as)
         VALUES ($1, $2, 0, clock_timestamp(), clock_timestamp(), $3)",
    )
    .bind(AUTHOR)
    .bind(&uri)
    .bind(&ids)
    .execute(&pool)
    .await
    .unwrap();
    let p = prism().await;
    p.ctl.update(|s| {
        s["labelers"] = json!({ L2_PUB: "public" });
        s["restoreStates"][L2_PUB][&uri] = json!({
            "state": "restoring", "lastAnswer": "takedown",
            "changedAt": Utc::now().to_rfc3339(),
            "nextAttemptAt": (Utc::now() + TimeDelta::hours(1)).to_rfc3339()});
    });
    let restore = Restore::new(p.client(P_PUB, 7), p.client(P_PRIV, 9))
        .with_identity(L2_PUB, p.client(L2_PUB, 11));
    let h = crate::intake::tests::intake(&pool, crate::intake::tests::scoped(Mode::Community));
    let after = std::sync::atomic::AtomicI64::new(0);
    let report = h
        .reindex_pass(&h.index, Some(&restore), &after)
        .await
        .unwrap();
    assert_eq!(report.answered, 1);
    let callers: BTreeSet<String> = p
        .ctl
        .log()
        .iter()
        .filter(|r| {
            r["path"]
                .as_str()
                .is_some_and(|x| x.ends_with("getRestoreStates"))
        })
        .map(|r| {
            r["claims"]["iss"]
                .as_str()
                .unwrap_or_default()
                .split('#')
                .next()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(
        callers,
        BTreeSet::from([P_PUB.to_owned(), L2_PUB.to_owned()])
    );
    let state: Option<String> = sqlx::query_scalar("SELECT prism_state FROM prism_reindex_check")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        state.as_deref(),
        Some("restoring"),
        "labeler 2's answer is used"
    );
}

/// The no-change rule: with the primary alone a takedown and its reversal
/// write exactly what they did before several labelers: the row held by
/// the primary, the pair `1 <uri>` on its blob, one push each way, the
/// negation deferred behind the push, and one check asking as the routed
/// identity.
#[crate::testing::cairn_test]
async fn the_primary_alone_behaves_as_before(pool: PgPool) {
    setup(&pool).await;
    let covered = CoveredSet {
        versions: 1,
        cids: BTreeSet::from(["bafkreiblob".to_owned()]),
    };
    let uri = post().uri().unwrap();
    assert_eq!(
        takedown(&pool, P, &post(), &matched(), None, &covered)
            .await
            .len(),
        2
    );
    assert_eq!(row(&pool, "record").await.1, [P]);
    assert_eq!(row(&pool, "blob").await.2, [format!("1 {uri}")]);
    let r = reverse(&pool, P, &post()).await;
    assert_eq!(r.changed.len(), 2);
    assert_eq!(r.labels, Reversal::Deferred(1));
    assert_eq!(pending(&pool).await, [("own".to_owned(), P, false)]);
    pds_confirms(&pool).await;
    assert_eq!(release_pass(&pool).await.len(), 1);
    assert_eq!(
        checks(&pool).await,
        [(post().label_uri(), vec![identity(&pool, P_PUB).await])]
    );
    let hashed: Vec<i64> = sqlx::query_scalar("SELECT labeler_id FROM moderation_event")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert!(hashed.iter().all(|l| *l == P));
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}
