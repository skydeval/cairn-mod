//! The re-index check against the E6 stub (prism's lexicon) and the
//! intake's fakes for E1, E5 and the author's PDS.

use std::sync::Arc;

use chrono::{TimeDelta, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use url::Url;

use super::worker::Restore;
use super::*;
use crate::auth::key::SigningKey;
use crate::auth::outbound::ServiceSigner;
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clients::pds::RecordAnswer;
use crate::clients::prism::PrismClient;
use crate::clients::prism::e6::E6Client;
use crate::clock::ManualClock;
use crate::config::Mode;
use crate::intake::tests::{AUTHOR, FakeIntake, e5_version, intake, pds_version, scoped, value};
use crate::model::labels::{Label, StoredLabel};
use crate::model::snapshot::chain::IndexAnswer;
use crate::stubs::Ctl;
use crate::testing::log_capture::Capture;
use crate::testing::{
    EventFixture, LabelFixture, OutboxFixture, Reply, StubServer, TEST_KRYPHOCRON_LABELER,
    TEST_PUBLIC_LABELER, TestSubject,
};

const PRISM: &str = "did:plc:prismzaaaaaaaaaaaaaaaaaa";
const E6: &str = "tools.cairn.appview.getRestoreStates";

fn kryphocron_post() -> String {
    format!("at://{AUTHOR}/tools.kryphocron.feed.postPrivate/3kp")
}

fn public_post() -> String {
    format!("at://{AUTHOR}/app.bsky.feed.post/3kq")
}

/// The E6 stub with both labelers, and the two clients that ask it.
struct Prism {
    ctl: Ctl,
    restore: Restore,
    _plc: StubServer,
}

async fn prism() -> Prism {
    let mut state = crate::stubs::prism::initial();
    state["publicLabeler"] = json!(TEST_PUBLIC_LABELER);
    state["kryphocronLabeler"] = json!(TEST_KRYPHOCRON_LABELER);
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
    let clock = ManualClock::at(Utc::now());
    let http = HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    });
    let client = |did: &str, seed: u8, kryphocron: bool| {
        let resolver = DidResolver::with(
            http.clone(),
            Url::parse(&plc.url()).unwrap(),
            Arc::new(clock.clone()),
        );
        let signer = ServiceSigner::new(
            did,
            Arc::new(SigningKey::from_bytes([seed; 32])),
            Arc::new(clock.clone()),
        );
        let c = if kryphocron {
            PrismClient::kryphocron_labeler(http.clone(), resolver, signer, PRISM, None)
        } else {
            PrismClient::new(http.clone(), resolver, signer, PRISM, None)
        };
        E6Client::new(Arc::new(c))
    };
    let restore = Restore::new(
        client(TEST_PUBLIC_LABELER, 0x42, false),
        client(TEST_KRYPHOCRON_LABELER, 0x43, true),
    );
    Prism {
        ctl,
        restore,
        _plc: plc,
    }
}

impl Prism {
    /// Script `subject`'s answer for the labeler that owns it.
    fn answer(&self, subject: &str, fields: Value) {
        let caller = if subject.contains("/tools.kryphocron.") {
            TEST_KRYPHOCRON_LABELER
        } else {
            TEST_PUBLIC_LABELER
        };
        self.ctl
            .update(|s| s["restoreStates"][caller][subject] = fields);
    }

    /// The E6 calls so far: (caller DID, subjects asked).
    fn calls(&self) -> Vec<(String, Vec<String>)> {
        self.ctl
            .log()
            .iter()
            .filter(|r| r["path"].as_str().is_some_and(|p| p.ends_with(E6)))
            .map(|r| {
                let iss = r["claims"]["iss"].as_str().unwrap_or_default();
                let q = r["query"].as_str().unwrap_or_default();
                let subjects = url::form_urlencoded::parse(q.as_bytes())
                    .filter(|(k, _)| k == "subjects")
                    .map(|(_, v)| v.into_owned())
                    .collect();
                (iss.split('#').next().unwrap().to_owned(), subjects)
            })
            .collect()
    }
}

fn h(pool: &PgPool) -> FakeIntake {
    intake(pool, scoped(Mode::Community))
}

/// A check row for `subject` (a DID or a URI) negated `ago` before now.
async fn check(pool: &PgPool, subject: &str, ago: TimeDelta) -> i64 {
    let uri = subject.starts_with("at://").then_some(subject);
    sqlx::query_scalar(
        "INSERT INTO prism_reindex_check
             (subject_did, subject_uri, negation_label_id, negated_at, due_at)
         VALUES ($1, $2, 0, clock_timestamp() - $3, clock_timestamp() - $3) RETURNING id",
    )
    .bind(super::did_of(subject))
    .bind(uri)
    .bind(ago)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// A rfc3339 time `ago` before now.
fn at(ago: TimeDelta) -> String {
    (Utc::now() - ago).to_rfc3339()
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct C {
    prism_state: Option<String>,
    prism_last_answer: Option<String>,
    ended_by: Option<String>,
    outcome: Option<String>,
    attempts: i32,
    pds_step: bool,
    follows_did: bool,
}

async fn row(pool: &PgPool, id: i64) -> C {
    sqlx::query_as(
        "SELECT prism_state, prism_last_answer, ended_by, outcome, attempts, pds_step, follows_did
         FROM prism_reindex_check WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Every note: (subject, cause, verified, prism_last_answer).
async fn notes(pool: &PgPool) -> Vec<(Option<String>, String, bool, Option<String>)> {
    sqlx::query_as(
        "SELECT subject_uri, cause, verified, prism_last_answer FROM prism_reindex_note ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn exec(pool: &PgPool, sql: &str) {
    sqlx::query(sql).execute(pool).await.unwrap();
}

/// Let every row be asked again (the one-minute pace has passed).
async fn a_minute_later(pool: &PgPool) {
    exec(
        pool,
        "UPDATE prism_reindex_check SET prism_asked_at = prism_asked_at - interval '2 minutes'",
    )
    .await;
}

async fn pass(h: &FakeIntake, p: Option<&Prism>) -> super::worker::ReindexReport {
    let after = std::sync::atomic::AtomicI64::new(0);
    h.reindex_pass(&h.index, p.map(|p| &p.restore), &after)
        .await
        .unwrap()
}

/// More open rows than one pass steps: the pass rotates, so a row past the
/// first [`PASS_LIMIT`](crate::workers::snapshot::PASS_LIMIT) is stepped on
/// the next pass (a mass reversal can open more rows than one pass steps,
/// and every later row's fallback still runs).
#[crate::testing::cairn_test]
async fn the_pass_rotates_through_more_open_rows_than_it_steps(pool: PgPool) {
    let h = h(&pool);
    let limit = crate::workers::snapshot::PASS_LIMIT;
    for i in 0..=limit {
        let uri = format!("at://{AUTHOR}/app.bsky.feed.post/3kw{i}");
        check(&pool, &uri, TimeDelta::minutes(1)).await;
    }
    // Past the 7-day stop, a public post with no fallback: ends `unanswered`
    // once it is stepped.
    let late = check(
        &pool,
        &format!("at://{AUTHOR}/app.bsky.feed.post/3klate"),
        TimeDelta::days(8),
    )
    .await;
    let after = std::sync::atomic::AtomicI64::new(0);
    h.reindex_pass(&h.index, None, &after).await.unwrap();
    assert_eq!(
        row(&pool, late).await.outcome,
        None,
        "not reached on pass 1"
    );
    h.reindex_pass(&h.index, None, &after).await.unwrap();
    assert_eq!(
        row(&pool, late).await.outcome.as_deref(),
        Some("unanswered"),
        "reached on pass 2"
    );
}

fn stored(id: i64, uri: &str, val: &str, neg: bool) -> StoredLabel {
    StoredLabel {
        id,
        seq: id,
        label: Label {
            ver: 1,
            src: TEST_PUBLIC_LABELER.to_owned(),
            uri: uri.to_owned(),
            cid: None,
            val: val.to_owned(),
            neg,
            cts: crate::model::labels::label_time(Utc::now()),
            exp: None,
            sig: None,
        },
        event_id: None,
    }
}

async fn checks(pool: &PgPool) -> Vec<(String, Option<String>)> {
    sqlx::query_as(
        "SELECT subject_did, subject_uri FROM prism_reindex_check ORDER BY subject_uri NULLS FIRST",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Every `!takedown` negation opens one row for its subject, whatever its
/// kind; a `!suspend` negation and a non-negation open none; a second
/// negation re-opens the one row; a DID takedown deletes the DID's rows and
/// a URI takedown only its own.
#[crate::testing::cairn_test]
async fn takedown_negations_open_one_row_per_subject_and_takedowns_delete_them(pool: PgPool) {
    let labels = [
        stored(1, AUTHOR, "!takedown", true),
        stored(2, &kryphocron_post(), "!takedown", true),
        stored(3, &public_post(), "!takedown", true),
        stored(4, "did:plc:otherzaaaaaaaaaaaaaaaaaa", "!suspend", true),
        stored(5, "did:plc:otherzaaaaaaaaaaaaaaaaaa", "!takedown", false),
    ];
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    assert_eq!(open_for_negations(&mut tx, &labels).await.unwrap(), 3);
    tx.commit().await.unwrap();
    assert_eq!(
        checks(&pool).await,
        [
            (AUTHOR.to_owned(), None),
            (AUTHOR.to_owned(), Some(public_post())),
            (AUTHOR.to_owned(), Some(kryphocron_post())),
        ]
    );
    exec(&pool, "UPDATE prism_reindex_check SET ended_at = clock_timestamp(), ended_by = 'prism', outcome = 'restored'").await;
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    open_for_negations(&mut tx, &[stored(9, AUTHOR, "!takedown", true)])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let reopened: (i64, Option<String>) = sqlx::query_as(
        "SELECT negation_label_id, outcome FROM prism_reindex_check WHERE subject_uri IS NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(reopened, (9, None), "one row per subject, re-opened");

    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    let post = crate::model::subject::Subject::record(&public_post()).unwrap();
    assert_eq!(
        delete_for_takedown(&mut tx, &post.enforceable().unwrap())
            .await
            .unwrap(),
        1
    );
    let account = crate::model::subject::Subject::account(AUTHOR).unwrap();
    assert_eq!(
        delete_for_takedown(&mut tx, &account.enforceable().unwrap())
            .await
            .unwrap(),
        2
    );
    tx.commit().await.unwrap();
    assert!(checks(&pool).await.is_empty());
}

/// Each labeler asks about its own subjects only, never mixed in one call;
/// no subject is asked twice within a minute; nothing is asked while no row
/// is open.
#[crate::testing::cairn_test]
async fn each_labeler_asks_its_own_subjects_at_most_once_a_minute(pool: PgPool) {
    let p = prism().await;
    let h = h(&pool);
    pass(&h, Some(&p)).await;
    assert!(p.calls().is_empty(), "no call while no row is open");
    for s in [AUTHOR.to_owned(), kryphocron_post(), public_post()] {
        check(&pool, &s, TimeDelta::minutes(1)).await;
    }
    assert_eq!(pass(&h, Some(&p)).await.asked, 3);
    let calls = p.calls();
    assert_eq!(calls.len(), 2, "{calls:?}");
    for (caller, subjects) in &calls {
        if caller == TEST_KRYPHOCRON_LABELER {
            assert_eq!(subjects, &[kryphocron_post()]);
        } else {
            assert_eq!(caller, TEST_PUBLIC_LABELER);
            assert_eq!(subjects, &[AUTHOR.to_owned(), public_post()]);
        }
    }
    pass(&h, Some(&p)).await;
    assert_eq!(p.calls().len(), 2, "not asked again within a minute");
    a_minute_later(&pool).await;
    pass(&h, Some(&p)).await;
    assert_eq!(p.calls().len(), 4);
    // A future nextAttemptAt holds the subject back.
    p.answer(
        &public_post(),
        json!({"state": "restoring", "lastAnswer": "takedown", "changedAt": at(TimeDelta::zero()),
               "nextAttemptAt": (Utc::now() + TimeDelta::hours(1)).to_rfc3339()}),
    );
    a_minute_later(&pool).await;
    pass(&h, Some(&p)).await;
    a_minute_later(&pool).await;
    pass(&h, Some(&p)).await;
    let last = p
        .calls()
        .into_iter()
        .rev()
        .find(|c| c.0 == TEST_PUBLIC_LABELER)
        .unwrap();
    assert_eq!(last.1, [AUTHOR.to_owned()], "held back until nextAttemptAt");
}

/// The answer table's conclusions: `restored`/`found` ends `restored`,
/// `deleted` or `gone` ends `nothing_to_reindex`, `abandoned` writes the
/// verified `prism_abandoned` note at once, all with prism's answer kept.
#[crate::testing::cairn_test]
async fn prisms_conclusions_end_the_check(pool: PgPool) {
    let p = prism().await;
    let h = h(&pool);
    let now = at(TimeDelta::zero());
    let found = check(&pool, &kryphocron_post(), TimeDelta::minutes(5)).await;
    let gone = check(&pool, AUTHOR, TimeDelta::minutes(5)).await;
    let abandoned = check(&pool, &public_post(), TimeDelta::minutes(5)).await;
    p.answer(
        &kryphocron_post(),
        json!({"state": "restored", "lastAnswer": "found", "changedAt": now}),
    );
    p.answer(
        AUTHOR,
        json!({"state": "restored", "lastAnswer": "gone", "changedAt": now}),
    );
    p.answer(
        &public_post(),
        json!({"state": "abandoned", "lastAnswer": "takedown", "changedAt": now}),
    );
    assert_eq!(pass(&h, Some(&p)).await.ended, 3);
    let r = row(&pool, found).await;
    assert_eq!(
        (
            r.prism_state.as_deref(),
            r.prism_last_answer.as_deref(),
            r.ended_by.as_deref(),
            r.outcome.as_deref()
        ),
        (
            Some("restored"),
            Some("found"),
            Some("prism"),
            Some("restored")
        )
    );
    assert_eq!(
        row(&pool, gone).await.outcome.as_deref(),
        Some("nothing_to_reindex")
    );
    assert_eq!(row(&pool, abandoned).await.outcome.as_deref(), Some("note"));
    assert_eq!(
        notes(&pool).await,
        [(
            Some(public_post()),
            "prism_abandoned".to_owned(),
            true,
            Some("takedown".to_owned())
        )]
    );
    a_minute_later(&pool).await;
    let before = p.calls().len();
    pass(&h, Some(&p)).await;
    assert_eq!(p.calls().len(), before, "an ended row is not asked");
}

/// A terminal answer whose `changedAt` is more than 30 s before the
/// negation is a past cycle's: read as "not yet".
#[crate::testing::cairn_test]
async fn a_stale_terminal_answer_reads_as_not_yet(pool: PgPool) {
    let p = prism().await;
    let h = h(&pool);
    let id = check(&pool, &kryphocron_post(), TimeDelta::minutes(5)).await;
    p.answer(
        &kryphocron_post(),
        json!({"state": "restored", "lastAnswer": "found", "changedAt": at(TimeDelta::minutes(6))}),
    );
    pass(&h, Some(&p)).await;
    let r = row(&pool, id).await;
    assert_eq!(
        r.prism_state.as_deref(),
        Some("restored"),
        "kept on the row"
    );
    assert_eq!(r.outcome, None, "not ended");
    // Within the 30 s margin it counts.
    p.answer(
        &kryphocron_post(),
        json!({"state": "restored", "lastAnswer": "found",
               "changedAt": at(TimeDelta::minutes(5) + TimeDelta::seconds(20))}),
    );
    a_minute_later(&pool).await;
    pass(&h, Some(&p)).await;
    assert_eq!(row(&pool, id).await.outcome.as_deref(), Some("restored"));
}

/// `restored`/`notFound`: the PDS step runs at once (no grace); the PDS
/// serving the record writes `prism_not_reindexed`, verified, with prism's
/// answer; `RecordNotFound` there ends with no note; the row is not asked
/// again.
#[crate::testing::cairn_test]
async fn restored_not_found_runs_the_pds_step(pool: PgPool) {
    let p = prism().await;
    let h = h(&pool);
    let served = check(&pool, &kryphocron_post(), TimeDelta::minutes(5)).await;
    p.answer(
        &kryphocron_post(),
        json!({"state": "restored", "lastAnswer": "notFound", "changedAt": at(TimeDelta::zero())}),
    );
    *h.pds.answer.lock().unwrap() = Some(pds_version(
        &kryphocron_post(),
        &value(crate::model::subject::POST_PRIVATE, 1),
    ));
    pass(&h, Some(&p)).await;
    let r = row(&pool, served).await;
    assert!(r.pds_step);
    assert_eq!(r.outcome.as_deref(), Some("note"));
    assert_eq!(r.ended_by.as_deref(), Some("prism"));
    assert_eq!(
        notes(&pool).await,
        [(
            Some(kryphocron_post()),
            "prism_not_reindexed".to_owned(),
            true,
            Some("notFound".to_owned())
        )]
    );
    assert_eq!(
        *h.index.calls.lock().unwrap(),
        0,
        "no E5 read for the PDS step"
    );

    exec(&pool, "DELETE FROM prism_reindex_check").await;
    let none = check(&pool, &public_post(), TimeDelta::minutes(5)).await;
    p.answer(
        &public_post(),
        json!({"state": "restored", "lastAnswer": "notFound", "changedAt": at(TimeDelta::zero())}),
    );
    *h.pds.answer.lock().unwrap() = Some(RecordAnswer::NotFound);
    pass(&h, Some(&p)).await;
    assert_eq!(
        row(&pool, none).await.outcome.as_deref(),
        Some("nothing_to_reindex")
    );
    assert_eq!(notes(&pool).await.len(), 1, "no second note");
}

/// While cairn's record row may still be applied the PDS step waits; once
/// the row is confirmed lifted it runs (a revived reversal).
#[crate::testing::cairn_test]
async fn the_pds_step_waits_for_cairns_own_row(pool: PgPool) {
    let p = prism().await;
    let h = h(&pool);
    let id = check(&pool, &kryphocron_post(), TimeDelta::hours(1)).await;
    let row_id = OutboxFixture::record(&TestSubject::kryphocron_post(AUTHOR, "3kp"), "bafyr")
        .applied(false)
        .insert(&pool)
        .await;
    exec(
        &pool,
        &format!("UPDATE enforcement_outbox SET dead = true WHERE id = {row_id}"),
    )
    .await;
    p.answer(
        &kryphocron_post(),
        json!({"state": "restored", "lastAnswer": "notFound", "changedAt": at(TimeDelta::zero())}),
    );
    *h.pds.answer.lock().unwrap() = Some(pds_version(
        &kryphocron_post(),
        &value(crate::model::subject::POST_PRIVATE, 1),
    ));
    pass(&h, Some(&p)).await;
    assert_eq!(
        row(&pool, id).await.outcome,
        None,
        "waits while the row is dead"
    );
    assert_eq!(*h.pds.get_calls.lock().unwrap(), 0);
    // `cairn admin retry` and a confirmed push (outside the settle margin).
    exec(
        &pool,
        &format!(
            "UPDATE enforcement_outbox SET dead = false, pushed_generation = generation,
                 pushed_confirmed_at = clock_timestamp() - interval '1 hour' WHERE id = {row_id}"
        ),
    )
    .await;
    pass(&h, Some(&p)).await;
    assert_eq!(row(&pool, id).await.outcome.as_deref(), Some("note"));
}

/// New cycle: `none` after `restoring` ends `held_elsewhere`;
/// `none` from the first read, or after a stale `abandoned`, does not.
#[crate::testing::cairn_test]
async fn none_ends_the_check_only_after_this_cycles_answer(pool: PgPool) {
    let p = prism().await;
    let h = h(&pool);
    let cycle = check(&pool, &kryphocron_post(), TimeDelta::minutes(5)).await;
    let first = check(&pool, &public_post(), TimeDelta::minutes(5)).await;
    let stale = check(&pool, AUTHOR, TimeDelta::minutes(5)).await;
    p.answer(
        &kryphocron_post(),
        json!({"state": "restoring", "lastAnswer": "takedown", "changedAt": at(TimeDelta::zero())}),
    );
    p.answer(
        AUTHOR,
        json!({"state": "abandoned", "lastAnswer": "takedown", "changedAt": at(TimeDelta::days(3))}),
    );
    pass(&h, Some(&p)).await;
    p.answer(&kryphocron_post(), json!({"state": "none"}));
    p.answer(AUTHOR, json!({"state": "none"}));
    a_minute_later(&pool).await;
    pass(&h, Some(&p)).await;
    let r = row(&pool, cycle).await;
    assert_eq!(
        (r.outcome.as_deref(), r.prism_state.as_deref()),
        (Some("held_elsewhere"), Some("none"))
    );
    assert_eq!(row(&pool, first).await.outcome, None);
    assert_eq!(row(&pool, stale).await.outcome, None);
    assert!(notes(&pool).await.is_empty());
}

/// `restoring`/`failed` for over an hour logs `prism_restore_failing`
/// once; no note.
#[crate::testing::cairn_test]
async fn a_failing_restore_is_logged_once_after_an_hour(pool: PgPool) {
    let cap = Capture::default();
    let _g = cap.install();
    let p = prism().await;
    let h = h(&pool);
    let id = check(&pool, &kryphocron_post(), TimeDelta::hours(2)).await;
    p.answer(
        &kryphocron_post(),
        json!({"state": "restoring", "lastAnswer": "failed", "changedAt": at(TimeDelta::hours(2))}),
    );
    pass(&h, Some(&p)).await;
    assert!(!cap.text().contains("prism_restore_failing"));
    // The run began over an hour ago; the last read was inside the hour.
    exec(
        &pool,
        "UPDATE prism_reindex_check SET prism_failing_since = clock_timestamp() - interval '61 minutes',
             prism_read_at = clock_timestamp() - interval '2 minutes'",
    )
    .await;
    for _ in 0..2 {
        a_minute_later(&pool).await;
        pass(&h, Some(&p)).await;
    }
    assert_eq!(cap.text().matches("prism_restore_failing").count(), 1);
    assert_eq!(row(&pool, id).await.outcome, None);
    assert!(notes(&pool).await.is_empty());
}

/// A failed read (`500`, `501`, `401`) changes no row, logs
/// `restore_states_unavailable` once and backs the labeler off; a `414`
/// halves the batch for good.
#[crate::testing::cairn_test]
async fn failed_reads_change_nothing_and_back_off(pool: PgPool) {
    let cap = Capture::default();
    let _g = cap.install();
    let p = prism().await;
    let h = h(&pool);
    let id = check(&pool, &public_post(), TimeDelta::minutes(5)).await;
    p.ctl.update(|s| s["fail"][E6] = json!(501));
    pass(&h, Some(&p)).await;
    let r = row(&pool, id).await;
    assert_eq!((r.prism_state, r.outcome), (None, None));
    a_minute_later(&pool).await;
    pass(&h, Some(&p)).await;
    assert_eq!(p.calls().len(), 1, "the labeler backs off");
    assert_eq!(cap.text().matches("restore_states_unavailable").count(), 1);

    let p2 = prism().await;
    check(&pool, AUTHOR, TimeDelta::minutes(5)).await;
    p2.ctl.update(|s| s["fail"][E6] = json!(414));
    a_minute_later(&pool).await;
    pass(&h, Some(&p2)).await;
    assert_eq!(p2.restore.public.batch_size(), 1, "halved to one subject");
    assert!(cap.text().contains("restore_states_batch_halved"));
    assert_eq!(row(&pool, id).await.prism_state, None);
}

/// At the 7-day stop: a public post's check (no fallback steps) ends
/// `unanswered`, logged; one still answered `active` ends `held_elsewhere`.
#[crate::testing::cairn_test]
async fn asking_stops_at_seven_days(pool: PgPool) {
    let cap = Capture::default();
    let _g = cap.install();
    let h = h(&pool);
    let unanswered = check(&pool, &public_post(), TimeDelta::days(8)).await;
    let active = check(
        &pool,
        "did:plc:otherzaaaaaaaaaaaaaaaaaa",
        TimeDelta::days(8),
    )
    .await;
    exec(
        &pool,
        &format!(
            "UPDATE prism_reindex_check SET prism_state = 'active',
                 prism_read_at = clock_timestamp() - interval '1 day' WHERE id = {active}"
        ),
    )
    .await;
    pass(&h, None).await;
    let r = row(&pool, unanswered).await;
    assert_eq!(r.outcome.as_deref(), Some("unanswered"));
    assert!(cap.text().contains("reindex_check_unanswered"));
    assert_eq!(
        row(&pool, active).await.outcome.as_deref(),
        Some("held_elsewhere")
    );
    assert_eq!(*h.index.calls.lock().unwrap(), 0, "no fallback read");
}

/// The fallback steps (no answer from prism): a `postPrivate` past the
/// grace with E5 `RecordNotFound` and the PDS serving it gets the verified
/// `prism_not_reindexed` note with no prism answer; with E5 serving it the
/// check ends `restored`; before the grace nothing is read.
#[crate::testing::cairn_test]
async fn the_fallback_steps_read_e5_then_the_pds(pool: PgPool) {
    let h = h(&pool);
    let early = check(&pool, &kryphocron_post(), TimeDelta::hours(1)).await;
    pass(&h, None).await;
    assert_eq!(
        *h.index.calls.lock().unwrap(),
        0,
        "not due before the grace"
    );
    exec(
        &pool,
        &format!("DELETE FROM prism_reindex_check WHERE id = {early}"),
    )
    .await;

    let id = check(&pool, &kryphocron_post(), TimeDelta::hours(26)).await;
    *h.index.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
    *h.pds.answer.lock().unwrap() = Some(pds_version(
        &kryphocron_post(),
        &value(crate::model::subject::POST_PRIVATE, 1),
    ));
    pass(&h, None).await;
    let r = row(&pool, id).await;
    assert_eq!(
        (r.ended_by.as_deref(), r.outcome.as_deref()),
        (Some("fallback"), Some("note"))
    );
    assert_eq!(
        notes(&pool).await,
        [(
            Some(kryphocron_post()),
            "prism_not_reindexed".to_owned(),
            true,
            None
        )]
    );

    exec(&pool, "DELETE FROM prism_reindex_check").await;
    let back = check(&pool, &kryphocron_post(), TimeDelta::hours(26)).await;
    *h.index.answer.lock().unwrap() =
        Some(e5_version(&value(crate::model::subject::POST_PRIVATE, 1)));
    pass(&h, None).await;
    assert_eq!(row(&pool, back).await.outcome.as_deref(), Some("restored"));
    // E5 serving the subject hid the earlier note.
    let mut c = pool.acquire().await.unwrap();
    assert!(
        shown_notes(
            &mut c,
            &crate::model::subject::Enforceable::from_enforcement_row(
                AUTHOR,
                Some(&kryphocron_post())
            )
        )
        .await
        .unwrap()
        .is_empty()
    );
}

/// The fallback steps wait while the author's account row may be applied,
/// while the DID's `!takedown` stands, and under `e5 = "absent"`; then run
/// a grace after the wait ended. A parsed `notMember` ends `not_member`; an
/// E1 failure is a failed attempt on the 1-minute step.
#[crate::testing::cairn_test]
async fn the_fallback_steps_wait_and_retry(pool: PgPool) {
    let mut h = h(&pool);
    let id = check(&pool, &kryphocron_post(), TimeDelta::hours(26)).await;
    let account = OutboxFixture::account(AUTHOR).insert(&pool).await;
    pass(&h, None).await;
    assert_eq!(
        *h.index.calls.lock().unwrap(),
        0,
        "the account row is applied"
    );
    // Lifted and confirmed just now: due a grace after the lift.
    exec(
        &pool,
        &format!(
            "UPDATE enforcement_outbox SET applied = false, pushed_generation = generation,
                 pushed_confirmed_at = clock_timestamp() - interval '1 hour' WHERE id = {account}"
        ),
    )
    .await;
    pass(&h, None).await;
    assert_eq!(
        *h.index.calls.lock().unwrap(),
        0,
        "due a grace after the lift"
    );
    exec(
        &pool,
        &format!(
            "UPDATE enforcement_outbox SET pushed_confirmed_at = clock_timestamp() - interval '26 hours'
             WHERE id = {account}"
        ),
    )
    .await;
    LabelFixture::new(
        TEST_PUBLIC_LABELER,
        AUTHOR,
        "!takedown",
        Utc::now() - TimeDelta::days(3),
    )
    .insert(&pool)
    .await;
    pass(&h, None).await;
    assert_eq!(
        *h.index.calls.lock().unwrap(),
        0,
        "the DID's takedown stands"
    );
    exec(&pool, "DELETE FROM label").await;

    Arc::get_mut(&mut h.config).unwrap().snapshot.e5_absent = true;
    pass(&h, None).await;
    assert_eq!(*h.index.calls.lock().unwrap(), 0, "e5 = absent waits");
    Arc::get_mut(&mut h.config).unwrap().snapshot.e5_absent = false;

    *h.membership.fail.lock().unwrap() = true;
    pass(&h, None).await;
    let r = row(&pool, id).await;
    assert_eq!((r.attempts, r.outcome), (1, None));
    let due: f64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM due_at - clock_timestamp())::float8 FROM prism_reindex_check",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!((40.0..=60.0).contains(&due), "the 1-minute step: {due}");

    exec(
        &pool,
        "UPDATE prism_reindex_check SET due_at = clock_timestamp() - interval '1 hour'",
    )
    .await;
    *h.membership.fail.lock().unwrap() = false;
    *h.membership.member.lock().unwrap() = false;
    pass(&h, None).await;
    assert_eq!(row(&pool, id).await.outcome.as_deref(), Some("not_member"));
    assert!(notes(&pool).await.is_empty());
}

/// After the attempts fail through the backoff the note is written
/// unverified; a public post's check gets no fallback steps at all.
#[crate::testing::cairn_test]
async fn an_exhausted_backoff_writes_the_unverified_note(pool: PgPool) {
    let h = h(&pool);
    let id = check(&pool, &kryphocron_post(), TimeDelta::days(8)).await;
    let public = check(&pool, &public_post(), TimeDelta::hours(26)).await;
    exec(
        &pool,
        &format!("UPDATE prism_reindex_check SET attempts = 10 WHERE id = {id}"),
    )
    .await;
    // E5 failing.
    pass(&h, None).await;
    assert_eq!(row(&pool, id).await.outcome.as_deref(), Some("note"));
    assert_eq!(
        notes(&pool).await,
        [(
            Some(kryphocron_post()),
            "prism_not_reindexed".to_owned(),
            false,
            None
        )]
    );
    assert_eq!(
        row(&pool, public).await.attempts,
        0,
        "no fallback for a public post"
    );
}

/// A fresh `restoring` answer holds the fallback back, also with a past
/// `nextAttemptAt`; once it is more than 5 minutes old the steps run.
#[crate::testing::cairn_test]
async fn a_fresh_answer_holds_the_fallback_back(pool: PgPool) {
    let h = h(&pool);
    let id = check(&pool, &kryphocron_post(), TimeDelta::hours(26)).await;
    exec(
        &pool,
        &format!(
            "UPDATE prism_reindex_check SET prism_state = 'restoring', prism_last_answer = 'transient',
                 prism_read_at = clock_timestamp() - interval '1 minute',
                 prism_next_attempt_at = clock_timestamp() - interval '1 hour' WHERE id = {id}"
        ),
    )
    .await;
    *h.index.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
    pass(&h, None).await;
    assert_eq!(*h.index.calls.lock().unwrap(), 0);
    exec(
        &pool,
        "UPDATE prism_reindex_check SET prism_read_at = clock_timestamp() - interval '6 minutes'",
    )
    .await;
    pass(&h, None).await;
    assert_eq!(*h.index.calls.lock().unwrap(), 1, "no longer fresh");
}

/// `refused`: no further ask for the URI; with no takedown of
/// cairn's on the DID and no DID check the post ends `held_elsewhere`; with
/// the DID's check open it waits; after the DID's check ends `note` the
/// post ends `held_by_account` with no second note; after it ends
/// `restored`, a public post ends `held_by_account` and a `postPrivate`
/// runs its fallback steps a grace after the DID's check ended.
#[crate::testing::cairn_test]
async fn refused_follows_the_author_dids_check(pool: PgPool) {
    let p = prism().await;
    let h = h(&pool);
    let refused =
        json!({"state": "restored", "lastAnswer": "refused", "changedAt": at(TimeDelta::zero())});
    let alone = check(&pool, &public_post(), TimeDelta::minutes(5)).await;
    p.answer(&public_post(), refused.clone());
    pass(&h, Some(&p)).await;
    let r = row(&pool, alone).await;
    assert_eq!(r.outcome.as_deref(), Some("held_elsewhere"));
    exec(&pool, "DELETE FROM prism_reindex_check").await;

    let post = check(&pool, &public_post(), TimeDelta::minutes(5)).await;
    let kryphocron = check(&pool, &kryphocron_post(), TimeDelta::minutes(5)).await;
    let did = check(&pool, AUTHOR, TimeDelta::minutes(5)).await;
    p.answer(&public_post(), refused.clone());
    p.answer(&kryphocron_post(), refused);
    pass(&h, Some(&p)).await;
    assert!(row(&pool, post).await.follows_did);
    assert_eq!(
        row(&pool, post).await.outcome,
        None,
        "waits on the open DID check"
    );
    a_minute_later(&pool).await;
    let before = p.calls();
    pass(&h, Some(&p)).await;
    let asked: Vec<String> = p.calls()[before.len()..]
        .iter()
        .flat_map(|c| c.1.clone())
        .collect();
    assert_eq!(asked, [AUTHOR.to_owned()], "the URIs are not asked again");

    exec(
        &pool,
        &format!(
            "UPDATE prism_reindex_check SET ended_at = clock_timestamp() - interval '26 hours',
                 ended_by = 'prism', outcome = 'restored', prism_changed_at = clock_timestamp()
             WHERE id = {did}"
        ),
    )
    .await;
    *h.index.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
    *h.pds.answer.lock().unwrap() = Some(pds_version(
        &kryphocron_post(),
        &value(crate::model::subject::POST_PRIVATE, 1),
    ));
    pass(&h, Some(&p)).await;
    assert_eq!(
        row(&pool, post).await.outcome.as_deref(),
        Some("held_by_account")
    );
    let r = row(&pool, kryphocron).await;
    assert_eq!(
        (r.ended_by.as_deref(), r.outcome.as_deref()),
        (Some("fallback"), Some("note"))
    );

    // The DID's check ended with a note: the post ends held_by_account.
    exec(
        &pool,
        &format!("DELETE FROM prism_reindex_check WHERE id <> {did}"),
    )
    .await;
    exec(&pool, "DELETE FROM prism_reindex_note").await;
    exec(
        &pool,
        &format!("UPDATE prism_reindex_check SET outcome = 'note' WHERE id = {did}"),
    )
    .await;
    let post = check(&pool, &public_post(), TimeDelta::minutes(5)).await;
    exec(
        &pool,
        &format!(
            "UPDATE prism_reindex_check SET follows_did = true, prism_state = 'restored',
                 prism_last_answer = 'refused', prism_changed_at = clock_timestamp() - interval '1 hour',
                 prism_read_at = clock_timestamp() WHERE id = {post}"
        ),
    )
    .await;
    pass(&h, None).await;
    assert_eq!(
        row(&pool, post).await.outcome.as_deref(),
        Some("held_by_account")
    );
    assert!(notes(&pool).await.is_empty(), "no note of its own");
}

/// Notes: hidden by a later takedown of the subject, by E5 serving it after
/// it was written, or by a resolve (logged; a second resolve changes
/// nothing); never written for a purged DID.
#[crate::testing::cairn_test]
async fn notes_are_hidden_resolved_and_skipped_for_a_purged_did(pool: PgPool) {
    let cap = Capture::default();
    let _g = cap.install();
    let mut c = pool.acquire().await.unwrap();
    assert!(
        write_note(
            &mut c,
            AUTHOR,
            Some(&kryphocron_post()),
            NoteCause::PrismAbandoned,
            true,
            Some("takedown")
        )
        .await
        .unwrap()
    );
    assert_eq!(
        shown_notes(
            &mut c,
            &crate::model::subject::Enforceable::from_enforcement_row(
                AUTHOR,
                Some(&kryphocron_post())
            )
        )
        .await
        .unwrap()
        .len(),
        1
    );
    EventFixture::new(
        "modEventTakedown",
        &TestSubject::kryphocron_post(AUTHOR, "3kp"),
    )
    .insert(&pool)
    .await;
    assert!(
        shown_notes(
            &mut c,
            &crate::model::subject::Enforceable::from_enforcement_row(
                AUTHOR,
                Some(&kryphocron_post())
            )
        )
        .await
        .unwrap()
        .is_empty()
    );

    write_note(
        &mut c,
        AUTHOR,
        None,
        NoteCause::PrismNotReindexed,
        true,
        None,
    )
    .await
    .unwrap();
    let id = shown_notes(
        &mut c,
        &crate::model::subject::Enforceable::from_enforcement_row(AUTHOR, None),
    )
    .await
    .unwrap()[0]
        .id;
    assert_eq!(
        resolve_note(&pool, id, "operator", "re-indexed by hand")
            .await
            .unwrap(),
        Resolve::Resolved
    );
    assert!(cap.text().contains("reindex_note_resolved"));
    assert_eq!(
        resolve_note(&pool, id, "did:plc:modzaaaaaaaaaaaaaaaaaaaa", "again")
            .await
            .unwrap(),
        Resolve::AlreadyResolved
    );
    assert_eq!(
        resolve_note(&pool, 999, "operator", "x").await.unwrap(),
        Resolve::NotFound
    );
    let (by, reason): (String, String) =
        sqlx::query_as("SELECT resolved_by, resolved_reason FROM prism_reindex_note WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (by.as_str(), reason.as_str()),
        ("operator", "re-indexed by hand")
    );

    write_note(
        &mut c,
        AUTHOR,
        None,
        NoteCause::PrismNotReindexed,
        true,
        None,
    )
    .await
    .unwrap();
    // The profile's version hides the account's note (written before it).
    exec(
        &pool,
        "UPDATE prism_reindex_note SET created_at = created_at - interval '1 second'",
    )
    .await;
    assert_eq!(
        hide_by_e5(&mut c, &profile_uri(AUTHOR), AUTHOR)
            .await
            .unwrap(),
        1
    );
    assert!(
        shown_notes(
            &mut c,
            &crate::model::subject::Enforceable::from_enforcement_row(AUTHOR, None)
        )
        .await
        .unwrap()
        .is_empty()
    );

    exec(
        &pool,
        &format!(
            "INSERT INTO tracked_account (did, purged_at) VALUES ('{AUTHOR}', clock_timestamp())"
        ),
    )
    .await;
    assert!(
        !write_note(
            &mut c,
            AUTHOR,
            None,
            NoteCause::PrismNotReindexed,
            false,
            None
        )
        .await
        .unwrap()
    );
}

/// A later account takedown with `durationInHours` 0 wrote
/// `!takedown` (it is permanent), so it hides the account's note as one with
/// no duration does; a positive duration (`!suspend`) does not.
#[crate::testing::cairn_test]
async fn a_zero_duration_account_takedown_hides_the_accounts_note(pool: PgPool) {
    let mut c = pool.acquire().await.unwrap();
    for (hours, hides) in [(5, false), (0, true)] {
        exec(&pool, "DELETE FROM prism_reindex_note").await;
        write_note(
            &mut c,
            AUTHOR,
            None,
            NoteCause::PrismNotReindexed,
            true,
            None,
        )
        .await
        .unwrap();
        let id = EventFixture::new("modEventTakedown", &TestSubject::account(AUTHOR))
            .insert(&pool)
            .await;
        exec(
            &pool,
            &format!("UPDATE moderation_event SET duration_in_hours = {hours} WHERE id = {id}"),
        )
        .await;
        let shown = shown_notes(
            &mut c,
            &crate::model::subject::Enforceable::from_enforcement_row(AUTHOR, None),
        )
        .await
        .unwrap();
        assert_eq!(shown.is_empty(), hides, "a {hours}-hour takedown");
    }
}

/// The advisory warning: an open check within the grace warns whatever prism answered
/// (`restoring`, a stale `active`, or no answer at all, the `501` case),
/// for the DID's own check or a record's; the end time decides (a 24 h
/// suspension right after the release and a 20 h one 10 h after it warn, a
/// 12 h one at once does not); an ended check (`restored`), a negation still
/// pending (no row), a check past the grace and an account on no target do
/// not warn. Nothing is written.
#[crate::testing::cairn_test]
async fn the_suspension_warning_reads_open_checks_within_the_grace(pool: PgPool) {
    let grace = TimeDelta::hours(25);
    let mut c = pool.acquire().await.unwrap();
    let warns = |hours: i64, target: bool| {
        let pool = pool.clone();
        async move {
            let mut c = pool.acquire().await.unwrap();
            suspension_warns(&mut c, AUTHOR, hours, target, grace)
                .await
                .unwrap()
        }
    };
    // A pending negation: no check row yet.
    assert!(!warns(168, true).await);
    let id = check(&pool, AUTHOR, TimeDelta::minutes(1)).await;
    assert!(warns(168, true).await, "no answer from prism");
    assert!(warns(24, true).await, "24 h right after the release");
    for huge in [9_999_999_999_999_999, i64::MAX] {
        assert!(warns(huge, true).await, "a duration past every date");
    }
    assert!(!warns(12, true).await, "ends before prism's retry");
    assert!(!warns(168, false).await, "no account row at a target");
    for state in ["restoring", "active"] {
        exec(
            &pool,
            &format!(
                "UPDATE prism_reindex_check SET prism_state = '{state}',
                     prism_read_at = clock_timestamp() WHERE id = {id}"
            ),
        )
        .await;
        assert!(warns(168, true).await, "{state}");
    }
    exec(
        &pool,
        "UPDATE prism_reindex_check SET negated_at = clock_timestamp() - interval '10 hours'",
    )
    .await;
    assert!(
        warns(20, true).await,
        "20 h submitted 10 h after the release"
    );
    assert!(!warns(12, true).await);
    exec(
        &pool,
        "UPDATE prism_reindex_check SET ended_at = clock_timestamp(), ended_by = 'prism',
             outcome = 'restored'",
    )
    .await;
    assert!(!warns(168, true).await, "already restored");
    // A record's open check counts for its DID; past the grace it does not.
    let post = check(&pool, &kryphocron_post(), TimeDelta::hours(1)).await;
    assert!(warns(168, true).await, "a record's open check");
    exec(
        &pool,
        &format!(
            "UPDATE prism_reindex_check SET negated_at = clock_timestamp() - interval '26 hours'
             WHERE id = {post}"
        ),
    )
    .await;
    assert!(!warns(168, true).await, "past the grace");
    let before = row(&pool, post).await;
    suspension_warns(&mut c, AUTHOR, 168, true, grace)
        .await
        .unwrap();
    assert_eq!(row(&pool, post).await, before, "nothing written");
}
