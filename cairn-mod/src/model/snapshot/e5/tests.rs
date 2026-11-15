use std::sync::Mutex;

use url::Url;

use super::*;
use crate::clients::pds::{
    AccountRead, AccountState, AccountStep, Read, RecordAnswer, RecordRef, RecordSource, Version,
};
use crate::model::snapshot::chain::{
    AppviewAnswer, AppviewSource, ChainInput, IndexLive, IndexVersion, PdsReason, apply_read,
    read_sources, read_sources_resolving,
};
use crate::model::snapshot::live_state;
use crate::telemetry::Redacted;
use crate::testing::skew;

const DID: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
const SERVICE: &str = "did:web:mod.example";
const PDS: &str = "https://pds.example";

fn uri() -> String {
    format!("at://{DID}/{POST_PRIVATE}/3kp")
}

fn value(n: u32) -> serde_json::Value {
    serde_json::json!({"$type": POST_PRIVATE, "createdAt": "2026-01-01T00:00:00.000Z", "n": n})
}

fn cid_of(v: &serde_json::Value) -> String {
    crate::model::record::check_version(v, None)
        .unwrap()
        .cid
        .canonical()
}

/// E5 that answers after `delay`.
struct SlowIndex {
    delay: Duration,
    answer: Mutex<IndexAnswer>,
    calls: Mutex<Vec<String>>,
}

impl SlowIndex {
    fn new(delay: Duration, answer: IndexAnswer) -> Self {
        Self {
            delay,
            answer: Mutex::new(answer),
            calls: Mutex::default(),
        }
    }
}

impl IndexSource for SlowIndex {
    async fn get_record_versions(&self, uri: &str) -> IndexAnswer {
        self.calls.lock().unwrap().push(uri.to_owned());
        tokio::time::sleep(self.delay).await;
        self.answer.lock().unwrap().clone()
    }
}

/// A PDS that answers after `delay`; records when each read started.
struct SlowPds {
    delay: Duration,
    answer: RecordAnswer,
    started: Mutex<Vec<Instant>>,
}

impl RecordSource for SlowPds {
    async fn get_record(
        &self,
        host: &Url,
        _r: &RecordRef<'_>,
        _c: Option<&str>,
    ) -> Read<RecordAnswer> {
        self.started.lock().unwrap().push(Instant::now());
        tokio::time::sleep(self.delay).await;
        Read {
            sent_at: Utc::now(),
            host: host.clone(),
            outcome: self.answer.clone(),
        }
    }

    /// An active repo, at once (the delay is the record read's).
    async fn account_state(&self, host: &Url, _did: &str) -> AccountRead {
        AccountRead {
            sent_at: Utc::now(),
            latest_commit_sent_at: None,
            host: host.clone(),
            outcome: AccountStep::State(AccountState::Active),
        }
    }
}

struct NoAppview;
impl AppviewSource for NoAppview {
    async fn get_record(&self, _h: &Url, _u: &str) -> AppviewAnswer {
        AppviewAnswer::Failed("none".into())
    }
    async fn author_feed_langs(&self, _h: &Url, _d: &str) -> Option<Vec<Vec<String>>> {
        None
    }
}

fn pds_version(v: &serde_json::Value) -> RecordAnswer {
    RecordAnswer::Version(Version {
        uri: uri(),
        cid: Some(cid_of(v)),
        value: Redacted(v.clone()),
    })
}

async fn db_now(pool: &PgPool) -> DateTime<Utc> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await
        .unwrap()
}

// ---------------------------------------------------------------------------
// Clocks
// ---------------------------------------------------------------------------

#[crate::testing::cairn_test]
async fn the_instance_clock_survives_a_restart(pool: PgPool) {
    let clock = InstanceClock::load(&pool).await.unwrap();
    assert_eq!(clock.since(), None);
    let before = db_now(&pool).await;
    clock.record(&pool, false).await.unwrap(); // a 429 or any failure
    let after = db_now(&pool).await;
    let since = clock.since().unwrap();
    assert!(before <= since && since <= after, "database clock");
    clock.record(&pool, false).await.unwrap();
    assert_eq!(clock.since(), Some(since), "the first failure's time");
    // Restart.
    let reloaded = InstanceClock::load(&pool).await.unwrap();
    assert_eq!(reloaded.since(), Some(since));
    // Any parsed answer clears it, durably.
    reloaded.record(&pool, true).await.unwrap();
    assert_eq!(reloaded.since(), None);
    assert_eq!(InstanceClock::load(&pool).await.unwrap().since(), None);
}

#[crate::testing::cairn_test]
async fn only_e5_answers_move_the_instance_clock(pool: PgPool) {
    let clock = InstanceClock::load(&pool).await.unwrap();
    let outcome = ReadOutcome {
        answers: vec![Answer::Pds(
            Read {
                sent_at: Utc::now(),
                host: Url::parse(PDS).unwrap(),
                outcome: RecordAnswer::Failed(crate::clients::pds::ReadFailure::Status(500)),
            },
            None,
        )],
        completed: false,
        degraded: false,
        pds_host: None,
        account: None,
        e5_sent_at: None,
    };
    clock.note(&pool, &outcome).await.unwrap();
    assert_eq!(clock.since(), None);
    let failed = ReadOutcome {
        answers: vec![Answer::Index(IndexAnswer::Failed("429".into()))],
        ..outcome
    };
    clock.note(&pool, &failed).await.unwrap();
    assert!(clock.since().is_some(), "a 429 counts");
}

#[crate::testing::cairn_test]
async fn the_uri_clock(pool: PgPool) {
    let u = uri();
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_uri(&u).await.unwrap();
    record_uri_clock(tx.conn(), &u, DID, false).await.unwrap();
    tx.commit().await.unwrap();
    let mut c = pool.acquire().await.unwrap();
    let first = uri_clock(&mut c, &u).await.unwrap().unwrap();
    // A row that holds only the clock: live state not known.
    let s = live_state(&mut c, &u).await.unwrap().unwrap();
    assert_eq!(
        (s.current_cid, s.deleted_at, s.state_at),
        (None, None, None)
    );
    record_uri_clock_alone(&pool, &u, DID, false).await.unwrap();
    assert_eq!(uri_clock(&mut c, &u).await.unwrap(), Some(first));
    record_uri_clock_alone(&pool, &u, DID, true).await.unwrap();
    assert_eq!(uri_clock(&mut c, &u).await.unwrap(), None);
    // A parsed answer for a URI with no row creates none.
    record_uri_clock_alone(
        &pool,
        "at://did:plc:xzaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/y",
        DID,
        true,
    )
    .await
    .unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM subject_record_state")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 1);
}

async fn set_instance(pool: &PgPool, ago: TimeDelta) -> InstanceClock {
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         VALUES ($1, jsonb_build_object('since', clock_timestamp() - $2::interval), clock_timestamp())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
    )
    .bind(INSTANCE_KEY)
    .bind(format!("{} seconds", ago.num_seconds()))
    .execute(pool)
    .await
    .unwrap();
    InstanceClock::load(pool).await.unwrap()
}

async fn set_uri(pool: &PgPool, ago: TimeDelta) {
    sqlx::query(
        "INSERT INTO subject_record_state (uri, did, e5_failing_since)
         VALUES ($1, $2, clock_timestamp() - $3::interval)
         ON CONFLICT (uri) DO UPDATE SET e5_failing_since = EXCLUDED.e5_failing_since",
    )
    .bind(uri())
    .bind(DID)
    .bind(format!("{} seconds", ago.num_seconds()))
    .execute(pool)
    .await
    .unwrap();
}

/// The 30-minute predicate on the database clock.
async fn check_open_predicate(pool: &PgPool) {
    let mut c = pool.acquire().await.unwrap();
    let u = uri();
    let none = InstanceClock::default();
    assert!(
        !fallback_open(&mut c, &none, &u, false, false)
            .await
            .unwrap()
    );
    assert!(
        fallback_open(&mut c, &none, &u, true, false).await.unwrap(),
        "e5 absent"
    );
    assert!(
        fallback_open(&mut c, &none, &u, false, true).await.unwrap(),
        "capture read"
    );
    // Instance clock just under / just over 30 minutes (a 5-minute host
    // skew would flip either if the host clock were used).
    let young = set_instance(pool, TimeDelta::minutes(29)).await;
    assert!(
        !fallback_open(&mut c, &young, &u, false, false)
            .await
            .unwrap()
    );
    let old = set_instance(pool, TimeDelta::minutes(31)).await;
    assert!(fallback_open(&mut c, &old, &u, false, false).await.unwrap());
    // The URI clock alone.
    set_uri(pool, TimeDelta::minutes(29)).await;
    assert!(
        !fallback_open(&mut c, &none, &u, false, false)
            .await
            .unwrap()
    );
    set_uri(pool, TimeDelta::minutes(31)).await;
    assert!(
        fallback_open(&mut c, &none, &u, false, false)
            .await
            .unwrap()
    );
}

#[crate::testing::cairn_test]
async fn the_fallback_opens_after_30_minutes(pool: PgPool) {
    check_open_predicate(&pool).await;
    let t = Utc::now();
    assert_eq!(fallback_open_at(None, None), None);
    assert_eq!(
        fallback_open_at(Some(t), Some(t - TimeDelta::minutes(5))),
        Some(t - TimeDelta::minutes(5) + OPEN_AFTER)
    );
    assert_eq!(fallback_open_at(None, Some(t)), Some(t + OPEN_AFTER));
}

#[crate::testing::cairn_test]
async fn the_open_predicate_on_a_skewed_host(pool: PgPool) {
    let url = crate::testing::db_url(&pool).await;
    for offset in skew::SKEWS {
        sqlx::query("TRUNCATE service_state, subject_record_state")
            .execute(&pool)
            .await
            .unwrap();
        skew::run_skewed("model::snapshot::e5::tests::skewed_child", offset, &url);
    }
}

#[tokio::test]
#[ignore = "run by the_open_predicate_on_a_skewed_host in a child process"]
async fn skewed_child() {
    let Some((url, offset)) = skew::child_env() else {
        return;
    };
    let pool = crate::db::connect(&url).await.unwrap();
    skew::assert_skewed(&pool, offset).await;
    check_open_predicate(&pool).await;
    // A clock set now is the database's time.
    let before = db_now(&pool).await;
    sqlx::query("DELETE FROM service_state WHERE key = $1")
        .bind(INSTANCE_KEY)
        .execute(&pool)
        .await
        .unwrap();
    let clock = InstanceClock::load(&pool).await.unwrap();
    clock.record(&pool, false).await.unwrap();
    let after = db_now(&pool).await;
    skew::assert_db_time(clock.since().unwrap(), before, after);
    skew::ok();
}

// ---------------------------------------------------------------------------
// The probe
// ---------------------------------------------------------------------------

#[crate::testing::cairn_test]
async fn the_probe(pool: PgPool) {
    let index = SlowIndex::new(Duration::ZERO, IndexAnswer::NotFound { degraded: false });
    let clock = InstanceClock::load(&pool).await.unwrap();
    // Not sent while the clock is clear.
    assert_eq!(
        probe_once(&pool, &clock, &index, SERVICE, false)
            .await
            .unwrap(),
        None
    );
    clock.record(&pool, false).await.unwrap();
    // Not sent under e5 = "absent".
    assert_eq!(
        probe_once(&pool, &clock, &index, SERVICE, true)
            .await
            .unwrap(),
        None
    );
    assert!(index.calls.lock().unwrap().is_empty());
    // A failed probe keeps the clock.
    *index.answer.lock().unwrap() = IndexAnswer::Failed("503".into());
    let since = clock.since();
    assert_eq!(
        probe_once(&pool, &clock, &index, SERVICE, false)
            .await
            .unwrap(),
        Some(false)
    );
    assert_eq!(clock.since(), since);
    // A RecordNotFound (healthy E5) clears it.
    *index.answer.lock().unwrap() = IndexAnswer::NotFound { degraded: false };
    assert_eq!(
        probe_once(&pool, &clock, &index, SERVICE, false)
            .await
            .unwrap(),
        Some(true)
    );
    assert_eq!(clock.since(), None);
    assert_eq!(
        *index.calls.lock().unwrap(),
        [
            "at://did:web:mod.example/tools.kryphocron.feed.postPrivate/2222222222222",
            "at://did:web:mod.example/tools.kryphocron.feed.postPrivate/2222222222222"
        ]
    );
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM subject_record_state")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0, "the probe writes no subject_record_state row");
}

// ---------------------------------------------------------------------------
// The budget (paused clock; no database)
// ---------------------------------------------------------------------------

fn input<'a>(u: &'a str, host: &'a Url) -> ChainInput<'a> {
    ChainInput {
        pds_host: Some(host),
        ..ChainInput::new(u, DID, POST_PRIVATE, "3kp", true, &[])
    }
}

#[tokio::test(start_paused = true)]
async fn intake_capture_caps_e5_at_3_s_and_resolves_beside_it() {
    let u = uri();
    let host = Url::parse(PDS).unwrap();
    let v = value(1);
    let index = SlowIndex::new(
        Duration::from_secs(60),
        IndexAnswer::NotFound { degraded: false },
    );
    let pds = SlowPds {
        delay: Duration::from_millis(100),
        answer: pds_version(&v),
        started: Mutex::default(),
    };
    let budget = RequestBudget::start();
    // E1 took 5 s already.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let t0 = Instant::now();
    let inp = ChainInput {
        capture: true,
        deadline: Some(budget.deadline()),
        e5_cap: e5_cap(true, true),
        ..input(&u, &host)
    };
    let resolve = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        Some(host.clone())
    };
    let out = read_sources_resolving(&inp, &index, &pds, &NoAppview, resolve).await;
    assert!(matches!(
        out.answers[0],
        Answer::Index(IndexAnswer::Failed(_))
    ));
    assert!(
        matches!(&out.answers[1], Answer::Pds(r, Some(PdsReason::Fallback)) if matches!(r.outcome, RecordAnswer::Version(_)))
    );
    // E5 cut at 3 s; the DID resolved meanwhile; the PDS read started then.
    assert_eq!(pds.started.lock().unwrap()[0] - t0, Duration::from_secs(3));
    assert!(out.completed);
    assert!(budget.remaining() >= Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn a_read_past_the_budget_is_a_failed_read() {
    let u = uri();
    let host = Url::parse(PDS).unwrap();
    let index = SlowIndex::new(
        Duration::from_secs(60),
        IndexAnswer::NotFound { degraded: false },
    );
    let pds = SlowPds {
        delay: Duration::from_secs(60),
        answer: pds_version(&value(1)),
        started: Mutex::default(),
    };
    let budget = RequestBudget::start();
    let inp = ChainInput {
        fallback_open: true,
        deadline: Some(budget.deadline()),
        e5_cap: e5_cap(true, false),
        ..input(&u, &host)
    };
    let out = read_sources(&inp, &index, &pds, &NoAppview).await;
    // E5 had 5 s, the PDS the remaining 5 s, both cut.
    assert_eq!(
        pds.started.lock().unwrap()[0] - (budget.deadline() - REQUEST_BUDGET),
        E5_CAP_OPEN
    );
    assert_eq!(Instant::now(), budget.deadline());
    assert!(
        matches!(&out.answers[1], Answer::Pds(r, _) if matches!(r.outcome, RecordAnswer::Failed(_)))
    );
    assert!(!out.completed);
    assert_eq!(budget.e1(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn the_pds_waits_only_for_did_resolution() {
    let u = uri();
    let host = Url::parse(PDS).unwrap();
    let index = SlowIndex::new(
        Duration::from_secs(2),
        IndexAnswer::NotFound { degraded: false },
    );
    let pds = SlowPds {
        delay: Duration::ZERO,
        answer: pds_version(&value(1)),
        started: Mutex::default(),
    };
    let t0 = Instant::now();
    let resolve = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        Some(host.clone())
    };
    let inp = input(&u, &host);
    read_sources_resolving(&inp, &index, &pds, &NoAppview, resolve).await;
    assert_eq!(
        pds.started.lock().unwrap()[0] - t0,
        Duration::from_secs(2),
        "concurrent, not 4 s"
    );
}

#[tokio::test(start_paused = true)]
async fn e5_absent_reads_only_the_pds_as_the_fallback() {
    let u = uri();
    let host = Url::parse(PDS).unwrap();
    let index = SlowIndex::new(Duration::ZERO, IndexAnswer::NotFound { degraded: false });
    let pds = SlowPds {
        delay: Duration::ZERO,
        answer: pds_version(&value(1)),
        started: Mutex::default(),
    };
    let inp = ChainInput {
        e5_absent: true,
        ..input(&u, &host)
    };
    let out = read_sources(&inp, &index, &pds, &NoAppview).await;
    assert!(index.calls.lock().unwrap().is_empty());
    assert!(matches!(
        &out.answers[..],
        [Answer::Pds(_, Some(PdsReason::Fallback))]
    ));
}

fn live_only(cid: &str, degraded: bool) -> IndexAnswer {
    IndexAnswer::Versions {
        versions: vec![],
        live: Some(IndexLive {
            cid: cid.into(),
            at: Utc::now() - TimeDelta::hours(1),
            tracking: None,
        }),
        degraded,
    }
}

#[tokio::test(start_paused = true)]
async fn versions_empty_with_live_reads_the_pds_only_on_a_capture() {
    let u = uri();
    let host = Url::parse(PDS).unwrap();
    let index = SlowIndex::new(Duration::ZERO, live_only("bafylive", false));
    let pds = SlowPds {
        delay: Duration::ZERO,
        answer: pds_version(&value(1)),
        started: Mutex::default(),
    };
    let out = read_sources(&input(&u, &host), &index, &pds, &NoAppview).await;
    assert!(out.completed);
    assert!(pds.started.lock().unwrap().is_empty(), "not a no-record");
    let cap = ChainInput {
        capture: true,
        ..input(&u, &host)
    };
    let out = read_sources(&cap, &index, &pds, &NoAppview).await;
    assert!(matches!(
        &out.answers[1],
        Answer::Pds(_, Some(PdsReason::Capture))
    ));
}

// ---------------------------------------------------------------------------
// What the fallback writes, and answers that are not final
// ---------------------------------------------------------------------------

async fn run(pool: &PgPool, inp: &ChainInput<'_>, index: &SlowIndex, pds: &SlowPds) -> ReadOutcome {
    let out = read_sources(inp, index, pds, &NoAppview).await;
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    tx.lock_uri(inp.uri).await.unwrap();
    apply_read(
        tx.conn(),
        inp,
        &out,
        true,
        &crate::testing::own_takedown_rule(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    out
}

async fn flags(pool: &PgPool) -> (bool, bool, Option<String>, Option<DateTime<Utc>>) {
    sqlx::query_as(
        "SELECT e5_reread_due, live_from_fallback, e5_last_state, e5_failing_since
         FROM subject_record_state WHERE uri = $1",
    )
    .bind(uri())
    .fetch_one(pool)
    .await
    .unwrap()
}

#[crate::testing::cairn_test]
async fn a_flagged_fallback_read_marks_the_uri(pool: PgPool) {
    let u = uri();
    let host = Url::parse(PDS).unwrap();
    let v = value(1);
    let index = SlowIndex::new(Duration::ZERO, IndexAnswer::Failed("503".into()));
    let pds = SlowPds {
        delay: Duration::ZERO,
        answer: pds_version(&v),
        started: Mutex::default(),
    };
    run(
        &pool,
        &ChainInput {
            fallback_open: true,
            ..input(&u, &host)
        },
        &index,
        &pds,
    )
    .await;
    let (prov, fb): (String, bool) =
        sqlx::query_as("SELECT provenance, e5_fallback FROM subject_snapshot WHERE uri = $1")
            .bind(&u)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((prov.as_str(), fb), ("author_pds", true));
    let f = flags(&pool).await;
    assert!(f.0 && f.1, "e5_reread_due and live_from_fallback");
    assert!(f.3.is_some(), "the URI clock counts the failed E5 read");
    // E5 recovers with a parsed answer: the URI clock clears; the fallback
    // marks stay for the re-read.
    *index.answer.lock().unwrap() = IndexAnswer::Versions {
        versions: vec![IndexVersion {
            cid: cid_of(&v),
            indexed_at: Utc::now(),
            value: Redacted(v.clone()),
        }],
        live: None,
        degraded: false,
    };
    run(&pool, &input(&u, &host), &index, &pds).await;
    let f = flags(&pool).await;
    assert_eq!(f.3, None);
    assert!(f.0);
    let fb: bool = sqlx::query_scalar("SELECT e5_fallback FROM subject_snapshot WHERE uri = $1")
        .bind(&u)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!fb, "E5 now serves it");
}

#[crate::testing::cairn_test]
async fn not_final_answers(pool: PgPool) {
    let u = uri();
    let host = Url::parse(PDS).unwrap();
    let pds = SlowPds {
        delay: Duration::ZERO,
        answer: RecordAnswer::NotFound,
        started: Mutex::default(),
    };
    // versions: [] with live: live applied, e5_last_state = live.cid, no
    // version stored, no PDS read.
    let index = SlowIndex::new(Duration::ZERO, live_only("bafylive", false));
    let out = run(&pool, &input(&u, &host), &index, &pds).await;
    assert!(!out.degraded);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM subject_snapshot")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
    assert!(pds.started.lock().unwrap().is_empty());
    let mut c = pool.acquire().await.unwrap();
    assert_eq!(
        live_state(&mut c, &u)
            .await
            .unwrap()
            .unwrap()
            .current_cid
            .as_deref(),
        Some("bafylive")
    );
    assert_eq!(flags(&pool).await.2.as_deref(), Some("bafylive"));
    // A degraded RecordNotFound: parsed (clock clear), not final: no
    // not_held, and the outcome says so.
    *index.answer.lock().unwrap() = IndexAnswer::NotFound { degraded: true };
    let out = run(&pool, &input(&u, &host), &index, &pds).await;
    assert!(out.degraded);
    assert_eq!(flags(&pool).await.2.as_deref(), Some("bafylive"));
    // A plain RecordNotFound writes not_held.
    *index.answer.lock().unwrap() = IndexAnswer::NotFound { degraded: false };
    run(&pool, &input(&u, &host), &index, &pds).await;
    assert_eq!(flags(&pool).await.2.as_deref(), Some("not_held"));
}

#[crate::testing::cairn_test]
async fn a_degraded_answer_never_clears_live_from_fallback(pool: PgPool) {
    let u = uri();
    let host = Url::parse(PDS).unwrap();
    let v = value(2);
    let pds = SlowPds {
        delay: Duration::ZERO,
        answer: pds_version(&v),
        started: Mutex::default(),
    };
    let index = SlowIndex::new(Duration::ZERO, IndexAnswer::NotFound { degraded: false });
    run(&pool, &input(&u, &host), &index, &pds).await; // PDS live state, marker set
    assert!(flags(&pool).await.1);
    // An agreeing but degraded E5 live state leaves the marker.
    let later = db_now(&pool).await + TimeDelta::minutes(1);
    *index.answer.lock().unwrap() = IndexAnswer::Versions {
        versions: vec![],
        live: Some(IndexLive {
            cid: cid_of(&v),
            at: later,
            tracking: None,
        }),
        degraded: true,
    };
    run(&pool, &input(&u, &host), &index, &pds).await;
    assert!(flags(&pool).await.1);
    // The same answer not degraded clears it.
    *index.answer.lock().unwrap() = live_only(&cid_of(&v), false);
    if let IndexAnswer::Versions { live: Some(l), .. } = &mut *index.answer.lock().unwrap() {
        l.at = later;
    }
    run(&pool, &input(&u, &host), &index, &pds).await;
    assert!(!flags(&pool).await.1);
}
