//! The subject screen: a kryphocron post's versions show clear fields
//! only in the history (the refresh's included) while its Post card shows it
//! decoded,
//! each report status in words, labels marked by labeler, prism's
//! restore state and notes, the capture lines only while a takedown stands,
//! the hosting log, the purge line, and the refresh's 5-minute pace.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::Utc;
use futures_util::future::BoxFuture;
use serde_json::json;
use sqlx::PgPool;
use url::Url;

use super::kryphocron_tests::file_report;
use super::oauth::{Client, EcKey};
use super::service::UiService;
use super::*;
use crate::auth::roles::{Role, add_member};
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::ManualClock;
use crate::error::XrpcError;
use crate::model::record::{encode_block, value_from_json};
use crate::model::subject::Subject;
use crate::testing::config_with;
use crate::testing::fixtures::{EventFixture, LabelFixture, TestSubject, VersionFixture};

const AUTHOR: &str = "did:plc:subjectauthorzaaaaaaaaaa";
const MEMBER: &str = "did:plc:triageviewerzaaaaaaaaaaa";
const CID_A: &str = "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm";
const CID_B: &str = "bafyreic2r5sxsrvookhn3tduwrsrzc7ymhq2e3mulvm45lurw5k7iwtkey";
const SECRET_TEXT: &str = "SECRET-WORDS-IN-TEXT";
const SECRET_BYTES_B64: &str = "U0VDUkVULUJZVEVT"; // "SECRET-BYTES"

#[derive(Debug)]
struct NoE1;

impl crate::model::scope::MembershipSource for NoE1 {
    async fn memberships(
        &self,
        _dids: &[String],
        _caller: crate::model::scope::E1Caller,
    ) -> Result<crate::model::scope::Memberships, crate::model::scope::E1Failed> {
        Err(crate::model::scope::E1Failed)
    }
}

/// Counts refreshes; writes nothing.
#[derive(Debug, Default)]
struct Counting(AtomicUsize);

impl UiService for Counting {
    fn refresh<'a>(&'a self, _subject: &'a Subject) -> BoxFuture<'a, Result<bool, XrpcError>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(true) })
    }

    fn emit(
        &self,
        _role: crate::auth::roles::Grants,
        _ev: crate::model::events::Event,
        _raw_cids: Vec<String>,
    ) -> BoxFuture<'_, Result<i64, XrpcError>> {
        Box::pin(async { Err(XrpcError::internal()) })
    }
}

struct Env {
    addr: std::net::SocketAddr,
    http: reqwest::Client,
    cookie: String,
    kryphocron_labeler: String,
    public_labeler: String,
    counting: Arc<Counting>,
}

async fn env(pool: &PgPool) -> Env {
    let loaded = config_with("postgres://u@h/d", "/k", "");
    let http = HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    });
    let resolver = DidResolver::with(
        http.clone(),
        Url::parse("http://127.0.0.1:9").unwrap(),
        Arc::new(ManualClock::at(Utc::now())),
    );
    let client = Arc::new(Client::new(
        &loaded.config,
        EcKey::from_bytes(&[9u8; 32]).unwrap(),
    ));
    let (_watcher, scope) =
        crate::model::scope::ScopeWatcher::new(pool.clone(), Arc::new(NoE1), None);
    let counting = Arc::new(Counting::default());
    let state = UiState {
        pool: pool.clone(),
        flows: Flows::new(client, http, resolver),
        status: StatusSources {
            scope,
            prism: None,
            relays: Arc::new(crate::relay::RelayStatus::new(false)),
            started: tokio::time::Instant::now(),
            doc_check: None,
            keys: None,
        },
        reasons: crate::model::reasons::ReasonList::default_list().into(),
        service_did: loaded.config.service.did.as_str().to_owned(),
        kryphocron_labeler_did: loaded.config.kryphocron_labeler.did.as_str().to_owned(),
        public_sources: Arc::new(loaded.config.snapshot.public_sources.clone()),
        service: Some(counting.clone()),
        refresh_gate: Arc::default(),
        panel: Arc::default(),
        media: crate::media::Media::default(),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router(state)).await;
    });
    add_member(pool, MEMBER, Role::Triage).await.unwrap();
    let token = session::create(pool, MEMBER).await.unwrap();
    Env {
        addr,
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        cookie: format!("{}={token}", session::COOKIE),
        kryphocron_labeler: loaded.config.kryphocron_labeler.did.as_str().to_owned(),
        public_labeler: loaded.config.service.did.as_str().to_owned(),
        counting,
    }
}

impl Env {
    /// `(status, cache-control, body)`.
    async fn get(&self, path: &str, subject: &str) -> (u16, String, String) {
        let r = self
            .http
            .get(format!("http://{}{path}", self.addr))
            .query(&[("subject", subject)])
            .header("cookie", &self.cookie)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        let cc = r
            .headers()
            .get("cache-control")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        (status, cc, unescape(&r.text().await.unwrap()))
    }
}

fn unescape(s: &str) -> String {
    s.replace("&#x2f;", "/")
        .replace("&#x27;", "'")
        .replace("&#x60;", "`")
        .replace("&quot;", "\"")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn cbor(v: serde_json::Value) -> Vec<u8> {
    encode_block(&value_from_json(&v).unwrap()).unwrap()
}

async fn exec(pool: &PgPool, sql: &str) {
    sqlx::query(sql).execute(pool).await.unwrap();
}

async fn status_row(pool: &PgPool, s: &TestSubject, takendown: bool) {
    sqlx::query(
        "INSERT INTO moderation_subject_status
             (did, record_path, review_state, takendown, created_at, updated_at)
         VALUES ($1, $2, 'open', $3, clock_timestamp(), clock_timestamp())",
    )
    .bind(&s.did)
    .bind(&s.record_path)
    .bind(takendown)
    .execute(pool)
    .await
    .unwrap();
}

/// A time as the screen writes it.
fn time(t: &str) -> String {
    super::times::html(t)
}

/// The history of what cairn captured carries no gated field, in
/// either stored form; the clear fields are shown, marked encoder-asserted,
/// with the fallback and reported marks. The screen's Post card shows the
/// newest version decoded.
#[crate::testing::cairn_test]
async fn a_kryphocron_posts_versions_show_clear_fields_only(pool: PgPool) {
    let e = env(&pool).await;
    let post = TestSubject::kryphocron_post(AUTHOR, "3kkryphocron2");
    let uri = post.uri().unwrap();
    let encoded = json!({
        "$type": "tools.kryphocron.feed.postPrivate",
        "encodedContent": {"$bytes": SECRET_BYTES_B64},
        "encodedContentCodec": "laquna/0.2",
        "facets": [{"secret": SECRET_TEXT}],
        "langs": ["en"],
        "createdAt": "2026-01-01T00:00:00Z"
    });
    let text_form = json!({
        "$type": "tools.kryphocron.feed.postPrivate",
        "text": SECRET_TEXT,
        "embed": {"$type": "app.bsky.embed.external", "external": {"uri": "https://x.example", "title": SECRET_TEXT, "description": ""}},
        "audienceList": "at://did:plc:subjectauthorzaaaaaaaaaa/tools.kryphocron.graph.list/3kaud",
        "createdAt": "2026-01-02T00:00:00Z"
    });
    VersionFixture::new(&post, CID_A)
        .value(cbor(encoded))
        .insert(&pool)
        .await;
    VersionFixture::new(&post, CID_B)
        .value(cbor(text_form))
        .fallback()
        .insert(&pool)
        .await;
    let report = EventFixture::new("modEventReport", &post)
        .cid(CID_A)
        .report_type("tools.ozone.report.defs#reasonOther")
        .insert(&pool)
        .await;
    sqlx::query(
        "INSERT INTO report_snapshot (event_id, uri, reported_cid, status)
         VALUES ($1, $2, $3, 'matched')",
    )
    .bind(report)
    .bind(&uri)
    .bind(CID_A)
    .execute(&pool)
    .await
    .unwrap();

    for path in ["/ui/subject", "/ui/subject/refresh"] {
        let (status, cc, body) = e.get(path, &uri).await;
        assert_eq!(status, 200, "{path}: {body}");
        assert_eq!(cc, "no-store");
        let at = body.find("What cairn captured").expect(path);
        let history = &body[at..];
        for secret in [SECRET_TEXT, SECRET_BYTES_B64, "SECRET-BYTES", "x.example"] {
            assert!(!history.contains(secret), "{path} leaks {secret}");
        }
        if path == "/ui/subject" {
            let card = &body[..at];
            assert!(
                card.contains(SECRET_TEXT),
                "the Post card decodes it: {card}"
            );
            assert!(card.contains("x.example"), "{card}");
        } else {
            assert!(
                !body.contains(SECRET_TEXT),
                "the refresh is the history only"
            );
        }
        assert!(body.contains("Clear fields, as the encoder asserts them"));
        assert!(!body.contains("Held for a reveal"));
        assert!(body.contains("laquna/0.2") && body.contains("2026-01-02T00:00:00Z"));
        assert!(
            body.contains("tools.kryphocron.graph.list/3kaud"),
            "audienceList is clear"
        );
        assert!(body.contains("from the author's PDS; not (yet) in prism's index"));
        assert_eq!(
            body.matches("not (yet) in prism's index").count(),
            1,
            "only the flagged version"
        );
        assert_eq!(body.matches("<strong>reported</strong>").count(), 1);
    }
}

/// Each non-matched status in its words, the relay log's
/// evidence after a `not_found` report, the changed mark and the live state.
#[crate::testing::cairn_test]
async fn each_report_status_is_stated_in_its_words(pool: PgPool) {
    let e = env(&pool).await;
    let post = TestSubject::public_post(AUTHOR, "3kpublic22222");
    let uri = post.uri().unwrap();
    VersionFixture::new(&post, CID_B).insert(&pool).await;
    sqlx::query("INSERT INTO subject_record_state (uri, did, current_cid) VALUES ($1, $2, $3)")
        .bind(&uri)
        .bind(AUTHOR)
        .bind(CID_B)
        .execute(&pool)
        .await
        .unwrap();
    for (status, cid, ended) in [
        ("not_found", Some("bafyreportedcid"), false),
        ("unavailable", None, true),
        ("unavailable", None, false),
    ] {
        let mut ev = EventFixture::new("modEventReport", &post)
            .report_type("tools.ozone.report.defs#reasonOther");
        if let Some(c) = cid {
            ev = ev.cid(c);
        }
        let id = ev.insert(&pool).await;
        sqlx::query(
            "INSERT INTO report_snapshot (event_id, uri, reported_cid, status, next_attempt_at)
             VALUES ($1, $2, $3, $4, CASE WHEN $5 THEN 'infinity'::timestamptz
                                          ELSE clock_timestamp() END)",
        )
        .bind(id)
        .bind(&uri)
        .bind(cid)
        .bind(status)
        .bind(ended)
        .execute(&pool)
        .await
        .unwrap();
    }
    // A relay update after the reports (stored-unverified) and one refused.
    sqlx::query(
        "INSERT INTO hosting_event (did, uri, kind, op, cid, rev, relay, seq, received_at, verification)
         VALUES ($1, $2, 'record', 'update', 'bafyrelaycid', '3kaaaaaaaaa22', 'wss://r.example', 1,
                 clock_timestamp() + interval '1 second', NULL),
                ($1, $2, 'record', 'update', 'bafyrefusedcid', '3kaaaaaaaaa23', 'wss://r.example', 2,
                 clock_timestamp() + interval '1 second', 'bad_signature')",
    )
    .bind(AUTHOR)
    .bind(&uri)
    .execute(&pool)
    .await
    .unwrap();
    let (_, _, body) = e.get("/ui/subject", &uri).await;
    assert!(
        body.contains("The reported version (CID bafyreportedcid) was not captured."),
        "{body}"
    );
    assert!(body.contains("per the relay log (unverified): edited at"));
    assert!(body.contains("CID bafyrelaycid"));
    assert_eq!(
        body.matches("<p class=\"relay-after\">").count(),
        1,
        "a refused row is not listed beside the status"
    );
    assert!(body.contains("cairn has stopped retrying"));
    assert!(body.contains("cairn is still trying"));
    assert!(body.contains("· changed since"));
    assert!(body.contains(&format!("Live state: current version {CID_B}")));
    // The hosting log lists both rows, each worded by its class.
    assert!(body.contains("edited at") && body.contains("content not captured (unverified)"));
    assert!(
        body.contains("(rejected: did not verify against the"),
        "{body}"
    );
    assert!(body.contains("· via wss://r.example"));
    // The versions list's marker.
    exec(
        &pool,
        "UPDATE subject_snapshot SET commit_proof = 'unverified',
             commit_proof_reason = 'identity_unavailable'",
    )
    .await;
    let (_, _, body) = e.get("/ui/subject", &uri).await;
    assert!(
        body.contains("Unverified relay copy (cairn could not resolve the author"),
        "{body}"
    );

    // `gone`, with the PDS deletion's time.
    exec(
        &pool,
        "UPDATE subject_record_state SET current_cid = NULL,
             deleted_at = '2026-03-04T05:06:07Z'",
    )
    .await;
    let gone = EventFixture::new("modEventReport", &post)
        .report_type("tools.ozone.report.defs#reasonOther")
        .insert(&pool)
        .await;
    sqlx::query("INSERT INTO report_snapshot (event_id, uri, status) VALUES ($1, $2, 'gone')")
        .bind(gone)
        .bind(&uri)
        .execute(&pool)
        .await
        .unwrap();
    let (_, _, body) = e.get("/ui/subject", &uri).await;
    assert!(body.contains("The post was deleted before cairn captured any version of it."));
    assert!(body.contains(&format!(
        "Found deleted at the author's PDS at {}.",
        time("2026-03-04T05:06:07Z")
    )));
    assert!(body.contains(&format!(
        "Live state: deleted (found deleted at the author's PDS at {})",
        time("2026-03-04T05:06:07Z")
    )));
}

/// Each label marked by its labeler; prism's latest answer, the failing
/// line, a note; the purge line; account events.
#[crate::testing::cairn_test]
async fn labels_restore_state_notes_purge_and_account_events(pool: PgPool) {
    let e = env(&pool).await;
    let post = TestSubject::kryphocron_post(AUTHOR, "3kkryphocron3");
    let uri = post.uri().unwrap();
    let now = Utc::now();
    LabelFixture::new(&e.kryphocron_labeler, &uri, "!hide", now)
        .insert(&pool)
        .await;
    LabelFixture::new(&e.public_labeler, &uri, "spam", now)
        .insert(&pool)
        .await;
    let negated = LabelFixture::new(&e.public_labeler, &uri, "gone-label", now)
        .insert(&pool)
        .await;
    LabelFixture::new(&e.public_labeler, &uri, "gone-label", now)
        .negation()
        .insert(&pool)
        .await;
    sqlx::query(
        "INSERT INTO prism_reindex_check
             (subject_did, subject_uri, negation_label_id, due_at, negated_at, prism_state,
              prism_last_answer, prism_changed_at, prism_next_attempt_at, prism_read_at,
              prism_asked_at, prism_failing_since)
         VALUES ($1, $2, $3, clock_timestamp(), clock_timestamp() - interval '3 hours',
                 'restoring', 'failed', '2026-05-06T07:08:09Z', '2026-05-06T08:00:00Z',
                 clock_timestamp(), clock_timestamp() - interval '1 second',
                 clock_timestamp() - interval '2 hours')",
    )
    .bind(AUTHOR)
    .bind(&uri)
    .bind(negated)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO prism_reindex_note
             (subject_did, subject_uri, cause, verified, event_id_at_write, created_at,
              prism_last_answer)
         VALUES ($1, $2, 'prism_abandoned', true, 0, clock_timestamp(), 'takedown')",
    )
    .bind(AUTHOR)
    .bind(&uri)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO tracked_account (did, purged_at) VALUES ($1, '2026-07-08T09:10:11Z')")
        .bind(AUTHOR)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO hosting_event (did, kind, status, active, relay, seq, received_at, event_time)
         VALUES ($1, 'account', 'deleted', false, 'wss://r.example', 3, clock_timestamp(),
                 '2026-07-01T00:00:00Z')",
    )
    .bind(AUTHOR)
    .execute(&pool)
    .await
    .unwrap();

    let (status, _, body) = e.get("/ui/subject", &uri).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("!hide (kryphocron labeler)"), "{body}");
    assert!(body.contains("spam (public labeler)"));
    assert!(
        !body.contains("gone-label"),
        "a negated label is not current"
    );
    assert!(body.contains(&format!(
        "prism: restoring since {}, last answer “failed”, next attempt {}",
        time("2026-05-06T07:08:09Z"),
        time("2026-05-06T08:00:00Z")
    )));
    assert!(body.contains(reindex_failing()));
    assert!(body.contains("prism gave up re-fetching this subject"));
    assert!(body.contains("prism's last answer “takedown”"));
    assert!(body.contains(&format!(
        "The account's data was purged on {} after the account was deleted.",
        time("2026-07-08T09:10:11Z")
    )));
    assert!(body.contains(&format!(
        "account deleted (active: no) at {} (frame time)",
        time("2026-07-01T00:00:00Z")
    )));

    // prism could not be asked: asked after the last read, no answer yet.
    exec(
        &pool,
        "UPDATE prism_reindex_check SET prism_state = NULL, prism_last_answer = NULL,
             prism_changed_at = NULL, prism_next_attempt_at = NULL, prism_read_at = NULL",
    )
    .await;
    let (_, _, body) = e.get("/ui/subject", &uri).await;
    assert!(body.contains("prism could not be asked"));
}

fn reindex_failing() -> &'static str {
    crate::reindex::PRISM_RESTORE_FAILING
}

/// The capture lines show only while a takedown of the record (or its
/// account) stands.
#[crate::testing::cairn_test]
async fn the_capture_lines_show_only_while_a_takedown_stands(pool: PgPool) {
    let e = env(&pool).await;
    let post = TestSubject::public_post(AUTHOR, "3kcapture2222");
    let uri = post.uri().unwrap();
    VersionFixture::new(&post, CID_A).insert(&pool).await;
    sqlx::query(
        "INSERT INTO subject_record_state
             (uri, did, takedown_capture, takedown_capture_at, takedown_capture_pds)
         VALUES ($1, $2, 'failed', clock_timestamp(), 'failed')",
    )
    .bind(&uri)
    .bind(AUTHOR)
    .execute(&pool)
    .await
    .unwrap();
    status_row(&pool, &post, false).await;
    let (_, _, body) = e.get("/ui/subject", &uri).await;
    assert!(
        !body.contains("Not captured before takedown"),
        "no takedown stands"
    );
    exec(
        &pool,
        "UPDATE moderation_subject_status SET takendown = true",
    )
    .await;
    let (_, _, body) = e.get("/ui/subject", &uri).await;
    assert!(body.contains(
        "Not captured before takedown; cairn holds only the versions it captured earlier (the newest from"
    ));
    assert!(body.contains("The author's PDS could not be read before the takedown"));
    // The account's takedown stands for the record too.
    exec(
        &pool,
        "UPDATE moderation_subject_status SET takendown = false",
    )
    .await;
    status_row(&pool, &TestSubject::account(AUTHOR), true).await;
    let (_, _, body) = e.get("/ui/subject", &uri).await;
    assert!(body.contains("Not captured before takedown"));
}

/// The refresh reads the sources at most once per 5 minutes per
/// subject; the screen itself never reads them. A bad subject is `400`.
#[crate::testing::cairn_test]
async fn the_refresh_reads_at_most_once_per_five_minutes(pool: PgPool) {
    let e = env(&pool).await;
    let post = TestSubject::public_post(AUTHOR, "3krefresh2222");
    let uri = post.uri().unwrap();
    let (s, _, _) = e.get("/ui/subject", &uri).await;
    assert_eq!(s, 200);
    assert_eq!(
        e.counting.0.load(Ordering::SeqCst),
        0,
        "the screen reads nothing"
    );
    let (s, _, body) = e.get("/ui/subject/refresh", &uri).await;
    assert_eq!(s, 200);
    assert!(
        body.starts_with("<div id=\"subject-panel\""),
        "the panel alone"
    );
    e.get("/ui/subject/refresh", &uri).await;
    assert_eq!(e.counting.0.load(Ordering::SeqCst), 1, "once in 5 minutes");
    e.get("/ui/subject/refresh", AUTHOR).await;
    assert_eq!(e.counting.0.load(Ordering::SeqCst), 2, "another subject");
    let (s, _, _) = e.get("/ui/subject", "not-a-subject").await;
    assert_eq!(s, 400);
}

/// Once the E5 re-read has stopped the
/// screen says which limit was reached (`not_held`: prism's index does not
/// hold the record; a CID, or no parsed answer: the index still disagrees);
/// a new episode (the stop cleared) removes the note.
#[crate::testing::cairn_test]
async fn the_screen_says_which_reread_limit_was_reached(pool: PgPool) {
    let e = env(&pool).await;
    let post = TestSubject::kryphocron_post(AUTHOR, "3kstopped2222");
    let uri = post.uri().unwrap();
    sqlx::query(
        "INSERT INTO subject_record_state (uri, did, deleted_at, source, live_from_fallback)
         VALUES ($1, $2, clock_timestamp(), 'pds', true)",
    )
    .bind(&uri)
    .bind(AUTHOR)
    .execute(&pool)
    .await
    .unwrap();
    file_report(&pool, &uri).await;
    let (_, _, body) = e.get("/ui/subject", &uri).await;
    assert!(!body.contains("The E5 re-read stopped"), "not stopped yet");

    for (state, words) in [
        (Some("not_held"), subject::REREAD_NOT_HELD),
        (Some(CID_A), subject::REREAD_DISAGREES),
        (None, subject::REREAD_DISAGREES),
    ] {
        sqlx::query(
            "UPDATE subject_record_state
             SET e5_reread_stopped_at = '2026-05-06T07:08:09Z', e5_state_at_stop = $2
             WHERE uri = $1",
        )
        .bind(&uri)
        .bind(state)
        .execute(&pool)
        .await
        .unwrap();
        for path in ["/ui/subject", "/ui/subject/refresh"] {
            let (_, _, body) = e.get(path, &uri).await;
            assert!(
                body.contains(&format!(
                    "The E5 re-read stopped at {}: {words}.",
                    time("2026-05-06T07:08:09Z")
                )),
                "{state:?} {path}: {body}"
            );
        }
    }
    assert_eq!(
        subject::REREAD_NOT_HELD,
        "prism's index does not hold the record"
    );
    assert_eq!(
        subject::REREAD_DISAGREES,
        "the index still disagrees with the author's PDS"
    );

    exec(
        &pool,
        "UPDATE subject_record_state SET e5_reread_stopped_at = NULL, e5_state_at_stop = NULL",
    )
    .await;
    let (_, _, body) = e.get("/ui/subject", &uri).await;
    assert!(!body.contains("The E5 re-read stopped"), "a new episode");
}

/// An account whose membership ended: while the last read
/// could not reach the author's PDS because the DID did not resolve, the
/// screen says so beside the live state; a read that reached a PDS clears
/// the mark and the note.
#[crate::testing::cairn_test]
async fn the_screen_says_when_the_authors_did_no_longer_resolves(pool: PgPool) {
    let e = env(&pool).await;
    let post = TestSubject::kryphocron_post(AUTHOR, "3kunresolved2");
    let uri = post.uri().unwrap();
    sqlx::query(
        "INSERT INTO subject_record_state (uri, did, current_cid, source)
         VALUES ($1, $2, $3, 'pds')",
    )
    .bind(&uri)
    .bind(AUTHOR)
    .bind(CID_A)
    .execute(&pool)
    .await
    .unwrap();
    // Closed: no live state at all.
    let (_, _, body) = e.get("/ui/subject", &uri).await;
    assert!(!body.contains(CID_A), "{body}");
    file_report(&pool, &uri).await;
    let (_, _, body) = e.get("/ui/subject", &uri).await;
    assert!(!body.contains(subject::DID_UNRESOLVED), "resolves: {body}");
    exec(
        &pool,
        "UPDATE subject_record_state SET pds_unresolved_at = clock_timestamp()",
    )
    .await;
    for path in ["/ui/subject", "/ui/subject/refresh"] {
        let (_, _, body) = e.get(path, &uri).await;
        assert!(body.contains(subject::DID_UNRESOLVED), "{path}: {body}");
        assert!(body.contains(&format!("current version {CID_A}")), "{path}");
    }
    assert_eq!(
        subject::DID_UNRESOLVED,
        "the author's DID no longer resolves; the live state shown is the last one cairn learned"
    );
    exec(
        &pool,
        "UPDATE subject_record_state SET pds_unresolved_at = NULL",
    )
    .await;
    let (_, _, body) = e.get("/ui/subject", &uri).await;
    assert!(!body.contains(subject::DID_UNRESOLVED), "cleared");
}

/// The subject screen shows the session's selected
/// labeler's status and events only; the primary's by default.
#[crate::testing::cairn_test]
async fn the_subject_screen_shows_the_selected_labelers_case_space(pool: PgPool) {
    let e = env(&pool).await;
    let l2 = crate::testing::labelers::second_moderation_labeler(&pool).await;
    let account = TestSubject::account(AUTHOR);
    for (labeler, comment) in [(1_i64, "PRIMARY-STICKY"), (l2, "EU-STICKY")] {
        sqlx::query(
            "INSERT INTO moderation_subject_status
                 (did, record_path, review_state, comment, created_at, updated_at, labeler_id)
             VALUES ($1, '', 'open', $2, clock_timestamp(), clock_timestamp(), $3)",
        )
        .bind(AUTHOR)
        .bind(comment)
        .bind(labeler)
        .execute(&pool)
        .await
        .unwrap();
    }
    EventFixture::new("modEventComment", &account)
        .by("did:plc:primarymoderatorzaaaaaaa")
        .insert(&pool)
        .await;
    EventFixture::new("modEventComment", &account)
        .by("did:plc:eumoderatorzaaaaaaaaaaaa")
        .labeler(l2)
        .insert(&pool)
        .await;
    let (status, _, body) = e.get("/ui/subject", AUTHOR).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("sticky comment: PRIMARY-STICKY"), "{body}");
    assert!(body.contains("did:plc:primarymoderatorzaaaaaaa"));
    assert!(!body.contains("EU-STICKY"));
    assert!(!body.contains("did:plc:eumoderatorzaaaaaaaaaaaa"));
    // The viewer holds its role on L2 too.
    sqlx::query(
        "INSERT INTO member_role (member_did, labeler_id, role_id, disabled, granted_by, granted_at)
         SELECT member_did, $1, role_id, false, 'operator', clock_timestamp()
         FROM member_role WHERE labeler_id = 1
         ON CONFLICT DO NOTHING",
    )
    .bind(l2)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE ui_session SET labeler_id = $1")
        .bind(l2)
        .execute(&pool)
        .await
        .unwrap();
    let (status, _, body) = e.get("/ui/subject", AUTHOR).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("sticky comment: EU-STICKY"), "{body}");
    assert!(body.contains("did:plc:eumoderatorzaaaaaaaaaaaa"));
    assert!(!body.contains("PRIMARY-STICKY"));
    assert!(!body.contains("did:plc:primarymoderatorzaaaaaaa"));
}
