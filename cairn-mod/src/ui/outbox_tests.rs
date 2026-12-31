//! The Outbox screen and note resolution: rows grouped by state, a
//! released reversal's mark, frozen blob rows under their record row and
//! alone where they belong, the unmatched takedowns and joins as counts with
//! the latest few, the open notes and failing restores; Resolve needs a
//! moderator+, a reason and the CSRF token, and writes only the note.

use std::net::SocketAddr;
use std::sync::Arc;

use chrono::{TimeDelta, Utc};
use sqlx::PgPool;
use url::Url;

use super::oauth::{Client, EcKey};
use super::outbox::{CLOSED_BLOB, OutboxView, RELEASED_UNCONFIRMED, RESOLVE_PATH};
use super::*;
use crate::auth::roles::{Role, add_member};
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::ManualClock;
use crate::testing::config_with;
use crate::testing::fixtures::{EventFixture, OutboxFixture, TestSubject};
use crate::testing::log_capture::Capture;

const AUTHOR: &str = "did:plc:outboxauthorzaaaaaaaaaaa";
const MODERATOR: &str = "did:plc:outboxmoderatorzaaaaaaaa";
const TRIAGE: &str = "did:plc:outboxtriagezaaaaaaaaaaa";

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

struct Env {
    addr: SocketAddr,
    http: reqwest::Client,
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
        service: None,
        refresh_gate: Arc::default(),
        panel: Arc::default(),
        media: crate::media::Media::default(),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router(state)).await;
    });
    Env {
        addr,
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
    }
}

/// `(cookie, csrf)` of a new session.
async fn sign_in(pool: &PgPool, did: &str, role: Role) -> (String, String) {
    add_member(pool, did, role).await.unwrap();
    let token = session::create(pool, did).await.unwrap();
    (
        format!("{}={token}", session::COOKIE),
        session::csrf_of(&token),
    )
}

impl Env {
    async fn get(&self, cookie: &str, path: &str) -> (u16, String) {
        let r = self
            .http
            .get(format!("http://{}{path}", self.addr))
            .header("cookie", cookie)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        let body = r
            .text()
            .await
            .unwrap()
            .replace("&#x2f;", "/")
            .replace("&#x27;", "'")
            .replace("&#x60;", "`")
            .replace("&quot;", "\"")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&");
        (status, body)
    }

    async fn post(&self, cookie: &str, form: &[(&str, &str)]) -> (u16, String) {
        let r = self
            .http
            .post(format!("http://{}{RESOLVE_PATH}", self.addr))
            .header("cookie", cookie)
            .form(form)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        let loc = r
            .headers()
            .get("location")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        (status, loc)
    }
}

async fn exec(pool: &PgPool, sql: &str, id: i64) {
    sqlx::query(sql).bind(id).execute(pool).await.unwrap();
}

async fn gather(pool: &PgPool) -> OutboxView {
    let mut c = pool.acquire().await.unwrap();
    OutboxView::gather(&mut c, super::kryphocron_tests::MODERATOR)
        .await
        .unwrap()
}

/// A reversal event of `subject` naming `cids` (as its own
/// `subjectBlobCids`).
async fn reversal(pool: &PgPool, subject: &TestSubject, cids: &[&str]) {
    let id = EventFixture::new("modEventReverseTakedown", subject)
        .insert(pool)
        .await;
    sqlx::query("UPDATE moderation_event SET subject_blob_cids = $2 WHERE id = $1")
        .bind(id)
        .bind(cids.iter().map(|c| (*c).to_owned()).collect::<Vec<_>>())
        .execute(pool)
        .await
        .unwrap();
}

fn ids(lines: &[super::outbox::RowLine]) -> Vec<i64> {
    lines.iter().map(|l| l.id).collect()
}

/// Each row under its state,
/// confirmed rows only counted; a `dead` or `reconcile_failed` reversal
/// marked "label released, PDS not confirmed" (and only a reversal), each
/// failed row with its retry hint; a frozen blob row under the frozen
/// record row whose latest reversal named it (and not alone), under a
/// record row that is not frozen and alone, and alone when nothing names
/// it; the unmatched takedowns and joins as counts with the latest ten; the
/// failing restores after an hour only.
#[crate::testing::cairn_test]
async fn the_outbox_groups_rows_by_state(pool: PgPool) {
    let post = TestSubject::public_post(AUTHOR, "3koutboxr");
    let other = TestSubject::public_post(AUTHOR, "3koutboxs");
    let pending = OutboxFixture::account(AUTHOR).insert(&pool).await;
    let settled = OutboxFixture::account("did:plc:settledzaaaaaaaaaaaaaaaa")
        .confirmed(1, true)
        .insert(&pool)
        .await;
    let dead_reversal = OutboxFixture::account("did:plc:deadrevzaaaaaaaaaaaaaaaa")
        .applied(false)
        .insert(&pool)
        .await;
    exec(
        &pool,
        "UPDATE enforcement_outbox SET dead = true WHERE id = $1",
        dead_reversal,
    )
    .await;
    let failed_takedown = OutboxFixture::record(
        &other,
        "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm",
    )
    .target("did:web:other.example", "https://other.example")
    .insert(&pool)
    .await;
    exec(
        &pool,
        "UPDATE enforcement_outbox SET reconcile_failed = true WHERE id = $1",
        failed_takedown,
    )
    .await;
    // The frozen record row and its blob; a lifted record row (not frozen)
    // whose reversal named a frozen blob; a frozen blob nothing names.
    let frozen_record = OutboxFixture::record(
        &post,
        "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm",
    )
    .applied(false)
    .insert(&pool)
    .await;
    let under = OutboxFixture::blob(&post, "bafkunder")
        .applied(false)
        .insert(&pool)
        .await;
    let lifted = OutboxFixture::record(
        &other,
        "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm",
    )
    .applied(false)
    .confirmed(2, false)
    .insert(&pool)
    .await;
    let shared = OutboxFixture::blob(&other, "bafkshared")
        .applied(false)
        .insert(&pool)
        .await;
    let orphan = OutboxFixture::blob(&post, "bafkorphan")
        .applied(false)
        .insert(&pool)
        .await;
    for id in [frozen_record, under, shared, orphan] {
        exec(
            &pool,
            "UPDATE enforcement_outbox SET restore_frozen = true WHERE id = $1",
            id,
        )
        .await;
    }
    reversal(&pool, &post, &["bafkunder"]).await;
    reversal(&pool, &other, &["bafkshared"]).await;
    for n in 0..12 {
        sqlx::query(
            "INSERT INTO outbox_note (kind, did, event_id, pds_url, created_at)
             VALUES ('pds_target_unmatched', $1, $2, 'https://bsky.example', clock_timestamp())",
        )
        .bind(crate::testing::plc(&format!("offcommunity{n}")))
        .bind(i64::from(n) + 1)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO outbox_note (kind, did, uri, target_did, blob_cid, created_at)
         VALUES ('takedown_blob_joined', $1, $2, 'did:web:pds.example', 'bafkjoined',
                 clock_timestamp())",
    )
    .bind(AUTHOR)
    .bind(post.uri())
    .execute(&pool)
    .await
    .unwrap();
    for (did, since) in [
        ("did:plc:failinglongzaaaaaaaaaaaa", 2),
        ("did:plc:failingshortzaaaaaaaaaaa", 0),
    ] {
        sqlx::query(
            "INSERT INTO prism_reindex_check
                 (subject_did, negation_label_id, negated_at, due_at, prism_state,
                  prism_last_answer, prism_failing_since, prism_read_at)
             VALUES ($1, 0, clock_timestamp(), clock_timestamp(), 'restoring', 'failed',
                     clock_timestamp() - $2, clock_timestamp())",
        )
        .bind(did)
        .bind(TimeDelta::hours(since) + TimeDelta::minutes(10))
        .execute(&pool)
        .await
        .unwrap();
    }

    let v = gather(&pool).await;
    assert_eq!(ids(&v.pending), [pending]);
    assert_eq!(
        v.settled, 2,
        "the confirmed account row and the lifted record row"
    );
    assert!(!ids(&v.pending).contains(&settled));
    assert_eq!(ids(&v.dead), [dead_reversal]);
    assert_eq!(v.dead[0].mark, RELEASED_UNCONFIRMED);
    assert_eq!(v.dead[0].hint, format!("cairn admin retry {dead_reversal}"));
    assert_eq!(ids(&v.reconcile_failed), [failed_takedown]);
    assert!(
        v.reconcile_failed[0].mark.is_empty(),
        "a takedown is not a released reversal"
    );
    assert_eq!(
        v.reconcile_failed[0].hint,
        format!("cairn admin retry {failed_takedown}")
    );
    let groups: Vec<(i64, bool, Vec<i64>)> = v
        .frozen
        .iter()
        .map(|g| (g.head.id, g.head_frozen, ids(&g.blobs)))
        .collect();
    assert_eq!(
        groups,
        [
            (frozen_record, true, vec![under]),
            (lifted, false, vec![shared])
        ]
    );
    assert_eq!(
        v.frozen[0].head.hint,
        format!("cairn admin unfreeze {frozen_record}")
    );
    assert_eq!(ids(&v.frozen_alone), [shared, orphan]);
    assert_eq!(v.unmatched_count, 12);
    assert_eq!(v.unmatched.len(), 10);
    assert!(
        v.unmatched[0].contains("did:plc:offcommunityllzaaaaaaaaa"),
        "newest first"
    );
    assert_eq!(v.joined_count, 1);
    assert!(v.joined[0].contains("bafkjoined"));
    assert_eq!(v.failing, ["did:plc:failinglongzaaaaaaaaaaaa"]);

    // The page renders the same, for every role.
    let e = env(&pool).await;
    let (cookie, _) = sign_in(&pool, TRIAGE, Role::Triage).await;
    let (status, page) = e.get(&cookie, "/ui/outbox").await;
    assert_eq!(status, 200, "{page}");
    assert!(page.contains(RELEASED_UNCONFIRMED));
    assert!(page.contains(&format!("cairn admin unfreeze {orphan}")));
    assert!(page.contains("12 takedowns had no matching PDS target"));
    assert!(page.contains(crate::reindex::PRISM_RESTORE_FAILING));
}

async fn note(pool: &PgPool, did: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO prism_reindex_note (subject_did, cause, verified, event_id_at_write,
             created_at)
         VALUES ($1, 'prism_not_reindexed', false, 0, clock_timestamp()) RETURNING id",
    )
    .bind(did)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn resolved(pool: &PgPool, id: i64) -> (Option<String>, Option<String>) {
    sqlx::query_as("SELECT resolved_by, resolved_reason FROM prism_reindex_note WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The Outbox lists open notes with Resolve
/// for a moderator, not for triage; triage's POST is refused, as is one
/// without a reason or the CSRF token, each writing nothing; a moderator's
/// writes its DID and reason, logs `reindex_note_resolved`, and hides the
/// note; a second resolve is refused; from a subject screen it answers
/// back to that screen.
#[crate::testing::cairn_test]
async fn resolving_a_note_needs_a_moderator_and_a_reason(pool: PgPool) {
    let logs = Capture::default();
    let _guard = logs.install();
    let e = env(&pool).await;
    let id = note(&pool, AUTHOR).await;
    let (t_cookie, t_csrf) = sign_in(&pool, TRIAGE, Role::Triage).await;
    let (m_cookie, m_csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let (_, page) = e.get(&t_cookie, "/ui/outbox").await;
    assert!(page.contains(&format!("id=\"note-{id}\"")), "{page}");
    assert!(page.contains(crate::reindex::UNVERIFIED));
    assert!(!page.contains("resolve-form"), "no Resolve for triage");
    let (_, page) = e.get(&m_cookie, "/ui/outbox").await;
    assert!(page.contains("resolve-form"));

    let ids = id.to_string();
    let (status, _) = e
        .post(
            &t_cookie,
            &[("csrf", &t_csrf), ("id", &ids), ("reason", "checked")],
        )
        .await;
    assert_eq!(status, 403);
    let (status, _) = e
        .post(
            &m_cookie,
            &[("csrf", &m_csrf), ("id", &ids), ("reason", "  ")],
        )
        .await;
    assert_eq!(status, 400);
    let (status, _) = e
        .post(&m_cookie, &[("id", &ids), ("reason", "checked")])
        .await;
    assert_eq!(status, 403);
    assert_eq!(resolved(&pool, id).await, (None, None));

    let (status, loc) = e
        .post(
            &m_cookie,
            &[("csrf", &m_csrf), ("id", &ids), ("reason", "seen at prism")],
        )
        .await;
    assert_eq!((status, loc.as_str()), (303, "/ui/outbox"));
    assert_eq!(
        resolved(&pool, id).await,
        (Some(MODERATOR.to_owned()), Some("seen at prism".to_owned()))
    );
    assert!(logs.text().contains("reindex_note_resolved"));
    let (_, page) = e.get(&m_cookie, "/ui/outbox").await;
    assert!(
        !page.contains(&format!("id=\"note-{id}\"")),
        "hidden once resolved"
    );
    let (status, _) = e
        .post(
            &m_cookie,
            &[("csrf", &m_csrf), ("id", &ids), ("reason", "again")],
        )
        .await;
    assert_eq!(status, 409);

    // From the subject screen: back to it.
    let second = note(&pool, AUTHOR).await.to_string();
    let screen = format!("/ui/subject?subject={AUTHOR}");
    let (_, page) = e.get(&m_cookie, &screen).await;
    assert!(
        page.contains(&format!("name=\"id\" value=\"{second}\"")),
        "the subject screen's Resolve: {page}"
    );
    let (_, page) = e.get(&t_cookie, &screen).await;
    assert!(!page.contains("resolve-form"), "not for triage");
    let (status, loc) = e
        .post(
            &m_cookie,
            &[
                ("csrf", &m_csrf),
                ("id", &second),
                ("reason", "seen"),
                ("subject", AUTHOR),
            ],
        )
        .await;
    assert_eq!(status, 303);
    assert_eq!(
        loc,
        format!("/ui/subject?subject={}", AUTHOR.replace(':', "%3A"))
    );
}

/// A failed CDN invalidation: the CDN section lists it with its error; a
/// moderator (who holds `takedowns`) sees the banner and Retry, which
/// requeues it; a triage member sees neither, and a forged Retry is
/// refused.
#[crate::testing::cairn_test]
async fn a_failed_cdn_invalidation_is_listed_bannered_and_retried(pool: PgPool) {
    let e = env(&pool).await;
    let post = TestSubject::public_post(AUTHOR, "3koutboxcdn");
    let event = EventFixture::new("modEventTakedown", &post)
        .insert(&pool)
        .await;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO cdn_invalidation (labeler_id, event_id, did, blob_cid, sender, state,
                                       attempts, last_error, next_attempt_at, created_at)
         VALUES (1, $1, $2, 'bafkreicdn', 'video', 'failed', 3, 'status 404',
                 clock_timestamp(), clock_timestamp())
         RETURNING id",
    )
    .bind(event)
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at) VALUES ($1, '{\"1\": 1}', clock_timestamp())",
    )
    .bind(crate::cdn::worker::FAILED_KEY)
    .execute(&pool)
    .await
    .unwrap();
    let (m_cookie, m_csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let (t_cookie, t_csrf) = sign_in(&pool, TRIAGE, Role::Triage).await;

    let (_, page) = e.get(&m_cookie, "/ui/outbox").await;
    assert!(page.contains(&format!("id=\"cdn-{id}\"")), "{page}");
    assert!(page.contains("status 404"));
    assert!(page.contains("cdn-retry-form"));
    assert!(page.contains("1 CDN invalidation failed"), "{page}");
    let (_, page) = e.get(&t_cookie, "/ui/outbox").await;
    assert!(page.contains(&format!("id=\"cdn-{id}\"")));
    assert!(!page.contains("cdn-retry-form"));
    assert!(!page.contains("CDN invalidation failed"), "not for triage");

    let retry = |cookie: String, csrf: String| {
        let (http, addr) = (e.http.clone(), e.addr);
        async move {
            http.post(format!("http://{addr}{}", super::outbox::CDN_RETRY_PATH))
                .header("cookie", cookie)
                .form(&[("csrf", csrf), ("id", id.to_string())])
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    assert_eq!(retry(t_cookie, t_csrf).await, 403);
    assert_eq!(retry(m_cookie.clone(), m_csrf.clone()).await, 303);
    let (state, attempts): (String, i32) =
        sqlx::query_as("SELECT state, attempts FROM cdn_invalidation WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((state.as_str(), attempts), ("pending", 0));
    assert_eq!(
        retry(m_cookie.clone(), m_csrf).await,
        409,
        "no longer failed"
    );

    // The subject screen's history shows the takedown's invalidations.
    let screen = format!(
        "/ui/subject?subject={}",
        url::form_urlencoded::byte_serialize(post.uri().unwrap().as_bytes()).collect::<String>()
    );
    let (_, page) = e.get(&m_cookie, &screen).await;
    assert!(
        page.contains("Video blob bafkreicdn: pending after 0 attempts"),
        "{page}"
    );
}

#[test]
fn a_cdn_line_names_sender_state_attempts_and_the_error_while_open() {
    let row = |state: &str, attempts: i32| crate::cdn::worker::RowView {
        id: 1,
        labeler_id: 1,
        event_id: 1,
        did: AUTHOR.to_owned(),
        blob_cid: "bafkreix".to_owned(),
        sender: "cloudfront".to_owned(),
        state: state.to_owned(),
        attempts,
        last_error: Some("status 503 Throttling".to_owned()),
        created_at: Utc::now(),
        done_at: None,
    };
    assert_eq!(
        super::screens::cdn_line(&row("failed", 12)),
        "CloudFront blob bafkreix: failed after 12 attempts (last error status 503 Throttling)"
    );
    assert_eq!(
        super::screens::cdn_line(&row("done", 1)),
        "CloudFront blob bafkreix: done after 1 attempt"
    );
}

/// A blob row of a closed post's takedown is listed without its CID, which
/// would say what the post holds; a public post's keeps it, and a report
/// opens the other.
#[crate::testing::cairn_test]
async fn a_closed_posts_blob_row_names_no_cid(pool: PgPool) {
    use super::kryphocron_tests::{MODERATOR, file_report, sign_in};
    let closed = TestSubject::kryphocron_post(AUTHOR, "3koutboxk");
    let public = TestSubject::public_post(AUTHOR, "3koutboxp");
    for (s, cid) in [(&closed, "bafkclosedblob"), (&public, "bafkpublicblob")] {
        let id = OutboxFixture::blob(s, cid).insert(&pool).await;
        sqlx::query("UPDATE enforcement_outbox SET parents = $2 WHERE id = $1")
            .bind(id)
            .bind(vec![format!("1 {}", s.uri().unwrap())])
            .execute(&pool)
            .await
            .unwrap();
    }
    sign_in(&pool, MODERATOR, Role::Moderator).await;
    let shown = format!("{:?}", gather(&pool).await);
    assert!(shown.contains("bafkpublicblob"), "{shown}");
    assert!(!shown.contains("bafkclosedblob"), "{shown}");
    file_report(&pool, &closed.uri().unwrap()).await;
    let shown = format!("{:?}", gather(&pool).await);
    assert!(shown.contains("bafkclosedblob"), "{shown}");
}

/// A takedown reversed: its blob rows name no record any more, and the CID
/// stays out while the row is pending, dead, failed or frozen, also under the
/// post's own lifted row. A public post's shows, from the reversal's list or,
/// where that is empty, from the version held; an account's row is as before.
#[crate::testing::cairn_test]
async fn a_reversed_closed_posts_blob_row_names_no_cid(pool: PgPool) {
    use super::kryphocron_tests::{MODERATOR, file_report, sign_in};
    const CID: &str = "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm";
    let closed = TestSubject::kryphocron_post(AUTHOR, "3koutboxk");
    let public = TestSubject::public_post(AUTHOR, "3koutboxp");
    let unlisted = TestSubject::public_post(AUTHOR, "3koutboxu");
    let held = super::kryphocron_tests::BLOB;
    let image = serde_json::json!({"$type": "app.bsky.feed.post", "text": "", "embed": {"image": {
        "$type": "blob", "ref": {"$link": held}, "mimeType": "image/png", "size": 1}}});
    let (cid, block) = super::kryphocron_tests::stored(&image);
    crate::testing::fixtures::VersionFixture::new(&unlisted, &cid)
        .value(block)
        .insert(&pool)
        .await;
    let mut blobs = Vec::new();
    for (s, cid) in [
        (&closed, "bafkclosedblob"),
        (&public, "bafkpublicblob"),
        (&unlisted, held),
    ] {
        OutboxFixture::record(s, CID)
            .applied(false)
            .insert(&pool)
            .await;
        let id = OutboxFixture::blob(s, cid)
            .applied(false)
            .insert(&pool)
            .await;
        exec(
            &pool,
            "UPDATE enforcement_outbox SET parents = '{}' WHERE id = $1",
            id,
        )
        .await;
        blobs.push(id);
    }
    reversal(&pool, &closed, &["bafkclosedblob"]).await;
    reversal(&pool, &public, &["bafkpublicblob"]).await;
    reversal(&pool, &unlisted, &[]).await;
    OutboxFixture::account(AUTHOR).insert(&pool).await;
    sign_in(&pool, MODERATOR, Role::Moderator).await;
    for state in [
        "dead = false",
        "dead = true",
        "dead = false, reconcile_failed = true",
        "reconcile_failed = false, restore_frozen = true",
    ] {
        for id in &blobs {
            let sql = format!("UPDATE enforcement_outbox SET {state} WHERE id = $1");
            exec(&pool, &sql, *id).await;
        }
        let shown = format!("{:?}", gather(&pool).await);
        assert!(shown.contains("bafkpublicblob"), "{state}: {shown}");
        assert!(shown.contains(held), "{state}: {shown}");
        assert!(shown.contains(&format!("subject: \"{AUTHOR}\"")), "{shown}");
        assert!(!shown.contains("bafkclosedblob"), "{state}: {shown}");
        assert!(shown.contains(CLOSED_BLOB), "{state}: {shown}");
    }
    file_report(&pool, &closed.uri().unwrap()).await;
    let shown = format!("{:?}", gather(&pool).await);
    assert!(
        shown.contains("bafkclosedblob") && !shown.contains(CLOSED_BLOB),
        "{shown}"
    );
}
