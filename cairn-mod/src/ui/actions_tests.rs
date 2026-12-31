//! The action panels: a panel's event goes through `emitEvent`'s
//! checks and [`crate::intake::Intake::emit`] (labels, outbox rows and
//! refusals as the XRPC method's); the comment warning follows the
//! moderator's `kryphocron_view` rows; a record takedown lists only
//! clear-field CIDs and the shared-blob records, with the gated-field
//! warning when it may write outbox rows; the account takedown's
//! suspension warning reads stored check rows and writes nothing.

use std::sync::Arc;

use chrono::{TimeDelta, Utc};
use serde_json::{Value, json};
use sha2::Digest;
use sqlx::PgPool;
use url::Url;

use super::actions::{
    ACTION_PATH, COVERS_MEDIA, GATED_CIDS_WARNING, PanelConfig, REREAD_PATH, SHARED_LEAD,
    SUSPENSION_PATH,
};
use super::kryphocron_tests::file_report;
use super::oauth::{Client, EcKey};
use super::*;
use crate::auth::roles::{Role, add_member};
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::ManualClock;
use crate::config::{Did, Mode, PdsIdentity, PdsTarget, normalize_url};
use crate::intake::tests::{AUTHOR, Index, PDS, author_doc, intake, scoped};
use crate::model::label_values::LabelValues;
use crate::model::reasons::ReasonList;
use crate::model::record::{encode_block, value_from_json};
use crate::outbox::pusher::PusherHandle;
use crate::testing::config_with;
use crate::testing::fixtures::{TestSubject, VersionFixture};
use crate::xrpc::emit_event::EmitRoute;

const MODERATOR: &str = "did:plc:panelmoderatorzaaaaaaaaa";
const OTHER_MOD: &str = "did:plc:panelotherzaaaaaaaaaaaaa";
const TRIAGE: &str = "did:plc:paneltriagezaaaaaaaaaaaa";
const T_DID: &str = "did:web:pds.example";

fn target(url: &str) -> PdsTarget {
    PdsTarget {
        current: PdsIdentity {
            url: normalize_url(url).unwrap(),
            did: Did::parse(T_DID).unwrap(),
        },
        previous: Vec::new(),
    }
}

struct Env {
    /// Kept for the PLC stub's life.
    _xrpc: crate::xrpc::tests::Env,
    addr: std::net::SocketAddr,
    http: reqwest::Client,
}

/// A member's signed-in session: `(cookie, csrf)`.
async fn sign_in(pool: &PgPool, did: &str, role: Role) -> (String, String) {
    if roles::lookup(pool, did).await.unwrap().is_none() {
        add_member(pool, did, role).await.unwrap();
    }
    let token = session::create(pool, did).await.unwrap();
    (
        format!("{}={token}", session::COOKIE),
        session::csrf_of(&token),
    )
}

/// The UI over the real `emitEvent` route (intake fakes, the author's PDS a
/// configured target), with `panel`.
async fn env(pool: &PgPool, panel: PanelConfig) -> Env {
    env_with(pool, panel).await.0
}

/// [`env`], with the intake's fakes and the emit route.
async fn env_with(
    pool: &PgPool,
    panel: PanelConfig,
) -> (Env, Arc<crate::intake::tests::FakeIntake>, Arc<PanelRoute>) {
    let xrpc = crate::xrpc::tests::env(pool).await;
    let mut h = intake(pool, scoped(Mode::Community));
    let mut c = (*h.config).clone();
    c.enforcement.pds = vec![target(PDS)];
    h.config = Arc::new(c);
    let h = Arc::new(h);
    let route = Arc::new(EmitRoute {
        app: xrpc.state.clone(),
        intake: h.clone(),
        background: Arc::new(Index::default()),
        reasons: ReasonList::default_list().into(),
        label_values: LabelValues::default_set().into(),
        pusher: Some(PusherHandle::new()),
        mailer: None,
    });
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
    let state = UiState {
        pool: pool.clone(),
        flows: Flows::new(client, http, resolver),
        status: StatusSources {
            scope: route.intake.scope.clone(),
            prism: None,
            relays: Arc::new(crate::relay::RelayStatus::new(false)),
            started: tokio::time::Instant::now(),
            doc_check: None,
            keys: None,
        },
        reasons: ReasonList::default_list().into(),
        service_did: loaded.config.service.did.as_str().to_owned(),
        kryphocron_labeler_did: loaded.config.kryphocron_labeler.did.as_str().to_owned(),
        public_sources: Arc::new(loaded.config.snapshot.public_sources.clone()),
        service: Some(route.clone()),
        refresh_gate: Arc::default(),
        panel: Arc::new(panel),
        media: crate::media::Media::default(),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router(state)).await;
    });
    let e = Env {
        _xrpc: xrpc,
        addr,
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
    };
    (e, h, route)
}

/// The panels' emit route over the intake fakes.
type PanelRoute = EmitRoute<
    crate::intake::tests::E1,
    Index,
    crate::intake::tests::Records,
    crate::intake::tests::Appview,
    crate::intake::tests::Resolver,
>;

mod labeler_panel;
mod reversal;
mod strike_rules;

fn with_targets() -> PanelConfig {
    PanelConfig {
        targets: vec![target(PDS)],
        ..PanelConfig::default()
    }
}

impl Env {
    /// POST the panel form: `(status, location, body)`.
    async fn post(&self, cookie: &str, form: &[(&str, &str)]) -> (u16, String, String) {
        let r = self
            .http
            .post(format!("http://{}{ACTION_PATH}", self.addr))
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
        (status, loc, unescape(&r.text().await.unwrap()))
    }

    /// GET `path` with `query`: `(status, body)`.
    async fn get(&self, cookie: &str, path: &str, query: &[(&str, &str)]) -> (u16, String) {
        let r = self
            .http
            .get(format!("http://{}{path}", self.addr))
            .query(query)
            .header("cookie", cookie)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        (status, unescape(&r.text().await.unwrap()))
    }

    async fn screen(&self, cookie: &str, subject: &str) -> String {
        let (status, body) = self
            .get(cookie, "/ui/subject", &[("subject", subject)])
            .await;
        assert_eq!(status, 200, "{body}");
        body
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

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

/// The text of the form whose class is `class`, or empty.
fn form<'a>(page: &'a str, class: &str) -> &'a str {
    let Some(at) = page.find(&format!("class=\"{class}\"")) else {
        return "";
    };
    let end = page[at..].find("</form>").map_or(page.len(), |e| at + e);
    &page[at..end]
}

/// A panel's event is `emitEvent`'s. A comment is written as
/// the signed-in member with its sticky fold; an account takedown signs
/// `!takedown` and writes the outbox row at the matched target with the
/// event's reference, which only the emit path does.
#[crate::testing::cairn_test]
async fn a_panel_event_is_the_emit_paths_event(pool: PgPool) {
    let e = env(&pool, with_targets()).await;
    let (cookie, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let (status, loc, body) = e
        .post(
            &cookie,
            &[
                ("csrf", &csrf),
                ("subject", AUTHOR),
                ("action", "modEventComment"),
                ("comment", "looked at it"),
                ("sticky", "on"),
            ],
        )
        .await;
    assert_eq!(status, 303, "{body}");
    assert_eq!(
        loc,
        format!("/ui/subject?subject={}", AUTHOR.replace(':', "%3A"))
    );
    let (by, comment): (String, Option<String>) = sqlx::query_as(
        "SELECT created_by, comment FROM moderation_event WHERE action = 'modEventComment'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (by.as_str(), comment.as_deref()),
        (MODERATOR, Some("looked at it"))
    );
    let sticky: Option<String> = sqlx::query_scalar(
        "SELECT comment FROM moderation_subject_status WHERE did = $1 AND record_path = ''",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(sticky.as_deref(), Some("looked at it"));

    let (status, _, body) = e
        .post(
            &cookie,
            &[
                ("csrf", &csrf),
                ("subject", AUTHOR),
                ("action", "modEventTakedown"),
                ("duration", "0"),
            ],
        )
        .await;
    assert_eq!(status, 303, "{body}");
    let id: i64 = sqlx::query_scalar(
        "SELECT id FROM moderation_event WHERE action = 'modEventTakedown' AND created_by = $1",
    )
    .bind(MODERATOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    let (reference, url): (String, String) = sqlx::query_as(
        "SELECT ref, target_url FROM enforcement_outbox WHERE kind = 'account' AND did = $1",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(reference, format!("CAIRN-TAKEDOWN-0-{id}"));
    assert_eq!(url, normalize_url(PDS).unwrap().as_str());
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM label WHERE val = '!takedown' AND NOT neg"
        )
        .await,
        1
    );
    // The screen now offers the reversal, not a second takedown.
    let page = e.screen(&cookie, AUTHOR).await;
    let reverse = form(&page, "action-reverse");
    assert!(!reverse.is_empty(), "{page}");
    assert!(form(&page, "action-takedown").is_empty());
    // Each form carries what the POST above sent by hand.
    for field in [
        format!("name=\"csrf\" value=\"{csrf}\""),
        format!("name=\"subject\" value=\"{AUTHOR}\""),
        "name=\"action\" value=\"modEventReverseTakedown\"".to_owned(),
    ] {
        assert!(reverse.contains(&field), "{field}: {reverse}");
    }
    assert!(form(&page, "action-comment").contains("value=\"modEventComment\""));
    assert!(page.contains(&format!(
        "action=\"{ACTION_PATH}\" class=\"action-comment\""
    )));
}

/// Every refusal is the emit path's or the session's, and writes nothing: a
/// triage member's takedown is `401`, a POST without the CSRF token `403`,
/// a label naming `!takedown` `400 UseTakedownEvent`, an unknown action
/// `400`.
#[crate::testing::cairn_test]
async fn panel_refusals_write_nothing(pool: PgPool) {
    let e = env(&pool, with_targets()).await;
    let (t_cookie, t_csrf) = sign_in(&pool, TRIAGE, Role::Triage).await;
    let (m_cookie, m_csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let (status, _, body) = e
        .post(
            &t_cookie,
            &[
                ("csrf", &t_csrf),
                ("subject", AUTHOR),
                ("action", "modEventTakedown"),
            ],
        )
        .await;
    assert_eq!(status, 401, "{body}");
    assert!(body.contains("AuthenticationRequired"), "{body}");
    let (status, _, _) = e
        .post(
            &m_cookie,
            &[("subject", AUTHOR), ("action", "modEventAcknowledge")],
        )
        .await;
    assert_eq!(status, 403);
    let (status, _, body) = e
        .post(
            &m_cookie,
            &[
                ("csrf", &m_csrf),
                ("subject", AUTHOR),
                ("action", "modEventLabel"),
                ("create", "!takedown"),
            ],
        )
        .await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("UseTakedownEvent"), "{body}");
    let (status, _, _) = e
        .post(
            &m_cookie,
            &[
                ("csrf", &m_csrf),
                ("subject", AUTHOR),
                ("action", "modEventReport"),
            ],
        )
        .await;
    assert_eq!(status, 400);
    for t in [
        "moderation_event",
        "moderation_subject_status",
        "label",
        "enforcement_outbox",
    ] {
        assert_eq!(
            count(&pool, &format!("SELECT count(*) FROM {t}")).await,
            0,
            "{t}"
        );
    }
    // A triage member's screen has no enforcing panel at all.
    let page = e.screen(&t_cookie, AUTHOR).await;
    assert!(!form(&page, "action-acknowledge").is_empty());
    for f in ["action-label", "action-mute", "action-takedown"] {
        assert!(form(&page, f).is_empty(), "{f}");
    }
}

/// A `kryphocron_view` row recorded before decode on capture: its screen
/// shows it in the reveal history and carries no comment warning.
#[crate::testing::cairn_test]
async fn a_historical_reveal_row_is_listed_and_warns_nothing(pool: PgPool) {
    let e = env(&pool, PanelConfig::default()).await;
    let p1 = TestSubject::kryphocron_post(AUTHOR, "3kpanelp1")
        .uri()
        .unwrap();
    let (m, _) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    file_report(&pool, &p1).await;
    let page = e.screen(&m, &p1).await;
    assert!(!page.contains("Reveal history"), "no rows, no section");
    sqlx::query(
        "INSERT INTO kryphocron_view
             (moderator_did, subject_uri, cid, basis, anchor_uri, relation, rationale,
              created_at, chain_seq, prev_hash, hash)
         VALUES ($1, $2, 'bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm', 'record',
                 NULL, NULL, 'checking', clock_timestamp(),
                 (SELECT 1 + greatest(
                      (SELECT coalesce(max(chain_seq), 0) FROM moderation_event),
                      (SELECT coalesce(max(chain_seq), 0) FROM kryphocron_view))),
                 decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex'))",
    )
    .bind(MODERATOR)
    .bind(&p1)
    .execute(&pool)
    .await
    .unwrap();
    let page = e.screen(&m, &p1).await;
    assert!(page.contains("Reveal history"), "{page}");
    assert!(page.contains("checking"), "the rationale stays readable");
    assert!(!page.contains("Do not paste revealed content"), "{page}");
    assert!(!page.contains("comment-warning"), "{page}");
}

/// A blob CIDv1 (raw, sha2-256) over `[n]`, canonical.
fn blob(n: u16) -> String {
    let mut b = vec![0x01, 0x55, 0x12, 0x20];
    b.extend_from_slice(&sha2::Sha256::digest(n.to_be_bytes()));
    multibase::encode(multibase::Base::Base32Lower, b)
}

fn blob_ref(cid: &str) -> Value {
    json!({"$type": "blob", "ref": {"$link": cid}, "mimeType": "image/jpeg", "size": 10})
}

fn images(cid: &str) -> Value {
    json!({"$type": "app.bsky.embed.images", "images": [{"alt": "", "image": blob_ref(cid)}]})
}

fn cbor(v: &Value) -> Vec<u8> {
    encode_block(&value_from_json(v).unwrap()).unwrap()
}

async fn version(subject: &TestSubject, cid: &str, v: &Value, pool: &PgPool) {
    VersionFixture::new(subject, cid)
        .value(cbor(v))
        .insert(pool)
        .await;
}

async fn store_doc(pool: &PgPool, pds: &str) {
    let mut doc = author_doc(AUTHOR);
    doc.service[0].service_endpoint = json!(pds);
    let mut c = pool.acquire().await.unwrap();
    crate::clients::did::store_with_snapshot(&mut c, &doc)
        .await
        .unwrap();
}

/// A kryphocron
/// post's takedown has no blob checkboxes, says every media file is taken
/// down with it, lists only its clear-field CIDs (never a record-level
/// `embed` CID) and the records whose clear fields, or public values, name
/// a covered blob; it carries the gated-field warning whenever the takedown
/// may write outbox rows. Label and mute offer the clear-field CIDs and,
/// since the post shows decoded, its gated-field ones marked gated.
#[crate::testing::cairn_test]
async fn a_kryphocron_takedown_panel_shows_clear_media_only(pool: PgPool) {
    let e = env(&pool, with_targets()).await;
    let (m, _) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let (clear, gated) = (blob(1), blob(2));
    let post = TestSubject::kryphocron_post(AUTHOR, "3kpanelmedia");
    let p = post.uri().unwrap();
    version(
        &post,
        "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm",
        &json!({
            "$type": "tools.kryphocron.feed.postPrivate",
            "encodedContent": {"$bytes": "U0VDUkVU"},
            "encodedContentCodec": "laquna/0.2",
            "embedBlobs": [blob_ref(&clear)],
            "embed": images(&gated),
            "createdAt": "2026-01-01T00:00:00Z"
        }),
        &pool,
    )
    .await;
    // A public post sharing the clear blob, one sharing the gated blob, and
    // a kryphocron post whose record-level embed names the clear blob.
    let q = TestSubject::public_post(AUTHOR, "3kpanelq");
    version(
        &q,
        "bafyreic2r5sxsrvookhn3tduwrsrzc7ymhq2e3mulvm45lurw5k7iwtkey",
        &json!({"$type": "app.bsky.feed.post", "text": "", "embed": images(&clear),
                "createdAt": "2026-01-01T00:00:00Z"}),
        &pool,
    )
    .await;
    let t = TestSubject::public_post(AUTHOR, "3kpanelt");
    version(
        &t,
        "bafyreic2r5sxsrvookhn3tduwrsrzc7ymhq2e3mulvm45lurw5k7iwtkey",
        &json!({"$type": "app.bsky.feed.post", "text": "", "embed": images(&gated),
                "createdAt": "2026-01-01T00:00:00Z"}),
        &pool,
    )
    .await;
    let s = TestSubject::kryphocron_post(AUTHOR, "3kpanels");
    version(
        &s,
        "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm",
        &json!({"$type": "tools.kryphocron.feed.postPrivate", "embed": images(&clear),
                "createdAt": "2026-01-01T00:00:00Z"}),
        &pool,
    )
    .await;

    // Closed: that every media file is covered, but no CID and no other post.
    let page = e.screen(&m, &p).await;
    assert!(form(&page, "action-takedown").contains(COVERS_MEDIA));
    for leak in [&clear, &gated, SHARED_LEAD] {
        assert!(!page.contains(leak), "{leak}: {page}");
    }
    file_report(&pool, &p).await;
    let page = e.screen(&m, &p).await;
    let td = form(&page, "action-takedown");
    assert!(td.contains(COVERS_MEDIA), "{td}");
    assert!(td.contains(&clear), "the clear-field CID");
    assert!(
        !td.contains(&gated),
        "the takedown lists clear-field CIDs only"
    );
    assert!(
        !td.contains("name=\"blob\""),
        "no blob checkboxes on a takedown"
    );
    let shared = td
        .lines()
        .find(|l| l.contains(SHARED_LEAD))
        .expect("the shared-blob line");
    assert!(shared.contains(&q.uri().unwrap()), "{shared}");
    assert!(shared.contains(&t.uri().unwrap()), "{shared}");
    assert!(
        !shared.contains(&s.uri().unwrap()),
        "a kryphocron embed match: {shared}"
    );
    assert!(
        td.contains(GATED_CIDS_WARNING),
        "no stored document: errs to showing"
    );
    for f in ["action-label", "action-mute"] {
        let f = form(&page, f);
        assert!(
            f.contains(&format!("name=\"blob\" value=\"{clear}\"")),
            "{f}"
        );
        assert!(
            f.contains(&format!("value=\"{gated}\"> {gated} (gated field)")),
            "{f}"
        );
    }

    // A stored document naming another PDS: label-only, so no warning.
    store_doc(&pool, "https://elsewhere.example").await;
    let page = e.screen(&m, &p).await;
    assert!(!form(&page, "action-takedown").contains(GATED_CIDS_WARNING));
    // Naming the target again: the warning, in any mode.
    store_doc(&pool, PDS).await;
    let page = e.screen(&m, &p).await;
    assert!(form(&page, "action-takedown").contains(GATED_CIDS_WARNING));
    // A public post's takedown never carries it.
    let page = e.screen(&m, &q.uri().unwrap()).await;
    assert!(!form(&page, "action-takedown").contains(GATED_CIDS_WARNING));
    assert!(form(&page, "action-takedown").contains(&clear));
}

async fn check(pool: &PgPool, did: &str, ago: TimeDelta) {
    sqlx::query(
        "INSERT INTO prism_reindex_check
             (subject_did, subject_uri, negation_label_id, negated_at, due_at)
         VALUES ($1, NULL, 0, clock_timestamp() - $2, clock_timestamp() - $2)",
    )
    .bind(did)
    .bind(ago)
    .execute(pool)
    .await
    .unwrap();
}

/// The account takedown asks for the duration
/// typed; an open check within the grace warns for a suspension that ends
/// after the grace less two hours, not for a short one or a permanent one,
/// and not when the takedown writes no account row. It writes nothing.
#[crate::testing::cairn_test]
async fn the_suspension_warning_reads_stored_checks(pool: PgPool) {
    let e = env(&pool, with_targets()).await;
    let (m, _) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let page = e.screen(&m, AUTHOR).await;
    assert!(
        form(&page, "action-takedown").contains(SUSPENSION_PATH),
        "{page}"
    );
    check(&pool, AUTHOR, TimeDelta::hours(1)).await;
    assert!(warns(&e, &m, "48").await, "ends after the grace");
    assert!(
        !warns(&e, &m, "1").await,
        "ends in time for prism's own retry"
    );
    assert!(!warns(&e, &m, "0").await, "permanent");
    assert!(!warns(&e, &m, "").await);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM prism_reindex_check WHERE ended_at IS NULL"
        )
        .await,
        1
    );

    // A stored document naming no target: no account row, no warning.
    store_doc(&pool, "https://elsewhere.example").await;
    assert!(!warns(&e, &m, "48").await);
}

/// "Taken down by cairn": the panel lists the covering record
/// URIs that are clear-field or public matches, and uses the restore-window
/// words when only the window holds.
#[crate::testing::cairn_test]
async fn the_own_takedown_line_lists_covering_records_and_the_window(pool: PgPool) {
    use super::actions::{OWN_TAKEDOWN_COVERING, OWN_TAKEDOWN_WINDOW, media_facts};
    use crate::media::facts::{Row, words};
    use crate::model::opened::Reader;
    use crate::testing::fixtures::OutboxFixture;
    let cid = blob(7);
    let bc = crate::model::cid::BlobCid::parse(&cid).unwrap();
    let row = Row {
        last_failure: Some("own_takedown".into()),
        ..Row::default()
    };
    let facts = |pool: PgPool| {
        let (bc, row) = (bc.clone(), row.clone());
        async move {
            let mut c = pool.acquire().await.unwrap();
            media_facts(&mut c, Reader::Member(MODERATOR), AUTHOR, &bc, &row)
                .await
                .unwrap()
        }
    };
    // A public post naming it, and a kryphocron post naming it only in its
    // gated `embed`: both took it down.
    let public = TestSubject::public_post(AUTHOR, "3kownpub");
    version(
        &public,
        "bafyreic2r5sxsrvookhn3tduwrsrzc7ymhq2e3mulvm45lurw5k7iwtkey",
        &json!({"$type": "app.bsky.feed.post", "text": "", "embed": images(&cid),
                "createdAt": "2026-01-01T00:00:00Z"}),
        &pool,
    )
    .await;
    let kryphocron = TestSubject::kryphocron_post(AUTHOR, "3kownpriv");
    version(
        &kryphocron,
        "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm",
        &json!({"$type": "tools.kryphocron.feed.postPrivate", "embed": images(&cid),
                "createdAt": "2026-01-01T00:00:00Z"}),
        &pool,
    )
    .await;
    // No row and no window: the plain words, nothing listed.
    let line = facts(pool.clone()).await;
    assert!(line.contains(words("own_takedown")), "{line}");
    assert!(!line.contains(OWN_TAKEDOWN_COVERING), "{line}");
    // The restore window open, no row: the window's words.
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         VALUES ('restore_at', to_jsonb(to_char(clock_timestamp() AT TIME ZONE 'UTC',
                 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')), clock_timestamp())",
    )
    .execute(&pool)
    .await
    .unwrap();
    let line = facts(pool.clone()).await;
    assert!(line.contains(OWN_TAKEDOWN_WINDOW), "{line}");
    assert!(!line.contains(words("own_takedown")), "{line}");
    // A blob row covering both posts may be applied: the takedown words win
    // over the window, listing only the public (clear) match.
    let both = OutboxFixture::blob(&public, &cid).insert(&pool).await;
    sqlx::query("UPDATE enforcement_outbox SET parents = $2 WHERE id = $1")
        .bind(both)
        .bind(vec![
            format!("1 {}", public.uri().unwrap()),
            format!("1 {}", kryphocron.uri().unwrap()),
        ])
        .execute(&pool)
        .await
        .unwrap();
    let line = facts(pool.clone()).await;
    assert!(line.contains(words("own_takedown")), "{line}");
    assert!(
        line.contains(&format!(
            "{OWN_TAKEDOWN_COVERING}{}.",
            public.uri().unwrap()
        )),
        "{line}"
    );
    assert!(!line.contains(&kryphocron.uri().unwrap()), "{line}");
    // Reversed and confirmed: no longer may be applied; the window again.
    sqlx::query(
        "UPDATE enforcement_outbox SET applied = false, pushed_applied = false,
             pushed_generation = generation WHERE id = $1",
    )
    .bind(both)
    .execute(&pool)
    .await
    .unwrap();
    let line = facts(pool.clone()).await;
    assert!(line.contains(OWN_TAKEDOWN_WINDOW), "{line}");
    // Any other kind is the plain facts line.
    let other = Row {
        last_failure: Some("gone".into()),
        ..Row::default()
    };
    let mut c = pool.acquire().await.unwrap();
    let line = media_facts(&mut c, Reader::Member(MODERATOR), AUTHOR, &bc, &other)
        .await
        .unwrap();
    assert_eq!(line, crate::media::facts::facts_line(&bc, &other));
}

/// POST the manual re-read form: `(status, location)`.
async fn reread(e: &Env, cookie: &str, form: &[(&str, &str)]) -> (u16, String) {
    let r = e
        .http
        .post(format!("http://{}{REREAD_PATH}", e.addr))
        .header("cookie", cookie)
        .form(form)
        .send()
        .await
        .unwrap();
    let loc = r
        .headers()
        .get("location")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    (r.status().as_u16(), loc)
}

/// `(e5_reread_due, stopped)` of `uri`.
async fn reread_state(pool: &PgPool, uri: &str) -> (bool, bool) {
    sqlx::query_as(
        "SELECT e5_reread_due, e5_reread_stopped_at IS NOT NULL
         FROM subject_record_state WHERE uri = $1",
    )
    .bind(uri)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The screen offers a
/// manual re-read to a moderator+ once the E5 re-read has stopped or a
/// report's retry has ended; the form (CSRF, moderator+) starts a new
/// episode (the stop cleared, `e5_reread_due` set) and reads; triage is
/// refused and changes nothing; an account is not a record.
#[crate::testing::cairn_test]
async fn the_manual_reread_restarts_a_stopped_reread(pool: PgPool) {
    let e = env(&pool, PanelConfig::default()).await;
    let (m, m_csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let (t, t_csrf) = sign_in(&pool, TRIAGE, Role::Triage).await;
    let post = TestSubject::kryphocron_post(AUTHOR, "3kmanual22222");
    let uri = post.uri().unwrap();
    sqlx::query(
        "INSERT INTO subject_record_state
             (uri, did, deleted_at, source, live_from_fallback, e5_reread_due, reread_since)
         VALUES ($1, $2, clock_timestamp(), 'pds', true, false,
                 clock_timestamp() - interval '31 days')",
    )
    .bind(&uri)
    .bind(AUTHOR)
    .execute(&pool)
    .await
    .unwrap();
    // Closed: refused, and nothing changes.
    let (s, _) = reread(&e, &m, &[("csrf", &m_csrf), ("subject", &uri)]).await;
    assert_eq!(s, 403);
    assert_eq!(reread_state(&pool, &uri).await, (false, false));
    file_report(&pool, &uri).await;
    // Not stopped and no ended retry: not offered.
    assert!(form(&e.screen(&m, &uri).await, "action-reread").is_empty());
    sqlx::query(
        "UPDATE subject_record_state
         SET e5_reread_stopped_at = clock_timestamp(), e5_state_at_stop = 'bafyold'
         WHERE uri = $1",
    )
    .bind(&uri)
    .execute(&pool)
    .await
    .unwrap();
    let page = e.screen(&m, &uri).await;
    let f = form(&page, "action-reread");
    assert!(
        f.contains(REREAD_PATH) || page.contains(REREAD_PATH),
        "{page}"
    );
    assert!(f.contains("Manual re-read"), "{page}");
    assert!(
        form(&e.screen(&t, &uri).await, "action-reread").is_empty(),
        "not for triage"
    );

    // Triage is refused; a missing CSRF token is refused; neither writes.
    let (s, _) = reread(&e, &t, &[("csrf", &t_csrf), ("subject", &uri)]).await;
    assert_eq!(s, 403);
    let (s, _) = reread(&e, &m, &[("subject", &uri)]).await;
    assert_eq!(s, 403);
    assert_eq!(reread_state(&pool, &uri).await, (false, true));
    // An account is not a record.
    let (s, _) = reread(&e, &m, &[("csrf", &m_csrf), ("subject", AUTHOR)]).await;
    assert_eq!(s, 400);

    // The moderator's re-read: a new episode, back to the screen.
    let (s, loc) = reread(&e, &m, &[("csrf", &m_csrf), ("subject", &uri)]).await;
    assert_eq!(s, 303);
    assert!(loc.starts_with("/ui/subject?subject="), "{loc}");
    assert_eq!(reread_state(&pool, &uri).await, (true, false));
    let page = e.screen(&m, &uri).await;
    assert!(form(&page, "action-reread").is_empty(), "the stop is gone");

    // A report whose retry has ended offers it again.
    let ev = crate::testing::fixtures::EventFixture::new("modEventReport", &post)
        .report_type("tools.ozone.report.defs#reasonOther")
        .insert(&pool)
        .await;
    sqlx::query(
        "INSERT INTO report_snapshot (event_id, uri, status, next_attempt_at)
         VALUES ($1, $2, 'unavailable', 'infinity')",
    )
    .bind(ev)
    .bind(&uri)
    .execute(&pool)
    .await
    .unwrap();
    assert!(!form(&e.screen(&m, &uri).await, "action-reread").is_empty());
}

/// Whether the suspension-warning partial warns for `duration`.
async fn warns(e: &Env, cookie: &str, duration: &str) -> bool {
    let (status, body) = e
        .get(
            cookie,
            SUSPENSION_PATH,
            &[("subject", AUTHOR), ("duration", duration)],
        )
        .await;
    assert_eq!(status, 200);
    body.contains(crate::reindex::SUSPENSION_WARNING)
}
