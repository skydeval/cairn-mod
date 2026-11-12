//! The publish session end to end:
//! cairn's UI against the PDS stub as an OAuth server with record writes
//! and PLC calls, the PLC stub and a relay stub, over HTTP as a browser
//! drives it (the `SameSite=Strict` cookie sent only where a browser sends
//! it: on cairn's own pages and their same-site POSTs, never on the
//! callback, which the authorization server's site navigates to).

use std::net::SocketAddr;
use std::sync::Arc;

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::key::SigningKey;
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::config::Mode;
use crate::model::labeler::registry::Kind;
use crate::model::scope::{ModeView, ScopeHandle};
use crate::stubs::pds::{Links, plc_ops, router_linked};
use crate::stubs::{Ctl, plc, relay, spawn};
use crate::testing::config_with;
use crate::testing::labelers::{NewIdentity, import_primary, insert_labeler};
use crate::testing::log_capture::Capture;
use crate::ui::oauth::{Client, EcKey};
use crate::ui::session;
use crate::ui::status::StatusSources;
use crate::ui::{Flows, router};

const ADMIN: &str = "did:plc:publishadmin";
const OTHER_ADMIN: &str = "did:plc:otheradmin";
const DID: &str = "did:plc:eulabeler";
const ORIGIN: &str = "https://eu.example";
const OLD_KEY: &str = "did:key:zQ3sholdlabelkey";

struct Env {
    pool: PgPool,
    addr: SocketAddr,
    http: reqwest::Client,
    pds: Ctl,
    plc: Ctl,
    relay: Ctl,
    publisher: Arc<Publisher>,
    labeler: i64,
    key: SigningKey,
    cookie: String,
    csrf: String,
}

fn client() -> Client {
    let loaded = config_with("postgres://u@h/d", "/k", "");
    Client::new(&loaded.config, EcKey::from_bytes(&[9u8; 32]).unwrap())
}

async fn admin_session(pool: &PgPool, did: &str) -> (String, String) {
    crate::auth::roles::add_member(pool, did, Role::Admin)
        .await
        .unwrap();
    // An imported admin: the built-in admin as instance
    // role too, so `labeler.publish` holds on every labeler.
    sqlx::query(
        "UPDATE member SET instance_role_id = (SELECT id FROM role WHERE built_in = 'admin')
         WHERE did = $1",
    )
    .bind(did)
    .execute(pool)
    .await
    .unwrap();
    let token = session::create(pool, did).await.unwrap();
    (
        format!("{}={token}", session::COOKIE),
        session::csrf_of(&token),
    )
}

/// cairn's UI with a publish session store, labeler 1 imported, and a
/// second moderation labeler (`did:plc`, no twin) whose document at the PLC
/// stub names the PDS stub, an old labeler endpoint and an old key.
async fn env(pool: &PgPool) -> Env {
    let loaded = config_with("postgres://u@h/d", "/k", "");
    let registry = import_primary(pool, &loaded.config).await;
    let pds = Ctl::new(crate::stubs::pds::initial());
    let plc_ctl = Ctl::new(plc::initial());
    let relay_ctl = Ctl::new(relay::initial());
    let links = Links {
        prism: None,
        plc: Some(plc_ctl.clone()),
        relays: vec![relay_ctl.clone()],
    };
    let (paddr, _) = spawn(
        router_linked(pds.clone(), links),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await;
    let pds_base = format!("http://{paddr}");
    let (laddr, _) = spawn(plc::router(plc_ctl.clone()), "127.0.0.1:0".parse().unwrap()).await;
    let data = json!({
        "rotationKeys": [plc_ops::initial()["rotationKey"]],
        "verificationMethods": {"atproto": "did:key:zQ3shatprotokey", "atproto_label": OLD_KEY},
        "alsoKnownAs": ["at://eu-labeler.example"],
        "services": {"atproto_pds": {"type": "AtprotoPersonalDataServer", "endpoint": pds_base},
                     "atproto_labeler": {"type": "AtprotoLabeler", "endpoint": "https://old.example"}},
    });
    plc_ctl.update(|s| {
        s["docs"][DID] = plc::doc_from_data(DID, &data);
        s["data"][DID] = data;
    });
    let c = client();
    let mut meta = c.metadata();
    meta["jwks"] = c.jwks();
    pds.update(|s| s["oauth"]["clients"][c.client_id()] = meta.clone());

    let key = SigningKey::from_bytes([0x55; 32]);
    let labeler = insert_labeler(
        pool,
        "eu",
        Kind::Moderation,
        NewIdentity {
            did: DID,
            origin: ORIGIN,
            key: Some(&key),
        },
        None,
    )
    .await;
    registry.reload(labeler).await.unwrap();

    let http = HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    });
    let resolver = DidResolver::with(
        http.clone(),
        url::Url::parse(&format!("http://{laddr}")).unwrap(),
        Arc::new(crate::clock::SystemClock),
    );
    let scope = ScopeHandle::fixed(ModeView::Scoped {
        effective: Mode::Community,
        observed: Mode::Community,
        ceiling: None,
        confirmed_at: chrono::Utc::now(),
    });
    let publisher = Arc::new(Publisher::new(pool.clone(), registry, scope.clone()));
    let state = UiState {
        pool: pool.clone(),
        flows: Flows::new(Arc::new(c), http, resolver).with_publisher(publisher.clone()),
        status: StatusSources {
            scope,
            prism: None,
            relays: Arc::new(crate::relay::RelayStatus::new(true)),
            started: tokio::time::Instant::now(),
            doc_check: None,
            keys: None,
        },
        reasons: crate::model::reasons::ReasonList::default_list().into(),
        service_did: loaded.config.service.did.as_str().to_owned(),
        private_labeler_did: loaded.config.private_labeler.did.as_str().to_owned(),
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
    let (cookie, csrf) = admin_session(pool, ADMIN).await;
    let e = Env {
        pool: pool.clone(),
        addr,
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        pds,
        plc: plc_ctl,
        relay: relay_ctl,
        publisher,
        labeler,
        key,
        cookie,
        csrf,
    };
    // The first read-back (Refresh): nothing published yet.
    let r = e
        .post(
            &format!("/ui/labelers/{labeler}/publish/refresh"),
            Some(&e.cookie),
            &[("csrf", e.csrf.as_str())],
        )
        .await;
    assert_eq!(r.status(), 303);
    e
}

/// A page's text with askama's escapes undone (it escapes `/` too).
fn unescape(html: &str) -> String {
    html.replace("&#x2f;", "/")
        .replace("&#x27;", "'")
        .replace("&quot;", "\"")
        .replace("&amp;", "&")
}

fn hidden(html: &str, name: &str) -> String {
    let pat = format!("name=\"{name}\" value=\"");
    let at = html
        .find(&pat)
        .unwrap_or_else(|| panic!("no {name} in {html}"));
    let rest = &html[at + pat.len()..];
    rest[..rest.find('"').unwrap()].to_owned()
}

fn q<'a>(pairs: &'a [(String, String)], k: &str) -> &'a str {
    crate::stubs::param(pairs, k).unwrap_or_else(|| panic!("no {k} in {pairs:?}"))
}

impl Env {
    fn url(&self, p: &str) -> String {
        format!("http://{}{p}", self.addr)
    }

    async fn get(&self, p: &str, cookie: Option<&str>) -> reqwest::Response {
        let mut r = self.http.get(self.url(p));
        if let Some(c) = cookie {
            r = r.header("cookie", c);
        }
        r.send().await.unwrap()
    }

    async fn post(
        &self,
        p: &str,
        cookie: Option<&str>,
        form: &[(&str, &str)],
    ) -> reqwest::Response {
        let mut r = self.http.post(self.url(p)).form(form);
        if let Some(c) = cookie {
            r = r.header("cookie", c);
        }
        r.send().await.unwrap()
    }

    /// The Publish screen, as the signed-in admin sees it.
    async fn screen(&self) -> String {
        let r = self
            .get(
                &format!("/ui/labelers/{}/publish", self.labeler),
                Some(&self.cookie),
            )
            .await;
        assert_eq!(r.status(), 200);
        unescape(&r.text().await.unwrap())
    }

    /// Press Publish: the authorization server's URL.
    async fn start(&self) -> String {
        let html = self.screen().await;
        let plan = hidden(&html, "plan");
        let r = self
            .post(
                &format!("/ui/labelers/{}/publish", self.labeler),
                Some(&self.cookie),
                &[
                    ("csrf", self.csrf.as_str()),
                    ("identity", DID),
                    ("plan", plan.as_str()),
                ],
            )
            .await;
        assert_eq!(r.status(), 303, "{:?}", r.text().await);
        r.headers()["location"].to_str().unwrap().to_owned()
    }

    /// The account approves at the PDS: the callback's query pairs.
    async fn approve(&self, to: &str) -> Vec<(String, String)> {
        let r = self.http.get(to).send().await.unwrap();
        assert_eq!(r.status(), 303, "{:?}", r.text().await);
        let back = url::Url::parse(r.headers()["location"].to_str().unwrap()).unwrap();
        assert_eq!(back.path(), crate::ui::oauth::PUBLISH_CALLBACK_PATH);
        back.query_pairs().into_owned().collect()
    }

    /// The callback, reached from the authorization server's site: the
    /// browser sends no `Strict` cookie. Returns the Continue page.
    async fn callback(&self, back: &[(String, String)]) -> reqwest::Response {
        self.http
            .get(self.url(crate::ui::oauth::PUBLISH_CALLBACK_PATH))
            .query(back)
            .send()
            .await
            .unwrap()
    }

    /// Start, approve and reach the Continue page: `(pid, token, code)`.
    async fn parked(&self) -> (String, String, String) {
        let to = self.start().await;
        let back = self.approve(&to).await;
        let r = self.callback(&back).await;
        assert_eq!(r.status(), 200);
        let html = unescape(&r.text().await.unwrap());
        assert!(html.contains("Continue publishing"), "{html}");
        (
            hidden(&html, "pid"),
            hidden(&html, "token"),
            q(&back, "code").to_owned(),
        )
    }

    fn grants(&self) -> Value {
        self.pds.state()["oauthGrants"].clone()
    }

    fn revocations(&self) -> Vec<Value> {
        self.pds.state()["revocations"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    async fn kinds(&self) -> Vec<String> {
        sqlx::query_scalar("SELECT kind FROM config_change WHERE labeler_id = $1 ORDER BY id")
            .bind(self.labeler)
            .fetch_all(&self.pool)
            .await
            .unwrap()
    }

    fn record(&self, collection: &str) -> Value {
        self.pds.state()["records"][format!("at://{DID}/{collection}/self")].clone()
    }
}

/// Every table's rows as text.
async fn database_text(pool: &PgPool) -> String {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables
         WHERE table_schema = 'public' AND table_type = 'BASE TABLE'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut out = String::new();
    for t in tables {
        let rows: Vec<String> =
            sqlx::query_scalar(&format!("SELECT row_to_json(x)::text FROM \"{t}\" x"))
                .fetch_all(pool)
                .await
                .unwrap();
        for r in rows {
            out.push_str(&r);
            out.push('\n');
        }
    }
    out
}

/// Every file this test process wrote in the temp directory, as bytes.
fn files_text() -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let prefix = format!("cairn-test-{}-", std::process::id());
    let mut out = Vec::new();
    let mut stack: Vec<std::path::PathBuf> = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
        .map(|e| e.path())
        .collect();
    while let Some(p) = stack.pop() {
        if p.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&p) {
                stack.extend(rd.filter_map(Result::ok).map(|e| e.path()));
            }
        } else if std::fs::metadata(&p).is_ok_and(|m| m.len() <= 4 * 1024 * 1024)
            && let Ok(b) = std::fs::read(&p)
        {
            out.push((p, b));
        }
    }
    out
}

/// , the whole flow as a browser drives it: the plan's diff, the
/// sign-in, the Continue page reached without the `Strict` cookie and the
/// POST that carries it, the writes (create, as nothing is published), the
/// PLC flow with the emailed code, the `#identity` frame, both tokens
/// revoked, and no token, code or verifier in the database, the logs or any
/// file.
#[crate::testing::cairn_test]
async fn a_publish_through_oauth_writes_changes_the_document_revokes_and_stores_no_secret(
    pool: PgPool,
) {
    let cap = Capture::default();
    let _guard = cap.install_at(tracing::Level::DEBUG);
    let e = env(&pool).await;
    let html = e.screen().await;
    // The plan: both records missing, the document change by PLC operation.
    assert!(html.contains(
        "Labeler profile (what Bluesky apps show):</span> <strong class=\"record-status warn\">not published yet"
    ), "{html}");
    assert!(
        html.contains(
            "Report reasons:</span> <strong class=\"record-status warn\">not published yet"
        )
    );
    assert!(
        html.contains("What will be published")
            && html.contains("<code>app.bsky.labeler.service</code>")
    );
    assert!(
        html.contains("Identity document:</span> <strong class=\"doc-status warn\">needs a change"),
        "{html}"
    );
    assert!(html.contains(
        "cairn only gets permission to write the labeler profile and the report reasons, and change the identity document"
    ), "{html}");
    // The fixture's labeler has no reasons: apps can report nothing to it.
    assert!(
        html.contains("Reportable in apps:</strong> nothing. This instance is in community mode")
            && html.contains("no report reasons"),
        "{html}"
    );
    assert!(html.contains("Check again"));
    assert!(html.contains(&format!("#atproto_labeler: https://old.example → {ORIGIN}")));
    assert!(
        html.contains(&e.key.did_key()),
        "the active key, as the plan names it"
    );
    assert!(html.contains("identity:*"));

    let to = e.start().await;
    assert!(e.publisher.is_open(e.labeler));
    let back = e.approve(&to).await;
    let code = q(&back, "code").to_owned();
    // The callback parks the code: nothing is exchanged there.
    let r = e.callback(&back).await;
    assert_eq!(r.status(), 200);
    assert!(r.headers().get("set-cookie").is_none());
    let page = unescape(&r.text().await.unwrap());
    assert!(page.contains(CONTINUE_PATH));
    assert!(e.grants()["access"].as_object().unwrap().is_empty());
    assert!(
        e.grants()["codes"].get(&code).is_some(),
        "the code is unused"
    );
    let (pid, token) = (hidden(&page, "pid"), hidden(&page, "token"));

    // Continue: the same-site POST with the cookie.
    let r = e
        .post(
            CONTINUE_PATH,
            Some(&e.cookie),
            &[("pid", pid.as_str()), ("token", token.as_str())],
        )
        .await;
    assert_eq!(r.status(), 200);
    let page = r.text().await.unwrap();
    assert!(page.contains("Confirm the DID document change"), "{page}");
    // The records are written (created at `self`), the PLC code emailed.
    let service = e.record("app.bsky.labeler.service");
    assert_eq!(
        service["value"]["subjectCollections"]
            .as_array()
            .unwrap()
            .len(),
        5,
        "no twin: no postPrivate"
    );
    assert!(service["value"]["createdAt"].is_string());
    assert!(e.record("tools.cairn.report.reasonSet")["cid"].is_string());
    let plc_code = e.pds.state()["plcEmails"].as_array().unwrap()[0]["code"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(e.revocations().is_empty(), "held for the PLC step");

    let r = e
        .post(
            PLC_PATH,
            Some(&e.cookie),
            &[
                ("pid", pid.as_str()),
                ("token", token.as_str()),
                ("code", plc_code.as_str()),
            ],
        )
        .await;
    // Back to the Publish screen, with the green notice.
    assert_eq!(r.status(), 303);
    let to = r.headers()["location"].to_str().unwrap().to_owned();
    assert_eq!(
        to,
        format!("/ui/labelers/{}/publish?published=1", e.labeler)
    );
    let r = e.get(&to, Some(&e.cookie)).await;
    assert_eq!(r.status(), 200);
    let page = unescape(&r.text().await.unwrap());
    assert!(
        page.contains("<p class=\"banner publish-notice ok\" data-notice>Published ")
            && page.contains("cairn has already signed out of the labeler account."),
        "{page}"
    );
    // The PLC directory names the origin and the active key; the PDS sent
    // its #identity frame.
    let doc = e.plc.state()["docs"][DID].clone();
    let doc: crate::clients::did::DidDocument = serde_json::from_value(doc).unwrap();
    assert_eq!(
        doc.service_endpoint("atproto_labeler").unwrap().as_str(),
        "https://eu.example/"
    );
    assert_eq!(
        doc.verification_key("atproto_label"),
        crate::xrpc::discovery::multibase_of(&e.key.did_key())
    );
    assert_eq!(doc.handle(), Some("eu-labeler.example"), "alsoKnownAs kept");
    assert_eq!(e.pds.state()["plcIdentityFrames"], 1);
    assert_eq!(relay::build_all(&e.relay.state()).len(), 1);
    // Both tokens revoked, at once.
    let kinds: Vec<String> = e
        .revocations()
        .iter()
        .map(|r| r["kind"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(kinds, ["access", "refresh"]);
    for (_, t) in e.grants()["access"].as_object().unwrap() {
        assert_eq!(t["revoked"], true);
    }
    // Recorded: the publish rows with a fresh read-back, and the audit.
    let rows: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT p.record_kind, p.published_cid, p.read_cid, p.published_via
         FROM labeler_publish p JOIN labeler_identity i ON i.id = p.identity_id
         WHERE i.did = $1 ORDER BY p.record_kind DESC",
    )
    .bind(DID)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].1, service["cid"].as_str().unwrap());
    assert_eq!(rows[0].1, rows[0].2, "read back after the write");
    assert_eq!(rows[0].3, "ui");
    assert_eq!(
        e.kinds().await,
        [
            "publish_started",
            "publish_record_written",
            "publish_record_written",
            "plc_operation_submitted",
            "publish_revoked",
            "publish_finished"
        ]
    );
    assert!(!e.publisher.is_open(e.labeler));
    assert_eq!(e.publisher.held(), 0);
    // The screen now shows both records in sync and no document change.
    let html = e.screen().await;
    assert!(html.contains(
        "Labeler profile (what Bluesky apps show):</span> <strong class=\"record-status ok\">up to date"
    ), "{html}");
    assert!(html.contains("nothing to publish"), "{html}");

    // No secret anywhere cairn writes.
    let mut secrets = e.publisher.seen_for_tests();
    secrets.push(code.clone());
    secrets.push(plc_code.clone());
    let g = e.grants();
    secrets.extend(g["access"].as_object().unwrap().keys().cloned());
    secrets.extend(g["refresh"].as_object().unwrap().keys().cloned());
    assert!(
        secrets.len() >= 7,
        "verifier, code, tokens and PLC code: {}",
        secrets.len()
    );
    assert!(secrets.iter().all(|s| s.len() >= 8));
    let db = database_text(&pool).await;
    assert!(
        db.contains("publish_record_written"),
        "the dump reads the audit"
    );
    let logs = cap.text();
    assert!(
        logs.contains("publish_finished"),
        "the capture sees cairn's logs"
    );
    let files = files_text();
    for s in &secrets {
        assert!(!db.contains(s.as_str()), "a secret in the database");
        assert!(!logs.contains(s.as_str()), "a secret in the logs");
        for (path, bytes) in &files {
            assert!(
                !bytes.windows(s.len()).any(|w| w == s.as_bytes()),
                "a secret in {}",
                path.display()
            );
        }
    }
}

///: a Continue POST with no cookie, or with another
/// member's session, is refused and nothing is exchanged (the code stays
/// unused at the server and no token exists); the publish is stopped.
#[crate::testing::cairn_test]
async fn a_continue_without_the_starting_session_is_refused_and_exchanges_nothing(pool: PgPool) {
    let e = env(&pool).await;
    let (pid, token, code) = e.parked().await;
    let r = e
        .post(
            CONTINUE_PATH,
            None,
            &[("pid", pid.as_str()), ("token", token.as_str())],
        )
        .await;
    assert_eq!(r.status(), 403);
    assert!(e.grants()["access"].as_object().unwrap().is_empty());
    assert!(e.grants()["codes"].get(&code).is_some(), "never exchanged");
    assert!(!e.publisher.is_open(e.labeler), "the publish was stopped");
    // The same pid again: gone.
    let r = e
        .post(
            CONTINUE_PATH,
            Some(&e.cookie),
            &[("pid", pid.as_str()), ("token", token.as_str())],
        )
        .await;
    assert_eq!(r.status(), 400);
    assert!(e.grants()["access"].as_object().unwrap().is_empty());

    // Another admin's session cookie.
    let (other, _) = admin_session(&pool, OTHER_ADMIN).await;
    let (pid, token, code) = e.parked().await;
    let r = e
        .post(
            CONTINUE_PATH,
            Some(&other),
            &[("pid", pid.as_str()), ("token", token.as_str())],
        )
        .await;
    assert_eq!(r.status(), 403);
    assert!(e.grants()["access"].as_object().unwrap().is_empty());
    assert!(e.grants()["codes"].get(&code).is_some());
    // The right cookie with a wrong token.
    let (pid, _, _) = e.parked().await;
    let r = e
        .post(
            CONTINUE_PATH,
            Some(&e.cookie),
            &[("pid", pid.as_str()), ("token", "not-the-token")],
        )
        .await;
    assert_eq!(r.status(), 403);
    assert!(e.grants()["access"].as_object().unwrap().is_empty());
    assert!(e.revocations().is_empty(), "nothing was ever issued");
    let stopped: Vec<String> = sqlx::query_scalar(
        "SELECT body->>'reason' FROM config_change WHERE labeler_id = $1 AND kind = 'publish_stopped' ORDER BY id",
    )
    .bind(e.labeler)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(stopped.len(), 3);
    assert!(
        stopped[0].contains("did not carry the UI session"),
        "{stopped:?}"
    );
    assert!(stopped[1].contains("did not carry the UI session"));
    assert!(stopped[2].contains("CSRF"));
    assert!(e.record("app.bsky.labeler.service").is_null());

    // A member who is not an admin cannot start one.
    crate::auth::roles::add_member(&pool, "did:plc:amoderator", Role::Moderator)
        .await
        .unwrap();
    let t = session::create(&pool, "did:plc:amoderator").await.unwrap();
    let r = e
        .post(
            &format!("/ui/labelers/{}/publish", e.labeler),
            Some(&format!("{}={t}", session::COOKIE)),
            &[
                ("csrf", session::csrf_of(&t).as_str()),
                ("identity", DID),
                ("plan", "x"),
            ],
        )
        .await;
    assert_eq!(r.status(), 403);
}

/// A `publish` state presented to the member sign-in route is refused
///, and that publish is ended: its callback then
/// finds nothing, and no token was issued.
#[crate::testing::cairn_test]
async fn a_publish_state_on_the_sign_in_route_is_refused(pool: PgPool) {
    let e = env(&pool).await;
    let to = e.start().await;
    let back = e.approve(&to).await;
    let r = e
        .http
        .get(e.url(crate::ui::oauth::CALLBACK_PATH))
        .query(&back)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    assert!(
        r.headers().get("set-cookie").is_none(),
        "no UI session made"
    );
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM ui_session")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 1, "only the admin's own session");
    assert!(!e.publisher.is_open(e.labeler));
    let r = e.callback(&back).await;
    assert_eq!(r.status(), 400);
    assert!(e.grants()["access"].as_object().unwrap().is_empty());
}

/// : a concurrent change at the PDS (a record appears between
/// the read-back and the write) stops the publish before any write, and
/// the tokens are revoked.
#[crate::testing::cairn_test]
async fn a_concurrent_change_at_the_pds_stops_the_publish(pool: PgPool) {
    let e = env(&pool).await;
    let (pid, token, _) = e.parked().await;
    let uri = format!("at://{DID}/app.bsky.labeler.service/self");
    let theirs = json!({"$type": "app.bsky.labeler.service", "policies": {"labelValues": []},
                         "createdAt": "2026-11-11T00:00:00Z"});
    let cid = crate::model::record::check_version(&theirs, None)
        .unwrap()
        .cid
        .canonical();
    e.pds
        .update(|s| s["records"][&uri] = json!({"cid": cid, "value": theirs}));
    let r = e
        .post(
            CONTINUE_PATH,
            Some(&e.cookie),
            &[("pid", pid.as_str()), ("token", token.as_str())],
        )
        .await;
    assert_eq!(r.status(), 409);
    let page = unescape(&r.text().await.unwrap());
    assert!(page.contains("changed at the PDS"));
    assert!(
        page.contains(&format!(
            "<a href=\"/ui/labelers/{}/publish\">← Back to the Publish page</a>",
            e.labeler
        )),
        "{page}"
    );
    assert_eq!(e.record("app.bsky.labeler.service")["value"], theirs);
    assert!(e.record("tools.cairn.report.reasonSet").is_null());
    assert_eq!(e.revocations().len(), 2, "revoked at once");
    assert!(e.pds.state()["plcEmails"].as_array().unwrap().is_empty());
    assert!(!e.publisher.is_open(e.labeler));
    // A second Publish refreshes nothing by itself: the plan's read-back is
    // stale, so it still plans a create, and the same check stops it.
    let r = e
        .post(
            &format!("/ui/labelers/{}/publish/refresh", e.labeler),
            Some(&e.cookie),
            &[("csrf", e.csrf.as_str())],
        )
        .await;
    assert_eq!(r.status(), 303);
    let html = e.screen().await;
    assert!(
        html.contains("<strong class=\"record-status warn\">out of date: ")
            && html.contains("What will change"),
        "{html}"
    );
}

/// The scopes refused: at PAR the publish never starts; in
/// the token answer, it is revoked and stops; either way the admin is sent
/// to the CLI, with no broader fallback.
#[crate::testing::cairn_test]
async fn refused_scopes_stop_the_publish_and_send_the_admin_to_the_cli(pool: PgPool) {
    let e = env(&pool).await;
    e.pds
        .update(|s| s["oauth"]["refuseScopes"] = json!(["identity:*"]));
    let html = e.screen().await;
    let plan = hidden(&html, "plan");
    let r = e
        .post(
            &format!("/ui/labelers/{}/publish", e.labeler),
            Some(&e.cookie),
            &[
                ("csrf", e.csrf.as_str()),
                ("identity", DID),
                ("plan", plan.as_str()),
            ],
        )
        .await;
    assert_eq!(r.status(), 502);
    assert!(
        r.text()
            .await
            .unwrap()
            .contains("cairn publish-service-record")
    );
    assert!(!e.publisher.is_open(e.labeler));
    let pars: Vec<Value> = e
        .pds
        .log()
        .into_iter()
        .filter(|l| l["path"] == "/oauth/par")
        .collect();
    assert!(!pars.is_empty());
    // At the token: the token is issued without identity:*.
    e.pds.update(|s| s["oauth"]["refuseAt"] = json!("token"));
    let (pid, token, _) = e.parked().await;
    let r = e
        .post(
            CONTINUE_PATH,
            Some(&e.cookie),
            &[("pid", pid.as_str()), ("token", token.as_str())],
        )
        .await;
    assert_eq!(r.status(), 502);
    assert!(
        r.text()
            .await
            .unwrap()
            .contains("cairn publish-service-record")
    );
    assert_eq!(e.revocations().len(), 2);
    assert!(
        e.record("app.bsky.labeler.service").is_null(),
        "nothing written"
    );
    // No transition:generic was ever asked for.
    let asked = serde_json::to_string(&e.pds.state()["oauthGrants"]).unwrap();
    assert!(!asked.contains("transition:generic"));
}

///: a signed operation that changes `alsoKnownAs` is refused, not
/// submitted, and the tokens are revoked.
#[crate::testing::cairn_test]
async fn a_signed_operation_changing_also_known_as_is_not_submitted(pool: PgPool) {
    let e = env(&pool).await;
    e.pds.update(|s| {
        s["plcOps"]["signTamper"] = json!({"alsoKnownAs": ["at://other.example"]});
    });
    let (pid, token, _) = e.parked().await;
    let r = e
        .post(
            CONTINUE_PATH,
            Some(&e.cookie),
            &[("pid", pid.as_str()), ("token", token.as_str())],
        )
        .await;
    assert_eq!(r.status(), 200);
    // A wrong code first: the form again, still open.
    let r = e
        .post(
            PLC_PATH,
            Some(&e.cookie),
            &[
                ("pid", pid.as_str()),
                ("token", token.as_str()),
                ("code", "WRONG-CODE"),
            ],
        )
        .await;
    assert!(r.text().await.unwrap().contains("not accepted"));
    assert!(e.publisher.is_open(e.labeler));
    let code = e.pds.state()["plcCodes"][DID].as_str().unwrap().to_owned();
    let r = e
        .post(
            PLC_PATH,
            Some(&e.cookie),
            &[
                ("pid", pid.as_str()),
                ("token", token.as_str()),
                ("code", code.as_str()),
            ],
        )
        .await;
    let page = r.text().await.unwrap();
    assert!(page.contains("alsoKnownAs"), "{page}");
    assert!(page.contains("did not submit"));
    assert!(
        e.pds.state()["plcSubmits"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "never submitted"
    );
    assert!(e.plc.state()["audit"].get(DID).is_none());
    assert_eq!(e.revocations().len(), 2);
    let reason: String = sqlx::query_scalar(
        "SELECT body->>'reason' FROM config_change WHERE labeler_id = $1 AND kind = 'publish_stopped'",
    )
    .bind(e.labeler)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(reason.contains("alsoKnownAs"), "{reason}");
}

/// One publish of a labeler at a time; Cancel revokes what it holds; a
/// changed plan is refused at Start.
#[crate::testing::cairn_test]
async fn one_publish_per_labeler_cancel_revokes_and_a_stale_plan_is_refused(pool: PgPool) {
    let e = env(&pool).await;
    let html = e.screen().await;
    let stale = hidden(&html, "plan");
    let _to = e.start().await;
    let r = e
        .post(
            &format!("/ui/labelers/{}/publish", e.labeler),
            Some(&e.cookie),
            &[
                ("csrf", e.csrf.as_str()),
                ("identity", DID),
                ("plan", stale.as_str()),
            ],
        )
        .await;
    assert_eq!(r.status(), 409);
    assert!(r.text().await.unwrap().contains("already open"));
    // Abandon that one (its flow lapses): the sweeper ends it after the
    // flow's lifetime; here the same labeler's next publish waits for it.
    e.publisher.lock().sessions.clear();
    e.publisher.lock().open.clear();
    // To the code form, then Cancel: both tokens revoked.
    let (pid, token, _) = e.parked().await;
    let r = e
        .post(
            CONTINUE_PATH,
            Some(&e.cookie),
            &[("pid", pid.as_str()), ("token", token.as_str())],
        )
        .await;
    assert_eq!(r.status(), 200);
    let r = e
        .post(
            CANCEL_PATH,
            Some(&e.cookie),
            &[("pid", pid.as_str()), ("token", token.as_str())],
        )
        .await;
    assert_eq!(r.status(), 200);
    assert_eq!(e.revocations().len(), 2);
    assert!(!e.publisher.is_open(e.labeler));
    // A plan confirmed before a definition changed is refused at Start.
    let html = e.screen().await;
    let before = hidden(&html, "plan");
    sqlx::query(
        "INSERT INTO label_definition (labeler_id, identifier, severity, blurs, default_setting,
                                       adult_only, locales, position, state, updated_at,
                                       updated_by)
         VALUES ($1, 'new-value', 'inform', 'none', 'warn', false,
                 '[{\"lang\": \"en\", \"name\": \"New\", \"description\": \"d\"}]', 99,
                 'active', clock_timestamp(), 'operator')",
    )
    .bind(e.labeler)
    .execute(&pool)
    .await
    .unwrap();
    e.publisher.registry.reload(e.labeler).await.unwrap();
    let r = e
        .post(
            &format!("/ui/labelers/{}/publish", e.labeler),
            Some(&e.cookie),
            &[
                ("csrf", e.csrf.as_str()),
                ("identity", DID),
                ("plan", before.as_str()),
            ],
        )
        .await;
    assert_eq!(r.status(), 409);
    assert!(r.text().await.unwrap().contains("plan changed"));
}

/// The client metadata declares the publish scopes and both redirect
/// URIs; member sign-in still asks for `atproto` alone.
#[test]
fn the_client_metadata_declares_the_publish_scopes() {
    let c = client();
    let m = c.metadata();
    assert_eq!(
        m["scope"],
        "atproto repo:app.bsky.labeler.service repo:tools.cairn.report.reasonSet identity:*"
    );
    assert_eq!(
        m["redirect_uris"],
        json!([
            "https://mod.example/ui/oauth/callback",
            "https://mod.example/ui/oauth/publish-callback"
        ])
    );
}

/// The submit check: only `atproto_label` and `atproto_labeler`
/// may change.
#[test]
fn only_the_label_key_and_the_labeler_endpoint_may_change() {
    let i = Identity {
        id: 2,
        uuid: "u".into(),
        side: crate::model::labeler::registry::Side::Public,
        did: DID.into(),
        origin: ORIGIN.into(),
        host: "eu.example".into(),
        doc_mode: crate::model::labeler::registry::DocMode::Plc,
        pds_url: None,
        repo_key: None,
        active_key: Some("did:key:zQ3shnew".into()),
        handle: None,
    };
    let data = json!({
        "rotationKeys": ["did:key:r1"],
        "verificationMethods": {"atproto": "did:key:a", "atproto_label": "did:key:old"},
        "alsoKnownAs": ["at://eu.example"],
        "services": {"atproto_pds": {"type": "AtprotoPersonalDataServer", "endpoint": "https://pds"}},
    });
    let good = json!({
        "type": "plc_operation", "rotationKeys": ["did:key:r1"],
        "verificationMethods": {"atproto": "did:key:a", "atproto_label": "did:key:zQ3shnew"},
        "alsoKnownAs": ["at://eu.example"],
        "services": {"atproto_pds": {"type": "AtprotoPersonalDataServer", "endpoint": "https://pds"},
                     "atproto_labeler": {"type": "AtprotoLabeler", "endpoint": ORIGIN}},
        "prev": null, "sig": "x",
    });
    assert_eq!(operation_refusal(&good, &data, &i), None);
    for (field, value) in [
        ("rotationKeys", json!(["did:key:r2"])),
        ("alsoKnownAs", json!(["at://other.example"])),
        (
            "verificationMethods",
            json!({"atproto": "did:key:b", "atproto_label": "did:key:zQ3shnew"}),
        ),
        ("services", json!({})),
        ("type", json!("plc_tombstone")),
    ] {
        let mut bad = good.clone();
        bad[field] = value;
        assert_eq!(
            operation_refusal(&bad, &data, &i).as_deref(),
            Some(field),
            "{field}"
        );
    }
}

/// Unpublish, the first step of disabling a labeler, from its Disable or
/// delete tab: the same sign-in as the labeler account; `deleteRecord`
/// with `swapRecord` removes both published records; both tokens are
/// revoked; each step is audited; the missing records are not drift; and
/// no token, code or verifier is in the database, the logs or any file.
/// The primary's tab offers neither disable nor delete, and says why.
#[crate::testing::cairn_test]
async fn an_unpublish_deletes_both_records_revokes_and_stores_no_secret(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install_at(tracing::Level::DEBUG);
    let e = env(&pool).await;
    // An owner: `instance.labelers` (disable, delete) as well.
    sqlx::query(
        "UPDATE member SET instance_role_id = (SELECT id FROM role WHERE built_in = 'owner')
         WHERE did = $1",
    )
    .bind(ADMIN)
    .execute(&pool)
    .await
    .unwrap();
    for (collection, cid) in [
        ("app.bsky.labeler.service", "bafyseedservice"),
        ("tools.cairn.report.reasonSet", "bafyseedreasons"),
    ] {
        e.pds.update(|s| {
            s["records"][format!("at://{DID}/{collection}/self")] =
                json!({"cid": cid, "value": {"$type": collection}});
        });
    }
    let page = format!("/ui/labelers/{}/disable", e.labeler);
    let r = e
        .post(
            &page,
            Some(&e.cookie),
            &[("csrf", e.csrf.as_str()), ("op", "refresh")],
        )
        .await;
    assert_eq!(r.status(), 303);
    let r = e.get(&page, Some(&e.cookie)).await;
    assert_eq!(r.status(), 200);
    let html = unescape(&r.text().await.unwrap());
    assert!(
        html.contains("published: <code>app.bsky.labeler.service</code>, <code>tools.cairn.report.reasonSet</code>"),
        "{html}"
    );
    assert!(
        html.contains("?confirm=disable"),
        "the disable step is offered"
    );
    let plan = hidden(&html, "plan");

    let r = e
        .post(
            &format!("/ui/labelers/{}/publish/unpublish", e.labeler),
            Some(&e.cookie),
            &[
                ("csrf", e.csrf.as_str()),
                ("identity", DID),
                ("plan", plan.as_str()),
            ],
        )
        .await;
    assert_eq!(r.status(), 303, "{:?}", r.text().await);
    let to = r.headers()["location"].to_str().unwrap().to_owned();
    let back = e.approve(&to).await;
    let code = q(&back, "code").to_owned();
    let r = e.callback(&back).await;
    assert_eq!(r.status(), 200);
    let continue_page = unescape(&r.text().await.unwrap());
    assert!(
        continue_page.contains("Continue unpublishing"),
        "{continue_page}"
    );
    let (pid, token) = (
        hidden(&continue_page, "pid"),
        hidden(&continue_page, "token"),
    );
    assert_eq!(
        e.record("app.bsky.labeler.service")["cid"],
        "bafyseedservice"
    );

    let r = e
        .post(
            CONTINUE_PATH,
            Some(&e.cookie),
            &[("pid", pid.as_str()), ("token", token.as_str())],
        )
        .await;
    assert_eq!(r.status(), 303, "{:?}", r.text().await);
    assert_eq!(
        r.headers()["location"].to_str().unwrap(),
        format!("{page}?done=unpublished")
    );
    // Both records are gone from the repo, each deleted with its swap CID.
    assert!(e.record("app.bsky.labeler.service").is_null());
    assert!(e.record("tools.cairn.report.reasonSet").is_null());
    // Each attempt is logged (a DPoP nonce retry repeats one).
    let mut deletes: Vec<Value> = e
        .pds
        .log()
        .into_iter()
        .filter(|l| l["path"] == crate::stubs::pds::write::DELETE)
        .map(|l| l["body"]["swapRecord"].clone())
        .collect();
    deletes.dedup();
    assert_eq!(
        deletes,
        [json!("bafyseedservice"), json!("bafyseedreasons")]
    );
    // Both tokens revoked.
    let kinds: Vec<String> = e
        .revocations()
        .iter()
        .map(|r| r["kind"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(kinds, ["access", "refresh"]);
    assert_eq!(
        e.kinds().await,
        [
            "unpublish_started",
            "unpublish_record_deleted",
            "unpublish_record_deleted",
            "unpublish_revoked",
            "unpublish_finished"
        ]
    );
    assert!(!e.publisher.is_open(e.labeler));
    // Read back as missing, and not drift: cairn unpublished them.
    let states: Vec<(String, bool)> = sqlx::query_as(
        "SELECT p.read_state, p.unpublished_at IS NOT NULL
         FROM labeler_publish p JOIN labeler_identity i ON i.id = p.identity_id
         WHERE i.did = $1 ORDER BY p.record_kind",
    )
    .bind(DID)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(states, [("missing".into(), true), ("missing".into(), true)]);
    let drift =
        crate::model::labeler::publish::drift(&pool, e.publisher.registry(), Some(Mode::Community))
            .await
            .unwrap();
    assert!(drift.iter().all(|d| d.did != DID), "{drift:?}");
    let html = unescape(
        &e.get(&format!("{page}?done=unpublished"), Some(&e.cookie))
            .await
            .text()
            .await
            .unwrap(),
    );
    assert!(
        html.contains("Unpublished: its records were deleted"),
        "{html}"
    );
    assert!(html.contains("nothing published."));

    // No secret anywhere cairn writes.
    let mut secrets = e.publisher.seen_for_tests();
    secrets.push(code);
    let g = e.grants();
    secrets.extend(g["access"].as_object().unwrap().keys().cloned());
    secrets.extend(g["refresh"].as_object().unwrap().keys().cloned());
    assert!(
        secrets.len() >= 4,
        "verifier, code and tokens: {}",
        secrets.len()
    );
    let db = database_text(&pool).await;
    assert!(
        db.contains("unpublish_record_deleted"),
        "the dump reads the audit"
    );
    let logs = cap.text();
    assert!(
        logs.contains("publish_finished"),
        "the capture sees cairn's logs"
    );
    let files = files_text();
    for s in &secrets {
        assert!(!db.contains(s.as_str()), "a secret in the database");
        assert!(!logs.contains(s.as_str()), "a secret in the logs");
        for (path, bytes) in &files {
            assert!(
                !bytes.windows(s.len()).any(|w| w == s.as_bytes()),
                "a secret in {}",
                path.display()
            );
        }
    }

    // The primary: neither disable nor delete is offered, with the reason.
    let html = unescape(
        &e.get("/ui/labelers/1/disable", Some(&e.cookie))
            .await
            .text()
            .await
            .unwrap(),
    );
    assert!(
        html.contains(crate::model::labeler::lifecycle::PRIMARY_FIXED),
        "{html}"
    );
    assert!(!html.contains("confirm=disable"));
    assert!(!html.contains("confirm=delete"));
    let r = e
        .post(
            "/ui/labelers/1/disable",
            Some(&e.cookie),
            &[
                ("csrf", e.csrf.as_str()),
                ("op", "disable"),
                ("confirm", "yes"),
            ],
        )
        .await;
    assert_eq!(r.status(), 400);
    let state: String = sqlx::query_scalar("SELECT state FROM labeler WHERE id = 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(state, "active");
}
