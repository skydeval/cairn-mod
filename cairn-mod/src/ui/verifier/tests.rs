//! The verifier set up from the UI against the stubs (the PDS stub as the
//! verifier's PDS and OAuth server, the PLC stub): look-up, save, sign-in,
//! a grant written through the kept session, sign-out and removal; and the
//! safety rules: only `labeler.setup` on the primary changes anything, a
//! sign-in as another account is refused and revoked with nothing kept, the
//! file's `[verification]` always wins, and no token reaches a page, a log,
//! an audit row or any table.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Extension;

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::config::VerificationConfig;
use crate::model::reasons::ReasonList;
use crate::stubs::Ctl;
use crate::testing::identity::Identity;
use crate::testing::log_capture::Capture;
use crate::testing::{Reply, config_with};
use crate::ui::oauth::{Client, EcKey};
use crate::ui::reports_tests::{Who, signed_in_as, unescape};
use crate::ui::status::StatusSources;
use crate::verification::live::Live;
use crate::verification::tests::{Fixed, config, doc, pds};
use crate::verification::{Profiles, Verifier};

const ADMIN: &str = "did:plc:uisetupadminzaaaaaaaaaaaa";
const MODERATOR: &str = "did:plc:uisetupmoderatorzaaaaaaa";

struct Env {
    addr: SocketAddr,
    http: reqwest::Client,
    pds: Ctl,
    pds_url: String,
    did: String,
    dir: PathBuf,
    signin: Arc<VerifierSignIn>,
    live: Arc<Live>,
    profiles: Arc<Fixed>,
    _id: Identity,
}

impl Env {
    fn url(&self, p: &str) -> String {
        format!("http://{}{p}", self.addr)
    }

    async fn get(&self, path: &str, who: &Who) -> (u16, String) {
        let r = self
            .http
            .get(self.url(path))
            .header("cookie", &who.cookie)
            .send()
            .await
            .unwrap();
        let s = r.status().as_u16();
        (s, unescape(&r.text().await.unwrap()))
    }

    async fn post(
        &self,
        path: &str,
        who: Option<&Who>,
        form: &[(&str, &str)],
    ) -> (u16, String, String) {
        let mut r = self.http.post(self.url(path)).form(form);
        if let Some(w) = who {
            r = r.header("cookie", &w.cookie);
        }
        let r = r.send().await.unwrap();
        let s = r.status().as_u16();
        let loc = r
            .headers()
            .get("location")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        (s, loc, unescape(&r.text().await.unwrap()))
    }

    /// Press "Sign in as the verifier", approve at the stub, and reach the
    /// Continue page from the callback (no cookie, as a browser arrives
    /// from another site): `(pid, token)`.
    async fn parked(&self, admin: &Who) -> (String, String) {
        let (s, _, body) = self
            .post(SIGN_IN_PATH, Some(admin), &[("csrf", admin.csrf.as_str())])
            .await;
        assert_eq!(s, 200, "{body}");
        let to = crate::ui::leaves_for(&body);
        let r = self.http.get(&to).send().await.unwrap();
        assert_eq!(r.status(), 303, "{:?}", r.text().await);
        let back = url::Url::parse(r.headers()["location"].to_str().unwrap()).unwrap();
        assert_eq!(back.path(), crate::ui::oauth::VERIFIER_CALLBACK_PATH);
        let pairs: Vec<(String, String)> = back.query_pairs().into_owned().collect();
        let r = self
            .http
            .get(self.url(crate::ui::oauth::VERIFIER_CALLBACK_PATH))
            .query(&pairs)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let html = unescape(&r.text().await.unwrap());
        assert!(
            html.contains("Continue signing in as the verifier"),
            "{html}"
        );
        (hidden(&html, "pid"), hidden(&html, "token"))
    }

    /// Every token the stub issued.
    fn tokens(&self) -> Vec<String> {
        let g = self.pds.state()["oauthGrants"].clone();
        ["access", "refresh"]
            .iter()
            .flat_map(|k| {
                g[*k]
                    .as_object()
                    .map(|o| o.keys().cloned().collect::<Vec<_>>())
                    .unwrap_or_default()
            })
            .collect()
    }

    fn file(&self) -> PathBuf {
        self.dir.join(SESSION_FILE)
    }
}

fn hidden(html: &str, name: &str) -> String {
    let pat = format!("name=\"{name}\" value=\"");
    let at = html
        .find(&pat)
        .unwrap_or_else(|| panic!("no {name} in {html}"));
    let rest = &html[at + pat.len()..];
    rest[..rest.find('"').unwrap()].to_owned()
}

/// cairn's UI over the stubs: the verifier the file pins (`in_file`), else
/// the one the setup form saves.
async fn env(pool: &PgPool, in_file: Option<VerificationConfig>) -> Env {
    let loaded = config_with("postgres://u@h/d", "/k", "");
    let id = Identity::start().await;
    let (pds, pds_url) = pds().await;
    let did = crate::testing::plc("uisetupverifier");
    id.answer(&did, [Reply::json(200, &doc(&did, Some(&pds_url)))]);
    let http = crate::verification::tests::http();
    let client = Client::new(&loaded.config, EcKey::from_bytes(&[9u8; 32]).unwrap());
    let mut meta = client.metadata();
    meta["jwks"] = client.jwks();
    pds.update(|s| s["oauth"]["clients"][client.client_id()] = meta.clone());
    let flows = Flows::new(Arc::new(client), http.clone(), id.resolver.clone());
    let dir = crate::testing::key_dir();
    let signin = Arc::new(VerifierSignIn::new(
        pool.clone(),
        flows.clone(),
        Some(dir.clone()),
    ));
    let profiles = Arc::new(Fixed::default());
    let live = match in_file {
        Some(c) => Live::file(crate::verification::tests::verifier(
            pool,
            &id,
            c,
            None,
            None,
            profiles.clone(),
        )),
        None => {
            let (p, r, si) = (pool.clone(), id.resolver.clone(), signin.clone());
            let pr: Arc<dyn Profiles> = profiles.clone();
            Live::database(
                pool.clone(),
                Arc::new(move |c: VerificationConfig| {
                    Verifier::new(
                        p.clone(),
                        c,
                        crate::verification::tests::http(),
                        r.clone(),
                        None,
                        None,
                        pr.clone(),
                    )
                    .with_oauth(si.clone())
                }),
            )
        }
    };
    let scope = crate::model::scope::ScopeHandle::fixed(crate::intake::tests::scoped(
        crate::config::Mode::Community,
    ));
    let state = UiState {
        pool: pool.clone(),
        flows,
        status: StatusSources {
            scope,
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
        service: None,
        refresh_gate: Arc::default(),
        panel: Arc::default(),
        media: crate::media::Media::default(),
    };
    let ui = VerificationUi {
        verifier: live.clone(),
        profiles: profiles.clone(),
        signin: Some(signin.clone()),
    };
    let app = crate::ui::router(state).layer(Extension(Arc::new(ui)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    Env {
        addr,
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        pds,
        pds_url,
        did,
        dir,
        signin,
        live,
        profiles,
        _id: id,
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

async fn instance_kinds(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT kind FROM config_change WHERE labeler_id IS NULL ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// Set up from the screen, end to end: the look-up shows the DID, handle
/// and PDS before saving; the save is in force at once (getTrustedVerifier
/// names it); the sign-in parks at Continue and keeps the session in the
/// key directory (mode 600); a grant is written through it; sign-out
/// revokes it and deletes the file; removal clears the settings and keeps
/// the rows. Every change is audited, and no token is in any table, log or
/// page.
#[crate::testing::cairn_test]
async fn the_verifier_is_set_up_signed_in_and_written_from_the_ui(pool: PgPool) {
    use std::os::unix::fs::MetadataExt;
    let cap = Capture::default();
    let _guard = cap.install_at(tracing::Level::DEBUG);
    let e = env(&pool, None).await;
    let admin = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let mut pages = Vec::new();

    let (s, page) = e.get(CONFIGURE_PATH, &admin).await;
    assert_eq!(s, 200, "{page}");
    assert!(
        page.contains("No verifier") && page.contains("Set up the verifier"),
        "{page}"
    );
    let (s, page) = e
        .get(&nav::href(CONFIGURE_PATH, "account", &e.did), &admin)
        .await;
    assert_eq!(s, 200, "{page}");
    assert!(
        page.contains("<dd>verifier.test</dd>"),
        "the handle: {page}"
    );
    assert!(page.contains(&e.pds_url), "the PDS: {page}");
    assert!(
        settings::load(&pool).await.unwrap().is_none(),
        "nothing saved yet"
    );

    let (s, loc, body) = e
        .post(
            SETUP_PATH,
            Some(&admin),
            &[
                ("csrf", admin.csrf.as_str()),
                ("did", e.did.as_str()),
                ("login_url", ""),
                ("issuers", ""),
                ("jetstream_url", ""),
                ("publish_to_prism", "on"),
            ],
        )
        .await;
    assert_eq!(
        (s, loc.as_str()),
        (303, "/ui/configure/verification?outcome=saved"),
        "{body}"
    );
    let saved = settings::load(&pool).await.unwrap().unwrap();
    assert_eq!(saved.did, e.did);
    assert_eq!(
        saved.login_url, e.pds_url,
        "the login service defaults to the PDS"
    );
    assert_eq!(saved.set_by, ADMIN);
    assert_eq!(
        e.live.current().unwrap().did(),
        e.did,
        "in force without a restart"
    );
    let loaded = config_with("postgres://u@h/d", "/k", "");
    assert_eq!(
        crate::verification::trusted::current_in_force(&loaded.config, &pool)
            .await
            .unwrap()
            .as_deref(),
        Some(e.did.as_str())
    );

    // Sign in as the verifier; the session is kept.
    let (pid, token) = e.parked(&admin).await;
    assert!(!e.file().exists(), "nothing kept before Continue");
    let (s, loc, body) = e
        .post(
            CONTINUE_PATH,
            Some(&admin),
            &[("pid", pid.as_str()), ("token", token.as_str())],
        )
        .await;
    assert_eq!(
        (s, loc.as_str()),
        (303, "/ui/configure/verification?outcome=signed-in"),
        "{body}"
    );
    let meta = std::fs::metadata(e.file()).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o600);
    assert!(e.signin.holds(&e.did));
    let (_, page) = e.get(CONFIGURE_PATH, &admin).await;
    assert!(
        page.contains(&format!("Signed in as {} since", e.did)),
        "{page}"
    );
    assert!(page.contains("Sign out verifier"), "{page}");
    pages.push(page);

    // A grant from the Verifications screen goes through the session.
    let subject = crate::testing::plc("uisetupsubject");
    e.profiles.set(&subject, "subject.test", "The Subject");
    let (s, loc, body) = e
        .post(
            crate::ui::verification::GRANT_PATH,
            Some(&admin),
            &[
                ("csrf", admin.csrf.as_str()),
                ("subject", subject.as_str()),
                ("handle", "subject.test"),
                ("display_name", "The Subject"),
                ("return_to", crate::ui::verification::LIST_PATH),
            ],
        )
        .await;
    assert_eq!(s, 303, "{body}");
    assert!(loc.ends_with("outcome=granted"), "{loc}");
    let records = e.pds.state()["records"].clone();
    let prefix = format!("at://{}/app.bsky.graph.verification/", e.did);
    assert!(
        records
            .as_object()
            .unwrap()
            .keys()
            .any(|k| k.starts_with(&prefix)),
        "{records}"
    );
    let (_, page) = e.get(CONFIGURE_PATH, &admin).await;
    assert!(page.contains("the last write just now"), "{page}");
    pages.push(page);

    // Sign out: revoked, the file deleted.
    let before = e.pds.state()["revocations"].as_array().map_or(0, Vec::len);
    let (s, loc, _) = e
        .post(
            SIGN_OUT_PATH,
            Some(&admin),
            &[("csrf", admin.csrf.as_str())],
        )
        .await;
    assert_eq!(
        (s, loc.as_str()),
        (303, "/ui/configure/verification?outcome=signed-out")
    );
    assert!(!e.file().exists());
    assert!(!e.signin.holds(&e.did));
    assert!(e.pds.state()["revocations"].as_array().map_or(0, Vec::len) > before);

    // Remove: the settings gone, the rows kept.
    let (s, loc, _) = e
        .post(REMOVE_PATH, Some(&admin), &[("csrf", admin.csrf.as_str())])
        .await;
    assert_eq!(
        (s, loc.as_str()),
        (303, "/ui/configure/verification?outcome=removed")
    );
    assert!(settings::load(&pool).await.unwrap().is_none());
    assert!(e.live.current().is_none(), "removed without a restart");
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM verification WHERE subject = $1")
        .bind(&subject)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(kept, 1);
    let (_, page) = e.get(CONFIGURE_PATH, &admin).await;
    pages.push(page);

    assert_eq!(
        instance_kinds(&pool).await,
        vec![
            settings::SET,
            settings::SIGNED_IN,
            settings::SIGNED_OUT,
            settings::REMOVED
        ]
    );
    // No token anywhere but the key directory's file (deleted by now).
    let tokens = e.tokens();
    assert!(tokens.len() >= 2, "{tokens:?}");
    let db = database_text(&pool).await;
    let logs = cap.text();
    for t in &tokens {
        assert!(!db.contains(t.as_str()), "a token in the database");
        assert!(!logs.contains(t.as_str()), "a token in the logs");
        for p in &pages {
            assert!(!p.contains(t.as_str()), "a token on a page");
        }
    }
}

/// A sign-in as another account is refused: its tokens revoked, nothing
/// kept (no file, no state), the refusal audited.
#[crate::testing::cairn_test]
async fn a_sign_in_as_another_account_is_refused_revoked_and_not_kept(pool: PgPool) {
    let e = env(&pool, None).await;
    let admin = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let (s, _, body) = e
        .post(
            SETUP_PATH,
            Some(&admin),
            &[("csrf", admin.csrf.as_str()), ("did", e.did.as_str())],
        )
        .await;
    assert_eq!(s, 303, "{body}");
    let other = crate::testing::plc("uisetupimposter");
    e.pds.update(|s| s["oauth"]["signInAs"] = json!(other));
    let (pid, token) = e.parked(&admin).await;
    let (s, _, body) = e
        .post(
            CONTINUE_PATH,
            Some(&admin),
            &[("pid", pid.as_str()), ("token", token.as_str())],
        )
        .await;
    assert_eq!(s, 403, "{body}");
    assert!(body.contains("which is not the verifier"), "{body}");
    let revoked: Vec<Value> = e.pds.state()["revocations"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        revoked.iter().any(|r| r["sub"] == json!(other)),
        "{revoked:?}"
    );
    assert!(!e.file().exists(), "nothing kept");
    assert!(!e.signin.holds(&other) && !e.signin.holds(&e.did));
    assert!(e.signin.status().await.unwrap().is_none(), "no state");
    assert_eq!(
        instance_kinds(&pool).await,
        vec![settings::SET, settings::SIGN_IN_REFUSED]
    );
}

/// Only `labeler.setup` on the primary sets the verifier up or signs in as
/// it; the file's `[verification]` always wins over the form.
#[crate::testing::cairn_test]
async fn only_an_admin_changes_the_verifier_and_the_file_wins(pool: PgPool) {
    let e = env(&pool, None).await;
    let moderator = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let (s, _, _) = e
        .post(
            SETUP_PATH,
            Some(&moderator),
            &[("csrf", moderator.csrf.as_str()), ("did", e.did.as_str())],
        )
        .await;
    assert_eq!(s, 403);
    assert!(settings::load(&pool).await.unwrap().is_none());
    let admin = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let (s, _, body) = e
        .post(
            SETUP_PATH,
            Some(&admin),
            &[("csrf", admin.csrf.as_str()), ("did", e.did.as_str())],
        )
        .await;
    assert_eq!(s, 303, "{body}");
    for path in [SIGN_IN_PATH, SIGN_OUT_PATH, REMOVE_PATH] {
        let (s, _, _) = e
            .post(path, Some(&moderator), &[("csrf", moderator.csrf.as_str())])
            .await;
        assert_eq!(s, 403, "{path}");
    }
    assert!(
        !e.pds
            .log()
            .iter()
            .any(|l| l["path"] == crate::stubs::oauth::PAR_PATH),
        "no sign-in started"
    );
    assert!(
        settings::load(&pool).await.unwrap().is_some(),
        "not removed"
    );
    // A missing CSRF token changes nothing either.
    let (s, _, _) = e.post(REMOVE_PATH, Some(&admin), &[]).await;
    assert_eq!(s, 403);
    assert_eq!(instance_kinds(&pool).await, vec![settings::SET]);

    // The file's section: shown read-only, and the form refused.
    let pinned = crate::testing::plc("uisetupfileverifier");
    let f = env(&pool, Some(config(&pinned, "https://login.example"))).await;
    let (s, page) = f.get(CONFIGURE_PATH, &admin).await;
    assert_eq!(s, 200, "{page}");
    assert!(page.contains("Set in the configuration file"), "{page}");
    assert!(page.contains("<fieldset disabled>"), "{page}");
    let (s, _, body) = f
        .post(
            SETUP_PATH,
            Some(&admin),
            &[("csrf", admin.csrf.as_str()), ("did", f.did.as_str())],
        )
        .await;
    assert_eq!(s, 409, "{body}");
    let (s, _, _) = f
        .post(REMOVE_PATH, Some(&admin), &[("csrf", admin.csrf.as_str())])
        .await;
    assert_eq!(s, 409);
    assert_eq!(
        f.live.current().unwrap().did(),
        pinned,
        "the file's verifier stays"
    );
    assert_eq!(
        settings::load(&pool).await.unwrap().unwrap().did,
        e.did,
        "the saved row is untouched"
    );
}
