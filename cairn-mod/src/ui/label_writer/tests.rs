//! Signing in as a community labeler's account against the stubs (the PDS
//! stub as the account's PDS and OAuth server): a PDS that drops the
//! `space:` grant from its token answer is refused and revoked with nothing
//! kept; one that grants it is kept in the key directory (mode 600), names
//! the account on the labeler, and leaves no token in any table, log or
//! page; sign-out revokes it and clears everything.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Extension;
use serde_json::json;
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::model::reasons::ReasonList;
use crate::stubs::Ctl;
use crate::testing::identity::Identity;
use crate::testing::log_capture::Capture;
use crate::testing::{Reply, config_with};
use crate::ui::oauth::{Client, EcKey, SPACE_LABEL_SCOPE};
use crate::ui::reports_tests::{Who, signed_in_as, unescape};
use crate::ui::status::StatusSources;
use crate::verification::tests::{doc, pds};

const ADMIN: &str = "did:plc:labelwriteradminzaaaaaaaa";
const UMBRAE_ID: &str = "did:web:mod.example:labeler:abcdefghijklmnopqrstuvwxyz";
const APP: &str = "did:web:prism.example#umbrae_app";

struct Env {
    addr: SocketAddr,
    http: reqwest::Client,
    pds: Ctl,
    did: String,
    dir: PathBuf,
    writers: Arc<LabelWriters>,
    _id: Identity,
}

impl Env {
    fn url(&self, p: &str) -> String {
        format!("http://{}{p}", self.addr)
    }

    async fn post(&self, path: &str, who: &Who, form: &[(&str, &str)]) -> (u16, String, String) {
        let r = self
            .http
            .post(self.url(path))
            .header("cookie", &who.cookie)
            .form(form)
            .send()
            .await
            .unwrap();
        let s = r.status().as_u16();
        let loc = r
            .headers()
            .get("location")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        (s, loc, unescape(&r.text().await.unwrap()))
    }

    /// Press "Sign in as the labeler account", approve at the stub, and
    /// reach the Continue page from the callback: `(pid, token)`.
    async fn parked(&self, admin: &Who, id: i64) -> (String, String) {
        let path = SIGN_IN_PATH.replace("{id}", &id.to_string());
        let (s, _, body) = self
            .post(
                &path,
                admin,
                &[
                    ("csrf", admin.csrf.as_str()),
                    ("account", self.did.as_str()),
                ],
            )
            .await;
        assert_eq!(s, 200, "{body}");
        let to = crate::ui::leaves_for(&body);
        let r = self.http.get(&to).send().await.unwrap();
        assert_eq!(r.status(), 303, "{:?}", r.text().await);
        let back = url::Url::parse(r.headers()["location"].to_str().unwrap()).unwrap();
        assert_eq!(back.path(), LABEL_WRITER_CALLBACK_PATH);
        let pairs: Vec<(String, String)> = back.query_pairs().into_owned().collect();
        let r = self
            .http
            .get(self.url(LABEL_WRITER_CALLBACK_PATH))
            .query(&pairs)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let html = unescape(&r.text().await.unwrap());
        assert!(
            html.contains("Continue signing in as the labeler account"),
            "{html}"
        );
        (hidden(&html, "pid"), hidden(&html, "token"))
    }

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
}

fn hidden(html: &str, name: &str) -> String {
    let pat = format!("name=\"{name}\" value=\"");
    let at = html
        .find(&pat)
        .unwrap_or_else(|| panic!("no {name} in {html}"));
    let rest = &html[at + pat.len()..];
    rest[..rest.find('"').unwrap()].to_owned()
}

async fn env(pool: &PgPool) -> Env {
    let loaded = config_with("postgres://u@h/d", "/k", "");
    let id = Identity::start().await;
    let (pds, pds_url) = pds().await;
    let did = crate::testing::plc("labelwriteraccount");
    id.answer(&did, [Reply::json(200, &doc(&did, Some(&pds_url)))]);
    let http = crate::verification::tests::http();
    let client = Client::new(&loaded.config, EcKey::from_bytes(&[9u8; 32]).unwrap());
    let mut meta = client.metadata();
    meta["jwks"] = client.jwks();
    pds.update(|s| s["oauth"]["clients"][client.client_id()] = meta.clone());
    let flows = Flows::new(Arc::new(client), http.clone(), id.resolver.clone());
    let dir = crate::testing::key_dir();
    let writers = Arc::new(LabelWriters::new(
        pool.clone(),
        flows.clone(),
        Some(dir.clone()),
    ));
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
    let app = crate::ui::router(state).layer(Extension(writers.clone()));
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
        did,
        dir,
        writers,
        _id: id,
    }
}

async fn community_labeler(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO labeler (slug, display_name, kind, state, created_at, created_by, umbrae_id,
                              umbrae_community_app, umbrae_community_key, umbrae_policy)
         VALUES ('art', 'Art', 'labels_only', 'active', clock_timestamp(), 'operator', $1,
                 $2, 'art', $3)
         RETURNING id",
    )
    .bind(UMBRAE_ID)
    .bind(APP)
    .bind(crate::umbrae_labeler::community::policy_for(APP))
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn writer_did(pool: &PgPool, id: i64) -> Option<String> {
    sqlx::query_scalar("SELECT umbrae_writer_did FROM labeler WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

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

/// A PDS that drops the `space:` grant without a word (as one without
/// Umbrae writes does) is refused: "this PDS doesn't support Umbrae label
/// writes", the tokens revoked, no file, no account named. A PDS that
/// grants it is kept, the account named on the labeler and in force for
/// the outbox; no token reaches a table, a log line or the Overview; and
/// sign-out revokes it and clears the file, the account and the session.
#[crate::testing::cairn_test]
async fn the_labeler_account_is_kept_only_with_the_space_grant(pool: PgPool) {
    use std::os::unix::fs::MetadataExt;
    let cap = Capture::default();
    let _guard = cap.install_at(tracing::Level::DEBUG);
    let e = env(&pool).await;
    let id = community_labeler(&pool).await;
    let admin = signed_in_as(&pool, ADMIN, Role::Admin).await;
    // An admin of this labeler (labeler.setup on it).
    sqlx::query(
        "INSERT INTO member_role (member_did, labeler_id, role_id, granted_by, granted_at)
         VALUES ($1, $2, (SELECT id FROM role WHERE built_in = 'admin'), 'operator',
                 clock_timestamp())",
    )
    .bind(ADMIN)
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let file = e.dir.join(session_file(id));

    e.pds.update(|s| {
        s["oauth"]["refuseScopes"] = json!([SPACE_LABEL_SCOPE]);
        s["oauth"]["refuseAt"] = json!("token");
    });
    let (pid, token) = e.parked(&admin, id).await;
    let (s, _, body) = e
        .post(CONTINUE_PATH, &admin, &[("pid", &pid), ("token", &token)])
        .await;
    assert_eq!(s, 502, "{body}");
    assert!(
        body.contains("doesn't support Umbrae label writes"),
        "{body}"
    );
    assert!(!file.exists());
    assert_eq!(writer_did(&pool, id).await, None);
    assert!(e.writers.writer(id).is_none());
    let revoked = e.pds.state()["revocations"].as_array().map_or(0, Vec::len);
    assert!(revoked > 0, "the refused sign-in's tokens are revoked");

    e.pds.update(|s| s["oauth"]["refuseScopes"] = json!([]));
    let (pid, token) = e.parked(&admin, id).await;
    let (s, to, body) = e
        .post(CONTINUE_PATH, &admin, &[("pid", &pid), ("token", &token)])
        .await;
    assert_eq!(s, 303, "{body}");
    assert!(to.starts_with(&format!("/ui/labelers/{id}")), "{to}");
    assert_eq!(std::fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
    assert_eq!(writer_did(&pool, id).await.as_deref(), Some(e.did.as_str()));
    assert_eq!(e.writers.writer(id).as_deref(), Some(e.did.as_str()));

    let card = view(&pool, id).await.unwrap();
    assert_eq!(card.did, e.did);
    assert!(card.expired.is_empty());
    let db = database_text(&pool).await;
    let logs = cap.text();
    let tokens = e.tokens();
    assert!(!tokens.is_empty());
    for t in tokens {
        assert!(!db.contains(&t), "a token in the database");
        assert!(!logs.contains(&t), "a token in the logs");
        assert!(!format!("{card:?}").contains(&t), "a token on the card");
    }

    let (s, _, body) = e
        .post(
            &SIGN_OUT_PATH.replace("{id}", &id.to_string()),
            &admin,
            &[("csrf", admin.csrf.as_str())],
        )
        .await;
    assert_eq!(s, 303, "{body}");
    assert!(!file.exists());
    assert_eq!(writer_did(&pool, id).await, None);
    assert!(e.writers.writer(id).is_none());
}
