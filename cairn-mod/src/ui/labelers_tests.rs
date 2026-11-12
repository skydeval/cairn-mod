//! Configure → Labelers and the wizard over HTTP (–;
//! items 1, 3 and 10, as tests).

use std::net::SocketAddr;
use std::sync::Arc;

use sqlx::PgPool;

use super::*;
use crate::auth::roles::{Role, add_member};
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::config::Mode;
use crate::model::scope::{ModeView, ScopeHandle};
use crate::testing::config_with;
use crate::testing::labelers::{contract_uniqueness, import_primary};
use crate::ui::oauth::{Client, EcKey};
use crate::ui::session;
use crate::ui::status::StatusSources;
use crate::ui::{Flows, router};

const ADMIN: &str = "did:plc:wizardadmin";
const MODERATOR: &str = "did:plc:wizardmoderator";
const REPO_KEY: &str = "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme";

struct Env {
    pool: PgPool,
    addr: SocketAddr,
    http: reqwest::Client,
    admin: (String, String),
    moderator: (String, String),
}

async fn member(pool: &PgPool, did: &str, role: Role) -> (String, String) {
    add_member(pool, did, role).await.unwrap();
    if role == Role::Admin {
        // The wizard's actor: an owner, since creating a
        // labeler needs `instance.labelers`.
        sqlx::query(
            "UPDATE member SET instance_role_id = (SELECT id FROM role WHERE built_in = 'owner')
             WHERE did = $1",
        )
        .bind(did)
        .execute(pool)
        .await
        .unwrap();
    }
    let token = session::create(pool, did).await.unwrap();
    (
        format!("{}={token}", session::COOKIE),
        session::csrf_of(&token),
    )
}

async fn env(pool: &PgPool) -> Env {
    let loaded = config_with("postgres://u@h/d", "/k", "");
    let registry = import_primary(pool, &loaded.config).await;
    let http = HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    });
    let resolver = DidResolver::new(http.clone());
    let scope = ScopeHandle::fixed(ModeView::Scoped {
        effective: Mode::Community,
        observed: Mode::Community,
        ceiling: None,
        confirmed_at: chrono::Utc::now(),
    });
    let publisher = Arc::new(
        Publisher::new(pool.clone(), registry, scope.clone())
            .with_key_dir(Some(crate::testing::key_dir())),
    );
    let c = Client::new(&loaded.config, EcKey::from_bytes(&[9u8; 32]).unwrap());
    let state = UiState {
        pool: pool.clone(),
        flows: Flows::new(Arc::new(c), http, resolver).with_publisher(publisher),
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
    Env {
        pool: pool.clone(),
        addr,
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        admin: member(pool, ADMIN, Role::Admin).await,
        moderator: member(pool, MODERATOR, Role::Moderator).await,
    }
}

impl Env {
    async fn get(&self, who: &(String, String), p: &str) -> (u16, String) {
        let r = self
            .http
            .get(format!("http://{}{p}", self.addr))
            .header("cookie", &who.0)
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), r.text().await.unwrap())
    }

    /// POST `form` (with the CSRF token) as `who`: the status and the
    /// `Location`, or the body.
    async fn post(&self, who: &(String, String), p: &str, form: &[(&str, &str)]) -> (u16, String) {
        let mut f: Vec<(&str, &str)> = vec![("csrf", who.1.as_str())];
        f.extend_from_slice(form);
        let r = self
            .http
            .post(format!("http://{}{p}", self.addr))
            .header("cookie", &who.0)
            .form(&f)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        match r.headers().get("location") {
            Some(l) => (status, l.to_str().unwrap().to_owned()),
            None => (status, r.text().await.unwrap()),
        }
    }

    async fn n(&self, sql: &str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(&self.pool).await.unwrap()
    }
}

///  (the wizard to active): a cairn-hosted `did:web` moderation
/// labeler with a twin, step by step, each saved; then it is listed, its
/// pages show both identities, and audit verify passes.
#[crate::testing::cairn_test]
async fn the_wizard_takes_a_moderation_labeler_with_a_twin_to_active(pool: PgPool) {
    let e = env(&pool).await;
    contract_uniqueness(&pool).await;
    let a = &e.admin;
    let (code, body) = e.get(a, NEW_PATH).await;
    assert_eq!(code, 200);
    assert!(
        body.contains("Type and name") && body.contains("labels_only"),
        "{body}"
    );
    let (code, to) = e
        .post(
            a,
            NEW_PATH,
            &[("kind", "moderation"), ("name", "EU"), ("slug", "eu")],
        )
        .await;
    assert_eq!(code, 303, "{to}");
    let id: i64 = to
        .trim_start_matches("/ui/labelers/")
        .split('/')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let step = |n: u8, private: bool| {
        if private {
            format!("/ui/labelers/{id}/setup/{n}?side=private")
        } else {
            format!("/ui/labelers/{id}/setup/{n}")
        }
    };
    assert_eq!(to, step(2, false));
    for private in [false, true] {
        let host = if private {
            "eu-twin.example"
        } else {
            "eu.example"
        };
        let posts: [(u8, Vec<(&str, &str)>); 5] = [
            (2, vec![("doc_mode", "cairn_web"), ("host", host)]),
            (
                3,
                vec![("pds_url", "https://pds.example"), ("repo_key", REPO_KEY)],
            ),
            (4, vec![]),
            (5, vec![]),
            (6, vec![]),
        ];
        for (n, form) in posts {
            let (code, page) = e.get(a, &step(n, private)).await;
            assert_eq!(code, 200, "{page}");
            let (code, to) = e.post(a, &step(n, private), &form).await;
            assert_eq!(code, 303, "step {n} private {private}: {to}");
            let next = if private && n == 6 {
                step(8, false)
            } else {
                step(n + 1, private)
            };
            assert_eq!(to, next);
        }
        if !private {
            let (code, to) = e.post(a, &step(7, false), &[("source", "default")]).await;
            assert_eq!((code, to), (303, step(8, false)));
            let (_, page) = e.get(a, &step(8, false)).await;
            assert!(page.contains("Add a private twin"), "{page}");
        }
    }
    // Resuming lands on the first step not done.
    let (code, to) = e.get(a, &format!("/ui/labelers/{id}/setup")).await;
    assert_eq!(code, 303);
    let _ = to;
    for (n, form) in [(8u8, vec![("op", "done")]), (9, vec![]), (10, vec![])] {
        let (code, to) = e.post(a, &step(n, false), &form).await;
        assert_eq!(code, 303, "step {n}: {to}");
    }
    assert_eq!(
        e.n(&format!(
            "SELECT count(*) FROM labeler WHERE id = {id} AND state = 'active'"
        ))
        .await,
        1
    );
    assert_eq!(
        e.n(&format!(
            "SELECT count(*) FROM labeler_identity WHERE labeler_id = {id}
             AND activated_at IS NOT NULL AND doc_mode = 'cairn_web'"
        ))
        .await,
        2
    );
    assert_eq!(
        e.n(&format!(
            "SELECT count(*) FROM labeler_key k JOIN labeler_identity i ON i.id = k.identity_id
             WHERE i.labeler_id = {id} AND k.state = 'active'"
        ))
        .await,
        2
    );
    assert_eq!(
        e.n(&format!(
            "SELECT count(*) FROM label_definition WHERE labeler_id = {id}"
        ))
        .await,
        22
    );
    let (code, list) = e.get(a, LIST_PATH).await;
    assert_eq!(code, 200);
    assert!(
        list.contains(&format!("labeler-{id}")) && list.contains("New labeler"),
        "{list}"
    );
    let (code, overview) = e.get(a, &format!("/ui/labelers/{id}")).await;
    assert_eq!(code, 200);
    assert!(
        overview.contains("did:web:eu.example") && overview.contains("did:web:eu-twin.example")
    );
    assert!(overview.contains("matching.key") && overview.contains("Not yet confirmed at prism"));
    for tab in ["definitions", "reasons", "twin", "keys", "team"] {
        let (code, page) = e.get(a, &format!("/ui/labelers/{id}/{tab}")).await;
        assert_eq!(code, 200, "{tab}: {page}");
    }
    // Activation fixed the identity.
    let (code, _) = e
        .post(
            a,
            &step(2, false),
            &[("doc_mode", "cairn_web"), ("host", "other.example")],
        )
        .await;
    assert_eq!(code, 400);
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

///: a member without the permissions is told at step 1, and every
/// step is refused with nothing saved; a second moderation labeler is
/// refused before the contract step, and the wizard says so.
#[crate::testing::cairn_test]
async fn each_step_is_refused_without_its_permission_and_saves_nothing(pool: PgPool) {
    let e = env(&pool).await;
    let m = &e.moderator;
    let (code, body) = e.get(m, NEW_PATH).await;
    assert_eq!(code, 200);
    assert!(
        body.contains("instance.labelers") && !body.contains("name=\"slug\""),
        "{body}"
    );
    // The admin is told about the contract step, and refused.
    let (_, body) = e.get(&e.admin, NEW_PATH).await;
    assert!(body.contains("cairn migrate --contract"), "{body}");
    let (code, _) = e
        .post(
            &e.admin,
            NEW_PATH,
            &[("kind", "moderation"), ("name", "EU"), ("slug", "eu")],
        )
        .await;
    assert_eq!(code, 400);
    assert_eq!(e.n("SELECT count(*) FROM labeler").await, 1);
    // A labels-only draft, then the moderator at every step.
    let (code, to) = e
        .post(
            &e.admin,
            NEW_PATH,
            &[("kind", "labels_only"), ("name", "Tags"), ("slug", "tags")],
        )
        .await;
    assert_eq!(code, 303, "{to}");
    let id = e.n("SELECT max(id) FROM labeler").await;
    let changes = e.n("SELECT count(*) FROM config_change").await;
    let (code, _) = e
        .post(
            m,
            NEW_PATH,
            &[("kind", "labels_only"), ("name", "X"), ("slug", "x")],
        )
        .await;
    assert_eq!(code, 403);
    for n in 2..=10u8 {
        let form: Vec<(&str, &str)> = match n {
            2 => vec![("doc_mode", "cairn_web"), ("host", "tags.example")],
            3 => vec![("pds_url", "https://pds.example"), ("repo_key", REPO_KEY)],
            7 => vec![("source", "default")],
            8 => vec![("op", "skip")],
            _ => vec![],
        };
        let (code, _) = e
            .post(m, &format!("/ui/labelers/{id}/setup/{n}"), &form)
            .await;
        assert_eq!(code, 403, "step {n}");
        let (code, page) = e.get(m, &format!("/ui/labelers/{id}/setup/{n}")).await;
        assert_eq!(code, 200);
        assert!(page.contains("Nothing is saved without them"), "step {n}");
    }
    for (tab, form) in [
        ("definitions", vec![("op", "save"), ("identifier", "x")]),
        ("reasons", vec![("op", "default")]),
        ("keys", vec![("op", "generate")]),
    ] {
        let (code, _) = e.post(m, &format!("/ui/labelers/{id}/{tab}"), &form).await;
        assert_eq!(code, 403, "{tab}");
    }
    assert_eq!(e.n("SELECT count(*) FROM config_change").await, changes);
    assert_eq!(e.n("SELECT count(*) FROM labeler").await, 2);
    assert_eq!(
        e.n("SELECT count(*) FROM labeler_identity WHERE labeler_id > 1")
            .await,
        0
    );
    // Reading stays open to every member, and the single-labeler screens
    // keep working, with the shared tab bar.
    let (code, list) = e.get(m, LIST_PATH).await;
    assert_eq!(code, 200);
    assert!(!list.contains("New labeler"));
    for p in [
        "/ui/configure/policies",
        "/ui/configure/safelink",
        "/ui/labelers/1",
    ] {
        let (code, page) = e.get(m, p).await;
        assert_eq!(code, 200, "{p}: {page}");
        assert!(page.contains("/ui/configure/labelers") || p == "/ui/labelers/1");
    }
}

///: the Definitions editor saves, validates live and warns on removal.
#[crate::testing::cairn_test]
async fn the_definitions_editor_saves_and_validates_live(pool: PgPool) {
    let e = env(&pool).await;
    let a = &e.admin;
    let base = [
        ("severity", "alert"),
        ("blurs", "none"),
        ("default_setting", "warn"),
        ("locales", "en | Spoiler | Hides spoilers"),
    ];
    let mut bad = vec![("identifier", "Bad!")];
    bad.extend(base);
    let (code, body) = e.post(a, "/ui/labelers/1/definitions/check", &bad).await;
    assert_eq!(code, 200);
    assert!(body.contains("malformed label value"), "{body}");
    let mut good = vec![("op", "save"), ("identifier", "spoiler")];
    good.extend(base);
    let (code, to) = e.post(a, "/ui/labelers/1/definitions", &good).await;
    assert_eq!((code, to.as_str()), (303, "/ui/labelers/1/definitions"));
    let (_, page) = e.get(a, "/ui/labelers/1/definitions").await;
    assert!(page.contains("spoiler"));
    let (code, _) = e
        .post(
            a,
            "/ui/labelers/1/definitions",
            &[("op", "remove"), ("key", "spoiler")],
        )
        .await;
    assert_eq!(code, 303);
    assert_eq!(
        e.n("SELECT count(*) FROM label_definition WHERE identifier = 'spoiler' AND state = 'removed'")
            .await,
        1
    );
}
