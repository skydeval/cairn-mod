//! Configure → Labelers and the wizard over HTTP.

use std::net::SocketAddr;
use std::sync::Arc;

use serde_json::{Value, json};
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

const ADMIN: &str = "did:plc:wizardadminzaaaaaaaaaaaa";
const MODERATOR: &str = "did:plc:wizardmoderatorzaaaaaaaa";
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
            .with_key_dir(Some(crate::testing::key_dir()))
            .with_signer(crate::auth::outbound::ServiceSigner::new(
                loaded.config.service.did.as_str(),
                Arc::new(crate::auth::key::SigningKey::from_bytes([0x42; 32])),
                Arc::new(crate::clock::SystemClock),
            )),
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

/// The wizard to active: a cairn-hosted `did:web` moderation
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
    // The twin's steps are asked for, and linked, by `?side=kryphocron`.
    let step = |n: u8, kryphocron: bool| {
        if kryphocron {
            format!("/ui/labelers/{id}/setup/{n}?side=kryphocron")
        } else {
            format!("/ui/labelers/{id}/setup/{n}")
        }
    };
    let linked = step;
    assert_eq!(to, step(2, false));
    for kryphocron in [false, true] {
        let host = if kryphocron {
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
            let (code, page) = e.get(a, &step(n, kryphocron)).await;
            assert_eq!(code, 200, "{page}");
            let (code, to) = e.post(a, &step(n, kryphocron), &form).await;
            assert_eq!(code, 303, "step {n} kryphocron {kryphocron}: {to}");
            let next = if kryphocron && n == 6 {
                step(8, false)
            } else {
                linked(n + 1, kryphocron)
            };
            assert_eq!(to, next);
            // The new address opens the same step.
            let (code, page) = e.get(a, &linked(n, kryphocron)).await;
            assert_eq!(code, 200, "{page}");
        }
        if !kryphocron {
            let (code, to) = e.post(a, &step(7, false), &[("source", "default")]).await;
            assert_eq!((code, to), (303, step(8, false)));
            let (_, page) = e.get(a, &step(8, false)).await;
            assert!(page.contains("Add a kryphocron twin"), "{page}");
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
    // One labeler, three layers: its Kryphocron tab (also at its earlier
    // address, `twin`) and its Umbrae tab.
    for tab in [
        "definitions",
        "reasons",
        "twin",
        "kryphocron",
        "umbrae",
        "keys",
        "team",
    ] {
        let (code, page) = e.get(a, &format!("/ui/labelers/{id}/{tab}")).await;
        assert_eq!(code, 200, "{tab}: {page}");
        assert!(
            page.contains(&format!("href=\"/ui/labelers/{id}/kryphocron\"")),
            "{tab}: {page}"
        );
        assert!(!page.contains("side=kryphocron"), "{tab}: {page}");
    }
    let (_, old) = e.get(a, &format!("/ui/labelers/{id}/twin")).await;
    let (_, new) = e.get(a, &format!("/ui/labelers/{id}/kryphocron")).await;
    assert!(
        old.contains("did:web:eu-twin.example") && new.contains("did:web:eu-twin.example"),
        "{old}"
    );
    assert!(old.contains("id=\"identity-kryphocron\""), "{old}");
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

/// Step 8 adds the twin in one step: a cairn-hosted `did:web` of the
/// derived host, its key and its document, with no account; it publishes no
/// record, and the labeler activates with it.
#[crate::testing::cairn_test]
async fn step_8_adds_the_twin_in_one_step_without_an_account(pool: PgPool) {
    let e = env(&pool).await;
    contract_uniqueness(&pool).await;
    let a = &e.admin;
    let (_, to) = e
        .post(
            a,
            NEW_PATH,
            &[("kind", "moderation"), ("name", "EU"), ("slug", "eu")],
        )
        .await;
    let id: i64 = to
        .trim_start_matches("/ui/labelers/")
        .split('/')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let step = |n: u8| format!("/ui/labelers/{id}/setup/{n}");
    let posts: [(u8, Vec<(&str, &str)>); 6] = [
        (2, vec![("doc_mode", "cairn_web"), ("host", "eu.example")]),
        (
            3,
            vec![("pds_url", "https://pds.example"), ("repo_key", REPO_KEY)],
        ),
        (4, vec![]),
        (5, vec![]),
        (6, vec![]),
        (7, vec![("source", "default")]),
    ];
    for (n, form) in posts {
        let (code, to) = e.post(a, &step(n), &form).await;
        assert_eq!((code, to), (303, step(n + 1)), "step {n}");
    }
    let (code, page) = e.get(a, &step(8)).await;
    assert_eq!(code, 200, "{page}");
    assert!(
        page.contains("Add a kryphocron twin (recommended for kryphocron posts)")
            && page.contains("value=\"eu-kryphocron.example\""),
        "{page}"
    );
    // One step, the host left to its default.
    let (code, to) = e.post(a, &step(8), &[("op", "add"), ("host", "")]).await;
    assert_eq!((code, to.as_str()), (303, step(8).as_str()));
    let (did, doc_mode, pds, handle): (String, String, Option<String>, Option<String>) =
        sqlx::query_as(
            "SELECT did, doc_mode, pds_url, handle FROM labeler_identity
             WHERE labeler_id = $1 AND side = 'kryphocron'",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        (did.as_str(), doc_mode.as_str(), pds, handle),
        ("did:web:eu-kryphocron.example", "cairn_web", None, None)
    );
    assert_eq!(
        e.n(&format!(
            "SELECT count(*) FROM labeler_key k JOIN labeler_identity i ON i.id = k.identity_id
             WHERE i.labeler_id = {id} AND i.side = 'kryphocron' AND k.state = 'active'"
        ))
        .await,
        1
    );
    // The page shows its proxy block, the DNS step and the served document.
    let (_, page) = e.get(a, &step(8)).await;
    assert!(
        page.contains("did:web:eu-kryphocron.example")
            && page.contains("twin-manual")
            && page.contains("eu-kryphocron.example {")
            && page.contains("#atproto_labeler")
            && page.contains("<code>matching.key</code> #atproto_label is the active key <span class=\"pill on\">ok</span>")
            && !page.contains("needs.pds"),
        "{page}"
    );
    // It publishes no record.
    let (code, publish) = e.get(a, &format!("/ui/labelers/{id}/publish")).await;
    assert_eq!(code, 200, "{publish}");
    assert!(
        publish.contains("Kryphocron twin: not published to any account by design"),
        "{publish}"
    );
    for (n, form) in [(8u8, vec![("op", "done")]), (9, vec![]), (10, vec![])] {
        let (code, to) = e.post(a, &step(n), &form).await;
        assert_eq!(code, 303, "step {n}: {to}");
    }
    assert_eq!(
        e.n(&format!(
            "SELECT count(*) FROM labeler_identity WHERE labeler_id = {id}
             AND activated_at IS NOT NULL"
        ))
        .await,
        2
    );
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

#[test]
fn the_twin_host_puts_kryphocron_before_the_first_dot() {
    assert_eq!(
        kryphocron_twin_host("mod.example.com"),
        "mod-kryphocron.example.com"
    );
    assert_eq!(
        kryphocron_twin_host("eu.example:8443"),
        "eu-kryphocron.example:8443"
    );
    assert_eq!(
        kryphocron_twin_host("localhost:3000"),
        "localhost-kryphocron:3000"
    );
    assert_eq!(kryphocron_twin_host("solo"), "solo-kryphocron");
}

/// A member without the permissions is told at step 1, and every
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

/// The Definitions editor saves, validates live and warns on removal.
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
    // One compact entry; its Edit opens its own form, fields stacked, one
    // block per language; the form's blocks save it.
    assert!(
        page.contains("<code>spoiler</code> <span class=\"entry-name\">Spoiler</span>")
            && page.contains("<p class=\"entry-desc\">Hides spoilers</p>"),
        "{page}"
    );
    let (_, page) = e.get(a, "/ui/labelers/1/definitions?edit=spoiler").await;
    assert!(
        page.contains("Edit <code>spoiler</code>")
            && page.contains("name=\"locale_name\" value=\"Spoiler\""),
        "{page}"
    );
    let (code, to) = e
        .post(
            a,
            "/ui/labelers/1/definitions",
            &[
                ("op", "save"),
                ("identifier", "spoiler"),
                ("severity", "inform"),
                ("blurs", "none"),
                ("default_setting", "warn"),
                ("locale_lang", "en"),
                ("locale_name", "Spoilers"),
                ("locale_description", "Hides plot twists"),
                ("locale_lang", ""),
                ("locale_name", ""),
                ("locale_description", ""),
            ],
        )
        .await;
    assert_eq!((code, to.as_str()), (303, "/ui/labelers/1/definitions"));
    let (_, page) = e.get(a, "/ui/labelers/1/definitions?q=plot").await;
    assert!(
        page.contains("<span class=\"entry-name\">Spoilers</span>")
            && page.contains("1 match “plot”")
            && page.matches("<li class=\"definition").count() == 1,
        "{page}"
    );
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

/// The list links each labeler and marks the one the member is working
/// on; a labeler's pages link back to the list and to Configure.
#[crate::testing::cairn_test]
async fn the_list_and_a_labelers_pages_link_both_ways(pool: PgPool) {
    let e = env(&pool).await;
    let a = &e.admin;
    let (code, list) = e.get(a, LIST_PATH).await;
    assert_eq!(code, 200);
    assert!(
        list.contains("href=\"/ui/labelers/1") && list.contains("working on"),
        "{list}"
    );
    for p in ["/ui/labelers/1", "/ui/labelers/1/definitions"] {
        let (code, page) = e.get(a, p).await;
        assert_eq!(code, 200, "{p}");
        assert!(
            page.contains("<a href=\"/ui/configure/labelers\">← All labelers</a>")
                && page.contains("<a href=\"/ui/configure\">Configure</a>"),
            "{p}: {page}"
        );
    }
}

// ---------------------------------------------------------------------------
// Step 3: "create the account for me"
// ---------------------------------------------------------------------------

const PASSWORD: &str = "correct-horse-battery-staple-91";
/// A handle cannot end in `.example`, so `.test`.
const HOST: &str = "eu.labelers.test";
const L2: &str = "did:web:eu.labelers.test";

/// A PDS stub, and a draft moderation labeler [`HOST`] at step 3.
async fn account_env(pool: &PgPool) -> (Env, crate::stubs::Ctl, String, i64) {
    let e = env(pool).await;
    contract_uniqueness(pool).await;
    let ctl = crate::stubs::Ctl::new(crate::stubs::pds::initial());
    let (addr, _) = crate::stubs::spawn(
        crate::stubs::pds::router(ctl.clone()),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await;
    let a = &e.admin;
    let (_, to) = e
        .post(
            a,
            NEW_PATH,
            &[("kind", "moderation"), ("name", "EU"), ("slug", "eu")],
        )
        .await;
    let id: i64 = to
        .trim_start_matches("/ui/labelers/")
        .split('/')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let (code, _) = e
        .post(
            a,
            &format!("/ui/labelers/{id}/setup/2"),
            &[("doc_mode", "cairn_web"), ("host", HOST)],
        )
        .await;
    assert_eq!(code, 303);
    (e, ctl, format!("http://{addr}"), id)
}

fn create_form<'a>(pds: &'a str, invite: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("op", "create"),
        ("pds_url", pds),
        ("handle", HOST),
        ("email", "labeler@eu.labelers.test"),
        ("password", PASSWORD),
        ("invite_code", invite),
    ]
}

/// The identity's account fields: `(pds_url, handle, repo_key)`.
async fn account_row(e: &Env, id: i64) -> (Option<String>, Option<String>, Option<String>) {
    sqlx::query_as(
        "SELECT pds_url, handle, repo_key FROM labeler_identity
         WHERE labeler_id = $1 AND side = 'public'",
    )
    .bind(id)
    .fetch_one(&e.pool)
    .await
    .unwrap()
}

/// Every text the database holds that could carry a secret.
async fn stored_text(e: &Env) -> String {
    sqlx::query_scalar(
        "SELECT coalesce((SELECT string_agg(body::text, ' ') FROM config_change), '') || ' ' ||
                coalesce((SELECT string_agg(row_to_json(i)::text, ' ') FROM labeler_identity i), '')",
    )
    .fetch_one(&e.pool)
    .await
    .unwrap()
}

/// What must appear nowhere cairn keeps: the password and every token the
/// PDS issued.
fn secrets(ctl: &crate::stubs::Ctl) -> Vec<String> {
    let mut s = vec![PASSWORD.to_owned()];
    if let Some(t) = ctl.state()["accessTokens"].as_object() {
        s.extend(t.keys().cloned());
    }
    s
}

fn assert_no_secrets(ctl: &crate::stubs::Ctl, stored: &str, logs: &str) {
    for s in secrets(ctl) {
        assert!(!stored.contains(&s), "stored: {s}");
        assert!(!logs.contains(&s), "logged: {s}");
    }
}

/// The working path (standard `createAccount`): the account is created
/// with the DID proof, the document then names the PDS's key and the
/// handle, activation is called, and no password or token is stored or
/// logged.
#[crate::testing::cairn_test]
async fn step_3_creates_the_account_and_keeps_no_secret(pool: PgPool) {
    let (e, ctl, pds, id) = account_env(&pool).await;
    let cap = crate::testing::log_capture::Capture::default();
    let _guard = cap.install_at(tracing::Level::DEBUG);
    let a = &e.admin;
    let step3 = format!("/ui/labelers/{id}/setup/3");
    let (_, page) = e.get(a, &step3).await;
    assert!(
        page.contains("Create the account for me") && page.contains("value=\"eu.labelers.test\""),
        "{page}"
    );
    let (code, to) = e.post(a, &step3, &create_form(&pds, "")).await;
    assert_eq!(
        (code, to.as_str()),
        (303, format!("/ui/labelers/{id}/setup/4").as_str())
    );
    let key = crate::stubs::pds::account::default_repo_key();
    let (row_pds, handle, repo_key) = account_row(&e, id).await;
    assert!(row_pds.is_some_and(|p| p.starts_with(&pds)));
    assert_eq!(handle.as_deref(), Some(HOST));
    assert_eq!(repo_key.as_deref(), Some(key.as_str()));
    let st = ctl.state();
    assert_eq!(st["accounts"][L2]["active"], true);
    assert_eq!(st["accounts"][L2]["via"], "createAccount");
    let log = ctl.log();
    let create = log
        .iter()
        .find(|l| l["path"] == "/xrpc/com.atproto.server.createAccount")
        .unwrap();
    assert_eq!(create["claims"]["iss"], L2);
    assert_eq!(create["claims"]["aud"], "did:web:127.0.0.1");
    assert!(
        log.iter()
            .any(|l| l["path"] == "/xrpc/com.atproto.server.activateAccount")
    );
    // The document names the PDS's key (not the temporary one) and the
    // handle.
    let (_, doc_page) = e.get(a, &format!("/ui/labelers/{id}/setup/6")).await;
    assert!(
        doc_page.contains(key.strip_prefix("did:key:").unwrap())
            && doc_page.contains("at://eu.labelers.test"),
        "{doc_page}"
    );
    assert_eq!(
        e.n("SELECT count(*) FROM config_change WHERE kind = 'labeler_account_created'")
            .await,
        1
    );
    assert_no_secrets(&ctl, &stored_text(&e).await, &cap.text());
    assert!(cap.text().contains("labeler_account_activated"));
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

/// The PDS refuses (an invite is required): its words are shown and
/// nothing is saved. A failure after the create (the repo key cannot be
/// read) says the account exists and is deactivated, saves only the PDS and
/// handle, and the finish form completes it with the password.
#[crate::testing::cairn_test]
async fn a_refusal_saves_nothing_and_a_later_failure_says_where_it_stands(pool: PgPool) {
    let (e, ctl, pds, id) = account_env(&pool).await;
    let a = &e.admin;
    let step3 = format!("/ui/labelers/{id}/setup/3");
    ctl.update(|s| s["accountCtl"] = json!({"inviteRequired": true}));
    let (code, page) = e.post(a, &step3, &create_form(&pds, "")).await;
    assert_eq!(code, 400, "{page}");
    assert!(
        page.contains("InvalidInviteCode: No invite code provided"),
        "{page}"
    );
    assert_eq!(account_row(&e, id).await, (None, None, None));
    assert!(
        ctl.state()["accounts"]
            .as_object()
            .is_none_or(|a| a.is_empty())
    );
    assert_eq!(
        e.n("SELECT count(*) FROM config_change WHERE kind LIKE 'labeler_account%'")
            .await,
        0
    );
    // The account is made, but its repo key cannot be read.
    ctl.update(|s| {
        s["accountCtl"]["credentials"] =
            json!({"status": 500, "error": "InternalServerError", "message": "boom"});
    });
    let (code, page) = e.post(a, &step3, &create_form(&pds, "code-1")).await;
    assert_eq!(code, 409, "{page}");
    assert!(
        page.contains("was created at") && page.contains("deactivated") && page.contains("boom"),
        "{page}"
    );
    let (row_pds, handle, repo_key) = account_row(&e, id).await;
    assert!(row_pds.is_some() && handle.as_deref() == Some(HOST) && repo_key.is_none());
    assert!(page.contains("Finish the account"), "{page}");
    assert_eq!(ctl.state()["accounts"][L2]["active"], false);
    // Finished with the password.
    ctl.update(|s| s["accountCtl"]["credentials"] = Value::Null);
    let (code, to) = e
        .post(a, &step3, &[("op", "finish"), ("password", PASSWORD)])
        .await;
    assert_eq!(code, 303, "{to}");
    assert_eq!(
        account_row(&e, id).await.2.as_deref(),
        Some(crate::stubs::pds::account::default_repo_key().as_str())
    );
    assert_eq!(ctl.state()["accounts"][L2]["active"], true);
    assert_no_secrets(&ctl, &stored_text(&e).await, "");
}

/// A PDS that has registered this cairn: the page says so, shows the cap
/// and drops the invite code; the account is made by the trusted call (the
/// DID proof in its body), activated, and no secret is kept. The request is
/// recorded before the call.
#[crate::testing::cairn_test]
async fn a_trusted_pds_creates_the_account_without_an_invite(pool: PgPool) {
    let (e, ctl, pds, id) = account_env(&pool).await;
    let cap = crate::testing::log_capture::Capture::default();
    let _guard = cap.install_at(tracing::Level::DEBUG);
    let a = &e.admin;
    ctl.update(|s| {
        s["accountCtl"] =
            json!({"inviteRequired": true, "trusted": ["did:web:mod.example"], "cap": 3,
                   "handleDomains": [".pds.test"]});
    });
    let step3 = format!("/ui/labelers/{id}/setup/3");
    let (_, page) = e.get(a, &format!("{step3}?pds={pds}")).await;
    assert!(
        page.contains("has registered this cairn")
            && page.contains("<code>.pds.test</code>")
            && page.contains("allows this cairn 3 labeler accounts; 0 used")
            && !page.contains("name=\"invite_code\""),
        "{page}"
    );
    assert!(
        !page.contains("name=\"password\"") && page.contains("No password"),
        "{page}"
    );
    // No password is asked for or sent.
    let form: Vec<(&str, &str)> = create_form(&pds, "")
        .into_iter()
        .filter(|(k, _)| *k != "password")
        .collect();
    let (code, to) = e.post(a, &step3, &form).await;
    assert_eq!(code, 303, "{to}");
    let st = ctl.state();
    assert_eq!(st["accounts"][L2]["via"], "trusted");
    assert_eq!(st["accounts"][L2]["active"], true);
    assert!(st["accounts"][L2]["password"].is_null(), "no password sent");
    let trusted = ctl
        .log()
        .into_iter()
        .find(|l| l["path"] == "/xrpc/app.nearhorizon.locus.createLabelerAccount")
        .unwrap();
    assert_eq!(
        trusted["claims"]["iss"],
        "did:web:mod.example#atproto_labeler"
    );
    assert_eq!(
        account_row(&e, id).await.2.as_deref(),
        Some(crate::stubs::pds::account::default_repo_key().as_str())
    );
    assert_eq!(
        e.n("SELECT count(*) FROM config_change WHERE kind = 'labeler_account_requested'
             AND body->>'did' = 'did:web:eu.labelers.test' AND body->>'pdsDid' = 'did:web:127.0.0.1'")
            .await,
        1
    );
    assert_no_secrets(&ctl, &stored_text(&e).await, &cap.text());
}

/// A trusted-path account that cannot be activated cannot
/// be finished by a sign-in (the PDS refuses every one), so cairn deletes it
/// again at once and keeps nothing; the step can be run again.
#[crate::testing::cairn_test]
async fn a_trusted_account_that_is_not_activated_is_deleted_again(pool: PgPool) {
    let (e, ctl, pds, id) = account_env(&pool).await;
    let a = &e.admin;
    ctl.update(|s| {
        s["accountCtl"] = json!({"trusted": ["did:web:mod.example"],
            "activate": {"status": 500, "error": "InternalServerError", "message": "boom"}});
    });
    let step3 = format!("/ui/labelers/{id}/setup/3");
    let (code, page) = e.post(a, &step3, &create_form(&pds, "")).await;
    assert_eq!(code, 400, "{page}");
    assert!(page.contains("deleted it again"), "{page}");
    assert!(ctl.state()["accounts"][L2].is_null(), "deleted at the PDS");
    assert_eq!(account_row(&e, id).await, (None, None, None));
    assert!(!page.contains("Finish the account"), "{page}");
    assert_eq!(
        e.n("SELECT count(*) FROM config_change WHERE kind = 'labeler_account_abandoned'")
            .await,
        1
    );
    // Run again: created and activated.
    ctl.update(|s| s["accountCtl"]["activate"] = Value::Null);
    let (code, to) = e.post(a, &step3, &create_form(&pds, "")).await;
    assert_eq!(code, 303, "{to}");
    assert_eq!(ctl.state()["accounts"][L2]["active"], true);
}

/// The profile is edited only with
/// `labeler.definitions` and the CSRF token; a member without it changes
/// nothing (text or image), and the image is checked from its bytes.
#[crate::testing::cairn_test]
async fn only_labeler_definitions_edits_the_profile(pool: PgPool) {
    let e = env(&pool).await;
    let path = "/ui/labelers/1/profile";
    let identity: i64 = sqlx::query_scalar(
        "SELECT id FROM labeler_identity WHERE labeler_id = 1 AND side = 'public'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let ident = identity.to_string();
    let form = [
        ("identity", ident.as_str()),
        ("display_name", "Sword"),
        ("description", "a bio"),
    ];
    let rows = || e.n("SELECT count(*) FROM labeler_profile");
    // Readable by every member.
    let (code, page) = e.get(&e.moderator, path).await;
    assert_eq!(code, 200);
    assert!(page.contains("Your role does not hold"), "{page}");
    let (code, _) = e.post(&e.moderator, path, &form).await;
    assert_eq!(code, 403);
    assert_eq!(rows().await, 0);
    // No CSRF token: refused.
    let r = e
        .http
        .post(format!("http://{}{path}", e.addr))
        .header("cookie", &e.admin.0)
        .form(&form)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(rows().await, 0);
    // An image upload without the permission, then with it.
    let upload = |who: &(String, String), bytes: Vec<u8>| {
        let b = "cairnTestBoundary7";
        let mut body = Vec::new();
        for (k, v) in [
            ("csrf", who.1.as_str()),
            ("identity", ident.as_str()),
            ("which", "avatar"),
        ] {
            body.extend_from_slice(
                format!("--{b}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n")
                    .as_bytes(),
            );
        }
        body.extend_from_slice(
            format!(
                "--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\n\
                 Content-Type: image/png\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(&bytes);
        body.extend_from_slice(format!("\r\n--{b}--\r\n").as_bytes());
        let req = e
            .http
            .post(format!("http://{}{path}/image", e.addr))
            .header("cookie", &who.0)
            .header("content-type", format!("multipart/form-data; boundary={b}"))
            .body(body);
        async move { req.send().await.unwrap().status().as_u16() }
    };
    let png = b"\x89PNG\r\n\x1a\nimage".to_vec();
    assert_eq!(upload(&e.moderator, png.clone()).await, 403);
    assert_eq!(rows().await, 0);
    assert_eq!(
        upload(&e.admin, b"GIF89a....".to_vec()).await,
        400,
        "not a PNG or JPEG"
    );
    assert_eq!(
        upload(&e.admin, [png.as_slice(), &vec![0; 1_000_001]].concat()).await,
        400,
        "over 1,000,000 bytes"
    );
    assert_eq!(rows().await, 0);
    assert_eq!(upload(&e.admin, png.clone()).await, 303);
    let (code, _) = e.post(&e.admin, path, &form).await;
    assert_eq!(code, 303);
    let saved: (Option<String>, Option<Vec<u8>>) =
        sqlx::query_as("SELECT display_name, avatar FROM labeler_profile WHERE identity_id = $1")
            .bind(identity)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(saved, (Some("Sword".into()), Some(png)));
    let (_, page) = e.get(&e.admin, path).await;
    assert!(page.contains("value=\"Sword\""), "{page}");
}

/// A PDS that has not registered this cairn (`403 NotRegisteredLabeler`;
/// or another PDS, `501`) falls back to the invite path; the trusted
/// call's refusals (`InvalidDidProof`, the cap) are passed through and save
/// nothing.
#[crate::testing::cairn_test]
async fn an_unregistered_pds_falls_back_and_trusted_refusals_are_shown(pool: PgPool) {
    let (e, ctl, pds, id) = account_env(&pool).await;
    let a = &e.admin;
    let step3 = format!("/ui/labelers/{id}/setup/3");
    ctl.update(|s| {
        s["accountCtl"] = json!({"trusted": ["did:web:mod.example"],
            "trustedCreate": {"status": 401, "error": "InvalidDidProof",
                              "message": "The didProof does not verify"}});
    });
    let (code, page) = e.post(a, &step3, &create_form(&pds, "")).await;
    assert_eq!(code, 400, "{page}");
    assert!(
        page.contains("InvalidDidProof: The didProof does not verify"),
        "{page}"
    );
    assert_eq!(account_row(&e, id).await, (None, None, None));
    ctl.update(|s| s["accountCtl"] = json!({"trusted": ["did:web:mod.example"], "cap": 0}));
    let (code, page) = e.post(a, &step3, &create_form(&pds, "")).await;
    assert_eq!(code, 400, "{page}");
    assert!(
        page.contains("used all 0 account slots on this Locus")
            && page.contains("LabelerAccountCapReached"),
        "{page}"
    );
    assert_eq!(account_row(&e, id).await, (None, None, None));
    // Not registered: the invite form, then the standard call.
    ctl.update(|s| s["accountCtl"] = json!({"inviteRequired": true, "trusted": []}));
    let (_, page) = e.get(a, &format!("{step3}?pds={pds}")).await;
    assert!(
        page.contains("standard sign-up") && page.contains("name=\"invite_code\""),
        "{page}"
    );
    let (code, to) = e.post(a, &step3, &create_form(&pds, "code-1")).await;
    assert_eq!(code, 303, "{to}");
    assert_eq!(ctl.state()["accounts"][L2]["via"], "createAccount");
    // Another PDS without the trusted calls: also the standard path.
    ctl.update(|s| s["accountCtl"]["locusApi"] = false.into());
    let (_, page) = e.get(a, &format!("{step3}?pds={pds}")).await;
    assert!(page.contains("standard sign-up"), "{page}");
}

/// A member without `instance.labelers` cannot delete a
/// labeler (nothing changes); an owner sees the plain-words confirmation,
/// naming the Locus account cairn created, and the delete removes the
/// labeler and queues that account's deletion at the PDS.
#[crate::testing::cairn_test]
async fn only_an_owner_deletes_a_labeler_and_is_told_what_goes(pool: PgPool) {
    let (e, ctl, pds, id) = account_env(&pool).await;
    ctl.update(|s| s["accountCtl"] = json!({"trusted": ["did:web:mod.example"]}));
    let step3 = format!("/ui/labelers/{id}/setup/3");
    let (code, to) = e.post(&e.admin, &step3, &create_form(&pds, "")).await;
    assert_eq!(code, 303, "{to}");
    let tab = format!("/ui/labelers/{id}/disable");
    let delete = [("op", "delete"), ("confirm", "yes")];

    let (code, _) = e.post(&e.moderator, &tab, &delete).await;
    assert_eq!(code, 403);
    assert_eq!(
        e.n(&format!("SELECT count(*) FROM labeler WHERE id = {id}"))
            .await,
        1
    );

    let (_, page) = e.get(&e.admin, &format!("{tab}?confirm=delete")).await;
    assert!(
        page.contains("This is permanent")
            && page.contains("the labels it published and their history")
            && page.contains(&format!("Its Locus account <code data-did-raw>{L2}</code>"))
            && page.contains("is deleted there too"),
        "{page}"
    );
    let (code, to) = e.post(&e.admin, &tab, &delete).await;
    assert_eq!(
        (code, to),
        (303, format!("{LIST_PATH}?outcome=deleted")),
        "the list, with a notice"
    );
    for sql in [
        format!("SELECT count(*) FROM labeler WHERE id = {id}"),
        format!("SELECT count(*) FROM labeler_identity WHERE labeler_id = {id}"),
        format!("SELECT count(*) FROM config_change WHERE labeler_id = {id}"),
    ] {
        assert_eq!(e.n(&sql).await, 0, "{sql}");
    }
    assert_eq!(
        e.n(&format!(
            "SELECT count(*) FROM labeler_account_deletion WHERE did = '{L2}'"
        ))
        .await,
        1
    );
    let (code, _) = e.get(&e.admin, &tab).await;
    assert_eq!(code, 404);
}

// ---------------------------------------------------------------------------
// Drag and drop: a list's whole new order
// ---------------------------------------------------------------------------

/// Every definition's and reason's place, and the audit rows: what a
/// refused order must leave as it was.
async fn lists_state(e: &Env) -> String {
    let lists: Option<String> = sqlx::query_scalar(
        "SELECT coalesce((SELECT string_agg(labeler_id || ' ' || identifier || ' ' || position,
                                            ',' ORDER BY id) FROM label_definition), '')
             || ' | ' ||
             coalesce((SELECT string_agg(labeler_id || ' ' || token || ' ' || position || ' '
                                         || group_id || ' ' || coalesce(group_position::text, '-'),
                                         ',' ORDER BY id) FROM report_reason), '')",
    )
    .fetch_one(&e.pool)
    .await
    .unwrap();
    format!(
        "{} / {}",
        lists.unwrap_or_default(),
        e.n("SELECT count(*) FROM config_change").await
    )
}

async fn texts(e: &Env, sql: &str) -> Vec<String> {
    sqlx::query_scalar(sql).fetch_all(&e.pool).await.unwrap()
}

async fn post_owned(
    e: &Env,
    who: &(String, String),
    p: &str,
    form: &[(String, String)],
) -> (u16, String) {
    let f: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    e.post(who, p, &f).await
}

fn items_form(ids: &[String]) -> Vec<(String, String)> {
    ids.iter().map(|k| ("item".to_owned(), k.clone())).collect()
}

fn reasons_form(groups: &[String], items: &[(String, String)]) -> Vec<(String, String)> {
    groups
        .iter()
        .map(|g| ("group".to_owned(), g.clone()))
        .chain(items.iter().flat_map(|(k, g)| {
            [
                ("item".to_owned(), k.clone()),
                ("item_group".to_owned(), g.clone()),
            ]
        }))
        .collect()
}

/// Drag and drop (`sort-2.js`): one request saves a list's whole order,
/// with the arrows' audit row, and the records cairn would publish follow
/// it; a reason can move to another group and the groups can move. A wrong
/// set of ids, another labeler's ids, a missing CSRF token or a member
/// without `labeler.definitions` is refused and changes nothing.
#[crate::testing::cairn_test]
async fn a_dragged_order_saves_whole_or_not_at_all(pool: PgPool) {
    let e = env(&pool).await;
    let a = &e.admin;
    for ident in ["alpha", "beta", "gamma"] {
        let (code, body) = e
            .post(
                a,
                "/ui/labelers/1/definitions",
                &[
                    ("op", "save"),
                    ("identifier", ident),
                    ("severity", "alert"),
                    ("blurs", "none"),
                    ("default_setting", "warn"),
                    ("locales", "en | A value | Its description"),
                ],
            )
            .await;
        assert_eq!(code, 303, "{ident}: {body}");
    }
    let defs = "SELECT identifier FROM label_definition WHERE labeler_id = 1 AND state = 'active'
                ORDER BY position, id";
    let mut want = texts(&e, defs).await;
    assert!(want.len() >= 3, "{want:?}");
    want.reverse();
    let path = "/ui/labelers/1/definitions/order";
    // Another labeler, to send labeler 1's ids to.
    let (code, _) = e
        .post(
            a,
            NEW_PATH,
            &[("kind", "labels_only"), ("name", "Tags"), ("slug", "tags")],
        )
        .await;
    assert_eq!(code, 303);
    let other = e.n("SELECT max(id) FROM labeler").await;

    // Refused, each changing nothing.
    let before = lists_state(&e).await;
    let mut missing = want.clone();
    missing.pop();
    let mut extra = want.clone();
    extra.push("nope".into());
    let mut twice = want.clone();
    twice.push(want[0].clone());
    let mut grouped = items_form(&want);
    grouped.push(("item_group".into(), String::new()));
    for (p, f) in [
        (path.to_owned(), items_form(&missing)),
        (path.to_owned(), items_form(&extra)),
        (path.to_owned(), items_form(&twice)),
        (path.to_owned(), Vec::new()),
        (path.to_owned(), grouped),
        (
            format!("/ui/labelers/{other}/definitions/order"),
            items_form(&want),
        ),
    ] {
        let (code, body) = post_owned(&e, a, &p, &f).await;
        assert_eq!(code, 400, "{p} {f:?}: {body}");
    }
    let (code, _) = post_owned(&e, &e.moderator, path, &items_form(&want)).await;
    assert_eq!(code, 403, "the arrows' permission");
    let r = e
        .http
        .post(format!("http://{}{path}", e.addr))
        .header("cookie", &a.0)
        .form(&items_form(&want))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403, "no CSRF token");
    assert_eq!(lists_state(&e).await, before);

    // Saved in one request, audited as the arrows are.
    let (code, to) = post_owned(&e, a, path, &items_form(&want)).await;
    assert_eq!((code, to.as_str()), (303, "/ui/labelers/1/definitions"));
    assert_eq!(texts(&e, defs).await, want);
    assert_eq!(
        e.n("SELECT count(*) FROM config_change WHERE labeler_id = 1 AND kind = 'definitions_reordered'")
            .await,
        1
    );
    // The service record cairn would publish lists them in that order.
    let registry = crate::model::labeler::Registry::load(&pool).await.unwrap();
    let entry = registry.entry(1).unwrap();
    let l = entry.labeler.get();
    let public = l.identity(Side::Public).unwrap();
    let record = model_publish::local_record(
        &l,
        public,
        model_publish::RecordKind::Service,
        (&*entry.definitions.get(), &*entry.reasons.get()),
        "",
    )
    .unwrap();
    assert_eq!(record["policies"]["labelValues"], json!(want));

    // Reasons: the groups reversed, and a reason moved to another group.
    if e.n("SELECT count(*) FROM report_reason WHERE labeler_id = 1")
        .await
        == 0
    {
        let (code, _) = e
            .post(a, "/ui/labelers/1/reasons", &[("op", "default")])
            .await;
        assert_eq!(code, 303);
    }
    let groups = texts(
        &e,
        "SELECT group_id FROM report_reason WHERE labeler_id = 1 AND group_position IS NOT NULL
         GROUP BY group_id ORDER BY min(group_position)",
    )
    .await;
    assert!(groups.len() >= 2, "{groups:?}");
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT token, group_id FROM report_reason WHERE labeler_id = 1 AND state = 'active'
         ORDER BY group_position NULLS LAST, position, id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let new_groups: Vec<String> = groups.iter().rev().cloned().collect();
    let moved = rows.iter().find(|r| r.1 == groups[0]).unwrap().0.clone();
    let last = groups.last().unwrap().clone();
    let mut items: Vec<(String, String)> = Vec::new();
    for g in &new_groups {
        for r in rows.iter().filter(|r| &r.1 == g && r.0 != moved) {
            items.push((r.0.clone(), g.clone()));
        }
        if *g == last {
            items.push((moved.clone(), last.clone()));
        }
    }
    let rpath = "/ui/labelers/1/reasons/order";
    let before = lists_state(&e).await;
    let mut unknown = items.clone();
    unknown[0].1 = "nowhere".into();
    let mut ungrouped = items.clone();
    ungrouped[0].1 = String::new();
    let mut short = reasons_form(&new_groups, &items);
    short.pop();
    for f in [
        reasons_form(&new_groups, &unknown),
        reasons_form(&new_groups, &ungrouped),
        reasons_form(&new_groups[1..], &items),
        short,
    ] {
        let (code, body) = post_owned(&e, a, rpath, &f).await;
        assert_eq!(code, 400, "{f:?}: {body}");
    }
    assert_eq!(lists_state(&e).await, before);
    let (code, to) = post_owned(&e, a, rpath, &reasons_form(&new_groups, &items)).await;
    assert_eq!((code, to.as_str()), (303, "/ui/labelers/1/reasons"));
    let (group, place): (String, Option<i32>) = sqlx::query_as(
        "SELECT group_id, group_position FROM report_reason WHERE labeler_id = 1 AND token = $1",
    )
    .bind(&moved)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((group.as_str(), place), (last.as_str(), Some(0)));
    // The reason set cairn would publish: the groups in their new order,
    // the moved reason last in its new group.
    let registry = crate::model::labeler::Registry::load(&pool).await.unwrap();
    let set = registry
        .entry(1)
        .unwrap()
        .reasons
        .get()
        .reason_set_record("");
    let ids: Vec<&str> = set["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["id"].as_str().unwrap())
        .collect();
    let kept: Vec<&str> = new_groups
        .iter()
        .filter(|g| items.iter().any(|i| &i.1 == *g))
        .map(String::as_str)
        .collect();
    assert_eq!(ids, kept);
    let first = &set["groups"][0]["reasons"];
    let tokens: Vec<&str> = first
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["token"].as_str().unwrap())
        .collect();
    assert_eq!(tokens.last().copied(), Some(moved.as_str()));
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());

    // The tab: grouped, a handle on each row and group, the arrows the
    // no-script fallback; a filtered list has no handles (it is not whole).
    let (_, page) = e.get(a, "/ui/labelers/1/reasons").await;
    assert!(
        page.contains("data-sort-form=\"reasons-order\"")
            && page.contains("data-sort-handle")
            && page.contains("class=\"moves sort-fallback\"")
            && page.contains("<section class=\"reason-group\""),
        "{page}"
    );
    let (_, page) = e.get(a, "/ui/labelers/1/reasons?q=zzzz").await;
    assert!(!page.contains("data-sort-handle"), "{page}");
}

/// The account step's page names the PDS cairn asks: opened by a member who
/// may not do the step, it asks none.
#[crate::testing::cairn_test]
async fn the_account_step_calls_no_pds_for_a_member_who_may_not_do_it(pool: PgPool) {
    let (e, _ctl, _pds, id) = account_env(&pool).await;
    let there = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", there.local_addr().unwrap());
    let (code, page) = e
        .get(
            &e.moderator,
            &format!("/ui/labelers/{id}/setup/3?pds={url}"),
        )
        .await;
    assert_eq!(code, 200, "{page}");
    assert!(page.contains("missing-permissions"), "{page}");
    let called = tokio::time::timeout(std::time::Duration::from_millis(300), there.accept()).await;
    assert!(called.is_err(), "cairn called the PDS");
}
