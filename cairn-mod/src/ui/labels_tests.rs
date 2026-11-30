//! The Labels page: find a subject, apply, remove and
//! restore by hand; a triage member sees but cannot write.

use std::sync::Arc;

use chrono::Utc;
use futures_util::future::BoxFuture;
use sqlx::PgPool;
use url::Url;

use crate::auth::key::SigningKey;
use crate::auth::roles::{Role, add_member};
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::ManualClock;
use crate::error::XrpcError;
use crate::model::events::Event;
use crate::model::label_values::LabelValues;
use crate::model::labeler::registry::Kind;
use crate::model::labeler::store::insert_definitions;
use crate::model::labels::Labelers;
use crate::model::subject::Subject;
use crate::testing::config_with;
use crate::testing::labelers::{NewIdentity, insert_labeler};
use crate::ui::oauth::{Client, EcKey};
use crate::ui::service::UiService;
use crate::ui::status::StatusSources;
use crate::ui::{Flows, UiState, router, session};

const L3: &str = "did:web:pronouns.example";

struct Svc(Labelers);

impl UiService for Svc {
    fn refresh<'a>(&'a self, _s: &'a Subject) -> BoxFuture<'a, Result<bool, XrpcError>> {
        Box::pin(async { Err(XrpcError::internal()) })
    }
    fn emit(
        &self,
        _r: crate::auth::roles::Grants,
        _e: Event,
        _c: Vec<String>,
    ) -> BoxFuture<'_, Result<i64, XrpcError>> {
        Box::pin(async { Err(XrpcError::internal()) })
    }
    fn labelers(&self) -> Option<Labelers> {
        Some(self.0.clone())
    }
}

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

async fn serve(pool: &PgPool, labelers: Labelers) -> String {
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
        service: Some(Arc::new(Svc(labelers))),
        refresh_gate: Arc::default(),
        panel: Arc::default(),
        media: crate::media::Media::default(),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router(state)).await;
    });
    format!("http://{addr}")
}

async fn sign_in(pool: &PgPool, did: &str, role: Role) -> (String, String) {
    add_member(pool, did, role).await.unwrap();
    // The same role on every labeler so far (the labels
    // page acts with the member's grants on its labeler).
    sqlx::query(
        "INSERT INTO member_role (member_did, labeler_id, role_id, disabled, granted_by, granted_at)
         SELECT mr.member_did, l.id, mr.role_id, false, 'operator', clock_timestamp()
         FROM member_role mr CROSS JOIN labeler l
         WHERE mr.member_did = $1 AND mr.labeler_id = 1 AND l.id <> 1
         ON CONFLICT DO NOTHING",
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

#[crate::testing::cairn_test]
async fn the_labels_page_applies_removes_and_restores(pool: PgPool) {
    let key = SigningKey::from_bytes([0x57; 32]);
    let id = insert_labeler(
        &pool,
        "pronouns",
        Kind::LabelsOnly,
        NewIdentity {
            did: L3,
            origin: "https://pronouns.example",
            key: Some(&key),
        },
        None,
    )
    .await;
    let defs = LabelValues::from_toml(
        "[[values]]\nidentifier = \"she-her\"\nseverity = \"inform\"\nblurs = \"none\"\n",
    )
    .unwrap();
    insert_definitions(
        &mut pool.acquire().await.unwrap(),
        id,
        &defs,
        "operator",
        Utc::now(),
    )
    .await
    .unwrap();
    let k = Arc::new(SigningKey::from_bytes([0x42; 32]));
    let labelers = Labelers::new("did:web:mod.example", k.clone(), "did:web:p.mod.example", k)
        .with_labeler(id, (L3, Arc::new(key)), None);
    let base = serve(&pool, labelers).await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let (cookie, csrf) = sign_in(&pool, "did:plc:modzaaaaaaaaaaaaaaaaaaaa", Role::Moderator).await;
    let page = format!("{base}/ui/labelers/{id}/labels");
    let subject = "did:plc:anyonezaaaaaaaaaaaaaaaaa";
    let get = |cookie: String| {
        let http = http.clone();
        let url = format!("{page}?subject={subject}");
        async move {
            let r = http.get(url).header("cookie", cookie).send().await.unwrap();
            (r.status().as_u16(), r.text().await.unwrap())
        }
    };
    let post = |op: &'static str, hours: &'static str| {
        let (http, page, cookie, csrf) = (http.clone(), page.clone(), cookie.clone(), csrf.clone());
        async move {
            http.post(page)
                .header("cookie", cookie)
                .form(&[
                    ("csrf", csrf.as_str()),
                    ("op", op),
                    ("subject", subject),
                    ("value", "she-her"),
                    ("hours", hours),
                ])
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    let (status, body) = get(cookie.clone()).await;
    assert_eq!(status, 200);
    assert!(body.contains("None from this labeler."), "{body}");
    assert!(body.contains("apply-form"));

    assert_eq!(post("apply", "").await, 303);
    let (_, body) = get(cookie.clone()).await;
    assert!(
        body.contains("in force") && body.contains("remove-form"),
        "{body}"
    );
    assert_eq!(post("remove", "").await, 303);
    let (_, body) = get(cookie.clone()).await;
    assert!(
        body.contains("removed by hand") && body.contains("restore-form"),
        "{body}"
    );
    assert_eq!(post("restore", "").await, 303);
    assert_eq!(post("apply", "0").await, 400, "a bad expiry");
    let labels: Vec<bool> = sqlx::query_scalar("SELECT neg FROM label WHERE src = $1 ORDER BY id")
        .bind(L3)
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(labels, [false, true]);

    // A triage member sees the page but has no forms and cannot write.
    let (tcookie, tcsrf) = sign_in(&pool, "did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage).await;
    let (status, body) = get(tcookie.clone()).await;
    assert_eq!(status, 200);
    assert!(!body.contains("apply-form") && !body.contains("restore-form"));
    let r = http
        .post(&page)
        .header("cookie", tcookie)
        .form(&[
            ("csrf", tcsrf.as_str()),
            ("op", "apply"),
            ("subject", subject),
            ("value", "she-her"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);

    // The primary is not a labels-only labeler: no page.
    let r = http
        .get(format!("{base}/ui/labelers/1/labels"))
        .header("cookie", cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
}
