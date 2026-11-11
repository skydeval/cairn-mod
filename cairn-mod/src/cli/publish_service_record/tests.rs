use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::clients::http::FetchPolicy;
use crate::model::scope::{E1Failed, Memberships, ScopeWatcher};
use crate::testing::{Reply, StubServer, config_with};

const SERVICE_DID: &str = "did:web:mod.example";

/// E1 answering one scope, or failing.
#[derive(Debug)]
struct FakeE1(Option<Mode>);

impl MembershipSource for FakeE1 {
    async fn memberships(&self, _: &[String], _: E1Caller) -> Result<Memberships, E1Failed> {
        self.0
            .map(|scope| Memberships {
                scope,
                statuses: HashMap::new(),
            })
            .ok_or(E1Failed)
    }
}

fn stub_http() -> HttpClient {
    HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    })
}

fn file(name: &str, text: &str, mode: u32) -> std::path::PathBuf {
    let p = crate::testing::temp_path(name);
    std::fs::write(&p, text).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    p
}

fn loaded(extra: &str) -> Loaded {
    config_with("postgres://u@h/d", "/k", extra)
}

async fn persist_scope(pool: &PgPool, scope: &str) {
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         VALUES ($1, jsonb_build_object('scope', $2::text), clock_timestamp())",
    )
    .bind(OBSERVED_KEY)
    .bind(scope)
    .execute(pool)
    .await
    .unwrap();
}

async fn published(pool: &PgPool) -> Option<Value> {
    sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
        .bind(PUBLISHED_KEY)
        .fetch_optional(pool)
        .await
        .unwrap()
}

fn pds_stub(stub: &StubServer, session_did: &str) {
    stub.script(
        "POST",
        "/xrpc/com.atproto.server.createSession",
        [Reply::json(
            200,
            &json!({"accessJwt": "ACCESS", "refreshJwt": "REFRESH", "did": session_did, "handle": "mod.example"}),
        )],
    );
    stub.script(
        "POST",
        "/xrpc/com.atproto.repo.putRecord",
        [
            Reply::json(
                200,
                &json!({"uri": "at://x/app.bsky.labeler.service/self", "cid": "bafyservice"}),
            ),
            Reply::json(
                200,
                &json!({"uri": "at://x/tools.cairn.report.reasonSet/self", "cid": "bafyreasons"}),
            ),
        ],
    );
    stub.script(
        "POST",
        "/xrpc/com.atproto.server.deleteSession",
        [Reply::status(200)],
    );
}

fn body(r: &crate::testing::Recorded) -> Value {
    serde_json::from_slice(&r.body).unwrap()
}

#[test]
fn the_default_lists_publish_and_bad_ones_are_refused_before_any_call() {
    let ok = loaded("");
    let (reasons, labels) = load_lists(&ok).unwrap();
    assert_eq!(reasons.tokens().len(), 61);
    let bad_reasons = file(
        "reasons.toml",
        r#"
[[groups]]
id = "other"
locales = [{ lang = "en", name = "Other" }]
[[reasons]]
token = "not a token"
group = "other"
locales = [{ lang = "en", name = "Bad" }]
"#,
        0o644,
    );
    let l = loaded(&format!(
        "[reports]\nreasons_file = \"{}\"",
        bad_reasons.display()
    ));
    let err = load_lists(&l).unwrap_err();
    assert!(err.to_string().contains("malformed reason token"), "{err}");
    assert_eq!(err.exit_code(), ExitCode::from(78));
    let bad_labels = file(
        "labels.toml",
        r#"
[[values]]
identifier = "!hide-it"
severity = "alert"
blurs = "content"
locales = [{ lang = "en", name = "x", description = "y" }]
"#,
        0o644,
    );
    let l = loaded(&format!(
        "[labels]\ndefinitions_file = \"{}\"",
        bad_labels.display()
    ));
    let err = load_lists(&l).unwrap_err();
    assert!(
        err.to_string().contains("collides with the system values"),
        "{err}"
    );
    // The record shape for each mode.
    let r = service_record(Mode::KryphocronOnly, &reasons, &labels, "t");
    assert_eq!(r["subjectCollections"], json!([POST_PRIVATE]));
    assert_eq!(r["subjectTypes"], json!(["account", "record"]));
    assert_eq!(r["reasonTypes"].as_array().unwrap().len(), 61);
    assert_eq!(
        r["policies"]["labelValues"].as_array().unwrap().len(),
        r["policies"]["labelValueDefinitions"]
            .as_array()
            .unwrap()
            .len()
    );
    for mode in [Mode::Community, Mode::Full] {
        let r = service_record(mode, &reasons, &labels, "t");
        assert_eq!(r["subjectCollections"].as_array().unwrap().len(), 6);
    }
}

#[test]
fn the_password_file_must_be_0600_and_ours() {
    let p = file("pw", "  app-pass-word \n", 0o644);
    assert!(read_password(&p).is_err());
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(read_password(&p).unwrap().as_str(), "app-pass-word");
    let empty = file("pw-empty", "\n", 0o600);
    assert!(read_password(&empty).is_err());
    let err = read_password(Path::new("/nonexistent/pw")).unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::from(78));
}

#[sqlx::test]
async fn the_mode_is_read_as_serve_reads_it(pool: PgPool) {
    use Mode::*;
    let live = FakeE1(Some(Community));
    assert_eq!(publish_mode(&pool, &live, None).await.unwrap(), Community);
    assert_eq!(
        publish_mode(&pool, &live, Some(Full)).await.unwrap(),
        Community,
        "clamped"
    );
    assert_eq!(
        publish_mode(&pool, &live, Some(KryphocronOnly))
            .await
            .unwrap(),
        KryphocronOnly
    );
    let down = FakeE1(None);
    let err = publish_mode(&pool, &down, None).await.unwrap_err();
    assert!(matches!(err, PublishError::NoScope));
    assert_eq!(err.exit_code(), ExitCode::from(69));
    persist_scope(&pool, "kryphocron_only").await;
    assert_eq!(
        publish_mode(&pool, &down, Some(Full)).await.unwrap(),
        KryphocronOnly
    );
}

#[sqlx::test]
async fn both_records_are_written_and_the_mode_recorded(pool: PgPool) {
    let stub = StubServer::start().await;
    pds_stub(&stub, SERVICE_DID);
    let l = loaded("");
    let (reasons, labels) = load_lists(&l).unwrap();
    let pds = Url::parse(&stub.url()).unwrap();
    // Before: drift with no publish recorded.
    let (mut w, handle) = ScopeWatcher::new(
        pool.clone(),
        Arc::new(FakeE1(Some(Mode::KryphocronOnly))),
        Some(Mode::Community),
    );
    w.startup().await;
    assert_eq!(handle.current().drift, Some(None));
    // Published while clamped: the clamped mode.
    let mode = publish_mode(
        &pool,
        &FakeE1(Some(Mode::KryphocronOnly)),
        Some(Mode::Community),
    )
    .await
    .unwrap();
    let p = write_records(
        &l,
        &pool,
        &stub_http(),
        &pds,
        "app-pass",
        mode,
        (&reasons, &labels),
    )
    .await
    .unwrap();
    assert_eq!(
        p,
        Published {
            mode: Mode::KryphocronOnly,
            service_cid: "bafyservice".into(),
            reason_set_cid: "bafyreasons".into(),
        }
    );
    let session = stub.requests_to("/xrpc/com.atproto.server.createSession");
    assert_eq!(
        body(&session[0]),
        json!({"identifier": SERVICE_DID, "password": "app-pass"})
    );
    let puts = stub.requests_to("/xrpc/com.atproto.repo.putRecord");
    assert_eq!(puts.len(), 2);
    for put in &puts {
        assert_eq!(put.headers["authorization"], "Bearer ACCESS");
    }
    let service = body(&puts[0]);
    assert_eq!(service["repo"], SERVICE_DID);
    assert_eq!(service["collection"], SERVICE_COLLECTION);
    assert_eq!(service["rkey"], "self");
    assert_eq!(
        service["record"]["subjectCollections"],
        json!([POST_PRIVATE])
    );
    assert_eq!(
        service["record"]["reasonTypes"].as_array().unwrap().len(),
        61
    );
    let set = body(&puts[1]);
    assert_eq!(set["collection"], REASON_SET_COLLECTION);
    assert_eq!(set["rkey"], "self");
    assert_eq!(set["record"]["$type"], REASON_SET_COLLECTION);
    assert_eq!(set["record"]["createdAt"], service["record"]["createdAt"]);
    let ended = stub.requests_to("/xrpc/com.atproto.server.deleteSession");
    assert_eq!(ended[0].headers["authorization"], "Bearer REFRESH");
    let v = published(&pool).await.unwrap();
    assert_eq!(v["mode"], "kryphocron_only");
    assert_eq!(v["service_cid"], "bafyservice");
    // The drift clears at the next watcher read.
    w.tick().await;
    assert_eq!(handle.current().drift, None);
}

#[sqlx::test]
async fn a_session_for_another_account_or_a_failed_write_records_nothing(pool: PgPool) {
    let l = loaded("");
    let lists = load_lists(&l).unwrap();
    let stub = StubServer::start().await;
    pds_stub(&stub, "did:plc:someoneelse");
    let pds = Url::parse(&stub.url()).unwrap();
    let err = write_records(
        &l,
        &pool,
        &stub_http(),
        &pds,
        "pw",
        Mode::Community,
        (&lists.0, &lists.1),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("not the service DID"), "{err}");
    assert!(
        stub.requests_to("/xrpc/com.atproto.repo.putRecord")
            .is_empty()
    );
    assert_eq!(
        stub.requests_to("/xrpc/com.atproto.server.deleteSession")
            .len(),
        1
    );
    // The second write fails: nothing recorded.
    let stub = StubServer::start().await;
    pds_stub(&stub, SERVICE_DID);
    stub.script(
        "POST",
        "/xrpc/com.atproto.repo.putRecord",
        [
            Reply::json(200, &json!({"uri": "u", "cid": "c"})),
            Reply::xrpc_error(400, "InvalidRecord", "no"),
        ],
    );
    let pds = Url::parse(&stub.url()).unwrap();
    let err = write_records(
        &l,
        &pool,
        &stub_http(),
        &pds,
        "pw",
        Mode::Community,
        (&lists.0, &lists.1),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("InvalidRecord"), "{err}");
    assert_eq!(err.exit_code(), ExitCode::from(1));
    // A refused login.
    let stub = StubServer::start().await;
    stub.script(
        "POST",
        "/xrpc/com.atproto.server.createSession",
        [Reply::xrpc_error(
            401,
            "AuthenticationRequired",
            "bad password",
        )],
    );
    let pds = Url::parse(&stub.url()).unwrap();
    let err = write_records(
        &l,
        &pool,
        &stub_http(),
        &pds,
        "pw",
        Mode::Community,
        (&lists.0, &lists.1),
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("createSession failed: status 401"),
        "{err}"
    );
    assert_eq!(published(&pool).await, None);
}

#[sqlx::test]
async fn refusals_come_before_any_network_call(pool: PgPool) {
    let pw = file("pw", "x", 0o600);
    let bad = file(
        "reasons.toml",
        "[[groups]]\nid = \"g\"\nlocales = []\n",
        0o644,
    );
    let l = loaded(&format!("[reports]\nreasons_file = \"{}\"", bad.display()));
    // A network call would fail on this client (no stubs, strict policy),
    // and E1 would answer; the list check stops first.
    let both = PasswordFiles {
        public: &pw,
        private: &pw,
    };
    let err = publish(
        &l,
        &pool,
        &FakeE1(Some(Mode::Community)),
        &HttpClient::new(),
        both,
        Which::Both,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PublishError::Config(_)), "{err}");
    // No scope at all: exit 69, nothing recorded, and the private record
    // was not written either (the mode is read before any write).
    let err = publish(
        &loaded(""),
        &pool,
        &FakeE1(None),
        &HttpClient::new(),
        both,
        Which::Both,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PublishError::NoScope), "{err}");
    assert_eq!(published(&pool).await, None);
    // The private password file is read only when the private record is
    // written: a public-only run gets past it (to the scope), a run for
    // both refuses it (exit 78) before any call.
    let missing = Path::new("/nonexistent/private.password");
    let err = publish(
        &loaded(""),
        &pool,
        &FakeE1(None),
        &HttpClient::new(),
        PasswordFiles {
            public: &pw,
            private: missing,
        },
        Which::Public,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PublishError::NoScope), "{err}");
    let err = publish(
        &loaded(""),
        &pool,
        &FakeE1(None),
        &HttpClient::new(),
        PasswordFiles {
            public: &pw,
            private: missing,
        },
        Which::Both,
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::from(78), "{err}");
}

const PRIVATE_DID: &str = "did:web:labels-private.mod.example";

/// The private labeler's record: the one label value set, and the
/// three lists present and empty.
#[test]
fn the_private_record_lists_label_values_only() {
    let l = loaded("");
    let (reasons, labels) = load_lists(&l).unwrap();
    let r = private_service_record(&labels, "t");
    assert_eq!(r["$type"], SERVICE_COLLECTION);
    assert_eq!(r["subjectTypes"], json!([]));
    assert_eq!(r["reasonTypes"], json!([]));
    assert_eq!(r["subjectCollections"], json!([]));
    assert_eq!(r["createdAt"], "t");
    let public = service_record(Mode::Full, &reasons, &labels, "t");
    assert_eq!(r["policies"], public["policies"], "the same value set");
    let keys: Vec<&String> = r.as_object().unwrap().keys().collect();
    assert_eq!(keys.len(), 6, "{keys:?}");
}

/// ,: a moderation labeler with no twin leaves
/// `postPrivate` out of `subjectCollections` in every mode; with one (the
/// primary) the list is today's.
#[test]
fn a_labeler_without_a_twin_offers_no_private_collection() {
    for mode in [Mode::KryphocronOnly, Mode::Community, Mode::Full] {
        assert_eq!(
            subject_collections(mode),
            subject_collections_for(mode, true)
        );
        let without = subject_collections_for(mode, false);
        assert!(!without.contains(&POST_PRIVATE), "{mode:?}");
        let with: Vec<&str> = subject_collections(mode)
            .into_iter()
            .filter(|c| *c != POST_PRIVATE)
            .collect();
        assert_eq!(without, with, "{mode:?}");
    }
    assert!(subject_collections_for(Mode::KryphocronOnly, false).is_empty());
}

/// `loaded("")` with both labelers' `pds_url` at `stub`.
fn loaded_at(stub: &StubServer) -> Loaded {
    let mut l = loaded("");
    let url = crate::config::NormalizedUrl::parse(&stub.url()).unwrap();
    l.config.service.pds_url = Some(url.clone());
    l.config.private_labeler.pds_url = Some(url);
    l
}

fn sessions(stub: &StubServer, dids: &[&str]) {
    stub.script(
        "POST",
        "/xrpc/com.atproto.server.createSession",
        dids.iter()
            .map(|d| {
                Reply::json(
                    200,
                    &json!({"accessJwt": format!("ACCESS-{d}"), "refreshJwt": "REFRESH", "did": d}),
                )
            })
            .collect::<Vec<_>>(),
    );
    stub.script(
        "POST",
        "/xrpc/com.atproto.repo.putRecord",
        (0..3)
            .map(|i| Reply::json(200, &json!({"uri": "u", "cid": format!("bafy{i}")})))
            .collect::<Vec<_>>(),
    );
    stub.script(
        "POST",
        "/xrpc/com.atproto.server.deleteSession",
        [Reply::status(200), Reply::status(200)],
    );
}

#[sqlx::test]
async fn both_writes_the_private_record_first_to_its_own_repo(pool: PgPool) {
    let stub = StubServer::start().await;
    sessions(&stub, &[PRIVATE_DID, SERVICE_DID]);
    let l = loaded_at(&stub);
    let pw = file("pw", "public-pass", 0o600);
    let ppw = file("ppw", "private-pass", 0o600);
    let out = publish(
        &l,
        &pool,
        &FakeE1(Some(Mode::Community)),
        &stub_http(),
        PasswordFiles {
            public: &pw,
            private: &ppw,
        },
        Which::Both,
    )
    .await
    .unwrap();
    assert_eq!(out.private_cid.as_deref(), Some("bafy0"));
    assert_eq!(out.public.as_ref().unwrap().service_cid, "bafy1");
    let logins = stub.requests_to("/xrpc/com.atproto.server.createSession");
    assert_eq!(
        body(&logins[0]),
        json!({"identifier": PRIVATE_DID, "password": "private-pass"})
    );
    assert_eq!(
        body(&logins[1]),
        json!({"identifier": SERVICE_DID, "password": "public-pass"})
    );
    let puts = stub.requests_to("/xrpc/com.atproto.repo.putRecord");
    assert_eq!(puts.len(), 3);
    let private = body(&puts[0]);
    assert_eq!(private["repo"], PRIVATE_DID);
    assert_eq!(private["collection"], SERVICE_COLLECTION);
    assert_eq!(private["rkey"], "self");
    assert_eq!(private["record"]["subjectTypes"], json!([]));
    assert_eq!(
        puts[0].headers["authorization"],
        format!("Bearer ACCESS-{PRIVATE_DID}").as_str()
    );
    assert_eq!(body(&puts[1])["repo"], SERVICE_DID);
    assert_eq!(body(&puts[2])["collection"], REASON_SET_COLLECTION);
    let v = published(&pool).await.unwrap();
    assert_eq!(v["mode"], "community");
    assert_eq!(v["service_cid"], "bafy1", "the public record's");
}

#[sqlx::test]
async fn the_private_labeler_alone_records_no_mode_and_needs_no_scope(pool: PgPool) {
    let stub = StubServer::start().await;
    sessions(&stub, &[PRIVATE_DID]);
    let l = loaded_at(&stub);
    let ppw = file("ppw", "private-pass", 0o600);
    let out = publish(
        &l,
        &pool,
        &FakeE1(None),
        &stub_http(),
        PasswordFiles {
            public: Path::new("/nonexistent/public.password"),
            private: &ppw,
        },
        Which::Private,
    )
    .await
    .unwrap();
    assert_eq!(
        out,
        Outcome {
            private_cid: Some("bafy0".into()),
            public: None
        }
    );
    assert_eq!(published(&pool).await, None, "published_mode untouched");
    assert_eq!(
        stub.requests_to("/xrpc/com.atproto.repo.putRecord").len(),
        1
    );
}

#[sqlx::test]
async fn a_private_session_for_another_did_writes_nothing_at_all(pool: PgPool) {
    let stub = StubServer::start().await;
    // The private password signs in as the service account.
    sessions(&stub, &[SERVICE_DID, SERVICE_DID]);
    let l = loaded_at(&stub);
    let pw = file("pw", "p", 0o600);
    let err = publish(
        &l,
        &pool,
        &FakeE1(Some(Mode::Community)),
        &stub_http(),
        PasswordFiles {
            public: &pw,
            private: &pw,
        },
        Which::Both,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("not the private labeler's DID"),
        "{err}"
    );
    assert!(
        stub.requests_to("/xrpc/com.atproto.repo.putRecord")
            .is_empty()
    );
    assert_eq!(
        stub.requests_to("/xrpc/com.atproto.server.createSession")
            .len(),
        1,
        "the public account was never signed in"
    );
    assert_eq!(
        stub.requests_to("/xrpc/com.atproto.server.deleteSession")
            .len(),
        1
    );
    assert_eq!(published(&pool).await, None);
}

#[test]
fn a_did_web_service_document_names_its_repo_when_configured() {
    let text = r#"
[service]
did = "did:web:mod.example"
public_url = "https://mod.example"
signing_key_path = "/k"
pds_url = "https://pds.example"
repo_key = "did:key:zQ3shwPCvpBTKrDwtwYtJfrBD1nCBHbwwp4PRtyhDGA98s3oN"
[private_labeler]
did = "did:web:labels-private.mod.example"
public_url = "https://labels-private.mod.example"
signing_key_path = "/pk"
[prism]
did = "did:web:prism.example"
[ui]
oauth_key_path = "/o"
"#;
    let env = |n: &str| (n == "CAIRN_DATABASE_URL").then(|| "postgres://u@h/d".to_owned());
    let l = crate::config::load(text, &env).unwrap();
    let key = crate::auth::key::SigningKey::from_bytes([0x42; 32]);
    let doc = crate::xrpc::did_document(&l.config, &key);
    let parsed: crate::clients::did::DidDocument = serde_json::from_value(doc.clone()).unwrap();
    assert_eq!(
        parsed.pds_endpoint().unwrap().as_str(),
        "https://pds.example/"
    );
    assert_eq!(
        parsed.verification_key("atproto"),
        Some("zQ3shwPCvpBTKrDwtwYtJfrBD1nCBHbwwp4PRtyhDGA98s3oN")
    );
    assert!(parsed.verification_key("atproto_label").is_some());
    assert!(parsed.service_endpoint("atproto_labeler").is_some());
    // Without them, only the labeler entries.
    let plain = loaded("");
    let doc = crate::xrpc::did_document(&plain.config, &key);
    assert_eq!(doc["service"].as_array().unwrap().len(), 1);
    assert_eq!(doc["verificationMethod"].as_array().unwrap().len(), 1);
    // A bad value fails the load.
    let bad = text.replace("did:key:zQ3s", "did:key:0bad");
    assert!(crate::config::load(&bad, &env).is_err());
    let bad = text.replace("https://pds.example", "http://pds.example");
    assert!(crate::config::load(&bad, &env).is_err());
}
