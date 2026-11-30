use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::clients::http::FetchPolicy;
use crate::model::scope::{E1Failed, Memberships};
use crate::testing::{Reply, StubServer, config_with};

const SERVICE_DID: &str = "did:web:mod.example";
const KRYPHOCRON_DID: &str = "did:web:labels-kryphocron.mod.example";
const GET: &str = "/xrpc/com.atproto.repo.getRecord";
const PUT: &str = "/xrpc/com.atproto.repo.putRecord";
const CREATE: &str = "/xrpc/com.atproto.repo.createRecord";
const LOGIN: &str = "/xrpc/com.atproto.server.createSession";
const LOGOUT: &str = "/xrpc/com.atproto.server.deleteSession";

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

fn body(r: &crate::testing::Recorded) -> Value {
    serde_json::from_slice(&r.body).unwrap()
}

fn not_found() -> Reply {
    Reply::xrpc_error(400, "RecordNotFound", "no record")
}

/// A PDS whose account signs in as `dids` in turn, holding no record yet:
/// every write is a create.
fn empty_pds(stub: &StubServer, dids: &[&str], creates: usize) {
    stub.script(
        "POST",
        LOGIN,
        dids.iter()
            .map(|d| {
                Reply::json(
                    200,
                    &json!({"accessJwt": format!("ACCESS-{d}"), "refreshJwt": "REFRESH", "did": d}),
                )
            })
            .collect::<Vec<_>>(),
    );
    stub.script("GET", GET, [not_found()]);
    stub.script(
        "POST",
        CREATE,
        (0..creates)
            .map(|i| Reply::json(200, &json!({"uri": "u", "cid": format!("bafy{i}")})))
            .collect::<Vec<_>>(),
    );
    stub.script("POST", LOGOUT, [Reply::status(200)]);
}

/// `loaded("")` with both labelers' `pds_url` at `stub`.
fn loaded_at(stub: &StubServer) -> Loaded {
    let mut l = loaded("");
    let url = crate::config::NormalizedUrl::parse(&stub.url()).unwrap();
    l.config.service.pds_url = Some(url.clone());
    l.config.kryphocron_labeler.pds_url = Some(url);
    l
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
    // The record shape: the same in every mode, since it
    // takes no mode. With a twin (the primary) `subjectCollections` is left
    // out, which apps read as every record collection: every public record,
    // and the kryphocron posts its twin takes (reported to the public DID).
    let r = service_record(&reasons, &labels, "t");
    assert!(r.get("subjectCollections").is_none(), "{r}");
    assert_eq!(r["subjectTypes"], json!(["account", "record"]));
    assert_eq!(r["reasonTypes"].as_array().unwrap().len(), 61);
    assert_eq!(
        r["policies"]["labelValues"].as_array().unwrap().len(),
        r["policies"]["labelValueDefinitions"]
            .as_array()
            .unwrap()
            .len()
    );
    // A labeler with no twin lists the public collections apps report, and
    // leaves postPrivate out (it refuses kryphocron posts).
    let r = service_record_for(false, &reasons, &labels, "t");
    assert_eq!(r["subjectCollections"], json!(PUBLIC_MODERABLE));
    assert!(!r["subjectCollections"].to_string().contains("postPrivate"));
    assert_eq!(r["subjectTypes"], json!(["account", "record"]));
    assert_eq!(r["reasonTypes"].as_array().unwrap().len(), 61);
    assert_eq!(subject_collections_for(true), None);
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

#[test]
fn the_labeler_argument_takes_the_pair_or_a_did() {
    assert_eq!(Which::parse("public"), Ok(Which::Public));
    assert_eq!(Which::parse("kryphocron"), Ok(Which::Kryphocron));
    assert_eq!(Which::parse("both"), Ok(Which::Both));
    assert_eq!(
        Which::parse("did:plc:eulabelerzaaaaaaaaaaaaaa"),
        Ok(Which::Did("did:plc:eulabelerzaaaaaaaaaaaaaa".into()))
    );
    for bad in ["", "did:", "eu", "Public"] {
        assert!(Which::parse(bad).is_err(), "{bad}");
    }
}

#[crate::testing::cairn_test]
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

/// Before the first multi-labeler start: the TOML lists; each record read back
/// first and, since none is published, created at `self`; the published
/// mode recorded.
#[crate::testing::cairn_test]
async fn both_records_are_read_back_then_created_and_the_mode_recorded(pool: PgPool) {
    let stub = StubServer::start().await;
    empty_pds(&stub, &[SERVICE_DID], 2);
    let l = loaded("");
    let targets = targets(&l, &pool, &Which::Public).await.unwrap();
    assert_eq!(targets.len(), 1);
    let pds = Url::parse(&stub.url()).unwrap();
    let w = write_identity(
        &pool,
        &stub_http(),
        &pds,
        "app-pass",
        &targets[0],
        Some(Mode::KryphocronOnly),
    )
    .await
    .unwrap();
    assert_eq!(
        w.records,
        [
            (SERVICE_COLLECTION, "bafy0".to_owned()),
            (REASON_SET_COLLECTION, "bafy1".to_owned())
        ]
    );
    let session = stub.requests_to(LOGIN);
    assert_eq!(
        body(&session[0]),
        json!({"identifier": SERVICE_DID, "password": "app-pass"})
    );
    // Both reads come before any write, unauthenticated.
    let log = stub.requests();
    let first_write = log.iter().position(|r| r.path == CREATE).unwrap();
    let reads: Vec<_> = log[..first_write]
        .iter()
        .filter(|r| r.path == GET)
        .collect();
    assert_eq!(reads.len(), 2);
    for r in &reads {
        assert!(r.headers.get("authorization").is_none());
        assert_eq!(r.query_param("rkey").as_deref(), Some("self"));
        assert_eq!(r.query_param("repo").as_deref(), Some(SERVICE_DID));
    }
    let creates = stub.requests_to(CREATE);
    assert_eq!(creates.len(), 2);
    assert!(stub.requests_to(PUT).is_empty());
    for c in &creates {
        assert_eq!(
            c.headers["authorization"],
            "Bearer ACCESS-did:web:mod.example"
        );
    }
    let service = body(&creates[0]);
    assert_eq!(service["repo"], SERVICE_DID);
    assert_eq!(service["collection"], SERVICE_COLLECTION);
    assert_eq!(service["rkey"], "self");
    // In kryphocron_only too, every collection (the list
    // left out) and both subject types.
    assert!(
        service["record"].get("subjectCollections").is_none(),
        "{service}"
    );
    assert_eq!(
        service["record"]["subjectTypes"],
        json!(["account", "record"])
    );
    let set = body(&creates[1]);
    assert_eq!(set["collection"], REASON_SET_COLLECTION);
    assert_eq!(set["record"]["createdAt"], service["record"]["createdAt"]);
    let ended = stub.requests_to(LOGOUT);
    assert_eq!(ended[0].headers["authorization"], "Bearer REFRESH");
    let v = published(&pool).await.unwrap();
    assert_eq!(v["mode"], "kryphocron_only");
    assert_eq!(v["service_cid"], "bafy0");
}

/// A published record is swapped by the CID read first; one that changes
/// between the read and the write is `InvalidSwap`: the command stops and
/// records nothing.
#[crate::testing::cairn_test]
async fn a_published_record_is_swapped_and_a_concurrent_change_stops(pool: PgPool) {
    let stub = StubServer::start().await;
    stub.script(
        "POST",
        LOGIN,
        [Reply::json(
            200,
            &json!({"accessJwt": "A", "refreshJwt": "R", "did": KRYPHOCRON_DID}),
        )],
    );
    stub.script(
        "GET",
        GET,
        [Reply::json(
            200,
            &json!({"uri": "at://x/app.bsky.labeler.service/self", "cid": "bafyold", "value": {"$type": SERVICE_COLLECTION}}),
        )],
    );
    stub.script(
        "POST",
        PUT,
        [
            Reply::json(200, &json!({"uri": "u", "cid": "bafynew"})),
            Reply::xrpc_error(400, "InvalidSwap", "the record changed"),
        ],
    );
    stub.script("POST", LOGOUT, [Reply::status(200)]);
    let l = loaded("");
    let t = &targets(&l, &pool, &Which::Kryphocron).await.unwrap()[0];
    let pds = Url::parse(&stub.url()).unwrap();
    let w = write_identity(&pool, &stub_http(), &pds, "pw", t, None)
        .await
        .unwrap();
    assert_eq!(w.records, [(SERVICE_COLLECTION, "bafynew".to_owned())]);
    let put = body(&stub.requests_to(PUT)[0]);
    assert_eq!(put["swapRecord"], "bafyold");
    assert_eq!(put["record"]["subjectTypes"], json!([]));
    assert!(stub.requests_to(CREATE).is_empty());
    // The second run: the PDS answers InvalidSwap.
    let err = write_identity(&pool, &stub_http(), &pds, "pw", t, None)
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), CHANGED_AT_PDS);
    assert_eq!(err.exit_code(), ExitCode::from(1));
    assert_eq!(stub.requests_to(LOGOUT).len(), 2, "the session still ended");
    assert_eq!(
        published(&pool).await,
        None,
        "the kryphocron record sets no mode"
    );
}

#[crate::testing::cairn_test]
async fn a_session_for_another_account_or_a_failed_read_writes_nothing(pool: PgPool) {
    let l = loaded("");
    let t = targets(&l, &pool, &Which::Public).await.unwrap().remove(0);
    let stub = StubServer::start().await;
    empty_pds(&stub, &["did:plc:someoneelsezaaaaaaaaaaaa"], 2);
    let pds = Url::parse(&stub.url()).unwrap();
    let err = write_identity(&pool, &stub_http(), &pds, "pw", &t, Some(Mode::Community))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("not did:web:mod.example"), "{err}");
    assert!(stub.requests_to(GET).is_empty());
    assert!(stub.requests_to(CREATE).is_empty());
    assert_eq!(stub.requests_to(LOGOUT).len(), 1);
    // A read that fails: nothing is written.
    let stub = StubServer::start().await;
    empty_pds(&stub, &[SERVICE_DID], 2);
    stub.script("GET", GET, [Reply::status(502)]);
    let pds = Url::parse(&stub.url()).unwrap();
    let err = write_identity(&pool, &stub_http(), &pds, "pw", &t, Some(Mode::Community))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("nothing was written"), "{err}");
    assert!(stub.requests_to(CREATE).is_empty());
    // A refused login.
    let stub = StubServer::start().await;
    stub.script(
        "POST",
        LOGIN,
        [Reply::xrpc_error(
            401,
            "AuthenticationRequired",
            "bad password",
        )],
    );
    let pds = Url::parse(&stub.url()).unwrap();
    let err = write_identity(&pool, &stub_http(), &pds, "pw", &t, Some(Mode::Community))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("createSession failed: status 401"),
        "{err}"
    );
    assert_eq!(published(&pool).await, None);
}

#[crate::testing::cairn_test]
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
        kryphocron: &pw,
    };
    let err = publish(
        &l,
        &pool,
        &FakeE1(Some(Mode::Community)),
        &HttpClient::new(),
        both,
        &Which::Both,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PublishError::Config(_)), "{err}");
    // No scope at all: not a refusal, since the records do
    // not depend on it; the run goes on to the PDS (which this client cannot
    // reach), and nothing is recorded.
    let err = publish(
        &loaded(""),
        &pool,
        &FakeE1(None),
        &HttpClient::new(),
        both,
        &Which::Both,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PublishError::Pds(_)), "{err}");
    assert_eq!(published(&pool).await, None);
    // `--kryphocron-password-file` is read only when the kryphocron record is
    // written: a public-only run gets past it (to the PDS), a run for both
    // refuses it (exit 78) before any call.
    let missing = Path::new("/nonexistent/kryphocron.password");
    let err = publish(
        &loaded(""),
        &pool,
        &FakeE1(None),
        &HttpClient::new(),
        PasswordFiles {
            public: &pw,
            kryphocron: missing,
        },
        &Which::Public,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PublishError::Pds(_)), "{err}");
    let err = publish(
        &loaded(""),
        &pool,
        &FakeE1(None),
        &HttpClient::new(),
        PasswordFiles {
            public: &pw,
            kryphocron: missing,
        },
        &Which::Both,
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::from(78), "{err}");
    // A DID before the import: refused, exit 78.
    let err = publish(
        &loaded(""),
        &pool,
        &FakeE1(None),
        &HttpClient::new(),
        both,
        &Which::Did("did:plc:eulabelerzaaaaaaaaaaaaaa".into()),
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::from(78), "{err}");
}

/// The kryphocron twin's record: the one label value set, and the
/// three lists present and empty.
#[test]
fn the_kryphocron_record_lists_label_values_only() {
    let l = loaded("");
    let (reasons, labels) = load_lists(&l).unwrap();
    let r = kryphocron_service_record(&labels, "t");
    assert_eq!(r["$type"], SERVICE_COLLECTION);
    assert_eq!(r["subjectTypes"], json!([]));
    assert_eq!(r["reasonTypes"], json!([]));
    assert_eq!(r["subjectCollections"], json!([]));
    assert_eq!(r["createdAt"], "t");
    let public = service_record(&reasons, &labels, "t");
    assert_eq!(r["policies"], public["policies"], "the same value set");
    let keys: Vec<&String> = r.as_object().unwrap().keys().collect();
    assert_eq!(keys.len(), 6, "{keys:?}");
}

/// A moderation labeler with no twin lists the
/// public collections and leaves `postPrivate` out; with one (the primary)
/// the list is left out, so every collection, the kryphocron one included, is
/// offered for reports to the public DID.
#[test]
fn a_labeler_without_a_twin_offers_no_kryphocron_collection() {
    let without = subject_collections_for(false).unwrap();
    assert!(!without.contains(&crate::model::subject::POST_PRIVATE));
    assert_eq!(without, PUBLIC_MODERABLE);
    assert_eq!(subject_collections_for(true), None);
}

#[crate::testing::cairn_test]
async fn both_writes_the_kryphocron_record_first_to_its_own_repo(pool: PgPool) {
    let stub = StubServer::start().await;
    empty_pds(&stub, &[KRYPHOCRON_DID, SERVICE_DID], 3);
    let l = loaded_at(&stub);
    let pw = file("pw", "public-pass", 0o600);
    let ppw = file("ppw", "kryphocron-pass", 0o600);
    let out = publish(
        &l,
        &pool,
        &FakeE1(Some(Mode::Community)),
        &stub_http(),
        PasswordFiles {
            public: &pw,
            kryphocron: &ppw,
        },
        &Which::Both,
    )
    .await
    .unwrap();
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].did, KRYPHOCRON_DID);
    assert_eq!(out[0].records[0].1, "bafy0");
    assert_eq!(out[1].records[0].1, "bafy1");
    assert_eq!(out[1].mode, Some(Mode::Community));
    let logins = stub.requests_to(LOGIN);
    assert_eq!(
        body(&logins[0]),
        json!({"identifier": KRYPHOCRON_DID, "password": "kryphocron-pass"})
    );
    assert_eq!(
        body(&logins[1]),
        json!({"identifier": SERVICE_DID, "password": "public-pass"})
    );
    let creates = stub.requests_to(CREATE);
    assert_eq!(creates.len(), 3);
    let kryphocron = body(&creates[0]);
    assert_eq!(kryphocron["repo"], KRYPHOCRON_DID);
    assert_eq!(kryphocron["record"]["subjectTypes"], json!([]));
    assert_eq!(
        creates[0].headers["authorization"],
        format!("Bearer ACCESS-{KRYPHOCRON_DID}").as_str()
    );
    assert_eq!(body(&creates[1])["repo"], SERVICE_DID);
    assert_eq!(body(&creates[2])["collection"], REASON_SET_COLLECTION);
    let v = published(&pool).await.unwrap();
    assert_eq!(v["mode"], "community");
    assert_eq!(v["service_cid"], "bafy1", "the public record's");
}

#[crate::testing::cairn_test]
async fn the_kryphocron_labeler_alone_records_no_mode_and_needs_no_scope(pool: PgPool) {
    let stub = StubServer::start().await;
    empty_pds(&stub, &[KRYPHOCRON_DID], 1);
    let l = loaded_at(&stub);
    let ppw = file("ppw", "kryphocron-pass", 0o600);
    let out = publish(
        &l,
        &pool,
        &FakeE1(None),
        &stub_http(),
        PasswordFiles {
            public: Path::new("/nonexistent/public.password"),
            kryphocron: &ppw,
        },
        &Which::Kryphocron,
    )
    .await
    .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].records, [(SERVICE_COLLECTION, "bafy0".to_owned())]);
    assert_eq!(out[0].mode, None);
    assert_eq!(published(&pool).await, None, "published_mode untouched");
}

/// The public record needs no scope either; it is written
/// with every collection, and no mode is recorded.
#[crate::testing::cairn_test]
async fn the_public_record_needs_no_scope(pool: PgPool) {
    let stub = StubServer::start().await;
    empty_pds(&stub, &[SERVICE_DID], 2);
    let l = loaded_at(&stub);
    let pw = file("pw", "public-pass", 0o600);
    let out = publish(
        &l,
        &pool,
        &FakeE1(None),
        &stub_http(),
        PasswordFiles {
            public: &pw,
            kryphocron: Path::new("/nonexistent/kryphocron.password"),
        },
        &Which::Public,
    )
    .await
    .unwrap();
    assert_eq!(out[0].mode, None);
    let service = body(&stub.requests_to(CREATE)[0]);
    assert!(service["record"].get("subjectCollections").is_none());
    assert_eq!(published(&pool).await, None);
}

#[crate::testing::cairn_test]
async fn a_kryphocron_session_for_another_did_writes_nothing_at_all(pool: PgPool) {
    let stub = StubServer::start().await;
    // The kryphocron twin's password signs in as the service account.
    empty_pds(&stub, &[SERVICE_DID, SERVICE_DID], 3);
    let l = loaded_at(&stub);
    let pw = file("pw", "p", 0o600);
    let err = publish(
        &l,
        &pool,
        &FakeE1(Some(Mode::Community)),
        &stub_http(),
        PasswordFiles {
            public: &pw,
            kryphocron: &pw,
        },
        &Which::Both,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("not did:web:labels-kryphocron.mod.example"),
        "{err}"
    );
    assert!(stub.requests_to(CREATE).is_empty());
    assert_eq!(
        stub.requests_to(LOGIN).len(),
        1,
        "the public account was never signed in"
    );
    assert_eq!(stub.requests_to(LOGOUT).len(), 1);
    assert_eq!(published(&pool).await, None);
}

/// Once imported: `--labeler <did>` names any identity; it
/// reads its labeler's lists from the database, writes to its `pds_url`,
/// and records the publish like the UI (`labeler_publish` via `cli`, a
/// fresh read-back, and the `config_change` rows).
#[crate::testing::cairn_test]
async fn a_did_names_any_identity_and_the_publish_is_recorded(pool: PgPool) {
    use crate::model::labeler::registry::Kind;
    use crate::testing::labelers::{NewIdentity, import_primary, insert_labeler};
    let l = loaded("");
    import_primary(&pool, &l.config).await;
    let key = crate::auth::key::SigningKey::from_bytes([7; 32]);
    let eu = "did:plc:eulabelsonlyzaaaaaaaaaaa";
    let id = insert_labeler(
        &pool,
        "eu",
        Kind::LabelsOnly,
        NewIdentity {
            did: eu,
            origin: "https://eu.example",
            key: Some(&key),
        },
        None,
    )
    .await;
    let stub = StubServer::start().await;
    sqlx::query("UPDATE labeler_identity SET pds_url = $1 WHERE did = $2")
        .bind(stub.url())
        .bind(eu)
        .execute(&pool)
        .await
        .unwrap();
    empty_pds(&stub, &[eu], 1);
    stub.script(
        "GET",
        GET,
        [
            not_found(),
            Reply::json(
                200,
                &json!({"uri": "u", "cid": "bafy0", "value": {"$type": SERVICE_COLLECTION}}),
            ),
        ],
    );
    let pw = file("pw", "eu-pass", 0o600);
    // No E1 and no scope: a labels-only record needs no mode.
    let out = publish(
        &l,
        &pool,
        &FakeE1(None),
        &stub_http(),
        PasswordFiles {
            public: &pw,
            kryphocron: Path::new("/nonexistent"),
        },
        &Which::Did(eu.into()),
    )
    .await
    .unwrap();
    assert_eq!(out[0].records, [(SERVICE_COLLECTION, "bafy0".to_owned())]);
    let created = body(&stub.requests_to(CREATE)[0]);
    assert_eq!(created["record"]["reasonTypes"], json!([]));
    assert_eq!(created["record"]["subjectCollections"], json!([]));
    let row: (String, String, String, String, String) = sqlx::query_as(
        "SELECT p.published_cid, p.published_via, p.published_by, p.read_state, p.read_cid
         FROM labeler_publish p JOIN labeler_identity i ON i.id = p.identity_id
         WHERE i.did = $1 AND p.record_kind = 'service'",
    )
    .bind(eu)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        row,
        (
            "bafy0".into(),
            "cli".into(),
            "operator".into(),
            "ok".into(),
            "bafy0".into()
        )
    );
    let kinds: Vec<String> =
        sqlx::query_scalar("SELECT kind FROM config_change WHERE labeler_id = $1 ORDER BY id")
            .bind(id)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        kinds,
        [
            "publish_started",
            "publish_record_written",
            "publish_finished"
        ]
    );
    let written: Value = sqlx::query_scalar(
        "SELECT body FROM config_change WHERE labeler_id = $1 AND kind = 'publish_record_written'",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(written["cidBefore"], Value::Null);
    assert_eq!(written["cidAfter"], "bafy0");
    assert!(!written.to_string().contains("eu-pass"));
    // An unknown DID.
    let err = publish(
        &l,
        &pool,
        &FakeE1(None),
        &stub_http(),
        PasswordFiles {
            public: &pw,
            kryphocron: &pw,
        },
        &Which::Did("did:plc:nobodyzaaaaaaaaaaaaaaaaa".into()),
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::from(78));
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
[kryphocron_labeler]
did = "did:web:labels-kryphocron.mod.example"
public_url = "https://labels-kryphocron.mod.example"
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
