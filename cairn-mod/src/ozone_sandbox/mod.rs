//! Every test that runs the published Ozone image (the `ozone-sandbox`
//! feature). The run driver, `tests/ozone-sandbox/run.sh`, runs this
//! module alone, one test at a time, in the harness container on the
//! run's internal networks; no other runner builds it. Each test starts
//! with [`crate::testing::sandbox::session`], which fails at once outside
//! the driver.
//!
//! The harness's own cases are here: the checks every run makes, the
//! stubs container, and the stub Ozone started, seeded and read through
//! its API, its daemon beside it, and reset.

use std::time::Duration;

use base64::Engine as _;
use serde_json::{Value, json};

use crate::testing::sandbox::{self, OZONE_PORT, host, stub_url};

/// The stub Ozone's admin password (generated stub values only: no real
/// key or password is ever in a sandbox run).
const ADMIN_PASSWORD: &str = "sandbox-admin-password";
/// The stub Ozone's service DID: a `did:web` the stubs container serves
/// over https under the run's CA.
const SERVER_DID: &str = "did:web:labeler.sandbox.test";
/// A fixed test signing key (secp256k1, hex).
const SIGNING_KEY_HEX: &str = "4a7f0c3e9d21b85f6e14a2d7c09b3f58e61d2a4c7b90f3e8d5a1c26b7e4f9d03";

fn admin_auth() -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("admin:{ADMIN_PASSWORD}"))
    )
}

fn ozone_url() -> String {
    format!("http://{}:{OZONE_PORT}", host::OZONE_API)
}

/// The run CA's PEM, as the stubs container serves it.
async fn run_ca() -> String {
    let pem = reqwest::get(format!("{}/_stub/ca.pem", stub_url(0)))
        .await
        .expect("the stubs container answers")
        .text()
        .await
        .expect("the CA");
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"), "{pem}");
    pem
}

/// A client that trusts the run CA.
async fn ca_client() -> reqwest::Client {
    let pem = run_ca().await;
    reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(pem.as_bytes()).expect("PEM"))
        .build()
        .expect("client")
}

/// The stub environment of the stub Ozone: every outside service a stub
/// on the run's network, over http, with dev mode on.
async fn ozone_env() -> Vec<(&'static str, String)> {
    let pg = format!("postgres://ozone:ozone@{}:5432/ozone", host::OZONE_PG);
    vec![
        ("CAIRN_SANDBOX_CA_PEM", run_ca().await),
        ("OZONE_DEV_MODE", "true".to_owned()),
        ("OZONE_PORT", OZONE_PORT.to_string()),
        ("OZONE_PUBLIC_URL", ozone_url()),
        ("OZONE_SERVER_DID", SERVER_DID.to_owned()),
        (
            "OZONE_ADMIN_DIDS",
            "did:plc:sandboxadminzaaaaaaaaaaa".to_owned(),
        ),
        ("OZONE_ADMIN_PASSWORD", ADMIN_PASSWORD.to_owned()),
        ("OZONE_SIGNING_KEY_HEX", SIGNING_KEY_HEX.to_owned()),
        ("OZONE_DB_POSTGRES_URL", pg),
        ("OZONE_DB_MIGRATE", "1".to_owned()),
        ("OZONE_DID_PLC_URL", stub_url(2)),
        ("OZONE_PDS_URL", stub_url(1)),
        ("OZONE_PDS_DID", "did:web:pds.sandbox.test".to_owned()),
        ("OZONE_APPVIEW_URL", stub_url(11)),
        (
            "OZONE_APPVIEW_DID",
            "did:web:appview.sandbox.test".to_owned(),
        ),
        ("OZONE_CHAT_URL", stub_url(9)),
        ("OZONE_CHAT_DID", "did:web:chat.sandbox.test".to_owned()),
    ]
}

/// Script the stub Ozone's `did:web` document at the stubs' https front.
async fn serve_server_did() {
    let doc = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": SERVER_DID,
        "verificationMethod": [],
        "service": [{"id": "#atproto_labeler", "type": "AtprotoLabeler",
                     "serviceEndpoint": ozone_url()}]
    });
    let r = ca_client()
        .await
        .patch(format!("https://{}/_stub/state", host::LABELER_WEB))
        .json(&json!({"didDocs": {host::LABELER_WEB: doc}, "didJson": true}))
        .send()
        .await
        .expect("the https front answers under the run CA");
    assert!(r.status().is_success(), "{}", r.status());
}

/// Start the stub Ozone's API and, once it answers, its daemon.
async fn start_ozone(version: &str) {
    serve_server_did().await;
    let env = ozone_env().await;
    sandbox::session()
        .as_mut()
        .expect("driver")
        .start("api", version, &env);
    sandbox::wait_http(
        &format!("{}/xrpc/_health", ozone_url()),
        Duration::from_secs(180),
    )
    .await;
    sandbox::session()
        .as_mut()
        .expect("driver")
        .start("daemon", version, &env);
}

fn stop_ozone() {
    let mut d = sandbox::session();
    let d = d.as_mut().expect("driver");
    d.stop("daemon");
    d.stop("api");
}

#[tokio::test]
async fn the_stubs_container_serves_every_stub_and_the_run_ca() {
    drop(sandbox::session());
    for offset in (0..8).chain(9..16) {
        let r = reqwest::get(format!("{}/_stub/state", stub_url(offset)))
            .await
            .unwrap_or_else(|e| panic!("stub {offset}: {e}"));
        assert_eq!(r.status(), 200, "stub {offset}");
    }
    // The https front, under the run CA only.
    let url = format!("https://{}/_stub/state", host::LABELER_WEB);
    assert!(
        reqwest::get(&url).await.is_err(),
        "the web PKI roots refuse it"
    );
    let r = ca_client().await.get(&url).send().await.expect("front");
    assert_eq!(r.status(), 200);
}

#[tokio::test]
async fn the_stub_ozone_starts_is_seeded_and_read_through_its_api() {
    drop(sandbox::session());
    start_ozone("latest").await;
    let status = sandbox::session().as_mut().expect("driver").status();
    assert_eq!(status["targets"]["api"]["state"], "running", "{status}");
    assert_eq!(status["targets"]["daemon"]["state"], "running", "{status}");

    let client = reqwest::Client::new();
    let subject = "did:plc:sandboxsubjectzaaaaaaaaa";
    let r = client
        .post(format!(
            "{}/xrpc/tools.ozone.moderation.emitEvent",
            ozone_url()
        ))
        .header("authorization", admin_auth())
        .json(&json!({
            "event": {"$type": "tools.ozone.moderation.defs#modEventComment",
                      "comment": "seeded by the sandbox harness"},
            "subject": {"$type": "com.atproto.admin.defs#repoRef", "did": subject},
            "createdBy": SERVER_DID
        }))
        .send()
        .await
        .expect("emitEvent");
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap_or_default());
    let events: Value = client
        .get(format!(
            "{}/xrpc/tools.ozone.moderation.queryEvents?subject={subject}",
            ozone_url()
        ))
        .header("authorization", admin_auth())
        .send()
        .await
        .expect("queryEvents")
        .json()
        .await
        .expect("JSON");
    let list = events["events"].as_array().expect("events");
    assert_eq!(list.len(), 1, "{events}");
    assert_eq!(list[0]["event"]["comment"], "seeded by the sandbox harness");
    stop_ozone();
}

#[tokio::test]
async fn reset_gives_a_fresh_stub_ozone() {
    drop(sandbox::session());
    start_ozone("latest").await;
    stop_ozone();
    sandbox::session().as_mut().expect("driver").reset();
    let status = sandbox::session().as_mut().expect("driver").status();
    assert!(
        status["targets"]["api"]["state"].is_null(),
        "no container after a reset: {status}"
    );
    // A fresh database: the API migrates it again and holds no event.
    start_ozone("latest").await;
    let events: Value = reqwest::Client::new()
        .get(format!(
            "{}/xrpc/tools.ozone.moderation.queryEvents",
            ozone_url()
        ))
        .header("authorization", admin_auth())
        .send()
        .await
        .expect("queryEvents")
        .json()
        .await
        .expect("JSON");
    assert_eq!(events["events"], json!([]), "{events}");
    stop_ozone();
}
