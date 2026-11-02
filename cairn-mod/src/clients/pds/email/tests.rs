use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;

use super::*;
use crate::auth::jwt;
use crate::auth::key::SigningKey;
use crate::auth::outbound::ServiceSigner;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::ManualClock;
use crate::testing::{Reply, StubServer};

const PUBLIC_DID: &str = "did:web:mod.example";
const PDS_DID: &str = "did:web:pds.example";
const DS: &str = "/xrpc/com.atproto.server.describeServer";
const SE: &str = "/xrpc/com.atproto.admin.sendEmail";
const MARKER: &str = "MARKER-email-91c";

async fn setup() -> (StubServer, PdsClient, Url) {
    let stub = StubServer::start().await;
    let clock = ManualClock::at(Utc::now());
    let signer = ServiceSigner::new(
        PUBLIC_DID,
        Arc::new(SigningKey::from_bytes([0x42; 32])),
        Arc::new(clock.clone()),
    );
    let client = PdsClient::new(
        HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        }),
        signer,
        Arc::new(clock),
    );
    let host = Url::parse(&stub.url()).unwrap();
    (stub, client, host)
}

fn email() -> EmailInput<'static> {
    EmailInput {
        recipient_did: "did:plc:member",
        content: "Your post was removed.",
        subject: "A moderation notice",
        sender_did: PUBLIC_DID,
    }
}

#[tokio::test]
async fn describe_server_answer_classes() {
    let (stub, client, host) = setup().await;
    stub.script(
        "GET",
        DS,
        [
            Reply::json(
                200,
                &serde_json::json!({"did": PDS_DID, "availableUserDomains": []}),
            ),
            Reply::status(200).body("not json"),
            Reply::xrpc_error(500, "InternalServerError", MARKER),
            Reply::status(302).header("location", "https://elsewhere.example/"),
        ],
    );
    let got: Vec<DescribeOutcome> = vec![
        client.describe_server(&host).await,
        client.describe_server(&host).await,
        client.describe_server(&host).await,
        client.describe_server(&host).await,
    ];
    assert_eq!(got[0], DescribeOutcome::Did(PDS_DID.into()));
    assert_eq!(
        got[1],
        DescribeOutcome::Failed(EmailFailure::Refused {
            status: 200,
            error: OTHER_ERROR.into()
        })
    );
    assert_eq!(
        got[2],
        DescribeOutcome::Failed(EmailFailure::Refused {
            status: 500,
            error: "InternalServerError".into()
        })
    );
    assert!(
        matches!(&got[3], DescribeOutcome::Failed(EmailFailure::Network(m)) if m.contains("redirect")),
        "{:?}",
        got[3]
    );
    assert!(
        stub.requests_to(DS)
            .iter()
            .all(|r| r.headers.get("authorization").is_none()),
        "describeServer is unauthenticated"
    );
}

#[tokio::test]
async fn send_email_token_and_body() {
    let (stub, client, host) = setup().await;
    stub.script(
        "POST",
        SE,
        [
            Reply::json(200, &serde_json::json!({"sent": true})),
            Reply::json(200, &serde_json::json!({"sent": true})),
        ],
    );
    assert_eq!(
        client.send_email(&host, PDS_DID, &email()).await,
        SendEmailOutcome::Sent
    );
    assert_eq!(
        client.send_email(&host, PDS_DID, &email()).await,
        SendEmailOutcome::Sent
    );
    let reqs = stub.requests_to(SE);
    assert_eq!(reqs.len(), 2);
    let mut jtis = Vec::new();
    for r in &reqs {
        let bearer = r
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .expect("a bearer token");
        let t = jwt::parse(bearer.strip_prefix("Bearer ").unwrap()).unwrap();
        assert_eq!(t.claims.iss, format!("{PUBLIC_DID}#atproto_labeler"));
        assert_eq!(t.claims.aud, PDS_DID, "aud is the PDS DID");
        assert_eq!(t.claims.lxm, SEND_EMAIL);
        assert_eq!(t.claims.exp - t.claims.iat, 60);
        jtis.push(t.claims.jti);

        let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "recipientDid": "did:plc:member",
                "content": "Your post was removed.",
                "subject": "A moderation notice",
                "senderDid": PUBLIC_DID,
            }),
            "exactly these four fields; no comment"
        );
    }
    assert_ne!(jtis[0], jtis[1], "a fresh jti per call");
}

#[tokio::test]
async fn send_email_answer_classes() {
    let (stub, client, host) = setup().await;
    let long_name = format!("A{}", "b".repeat(64));
    stub.script(
        "POST",
        SE,
        [
            Reply::json(200, &serde_json::json!({"sent": true})),
            Reply::json(200, &serde_json::json!({"sent": false})),
            Reply::json(200, &serde_json::json!({"ok": true})),
            Reply::xrpc_error(401, "AuthRequired", MARKER),
            Reply::xrpc_error(403, &format!("Bad {MARKER}"), MARKER),
            Reply::xrpc_error(400, &long_name, MARKER),
            Reply::xrpc_error(400, "9Starts", MARKER),
            Reply::status(503).body(MARKER),
            Reply::status(429),
            Reply::status(200).delay(Duration::from_secs(11)),
        ],
    );
    let mut got = Vec::new();
    for _ in 0..10 {
        got.push(client.send_email(&host, PDS_DID, &email()).await);
    }
    let refused = |status: u16, error: &str| {
        SendEmailOutcome::Failed(EmailFailure::Refused {
            status,
            error: error.into(),
        })
    };
    assert_eq!(got[0], SendEmailOutcome::Sent);
    assert_eq!(got[1], SendEmailOutcome::NotSent);
    assert_eq!(
        got[2],
        refused(200, OTHER_ERROR),
        "a 200 that does not parse"
    );
    assert_eq!(got[3], refused(401, "AuthRequired"));
    assert_eq!(got[4], refused(403, OTHER_ERROR), "not a plain name");
    assert_eq!(got[5], refused(400, OTHER_ERROR), "65 characters");
    assert_eq!(got[6], refused(400, OTHER_ERROR), "starts with a digit");
    assert_eq!(got[7], refused(503, OTHER_ERROR), "no error body");
    assert_eq!(got[8], refused(429, OTHER_ERROR));
    assert_eq!(
        got[9],
        SendEmailOutcome::Failed(EmailFailure::Timeout),
        "10 s per call"
    );
    // Nothing the PDS wrote, beyond a plain name, is in any outcome.
    let all = format!("{got:?}");
    assert!(!all.contains(MARKER), "{all}");
}

#[test]
fn a_64_character_name_is_kept() {
    let name = format!("A{}", "b".repeat(63));
    let answer = Answer {
        status: 400,
        headers: Default::default(),
        body: serde_json::to_vec(&serde_json::json!({"error": name, "message": "x"})).unwrap(),
    };
    assert_eq!(bounded_error_name(&answer), name);
}

/// A test log capture.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Capture;
    fn make_writer(&'a self) -> Capture {
        self.clone()
    }
}

#[tokio::test]
async fn an_error_body_is_never_logged() {
    let cap = Capture::default();
    let sub = tracing_subscriber::fmt()
        .with_writer(cap.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let _guard = tracing::subscriber::set_default(sub);
    let (stub, client, host) = setup().await;
    stub.script("GET", DS, [Reply::xrpc_error(500, MARKER, MARKER)]);
    stub.script("POST", SE, [Reply::xrpc_error(500, MARKER, MARKER)]);
    let d = client.describe_server(&host).await;
    let s = client.send_email(&host, PDS_DID, &email()).await;
    tracing::info!(?d, ?s, "outcomes");
    let logged = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
    assert!(logged.contains("outcomes"), "the capture works");
    assert!(!logged.contains(MARKER), "{logged}");
}
