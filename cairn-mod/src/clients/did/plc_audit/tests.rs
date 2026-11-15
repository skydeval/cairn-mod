use std::sync::Arc;
use std::time::Duration;

use url::Url;

use super::*;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::ManualClock;
use crate::testing::{Reply, StubServer};

const DID: &str = "did:plc:abczaaaaaaaaaaaaaaaaaaaa";
const PATH: &str = "/did:plc:abczaaaaaaaaaaaaaaaaaaaa/log/audit";

async fn setup() -> (StubServer, DidResolver) {
    let stub = StubServer::start().await;
    let resolver = DidResolver::with(
        HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        }),
        Url::parse(&stub.url()).unwrap(),
        Arc::new(ManualClock::at(Utc::now())),
    );
    (stub, resolver)
}

fn entry(kind: &str, at: &str) -> serde_json::Value {
    serde_json::json!({
        "did": DID, "cid": "bafyreicid", "nullified": false, "createdAt": at,
        "operation": {"type": kind, "sig": "x", "prev": null}
    })
}

#[tokio::test]
async fn a_log_is_read_whole_in_order() {
    let (stub, resolver) = setup().await;
    stub.script(
        "GET",
        PATH,
        [Reply::json(
            200,
            &serde_json::json!([
                entry("create", "2024-01-02T03:04:05.000Z"),
                entry("plc_operation", "2025-06-01T23:59:59.999Z"),
                entry("plc_tombstone", "2026-01-01T00:00:00Z"),
            ]),
        )],
    );
    let log = resolver.plc_audit_log(DID).await.unwrap();
    let kinds: Vec<&str> = log.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["create", "plc_operation", "plc_tombstone"]);
    assert_eq!(
        log[1].created_at,
        DateTime::parse_from_rfc3339("2025-06-01T23:59:59.999Z").unwrap()
    );
    let reqs = stub.requests_to(PATH);
    assert_eq!(reqs.len(), 1, "exactly one GET");
    assert_eq!(stub.requests().len(), 1, "and nothing else");
}

#[tokio::test]
async fn every_failure_is_an_error_never_a_partial_log() {
    let (stub, resolver) = setup().await;
    let big = serde_json::json!([entry("create", "2024-01-02T03:04:05Z")]);
    let mut big_body = serde_json::to_vec(&big).unwrap();
    // Pad inside the array's first object would change the shape; pad with
    // whitespace before the closing bracket instead.
    big_body.pop();
    big_body.extend(std::iter::repeat_n(b' ', 1024 * 1024));
    big_body.push(b']');
    stub.script(
        "GET",
        PATH,
        [
            Reply::status(404),
            Reply::status(200).delay(Duration::from_secs(6)),
            Reply::status(200).body(big_body),
            Reply::status(200).body("not json"),
            // One good entry and one bad one: refused whole.
            Reply::json(
                200,
                &serde_json::json!([
                    entry("create", "2024-01-02T03:04:05Z"),
                    entry("plc_operation", "yesterday")
                ]),
            ),
            Reply::json(
                200,
                &serde_json::json!([{"createdAt": "2024-01-02T03:04:05Z"}]),
            ),
        ],
    );
    let stub_url = stub.url();
    let host = Url::parse(&stub_url).unwrap();
    let host = host.host_str().unwrap().to_owned();
    for case in [
        "404",
        "timeout",
        "over 1 MiB",
        "bad JSON",
        "bad time",
        "no type",
    ] {
        let started = std::time::Instant::now();
        let e = resolver.plc_audit_log(DID).await.expect_err(case);
        if case == "timeout" {
            assert!(
                started.elapsed() < Duration::from_millis(5900),
                "the 5 s bound: {:?}",
                started.elapsed()
            );
        }
        let text = e.to_string();
        assert!(!text.contains(&host), "{case}: no URL in the error: {text}");
        assert!(!text.contains("log/audit"), "{case}: {text}");
    }
    assert_eq!(stub.requests_to(PATH).len(), 6, "one GET each");
}

#[tokio::test]
async fn did_web_has_no_plc_history_and_makes_no_request() {
    let (stub, resolver) = setup().await;
    assert_eq!(
        resolver.plc_audit_log("did:web:example.com").await.unwrap(),
        Vec::new()
    );
    assert!(stub.requests().is_empty());
    assert!(matches!(
        resolver.plc_audit_log("did:plc:../x").await,
        Err(ResolveError::Unsupported)
    ));
    assert!(stub.requests().is_empty());
}
