use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::Deserialize;
use serde_json::{Value, json};

use super::*;

const MARKER: &str = "MARKER-7f3a";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
#[allow(dead_code)]
enum Pattern {
    Domain,
    Url,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct Rule {
    url: String,
    pattern: Pattern,
    action: String,
    reason: String,
    comment: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct AddRule {
    url: String,
    pattern: Pattern,
    action: String,
    reason: String,
    comment: Option<String>,
    source: Option<String>,
    limit: Option<i64>,
    is_automated: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct SyncSource {
    source: String,
    rules: Vec<Rule>,
}

fn good_add() -> Value {
    json!({"url": "a.example", "pattern": "domain", "action": "block", "reason": "spam"})
}

fn with(mut base: Value, key: &str, v: Value) -> Value {
    base[key] = v;
    base
}

/// Every malformed input, each carrying the marker somewhere.
fn malformed_add_bodies() -> Vec<(&'static str, Vec<u8>)> {
    let j = |v: Value| serde_json::to_vec(&v).unwrap();
    vec![
        ("url number", j(with(good_add(), "url", json!(123)))),
        (
            "url object",
            j(with(good_add(), "url", json!({"m": MARKER}))),
        ),
        ("url array", j(with(good_add(), "url", json!([MARKER])))),
        (
            "comment number beside a marker url",
            j(with(
                with(good_add(), "url", json!(MARKER)),
                "comment",
                json!(5),
            )),
        ),
        (
            "pattern unknown value",
            j(with(good_add(), "pattern", json!(MARKER))),
        ),
        (
            "pattern array",
            j(with(good_add(), "pattern", json!([MARKER]))),
        ),
        ("limit string", j(with(good_add(), "limit", json!(MARKER)))),
        (
            "bool string",
            j(with(good_add(), "isAutomated", json!(MARKER))),
        ),
        (
            "unknown field and a missing field",
            j(json!({ (MARKER): MARKER, "pattern": "url", "action": "block", "reason": "spam" })),
        ),
        (
            "a value that imitates serde's wording",
            j(with(
                good_add(),
                "limit",
                json!(format!("x, expected {MARKER} at line 1 column 2")),
            )),
        ),
        ("not JSON", format!("{MARKER} {{").into_bytes()),
        ("truncated", format!("{{\"url\": \"{MARKER}").into_bytes()),
        (
            "trailing data",
            format!("{} {MARKER}", serde_json::to_string(&good_add()).unwrap()).into_bytes(),
        ),
        ("a JSON string", j(json!(MARKER))),
    ]
}

#[test]
fn every_failure_is_a_value_free_invalid_request() {
    for (name, body) in malformed_add_bodies() {
        let e = parse_json::<AddRule>(&body).expect_err(name);
        assert_eq!(e.status(), StatusCode::BAD_REQUEST, "{name}");
        assert_eq!(e.body().error, "InvalidRequest", "{name}");
        let msg = e.body().message.clone().unwrap_or_default();
        assert!(!msg.contains(MARKER), "{name}: {msg}");
        assert!(!msg.contains("MARKER"), "{name}: {msg}");
    }
    let sync = serde_json::to_vec(&json!({
        "source": "feedA",
        "rules": [good_add(), good_add(), good_add(), {"url": [MARKER], "pattern": "url",
                  "action": "block", "reason": "spam"}]
    }))
    .unwrap();
    let e = parse_json::<SyncSource>(&sync).expect_err("rules[3].url");
    let msg = e.body().message.clone().unwrap_or_default();
    assert_eq!(msg, "Input/rules[3].url: expected a string");
}

#[test]
fn messages_name_the_path_and_what_was_expected() {
    let msg = |v: Value| {
        parse_json::<AddRule>(&serde_json::to_vec(&v).unwrap())
            .expect_err("invalid")
            .body()
            .message
            .clone()
            .unwrap_or_default()
            .into_owned()
    };
    assert_eq!(
        msg(with(good_add(), "url", json!(123))),
        "Input/url: expected a string"
    );
    assert_eq!(
        msg(with(good_add(), "pattern", json!(MARKER))),
        "Input/pattern: unknown value"
    );
    assert_eq!(
        msg(json!({"pattern": "url", "action": "block", "reason": "spam"})),
        "Input: missing required field url"
    );
    assert_eq!(
        msg(with(good_add(), "isAutomated", json!("yes"))),
        "Input/isAutomated: expected a boolean"
    );
    let e = parse_json::<AddRule>(b"{").expect_err("truncated");
    assert_eq!(
        e.body().message.as_deref(),
        Some("Input must be a JSON object")
    );
    let ok: AddRule = parse_json(&serde_json::to_vec(&good_add()).unwrap()).unwrap();
    assert_eq!(ok.url, "a.example");
}

#[test]
fn a_body_over_the_limit_is_413_before_parsing() {
    let e = read_json::<AddRule>(&[b' '; 11], 10).expect_err("over");
    assert_eq!(e.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let e = read_json::<AddRule>(&[b' '; 10], 10).expect_err("at the limit, parsed");
    assert_eq!(e.status(), StatusCode::BAD_REQUEST);
}

/// A test log capture for the current thread.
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

async fn add(body: Bytes) -> Response {
    match read_json::<AddRule>(&body, DEFAULT_JSON_LIMIT) {
        Ok(_) => StatusCode::OK.into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "refused");
            e.into_response()
        }
    }
}

async fn sync(body: Bytes) -> Response {
    match read_json::<SyncSource>(&body, SYNC_SOURCE_JSON_LIMIT) {
        Ok(_) => StatusCode::OK.into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "refused");
            e.into_response()
        }
    }
}

fn router() -> Router {
    Router::new()
        .route(
            "/addRule",
            post(add).layer(route_body_limit(DEFAULT_JSON_LIMIT)),
        )
        .route(
            "/syncSource",
            post(sync).layer(route_body_limit(SYNC_SOURCE_JSON_LIMIT)),
        )
}

async fn call(path: &str, body: Vec<u8>) -> (StatusCode, String) {
    let mut svc = router();
    let req = Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let resp = tower_service::Service::call(&mut svc, req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// A JSON object of exactly `len` bytes: `base` plus a padding field.
fn padded(base: Value, len: usize) -> Vec<u8> {
    let mut v = base;
    v["pad"] = json!("");
    let empty = serde_json::to_vec(&v).unwrap().len();
    v["pad"] = json!("x".repeat(len - empty));
    let out = serde_json::to_vec(&v).unwrap();
    assert_eq!(out.len(), len);
    out
}

#[tokio::test]
async fn routes_refuse_marker_inputs_without_echo_and_enforce_their_limits() {
    let cap = Capture::default();
    let sub = tracing_subscriber::fmt()
        .with_writer(cap.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let _guard = tracing::subscriber::set_default(sub);

    for (name, body) in malformed_add_bodies() {
        let (status, text) = call("/addRule", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}");
        assert!(!text.contains("MARKER"), "{name}: {text}");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["error"], "InvalidRequest", "{name}");
    }
    let (status, text) = call(
        "/syncSource",
        serde_json::to_vec(&json!({"source": "s", "rules": [{"url": [MARKER]}]})).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!text.contains("MARKER"), "{text}");

    // Positive control: the handler did log each refusal.
    let logged = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
    assert!(logged.contains("refused"), "the capture works");
    assert!(!logged.contains("MARKER"), "{logged}");

    // addRule: 100 KiB passes the limit, one byte more is 413.
    let (status, _) = call("/addRule", padded(good_add(), DEFAULT_JSON_LIMIT)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, text) = call("/addRule", padded(good_add(), DEFAULT_JSON_LIMIT + 1)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(text.contains("PayloadTooLarge"), "{text}");
    let (status, _) = call("/addRule", padded(good_add(), DEFAULT_JSON_LIMIT + 4096)).await;
    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "refused by the route limit"
    );

    // syncSource: 5 MiB accepted, one byte more refused.
    let base = json!({"source": "feedA", "rules": [{"url": "a.example", "pattern": "domain",
                      "action": "block", "reason": "spam"}]});
    let (status, _) = call("/syncSource", padded(base.clone(), SYNC_SOURCE_JSON_LIMIT)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        "/syncSource",
        padded(base.clone(), SYNC_SOURCE_JSON_LIMIT + 1),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let (status, _) = call("/syncSource", padded(base, SYNC_SOURCE_JSON_LIMIT + 100)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}
