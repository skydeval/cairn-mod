//! An in-process HTTP stub: axum on an ephemeral loopback port, answering
//! from a script and logging every request. Later stub issues build their
//! upstream fakes (PDS, prism, PLC, media sources) on it.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use tokio::task::JoinHandle;

/// One scripted answer.
#[derive(Debug, Clone)]
pub struct Reply {
    status: StatusCode,
    headers: Vec<(HeaderName, HeaderValue)>,
    body: Bytes,
    delay: Duration,
}

impl Reply {
    /// An answer with a status and an empty body.
    pub fn status(status: u16) -> Self {
        Self {
            status: StatusCode::from_u16(status).expect("a valid status"),
            headers: Vec::new(),
            body: Bytes::new(),
            delay: Duration::ZERO,
        }
    }

    /// A JSON answer.
    pub fn json(status: u16, body: &serde_json::Value) -> Self {
        Self::status(status)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(body).expect("json"))
    }

    /// An XRPC error answer `{error, message}`.
    pub fn xrpc_error(status: u16, error: &str, message: &str) -> Self {
        Self::json(
            status,
            &serde_json::json!({"error": error, "message": message}),
        )
    }

    /// Add a header.
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((
            HeaderName::from_bytes(name.as_bytes()).expect("header name"),
            HeaderValue::from_str(value).expect("header value"),
        ));
        self
    }

    /// Set the body.
    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = body.into();
        self
    }

    /// Wait this long before answering (for timeouts and stalls).
    pub fn delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }
}

/// A request the stub received.
#[derive(Debug, Clone)]
pub struct Recorded {
    /// The method.
    pub method: Method,
    /// The path, without the query.
    pub path: String,
    /// The raw query string, if any.
    pub query: Option<String>,
    /// The headers.
    pub headers: HeaderMap,
    /// The body.
    pub body: Bytes,
}

impl Recorded {
    /// The value of one query parameter.
    pub fn query_param(&self, name: &str) -> Option<String> {
        url::form_urlencoded::parse(self.query.as_deref()?.as_bytes())
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    }
}

#[derive(Debug, Default)]
struct Script {
    /// Per (method, path): answers in order; the last one repeats.
    routes: HashMap<(Method, String), VecDeque<Reply>>,
    log: Vec<Recorded>,
}

/// The stub's answer for a request no script covers.
pub const UNSCRIPTED_STATUS: u16 = 599;

/// A running stub server. Dropping it stops the server.
#[derive(Debug)]
pub struct StubServer {
    addr: SocketAddr,
    script: Arc<Mutex<Script>>,
    task: JoinHandle<()>,
}

impl StubServer {
    /// Start a stub on `127.0.0.1` at an ephemeral port.
    pub async fn start() -> Self {
        let script = Arc::new(Mutex::new(Script::default()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the stub");
        let addr = listener.local_addr().expect("stub address");
        let app = Router::new().fallback(answer).with_state(script.clone());
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self { addr, script, task }
    }

    /// The base URL, `http://127.0.0.1:<port>`.
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The socket address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Script answers for `method path`: each request takes the next one, and
    /// the last one repeats. Replaces any earlier script for that route.
    pub fn script(&self, method: &str, path: &str, replies: impl IntoIterator<Item = Reply>) {
        let replies: VecDeque<Reply> = replies.into_iter().collect();
        assert!(!replies.is_empty(), "script at least one reply");
        let method = Method::from_bytes(method.as_bytes()).expect("method");
        self.lock()
            .routes
            .insert((method, path.to_owned()), replies);
    }

    /// Every request received so far, in arrival order.
    pub fn requests(&self) -> Vec<Recorded> {
        self.lock().log.clone()
    }

    /// The requests received for one path.
    pub fn requests_to(&self, path: &str) -> Vec<Recorded> {
        self.lock()
            .log
            .iter()
            .filter(|r| r.path == path)
            .cloned()
            .collect()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Script> {
        self.script.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for StubServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn answer(State(script): State<Arc<Mutex<Script>>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let body = axum::body::to_bytes(body, 64 * 1024 * 1024)
        .await
        .unwrap_or_default();
    let key = (parts.method.clone(), parts.uri.path().to_owned());
    let reply = {
        let mut s = script.lock().unwrap_or_else(PoisonError::into_inner);
        s.log.push(Recorded {
            method: parts.method,
            path: parts.uri.path().to_owned(),
            query: parts.uri.query().map(str::to_owned),
            headers: parts.headers,
            body,
        });
        s.routes.get_mut(&key).map(|queue| {
            if queue.len() > 1 {
                queue.pop_front().expect("non-empty")
            } else {
                queue.front().expect("non-empty").clone()
            }
        })
    };
    let Some(reply) = reply else {
        return (
            StatusCode::from_u16(UNSCRIPTED_STATUS).expect("status"),
            "no scripted reply",
        )
            .into_response();
    };
    if !reply.delay.is_zero() {
        tokio::time::sleep(reply.delay).await;
    }
    let mut resp = Response::new(Body::from(reply.body));
    *resp.status_mut() = reply.status;
    for (name, value) in reply.headers {
        resp.headers_mut().append(name, value);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn records_a_request_and_returns_the_scripted_answer() {
        let stub = StubServer::start().await;
        stub.script(
            "GET",
            "/xrpc/com.atproto.repo.getRecord",
            [Reply::json(
                200,
                &serde_json::json!({"uri": "at://x", "cid": "bafy"}),
            )],
        );

        let resp = reqwest::Client::new()
            .get(format!(
                "{}/xrpc/com.atproto.repo.getRecord?repo=did:plc:azaaaaaaaaaaaaaaaaaaaaaa&collection=app.bsky.feed.post&rkey=1",
                stub.url()
            ))
            .header("authorization", "Bearer t")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers()["content-type"], "application/json");
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["cid"], "bafy");

        let log = stub.requests();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].method, Method::GET);
        assert_eq!(log[0].path, "/xrpc/com.atproto.repo.getRecord");
        assert_eq!(
            log[0].query_param("repo").as_deref(),
            Some("did:plc:azaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(log[0].query_param("rkey").as_deref(), Some("1"));
        assert_eq!(log[0].headers["authorization"], "Bearer t");
    }

    #[tokio::test]
    async fn answers_in_order_then_repeats_the_last() {
        let stub = StubServer::start().await;
        stub.script(
            "POST",
            "/xrpc/x.y",
            [
                Reply::status(502),
                Reply::xrpc_error(429, "RateLimitExceeded", "slow down")
                    .header("ratelimit-reset", "1700000000"),
                Reply::status(200).body("ok"),
            ],
        );
        let client = reqwest::Client::new();
        let mut seen = Vec::new();
        for i in 0..4 {
            let resp = client
                .post(format!("{}/xrpc/x.y", stub.url()))
                .body(format!("call {i}"))
                .send()
                .await
                .unwrap();
            seen.push((
                resp.status().as_u16(),
                resp.headers()
                    .get("ratelimit-reset")
                    .map(|v| v.to_str().unwrap().to_owned()),
            ));
        }
        assert_eq!(
            seen,
            [
                (502, None),
                (429, Some("1700000000".to_owned())),
                (200, None),
                (200, None)
            ]
        );
        let bodies: Vec<_> = stub
            .requests_to("/xrpc/x.y")
            .into_iter()
            .map(|r| String::from_utf8(r.body.to_vec()).unwrap())
            .collect();
        assert_eq!(bodies, ["call 0", "call 1", "call 2", "call 3"]);
    }

    #[tokio::test]
    async fn an_unscripted_route_is_answered_and_logged() {
        let stub = StubServer::start().await;
        let resp = reqwest::get(format!("{}/nothing", stub.url()))
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), UNSCRIPTED_STATUS);
        assert_eq!(stub.requests_to("/nothing").len(), 1);
    }

    #[tokio::test]
    async fn a_delayed_reply_trips_a_client_timeout() {
        let stub = StubServer::start().await;
        stub.script(
            "GET",
            "/slow",
            [Reply::status(200).delay(Duration::from_secs(5))],
        );
        let err = reqwest::Client::builder()
            .timeout(Duration::from_millis(200))
            .build()
            .unwrap()
            .get(format!("{}/slow", stub.url()))
            .send()
            .await
            .expect_err("times out");
        assert!(err.is_timeout(), "{err}");
        assert_eq!(stub.requests_to("/slow").len(), 1, "the request arrived");
    }
}
