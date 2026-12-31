//! Fetch, video streaming and ranges against a scriptable blob source: a
//! full span, a short answer, relaxed answers, ranges, a body over the cap,
//! and a view of a blob whose head is not the declared type.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use proto_blue::lex_data::Cid;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::time::Instant;
use url::Url;

use super::fetch::{Bounds, FAILURE_HEADER, Fetcher, Span, TAIL};
use super::kind::tests::{mp4, png};
use super::{MediaRequest, PathKind, Serve};
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::ManualClock;
use crate::config::MediaConfig;
use crate::model::cid::BlobCid;
use crate::model::record::Declared;
use crate::testing::log_capture::Capture;

pub(crate) const DID: &str = "did:plc:mediaauthorzaaaaaaaaaaaa";

/// How the blob source behaves.
#[derive(Debug, Clone)]
pub(crate) struct Behaviour {
    pub(crate) body: Vec<u8>,
    pub(crate) chunk: usize,
    pub(crate) delay: Duration,
    /// Send `Content-Length` on a `200` (this value, or the body's length).
    pub(crate) length: Option<Option<u64>>,
    pub(crate) honour_range: bool,
    /// Answer every request with this status and no body.
    pub(crate) status: Option<u16>,
    /// Cap every non-head `206` span at this many bytes.
    pub(crate) max_span: Option<u64>,
    /// Cap the head request's (`bytes=0-4095`) span.
    pub(crate) head_span: Option<u64>,
    /// Start every non-head `206` this many bytes late.
    pub(crate) shift: u64,
    /// After the first request, serve this body instead.
    pub(crate) then: Option<Vec<u8>>,
}

impl Behaviour {
    pub(crate) fn serving(body: Vec<u8>) -> Self {
        Self {
            body,
            chunk: 64 * 1024,
            delay: Duration::ZERO,
            length: Some(None),
            honour_range: true,
            status: None,
            max_span: None,
            head_span: None,
            shift: 0,
            then: None,
        }
    }
}

/// What the source saw: each request's `Range`, and when each response's
/// body ended.
#[derive(Default)]
pub(crate) struct Seen {
    pub(crate) ranges: Vec<Option<String>>,
    pub(crate) ended: Vec<Instant>,
    pub(crate) open: usize,
    pub(crate) max_open: usize,
}

#[derive(Clone)]
pub(crate) struct Stub {
    pub(crate) b: Arc<Mutex<Behaviour>>,
    pub(crate) seen: Arc<Mutex<Seen>>,
    pub(crate) addr: std::net::SocketAddr,
}

impl Stub {
    pub(crate) fn ranges(&self) -> Vec<Option<String>> {
        self.seen.lock().unwrap().ranges.clone()
    }
    pub(crate) fn set(&self, f: impl FnOnce(&mut Behaviour)) {
        f(&mut self.b.lock().unwrap());
    }
}

struct OpenGuard(Arc<Mutex<Seen>>);
impl Drop for OpenGuard {
    fn drop(&mut self) {
        let mut s = self.0.lock().unwrap();
        s.open -= 1;
        s.ended.push(Instant::now());
    }
}

fn paced(bytes: Vec<u8>, chunk: usize, delay: Duration, guard: OpenGuard) -> Body {
    let pieces: Vec<Bytes> = bytes
        .chunks(chunk.max(1))
        .map(Bytes::copy_from_slice)
        .collect();
    let stream =
        futures_util::stream::unfold((pieces.into_iter(), guard), move |(mut it, g)| async move {
            let next = it.next()?;
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            Some((Ok::<_, std::io::Error>(next), (it, g)))
        });
    Body::from_stream(stream)
}

async fn answer(State(st): State<Stub>, headers: HeaderMap) -> Response {
    let range = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let guard = {
        let mut s = st.seen.lock().unwrap();
        s.ranges.push(range.clone());
        s.open += 1;
        s.max_open = s.max_open.max(s.open);
        OpenGuard(st.seen.clone())
    };
    let b = {
        let mut cur = st.b.lock().unwrap();
        let b = cur.clone();
        if let Some(next) = cur.then.take() {
            cur.body = next;
        }
        b
    };
    if let Some(code) = b.status {
        return StatusCode::from_u16(code).unwrap().into_response();
    }
    let total = b.body.len() as u64;
    let span = range
        .as_deref()
        .and_then(Span::parse)
        .filter(|_| b.honour_range);
    let Some(span) = span else {
        let mut r = Response::new(paced(b.body.clone(), b.chunk, b.delay, guard));
        if let Some(l) = b.length {
            r.headers_mut()
                .insert(header::CONTENT_LENGTH, l.unwrap_or(total).into());
        }
        return r;
    };
    let (mut first, mut last) = span.bounds(total);
    if first >= total {
        let mut r = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
        r.headers_mut().insert(
            header::CONTENT_RANGE,
            format!("bytes */{total}").parse().unwrap(),
        );
        return r;
    }
    let head = range.as_deref() == Some("bytes=0-4095");
    if !head {
        first += b.shift;
    }
    if let Some(m) = if head { b.head_span } else { b.max_span } {
        last = last.min(first + m - 1);
    }
    let slice = b.body[first as usize..=last as usize].to_vec();
    let mut r = Response::new(paced(slice, b.chunk, b.delay, guard));
    *r.status_mut() = StatusCode::PARTIAL_CONTENT;
    r.headers_mut().insert(
        header::CONTENT_RANGE,
        format!("bytes {first}-{last}/{total}").parse().unwrap(),
    );
    r.headers_mut()
        .insert(header::CONTENT_LENGTH, (last - first + 1).into());
    r
}

pub(crate) async fn stub(b: Behaviour) -> Stub {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = Stub {
        b: Arc::new(Mutex::new(b)),
        seen: Arc::default(),
        addr,
    };
    let app = Router::new()
        .fallback(axum::routing::get(answer))
        .with_state(st.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    st
}

pub(crate) fn cid_of(bytes: &[u8]) -> BlobCid {
    BlobCid::from_cid(&Cid::for_raw(bytes)).unwrap()
}

pub(crate) fn config(sources: &[&Stub]) -> MediaConfig {
    MediaConfig {
        max_image_bytes: 10 * 1024 * 1024,
        max_video_bytes: 300_000_000,
        max_concurrent_streams: 32,
        max_concurrent_image_checks: 8,
        sources: sources
            .iter()
            .map(|s| format!("http://{}/{{did}}/{{cid}}", s.addr))
            .collect(),
    }
}

pub(crate) fn http() -> HttpClient {
    HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    })
}

pub(crate) fn resolver() -> Arc<DidResolver> {
    Arc::new(DidResolver::with(
        http(),
        Url::parse("http://127.0.0.1:9").unwrap(),
        Arc::new(ManualClock::at(Utc::now())),
    ))
}

/// A server answering `GET /?cid=…&mime=…` with `serve`, as the gate would
/// hand the request on.
pub(crate) async fn front(serve: Arc<dyn Serve>) -> std::net::SocketAddr {
    #[derive(serde::Deserialize)]
    struct Q {
        cid: String,
        mime: Option<String>,
        decoded: Option<String>,
        session: Option<String>,
        /// A token path request whose row hour ends in this many ms.
        hard_ms: Option<u64>,
    }
    let app = Router::new().fallback(axum::routing::get(
        move |Query(q): Query<Q>, headers: HeaderMap| {
            let serve = serve.clone();
            async move {
                let mut declared = Declared::default();
                if let Some(m) = q.mime {
                    declared.mime_types.insert(m);
                }
                serve
                    .serve(MediaRequest {
                        did: DID.to_owned(),
                        cid: BlobCid::parse(&q.cid).unwrap(),
                        declared,
                        path: if q.hard_ms.is_some() {
                            PathKind::Kryphocron
                        } else {
                            PathKind::Public
                        },
                        stored_value: q.decoded.is_none(),
                        range: headers
                            .get(header::RANGE)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned),
                        session: q.session.unwrap_or_default().into_bytes(),
                        hard_end: q
                            .hard_ms
                            .map(|ms| Instant::now() + Duration::from_millis(ms)),
                        arrived: Instant::now(),
                    })
                    .await
            }
        },
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

pub(crate) struct Got {
    pub(crate) status: u16,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Vec<u8>,
    /// The body ended in a transfer error.
    pub(crate) broken: bool,
    pub(crate) first_byte: Option<Instant>,
    pub(crate) last_byte: Option<Instant>,
}

pub(crate) async fn fetch(
    addr: std::net::SocketAddr,
    cid: &BlobCid,
    mime: Option<&str>,
    range: Option<&str>,
) -> Got {
    fetch_as(addr, cid, mime, range, "session").await
}

/// [`fetch`] for the UI session `session`.
pub(crate) async fn fetch_as(
    addr: std::net::SocketAddr,
    cid: &BlobCid,
    mime: Option<&str>,
    range: Option<&str>,
    session: &str,
) -> Got {
    let mut url = Url::parse(&format!("http://{addr}/")).unwrap();
    url.query_pairs_mut()
        .append_pair("cid", &cid.canonical())
        .append_pair("session", session);
    if let Some(m) = mime {
        url.query_pairs_mut().append_pair("mime", m);
    }
    let mut r = reqwest::Client::new().get(url);
    if let Some(range) = range {
        r = r.header("range", range);
    }
    let mut resp = r.send().await.unwrap();
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let mut body = Vec::new();
    let mut broken = false;
    let mut first_byte = None;
    let mut last_byte = None;
    loop {
        match resp.chunk().await {
            Ok(Some(c)) => {
                first_byte.get_or_insert_with(Instant::now);
                last_byte = Some(Instant::now());
                body.extend_from_slice(&c);
            }
            Ok(None) => break,
            Err(_) => {
                broken = true;
                break;
            }
        }
    }
    Got {
        status,
        headers,
        body,
        broken,
        first_byte,
        last_byte,
    }
}

/// A fetcher over `sources`, no PDS (no DID document anywhere).
pub(crate) async fn setup(pool: &PgPool, cfg: MediaConfig) -> std::net::SocketAddr {
    front(Arc::new(fetcher(pool, cfg, &[], Bounds::default()))).await
}

/// A fetcher over `cfg`'s sources, `exempt` hosts and `bounds`.
pub(crate) fn fetcher(
    pool: &PgPool,
    cfg: MediaConfig,
    exempt: &[&Stub],
    bounds: Bounds,
) -> Fetcher {
    Fetcher::with_bounds(
        pool.clone(),
        &http(),
        resolver(),
        cfg,
        exempt.iter().map(|s| s.addr.to_string()).collect(),
        bounds,
    )
}

pub(crate) fn video(len: usize) -> Vec<u8> {
    let mut v = mp4(len);
    for (i, b) in v.iter_mut().enumerate().skip(64) {
        *b = (i % 251) as u8;
    }
    v
}

/// Bodies are compared without printing them.
#[track_caller]
pub(crate) fn assert_same(got: &[u8], want: &[u8]) {
    assert!(
        got == want,
        "a body of {} bytes, wanted {} (first difference at {:?})",
        got.len(),
        want.len(),
        got.iter().zip(want).position(|(a, b)| a != b)
    );
}

/// How long [`until`] waits before it fails. Only a failing test waits this
/// long: a passing one returns as soon as its condition holds. The work
/// waited on (facts written off the request's path, slots released by a
/// spawned task, a drain reading a paced body) has no deadline of its own
/// in these tests, and a loaded test host can delay it by seconds.
pub(crate) const PATIENCE: Duration = Duration::from_secs(20);

/// Poll `probe` until it returns `Ok`, and return that value; panic with
/// `what` and the last `Err` after [`PATIENCE`]. For effects that land
/// asynchronously, in place of a fixed sleep that is too short under load.
#[track_caller]
pub(crate) fn until<T, E: std::fmt::Debug>(
    what: &str,
    mut probe: impl AsyncFnMut() -> Result<T, E>,
) -> impl Future<Output = T> {
    let at = std::panic::Location::caller();
    async move {
        let deadline = Instant::now() + PATIENCE;
        loop {
            match probe().await {
                Ok(v) => return v,
                Err(e) if Instant::now() >= deadline => {
                    panic!("{at}: not {what} after {PATIENCE:?}; last seen {e:?}")
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    }
}

/// `limits`' counts once `ok` holds for them (slots and copies are
/// released by spawned tasks, a little after a response ends).
#[track_caller]
pub(crate) fn counts_when<'a>(
    limits: &'a super::limits::Limits,
    what: &'a str,
    ok: impl Fn(&super::limits::Counts) -> bool + 'a,
) -> impl Future<Output = super::limits::Counts> + 'a {
    until(what, async move || {
        let n = limits.counts();
        if ok(&n) { Ok(n) } else { Err(n) }
    })
}

fn sha(b: &[u8]) -> Vec<u8> {
    Sha256::digest(b).to_vec()
}

#[crate::testing::cairn_test]
async fn a_correct_video_streams_and_completes_with_its_tail_last(pool: PgPool) {
    let v = video(2 * 1024 * 1024);
    let s = stub(Behaviour {
        chunk: 64 * 1024,
        delay: Duration::from_millis(30),
        ..Behaviour::serving(v.clone())
    })
    .await;
    let addr = setup(&pool, config(&[&s])).await;
    let g = fetch(addr, &cid_of(&v), None, None).await;
    assert_eq!(g.status, 200);
    assert!(!g.broken);
    assert_eq!(sha(&g.body), sha(&v), "its bytes hash to the CID");
    assert_eq!(g.headers["content-type"], "video/mp4");
    assert_eq!(g.headers["content-length"], v.len().to_string().as_str());
    assert_eq!(g.headers["accept-ranges"], "bytes");
    // It streamed: the client had bytes before the source's body ended.
    let ended = s.seen.lock().unwrap().ended[0];
    assert!(g.first_byte.unwrap() < ended, "not streamed");
    // ...and the final bytes (the withheld tail) only after it ended.
    assert!(g.last_byte.unwrap() >= ended, "the tail was not withheld");
    assert_eq!(s.ranges(), [None]);
}

#[crate::testing::cairn_test]
async fn a_mismatched_video_is_aborted_and_its_tail_never_sent(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    let v = video(1024 * 1024);
    let mut wrong = v.clone();
    *wrong.last_mut().unwrap() ^= 0xFF;
    for length in [Some(None), None] {
        let s = stub(Behaviour {
            length,
            ..Behaviour::serving(wrong.clone())
        })
        .await;
        let addr = setup(&pool, config(&[&s])).await;
        let g = fetch(addr, &cid_of(&v), None, None).await;
        assert_eq!(g.status, 200, "the status line went before the end");
        assert!(g.broken, "a transfer error, never a clean end");
        assert!(g.body.len() <= wrong.len() - TAIL, "{}", g.body.len());
    }
    let log = cap.text();
    assert!(log.contains("blob_cid_mismatch"), "{log}");
    assert!(
        log.contains(&cid_of(&v).canonical()),
        "a stored-value CID is named"
    );
}

#[crate::testing::cairn_test]
async fn a_decode_only_mismatch_logs_no_cid(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    let v = video(200_000);
    let s = stub(Behaviour::serving(vec![0u8; 10])).await;
    let s2 = stub(Behaviour::serving({
        let mut w = v.clone();
        w[100] ^= 1;
        w
    }))
    .await;
    let addr = setup(&pool, config(&[&s, &s2])).await;
    let mut url = Url::parse(&format!("http://{addr}/")).unwrap();
    url.query_pairs_mut()
        .append_pair("cid", &cid_of(&v).canonical())
        .append_pair("decoded", "1");
    let r = reqwest::get(url).await.unwrap();
    let _ = r.bytes().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let log = cap.text();
    assert!(log.contains("blob_cid_mismatch"), "{log}");
    assert!(!log.contains(&cid_of(&v).canonical()), "{log}");
    assert!(
        !log.contains(&s.addr.to_string()),
        "no fetch URL in a log: {log}"
    );
}

#[crate::testing::cairn_test]
async fn a_wrong_head_fails_the_source_and_the_next_one_serves(pool: PgPool) {
    let p = png(5000);
    let html = b"<!DOCTYPE html><html><body>error</body></html>".to_vec();
    let bad = stub(Behaviour::serving(html.clone())).await;
    let good = stub(Behaviour::serving(p.clone())).await;
    let addr = setup(&pool, config(&[&bad, &good])).await;
    let g = fetch(addr, &cid_of(&p), Some("image/png"), None).await;
    assert_eq!(g.status, 200);
    assert_same(&g.body, &p);
    assert_eq!(g.headers["content-type"], "image/png");
    // An HTML blob is served by no request, ranged or not.
    let only = stub(Behaviour::serving(html.clone())).await;
    let addr = setup(&pool, config(&[&only])).await;
    for range in [None, Some("bytes=0-1"), Some("bytes=0-")] {
        let g = fetch(addr, &cid_of(&html), None, range).await;
        assert_eq!(g.status, 415, "{range:?}");
        assert!(g.body.is_empty());
        assert_eq!(g.headers[FAILURE_HEADER], "type");
    }
    // A PNG declared text/html is served as image/png.
    let addr = setup(&pool, config(&[&good])).await;
    let g = fetch(addr, &cid_of(&p), Some("text/html"), None).await;
    assert_eq!(g.headers["content-type"], "image/png");
}

#[crate::testing::cairn_test]
async fn a_redirect_or_an_error_status_fails_the_source(pool: PgPool) {
    let v = video(10_000);
    for (code, kind) in [
        (302, "unavailable"),
        (503, "unavailable"),
        (404, "gone"),
        (400, "gone"),
    ] {
        let s = stub(Behaviour {
            status: Some(code),
            ..Behaviour::serving(v.clone())
        })
        .await;
        let addr = setup(&pool, config(&[&s])).await;
        let g = fetch(addr, &cid_of(&v), None, None).await;
        assert!(g.status >= 400 && g.body.is_empty(), "{code}");
        assert_eq!(g.headers[FAILURE_HEADER], kind, "{code}");
    }
}

/// A source may keep its blobs elsewhere: its redirect is followed, whole
/// and by range. A 400 there is about the redirect, not the blob, so it is
/// not "gone"; 404 and 410 still are.
#[crate::testing::cairn_test]
async fn a_redirected_source_serves_and_its_400_is_not_gone(pool: PgPool) {
    let v = video(300_000);
    let store = stub(Behaviour::serving(v.clone())).await;
    let to = format!("http://{}/b", store.addr);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source = Stub {
        addr: listener.local_addr().unwrap(),
        ..store.clone()
    };
    tokio::spawn(async move {
        let app = Router::new().fallback(move || {
            let to = to.clone();
            async move { (StatusCode::FOUND, [(header::LOCATION, to)]).into_response() }
        });
        let _ = axum::serve(listener, app).await;
    });
    let addr = setup(&pool, config(&[&source])).await;
    let g = fetch(addr, &cid_of(&v), None, None).await;
    assert_eq!(g.status, 200);
    assert_same(&g.body, &v);
    let g = fetch(addr, &cid_of(&v), None, Some("bytes=5000-9999")).await;
    assert_eq!(g.status, 206);
    assert_same(&g.body, &v[5000..10_000]);
    for (code, kind) in [(400, "unavailable"), (404, "gone"), (410, "gone")] {
        store.set(|b| b.status = Some(code));
        let addr = setup(&pool, config(&[&source])).await;
        let g = fetch(addr, &cid_of(&v), None, None).await;
        assert!(g.status >= 400 && g.body.is_empty(), "{code}");
        assert_eq!(g.headers[FAILURE_HEADER], kind, "{code}");
    }
}

#[crate::testing::cairn_test]
async fn an_image_is_checked_whole_before_anything_is_sent(pool: PgPool) {
    let p = png(300_000);
    let mut wrong = p.clone();
    wrong[200_000] ^= 1;
    let s = stub(Behaviour {
        chunk: 64 * 1024,
        delay: Duration::from_millis(50),
        ..Behaviour::serving(p.clone())
    })
    .await;
    let addr = setup(&pool, config(&[&s])).await;
    let g = fetch(addr, &cid_of(&p), Some("image/png"), None).await;
    assert_eq!(g.status, 200);
    assert_eq!(g.headers["content-length"], p.len().to_string().as_str());
    assert_same(&g.body, &p);
    let ended = s.seen.lock().unwrap().ended[0];
    assert!(
        g.first_byte.unwrap() >= ended,
        "a byte was sent before the check"
    );
    // Wrong bytes, one source: refused, no body byte.
    s.set(|b| b.body = wrong.clone());
    let g = fetch(addr, &cid_of(&p), Some("image/png"), None).await;
    assert_eq!(g.status, 502);
    assert!(g.body.is_empty());
    assert_eq!(g.headers[FAILURE_HEADER], "cid_mismatch");
}

#[crate::testing::cairn_test]
async fn a_known_image_takes_the_image_path_whatever_its_head(pool: PgPool) {
    // Declared image/png, serving an MP4 head and bytes that do not hash:
    // one whole GET (no Range), no byte to the client.
    let fake = video(500_000);
    let p = png(4000);
    let s = stub(Behaviour::serving(fake.clone())).await;
    let addr = setup(&pool, config(&[&s])).await;
    let g = fetch(addr, &cid_of(&p), Some("image/png"), Some("bytes=0-")).await;
    assert!(g.status >= 400 && g.body.is_empty());
    assert_eq!(
        s.ranges(),
        [None],
        "a range request for a known image makes no head request"
    );
    // That failure's row (written off the request's path) declares the CID
    // an image; clear it so the next request knows only its own refs.
    tokio::time::sleep(Duration::from_millis(200)).await;
    sqlx::query("DELETE FROM subject_blob")
        .execute(&pool)
        .await
        .unwrap();
    // Declared video/mp4 whose bytes are a PNG: the head shows an image, so
    // the head request is closed and one whole GET follows.
    let s = stub(Behaviour::serving(p.clone())).await;
    let addr = setup(&pool, config(&[&s])).await;
    let g = fetch(addr, &cid_of(&p), Some("video/mp4"), Some("bytes=0-1")).await;
    assert_eq!(g.status, 200);
    assert_same(&g.body, &p);
    assert_eq!(s.ranges(), [Some("bytes=0-4095".to_owned()), None]);
    // A head showing an image, mismatched: nothing sent.
    let mut w = p.clone();
    w[10] ^= 1;
    s.set(|b| b.body = w);
    let g = fetch(addr, &cid_of(&p), Some("video/mp4"), None).await;
    assert!(g.status >= 400 && g.body.is_empty());
}

#[crate::testing::cairn_test]
async fn ranges_are_typed_from_the_head_and_relayed(pool: PgPool) {
    let v = video(100_000);
    let total = v.len();
    let c = cid_of(&v);
    let s = stub(Behaviour::serving(v.clone())).await;
    let addr = setup(&pool, config(&[&s])).await;

    // Safari's probe.
    let g = fetch(addr, &c, None, Some("bytes=0-1")).await;
    assert_eq!(g.status, 206);
    assert_same(&g.body, &v[..2]);
    assert_eq!(g.headers["content-type"], "video/mp4");
    assert_eq!(
        g.headers["content-range"],
        format!("bytes 0-1/{total}").as_str()
    );
    assert_eq!(g.headers["cache-control"], "no-store");
    assert_eq!(
        s.ranges(),
        [Some("bytes=0-4095".into()), Some("bytes=0-1".into())]
    );

    for (range, first) in [("bytes=100-", 100), ("bytes=-500", total - 500)] {
        let g = fetch(addr, &c, None, Some(range)).await;
        assert_eq!(g.status, 206, "{range}");
        assert_same(&g.body, &v[first..]);
        assert!(!g.broken);
    }
    // A source 416 is relayed.
    let g = fetch(addr, &c, None, Some("bytes=999999-")).await;
    assert_eq!(g.status, 416);
    assert_eq!(
        g.headers["content-range"],
        format!("bytes */{total}").as_str()
    );
    // Multi-range, malformed, non-bytes: the whole, checked body.
    for range in ["bytes=0-1,5-9", "bytes=abc", "items=0-1", "bytes=9-3"] {
        let before = s.ranges().len();
        let g = fetch(addr, &c, None, Some(range)).await;
        assert_eq!(g.status, 200, "{range}");
        assert_same(&g.body, &v);
        assert_eq!(s.ranges()[before..], [None], "{range}");
    }
    // Safari's whole-covering second request is a checked full span.
    let g = fetch(addr, &c, None, Some(&format!("bytes=0-{}", total - 1))).await;
    assert_eq!(g.status, 206);
    assert_same(&g.body, &v);
}

#[crate::testing::cairn_test]
async fn a_full_span_is_checked_and_a_short_one_fails_the_source(pool: PgPool) {
    let v = video(400_000);
    let c = cid_of(&v);
    let mut wrong = v.clone();
    wrong[300_000] ^= 1;
    let bad = stub(Behaviour::serving(wrong)).await;
    let addr = setup(&pool, config(&[&bad])).await;
    let g = fetch(addr, &c, None, Some("bytes=0-")).await;
    assert_eq!(g.status, 206);
    assert!(g.broken);
    assert!(g.body.len() <= v.len() - TAIL);
    assert_eq!(
        bad.ranges(),
        [Some("bytes=0-".into())],
        "the open range is its own head"
    );

    // A short answer to bytes=0- fails the source; the next serves, checked.
    let short = stub(Behaviour {
        max_span: Some(100_000),
        ..Behaviour::serving(v.clone())
    })
    .await;
    let good = stub(Behaviour::serving(v.clone())).await;
    let addr = setup(&pool, config(&[&short, &good])).await;
    let g = fetch(addr, &c, None, Some("bytes=0-")).await;
    assert_eq!(g.status, 206);
    assert_same(&g.body, &v);
    assert!(!g.broken);
    // With no other source: refused, no body byte. The same for Safari's
    // whole-covering request answered short.
    let addr = setup(&pool, config(&[&short])).await;
    for range in ["bytes=0-".to_owned(), format!("bytes=0-{}", v.len() - 1)] {
        let g = fetch(addr, &c, None, Some(&range)).await;
        assert!(g.status >= 400 && g.body.is_empty(), "{range}");
    }
    // A head answer of 206 bytes 0-3/<n> fails the source.
    let tiny = stub(Behaviour {
        head_span: Some(4),
        ..Behaviour::serving(v.clone())
    })
    .await;
    let addr = setup(&pool, config(&[&tiny])).await;
    let g = fetch(addr, &c, None, Some("bytes=100-200")).await;
    assert!(g.status >= 400 && g.body.is_empty());
}

#[crate::testing::cairn_test]
async fn relaxed_answers(pool: PgPool) {
    let v = video(100_000);
    let c = cid_of(&v);
    // A partial range answered shorter: relayed with that span.
    let s = stub(Behaviour {
        max_span: Some(500),
        ..Behaviour::serving(v.clone())
    })
    .await;
    let addr = setup(&pool, config(&[&s])).await;
    let g = fetch(addr, &c, None, Some("bytes=1000-2000")).await;
    assert_eq!(g.status, 206);
    assert_eq!(
        g.headers["content-range"],
        format!("bytes 1000-1499/{}", v.len()).as_str()
    );
    assert_same(&g.body, &v[1000..1500]);
    assert!(!g.broken);
    // One starting elsewhere fails the source.
    s.set(|b| {
        b.max_span = None;
        b.shift = 200;
    });
    let g = fetch(addr, &c, None, Some("bytes=1000-2000")).await;
    assert!(g.status >= 400 && g.body.is_empty());
    // A source ignoring Range: a checked 200.
    let ignore = stub(Behaviour {
        honour_range: false,
        ..Behaviour::serving(v.clone())
    })
    .await;
    let addr = setup(&pool, config(&[&ignore])).await;
    let g = fetch(addr, &c, None, Some("bytes=0-1")).await;
    assert_eq!(g.status, 200);
    assert_same(&g.body, &v);
    // bytes=0- after a 206 head answered with a 200: a checked whole body.
    let mut wrong = v.clone();
    wrong[50_000] ^= 1;
    ignore.set(|b| b.body = wrong);
    let g = fetch(addr, &c, None, Some("bytes=0-")).await;
    assert_eq!(g.status, 200);
    assert!(g.broken);
}

#[crate::testing::cairn_test]
async fn the_video_cap_holds_with_and_without_a_length(pool: PgPool) {
    let v = video(3 * 1024 * 1024);
    let c = cid_of(&v);
    let mut cfg = config(&[]);
    cfg.max_video_bytes = 1024 * 1024;
    let with = stub(Behaviour::serving(v.clone())).await;
    let mut cfg1 = cfg.clone();
    cfg1.sources = config(&[&with]).sources;
    let addr = setup(&pool, cfg1).await;
    let g = fetch(addr, &c, None, None).await;
    assert_eq!(g.status, 413);
    assert!(g.body.is_empty());
    // A range whose head shows a total over the cap: refused.
    let g = fetch(addr, &c, None, Some("bytes=0-1")).await;
    assert_eq!(g.status, 413);
    let without = stub(Behaviour {
        length: None,
        ..Behaviour::serving(v.clone())
    })
    .await;
    let mut cfg2 = cfg;
    cfg2.sources = config(&[&without]).sources;
    let addr = setup(&pool, cfg2).await;
    let g = fetch(addr, &c, None, None).await;
    assert_eq!(g.status, 200);
    assert!(g.broken);
    assert!(g.body.len() <= 1024 * 1024, "{}", g.body.len());
}

#[test]
fn ranges_parse_strictly() {
    assert_eq!(Span::parse("bytes=0-1"), Some(Span::From(0, Some(1))));
    assert_eq!(Span::parse("bytes=100-"), Some(Span::From(100, None)));
    assert_eq!(Span::parse("bytes=-500"), Some(Span::Suffix(500)));
    for bad in [
        "bytes=0-1,2-3",
        "bytes=5-1",
        "bytes=-0",
        "bytes=-",
        "bytes=a-",
        "pages=0-1",
        "",
    ] {
        assert_eq!(Span::parse(bad), None, "{bad}");
    }
    assert!(Span::From(0, None).covers(10));
    assert!(Span::From(0, Some(9)).covers(10));
    assert!(!Span::From(0, Some(8)).covers(10));
    assert!(Span::Suffix(10).covers(10));
    assert!(!Span::From(1, None).covers(10));
    assert_eq!(Span::Suffix(3).bounds(10), (7, 9));
}
