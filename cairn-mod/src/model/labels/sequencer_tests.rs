use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use proto_blue::lex_data::LexValue;
use sqlx::PgPool;
use tokio::sync::{Mutex, Semaphore};
use tokio_tungstenite::tungstenite::Message as WsMessage;

use super::sequencer::{
    self, CONNECTIONS_KEY, ClientEvent, Conn, Ended, HOLD_KEY, Sequencer, StreamOf, close,
};
use super::{LabelerKind, Labelers, emit_for_event};
use crate::auth::key::SigningKey;
use crate::auth::service::ServiceAuth;
use crate::auth::service::tests::{Issuer, doc};
use crate::db::OrderedTx;
use crate::model::events::{Event, EventType, write_event};
use crate::model::subject::Subject;
use crate::xrpc::label::{LabelQuery, LabelStream, routes};

const SRC: &str = "did:web:mod.example";
const PRIV: &str = "did:web:labels-kryphocron.mod.example";
const PRISM: &str = "did:plc:prismstubzaaaaaaaaaaaaaa";

const PUBLIC_OF: StreamOf<'static> = StreamOf {
    src: SRC,
    kind: LabelerKind::Public,
};

fn labelers() -> Labelers {
    Labelers::new(
        SRC,
        Arc::new(SigningKey::from_bytes([7; 32])),
        PRIV,
        Arc::new(SigningKey::from_bytes([9; 32])),
    )
}

async fn start(pool: &PgPool) -> Sequencer {
    Sequencer::start(pool.clone(), &[SRC, PRIV]).await.unwrap()
}

/// Take `subject` down (one `!takedown` label); the transaction is held
/// open `hold` after its label insert before it commits. Returns the
/// label's `seq`.
async fn takedown_of(pool: &PgPool, subject: Subject, hold: Duration) -> i64 {
    let mut ev = Event::new(
        EventType::Takedown,
        subject,
        "did:plc:moderatorzaaaaaaaaaaaaaa",
    );
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    if let Some(uri) = ev.subject.uri() {
        ev.subject_cid = Some("bafyv1".into());
        tx.lock_uri(&uri).await.unwrap();
    }
    let w = write_event(&mut tx, &ev).await.unwrap();
    let labels = emit_for_event(&mut tx, &labelers(), &ev, &w).await.unwrap();
    tokio::time::sleep(hold).await;
    tx.commit().await.unwrap();
    labels[0].seq
}

/// Take an account down: a public label.
async fn takedown(pool: &PgPool, n: usize, hold: Duration) -> i64 {
    takedown_of(
        pool,
        Subject::account(&crate::testing::plc(&format!("acct{n}"))).unwrap(),
        hold,
    )
    .await
}

/// Take a kryphocron post down: a kryphocron label.
async fn kryphocron_takedown(pool: &PgPool, n: usize) -> i64 {
    takedown_of(
        pool,
        Subject::record(&format!(
            "at://did:plc:authorzaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/p{n}"
        ))
        .unwrap(),
        Duration::ZERO,
    )
    .await
}

/// Serve one labeler's label routes; returns the base URL (`host:port`).
async fn serve_labeler(
    pool: &PgPool,
    sequencer: Sequencer,
    src: &str,
    kind: LabelerKind,
    auth: Option<Arc<ServiceAuth>>,
) -> String {
    let app = routes(
        LabelStream {
            pool: pool.clone(),
            sequencer,
            src: src.into(),
            kind,
            auth: auth.clone(),
        },
        LabelQuery {
            pool: pool.clone(),
            src: src.into(),
            auth,
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr.to_string()
}

async fn serve(pool: &PgPool, sequencer: Sequencer) -> String {
    let addr = serve_labeler(pool, sequencer, SRC, LabelerKind::Public, None).await;
    format!("ws://{addr}/xrpc/com.atproto.label.subscribeLabels")
}

/// A frame split into its header and body.
fn parse(frame: &[u8]) -> (LexValue, LexValue) {
    for op_header in [
        {
            let mut m = std::collections::BTreeMap::new();
            m.insert("op".to_owned(), LexValue::Integer(1));
            m.insert("t".to_owned(), LexValue::String("#labels".into()));
            LexValue::Map(m)
        },
        {
            let mut m = std::collections::BTreeMap::new();
            m.insert("op".to_owned(), LexValue::Integer(-1));
            LexValue::Map(m)
        },
    ] {
        let h = proto_blue::lex_cbor::encode(&op_header).unwrap();
        if let Some(body) = frame.strip_prefix(h.as_slice()) {
            return (op_header, crate::model::record::decode_block(body).unwrap());
        }
    }
    panic!("unknown frame header");
}

fn field<'a>(v: &'a LexValue, k: &str) -> &'a LexValue {
    match v {
        LexValue::Map(m) => m.get(k).unwrap_or_else(|| panic!("no {k}")),
        _ => panic!("not a map"),
    }
}

fn seq_of(frame: &[u8]) -> i64 {
    let (_, body) = parse(frame);
    match field(&body, "seq") {
        LexValue::Integer(i) => *i,
        _ => panic!("seq"),
    }
}

fn error_of(frame: &[u8]) -> String {
    let (h, body) = parse(frame);
    assert_eq!(field(&h, "op"), &LexValue::Integer(-1));
    match field(&body, "error") {
        LexValue::String(s) => s.clone(),
        _ => panic!("error"),
    }
}

/// Ordering: concurrent takedowns, one held open after its label
/// insert while the others wait to commit; a consumer receives every label
/// with strictly increasing ids and none missing.
#[crate::testing::cairn_test]
async fn concurrent_emitters_arrive_in_order_with_no_gap(pool: PgPool) {
    let seq = start(&pool).await;
    let url = serve(&pool, seq).await;
    takedown(&pool, 0, Duration::ZERO).await; // something to replay
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("{url}?cursor=0"))
        .await
        .unwrap();

    let mut tasks = Vec::new();
    for n in 1..=12 {
        let p = pool.clone();
        let hold = if n == 1 {
            Duration::from_millis(400)
        } else {
            Duration::ZERO
        };
        tasks.push(tokio::spawn(async move { takedown(&p, n, hold).await }));
        if n == 1 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    for t in tasks {
        t.await.unwrap();
    }
    let all: Vec<i64> = sqlx::query_scalar("SELECT seq FROM label WHERE src = $1 ORDER BY seq")
        .bind(SRC)
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(all, (1..=13).collect::<Vec<i64>>(), "gap-free from 1");
    assert_eq!(all.len(), 13);

    let mut got = Vec::new();
    while got.len() < all.len() {
        let msg = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("a frame within 10 s")
            .unwrap()
            .unwrap();
        if let WsMessage::Binary(b) = msg {
            got.push(seq_of(&b));
        }
    }
    assert!(got.windows(2).all(|w| w[0] < w[1]), "{got:?}");
    assert_eq!(got, all, "every committed label, in id order");
}

#[crate::testing::cairn_test]
async fn replay_then_live_and_no_cursor_is_live_only(pool: PgPool) {
    let seq = start(&pool).await;
    let url = serve(&pool, seq).await;
    let a = takedown(&pool, 1, Duration::ZERO).await;
    let b = takedown(&pool, 2, Duration::ZERO).await;

    let (mut from_a, _) = tokio_tungstenite::connect_async(format!("{url}?cursor={a}"))
        .await
        .unwrap();
    let (mut live, _) = tokio_tungstenite::connect_async(url.clone()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let c = takedown(&pool, 3, Duration::ZERO).await;

    let mut recv = Vec::new();
    while recv.len() < 2 {
        if let WsMessage::Binary(f) = tokio::time::timeout(Duration::from_secs(10), from_a.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            recv.push(seq_of(&f));
        }
    }
    assert_eq!(recv, [b, c], "replay above the cursor, then live");
    let first_live = loop {
        if let WsMessage::Binary(f) = tokio::time::timeout(Duration::from_secs(10), live.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            break seq_of(&f);
        }
    };
    assert_eq!(first_live, c, "no cursor: live labels only");
}

#[crate::testing::cairn_test]
async fn a_cursor_ahead_of_the_head_is_answered_future_cursor(pool: PgPool) {
    let seq = start(&pool).await;
    let url = serve(&pool, seq).await;
    let head = takedown(&pool, 1, Duration::ZERO).await;
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("{url}?cursor={}", head + 5))
        .await
        .unwrap();
    let mut frames = Vec::new();
    let mut closed = false;
    while let Some(Ok(m)) = tokio::time::timeout(Duration::from_secs(10), ws.next())
        .await
        .unwrap()
    {
        match m {
            WsMessage::Binary(b) => frames.push(b),
            WsMessage::Close(c) => {
                closed = true;
                assert_eq!(u16::from(c.unwrap().code), close::NORMAL);
                break;
            }
            _ => {}
        }
    }
    assert!(closed);
    assert_eq!(frames.len(), 1);
    assert_eq!(error_of(&frames[0]), "FutureCursor");
    // At the head exactly is not ahead.
    let (mut at_head, _) = tokio_tungstenite::connect_async(format!("{url}?cursor={head}"))
        .await
        .unwrap();
    let next = takedown(&pool, 2, Duration::ZERO).await;
    let m = tokio::time::timeout(Duration::from_secs(10), at_head.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    match m {
        WsMessage::Binary(b) => assert_eq!(seq_of(&b), next),
        other => panic!("{other:?}"),
    }
}

/// A test transport: records frames; `send` waits for a permit from
/// `gate`; `recv` answers from a script, then waits forever.
struct TestConn {
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
    closed: Arc<Mutex<Option<u16>>>,
    gate: Arc<Semaphore>,
    script: Vec<ClientEvent>,
}

impl TestConn {
    fn new(permits: usize) -> Self {
        Self {
            frames: Arc::default(),
            closed: Arc::default(),
            gate: Arc::new(Semaphore::new(permits)),
            script: Vec::new(),
        }
    }
}

impl Conn for TestConn {
    async fn send(&mut self, frame: Vec<u8>) -> bool {
        self.gate.acquire().await.unwrap().forget();
        self.frames.lock().await.push(frame);
        true
    }

    async fn recv(&mut self) -> ClientEvent {
        if let Some(e) = self.script.pop() {
            return e;
        }
        std::future::pending().await
    }

    async fn close(&mut self, code: u16, _reason: &'static str) {
        *self.closed.lock().await = Some(code);
    }
}

/// A subscriber's message over the limit ends its connection, and one that
/// left is no longer counted.
#[crate::testing::cairn_test]
async fn an_oversized_client_message_ends_the_connection(pool: PgPool) {
    use futures_util::{SinkExt as _, StreamExt as _};
    let seq = Sequencer::start_with_buffer(pool.clone(), &[SRC, PRIV], 4)
        .await
        .unwrap();
    let url = serve(&pool, seq.clone()).await;
    let before = seq.subscribers(SRC);
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    assert_eq!(seq.subscribers(SRC), before + 1);
    let big = vec![0_u8; crate::xrpc::label::MAX_CLIENT_MESSAGE + 1];
    ws.send(WsMessage::Binary(big.into())).await.unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(Ok(m)) = ws.next().await {
            assert!(!matches!(m, WsMessage::Binary(_)));
        }
    });
    ended.await.expect("the connection ends");
    let until = tokio::time::Instant::now() + Duration::from_secs(10);
    while seq.subscribers(SRC) != before {
        assert!(tokio::time::Instant::now() < until, "still counted");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Past [`crate::xrpc::label::MAX_SUBSCRIBERS`] a new connection is refused,
/// until one leaves.
#[crate::testing::cairn_test]
async fn a_full_stream_refuses_a_new_connection(pool: PgPool) {
    let seq = Sequencer::start_with_buffer(pool.clone(), &[SRC, PRIV], 4)
        .await
        .unwrap();
    let url = serve(&pool, seq.clone()).await;
    let mut held: Vec<_> = (0..crate::xrpc::label::MAX_SUBSCRIBERS)
        .map(|_| seq.subscribe(SRC).unwrap())
        .collect();
    match tokio_tungstenite::connect_async(url.clone()).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(r)) => assert_eq!(r.status(), 503),
        other => panic!("{other:?}"),
    }
    held.pop();
    tokio_tungstenite::connect_async(url).await.unwrap();
}

/// Past [`crate::xrpc::label::MAX_PER_VISITOR`] connections one address gets
/// no more until one of its own leaves; another address, and one the proxy
/// did not name, still connect.
#[crate::testing::cairn_test]
async fn one_address_cannot_take_every_connection(pool: PgPool) {
    use tokio_tungstenite::tungstenite::Error;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let url = serve(&pool, start(&pool).await).await;
    let connect = async |from: Option<&str>| {
        let mut req = url.as_str().into_client_request().unwrap();
        if let Some(ip) = from {
            req.headers_mut()
                .insert("x-forwarded-for", ip.parse().unwrap());
        }
        match tokio_tungstenite::connect_async(req).await {
            Ok((ws, _)) => Ok(ws),
            Err(Error::Http(r)) => Err(r.status().as_u16()),
            Err(e) => panic!("{e:?}"),
        }
    };
    let mut held = Vec::new();
    for n in 0..crate::xrpc::label::MAX_PER_VISITOR {
        match connect(Some("8.8.8.8")).await {
            Ok(ws) => held.push(ws),
            Err(s) => panic!("connection {n}: {s}"),
        }
    }
    assert_eq!(connect(Some("8.8.8.8")).await.err(), Some(503));
    // What the client itself wrote before the proxy's entry changes nothing.
    assert_eq!(connect(Some("9.9.9.9, 8.8.8.8")).await.err(), Some(503));
    let _other = connect(Some("9.9.9.9")).await.unwrap();
    let _unnamed = connect(None).await.unwrap();
    held.pop();
    let until = tokio::time::Instant::now() + Duration::from_secs(10);
    while let Err(s) = connect(Some("8.8.8.8")).await {
        assert_eq!(s, 503);
        assert!(tokio::time::Instant::now() < until, "its place is not free");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[crate::testing::cairn_test]
async fn a_slow_consumer_is_dropped_with_consumer_too_slow(pool: PgPool) {
    let seq = Sequencer::start_with_buffer(pool.clone(), &[SRC, PRIV], 4)
        .await
        .unwrap();
    let rx = seq.subscribe(SRC).unwrap();
    // One frame goes out, then the client stops reading.
    let mut conn = TestConn::new(1);
    let gate = conn.gate.clone();
    let frames = conn.frames.clone();
    let closed = conn.closed.clone();
    let p = pool.clone();
    let head = sequencer::head(&pool, SRC).await.unwrap();
    let task =
        tokio::spawn(
            async move { sequencer::stream(&mut conn, &p, PUBLIC_OF, rx, head, None).await },
        );
    for n in 0..10 {
        takedown(&pool, n, Duration::ZERO).await;
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!task.is_finished(), "blocked in a send");
    gate.add_permits(100);
    let ended = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ended, Ended::ConsumerTooSlow);
    let frames = frames.lock().await;
    assert_eq!(error_of(frames.last().unwrap()), "ConsumerTooSlow");
    assert_eq!(*closed.lock().await, Some(close::GOING_AWAY));
}

#[crate::testing::cairn_test]
async fn a_bad_cursor_or_client_data_closes_the_connection(pool: PgPool) {
    let seq = start(&pool).await;
    let mut conn = TestConn::new(100);
    let rx = seq.subscribe(SRC).unwrap();
    let ended = sequencer::stream(&mut conn, &pool, PUBLIC_OF, rx, 0, Some("abc")).await;
    assert_eq!(ended, Ended::MalformedCursor);
    assert_eq!(*conn.closed.lock().await, Some(close::POLICY));
    assert!(conn.frames.lock().await.is_empty());

    let mut conn = TestConn::new(100);
    conn.script = vec![ClientEvent::Data, ClientEvent::Control];
    let rx = seq.subscribe(SRC).unwrap();
    let ended = sequencer::stream(&mut conn, &pool, PUBLIC_OF, rx, 0, None).await;
    assert_eq!(ended, Ended::ClientData);
    assert_eq!(*conn.closed.lock().await, Some(close::POLICY));
}

async fn recorded(pool: &PgPool) -> Option<serde_json::Value> {
    sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
        .bind(CONNECTIONS_KEY)
        .fetch_optional(pool)
        .await
        .unwrap()
}

#[crate::testing::cairn_test]
async fn connections_are_recorded_only_during_a_restore_hold(pool: PgPool) {
    let seq = start(&pool).await;
    let head = takedown(&pool, 1, Duration::ZERO).await;
    let run = |cursor: Option<String>| {
        let pool = pool.clone();
        let rx = seq.subscribe(SRC).unwrap();
        async move {
            let mut conn = TestConn::new(100);
            conn.script = vec![ClientEvent::Gone];
            let head = sequencer::head(&pool, SRC).await.unwrap();
            sequencer::stream(&mut conn, &pool, PUBLIC_OF, rx, head, cursor.as_deref()).await
        }
    };
    run(Some("0".into())).await;
    assert_eq!(recorded(&pool).await, None, "no hold, no record");

    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         VALUES ($1, 'true'::jsonb, clock_timestamp())",
    )
    .bind(HOLD_KEY)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(run(Some("0".into())).await, Ended::ClientGone);
    assert_eq!(
        run(Some((head + 10).to_string())).await,
        Ended::FutureCursor
    );
    assert_eq!(run(None).await, Ended::ClientGone);
    let v = recorded(&pool).await.unwrap();
    let list = v.as_array().unwrap();
    assert_eq!(list.len(), 3);
    assert_eq!(list[0]["cursor"], "0");
    assert_eq!(list[0]["futureCursor"], false);
    assert_eq!(list[1]["cursor"], (head + 10).to_string());
    assert_eq!(list[1]["futureCursor"], true);
    assert!(list[2]["cursor"].is_null());
    assert!(list.iter().all(|e| e["at"].is_string()));
    assert!(list.iter().all(|e| e["labeler"] == "public"));
}

// ---------------------------------------------------------------------------
// Two labelers
// ---------------------------------------------------------------------------

/// Read binary frames' seqs until `n` arrive.
async fn seqs(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    n: usize,
) -> Vec<i64> {
    let mut got = Vec::new();
    while got.len() < n {
        let m = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("a frame within 10 s")
            .unwrap()
            .unwrap();
        if let WsMessage::Binary(b) = m {
            got.push(seq_of(&b));
        }
    }
    got
}

/// The `src` of a `#labels` frame's one label.
fn src_of(frame: &[u8]) -> String {
    let (_, body) = parse(frame);
    match field(&body, "labels") {
        LexValue::Array(a) => match field(&a[0], "src") {
            LexValue::String(s) => s.clone(),
            _ => panic!("src"),
        },
        _ => panic!("labels"),
    }
}

/// Each stream carries its own labeler's rows only, replay and live, with
/// its own seq.
#[crate::testing::cairn_test]
async fn each_stream_carries_its_own_labeler_only(pool: PgPool) {
    let seq = start(&pool).await;
    // Before: public 1, kryphocron 1, 2.
    takedown(&pool, 1, Duration::ZERO).await;
    kryphocron_takedown(&pool, 1).await;
    kryphocron_takedown(&pool, 2).await;

    let public = serve_labeler(&pool, seq.clone(), SRC, LabelerKind::Public, None).await;
    // The kryphocron stream with no verifier: the routing alone is tested here.
    let kryphocron = serve_labeler(&pool, seq, PRIV, LabelerKind::Kryphocron, None).await;
    let url = |addr: &str| format!("ws://{addr}/xrpc/com.atproto.label.subscribeLabels?cursor=0");
    let (mut pub_ws, _) = tokio_tungstenite::connect_async(url(&public))
        .await
        .unwrap();
    let (mut priv_ws, _) = tokio_tungstenite::connect_async(url(&kryphocron))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Live: kryphocron 3, public 2.
    kryphocron_takedown(&pool, 3).await;
    takedown(&pool, 2, Duration::ZERO).await;

    assert_eq!(seqs(&mut pub_ws, 2).await, [1, 2]);
    assert_eq!(seqs(&mut priv_ws, 3).await, [1, 2, 3]);
    // Nothing else arrives on the public stream (the kryphocron label went
    // to the kryphocron one only).
    let more = tokio::time::timeout(Duration::from_millis(800), pub_ws.next()).await;
    assert!(
        more.is_err(),
        "no further frame on the public stream: {more:?}"
    );

    // And the frames carry each labeler's src.
    let (mut pub_ws, _) = tokio_tungstenite::connect_async(url(&public))
        .await
        .unwrap();
    let (mut priv_ws, _) = tokio_tungstenite::connect_async(url(&kryphocron))
        .await
        .unwrap();
    for (ws, want, n) in [(&mut pub_ws, SRC, 2), (&mut priv_ws, PRIV, 3)] {
        let mut k = 0;
        while k < n {
            let m = tokio::time::timeout(Duration::from_secs(10), ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if let WsMessage::Binary(b) = m {
                assert_eq!(src_of(&b), want);
                k += 1;
            }
        }
    }
}

/// `FutureCursor` is judged against the connection's labeler's head.
#[crate::testing::cairn_test]
async fn future_cursor_is_judged_per_labeler(pool: PgPool) {
    let seq = start(&pool).await;
    takedown(&pool, 1, Duration::ZERO).await; // public head 1
    for n in 1..=3 {
        kryphocron_takedown(&pool, n).await; // kryphocron head 3
    }
    let run = |src: &'static str, kind: LabelerKind, cursor: &'static str| {
        let pool = pool.clone();
        let rx = seq.subscribe(src).unwrap();
        async move {
            let mut conn = TestConn::new(100);
            conn.script = vec![ClientEvent::Gone];
            let head = sequencer::head(&pool, src).await.unwrap();
            let of = StreamOf { src, kind };
            sequencer::stream(&mut conn, &pool, of, rx, head, Some(cursor)).await
        }
    };
    assert_eq!(sequencer::head(&pool, SRC).await.unwrap(), 1);
    assert_eq!(sequencer::head(&pool, PRIV).await.unwrap(), 3);
    assert_eq!(
        run(SRC, LabelerKind::Public, "2").await,
        Ended::FutureCursor,
        "above the public head though below the kryphocron one"
    );
    assert_eq!(
        run(PRIV, LabelerKind::Kryphocron, "2").await,
        Ended::ClientGone
    );
    assert!(seq.subscribe("did:web:other.example").is_none());
}

/// The kryphocron verifier over a PLC stub serving prism's document.
async fn kryphocron_auth() -> (crate::testing::StubServer, Arc<ServiceAuth>, Issuer) {
    use crate::clients::did::DidResolver;
    use crate::clients::http::{FetchPolicy, HttpClient};
    let stub = crate::testing::StubServer::start().await;
    let resolver = DidResolver::with(
        HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        }),
        url::Url::parse(&stub.url()).unwrap(),
        Arc::new(crate::clock::SystemClock),
    );
    let auth =
        ServiceAuth::kryphocron_labels(PRIV, PRISM, resolver, Arc::new(crate::clock::SystemClock));
    let (prism, mb) = Issuer::k256(PRISM);
    stub.script(
        "GET",
        &format!("/{PRISM}"),
        [crate::testing::Reply::json(200, &doc(PRISM, &mb))],
    );
    (stub, Arc::new(auth), prism)
}

fn prism_token(prism: &Issuer, lxm: &str) -> String {
    prism.token(|_, c| {
        c.aud = PRIV.into();
        c.lxm = lxm.into();
    })
}

/// A refused kryphocron upgrade is the one 401, sent before any upgrade, and is
/// never listed as a connection; a token in the query string is not read;
/// prism's Bearer token passes and streams kryphocron rows.
#[crate::testing::cairn_test]
async fn the_kryphocron_stream_answers_prism_only(pool: PgPool) {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let seq = start(&pool).await;
    kryphocron_takedown(&pool, 1).await;
    takedown(&pool, 1, Duration::ZERO).await;
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         VALUES ($1, 'true'::jsonb, clock_timestamp())",
    )
    .bind(HOLD_KEY)
    .execute(&pool)
    .await
    .unwrap();
    let (_stub, auth, prism) = kryphocron_auth().await;
    let addr = serve_labeler(&pool, seq, PRIV, LabelerKind::Kryphocron, Some(auth)).await;
    let base = format!("ws://{addr}/xrpc/com.atproto.label.subscribeLabels");

    let good = prism_token(&prism, "com.atproto.label.subscribeLabels");
    let wrong_lxm = prism_token(&prism, "com.atproto.label.queryLabels");
    let refused: Vec<(&str, String, Option<String>)> = vec![
        ("no header", format!("{base}?cursor=0"), None),
        (
            "token in the query string",
            format!("{base}?cursor=0&token={good}&authorization=Bearer%20{good}"),
            None,
        ),
        (
            "wrong lxm",
            format!("{base}?cursor=0"),
            Some(format!("Bearer {wrong_lxm}")),
        ),
        (
            "not a bearer",
            format!("{base}?cursor=0"),
            Some("Basic abc".into()),
        ),
    ];
    for (name, url, header) in refused {
        let mut req = url.into_client_request().unwrap();
        if let Some(h) = header {
            req.headers_mut()
                .insert(axum::http::header::AUTHORIZATION, h.parse().unwrap());
        }
        match tokio_tungstenite::connect_async(req).await {
            Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
                assert_eq!(resp.status().as_u16(), 401, "{name}");
                let body: serde_json::Value =
                    serde_json::from_slice(resp.body().as_deref().unwrap_or_default()).unwrap();
                assert_eq!(
                    body,
                    serde_json::json!({
                        "error": "AuthenticationRequired",
                        "message": "service auth required"
                    }),
                    "{name}"
                );
            }
            other => panic!("{name}: not refused: {:?}", other.map(|_| ())),
        }
    }
    // A plain GET (no upgrade at all) without a token: the same 401, not an
    // upgrade error.
    let plain = reqwest::get(format!(
        "http://{addr}/xrpc/com.atproto.label.subscribeLabels"
    ))
    .await
    .unwrap();
    assert_eq!(plain.status().as_u16(), 401);
    assert_eq!(recorded(&pool).await, None, "no refused connection listed");

    // prism's token passes.
    let mut req = format!("{base}?cursor=0").into_client_request().unwrap();
    req.headers_mut().insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {good}").parse().unwrap(),
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let m = loop {
        let m = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let WsMessage::Binary(b) = m {
            break b;
        }
    };
    assert_eq!((seq_of(&m), src_of(&m)), (1, PRIV.to_owned()));
    let list = recorded(&pool).await.unwrap();
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 1, "the passed connection only");
    assert_eq!(list[0]["labeler"], "kryphocron");
    assert_eq!(list[0]["cursor"], "0");
}

/// The kryphocron `queryLabels` checks the token on every request.
#[crate::testing::cairn_test]
async fn the_kryphocron_query_labels_answers_prism_only(pool: PgPool) {
    let seq = start(&pool).await;
    kryphocron_takedown(&pool, 1).await;
    takedown(&pool, 1, Duration::ZERO).await;
    let (_stub, auth, prism) = kryphocron_auth().await;
    let addr = serve_labeler(&pool, seq, PRIV, LabelerKind::Kryphocron, Some(auth)).await;
    let url = format!("http://{addr}/xrpc/com.atproto.label.queryLabels?uriPatterns=*");
    let client = reqwest::Client::new();
    for header in [
        None,
        Some(format!(
            "Bearer {}",
            prism_token(&prism, "com.atproto.label.subscribeLabels")
        )),
    ] {
        let mut r = client.get(&url);
        if let Some(h) = header {
            r = r.header("authorization", h);
        }
        let resp = r.send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 401);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["message"], "service auth required");
    }
    let token = prism_token(&prism, "com.atproto.label.queryLabels");
    let body: serde_json::Value = client
        .get(&url)
        .header("authorization", format!("Bearer {token}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let labels = body["labels"].as_array().unwrap();
    assert_eq!(labels.len(), 1);
    assert_eq!(labels[0]["src"], PRIV);
    // The same token again is a replay.
    let again = client
        .get(&url)
        .header("authorization", format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(again.status().as_u16(), 401);
}
