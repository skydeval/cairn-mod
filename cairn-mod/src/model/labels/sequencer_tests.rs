use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use proto_blue::lex_data::LexValue;
use sqlx::PgPool;
use tokio::sync::{Mutex, Semaphore};
use tokio_tungstenite::tungstenite::Message as WsMessage;

use super::sequencer::{
    self, CONNECTIONS_KEY, ClientEvent, Conn, Ended, HOLD_KEY, Sequencer, close,
};
use super::{Labelers, emit_for_event};
use crate::auth::key::SigningKey;
use crate::db::OrderedTx;
use crate::model::events::{Event, EventType, write_event};
use crate::model::subject::Subject;
use crate::xrpc::label::{LabelStream, subscribe_labels};

const SRC: &str = "did:web:mod.example";

/// Take an account down (one `!takedown` label); the transaction is held
/// open `hold` after its label insert before it commits.
async fn takedown(pool: &PgPool, n: usize, hold: Duration) -> i64 {
    let labelers = Labelers::new(
        SRC,
        Arc::new(SigningKey::from_bytes([7; 32])),
        "did:web:labels-private.mod.example",
        Arc::new(SigningKey::from_bytes([9; 32])),
    );
    let ev = Event::new(
        EventType::Takedown,
        Subject::account(&format!("did:plc:acct{n}")).unwrap(),
        "did:plc:moderator",
    );
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    let w = write_event(&mut tx, &ev).await.unwrap();
    let labels = emit_for_event(&mut tx, &labelers, &ev, &w).await.unwrap();
    tokio::time::sleep(hold).await;
    tx.commit().await.unwrap();
    labels[0].id
}

async fn serve(pool: &PgPool, sequencer: Sequencer) -> String {
    let app = axum::Router::new()
        .route(
            "/xrpc/com.atproto.label.subscribeLabels",
            axum::routing::get(subscribe_labels),
        )
        .with_state(LabelStream {
            pool: pool.clone(),
            sequencer,
        });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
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

/// ordering: concurrent takedowns, one held open after its label
/// insert while the others wait to commit; a consumer receives every label
/// with strictly increasing ids and none missing.
#[sqlx::test]
async fn concurrent_emitters_arrive_in_order_with_no_gap(pool: PgPool) {
    let seq = Sequencer::start(pool.clone()).await.unwrap();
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
    let all: Vec<i64> = sqlx::query_scalar("SELECT id FROM label ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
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

#[sqlx::test]
async fn replay_then_live_and_no_cursor_is_live_only(pool: PgPool) {
    let seq = Sequencer::start(pool.clone()).await.unwrap();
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

#[sqlx::test]
async fn a_cursor_ahead_of_the_head_is_answered_future_cursor(pool: PgPool) {
    let seq = Sequencer::start(pool.clone()).await.unwrap();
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

#[sqlx::test]
async fn a_slow_consumer_is_dropped_with_consumer_too_slow(pool: PgPool) {
    let seq = Sequencer::start_with_buffer(pool.clone(), 4).await.unwrap();
    let rx = seq.subscribe();
    // One frame goes out, then the client stops reading.
    let mut conn = TestConn::new(1);
    let gate = conn.gate.clone();
    let frames = conn.frames.clone();
    let closed = conn.closed.clone();
    let p = pool.clone();
    let head = sequencer::head(&pool).await.unwrap();
    let task = tokio::spawn(async move { sequencer::stream(&mut conn, &p, rx, head, None).await });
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

#[sqlx::test]
async fn a_bad_cursor_or_client_data_closes_the_connection(pool: PgPool) {
    let seq = Sequencer::start(pool.clone()).await.unwrap();
    let mut conn = TestConn::new(100);
    let ended = sequencer::stream(&mut conn, &pool, seq.subscribe(), 0, Some("abc")).await;
    assert_eq!(ended, Ended::MalformedCursor);
    assert_eq!(*conn.closed.lock().await, Some(close::POLICY));
    assert!(conn.frames.lock().await.is_empty());

    let mut conn = TestConn::new(100);
    conn.script = vec![ClientEvent::Data, ClientEvent::Control];
    let ended = sequencer::stream(&mut conn, &pool, seq.subscribe(), 0, None).await;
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

#[sqlx::test]
async fn connections_are_recorded_only_during_a_restore_hold(pool: PgPool) {
    let seq = Sequencer::start(pool.clone()).await.unwrap();
    let head = takedown(&pool, 1, Duration::ZERO).await;
    let run = |cursor: Option<String>| {
        let pool = pool.clone();
        let rx = seq.subscribe();
        async move {
            let mut conn = TestConn::new(100);
            conn.script = vec![ClientEvent::Gone];
            let head = sequencer::head(&pool).await.unwrap();
            sequencer::stream(&mut conn, &pool, rx, head, cursor.as_deref()).await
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
}
