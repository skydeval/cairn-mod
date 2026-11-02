use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

use super::*;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::ManualClock;
use crate::testing::StubServer;

const SUBJECT: &str = "SUBJECT-MARKER-31a";
const CONTENT: &str = "CONTENT-MARKER-7be";
const DID: &str = "did:plc:member";

/// A scripted PDS pair of calls, recording calls and concurrency.
#[derive(Default)]
struct Fake {
    describe: Mutex<VecDeque<DescribeOutcome>>,
    sends: Mutex<VecDeque<SendEmailOutcome>>,
    delay: Mutex<HashMap<String, Duration>>,
    calls: Mutex<Vec<(&'static str, String)>>,
    in_flight: Mutex<HashMap<String, usize>>,
    high: Mutex<HashMap<String, usize>>,
}

impl Fake {
    fn calls(&self) -> Vec<(&'static str, String)> {
        self.calls.lock().unwrap().clone()
    }

    fn count(&self, kind: &str) -> usize {
        self.calls().iter().filter(|(k, _)| *k == kind).count()
    }

    fn high(&self, host: &str) -> usize {
        self.high.lock().unwrap().get(host).copied().unwrap_or(0)
    }
}

impl EmailSender for Arc<Fake> {
    async fn describe_server(&self, endpoint: &Url) -> DescribeOutcome {
        let host = endpoint.host_str().unwrap().to_owned();
        self.calls.lock().unwrap().push(("describe", host.clone()));
        self.describe
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(DescribeOutcome::Did(format!("did:web:{host}")))
    }

    async fn send_email(
        &self,
        endpoint: &Url,
        aud_did: &str,
        email: &EmailInput<'_>,
    ) -> SendEmailOutcome {
        let host = endpoint.host_str().unwrap().to_owned();
        assert_eq!(aud_did, format!("did:web:{host}"));
        assert_eq!(email.sender_did, "did:web:mod.example");
        self.calls.lock().unwrap().push(("send", host.clone()));
        {
            let mut f = self.in_flight.lock().unwrap();
            let n = f.entry(host.clone()).or_default();
            *n += 1;
            let mut h = self.high.lock().unwrap();
            let m = h.entry(host.clone()).or_default();
            *m = (*m).max(*n);
        }
        let delay = self.delay.lock().unwrap().get(&host).copied();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        *self.in_flight.lock().unwrap().get_mut(&host).unwrap() -= 1;
        self.sends
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(SendEmailOutcome::Sent)
    }
}

fn doc(endpoint: Option<&str>) -> Arc<DidDocument> {
    let mut d = serde_json::json!({"id": DID});
    if let Some(e) = endpoint {
        d["service"] = serde_json::json!([{
            "id": "#atproto_pds",
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": e,
        }]);
    }
    Arc::new(serde_json::from_value(d).unwrap())
}

fn lazy_pool() -> PgPool {
    PgPoolOptions::new()
        .connect_lazy("postgres://u@127.0.0.1:1/never")
        .unwrap()
}

fn path(fake: &Arc<Fake>, slots: Slots) -> Arc<SendPath<Arc<Fake>>> {
    Arc::new(SendPath::new(
        fake.clone(),
        DidResolver::new(HttpClient::new()),
        lazy_pool(),
        Arc::new(slots),
        "did:web:mod.example",
    ))
}

fn req(endpoint: &str, wait: Duration) -> EmailRequest<'static> {
    EmailRequest {
        recipient_did: DID,
        subject: SUBJECT,
        content: CONTENT,
        wait,
        resolved: Some(doc(Some(endpoint))),
    }
}

fn not(r: NotDelivered) -> Outcome {
    Outcome::NotDelivered(r)
}

#[tokio::test]
async fn no_pds_and_not_https_never_call_the_pds() {
    let fake = Arc::new(Fake::default());
    let p = path(&fake, Slots::default());
    let mut r = req("http://pds.example", INTERACTIVE_WAIT);
    assert_eq!(
        p.send_email(r.clone()).await,
        not(NotDelivered::PdsNotHttps)
    );
    r.resolved = Some(doc(None));
    assert_eq!(p.send_email(r.clone()).await, not(NotDelivered::NoPds));
    r.resolved = Some(doc(Some("not a url")));
    assert_eq!(p.send_email(r).await, not(NotDelivered::NoPds));
    assert!(fake.calls().is_empty());
}

#[tokio::test]
async fn an_identity_mismatch_never_sends() {
    let fake = Arc::new(Fake::default());
    fake.describe
        .lock()
        .unwrap()
        .push_back(DescribeOutcome::Did("did:web:elsewhere.example".into()));
    let p = path(&fake, Slots::default());
    let out = p
        .send_email(req("https://pds.example", INTERACTIVE_WAIT))
        .await;
    assert_eq!(out, not(NotDelivered::PdsIdentityMismatch));
    assert_eq!(fake.calls(), [("describe", "pds.example".to_owned())]);
}

fn refused(status: u16, error: &str) -> EmailFailure {
    EmailFailure::Refused {
        status,
        error: error.into(),
    }
}

#[tokio::test(start_paused = true)]
async fn two_503s_then_success_is_three_attempts_and_delivered() {
    let fake = Arc::new(Fake::default());
    fake.sends.lock().unwrap().extend([
        SendEmailOutcome::Failed(refused(503, "Unavailable")),
        SendEmailOutcome::Failed(refused(503, "Unavailable")),
        SendEmailOutcome::Sent,
    ]);
    let p = path(&fake, Slots::default());
    let start = Instant::now();
    let out = p
        .send_email(req("https://pds.example", INTERACTIVE_WAIT))
        .await;
    assert_eq!(out, Outcome::Delivered);
    assert_eq!(fake.count("describe"), 3);
    assert_eq!(fake.count("send"), 3);
    assert_eq!(
        start.elapsed(),
        Duration::from_millis(1000),
        "200 ms + 800 ms"
    );
}

#[tokio::test(start_paused = true)]
async fn what_is_and_is_not_retried() {
    // {sent: false}: no retry.
    let fake = Arc::new(Fake::default());
    fake.sends
        .lock()
        .unwrap()
        .push_back(SendEmailOutcome::NotSent);
    let p = path(&fake, Slots::default());
    let r = || req("https://pds.example", INTERACTIVE_WAIT);
    assert_eq!(p.send_email(r()).await, not(NotDelivered::NotSent));
    assert_eq!(fake.count("send"), 1);

    // A 400: no retry, its status and name kept.
    let fake = Arc::new(Fake::default());
    fake.sends
        .lock()
        .unwrap()
        .push_back(SendEmailOutcome::Failed(refused(400, "InvalidRequest")));
    let p = path(&fake, Slots::default());
    let out = p.send_email(r()).await;
    let Outcome::NotDelivered(reason) = &out else {
        panic!("{out:?}")
    };
    assert_eq!(reason.to_string(), "refused 400 InvalidRequest");
    assert_eq!(reason.tag(), "refused");
    assert_eq!(fake.count("send"), 1);

    // Network failures three times: three attempts, then `network`.
    let fake = Arc::new(Fake::default());
    fake.sends
        .lock()
        .unwrap()
        .extend((0..3).map(|_| SendEmailOutcome::Failed(EmailFailure::Network("connect".into()))));
    let p = path(&fake, Slots::default());
    assert_eq!(p.send_email(r()).await, not(NotDelivered::Network));
    assert_eq!(fake.count("send"), 3);

    // describeServer timing out every time: three attempts, `timeout`, no
    // sendEmail.
    let fake = Arc::new(Fake::default());
    fake.describe
        .lock()
        .unwrap()
        .extend((0..3).map(|_| DescribeOutcome::Failed(EmailFailure::Timeout)));
    let p = path(&fake, Slots::default());
    assert_eq!(p.send_email(r()).await, not(NotDelivered::Timeout));
    assert_eq!((fake.count("describe"), fake.count("send")), (3, 0));

    for s in RETRY_STATUSES {
        assert!(retryable(&refused(s, "x")), "{s}");
    }
    for s in [400, 401, 403, 404, 413, 501] {
        assert!(!retryable(&refused(s, "x")), "{s}");
    }
}

#[tokio::test(start_paused = true)]
async fn twenty_five_to_one_host_run_ten_at_a_time_and_none_is_busy() {
    let fake = Arc::new(Fake::default());
    fake.delay
        .lock()
        .unwrap()
        .insert("pds.example".into(), Duration::from_secs(2));
    let p = path(&fake, Slots::default());
    let tasks: Vec<_> = (0..25)
        .map(|_| {
            let p = p.clone();
            tokio::spawn(async move {
                p.send_email(req("https://pds.example", INTERACTIVE_WAIT))
                    .await
            })
        })
        .collect();
    for t in tasks {
        assert_eq!(t.await.unwrap(), Outcome::Delivered);
    }
    assert_eq!(fake.high("pds.example"), 10, "at most ten in flight");
    assert_eq!(fake.count("send"), 25);
}

#[tokio::test(start_paused = true)]
async fn a_send_still_queued_after_its_wait_is_busy_and_never_attempted() {
    let fake = Arc::new(Fake::default());
    fake.delay
        .lock()
        .unwrap()
        .insert("pds.example".into(), Duration::from_secs(5));
    let p = path(&fake, Slots::with_limits(1, 32));
    let first = {
        let p = p.clone();
        tokio::spawn(async move {
            p.send_email(req("https://pds.example", INTERACTIVE_WAIT))
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(10)).await;
    let second = p
        .send_email(req("https://pds.example", Duration::from_secs(1)))
        .await;
    assert_eq!(second, not(NotDelivered::Busy));
    assert_eq!(fake.calls().len(), 2, "only the first send's two calls");
    assert_eq!(first.await.unwrap(), Outcome::Delivered);
    // Nothing waits or holds the host any more: its entry goes on the next
    // acquire.
    let _ = p
        .slots()
        .acquire("other.example", Instant::now() + Duration::from_secs(1))
        .await;
    assert_eq!(p.slots().host_entries(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_slow_host_does_not_hold_the_global_slots() {
    let fake = Arc::new(Fake::default());
    fake.delay
        .lock()
        .unwrap()
        .insert("slow.example".into(), Duration::from_secs(15));
    // Two per host, four in all: the slow host's queued sends must not sit
    // on global slots. Three waves of 15 s fit the 60 s wait.
    let p = path(&fake, Slots::with_limits(2, 4));
    let slow: Vec<_> = (0..6)
        .map(|_| {
            let p = p.clone();
            tokio::spawn(async move {
                p.send_email(req("https://slow.example", INTERACTIVE_WAIT))
                    .await
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(10)).await;
    let start = Instant::now();
    let fast: Vec<_> = (0..2)
        .map(|_| {
            let p = p.clone();
            tokio::spawn(async move {
                p.send_email(req("https://fast.example", INTERACTIVE_WAIT))
                    .await
            })
        })
        .collect();
    for t in fast {
        assert_eq!(t.await.unwrap(), Outcome::Delivered);
    }
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "the second host's sends ran at once: {:?}",
        start.elapsed()
    );
    assert!(slow.iter().all(|t| !t.is_finished()));
    assert_eq!(fake.high("slow.example"), 2);
    for t in slow {
        assert_eq!(t.await.unwrap(), Outcome::Delivered);
    }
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

#[tokio::test(start_paused = true)]
async fn a_non_delivery_logs_the_reason_and_never_the_text() {
    let cap = Capture::default();
    let sub = tracing_subscriber::fmt()
        .with_writer(cap.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let _guard = tracing::subscriber::set_default(sub);
    let fake = Arc::new(Fake::default());
    fake.sends
        .lock()
        .unwrap()
        .push_back(SendEmailOutcome::Failed(refused(403, "Forbidden")));
    let p = path(&fake, Slots::default());
    p.send_email(req("https://pds.example", INTERACTIVE_WAIT))
        .await;
    p.send_email(req("http://pds.example", INTERACTIVE_WAIT))
        .await;
    let logged = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
    assert!(logged.contains("email_not_delivered"), "{logged}");
    assert!(logged.contains("refused 403 Forbidden"), "{logged}");
    assert!(logged.contains("pds_not_https"), "{logged}");
    assert!(logged.contains(DID) && logged.contains("pds.example"));
    assert!(
        !logged.contains(SUBJECT) && !logged.contains(CONTENT),
        "{logged}"
    );
}

///  noteN2: with a one-connection pool, an event commits
/// while a send is in flight, so the send holds no pooled connection. The
/// DID's document comes from the stored fallback, the one database read.
#[sqlx::test]
async fn no_pooled_connection_is_held_across_the_send(
    _opts: PgPoolOptions,
    connect: PgConnectOptions,
) {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(connect)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO stored_did_document (did, document, handle, resolved_at)
         VALUES ($1, $2, NULL, clock_timestamp())",
    )
    .bind(DID)
    .bind(serde_json::json!({"id": DID, "service": [{
        "id": "#atproto_pds", "type": "AtprotoPersonalDataServer",
        "serviceEndpoint": "https://pds.example"}]}))
    .execute(&pool)
    .await
    .unwrap();
    // A PLC directory that knows nothing: the fresh resolution fails.
    let plc = StubServer::start().await;
    let resolver = DidResolver::with(
        HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        }),
        Url::parse(&plc.url()).unwrap(),
        Arc::new(ManualClock::at(Utc::now())),
    );
    let fake = Arc::new(Fake::default());
    fake.delay
        .lock()
        .unwrap()
        .insert("pds.example".into(), Duration::from_secs(2));
    let p = Arc::new(SendPath::new(
        fake.clone(),
        resolver,
        pool.clone(),
        Arc::new(Slots::default()),
        "did:web:mod.example",
    ));
    let send = {
        let p = p.clone();
        tokio::spawn(async move {
            p.send_email(EmailRequest {
                recipient_did: DID,
                subject: SUBJECT,
                content: CONTENT,
                wait: INTERACTIVE_WAIT,
                resolved: None,
            })
            .await
        })
    };
    // Wait until the send is in flight at the PDS.
    for _ in 0..100 {
        if fake.count("send") == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(fake.count("send"), 1, "the send is in flight");
    let commit = async {
        let mut tx = crate::db::OrderedTx::begin(&pool).await.unwrap();
        tx.lock_chain_tip().await.unwrap();
        crate::db::audit::append_event(
            &mut tx,
            &crate::db::audit::NewEvent {
                action: "modEventComment".into(),
                subject_type: "account".into(),
                subject_did: DID.into(),
                created_by: "did:plc:mod".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    };
    tokio::time::timeout(Duration::from_millis(1500), commit)
        .await
        .expect("the event commits while the send is in flight");
    assert!(!send.is_finished(), "the send was still running");
    assert_eq!(send.await.unwrap(), Outcome::Delivered);
}
