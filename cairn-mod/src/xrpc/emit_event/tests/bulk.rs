//! `emitEvents` through its handler: what refuses a request whole, and what
//! happens to each subject on its own.

use std::time::Duration;

use super::*;
use crate::communication::send::fake::FakeMailer;
use crate::model::settings::{self, ROLE_ADMIN, Scope, Upsert};
use crate::testing::fixtures::ReportFixture;
use crate::testing::labelers::L2_DID;
use crate::xrpc::emit_events::{self, BulkRoute, EMIT_EVENTS, Permits};

const B: &str = "did:plc:bulkbzaaaaaaaaaaaaaaaaaa";
const C: &str = "did:plc:bulkczaaaaaaaaaaaaaaaaaa";

fn bulk_body(who: &str, event: Value, subjects: Vec<Value>) -> Value {
    let subjects: Vec<Value> = subjects
        .into_iter()
        .map(|s| json!({"subject": s}))
        .collect();
    json!({"event": event, "subjects": subjects, "createdBy": who})
}

async fn send_as(
    r: &Route,
    permits: &Permits,
    who: &Issuer,
    aud: Option<&str>,
    b: &Value,
) -> Result<Value, XrpcError> {
    let token = who.token(|_, c| {
        c.lxm = EMIT_EVENTS.into();
        if let Some(a) = aud {
            c.aud = a.into();
        }
    });
    let mut h = HeaderMap::new();
    h.insert(
        axum::http::header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    let st = BulkRoute {
        emit: r.clone(),
        permits: permits.clone(),
    };
    emit_events::handle(st, &h, &serde_json::to_vec(b).unwrap()).await
}

async fn send(r: &Route, who: &Issuer, b: &Value) -> Result<Value, XrpcError> {
    send_as(r, &Permits::default(), who, None, b).await
}

async fn sent(r: &Route, who: &Issuer, b: &Value) -> Value {
    match send(r, who, b).await {
        Ok(v) => v,
        Err(e) => panic!("refused: {e} {:?}", e.body()),
    }
}

/// Each `failedEvents` entry's `errorName`.
fn names(v: &Value) -> Vec<Option<&str>> {
    let failed = v["failedEvents"].as_array().unwrap();
    failed.iter().map(|f| f["errorName"].as_str()).collect()
}

/// Each `events` entry's subject DID.
fn dids(v: &Value) -> Vec<&str> {
    let events = v["events"].as_array().unwrap();
    events
        .iter()
        .map(|e| e["subject"]["did"].as_str().unwrap())
        .collect()
}

async fn events(pool: &PgPool) -> i64 {
    count(pool, "SELECT count(*) FROM moderation_event").await
}

fn labels(create: &[&str]) -> Value {
    event(
        "modEventLabel",
        json!({"createLabelVals": create, "negateLabelVals": []}),
    )
}

async fn protect(pool: &PgPool, tag: &str) {
    settings::upsert(
        pool,
        crate::model::labeler::PRIMARY,
        PUB,
        ADMIN,
        Role::Admin,
        &Upsert {
            key: settings::PROTECTED_TAGS.into(),
            scope: Scope::Instance,
            value: json!({tag: {"roles": [ROLE_ADMIN]}}),
            description: None,
            manager_role: Some(ROLE_ADMIN.into()),
        },
    )
    .await
    .unwrap();
}

/// Every refusal of the whole request, by its error's name; none writes.
#[crate::testing::cairn_test]
async fn a_bad_request_is_refused_whole(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, false);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let t = e.member(TRIAGE, Role::Triage).await;
    protect(&pool, "vip").await;
    let ack = || event("modEventAcknowledge", json!({}));
    let two = || vec![account(AUTHOR), account(B)];
    let of = |ev: Value| bulk_body(MODERATOR, ev, two());
    let with = |k: &str, v: Value| {
        let mut b = of(ack());
        b[k] = v;
        b
    };
    let uri = pub_uri();
    let cid = |n: &str| cid_of(&json!({"$type": "app.bsky.feed.post", "text": n}));
    let msg = json!({"$type": "chat.bsky.convo.defs#messageRef", "did": AUTHOR,
                     "convoId": "c", "messageId": "m"});
    let convo = json!({"$type": "chat.bsky.convo.defs#convoRef", "did": AUTHOR, "convoId": "c"});
    let bad = json!({"$type": STRONG_REF, "uri": "nonsense", "cid": "x"});
    let invalid = "InvalidRequest";
    let twice = "DuplicateSubjects";
    let cases = [
        (with("surprise", json!(1)), invalid),
        (with("createdBy", json!(B)), invalid),
        (with("createdBy", Value::Null), invalid),
        (with("subjects", json!([])), "EmptySubjects"),
        (
            with(
                "subjects",
                json!([{"subject": account(B), "note": "dropped?"}]),
            ),
            invalid,
        ),
        (
            with("subjects", json!(vec![json!({"subject": bad}); 101])),
            invalid,
        ),
        // The CID is no part of what makes a subject the same, and an entry
        // that does not parse hides nothing.
        (
            bulk_body(
                MODERATOR,
                ack(),
                vec![record(&uri, &cid("a")), record(&uri, &cid("b"))],
            ),
            twice,
        ),
        (
            bulk_body(MODERATOR, ack(), vec![msg.clone(), bad, msg]),
            twice,
        ),
        (
            bulk_body(MODERATOR, ack(), vec![convo.clone(), convo]),
            twice,
        ),
        (
            of(event("modEventComment", json!({"comment": "x"}))),
            "UnsupportedEvent",
        ),
        (of(labels(&["a b"])), "InvalidLabel"),
        (of(labels(&["not-set-up"])), invalid),
        (
            of(event("modEventTag", json!({"add": ["vip"], "remove": []}))),
            invalid,
        ),
        (
            of(event("modEventReport", json!({"reportType": "x#y"}))),
            "InvalidReasonType",
        ),
        (
            of(event("modEventTakedown", json!({"durationInHours": -1}))),
            invalid,
        ),
        (with("modTool", json!({"name": 7})), invalid),
    ];
    for (b, want) in cases {
        let err = send(&r, &m, &b).await.expect_err(want);
        assert_eq!(status_of(&err), (400, want.to_owned()), "{b}");
    }
    let err = send(&r, &t, &bulk_body(TRIAGE, labels(&["spam"]), two()))
        .await
        .unwrap_err();
    assert_eq!(status_of(&err), (401, "AuthenticationRequired".to_owned()));
    assert_eq!(events(&pool).await, 0);
}

/// Each type refuses a field cairn would not act on, by name.
#[crate::testing::cairn_test]
async fn each_type_refuses_a_field_it_does_not_act_on(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, false);
    let m = e.member(MODERATOR, Role::Moderator).await;
    for (kind, field) in [
        ("modEventTakedown", "sticky"),
        ("modEventReverseTakedown", "durationInHours"),
        ("modEventAcknowledge", "durationInHours"),
        ("modEventLabel", "policies"),
        ("modEventTag", "sticky"),
        ("modEventReport", "isReporterMuted"),
        ("modEventResolveAppeal", "policies"),
        ("modEventEmail", "durationInHours"),
        ("revokeAccountCredentialsEvent", "policies"),
    ] {
        let b = bulk_body(
            MODERATOR,
            event(kind, json!({field: 1})),
            vec![account(AUTHOR)],
        );
        let err = send(&r, &m, &b).await.expect_err(kind);
        assert_eq!(
            err.body().message.as_deref(),
            Some(format!("event: unknown field {field}").as_str()),
            "{kind}"
        );
    }
}

/// A mixed list: the order is kept on both sides, a failure leaves the rest
/// alone and closes none of its own reports, an `externalId` counts per
/// subject, and the caller's own subject comes back with its error.
#[crate::testing::cairn_test]
async fn one_failure_leaves_the_rest(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, false);
    let t = e.member(TRIAGE, Role::Triage).await;
    let report = async |did: &str| {
        ReportFixture::new(&TestSubject::account(did))
            .status("open")
            .reason(SPAM)
            .insert(&pool)
            .await
            .0
    };
    let (ra, rb) = (report(AUTHOR).await, report(B).await);
    let umbrae = json!({"$type": STRONG_REF, "cid": blob(1),
        "uri": format!("at:space/{AUTHOR}/tools.umbrae.space/s/{AUTHOR}/tools.umbrae.post/1")});
    let b = json!({
        "event": event("modEventAcknowledge", json!({"comment": "seen"})),
        "createdBy": TRIAGE,
        "modTool": {"name": "batch", "meta": {"n": 4}},
        "subjects": [
            {"subject": account(C), "externalId": "x"},
            {"subject": umbrae},
            // `rb` is not on this account.
            {"subject": account(AUTHOR), "reportAction": {"ids": [ra, rb]}},
            {"subject": account(B), "externalId": "x",
             "reportAction": {"all": true, "note": "thanks"}},
        ],
    });
    let out = sent(&r, &t, &b).await;
    assert_eq!(dids(&out), [C, B]);
    assert_eq!(out["events"][1]["modTool"], b["modTool"]);
    assert_eq!(out["events"][0]["createdBy"], TRIAGE);
    let failed = out["failedEvents"].as_array().unwrap();
    assert_eq!(failed.len(), 2);
    assert_eq!(failed[0]["subject"], umbrae, "echoed as sent");
    assert_eq!(failed[1]["subject"], account(AUTHOR));
    assert_eq!(failed[1]["errorName"], "InvalidRequest");
    let closed: Vec<i64> = sqlx::query_scalar("SELECT id FROM report WHERE status = 'closed'")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(closed, [rb]);
    // The same `externalId` again, on one of them.
    let out = sent(
        &r,
        &t,
        &json!({
            "event": event("modEventAcknowledge", json!({})),
            "createdBy": TRIAGE,
            "subjects": [{"subject": account(B), "externalId": "x"},
                         {"subject": account(AUTHOR), "externalId": "x"}],
        }),
    )
    .await;
    assert_eq!(dids(&out), [AUTHOR]);
    assert_eq!(names(&out), [Some("DuplicateExternalId")]);
}

/// A takedown's permission is each subject's own: triage has none, and a
/// moderator's stops at a feed generator. A protected tag on one subject
/// stops that one. The renamed errors.
#[crate::testing::cairn_test]
async fn takedowns_are_judged_one_by_one(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let t = e.member(TRIAGE, Role::Triage).await;
    let a = e.member(ADMIN, Role::Admin).await;
    let down = || event("modEventTakedown", json!({"comment": "c"}));
    let out = sent(&r, &t, &bulk_body(TRIAGE, down(), vec![account(B)])).await;
    assert_eq!(names(&out), [Some("AuthenticationRequired")]);
    ok(
        &r,
        &t,
        &body(
            event("modEventTag", json!({"add": ["vip"], "remove": []})),
            account(C),
        ),
    )
    .await;
    protect(&pool, "vip").await;
    let feed = record(
        &format!("at://{AUTHOR}/app.bsky.feed.generator/f"),
        &cid_of(&json!({"$type": "app.bsky.feed.generator"})),
    );
    let out = sent(
        &r,
        &m,
        &bulk_body(MODERATOR, down(), vec![feed, account(C), account(B)]),
    )
    .await;
    assert_eq!(dids(&out), [B]);
    assert_eq!(
        names(&out),
        [Some("AuthenticationRequired"), Some("InvalidRequest")]
    );
    assert_eq!(active(&pool, B).await, ["!takedown"]);
    let out = sent(&r, &m, &bulk_body(MODERATOR, down(), vec![account(B)])).await;
    assert_eq!(names(&out), [Some("AlreadyTakendown")]);
    let up = event("modEventReverseTakedown", json!({}));
    let out = sent(&r, &m, &bulk_body(MODERATOR, up, vec![account(AUTHOR)])).await;
    assert_eq!(names(&out), [Some("NotTakendown")]);
    // No PDS set up for the account.
    let mut none = route(e.state.clone(), &pool, Mode::Community, false);
    none.app.pds_calls = Some(Arc::new(super::revoke::FakeCalls::at(
        "https://elsewhere.example",
    )));
    let revoke = event("revokeAccountCredentialsEvent", json!({"comment": "c"}));
    let out = sent(&none, &a, &bulk_body(ADMIN, revoke, vec![account(AUTHOR)])).await;
    assert_eq!(names(&out), [Some("InvalidConfiguration")]);
}

/// An email goes to each account, with its own outcome.
#[crate::testing::cairn_test]
async fn an_email_goes_to_each_account(pool: PgPool) {
    let e = env(&pool).await;
    let mut r = route(e.state.clone(), &pool, Mode::Community, false);
    let mailer = Arc::new(FakeMailer::default());
    r.mailer = Some(mailer.clone());
    let m = e.member(MODERATOR, Role::Moderator).await;
    let mail = event(
        "modEventEmail",
        json!({"subjectLine": "s", "content": "<p>c</p>"}),
    );
    let post = record(
        &pub_uri(),
        &cid_of(&json!({"$type": "app.bsky.feed.post", "text": "x"})),
    );
    let out = sent(
        &r,
        &m,
        &bulk_body(MODERATOR, mail, vec![account(AUTHOR), post, account(B)]),
    )
    .await;
    assert_eq!(dids(&out), [AUTHOR, B]);
    for e in out["events"].as_array().unwrap() {
        assert_eq!(e["event"]["isDelivered"], true);
    }
    assert_eq!(names(&out), [Some("InvalidRequest")]);
    assert_eq!(mailer.sends().len(), 2);
}

/// `pool`'s database with at most `n` connections, and a short wait for one.
async fn small(pool: &PgPool, n: u32) -> PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(n)
        .acquire_timeout(Duration::from_secs(3))
        .connect_with((*pool.connect_options()).clone())
        .await
        .unwrap()
}

/// `n` accounts, each with an open report, and an email to them all that
/// names each one's report.
async fn mail_with_reports(pool: &PgPool, n: u8) -> Value {
    let mut subjects = Vec::new();
    for i in 0..n {
        let c = |v: u8| char::from(b'a' + v);
        let did = format!("did:plc:mail{}{}zaaaaaaaaaaaaaaaaa", c(i / 26), c(i % 26));
        let (id, _) = ReportFixture::new(&TestSubject::account(&did))
            .insert(pool)
            .await;
        subjects.push(json!({"subject": account(&did), "reportAction": {"ids": [id]}}));
    }
    let mail = event(
        "modEventEmail",
        json!({"subjectLine": "s", "content": "<p>c</p>"}),
    );
    json!({"event": mail, "subjects": subjects, "createdBy": MODERATOR})
}

/// Emails that name reports need one database connection each at a time: one
/// alone finishes with a single connection, and ten together with two.
#[crate::testing::cairn_test]
async fn emails_with_reports_never_wait_for_their_own_connection(pool: PgPool) {
    let b = mail_with_reports(&pool, 10).await;
    // The env's own listener keeps a connection of its pool.
    let e = env(&pool).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    for (connections, entries) in [(1, 1), (2, 10)] {
        let few = small(&pool, connections).await;
        let mut app = e.state.clone();
        app.pool = few.clone();
        let mut r = route(app, &few, Mode::Community, false);
        r.mailer = Some(Arc::new(FakeMailer::default()));
        if entries == 1 {
            let one = &b["subjects"][0];
            let mut b = body(b["event"].clone(), one["subject"].clone());
            b["createdBy"] = MODERATOR.into();
            b["reportAction"] = one["reportAction"].clone();
            ok(&r, &m, &b).await;
            continue;
        }
        let out = sent(&r, &m, &b).await;
        assert_eq!(out["failedEvents"], json!([]));
        assert_eq!(out["events"].as_array().unwrap().len(), entries);
    }
}

/// Emails that are sent and wait to be recorded leave database connections
/// for the rest of the server.
#[crate::testing::cairn_test]
async fn emails_waiting_to_be_recorded_leave_connections(pool: PgPool) {
    let b = mail_with_reports(&pool, 12).await;
    let few = small(&pool, 5).await;
    let e = env(&pool).await;
    let mut app = e.state.clone();
    app.pool = few.clone();
    let mut r = route(app, &few, Mode::Community, false);
    let mailer = Arc::new(FakeMailer::default());
    r.mailer = Some(mailer.clone());
    let m = e.member(MODERATOR, Role::Moderator).await;
    // Another event holds the lock every recording waits for.
    let mut other = crate::db::OrderedTx::begin(&pool).await.unwrap();
    other.lock_chain_tip().await.unwrap();
    let watch = async {
        while mailer.sends().len() < 12 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut held = Vec::new();
        for _ in 0..3 {
            held.push(few.acquire().await.expect("a connection is free"));
        }
        drop(held);
        other.rollback().await.unwrap();
    };
    let (out, ()) = tokio::join!(sent(&r, &m, &b), watch);
    assert_eq!(out["failedEvents"], json!([]));
    assert_eq!(mailer.sends().len(), 12, "each once");
}

/// An entry whose turn does not come in time, or comes after the stop began,
/// is listed and writes nothing.
#[crate::testing::cairn_test]
async fn an_entry_not_started_says_so(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, false);
    let t = e.member(TRIAGE, Role::Triage).await;
    let b = bulk_body(
        TRIAGE,
        event("modEventAcknowledge", json!({})),
        vec![account(AUTHOR), account(B)],
    );
    // Every permit is held elsewhere, and the time is up.
    let permits = Permits {
        run_for: Duration::from_millis(12_200),
        ..Permits::default()
    };
    let held = permits
        .entries
        .clone()
        .acquire_many_owned(emit_events::AT_ONCE as u32)
        .await
        .unwrap();
    let out = send_as(&r, &permits, &t, None, &b).await.unwrap();
    assert_eq!(names(&out), [Some("NotAttempted"); 2]);
    assert_eq!(out["events"], json!([]));
    drop(held);
    let mut stopping = r.clone();
    stopping.app.stop = crate::outside::Stop::default();
    stopping.app.stop.begin();
    let out = sent(&stopping, &t, &b).await;
    assert_eq!(names(&out), [Some("Unavailable"); 2]);
    assert_eq!(events(&pool).await, 0);
}

/// Many requests at once share the permits, and none fails for want of a
/// database connection.
#[crate::testing::cairn_test]
async fn many_requests_at_once_all_finish(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, false);
    let t = e.member(TRIAGE, Role::Triage).await;
    let permits = Permits::default();
    let bodies: Vec<Value> = (0..20)
        .map(|n| {
            let one = |i: u8| {
                let s = |v: u8| char::from(b'a' + v);
                account(&format!("did:plc:bulk{}{}zaaaaaaaaaaaaaaaaa", s(n), s(i)))
            };
            let subjects = (0..5).map(one).collect();
            bulk_body(TRIAGE, event("modEventAcknowledge", json!({})), subjects)
        })
        .collect();
    let all =
        futures_util::future::join_all(bodies.iter().map(|b| send_as(&r, &permits, &t, None, b)))
            .await;
    for out in all {
        let out = out.unwrap();
        assert_eq!(out["failedEvents"], json!([]));
        assert_eq!(out["events"].as_array().unwrap().len(), 5);
    }
}

/// On another labeler's address the events are that labeler's.
#[crate::testing::cairn_test]
async fn a_second_labelers_events_are_its_own(pool: PgPool) {
    let e = env(&pool).await;
    let t = e.member(TRIAGE, Role::Triage).await;
    let second = e.second_labeler().await;
    let id = second.state.origin.labeler_id;
    let r = route(second.state.clone(), &pool, Mode::Community, false);
    let mut b = bulk_body(
        TRIAGE,
        event("modEventAcknowledge", json!({})),
        vec![account(AUTHOR)],
    );
    b["subjects"][0]["externalId"] = "x".into();
    let out = send_as(&r, &Permits::default(), &t, Some(L2_DID), &b)
        .await
        .unwrap();
    assert_eq!(dids(&out), [AUTHOR]);
    let row: (i64, Option<String>) =
        sqlx::query_as("SELECT labeler_id, external_id FROM moderation_event")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(row, (id, Some("x".to_owned())));
}
