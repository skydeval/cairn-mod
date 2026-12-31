//! What a `reportAction` reaches past the event's own subject, and every
//! refusal.

use super::*;
use crate::model::labeler::registry::Kind;
use crate::testing::fixtures::opened_posts;

const RUDE: &str = "tools.ozone.report.defs#reasonRude";
pub(super) const SPAM: &str = "tools.ozone.report.defs#reasonMisleadingSpam";
pub(super) const APPEAL: &str = "tools.ozone.report.defs#reasonAppeal";
const NONE_FOUND: &str = "No matching reports found for the specified report IDs on this subject";

/// A body of an event named `event` on the account of [`AUTHOR`].
pub(super) fn on_account(event: &str, ra: &Value) -> Value {
    json!({"event": ev(event, json!({})), "subject": account(AUTHOR), "reportAction": ra})
}

fn strong_ref(uri: &str) -> Value {
    let cid = cid_of(&json!({"$type": "app.bsky.feed.post", "text": "x"}));
    json!({"$type": "com.atproto.repo.strongRef", "uri": uri, "cid": cid})
}

fn message(convo: &str, id: &str) -> Value {
    json!({"$type": "chat.bsky.convo.defs#messageRef", "did": AUTHOR,
           "convoId": convo, "messageId": id})
}

/// The refusal's error and message.
async fn refused(r: &Route, who: &Issuer, b: &Value) -> (String, String) {
    let e = emit(r, who, b).await.unwrap_err();
    assert_eq!(e.status().as_u16(), 400, "{b}");
    let b = e.body();
    (
        b.error.to_string(),
        b.message.as_deref().unwrap_or_default().to_owned(),
    )
}

pub(super) async fn add(pool: &PgPool, s: &TestSubject, status: &'static str, reason: &str) -> i64 {
    ReportFixture::new(s)
        .status(status)
        .reason(reason)
        .insert(pool)
        .await
        .0
}

/// A report on message `id` in conversation `convo`.
pub(super) async fn on_message(pool: &PgPool, convo: &str, id: &str, reason: &str) -> i64 {
    let r = add(pool, &TestSubject::account(AUTHOR), "open", reason).await;
    sqlx::query("UPDATE report SET convo_id = $2, subject_message_id = $3 WHERE id = $1")
        .bind(r)
        .bind(convo)
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    r
}

pub(super) async fn closed(pool: &PgPool) -> Vec<i64> {
    sqlx::query_scalar("SELECT id FROM report WHERE status = 'closed' ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// An account event that closes reports takes the ids of the account's
/// record reports; one that does not close refuses them; a message's needs
/// a wider scope.
#[crate::testing::cairn_test]
async fn record_ids_on_an_account_event_close(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let t = e.member(TRIAGE, Role::Triage).await;
    let post = add(
        &pool,
        &TestSubject::public_post(AUTHOR, "1"),
        "assigned",
        SPAM,
    )
    .await;
    let other = add(&pool, &TestSubject::public_post(AUTHOR, "1"), "open", SPAM).await;
    let chat = on_message(&pool, "c1", "m1", SPAM).await;
    let b = on_account("modEventEscalate", &json!({"ids": [post]}));
    assert_eq!(refused(&r, &t, &b).await.1, NONE_FOUND);
    let b = on_account("modEventAcknowledge", &json!({"ids": [post, chat]}));
    assert_eq!(
        refused(&r, &t, &b).await.1,
        format!(
            "Report IDs {chat} do not exist, are already closed, do not belong to this subject, \
             or are excluded from this action"
        )
    );
    assert_eq!(closed(&pool).await, Vec::<i64>::new(), "all or nothing");
    let out = emit(
        &r,
        &t,
        &on_account(
            "modEventAcknowledge",
            &json!({"ids": [post], "note": "done"}),
        ),
    )
    .await
    .unwrap();
    assert_eq!(closed(&pool).await, vec![post], "and not {other}");
    let a = rep(&pool, post).await;
    assert_eq!(a.action_event_ids, Some(vec![out["id"].as_i64().unwrap()]));
    assert_eq!(a.action_note.as_deref(), Some("done"));
}

/// A message report closes from an account event by its kind or its
/// subject, never by its id alone.
#[crate::testing::cairn_test]
async fn message_ids_need_a_wider_scope(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let t = e.member(TRIAGE, Role::Triage).await;
    let by_kind = on_message(&pool, "c1", "m1", SPAM).await;
    let by_subject = on_message(&pool, "c1", "m2", RUDE).await;
    let elsewhere = on_message(&pool, "c2", "m2", RUDE).await;
    let b = on_account("modEventAcknowledge", &json!({"ids": [by_kind]}));
    assert_eq!(refused(&r, &t, &b).await.1, NONE_FOUND);
    for (ra, want) in [
        (
            json!({"ids": [by_kind], "subjectTypes": ["message"]}),
            vec![by_kind],
        ),
        (
            json!({"types": [RUDE], "subjects": [message("c1", "m2")]}),
            vec![by_kind, by_subject],
        ),
    ] {
        emit(&r, &t, &on_account("modEventAcknowledge", &ra))
            .await
            .unwrap();
        assert_eq!(closed(&pool).await, want, "{ra}");
    }
    assert_eq!(rep(&pool, elsewhere).await.status, "open");
}

/// `allOwned` closes everything the account owns but active reviews, and
/// one of those when it is named.
#[crate::testing::cairn_test]
async fn all_owned_spares_active_reviews_unless_named(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let t = e.member(TRIAGE, Role::Triage).await;
    let acct = TestSubject::account(AUTHOR);
    let post = TestSubject::public_post(AUTHOR, "1");
    let mut want = vec![
        add(&pool, &acct, "open", SPAM).await,
        add(&pool, &post, "queued", RUDE).await,
        add(
            &pool,
            &TestSubject::kryphocron_post(AUTHOR, "2"),
            "open",
            SPAM,
        )
        .await,
        on_message(&pool, "c1", "m1", SPAM).await,
    ];
    let named = add(&pool, &post, "assigned", SPAM).await;
    let assigned = add(&pool, &post, "assigned", SPAM).await;
    let escalated = add(&pool, &acct, "escalated", SPAM).await;
    let stranger = add(
        &pool,
        &TestSubject::account("did:plc:elsezaaaaaaaaaaaaaaaaaaa"),
        "open",
        SPAM,
    )
    .await;
    let out = emit(
        &r,
        &t,
        &on_account(
            "modEventAcknowledge",
            &json!({"ids": [named], "allOwned": true}),
        ),
    )
    .await
    .unwrap();
    want.push(named);
    assert_eq!(
        closed(&pool).await,
        want,
        "not {assigned}, {escalated}, {stranger}"
    );
    assert!(
        out.get("reportIds").is_none() && out.get("closedCount").is_none(),
        "the answer is the event: {out}"
    );
}

/// Each refusal of a `reportAction`, in the order they are checked: a body
/// wrong in several ways gets the first. None writes an event.
#[crate::testing::cairn_test]
async fn every_refusal_in_order(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let t = e.member(TRIAGE, Role::Triage).await;
    add(&pool, &TestSubject::account(AUTHOR), "open", SPAM).await;
    let before = chain_tip(&pool).await;
    let stranger = account("did:plc:elsezaaaaaaaaaaaaaaaaaaa");
    let ack = "modEventAcknowledge";
    let own = account(AUTHOR);
    let post = strong_ref(&pub_uri());
    let many = vec![own.clone(); 101];
    let cases: Vec<(&str, &Value, Value, &str)> = vec![
        (ack, &own, json!([]), "reportAction is malformed"),
        (
            ack,
            &own,
            json!({"ids": ["1"]}),
            "reportAction is malformed",
        ),
        (
            ack,
            &own,
            json!({"allOwned": 1}),
            "reportAction is malformed",
        ),
        (
            ack,
            &own,
            json!({"all": true, "allowned": true, "$type": "x"}),
            "reportAction is malformed: unknown field allowned",
        ),
        (
            ack,
            &own,
            json!({"subjects": many, "subjectTypes": ["nope"]}),
            "reportAction.subjects must not have more than 100 elements",
        ),
        (
            ack,
            &own,
            json!({"subjectTypes": ["record", "record", "record", "record", "record"]}),
            "reportAction.subjectTypes must not have more than 4 elements",
        ),
        (
            ack,
            &own,
            json!({"subjects": [], "subjectTypes": ["convo"]}),
            "reportAction.subjectTypes must be account, record, message or conversation",
        ),
        (
            ack,
            &post,
            json!({"subjects": [], "subjectTypes": [], "allOwned": true}),
            "reportAction subjects and subjectTypes are mutually exclusive",
        ),
        (
            "modEventEscalate",
            &post,
            json!({"allOwned": true, "subjects": [{}]}),
            "allOwned requires an account subject",
        ),
        (
            "modEventEscalate",
            &own,
            json!({"allOwned": true, "subjects": [{}]}),
            "allOwned requires an event that closes reports",
        ),
        (
            ack,
            &own,
            json!({"subjects": [stranger, {}]}),
            "subject.did is required",
        ),
        (
            ack,
            &post,
            json!({"subjects": [stranger]}),
            "report subjects must belong to the actioned account",
        ),
        (
            ack,
            &own,
            json!({"subjects": [stranger], "allOwned": true}),
            "report subjects must belong to the actioned account",
        ),
        (
            "modEventEscalate",
            &post,
            json!({"subjects": [own]}),
            "additional report subjects require an account event",
        ),
        (
            ack,
            &post,
            json!({"subjectTypes": ["account"]}),
            "additional report subjects require an account event",
        ),
        (
            "modEventEscalate",
            &own,
            json!({"subjectTypes": ["record"]}),
            "additional report subjects require an event that closes reports",
        ),
        (
            ack,
            &own,
            json!({"subjects": [post], "note": "a\u{0}"}),
            "reportAction must specify ids, types, all, or allOwned",
        ),
        (
            ack,
            &own,
            json!({"all": true, "note": "a\u{0}"}),
            "reportAction.note must not contain U+0000",
        ),
        (
            ack,
            &own,
            json!({"types": ["a\u{0}"]}),
            "reportAction.types must not contain U+0000",
        ),
    ];
    for (event, subject, ra, want) in cases {
        let b = json!({"event": ev(event, json!({})), "subject": subject, "reportAction": ra});
        let got = refused(&r, &t, &b).await;
        assert_eq!(got, ("InvalidRequest".into(), want.into()), "{b}");
    }
    // An Umbrae post is no subject here, and the refusal does not repeat it.
    let umbrae =
        format!("at://{AUTHOR}/space/tools.umbrae.post/3kg/{AUTHOR}/tools.umbrae.post/3kp");
    let b = on_account(
        ack,
        &json!({"all": true, "subjects": [strong_ref(&umbrae)]}),
    );
    let (_, msg) = refused(&r, &t, &b).await;
    assert!(!msg.contains("3kp"), "{msg}");
    assert_eq!(chain_tip(&pool).await, before, "no event");
    assert_eq!(closed(&pool).await, Vec::<i64>::new());
}

/// `$type` is no unknown key, and what repeats the event's own subject does
/// not widen it, so an event that does not close takes it.
#[crate::testing::cairn_test]
async fn what_names_the_events_own_subject_is_not_wider(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let t = e.member(TRIAGE, Role::Triage).await;
    let id = add(&pool, &TestSubject::account(AUTHOR), "open", SPAM).await;
    let kind = "tools.ozone.moderation.emitEvent#reportAction";
    for more in [
        json!({"subjects": [account(AUTHOR)]}),
        json!({"subjectTypes": ["account"]}),
    ] {
        let mut ra = more;
        ra["ids"] = json!([id]);
        ra["$type"] = kind.into();
        emit(&r, &t, &on_account("modEventEscalate", &ra))
            .await
            .unwrap();
    }
    assert_eq!(rep(&pool, id).await.status, "escalated");
}

/// An event type that changes no report still refuses an id that matches
/// nothing, and changes nothing with one that does.
#[crate::testing::cairn_test]
async fn an_event_that_closes_nothing_still_checks_its_ids(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let id = add(&pool, &TestSubject::account(AUTHOR), "open", SPAM).await;
    let body = |id: i64| {
        json!({"event": ev("modEventMute", json!({"durationInHours": 1})),
               "subject": account(AUTHOR), "reportAction": {"ids": [id]}})
    };
    assert_eq!(refused(&r, &m, &body(id + 1000)).await.1, NONE_FOUND);
    emit(&r, &m, &body(id)).await.unwrap();
    let a = rep(&pool, id).await;
    assert_eq!((a.status.as_str(), a.action_event_ids), ("open", None));
}

/// Every shape the stock UI builds for an action from a report.
#[crate::testing::cairn_test]
async fn the_stock_payloads_work(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let acct = TestSubject::account(AUTHOR);
    let post = TestSubject::public_post(AUTHOR, "1");
    let post_ref = strong_ref(&post.uri().unwrap());
    // From a post's or a message's report, on the account: this report,
    // the matching types on the same subject, an appeal, everything.
    let one = add(&pool, &post, "assigned", SPAM).await;
    emit(
        &r,
        &m,
        &on_account("modEventAcknowledge", &json!({"ids": [one]})),
    )
    .await
    .unwrap();
    let typed = add(&pool, &post, "assigned", RUDE).await;
    let same = add(&pool, &post, "open", RUDE).await;
    let ra = json!({"ids": [typed], "types": [RUDE], "subjects": [post_ref]});
    emit(&r, &m, &on_account("modEventComment", &ra))
        .await
        .unwrap();
    let chat = on_message(&pool, "c1", "m1", SPAM).await;
    let ra = json!({"ids": [chat], "subjectTypes": ["message"]});
    emit(&r, &m, &on_account("modEventAcknowledge", &ra))
        .await
        .unwrap();
    let chat_typed = on_message(&pool, "c1", "m1", RUDE).await;
    let ra = json!({"ids": [chat_typed], "types": [RUDE], "subjects": [message("c1", "m1")]});
    emit(&r, &m, &on_account("modEventAcknowledge", &ra))
        .await
        .unwrap();
    let appeal = add(&pool, &post, "open", APPEAL).await;
    let ra = json!({"ids": [appeal], "types": [APPEAL]});
    emit(&r, &m, &on_account("modEventAcknowledge", &ra))
        .await
        .unwrap();
    let mine = add(&pool, &acct, "assigned", SPAM).await;
    let owned = add(&pool, &post, "open", SPAM).await;
    let ra = json!({"ids": [mine], "allOwned": true});
    let label = json!({"event": ev("modEventLabel", json!({"createLabelVals": ["!warn"],
                                                            "negateLabelVals": []})),
                       "subject": account(AUTHOR), "reportAction": ra});
    emit(&r, &m, &label).await.unwrap();
    // A custom action: types, with this report or a note.
    let custom = add(&pool, &acct, "open", RUDE).await;
    let ra = json!({"types": [RUDE], "ids": [custom], "note": "n"});
    emit(&r, &m, &on_account("modEventAcknowledge", &ra))
        .await
        .unwrap();
    assert_eq!(
        closed(&pool).await,
        vec![
            one, typed, same, chat, chat_typed, appeal, mine, owned, custom
        ]
    );
}

/// Another labeler's report is never reached, whatever the scope.
#[crate::testing::cairn_test]
async fn another_labelers_report_is_never_reached(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let t = e.member(TRIAGE, Role::Triage).await;
    let second = crate::testing::labelers::second_moderation_labeler(&pool).await;
    let id = add(&pool, &TestSubject::public_post(AUTHOR, "1"), "open", SPAM).await;
    sqlx::query("UPDATE report SET labeler_id = $2 WHERE id = $1")
        .bind(id)
        .bind(second)
        .execute(&pool)
        .await
        .unwrap();
    emit(
        &r,
        &t,
        &on_account("modEventAcknowledge", &json!({"allOwned": true})),
    )
    .await
    .unwrap();
    let b = on_account(
        "modEventAcknowledge",
        &json!({"ids": [id], "allOwned": true}),
    );
    assert_eq!(refused(&r, &t, &b).await.1, NONE_FOUND);
    assert_eq!(rep(&pool, id).await.status, "open");
}

/// An Umbrae post's report on a public labeler is out of every account
/// scope, and its id gets the ordinary refusal; an Umbrae labeler takes no
/// wider scope at all.
#[crate::testing::cairn_test]
async fn an_umbrae_report_is_never_reached_by_account_scope(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let t = e.member(TRIAGE, Role::Triage).await;
    let id = add(&pool, &TestSubject::account(AUTHOR), "open", SPAM).await;
    sqlx::query("UPDATE report SET record_path = $2 WHERE id = $1")
        .bind(id)
        .bind(format!(
            "at://{AUTHOR}/space/tools.umbrae.post/3kg/{AUTHOR}/tools.umbrae.post/3kp"
        ))
        .execute(&pool)
        .await
        .unwrap();
    for ra in [
        json!({"allOwned": true}),
        json!({"all": true, "subjectTypes": ["record"]}),
    ] {
        emit(&r, &t, &on_account("modEventAcknowledge", &ra))
            .await
            .unwrap();
    }
    for ra in [
        json!({"ids": [id]}),
        json!({"ids": [id], "allOwned": true}),
        json!({"ids": [id], "subjectTypes": ["record"]}),
    ] {
        let b = on_account("modEventAcknowledge", &ra);
        assert_eq!(refused(&r, &t, &b).await.1, NONE_FOUND, "{ra}");
    }
    assert_eq!(rep(&pool, id).await.status, "open");

    let umbrae = crate::testing::labelers::umbrae_labeler(
        &pool,
        Kind::Moderation,
        "circle",
        "did:web:mod.example:labeler:aaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    .await;
    let subject = crate::model::subject::Subject::account(AUTHOR).unwrap();
    let mut wide = Event::new(EventType::Acknowledge, subject, TRIAGE);
    wide.labeler_id = umbrae;
    for ra in [
        json!({"allOwned": true}),
        json!({"all": true, "subjectTypes": ["record"]}),
    ] {
        wide.report_action = Some(crate::model::reports::action::parse(&ra, &wide).unwrap());
        let err =
            crate::model::reports::action::precheck(&mut pool.acquire().await.unwrap(), &wide)
                .await
                .unwrap_err();
        assert_eq!(&*err.body().error, "UmbraeLabelerUnsupported", "{ra}");
    }
}

/// A kryphocron post's report closes like any record's: nothing is opened
/// or logged as opened, and the answer does not name the post.
#[crate::testing::cairn_test]
async fn a_kryphocron_report_closes_like_any_record(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let t = e.member(TRIAGE, Role::Triage).await;
    let post = TestSubject::kryphocron_post(AUTHOR, "3ksecret");
    let uri = post.uri().unwrap();
    let by_id = add(&pool, &post, "open", SPAM).await;
    let by_scope = add(&pool, &post, "open", SPAM).await;
    let opened = opened_posts(&pool).await;
    assert_eq!(opened.len(), 2, "the reports opened it");
    for ra in [
        json!({"ids": [by_id]}),
        json!({"all": true, "subjects": [strong_ref(&uri)]}),
    ] {
        let out = emit(&r, &t, &on_account("modEventAcknowledge", &ra))
            .await
            .unwrap();
        assert!(!out.to_string().contains("3ksecret"), "{out}");
    }
    assert_eq!(closed(&pool).await, vec![by_id, by_scope]);
    assert_eq!(opened_posts(&pool).await, opened, "none opened or closed");
    assert_eq!(count(&pool, "SELECT count(*) FROM post_opening").await, 0);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM kryphocron_view").await,
        0
    );
}

/// Naming a kryphocron post nobody reported answers the same whether cairn
/// holds it or not, and asks no one.
#[crate::testing::cairn_test]
async fn a_post_that_does_not_exist_answers_the_same(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let t = e.member(TRIAGE, Role::Triage).await;
    let held = TestSubject::kryphocron_post(AUTHOR, "3kheld");
    crate::testing::VersionFixture::new(&held, "bafyheld")
        .insert(&pool)
        .await;
    // The account's first event reads its profile, whatever it names.
    emit(
        &r,
        &t,
        &json!({"event": ev("modEventAcknowledge", json!({})), "subject": account(AUTHOR)}),
    )
    .await
    .unwrap();
    let mut answers = Vec::new();
    for uri in [
        held.uri().unwrap(),
        TestSubject::kryphocron_post(AUTHOR, "3kgone")
            .uri()
            .unwrap(),
    ] {
        let calls = *r.intake.index.calls.lock().unwrap();
        let ra = json!({"all": true, "subjects": [strong_ref(&uri)]});
        let mut out = emit(&r, &t, &on_account("modEventAcknowledge", &ra))
            .await
            .unwrap();
        for k in ["id", "createdAt"] {
            out.as_object_mut().unwrap().remove(k);
        }
        answers.push((out, *r.intake.index.calls.lock().unwrap() - calls));
    }
    assert_eq!(answers[0], answers[1]);
    assert_eq!(answers[0].1, 0, "nothing is looked up");
}

/// Strict access filters lists; it stops no closing: an event by id or by
/// scope, `closeReports` and a schedule all reach a strict queue's reports.
#[crate::testing::cairn_test]
async fn other_routes_reach_a_strict_queue(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let t = e.member(TRIAGE, Role::Triage).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let queue = crate::xrpc::report::close_one::tests::strict_queue(&pool).await;
    let acct = TestSubject::account(AUTHOR);
    let queued = async || {
        ReportFixture::new(&acct)
            .status("queued")
            .queue(queue)
            .insert(&pool)
            .await
            .0
    };
    let id = queued().await;
    let ra = json!({"ids": [id]});
    emit(&r, &t, &on_account("modEventAcknowledge", &ra))
        .await
        .unwrap();
    assert_eq!(rep(&pool, id).await.status, "closed");
    let id = queued().await;
    let ra = json!({"allOwned": true});
    emit(&r, &t, &on_account("modEventAcknowledge", &ra))
        .await
        .unwrap();
    assert_eq!(rep(&pool, id).await.status, "closed");
    let id = queued().await;
    let (s, v) = e
        .post(
            "tools.ozone.report.closeReports",
            &json!({"subject": AUTHOR}),
            Some(&t),
        )
        .await;
    assert_eq!((s, &v["reportIds"]), (200, &json!([id])));
    let id = queued().await;
    let mut b = crate::xrpc::scheduled::tests::body(
        &[AUTHOR],
        json!({}),
        json!({"executeAt": "2099-01-01T00:00:00Z"}),
    );
    b["reportAction"] = json!({"all": true});
    let out = crate::xrpc::scheduled::tests::schedule(&r, &m, &b)
        .await
        .unwrap();
    assert_eq!(out.succeeded, [AUTHOR]);
    assert_eq!(rep(&pool, id).await.status, "closed");
}

/// A report the router has not made a ticket yet is not closed with the
/// others: it arrives open.
#[crate::testing::cairn_test]
async fn a_waiting_report_arrives_open(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let t = e.member(TRIAGE, Role::Triage).await;
    let ticket = add(&pool, &TestSubject::account(AUTHOR), "open", SPAM).await;
    let subject = crate::model::subject::Subject::account(AUTHOR).unwrap();
    let mut report = Event::new(EventType::Report, subject, TRIAGE);
    report.report_type = Some(SPAM.to_owned());
    let waiting = crate::xrpc::inbox::tests::write(&pool, &report).await;
    let ra = json!({"allOwned": true});
    emit(&r, &t, &on_account("modEventAcknowledge", &ra))
        .await
        .unwrap();
    assert_eq!(closed(&pool).await, vec![ticket]);
    crate::model::reports::router::run_batch(&pool, "did:web:mod.example")
        .await
        .unwrap();
    let status: String = sqlx::query_scalar("SELECT status FROM report WHERE event_id = $1")
        .bind(waiting)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_ne!(status, "closed");
}
