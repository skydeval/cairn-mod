//! Chat subjects through `emitEvent` and the router: their keys, routing,
//! report storage, reportAction, queryStatuses and getEvent, and the
//! lossless `modTool`.

use super::*;

const REASON: &str = crate::intake::tests::REASON;
const CONVO: &str = "chat.bsky.convo.defs#convoRef";
const MESSAGE: &str = "chat.bsky.convo.defs#messageRef";

fn convo(c: &str) -> Value {
    json!({"$type": CONVO, "did": AUTHOR, "convoId": c})
}

fn message(c: &str, m: &str) -> Value {
    json!({"$type": MESSAGE, "did": AUTHOR, "convoId": c, "messageId": m})
}

fn report() -> Value {
    event("modEventReport", json!({"reportType": REASON}))
}

async fn reports(pool: &PgPool) -> Vec<(i64, String, Option<String>, Option<String>, i32, String)> {
    sqlx::query_as(
        "SELECT event_id, record_path, convo_id, subject_message_id, queue_id, status
         FROM report ORDER BY event_id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// A conversation report routes to a conversation queue and folds into the
/// conversation's own status; a message reference with no ids is stored as
/// the account's; a message's status is found by its synthetic URI; a
/// conversation's reportAction closes only its own reports; getEvent shows
/// a conversation as `#convoView`.
#[crate::testing::cairn_test]
async fn chat_subjects_take_ozones_keys(pool: PgPool) {
    crate::testing::labelers::contract_uniqueness(&pool).await;
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, false);
    let t = e.member(TRIAGE, Role::Triage).await;
    let chats: i32 = sqlx::query_scalar(
        "INSERT INTO report_queue
             (name, subject_types, report_types, recommended_policies, recommended_labels,
              created_by, created_at, updated_at, enabled)
         VALUES ('Chats', '{conversation}', $1, '{}', '{}', $2, clock_timestamp(),
                 clock_timestamp(), true)
         RETURNING id",
    )
    .bind(vec![REASON.to_owned()])
    .bind(ADMIN)
    .fetch_one(&pool)
    .await
    .unwrap();

    let c1 = ok(&r, &t, &body(report(), convo("c1"))).await;
    assert_eq!(c1["subject"]["$type"], CONVO);
    let acct = ok(&r, &t, &body(report(), account(AUTHOR))).await;
    let empty = ok(&r, &t, &body(report(), message("", ""))).await;
    assert_eq!(empty["subject"]["$type"], REPO_REF, "stored as the account");
    let m1 = ok(&r, &t, &body(report(), message("c1", "m1"))).await;
    assert_eq!(m1["subject"]["convoId"], "c1");
    // An empty message id with a convo id is refused.
    let err = emit(&r, &t, &body(report(), message("c1", "")))
        .await
        .unwrap_err();
    assert_eq!(status_of(&err), (400, "InvalidRequest".into()));

    // The event rows, by Ozone's subject columns.
    let kinds: Vec<(String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT subject_type, subject_convo_id, subject_message_id FROM moderation_event
         WHERE action = 'modEventReport' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        kinds,
        [
            ("convo".into(), Some("c1".into()), None),
            ("account".into(), None, None),
            ("account".into(), None, None),
            ("message".into(), Some("c1".into()), Some("m1".into())),
        ]
    );
    // Each kind its own status row.
    let statuses: Vec<(String, String)> = sqlx::query_as(
        "SELECT record_path, convo_id FROM moderation_subject_status WHERE did = $1
         ORDER BY record_path, convo_id",
    )
    .bind(AUTHOR)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        statuses,
        [
            (String::new(), String::new()),
            (String::new(), "c1".into()),
            ("chat.bsky.convo.message/m1".into(), "c1".into()),
        ]
    );

    // The router: Ozone's storage rule and routing types.
    crate::model::reports::router::run_batch(&pool, "did:web:mod.example")
        .await
        .unwrap();
    let id = |v: &Value| v["id"].as_i64().unwrap();
    let rows = reports(&pool).await;
    assert_eq!(rows.len(), 4);
    assert_eq!(
        (
            rows[0].0,
            rows[0].1.as_str(),
            rows[0].2.as_deref(),
            rows[0].3.as_deref(),
            rows[0].4
        ),
        (id(&c1), "", Some("c1"), None, chats),
        "a conversation report lands in the conversation queue"
    );
    assert_eq!(
        (rows[1].0, rows[1].2.as_deref(), rows[1].4),
        (id(&acct), None, -1)
    );
    assert_eq!(
        (rows[2].0, rows[2].2.as_deref(), rows[2].3.as_deref()),
        (id(&empty), None, None)
    );
    assert_eq!(
        (
            rows[3].0,
            rows[3].1.as_str(),
            rows[3].2.as_deref(),
            rows[3].3.as_deref()
        ),
        (id(&m1), "", Some("c1"), Some("m1"))
    );

    // queryStatuses by a message's synthetic URI.
    let p = crate::xrpc::moderation::Params::parse(Some(&format!(
        "subject=at%3A%2F%2F{AUTHOR}%2Fchat.bsky.convo.message%2Fm1"
    )));
    let now = crate::xrpc::compat::db_now(&pool).await.unwrap();
    let (found, _) = crate::xrpc::moderation::query_status_rows(
        &pool,
        crate::model::labeler::PRIMARY,
        &p,
        now,
        &crate::xrpc::moderation::QueueFilter::default(),
    )
    .await
    .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(
        found[0].key,
        crate::model::subject::StatusKey::new(AUTHOR, "chat.bsky.convo.message/m1", "c1")
    );

    // A conversation's reportAction closes its own reports only.
    let mut b = body(event("modEventAcknowledge", json!({})), convo("c1"));
    b["reportAction"] = json!({"all": true});
    ok(&r, &t, &b).await;
    let open: Vec<i64> = sqlx::query_scalar(
        "SELECT event_id FROM report WHERE status <> 'closed' ORDER BY event_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(open, [id(&acct), id(&empty), id(&m1)]);

    // getEvent's detail of a conversation event.
    let rows = crate::xrpc::moderation::event_rows_by_ids(&pool, &[id(&c1)])
        .await
        .unwrap();
    let detail = crate::xrpc::moderation::event_subject(
        &e.state,
        crate::model::opened::Reader::Worker,
        &rows[0],
    )
    .await
    .unwrap();
    assert_eq!(detail["$type"], "tools.ozone.moderation.defs#convoView");
    assert_eq!(detail["convoId"], "c1");
}

/// A message takes no label; a conversation's takedown writes
/// its fold and no label or outbox row.
#[crate::testing::cairn_test]
async fn chat_takedowns_stay_off_the_account(pool: PgPool) {
    crate::testing::labelers::contract_uniqueness(&pool).await;
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let label = event(
        "modEventLabel",
        json!({"createLabelVals": ["spam"], "negateLabelVals": []}),
    );
    let err = emit(&r, &m, &body(label, message("c1", "m1")))
        .await
        .unwrap_err();
    assert_eq!(status_of(&err), (400, "InvalidRequest".into()));

    ok(
        &r,
        &m,
        &body(event("modEventTakedown", json!({})), convo("c1")),
    )
    .await;
    let taken: Vec<(String, bool)> = sqlx::query_as(
        "SELECT convo_id, takendown FROM moderation_subject_status WHERE did = $1
         ORDER BY convo_id",
    )
    .bind(AUTHOR)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        taken,
        [("c1".into(), true)],
        "the account has no status row"
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM enforcement_outbox").await,
        0
    );
    assert!(
        active(&pool, AUTHOR).await.is_empty(),
        "no !takedown on the DID"
    );
}

/// The author's standing notices, as `(from, to)`, and how many other
/// notices they have.
async fn standing_notices(pool: &PgPool) -> (Vec<(String, String)>, i64) {
    let changed = sqlx::query_as(
        "SELECT target ->> 'previousStanding', target ->> 'standing'
         FROM inbox_notification
         WHERE recipient_did = $1 AND reason = 'standingChanged' ORDER BY id",
    )
    .bind(AUTHOR)
    .fetch_all(pool)
    .await
    .unwrap();
    let other = sqlx::query_scalar(
        "SELECT count(*) FROM inbox_notification
         WHERE recipient_did = $1 AND reason <> 'standingChanged'",
    )
    .bind(AUTHOR)
    .fetch_one(pool)
    .await
    .unwrap();
    (changed, other)
}

/// A message's takedown and reversal are recorded on the message alone: its
/// strikes are the account's, the author hears only of a standing the
/// strikes change, the named report closes with `actionTaken` and no scope,
/// and nothing is labeled or pushed.
#[crate::testing::cairn_test]
async fn message_takedowns_are_recorded_and_carry_strikes(pool: PgPool) {
    use crate::xrpc::inbox::{reports as inbox_reports, subjects};
    crate::testing::labelers::contract_uniqueness(&pool).await;
    let tiers = crate::model::strikes::Thresholds::parse("2:24,4:72,8:Infinity").unwrap();
    crate::model::strikes::store_thresholds(&pool, &tiers)
        .await
        .unwrap();
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let t = e.member(TRIAGE, Role::Triage).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let mut filed = Vec::new();
    for s in [
        message("c1", "m1"),
        message("c1", "m1"),
        message("c2", "m1"),
        convo("c1"),
        account(AUTHOR),
    ] {
        filed.push(ok(&r, &t, &body(report(), s)).await["id"].as_i64().unwrap());
    }
    crate::model::reports::router::run_batch(&pool, "did:web:mod.example")
        .await
        .unwrap();
    let report_id = async |ev: i64| -> i64 {
        sqlx::query_scalar("SELECT id FROM report WHERE event_id = $1")
            .bind(ev)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let open = async || -> Vec<i64> {
        sqlx::query_scalar("SELECT event_id FROM report WHERE status <> 'closed' ORDER BY event_id")
            .fetch_all(&pool)
            .await
            .unwrap()
    };
    let resolution = async |ev: i64| -> Value {
        let id = report_id(ev).await;
        let p = crate::xrpc::moderation::Params::parse(Some(&format!("id={id}")));
        inbox_reports::get(&pool, crate::model::labeler::PRIMARY, PUB, TRIAGE, &p)
            .await
            .unwrap()["resolution"]
            .clone()
    };

    // Triage may not; a message with no id is no message to take down.
    let take = |n: i32| event("modEventTakedown", json!({"strikeCount": n}));
    let err = emit(&r, &t, &body(take(2), message("c1", "m1")))
        .await
        .unwrap_err();
    assert_eq!(status_of(&err).0, 401);
    let err = emit(&r, &m, &body(take(2), message("", "")))
        .await
        .unwrap_err();
    assert_eq!(status_of(&err), (400, "InvalidRequest".into()));

    // Three strikes: under the warning tier, so nobody is told.
    let mut b = body(take(3), message("c1", "m1"));
    b["reportAction"] = json!({"ids": [report_id(filed[0]).await]});
    let first = ok(&r, &m, &b).await;
    assert_eq!(first["subject"], message("c1", "m1"));
    assert_eq!(first["event"]["strikeCount"], 3);
    assert_eq!(standing_notices(&pool).await, (vec![], 0));
    assert_eq!(open().await, filed[1..]);
    let closed = resolution(filed[0]).await;
    assert_eq!(closed["outcome"], "actionTaken");
    assert_eq!(closed["actionTaken"], "actionTaken");
    assert!(closed.get("scope").is_none(), "{closed}");

    let taken: Vec<(String, String)> = sqlx::query_as(
        "SELECT record_path, convo_id FROM moderation_subject_status
         WHERE did = $1 AND takendown",
    )
    .bind(AUTHOR)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        taken,
        [("chat.bsky.convo.message/m1".into(), "c1".into())],
        "not the account, the conversation or the same id elsewhere"
    );
    let err = emit(&r, &m, &body(take(1), message("c1", "m1")))
        .await
        .unwrap_err();
    assert_eq!(status_of(&err).0, 400, "already taken down");

    // The author's view: an action taken, and nothing in force.
    let subject = Subject::message(AUTHOR, "c1", "m1").unwrap();
    let ctx = subjects::Ctx::of(&e.state, crate::xrpc::compat::db_now(&pool).await.unwrap());
    let seen = subjects::full_subject(&pool, &ctx, &subject.status_key())
        .await
        .unwrap()
        .unwrap();
    let v = seen.list_view(PUB, None);
    assert_eq!(v["enforcement"], json!({"state": "none"}));
    assert_eq!(v["latestAction"]["type"], "actionTaken");
    assert!(v["latestAction"].get("scope").is_none());

    // One more, on another message, crosses the warning tier.
    ok(&r, &m, &body(take(1), message("c2", "m1"))).await;
    let crossed = vec![("good".to_owned(), "warning".to_owned())];
    assert_eq!(standing_notices(&pool).await, (crossed.clone(), 0));

    // The reversal takes the strikes back, and names no action.
    let mut b = body(
        event("modEventReverseTakedown", json!({"strikeCount": -3})),
        message("c1", "m1"),
    );
    b["reportAction"] = json!({"all": true});
    ok(&r, &m, &b).await;
    let mut back = crossed;
    back.push(("warning".to_owned(), "good".to_owned()));
    assert_eq!(standing_notices(&pool).await, (back.clone(), 0));
    assert_eq!(open().await, filed[2..]);
    let reversed = resolution(filed[1]).await;
    assert_eq!(reversed["outcome"], "other");
    assert!(reversed.get("actionTaken").is_none());

    // With no strikes, nothing is told; a timed one is the reverser's.
    ok(
        &r,
        &m,
        &body(
            event("modEventTakedown", json!({"durationInHours": 24})),
            message("c1", "m1"),
        ),
    )
    .await;
    sqlx::query(
        "UPDATE moderation_subject_status
         SET suspend_until = clock_timestamp() - interval '1 second'
         WHERE did = $1 AND record_path = 'chat.bsky.convo.message/m1' AND convo_id = 'c1'",
    )
    .bind(AUTHOR)
    .execute(&pool)
    .await
    .unwrap();
    let reverser = Reverser {
        pool: pool.clone(),
        labelers: e.state.labelers.clone(),
        service_did: PUB.to_owned(),
        pusher: None,
    };
    assert_eq!(reverser.pass().await.unwrap().reversed, 1);
    assert_eq!(standing_notices(&pool).await, (back, 0));
    assert_eq!(
        count(&pool, "SELECT count(*) FROM enforcement_outbox").await,
        0
    );
    assert!(active(&pool, AUTHOR).await.is_empty());
}

/// A `modTool` the data model refuses is kept as sent and served back
/// exactly; U+0000 and over 64 KiB stay refused.
#[crate::testing::cairn_test]
async fn a_lossless_mod_tool_is_kept_and_served(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, false);
    let t = e.member(TRIAGE, Role::Triage).await;
    let tool = json!({"name": "scorer", "meta": {"score": 0.91}});
    let mut b = body(
        event("modEventComment", json!({"comment": "x"})),
        account(AUTHOR),
    );
    b["modTool"] = tool.clone();
    let out = ok(&r, &t, &b).await;
    assert_eq!(out["modTool"], tool);
    let (bytes, json): (Option<Vec<u8>>, Option<Value>) =
        sqlx::query_as("SELECT mod_tool, mod_tool_json FROM moderation_event")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((bytes, json), (None, Some(tool.clone())));
    let page = crate::xrpc::moderation::query_events_page(
        &pool,
        crate::model::opened::Reader::Worker,
        crate::model::labeler::PRIMARY,
        &crate::xrpc::moderation::Params::parse(Some("modTool=scorer")),
        crate::auth::privacy::Privacy::Shown,
    )
    .await
    .unwrap();
    assert_eq!(page["events"][0]["modTool"], tool);
    assert_eq!(
        page["events"][0]["modTool"]["meta"]["score"].as_f64(),
        Some(0.91)
    );

    let mut b = body(
        event("modEventComment", json!({"comment": "x"})),
        account(AUTHOR),
    );
    b["modTool"] = json!({"name": "t\u{0}"});
    assert_eq!(status_of(&emit(&r, &t, &b).await.unwrap_err()).0, 400);
    b["modTool"] = json!({"name": "t", "meta": {"x": "y".repeat(65 * 1024)}});
    let err = emit(&r, &t, &b).await.unwrap_err();
    assert_eq!(err.body().message.as_deref(), Some("modTool is too large"));
}

/// The account's status row, its outbox rows and the inbox's row count.
async fn account_state(pool: &PgPool) -> (String, Vec<String>, i64) {
    let status: String = sqlx::query_scalar(
        "SELECT row_to_json(s)::text FROM moderation_subject_status s
         WHERE did = $1 AND record_path = '' AND convo_id = ''",
    )
    .bind(AUTHOR)
    .fetch_one(pool)
    .await
    .unwrap();
    let outbox: Vec<String> =
        sqlx::query_scalar("SELECT row_to_json(o)::text FROM enforcement_outbox o ORDER BY id")
            .fetch_all(pool)
            .await
            .unwrap();
    let inbox = count(pool, "SELECT count(*) FROM inbox_notification").await;
    (status, outbox, inbox)
}

/// On an account taken down at its PDS, a conversation's timed and
/// permanent takedowns, their reversals (the timed one by the reverser,
/// which does not go through `Intake::emit`) and a label on the
/// conversation leave the account's status, its outbox row and its
/// `!takedown` as they were, push nothing and notify no one. A
/// conversation's takedown passes a restore's label hold, which still
/// refuses a label on the conversation (that label is the account's).
#[crate::testing::cairn_test]
async fn conversation_takedowns_leave_an_account_takedown_alone(pool: PgPool) {
    crate::testing::labelers::contract_uniqueness(&pool).await;
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let m = e.member(MODERATOR, Role::Moderator).await;
    ok(
        &r,
        &m,
        &body(event("modEventTakedown", json!({})), account(AUTHOR)),
    )
    .await;
    let before = account_state(&pool).await;
    assert_eq!(before.1.len(), 1, "the account's outbox row");
    assert!(before.2 > 0, "the account takedown notified the author");
    assert_eq!(active(&pool, AUTHOR).await, ["!takedown"]);

    let label = |s: Value| {
        body(
            event(
                "modEventLabel",
                json!({"createLabelVals": ["parody"], "negateLabelVals": []}),
            ),
            s,
        )
    };
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at) VALUES ($1, 'true', clock_timestamp())",
    )
    .bind(HOLD_KEY)
    .execute(&pool)
    .await
    .unwrap();
    ok(
        &r,
        &m,
        &body(
            event("modEventTakedown", json!({"durationInHours": 24})),
            convo("c1"),
        ),
    )
    .await;
    let err = emit(&r, &m, &label(convo("c1"))).await.unwrap_err();
    assert_eq!(
        status_of(&err),
        (503, crate::outbox::restore::HELD_ERROR.to_owned())
    );
    sqlx::query("DELETE FROM service_state WHERE key = $1")
        .bind(HOLD_KEY)
        .execute(&pool)
        .await
        .unwrap();
    ok(
        &r,
        &m,
        &body(event("modEventTakedown", json!({})), convo("c2")),
    )
    .await;
    ok(&r, &m, &label(convo("c1"))).await;
    ok(
        &r,
        &m,
        &body(event("modEventReverseTakedown", json!({})), convo("c2")),
    )
    .await;
    // The timed one, expired, is the reverser's.
    sqlx::query(
        "UPDATE moderation_subject_status
         SET suspend_until = clock_timestamp() - interval '1 second'
         WHERE did = $1 AND convo_id = 'c1'",
    )
    .bind(AUTHOR)
    .execute(&pool)
    .await
    .unwrap();
    let reverser = Reverser {
        pool: pool.clone(),
        labelers: e.state.labelers.clone(),
        service_did: PUB.to_owned(),
        pusher: None,
    };
    assert_eq!(reverser.pass().await.unwrap().reversed, 1);

    assert_eq!(account_state(&pool).await, before);
    let mut labels = active(&pool, AUTHOR).await;
    labels.sort();
    assert_eq!(labels, ["!takedown", "parody"], "the label is the DID's");
    let chats: Vec<(String, bool, bool)> = sqlx::query_as(
        "SELECT convo_id, takendown, suspend_until IS NULL FROM moderation_subject_status
         WHERE did = $1 AND convo_id <> '' ORDER BY convo_id",
    )
    .bind(AUTHOR)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        chats,
        [("c1".into(), false, true), ("c2".into(), false, true)]
    );
    let reversals = count(
        &pool,
        "SELECT count(*) FROM moderation_event
         WHERE action = 'modEventReverseTakedown' AND subject_convo_id = 'c1'",
    )
    .await;
    assert_eq!(reversals, 1, "the reverser's own reversal");
}

/// A conversation takedown with `acknowledgeAccountSubjects` closes
/// itself by its fold and the DID's other open or escalated statuses by
/// the cascade (an appealed conversation's appeal resolved first), and
/// leaves the account's status as it was.
#[crate::testing::cairn_test]
async fn a_conversation_takedown_cascades_over_the_dids_chat_statuses(pool: PgPool) {
    crate::testing::labelers::contract_uniqueness(&pool).await;
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, false);
    let t = e.member(TRIAGE, Role::Triage).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    for s in [
        account(AUTHOR),
        convo("c1"),
        convo("c2"),
        message("c1", "m1"),
    ] {
        ok(&r, &t, &body(report(), s)).await;
    }
    sqlx::query(
        "UPDATE moderation_subject_status SET review_state = 'escalated', appealed = true
         WHERE did = $1 AND record_path = '' AND convo_id = 'c2'",
    )
    .bind(AUTHOR)
    .execute(&pool)
    .await
    .unwrap();
    let account_before = account_state(&pool).await.0;
    let last = count(&pool, "SELECT max(id) FROM moderation_event").await;
    ok(
        &r,
        &m,
        &body(
            event(
                "modEventTakedown",
                json!({"acknowledgeAccountSubjects": true}),
            ),
            convo("c1"),
        ),
    )
    .await;
    let written: Vec<(String, String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT action, subject_type, subject_convo_id, subject_message_id
         FROM moderation_event WHERE id > $1 AND action <> 'modEventTag' ORDER BY id",
    )
    .bind(last)
    .fetch_all(&pool)
    .await
    .unwrap();
    let row = |a: &str, ty: &str, c: &str, msg: Option<&str>| {
        (
            a.to_owned(),
            ty.to_owned(),
            Some(c.to_owned()),
            msg.map(str::to_owned),
        )
    };
    assert_eq!(
        written,
        [
            row("modEventTakedown", "convo", "c1", None),
            row("modEventResolveAppeal", "convo", "c2", None),
            row("modEventAcknowledge", "convo", "c2", None),
            row("modEventAcknowledge", "message", "c1", Some("m1")),
        ]
    );
    let states: Vec<(String, String, String, Option<bool>)> = sqlx::query_as(
        "SELECT record_path, convo_id, review_state, appealed FROM moderation_subject_status
         WHERE did = $1 AND NOT (record_path = '' AND convo_id = '')
         ORDER BY record_path, convo_id",
    )
    .bind(AUTHOR)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(states.len(), 3);
    assert!(states.iter().all(|s| s.2 == "closed"), "{states:?}");
    assert_eq!(states[1].3, Some(false), "c2's appeal resolved");
    assert_eq!(account_state(&pool).await.0, account_before);
}

/// A mute on a conversation whose convo id is `''` is the account's: the
/// account's next report is routed muted, while a mute on another
/// conversation mutes nothing of its account. `getSubjects` answers a
/// conversation's URI with the conversation's status, and a message
/// reported in two conversations with none.
#[crate::testing::cairn_test]
async fn empty_convo_mutes_and_synthetic_uris(pool: PgPool) {
    const OTHER: &str = "did:plc:otherzaaaaaaaaaaaaaaaaaa";
    crate::testing::labelers::contract_uniqueness(&pool).await;
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, false);
    let t = e.member(TRIAGE, Role::Triage).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let mute = event("modEventMute", json!({"durationInHours": 24}));
    ok(&r, &m, &body(mute.clone(), convo(""))).await;
    ok(
        &r,
        &m,
        &body(mute, json!({"$type": CONVO, "did": OTHER, "convoId": "c9"})),
    )
    .await;
    let a = ok(&r, &t, &body(report(), account(AUTHOR))).await;
    let b = ok(&r, &t, &body(report(), account(OTHER))).await;
    crate::model::reports::router::run_batch(&pool, PUB)
        .await
        .unwrap();
    let muted: Vec<(i64, bool)> =
        sqlx::query_as("SELECT event_id, is_muted FROM report ORDER BY event_id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        muted,
        [
            (a["id"].as_i64().unwrap(), true),
            (b["id"].as_i64().unwrap(), false)
        ]
    );

    ok(
        &r,
        &m,
        &body(event("modEventTakedown", json!({})), convo("c1")),
    )
    .await;
    ok(&r, &t, &body(report(), message("c1", "m2"))).await;
    ok(&r, &t, &body(report(), message("c2", "m2"))).await;
    let v = crate::xrpc::get_subjects::answer(
        &e.state,
        crate::model::opened::Reader::Worker,
        &[
            format!("at://{AUTHOR}/chat.bsky.convo/c1"),
            format!("at://{AUTHOR}/chat.bsky.convo.message/m2"),
            AUTHOR.to_owned(),
        ],
    )
    .await
    .unwrap();
    let items = v["subjects"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(items[0]["status"]["takendown"], true, "{v}");
    assert!(items[1]["status"].is_null(), "{v}");
    assert_eq!(items[2]["status"]["takendown"], false, "{v}");
}

/// An email without content on a message is logged and sends nothing (no
/// intent, no notification); one with content is refused.
#[crate::testing::cairn_test]
async fn a_content_less_email_on_a_message_is_logged_only(pool: PgPool) {
    crate::testing::labelers::contract_uniqueness(&pool).await;
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, false);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let out = ok(
        &r,
        &m,
        &body(
            event("modEventEmail", json!({"subjectLine": "s"})),
            message("c1", "m1"),
        ),
    )
    .await;
    assert_eq!(out["event"]["isDelivered"], false);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM outside_call_intent").await,
        0
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM inbox_notification").await,
        0
    );
    let err = emit(
        &r,
        &m,
        &body(
            event(
                "modEventEmail",
                json!({"subjectLine": "s", "content": "hello"}),
            ),
            message("c1", "m1"),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(
        (status_of(&err).0, err.body().message.as_deref()),
        (400, Some(crate::model::events::EMAIL_REPO_ONLY))
    );
}

/// A message or conversation gets its `report:` tag and never an automatic
/// `lang:` one, by a report or by any later event; a moderator's own `lang:`
/// tag stands.
#[crate::testing::cairn_test]
async fn chat_subjects_get_no_automatic_language(pool: PgPool) {
    crate::testing::labelers::contract_uniqueness(&pool).await;
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, false);
    let t = e.member(TRIAGE, Role::Triage).await;
    for (subject, convo_id) in [(convo("c1"), "c1"), (message("c2", "m1"), "c2")] {
        let tags = || async {
            let mut t: Vec<String> = sqlx::query_scalar(
                "SELECT unnest(tags) FROM moderation_subject_status WHERE convo_id = $1",
            )
            .bind(convo_id)
            .fetch_all(&pool)
            .await
            .unwrap();
            t.sort();
            t
        };
        let tag = |add: &[&str], remove: &[&str]| {
            body(
                event("modEventTag", json!({"add": add, "remove": remove})),
                subject.clone(),
            )
        };
        let reported = crate::model::autotag::report_tag(REASON);
        ok(&r, &t, &body(report(), subject.clone())).await;
        assert_eq!(tags().await, std::slice::from_ref(&reported), "{subject}");
        ok(&r, &t, &tag(&["mine"], &[])).await;
        assert_eq!(
            tags().await,
            ["mine".to_owned(), reported.clone()],
            "{subject}"
        );
        ok(&r, &t, &tag(&["lang:fr"], &[])).await;
        ok(&r, &t, &tag(&[], &["lang:fr"])).await;
        assert_eq!(tags().await, ["mine".to_owned(), reported], "{subject}");
    }
}
