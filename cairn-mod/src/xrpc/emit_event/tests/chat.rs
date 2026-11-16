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
    let detail = crate::xrpc::moderation::event_subject(&e.state, &rows[0])
        .await
        .unwrap();
    assert_eq!(detail["$type"], "tools.ozone.moderation.defs#convoView");
    assert_eq!(detail["convoId"], "c1");
}

/// A message takes no takedown or label; a conversation's takedown writes
/// its fold and no label or outbox row.
#[crate::testing::cairn_test]
async fn chat_takedowns_stay_off_the_account(pool: PgPool) {
    crate::testing::labelers::contract_uniqueness(&pool).await;
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let err = emit(
        &r,
        &m,
        &body(event("modEventTakedown", json!({})), message("c1", "m1")),
    )
    .await
    .unwrap_err();
    assert_eq!(status_of(&err), (400, "InvalidRequest".into()));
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
