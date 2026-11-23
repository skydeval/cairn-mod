//! The chat service's reads through cairn: the permission, the
//! configuration and the report check before any call, the window by
//! `chat.context`, and the answers passed on.

use std::sync::Arc;

use serde_json::{Value, json};
use sqlx::PgPool;

use super::tests::{Env, LabelerEnv, env};
use super::*;
use crate::auth::outbound::ServiceSigner;
use crate::clients::chat::{ChatClient, GET_CONVO, GET_CONVO_MEMBERS, GET_MESSAGE_CONTEXT};
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::db::OrderedTx;
use crate::model::events::{Event, EventType, write_event};
use crate::model::subject::Subject;
use crate::testing::{Reply, StubServer};

const AUTHOR: &str = "did:plc:chatauthorzaaaaaaaaaaaaa";
const TRIAGE: &str = "did:plc:chattriagezaaaaaaaaaaaaa";
const MODERATOR: &str = "did:plc:chatmoderatorzaaaaaaaaaa";
const CHAT_DID: &str = "did:web:chat.example";

/// `e`'s primary origin with a chat client for `chat`, served on its own
/// port.
async fn with_chat(e: &Env, chat: &StubServer) -> LabelerEnv {
    let signer = ServiceSigner::new(
        e.state.config.service.did.as_str(),
        Arc::new(SigningKey::from_bytes([0x42; 32])),
        Arc::new(crate::clock::SystemClock),
    );
    let client = ChatClient::new(
        HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        }),
        signer,
        url::Url::parse(&chat.url()).unwrap(),
        CHAT_DID,
    );
    let state = AppState {
        chat: Some(client),
        ..e.state.clone()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    LabelerEnv { addr, state }
}

/// A report on message `m` of conversation `c`, on labeler `labeler`.
async fn report_message(pool: &PgPool, labeler: i64, c: &str, m: &str) {
    let mut ev = Event::new(
        EventType::Report,
        Subject::message(AUTHOR, c, m).unwrap(),
        TRIAGE,
    );
    ev.report_type = Some("com.atproto.moderation.defs#reasonSpam".into());
    ev.labeler_id = labeler;
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    write_event(&mut tx, &ev).await.unwrap();
    tx.commit().await.unwrap();
}

fn refusal(r: &(u16, Value)) -> (u16, &str, &str) {
    (
        r.0,
        r.1["error"].as_str().unwrap_or_default(),
        r.1["message"].as_str().unwrap_or_default(),
    )
}

#[crate::testing::cairn_test]
async fn the_chat_reads_check_everything_before_the_call(pool: PgPool) {
    let e = env(&pool).await;
    // A second labeler (and the contract swap chat subjects need).
    let other = crate::testing::labelers::second_moderation_labeler(&pool).await;
    let t = e.member(TRIAGE, Role::Triage).await;
    let m = e.member(MODERATOR, Role::Moderator).await;

    // Without [chat]: every method says so, after the caller's check.
    for (nsid, q) in [
        (GET_MESSAGE_CONTEXT, "messageId=m1"),
        (GET_CONVO, "convoId=c1"),
    ] {
        assert_eq!(e.get(nsid, q, None).await.0, 401, "{nsid}");
        assert_eq!(
            refusal(&e.get(nsid, q, Some(&t)).await),
            (400, "InvalidRequest", "No chat service configured"),
            "{nsid}"
        );
    }

    let chat = StubServer::start().await;
    let context = json!({"messages": [{"id": "m1", "text": "hi", "sender": {"did": AUTHOR}}]});
    chat.script(
        "GET",
        &format!("/xrpc/{GET_MESSAGE_CONTEXT}"),
        [Reply::json(200, &context), Reply::json(200, &context)],
    );
    let members = json!({"members": [{"did": AUTHOR}]});
    chat.script(
        "GET",
        &format!("/xrpc/{GET_CONVO_MEMBERS}"),
        [Reply::json(200, &members)],
    );
    chat.script("GET", &format!("/xrpc/{GET_CONVO}"), [Reply::status(500)]);
    let ce = with_chat(&e, &chat).await;

    // No report on the message here (one on another labeler does not
    // count): refused, and the chat service is never called.
    report_message(&pool, other, "c1", "m1").await;
    assert_eq!(
        refusal(&ce.get(GET_MESSAGE_CONTEXT, "messageId=m1", Some(&t)).await),
        (400, "InvalidRequest", "No report for requested message")
    );
    assert_eq!(
        refusal(&ce.get(GET_MESSAGE_CONTEXT, "convoId=c1", Some(&t)).await).0,
        400
    );
    assert!(chat.requests().is_empty(), "no call before the checks pass");

    // Reported here: triage sees the message alone, a moderator up to 5
    // each side.
    report_message(&pool, crate::model::labeler::PRIMARY, "c1", "m1").await;
    let (status, body) = ce
        .get(GET_MESSAGE_CONTEXT, "convoId=c1&messageId=m1", Some(&t))
        .await;
    assert_eq!((status, body), (200, context.clone()));
    let (status, _) = ce
        .get(
            GET_MESSAGE_CONTEXT,
            "messageId=m1&before=9&after=2",
            Some(&m),
        )
        .await;
    assert_eq!(status, 200);
    let calls = chat.requests_to(&format!("/xrpc/{GET_MESSAGE_CONTEXT}"));
    let window = |i: usize| {
        (
            calls[i].query_param("convoId"),
            calls[i].query_param("messageId"),
            calls[i].query_param("before"),
            calls[i].query_param("after"),
        )
    };
    assert_eq!(
        window(0),
        (
            Some("c1".into()),
            Some("m1".into()),
            Some("0".into()),
            Some("0".into())
        )
    );
    assert_eq!(
        window(1),
        (None, Some("m1".into()), Some("5".into()), Some("2".into()))
    );

    // The pass-through methods: the answer as the chat service gave it, and
    // a failure as 502.
    let (status, body) = ce.get(GET_CONVO_MEMBERS, "convoId=c1", Some(&t)).await;
    assert_eq!((status, body), (200, members));
    assert_eq!(
        chat.requests_to(&format!("/xrpc/{GET_CONVO_MEMBERS}"))[0]
            .query_param("convoId")
            .as_deref(),
        Some("c1")
    );
    assert_eq!(
        refusal(&ce.get(GET_CONVO, "convoId=c1", Some(&t)).await).1,
        "UpstreamFailure"
    );
    // A non-member is refused before any call.
    let n = chat.requests().len();
    let stranger = e.issuer("did:plc:chatstrangerzaaaaaaaaaaa");
    assert_eq!(
        ce.get(GET_CONVO_MEMBERS, "convoId=c1", Some(&stranger))
            .await
            .0,
        401
    );
    assert_eq!(chat.requests().len(), n);
}

/// `getConfig` names the chat service when `[chat]` is set.
#[test]
fn get_config_names_the_chat_service() {
    let off = crate::testing::config_with("postgres://u@h/d", "/k", "");
    assert!(
        server::config_body(&off.config, Role::Triage)
            .get("chat")
            .is_none()
    );
    let on = crate::testing::config_with(
        "postgres://u@h/d",
        "/k",
        "[chat]\nurl = \"https://api.bsky.chat\"\ndid = \"did:web:api.bsky.chat\"",
    );
    assert_eq!(
        server::config_body(&on.config, Role::Triage)["chat"],
        json!({"url": "https://api.bsky.chat"})
    );
}
