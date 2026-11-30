//! The subject screen's chat section, for a message or a conversation: its
//! ids, and on "Load context" what the chat service says of it, read live
//! (`GET /ui/subject/chat`, served `no-store`) and never stored:
//!
//! - for a message, the messages around it (`getMessageContext`), only for
//!   a message with a report in the selected labeler's case space: up to 5
//!   each side with `chat.context`, otherwise the message alone;
//! - the conversation's members (`getConvoMembers`), when its id is known;
//! - the account's chat metadata (`getActorMetadata`).
//!
//! Each part is read on its own; one the chat service does not answer says
//! so and the others still show. Without `[chat]` the section says no chat
//! service is configured.

#![deny(clippy::wildcard_enum_match_arm)]

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::Value;

use super::subject::{SubjectQuery, parse_shown};
use super::{UiState, no_store, page, render, signed_in};
use crate::auth::roles::Grants;
use crate::clients::chat::{
    ChatClient, GET_ACTOR_METADATA, GET_CONVO_MEMBERS, GET_MESSAGE_CONTEXT,
};
use crate::model::subject::{Subject, SubjectKind};

/// The context fragment's path.
pub const CONTEXT_PATH: &str = "/ui/subject/chat";

/// What a part says when the chat service did not answer it.
pub const NO_ANSWER: &str = "The chat service did not answer.";

/// What the section says without `[chat]`.
pub const NOT_CONFIGURED: &str = "No chat service is configured, so no context can be loaded.";

/// What the message part says for a message with no report here.
pub const NOT_REPORTED: &str =
    "This message has no report on this labeler, so its messages are not loaded.";

/// The section above the action panels.
#[derive(Debug, Clone, Default, PartialEq, Eq, Template)]
#[template(path = "chat_section.html")]
pub struct ChatSection {
    /// `Message` or `Conversation`.
    pub kind: &'static str,
    /// The message id, or empty for a conversation.
    pub message_id: String,
    /// The convo id, or empty when not known.
    pub convo_id: String,
    /// The context fragment's URL.
    pub load_url: String,
}

/// The section for `subject`: `None` for anything but a message or a
/// conversation.
pub fn section(subject: &Subject) -> Option<ChatSection> {
    let (kind, message_id, convo_id) = match subject.kind() {
        SubjectKind::Message {
            convo_id,
            message_id,
        } => ("Message", message_id.clone(), convo_id.clone()),
        SubjectKind::Convo { convo_id } => ("Conversation", String::new(), convo_id.clone()),
        SubjectKind::Account | SubjectKind::Record(_) | SubjectKind::Umbrae(_) => return None,
    };
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    q.append_pair("subject", &subject.to_param());
    if let Some(c) = subject.convo_param() {
        q.append_pair("convo", c);
    }
    Some(ChatSection {
        kind,
        message_id,
        convo_id,
        load_url: format!("{CONTEXT_PATH}?{}", q.finish()),
    })
}

/// One message of the context.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MessageLine {
    /// The sender's DID (shown by its handle).
    pub sender: String,
    /// When it was sent, as the chat service gave it.
    pub sent_at: String,
    /// Its text, or empty for a deleted message.
    pub text: String,
    /// The reported message.
    pub reported: bool,
}

/// One metadata period.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MetadataLine {
    /// `Last day`, `Last month` or `All time`.
    pub period: &'static str,
    /// Messages sent.
    pub sent: i64,
    /// Messages received.
    pub received: i64,
    /// Conversations.
    pub convos: i64,
    /// Conversations started.
    pub started: i64,
}

/// The context fragment.
#[derive(Debug, Clone, Default, PartialEq, Eq, Template)]
#[template(path = "chat_context.html")]
pub struct ChatContext {
    /// No chat service is configured: nothing else is shown.
    pub not_configured: bool,
    /// A message subject: the messages part is shown.
    pub is_message: bool,
    /// The messages around a message, oldest first.
    pub messages: Vec<MessageLine>,
    /// The messages part's note ([`NOT_REPORTED`], [`NO_ANSWER`]), or
    /// empty.
    pub messages_note: String,
    /// The window asked on each side.
    pub window: u32,
    /// The convo id is known: the members part is shown.
    pub has_convo: bool,
    /// The conversation's members' DIDs.
    pub members: Vec<String>,
    /// The members part's note, or empty.
    pub members_note: String,
    /// The account's chat metadata.
    pub metadata: Vec<MetadataLine>,
    /// The metadata part's note, or empty.
    pub metadata_note: String,
}

fn str_at(v: &Value, pointer: &str) -> String {
    v.pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// The messages of a `getMessageContext` answer, `reported` marked.
pub fn messages_of(answer: &Value, reported: &str) -> Vec<MessageLine> {
    answer
        .get("messages")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .map(|m| MessageLine {
                    sender: str_at(m, "/sender/did"),
                    sent_at: str_at(m, "/sentAt"),
                    text: str_at(m, "/text"),
                    reported: m.get("id").and_then(Value::as_str) == Some(reported),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The members' DIDs of a `getConvoMembers` answer.
pub fn members_of(answer: &Value) -> Vec<String> {
    answer
        .get("members")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .map(|m| str_at(m, "/did"))
                .filter(|d| !d.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// The periods of a `getActorMetadata` answer.
pub fn metadata_of(answer: &Value) -> Vec<MetadataLine> {
    [
        ("day", "Last day"),
        ("month", "Last month"),
        ("all", "All time"),
    ]
    .into_iter()
    .filter_map(|(key, period)| {
        let p = answer.get(key)?;
        let n = |k: &str| p.get(k).and_then(Value::as_i64).unwrap_or(0);
        Some(MetadataLine {
            period,
            sent: n("messagesSent"),
            received: n("messagesReceived"),
            convos: n("convos"),
            started: n("convosStarted"),
        })
    })
    .collect()
}

/// Read the context of `subject` for a member with `grants` on labeler
/// `labeler_id`.
///
/// # Errors
///
/// A database error (the report check).
pub async fn gather(
    pool: &sqlx::PgPool,
    client: &ChatClient,
    labeler_id: i64,
    grants: Grants,
    subject: &Subject,
) -> Result<ChatContext, sqlx::Error> {
    let did = subject.did();
    let (message, convo) = match subject.kind() {
        SubjectKind::Message {
            convo_id,
            message_id,
        } => (Some(message_id.as_str()), convo_id.as_str()),
        SubjectKind::Convo { convo_id } => (None, convo_id.as_str()),
        SubjectKind::Account | SubjectKind::Record(_) | SubjectKind::Umbrae(_) => (None, ""),
    };
    let mut out = ChatContext {
        is_message: message.is_some(),
        has_convo: !convo.is_empty(),
        ..ChatContext::default()
    };
    if let Some(m) = message {
        if crate::xrpc::chat::message_reported(pool, labeler_id, m).await? {
            let mut asked = vec![("messageId".to_owned(), m.to_owned())];
            if !convo.is_empty() {
                asked.push(("convoId".to_owned(), convo.to_owned()));
            }
            match crate::xrpc::chat::context_params(grants, &asked) {
                Ok((_, params)) => {
                    out.window = crate::auth::roles::message_context_window(
                        grants,
                        crate::xrpc::chat::DEFAULT_WINDOW,
                    );
                    match client.query(GET_MESSAGE_CONTEXT, &params).await {
                        Ok(a) => out.messages = messages_of(&a.0, m),
                        Err(_) => NO_ANSWER.clone_into(&mut out.messages_note),
                    }
                }
                Err(_) => NO_ANSWER.clone_into(&mut out.messages_note),
            }
        } else {
            NOT_REPORTED.clone_into(&mut out.messages_note);
        }
    }
    if !convo.is_empty() {
        match client
            .query(
                GET_CONVO_MEMBERS,
                &[("convoId".to_owned(), convo.to_owned())],
            )
            .await
        {
            Ok(a) => out.members = members_of(&a.0),
            Err(_) => NO_ANSWER.clone_into(&mut out.members_note),
        }
    }
    match client
        .query(GET_ACTOR_METADATA, &[("actor".to_owned(), did.to_owned())])
        .await
    {
        Ok(a) => out.metadata = metadata_of(&a.0),
        Err(_) => NO_ANSWER.clone_into(&mut out.metadata_note),
    }
    Ok(out)
}

/// `GET /ui/subject/chat`: the context fragment (an htmx swap), `no-store`.
pub async fn context(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<SubjectQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(subject) =
        parse_shown(&q.subject, q.convo.as_deref()).filter(|x| section(x).is_some())
    else {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Not a chat message or conversation.",
        ));
    };
    let client = st.service.as_ref().and_then(|svc| svc.chat());
    let view = match &client {
        None => ChatContext {
            not_configured: true,
            ..ChatContext::default()
        },
        Some(c) => match gather(&st.pool, c, s.labeler_id, s.role, &subject).await {
            Ok(v) => v,
            Err(e) => return crate::error::Error::from(e).into_response(),
        },
    };
    no_store(render(StatusCode::OK, &view))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn answers_are_read_for_display() {
        let a = json!({"messages": [
            {"id": "m0", "text": "before", "sender": {"did": "did:plc:a"}, "sentAt": "t0"},
            {"id": "m1", "text": "reported", "sender": {"did": "did:plc:b"}, "sentAt": "t1"},
            {"$type": "chat.bsky.convo.defs#deletedMessageView", "id": "m2",
             "sender": {"did": "did:plc:a"}, "sentAt": "t2"}
        ]});
        let lines = messages_of(&a, "m1");
        assert_eq!(lines.len(), 3);
        assert!(lines[1].reported && !lines[0].reported && !lines[2].reported);
        assert_eq!(lines[2].text, "");
        assert_eq!(lines[1].sender, "did:plc:b");
        assert_eq!(
            members_of(&json!({"members": [{"did": "did:plc:a"}, {}, {"did": "did:plc:b"}]})),
            ["did:plc:a", "did:plc:b"]
        );
        let m = metadata_of(&json!({"day": {"messagesSent": 2, "convos": 1},
                                     "all": {"messagesReceived": 9}}));
        assert_eq!(m.len(), 2);
        assert_eq!((m[0].period, m[0].sent, m[0].convos), ("Last day", 2, 1));
        assert_eq!((m[1].period, m[1].received), ("All time", 9));
        assert!(messages_of(&json!({}), "m1").is_empty());
    }

    #[test]
    fn only_chat_subjects_have_the_section() {
        let did = "did:plc:azaaaaaaaaaaaaaaaaaaaaaa";
        let m = section(&Subject::message(did, "c1", "m1").unwrap()).unwrap();
        assert_eq!(
            (m.kind, m.message_id.as_str(), m.convo_id.as_str()),
            ("Message", "m1", "c1")
        );
        assert!(m.load_url.starts_with(CONTEXT_PATH));
        assert!(m.load_url.contains("convo=c1"));
        let c = section(&Subject::convo(did, "c2").unwrap()).unwrap();
        assert_eq!((c.kind, c.convo_id.as_str()), ("Conversation", "c2"));
        assert!(section(&Subject::account(did).unwrap()).is_none());
    }
}
