//! Chat subjects on the UI's forms: a conversation's panel posts its
//! synthetic URI and its event is the conversation's, never the account's;
//! a message's subject string and its `convo` field round-trip; Resolve on
//! an account lists the reports whose stored kind is the account's, an
//! empty-convo conversation's among them, and no message report.

use sqlx::PgPool;

use super::actions::{Fields, build};
use crate::model::subject::{Subject, SubjectKind, SubjectType};
use crate::testing::fixtures::{ReportFixture, TestSubject};

const DID: &str = "did:plc:chatformszaaaaaaaaaaaaaa";

fn form(pairs: &[(&str, &str)]) -> Fields {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        s.append_pair(k, v);
    }
    Fields::parse(s.finish().as_bytes())
}

/// A conversation's form carries its synthetic URI, and an event built
/// from it is the conversation's: stored as `convo`, keyed `(did, '', c)`.
#[test]
fn a_conversations_form_acts_on_the_conversation() {
    let convo = Subject::convo(DID, "c1").unwrap();
    let subject = convo.to_param();
    assert_eq!(subject, format!("at://{DID}/chat.bsky.convo/c1"));
    assert_eq!(convo.convo_param(), None);
    let (ev, _) = build(
        &form(&[
            ("action", "modEventComment"),
            ("subject", &subject),
            ("comment", "x"),
        ]),
        "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
    )
    .unwrap();
    assert_eq!(ev.subject, convo);
    let stored = ev.subject.storage();
    assert_eq!(stored.subject_type, SubjectType::Convo);
    assert_eq!(stored.convo_id.as_deref(), Some("c1"));
    assert_eq!(
        ev.subject.status_key(),
        Subject::convo(DID, "c1").unwrap().status_key()
    );
    assert_ne!(
        ev.subject.status_key(),
        Subject::account(DID).unwrap().status_key()
    );
    // The account's cascade box is not read for a conversation's
    // acknowledgement either way: the subject stays the conversation.
    let (ack, _) = build(
        &form(&[
            ("action", "modEventAcknowledge"),
            ("subject", &subject),
            ("cascade", "on"),
        ]),
        "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
    )
    .unwrap();
    assert!(matches!(ack.subject.kind(), SubjectKind::Convo { .. }));
}

/// A message's subject string and its `convo` field come back as the
/// message reported in that conversation.
#[test]
fn a_messages_form_round_trips_with_its_convo() {
    let m = Subject::message(DID, "c9", "m1").unwrap();
    let subject = m.to_param();
    let convo = m.convo_param().unwrap();
    assert_eq!(subject, format!("at://{DID}/chat.bsky.convo.message/m1"));
    let (ev, _) = build(
        &form(&[
            ("action", "modEventComment"),
            ("subject", &subject),
            ("convo", convo),
            ("comment", "x"),
        ]),
        "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
    )
    .unwrap();
    assert_eq!(ev.subject, m);
    // Without the field it is the message with no conversation.
    let (ev, _) = build(
        &form(&[
            ("action", "modEventComment"),
            ("subject", &subject),
            ("comment", "x"),
        ]),
        "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
    )
    .unwrap();
    assert_eq!(ev.subject, Subject::message(DID, "", "m1").unwrap());
    assert_eq!(super::subject::parse_shown(&subject, Some(convo)), Some(m));
}

/// Resolve on an account takes the account's reports and the
/// empty-convo conversation's (which routes and renders as the
/// account's), never a message's or another conversation's.
#[crate::testing::cairn_test]
async fn resolve_on_an_account_lists_the_empty_convo_report(pool: PgPool) {
    let account = TestSubject::account(DID);
    let (own, _) = ReportFixture::new(&account).insert(&pool).await;
    let (empty, _) = ReportFixture::new(&account).insert(&pool).await;
    let (message, _) = ReportFixture::new(&account).insert(&pool).await;
    let (other, _) = ReportFixture::new(&account).insert(&pool).await;
    for (id, convo, msg) in [
        (empty, Some(""), None),
        (message, Some(""), Some("m1")),
        (other, Some("c2"), None),
    ] {
        sqlx::query("UPDATE report SET convo_id = $2, subject_message_id = $3 WHERE id = $1")
            .bind(id)
            .bind(convo)
            .bind(msg)
            .execute(&pool)
            .await
            .unwrap();
    }
    let all = crate::model::queues::QueueAccess::default();
    let listed: Vec<i64> =
        super::resolve::open_reports(&pool, 1, &all, &Subject::account(DID).unwrap())
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.0)
            .collect();
    assert_eq!(listed, vec![own, empty]);
    let on_c2: Vec<i64> =
        super::resolve::open_reports(&pool, 1, &all, &Subject::convo(DID, "c2").unwrap())
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.0)
            .collect();
    assert_eq!(on_c2, vec![other]);
}

/// A message's panel offers no label, a takedown that says it is only
/// recorded, and links to the sender's account; a conversation's label form says it labels the
/// account. An account's panel has neither.
#[test]
fn chat_panels_offer_only_what_the_server_takes() {
    use askama::Template;

    use super::actions::{ActionPanel, ActionPanelTemplate, LABELS_ACCOUNT, LabelerFacts};
    use crate::auth::roles::{Grants, Role};
    let facts = LabelerFacts {
        name: "Primary".into(),
        moderation: true,
        twin: true,
        umbrae_id: None,
        loadable: true,
        layer: Default::default(),
    };
    let role = Grants::from(Role::Moderator);
    let html = |p: &ActionPanel| {
        ActionPanelTemplate {
            panel: p,
            report: None,
        }
        .render()
        .unwrap()
    };
    let m = ActionPanel::flags(
        role,
        "t",
        &Subject::message(DID, "c1", "m1").unwrap(),
        &facts,
    );
    assert!(!m.can_label && m.is_chat && m.can_takedown && m.can_mute);
    assert_eq!(m.account_link_text, "Act on the sender's account");
    assert!(
        m.account_link.contains("subject=did%3Aplc%3Achatforms"),
        "{}",
        m.account_link
    );
    let page = html(&m);
    assert!(
        page.contains("Act on the sender&#x27;s account")
            || page.contains("Act on the sender's account")
    );
    assert!(page.contains("action-takedown") && !page.contains("action-label"));
    assert!(page.contains("Record that this breaks the rules"));
    assert!(!page.contains("hx-get=\"\""), "no preview of a suspension");

    let c = ActionPanel::flags(role, "t", &Subject::convo(DID, "c1").unwrap(), &facts);
    assert!(c.can_label && c.can_takedown && c.labels_account);
    assert_eq!(c.account_link_text, "Act on the account");
    assert!(html(&c).contains(LABELS_ACCOUNT));

    let a = ActionPanel::flags(role, "t", &Subject::account(DID).unwrap(), &facts);
    assert!(a.account_link.is_empty() && !a.labels_account);
    assert!(!html(&a).contains(LABELS_ACCOUNT));
}
