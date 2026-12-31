//! The flag: the Umbrae case's escalation, the target's plain report (an
//! account report with evidence for an Umbrae post), the target's escalation
//! when asked, and the row joining them, in one transaction; every refusal
//! before any write.

#![cfg_attr(not(feature = "umbrae"), allow(dead_code, unused_imports))]

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use sqlx::PgPool;
use tokio::time::Instant;

use super::*;
use crate::auth::key::SigningKey;
use crate::config::{Mode, UmbraePosts};
use crate::intake::tests::{AUTHOR, FakeIntake, Index, REASON, intake, scoped};
use crate::model::labeler::PRIMARY;
use crate::model::snapshot::chain::IndexAnswer;

const ID: &str = "did:web:mod.example:labeler:abcdefghijklmnopqrstuvwxyz";
const MODERATOR: &str = "did:plc:moderatorzaaaaaaaaaaaaaa";
const OWNER: &str = "did:plc:ownerzaaaaaaaaaaaaaaaaaa";
const POST: &str = "at://did:plc:authorzaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3kabcdefghij2";

fn umbrae_uri() -> String {
    format!(
        "at:space/{OWNER}/tools.umbrae.space/3kgroupaaaaa2/{AUTHOR}/tools.umbrae.post/3kpostaaaaaa2"
    )
}

fn labelers(id: i64) -> Labelers {
    Labelers::new(
        "did:web:mod.example",
        Arc::new(SigningKey::from_bytes([7; 32])),
        "did:web:labels-kryphocron.mod.example",
        Arc::new(SigningKey::from_bytes([9; 32])),
    )
    .with_umbrae(id, ID)
}

/// The Umbrae labeler, after the contract step's uniqueness swap (one
/// subject's status rows on two labelers).
async fn umbrae_labeler(pool: &PgPool) -> i64 {
    crate::testing::labelers::contract_uniqueness(pool).await;
    sqlx::query_scalar(
        "INSERT INTO labeler (slug, display_name, kind, state, created_at, created_by,
                              activated_at, umbrae_id)
         VALUES ('circle', 'Circle', 'moderation', 'active', clock_timestamp(), 'operator',
                 clock_timestamp(), $1)
         RETURNING id",
    )
    .bind(ID)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// An intake whose E5 reads Umbrae posts when `reads` is `Read`.
fn flag_intake(pool: &PgPool, reads: UmbraePosts) -> FakeIntake {
    let mut h = intake(pool, scoped(Mode::Community));
    let mut config = (*h.config).clone();
    config.prism.umbrae_posts = reads;
    h.config = Arc::new(config);
    *h.index.umbrae.lock().unwrap() = reads == UmbraePosts::Read;
    h
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

fn flag(id: i64, subject: Subject) -> Flag {
    Flag {
        labeler_id: id,
        target_id: PRIMARY,
        target_name: "Main".to_owned(),
        subject,
        cid: None,
        moderator: MODERATOR.to_owned(),
        reason_type: REASON.to_owned(),
        comment: Some("please look".to_owned()),
        escalate_target: false,
    }
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

type EventRow = (
    i64,
    String,
    String,
    Option<String>,
    Option<String>,
    String,
    String,
    Value,
);

async fn event(pool: &PgPool, id: i64) -> EventRow {
    sqlx::query_as(
        "SELECT labeler_id, action, created_by, comment, report_type, subject_did,
                subject_record_path, meta
         FROM moderation_event WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// A flag of a public post: the Umbrae case's escalation ("Flagged to
/// Main"), the target's report by the moderator with the reason and the
/// comment and nothing that marks it, and the `umbrae_flag` row joining
/// them; with `escalate_target`, the target's escalation too.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn a_flag_writes_the_escalation_and_a_plain_report(pool: PgPool) {
    let id = umbrae_labeler(&pool).await;
    let h = flag_intake(&pool, UmbraePosts::Read);
    *h.index.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
    let (labelers, background) = (labelers(id), Index::default());
    let subject = Subject::record(POST).unwrap();
    let done = h
        .file_flag(
            &flag(id, subject.clone()),
            &labelers,
            &background,
            deadline(),
        )
        .await
        .unwrap();
    let (labeler, action, by, comment, _, did, path, _) = event(&pool, done.escalate_event).await;
    assert_eq!(labeler, id);
    assert_eq!(action, "modEventEscalate");
    assert_eq!(by, MODERATOR);
    assert_eq!(comment.as_deref(), Some("Flagged to Main"));
    assert_eq!(
        (did.as_str(), path.as_str()),
        (AUTHOR, "app.bsky.feed.post/3kabcdefghij2")
    );
    let (labeler, action, by, comment, reason, did, path, meta) =
        event(&pool, done.report_event).await;
    assert_eq!(labeler, PRIMARY);
    assert_eq!(action, "modEventReport");
    assert_eq!(by, MODERATOR);
    assert_eq!(comment.as_deref(), Some("please look"), "the comment alone");
    assert_eq!(reason.as_deref(), Some(REASON));
    assert_eq!(
        (did.as_str(), path.as_str()),
        (AUTHOR, "app.bsky.feed.post/3kabcdefghij2")
    );
    assert_eq!(meta, serde_json::json!({}), "no marker");
    assert_eq!(done.target_escalate_event, None);
    let joined: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT labeler_id, target_id, escalate_event, report_event FROM umbrae_flag
         WHERE id = $1",
    )
    .bind(done.flag_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        joined,
        (id, PRIMARY, done.escalate_event, done.report_event)
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM umbrae_evidence").await,
        0
    );
    // Asked to, the target's case is escalated in the same flag.
    let mut f = flag(id, subject);
    f.escalate_target = true;
    let done = h
        .file_flag(&f, &labelers, &background, deadline())
        .await
        .unwrap();
    let e = done.target_escalate_event.unwrap();
    let (labeler, action, by, ..) = event(&pool, e).await;
    assert_eq!(
        (labeler, action.as_str(), by.as_str()),
        (PRIMARY, "modEventEscalate", MODERATOR)
    );
    // No Umbrae action notifies anyone.
    assert_eq!(
        count(
            &pool,
            &format!("SELECT count(*) FROM inbox_notification WHERE labeler_id = {id}")
        )
        .await,
        0
    );
}

/// A flag of an Umbrae post: the Umbrae case escalates the post itself, and
/// the target gets an account report on its author with the post as its
/// evidence; a comment naming an Umbrae post, and an Umbrae post while
/// Umbrae-post reads are off, are refused writing nothing.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn an_umbrae_post_is_flagged_as_its_authors_account(pool: PgPool) {
    let id = umbrae_labeler(&pool).await;
    let uri = umbrae_uri();
    let subject = Subject::umbrae(&uri).unwrap();
    let (labelers, background) = (labelers(id), Index::default());
    // Refusals first: nothing is written, nothing read.
    let off = flag_intake(&pool, UmbraePosts::Off);
    let e = off
        .file_flag(
            &flag(id, subject.clone()),
            &labelers,
            &background,
            deadline(),
        )
        .await
        .unwrap_err();
    assert_eq!(e.body().error, "UmbraePostsUnavailable");
    let h = flag_intake(&pool, UmbraePosts::Read);
    let mut named = flag(id, subject.clone());
    named.comment = Some(format!("see {uri}"));
    let e = h
        .file_flag(&named, &labelers, &background, deadline())
        .await
        .unwrap_err();
    assert_eq!(e.body().error, "UmbraePostUriInText");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        0
    );
    assert!(h.index.umbrae_calls.lock().unwrap().is_empty());
    assert!(off.index.umbrae_calls.lock().unwrap().is_empty());

    *h.index.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
    let done = h
        .file_flag(&flag(id, subject), &labelers, &background, deadline())
        .await
        .unwrap();
    let (labeler, action, .., path, _) = event(&pool, done.escalate_event).await;
    assert_eq!((labeler, action.as_str()), (id, "modEventEscalate"));
    assert_eq!(path, uri, "the Umbrae case is the post's");
    let (labeler, action, _, comment, _, did, path, _) = event(&pool, done.report_event).await;
    assert_eq!((labeler, action.as_str()), (PRIMARY, "modEventReport"));
    assert_eq!(
        (did.as_str(), path.as_str()),
        (AUTHOR, ""),
        "the author's account"
    );
    assert_eq!(
        comment.as_deref(),
        Some(umbrae_report_comment(Some("please look")).as_str())
    );
    let (event_id, stored): (i64, String) =
        sqlx::query_as("SELECT event_id, uri FROM umbrae_evidence")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (event_id, stored.as_str()),
        (done.report_event, uri.as_str())
    );
    // The report opened it, by its evidence; the escalation did not.
    assert_eq!(
        crate::testing::fixtures::opened_posts(&pool).await,
        [(done.report_event, uri.clone(), "evidence".to_owned())]
    );
    // E5 alone read the post, by POST.
    assert_eq!(h.index.umbrae_calls.lock().unwrap().len(), 1);
}

/// A build or a labeler that is not Umbrae flags nothing.
#[crate::testing::cairn_test]
async fn only_an_umbrae_labeler_flags(pool: PgPool) {
    let id = umbrae_labeler(&pool).await;
    let h = flag_intake(&pool, UmbraePosts::Read);
    let plain = Labelers::new(
        "did:web:mod.example",
        Arc::new(SigningKey::from_bytes([7; 32])),
        "did:web:labels-kryphocron.mod.example",
        Arc::new(SigningKey::from_bytes([9; 32])),
    );
    let background = Index::default();
    let e = h
        .file_flag(
            &flag(id, Subject::record(POST).unwrap()),
            &plain,
            &background,
            deadline(),
        )
        .await
        .unwrap_err();
    assert_eq!(e.body().message.as_deref(), Some("labeler not available"));
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        0
    );
}
