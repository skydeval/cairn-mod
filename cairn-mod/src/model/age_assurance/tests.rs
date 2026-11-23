//! Age assurance: the fold's precedence, the stored payload, and the purge
//! against the audit chain.

use serde_json::json;
use sqlx::PgPool;

use super::*;
use crate::db::audit::{self, LinkFault};
use crate::model::events::{Event, EventType, write_event};
use crate::model::subject::Subject;

const DID: &str = "did:plc:ageaccountzaaaaaaaaaaaaa";
const MOD: &str = "did:plc:agemodzaaaaaaaaaaaaaaaaa";
const FLOW: &str = "did:plc:ageflowzaaaaaaaaaaaaaaaa";

fn attempt(status: &str, id: &str) -> Attempt {
    Attempt {
        status: status.into(),
        created_at: "2026-11-01T10:00:00.000Z".into(),
        attempt_id: id.into(),
        access: Some("full".into()),
        init_ip: Some("192.0.2.1".into()),
        init_ua: Some("UA-INIT".into()),
        complete_ip: Some("192.0.2.2".into()),
        complete_ua: None,
    }
}

/// Ozone's precedence: an attempt yields to a moderator's state until the
/// moderator resets it; a purge clears both.
#[test]
fn the_fold_is_ozones() {
    let mut state = UNKNOWN.to_owned();
    let mut by = None;
    fold_state(&mut state, &mut by, Fold::Attempt("pending"));
    assert_eq!((state.as_str(), by.as_deref()), ("pending", Some(BY_USER)));
    fold_state(&mut state, &mut by, Fold::Override("blocked"));
    assert_eq!((state.as_str(), by.as_deref()), ("blocked", Some(BY_ADMIN)));
    // The user flow cannot undo a moderator's state...
    fold_state(&mut state, &mut by, Fold::Attempt("assured"));
    assert_eq!((state.as_str(), by.as_deref()), ("blocked", Some(BY_ADMIN)));
    // ...until a moderator resets it.
    fold_state(&mut state, &mut by, Fold::Override(RESET));
    fold_state(&mut state, &mut by, Fold::Attempt("assured"));
    assert_eq!((state.as_str(), by.as_deref()), ("assured", Some(BY_USER)));
    fold_state(&mut state, &mut by, Fold::Purge);
    assert_eq!((state.as_str(), by.as_deref()), (UNKNOWN, None));
    // A sixth value is stored, cut at 64 bytes on a character boundary.
    let long = "é".repeat(40);
    fold_state(&mut state, &mut by, Fold::Attempt(&long));
    assert_eq!(state.len(), 64);
    assert!(long.starts_with(&state));
}

/// The payload keys Ozone's `meta` keys, an empty field left out; the
/// commitment depends on the salt and on every field.
#[test]
fn the_payload_and_its_commitment() {
    let a = attempt("assured", "");
    let p = a.payload();
    assert_eq!(
        p,
        json!({"status": "assured", "createdAt": "2026-11-01T10:00:00.000Z", "access": "full",
               "initIp": "192.0.2.1", "initUa": "UA-INIT", "completeIp": "192.0.2.2"})
    );
    assert_eq!(
        Attempt::from_payload(&p).init_ua.as_deref(),
        Some("UA-INIT")
    );
    let salt = [7_u8; 32];
    assert_eq!(commitment(&salt, &p), commitment(&salt, &p));
    assert_ne!(commitment(&salt, &p), commitment(&[8_u8; 32], &p));
    let mut edited = p.clone();
    edited["initIp"] = "192.0.2.9".into();
    assert_ne!(commitment(&salt, &p), commitment(&salt, &edited));
    // The checks name the field, never its value.
    let mut bad = attempt("assured", "a");
    bad.created_at = "yesterday".into();
    assert_eq!(
        bad.check().unwrap_err().body().message.as_deref(),
        Some("createdAt must be a datetime")
    );
    let mut nul = attempt("assured", "a");
    nul.init_ua = Some("x\0y".into());
    assert_eq!(
        nul.check().unwrap_err().body().message.as_deref(),
        Some("initUa may not hold U+0000")
    );
}

async fn write(pool: &PgPool, ev: &Event) -> i64 {
    let mut tx = crate::db::OrderedTx::begin(pool).await.unwrap();
    let id = write_event(&mut tx, ev).await.unwrap().event_id;
    tx.commit().await.unwrap();
    id
}

fn attempt_event(labeler: i64, a: Attempt) -> Event {
    let mut ev = Event::new(
        EventType::AgeAssurance,
        Subject::account(DID).unwrap(),
        FLOW,
    );
    ev.age_attempt = Some(a);
    ev.labeler_id = labeler;
    ev
}

fn purge_event(labeler: i64) -> Event {
    let mut ev = Event::new(
        EventType::AgeAssurancePurge,
        Subject::account(DID).unwrap(),
        MOD,
    );
    ev.comment = Some("requested by the account".into());
    ev.labeler_id = labeler;
    ev
}

async fn details(pool: &PgPool) -> Vec<(i64, i64)> {
    sqlx::query_as("SELECT event_id, labeler_id FROM age_assurance_detail ORDER BY event_id")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// An attempt's fields go to its salted detail row, never into `meta`;
/// the event carries the commitment and the chain verifies. A purge on one
/// labeler deletes that labeler's details (payload and salt), marks its
/// events, folds the state back to `unknown`, and leaves the chain clean
/// and the other labeler's details alone. An edited payload and a detail
/// gone without a purge are each reported at their event.
#[crate::testing::cairn_test]
async fn the_purge_keeps_the_chain(pool: PgPool) {
    let l2 = crate::testing::labelers::second_moderation_labeler(&pool).await;
    let a1 = write(&pool, &attempt_event(1, attempt("assured", "a1"))).await;
    let a2 = write(&pool, &attempt_event(1, attempt("pending", "a2"))).await;
    let other = write(&pool, &attempt_event(l2, attempt("assured", "b1"))).await;

    let (meta, commitment_len): (serde_json::Value, Option<i32>) = sqlx::query_as(
        "SELECT meta, octet_length(detail_commitment) FROM moderation_event WHERE id = $1",
    )
    .bind(a1)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(meta, json!({}), "no attempt field in meta");
    assert_eq!(commitment_len, Some(32));
    assert_eq!(details(&pool).await, [(a1, 1), (a2, 1), (other, l2)]);
    let report = audit::verify(&pool).await.unwrap();
    assert!(report.is_clean(), "{report:?}");

    let mut c = pool.acquire().await.unwrap();
    let acct = Subject::account(DID).unwrap();
    let s = crate::model::events::read_status(&mut c, 1, &acct)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            s.age_assurance_state.as_str(),
            s.age_assurance_updated_by.as_deref()
        ),
        ("pending", Some(BY_USER))
    );

    let purge = write(&pool, &purge_event(1)).await;
    assert_eq!(details(&pool).await, [(other, l2)], "only labeler 1's");
    let marked: Vec<(i64, Option<i64>)> = sqlx::query_as(
        "SELECT id, detail_purged_by FROM moderation_event
         WHERE action = 'ageAssuranceEvent' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        marked,
        [(a1, Some(purge)), (a2, Some(purge)), (other, None)]
    );
    let s = crate::model::events::read_status(&mut c, 1, &acct)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (s.age_assurance_state.as_str(), s.age_assurance_updated_by),
        (UNKNOWN, None)
    );
    let s2 = crate::model::events::read_status(&mut c, l2, &acct)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        s2.age_assurance_state, "assured",
        "the other labeler's state stays"
    );
    let report = audit::verify(&pool).await.unwrap();
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(report.purged_details, 2);

    // An edited payload, then a detail gone with no purge.
    sqlx::query(
        "UPDATE age_assurance_detail SET payload = jsonb_set(payload, '{initIp}', '\"192.0.2.9\"')
         WHERE event_id = $1",
    )
    .bind(other)
    .execute(&pool)
    .await
    .unwrap();
    let report = audit::verify(&pool).await.unwrap();
    assert!(
        report
            .broken
            .iter()
            .any(|b| (b.id, b.fault, b.labeler_id) == (other, LinkFault::DetailMismatch, l2)),
        "{report:?}"
    );
    sqlx::query("DELETE FROM age_assurance_detail WHERE event_id = $1")
        .bind(other)
        .execute(&pool)
        .await
        .unwrap();
    let report = audit::verify(&pool).await.unwrap();
    assert_eq!(report.broken.len(), 1, "{report:?}");
    assert_eq!(report.broken[0].fault, LinkFault::DetailMissing);
    assert_eq!(report.broken[0].id, other);
}

/// The events refuse a subject that is not an account, a missing field
/// and an override or purge without a comment, writing nothing.
#[test]
fn the_events_check_their_fields() {
    let post = Subject::record(&format!("at://{DID}/app.bsky.feed.post/3kpost")).unwrap();
    let mut ev = Event::new(EventType::AgeAssurance, post, FLOW);
    ev.age_attempt = Some(attempt("assured", "a"));
    assert_eq!(
        ev.validate().unwrap_err().body().message.as_deref(),
        Some(INVALID_SUBJECT)
    );
    let account = Subject::account(DID).unwrap();
    let ev = Event::new(EventType::AgeAssurance, account.clone(), FLOW);
    assert!(ev.validate().is_err(), "no fields");
    let mut ov = Event::new(EventType::AgeAssuranceOverride, account.clone(), MOD);
    ov.age_override = Some(Override {
        status: "blocked".into(),
        access: None,
    });
    assert!(ov.validate().is_err(), "no comment");
    ov.comment = Some("c".into());
    assert!(ov.validate().is_ok());
    let mut purge = Event::new(EventType::AgeAssurancePurge, account, MOD);
    purge.comment = Some(String::new());
    assert!(purge.validate().is_err(), "an empty comment");
}
