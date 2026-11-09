//! The inbox over HTTP: the preview rule, cursors, and reads that write
//! nothing.

use serde_json::Value;
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::model::events::{Event, EventType, write_event};
use crate::model::subject::Subject;
use crate::xrpc::compat_tests::fingerprint;
use crate::xrpc::tests::{Env, env};

pub(crate) const AUTHOR: &str = "did:plc:inboxauthor";
pub(crate) const MOD: &str = "did:plc:inboxmod";

pub(crate) fn post(n: u32) -> Subject {
    Subject::record(&format!("at://{AUTHOR}/app.bsky.feed.post/{n}")).unwrap()
}

/// Write `ev` through the common event path, committed.
pub(crate) async fn write(pool: &PgPool, ev: &Event) -> i64 {
    let mut tx = crate::db::OrderedTx::begin(pool).await.unwrap();
    if let Some(uri) = ev.subject.uri() {
        tx.lock_uri(&uri).await.unwrap();
    }
    let w = write_event(&mut tx, ev).await.unwrap();
    tx.commit().await.unwrap();
    w.event_id
}

/// A takedown of the author's post `n`.
pub(crate) async fn take_down(pool: &PgPool, n: u32) -> i64 {
    let mut ev = Event::new(EventType::Takedown, post(n), MOD);
    ev.subject_cid = Some(format!("bafyreipost{n}"));
    write(pool, &ev).await
}

/// Every inbox read endpoint with a query that succeeds for `AUTHOR`.
fn reads() -> Vec<(&'static str, String)> {
    let uri: String =
        url::form_urlencoded::byte_serialize(post(1).uri().unwrap().as_bytes()).collect();
    vec![
        (LIST_ACTIONED_SUBJECTS, String::new()),
        (GET_ACTIONED_SUBJECT, format!("subject={uri}")),
        (GET_UNREAD_COUNT, String::new()),
        (GET_ACCOUNT_STATUS, String::new()),
    ]
}

async fn status_of(e: &Env, nsid: &str, q: &str, who: &crate::auth::service::tests::Issuer) -> u16 {
    e.get(nsid, q, Some(who)).await.0
}

/// The preview matrix (S3-05): a non-member's preview of another DID is
/// `403 Forbidden` ("Unauthorized"), their own DID is fine, a triage
/// member may preview, and a disabled member is a non-member.
#[sqlx::test]
async fn the_preview_rule(pool: PgPool) {
    let e = env(&pool).await;
    take_down(&pool, 1).await;
    let author = e.issuer(AUTHOR);
    let stranger = e.issuer("did:plc:stranger");
    let triage = e.member("did:plc:triage", Role::Triage).await;
    let gone = e.member("did:plc:gone", Role::Admin).await;
    sqlx::query("UPDATE member SET disabled = true WHERE did = 'did:plc:gone'")
        .execute(&pool)
        .await
        .unwrap();
    for (nsid, q) in reads() {
        let own = format!("{q}&did={AUTHOR}");
        assert_eq!(status_of(&e, nsid, &own, &author).await, 200, "{nsid} own");
        let (status, v) = e.get(nsid, &own, Some(&stranger)).await;
        assert_eq!(status, 403, "{nsid} stranger");
        assert_eq!(v["error"], "Forbidden");
        assert_eq!(v["message"], "Unauthorized");
        assert_eq!(
            status_of(&e, nsid, &own, &triage).await,
            200,
            "{nsid} triage"
        );
        assert_eq!(
            status_of(&e, nsid, &own, &gone).await,
            403,
            "{nsid} disabled"
        );
    }
    // The triage preview reads the author's data, not the member's.
    let (_, v) = e
        .get(
            LIST_ACTIONED_SUBJECTS,
            &format!("did={AUTHOR}"),
            Some(&triage),
        )
        .await;
    assert_eq!(v["subjects"].as_array().map(Vec::len), Some(1));
    let (_, v) = e.get(LIST_ACTIONED_SUBJECTS, "", Some(&triage)).await;
    assert_eq!(v["subjects"], Value::Array(Vec::new()));
}

/// A cursor that does not parse is `400 InvalidRequest` ("Invalid cursor").
#[sqlx::test]
async fn a_malformed_cursor_is_refused(pool: PgPool) {
    let e = env(&pool).await;
    take_down(&pool, 1).await;
    let author = e.issuer(AUTHOR);
    for (nsid, q) in reads().into_iter().take(2) {
        let (status, v) = e
            .get(nsid, &format!("{q}&cursor=nope"), Some(&author))
            .await;
        assert_eq!(status, 400, "{nsid}");
        assert_eq!(v["error"], "InvalidRequest");
        assert_eq!(v["message"], "Invalid cursor");
    }
}

/// No read path writes a row: every table's content is the same after
/// every read endpoint, the author's own reads and a member's previews.
#[sqlx::test]
async fn reads_write_nothing(pool: PgPool) {
    let e = env(&pool).await;
    take_down(&pool, 1).await;
    let author = e.issuer(AUTHOR);
    let triage = e.member("did:plc:triage", Role::Triage).await;
    let before = fingerprint(&pool).await;
    for (nsid, q) in reads() {
        assert_eq!(status_of(&e, nsid, &q, &author).await, 200, "{nsid}");
        let preview = format!("{q}&did={AUTHOR}&unknownParam=1");
        assert_eq!(status_of(&e, nsid, &preview, &triage).await, 200, "{nsid}");
    }
    // jti_seen records each service token; nothing else changes.
    let after: Vec<_> = fingerprint(&pool)
        .await
        .into_iter()
        .filter(|(t, _)| t != "jti_seen")
        .collect();
    let before: Vec<_> = before
        .into_iter()
        .filter(|(t, _)| t != "jti_seen")
        .collect();
    assert_eq!(after, before);
}

pub(crate) fn account() -> Subject {
    Subject::account(AUTHOR).unwrap()
}

/// `getAccountStatus` (S3-06): each standing from the account row, the
/// epoch with no row, `expiresAt` during a running suspension only.
#[sqlx::test]
async fn account_status(pool: PgPool) {
    let e = env(&pool).await;
    let author = e.issuer(AUTHOR);
    let get = || async { e.get(GET_ACCOUNT_STATUS, "", Some(&author)).await.1 };
    let v = get().await;
    assert_eq!(v["standing"], "good");
    assert_eq!(v["updatedAt"], "1970-01-01T00:00:00.000Z");
    assert_eq!(v["src"], "did:web:mod.example");
    assert!(v.get("expiresAt").is_none());
    // A record takedown leaves the account in good standing.
    take_down(&pool, 1).await;
    assert_eq!(get().await["standing"], "good");
    let mut mute = Event::new(EventType::Mute, account(), MOD);
    mute.duration_in_hours = Some(1);
    write(&pool, &mute).await;
    let v = get().await;
    assert_eq!(v["standing"], "warning");
    assert_ne!(v["updatedAt"], "1970-01-01T00:00:00.000Z");
    let mut suspend = Event::new(EventType::Takedown, account(), MOD);
    suspend.duration_in_hours = Some(48);
    write(&pool, &suspend).await;
    let v = get().await;
    assert_eq!(v["standing"], "atRisk");
    let until: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "SELECT suspend_until FROM moderation_subject_status WHERE did = $1 AND record_path = ''",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(v["expiresAt"], time::serve(until));
    // Past suspend_until, still taken down until the reverser runs.
    sqlx::query(
        "UPDATE moderation_subject_status SET suspend_until = clock_timestamp() - interval '1 minute'
         WHERE did = $1 AND record_path = ''",
    )
    .bind(AUTHOR)
    .execute(&pool)
    .await
    .unwrap();
    let v = get().await;
    assert_eq!(v["standing"], "atRisk");
    assert!(v.get("expiresAt").is_none());
    write(
        &pool,
        &Event::new(EventType::ReverseTakedown, account(), MOD),
    )
    .await;
    write(&pool, &Event::new(EventType::Unmute, account(), MOD)).await;
    assert_eq!(get().await["standing"], "good");
}

/// Expiry on the database clock with the host clock skewed.
#[sqlx::test]
async fn standing_on_a_skewed_host(pool: PgPool) {
    let url = crate::testing::db_url(&pool).await;
    for offset in crate::testing::skew::SKEWS {
        sqlx::query("TRUNCATE moderation_subject_status")
            .execute(&pool)
            .await
            .unwrap();
        crate::testing::skew::run_skewed("xrpc::inbox::tests::standing_child", offset, &url);
    }
}

#[tokio::test]
#[ignore = "run by standing_on_a_skewed_host in a child process"]
async fn standing_child() {
    use crate::testing::skew;
    let Some((url, offset)) = skew::child_env() else {
        return;
    };
    let pool = crate::db::connect(&url).await.unwrap();
    skew::assert_skewed(&pool, offset).await;
    // Ends two minutes away on the database clock: inside the skew either
    // way, so the host clock would read each one wrong.
    sqlx::query(
        "INSERT INTO moderation_subject_status
             (did, record_path, review_state, takendown, suspend_until, mute_until,
              created_at, updated_at)
         VALUES ('did:plc:susp', '', 'none', false, clock_timestamp() + interval '2 minutes',
                 NULL, clock_timestamp(), clock_timestamp()),
                ('did:plc:muted', '', 'none', false, NULL,
                 clock_timestamp() - interval '2 minutes', clock_timestamp(), clock_timestamp())",
    )
    .execute(&pool)
    .await
    .unwrap();
    let now = crate::xrpc::compat::db_now(&pool).await.unwrap();
    let v = status::account_status(&pool, "did:web:x", "did:plc:susp", now)
        .await
        .unwrap();
    assert_eq!(v["standing"], "atRisk");
    assert!(v.get("expiresAt").is_some());
    let v = status::account_status(&pool, "did:web:x", "did:plc:muted", now)
        .await
        .unwrap();
    assert_eq!(v["standing"], "good");
    skew::ok();
}
