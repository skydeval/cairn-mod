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

pub(crate) const AUTHOR: &str = "did:plc:inboxauthorzaaaaaaaaaaaa";
pub(crate) const MOD: &str = "did:plc:inboxmodzaaaaaaaaaaaaaaa";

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
        (LIST_NOTIFICATIONS, String::new()),
        (GET_NOTIFICATION_PREFERENCES, String::new()),
        (LIST_REPORTS, String::new()),
    ]
}

async fn status_of(e: &Env, nsid: &str, q: &str, who: &crate::auth::service::tests::Issuer) -> u16 {
    e.get(nsid, q, Some(who)).await.0
}

/// The preview matrix: a non-member's preview of another DID is
/// `403 Forbidden` ("Unauthorized"), their own DID is fine, a triage
/// member may preview, and a disabled member is a non-member.
#[crate::testing::cairn_test]
async fn the_preview_rule(pool: PgPool) {
    let e = env(&pool).await;
    take_down(&pool, 1).await;
    let author = e.issuer(AUTHOR);
    let stranger = e.issuer("did:plc:strangerzaaaaaaaaaaaaaaa");
    let triage = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let gone = e
        .member("did:plc:gonezaaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    sqlx::query("UPDATE member SET disabled = true WHERE did = 'did:plc:gonezaaaaaaaaaaaaaaaaaaa'")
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
#[crate::testing::cairn_test]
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
#[crate::testing::cairn_test]
async fn reads_write_nothing(pool: PgPool) {
    let e = env(&pool).await;
    take_down(&pool, 1).await;
    let author = e.issuer(AUTHOR);
    let triage = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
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

/// `getAccountStatus`: each standing from the account row, the
/// epoch with no row, `expiresAt` for a suspension only, also past its end.
#[crate::testing::cairn_test]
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
    let ended: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "SELECT suspend_until FROM moderation_subject_status WHERE did = $1 AND record_path = ''",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    let v = get().await;
    assert_eq!(v["standing"], "atRisk");
    // Still a suspension, not a permanent takedown, until it is reversed.
    let suspended = serde_json::json!({"state": "suspended", "expiresAt": time::serve(ended)});
    assert_eq!(v["enforcement"], suspended);
    assert_eq!(v["expiresAt"], time::serve(ended));
    let (_, d) = e
        .get(GET_ACTIONED_SUBJECT, &subject_q(AUTHOR), Some(&author))
        .await;
    assert_eq!(d["enforcement"]["state"], "suspended");
    assert_eq!(d["enforcement"]["expiresAt"], time::serve(ended));
    write(
        &pool,
        &Event::new(EventType::ReverseTakedown, account(), MOD),
    )
    .await;
    write(&pool, &Event::new(EventType::Unmute, account(), MOD)).await;
    let v = get().await;
    assert_eq!(v["standing"], "good");
    assert_eq!(v["enforcement"], serde_json::json!({"state": "none"}));
    // Strikes show as a yes or no, never as a count.
    assert_eq!(v["hasActiveStrikes"], false);
    sqlx::query(
        "INSERT INTO account_strike (did, active_strike_count, total_strike_count)
         VALUES ($1, 2, 2)",
    )
    .bind(AUTHOR)
    .execute(&pool)
    .await
    .unwrap();
    let v = get().await;
    assert_eq!(v["hasActiveStrikes"], true);
    assert_eq!(v["standing"], "good", "below every threshold");
}

/// An actioned account carries the handle and profile cairn has stored, and
/// no `account` with neither.
#[crate::testing::cairn_test]
async fn an_account_shows_who_it_is(pool: PgPool) {
    use serde_json::json;
    let e = env(&pool).await;
    let author = e.issuer(AUTHOR);
    write(&pool, &Event::new(EventType::Takedown, account(), MOD)).await;
    let get = || async {
        e.get(GET_ACTIONED_SUBJECT, &subject_q(AUTHOR), Some(&author))
            .await
            .1
    };
    assert!(get().await.get("account").is_none());
    let handle = |h: &'static str| {
        sqlx::query(
            "INSERT INTO stored_did_document (did, document, handle, resolved_at)
             VALUES ($1, '{}', $2, clock_timestamp())
             ON CONFLICT (did) DO UPDATE SET handle = EXCLUDED.handle",
        )
        .bind(AUTHOR)
        .bind(h)
        .execute(&pool)
    };
    handle("handle.invalid").await.unwrap();
    assert!(get().await.get("account").is_none());
    handle("author.example").await.unwrap();
    assert_eq!(get().await["account"], json!({"handle": "author.example"}));
    let profile = json!({"$type": "app.bsky.actor.profile", "displayName": "An author"});
    let uri = format!("at://{AUTHOR}/app.bsky.actor.profile/self");
    stored(&pool, &uri, &profile, true).await;
    assert_eq!(
        get().await["account"],
        json!({"handle": "author.example", "profile": profile})
    );
}

/// Expiry on the database clock with the host clock skewed.
#[crate::testing::cairn_test]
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
         VALUES ('did:plc:suspzaaaaaaaaaaaaaaaaaaa', '', 'none', false, clock_timestamp() + interval '2 minutes',
                 NULL, clock_timestamp(), clock_timestamp()),
                ('did:plc:mutedzaaaaaaaaaaaaaaaaaa', '', 'none', false, NULL,
                 clock_timestamp() - interval '2 minutes', clock_timestamp(), clock_timestamp())",
    )
    .execute(&pool)
    .await
    .unwrap();
    let now = crate::xrpc::compat::db_now(&pool).await.unwrap();
    let v = status::account_status(
        &pool,
        1,
        "did:web:x",
        "did:plc:suspzaaaaaaaaaaaaaaaaaaa",
        now,
    )
    .await
    .unwrap();
    assert_eq!(v["standing"], "atRisk");
    assert!(v.get("expiresAt").is_some());
    let v = status::account_status(
        &pool,
        1,
        "did:web:x",
        "did:plc:mutedzaaaaaaaaaaaaaaaaaa",
        now,
    )
    .await
    .unwrap();
    assert_eq!(v["standing"], "good");
    skew::ok();
}

/// A `reports` notification for `did`, as the report-activity producer
/// writes one.
pub(crate) async fn report_note(pool: &PgPool, did: &str, key: &str) {
    sqlx::query(
        "INSERT INTO inbox_notification (recipient_did, reason, section, target, source_key, created_at)
         VALUES ($1, 'reportResolved', 'reports',
                 '{\"$type\": \"tools.ozone.inbox.defs#reportRef\", \"reportId\": 1}', $2,
                 clock_timestamp())",
    )
    .bind(did)
    .bind(key)
    .execute(pool)
    .await
    .unwrap();
}

async fn seen_rows(pool: &PgPool, did: &str) -> Vec<(String, chrono::DateTime<chrono::Utc>)> {
    sqlx::query_as("SELECT section, seen_at FROM inbox_seen WHERE did = $1 ORDER BY section")
        .bind(did)
        .fetch_all(pool)
        .await
        .unwrap()
}

/// Watermarks per section, never moved back, a future
/// `seenAt` clamped, an echoed `createdAt` marks its notification read, and
/// the counts equal the `unreadOnly` lists.
#[crate::testing::cairn_test]
async fn seen_markers_and_unread_counts(pool: PgPool) {
    use serde_json::json;
    let e = env(&pool).await;
    let author = e.issuer(AUTHOR);
    take_down(&pool, 1).await;
    take_down(&pool, 2).await;
    report_note(&pool, AUTHOR, "r1").await;
    let counts = |q: &'static str| {
        let e = &e;
        let author = &author;
        async move { e.get(GET_UNREAD_COUNT, q, Some(author)).await.1 }
    };
    assert_eq!(
        counts("").await["unreadCounts"],
        json!({"total": 3, "reports": 1, "subjects": 2, "accountStatus": 0})
    );
    assert_eq!(
        counts("section=subjects").await["unreadCounts"],
        json!({"total": 2})
    );
    assert_eq!(
        e.get(GET_UNREAD_COUNT, "section=x", Some(&author)).await.0,
        400
    );
    let (s, v) = e
        .post(
            UPDATE_SEEN,
            &json!({"sections": ["subjects"]}),
            Some(&author),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let first = v["seenAt"].as_str().unwrap().to_owned();
    assert_eq!(
        counts("").await["unreadCounts"],
        json!({"total": 1, "reports": 1, "subjects": 0, "accountStatus": 0})
    );
    // A past seenAt does not move the watermark back.
    let (_, v) = e
        .post(
            UPDATE_SEEN,
            &json!({"sections": ["subjects"], "seenAt": "2020-01-01T00:00:00.000Z"}),
            Some(&author),
        )
        .await;
    assert_eq!(v["seenAt"], first.as_str());
    // A future one is clamped to the database clock's now.
    let (_, v) = e
        .post(
            UPDATE_SEEN,
            &json!({"sections": ["reports", "subjects"], "seenAt": "2999-01-01T00:00:00.000Z"}),
            Some(&author),
        )
        .await;
    let now = crate::xrpc::compat::db_now(&pool).await.unwrap();
    let rows = seen_rows(&pool, AUTHOR).await;
    assert_eq!(rows.len(), 2);
    for (_, t) in &rows {
        assert!(*t <= now, "clamped");
        assert_eq!(*t, time::ms(*t), "stored at ms");
    }
    assert_eq!(v["seenAt"], time::serve(rows[0].1.min(rows[1].1)));
    // A new action stays unread; echoing its createdAt marks it read.
    take_down(&pool, 3).await;
    let (_, v) = e
        .get(
            LIST_NOTIFICATIONS,
            "section=subjects&unreadOnly=true",
            Some(&author),
        )
        .await;
    let unread = v["notifications"].as_array().unwrap().clone();
    assert_eq!(unread.len(), 1);
    assert_eq!(unread[0]["isRead"], false);
    assert_eq!(counts("").await["unreadCounts"]["subjects"], unread.len());
    let created = unread[0]["createdAt"].as_str().unwrap();
    e.post(
        UPDATE_SEEN,
        &json!({"sections": ["subjects"], "seenAt": created}),
        Some(&author),
    )
    .await;
    let (_, v) = e
        .get(LIST_NOTIFICATIONS, "section=subjects", Some(&author))
        .await;
    let all = v["notifications"].as_array().unwrap();
    assert_eq!(all.len(), 3);
    assert!(all.iter().all(|n| n["isRead"] == true), "{v}");
    assert_eq!(counts("").await["unreadCounts"]["total"], 0);
    // Filters, order and the cursor.
    let (_, v) = e
        .get(
            LIST_NOTIFICATIONS,
            "reasons=reportResolved&limit=1",
            Some(&author),
        )
        .await;
    assert_eq!(v["notifications"].as_array().map(Vec::len), Some(1));
    assert!(v.get("cursor").is_none());
    let (_, v) = e.get(LIST_NOTIFICATIONS, "limit=2", Some(&author)).await;
    let page: Vec<i64> = v["notifications"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["id"].as_i64().unwrap())
        .collect();
    assert!(page[0] > page[1], "newest first");
    let c = v["cursor"].as_str().unwrap();
    let (_, v) = e
        .get(
            LIST_NOTIFICATIONS,
            &format!("limit=10&cursor={c}"),
            Some(&author),
        )
        .await;
    assert_eq!(v["notifications"].as_array().map(Vec::len), Some(2));
    // Sections: none, a bad one.
    assert_eq!(
        e.post(UPDATE_SEEN, &json!({"sections": []}), Some(&author))
            .await
            .0,
        400
    );
    let (s, v) = e
        .post(
            UPDATE_SEEN,
            &json!({"sections": ["subjects", "nope"]}),
            Some(&author),
        )
        .await;
    assert_eq!((s, v["message"].as_str()), (400, Some("Invalid section")));
}

/// A preview moves no watermark and changes no preference;
/// `updateSeen` and `put` act on the caller only; defaults, a partial put
/// and an empty put.
#[crate::testing::cairn_test]
async fn previews_and_preferences(pool: PgPool) {
    use serde_json::json;
    let e = env(&pool).await;
    let author = e.issuer(AUTHOR);
    let triage = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    take_down(&pool, 1).await;
    let (_, v) = e.get(GET_NOTIFICATION_PREFERENCES, "", Some(&author)).await;
    assert_eq!(
        v,
        json!({"preferences": {"reports": true, "account": true, "labels": true}})
    );
    let (s, v) = e
        .post(
            PUT_NOTIFICATION_PREFERENCES,
            &json!({"labels": false}),
            Some(&author),
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(
        v,
        json!({"preferences": {"reports": true, "account": true, "labels": false}})
    );
    let (_, v) = e
        .post(
            PUT_NOTIFICATION_PREFERENCES,
            &json!({"reports": false}),
            Some(&author),
        )
        .await;
    assert_eq!(
        v["preferences"],
        json!({"reports": false, "account": true, "labels": false})
    );
    assert_eq!(
        e.get(GET_NOTIFICATION_PREFERENCES, "", Some(&author))
            .await
            .1["preferences"],
        json!({"reports": false, "account": true, "labels": false})
    );
    assert_eq!(
        e.post(PUT_NOTIFICATION_PREFERENCES, &json!({}), Some(&author))
            .await
            .0,
        400
    );
    // The member's preview reads the author's; the member's own writes
    // never touch the author's rows, whatever `did` they carry.
    let q = format!("did={AUTHOR}");
    assert_eq!(
        e.get(GET_NOTIFICATION_PREFERENCES, &q, Some(&triage))
            .await
            .1["preferences"]["reports"],
        false
    );
    let (_, v) = e.get(GET_UNREAD_COUNT, &q, Some(&triage)).await;
    assert_eq!(v["unreadCounts"]["subjects"], 1);
    e.post(
        UPDATE_SEEN,
        &json!({"sections": ["subjects"], "did": AUTHOR}),
        Some(&triage),
    )
    .await;
    e.post(
        PUT_NOTIFICATION_PREFERENCES,
        &json!({"account": false, "did": AUTHOR}),
        Some(&triage),
    )
    .await;
    assert!(seen_rows(&pool, AUTHOR).await.is_empty());
    assert_eq!(
        seen_rows(&pool, "did:plc:triagezaaaaaaaaaaaaaaaaa")
            .await
            .len(),
        1
    );
    assert_eq!(
        e.get(GET_NOTIFICATION_PREFERENCES, "", Some(&author))
            .await
            .1["preferences"]["account"],
        true
    );
    let (_, v) = e.get(GET_UNREAD_COUNT, "", Some(&author)).await;
    assert_eq!(
        v["unreadCounts"]["subjects"], 1,
        "the preview moved nothing"
    );
}

/// "Mark all read" then a new takedown leaves it unread, and an
/// echoed `createdAt` marks it read, with the host clock 5 minutes ahead,
/// then behind.
#[crate::testing::cairn_test]
async fn seen_on_a_skewed_host(pool: PgPool) {
    let url = crate::testing::db_url(&pool).await;
    for offset in crate::testing::skew::SKEWS {
        sqlx::query(
            "TRUNCATE moderation_event, moderation_subject_status, inbox_notification, inbox_seen,
                      tracked_account CASCADE",
        )
        .execute(&pool)
        .await
        .unwrap();
        crate::testing::skew::run_skewed("xrpc::inbox::tests::seen_child", offset, &url);
    }
}

#[tokio::test]
#[ignore = "run by seen_on_a_skewed_host in a child process"]
async fn seen_child() {
    use crate::testing::skew;
    let Some((url, offset)) = skew::child_env() else {
        return;
    };
    let pool = crate::db::connect(&url).await.unwrap();
    skew::assert_skewed(&pool, offset).await;
    let all = br#"{"sections": ["reports", "subjects", "accountStatus"]}"#;
    notifications::update_seen_as(&pool, AUTHOR, all)
        .await
        .unwrap();
    take_down(&pool, 1).await;
    let (_, subjects, _) = notifications::unread_counts(&pool, &[1], AUTHOR)
        .await
        .unwrap();
    assert_eq!(subjects, 1, "a takedown after mark-all-read is unread");
    let p = crate::xrpc::moderation::Params::parse(Some("section=subjects"));
    let v = notifications::list(&pool, &[1], AUTHOR, &p).await.unwrap();
    let n = &v["notifications"][0];
    assert_eq!(n["isRead"], false);
    let body = format!(
        r#"{{"sections": ["subjects"], "seenAt": "{}"}}"#,
        n["createdAt"].as_str().unwrap()
    );
    notifications::update_seen_as(&pool, AUTHOR, body.as_bytes())
        .await
        .unwrap();
    let (_, subjects, _) = notifications::unread_counts(&pool, &[1], AUTHOR)
        .await
        .unwrap();
    assert_eq!(subjects, 0, "the echoed createdAt marks it read");
    skew::ok();
}

/// A label row on `uri` by the public labeler, expiring at `exp`.
async fn label_row(
    pool: &PgPool,
    uri: &str,
    val: &str,
    exp: Option<chrono::DateTime<chrono::Utc>>,
) {
    let now = crate::xrpc::compat::db_now(pool).await.unwrap();
    let mut f = crate::testing::LabelFixture::new("did:web:mod.example", uri, val, now);
    if let Some(t) = exp {
        f = f.expires(t);
    }
    f.insert(pool).await;
}

fn by_uri(v: &Value) -> std::collections::HashMap<String, Value> {
    v["subjects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            let k = s["subject"]["uri"]
                .as_str()
                .or(s["subject"]["did"].as_str())
                .unwrap()
                .to_owned();
            (k, s.clone())
        })
        .collect()
}

/// A takedown, a label and a 48-hour suspension list with
/// their action types and enforcement; a negation lists as `labelRemoved`
/// and stamps `reversedAt`; `actionView.expiresAt` equals the
/// enforcement's; a reported-only subject is not listed.
#[crate::testing::cairn_test]
async fn the_author_inbox(pool: PgPool) {
    use serde_json::json;
    let e = env(&pool).await;
    let author = e.issuer(AUTHOR);
    take_down(&pool, 1).await;
    let p2 = post(2).uri().unwrap();
    crate::xrpc::compat_tests::label_event(&e, &p2, Some("bafyreipost2"), &["spam"], &[]).await;
    let mut suspend = Event::new(EventType::Takedown, account(), MOD);
    suspend.duration_in_hours = Some(48);
    suspend.target_services = Some("appview".into());
    write(&pool, &suspend).await;
    let mut report = Event::new(
        EventType::Report,
        post(3),
        "did:plc:someonezaaaaaaaaaaaaaaaa",
    );
    report.report_type = Some("tools.ozone.report.defs#reasonMisleadingSpam".into());
    write(&pool, &report).await;
    let (_, v) = e.get(LIST_ACTIONED_SUBJECTS, "", Some(&author)).await;
    let m = by_uri(&v);
    assert_eq!(m.len(), 3, "{v}");
    let p1 = &m[&post(1).uri().unwrap()];
    assert_eq!(p1["latestAction"]["type"], "contentRemoved");
    assert_eq!(
        p1["enforcement"],
        json!({"state": "removed", "scope": "network"})
    );
    assert_eq!(
        p1["appeal"],
        json!({"state": "none", "appealableUntil": p1["appeal"]["appealableUntil"]})
    );
    assert_eq!(p1["availableActions"], json!(["appeal"]));
    assert_eq!(p1["isRead"], false);
    let l = &m[&p2];
    assert_eq!(l["latestAction"]["type"], "labelApplied");
    assert_eq!(l["latestAction"]["labels"], json!(["spam"]));
    assert_eq!(
        l["enforcement"],
        json!({"state": "labeled", "scope": "app", "labels": ["spam"]})
    );
    let a = &m[AUTHOR];
    assert_eq!(a["latestAction"]["type"], "accountSuspended");
    assert_eq!(a["latestAction"]["scope"], "app");
    assert_eq!(a["enforcement"]["state"], "suspended");
    assert_eq!(a["enforcement"]["scope"], "app");
    assert_eq!(
        a["latestAction"]["expiresAt"],
        a["enforcement"]["expiresAt"]
    );
    assert!(a["enforcement"]["expiresAt"].is_string());
    // The negation.
    crate::xrpc::compat_tests::label_event(&e, &p2, Some("bafyreipost2"), &[], &["spam"]).await;
    let q = format!(
        "subject={}",
        url::form_urlencoded::byte_serialize(p2.as_bytes()).collect::<String>()
    );
    let (_, d) = e.get(GET_ACTIONED_SUBJECT, &q, Some(&author)).await;
    let acts = d["actions"].as_array().unwrap();
    assert_eq!(acts.len(), 2);
    assert_eq!(acts[0]["type"], "labelRemoved");
    assert_eq!(acts[1]["type"], "labelApplied");
    assert_eq!(acts[1]["reversedAt"], acts[0]["createdAt"]);
    assert_eq!(d["enforcement"], json!({"state": "none"}));
    assert!(d.get("latestAction").is_none() && d.get("actionCount").is_none());
    let (_, v) = e.get(LIST_ACTIONED_SUBJECTS, "", Some(&author)).await;
    assert_eq!(by_uri(&v)[&p2]["actionCount"], 2);
    // A seen watermark marks the list read.
    e.post(
        UPDATE_SEEN,
        &json!({"sections": ["subjects"]}),
        Some(&author),
    )
    .await;
    let (_, v) = e
        .get(LIST_ACTIONED_SUBJECTS, "filter=unread", Some(&author))
        .await;
    assert_eq!(v["subjects"], json!([]));
    let (_, v) = e.get(LIST_ACTIONED_SUBJECTS, "", Some(&author)).await;
    assert!(
        v["subjects"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["isRead"] == true)
    );
}

/// A permanent label re-applied at the same CID with a duration
/// lapses when that ends; a later permanent one shows again (the latest
/// row per `(uri, cid, val)`).
#[crate::testing::cairn_test]
async fn a_relabel_with_a_duration_lapses(pool: PgPool) {
    let e = env(&pool).await;
    let author = e.issuer(AUTHOR);
    let p = post(1).uri().unwrap();
    crate::xrpc::compat_tests::label_event(&e, &p, None, &["spam"], &[]).await;
    let q = format!(
        "subject={}",
        url::form_urlencoded::byte_serialize(p.as_bytes()).collect::<String>()
    );
    let state =
        || async { e.get(GET_ACTIONED_SUBJECT, &q, Some(&author)).await.1["enforcement"].clone() };
    assert_eq!(state().await["labels"], serde_json::json!(["spam"]));
    // Re-applied with a duration that has ended (a back-dated fixture).
    let ended = crate::xrpc::compat::db_now(&pool).await.unwrap() - chrono::TimeDelta::hours(1);
    label_row(&pool, &p, "spam", Some(ended)).await;
    assert_eq!(state().await, serde_json::json!({"state": "none"}));
    label_row(&pool, &p, "spam", None).await;
    assert_eq!(state().await["labels"], serde_json::json!(["spam"]));
}

/// The `pending` and `resolved` filters follow the ticket; keyset
/// paging never skips or repeats subjects with equal `updatedAt`.
#[crate::testing::cairn_test]
async fn filters_and_paging(pool: PgPool) {
    let e = env(&pool).await;
    let author = e.issuer(AUTHOR);
    for n in 1..=4 {
        take_down(&pool, n).await;
    }
    let mut f = crate::testing::fixtures::ReportFixture::new(
        &crate::testing::TestSubject::public_post(AUTHOR, "1"),
    );
    f.reporter = AUTHOR.into();
    f = f.reason("tools.ozone.report.defs#reasonAppeal");
    let (t1, _) = f.insert(&pool).await;
    let mut f = crate::testing::fixtures::ReportFixture::new(
        &crate::testing::TestSubject::public_post(AUTHOR, "2"),
    );
    f.reporter = AUTHOR.into();
    f = f
        .reason("com.atproto.moderation.defs#reasonAppeal")
        .status("closed");
    f.insert(&pool).await;
    let uris = |v: &Value| -> Vec<String> {
        v["subjects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["subject"]["uri"].as_str().unwrap().to_owned())
            .collect()
    };
    let (_, v) = e
        .get(LIST_ACTIONED_SUBJECTS, "filter=pending", Some(&author))
        .await;
    assert_eq!(uris(&v), [post(1).uri().unwrap()]);
    let (_, v) = e
        .get(LIST_ACTIONED_SUBJECTS, "filter=resolved", Some(&author))
        .await;
    assert_eq!(uris(&v), [post(2).uri().unwrap()]);
    assert_eq!(
        by_uri(&v)[&post(2).uri().unwrap()]["appeal"]["state"],
        "resolved"
    );
    assert!(t1 > 0);
    // Equal updatedAt everywhere: paging by id alone.
    sqlx::query("UPDATE moderation_event SET created_at = '2026-01-01T00:00:00Z'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE moderation_subject_status SET updated_at = '2026-01-01T00:00:00Z'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE report SET created_at = '2026-01-01T00:00:00Z', updated_at = '2026-01-01T00:00:00Z', closed_at = CASE WHEN closed_at IS NULL THEN NULL ELSE '2026-01-01T00:00:00Z'::timestamptz END").execute(&pool).await.unwrap();
    for dir in ["desc", "asc"] {
        let mut seen = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let q = match &cursor {
                Some(c) => format!("limit=1&sortDirection={dir}&cursor={c}"),
                None => format!("limit=1&sortDirection={dir}"),
            };
            let (_, v) = e.get(LIST_ACTIONED_SUBJECTS, &q, Some(&author)).await;
            seen.extend(uris(&v));
            match v["cursor"].as_str() {
                Some(c) => cursor = Some(c.to_owned()),
                None => break,
            }
        }
        let mut sorted = seen.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!((seen.len(), sorted.len()), (4, 4), "{dir}: {seen:?}");
    }
}

/// A stored version of `uri` and its live state (`current` or not).
pub(crate) async fn stored(pool: &PgPool, uri: &str, value: &Value, current: bool) -> String {
    use crate::model::record::{encode_block, value_from_json};
    let b = encode_block(&value_from_json(value).unwrap()).unwrap();
    let cid = crate::model::cid::RecordCid::of_block(&b).canonical();
    let (did, c, r) = crate::xrpc::compat::split_uri(uri).unwrap();
    let s = crate::testing::TestSubject::record(did, c, r);
    crate::testing::VersionFixture::new(&s, &cid)
        .value(b)
        .from_pds()
        .insert(pool)
        .await;
    sqlx::query(
        "INSERT INTO subject_record_state (uri, did, current_cid) VALUES ($1, $2, $3)
         ON CONFLICT (uri) DO UPDATE SET current_cid = EXCLUDED.current_cid",
    )
    .bind(uri)
    .bind(did)
    .bind(current.then_some(cid.clone()))
    .execute(pool)
    .await
    .unwrap();
    cid
}

pub(crate) fn subject_q(uri: &str) -> String {
    format!(
        "subject={}",
        url::form_urlencoded::byte_serialize(uri.as_bytes()).collect::<String>()
    )
}

/// `record` is the stored current version of a public
/// record, omitted once it is edited or deleted, and never served for a
/// kryphocron post (text or encoded), to the author or a member's preview.
#[crate::testing::cairn_test]
async fn the_record_field(pool: PgPool) {
    use serde_json::json;
    let e = env(&pool).await;
    let author = e.issuer(AUTHOR);
    let triage = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let public = post(1).uri().unwrap();
    let v1 = json!({"$type": "app.bsky.feed.post", "text": "PUBLIC-TEXT", "createdAt": "2026-01-01T00:00:00Z"});
    let cid = stored(&pool, &public, &v1, true).await;
    let mut td = Event::new(EventType::Takedown, post(1), MOD);
    td.subject_cid = Some(cid.clone());
    write(&pool, &td).await;
    let (_, v) = e
        .get(GET_ACTIONED_SUBJECT, &subject_q(&public), Some(&author))
        .await;
    assert_eq!(v["record"], v1);
    // Edited: a new current version, so the stored one is not served.
    let v2 = json!({"$type": "app.bsky.feed.post", "text": "EDITED", "createdAt": "2026-01-02T00:00:00Z"});
    stored(&pool, &public, &v2, true).await;
    let (_, v) = e
        .get(GET_ACTIONED_SUBJECT, &subject_q(&public), Some(&author))
        .await;
    assert!(v.get("record").is_none(), "{v}");
    // Current again, then deleted.
    sqlx::query("UPDATE subject_record_state SET current_cid = $2 WHERE uri = $1")
        .bind(&public)
        .bind(&cid)
        .execute(&pool)
        .await
        .unwrap();
    let (_, v) = e
        .get(GET_ACTIONED_SUBJECT, &subject_q(&public), Some(&author))
        .await;
    assert!(v.get("record").is_some());
    sqlx::query(
        "UPDATE subject_record_state SET current_cid = NULL, deleted_at = clock_timestamp()
         WHERE uri = $1",
    )
    .bind(&public)
    .execute(&pool)
    .await
    .unwrap();
    let (_, v) = e
        .get(GET_ACTIONED_SUBJECT, &subject_q(&public), Some(&author))
        .await;
    assert!(v.get("record").is_none());
    // Kryphocron posts, text form and encoded: no record key for anyone.
    for (rkey, value) in [
        (
            "p1",
            json!({"$type": "tools.kryphocron.feed.postPrivate", "text": "KRYPHOCRON-TEXT", "createdAt": "2026-01-01T00:00:00Z"}),
        ),
        (
            "p2",
            json!({"$type": "tools.kryphocron.feed.postPrivate", "encodedContent": {"$bytes": "UFJJVkFURS1CWVRFUw"}, "encodedContentCodec": "laquna/0.2", "createdAt": "2026-01-01T00:00:00Z"}),
        ),
    ] {
        let uri = format!("at://{AUTHOR}/tools.kryphocron.feed.postPrivate/{rkey}");
        let cid = stored(&pool, &uri, &value, true).await;
        let mut td = Event::new(EventType::Takedown, Subject::record(&uri).unwrap(), MOD);
        td.subject_cid = Some(cid);
        write(&pool, &td).await;
        for (who, q) in [
            (&author, subject_q(&uri)),
            (&triage, format!("{}&did={AUTHOR}", subject_q(&uri))),
        ] {
            let (s, v) = e.get(GET_ACTIONED_SUBJECT, &q, Some(who)).await;
            assert_eq!(s, 200, "{v}");
            assert!(v.get("record").is_none(), "{v}");
            let text = v.to_string();
            assert!(
                !text.contains("KRYPHOCRON-TEXT") && !text.contains("UFJJVkFURS1CWVRFUw"),
                "{text}"
            );
            assert_eq!(v["actions"][0]["type"], "contentRemoved");
        }
    }
}

/// The reports summary: reason types and days only; omitted when never
/// reported; appeals excluded. And a 60-event history pages newest first,
/// with reversals paired across pages.
#[crate::testing::cairn_test]
async fn reports_summary_and_history_paging(pool: PgPool) {
    let e = env(&pool).await;
    let author = e.issuer(AUTHOR);
    take_down(&pool, 1).await;
    let uri = post(1).uri().unwrap();
    let (_, v) = e
        .get(GET_ACTIONED_SUBJECT, &subject_q(&uri), Some(&author))
        .await;
    assert!(v.get("reports").is_none(), "never reported");
    let s = crate::testing::TestSubject::public_post(AUTHOR, "1");
    for (reason, by) in [
        (
            "tools.ozone.report.defs#reasonMisleadingSpam",
            "did:plc:rlzaaaaaaaaaaaaaaaaaaaaa",
        ),
        (
            "tools.ozone.report.defs#reasonMisleadingSpam",
            "did:plc:r2zaaaaaaaaaaaaaaaaaaaaa",
        ),
        (
            "tools.ozone.report.defs#reasonRudeness",
            "did:plc:r3zaaaaaaaaaaaaaaaaaaaaa",
        ),
        ("tools.ozone.report.defs#reasonAppeal", AUTHOR),
    ] {
        let mut f = crate::testing::fixtures::ReportFixture::new(&s).reason(reason);
        f.reporter = by.into();
        f.insert(&pool).await;
    }
    let (_, v) = e
        .get(GET_ACTIONED_SUBJECT, &subject_q(&uri), Some(&author))
        .await;
    let r = &v["reports"];
    let types: Vec<&str> = r["reasonTypes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        [
            "tools.ozone.report.defs#reasonMisleadingSpam",
            "tools.ozone.report.defs#reasonRudeness"
        ]
    );
    assert!(
        r["firstReportedOn"]
            .as_str()
            .unwrap()
            .ends_with("T00:00:00.000Z")
    );
    assert_eq!(
        r.as_object().unwrap().len(),
        3,
        "no ids, counts or reporters: {r}"
    );
    assert!(!v.to_string().contains("did:plc:rlzaaaaaaaaaaaaaaaaaaaaa"));
    // History: 29 more reversal/takedown pairs after the first takedown.
    let mut rev = Event::new(EventType::ReverseTakedown, post(1), MOD);
    rev.subject_cid = Some("bafyreipost1".into());
    for _ in 0..29 {
        write(&pool, &rev).await;
        take_down(&pool, 1).await;
    }
    let mut got = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let q = match &cursor {
            Some(c) => format!("{}&limit=7&cursor={c}", subject_q(&uri)),
            None => format!("{}&limit=7", subject_q(&uri)),
        };
        let (_, v) = e.get(GET_ACTIONED_SUBJECT, &q, Some(&author)).await;
        got.extend(v["actions"].as_array().unwrap().clone());
        match v["cursor"].as_str() {
            Some(c) => cursor = Some(c.to_owned()),
            None => break,
        }
    }
    assert_eq!(got.len(), 30, "30 takedowns; reversals are not listed");
    assert!(got[0].get("reversedAt").is_none(), "the newest is in force");
    assert!(got[1..].iter().all(|a| a.get("reversedAt").is_some()));
    let ids: Vec<i64> = got.iter().map(|a| a["id"].as_i64().unwrap()).collect();
    assert!(
        ids.windows(2).all(|w| w[0] > w[1]),
        "newest first, no repeats"
    );
}

const REPORTER: &str = "did:plc:inboxreporterzaaaaaaaaaa";
const SPAM: &str = "tools.ozone.report.defs#reasonMisleadingSpam";

/// A report by `by` on `s`, with the reporter's comment `comment`.
pub(crate) async fn filed(
    pool: &PgPool,
    s: &crate::testing::TestSubject,
    by: &str,
    reason: &str,
    comment: Option<&str>,
) -> i64 {
    let mut f = crate::testing::fixtures::ReportFixture::new(s).reason(reason);
    f.reporter = by.into();
    let (id, ev) = f.insert(pool).await;
    sqlx::query("UPDATE moderation_event SET comment = $2 WHERE id = $1")
        .bind(ev)
        .bind(comment)
        .execute(pool)
        .await
        .unwrap();
    id
}

/// `ev` with its `reportAction`, in one event transaction.
pub(crate) async fn act(pool: &PgPool, ev: &Event) -> i64 {
    let mut tx = crate::db::OrderedTx::begin(pool).await.unwrap();
    if let Some(u) = ev.subject.uri() {
        tx.lock_uri(&u).await.unwrap();
    }
    let w = write_event(&mut tx, ev).await.unwrap();
    crate::model::reports::action::apply(&mut tx, ev, w.event_id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    w.event_id
}

pub(crate) fn on(
    ids: Vec<i64>,
    note: Option<&str>,
) -> Option<crate::model::reports::action::ReportActionSpec> {
    Some(crate::model::reports::action::ReportActionSpec {
        ids,
        note: note.map(str::to_owned),
        ..Default::default()
    })
}

pub(crate) async fn activity(
    pool: &PgPool,
    id: i64,
    a: crate::model::reports::ActivityType,
    public: Option<&str>,
) {
    let req = crate::xrpc::report::activities::ActivityRequest {
        report: crate::model::reports::store::ReportRef::Id(id),
        activity: a,
        internal_note: Some("INTERNAL-NOTE-MARKER".into()),
        public_note: public.map(str::to_owned),
        is_automated: false,
        meta: None,
    };
    crate::xrpc::report::activities::create_activity_as(pool, 1, &req, MOD)
        .await
        .unwrap();
}

/// Pending, then resolved by a linked takedown with its
/// action and scope, reopened, closed with no action; a moderator's own
/// report is in the moderator's list; another's id is `NotFound`.
#[crate::testing::cairn_test]
async fn reporter_outcomes(pool: PgPool) {
    use crate::model::reports::ActivityType;
    use serde_json::json;
    let e = env(&pool).await;
    let r = e.issuer(REPORTER);
    let s = crate::testing::TestSubject::public_post(AUTHOR, "1");
    let id = filed(&pool, &s, REPORTER, SPAM, Some("my words")).await;
    let (_, v) = e.get(LIST_REPORTS, "", Some(&r)).await;
    let item = &v["reports"][0];
    assert_eq!(item["status"], "pending");
    assert_eq!(item["isRead"], false);
    assert_eq!(item["reason"], "my words");
    assert_eq!(item["src"], "did:web:mod.example");
    assert!(item.get("lastActionTaken").is_none());
    assert_eq!(
        e.get(GET_UNREAD_COUNT, "", Some(&r)).await.1["unreadCounts"]["reports"],
        0
    );
    let mut td = Event::new(EventType::Takedown, post(1), MOD);
    td.report_action = on(vec![id], None);
    act(&pool, &td).await;
    let (_, v) = e.get(LIST_REPORTS, "", Some(&r)).await;
    let item = &v["reports"][0];
    assert_eq!(item["status"], "resolved");
    assert_eq!(item["lastActionTaken"], "contentRemoved");
    assert_eq!(item["scope"], "network");
    assert_eq!(
        e.get(GET_UNREAD_COUNT, "", Some(&r)).await.1["unreadCounts"]["reports"],
        1
    );
    let (_, g) = e.get(GET_REPORT, &format!("id={id}"), Some(&r)).await;
    assert_eq!(g["resolution"]["outcome"], "actionTaken");
    assert_eq!(g["resolution"]["actionTaken"], "contentRemoved");
    assert!(g["report"].get("isRead").is_none() && g["report"].get("lastActionTaken").is_none());
    activity(&pool, id, ActivityType::Reopen, None).await;
    let (_, g) = e.get(GET_REPORT, &format!("id={id}"), Some(&r)).await;
    assert_eq!(g["report"]["status"], "pending");
    assert!(g.get("resolution").is_none());
    activity(&pool, id, ActivityType::Close, None).await;
    let (_, g) = e.get(GET_REPORT, &format!("id={id}"), Some(&r)).await;
    assert_eq!(g["resolution"]["outcome"], "noAction");
    assert!(g["resolution"].get("actionTaken").is_none());
    let (_, v) = e.get(LIST_NOTIFICATIONS, "section=reports", Some(&r)).await;
    let reasons: Vec<&str> = v["notifications"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["reason"].as_str().unwrap())
        .collect();
    assert_eq!(
        reasons,
        ["reportResolved", "reportReopened", "reportResolved"]
    );
    // A moderator's own report.
    let m = e.member(MOD, Role::Moderator).await;
    let mine = filed(
        &pool,
        &crate::testing::TestSubject::public_post(AUTHOR, "2"),
        MOD,
        SPAM,
        None,
    )
    .await;
    let (_, v) = e.get(LIST_REPORTS, "", Some(&m)).await;
    assert_eq!(v["reports"][0]["id"], mine);
    let (s404, v) = e.get(GET_REPORT, &format!("id={mine}"), Some(&r)).await;
    assert_eq!((s404, v["error"].clone()), (400, json!("NotFound")));
    // Filters.
    let (_, v) = e.get(LIST_REPORTS, "filter=pending", Some(&r)).await;
    assert_eq!(v["reports"], json!([]));
    let (_, v) = e.get(LIST_REPORTS, "filter=resolved", Some(&r)).await;
    assert_eq!(v["reports"][0]["id"], id);
}

/// `getReport` says what is true now of the reported account and record; the
/// list doesn't. A kryphocron post's own state is told to its author alone.
#[crate::testing::cairn_test]
async fn a_report_shows_its_subjects_state(pool: PgPool) {
    use serde_json::json;
    let e = env(&pool).await;
    let r = e.issuer(REPORTER);
    let s = crate::testing::TestSubject::public_post(AUTHOR, "1");
    let on_post = filed(&pool, &s, REPORTER, SPAM, None).await;
    let on_account = filed(
        &pool,
        &crate::testing::TestSubject::account(AUTHOR),
        REPORTER,
        SPAM,
        None,
    )
    .await;
    let get = |id: i64| {
        let (e, r) = (&e, &r);
        async move { e.get(GET_REPORT, &format!("id={id}"), Some(r)).await.1["report"].clone() }
    };
    let hosting = |path: &'static str, state: &'static str| {
        sqlx::query(
            "UPDATE moderation_subject_status SET hosting_status = $3
             WHERE did = $1 AND record_path = $2",
        )
        .bind(AUTHOR)
        .bind(path)
        .bind(state)
        .execute(&pool)
    };
    let mut suspend = Event::new(EventType::Takedown, account(), MOD);
    suspend.duration_in_hours = Some(24);
    write(&pool, &suspend).await;
    let post_path = "app.bsky.feed.post/1";
    // Nothing is known of either's hosting yet.
    assert_eq!(
        get(on_account).await["accountStatus"],
        json!({"enforcement": "suspended"})
    );
    hosting("", "tombstoned").await.unwrap();
    take_down(&pool, 1).await;
    hosting(post_path, "deleted").await.unwrap();
    let g = get(on_post).await;
    assert_eq!(g["status"], "pending", "the report itself is still open");
    assert_eq!(
        g["accountStatus"],
        json!({"enforcement": "suspended", "hosting": "deleted"})
    );
    assert_eq!(
        g["subjectStatus"],
        json!({"takendown": true, "deleted": true})
    );
    assert!(get(on_account).await.get("subjectStatus").is_none());
    hosting(post_path, "active").await.unwrap();
    write(
        &pool,
        &Event::new(EventType::ReverseTakedown, post(1), MOD),
    )
    .await;
    assert_eq!(
        get(on_post).await["subjectStatus"],
        json!({"takendown": false, "deleted": false})
    );
    let (_, v) = e.get(LIST_REPORTS, "", Some(&r)).await;
    for item in v["reports"].as_array().unwrap() {
        assert!(item.get("accountStatus").is_none() && item.get("subjectStatus").is_none());
    }

    // A kryphocron post, taken down and deleted: its reporter isn't told.
    let k = crate::testing::TestSubject::kryphocron_post(AUTHOR, "p");
    let theirs = filed(&pool, &k, REPORTER, SPAM, None).await;
    let own = filed(&pool, &k, AUTHOR, SPAM, None).await;
    let subject = Subject::record(&k.uri().unwrap()).unwrap();
    write(&pool, &Event::new(EventType::Takedown, subject, MOD)).await;
    hosting("tools.kryphocron.feed.postPrivate/p", "deleted")
        .await
        .unwrap();
    let g = get(theirs).await;
    assert!(g.get("subjectStatus").is_none(), "{g}");
    assert_eq!(g["accountStatus"]["enforcement"], "suspended");
    let author = e.issuer(AUTHOR);
    let (_, g) = e
        .get(GET_REPORT, &format!("id={own}"), Some(&author))
        .await;
    assert_eq!(
        g["report"]["subjectStatus"],
        json!({"takendown": true, "deleted": true})
    );
}

/// No note, no other reporter, no
/// moderator comment and no label value of a kryphocron post reaches the
/// reporter; a legacy-token appeal is not listed; the closing race picks the
/// highest-id close.
#[crate::testing::cairn_test]
async fn reporter_privacy(pool: PgPool) {
    use crate::model::reports::ActivityType;
    let e = env(&pool).await;
    let r = e.issuer(REPORTER);
    let s = crate::testing::TestSubject::kryphocron_post(AUTHOR, "p");
    let mine = filed(&pool, &s, REPORTER, SPAM, Some("my words")).await;
    filed(
        &pool,
        &s,
        "did:plc:secondreporterzaaaaaaaaa",
        SPAM,
        Some("SECOND-REPORTER-MARKER"),
    )
    .await;
    filed(
        &pool,
        &crate::testing::TestSubject::public_post(REPORTER, "x"),
        REPORTER,
        "com.atproto.moderation.defs#reasonAppeal",
        None,
    )
    .await;
    activity(&pool, mine, ActivityType::Note, Some("PUBLIC-NOTE-MARKER")).await;
    let uri = s.uri().unwrap();
    let mut label = Event::new(EventType::Label, Subject::record(&uri).unwrap(), MOD);
    label.create_label_vals = vec!["PRIVLABELVALUE".into()];
    label.comment = Some("MODERATOR-COMMENT-MARKER".into());
    label.report_action = on(vec![mine], Some("ACTION-NOTE-MARKER"));
    act(&pool, &label).await;
    let q = format!("id={mine}");
    let mut text = String::new();
    for (nsid, q) in [
        (LIST_REPORTS, ""),
        (GET_REPORT, q.as_str()),
        (LIST_NOTIFICATIONS, ""),
    ] {
        let (s, v) = e.get(nsid, q, Some(&r)).await;
        assert_eq!(s, 200, "{nsid} {v}");
        text.push_str(&v.to_string());
    }
    for marker in [
        "MARKER",
        "did:plc:secondreporterzaaaaaaaaa",
        "PRIVLABELVALUE",
        MOD,
    ] {
        assert!(!text.contains(marker), "{marker} in {text}");
    }
    let (_, v) = e.get(LIST_REPORTS, "", Some(&r)).await;
    let reports = v["reports"].as_array().unwrap();
    assert_eq!(reports.len(), 1, "the appeal is not listed: {v}");
    assert_eq!(reports[0]["lastActionTaken"], "labelApplied");
    assert_eq!(reports[0]["scope"], "app");
    let (_, g) = e.get(GET_REPORT, &q, Some(&r)).await;
    assert!(
        g["report"].get("record").is_none(),
        "no record of a kryphocron post"
    );
    // Closing race: the highest-id close decides, whatever its time.
    activity(&pool, mine, ActivityType::Reopen, None).await;
    let mut rev = Event::new(EventType::Label, Subject::record(&uri).unwrap(), MOD);
    rev.negate_label_vals = vec!["PRIVLABELVALUE".into()];
    rev.report_action = on(vec![mine], None);
    act(&pool, &rev).await;
    sqlx::query(
        "UPDATE report_activity SET created_at = created_at - interval '1 hour'
         WHERE id = (SELECT max(id) FROM report_activity WHERE report_id = $1)",
    )
    .bind(mine)
    .execute(&pool)
    .await
    .unwrap();
    let (_, g) = e.get(GET_REPORT, &q, Some(&r)).await;
    assert_eq!(g["resolution"]["actionTaken"], "labelRemoved");
}

/// A permanent claim moves the report's `updatedAt`, so it reads
/// unread, with no notification.
#[crate::testing::cairn_test]
async fn a_claim_makes_the_report_unread_without_a_notification(pool: PgPool) {
    use serde_json::json;
    let e = env(&pool).await;
    let r = e.issuer(REPORTER);
    e.member(MOD, Role::Moderator).await;
    let id = filed(
        &pool,
        &crate::testing::TestSubject::public_post(AUTHOR, "1"),
        REPORTER,
        SPAM,
        None,
    )
    .await;
    e.post(UPDATE_SEEN, &json!({"sections": ["reports"]}), Some(&r))
        .await;
    let (_, v) = e.get(LIST_REPORTS, "filter=unread", Some(&r)).await;
    assert_eq!(v["reports"], json!([]));
    let c = crate::xrpc::report::claims::Claim {
        report_id: id,
        did: MOD.into(),
        queue_id: None,
        permanent: true,
    };
    crate::xrpc::report::claims::claim_as(&pool, &c, MOD, 5)
        .await
        .unwrap();
    let (_, v) = e.get(LIST_REPORTS, "filter=unread", Some(&r)).await;
    assert_eq!(v["reports"][0]["id"], id);
    assert_eq!(v["reports"][0]["isRead"], false);
    let (_, v) = e.get(GET_UNREAD_COUNT, "", Some(&r)).await;
    assert_eq!(v["unreadCounts"]["total"], 0, "no notification");
}

/// `getSubjects` answers in request order with the report layer's
/// redacted `subjectView`, a subject cairn holds nothing for included; the
/// 100 cap and malformed subjects are `400`; a non-member is `401`.
#[crate::testing::cairn_test]
async fn get_subjects(pool: PgPool) {
    use crate::xrpc::get_subjects::GET_SUBJECTS;
    let e = env(&pool).await;
    let t = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let kryphocron = format!("at://{AUTHOR}/tools.kryphocron.feed.postPrivate/p");
    stored(
        &pool,
        &kryphocron,
        &serde_json::json!({"$type": "tools.kryphocron.feed.postPrivate",
                            "text": "GETSUBJECTS-KRYPHOCRON-TEXT",
                            "createdAt": "2026-01-01T00:00:00Z"}),
        true,
    )
    .await;
    take_down(&pool, 1).await;
    let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    let q = format!(
        "subjects={}&subjects={}&subjects={}",
        enc(&kryphocron),
        enc("did:plc:nobodyzaaaaaaaaaaaaaaaaa"),
        enc(&post(1).uri().unwrap())
    );
    let (s, v) = e.get(GET_SUBJECTS, &q, Some(&t)).await;
    assert_eq!(s, 200, "{v}");
    let items = v["subjects"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(items[0]["subject"], kryphocron.as_str());
    assert_eq!(items[0]["type"], "record");
    assert_eq!(items[1]["subject"], "did:plc:nobodyzaaaaaaaaaaaaaaaaa");
    assert_eq!(items[1]["type"], "account");
    assert_eq!(items[2]["status"]["takendown"], true);
    let text = v.to_string();
    assert!(!text.contains("GETSUBJECTS-KRYPHOCRON-TEXT"), "{text}");
    let many: Vec<String> = (0..101)
        .map(|i| format!("subjects=did:plc:xzaaaaaaaaaaaaaaaaaaaaaa{i}"))
        .collect();
    assert_eq!(e.get(GET_SUBJECTS, &many.join("&"), Some(&t)).await.0, 400);
    let (s, v) = e
        .get(
            GET_SUBJECTS,
            "subjects=at://alice.example/app.bsky.feed.post/1",
            Some(&t),
        )
        .await;
    assert_eq!((s, v["error"].as_str()), (400, Some("InvalidRequest")));
    assert_eq!(e.get(GET_SUBJECTS, "", Some(&t)).await.0, 400);
    let outsider = e.issuer("did:plc:outsiderzaaaaaaaaaaaaaaa");
    assert_eq!(e.get(GET_SUBJECTS, &q, Some(&outsider)).await.0, 401);
}
