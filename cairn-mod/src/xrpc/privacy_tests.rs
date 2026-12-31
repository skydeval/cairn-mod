//! `privacy.view` end to end: an email event, a scheduled takedown that
//! carries an email and a report linked to the email, read through
//! `queryEvents`, `getEvent`, `getReport` and `listScheduledActions` by
//! every built-in role and by custom roles with and without the
//! permission. A reader without it gets the same view with only the email
//! body left out; a reader with it gets the body.

use serde_json::{Value, json};
use sqlx::PgPool;

use crate::auth::roles::Role;
use crate::intake::tests::AUTHOR;
use crate::model::events::{Event, EventType, write_event};
use crate::model::subject::Subject;
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::xrpc::moderation::{GET_EVENT, QUERY_EVENTS};
use crate::xrpc::report::reads::GET_REPORT;
use crate::xrpc::scheduled::LIST_SCHEDULED_ACTIONS;
use crate::xrpc::tests::{Env, env};

const BODY: &str = "<p>KRYPHOCRON-BODY-MARK-83</p>";
const SCHEDULED_BODY: &str = "SCHEDULED-BODY-MARK-91";
const SUBJECT_LINE: &str = "Notice";
const WRITER: &str = "did:plc:privwriterzaaaaaaaaaaaaa";

/// The fixtures: the email event's id and the report's id.
async fn seed(pool: &PgPool) -> (i64, i64) {
    let mut ev = Event::new(EventType::Email, Subject::account(AUTHOR).unwrap(), WRITER);
    ev.email_subject_line = Some(SUBJECT_LINE.into());
    ev.email_content = Some(BODY.into());
    ev.email_is_delivered = true;
    let mut tx = crate::db::OrderedTx::begin(pool).await.unwrap();
    let email = write_event(&mut tx, &ev).await.unwrap().event_id;
    tx.commit().await.unwrap();

    sqlx::query(
        "INSERT INTO scheduled_action
             (action, event_data, did, execute_at, created_by, created_at, updated_at, status)
         VALUES ('takedown', $1, $2, clock_timestamp() + interval '1 day', $3,
                 clock_timestamp(), clock_timestamp(), 'pending')",
    )
    .bind(json!({
        "$type": crate::model::scheduled::TAKEDOWN_TYPE,
        "comment": "c",
        "emailSubject": SUBJECT_LINE,
        "emailContent": SCHEDULED_BODY,
    }))
    .bind(AUTHOR)
    .bind(WRITER)
    .execute(pool)
    .await
    .unwrap();

    let (report, _) = ReportFixture::new(&TestSubject::account(AUTHOR))
        .insert(pool)
        .await;
    sqlx::query("UPDATE report SET action_event_ids = ARRAY[$1::bigint] WHERE id = $2")
        .bind(email)
        .bind(report)
        .execute(pool)
        .await
        .unwrap();
    (email, report)
}

/// A custom role on the primary: triage's permissions plus `privacy.view`,
/// or admin's without it.
async fn custom(pool: &PgPool, name: &str, with: bool) -> i64 {
    let perms = if with {
        "SELECT array_append(permissions, 'privacy.view') FROM role WHERE built_in = 'triage'"
    } else {
        "SELECT array_remove(permissions, 'privacy.view') FROM role WHERE built_in = 'admin'"
    };
    let token = if with {
        crate::auth::roles::TOKEN_TRIAGE
    } else {
        crate::auth::roles::TOKEN_ADMIN
    };
    sqlx::query_scalar(&format!(
        "INSERT INTO role (name, rank, permissions, ozone_token, built_in, created_at, updated_at,
                           updated_by)
         VALUES ($1, (SELECT max(rank) + 1 FROM role), ({perms}), $2, NULL, clock_timestamp(),
                 clock_timestamp(), 'operator')
         RETURNING id"
    ))
    .bind(name)
    .bind(token)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Put `did`'s primary assignment on role `role`.
async fn assign(pool: &PgPool, did: &str, role: i64) {
    sqlx::query("UPDATE member_role SET role_id = $2 WHERE member_did = $1 AND labeler_id = 1")
        .bind(did)
        .bind(role)
        .execute(pool)
        .await
        .unwrap();
}

/// What one reader is served: the email event in `queryEvents`, `getEvent`
/// and `getReport`'s actions, and the scheduled row's `eventData`, each as
/// `None` when the method refuses the reader.
#[derive(Debug, PartialEq)]
struct Seen {
    query: Option<Value>,
    get: Option<Value>,
    report: Option<Value>,
    scheduled: Option<Value>,
}

async fn read(e: &Env, who: &crate::auth::service::tests::Issuer, email: i64, report: i64) -> Seen {
    let ok = |(s, v): (u16, Value)| (s == 200).then_some(v);
    let query = ok(e.get(QUERY_EVENTS, "limit=100", Some(who)).await).map(|v| {
        v["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|ev| ev["id"] == email)
            .cloned()
            .unwrap_or(Value::Null)
    });
    let get = ok(e.get(GET_EVENT, &format!("id={email}"), Some(who)).await);
    let report = ok(e.get(GET_REPORT, &format!("id={report}"), Some(who)).await)
        .map(|v| v["actions"][0].clone());
    let scheduled = ok(e
        .post(
            LIST_SCHEDULED_ACTIONS,
            &json!({"statuses": ["pending"]}),
            Some(who),
        )
        .await)
    .map(|v| v["actions"][0]["eventData"].clone());
    Seen {
        query,
        get,
        report,
        scheduled,
    }
}

/// The view a reader without `privacy.view` should get, from the one with it.
fn without(shown: &Seen) -> Seen {
    let strip_event = |v: &Option<Value>| {
        v.clone().map(|mut v| {
            if let Some(o) = v["event"].as_object_mut() {
                o.remove("content");
            }
            v
        })
    };
    Seen {
        query: strip_event(&shown.query),
        get: strip_event(&shown.get),
        report: strip_event(&shown.report),
        scheduled: shown.scheduled.clone().map(|mut d| {
            if let Some(o) = d.as_object_mut() {
                o.remove("emailContent");
            }
            d
        }),
    }
}

fn carries_a_body(s: &Seen) -> bool {
    let text = serde_json::to_string(&json!([s.query, s.get, s.report, s.scheduled])).unwrap();
    text.contains("KRYPHOCRON-BODY-MARK") || text.contains("SCHEDULED-BODY-MARK")
}

/// Every built-in role and two custom roles read the four views. The
/// holders of `privacy.view` (owner, admin, moderator, the custom role
/// that adds it) get the bodies; the others (triage, verifier, the custom
/// admin-like role without it) get exactly the holders' views without the
/// two body fields, and nothing else differs.
#[crate::testing::cairn_test]
async fn privacy_view_alone_decides_the_email_bodies(pool: PgPool) {
    let e = env(&pool).await;
    let (email, report) = seed(&pool).await;

    let moderator = e
        .member("did:plc:privmodzaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    let shown = read(&e, &moderator, email, report).await;
    // Every view is served to a moderator, and carries the bodies.
    assert!(
        shown.query.as_ref().is_some_and(|v| v["id"] == email),
        "{shown:?}"
    );
    assert_eq!(shown.get.as_ref().unwrap()["event"]["content"], BODY);
    assert_eq!(shown.query.as_ref().unwrap()["event"]["content"], BODY);
    assert_eq!(shown.report.as_ref().unwrap()["event"]["content"], BODY);
    assert_eq!(
        shown.scheduled.as_ref().unwrap()["emailContent"],
        SCHEDULED_BODY
    );
    let hidden = without(&shown);
    assert_ne!(hidden, shown);
    // The subject lines stay.
    assert_eq!(
        hidden.get.as_ref().unwrap()["event"]["subjectLine"],
        SUBJECT_LINE
    );
    assert_eq!(
        hidden.scheduled.as_ref().unwrap()["emailSubject"],
        SUBJECT_LINE
    );

    let mut readers = Vec::new();
    for (did, role, holds) in [
        ("did:plc:privadminzaaaaaaaaaaaaaa", Role::Admin, true),
        ("did:plc:privtriagezaaaaaaaaaaaaa", Role::Triage, false),
        ("did:plc:privverifierzaaaaaaaaaaa", Role::Verifier, false),
    ] {
        readers.push((did.to_owned(), e.member(did, role).await, holds));
    }
    // The owner: the instance role, over a triage assignment, so the
    // permission can only come from the owner role.
    let owner = "did:plc:privownerzaaaaaaaaaaaaaa";
    let o = e.member(owner, Role::Triage).await;
    sqlx::query(
        "UPDATE member SET instance_role_id = (SELECT id FROM role WHERE built_in = 'owner')
         WHERE did = $1",
    )
    .bind(owner)
    .execute(&pool)
    .await
    .unwrap();
    readers.push((owner.to_owned(), o, true));
    for (name, did, with) in [
        (
            "triage with privacy",
            "did:plc:privcustomwithzaaaaaaaaa",
            true,
        ),
        (
            "admin without privacy",
            "did:plc:privcustomoutzaaaaaaaaaa",
            false,
        ),
    ] {
        let i = e.member(did, Role::Triage).await;
        let id = custom(&pool, name, with).await;
        assign(&pool, did, id).await;
        readers.push((did.to_owned(), i, with));
    }

    for (did, who, holds) in &readers {
        let seen = read(&e, who, email, report).await;
        let want = if *holds { &shown } else { &hidden };
        // A method this role is refused serves nothing; every other view is
        // the expected one exactly.
        let expected = Seen {
            query: seen.query.as_ref().and(want.query.clone()),
            get: seen.get.as_ref().and(want.get.clone()),
            report: seen.report.as_ref().and(want.report.clone()),
            scheduled: seen.scheduled.as_ref().and(want.scheduled.clone()),
        };
        assert_eq!(seen, expected, "{did}");
        // Every holder here is served at least `getEvent`.
        assert_eq!(seen.get.is_some() && carries_a_body(&seen), *holds, "{did}");
        assert!(*holds || !carries_a_body(&seen), "{did}");
    }

    // Triage is served all four, so its pass is not a refusal.
    let triage = &readers[1];
    let seen = read(&e, &triage.1, email, report).await;
    assert!(
        seen.query.is_some()
            && seen.get.is_some()
            && seen.report.is_some()
            && seen.scheduled.is_some(),
        "{seen:?}"
    );
    assert_eq!(seen, hidden);
}

/// The account reads passed to a PDS, which answers cairn as an admin, are
/// for holders of `privacy.view` alone: anyone else is refused before the
/// target is looked at. The holders get the answer of an instance with no
/// PDS target.
#[crate::testing::cairn_test]
async fn the_pds_account_reads_need_privacy_view(pool: PgPool) {
    let e = env(&pool).await;
    let mut readers = Vec::new();
    for (did, role, holds) in [
        ("did:plc:privadminzaaaaaaaaaaaaaa", Role::Admin, true),
        ("did:plc:privmodzaaaaaaaaaaaaaaaa", Role::Moderator, true),
        ("did:plc:privtriagezaaaaaaaaaaaaa", Role::Triage, false),
        ("did:plc:privverifierzaaaaaaaaaaa", Role::Verifier, false),
    ] {
        readers.push((did, e.member(did, role).await, holds));
    }
    for (name, did, with) in [
        (
            "triage with privacy",
            "did:plc:privcustomwithzaaaaaaaaa",
            true,
        ),
        (
            "admin without privacy",
            "did:plc:privcustomoutzaaaaaaaaaa",
            false,
        ),
    ] {
        let i = e.member(did, Role::Triage).await;
        let id = custom(&pool, name, with).await;
        assign(&pool, did, id).await;
        readers.push((did, i, with));
    }
    for nsid in crate::xrpc::pds_proxy::PROXIED {
        for (did, who, holds) in &readers {
            let (s, v) = e.get(nsid, "did=did:plc:x", Some(who)).await;
            if *holds {
                assert_eq!(
                    (s, v["message"].as_str()),
                    (400, Some("PDS not configured")),
                    "{nsid} by {did}: {v}"
                );
            } else {
                assert_eq!(
                    (s, v["error"].as_str()),
                    (401, Some("AuthenticationRequired")),
                    "{nsid} by {did}: {v}"
                );
            }
        }
    }
}
