//! The Resolve section ([`super::resolve`]): an outcome done and the report
//! closed in one submit, so the reporter's `getReport` says resolved with
//! the right outcome: No action (`noAction`), Post removed
//! (`contentRemoved`), Account suspended from a record report (a timed
//! account takedown, `accountSuspended`), and the Subject screen's section
//! closing only the ticked reports.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::reports_tests::{Env, MODERATOR, TRIAGE, Who, env, signed_in_as};
use crate::auth::roles::Role;
use crate::intake::tests::{AUTHOR, e5_version};
use crate::testing::fixtures::{ReportFixture, TestSubject};

const REPORTER: &str = "did:plc:reporterzaaaaaaaaaaaaaaa";

async fn status_of(pool: &PgPool, id: i64) -> String {
    sqlx::query_scalar("SELECT status FROM report WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The reporter's `tools.ozone.inbox.getReport` of report `id`.
async fn inbox(pool: &PgPool, id: i64) -> Value {
    let q = format!("id={id}");
    let p = crate::xrpc::moderation::Params::parse(Some(&q));
    crate::xrpc::inbox::reports::get(pool, 1, "did:web:labeler.test", REPORTER, &p)
        .await
        .unwrap()
}

async fn resolve(e: &Env, who: &Who, id: i64, form: &[(&str, &str)]) -> (u16, String, String) {
    let mut f = vec![("csrf", who.csrf.as_str())];
    f.extend_from_slice(form);
    e.post(&format!("/ui/reports/{id}/resolve"), who, &f).await
}

fn script(e: &Env, v: &Value) {
    *e.index().answer.lock().unwrap() = Some(e5_version(v));
}

/// The report screen: No action and Post removed each close the report,
/// linked, and the inbox reads `noAction` and `contentRemoved`; a triage
/// member is offered no takedown outcome.
#[crate::testing::cairn_test]
async fn no_action_and_post_removed_resolve_the_report(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let (id, _) = ReportFixture::new(&TestSubject::account(AUTHOR))
        .insert(&pool)
        .await;
    let (_, html) = e.get(&format!("/ui/reports/{id}"), &m).await;
    assert!(html.contains("data-sort-id=\"resolve\""), "{html}");
    assert!(html.contains("The reporter sees: resolved, no action taken."));
    assert!(html.contains("value=\"account_suspended\""));
    assert!(
        !html.contains("value=\"post_removed\""),
        "an account report"
    );
    let (_, html) = e.get(&format!("/ui/reports/{id}"), &t).await;
    assert!(html.contains("value=\"no_action\""), "{html}");
    assert!(!html.contains("value=\"account_takedown\""), "triage");

    let (s, loc, body) = resolve(
        &e,
        &m,
        id,
        &[("outcome", "no_action"), ("reporter_note", "thanks")],
    )
    .await;
    assert_eq!(s, 303, "{body}");
    assert_eq!(loc, format!("/ui/reports/{id}"));
    assert_eq!(status_of(&pool, id).await, "closed");
    let v = inbox(&pool, id).await;
    assert_eq!(v["report"]["status"], "resolved", "{v}");
    assert_eq!(v["resolution"]["outcome"], "noAction", "{v}");

    script(
        &e,
        &json!({"$type": "app.bsky.feed.post", "text": "x", "createdAt": "2026-01-01T00:00:00Z"}),
    );
    let post = TestSubject::public_post(AUTHOR, "3rs1");
    let (id, _) = ReportFixture::new(&post).insert(&pool).await;
    let (s, _, body) = resolve(&e, &m, id, &[("outcome", "post_removed")]).await;
    assert_eq!(s, 303, "{body}");
    assert_eq!(status_of(&pool, id).await, "closed");
    let v = inbox(&pool, id).await;
    assert_eq!(v["resolution"]["outcome"], "actionTaken", "{v}");
    assert_eq!(v["resolution"]["actionTaken"], "contentRemoved", "{v}");
}

/// Account suspended from a record report: a timed takedown of the account
/// (not the record), and the record report closed linked to it.
#[crate::testing::cairn_test]
async fn account_suspended_takes_the_account_down_for_a_while(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    script(
        &e,
        &json!({"$type": "app.bsky.actor.profile", "displayName": "a"}),
    );
    let post = TestSubject::public_post(AUTHOR, "3rs2");
    let (id, _) = ReportFixture::new(&post).insert(&pool).await;
    let (s, _, body) = resolve(
        &e,
        &m,
        id,
        &[("outcome", "account_suspended"), ("suspend_duration", "72")],
    )
    .await;
    assert_eq!(s, 303, "{body}");
    let (path, hours): (String, Option<i32>) = sqlx::query_as(
        "SELECT subject_record_path, duration_in_hours FROM moderation_event
         WHERE action = 'modEventTakedown' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((path.as_str(), hours), ("", Some(72)), "the account's");
    assert_eq!(status_of(&pool, id).await, "closed");
    let v = inbox(&pool, id).await;
    assert_eq!(v["resolution"]["actionTaken"], "accountSuspended", "{v}");
    // No length: refused before anything is sent.
    let (other, _) = ReportFixture::new(&post).insert(&pool).await;
    let (s, _, _) = resolve(
        &e,
        &m,
        other,
        &[
            ("outcome", "account_suspended"),
            ("suspend_duration", ""),
            ("suspend_custom", "0"),
        ],
    )
    .await;
    assert_eq!(s, 400);
    assert_eq!(status_of(&pool, other).await, "open");
}

/// Several outcomes in one submit: the post removed and the account
/// suspended from a record report write both takedowns, the report closes
/// once and the reporter sees the most serious (the suspension). No action
/// with another outcome, and a suspension with a permanent takedown, are
/// refused before anything is sent.
#[crate::testing::cairn_test]
async fn several_outcomes_run_together(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    script(
        &e,
        &json!({"$type": "app.bsky.feed.post", "text": "x", "createdAt": "2026-01-01T00:00:00Z"}),
    );
    let post = TestSubject::public_post(AUTHOR, "3rs4");
    let (id, _) = ReportFixture::new(&post).insert(&pool).await;
    let events = || async {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM moderation_event")
            .fetch_one(&pool)
            .await
            .unwrap();
        n
    };
    let before = events().await;
    for bad in [
        &[("outcome", "no_action"), ("outcome", "post_removed")][..],
        &[
            ("outcome", "account_suspended"),
            ("outcome", "account_takedown"),
            ("suspend_duration", "24"),
        ][..],
    ] {
        let (s, _, _) = resolve(&e, &m, id, bad).await;
        assert_eq!(s, 400);
    }
    assert_eq!(events().await, before, "nothing sent");
    assert_eq!(status_of(&pool, id).await, "open");

    let (s, _, body) = resolve(
        &e,
        &m,
        id,
        &[
            ("outcome", "post_removed"),
            ("outcome", "account_suspended"),
            ("suspend_duration", "24"),
        ],
    )
    .await;
    assert_eq!(s, 303, "{body}");
    let takedowns: Vec<(String, Option<i32>)> = sqlx::query_as(
        "SELECT subject_record_path, duration_in_hours FROM moderation_event
         WHERE action = 'modEventTakedown' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(takedowns.len(), 2, "{takedowns:?}");
    assert_eq!(takedowns[0], (String::new(), Some(24)), "the account first");
    assert!(!takedowns[1].0.is_empty(), "then the post");
    assert_eq!(status_of(&pool, id).await, "closed");
    let v = inbox(&pool, id).await;
    assert_eq!(v["resolution"]["actionTaken"], "accountSuspended", "{v}");
}

/// The Subject screen lists the subject's open reports, all ticked, and
/// resolves only the ticked ones; a record report of the account is not
/// listed.
#[crate::testing::cairn_test]
async fn the_subject_screen_resolves_the_ticked_reports(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let acct = TestSubject::account(AUTHOR);
    let (first, _) = ReportFixture::new(&acct).insert(&pool).await;
    let (second, _) = ReportFixture::new(&acct)
        .status("assigned")
        .insert(&pool)
        .await;
    let (record, _) = ReportFixture::new(&TestSubject::public_post(AUTHOR, "3rs3"))
        .insert(&pool)
        .await;
    let page = format!("/ui/subject?subject={AUTHOR}");
    let (_, html) = e.get(&page, &m).await;
    for id in [first, second] {
        assert!(
            html.contains(&format!("name=\"report\" value=\"{id}\" checked")),
            "{id}: {html}"
        );
    }
    assert!(!html.contains(&format!("name=\"report\" value=\"{record}\"")));
    let (s, _, body) = e
        .post(
            "/ui/subject/resolve",
            &m,
            &[
                ("csrf", &m.csrf),
                ("subject", AUTHOR),
                ("outcome", "no_action"),
                ("report", &first.to_string()),
            ],
        )
        .await;
    assert_eq!(s, 303, "{body}");
    assert_eq!(status_of(&pool, first).await, "closed");
    assert_eq!(status_of(&pool, second).await, "assigned", "not ticked");
    assert_eq!(status_of(&pool, record).await, "open");
    assert_eq!(
        inbox(&pool, first).await["resolution"]["outcome"],
        "noAction"
    );
    // Nothing ticked: refused.
    let (s, _, _) = e
        .post(
            "/ui/subject/resolve",
            &m,
            &[
                ("csrf", &m.csrf),
                ("subject", AUTHOR),
                ("outcome", "no_action"),
            ],
        )
        .await;
    assert_eq!(s, 400);
}
