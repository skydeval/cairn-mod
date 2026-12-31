//! The report detail's action form and No-action: the stock UI's
//! sequence through the `emitEvent` service layer: grant by
//! label negation, deny by No-action, No-action "all" over three reports,
//! escalate and comment on an appeal report leaving the appeal pending, an
//! account-path takedown answering the record's appeal and closing the
//! ticket, a permanent takedown, the default scopes, the notices, a failed
//! step named, and the note-to-the-reporter warning on a kryphocron post's
//! report.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::report::PUBLIC_NOTE_WARNING;
use super::report_actions::{default_report_types, no_action_scope};
use super::reports_tests::{Env, MODERATOR, SPAM, TRIAGE, env, queue, signed_in_as};
use crate::auth::roles::Role;
use crate::intake::tests::{AUTHOR, e5_version};
use crate::testing::fixtures::{ReportFixture, TestSubject};

const APPEAL: &str = "tools.ozone.report.defs#reasonAppeal";
const LEGACY_APPEAL: &str = "com.atproto.moderation.defs#reasonAppeal";

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

async fn status_of(pool: &PgPool, id: i64) -> String {
    sqlx::query_scalar("SELECT status FROM report WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// `(review_state, appealed)` of `(did, path)`'s status row.
async fn subject_state(pool: &PgPool, did: &str, path: &str) -> (String, bool) {
    sqlx::query_as(
        "SELECT review_state, appealed FROM moderation_subject_status
         WHERE did = $1 AND record_path = $2",
    )
    .bind(did)
    .bind(path)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Every event's action, in order.
async fn actions(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT action FROM moderation_event ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// The latest activity's `(type, meta)` of report `id`.
async fn last_activity(pool: &PgPool, id: i64) -> (String, Option<Value>) {
    sqlx::query_as(
        "SELECT activity_type, meta FROM report_activity WHERE report_id = $1
         ORDER BY id DESC LIMIT 1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// An appealed subject: its status row, `review_state` `escalated` and
/// `appealed` (the fold of an appeal), with an appeal report
/// ticket.
async fn appealed(pool: &PgPool, s: &TestSubject, reason: &str) -> i64 {
    sqlx::query(
        "INSERT INTO moderation_subject_status
             (did, record_path, review_state, appealed, created_at, updated_at)
         VALUES ($1, $2, 'escalated', true, clock_timestamp(), clock_timestamp())
         ON CONFLICT (did, record_path)
         DO UPDATE SET review_state = 'escalated', appealed = true",
    )
    .bind(&s.did)
    .bind(&s.record_path)
    .execute(pool)
    .await
    .unwrap();
    let (id, _) = ReportFixture::new(s).reason(reason).insert(pool).await;
    id
}

fn form<'a>(page: &'a str, class: &str) -> &'a str {
    let Some(at) = page.find(&format!("class=\"{class}\"")) else {
        return "";
    };
    let end = page[at..].find("</form>").map_or(page.len(), |e| at + e);
    &page[at..end]
}

async fn act(
    e: &Env,
    who: &super::reports_tests::Who,
    id: i64,
    form: &[(&str, &str)],
) -> (u16, String, String) {
    let mut f = vec![("csrf", who.csrf.as_str())];
    f.extend_from_slice(form);
    e.post(&format!("/ui/reports/{id}/action"), who, &f).await
}

async fn no_action(
    e: &Env,
    who: &super::reports_tests::Who,
    id: i64,
    form: &[(&str, &str)],
) -> (u16, String, String) {
    let mut f = vec![("csrf", who.csrf.as_str())];
    f.extend_from_slice(form);
    e.post(&format!("/ui/reports/{id}/no-action"), who, &f)
        .await
}

#[test]
fn the_default_types_and_no_action_scope_follow_the_stock_ui() {
    let q = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert_eq!(default_report_types(SPAM, &[]), [SPAM]);
    assert_eq!(default_report_types(SPAM, &q(&["a", "b"])), ["a", "b"]);
    assert_eq!(
        default_report_types(APPEAL, &q(&["a", LEGACY_APPEAL, "a"])),
        ["a", APPEAL]
    );
    // No-action: "types" only when the queue lists types and the default
    // types include the report's own (Ozone's).
    assert_eq!(no_action_scope(SPAM, &[]), "this");
    assert_eq!(no_action_scope(SPAM, &q(&[SPAM])), "types");
    assert_eq!(no_action_scope(SPAM, &q(&["other"])), "this");
    // An appeal report in a queue that excludes its reason: the default
    // types always carry the report's own type, so "types".
    assert_eq!(no_action_scope(APPEAL, &q(&["other"])), "types");
}

/// The form: the subject screen's panels posting to the report's route, the scope and
/// note on report-status events, "apply to the account" on a record
/// report, the stock default scopes; only for open, assigned and escalated.
#[crate::testing::cairn_test]
async fn the_form_carries_the_report_fields(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let q = queue(&pool, "Spam queue", false).await;
    let post = TestSubject::public_post(AUTHOR, "1");
    let (id, _) = ReportFixture::new(&post)
        .status("queued")
        .queue(q)
        .insert(&pool)
        .await;
    let (_, html) = e.get(&format!("/ui/reports/{id}"), &m).await;
    assert!(
        form(&html, "action-label").is_empty(),
        "queued: no action form"
    );
    assert!(
        form(&html, "no-action-form").is_empty(),
        "queued: no No-action"
    );
    sqlx::query("UPDATE report SET status = 'open' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    let (_, html) = e.get(&format!("/ui/reports/{id}"), &m).await;
    assert!(html.contains(&format!(
        "action=\"/ui/reports/{id}/action\" class=\"action-label\""
    )));
    assert!(!html.contains("action=\"/ui/subject/action\""));
    let label = form(&html, "action-label");
    assert!(
        label.contains("<option value=\"types\" selected>"),
        "{label}"
    );
    assert!(label.contains(&format!("name=\"types\" value=\"{SPAM}\"")));
    assert!(label.contains("name=\"reporter_note\""));
    assert!(label.contains("name=\"apply_account\""));
    assert!(form(&html, "action-takedown").contains("<option value=\"types\" selected>"));
    for f in [
        "action-acknowledge",
        "action-escalate",
        "action-comment",
        "action-resolve-appeal",
    ] {
        assert!(
            form(&html, f).contains("<option value=\"this\" selected>"),
            "{f}"
        );
    }
    for f in ["action-mute", "action-unmute", "action-tag"] {
        assert!(!form(&html, f).contains("name=\"scope\""), "{f}: sent bare");
        assert!(form(&html, f).contains("name=\"apply_account\""), "{f}");
    }
    // No-action's default scope: the queue lists the report's type.
    assert!(form(&html, "no-action-form").contains("<option value=\"types\" selected>"));
    // An account report: no "apply to the account".
    let (acct, _) = ReportFixture::new(&TestSubject::account(AUTHOR))
        .insert(&pool)
        .await;
    let (_, html) = e.get(&format!("/ui/reports/{acct}"), &m).await;
    assert!(!html.contains("name=\"apply_account\""));
    assert!(form(&html, "no-action-form").contains("<option value=\"this\" selected>"));
}

/// Granting an account's appeal by label negation from the report
/// screen leaves `review_state` closed, `appealed` false and the ticket
/// closed, with no failed step; the permanent takedown.
#[crate::testing::cairn_test]
async fn granting_an_appeal_by_label_negation(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let acct = TestSubject::account(AUTHOR);
    // A label to negate, from the subject screen's panel.
    let (s, _, body) = e
        .post(
            "/ui/subject/action",
            &m,
            &[
                ("csrf", &m.csrf),
                ("subject", AUTHOR),
                ("action", "modEventLabel"),
                ("create", "parody"),
            ],
        )
        .await;
    assert_eq!(s, 303, "{body}");
    let id = appealed(&pool, &acct, APPEAL).await;
    let (s, loc, body) = act(
        &e,
        &m,
        id,
        &[
            ("action", "modEventLabel"),
            ("negate", "parody"),
            ("scope", "types"),
            ("types", APPEAL),
            ("comment", "granted"),
        ],
    )
    .await;
    assert_eq!(s, 303, "{body}");
    assert_eq!(loc, format!("/ui/reports/{id}"));
    assert_eq!(status_of(&pool, id).await, "closed");
    assert_eq!(
        subject_state(&pool, AUTHOR, "").await,
        ("closed".to_owned(), false)
    );
    assert_eq!(
        actions(&pool).await[1..],
        [
            "modEventReport",
            "modEventLabel",
            "modEventResolveAppeal",
            "modEventAcknowledge"
        ]
    );
    let comment: Option<String> = sqlx::query_scalar(
        "SELECT comment FROM moderation_event WHERE action = 'modEventResolveAppeal'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(comment.as_deref(), Some("granted"), "the action's comment");
    let linked: Option<Vec<i64>> =
        sqlx::query_scalar("SELECT action_event_ids FROM report WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(linked.map(|l| l.len()), Some(1), "the label's reportAction");

    // A permanent takedown from the form: durationInHours 0.
    *e.index().answer.lock().unwrap() = Some(e5_version(&json!({
        "$type": "app.bsky.actor.profile", "displayName": "a"
    })));
    let (open, _) = ReportFixture::new(&acct).insert(&pool).await;
    let (s, _, body) = act(
        &e,
        &m,
        open,
        &[
            ("action", "modEventTakedown"),
            ("duration", "0"),
            ("scope", "this"),
        ],
    )
    .await;
    assert_eq!(s, 303, "{body}");
    assert_eq!(status_of(&pool, open).await, "closed");
    let (suspend, takendown): (Option<chrono::DateTime<chrono::Utc>>, bool) = sqlx::query_as(
        "SELECT suspend_until, takendown FROM moderation_subject_status
         WHERE did = $1 AND record_path = ''",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((suspend, takendown), (None, true), "permanent");
}

/// No-action on an appeal report answers the appeal (resolveAppeal
/// and acknowledge) and closes the ticket as denied; "all" closes every
/// eligible report on the subject through closeReports, with this one
/// though it is assigned.
#[crate::testing::cairn_test]
async fn denying_an_appeal_and_no_action_scopes(pool: PgPool) {
    let e = env(&pool, true).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let acct = TestSubject::account(AUTHOR);
    let id = appealed(&pool, &acct, LEGACY_APPEAL).await;
    let (s, _, body) = no_action(&e, &m, id, &[("scope", "this"), ("note", "denied")]).await;
    assert_eq!(s, 303, "{body}");
    assert_eq!(
        subject_state(&pool, AUTHOR, "").await,
        ("closed".to_owned(), false)
    );
    assert_eq!(status_of(&pool, id).await, "closed");
    let (kind, meta) = last_activity(&pool, id).await;
    assert_eq!(kind, "closeActivity");
    assert_eq!(meta.unwrap()["appealOutcome"], "denied");
    assert_eq!(
        actions(&pool).await[1..],
        ["modEventResolveAppeal", "modEventAcknowledge"]
    );
    let by: Vec<String> = sqlx::query_scalar(
        "SELECT created_by FROM moderation_event WHERE action <> 'modEventReport'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(by, [MODERATOR, MODERATOR], "the moderator's events");

    // "all" over three open reports on another subject: closeReports.
    let other = TestSubject::account("did:plc:otherauthorzaaaaaaaaaaaa");
    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(ReportFixture::new(&other).insert(&pool).await.0);
    }
    let events = count(&pool, "SELECT count(*) FROM moderation_event").await;
    let (s, loc, _) = no_action(&e, &t, ids[0], &[("scope", "all"), ("back", "status=open")]).await;
    assert_eq!(s, 303);
    assert_eq!(
        loc,
        format!("/ui/reports/{}?status=open&notice=closed&closed=3", ids[0])
    );
    for i in &ids {
        assert_eq!(status_of(&pool, *i).await, "closed");
    }
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        events,
        "no event"
    );
    let (_, html) = e.get(&loc, &t).await;
    assert!(html.contains("Closed 3 reports as no-action."), "{html}");
    // The assigned report on screen closes too; another assigned one stays.
    let assigned = || ReportFixture::new(&other).status("assigned");
    let (fresh, _) = assigned().insert(&pool).await;
    let (elsewhere, _) = assigned().insert(&pool).await;
    let (open, _) = ReportFixture::new(&other).insert(&pool).await;
    let (s, loc, _) = no_action(&e, &t, fresh, &[("scope", "all")]).await;
    assert_eq!(s, 303);
    assert!(loc.ends_with("notice=closed&closed=2"), "{loc}");
    assert_eq!(status_of(&pool, fresh).await, "closed");
    assert_eq!(status_of(&pool, open).await, "closed");
    assert_eq!(status_of(&pool, elsewhere).await, "assigned");
    // A note naming an Umbrae post is refused, and nothing closes (a build
    // without Umbrae support knows of none).
    if cfg!(feature = "umbrae") {
        let note =
            format!("at://{AUTHOR}/space/tools.umbrae.post/3kg/{AUTHOR}/tools.umbrae.post/3kp");
        let (s, _, body) = no_action(&e, &t, elsewhere, &[("scope", "all"), ("note", &note)]).await;
        assert_eq!(s, 400, "{body}");
        assert!(!body.contains("3kp"), "{body}");
        assert_eq!(status_of(&pool, elsewhere).await, "assigned");
    }
    // A report closed by someone else in between is said to be left out.
    let text = crate::ui::report::notice_text("skipped", "1", "closed");
    assert!(text.contains("This report was not among them"), "{text}");
}

/// Escalating an appeal report from the form leaves the appeal
/// pending (no resolveAppeal, no acknowledge) and the ticket escalated; a
/// comment closes the ticket as linked and leaves the appeal pending too.
#[crate::testing::cairn_test]
async fn escalate_and_comment_leave_the_appeal_pending(pool: PgPool) {
    let e = env(&pool, true).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let acct = TestSubject::account(AUTHOR);
    let id = appealed(&pool, &acct, APPEAL).await;
    let (s, _, body) = act(
        &e,
        &t,
        id,
        &[("action", "modEventEscalate"), ("scope", "this")],
    )
    .await;
    assert_eq!(s, 303, "{body}");
    assert_eq!(status_of(&pool, id).await, "escalated");
    assert_eq!(
        subject_state(&pool, AUTHOR, "").await,
        ("escalated".to_owned(), true)
    );
    assert_eq!(actions(&pool).await[1..], ["modEventEscalate"]);
    let (s, _, body) = act(
        &e,
        &t,
        id,
        &[
            ("action", "modEventComment"),
            ("comment", "looked"),
            ("scope", "this"),
        ],
    )
    .await;
    assert_eq!(s, 303, "{body}");
    assert_eq!(status_of(&pool, id).await, "closed");
    let (kind, meta) = last_activity(&pool, id).await;
    assert_eq!(kind, "closeActivity");
    assert_eq!(meta.unwrap()["resolution"], "linked");
    assert!(subject_state(&pool, AUTHOR, "").await.1, "still appealed");
    assert_eq!(
        actions(&pool).await[1..],
        ["modEventEscalate", "modEventComment"]
    );
}

/// On a record appeal report, a takedown applied to the account is
/// the account's (no reportAction, the automated note), then the record's
/// appeal is resolved and acknowledged and the ticket closed (steps 3–4).
#[crate::testing::cairn_test]
async fn an_account_path_takedown_answers_the_record_appeal(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    *e.index().answer.lock().unwrap() = Some(e5_version(&json!({
        "$type": "app.bsky.actor.profile", "displayName": "a"
    })));
    let post = TestSubject::public_post(AUTHOR, "3kq");
    let id = appealed(&pool, &post, APPEAL).await;
    let (s, _, body) = act(
        &e,
        &m,
        id,
        &[
            ("action", "modEventTakedown"),
            ("apply_account", "on"),
            ("scope", "types"),
            ("types", APPEAL),
        ],
    )
    .await;
    assert_eq!(s, 303, "{body}");
    let ev: Vec<(String, String)> =
        sqlx::query_as("SELECT action, subject_record_path FROM moderation_event ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    let path = post.record_path.clone();
    assert_eq!(
        ev[1..],
        [
            ("modEventTakedown".to_owned(), String::new()),
            ("modEventResolveAppeal".to_owned(), path.clone()),
            // The record's `lang:` auto-tag, by the service.
            ("modEventTag".to_owned(), path.clone()),
            ("modEventAcknowledge".to_owned(), path.clone()),
        ]
    );
    assert!(!subject_state(&pool, AUTHOR, &path).await.1, "answered");
    assert_eq!(status_of(&pool, id).await, "closed");
    let notes: Vec<String> = sqlx::query_scalar(
        "SELECT internal_note FROM report_activity WHERE report_id = $1
           AND activity_type = 'noteActivity' AND is_automated",
    )
    .bind(id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(notes.len(), 1);
    assert!(notes[0].starts_with(
        "Account-level actions were taken as a result of actioning this report. (event "
    ));
    let linked: Option<Vec<i64>> =
        sqlx::query_scalar("SELECT action_event_ids FROM report WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        linked, None,
        "the account-level event carries no reportAction"
    );
}

/// A resolveAppeal sent from the form changes no ticket: the screen says
/// so; a failing step stops the sequence and is named.
#[crate::testing::cairn_test]
async fn notices_and_a_failed_step(pool: PgPool) {
    let e = env(&pool, true).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let acct = TestSubject::account(AUTHOR);
    let id = appealed(&pool, &acct, APPEAL).await;
    let (s, loc, body) = act(
        &e,
        &m,
        id,
        &[("action", "modEventResolveAppeal"), ("scope", "this")],
    )
    .await;
    assert_eq!(s, 303, "{body}");
    assert!(loc.ends_with("notice=resolved"), "{loc}");
    assert_eq!(status_of(&pool, id).await, "open", "no ticket changes");
    assert!(!subject_state(&pool, AUTHOR, "").await.1);
    let (_, html) = e.get(&loc, &m).await;
    assert!(html.contains("The appeal is answered"), "{html}");
    assert!(html.contains("No-action"));
    // A triage member's takedown: the event step is refused, nothing else
    // runs, and the step is named.
    let before = count(&pool, "SELECT count(*) FROM moderation_event").await;
    let (s, _, body) = act(
        &e,
        &t,
        id,
        &[("action", "modEventTakedown"), ("scope", "this")],
    )
    .await;
    assert_eq!(s, 401, "{body}");
    assert!(
        body.contains("The step \"the event\" failed (nothing before it was sent)"),
        "{body}"
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        before
    );
    // Without the CSRF token: refused.
    let (s, _, _) = e
        .post(
            &format!("/ui/reports/{id}/action"),
            &m,
            &[("action", "modEventComment")],
        )
        .await;
    assert_eq!(s, 403);
    let (s, _, _) = e
        .post(
            &format!("/ui/reports/{id}/no-action"),
            &m,
            &[("scope", "this")],
        )
        .await;
    assert_eq!(s, 403);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        before
    );
}

/// On a kryphocron post's report, shown decoded, the
/// note-to-the-reporter inputs carry the reporter warning; on a public
/// post's they do not.
#[crate::testing::cairn_test]
async fn the_reporter_note_warning_is_on_a_kryphocron_posts_report(pool: PgPool) {
    use super::kryphocron_tests::{post, sign_in, stored};
    let e = super::kryphocron_tests::env(&pool).await;
    let (cid, block) = stored(&post("3kw1", json!({})));
    let subject = TestSubject::kryphocron_post(AUTHOR, "3kw1");
    crate::testing::fixtures::VersionFixture::new(&subject, &cid)
        .value(block)
        .insert(&pool)
        .await;
    let (id, _) = ReportFixture::new(&subject).insert(&pool).await;
    let public = TestSubject::public_post(AUTHOR, "3kw2");
    let (public_id, _) = ReportFixture::new(&public).insert(&pool).await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let (_, html) = e.get(&m.0, &format!("/ui/reports/{public_id}"), &[]).await;
    assert!(!html.contains(PUBLIC_NOTE_WARNING));
    let (_, html) = e.get(&m.0, &format!("/ui/reports/{id}"), &[]).await;
    let label = form(&html, "action-label");
    assert!(label.contains("class=\"reporter-note-warning\""), "{label}");
    assert!(label.contains(PUBLIC_NOTE_WARNING));
    assert!(form(&html, "no-action-form").contains("class=\"note-warning\""));
}
