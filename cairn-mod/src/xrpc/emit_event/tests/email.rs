//!  `modEventEmail` through `emitEvent` (,,;
//! items 2, 3, 5–8, 15, 17–21): the checks before the send, the send,
//! the scope re-check after a long send, the event transaction and the
//! unrecorded-send log. The send path is the scripted [`FakeMailer`].

use std::time::Duration;

use super::*;
use crate::communication::send::fake::FakeMailer;
use crate::communication::send::{NotDelivered, Outcome};
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::testing::log_capture::Capture;

const SUBJECT: &str = "SUBJECT-MARK-51";
const CONTENT: &str = "<p>CONTENT-MARK-62</p>";

fn email_route(app: AppState, pool: &PgPool, mode: Mode) -> (Route, Arc<FakeMailer>) {
    let mailer = Arc::new(FakeMailer::default());
    let mut r = route(app, pool, mode, false);
    r.mailer = Some(mailer.clone());
    (r, mailer)
}

fn email(fields: Value) -> Value {
    let mut f = json!({"subjectLine": SUBJECT, "content": CONTENT, "comment": "note"});
    if let (Some(base), Some(extra)) = (f.as_object_mut(), fields.as_object()) {
        for (k, v) in extra {
            base.insert(k.clone(), v.clone());
        }
    }
    event("modEventEmail", f)
}

async fn events(pool: &PgPool, action: &str) -> i64 {
    count(
        pool,
        &format!("SELECT count(*) FROM moderation_event WHERE action = '{action}'"),
    )
    .await
}

async fn communication_sent(pool: &PgPool, did: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM inbox_notification
         WHERE recipient_did = $1 AND target->>'actionType' = 'communicationSent'",
    )
    .bind(did)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Make `did` tracked (a status row), as a member, with a comment.
async fn track(r: &Route, who: &Issuer, did: &str) {
    ok(
        r,
        who,
        &body(
            event("modEventComment", json!({"comment": "c"})),
            account(did),
        ),
    )
    .await;
}

fn set_member(r: &Route, member: bool) {
    *r.intake.membership.member.lock().unwrap() = member;
}

/// 's server half and: a delivered email is sent once with
/// the subject DID, subject line and content; the event stores and serves
/// them with `isDelivered: true`; the account is told `communicationSent`;
/// the status row is created `none`; no label or outbox row. Triage may
/// send. An email without content sends nothing and keeps the caller's
/// `isDelivered`; content on a record subject is refused, nothing sent.
#[crate::testing::cairn_test]
async fn a_delivered_email_is_sent_then_recorded(pool: PgPool) {
    let e = env(&pool).await;
    let (r, mailer) = email_route(e.state.clone(), &pool, Mode::Community);
    let t = e.member(TRIAGE, Role::Triage).await;
    let out = ok(
        &r,
        &t,
        &body(email(json!({"targetServices": ["x"]})), account(AUTHOR)),
    )
    .await;
    let ev = &out["event"];
    assert_eq!(ev["subjectLine"], SUBJECT);
    assert_eq!(ev["content"], CONTENT);
    assert_eq!(ev["isDelivered"], true);
    assert_eq!(ev["comment"], "note");
    let sends = mailer.sends();
    assert_eq!(sends.len(), 1);
    assert_eq!(
        (
            sends[0].did.as_str(),
            sends[0].subject.as_str(),
            sends[0].content.as_str()
        ),
        (AUTHOR, SUBJECT, CONTENT)
    );
    assert_eq!(communication_sent(&pool, AUTHOR).await, 1);
    let state: String = sqlx::query_scalar(
        "SELECT review_state FROM moderation_subject_status WHERE did = $1 AND record_path = ''",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(state, "none");
    assert_eq!(count(&pool, "SELECT count(*) FROM label").await, 0);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM enforcement_outbox").await,
        0
    );

    // No content: nothing sent, the caller's isDelivered stored.
    let out = ok(
        &r,
        &t,
        &body(
            event(
                "modEventEmail",
                json!({"subjectLine": "", "isDelivered": true}),
            ),
            account(AUTHOR),
        ),
    )
    .await;
    assert_eq!(out["event"]["isDelivered"], true);
    assert_eq!(out["event"]["subjectLine"], "");
    assert!(out["event"].get("content").is_none());
    assert_eq!(mailer.sends().len(), 1);

    // Content on a record subject.
    let err = emit(
        &r,
        &t,
        &body(
            email(json!({})),
            record(
                &pub_uri(),
                &cid_of(&crate::intake::tests::value("app.bsky.feed.post", 1)),
            ),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(status_of(&err), (400, "InvalidRequest".into()));
    assert_eq!(
        err.body().message.as_deref(),
        Some("Email can only be sent to a repo subject")
    );
    assert_eq!(mailer.sends().len(), 1);
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

/// C5: a send that is not confirmed is recorded `isDelivered: false`; the
/// account is still told `communicationSent`.
#[crate::testing::cairn_test]
async fn an_undelivered_email_is_recorded_not_delivered(pool: PgPool) {
    let e = env(&pool).await;
    let (r, mailer) = email_route(e.state.clone(), &pool, Mode::Community);
    let m = e.member(MODERATOR, Role::Moderator).await;
    mailer.answer(Outcome::NotDelivered(NotDelivered::Refused {
        status: 401,
        error: "AuthRequired".into(),
    }));
    let out = ok(&r, &m, &body(email(json!({})), account(AUTHOR))).await;
    assert_eq!(out["event"]["isDelivered"], false);
    assert_eq!(out["event"]["content"], CONTENT);
    assert_eq!(communication_sent(&pool, AUTHOR).await, 1);
}

/// items 5 and 18: refusals that can be decided before the send send
/// nothing and write nothing: a repeated `externalId`, a `reportAction` id
/// on another DID, an over-long `modTool`, a U+0000 in `comment`, content
/// over 256 KiB.
#[crate::testing::cairn_test]
async fn refusals_before_the_send_send_nothing(pool: PgPool) {
    let e = env(&pool).await;
    let (r, mailer) = email_route(e.state.clone(), &pool, Mode::Community);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let (other, _) = ReportFixture::new(&TestSubject::account("did:plc:other"))
        .insert(&pool)
        .await;
    let mut b = body(email(json!({})), account(AUTHOR));
    b["externalId"] = "ext-1".into();
    ok(&r, &m, &b).await;
    assert_eq!(mailer.sends().len(), 1);
    let before = rows(&pool).await;
    let err = emit(&r, &m, &b).await.unwrap_err();
    assert_eq!(status_of(&err), (400, "DuplicateExternalId".into()));

    let mut b = body(email(json!({})), account(AUTHOR));
    b["reportAction"] = json!({"ids": [other]});
    let err = emit(&r, &m, &b).await.unwrap_err();
    assert_eq!(status_of(&err), (400, "InvalidRequest".into()));

    let mut b = body(email(json!({})), account(AUTHOR));
    b["modTool"] = json!({"name": "x", "meta": {"pad": "p".repeat(5000)}});
    assert_eq!(status_of(&emit(&r, &m, &b).await.unwrap_err()).0, 400);

    let b = body(email(json!({"comment": "a\u{0}b"})), account(AUTHOR));
    assert_eq!(status_of(&emit(&r, &m, &b).await.unwrap_err()).0, 400);

    let b = body(
        email(json!({"content": "c".repeat(256 * 1024 + 1)})),
        account(AUTHOR),
    );
    assert_eq!(status_of(&emit(&r, &m, &b).await.unwrap_err()).0, 400);

    assert_eq!(mailer.sends().len(), 1, "no refused request sent");
    assert_eq!(rows(&pool).await, before, "no refused request wrote");
}

/// items 6 and 21 in `community`: to a tracked account that left,
/// a strike-adding email is `400 SubjectOutOfScope` and sends nothing, a
/// plain one and a strike-removing one are sent; an untracked non-member is
/// refused; with E1 down a strike email to a tracked member is `503` and a
/// plain one is sent.
#[crate::testing::cairn_test]
async fn the_scope_follows_the_strike_count(pool: PgPool) {
    let e = env(&pool).await;
    let (r, mailer) = email_route(e.state.clone(), &pool, Mode::Community);
    let m = e.member(MODERATOR, Role::Moderator).await;
    track(&r, &m, AUTHOR).await;
    set_member(&r, false);
    let err = emit(
        &r,
        &m,
        &body(email(json!({"strikeCount": 1})), account(AUTHOR)),
    )
    .await
    .unwrap_err();
    assert_eq!(status_of(&err), (400, "SubjectOutOfScope".into()));
    assert!(mailer.sends().is_empty());
    for n in [0, -1] {
        ok(
            &r,
            &m,
            &body(email(json!({"strikeCount": n})), account(AUTHOR)),
        )
        .await;
    }
    ok(&r, &m, &body(email(json!({})), account(AUTHOR))).await;
    assert_eq!(mailer.sends().len(), 3);
    // Untracked non-member.
    let err = emit(&r, &m, &body(email(json!({})), account("did:plc:stranger")))
        .await
        .unwrap_err();
    assert_eq!(status_of(&err), (400, "SubjectOutOfScope".into()));
    assert_eq!(mailer.sends().len(), 3);
    // E1 down.
    set_member(&r, true);
    *r.intake.membership.fail.lock().unwrap() = true;
    let err = emit(
        &r,
        &m,
        &body(email(json!({"strikeCount": 1})), account(AUTHOR)),
    )
    .await
    .unwrap_err();
    assert_eq!(status_of(&err).0, 503);
    ok(&r, &m, &body(email(json!({})), account(AUTHOR))).await;
    assert_eq!(mailer.sends().len(), 4);
}

/// : an email's strike fields recompute `account_strike`; the
/// view serves its policies.
#[crate::testing::cairn_test]
async fn an_email_carries_strikes(pool: PgPool) {
    let e = env(&pool).await;
    let (r, _) = email_route(e.state.clone(), &pool, Mode::Community);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let out = ok(
        &r,
        &m,
        &body(
            email(json!({"strikeCount": 2, "severityLevel": "sev-1", "policies": ["spam"]})),
            account(AUTHOR),
        ),
    )
    .await;
    assert_eq!(out["event"]["policies"], json!(["spam"]));
    assert_eq!(out["event"]["strikeCount"], 2);
    let (active, total): (i64, i64) = sqlx::query_as(
        "SELECT active_strike_count, total_strike_count FROM account_strike WHERE did = $1",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((active, total), (2, 2));
}

/// : `{ids: [r]}` with `r` a record report of the account
/// appends the email's id and changes nothing else (no status, time, note,
/// activity or notification); `{types}`, `{all}` and `{ids, all}` touch
/// nothing and succeed.
#[crate::testing::cairn_test]
async fn report_action_only_links_report_ids(pool: PgPool) {
    let e = env(&pool).await;
    let (r, _) = email_route(e.state.clone(), &pool, Mode::Community);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let (rec, _) = ReportFixture::new(&TestSubject::public_post(AUTHOR, "1"))
        .insert(&pool)
        .await;
    type Row = (
        String,
        Option<Vec<i64>>,
        Option<String>,
        chrono::DateTime<chrono::Utc>,
    );
    let read = |id: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, Row>(
                "SELECT status, action_event_ids, action_note, updated_at FROM report WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let before = read(rec).await;
    let activities = count(&pool, "SELECT count(*) FROM report_activity").await;
    let notes = count(&pool, "SELECT count(*) FROM inbox_notification").await;
    for spec in [
        json!({"types": ["tools.ozone.report.defs#reasonOther"]}),
        json!({"all": true}),
        json!({"ids": [rec], "all": true}),
    ] {
        let mut b = body(email(json!({})), account(AUTHOR));
        b["reportAction"] = spec;
        ok(&r, &m, &b).await;
    }
    assert_eq!(read(rec).await, before);
    let mut b = body(email(json!({})), account(AUTHOR));
    b["reportAction"] = json!({"ids": [rec, rec], "note": "n"});
    let out = ok(&r, &m, &b).await;
    let id = out["id"].as_i64().unwrap();
    let after = read(rec).await;
    assert_eq!(after.1, Some(vec![id]));
    assert_eq!(
        (&after.0, &after.2, after.3),
        (&before.0, &before.2, before.3)
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM report_activity").await,
        activities
    );
    // Only the four emails' communicationSent notifications were added.
    assert_eq!(
        count(&pool, "SELECT count(*) FROM inbox_notification").await,
        notes + 4
    );
    // A missing id among found ones.
    let mut b = body(email(json!({})), account(AUTHOR));
    b["reportAction"] = json!({"ids": [rec, 999_999]});
    let err = emit(&r, &m, &b).await.unwrap_err();
    assert_eq!(
        err.body().message.as_deref(),
        Some("Report IDs 999999 do not exist or do not belong to this subject")
    );
}

/// : no lock is held across the send: while a send is
/// held, a comment and a takedown on the same account commit, and the
/// email commits after them.
#[crate::testing::cairn_test]
async fn no_lock_is_held_across_the_send(pool: PgPool) {
    let e = env(&pool).await;
    let (r, mailer) = email_route(e.state.clone(), &pool, Mode::Community);
    let m = e.member(MODERATOR, Role::Moderator).await;
    track(&r, &m, AUTHOR).await;
    mailer.hold_for(Duration::from_secs(3));
    let held = {
        let r = r.clone();
        let h = bearer(&m);
        let b = serde_json::to_vec(&body(email(json!({})), account(AUTHOR))).unwrap();
        tokio::spawn(async move { handle(r, &h, &b).await.unwrap() })
    };
    while mailer.sends().is_empty() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let c = ok(
        &r,
        &m,
        &body(event("modEventComment", json!({})), account(AUTHOR)),
    )
    .await;
    let t = ok(
        &r,
        &m,
        &body(event("modEventTakedown", json!({})), account(AUTHOR)),
    )
    .await;
    assert!(!held.is_finished(), "the email is still sending");
    let out = held.await.unwrap();
    let id = out["id"].as_i64().unwrap();
    assert!(id > c["id"].as_i64().unwrap() && id > t["id"].as_i64().unwrap());
}

///: a client that disconnects during the
/// send does not cancel it; the event is still written.
#[crate::testing::cairn_test]
async fn a_disconnect_during_the_send_still_records_it(pool: PgPool) {
    let e = env(&pool).await;
    let (r, mailer) = email_route(e.state.clone(), &pool, Mode::Community);
    let m = e.member(MODERATOR, Role::Moderator).await;
    mailer.hold_for(Duration::from_secs(1));
    let client = {
        let r = r.clone();
        let h = bearer(&m);
        let b = serde_json::to_vec(&body(email(json!({})), account(AUTHOR))).unwrap();
        tokio::spawn(async move { handle(r, &h, &b).await })
    };
    while mailer.sends().is_empty() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    client.abort();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(events(&pool, "modEventEmail").await, 1);
}

fn opts<'a>(
    labelers: &'a crate::model::labels::Labelers,
    background: &'a Index,
    mailer: &'a FakeMailer,
) -> crate::intake::emit::EmitOptions<'a, Index> {
    crate::intake::emit::EmitOptions {
        labelers,
        deadline: tokio::time::Instant::now() + Duration::from_secs(10),
        interactive_first: 0,
        background,
        cascade: true,
        caller: Some(Role::Moderator.into()),
        scheduled: None,
        mailer: Some(mailer),
    }
}

fn email_event(did: &str, strikes: Option<i32>) -> crate::model::events::Event {
    let mut ev = crate::model::events::Event::new(
        crate::model::events::EventType::Email,
        crate::model::subject::Subject::account(did).unwrap(),
        MODERATOR,
    );
    ev.email_subject_line = Some(SUBJECT.into());
    ev.email_content = Some(CONTENT.into());
    ev.strike_count = strikes;
    ev
}

/// : two concurrent emails with one new
/// `externalId` both pass the pre-check and both send; one event is
/// written and the other logs `email_sent_unrecorded` with no text.
#[crate::testing::cairn_test]
async fn a_lost_race_logs_the_unrecorded_send(pool: PgPool) {
    let e = env(&pool).await;
    let (r, mailer) = email_route(e.state.clone(), &pool, Mode::Community);
    mailer.hold_for(Duration::from_millis(500));
    let logs = Capture::default();
    let _g = logs.install();
    let background = Index::default();
    let o = opts(&e.state.labelers, &background, &mailer);
    let mut ev = email_event(AUTHOR, None);
    ev.external_id = Some("same".into());
    let (a, b) = tokio::join!(r.intake.emit(&ev, &o), r.intake.emit(&ev, &o));
    assert_eq!(mailer.sends().len(), 2);
    let errs: Vec<_> = [a, b].into_iter().filter_map(Result::err).collect();
    assert_eq!(errs.len(), 1);
    assert_eq!(status_of(&errs[0]), (400, "DuplicateExternalId".into()));
    assert_eq!(events(&pool, "modEventEmail").await, 1);
    let text = logs.text();
    assert!(text.contains("email_sent_unrecorded"), "{text}");
    assert!(text.contains("DuplicateExternalId"), "{text}");
    assert!(
        !text.contains("SUBJECT-MARK") && !text.contains("CONTENT-MARK"),
        "{text}"
    );
}

/// : a send longer than 10 s re-asks the scope
/// for a strike email: the member left during the send, so `400
/// SubjectOutOfScope`, no event, no strike, `email_sent_unrecorded`. A
/// plain email to the tracked account is written with no re-check; one to
/// an untracked member who left is refused with no status row.
#[crate::testing::cairn_test]
async fn a_long_send_asks_the_scope_again(pool: PgPool) {
    let e = env(&pool).await;
    let (r, mailer) = email_route(e.state.clone(), &pool, Mode::Community);
    let m = e.member(MODERATOR, Role::Moderator).await;
    track(&r, &m, AUTHOR).await;
    mailer.hold_for(Duration::from_millis(10_300));
    let intake = r.intake.clone();
    *mailer.on_send.lock().unwrap() = Some(Arc::new(move || {
        *intake.membership.member.lock().unwrap() = false;
    }));
    let logs = Capture::default();
    let _g = logs.install();
    let background = Index::default();
    let o = opts(&e.state.labelers, &background, &mailer);
    let before = events(&pool, "modEventEmail").await;
    let err = r
        .intake
        .emit(&email_event(AUTHOR, Some(1)), &o)
        .await
        .unwrap_err();
    assert_eq!(status_of(&err), (400, "SubjectOutOfScope".into()));
    assert_eq!(events(&pool, "modEventEmail").await, before);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM account_strike WHERE total_strike_count > 0"
        )
        .await,
        0
    );
    let text = logs.text();
    assert!(text.contains("email_sent_unrecorded"), "{text}");
    assert!(text.contains("SubjectOutOfScope"), "{text}");

    // A plain email to the tracked (departed) account: no re-check.
    set_member(&r, true);
    r.intake
        .emit(&email_event(AUTHOR, Some(0)), &o)
        .await
        .unwrap();
    assert_eq!(events(&pool, "modEventEmail").await, before + 1);

    // An untracked member who leaves during the send.
    set_member(&r, true);
    let err = r
        .intake
        .emit(&email_event("did:plc:newcomer", None), &o)
        .await
        .unwrap_err();
    assert_eq!(status_of(&err), (400, "SubjectOutOfScope".into()));
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM moderation_subject_status WHERE did = 'did:plc:newcomer'"
        )
        .await,
        0
    );
}

/// : an email to an untracked member account
/// writes, in its own transaction, the service's tag event with a `lang:`
/// tag from the author feed, read beside the send.
#[crate::testing::cairn_test]
async fn an_email_runs_the_tagger_with_the_prefetched_feed(pool: PgPool) {
    let e = env(&pool).await;
    let (r, mailer) = email_route(e.state.clone(), &pool, Mode::Community);
    let fallback = url::Url::parse(r.intake.config.hydration.fallback_appview_url.as_str())
        .unwrap()
        .to_string();
    *r.intake.appview.feeds.lock().unwrap() = vec![(fallback, vec![vec!["de".into()]])];
    mailer.hold_for(Duration::from_millis(500));
    let m = e.member(MODERATOR, Role::Moderator).await;
    let out = ok(&r, &m, &body(email(json!({})), account(AUTHOR))).await;
    let id = out["id"].as_i64().unwrap();
    let (tag_id, added): (i64, Vec<String>) = sqlx::query_as(
        "SELECT id, added_tags FROM moderation_event
         WHERE action = 'modEventTag' AND subject_did = $1",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(added.contains(&"lang:de".to_owned()), "{added:?}");
    assert_eq!(
        tag_id,
        id + 1,
        "written in the email's transaction, after it"
    );
    assert!(!r.intake.appview.feed_calls.lock().unwrap().is_empty());
    assert_eq!(mailer.sends().len(), 1);
}
