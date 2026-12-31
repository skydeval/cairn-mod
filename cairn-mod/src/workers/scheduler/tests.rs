//! The scheduler, over the intake fakes.

use chrono::TimeDelta;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::communication::send::fake::FakeMailer;
use crate::config::Mode;
use crate::intake::tests::{AUTHOR, scoped};
use crate::model::labels::active_rows;
use crate::model::labels::sequencer::HOLD_KEY;
use crate::model::scheduled::schedule::schedule;
use crate::testing::log_capture::Capture;
use crate::testing::skew;
use crate::workers::reverser::TIMED_HOLD_KEY;
use crate::xrpc::scheduled::parse_schedule;
use crate::xrpc::scheduled::tests::{MODERATOR, OTHER, Route, body, count, route};
use crate::xrpc::tests::env;

const PUB: &str = "did:web:mod.example";
pub(super) const PAST: &str = "2020-01-01T00:00:00Z";

fn t(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().to_utc()
}

/// The gate with fixed draws.
#[test]
fn the_randomized_gate() {
    let after = t("2030-01-01T00:00:00Z");
    let until = Some(after + TimeDelta::minutes(10));
    // Never before `executeAfter`, whatever the draw.
    assert!(!gate(after - TimeDelta::seconds(1), after, until, 0.0));
    // At `executeAfter` p = 0: only a draw of 0 passes.
    assert!(gate(after, after, until, 0.0));
    assert!(!gate(after, after, until, 0.000_001));
    // Halfway: probability 0.05.
    let mid = after + TimeDelta::minutes(5);
    assert!(gate(mid, after, until, 0.049));
    assert!(gate(mid, after, until, 0.05));
    assert!(!gate(mid, after, until, 0.051));
    // At and after `until`: always.
    assert!(gate(after + TimeDelta::minutes(10), after, until, 0.999));
    assert!(gate(after + TimeDelta::hours(5), after, until, 0.999));
    // No `executeUntil`: a 30 s window.
    assert!(!gate(after + TimeDelta::seconds(29), after, None, 0.9));
    assert!(gate(after + TimeDelta::seconds(30), after, None, 0.9));
    // The share of draws a uniform source passes at 3/4 of the window.
    let late = after + TimeDelta::seconds(450);
    let passed = (0..10_000)
        .filter(|i| gate(late, after, until, f64::from(*i) / 10_000.0))
        .count();
    assert_eq!(passed, 751, "0.1 * 0.75 of the draws, inclusive");
    let d = draw();
    assert!((0.0..1.0).contains(&d));
}

pub(super) fn scheduler(
    r: &Route,
) -> Scheduler<
    crate::intake::tests::E1,
    crate::intake::tests::Index,
    crate::intake::tests::Records,
    crate::intake::tests::Appview,
    crate::intake::tests::Resolver,
> {
    Scheduler {
        route: r.clone(),
        draw: || 0.999,
        background: r.background.clone(),
        cascade: FIRE_CASCADES,
    }
}

/// Schedule `did` with `action` at `scheduling`; the row's id.
pub(super) async fn sched(r: &Route, did: &str, action: Value, scheduling: Value) -> i64 {
    let req =
        parse_schedule(&serde_json::to_vec(&body(&[did], action, scheduling)).unwrap()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let out = schedule(
        &r.intake,
        r.app.origin.labeler_id,
        MODERATOR,
        &req,
        deadline,
    )
    .await
    .unwrap();
    assert_eq!(out.succeeded, [did], "{:?}", out.failed);
    sqlx::query_scalar("SELECT max(id) FROM scheduled_action WHERE did = $1")
        .bind(did)
        .fetch_one(&r.intake.pool)
        .await
        .unwrap()
}

async fn row(pool: &PgPool, id: i64) -> Row {
    sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM scheduled_action WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn labels(pool: &PgPool, src: &str, did: &str) -> Vec<String> {
    let mut c = pool.acquire().await.unwrap();
    active_rows(&mut c, src, did, &[], None)
        .await
        .unwrap()
        .into_iter()
        .map(|(_, v)| v)
        .collect()
}

async fn tag_events(pool: &PgPool) -> i64 {
    count(
        pool,
        "SELECT count(*) FROM moderation_event WHERE action = 'modEventTag'",
    )
    .await
}

/// The scheduler's email event: creator, comment, subject line, content,
/// isDelivered, modTool, strike count, severity, policies, id.
type EmailRow = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<bool>,
    Option<Vec<u8>>,
    Option<i32>,
    Option<String>,
    Option<String>,
    i64,
);

async fn scheduled_email(pool: &PgPool) -> EmailRow {
    sqlx::query_as(
        "SELECT created_by, comment, email_subject_line, email_content, email_is_delivered,
                mod_tool, strike_count, severity_level, policies, id
         FROM moderation_event WHERE action = 'modEventEmail'",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

/// A scheduled takedown with an email, due now, in community mode.
async fn emailing(pool: &PgPool) -> (Route, Arc<FakeMailer>, i64) {
    let e = env(pool).await;
    e.member(MODERATOR, Role::Moderator).await;
    let mut r = route(e.state.clone(), pool, scoped(Mode::Community));
    let mailer = Arc::new(FakeMailer::default());
    r.mailer = Some(mailer.clone());
    let id = sched(
        &r,
        AUTHOR,
        json!({"comment": "why", "emailSubject": "s", "emailContent": "c"}),
        json!({"executeAt": PAST}),
    )
    .await;
    (r, mailer, id)
}

/// A send that is not delivered
/// is recorded "Communication attached to scheduled action.Email delivery
/// failed" with `isDelivered` false; the takedown stands; nothing is sent
/// twice; the chain verifies.
#[crate::testing::cairn_test]
async fn a_scheduled_email_not_delivered(pool: PgPool) {
    let (r, mailer, id) = emailing(&pool).await;
    mailer.answer(crate::communication::send::Outcome::NotDelivered(
        crate::communication::send::NotDelivered::NotSent,
    ));
    let report = scheduler(&r).pass().await.unwrap();
    assert_eq!(report.fired.len(), 1, "{report:?}");
    assert_eq!(row(&pool, id).await.status, "executed");
    assert_eq!(mailer.sends().len(), 1, "one send");
    let email = scheduled_email(&pool).await;
    assert_eq!(email.1.as_deref(), Some(EMAIL_FAILED));
    assert_eq!(email.4, Some(false));
    assert_eq!(email.3.as_deref(), Some("c"), "the content is stored");
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
    // The next pass sends nothing more.
    scheduler(&r).pass().await.unwrap();
    assert_eq!(mailer.sends().len(), 1);
}

/// When the email's transaction
/// fails after a delivered send, the takedown stands, no email event is
/// written, and `scheduled_action_email_lost` and `email_sent_unrecorded`
/// are logged without the text.
#[crate::testing::cairn_test]
async fn a_lost_scheduled_email_is_logged(pool: PgPool) {
    let (r, mailer, id) = emailing(&pool).await;
    sqlx::raw_sql(
        "CREATE FUNCTION refuse_email() RETURNS trigger LANGUAGE plpgsql AS
             $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
         CREATE TRIGGER refuse_email BEFORE INSERT ON moderation_event
             FOR EACH ROW WHEN (NEW.action = 'modEventEmail') EXECUTE FUNCTION refuse_email();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let cap = Capture::default();
    let _g = cap.install();
    let report = scheduler(&r).pass().await.unwrap();
    assert_eq!(report.fired.len(), 1, "{report:?}");
    assert_eq!(
        row(&pool, id).await.status,
        "executed",
        "the takedown stands"
    );
    assert_eq!(mailer.sends().len(), 1);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM moderation_event WHERE action = 'modEventEmail'"
        )
        .await,
        0
    );
    let log = cap.text();
    assert!(log.contains("scheduled_action_email_lost"), "{log}");
    assert!(log.contains("email_sent_unrecorded"), "{log}");
    assert!(!log.contains("scheduled_action_email_skipped"));
}

/// Whether row `id`'s email is still due.
async fn email_due(pool: &PgPool, id: i64) -> bool {
    sqlx::query_scalar("SELECT email_due FROM scheduled_action WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A fired takedown whose email was never taken, as when cairn stops
/// between the two: the intent row is refused, then no longer.
async fn fired_without_its_email(pool: &PgPool) -> (Route, Arc<FakeMailer>, i64) {
    let (r, mailer, id) = emailing(pool).await;
    sqlx::raw_sql(
        "CREATE FUNCTION refuse_intent() RETURNS trigger LANGUAGE plpgsql AS
             $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
         CREATE TRIGGER refuse_intent BEFORE INSERT ON outside_call_intent
             FOR EACH ROW WHEN (NEW.kind = 'email') EXECUTE FUNCTION refuse_intent();",
    )
    .execute(pool)
    .await
    .unwrap();
    let report = scheduler(&r).pass().await.unwrap();
    assert_eq!(report.fired.len(), 1, "{report:?}");
    assert_eq!(row(pool, id).await.status, "executed");
    assert!(mailer.sends().is_empty(), "nothing sent yet");
    assert!(email_due(pool, id).await);
    sqlx::raw_sql("DROP TRIGGER refuse_intent ON outside_call_intent")
        .execute(pool)
        .await
        .unwrap();
    (r, mailer, id)
}

/// A takedown that fired without its email being sent: the next pass sends
/// it, once, and records it.
#[crate::testing::cairn_test]
async fn an_email_whose_turn_never_came_is_sent_by_the_next_pass(pool: PgPool) {
    let (r, mailer, id) = fired_without_its_email(&pool).await;
    scheduler(&r).pass().await.unwrap();
    assert_eq!(mailer.sends().len(), 1);
    assert!(!email_due(&pool, id).await);
    let email = scheduled_email(&pool).await;
    assert_eq!(email.0, MODERATOR);
    assert_eq!(email.4, Some(true));
    scheduler(&r).pass().await.unwrap();
    assert_eq!(mailer.sends().len(), 1, "never twice");
    assert_eq!(takedowns(&pool).await, 1);
}

/// The waiting email of a takedown that no longer stands is dropped.
#[crate::testing::cairn_test]
async fn a_waiting_email_of_a_reversed_takedown_is_dropped(pool: PgPool) {
    let (r, mailer, id) = fired_without_its_email(&pool).await;
    sqlx::query("UPDATE moderation_subject_status SET takendown = false WHERE did = $1")
        .bind(AUTHOR)
        .execute(&pool)
        .await
        .unwrap();
    scheduler(&r).pass().await.unwrap();
    assert!(mailer.sends().is_empty());
    assert!(!email_due(&pool, id).await);
}

async fn takedowns(pool: &PgPool) -> i64 {
    count(
        pool,
        "SELECT count(*) FROM moderation_event WHERE action = 'modEventTakedown'",
    )
    .await
}

/// One `modEventTakedown` by
/// the scheduling moderator with the prefixed comment and the stored
/// fields; the row executed with its event; a permanent `!takedown` on the
/// public labeler, no `suspend_until`; the author notified; the tag still
/// there; `acknowledgeAccountSubjects` stored, not cascaded; a strike
/// recompute; the email sent and recorded.
#[crate::testing::cairn_test]
async fn an_exact_fire(pool: PgPool) {
    let e = env(&pool).await;
    e.member(MODERATOR, Role::Moderator).await;
    let mut r = route(e.state.clone(), &pool, scoped(Mode::Community));
    let mailer = Arc::new(FakeMailer::default());
    r.mailer = Some(mailer.clone());
    let id = sched(
        &r,
        AUTHOR,
        json!({"comment": "why", "durationInHours": 0, "acknowledgeAccountSubjects": true,
               "strikeCount": 1, "policies": ["spam"],
               "emailSubject": "s", "emailContent": "c"}),
        json!({"executeAt": PAST}),
    )
    .await;
    // An open record subject of the author's, which no cascade closes.
    let post =
        crate::model::subject::Subject::record(&format!("at://{AUTHOR}/app.bsky.feed.post/1"))
            .unwrap();
    let mut rep = crate::model::events::Event::new(
        crate::model::events::EventType::Report,
        post,
        "did:plc:reporterzaaaaaaaaaaaaaaa",
    );
    rep.report_type = Some(crate::intake::tests::REASON.to_owned());
    let mut tx = crate::db::OrderedTx::begin(&pool).await.unwrap();
    tx.lock_uri(&format!("at://{AUTHOR}/app.bsky.feed.post/1"))
        .await
        .unwrap();
    crate::model::events::write_event(&mut tx, &rep)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let tags_before = tag_events(&pool).await;
    let cap = Capture::default();
    let _g = cap.install();
    let interactive_before = *r.intake.index.calls.lock().unwrap();
    let background_before = *r.background.calls.lock().unwrap();
    let report = scheduler(&r).pass().await.unwrap();
    assert_eq!(report.fired.len(), 1, "{report:?}");
    assert_eq!(
        *r.intake.index.calls.lock().unwrap(),
        interactive_before,
        "no interactive E5 call at the fire"
    );
    assert!(
        *r.background.calls.lock().unwrap() > background_before,
        "the capture read E5 on the background class"
    );
    let (row_id, event_id) = report.fired[0];
    assert_eq!(row_id, id);
    let r1 = row(&pool, id).await;
    assert_eq!(r1.status, "executed");
    assert_eq!(r1.execution_event_id, Some(event_id));
    assert!(r1.last_executed_at.unwrap() >= t(PAST));
    assert_eq!(r1.last_executed_at, Some(r1.updated_at));
    let (by, comment, ack, strikes, policies, created): (
        String,
        Option<String>,
        Value,
        Option<i32>,
        Option<String>,
        DateTime<Utc>,
    ) = sqlx::query_as(
        "SELECT created_by, comment, meta, strike_count, policies, created_at
         FROM moderation_event WHERE id = $1",
    )
    .bind(event_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(by, MODERATOR);
    assert_eq!(comment.as_deref(), Some("[SCHEDULED_ACTION] why"));
    assert_eq!(ack["acknowledgeAccountSubjects"], true);
    assert_eq!(strikes, Some(1));
    assert_eq!(policies.as_deref(), Some("spam"));
    assert_eq!(r1.last_executed_at, Some(created), "one clock read");
    assert_eq!(labels(&pool, PUB, AUTHOR).await, ["!takedown"]);
    let (taken, until, tags): (bool, Option<DateTime<Utc>>, Vec<String>) = sqlx::query_as(
        "SELECT takendown, suspend_until, tags FROM moderation_subject_status
         WHERE did = $1 AND record_path = ''",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(taken && until.is_none());
    assert!(
        tags.contains(&scheduled::SCHEDULED_TAG.to_owned()),
        "the scheduled tag"
    );
    assert!(
        count(
            &pool,
            &format!("SELECT count(*) FROM inbox_notification WHERE recipient_did = '{AUTHOR}'")
        )
        .await
            >= 1,
        "the author is notified at the fire"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM moderation_event WHERE action = 'modEventAcknowledge'"
        )
        .await,
        0,
        "no cascade"
    );
    assert_eq!(
        count(
            &pool,
            &format!("SELECT count(*) FROM account_strike WHERE did = '{AUTHOR}'")
        )
        .await,
        1
    );
    assert!(!cap.text().contains("scheduled_action_email_skipped"));
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM moderation_event WHERE action NOT IN \
             ('modEventTakedown', 'scheduleTakedownEvent', 'modEventTag', 'modEventReport', \
              'modEventEmail')"
        )
        .await,
        0,
        "the takedown and its email only"
    );
    // The email: one send with the scheduler's slot wait,
    // after the takedown, then its event by the row's creator.
    let sends = mailer.sends();
    assert_eq!(sends.len(), 1, "{sends:?}");
    assert_eq!(
        (
            sends[0].did.as_str(),
            sends[0].subject.as_str(),
            sends[0].content.as_str()
        ),
        (AUTHOR, "s", "c")
    );
    assert_eq!(sends[0].wait, crate::communication::send::SCHEDULER_WAIT);
    let email = scheduled_email(&pool).await;
    assert_eq!(email.0, MODERATOR);
    assert_eq!(email.1.as_deref(), Some(EMAIL_DELIVERED));
    assert_eq!(
        (email.2.as_deref(), email.3.as_deref(), email.4),
        (Some("s"), Some("c"), Some(true))
    );
    assert_eq!(email.5, r1.mod_tool, "the row's modTool");
    assert_eq!(
        (email.6, email.7, email.8),
        (None, None, None),
        "no strike fields or policies"
    );
    assert!(email.9 > event_id, "after the takedown");
    assert_eq!(
        tag_events(&pool).await,
        tags_before,
        "no auto-tagger at the fire or the email"
    );
    // No E1 call: an account is a public subject.
    let calls = r.intake.membership.calls.lock().unwrap().clone();
    assert!(calls.is_empty(), "{calls:?}");
    // A second pass fires nothing.
    let again = scheduler(&r).pass().await.unwrap();
    assert!(again.fired.is_empty() && again.due == 0);
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

/// A fire that cascades closes the account's open reports with its takedown,
/// marked automated, and leaves those under review; without the flag, or
/// with the cascade off, it closes none.
#[crate::testing::cairn_test]
async fn a_fire_cascades(pool: PgPool) {
    use crate::testing::fixtures::{ReportFixture, TestSubject};
    let e = env(&pool).await;
    e.member(MODERATOR, Role::Moderator).await;
    let r = route(e.state.clone(), &pool, scoped(Mode::Community));
    let on = async |did: &str, status: &'static str| {
        let post = TestSubject::public_post(did, "1");
        let account = TestSubject::account(did);
        [
            ReportFixture::new(&post)
                .status(status)
                .insert(&pool)
                .await
                .0,
            ReportFixture::new(&account)
                .status(status)
                .insert(&pool)
                .await
                .0,
        ]
    };
    let open = on(AUTHOR, "open").await;
    let assigned = on(AUTHOR, "assigned").await;
    let kept = on(OTHER, "open").await;
    let flag = json!({"acknowledgeAccountSubjects": true});
    sched(&r, AUTHOR, flag, json!({"executeAt": PAST})).await;
    sched(&r, OTHER, json!({}), json!({"executeAt": PAST})).await;
    let mut s = scheduler(&r);
    s.cascade = true;
    let fired = s.pass().await.unwrap().fired;
    // The cascade is off unless asked for.
    let third = crate::testing::plc("third");
    let off = on(&third, "open").await;
    let flag = json!({"acknowledgeAccountSubjects": true});
    sched(&r, &third, flag, json!({"executeAt": PAST})).await;
    assert_eq!(scheduler(&r).pass().await.unwrap().fired.len(), 1);
    let closed: Vec<(i64, Vec<i64>, bool, String)> = sqlx::query_as(
        "SELECT r.id, r.action_event_ids, a.is_automated, a.created_by FROM report r
         JOIN report_activity a ON a.report_id = r.id
         WHERE r.status = 'closed' ORDER BY r.id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let want = open.map(|id| (id, vec![fired[0].1], true, MODERATOR.to_owned()));
    assert_eq!(closed, want, "not {assigned:?}, {kept:?} or {off:?}");
}

/// A duration fires `!suspend` until the fire plus 1 h.
#[crate::testing::cairn_test]
async fn a_scheduled_suspension(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, scoped(Mode::Full));
    sched(
        &r,
        AUTHOR,
        json!({"durationInHours": 1}),
        json!({"executeAt": PAST}),
    )
    .await;
    let report = scheduler(&r).pass().await.unwrap();
    let (_, event_id) = report.fired[0];
    assert_eq!(labels(&pool, PUB, AUTHOR).await, ["!suspend"]);
    let (created, until): (DateTime<Utc>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT e.created_at, s.suspend_until FROM moderation_event e
         JOIN moderation_subject_status s ON s.did = e.subject_did AND s.record_path = ''
         WHERE e.id = $1",
    )
    .bind(event_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(until, Some(created + TimeDelta::hours(1)));
}

/// One scheduler (on the primary's route, as `cairn
/// serve` runs it) fires each row in its own labeler: labeler 2's row writes
/// labeler 2's takedown, signed by its public identity, beside the primary's
/// row on the same account.
#[crate::testing::cairn_test]
async fn each_row_fires_in_its_own_labeler(pool: PgPool) {
    let e = env(&pool).await;
    e.member(MODERATOR, Role::Moderator).await;
    let l2 = e.second_labeler().await;
    let primary = route(e.state.clone(), &pool, scoped(Mode::Full));
    let theirs = route(l2.state.clone(), &pool, scoped(Mode::Full));
    let a = sched(&primary, AUTHOR, json!({}), json!({"executeAt": PAST})).await;
    let b = sched(&theirs, AUTHOR, json!({}), json!({"executeAt": PAST})).await;
    assert_eq!(
        (
            row(&pool, a).await.labeler_id,
            row(&pool, b).await.labeler_id
        ),
        (1, 2)
    );
    // The scheduler runs on the primary's route, with every labeler's keys.
    let app = crate::xrpc::AppState {
        labelers: l2.state.labelers.clone(),
        ..e.state.clone()
    };
    let r = route(app, &pool, scoped(Mode::Full));
    let report = scheduler(&r).pass().await.unwrap();
    assert_eq!(report.fired.len(), 2, "{report:?}");
    let by: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT e.labeler_id, s.labeler_id FROM scheduled_action s
         JOIN moderation_event e ON e.id = s.execution_event_id ORDER BY s.id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(by, [(1, 1), (2, 2)]);
    assert_eq!(labels(&pool, PUB, AUTHOR).await, ["!takedown"]);
    assert_eq!(
        labels(&pool, crate::testing::labelers::L2_DID, AUTHOR).await,
        ["!takedown"]
    );
}

/// A cancel that committed first leaves no takedown;
/// an already taken-down account fails "Account is already taken down"; a
/// protected tag whose `roles` lack `roleAdmin` fails its row.
#[crate::testing::cairn_test]
async fn skips_and_fails(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, scoped(Mode::Full));
    // The cancel race, settled in the fire's transaction.
    let id = sched(&r, AUTHOR, json!({}), json!({"executeAt": PAST})).await;
    let out = scheduled::cancel(&pool, 1, MODERATOR, &[AUTHOR.to_owned()], None)
        .await
        .unwrap();
    assert_eq!(out.succeeded, [AUTHOR]);
    let ev = row(&pool, id).await.takedown().takedown_event(
        crate::model::subject::Subject::account(AUTHOR).unwrap(),
        MODERATOR,
    );
    let s = scheduler(&r);
    let opts = EmitOptions {
        outside: Default::default(),
        umbrae_evidence: None,
        labelers: &s.route.app.labelers,
        deadline: Instant::now() + Duration::from_secs(10),
        interactive_first: 0,
        background: &*s.route.background,
        cascade: false,
        caller: None,
        scheduled: Some(id),
        mailer: None,
        audience: None,
    };
    let err = s.route.intake.emit(&ev, &opts).await.unwrap_err();
    assert_eq!(err.body().error, NOT_PENDING);
    assert_eq!(
        takedowns(&pool).await,
        0,
        "never both a takedown and a cancel"
    );
    assert_eq!(row(&pool, id).await.status, "cancelled");

    // Already taken down.
    let id = sched(&r, AUTHOR, json!({}), json!({"executeAt": PAST})).await;
    let mut tx = crate::db::OrderedTx::begin(&pool).await.unwrap();
    crate::model::events::write_event(
        &mut tx,
        &crate::model::events::Event::new(
            crate::model::events::EventType::Takedown,
            crate::model::subject::Subject::account(AUTHOR).unwrap(),
            MODERATOR,
        ),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let report = s.pass().await.unwrap();
    assert_eq!(report.failed, [(id, ALREADY_TAKEN_DOWN.to_owned())]);
    let r1 = row(&pool, id).await;
    assert_eq!(
        (r1.status.as_str(), r1.last_failure_reason.as_deref()),
        ("failed", Some(ALREADY_TAKEN_DOWN))
    );
    assert_eq!(takedowns(&pool).await, 1, "only the moderator's");

    // A protected tag whose roles lack roleAdmin.
    let id = sched(&r, OTHER, json!({}), json!({"executeAt": PAST})).await;
    sqlx::query(
        "INSERT INTO setting (key, did, value, scope, created_by, last_updated_by, created_at,
                              updated_at)
         VALUES ('tools.ozone.setting.protectedTags', $1,
                 '{\"scheduled-takedown\": {\"roles\": [\"tools.ozone.team.defs#roleModerator\"]}}',
                 'instance', $2, $2, clock_timestamp(), clock_timestamp())",
    )
    .bind(PUB)
    .bind(MODERATOR)
    .execute(&pool)
    .await
    .unwrap();
    let report = s.pass().await.unwrap();
    assert_eq!(
        report.failed,
        [(
            id,
            "Not allowed to action on protected tag: scheduled-takedown".to_owned()
        )]
    );
    assert_eq!(labels(&pool, PUB, OTHER).await, Vec::<String>::new());
}

/// An account is a public subject, so a departed member's row
/// fires like a member's, with E1 down and while unscoped too, and E1 is
/// never asked.
#[crate::testing::cairn_test]
async fn no_scope_at_the_fire(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, scoped(Mode::KryphocronOnly));
    let gone = sched(&r, OTHER, json!({}), json!({"executeAt": PAST})).await;
    r.intake
        .membership
        .outsiders
        .lock()
        .unwrap()
        .push(OTHER.into());
    let id = sched(&r, AUTHOR, json!({}), json!({"executeAt": PAST})).await;
    *r.intake.membership.fail.lock().unwrap() = true;
    let report = scheduler(&r).pass().await.unwrap();
    assert_eq!(report.fired.len(), 2, "{report:?}");
    assert!(report.deferred.is_empty() && report.failed.is_empty());
    assert_eq!(row(&pool, id).await.status, "executed");
    assert_eq!(row(&pool, gone).await.status, "executed");
    assert_eq!(labels(&pool, PUB, OTHER).await, ["!takedown"]);
    // Unscoped: it fires too.
    let un = route(
        e.state.clone(),
        &pool,
        crate::model::scope::ModeView::Unscoped,
    );
    let third = sched(
        &un,
        "did:plc:thirdzaaaaaaaaaaaaaaaaaa",
        json!({}),
        json!({"executeAt": PAST}),
    )
    .await;
    let report = scheduler(&un).pass().await.unwrap();
    assert_eq!(
        report.fired.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        [third]
    );
    assert!(r.intake.membership.calls.lock().unwrap().is_empty());
}

/// The scheduler waits for the reverser's pass of its
/// minute, and stops waiting at 30 s; an earlier minute's mark does not
/// count.
#[tokio::test(start_paused = true)]
async fn the_wait_for_the_reversers_minute() {
    let m = t("2030-01-01T00:01:00Z");
    let (tx, mut rx) = watch::channel(Some(t("2030-01-01T00:00:00Z")));
    let start = Instant::now();
    assert!(!wait_for_reverser(&mut rx, m, REVERSER_WAIT).await);
    assert_eq!(start.elapsed(), REVERSER_WAIT, "gave up at 30 s");
    let start = Instant::now();
    let send = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        tx.send_replace(Some(m));
        tx
    });
    assert!(wait_for_reverser(&mut rx, m, REVERSER_WAIT).await);
    assert_eq!(
        start.elapsed(),
        Duration::from_secs(5),
        "as soon as it finished"
    );
    drop(send.await.unwrap());
}

/// Two concurrent fires of one row write one takedown; the other
/// finds the row settled.
#[crate::testing::cairn_test]
async fn two_concurrent_fires_write_one_takedown(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, scoped(Mode::Full));
    let id = sched(&r, AUTHOR, json!({}), json!({"executeAt": PAST})).await;
    let s = scheduler(&r);
    let ev = row(&pool, id).await.takedown().takedown_event(
        crate::model::subject::Subject::account(AUTHOR).unwrap(),
        MODERATOR,
    );
    let opts = EmitOptions {
        outside: Default::default(),
        umbrae_evidence: None,
        labelers: &s.route.app.labelers,
        deadline: Instant::now() + Duration::from_secs(10),
        interactive_first: 0,
        background: &*s.background,
        cascade: false,
        caller: None,
        scheduled: Some(id),
        mailer: None,
        audience: None,
    };
    let (a, b) = tokio::join!(
        s.route.intake.emit(&ev, &opts),
        s.route.intake.emit(&ev, &opts)
    );
    assert_eq!(
        usize::from(a.is_ok()) + usize::from(b.is_ok()),
        1,
        "{a:?} {b:?}"
    );
    assert_eq!(takedowns(&pool).await, 1);
    let r1 = row(&pool, id).await;
    assert_eq!(r1.status, "executed");
    let done = a.or(b).unwrap();
    assert_eq!(r1.execution_event_id, Some(done.event_id));
}

/// The capture columns a URI's takedown recorded: `takedown_capture`,
/// `takedown_capture_e5`, `takedown_capture_pds`, `takedown_capture_at`.
type CaptureFields = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<DateTime<Utc>>,
);

async fn capture_fields(pool: &PgPool, uri: &str) -> CaptureFields {
    sqlx::query_as(
        "SELECT takedown_capture, takedown_capture_e5, takedown_capture_pds, takedown_capture_at
         FROM subject_record_state WHERE uri = $1",
    )
    .bind(uri)
    .fetch_optional(pool)
    .await
    .unwrap()
    .unwrap_or_default()
}

/// A moderator's account takedown commits
/// while a scheduled fire is capturing. The fire fails "Account is already
/// taken down", and its capture, whose takedown never commits, leaves the
/// moderator's takedown's capture columns as they were.
#[crate::testing::cairn_test]
async fn a_fire_that_loses_to_a_moderator_keeps_the_moderators_capture(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, scoped(Mode::Community));
    let id = sched(&r, AUTHOR, json!({}), json!({"executeAt": PAST})).await;
    // The fire's E5 calls all take the background reserve, which stalls.
    *r.background.delay.lock().unwrap() = Duration::from_millis(1500);
    let s = scheduler(&r);
    let account = crate::model::subject::Subject::account(AUTHOR).unwrap();
    let fire = row(&pool, id)
        .await
        .takedown()
        .takedown_event(account.clone(), MODERATOR);
    let fire_opts = EmitOptions {
        outside: Default::default(),
        umbrae_evidence: None,
        labelers: &s.route.app.labelers,
        deadline: Instant::now() + Duration::from_secs(10),
        interactive_first: 0,
        background: &*s.route.background,
        cascade: false,
        caller: None,
        scheduled: Some(id),
        mailer: None,
        audience: None,
    };
    let moderator = crate::model::events::Event::new(
        crate::model::events::EventType::Takedown,
        account,
        MODERATOR,
    );
    let moderator_opts = EmitOptions {
        outside: Default::default(),
        umbrae_evidence: None,
        labelers: &s.route.app.labelers,
        deadline: Instant::now() + Duration::from_secs(10),
        interactive_first: 8,
        background: &*s.route.background,
        cascade: false,
        caller: None,
        scheduled: None,
        mailer: None,
        audience: None,
    };
    let profile = crate::intake::profile_uri(AUTHOR);
    let (fired, before) = tokio::join!(s.route.intake.emit(&fire, &fire_opts), async {
        // The fire has passed its pre-checks and is capturing.
        tokio::time::sleep(Duration::from_millis(300)).await;
        s.route
            .intake
            .emit(&moderator, &moderator_opts)
            .await
            .unwrap();
        capture_fields(&pool, &profile).await
    });
    let err = fired.unwrap_err();
    assert!(is_already_taken_down(&err), "{err}");
    assert_eq!(takedowns(&pool).await, 1, "only the moderator's");
    assert!(
        before.0.is_some() && before.3.is_some(),
        "the moderator's takedown recorded its capture: {before:?}"
    );
    assert_eq!(
        capture_fields(&pool, &profile).await,
        before,
        "the fire's capture left the moderator's takedown's columns alone"
    );
}

/// The timed hold makes a pass read nothing; the
/// labels hold stops the pass at its first row; after the holds, the row
/// fires.
#[crate::testing::cairn_test]
async fn the_restore_holds(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, scoped(Mode::Full));
    sched(&r, AUTHOR, json!({}), json!({"executeAt": PAST})).await;
    sched(&r, OTHER, json!({}), json!({"executeAt": PAST})).await;
    let set = |k: &'static str, v: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO service_state (key, value, updated_at)
                 VALUES ($1, $2::jsonb, clock_timestamp())
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
            )
            .bind(k)
            .bind(v)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    set(TIMED_HOLD_KEY, "true").await;
    let s = scheduler(&r);
    let report = s.pass().await.unwrap();
    assert!(report.held && report.at.is_none() && report.due == 0);
    assert!(
        r.intake.membership.calls.lock().unwrap().is_empty()
            || r.intake
                .membership
                .calls
                .lock()
                .unwrap()
                .iter()
                .all(|(c, _)| *c == crate::model::scope::E1Caller::Request)
    );
    set(TIMED_HOLD_KEY, "false").await;
    set(HOLD_KEY, "true").await;
    let report = s.pass().await.unwrap();
    assert!(report.stopped && report.fired.is_empty());
    assert_eq!(
        report.deferred.len(),
        1,
        "the pass stopped at its first row"
    );
    set(HOLD_KEY, "false").await;
    let report = s.pass().await.unwrap();
    assert_eq!(report.fired.len(), 2);
}

/// A window row is not due before `executeAfter`; the
/// gate holds it back inside the window and lets it through at `until`.
#[crate::testing::cairn_test]
async fn windows_and_the_gate(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, scoped(Mode::Full));
    let id = sched(
        &r,
        AUTHOR,
        json!({}),
        json!({"executeAfter": "2099-01-01T00:00:00Z"}),
    )
    .await;
    let s = scheduler(&r);
    let report = s.pass().await.unwrap();
    assert_eq!(report.due, 0, "not before executeAfter");
    // Inside a wide window: the draw of 0.999 is held back.
    sqlx::query(
        "UPDATE scheduled_action SET execute_after = clock_timestamp() - interval '1 minute',
                                     execute_until = clock_timestamp() + interval '1 hour'
         WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let report = s.pass().await.unwrap();
    assert_eq!((report.due, report.gated), (1, 1));
    // Past `until`: always fires.
    sqlx::query(
        "UPDATE scheduled_action SET execute_until = clock_timestamp() - interval '1 second'
         WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let report = s.pass().await.unwrap();
    assert_eq!(report.fired.len(), 1);
}

/// A due test that fails at the after-lock clock read (a backward
/// clock step) leaves the row pending with no event.
#[crate::testing::cairn_test]
async fn not_due_under_the_lock_stays_pending(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, scoped(Mode::Full));
    let id = sched(
        &r,
        AUTHOR,
        json!({}),
        json!({"executeAt": "2099-01-01T00:00:00Z"}),
    )
    .await;
    let s = scheduler(&r);
    let row = row(&pool, id).await;
    let ev = row.takedown().takedown_event(
        crate::model::subject::Subject::account(AUTHOR).unwrap(),
        MODERATOR,
    );
    let opts = EmitOptions {
        outside: Default::default(),
        umbrae_evidence: None,
        labelers: &s.route.app.labelers,
        deadline: Instant::now() + Duration::from_secs(10),
        interactive_first: 0,
        background: &*s.route.background,
        cascade: false,
        caller: None,
        scheduled: Some(id),
        mailer: None,
        audience: None,
    };
    let err = s.route.intake.emit(&ev, &opts).await.unwrap_err();
    assert_eq!(err.body().error, NOT_DUE);
    assert!(matches!(s.refused(&err).await, Fire::Deferred(_)));
    assert_eq!(takedowns(&pool).await, 0);
}

/// A fire that failed because the database could not be reached for a
/// moment (a full pool, a dropped connection) stays pending, though the
/// database answers again by the time the failure is judged.
#[crate::testing::cairn_test]
async fn a_database_blip_at_the_fire_stays_pending(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, scoped(Mode::Full));
    let s = scheduler(&r);
    let blips = || {
        [
            sqlx::Error::PoolTimedOut,
            sqlx::Error::Io(std::io::ErrorKind::ConnectionReset.into()),
        ]
    };
    for b in blips() {
        let x = crate::error::Error::from(b).to_xrpc();
        assert_eq!(x.status(), 500);
        assert!(matches!(s.refused(&x).await, Fire::Deferred(_)), "{x:?}");
    }
    // Any other internal failure still fails the row.
    let x = crate::error::Error::from(sqlx::Error::RowNotFound).to_xrpc();
    assert!(matches!(s.refused(&x).await, Fire::Failed(_)));

    // The fire itself, with every connection of its pool taken.
    let id = sched(&r, AUTHOR, json!({}), json!({"executeAt": PAST})).await;
    let due = row(&pool, id).await;
    let small = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_millis(300))
        .connect(&crate::testing::db_url(&pool).await)
        .await
        .unwrap();
    let starved = route(e.state.clone(), &small, scoped(Mode::Full));
    let s = scheduler(&starved);
    let taken = small.acquire().await.unwrap();
    let fire = s.fire(&due).await;
    drop(taken);
    assert!(matches!(fire, Fire::Deferred(_)));
    assert_eq!(row(&pool, id).await.status, "pending");
}

/// A deadlock inside the fire's event transaction (SQLSTATE
/// `40P01`) leaves the row pending and deferred with the reason, writes no
/// takedown, and the next pass fires it. The deadlock is forced: another
/// transaction holds the row the fire locks after the chain-tip lock, then
/// asks for the chain-tip lock the fire holds.
#[crate::testing::cairn_test]
async fn a_deadlock_at_the_fire_stays_pending(pool: PgPool) {
    use crate::db::locks::{CHAIN_TIP_CLASS, CHAIN_TIP_KEY};
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, scoped(Mode::Full));
    let id = sched(&r, AUTHOR, json!({}), json!({"executeAt": PAST})).await;
    let mut other = pool.begin().await.unwrap();
    // The fire's backend is the one that detects the cycle (it waits first,
    // and this one waits longer before checking where the role may say so).
    let superuser: bool =
        sqlx::query_scalar("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
            .fetch_one(&mut *other)
            .await
            .unwrap();
    if superuser {
        sqlx::query("SET LOCAL deadlock_timeout = '30s'")
            .execute(&mut *other)
            .await
            .unwrap();
    }
    sqlx::query("SELECT 1 FROM scheduled_action WHERE id = $1 FOR UPDATE")
        .bind(id)
        .execute(&mut *other)
        .await
        .unwrap();
    let s = scheduler(&r);
    let pass = tokio::spawn(async move { s.pass().await });
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                            WHERE datname = current_database() AND wait_event_type = 'Lock'
                              AND query LIKE 'SELECT status FROM scheduled_action%FOR UPDATE')",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        if waiting {
            break;
        }
        assert!(Instant::now() < until, "the fire never waited on the row");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
        .bind(CHAIN_TIP_CLASS)
        .bind(CHAIN_TIP_KEY)
        .execute(&mut *other)
        .await
        .expect("the fire is the deadlock's victim");
    let report = pass.await.unwrap().unwrap();
    other.rollback().await.unwrap();
    assert_eq!(
        report.deferred,
        [(id, "deadlock detected (40P01)".to_owned())],
        "{report:?}"
    );
    assert!(report.failed.is_empty() && report.fired.is_empty());
    let after = row(&pool, id).await;
    assert_eq!(after.status, "pending");
    assert_eq!(after.last_failure_reason, None);
    assert_eq!(takedowns(&pool).await, 0);
    assert_eq!(
        deferral(&pool, id).map(|d| d.reason).as_deref(),
        Some("deadlock detected (40P01)")
    );
    let report = scheduler(&r).pass().await.unwrap();
    assert_eq!(report.fired.len(), 1, "{report:?}");
    assert_eq!(row(&pool, id).await.status, "executed");
    assert!(deferral(&pool, id).is_none());
}

/// The one-clock rule with the host's clock 5 minutes off: the row's
/// stamps and the fired event are the database clock's.
#[crate::testing::cairn_test]
async fn stamps_follow_the_database_clock_on_a_skewed_host(pool: PgPool) {
    let url = crate::testing::db_url(&pool).await;
    for offset in skew::SKEWS {
        sqlx::query(
            "TRUNCATE scheduled_action, moderation_event, moderation_subject_status,
                      inbox_notification, tracked_account, label CASCADE",
        )
        .execute(&pool)
        .await
        .unwrap();
        skew::run_skewed("workers::scheduler::tests::skewed_child", offset, &url);
    }
}

#[tokio::test]
#[ignore = "run by stamps_follow_the_database_clock_on_a_skewed_host in a child process"]
async fn skewed_child() {
    let Some((url, offset)) = skew::child_env() else {
        return;
    };
    let pool = crate::db::connect(&url).await.unwrap();
    skew::assert_skewed(&pool, offset).await;
    let before = skew::db_clock(&pool).await;
    let mut h = crate::intake::tests::intake(&pool, scoped(Mode::Full));
    h.scope = crate::model::scope::ScopeHandle::fixed(scoped(Mode::Full));
    let req = parse_schedule(
        &serde_json::to_vec(&body(&[AUTHOR], json!({}), json!({"executeAt": PAST}))).unwrap(),
    )
    .unwrap();
    let out = schedule(
        &h,
        1,
        MODERATOR,
        &req,
        Instant::now() + Duration::from_secs(10),
    )
    .await
    .unwrap();
    assert_eq!(out.succeeded, [AUTHOR]);
    let (created, id): (DateTime<Utc>, i64) =
        sqlx::query_as("SELECT created_at, id FROM scheduled_action")
            .fetch_one(&pool)
            .await
            .unwrap();
    let mid = skew::db_clock(&pool).await;
    skew::assert_db_time(created, before, mid);
    assert!(scheduled::mark_failed(&pool, id, "x").await.unwrap());
    let after = skew::db_clock(&pool).await;
    let updated: DateTime<Utc> =
        sqlx::query_scalar("SELECT updated_at FROM scheduled_action WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    skew::assert_db_time(updated, mid, after);
    let event: DateTime<Utc> = sqlx::query_scalar(
        "SELECT created_at FROM moderation_event WHERE action = 'scheduleTakedownEvent'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    skew::assert_db_time(event, before, mid);
    skew::ok();
}
