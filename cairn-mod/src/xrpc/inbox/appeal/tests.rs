//! Inbox appeals.

use std::sync::Arc;

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::config::Mode;
use crate::intake::tests::{FakeIntake, intake, scoped};
use crate::model::events::{Event, EventType};
use crate::model::inbox::inbox_appeal::NSID;
use crate::model::subject::Subject;
use crate::xrpc::inbox::subjects::full_subject;
use crate::xrpc::inbox::tests::{AUTHOR, MOD, account, act, on, post, take_down, write};
use crate::xrpc::tests::env;

fn route(
    app: &AppState,
    mode: Mode,
    pool: &PgPool,
) -> AppealRoute<
    crate::intake::tests::E1,
    crate::intake::tests::Index,
    crate::intake::tests::Records,
    crate::intake::tests::Appview,
    crate::intake::tests::Resolver,
> {
    let i: FakeIntake = intake(pool, scoped(mode));
    AppealRoute {
        app: app.clone(),
        intake: Arc::new(i),
    }
}

fn repo() -> Value {
    json!({"$type": "com.atproto.admin.defs#repoRef", "did": AUTHOR})
}

fn body(subject: Value, action: Option<Value>, reason: Option<&str>) -> Vec<u8> {
    let mut b = json!({"subject": subject});
    if let Some(a) = action {
        b["action"] = a;
    }
    if let Some(r) = reason {
        b["reason"] = r.into();
    }
    serde_json::to_vec(&b).unwrap()
}

fn action_ref(id: i64) -> Value {
    json!({"$type": format!("{NSID}#actionRef"), "id": id})
}

fn takedown_ref() -> Value {
    json!({"$type": format!("{NSID}#takedownRef")})
}

fn label_ref(v: &str) -> Value {
    json!({"$type": format!("{NSID}#labelRef"), "val": v})
}

/// The rows a refusal must leave as they were.
async fn state(pool: &PgPool) -> (i64, i64, Option<Vec<u8>>, Option<bool>) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM moderation_event), (SELECT count(*) FROM report),
                (SELECT hash FROM moderation_event ORDER BY chain_seq DESC LIMIT 1),
                (SELECT appealed FROM moderation_subject_status WHERE did = $1 AND record_path = '')",
    )
    .bind(AUTHOR)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn suspend(pool: &PgPool) -> i64 {
    let mut ev = Event::new(EventType::Takedown, account(), MOD);
    ev.duration_in_hours = Some(48);
    write(pool, &ev).await
}

fn code(e: &XrpcError) -> (u16, String) {
    (e.status().as_u16(), e.body().error.to_string())
}

/// The author's appeal of the takedown by `actionRef`.
#[crate::testing::cairn_test]
async fn the_author_appeals(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(&e.state, Mode::Community, &pool);
    let td = suspend(&pool).await;
    let v = appeal_as(
        &r,
        AUTHOR,
        false,
        &body(repo(), Some(action_ref(td)), Some("please")),
    )
    .await
    .unwrap();
    assert_eq!(v["appeal"]["state"], "pending");
    assert_eq!(v["availableActions"], json!([]));
    assert_eq!(v["subject"]["did"], AUTHOR);
    type Ev = (
        i64,
        String,
        String,
        Option<i64>,
        Option<String>,
        Option<String>,
        Option<String>,
        chrono::DateTime<chrono::Utc>,
    );
    let ev: Ev = sqlx::query_as(
        "SELECT id, created_by, report_type, appeal_action_id, appeal_action_type,
                appeal_submitted_by, comment, created_at
         FROM moderation_event WHERE action = 'modEventReport'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(ev.1, AUTHOR);
    assert_eq!(ev.2, "tools.ozone.report.defs#reasonAppeal");
    assert_eq!(ev.3, Some(td));
    assert_eq!(ev.4.as_deref(), Some(format!("{NSID}#actionRef").as_str()));
    assert_eq!(ev.5, None);
    assert_eq!(ev.6.as_deref(), Some("please"));
    let (appealed, review): (Option<bool>, String) = sqlx::query_as(
        "SELECT appealed, review_state FROM moderation_subject_status
         WHERE did = $1 AND record_path = ''",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((appealed, review.as_str()), (Some(true), "escalated"));
    type Rep = (
        i64,
        Option<Vec<i64>>,
        String,
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
        String,
    );
    let rep: Rep = sqlx::query_as(
        "SELECT event_id, action_event_ids, status, created_at, updated_at, reporter_did FROM report",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(rep.0, ev.0);
    assert_eq!(rep.1, Some(vec![td]));
    assert_eq!(rep.2, "open");
    assert_eq!(
        (rep.3, rep.4),
        (ev.7, ev.7),
        "the ticket's times are the event's"
    );
    assert_eq!(rep.5, AUTHOR);
    // The router meets the event later and skips it.
    crate::model::reports::router::run_batch(&pool, "did:web:mod.example")
        .await
        .unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM report")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 1);
    // No notification for the appeal itself.
    let notes: i64 =
        sqlx::query_scalar("SELECT count(*) FROM inbox_notification WHERE source_key LIKE $1")
            .bind(format!("moderation-event:{}:%", ev.0))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(notes, 0);
    // A second appeal is refused.
    let before = state(&pool).await;
    let err = appeal_as(&r, AUTHOR, false, &body(repo(), Some(action_ref(td)), None))
        .await
        .unwrap_err();
    assert_eq!(code(&err), (403, "AlreadyAppealed".into()));
    assert_eq!(
        err.body().message.as_deref(),
        Some("Awaiting decision on previous appeal")
    );
    assert_eq!(state(&pool).await, before);
}

/// Refusals write nothing.
#[crate::testing::cairn_test]
async fn refusals_write_nothing(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(&e.state, Mode::Community, &pool);
    // A reported-only account: nothing actioned.
    let mut rep = Event::new(
        EventType::Report,
        account(),
        "did:plc:someonezaaaaaaaaaaaaaaaa",
    );
    rep.report_type = Some("tools.ozone.report.defs#reasonRudeness".into());
    write(&pool, &rep).await;
    let before = state(&pool).await;
    let refused = |b: Vec<u8>, who: &'static str| {
        let r = &r;
        async move { code(&appeal_as(r, who, false, &b).await.unwrap_err()) }
    };
    let na = (403, "NotAppealable".to_owned());
    assert_eq!(
        refused(body(repo(), None, None), AUTHOR).await,
        na,
        "never actioned"
    );
    assert_eq!(state(&pool).await, before);
    let td = suspend(&pool).await;
    let mid = state(&pool).await;
    for (what, b) in [
        (
            "no such event",
            body(repo(), Some(action_ref(td + 1000)), None),
        ),
        (
            "!takedown label",
            body(repo(), Some(label_ref("!takedown")), None),
        ),
        (
            "a value never applied",
            body(repo(), Some(label_ref("spam")), None),
        ),
    ] {
        assert_eq!(refused(b, AUTHOR).await, na, "{what}");
        assert_eq!(state(&pool).await, mid, "{what}");
    }
    // Another account's subject.
    assert_eq!(
        refused(
            body(repo(), Some(action_ref(td)), None),
            "did:plc:strangerzaaaaaaaaaaaaaaa"
        )
        .await,
        na
    );
    // takedownRef after a reversal: not in force.
    write(
        &pool,
        &Event::new(EventType::ReverseTakedown, account(), MOD),
    )
    .await;
    let after_rev = state(&pool).await;
    assert_eq!(
        refused(body(repo(), Some(takedown_ref()), None), AUTHOR).await,
        na
    );
    assert_eq!(state(&pool).await, after_rev);
    // The window: a back-dated, folded, in-force takedown.
    let td2 = suspend(&pool).await;
    sqlx::query(
        "UPDATE moderation_event SET created_at = clock_timestamp() - interval '7 months'
         WHERE id = $1",
    )
    .bind(td2)
    .execute(&pool)
    .await
    .unwrap();
    let expired = state(&pool).await;
    let we = (403, "AppealWindowExpired".to_owned());
    assert_eq!(
        refused(body(repo(), Some(action_ref(td2)), None), AUTHOR).await,
        we
    );
    assert_eq!(
        refused(body(repo(), Some(takedown_ref()), None), AUTHOR).await,
        we
    );
    assert_eq!(state(&pool).await, expired);
    // With no action, accepted on the expired subject.
    appeal_as(&r, AUTHOR, false, &body(repo(), None, None))
        .await
        .unwrap();
}

/// With no appeal reason in the list, an action is still offered for appeal
/// and the appeal is taken.
#[crate::testing::cairn_test]
async fn an_appeal_needs_no_listed_reason(pool: PgPool) {
    let e = env(&pool).await;
    let mut app = e.state.clone();
    let mut list = (*app.reasons.get()).clone();
    list.reasons.clear();
    app.reasons = list.into();
    let r = route(&app, Mode::Community, &pool);
    let td = suspend(&pool).await;
    let now = crate::xrpc::compat::db_now(&pool).await.unwrap();
    let s = full_subject(
        &pool,
        &Ctx::of(&app, now),
        &crate::model::subject::StatusKey::new(AUTHOR, "", ""),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(s.appeal.available_actions(), ["appeal"]);
    let v = appeal_as(&r, AUTHOR, false, &body(repo(), Some(action_ref(td)), None))
        .await
        .unwrap();
    assert_eq!(v["appeal"]["state"], "pending");
}

/// On behalf. The account is a public subject, so
/// a moderator-filed appeal has no scope row: it is filed though the author
/// left the community and E1 is down, with no E1 call.
#[crate::testing::cairn_test]
async fn on_behalf(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(&e.state, Mode::Community, &pool);
    let td = suspend(&pool).await;
    *r.intake.membership.member.lock().unwrap() = false;
    *r.intake.membership.fail.lock().unwrap() = true;
    // The author's own appeal on a post (an account appeal pending would
    // block it).
    let p = take_down(&pool, 9).await;
    let strong = json!({"$type": "com.atproto.repo.strongRef",
                        "uri": post(9).uri().unwrap(), "cid": crate::intake::tests::cid_of(&json!({"a": 1}))});
    appeal_as(&r, AUTHOR, false, &body(strong, Some(action_ref(p)), None))
        .await
        .unwrap();
    appeal_as(
        &r,
        "did:plc:triagezaaaaaaaaaaaaaaaaa",
        true,
        &body(repo(), Some(action_ref(td)), Some("MEMBER-REASON-MARKER")),
    )
    .await
    .unwrap();
    assert!(r.intake.membership.calls.lock().unwrap().is_empty());
    let (ev, by, sub): (i64, String, Option<String>) = sqlx::query_as(
        "SELECT id, created_by, appeal_submitted_by FROM moderation_event
         WHERE action = 'modEventReport' AND subject_record_path = ''",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (by.as_str(), sub.as_deref()),
        (AUTHOR, Some("did:plc:triagezaaaaaaaaaaaaaaaaa"))
    );
    // Its close notifies the author, not the member.
    let ticket: i64 = sqlx::query_scalar("SELECT id FROM report WHERE event_id = $1")
        .bind(ev)
        .fetch_one(&pool)
        .await
        .unwrap();
    crate::xrpc::inbox::tests::activity(
        &pool,
        ticket,
        crate::model::reports::ActivityType::Close,
        None,
    )
    .await;
    let to: Vec<String> = sqlx::query_scalar(
        "SELECT recipient_did FROM inbox_notification WHERE reason = 'appealResolved'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(to, vec![AUTHOR.to_owned()]);
    // A non-member cannot appeal for someone else.
    let err = appeal_as(
        &r,
        "did:plc:strangerzaaaaaaaaaaaaaaa",
        false,
        &body(repo(), None, None),
    )
    .await
    .unwrap_err();
    assert_eq!(code(&err), (403, "NotAppealable".into()));
    // No author-facing response carries the member's reason or DID.
    let author = e.issuer(AUTHOR);
    let mut text = String::new();
    for nsid in [
        super::super::LIST_ACTIONED_SUBJECTS,
        super::super::LIST_NOTIFICATIONS,
    ] {
        text.push_str(&e.get(nsid, "", Some(&author)).await.1.to_string());
    }
    assert!(
        !text.contains("MEMBER-REASON-MARKER")
            && !text.contains("did:plc:triagezaaaaaaaaaaaaaaaaa"),
        "{text}"
    );
    let _ = Role::Triage;
}

/// An appeal of a takedown that closed reports in queue Q lands in
/// Q; a `labelRef` follows the one queue recommending the value.
#[crate::testing::cairn_test]
async fn the_appeal_queue(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(&e.state, Mode::Community, &pool);
    let q: i32 = sqlx::query_scalar(
        "INSERT INTO report_queue (name, subject_types, report_types, recommended_policies,
                                   recommended_labels, created_by, created_at, updated_at, enabled)
         VALUES ('Q', '{account}', '{x}', '{}', '{}', 'did:plc:azaaaaaaaaaaaaaaaaaaaaaa', clock_timestamp(),
                 clock_timestamp(), true)
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let s = crate::testing::TestSubject::account(AUTHOR);
    let rid = crate::xrpc::inbox::tests::filed(
        &pool,
        &s,
        "did:plc:rlzaaaaaaaaaaaaaaaaaaaaa",
        "tools.ozone.report.defs#reasonRudeness",
        None,
    )
    .await;
    sqlx::query("UPDATE report SET queue_id = $2, status = 'queued' WHERE id = $1")
        .bind(rid)
        .bind(q)
        .execute(&pool)
        .await
        .unwrap();
    let mut td = Event::new(EventType::Takedown, account(), MOD);
    td.report_action = on(vec![rid], None);
    let td = act(&pool, &td).await;
    appeal_as(&r, AUTHOR, false, &body(repo(), Some(action_ref(td)), None))
        .await
        .unwrap();
    let (queue, status): (i32, String) = sqlx::query_as(
        "SELECT queue_id, status FROM report WHERE report_type = 'tools.ozone.report.defs#reasonAppeal'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((queue, status.as_str()), (q, "queued"));
}

/// A reversal committing after the checks and before the lock is
/// refused under the lock.
#[crate::testing::cairn_test]
async fn a_reversal_between_the_checks_and_the_lock(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(&e.state, Mode::Community, &pool);
    suspend(&pool).await;
    let raw: Value = serde_json::from_slice(&body(repo(), Some(takedown_ref()), None)).unwrap();
    let input = AppealInput::parse(&raw).unwrap();
    let now = crate::xrpc::compat::db_now(&pool).await.unwrap();
    let plan = check(
        &pool,
        &InboxLabeler::origin(&e.state),
        &input,
        AUTHOR,
        false,
        &e.state.config.inbox,
        now,
    )
    .await
    .unwrap();
    write(
        &pool,
        &Event::new(EventType::ReverseTakedown, account(), MOD),
    )
    .await;
    let before = state(&pool).await;
    let err = r
        .intake
        .file_inbox_appeal(
            &plan,
            None,
            None,
            &e.state.config.inbox,
            "did:web:mod.example",
            tokio::time::Instant::now() + std::time::Duration::from_secs(10),
        )
        .await
        .unwrap_err();
    assert_eq!(code(&err), (403, "NotAppealable".into()));
    assert_eq!(state(&pool).await, before);
    let _ = Subject::account(AUTHOR);
}

fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + std::time::Duration::from_secs(10)
}

/// The author's `createReport` appeal of `subject`.
fn create_report_appeal(subject: Subject) -> crate::intake::Report {
    crate::intake::Report {
        subject,
        cid: None,
        reason_type: crate::model::inbox::appeal::INBOX_APPEAL_REASON.into(),
        reason: None,
        created_by: AUTHOR.into(),
        path: crate::model::scope::Path::CreateReport { appeal: true },
        mod_tool: None,
        mod_tool_json: None,
        labeler_id: crate::model::labeler::PRIMARY,
    }
}

fn strong(n: u32) -> Value {
    json!({"$type": "com.atproto.repo.strongRef", "uri": post(n).uri().unwrap(),
           "cid": crate::intake::tests::cid_of(&json!({"n": n}))})
}

/// A `createReport` appeal while an inbox appeal is pending is
/// `403 AlreadyAppealed`.
#[crate::testing::cairn_test]
async fn a_create_report_appeal_while_pending(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(&e.state, Mode::Community, &pool);
    let td = suspend(&pool).await;
    appeal_as(&r, AUTHOR, false, &body(repo(), Some(action_ref(td)), None))
        .await
        .unwrap();
    let before = state(&pool).await;
    let err = r
        .intake
        .file_report(&create_report_appeal(account()), deadline())
        .await
        .unwrap_err();
    assert_eq!(code(&err), (403, "AlreadyAppealed".into()));
    assert_eq!(state(&pool).await, before);
}

/// An inbox appeal while a `createReport` appeal awaits the
/// router is `403 AlreadyAppealed`, with no second event.
#[crate::testing::cairn_test]
async fn router_lag(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(&e.state, Mode::Community, &pool);
    let td = suspend(&pool).await;
    r.intake
        .file_report(&create_report_appeal(account()), deadline())
        .await
        .unwrap();
    let before = state(&pool).await;
    assert_eq!(before.1, 0, "not yet materialized");
    let err = appeal_as(&r, AUTHOR, false, &body(repo(), Some(action_ref(td)), None))
        .await
        .unwrap_err();
    assert_eq!(code(&err), (403, "AlreadyAppealed".into()));
    assert_eq!(state(&pool).await, before);
}

/// In every mode, a `takedownRef`
/// resolves cairn's in-force label-only takedown; the author's own appeal
/// needs no E1, so it is accepted with E1 down, also in `kryphocron_only`.
#[crate::testing::cairn_test]
async fn a_takedown_ref_in_every_mode(pool: PgPool) {
    let e = env(&pool).await;
    for (n, mode) in [
        (1, Mode::KryphocronOnly),
        (2, Mode::Community),
        (3, Mode::Full),
    ] {
        let r = route(&e.state, mode, &pool);
        *r.intake.membership.fail.lock().unwrap() = true;
        let td = take_down(&pool, n).await;
        appeal_as(
            &r,
            AUTHOR,
            false,
            &body(strong(n), Some(takedown_ref()), None),
        )
        .await
        .unwrap_or_else(|e| panic!("{mode:?}: {e:?}"));
        let ids: Option<Vec<i64>> =
            sqlx::query_scalar("SELECT action_event_ids FROM report WHERE record_path = $1")
                .bind(format!("app.bsky.feed.post/{n}"))
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(ids, Some(vec![td]), "{mode:?}");
    }
}

/// A `labelRef` to a back-dated label is `403 AppealWindowExpired`,
/// writing nothing.
#[crate::testing::cairn_test]
async fn an_expired_label_ref(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(&e.state, Mode::Community, &pool);
    let uri = post(7).uri().unwrap();
    crate::xrpc::compat_tests::label_event(&e, &uri, Some("bafyreipost7"), &["spam"], &[]).await;
    sqlx::query(
        "UPDATE moderation_event SET created_at = clock_timestamp() - interval '7 months'
         WHERE action = 'modEventLabel' AND subject_record_path = 'app.bsky.feed.post/7'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = state(&pool).await;
    let err = appeal_as(
        &r,
        AUTHOR,
        false,
        &body(strong(7), Some(label_ref("spam")), None),
    )
    .await
    .unwrap_err();
    assert_eq!(code(&err), (403, "AppealWindowExpired".into()));
    assert_eq!(state(&pool).await, before);
}

/// What is offered is what is accepted: a ticket closed without an answering
/// event keeps the flag, so a new label offers nothing and a submission is
/// refused; once an acknowledge clears the flag, both say yes.
#[crate::testing::cairn_test]
async fn offered_is_accepted(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(&e.state, Mode::Community, &pool);
    let offered = |pool: PgPool, app: AppState| async move {
        let now = crate::xrpc::compat::db_now(&pool).await.unwrap();
        let ctx = Ctx::of(&app, now);
        let s = full_subject(
            &pool,
            &ctx,
            &crate::model::subject::StatusKey::new(AUTHOR, "", ""),
        )
        .await
        .unwrap()
        .unwrap();
        s.appeal.available_actions()
    };
    crate::xrpc::compat_tests::label_event(&e, AUTHOR, None, &["spam"], &[]).await;
    appeal_as(
        &r,
        AUTHOR,
        false,
        &body(repo(), Some(label_ref("spam")), None),
    )
    .await
    .unwrap();
    sqlx::query("UPDATE report SET status = 'closed', closed_at = clock_timestamp()")
        .execute(&pool)
        .await
        .unwrap();
    crate::xrpc::compat_tests::label_event(&e, AUTHOR, None, &["rude"], &[]).await;
    assert_eq!(
        offered(pool.clone(), e.state.clone()).await,
        Vec::<&str>::new()
    );
    let err = appeal_as(
        &r,
        AUTHOR,
        false,
        &body(repo(), Some(label_ref("rude")), None),
    )
    .await
    .unwrap_err();
    assert_eq!(code(&err), (403, "AlreadyAppealed".into()));
    write(&pool, &Event::new(EventType::Acknowledge, account(), MOD)).await;
    assert_eq!(offered(pool.clone(), e.state.clone()).await, vec!["appeal"]);
    appeal_as(
        &r,
        AUTHOR,
        false,
        &body(repo(), Some(label_ref("rude")), None),
    )
    .await
    .unwrap();
}

async fn queue(
    pool: &PgPool,
    name: &str,
    report_type: &str,
    labels: &[&str],
    tags: &[&str],
) -> i32 {
    let v = |s: &[&str]| s.iter().map(|x| (*x).to_owned()).collect::<Vec<String>>();
    sqlx::query_scalar(
        "INSERT INTO report_queue (name, subject_types, report_types, recommended_policies,
                                   recommended_labels, account_tags, created_by, created_at,
                                   updated_at, enabled)
         VALUES ($1, '{account,record}', $2, '{}', $3, $4, 'did:plc:azaaaaaaaaaaaaaaaaaaaaaa', clock_timestamp(),
                 clock_timestamp(), true)
         RETURNING id",
    )
    .bind(name)
    .bind(vec![report_type.to_owned()])
    .bind(v(labels))
    .bind(v(tags))
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn ticket_queue(pool: &PgPool, n: u32) -> (i64, i32) {
    sqlx::query_as(
        "SELECT id, queue_id FROM report
         WHERE report_type = 'tools.ozone.report.defs#reasonAppeal' AND record_path = $1",
    )
    .bind(format!("app.bsky.feed.post/{n}"))
    .fetch_one(pool)
    .await
    .unwrap()
}

/// A takedown that closed reports in two queues falls to the
/// matcher; a `labelRef` follows the one queue recommending its value, and
/// with two such queues the matcher; an account-tag match by the author's
/// tags (not the member's, on behalf) carries the router's routing note.
#[crate::testing::cairn_test]
async fn the_appeal_queue_fallbacks(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(&e.state, Mode::Community, &pool);
    let appeal_reason = crate::model::inbox::appeal::INBOX_APPEAL_REASON;
    let rude = "tools.ozone.report.defs#reasonRudeness";
    let q1 = queue(&pool, "Q1", rude, &[], &[]).await;
    let q2 = queue(
        &pool,
        "Q2",
        "tools.ozone.report.defs#reasonMisleadingSpam",
        &[],
        &[],
    )
    .await;
    let m = queue(&pool, "M", appeal_reason, &[], &[]).await;
    let l1 = queue(&pool, "L1", "com.example.none", &["spam"], &[]).await;
    // Two queues: the matcher.
    let s = crate::testing::TestSubject::public_post(AUTHOR, "1");
    let mut ids = Vec::new();
    for (q, reason) in [
        (q1, rude),
        (q2, "tools.ozone.report.defs#reasonMisleadingSpam"),
    ] {
        let id = crate::xrpc::inbox::tests::filed(
            &pool,
            &s,
            "did:plc:rlzaaaaaaaaaaaaaaaaaaaaa",
            reason,
            None,
        )
        .await;
        sqlx::query("UPDATE report SET queue_id = $2, status = 'queued' WHERE id = $1")
            .bind(id)
            .bind(q)
            .execute(&pool)
            .await
            .unwrap();
        ids.push(id);
    }
    let mut td = Event::new(EventType::Takedown, post(1), MOD);
    td.subject_cid = Some("bafyreipost1".into());
    td.report_action = on(ids, None);
    let td = act(&pool, &td).await;
    appeal_as(
        &r,
        AUTHOR,
        false,
        &body(strong(1), Some(action_ref(td)), None),
    )
    .await
    .unwrap();
    assert_eq!(ticket_queue(&pool, 1).await.1, m);
    // One queue recommending the value.
    for n in [2, 3] {
        let uri = post(n).uri().unwrap();
        let cid = format!("bafyreipost{n}");
        crate::xrpc::compat_tests::label_event(&e, &uri, Some(&cid), &["spam"], &[]).await;
    }
    appeal_as(
        &r,
        AUTHOR,
        false,
        &body(strong(2), Some(label_ref("spam")), None),
    )
    .await
    .unwrap();
    assert_eq!(ticket_queue(&pool, 2).await.1, l1);
    // Two: the matcher.
    queue(&pool, "L2", "com.example.none", &["spam"], &[]).await;
    appeal_as(
        &r,
        AUTHOR,
        false,
        &body(strong(3), Some(label_ref("spam")), None),
    )
    .await
    .unwrap();
    assert_eq!(ticket_queue(&pool, 3).await.1, m);
    // Tags: the member's tag queue is older (a lower id), so only the
    // author's tags can route to the other.
    for (did, tag) in [
        ("did:plc:triagezaaaaaaaaaaaaaaaaa", "membertag"),
        (AUTHOR, "authortag"),
    ] {
        let mut t = Event::new(EventType::Tag, Subject::account(did).unwrap(), MOD);
        t.add_tags = vec![tag.into()];
        write(&pool, &t).await;
    }
    queue(&pool, "TM", appeal_reason, &[], &["membertag"]).await;
    let ta = queue(&pool, "TA", appeal_reason, &[], &["authortag"]).await;
    let p4 = take_down(&pool, 4).await;
    appeal_as(
        &r,
        "did:plc:triagezaaaaaaaaaaaaaaaaa",
        true,
        &body(strong(4), Some(action_ref(p4)), None),
    )
    .await
    .unwrap();
    let (ticket, q) = ticket_queue(&pool, 4).await;
    assert_eq!(q, ta);
    let note: String = sqlx::query_scalar(
        "SELECT internal_note FROM report_activity
         WHERE report_id = $1 AND activity_type = 'noteActivity'",
    )
    .bind(ticket)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        note.contains("authortag") && !note.contains("membertag"),
        "{note}"
    );
}

/// Set the inbox start to an hour ago and move every event and status row
/// so far to a day ago, so they all predate it. Returns the start.
async fn start_after_everything(pool: &PgPool) -> chrono::DateTime<chrono::Utc> {
    for sql in [
        "UPDATE moderation_event SET created_at = clock_timestamp() - interval '1 day'",
        "UPDATE moderation_subject_status SET created_at = clock_timestamp() - interval '1 day'",
    ] {
        sqlx::query(sql).execute(pool).await.unwrap();
    }
    let start = crate::xrpc::compat::db_now(pool).await.unwrap() - chrono::TimeDelta::hours(1);
    crate::model::inbox::start::publish(pool, Some(start))
        .await
        .unwrap();
    start
}

fn at(v: &Value) -> chrono::DateTime<chrono::Utc> {
    v.as_str().unwrap().parse().unwrap()
}

/// A subject-only appeal whose every action predates the inbox start is
/// saved and answered with a view that shows none of them, nor their dates;
/// the reads still do not show the subject.
#[crate::testing::cairn_test]
async fn a_subject_only_appeal_of_actions_before_the_start(pool: PgPool) {
    use crate::xrpc::inbox::subjects::{GET_ACTIONED_SUBJECT, LIST_ACTIONED_SUBJECTS};
    let e = env(&pool).await;
    let r = route(&e.state, Mode::Community, &pool);
    suspend(&pool).await;
    let start = start_after_everything(&pool).await;
    let v = appeal_as(&r, AUTHOR, false, &body(repo(), None, None))
        .await
        .unwrap();
    assert_eq!(v["subject"]["did"], AUTHOR);
    assert_eq!(v["appeal"]["state"], "pending");
    assert!(v["appeal"].get("appealableUntil").is_none(), "{v}");
    assert!(v.get("latestAction").is_none(), "{v}");
    assert!(v.get("actionCount").is_none(), "{v}");
    assert_eq!(v["availableActions"], json!([]));
    // The enforcement is the present one; its takedown is not shown, so
    // neither is that takedown's scope.
    assert_eq!(v["enforcement"]["state"], "suspended");
    assert!(v["enforcement"].get("scope").is_none(), "{v}");
    assert!(at(&v["createdAt"]) > start, "{v}");
    assert!(at(&v["updatedAt"]) > start, "{v}");
    assert_eq!(state(&pool).await.1, 1, "one ticket");
    let author = e.issuer(AUTHOR);
    let (_, l) = e.get(LIST_ACTIONED_SUBJECTS, "", Some(&author)).await;
    assert_eq!(l["subjects"], json!([]));
    let (code_, d) = e
        .get(
            GET_ACTIONED_SUBJECT,
            &format!("subject={AUTHOR}"),
            Some(&author),
        )
        .await;
    assert_eq!((code_, d["error"].as_str()), (400, Some("NotFound")));
    // The saved appeal counts: a second is refused.
    let before = state(&pool).await;
    let err = appeal_as(&r, AUTHOR, false, &body(repo(), None, None))
        .await
        .unwrap_err();
    assert_eq!(code(&err), (403, "AlreadyAppealed".into()));
    assert_eq!(state(&pool).await, before);
}

/// With no start set, a subject whose only public event is not a listed
/// action (a label event naming only `!takedown`) is answered too.
#[crate::testing::cairn_test]
async fn a_subject_only_appeal_of_an_unlisted_action(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(&e.state, Mode::Community, &pool);
    let mut ev = Event::new(EventType::Label, account(), MOD);
    ev.create_label_vals = vec!["!takedown".into()];
    write(&pool, &ev).await;
    let v = appeal_as(&r, AUTHOR, false, &body(repo(), None, None))
        .await
        .unwrap();
    assert_eq!(v["appeal"]["state"], "pending");
    assert!(v.get("latestAction").is_none(), "{v}");
}

/// An action from before the inbox start is appealable by each reference,
/// within the same window, and the answer keeps it out of sight.
#[crate::testing::cairn_test]
async fn actions_before_the_start_are_appealable(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(&e.state, Mode::Community, &pool);
    take_down(&pool, 1).await;
    let p2 = post(2).uri().unwrap();
    crate::xrpc::compat_tests::label_event(&e, &p2, Some("bafyreipost2"), &["spam"], &[]).await;
    let old = take_down(&pool, 3).await;
    let td = suspend(&pool).await;
    start_after_everything(&pool).await;
    sqlx::query(
        "UPDATE moderation_event SET created_at = clock_timestamp() - interval '7 months'
         WHERE id = $1",
    )
    .bind(old)
    .execute(&pool)
    .await
    .unwrap();
    let before = state(&pool).await;
    let err = appeal_as(
        &r,
        AUTHOR,
        false,
        &body(strong(3), Some(action_ref(old)), None),
    )
    .await
    .unwrap_err();
    assert_eq!(code(&err), (403, "AppealWindowExpired".into()));
    assert_eq!(state(&pool).await, before);
    // The account last: its pending appeal would hold the posts'.
    for (subject, action) in [
        (strong(1), takedown_ref()),
        (strong(2), label_ref("spam")),
        (repo(), action_ref(td)),
    ] {
        let v = appeal_as(&r, AUTHOR, false, &body(subject, Some(action), None))
            .await
            .unwrap();
        assert_eq!(v["appeal"]["state"], "pending", "{v}");
        assert!(v["appeal"].get("appealableUntil").is_none(), "{v}");
        assert!(v.get("latestAction").is_none(), "{v}");
    }
}

/// With a start set, an appeal is refused, writing nothing, when its
/// reference matches nothing, or when it names no action and the subject has
/// no appealable action, no enforcement and no public action the inbox
/// shows. One such action after the start is enough, as Ozone has it.
#[crate::testing::cairn_test]
async fn refusals_with_a_start(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(&e.state, Mode::Community, &pool);
    let mute = Event::new(EventType::MuteReporter, account(), MOD);
    let muted = write(&pool, &mute).await;
    start_after_everything(&pool).await;
    let before = state(&pool).await;
    for (what, action) in [
        ("nothing to appeal", None),
        ("no such event", Some(action_ref(muted + 1000))),
        ("not an appealable event", Some(action_ref(muted))),
        ("no takedown in force", Some(takedown_ref())),
        ("a value never applied", Some(label_ref("spam"))),
    ] {
        let err = appeal_as(&r, AUTHOR, false, &body(repo(), action, None))
            .await
            .unwrap_err();
        assert_eq!(code(&err), (403, "NotAppealable".into()), "{what}");
        assert_eq!(state(&pool).await, before, "{what}");
    }
    write(&pool, &mute).await;
    let v = appeal_as(&r, AUTHOR, false, &body(repo(), None, None))
        .await
        .unwrap();
    assert_eq!(v["appeal"]["state"], "pending");
    assert_eq!(v["actionCount"], 1, "the one after the start");
}

/// Active enforcement is enough for an appeal naming no action: a label in
/// force whose event is not an appealable one, beside a hidden action.
#[crate::testing::cairn_test]
async fn enforcement_before_the_start_is_appealable(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(&e.state, Mode::Community, &pool);
    write(&pool, &Event::new(EventType::MuteReporter, account(), MOD)).await;
    let now = crate::xrpc::compat::db_now(&pool).await.unwrap();
    crate::testing::LabelFixture::new("did:web:mod.example", AUTHOR, "spam", now)
        .insert(&pool)
        .await;
    start_after_everything(&pool).await;
    let v = appeal_as(&r, AUTHOR, false, &body(repo(), None, None))
        .await
        .unwrap();
    assert_eq!(v["enforcement"]["state"], "labeled");
    assert_eq!(v["enforcement"]["labels"], json!(["spam"]));
}

/// Before the start the inbox takes no appeal at all.
#[crate::testing::cairn_test]
async fn no_appeal_until_the_inbox_starts(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(&e.state, Mode::Community, &pool);
    let td = suspend(&pool).await;
    let now = crate::xrpc::compat::db_now(&pool).await.unwrap();
    crate::model::inbox::start::publish(&pool, Some(now + chrono::TimeDelta::hours(1)))
        .await
        .unwrap();
    let before = state(&pool).await;
    let err = appeal_as(&r, AUTHOR, false, &body(repo(), Some(action_ref(td)), None))
        .await
        .unwrap_err();
    assert_eq!(code(&err), (403, "NotAppealable".into()));
    assert_eq!(state(&pool).await, before);
}

/// The reads offer an appeal of an action from before the start on a
/// subject they show, without its date; once its window has closed the
/// state is `expired`, still without the date.
#[crate::testing::cairn_test]
async fn the_reads_offer_a_hidden_action_without_its_date(pool: PgPool) {
    use crate::xrpc::inbox::subjects::GET_ACTIONED_SUBJECT;
    let e = env(&pool).await;
    let author = e.issuer(AUTHOR);
    let td = suspend(&pool).await;
    start_after_everything(&pool).await;
    write(&pool, &Event::new(EventType::MuteReporter, account(), MOD)).await;
    let q = format!("subject={AUTHOR}");
    let (_, v) = e.get(GET_ACTIONED_SUBJECT, &q, Some(&author)).await;
    assert_eq!(v["actions"].as_array().map(Vec::len), Some(1), "{v}");
    assert_eq!(v["availableActions"], json!(["appeal"]));
    assert_eq!(v["appeal"], json!({"state": "none"}));
    sqlx::query(
        "UPDATE moderation_event SET created_at = clock_timestamp() - interval '7 months'
         WHERE id = $1",
    )
    .bind(td)
    .execute(&pool)
    .await
    .unwrap();
    let (_, v) = e.get(GET_ACTIONED_SUBJECT, &q, Some(&author)).await;
    assert_eq!(v["availableActions"], json!([]));
    assert_eq!(v["appeal"], json!({"state": "expired"}));
}

/// Adds and removes tags on `subject`.
async fn tag(pool: &PgPool, subject: Subject, add: &[&str], remove: &[&str]) -> i64 {
    let mut ev = Event::new(EventType::Tag, subject, MOD);
    ev.add_tags = add.iter().map(|t| (*t).to_owned()).collect();
    ev.remove_tags = remove.iter().map(|t| (*t).to_owned()).collect();
    write(pool, &ev).await
}

/// An app whose `[inbox] appealable_tags` is `tags`.
fn with_tags(e: &crate::xrpc::tests::Env, tags: &[&str]) -> AppState {
    let mut state = e.state.clone();
    let mut config = (*state.config).clone();
    config.inbox.appealable_tags = tags.iter().map(|t| (*t).to_owned()).collect();
    state.config = Arc::new(config);
    state
}

/// A listed tag the account holds is something to appeal; an unlisted, a
/// removed or a record's tag is not, a tag event is never named, and the
/// answer says nothing of the tag nor when it was put on.
#[crate::testing::cairn_test]
async fn a_listed_tag_can_be_appealed(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(
        &with_tags(&e, &["LISTED-TAG", "other"]),
        Mode::Community,
        &pool,
    );
    let refused = async |r: &AppealRoute<_, _, _, _, _>, by: &str, action: Option<Value>| {
        let before = state(&pool).await;
        let err = appeal_as(r, by, false, &body(repo(), action, None))
            .await
            .unwrap_err();
        assert_eq!(code(&err), (403, "NotAppealable".into()));
        assert!(!format!("{err:?}").contains("LISTED"));
        assert_eq!(state(&pool).await, before);
    };
    let unlisted = tag(&pool, account(), &["unlisted"], &[]).await;
    refused(&r, AUTHOR, None).await;
    refused(&r, AUTHOR, Some(action_ref(unlisted))).await;
    tag(&pool, post(1), &["LISTED-TAG"], &[]).await;
    refused(&r, AUTHOR, None).await;
    let listed = tag(&pool, account(), &["LISTED-TAG"], &[]).await;
    refused(&r, AUTHOR, Some(action_ref(listed))).await;
    refused(&r, "did:plc:strangerzaaaaaaaaaaaaaaa", None).await;
    let off = route(&e.state, Mode::Community, &pool);
    refused(&off, AUTHOR, None).await;
    tag(&pool, account(), &[], &["LISTED-TAG"]).await;
    refused(&r, AUTHOR, None).await;

    tag(&pool, account(), &["LISTED-TAG"], &[]).await;
    let v = appeal_as(&r, AUTHOR, false, &body(repo(), None, None))
        .await
        .unwrap();
    assert_eq!(v["appeal"]["state"], "pending");
    for absent in ["latestAction", "actionCount"] {
        assert!(v.get(absent).is_none(), "{v}");
    }
    assert!(v["appeal"].get("appealedAction").is_none(), "{v}");
    assert!(!v.to_string().contains("LISTED-TAG"), "{v}");
    let (ids, at): (Option<Vec<i64>>, chrono::DateTime<chrono::Utc>) = sqlx::query_as(
        "SELECT action_event_ids, created_at FROM report
         WHERE report_type = 'tools.ozone.report.defs#reasonAppeal'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(ids.unwrap_or_default().is_empty());
    let shown = chrono::DateTime::parse_from_rfc3339(v["createdAt"].as_str().unwrap()).unwrap();
    assert_eq!(shown.timestamp_millis(), at.timestamp_millis());
}

/// A listed tag taken off between the checks and the lock is refused under
/// the lock; after a closed appeal only a tag put on since allows another.
#[crate::testing::cairn_test]
async fn a_listed_tag_is_checked_again(pool: PgPool) {
    let e = env(&pool).await;
    let app = with_tags(&e, &["listed"]);
    let r = route(&app, Mode::Community, &pool);
    tag(&pool, account(), &["listed"], &[]).await;
    let raw: Value = serde_json::from_slice(&body(repo(), None, None)).unwrap();
    let input = AppealInput::parse(&raw).unwrap();
    let now = crate::xrpc::compat::db_now(&pool).await.unwrap();
    let plan = check(
        &pool,
        &InboxLabeler::origin(&app),
        &input,
        AUTHOR,
        false,
        &app.config.inbox,
        now,
    )
    .await
    .unwrap();
    assert!(plan.tag_only);
    tag(&pool, account(), &[], &["listed"]).await;
    let before = state(&pool).await;
    let err = r
        .intake
        .file_inbox_appeal(
            &plan,
            None,
            None,
            &app.config.inbox,
            "did:web:mod.example",
            deadline(),
        )
        .await
        .unwrap_err();
    assert_eq!(code(&err), (403, "NotAppealable".into()));
    assert_eq!(state(&pool).await, before);

    tag(&pool, account(), &["listed"], &[]).await;
    let ask = async || appeal_as(&r, AUTHOR, false, &body(repo(), None, None)).await;
    ask().await.unwrap();
    assert_eq!(
        code(&ask().await.unwrap_err()),
        (403, "AlreadyAppealed".into())
    );
    let ticket: i64 = sqlx::query_scalar("SELECT max(id) FROM report")
        .fetch_one(&pool)
        .await
        .unwrap();
    crate::xrpc::inbox::tests::activity(
        &pool,
        ticket,
        crate::model::reports::ActivityType::Close,
        None,
    )
    .await;
    write(&pool, &Event::new(EventType::ResolveAppeal, account(), MOD)).await;
    assert_eq!(
        code(&ask().await.unwrap_err()),
        (403, "AlreadyAppealed".into())
    );
    tag(&pool, account(), &[], &["listed"]).await;
    tag(&pool, account(), &["listed"], &[]).await;
    ask().await.unwrap();
}
