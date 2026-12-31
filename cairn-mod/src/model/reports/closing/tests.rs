//! The predicate, the writer, and how many statements they take.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::db::OrderedTx;
use crate::model::reports::action::ReportActionSpec;
use crate::model::reports::store::ReportRef;
use crate::model::reports::{ActivityType, linked_activity_meta};
use crate::testing::fixtures::{ReportFixture, TestSubject, bulk_reports};
use crate::testing::log_capture::{Statements, measured};
use crate::xrpc::report::activities::{ActivityRequest, create_activity_as};
use crate::xrpc::report::close::{CloseRequest, close_reports_as};

const DID: &str = "did:plc:closingzaaaaaaaaaaaaaaaa";
const MOD: &str = "did:plc:closingmodzaaaaaaaaaaaaa";
const SPAM: &str = "tools.ozone.report.defs#reasonMisleadingSpam";
const RUDE: &str = "tools.ozone.report.defs#reasonRude";
const APPEAL: &str = "tools.ozone.report.defs#reasonAppeal";
const UMBRAE: &str = "at://did:plc:closingzaaaaaaaaaaaaaaaa/space/tools.umbrae.post/3kgroup/did:plc:closingzaaaaaaaaaaaaaaaa/tools.umbrae.post/3kpost";

/// The ids `t` matches.
async fn hits(pool: &PgPool, t: &Target) -> Vec<i64> {
    let mut c = pool.acquire().await.unwrap();
    ids_of(&matching(&mut c, t, Among::Any).await.unwrap())
}

/// Give report `id` the stored subject columns of a chat subject or an
/// Umbrae record.
async fn restamp(pool: &PgPool, id: i64, path: &str, convo: Option<&str>, message: Option<&str>) {
    sqlx::query(
        "UPDATE report SET record_path = $2, convo_id = $3, subject_message_id = $4 WHERE id = $1",
    )
    .bind(id)
    .bind(path)
    .bind(convo)
    .bind(message)
    .execute(pool)
    .await
    .unwrap();
}

/// Every scope and every selector picks the reports it names and no other.
#[crate::testing::cairn_test]
async fn one_predicate_per_scope(pool: PgPool) {
    let account = TestSubject::account(DID);
    let add = |s: &TestSubject| ReportFixture::new(s);
    let (acct, _) = add(&account).insert(&pool).await;
    let (rude, _) = add(&account).reason(RUDE).insert(&pool).await;
    let (assigned, _) = add(&account).status("assigned").insert(&pool).await;
    let (closed, _) = add(&account).status("closed").insert(&pool).await;
    let (post, _) = add(&TestSubject::public_post(DID, "1")).insert(&pool).await;
    let (other_post, _) = add(&TestSubject::public_post(DID, "2")).insert(&pool).await;
    let (kryphocron, _) = add(&TestSubject::kryphocron_post(DID, "3"))
        .insert(&pool)
        .await;
    let (message, _) = add(&account).insert(&pool).await;
    restamp(&pool, message, "", Some("c1"), Some("m1")).await;
    let (elsewhere, _) = add(&account).insert(&pool).await;
    restamp(&pool, elsewhere, "", Some("c2"), Some("m1")).await;
    let (convo, _) = add(&account).insert(&pool).await;
    restamp(&pool, convo, "", Some("c1"), None).await;
    let (umbrae, _) = add(&account).insert(&pool).await;
    restamp(&pool, umbrae, UMBRAE, None, None).await;
    let (stranger, _) = add(&TestSubject::account("did:plc:strangerzaaaaaaaaaaaaaaa"))
        .insert(&pool)
        .await;
    let second = crate::testing::labelers::second_moderation_labeler(&pool).await;
    let (foreign, _) = add(&account).insert(&pool).await;
    sqlx::query("UPDATE report SET labeler_id = $2 WHERE id = $1")
        .bind(foreign)
        .bind(second)
        .execute(&pool)
        .await
        .unwrap();

    let on = |scope: Scope| Target::new(1, DID, scope);
    let all = |scope: Scope| Target {
        all: true,
        ..on(scope)
    };
    let key = || ReportKey::account(DID);
    let wider = |subjects: Vec<ReportKey>, kinds: Vec<SubjectType>| Scope::Wider {
        key: key(),
        subjects,
        kinds,
    };
    // Exact subjects.
    for (k, want) in [
        (key(), vec![acct, rude]),
        (ReportKey::record(DID, "app.bsky.feed.post/1"), vec![post]),
        (
            ReportKey::message(DID, "m1", None),
            vec![message, elsewhere],
        ),
        (ReportKey::message(DID, "m1", Some("c1")), vec![message]),
        (ReportKey::convo(DID, "c1"), vec![convo]),
        (ReportKey::record(DID, UMBRAE), vec![umbrae]),
    ] {
        assert_eq!(
            hits(&pool, &all(Scope::Exact(k.clone()))).await,
            want,
            "{k:?}"
        );
    }
    // Wider ones.
    let owned = vec![
        acct, rude, post, other_post, kryphocron, message, elsewhere, convo,
    ];
    assert_eq!(hits(&pool, &all(Scope::AllOwned)).await, owned);
    let t = all(wider(
        vec![ReportKey::record(DID, "app.bsky.feed.post/2")],
        Vec::new(),
    ));
    assert_eq!(hits(&pool, &t).await, vec![acct, rude, other_post]);
    for (kind, want) in [
        (SubjectType::Account, vec![acct, rude]),
        (
            SubjectType::Record,
            vec![acct, rude, post, other_post, kryphocron],
        ),
        (SubjectType::Message, vec![acct, rude, message, elsewhere]),
        (SubjectType::Convo, vec![acct, rude, convo]),
    ] {
        let t = all(wider(Vec::new(), vec![kind]));
        assert_eq!(hits(&pool, &t).await, want, "{kind:?}");
    }
    // Selectors: nothing, types, ids past a review, ids with a type.
    let every = [
        acct, rude, assigned, closed, post, other_post, kryphocron, message, elsewhere, convo,
        umbrae, stranger, foreign,
    ]
    .to_vec();
    assert_eq!(hits(&pool, &on(Scope::AllOwned)).await, Vec::<i64>::new());
    let t = Target {
        types: vec![RUDE.to_owned()],
        ..on(Scope::AllOwned)
    };
    assert_eq!(hits(&pool, &t).await, vec![rude]);
    let t = Target {
        ids: every.clone(),
        ..on(Scope::AllOwned)
    };
    let mut named = owned.clone();
    named.insert(2, assigned);
    assert_eq!(
        hits(&pool, &t).await,
        named,
        "review yes; closed, Umbrae no"
    );
    let t = Target {
        ids: every.clone(),
        ..on(Scope::Exact(key()))
    };
    assert_eq!(hits(&pool, &t).await, vec![acct, rude, assigned]);
    let t = Target {
        ids: every.clone(),
        owned_record_ids: true,
        ..on(Scope::Exact(key()))
    };
    assert_eq!(
        hits(&pool, &t).await,
        vec![acct, rude, assigned, post, other_post, kryphocron],
        "records by id, no message and no Umbrae record"
    );
    let t = Target {
        ids: vec![assigned],
        types: vec![RUDE.to_owned()],
        excluded_types: vec![SPAM.to_owned()],
        ..on(Scope::AllOwned)
    };
    assert_eq!(hits(&pool, &t).await, vec![rude], "exclusion beats an id");
    // The same test, narrowed.
    let mut c = pool.acquire().await.unwrap();
    let t = all(Scope::AllOwned);
    let page = Among::After { id: acct, limit: 2 };
    assert_eq!(
        ids_of(&matching(&mut c, &t, page).await.unwrap()),
        vec![rude, post]
    );
    let some = [umbrae, convo, post];
    assert_eq!(
        ids_of(&matching(&mut c, &t, Among::Ids(&some)).await.unwrap()),
        vec![post, convo]
    );
}

/// What a close leaves behind, without ids and times: the reports, their
/// activities and the notifications.
async fn trace(pool: &PgPool, did: &str) -> Vec<Value> {
    sqlx::query_scalar(
        "SELECT to_jsonb(x) FROM (
             SELECT r.report_type, r.status, r.closed_at = r.updated_at AS closed_now,
                    r.action_event_ids, r.action_note, a.activity_type, a.previous_status,
                    a.internal_note, a.public_note, a.meta, a.is_automated, a.created_by,
                    a.created_at = r.updated_at AS stamped, a.labeler_id, n.reason,
                    n.recipient_did, n.section, n.target - 'reportId' - 'subject' AS target,
                    (n.target->>'reportId')::bigint = r.id AS named,
                    n.created_at = a.created_at AS on_time
             FROM report r
             LEFT JOIN report_activity a ON a.report_id = r.id
             LEFT JOIN inbox_notification n
                    ON n.source_key = 'report-activity:' || a.id || ':' || n.reason
             WHERE r.did = $1 ORDER BY r.id, a.id, n.id) x",
    )
    .bind(did)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The bulk writer leaves the same rows, activities and notices as closing
/// each report on its own.
#[crate::testing::cairn_test]
async fn bulk_close_equals_single_close(pool: PgPool) {
    let other = "did:plc:closingotherzaaaaaaaaaaa";
    let mut single = Vec::new();
    for did in [DID, other] {
        for s in [
            TestSubject::account(did),
            TestSubject::public_post(did, "1"),
            TestSubject::kryphocron_post(did, "2"),
        ] {
            for (reason, status) in [(SPAM, "open"), (RUDE, "queued"), (APPEAL, "open")] {
                let (id, _) = ReportFixture::new(&s)
                    .reason(reason)
                    .status(status)
                    .insert(&pool)
                    .await;
                if did == other {
                    single.push(id);
                }
            }
        }
    }
    let meta = json!({"k": 1, "status": "dropped"});
    let req = CloseRequest {
        key: ReportKey::account(DID),
        include_all_owned: true,
        report_id: None,
        action_event_id: None,
        report_types: Vec::new(),
        excluded_report_types: Vec::new(),
        internal_note: Some("same".into()),
        is_automated: true,
        meta: meta.as_object().cloned(),
    };
    let closed = close_reports_as(&pool, 1, &req, MOD).await.unwrap();
    assert_eq!(closed.len(), single.len());
    for id in single {
        let req = ActivityRequest {
            report: ReportRef::Id(id),
            activity: ActivityType::Close,
            internal_note: Some("same".into()),
            public_note: None,
            is_automated: true,
            meta: meta.as_object().cloned(),
        };
        create_activity_as(&pool, 1, &req, MOD).await.unwrap();
    }
    let bulk = trace(&pool, DID).await;
    assert_eq!(bulk.len(), 9);
    assert!(bulk.iter().all(|r| r["on_time"] == true), "{bulk:?}");
    assert_eq!(bulk, trace(&pool, other).await);
}

/// The report-row step on every report of `did`, as an event's transaction
/// runs it.
async fn close_all_owned(pool: &PgPool, did: &str) -> Vec<i64> {
    let target = Target {
        all: true,
        ..Target::new(1, did, Scope::AllOwned)
    };
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    let timed = Timed::start();
    let ids = ids_of(&matching(tx.conn(), &target, Among::Any).await.unwrap());
    tx.lock_report_rows(&ids).await.unwrap();
    let rows = matching(tx.conn(), &target, Among::Ids(&ids))
        .await
        .unwrap();
    let now = tx.report_now().await.unwrap();
    let meta = linked_activity_meta(ActivityType::Close, None, 1);
    let part = Part {
        action: ReportAction::Activity(ActivityType::Close),
        link: Link::Append(1),
        action_note: ActionNote::Set(None),
        internal_note: None,
        public_note: None,
        appeal_meta: meta.clone(),
        meta,
        is_automated: false,
        created_by: MOD,
        schedule: None,
    };
    let closed = write(tx.conn(), &rows, &part, now).await.unwrap();
    timed.done(closed.len());
    tx.commit().await.unwrap();
    closed
}

/// The statements of the report-row step follow its batches of 500, not its
/// reports.
#[crate::testing::cairn_test]
async fn statements_grow_with_batches(pool: PgPool) {
    let log = Statements::default();
    let _guard = log.install();
    let mut counts = Vec::new();
    for (did, n) in [("did:plc:closingsmallzaaaaaaaaaaa", 1000), (DID, 5000)] {
        let ids = bulk_reports(&pool, did, n, true).await;
        assert_eq!(close_all_owned(&pool, did).await, ids, "all, ascending");
        let (statements, took) = *log
            .between("report_rows_started", "report_rows_written")
            .last()
            .unwrap();
        measured(&format!(
            "report-row step, core alone: {n} reports, {statements} statements, {took:?}"
        ));
        counts.push(statements);
    }
    let closed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM report r JOIN report_activity a ON a.report_id = r.id
         JOIN inbox_notification n ON n.source_key = 'report-activity:' || a.id || ':reportResolved'
         WHERE r.status = 'closed'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(closed, 6000);
    // 2 batches and 10: the same few statements each, and a fixed start.
    let per_batch = (counts[1] - counts[0]) / 8;
    assert!(counts[0] > 0 && per_batch > 0, "{counts:?}");
    assert_eq!(counts[1] - counts[0], 8 * per_batch, "{counts:?}");
    assert!(per_batch <= 8 && counts[1] <= 100, "{counts:?}");
}

/// `reportAction` with `all` on one subject takes the same path.
#[crate::testing::cairn_test]
async fn report_action_writes_in_batches(pool: PgPool) {
    let ids = bulk_reports(&pool, DID, 1200, false).await;
    let ev = crate::model::events::Event {
        report_action: Some(ReportActionSpec {
            all: true,
            note: Some("done".into()),
            ..Default::default()
        }),
        ..crate::model::events::Event::new(
            crate::model::events::EventType::Acknowledge,
            crate::model::subject::Subject::account(DID).unwrap(),
            MOD,
        )
    };
    let log = Statements::default();
    let _guard = log.install();
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    let w = crate::model::events::write_event(&mut tx, &ev)
        .await
        .unwrap();
    let n = crate::model::reports::action::apply(&mut tx, &ev, w.event_id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(n, ids.len());
    let (statements, _) = log.between("report_rows_started", "report_rows_written")[0];
    assert!(statements < 40, "{statements}");
    let noted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM report WHERE action_note = 'done' AND action_event_ids = ARRAY[$1]",
    )
    .bind(w.event_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(noted, 1200);
}

/// A named report that someone closes after the first check and before the
/// event's locks refuses the event; it is never left out in silence.
#[crate::testing::cairn_test]
async fn a_named_report_closed_meanwhile_refuses_the_event(pool: PgPool) {
    let account = TestSubject::account(DID);
    let (kept, _) = ReportFixture::new(&account).insert(&pool).await;
    let (taken, _) = ReportFixture::new(&account).insert(&pool).await;
    let ev = crate::model::events::Event {
        report_action: Some(ReportActionSpec {
            ids: vec![kept, taken],
            ..Default::default()
        }),
        ..crate::model::events::Event::new(
            crate::model::events::EventType::Acknowledge,
            crate::model::subject::Subject::account(DID).unwrap(),
            MOD,
        )
    };
    crate::model::reports::action::precheck(&mut pool.acquire().await.unwrap(), &ev)
        .await
        .unwrap();
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    let w = crate::model::events::write_event(&mut tx, &ev)
        .await
        .unwrap();
    let req = ActivityRequest {
        report: ReportRef::Id(taken),
        activity: ActivityType::Close,
        internal_note: None,
        public_note: None,
        is_automated: false,
        meta: None,
    };
    create_activity_as(&pool, 1, &req, MOD).await.unwrap();
    let err = crate::model::reports::action::apply(&mut tx, &ev, w.event_id)
        .await
        .unwrap_err();
    assert_eq!(err.status(), 400);
    let text = err.body().message.clone().unwrap();
    assert!(
        text.starts_with(&format!("Report IDs {taken} do not exist")),
        "{text}"
    );
    tx.rollback().await.unwrap();
    let open: Vec<i64> = sqlx::query_scalar("SELECT id FROM report WHERE status <> 'closed'")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(open, [kept]);
}
