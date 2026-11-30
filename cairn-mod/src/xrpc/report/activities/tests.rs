//! `createActivity`, `listActivities`, `queryActivities`.

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::testing::skew;
use crate::xrpc::tests::env;

const APPEAL: &str = "tools.ozone.report.defs#reasonAppeal";
const LEGACY_APPEAL: &str = "com.atproto.moderation.defs#reasonAppeal";

fn act(name: &str) -> Value {
    json!({"$type": format!("tools.ozone.report.defs#{name}")})
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

#[derive(Debug, sqlx::FromRow, PartialEq)]
struct State {
    status: String,
    closed_at: Option<DateTime<Utc>>,
    updated_at: DateTime<Utc>,
}

async fn state(pool: &PgPool, id: i64) -> State {
    sqlx::query_as("SELECT status, closed_at, updated_at FROM report WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn status_row(pool: &PgPool, did: &str) -> Option<String> {
    sqlx::query_scalar(
        "SELECT row_to_json(s)::text FROM moderation_subject_status s
         WHERE did = $1 AND record_path = ''",
    )
    .bind(did)
    .fetch_optional(pool)
    .await
    .unwrap()
}

/// Note, escalate, close, close again, reopen, reopen again, each
/// row and `previousStatus` checked; the subject's status row is unchanged
/// and no author is notified.
#[crate::testing::cairn_test]
async fn the_activity_sequence(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let subject = TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
    sqlx::query(
        "INSERT INTO moderation_subject_status
             (did, record_path, review_state, created_at, updated_at)
         VALUES ('did:plc:azaaaaaaaaaaaaaaaaaaaaaa', '', 'open', clock_timestamp(), clock_timestamp())",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = status_row(&pool, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa").await;
    let (r, _) = ReportFixture::new(&subject).insert(&pool).await;
    let post = |a: Value, extra: Value| {
        let e = &e;
        let t = &t;
        async move {
            let mut body = json!({"reportId": r, "activity": a});
            for (k, v) in extra.as_object().unwrap() {
                body[k] = v.clone();
            }
            e.post(CREATE_ACTIVITY, &body, Some(t)).await
        }
    };

    let (s, v) = post(act("noteActivity"), json!({"internalNote": "looked"})).await;
    assert_eq!(s, 200, "{v}");
    let a = &v["activity"];
    assert_eq!(a["activity"], act("noteActivity"), "no previousStatus");
    assert_eq!(a["internalNote"], "looked");
    assert_eq!(a["createdBy"], "did:plc:triagezaaaaaaaaaaaaaaaaa");
    assert_eq!(a["moderator"]["did"], "did:plc:triagezaaaaaaaaaaaaaaaaa");
    assert!(a.get("meta").is_none());
    assert_eq!(state(&pool, r).await.status, "open");

    let (s, v) = post(act("escalationActivity"), json!({})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["activity"]["activity"]["previousStatus"], "open");
    let esc = state(&pool, r).await;
    assert_eq!((esc.status.as_str(), esc.closed_at), ("escalated", None));

    let (s, v) = post(
        act("closeActivity"),
        json!({"publicNote": "done", "meta": {"x": 1, "resolution": "spoofed"}}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["activity"]["activity"]["previousStatus"], "escalated");
    assert_eq!(
        v["activity"]["meta"],
        json!({"x": 1, "resolution": "noAction"})
    );
    assert_eq!(v["activity"]["publicNote"], "done");
    let closed = state(&pool, r).await;
    assert_eq!(closed.status, "closed");
    assert_eq!(closed.closed_at, Some(closed.updated_at));

    let n = count(&pool, "SELECT count(*) FROM report_activity").await;
    let (s, v) = post(act("closeActivity"), json!({})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (400, Some("AlreadyInTargetState"))
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM report_activity").await,
        n
    );
    assert_eq!(state(&pool, r).await, closed, "nothing changed");

    let (s, v) = post(act("reopenActivity"), json!({})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["activity"]["activity"]["previousStatus"], "closed");
    let open = state(&pool, r).await;
    assert_eq!((open.status.as_str(), open.closed_at), ("open", None));

    let (s, v) = post(act("reopenActivity"), json!({})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (400, Some("InvalidStateTransition"))
    );

    let rows: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT activity_type, previous_status FROM report_activity ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    let want: Vec<(String, Option<String>)> = [
        ("noteActivity", None),
        ("escalationActivity", Some("open")),
        ("closeActivity", Some("escalated")),
        ("reopenActivity", Some("closed")),
    ]
    .into_iter()
    .map(|(a, p)| (a.to_owned(), p.map(str::to_owned)))
    .collect();
    assert_eq!(rows, want);
    assert_eq!(
        status_row(&pool, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa").await,
        before,
        "R2"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM inbox_notification WHERE section <> 'reports'"
        )
        .await,
        0,
        "no author notification"
    );
}

/// Steps 1–3 and the missing report, each writing nothing.
#[crate::testing::cairn_test]
async fn refusals_write_nothing(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let (r, ev) = ReportFixture::new(&TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa"))
        .insert(&pool)
        .await;
    for (body, error) in [
        (json!({"activity": act("noteActivity")}), "InvalidRequest"),
        (
            json!({"reportId": r, "eventId": ev, "activity": act("noteActivity")}),
            "InvalidRequest",
        ),
        (
            json!({"reportId": r, "activity": act("unassignmentActivity")}),
            "InvalidActivityType",
        ),
        (
            json!({"reportId": r, "activity": act("bogusActivity")}),
            "InvalidActivityType",
        ),
        (
            json!({"reportId": r, "activity": act("noteActivity"), "internalNote": "a\u{0}"}),
            "InvalidRequest",
        ),
        (
            json!({"reportId": r, "activity": act("noteActivity"), "meta": {"k": "\u{0}"}}),
            "InvalidRequest",
        ),
        (
            json!({"reportId": r, "activity": act("noteActivity"),
                   "meta": {"k": "x".repeat(5000)}}),
            "InvalidRequest",
        ),
        (
            json!({"reportId": r + 100, "activity": act("noteActivity")}),
            "ReportNotFound",
        ),
        (
            json!({"eventId": ev + 100, "activity": act("escalationActivity")}),
            "ReportNotFound",
        ),
    ] {
        let (s, v) = e.post(CREATE_ACTIVITY, &body, Some(&t)).await;
        assert_eq!((s, v["error"].as_str()), (400, Some(error)), "{body}");
    }
    assert_eq!(
        count(&pool, "SELECT count(*) FROM report_activity").await,
        0
    );
    let stranger = e.issuer("did:plc:strangerzaaaaaaaaaaaaaaa");
    let (s, _) = e
        .post(
            CREATE_ACTIVITY,
            &json!({"reportId": r, "activity": act("noteActivity")}),
            Some(&stranger),
        )
        .await;
    assert_eq!(s, 401);
    // By eventId, and the bare short type.
    let (s, v) = e
        .post(
            CREATE_ACTIVITY,
            &json!({"eventId": ev, "activity": {"$type": "noteActivity"}}),
            Some(&t),
        )
        .await;
    assert_eq!((s, v["activity"]["reportId"].as_i64()), (200, Some(r)));
}

async fn purging(pool: &PgPool, did: &str) -> Option<DateTime<Utc>> {
    sqlx::query_scalar("SELECT purging_at FROM tracked_account WHERE did = $1")
        .bind(did)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn set_purging(pool: &PgPool, did: &str) {
    sqlx::query(
        "INSERT INTO tracked_account (did, purging_at) VALUES ($1, clock_timestamp())
         ON CONFLICT (did) DO UPDATE SET purging_at = clock_timestamp()",
    )
    .bind(did)
    .execute(pool)
    .await
    .unwrap();
}

/// Escalation, assignment and reopen activities clear `purging_at`
/// first; a refused transition rolls the clear back; a note leaves it.
#[crate::testing::cairn_test]
async fn the_purge_step(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let did = "did:plc:gonezaaaaaaaaaaaaaaaaaaa";
    let (r, _) = ReportFixture::new(&TestSubject::kryphocron_post(did, "1"))
        .insert(&pool)
        .await;
    set_purging(&pool, did).await;
    let post = |name: &str| {
        let body = json!({"reportId": r, "activity": act(name)});
        let e = &e;
        let t = &t;
        async move { e.post(CREATE_ACTIVITY, &body, Some(t)).await }
    };
    assert_eq!(post("noteActivity").await.0, 200);
    assert!(purging(&pool, did).await.is_some(), "a note holds nothing");
    assert_eq!(post("closeActivity").await.0, 200);
    assert!(purging(&pool, did).await.is_some(), "a close holds nothing");
    // closed → escalated is refused: the clear is rolled back.
    let (s, v) = post("escalationActivity").await;
    assert_eq!(
        (s, v["error"].as_str()),
        (400, Some("InvalidStateTransition"))
    );
    assert!(purging(&pool, did).await.is_some(), "rolled back");
    for name in ["reopenActivity", "escalationActivity"] {
        set_purging(&pool, did).await;
        assert_eq!(post(name).await.0, 200, "{name}");
        assert_eq!(purging(&pool, did).await, None, "{name} stops the purge");
    }
    // escalated → closed → open, then the assignment.
    assert_eq!(post("closeActivity").await.0, 200);
    assert_eq!(post("reopenActivity").await.0, 200);
    set_purging(&pool, did).await;
    let (s, _) = post("assignmentActivity").await;
    assert_eq!(s, 200);
    assert_eq!(purging(&pool, did).await, None);
    assert_eq!(state(&pool, r).await.status, "assigned");
    // purged_at is never cleared.
    sqlx::query("UPDATE tracked_account SET purged_at = clock_timestamp() WHERE did = $1")
        .bind(did)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(post("escalationActivity").await.0, 200);
    let purged: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT purged_at FROM tracked_account WHERE did = $1")
            .bind(did)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(purged.is_some());
}

/// Closing an appeal report (either token) records
/// `appealOutcome: "denied"`; `meta: {}` is stored `{}`; a note without
/// `meta` stores null.
#[crate::testing::cairn_test]
async fn close_meta_rules(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    for reason in [APPEAL, LEGACY_APPEAL] {
        let (r, _) = ReportFixture::new(&TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa"))
            .reason(reason)
            .insert(&pool)
            .await;
        let (s, v) = e
            .post(
                CREATE_ACTIVITY,
                &json!({"reportId": r, "activity": act("closeActivity")}),
                Some(&t),
            )
            .await;
        assert_eq!(s, 200);
        assert_eq!(
            v["activity"]["meta"],
            json!({"resolution": "noAction", "appealOutcome": "denied"}),
            "{reason}"
        );
    }
    let (r, _) = ReportFixture::new(&TestSubject::account("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa"))
        .insert(&pool)
        .await;
    let (_, v) = e
        .post(
            CREATE_ACTIVITY,
            &json!({"reportId": r, "activity": act("noteActivity"), "meta": {"status": "x"}}),
            Some(&t),
        )
        .await;
    let id = v["activity"]["id"].as_i64().unwrap();
    let meta: Option<Value> = sqlx::query_scalar("SELECT meta FROM report_activity WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(meta, Some(json!({})), "only lifecycle keys: {{}}");
    let (_, v) = e
        .post(
            CREATE_ACTIVITY,
            &json!({"reportId": r, "activity": act("noteActivity"), "isAutomated": true}),
            Some(&t),
        )
        .await;
    assert_eq!(v["activity"]["isAutomated"], true);
    let id = v["activity"]["id"].as_i64().unwrap();
    let meta: Option<Value> = sqlx::query_scalar("SELECT meta FROM report_activity WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(meta, None);
}

fn activity_ids(v: &Value) -> Vec<i64> {
    v["activities"]
        .as_array()
        .unwrap_or_else(|| panic!("{v}"))
        .iter()
        .map(|a| a["id"].as_i64().unwrap())
        .collect()
}

/// `listActivities`: one report's, newest first, paged by id;
/// `queryActivities`: every report's, filtered by type and inclusive time
/// bounds, keyset-paged both ways, each with its `report`.
#[crate::testing::cairn_test]
async fn listing_and_querying(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let (r1, _) = ReportFixture::new(&TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa"))
        .insert(&pool)
        .await;
    let (r2, _) = ReportFixture::new(&TestSubject::account("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa"))
        .insert(&pool)
        .await;
    let mut mine = Vec::new();
    let mut all = Vec::new();
    for i in 0..12 {
        let r = if i % 3 == 0 { r2 } else { r1 };
        let name = if i == 5 {
            "escalationActivity"
        } else {
            "noteActivity"
        };
        let (s, v) = e
            .post(
                CREATE_ACTIVITY,
                &json!({"reportId": r, "activity": act(name)}),
                Some(&t),
            )
            .await;
        assert_eq!(s, 200, "{v}");
        let id = v["activity"]["id"].as_i64().unwrap();
        if r == r1 {
            mine.push(id);
        }
        all.push(id);
    }
    mine.reverse();
    let mut got = Vec::new();
    let mut cursor = String::new();
    loop {
        let (s, v) = e
            .get(
                LIST_ACTIVITIES,
                &format!("reportId={r1}&limit=3&cursor={cursor}"),
                Some(&t),
            )
            .await;
        assert_eq!(s, 200, "{v}");
        got.extend(activity_ids(&v));
        assert!(v["activities"][0].get("report").is_none());
        match v["cursor"].as_str() {
            Some(c) => cursor = c.to_owned(),
            None => break,
        }
    }
    assert_eq!(got, mine);

    for dir in ["asc", "desc"] {
        let mut want = all.clone();
        if dir == "desc" {
            want.reverse();
        }
        let mut got = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut q = format!("limit=5&sortDirection={dir}");
            if let Some(c) = &cursor {
                q.push_str(&format!("&cursor={c}"));
            }
            let (s, v) = e.get(QUERY_ACTIVITIES, &q, Some(&t)).await;
            assert_eq!(s, 200, "{v}");
            for a in v["activities"].as_array().unwrap() {
                assert_eq!(a["report"]["id"], a["reportId"], "with its report");
            }
            got.extend(activity_ids(&v));
            match v["cursor"].as_str() {
                Some(c) => cursor = Some(c.to_owned()),
                None => break,
            }
        }
        assert_eq!(got, want, "{dir}");
    }
    let (_, v) = e
        .get(
            QUERY_ACTIVITIES,
            "activityTypes=escalationActivity",
            Some(&t),
        )
        .await;
    assert_eq!(activity_ids(&v), vec![all[5]]);
    // Inclusive bounds: an activity's own time selects it.
    let at: DateTime<Utc> =
        sqlx::query_scalar("SELECT created_at FROM report_activity WHERE id = $1")
            .bind(all[4])
            .fetch_one(&pool)
            .await
            .unwrap();
    let ts: String = url::form_urlencoded::byte_serialize(
        at.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
            .as_bytes(),
    )
    .collect();
    let (_, v) = e
        .get(
            QUERY_ACTIVITIES,
            &format!("createdAfter={ts}&createdBefore={ts}"),
            Some(&t),
        )
        .await;
    assert_eq!(activity_ids(&v), vec![all[4]]);
}

/// The one-clock rule on a skewed host: the status columns and the activity share one
/// database clock read.
#[crate::testing::cairn_test]
async fn activity_times_on_a_skewed_host(pool: PgPool) {
    let url = crate::testing::db_url(&pool).await;
    for offset in skew::SKEWS {
        skew::run_skewed(
            "xrpc::report::activities::tests::skewed_child",
            offset,
            &url,
        );
    }
}

#[tokio::test]
#[ignore = "run by activity_times_on_a_skewed_host in a child process"]
async fn skewed_child() {
    let Some((url, offset)) = skew::child_env() else {
        return;
    };
    let pool = crate::db::connect(&url).await.unwrap();
    skew::assert_skewed(&pool, offset).await;
    let (r, _) = ReportFixture::new(&TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa"))
        .insert(&pool)
        .await;
    let req = ActivityRequest {
        report: ReportRef::Id(r),
        activity: ActivityType::Close,
        internal_note: None,
        public_note: None,
        is_automated: false,
        meta: None,
    };
    let before = skew::db_clock(&pool).await;
    let row = create_activity_as(&pool, 1, &req, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa")
        .await
        .unwrap();
    let after = skew::db_clock(&pool).await;
    let s = state(&pool, r).await;
    skew::assert_db_time(row.created_at, before, after);
    assert_eq!(s.updated_at, row.created_at);
    assert_eq!(s.closed_at, Some(row.created_at));
    skew::ok();
}
