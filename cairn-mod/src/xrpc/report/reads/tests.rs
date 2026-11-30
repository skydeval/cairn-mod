//! `queryReports`, `getReport`, `getLatestReport` and strict access through
//! the router.

use chrono::{DateTime, Duration, SubsecRound, Utc};
use serde_json::Value;
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::testing::fixtures::{EventFixture, TestSubject};
use crate::xrpc::tests::env;

const POST_PRIVATE: &str = "tools.kryphocron.feed.postPrivate";
const SPAM: &str = "tools.ozone.report.defs#reasonMisleadingSpam";
const RUDE: &str = "tools.ozone.report.defs#reasonRude";

/// One report row (with its event) and its fields.
#[derive(Debug, Clone)]
struct R {
    subject: TestSubject,
    status: &'static str,
    queue_id: i32,
    report_type: &'static str,
    is_muted: bool,
    assigned_to: Option<&'static str>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl R {
    fn new(subject: TestSubject, t: DateTime<Utc>) -> Self {
        Self {
            subject,
            status: "open",
            queue_id: -1,
            report_type: SPAM,
            is_muted: false,
            assigned_to: None,
            created_at: t,
            updated_at: t,
        }
    }

    async fn insert(&self, pool: &PgPool) -> i64 {
        let ev = EventFixture::new("modEventReport", &self.subject)
            .report_type(self.report_type)
            .by("did:plc:reporterzaaaaaaaaaaaaaaa")
            .insert(pool)
            .await;
        sqlx::query_scalar(
            "INSERT INTO report
                 (event_id, queue_id, is_muted, status, report_type, did, record_path,
                  reporter_did, created_at, updated_at, assigned_to, assigned_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, 'did:plc:reporterzaaaaaaaaaaaaaaa', $8, $9, $10,
                     CASE WHEN $10::text IS NULL THEN NULL ELSE $9 END)
             RETURNING id",
        )
        .bind(ev)
        .bind(self.queue_id)
        .bind(self.is_muted)
        .bind(self.status)
        .bind(self.report_type)
        .bind(&self.subject.did)
        .bind(&self.subject.record_path)
        .bind(self.created_at)
        .bind(self.updated_at)
        .bind(self.assigned_to)
        .fetch_one(pool)
        .await
        .unwrap()
    }
}

async fn strict_queue(pool: &PgPool, name: &str) -> i32 {
    sqlx::query_scalar(
        "INSERT INTO report_queue
             (name, subject_types, report_types, recommended_policies, recommended_labels,
              created_by, created_at, updated_at, enabled, strict_access)
         VALUES ($1, '{record}', $2, '{}', '{}', 'did:plc:adminzaaaaaaaaaaaaaaaaaa', clock_timestamp(),
                 clock_timestamp(), true, true)
         RETURNING id",
    )
    .bind(name)
    .bind(vec![SPAM])
    .fetch_one(pool)
    .await
    .unwrap()
}

fn ids(v: &Value) -> Vec<i64> {
    v["reports"]
        .as_array()
        .unwrap_or_else(|| panic!("no reports: {v}"))
        .iter()
        .map(|r| r["id"].as_i64().unwrap())
        .collect()
}

fn sorted(mut v: Vec<i64>) -> Vec<i64> {
    v.sort_unstable();
    v
}

/// Every filter, with rows that must and must not match.
#[crate::testing::cairn_test]
async fn each_filter_matches_what_it_should(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    // Whole seconds, so the stored (microsecond) times equal these.
    let base = Utc::now().trunc_subsecs(0) - Duration::hours(10);
    let a_post = TestSubject::kryphocron_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
    let a_pub = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "2");
    let a_acct = TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
    let b_post = TestSubject::kryphocron_post("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa", "1");
    let post = R::new(a_post.clone(), base).insert(&pool).await;
    let public = R::new(a_pub.clone(), base + Duration::hours(1))
        .insert(&pool)
        .await;
    let acct = R::new(a_acct.clone(), base + Duration::hours(2))
        .insert(&pool)
        .await;
    let other = R {
        report_type: RUDE,
        ..R::new(b_post.clone(), base + Duration::hours(3))
    }
    .insert(&pool)
    .await;
    let muted = R {
        is_muted: true,
        ..R::new(a_post.clone(), base + Duration::hours(4))
    }
    .insert(&pool)
    .await;
    let queued = R {
        status: "queued",
        queue_id: 7,
        ..R::new(a_post.clone(), base + Duration::hours(5))
    }
    .insert(&pool)
    .await;
    let claimed = R {
        status: "assigned",
        assigned_to: Some("did:plc:modzaaaaaaaaaaaaaaaaaaaa"),
        ..R::new(b_post.clone(), base + Duration::hours(6))
    }
    .insert(&pool)
    .await;

    let q = |query: String| {
        let e = &e;
        let t = &t;
        async move {
            let (s, v) = e.get(QUERY_REPORTS, &query, Some(t)).await;
            assert_eq!(s, 200, "{query}: {v}");
            sorted(ids(&v))
        }
    };
    let a_uri = a_post.uri().unwrap();
    for (query, want) in [
        ("status=open".to_owned(), vec![post, public, acct, other]),
        ("status=open&isMuted=true".to_owned(), vec![muted]),
        ("status=queued".to_owned(), vec![queued]),
        ("status=queued&queueId=7".to_owned(), vec![queued]),
        (
            "status=open&queueId=-1".to_owned(),
            vec![post, public, acct, other],
        ),
        ("status=open&queueId=7".to_owned(), vec![]),
        (format!("status=open&subject={a_uri}"), vec![post]),
        (
            "status=open&subject=did:plc:azaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            vec![acct],
        ),
        (
            "status=open&did=did:plc:azaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            vec![post, public, acct],
        ),
        ("status=open&subjectType=account".to_owned(), vec![acct]),
        (
            "status=open&subjectType=record".to_owned(),
            vec![post, public, other],
        ),
        ("status=open&subjectType=message".to_owned(), vec![]),
        (
            format!("status=open&collections={POST_PRIVATE}"),
            vec![post, other],
        ),
        (
            format!("status=open&collections={POST_PRIVATE}&collections=app.bsky.feed.post"),
            vec![post, public, other],
        ),
        (
            format!("status=open&reportTypes={}", urlencoding(RUDE.to_owned())),
            vec![other],
        ),
        (
            format!(
                "status=open&reportedAfter={}&reportedBefore={}",
                urlencoding((base).to_rfc3339()),
                urlencoding((base + Duration::hours(3)).to_rfc3339())
            ),
            vec![public, acct],
        ),
        (
            "status=assigned&assignedTo=did:plc:modzaaaaaaaaaaaaaaaaaaaa".to_owned(),
            vec![claimed],
        ),
        (
            "status=assigned&assignedTo=did:plc:elsezaaaaaaaaaaaaaaaaaaa".to_owned(),
            vec![],
        ),
        // An undefined parameter is ignored.
        (
            "status=open&reviewedBy=did:plc:xzaaaaaaaaaaaaaaaaaaaaaa&subjectType=account"
                .to_owned(),
            vec![acct],
        ),
    ] {
        assert_eq!(q(query.clone()).await, sorted(want), "{query}");
    }

    for (query, error) in [
        ("", "InvalidRequest"),
        ("status=open&subject=nope", "InvalidRequest"),
        ("status=open&sortField=id", "InvalidRequest"),
        ("status=open&limit=101", "InvalidRequest"),
        ("status=open&cursor=x", "InvalidRequest"),
    ] {
        let (s, v) = e.get(QUERY_REPORTS, query, Some(&t)).await;
        assert_eq!((s, v["error"].as_str()), (400, Some(error)), "{query}");
    }
    let many: String = (0..21).map(|i| format!("&collections=a.b.c{i}")).collect();
    let (s, _) = e
        .get(QUERY_REPORTS, &format!("status=open{many}"), Some(&t))
        .await;
    assert_eq!(s, 400, "21 collections");

    // A non-member is refused.
    let stranger = e.issuer("did:plc:strangerzaaaaaaaaaaaaaaa");
    let (s, _) = e.get(QUERY_REPORTS, "status=open", Some(&stranger)).await;
    assert_eq!(s, 401);
    let (s, _) = e.get(GET_LATEST_REPORT, "", Some(&stranger)).await;
    assert_eq!(s, 401);
}

fn urlencoding(s: String) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Paging over more than 100 rows, with ties on the sort value, loses and
/// repeats nothing for both sorts and both directions.
#[crate::testing::cairn_test]
async fn paging_loses_and_repeats_nothing(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let base = Utc::now().trunc_subsecs(0) - Duration::days(1);
    let mut rows: Vec<(i64, DateTime<Utc>, DateTime<Utc>)> = Vec::new();
    for i in 0..130i64 {
        let created = base + Duration::seconds(i / 3);
        let updated = base + Duration::seconds((i * 7) % 11);
        let r = R {
            updated_at: updated,
            ..R::new(
                TestSubject::kryphocron_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", &i.to_string()),
                created,
            )
        };
        rows.push((r.insert(&pool).await, created, updated));
    }
    for field in ["createdAt", "updatedAt"] {
        for dir in ["asc", "desc"] {
            let mut want = rows.clone();
            want.sort_by_key(|(id, c, u)| (if field == "createdAt" { *c } else { *u }, *id));
            if dir == "desc" {
                want.reverse();
            }
            let want: Vec<i64> = want.into_iter().map(|(id, _, _)| id).collect();
            let mut got = Vec::new();
            let mut cursor: Option<String> = None;
            loop {
                let mut query =
                    format!("status=open&limit=17&sortField={field}&sortDirection={dir}");
                if let Some(c) = &cursor {
                    query.push_str(&format!("&cursor={}", urlencoding(c.clone())));
                }
                let (s, v) = e.get(QUERY_REPORTS, &query, Some(&t)).await;
                assert_eq!(s, 200, "{v}");
                got.extend(ids(&v));
                match v["cursor"].as_str() {
                    Some(c) => cursor = Some(c.to_owned()),
                    None => break,
                }
            }
            assert_eq!(got, want, "{field} {dir}");
        }
    }
}

/// A strict queue hides its `queryReports {queueId}` and its
/// reports' `getReport` from a caller who is neither an admin nor an active
/// member; nothing else.
#[crate::testing::cairn_test]
async fn strict_access_hides_listings_only(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let m = e
        .member("did:plc:memberzaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let x = e
        .member("did:plc:expiredzaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    let admin = e
        .member("did:plc:adminzaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    let s = strict_queue(&pool, "Strict").await;
    for (did, end) in [
        ("did:plc:memberzaaaaaaaaaaaaaaaaa", "NULL"),
        (
            "did:plc:expiredzaaaaaaaaaaaaaaaa",
            "clock_timestamp() - interval '1 minute'",
        ),
    ] {
        sqlx::query(&format!(
            "INSERT INTO moderator_assignment (did, queue_id, start_at, end_at)
             VALUES ($1, $2, clock_timestamp() - interval '1 hour', {end})"
        ))
        .bind(did)
        .bind(s)
        .execute(&pool)
        .await
        .unwrap();
    }
    let r = R {
        status: "queued",
        queue_id: s,
        ..R::new(
            TestSubject::kryphocron_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1"),
            Utc::now() - Duration::hours(1),
        )
    }
    .insert(&pool)
    .await;
    let by_queue = format!("status=queued&queueId={s}");
    let get = format!("id={r}");
    for (who, visible) in [(&t, false), (&x, false), (&m, true), (&admin, true)] {
        let (st, v) = e.get(QUERY_REPORTS, &by_queue, Some(who)).await;
        if visible {
            assert_eq!((st, ids(&v)), (200, vec![r]));
        } else {
            assert_eq!((st, v["error"].as_str()), (400, Some("QueueNotFound")));
        }
        let (st, v) = e.get(GET_REPORT, &get, Some(who)).await;
        if visible {
            assert_eq!((st, v["id"].as_i64()), (200, Some(r)));
            assert_eq!(v["queue"]["id"], s);
        } else {
            assert_eq!((st, v["error"].as_str()), (400, Some("NotFound")));
        }
        // Not filtered without a queueId; getLatestReport has no check.
        let (st, v) = e.get(QUERY_REPORTS, "status=queued", Some(who)).await;
        assert_eq!((st, ids(&v)), (200, vec![r]));
        let (st, v) = e.get(GET_LATEST_REPORT, "", Some(who)).await;
        assert_eq!((st, v["report"]["id"].as_i64()), (200, Some(r)));
    }
}

/// `getReport` of a missing report and `getLatestReport` with none are
/// `400 NotFound`; `getLatestReport` answers the highest id, `getReport`
/// carries `actions`.
#[crate::testing::cairn_test]
async fn not_found_latest_and_actions(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let (s, v) = e.get(GET_LATEST_REPORT, "", Some(&t)).await;
    assert_eq!((s, v["error"].as_str()), (400, Some("NotFound")));
    let (s, v) = e.get(GET_REPORT, "id=99", Some(&t)).await;
    assert_eq!((s, v["error"].as_str()), (400, Some("NotFound")));
    let now = Utc::now();
    let first = R::new(
        TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
        now,
    )
    .insert(&pool)
    .await;
    // An older report with a higher id is still the latest.
    let second = R::new(
        TestSubject::account("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa"),
        now - Duration::days(1),
    )
    .insert(&pool)
    .await;
    let (s, v) = e.get(GET_LATEST_REPORT, "", Some(&t)).await;
    assert_eq!((s, v["report"]["id"].as_i64()), (200, Some(second)));
    assert!(v["report"].get("actions").is_none());
    let action = EventFixture::new(
        "modEventAcknowledge",
        &TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
    )
    .insert(&pool)
    .await;
    sqlx::query("UPDATE report SET action_event_ids = ARRAY[$2::bigint] WHERE id = $1")
        .bind(first)
        .bind(action)
        .execute(&pool)
        .await
        .unwrap();
    let (s, v) = e.get(GET_REPORT, &format!("id={first}"), Some(&t)).await;
    assert_eq!(s, 200);
    assert_eq!(v["actions"][0]["id"].as_i64(), Some(action));
    let (_, v) = e.get(QUERY_REPORTS, "status=open", Some(&t)).await;
    assert!(
        v["reports"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r.get("actions").is_none()),
        "queryReports carries no actions"
    );
}
