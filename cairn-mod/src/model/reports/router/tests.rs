//! The router's batch.

use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::PgPool;

use super::*;
use crate::testing::fixtures::{EventFixture, TestSubject};
use crate::testing::skew;

const SERVICE: &str = "did:web:mod.example";
const HARASS: &str = "tools.ozone.report.defs#reasonHarassmentTargeted";
const SPAM: &str = "tools.ozone.report.defs#reasonMisleadingSpam";
const POST_PRIVATE: &str = "tools.kryphocron.feed.postPrivate";
const VIP: &str = "did:plc:vipzaaaaaaaaaaaaaaaaaaaa";
const PLAIN: &str = "did:plc:plainzaaaaaaaaaaaaaaaaaa";
const REPORTER: &str = "did:plc:reporterzaaaaaaaaaaaaaaa";

/// A queue row; returns its id.
async fn queue(
    pool: &PgPool,
    name: &str,
    subject_types: &[&str],
    collection: Option<&str>,
    report_types: &[&str],
    account_tags: &[&str],
    enabled: bool,
) -> i32 {
    sqlx::query_scalar(
        "INSERT INTO report_queue
             (name, subject_types, collection, report_types, account_tags,
              recommended_policies, recommended_labels, created_by, created_at, updated_at,
              enabled)
         VALUES ($1, $2, $3, $4, $5, '{}', '{}', 'did:plc:adminzaaaaaaaaaaaaaaaaaa', clock_timestamp(),
                 clock_timestamp(), $6)
         RETURNING id",
    )
    .bind(name)
    .bind(subject_types)
    .bind(collection)
    .bind(report_types)
    .bind(account_tags)
    .bind(enabled)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn tag_account(pool: &PgPool, did: &str, tags: &[&str]) {
    sqlx::query(
        "INSERT INTO moderation_subject_status
             (did, record_path, review_state, tags, created_at, updated_at)
         VALUES ($1, '', 'none', $2, clock_timestamp(), clock_timestamp())",
    )
    .bind(did)
    .bind(tags)
    .execute(pool)
    .await
    .unwrap();
}

fn tool(v: serde_json::Value) -> Vec<u8> {
    mod_tool::parse(&v).unwrap().into_bytes()
}

async fn report_on(pool: &PgPool, subject: &TestSubject, reason: &str) -> i64 {
    EventFixture::new("modEventReport", subject)
        .by(REPORTER)
        .report_type(reason)
        .insert(pool)
        .await
}

#[derive(Debug, sqlx::FromRow)]
struct Row {
    id: i64,
    queue_id: i32,
    queued_at: Option<DateTime<Utc>>,
    status: String,
    is_muted: bool,
    is_automated: bool,
    report_type: String,
    did: String,
    record_path: String,
    reporter_did: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

async fn row(pool: &PgPool, event_id: i64) -> Row {
    sqlx::query_as(
        "SELECT id, queue_id, queued_at, status, is_muted, is_automated, report_type, did,
                record_path, reporter_did, created_at, updated_at
         FROM report WHERE event_id = $1",
    )
    .bind(event_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn notes(pool: &PgPool, report_id: i64) -> Vec<(String, Option<String>, bool, String)> {
    sqlx::query_as(
        "SELECT activity_type, internal_note, is_automated, created_by FROM report_activity
         WHERE report_id = $1 AND previous_status IS NULL AND meta IS NULL ORDER BY id",
    )
    .bind(report_id)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn event_time(pool: &PgPool, id: i64) -> DateTime<Utc> {
    sqlx::query_scalar("SELECT created_at FROM moderation_event WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn cursor(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT (value->>'event_id')::bigint FROM service_state WHERE key = 'report_router_cursor'",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

/// Tagged beats untagged, explicit `queueId` wins (a disabled one
/// leaves the report unmatched, with no fallback), an account report enters
/// a mixed-type queue whatever its collection, and no snapshot table is
/// read.
#[crate::testing::cairn_test]
async fn routing_cases(pool: PgPool) {
    let a = queue(
        &pool,
        "A",
        &["record"],
        Some(POST_PRIVATE),
        &[HARASS],
        &[],
        true,
    )
    .await;
    let b = queue(
        &pool,
        "B",
        &["record"],
        Some(POST_PRIVATE),
        &[HARASS],
        &["vip"],
        true,
    )
    .await;
    let c = queue(&pool, "C", &["account"], None, &[HARASS], &[], true).await;
    let d = queue(
        &pool,
        "D",
        &["account", "record"],
        Some(POST_PRIVATE),
        &[SPAM],
        &[],
        true,
    )
    .await;
    let off = queue(&pool, "Off", &["record"], None, &[HARASS], &[], false).await;
    tag_account(&pool, VIP, &["vip", "other"]).await;

    let vip_post = TestSubject::kryphocron_post(VIP, "1");
    let plain_post = TestSubject::kryphocron_post(PLAIN, "1");
    let to_b = report_on(&pool, &vip_post, HARASS).await;
    let to_a = report_on(&pool, &plain_post, HARASS).await;
    let to_c = EventFixture::new("modEventReport", &plain_post)
        .by(REPORTER)
        .report_type(HARASS)
        .mod_tool(tool(
            json!({"name": "app", "meta": {"queueId": c, "isAutomated": true}}),
        ))
        .insert(&pool)
        .await;
    let to_none = EventFixture::new("modEventReport", &vip_post)
        .by(REPORTER)
        .report_type(HARASS)
        .mod_tool(tool(
            json!({"name": "app", "meta": {"queueId": off, "isAutomated": "yes"}}),
        ))
        .insert(&pool)
        .await;
    let to_d = report_on(&pool, &TestSubject::account(PLAIN), SPAM).await;
    let unmatched = report_on(&pool, &TestSubject::account(PLAIN), REASON_OTHER).await;

    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    const SNAPSHOT_SCANS: &str =
        "SELECT coalesce(sum(coalesce(seq_scan, 0) + coalesce(idx_scan, 0)), 0)::bigint
         FROM pg_stat_xact_user_tables
         WHERE relname LIKE '%snapshot%' OR relname = 'stored_did_document'";
    // The counters may still hold this connection's earlier transactions
    // (filing a report reads the versions held).
    let before: i64 = sqlx::query_scalar(SNAPSHOT_SCANS)
        .fetch_one(tx.conn())
        .await
        .unwrap();
    let out = materialize_batch(&mut tx, SERVICE).await.unwrap();
    // No snapshot table was read in the routing transaction (its own
    // counters; the event table's show the counters work).
    let snapshot_scans: i64 = sqlx::query_scalar(SNAPSHOT_SCANS)
        .fetch_one(tx.conn())
        .await
        .unwrap();
    let event_scans: i64 = sqlx::query_scalar(
        "SELECT (coalesce(seq_scan, 0) + coalesce(idx_scan, 0))::bigint
         FROM pg_stat_xact_user_tables WHERE relname = 'moderation_event'",
    )
    .fetch_one(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        snapshot_scans, before,
        "no snapshot read on the routing path"
    );
    assert!(event_scans > 0, "the counters record this transaction");
    assert_eq!(
        out,
        BatchOutcome {
            processed: 6,
            inserted: 6,
            assigned: 4,
            unmatched: 2,
            skipped: 0,
            cursor: unmatched,
        }
    );
    assert_eq!(cursor(&pool).await, unmatched);

    let rb = row(&pool, to_b).await;
    assert_eq!((rb.queue_id, rb.status.as_str()), (b, "queued"));
    assert_eq!(rb.queued_at, Some(rb.updated_at));
    assert_eq!(
        notes(&pool, rb.id).await,
        vec![(
            "noteActivity".to_owned(),
            Some(format!(
                "Automatically routed to queue \"B\" (ID {b}). Matched accountTags: [\"vip\"]."
            )),
            true,
            SERVICE.to_owned()
        )]
    );
    let ra = row(&pool, to_a).await;
    assert_eq!((ra.queue_id, ra.status.as_str()), (a, "queued"));
    assert!(notes(&pool, ra.id).await.is_empty(), "untagged: no note");
    let rc = row(&pool, to_c).await;
    assert_eq!((rc.queue_id, rc.status.as_str()), (c, "queued"));
    assert!(rc.is_automated);
    assert!(notes(&pool, rc.id).await.is_empty(), "explicit: no note");
    let rn = row(&pool, to_none).await;
    assert_eq!((rn.queue_id, rn.status.as_str()), (-1, "open"));
    assert_eq!(rn.queued_at, None);
    assert!(!rn.is_automated, "only isAutomated === true");
    let rd = row(&pool, to_d).await;
    assert_eq!((rd.queue_id, rd.status.as_str()), (d, "queued"));
    assert_eq!((rd.did.as_str(), rd.record_path.as_str()), (PLAIN, ""));
    let ru = row(&pool, unmatched).await;
    assert_eq!((ru.queue_id, ru.status.as_str()), (-1, "open"));
    assert_eq!(ru.report_type, REASON_OTHER);
    for (ev, r) in [(to_b, &rb), (to_a, &ra), (to_c, &rc)] {
        assert_eq!(r.created_at, event_time(&pool, ev).await, "R8");
        assert_eq!(r.reporter_did, REPORTER);
        assert_eq!(r.record_path, format!("{POST_PRIVATE}/1"));
        assert_eq!(r.report_type, HARASS);
        assert!(!r.is_muted);
    }
    // Every row of the batch shares the batch's one clock read.
    assert_eq!(ra.updated_at, rd.updated_at);
}

/// The matcher, ported literally: an account report skips the
/// collection test; a record report of another collection does not match
/// a queue with a collection; lowest id breaks ties among equals.
#[test]
fn matcher_rules() {
    let q = |id: i32, types: &[&str], collection: Option<&str>, tags: &[&str]| QueueRow {
        id,
        name: format!("q{id}"),
        subject_types: types.iter().map(|s| (*s).to_owned()).collect(),
        collection: collection.map(str::to_owned),
        report_types: vec![SPAM.to_owned()],
        reporter_tags: Vec::new(),
        account_tags: tags.iter().map(|s| (*s).to_owned()).collect(),
        description: None,
        recommended_policies: Vec::new(),
        recommended_labels: Vec::new(),
        created_by: "did:plc:azaaaaaaaaaaaaaaaaaaaaaa".into(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
        enabled: true,
        strict_access: false,
        deleted_at: None,
    };
    let queues = vec![
        q(5, &["record"], Some(POST_PRIVATE), &[]),
        q(3, &["record"], Some(POST_PRIVATE), &[]),
        q(9, &["account", "record"], Some(POST_PRIVATE), &["t"]),
    ];
    let none: Vec<String> = Vec::new();
    let t = vec!["t".to_owned()];
    let m = |st, coll, at: &Vec<String>| {
        find_matching_queue(&queues, st, coll, Some(SPAM), &none, at).map(|q| q.id)
    };
    assert_eq!(m("record", Some(POST_PRIVATE), &none), Some(3));
    assert_eq!(m("record", Some(POST_PRIVATE), &t), Some(9), "tagged wins");
    assert_eq!(m("record", Some("app.bsky.feed.post"), &t), None);
    assert_eq!(m("account", None, &t), Some(9));
    assert_eq!(m("account", None, &none), None);
    assert!(
        find_matching_queue(&queues, "record", Some(POST_PRIVATE), None, &none, &none).is_none(),
        "no reason matches nothing"
    );
    // An explicit id that is not an enabled, live queue: unmatched.
    assert_eq!(
        resolve_assignment(
            "record",
            Some(POST_PRIVATE),
            SPAM,
            &queues,
            Some(4),
            &none,
            &none
        ),
        Assignment {
            queue_id: -1,
            routing_note: None
        }
    );
    assert_eq!(
        parse_mod_tool(Some(&json!({"name": "x"}))),
        ToolRouting::default()
    );
}

/// Muted at the report event by the account's latest mute or unmute
/// below it, as the fold read it then.
#[crate::testing::cairn_test]
async fn muted_is_derived_from_the_event_log(pool: PgPool) {
    let acct = TestSubject::account(PLAIN);
    let post = TestSubject::kryphocron_post(PLAIN, "1");
    let mute = |hours: i32| {
        let pool = pool.clone();
        let acct = acct.clone();
        async move {
            EventFixture::new("modEventMute", &acct)
                .duration(hours)
                .insert(&pool)
                .await
        }
    };
    let before_any = report_on(&pool, &post, SPAM).await;
    mute(1).await;
    let muted_record = report_on(&pool, &post, SPAM).await;
    let muted_account = report_on(&pool, &acct, SPAM).await;
    EventFixture::new("modEventUnmute", &acct)
        .insert(&pool)
        .await;
    let after_unmute = report_on(&pool, &post, SPAM).await;
    mute(0).await;
    let zero_hour = report_on(&pool, &post, SPAM).await;
    let old = mute(1).await;
    sqlx::query(
        "UPDATE moderation_event SET created_at = created_at - interval '2 hours' WHERE id = $1",
    )
    .bind(old)
    .execute(&pool)
    .await
    .unwrap();
    let expired = report_on(&pool, &post, SPAM).await;
    // A mute on the record itself is not the account's.
    EventFixture::new("modEventMute", &post)
        .duration(5)
        .insert(&pool)
        .await;
    let record_muted_only = report_on(&pool, &post, SPAM).await;
    // A later mute does not reach back.
    mute(5).await;

    run_batch(&pool, SERVICE).await.unwrap();
    for (ev, want) in [
        (before_any, false),
        (muted_record, true),
        (muted_account, true),
        (after_unmute, false),
        (zero_hour, false),
        (expired, false),
        (record_muted_only, false),
    ] {
        assert_eq!(row(&pool, ev).await.is_muted, want, "event {ev}");
    }
}

/// A repeat batch over the same events inserts nothing and writes no second
/// routing note; batches take 100 events at a time.
#[crate::testing::cairn_test]
async fn batches_and_repeats(pool: PgPool) {
    queue(&pool, "B", &["record"], None, &[SPAM], &["vip"], true).await;
    tag_account(&pool, VIP, &["vip"]).await;
    let post = TestSubject::kryphocron_post(VIP, "1");
    let mut last = 0;
    for _ in 0..150 {
        last = report_on(&pool, &post, SPAM).await;
    }
    let first = run_batch(&pool, SERVICE).await.unwrap();
    assert_eq!((first.processed, first.inserted), (100, 100));
    let second = run_batch(&pool, SERVICE).await.unwrap();
    assert_eq!(
        (second.processed, second.inserted, second.cursor),
        (50, 50, last)
    );
    let idle = run_batch(&pool, SERVICE).await.unwrap();
    assert_eq!((idle.processed, idle.cursor), (0, last));

    // Rewind the cursor: the events are read again, nothing is inserted.
    sqlx::query(
        "UPDATE service_state SET value = '{\"event_id\": 0}' WHERE key = 'report_router_cursor'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let again = run_batch(&pool, SERVICE).await.unwrap();
    assert_eq!((again.processed, again.inserted), (100, 0));
    assert_eq!(count(&pool, "SELECT count(*) FROM report").await, 150);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM report_activity").await,
        150,
        "one routing note per report"
    );
}

/// A stored subject is read as stored: one the live parser would refuse
/// (a URI edited out of shape) still becomes a report, by its stored path.
#[crate::testing::cairn_test]
async fn a_stored_subject_is_routed_as_stored(pool: PgPool) {
    let post = TestSubject::kryphocron_post(PLAIN, "1");
    let a = report_on(&pool, &post, SPAM).await;
    let bad = report_on(&pool, &post, SPAM).await;
    let c = report_on(&pool, &TestSubject::account(PLAIN), SPAM).await;
    sqlx::query("UPDATE moderation_event SET subject_uri = 'not a uri' WHERE id = $1")
        .bind(bad)
        .execute(&pool)
        .await
        .unwrap();
    let out = run_batch(&pool, SERVICE).await.unwrap();
    assert_eq!((out.processed, out.inserted, out.skipped), (3, 3, 0));
    assert_eq!(out.cursor, c);
    assert_eq!(cursor(&pool).await, c);
    row(&pool, a).await;
    row(&pool, c).await;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM report WHERE event_id = $1")
        .bind(bad)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 1, "the edited event has its ticket");
}

/// Any other error rolls the whole batch back, cursor included; the next
/// run materializes it.
#[crate::testing::cairn_test]
async fn another_error_rolls_the_batch_back(pool: PgPool) {
    let post = TestSubject::kryphocron_post(PLAIN, "1");
    report_on(&pool, &post, SPAM).await;
    let fail = report_on(&pool, &post, SPAM).await;
    for sql in [
        format!(
            "CREATE FUNCTION test_fail_report() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN IF NEW.event_id = {fail} THEN RAISE EXCEPTION 'injected'; END IF;
             RETURN NEW; END $$"
        ),
        "CREATE TRIGGER test_fail_report BEFORE INSERT ON report
         FOR EACH ROW EXECUTE FUNCTION test_fail_report()"
            .to_owned(),
    ] {
        sqlx::query(&sql).execute(&pool).await.unwrap();
    }
    assert!(run_batch(&pool, SERVICE).await.is_err());
    assert_eq!(count(&pool, "SELECT count(*) FROM report").await, 0);
    assert_eq!(cursor(&pool).await, 0, "the cursor did not move");
    sqlx::query("DROP TRIGGER test_fail_report ON report")
        .execute(&pool)
        .await
        .unwrap();
    let out = run_batch(&pool, SERVICE).await.unwrap();
    assert_eq!(out.inserted, 2);
}

/// The router reads the event log once and routes each
/// event into its own labeler's case space: the report row carries the
/// event's labeler, and only that labeler's queues, account tags and mutes
/// decide its queue and `isMuted`.
#[crate::testing::cairn_test]
async fn each_event_routes_into_its_own_labelers_queues(pool: PgPool) {
    let l2 = crate::testing::labelers::second_moderation_labeler(&pool).await;
    let to_labeler = |table: &'static str, id: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query(&format!("UPDATE {table} SET labeler_id = $2 WHERE id = $1"))
                .bind(id)
                .bind(l2)
                .execute(&pool)
                .await
                .unwrap();
        }
    };
    // The same queue in both labelers (one name per labeler), and a tagged
    // queue in labeler 2 only.
    let p2 = queue(&pool, "Spam", &["account"], None, &[SPAM], &[], true).await;
    to_labeler("report_queue", i64::from(p2)).await;
    let p1 = queue(&pool, "Spam", &["account"], None, &[SPAM], &[], true).await;
    let t2 = queue(&pool, "VIP", &["account"], None, &[HARASS], &["vip"], true).await;
    to_labeler("report_queue", i64::from(t2)).await;
    // VIP is tagged in labeler 1 only, VIP2 in labeler 2.
    tag_account(&pool, VIP, &["vip"]).await;
    const VIP2: &str = "did:plc:vip2zaaaaaaaaaaaaaaaaaaa";
    sqlx::query(
        "INSERT INTO moderation_subject_status
             (labeler_id, did, record_path, review_state, tags, created_at, updated_at)
         VALUES ($1, $2, '', 'none', '{vip}', clock_timestamp(), clock_timestamp())",
    )
    .bind(l2)
    .bind(VIP2)
    .execute(&pool)
    .await
    .unwrap();
    // Labeler 1 mutes PLAIN's account.
    EventFixture::new("modEventMute", &TestSubject::account(PLAIN))
        .duration(5)
        .insert(&pool)
        .await;
    let e1 = report_on(&pool, &TestSubject::account(PLAIN), SPAM).await;
    let e2 = report_on(&pool, &TestSubject::account(PLAIN), SPAM).await;
    to_labeler("moderation_event", e2).await;
    let e3 = report_on(&pool, &TestSubject::account(VIP), HARASS).await;
    to_labeler("moderation_event", e3).await;
    let e4 = report_on(&pool, &TestSubject::account(VIP2), HARASS).await;
    to_labeler("moderation_event", e4).await;

    let out = run_batch(&pool, SERVICE).await.unwrap();
    assert_eq!(out.inserted, 4);
    let labeler = |ev: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT labeler_id FROM report WHERE event_id = $1")
                .bind(ev)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    let (r1, r2, r3, r4) = (
        row(&pool, e1).await,
        row(&pool, e2).await,
        row(&pool, e3).await,
        row(&pool, e4).await,
    );
    assert_eq!((r1.queue_id, labeler(e1).await, r1.is_muted), (p1, 1, true));
    // Labeler 1's mute does not mute labeler 2's report.
    assert_eq!(
        (r2.queue_id, labeler(e2).await, r2.is_muted),
        (p2, l2, false)
    );
    // Labeler 1's tag does not route a labeler-2 report.
    assert_eq!((r3.queue_id, labeler(e3).await), (-1, l2));
    assert_eq!((r4.queue_id, labeler(e4).await), (t2, l2));
    // The routing note is the report's labeler's.
    let note_labelers: Vec<i64> =
        sqlx::query_scalar("SELECT labeler_id FROM report_activity WHERE report_id = $1")
            .bind(r4.id)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(note_labelers, [l2]);
}

/// The router's times on a host whose clock is 5 minutes ahead, then behind:
/// `created_at` is the event's, `updated_at`/`queued_at` the database
/// clock's.
#[crate::testing::cairn_test]
async fn router_times_on_a_skewed_host(pool: PgPool) {
    let url = crate::testing::db_url(&pool).await;
    for offset in skew::SKEWS {
        skew::run_skewed("model::reports::router::tests::skewed_child", offset, &url);
    }
}

#[tokio::test]
#[ignore = "run by router_times_on_a_skewed_host in a child process"]
async fn skewed_child() {
    let Some((url, offset)) = skew::child_env() else {
        return;
    };
    let pool = crate::db::connect(&url).await.unwrap();
    skew::assert_skewed(&pool, offset).await;
    queue(
        &pool,
        &format!("Q{offset}"),
        &["account"],
        None,
        &[SPAM],
        &[],
        true,
    )
    .await;
    let ev = report_on(
        &pool,
        &TestSubject::account(&crate::testing::plc(&format!("s{}", offset.abs()))),
        SPAM,
    )
    .await;
    let before = skew::db_clock(&pool).await;
    run_batch(&pool, SERVICE).await.unwrap();
    let after = skew::db_clock(&pool).await;
    let r = row(&pool, ev).await;
    assert_eq!(r.created_at, event_time(&pool, ev).await);
    skew::assert_db_time(r.updated_at, before, after);
    assert_eq!(r.queued_at, Some(r.updated_at));
    skew::ok();
}

/// A report on an Umbrae post (its event stored as a record row whose path
/// is the full URI) routes as a `tools.umbrae.post` record, keyed by the
/// author's DID and the full URI. A build that cannot parse it skips it.
#[test]
fn an_umbrae_post_report_is_keyed_by_its_author_and_full_uri() {
    let owner = "did:plc:ownerzaaaaaaaaaaaaaaaaaa";
    let uri = format!(
        "at:space/{owner}/tools.umbrae.space/3kgroupaaaaa2/{PLAIN}/tools.umbrae.post/3kpostaaaaaa2"
    );
    let ev = ReportEvent {
        id: 7,
        labeler_id: crate::model::labeler::PRIMARY,
        created_by: REPORTER.to_owned(),
        key: crate::model::subject::EventKey::new(
            PLAIN,
            crate::model::subject::SubjectType::Record,
            &uri,
            Some(&uri),
            None,
            None,
        ),
        report_type: Some(SPAM.to_owned()),
        mod_tool: None,
        mod_tool_json: None,
        created_at: Utc::now(),
        is_muted: false,
    };
    let row = build_row(&ev, &[], &std::collections::HashMap::new());
    if cfg!(feature = "umbrae") {
        let row = row.expect("an Umbrae post's report is routed");
        assert_eq!(row.did, PLAIN);
        assert_eq!(row.record_path, uri);
        assert_eq!(row.convo_id, None);
        assert_eq!(row.subject_message_id, None);
    } else {
        assert!(row.is_none());
    }
}
