//! The climb against the intake's fakes: what opens above a report, what
//! stays closed, how often an unreadable post is asked for, and the older
//! reports.

use chrono::TimeDelta;
use serde_json::{Value, json};
use sqlx::PgPool;
use std::time::Duration;

use super::*;
use crate::config::Mode;
use crate::db::OrderedTx;
use crate::intake::tests::{
    AUTHOR, FakeIntake, REPORTER, cid_of, e5_version, intake, report, scoped, value,
};
use crate::model::events::{APPEAL_REASONS, Event, EventType, write_event};
use crate::model::record::check_version;
use crate::model::snapshot::{NewVersion, Provenance, SourceKind, store_version};
use crate::model::subject::POST_PRIVATE;
use crate::testing::fixtures::{EventFixture, TestSubject, VersionFixture};

const OTHER: &str = "did:plc:otherzaaaaaaaaaaaaaaaaaa";
const PUBLIC: &str = "app.bsky.feed.post";

fn k(did: &str, rkey: &str) -> String {
    format!("at://{did}/{POST_PRIVATE}/{rkey}")
}

fn public(rkey: &str) -> String {
    format!("at://{OTHER}/{PUBLIC}/{rkey}")
}

fn collection(uri: &str) -> &str {
    if crate::model::subject::is_umbrae_uri(uri) {
        return crate::model::subject::umbrae_collection_segment(uri).unwrap();
    }
    uri.split('/').nth(3).unwrap()
}

/// A post at `uri`, number `n`, replying to `parent` (its version `cid`).
fn post(uri: &str, n: u32, parent: Option<(&str, &str)>) -> Value {
    let mut v = value(collection(uri), n);
    if crate::model::subject::is_umbrae_uri(uri) {
        v = json!({"$type": "tools.umbrae.post", "text": format!("n{n}"),
                   "createdAt": "2026-01-01T00:00:00.000Z"});
    }
    if let Some((p, cid)) = parent {
        let r = json!({"uri": p, "cid": cid});
        v["reply"] = json!({"parent": r, "root": r});
    }
    v
}

/// Store `v` at `uri` as any read does. Returns its CID.
async fn hold(pool: &PgPool, uri: &str, v: &Value) -> String {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    tx.lock_uri(uri).await.unwrap();
    let did = crate::ui::preview::author_of(uri);
    store_version(
        tx.conn(),
        NewVersion {
            uri,
            did: &did,
            given_cid: None,
            value: v,
            source: SourceKind::PrismIndex,
            provenance: Provenance::Index,
            e5_fallback: false,
            source_relay: None,
            indexed_at: None,
            intake: true,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    cid_of(v)
}

/// A report on `uri` by `by`, naming `cid`, as every route writes it.
async fn file(pool: &PgPool, uri: &str, cid: Option<&str>, by: &str, reason: &str) -> i64 {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    let mut ev = Event::new(
        EventType::Report,
        Subject::parse_live(uri, None).unwrap(),
        by,
    );
    ev.report_type = Some(reason.to_owned());
    ev.subject_cid = cid.map(str::to_owned);
    let w = write_event(&mut tx, &ev).await.unwrap();
    tx.commit().await.unwrap();
    w.event_id
}

async fn reported(pool: &PgPool, uri: &str, cid: Option<&str>) -> i64 {
    file(pool, uri, cid, REPORTER, crate::intake::tests::REASON).await
}

/// The open posts of `event`, by hop.
async fn open(pool: &PgPool, event: i64) -> Vec<String> {
    sqlx::query_scalar("SELECT uri FROM opened_post WHERE event_id = $1 ORDER BY hops, uri")
        .bind(event)
        .fetch_all(pool)
        .await
        .unwrap()
}

async fn climb_of(pool: &PgPool, uri: &str) -> (String, i32) {
    sqlx::query_as("SELECT climb, attempts FROM opened_post WHERE uri = $1")
        .bind(uri)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn make_due(pool: &PgPool) {
    sqlx::query("UPDATE opened_post SET next_at = clock_timestamp() - interval '1 second'")
        .execute(pool)
        .await
        .unwrap();
}

async fn pass(h: &FakeIntake) -> OpenedReport {
    h.opened_pass(&*h.index).await.unwrap()
}

fn reads(h: &FakeIntake) -> Vec<String> {
    h.index.uris.lock().unwrap().clone()
}

/// A thread a <- b <- c <- d by two authors, with a reply below d and a side
/// branch from b. Returns the four URIs.
async fn thread(pool: &PgPool) -> [String; 4] {
    let [a, b, c, d] = [
        k(AUTHOR, "3ka"),
        k(OTHER, "3kb"),
        k(AUTHOR, "3kc"),
        k(OTHER, "3kd"),
    ];
    let ca = hold(pool, &a, &post(&a, 1, None)).await;
    let cb = hold(pool, &b, &post(&b, 2, Some((&a, &ca)))).await;
    let cc = hold(pool, &c, &post(&c, 3, Some((&b, &cb)))).await;
    let cd = hold(pool, &d, &post(&d, 4, Some((&c, &cc)))).await;
    let below = k(AUTHOR, "3kbelow");
    hold(pool, &below, &post(&below, 5, Some((&d, &cd)))).await;
    let side = k(OTHER, "3kside");
    hold(pool, &side, &post(&side, 6, Some((&b, &cb)))).await;
    let elsewhere = k(OTHER, "3kelsewhere");
    hold(pool, &elsewhere, &post(&elsewhere, 7, None)).await;
    [a, b, c, d]
}

#[crate::testing::cairn_test]
async fn a_report_opens_the_posts_above_and_no_other(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let [a, b, c, d] = thread(&pool).await;
    let ev = reported(&pool, &d, None).await;
    assert_eq!(
        open(&pool, ev).await,
        std::slice::from_ref(&d),
        "the report opens its post"
    );
    let r = pass(&h).await;
    assert_eq!((r.opened, r.reads), (3, 0));
    assert_eq!(open(&pool, ev).await, [d, c, b, a]);
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM opened_post")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(total, 4, "nothing below, beside or elsewhere");
    assert_eq!(pass(&h).await, OpenedReport::default());
}

/// The reported post and its parent arrive after the report, by a read of the
/// worker's own and by another path.
#[crate::testing::cairn_test]
async fn a_version_that_arrives_late_is_climbed_from(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let (a, b) = (k(OTHER, "3ka"), k(AUTHOR, "3kb"));
    let va = post(&a, 1, None);
    let vb = post(&b, 2, Some((&a, &cid_of(&va))));
    let ev = reported(&pool, &b, None).await;
    // Unreadable at first.
    assert_eq!(pass(&h).await.reads, 1);
    assert_eq!(climb_of(&pool, &b).await, ("waiting".to_owned(), 1));
    assert_eq!(pass(&h).await.reads, 0, "it waits");
    // Another path stores it: due at once.
    hold(&pool, &b, &vb).await;
    h.index.serve(&a, &va);
    let r = pass(&h).await;
    assert_eq!((r.opened, r.reads), (1, 1));
    assert_eq!(open(&pool, ev).await, [b, a.clone()]);
    assert_eq!(climb_of(&pool, &a).await.0, "done");
    // One given up is taken up again by a version, not by a failed read.
    let c = k(AUTHOR, "3kc");
    reported(&pool, &c, None).await;
    sqlx::query("UPDATE opened_post SET opened_at = clock_timestamp() - interval '31 days'")
        .execute(&pool)
        .await
        .unwrap();
    pass(&h).await;
    assert_eq!(climb_of(&pool, &c).await.0, "gave_up");
    h.reread(&c, AUTHOR).await.unwrap();
    assert_eq!(climb_of(&pool, &c).await.0, "gave_up");
    hold(&pool, &c, &post(&c, 1, None)).await;
    assert_eq!(climb_of(&pool, &c).await.0, "waiting");
}

/// An edit after the report opens nothing: at the reported post with no
/// CID named and with one cairn lacks, and at the post above it. A parent
/// edited after the reply named it still climbs.
#[crate::testing::cairn_test]
async fn an_edit_after_the_report_opens_nothing(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let target = k(OTHER, "3ktarget");
    hold(&pool, &target, &post(&target, 1, None)).await;
    let absent = cid_of(&value(POST_PRIVATE, 999));
    for (rkey, named) in [("3kp1", None), ("3kp2", Some(absent.as_str()))] {
        let p = k(AUTHOR, rkey);
        hold(&pool, &p, &post(&p, 1, None)).await;
        let ev = reported(&pool, &p, named).await;
        hold(&pool, &p, &post(&p, 2, Some((&target, &absent)))).await;
        pass(&h).await;
        assert_eq!(open(&pool, ev).await, [p], "{rkey}");
    }
    // Hop 1: chosen once, then edited.
    let (mid, low) = (k(OTHER, "3kmid"), k(AUTHOR, "3klow"));
    let cm = hold(&pool, &mid, &post(&mid, 1, None)).await;
    hold(&pool, &low, &post(&low, 2, Some((&mid, &cm)))).await;
    let ev = reported(&pool, &low, None).await;
    pass(&h).await;
    hold(&pool, &mid, &post(&mid, 3, Some((&target, &absent)))).await;
    make_due(&pool).await;
    pass(&h).await;
    assert_eq!(open(&pool, ev).await, [low, mid]);
    // The control: the reply names a version of its parent cairn lacks, but
    // holds another. One read asks for it, then the held one is climbed.
    let (top, edited, reply) = (k(OTHER, "3ktop"), k(OTHER, "3kedit"), k(AUTHOR, "3kreply"));
    let ct = hold(&pool, &top, &post(&top, 1, None)).await;
    hold(&pool, &edited, &post(&edited, 8, Some((&top, &ct)))).await;
    hold(&pool, &reply, &post(&reply, 9, Some((&edited, &absent)))).await;
    let ev = reported(&pool, &reply, None).await;
    let r = pass(&h).await;
    assert_eq!(r.reads, 1);
    assert_eq!(open(&pool, ev).await, [reply, edited, top]);
}

/// The climb ends at a public parent, which is read (with a public post
/// above it); the kryphocron post above those is not.
#[crate::testing::cairn_test]
async fn the_climb_ends_at_a_public_post(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let (low, p1, p2) = (k(AUTHOR, "3klow"), public("3kp1"), public("3kp2"));
    let closed = k(OTHER, "3kclosed");
    let any = cid_of(&value(PUBLIC, 1));
    h.index.serve(&p1, &post(&p1, 1, Some((&p2, &any))));
    h.index.serve(&p2, &post(&p2, 2, Some((&closed, &any))));
    hold(&pool, &low, &post(&low, 1, Some((&p1, &any)))).await;
    let ev = reported(&pool, &low, None).await;
    let r = pass(&h).await;
    assert_eq!((r.opened, r.reads), (0, 2));
    assert_eq!(reads(&h), [p1.clone(), p2.clone()]);
    assert_eq!(open(&pool, ev).await, [low]);
    let mut c = pool.acquire().await.unwrap();
    assert_eq!(opened::public_above(&mut c, ev).await.unwrap(), [p1, p2]);
}

#[crate::testing::cairn_test]
async fn fifty_posts_above_open_and_the_last_is_read(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let uri = |n: u32| k(AUTHOR, &format!("3k{n}"));
    let mut above: Option<(String, String)> = None;
    for n in 0..=52 {
        let u = uri(n);
        let v = post(&u, n, above.as_ref().map(|(p, c)| (p.as_str(), c.as_str())));
        // The 50th above the reported one is not held.
        let cid = if n == 2 {
            h.index.serve(&u, &v);
            cid_of(&v)
        } else {
            hold(&pool, &u, &v).await
        };
        above = Some((u, cid));
    }
    let ev = reported(&pool, &uri(52), None).await;
    let r = pass(&h).await;
    assert_eq!((r.opened, r.reads), (50, 1));
    let all = open(&pool, ev).await;
    assert_eq!(all.last(), Some(&uri(2)));
    assert_eq!(climb_of(&pool, &uri(2)).await.0, "done");
    let mut c = pool.acquire().await.unwrap();
    let first = opened::chain(&mut c, ev, 0, 0).await.unwrap();
    assert_eq!(first.uris.len(), opened::CHAIN_PAGE);
    assert_eq!(first.uris[0], uri(51));
    assert!(first.more && !first.at_limit);
    let last = opened::chain(&mut c, ev, 0, 4).await.unwrap();
    assert!(!last.more && last.at_limit && !last.waiting);
}

#[crate::testing::cairn_test]
async fn an_appeal_opens_one_post_and_hides_no_thread(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let [_, _, c, d] = thread(&pool).await;
    let alone = file(&pool, &c, None, AUTHOR, APPEAL_REASONS[0]).await;
    pass(&h).await;
    assert_eq!(open(&pool, alone).await, std::slice::from_ref(&c));
    let mut conn = pool.acquire().await.unwrap();
    assert_eq!(
        opened::event_for(&mut conn, &c, Some(alone)).await.unwrap(),
        None
    );
    // A report followed by an appeal: the report's thread, on both screens.
    let ev = reported(&pool, &d, None).await;
    pass(&h).await;
    let appeal = file(&pool, &d, None, OTHER, APPEAL_REASONS[0]).await;
    for viewed in [None, Some(appeal), Some(ev)] {
        assert_eq!(
            opened::event_for(&mut conn, &d, viewed).await.unwrap(),
            Some((ev, 0))
        );
    }
    assert_eq!(
        opened::event_for(&mut conn, &c, None).await.unwrap(),
        Some((ev, 1))
    );
}

/// Two reports naming two versions of one post keep their own threads.
#[crate::testing::cairn_test]
async fn two_reports_naming_two_versions_have_two_threads(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let (x, y, p) = (k(OTHER, "3kx"), k(OTHER, "3ky"), k(AUTHOR, "3kp"));
    let cx = hold(&pool, &x, &post(&x, 1, None)).await;
    let cy = hold(&pool, &y, &post(&y, 2, None)).await;
    let first = hold(&pool, &p, &post(&p, 3, Some((&x, &cx)))).await;
    let second = hold(&pool, &p, &post(&p, 4, Some((&y, &cy)))).await;
    let one = reported(&pool, &p, Some(&first)).await;
    let two = reported(&pool, &p, Some(&second)).await;
    pass(&h).await;
    assert_eq!(open(&pool, one).await, [p.clone(), x.clone()]);
    assert_eq!(open(&pool, two).await, [p.clone(), y.clone()]);
    let mut c = pool.acquire().await.unwrap();
    assert_eq!(
        opened::event_for(&mut c, &p, Some(one)).await.unwrap(),
        Some((one, 0))
    );
    assert_eq!(opened::chain(&mut c, one, 0, 0).await.unwrap().uris, [x]);
    assert_eq!(opened::chain(&mut c, two, 0, 0).await.unwrap().uris, [y]);
}

#[test]
fn an_unreadable_post_waits_1_5_and_30_minutes_then_6_hours_for_30_days() {
    let w = |n| opened::wait_after(n, TimeDelta::zero());
    assert_eq!(w(1), Some(TimeDelta::minutes(1)));
    assert_eq!(w(2), Some(TimeDelta::minutes(5)));
    assert_eq!(w(3), Some(TimeDelta::minutes(30)));
    assert_eq!(w(4), Some(TimeDelta::hours(6)));
    assert_eq!(opened::wait_after(9, TimeDelta::days(30)), None);
}

/// Two reports on one post cairn cannot read wake neither each other nor
/// themselves.
#[crate::testing::cairn_test]
async fn two_reports_on_an_unreadable_post_keep_to_the_backoff(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let p = k(AUTHOR, "3kp");
    reported(&pool, &p, None).await;
    file(&pool, &p, None, OTHER, crate::intake::tests::REASON).await;
    assert_eq!(pass(&h).await.reads, 2);
    for _ in 0..3 {
        assert_eq!(pass(&h).await.reads, 0);
    }
    make_due(&pool).await;
    assert_eq!(pass(&h).await.reads, 2);
}

/// One reporter's many reports do not hold up another's, and a pass keeps to
/// its reads.
#[crate::testing::cairn_test]
async fn one_reporters_reports_do_not_delay_anothers(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    for n in 0..30 {
        reported(&pool, &k(AUTHOR, &format!("3kmany{n}")), None).await;
    }
    let last = k(OTHER, "3klast");
    h.index.serve(&last, &post(&last, 1, None));
    file(&pool, &last, None, OTHER, crate::intake::tests::REASON).await;
    assert_eq!(pass(&h).await.reads, MAX_READS);
    assert!(reads(&h).contains(&last), "{:?}", reads(&h));
    assert_eq!(climb_of(&pool, &last).await.0, "done");
}

/// A purged author's row is done unread, and only the parent's author being
/// purged leaves the parent closed.
#[crate::testing::cairn_test]
async fn a_purge_stops_the_climb(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let (a, b, c) = (k(OTHER, "3ka"), k(AUTHOR, "3kb"), k(OTHER, "3kc"));
    let ca = hold(&pool, &a, &post(&a, 1, None)).await;
    hold(&pool, &b, &post(&b, 2, Some((&a, &ca)))).await;
    let ev = reported(&pool, &b, None).await;
    let gone = reported(&pool, &c, None).await;
    sqlx::query("UPDATE tracked_account SET purged_at = clock_timestamp() WHERE did = $1")
        .bind(OTHER)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(pass(&h).await, OpenedReport::default());
    assert_eq!(open(&pool, ev).await, std::slice::from_ref(&b));
    assert_eq!(climb_of(&pool, &b).await.0, "done");
    assert_eq!(climb_of(&pool, &c).await.0, "done");
    // The purge's own delete, by author.
    let mut conn = pool.acquire().await.unwrap();
    assert_eq!(opened::purge(&mut conn, OTHER).await.unwrap(), 1);
    assert!(open(&pool, gone).await.is_empty());
    assert_eq!(open(&pool, ev).await, [b]);
}

/// A read whose claim ran out finds another worker's choice and leaves it:
/// the version chosen, the finished climb and the next try all stand.
#[crate::testing::cairn_test]
async fn a_claim_that_ran_out_overwrites_nothing(pool: PgPool) {
    let (x, y, p) = (k(OTHER, "3kx"), k(OTHER, "3ky"), k(AUTHOR, "3kp"));
    let ev = reported(&pool, &p, None).await;
    let claim = async || {
        let due = opened::due(&pool, true, 10).await.unwrap();
        assert_eq!(due.len(), 1);
        opened::claim(&pool, &due[0]).await.unwrap().unwrap()
    };
    let slow = claim().await;
    assert!(opened::due(&pool, true, 10).await.unwrap().is_empty());
    make_due(&pool).await;
    let quick = claim().await;
    // The slow one failed to read: its backoff does not move the row.
    let next = async || -> chrono::DateTime<chrono::Utc> {
        sqlx::query_scalar("SELECT next_at FROM opened_post WHERE uri = $1")
            .bind(&p)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let before = next().await;
    opened::retry_later(&pool, &slow).await.unwrap();
    assert_eq!(next().await, before);
    // The quick one chooses a version.
    let any = cid_of(&value(POST_PRIVATE, 9));
    let first = hold(&pool, &p, &post(&p, 1, Some((&x, &any)))).await;
    assert_eq!(
        opened::pin(&pool, &quick).await.unwrap(),
        Some(first.clone())
    );
    // Even with the earliest version gone, the slow one keeps to that choice.
    hold(&pool, &p, &post(&p, 2, Some((&y, &any)))).await;
    sqlx::query("UPDATE subject_snapshot SET uri = uri || 'gone' WHERE uri = $1 AND cid = $2")
        .bind(&p)
        .bind(&first)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(opened::pin(&pool, &slow).await.unwrap(), Some(first));
    let to = |u: &str| Next::Open {
        uri: u.to_owned(),
        cid: None,
        reason: opened::Reason::Above,
    };
    assert!(opened::finish(&pool, &quick, &to(&x)).await.unwrap());
    // Finished: the slow one opens nothing and changes nothing.
    assert!(!opened::finish(&pool, &slow, &to(&y)).await.unwrap());
    opened::retry_later(&pool, &slow).await.unwrap();
    assert_eq!(open(&pool, ev).await, [p.clone(), x]);
    assert_eq!(climb_of(&pool, &p).await.0, "done");
}

/// Reports filed before the table existed, some in the old Umbrae spelling:
/// the version is the named one, else the newest fetched by the report's
/// time; with neither, only the reported post opens. A stopped run goes on
/// where it was; an event that is no report is no source.
#[crate::testing::cairn_test]
async fn the_older_reports_are_opened(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let (x, y) = (k(OTHER, "3kx"), k(OTHER, "3ky"));
    let any = cid_of(&value(POST_PRIVATE, 9));
    let subject = |rkey: &str| TestSubject::kryphocron_post(AUTHOR, rkey);
    let before = async |rkey: &str, v: &Value| {
        VersionFixture::new(&subject(rkey), &cid_of(v))
            .value(check_version(v, None).unwrap().block)
            .insert(&pool)
            .await;
        sqlx::query(
            "UPDATE subject_snapshot SET fetched_at = clock_timestamp() - interval '1 hour'
             WHERE uri = $1",
        )
        .bind(k(AUTHOR, rkey))
        .execute(&pool)
        .await
        .unwrap();
    };
    let p = k(AUTHOR, "3kold");
    before("3kold", &post(&p, 1, Some((&x, &any)))).await;
    let old = EventFixture::new("modEventReport", &subject("3kold"))
        .before_opened_posts()
        .report_type("tools.ozone.report.defs#reasonOther")
        .insert(&pool)
        .await;
    // Edited since: not what was reported.
    hold(&pool, &p, &post(&p, 2, Some((&y, &any)))).await;
    let late = EventFixture::new("modEventReport", &subject("3klate"))
        .before_opened_posts()
        .insert(&pool)
        .await;
    let l = k(AUTHOR, "3klate");
    hold(&pool, &l, &post(&l, 1, Some((&y, &any)))).await;
    let appeal = EventFixture::new("modEventReport", &subject("3kold"))
        .before_opened_posts()
        .report_type(APPEAL_REASONS[0])
        .insert(&pool)
        .await;
    let comment = EventFixture::new("modEventComment", &subject("3knote"))
        .insert(&pool)
        .await;
    // A run that stopped after the first event.
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         VALUES ($1, jsonb_build_object('event_id', $2::bigint), clock_timestamp())",
    )
    .bind(opened::BACKFILL_KEY)
    .bind(old)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(pass(&h).await.older, 2);
    assert_eq!(open(&pool, late).await, std::slice::from_ref(&l));
    assert_eq!(climb_of(&pool, &l).await.0, "done");
    assert_eq!(open(&pool, appeal).await, std::slice::from_ref(&p));
    assert!(open(&pool, comment).await.is_empty());
    assert!(open(&pool, old).await.is_empty());
    assert_eq!(pass(&h).await.older, 0, "done");
    // From the start again, as after an import.
    let mut c = pool.acquire().await.unwrap();
    opened::restart_backfill(&mut c).await.unwrap();
    assert_eq!(pass(&h).await.older, 1);
    assert_eq!(open(&pool, old).await, [p, x]);
}

/// Make every insert of `opened_post` for `event` fail.
async fn break_event(pool: &PgPool, event: i64) {
    for sql in [
        format!(
            "CREATE FUNCTION refuse_open() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 IF NEW.event_id = {event} THEN RAISE EXCEPTION 'refused'; END IF;
                 RETURN NEW;
             END $$"
        ),
        "CREATE TRIGGER refuse_open BEFORE INSERT ON opened_post
         FOR EACH ROW EXECUTE FUNCTION refuse_open()"
            .to_owned(),
    ] {
        sqlx::query(&sql).execute(pool).await.unwrap();
    }
}

/// An older report that fails stops neither the older ones after it nor a new
/// report's climb. It is tried once more after them, and then left.
#[crate::testing::cairn_test]
async fn one_failing_older_report_stops_nothing(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let mut old = Vec::new();
    for rkey in ["3kbad", "3kgood"] {
        old.push(
            EventFixture::new(
                "modEventReport",
                &TestSubject::kryphocron_post(AUTHOR, rkey),
            )
            .before_opened_posts()
            .insert(&pool)
            .await,
        );
    }
    let (above, p) = (k(OTHER, "3kabove"), k(AUTHOR, "3knew"));
    let cid = hold(&pool, &above, &post(&above, 1, None)).await;
    hold(&pool, &p, &post(&p, 2, Some((&above, &cid)))).await;
    let new = reported(&pool, &p, None).await;
    break_event(&pool, old[0]).await;
    assert_eq!(pass(&h).await.older, 1);
    assert_eq!(open(&pool, old[1]).await, [k(AUTHOR, "3kgood")]);
    assert_eq!(open(&pool, new).await, [p, above]);
    let state = async || -> Value {
        sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
            .bind(opened::BACKFILL_KEY)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    assert_ne!(state().await["done"], true);
    assert_eq!(pass(&h).await.older, 0);
    assert_eq!(state().await["done"], true, "tried once more, then left");
    assert!(open(&pool, old[0]).await.is_empty());
}

/// The takedown of an account captures its kryphocron posts that were
/// reported, labelled, taken down or opened by a report, never one the team
/// only commented on.
#[crate::testing::cairn_test]
async fn an_account_takedown_captures_no_unreported_post(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let on = async |action: &str, rkey: &str| {
        EventFixture::new(action, &TestSubject::kryphocron_post(AUTHOR, rkey))
            .insert(&pool)
            .await
    };
    on("modEventComment", "3kcomment").await;
    on("modEventAcknowledge", "3kcomment").await;
    on("modEventLabel", "3klabel").await;
    on("modEventReport", "3kreport").await;
    let uris = h.account_capture_uris(AUTHOR).await.unwrap();
    assert!(uris.contains(&k(AUTHOR, "3klabel")), "{uris:?}");
    assert!(uris.contains(&k(AUTHOR, "3kreport")), "{uris:?}");
    assert!(!uris.contains(&k(AUTHOR, "3kcomment")), "{uris:?}");
    // Once reported, it is captured like the others.
    on("modEventReport", "3kcomment").await;
    let uris = h.account_capture_uris(AUTHOR).await.unwrap();
    assert!(uris.contains(&k(AUTHOR, "3kcomment")), "{uris:?}");
}

/// A stored version makes its waiting rows due without waiting for one a
/// climb holds.
#[crate::testing::cairn_test]
async fn a_stored_version_waits_for_no_climb(pool: PgPool) {
    let p = k(AUTHOR, "3kheld");
    let (first, second) = (
        reported(&pool, &p, None).await,
        reported(&pool, &p, None).await,
    );
    sqlx::query("UPDATE opened_post SET next_at = 'infinity', climb = 'waiting'")
        .execute(&pool)
        .await
        .unwrap();
    let mut climb = OrderedTx::begin(&pool).await.unwrap();
    sqlx::query("UPDATE opened_post SET attempts = attempts WHERE event_id = $1")
        .bind(first)
        .execute(climb.conn())
        .await
        .unwrap();
    let mut c = pool.acquire().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), opened::version_stored(&mut c, &p))
        .await
        .expect("it does not wait")
        .unwrap();
    climb.rollback().await.unwrap();
    let due: Vec<i64> =
        sqlx::query_scalar("SELECT event_id FROM opened_post WHERE next_at < 'infinity'")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(due, [second]);
}

/// A climb about to open a post waits for no event that holds its row: that
/// event may want the author the climb has locked. The row stays waiting.
#[crate::testing::cairn_test]
async fn a_climb_waits_for_no_event_storing_a_version(pool: PgPool) {
    let (above, p) = (k(AUTHOR, "3kabove"), k(AUTHOR, "3kself"));
    hold(&pool, &p, &post(&p, 1, None)).await;
    let ev = reported(&pool, &p, None).await;
    let due = opened::due(&pool, true, 10).await.unwrap();
    let row = opened::claim(&pool, &due[0]).await.unwrap().unwrap();
    let next = Next::Open {
        uri: above.clone(),
        cid: None,
        reason: opened::Reason::Above,
    };
    let mut event = OrderedTx::begin(&pool).await.unwrap();
    opened::version_stored(event.conn(), &p).await.unwrap();
    let finished = tokio::time::timeout(Duration::from_secs(5), opened::finish(&pool, &row, &next))
        .await
        .expect("it does not wait");
    assert!(!finished.unwrap());
    event.commit().await.unwrap();
    assert_eq!(open(&pool, ev).await, std::slice::from_ref(&p));
    let again = opened::due(&pool, true, 10).await.unwrap();
    assert_eq!(again.len(), 1, "due as soon as the event commits");
    let row = opened::claim(&pool, &again[0]).await.unwrap().unwrap();
    assert!(opened::finish(&pool, &row, &next).await.unwrap());
    assert_eq!(open(&pool, ev).await, [p, above]);
}

/// A backfill that fails outright does not stop a new report's climb.
#[crate::testing::cairn_test]
async fn a_failed_backfill_does_not_stop_the_climbs(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let (above, p) = (k(OTHER, "3kabove"), k(AUTHOR, "3knew"));
    let cid = hold(&pool, &above, &post(&above, 1, None)).await;
    hold(&pool, &p, &post(&p, 2, Some((&above, &cid)))).await;
    let new = reported(&pool, &p, None).await;
    sqlx::query("ALTER TABLE service_state RENAME TO service_state_away")
        .execute(&pool)
        .await
        .unwrap();
    pass(&h).await;
    assert_eq!(open(&pool, new).await, [p, above]);
}

/// A post whose author's purge is under way when the climb reaches it waits
/// for the purge and is not opened after it.
#[crate::testing::cairn_test]
async fn a_climb_waits_for_the_authors_purge(pool: PgPool) {
    let (above, p) = (k(OTHER, "3kabove"), k(AUTHOR, "3knew"));
    hold(&pool, &p, &post(&p, 1, None)).await;
    let ev = reported(&pool, &p, None).await;
    sqlx::query("INSERT INTO tracked_account (did) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(OTHER)
        .execute(&pool)
        .await
        .unwrap();
    let due = opened::due(&pool, true, 10).await.unwrap();
    let row = opened::claim(&pool, &due[0]).await.unwrap().unwrap();
    let mut purge = OrderedTx::begin(&pool).await.unwrap();
    purge
        .lock_tracked_account(OTHER, crate::db::RowLock::Update, false)
        .await
        .unwrap();
    let climb = tokio::spawn({
        let (pool, uri) = (pool.clone(), above.clone());
        async move {
            let next = Next::Open {
                uri,
                cid: None,
                reason: opened::Reason::Above,
            };
            opened::finish(&pool, &row, &next).await.unwrap()
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!climb.is_finished());
    opened::purge(purge.conn(), OTHER).await.unwrap();
    sqlx::query("UPDATE tracked_account SET purged_at = clock_timestamp() WHERE did = $1")
        .bind(OTHER)
        .execute(purge.conn())
        .await
        .unwrap();
    purge.commit().await.unwrap();
    assert!(!climb.await.unwrap());
    assert_eq!(open(&pool, ev).await, [p]);
}

#[cfg(feature = "umbrae")]
mod umbrae {
    use super::*;
    use crate::config::UmbraePosts;
    use crate::model::opened::{Reader, may_read_among};
    use crate::model::subject::UmbraeUri;

    const OWNER: &str = "did:plc:ownerzaaaaaaaaaaaaaaaaaa";
    const COMMUNITY: &str = "c-abcdefghijklmnopqrstuvwxyz234567";

    fn u(owner: &str, key: &str, author: &str, kind: &str, rkey: &str) -> String {
        format!("at:space/{owner}/tools.umbrae.space/{key}/{author}/tools.umbrae.{kind}/{rkey}")
    }

    fn reading(pool: &PgPool) -> FakeIntake {
        let mut h = intake(pool, scoped(Mode::Community));
        let mut config = (*h.config).clone();
        config.prism.umbrae_posts = UmbraePosts::Read;
        h.config = std::sync::Arc::new(config);
        *h.index.umbrae.lock().unwrap() = true;
        h
    }

    /// Above an Umbrae post, only one in its own Umbrae or community.
    #[crate::testing::cairn_test]
    async fn an_umbrae_thread_stays_in_its_group(pool: PgPool) {
        let h = reading(&pool);
        let any = cid_of(&value(POST_PRIVATE, 9));
        let g = "3kgroupaaaaa2";
        let low = |r: &str| u(OWNER, g, AUTHOR, "post", r);
        let same = u(OWNER, g, OTHER, "post", "3ksame");
        let elsewhere = u(OWNER, "3kotheraaaaa2", OTHER, "post", "3kelse");
        for (rkey, parent, opens) in [
            ("3kone", same.clone(), true),
            ("3ktwo", elsewhere, false),
            ("3kthree", k(OTHER, "3kkry"), false),
            ("3kfour", u(OWNER, g, OTHER, "repost", "3krepost"), false),
        ] {
            let p = low(rkey);
            hold(&pool, &p, &post(&p, 1, Some((&parent, &any)))).await;
            let ev = reported(&pool, &p, None).await;
            pass(&h).await;
            assert_eq!(
                open(&pool, ev).await.len(),
                if opens { 2 } else { 1 },
                "{rkey}"
            );
        }
        // A kryphocron post claiming an Umbrae parent opens nothing.
        let forged = k(AUTHOR, "3kforged");
        hold(&pool, &forged, &post(&forged, 1, Some((&same, &any)))).await;
        let ev = reported(&pool, &forged, None).await;
        pass(&h).await;
        assert_eq!(open(&pool, ev).await, [forged]);
        // Two members' Umbrae of one community are one group.
        let p = u(AUTHOR, COMMUNITY, AUTHOR, "post", "3klow");
        let above = u(OTHER, COMMUNITY, OTHER, "post", "3khigh");
        hold(&pool, &p, &post(&p, 1, Some((&above, &any)))).await;
        let ev = reported(&pool, &p, None).await;
        pass(&h).await;
        assert_eq!(open(&pool, ev).await, [p, above]);
    }

    /// A reported repost opens and reads the post it reposts, and nothing
    /// above that.
    #[crate::testing::cairn_test]
    async fn a_reported_repost_opens_the_post_it_reposts(pool: PgPool) {
        let h = reading(&pool);
        let g = "3kgroupaaaaa2";
        let (repost, p, above) = (
            u(OWNER, g, AUTHOR, "repost", "3kpostaaaaaa4"),
            u(OWNER, g, OTHER, "post", "3kpostaaaaaa2"),
            u(OWNER, g, OTHER, "post", "3kpostaaaaaa3"),
        );
        let any = cid_of(&value(POST_PRIVATE, 9));
        let vp = post(&p, 1, Some((&above, &any)));
        h.index.serve(&p, &vp);
        hold(
            &pool,
            &repost,
            &json!({"$type": "tools.umbrae.repost", "createdAt": "2026-01-01T00:00:00.000Z",
                    "subject": {"uri": p, "cid": cid_of(&vp)}}),
        )
        .await;
        let ev = reported(&pool, &repost, None).await;
        let r = pass(&h).await;
        assert_eq!((r.opened, r.reads), (1, 1));
        assert_eq!(open(&pool, ev).await, [repost.clone(), p.clone()]);
        assert_eq!(climb_of(&pool, &p).await.0, "done");
        let mut c = pool.acquire().await.unwrap();
        assert_eq!(opened::event_for(&mut c, &p, None).await.unwrap(), None);
        assert!(
            opened::chain(&mut c, ev, 0, 0)
                .await
                .unwrap()
                .uris
                .is_empty()
        );
    }

    /// An Umbrae post attached to an account report opens with its thread; an
    /// old-form report event opens its post under both spellings.
    #[crate::testing::cairn_test]
    async fn evidence_and_old_spellings_open(pool: PgPool) {
        let h = reading(&pool);
        let g = "3kgroupaaaaa2";
        let any = cid_of(&value(POST_PRIVATE, 9));
        let (p, above) = (
            u(OWNER, g, AUTHOR, "post", "3kpost"),
            u(OWNER, g, OTHER, "post", "3kabove"),
        );
        let old_form = |uri: &str| {
            crate::model::subject::umbrae_uri::UmbraeRecordUri::parse(uri)
                .unwrap()
                .legacy_spelling()
        };
        // The reply's own reference keeps the old spelling too.
        hold(&pool, &p, &post(&p, 1, Some((&old_form(&above), &any)))).await;
        let ev = reported(&pool, AUTHOR, None).await;
        assert!(
            open(&pool, ev).await.is_empty(),
            "an account report opens nothing"
        );
        let mut c = pool.acquire().await.unwrap();
        opened::open_evidence(&mut c, ev, &UmbraeUri::parse(&p).unwrap(), None)
            .await
            .unwrap();
        pass(&h).await;
        assert_eq!(open(&pool, ev).await, [p.clone(), above.clone()]);
        // The same post, reported in the old spelling before the table.
        sqlx::query("DELETE FROM opened_post")
            .execute(&pool)
            .await
            .unwrap();
        let old = old_form(&p);
        let mut fixture = TestSubject::account(AUTHOR);
        fixture.record_path.clone_from(&old);
        let older = EventFixture::new("modEventReport", &fixture)
            .before_opened_posts()
            .insert(&pool)
            .await;
        sqlx::query("UPDATE moderation_event SET subject_uri = $2 WHERE id = $1")
            .bind(older)
            .bind(&old)
            .execute(&pool)
            .await
            .unwrap();
        opened::restart_backfill(&mut c).await.unwrap();
        pass(&h).await;
        assert_eq!(open(&pool, older).await, [p.clone(), above]);
        let asked = [old.as_str(), p.as_str()];
        let r = may_read_among(&mut c, Reader::Worker, &asked)
            .await
            .unwrap();
        assert!(r.has(&old) && r.has(&p));
        assert_eq!(
            opened::event_for(&mut c, &old, None).await.unwrap(),
            Some((older, 0))
        );
    }
}

/// `report` and `e5_version` through the intake: the read with the report is
/// the version the climb starts from.
#[crate::testing::cairn_test]
async fn the_version_read_with_the_report_is_the_one_climbed(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let (a, p) = (k(OTHER, "3ka"), k(AUTHOR, "3kp"));
    let any = cid_of(&value(POST_PRIVATE, 9));
    let v = post(&p, 1, Some((&a, &any)));
    *h.index.answer.lock().unwrap() = Some(e5_version(&v));
    let filed = h
        .file_report(&report(&p, None), Instant::now() + Duration::from_secs(10))
        .await
        .unwrap();
    let walked: Option<String> = sqlx::query_scalar("SELECT walked_cid FROM opened_post")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(walked, Some(cid_of(&v)));
    *h.index.answer.lock().unwrap() = None;
    pass(&h).await;
    assert_eq!(open(&pool, filed.event_id).await, [p, a]);
}
