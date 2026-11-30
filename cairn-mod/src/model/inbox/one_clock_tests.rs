//! The one-clock conformance suite: across the event path, the report
//! layer and the inbox producers, every stored or compared time is one read of the database
//! server's `clock_timestamp()` taken after the transaction's locks.
//!
//! The per-writer clock tests live beside their writers (the chain tip,
//! `db::pipeline_tests`; the fold, `model::events::tests`; the report clock
//! and every report-layer writer, `db::report_lock_tests` and the report
//! endpoint tests;
//! the router, `model::reports::router::tests`; the reverser,
//! `workers::reverser::tests`; standing and seen markers,
//! `xrpc::inbox::tests`; the link-safety writers,
//! `db::safelink::tests`, `model::safelink::{write, sync}::tests`). This
//! module holds what spans them:
//!
//! - the two cases (a) and (b), with a transaction holding the chain-tip lock;
//! - the event / report-close ordering and the duration ends on a host
//!   whose clock is 5 minutes ahead, then behind, the database's;
//! - a source lint: no process-clock stamping in the event, report-layer,
//!   inbox and link-safety modules (the process-clock pair, PDS send times and
//!   `pushed_confirmed_at`, live outside them; a metric gauge is allowed).

use std::path::Path;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::PgPool;

use crate::db::OrderedTx;
use crate::model::events::{Event, EventType, write_event};
use crate::model::inbox::appeal::{self, INBOX_APPEAL_REASON};
use crate::model::reports::ActivityType;
use crate::model::reports::action::ReportActionSpec;
use crate::model::reports::store::ReportRef;
use crate::model::subject::Subject;
use crate::testing::fixtures::ReportFixture;
use crate::testing::{TestSubject, skew};
use crate::xrpc::report::activities::{ActivityRequest, create_activity_as};

const AUTHOR: &str = "did:plc:clockauthorzaaaaaaaaaaaa";
const MOD: &str = "did:plc:clockmodzaaaaaaaaaaaaaaa";
const PATH: &str = "app.bsky.feed.post/1";

fn post() -> Subject {
    Subject::record(&format!("at://{AUTHOR}/{PATH}")).unwrap()
}

/// Write `ev` (with its `reportAction`) in one event transaction.
async fn emit(pool: &PgPool, ev: &Event) -> (i64, DateTime<Utc>) {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    tx.lock_uri(&ev.subject.uri().unwrap()).await.unwrap();
    let w = write_event(&mut tx, ev).await.unwrap();
    crate::model::reports::action::apply(&mut tx, ev, w.event_id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    (w.event_id, w.created_at)
}

/// A label on the post, then the author's label appeal: its event (which
/// sets the flag) and its open ticket.
async fn labelled_and_appealed(pool: &PgPool) -> i64 {
    let mut label = Event::new(EventType::Label, post(), MOD);
    label.create_label_vals = vec!["spam".into()];
    emit(pool, &label).await;
    let mut ap = Event::new(EventType::Report, post(), AUTHOR);
    ap.report_type = Some(INBOX_APPEAL_REASON.into());
    emit(pool, &ap).await;
    let mut f = ReportFixture::new(&TestSubject::public_post(AUTHOR, "1"));
    f.reporter = AUTHOR.into();
    f.reason(INBOX_APPEAL_REASON).insert(pool).await.0
}

async fn closed_at(pool: &PgPool, id: i64) -> DateTime<Utc> {
    sqlx::query_scalar("SELECT closed_at FROM report WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn state(pool: &PgPool) -> appeal::AppealState {
    let now = crate::xrpc::compat::db_now(pool).await.unwrap();
    let mut c = pool.acquire().await.unwrap();
    appeal::derive(
        &mut c,
        1,
        &crate::model::subject::StatusKey::new(AUTHOR, PATH, ""),
        6,
        true,
        now,
    )
    .await
    .unwrap()
}

/// A transaction holding the chain-tip lock until the returned sender fires.
async fn hold_chain_tip(pool: &PgPool) -> tokio::sync::oneshot::Sender<()> {
    let (held_tx, held_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let pool = pool.clone();
    tokio::spawn(async move {
        let mut tx = OrderedTx::begin(&pool).await.unwrap();
        tx.lock_chain_tip().await.unwrap();
        held_tx.send(()).unwrap();
        let _ = release_rx.await;
        tx.commit().await.unwrap();
    });
    held_rx.await.unwrap();
    release_tx
}

/// Case (a): a takedown that denies ticket A through `reportAction`,
/// held behind the chain-tip lock, is stamped no later than A's close, so
/// it does not re-open the appeal it answered.
#[crate::testing::cairn_test]
async fn a_denying_takedown_held_behind_the_chain_tip(pool: PgPool) {
    let a = labelled_and_appealed(&pool).await;
    let release = hold_chain_tip(&pool).await;
    let p = pool.clone();
    let td = tokio::spawn(async move {
        let mut ev = Event::new(EventType::Takedown, post(), MOD);
        ev.report_action = Some(ReportActionSpec {
            ids: vec![a],
            ..ReportActionSpec::default()
        });
        emit(&p, &ev).await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    release.send(()).unwrap();
    let (_, td_at) = td.await.unwrap();
    assert!(td_at <= closed_at(&pool, a).await);
    let s = state(&pool).await;
    assert_eq!(s.state(), "resolved");
    assert!(!s.flag_pending, "the takedown answered the appeal");
    assert_eq!(s.available_actions(), Vec::<&str>::new());
    assert!(
        s.eligibility.exhausted(Some(td_at)),
        "an appeal of it is refused"
    );
}

/// Case (b): with the ticket open, a takedown (answering the appeal) is
/// held behind the chain-tip lock while a member closes the ticket through
/// `createActivity`; the takedown is stamped after that close, so it stays
/// appealable.
#[crate::testing::cairn_test]
async fn a_takedown_held_while_the_ticket_closes(pool: PgPool) {
    let a = labelled_and_appealed(&pool).await;
    let release = hold_chain_tip(&pool).await;
    let p = pool.clone();
    let td =
        tokio::spawn(async move { emit(&p, &Event::new(EventType::Takedown, post(), MOD)).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let req = ActivityRequest {
        report: ReportRef::Id(a),
        activity: ActivityType::Close,
        internal_note: None,
        public_note: None,
        is_automated: false,
        meta: None,
    };
    create_activity_as(&pool, 1, &req, MOD).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    release.send(()).unwrap();
    let (_, td_at) = td.await.unwrap();
    assert!(td_at > closed_at(&pool, a).await);
    let s = state(&pool).await;
    assert_eq!(s.state(), "resolved");
    assert_eq!(s.available_actions(), vec!["appeal"]);
}

/// The ordering and the duration ends, checked on a skewed host.
async fn check_ordering(pool: &PgPool) {
    let before = skew::db_clock(pool).await;
    let ticket = labelled_and_appealed(pool).await;
    let mut ev = Event::new(EventType::Takedown, post(), MOD);
    ev.duration_in_hours = Some(24);
    ev.report_action = Some(ReportActionSpec {
        ids: vec![ticket],
        ..ReportActionSpec::default()
    });
    let (id, td_at) = emit(pool, &ev).await;
    let after = skew::db_clock(pool).await;
    let (closed, updated): (DateTime<Utc>, DateTime<Utc>) =
        sqlx::query_as("SELECT closed_at, updated_at FROM report WHERE id = $1")
            .bind(ticket)
            .fetch_one(pool)
            .await
            .unwrap();
    assert!(
        td_at <= closed,
        "the takedown is no later than the close it made"
    );
    assert_eq!(closed, updated);
    let activity: DateTime<Utc> = sqlx::query_scalar(
        "SELECT created_at FROM report_activity WHERE report_id = $1 AND activity_type = 'closeActivity'",
    )
    .bind(ticket)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        activity, closed,
        "one read serves the close and its activity"
    );
    let notified: DateTime<Utc> =
        sqlx::query_scalar("SELECT created_at FROM inbox_notification WHERE source_key = $1")
            .bind(format!("moderation-event:{id}:action"))
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(notified, td_at, "a notification's time is its event's");
    // actionView.expiresAt (created_at + duration) is the fold's
    // suspend_until, the enforcement's expiresAt.
    let (expires, until): (Option<DateTime<Utc>>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT e.expires_at, s.suspend_until FROM moderation_event e
         JOIN moderation_subject_status s
           ON s.did = e.subject_did AND s.record_path = e.subject_record_path
         WHERE e.id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(expires, Some(td_at + TimeDelta::hours(24)));
    assert_eq!(until, expires);
    for t in [td_at, closed] {
        assert!(before <= t && t <= after, "{t} on the database clock");
    }
    if skew::child_env().is_some() {
        skew::assert_db_time(td_at, before, after);
        skew::assert_db_time(closed, before, after);
    }
}

#[crate::testing::cairn_test]
async fn ordering_and_duration_ends(pool: PgPool) {
    check_ordering(&pool).await;
}

/// The same with the host clock 5 minutes ahead, then behind.
#[crate::testing::cairn_test]
async fn ordering_on_a_skewed_host(pool: PgPool) {
    let url = crate::testing::db_url(&pool).await;
    for offset in skew::SKEWS {
        sqlx::query(
            "TRUNCATE moderation_event, moderation_subject_status, inbox_notification,
                      tracked_account, report, report_activity, label CASCADE",
        )
        .execute(&pool)
        .await
        .unwrap();
        skew::run_skewed("model::inbox::one_clock_tests::skewed_child", offset, &url);
    }
}

#[tokio::test]
#[ignore = "run by ordering_on_a_skewed_host in a child process"]
async fn skewed_child() {
    let Some((url, offset)) = skew::child_env() else {
        return;
    };
    let pool = crate::db::connect(&url).await.unwrap();
    skew::assert_skewed(&pool, offset).await;
    check_ordering(&pool).await;
    skew::ok();
}

/// The modules whose stored and compared times must come from the database
/// clock, relative to `src/`.
const CLOCKED: [&str; 21] = [
    // The scheduled actions and scheduler, on the same clock.
    "model/scheduled.rs",
    "model/scheduled",
    "workers/scheduler.rs",
    "xrpc/scheduled.rs",
    "model/events.rs",
    "model/events",
    "model/reports.rs",
    "model/reports",
    "model/inbox",
    "xrpc/report.rs",
    "xrpc/report",
    "xrpc/inbox",
    "workers/report_router.rs",
    "workers/reverser.rs",
    "db/txn.rs",
    "db/audit.rs",
    // The link-safety writers, on the same clock.
    "model/safelink.rs",
    "model/safelink",
    "db/safelink.rs",
    "xrpc/safelink.rs",
    "xrpc/safelink",
];

/// Process-clock reads allowed in them, by file and line text: none stamps
/// or compares a stored time.
const ALLOWED: [(&str, &str); 1] = [(
    "workers/report_router.rs",
    "let secs = std::time::SystemTime::now()",
)];

fn sources(path: &Path, out: &mut Vec<std::path::PathBuf>) {
    if path.is_dir() {
        for e in std::fs::read_dir(path).unwrap() {
            sources(&e.unwrap().path(), out);
        }
    } else if path.extension().is_some_and(|e| e == "rs") {
        out.push(path.to_owned());
    }
}

/// One-clock lint: no `Utc::now()`, `SystemTime::now()` or `Local::now()` in the
/// clocked modules' non-test code (the SQL `now()` lint is
/// `db::pipeline_tests::no_query_or_migration_uses_now`, over every file).
#[test]
fn no_process_clock_in_the_clocked_modules() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    for m in CLOCKED {
        let p = src.join(m);
        assert!(p.exists(), "{m}");
        sources(&p, &mut files);
    }
    assert!(files.len() > 20, "{}", files.len());
    let mut found = Vec::new();
    for f in &files {
        let rel = f
            .strip_prefix(&src)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let name = f.file_name().unwrap().to_string_lossy();
        if name.contains("tests") || rel.split('/').any(|c| c == "tests") {
            continue;
        }
        let text = std::fs::read_to_string(f).unwrap();
        for (n, line) in text.lines().enumerate() {
            let t = line.trim();
            if t == "#[cfg(test)]"
                && text
                    .lines()
                    .nth(n + 1)
                    .is_some_and(|l| l.trim() == "mod tests {")
            {
                break;
            }
            if t.starts_with("//") {
                continue;
            }
            let hit = ["Utc::now()", "SystemTime::now()", "Local::now()"]
                .iter()
                .any(|p| t.contains(p));
            if hit
                && !ALLOWED
                    .iter()
                    .any(|(file, l)| rel == *file && t.contains(l))
            {
                found.push(format!("{rel}:{}: {t}", n + 1));
            }
        }
    }
    assert!(found.is_empty(), "process-clock reads: {found:#?}");
}
