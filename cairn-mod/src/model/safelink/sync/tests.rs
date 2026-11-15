use chrono::TimeDelta;
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::model::safelink::RuleRow;
use crate::model::safelink::primary::{add_rule, sync_source};
use crate::model::safelink::write::{RULE_COLUMNS, RuleInput};
use crate::testing::log_capture::Capture;
use crate::testing::skew;

const MOD: &str = "did:plc:modzaaaaaaaaaaaaaaaaaaaa";
const FEED: &str = "did:plc:feedzaaaaaaaaaaaaaaaaaaa";
const M: Option<Grants> = Some(Grants::built_in(Role::Moderator));

fn sr(url: &str, pattern: &str, action: &str, reason: &str) -> SourceRule {
    SourceRule {
        url: url.to_owned(),
        pattern: pattern.to_owned(),
        action: action.to_owned(),
        reason: reason.to_owned(),
    }
}

fn snapshot(source: &str, rules: Vec<SourceRule>) -> SyncInput {
    SyncInput {
        source: source.to_owned(),
        rules,
    }
}

async fn hand(
    pool: &PgPool,
    url: &str,
    pattern: &str,
    source: Option<&str>,
    comment: Option<&str>,
) {
    add_rule(
        pool,
        MOD,
        M,
        &RuleInput {
            url: url.into(),
            pattern: pattern.into(),
            action: "block".into(),
            reason: "spam".into(),
            source: source.map(Into::into),
            comment: comment.map(Into::into),
            created_by: None,
        },
    )
    .await
    .unwrap();
}

async fn counts(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM safelink_rule), (SELECT count(*) FROM safelink_event)",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn rule(pool: &PgPool, url: &str) -> Option<RuleRow> {
    sqlx::query_as(&format!(
        "SELECT {RULE_COLUMNS} FROM safelink_rule WHERE url = $1"
    ))
    .bind(url)
    .fetch_optional(pool)
    .await
    .unwrap()
}

async fn events_after(pool: &PgPool, id: i64) -> Vec<EventRow> {
    sqlx::query_as(&format!(
        "SELECT {EVENT_COLUMNS} FROM safelink_event WHERE id > $1 ORDER BY id"
    ))
    .bind(id)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn last_event(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT coalesce(max(id), 0) FROM safelink_event")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[crate::testing::cairn_test]
async fn update_add_remove_in_step_order(pool: PgPool) {
    hand(
        &pool,
        "changed.example",
        "domain",
        Some("feedA"),
        Some("kept"),
    )
    .await;
    hand(&pool, "same.example", "domain", Some("feedA"), None).await;
    hand(
        &pool,
        "dropped.example",
        "domain",
        Some("feedA"),
        Some("old"),
    )
    .await;
    hand(&pool, "hand.example", "domain", None, None).await;
    let hand_before = rule(&pool, "hand.example").await.unwrap();
    let mark = last_event(&pool).await;

    let cap = Capture::default();
    let _g = cap.install();
    let r = sync_source(
        &pool,
        FEED,
        M,
        &snapshot(
            "feedA",
            vec![
                sr("new.example", "domain", "block", "csam"),
                sr("changed.example", "domain", "warn", "spam"),
                sr("same.example", "domain", "block", "spam"),
                sr("hand.example", "domain", "warn", "phishing"),
            ],
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        r,
        SyncResult {
            added: 1,
            updated: 1,
            removed: 1,
            events: 3
        }
    );
    let ev = events_after(&pool, mark).await;
    let kinds: Vec<(&str, &str)> = ev
        .iter()
        .map(|e| (e.event_type.as_str(), e.url.as_str()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("updateRule", "changed.example"),
            ("addRule", "new.example"),
            ("removeRule", "dropped.example"),
        ],
        "ids run updates, adds, removes; the unchanged rule wrote nothing"
    );
    // One clock read across the sync.
    assert!(ev.iter().all(|e| e.created_at == ev[0].created_at));
    assert!(
        ev.iter()
            .all(|e| e.created_by == FEED && e.source == "feedA")
    );
    // The update keeps the comment; the removal carries the old values.
    assert_eq!(ev[0].comment.as_deref(), Some("kept"));
    assert_eq!(ev[2].comment.as_deref(), Some("old"));
    assert_eq!(
        (ev[2].action.as_str(), ev[2].reason.as_str()),
        ("block", "spam")
    );
    let changed = rule(&pool, "changed.example").await.unwrap();
    assert_eq!(changed.action, "warn");
    assert_eq!(changed.comment.as_deref(), Some("kept"));
    assert_eq!(changed.created_by, FEED);
    assert_eq!(changed.updated_at, ev[0].created_at);
    let new = rule(&pool, "new.example").await.unwrap();
    assert_eq!(
        (
            new.source.as_str(),
            new.reason.as_str(),
            new.comment.as_deref()
        ),
        ("feedA", "csam", None)
    );
    assert_eq!(
        (new.created_at, new.updated_at),
        (ev[1].created_at, ev[1].created_at)
    );
    assert!(rule(&pool, "dropped.example").await.is_none());
    let same = rule(&pool, "same.example").await.unwrap();
    assert_eq!(same.created_by, MOD, "unchanged");
    // The ozone/default key is untouched and counted nowhere.
    let hand_after = rule(&pool, "hand.example").await.unwrap();
    assert_eq!(
        (
            hand_after.source.as_str(),
            hand_after.action.as_str(),
            hand_after.updated_at
        ),
        ("ozone/default", "block", hand_before.updated_at)
    );

    let text = cap.text();
    let changed_lines = text.matches("safelink_rule_changed").count();
    let summary: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("safelink_source_synced"))
        .collect();
    assert_eq!(changed_lines, 3, "{text}");
    assert_eq!(summary.len(), 1, "line count = events + 1");
    for want in [
        "added=1",
        "updated=1",
        "removed=1",
        "did=did:plc:feedzaaaaaaaaaaaaaaaaaaa",
    ] {
        assert!(summary[0].contains(want), "{want}: {}", summary[0]);
    }
    assert!(!text.contains(".example"), "no URL in a line: {text}");
    assert!(!text.contains("feedA"), "no source in a line: {text}");

    // A repeat of the same snapshot writes nothing.
    let again = sync_source(
        &pool,
        FEED,
        M,
        &snapshot(
            "feedA",
            vec![
                sr("new.example", "domain", "block", "csam"),
                sr("changed.example", "domain", "warn", "spam"),
                sr("same.example", "domain", "block", "spam"),
                sr("hand.example", "domain", "warn", "phishing"),
            ],
        ),
    )
    .await
    .unwrap();
    assert_eq!(again, SyncResult::default());
}

#[crate::testing::cairn_test]
async fn refusals_write_nothing(pool: PgPool) {
    hand(&pool, "a.example", "domain", Some("feedA"), None).await;
    let before = counts(&pool).await;
    let long = format!("https://a.example/{}", "x".repeat(2000));
    let cases = [
        (
            vec![
                sr("x.example", "domain", "block", "spam"),
                sr("x.example", "domain", "warn", "none"),
            ],
            "Duplicate URL rule in source snapshot",
        ),
        // Both faults: the enum error wins.
        (
            vec![
                sr("x.example", "domain", "block", "spam"),
                sr("x.example", "domain", "block", "spam"),
                sr("y.example", "domain", "explode", "spam"),
            ],
            "Invalid safelink action type",
        ),
        (
            vec![sr("x.example", "glob", "block", "spam")],
            "Invalid safelink pattern type",
        ),
        (
            vec![sr("x.example", "url", "block", "rude")],
            "Invalid safelink reason type",
        ),
        (
            vec![
                sr("ok.example", "domain", "block", "spam"),
                sr(&long, "url", "block", "spam"),
            ],
            "url must be at most 2000 bytes",
        ),
        (
            vec![sr("x\0.example", "domain", "block", "spam")],
            "url must not contain U+0000",
        ),
    ];
    for (rules, msg) in cases {
        let e = sync_source(&pool, FEED, M, &snapshot("feedA", rules))
            .await
            .unwrap_err();
        let Error::Xrpc(x) = e else { panic!("{e}") };
        assert_eq!(x.status().as_u16(), 400);
        assert_eq!(x.body().error, "InvalidRequest");
        assert_eq!(x.body().message.as_deref(), Some(msg));
    }
    // Same URL with two patterns is two keys.
    assert_eq!(counts(&pool).await, before);
    for role in [None, Some(Grants::built_in(Role::Triage))] {
        let e = sync_source(&pool, FEED, role, &snapshot("feedA", vec![]))
            .await
            .unwrap_err();
        let Error::Xrpc(x) = e else { panic!("{e}") };
        assert_eq!(x.status().as_u16(), 401);
        assert_eq!(
            x.body().message.as_deref(),
            Some("Must be a moderator to sync URL rules")
        );
    }
    assert_eq!(counts(&pool).await, before);
}

#[crate::testing::cairn_test]
async fn an_empty_snapshot_removes_every_rule_of_its_source(pool: PgPool) {
    hand(&pool, "a.example", "domain", Some("feedA"), None).await;
    hand(&pool, "b.example", "url", Some("feedA"), None).await;
    hand(&pool, "c.example", "domain", None, None).await;
    let r = sync_source(&pool, FEED, M, &snapshot("feedA", vec![]))
        .await
        .unwrap();
    assert_eq!((r.removed, r.events), (2, 2));
    assert!(rule(&pool, "c.example").await.is_some());
    // A sync named ozone/default can remove every hand rule.
    let r = sync_source(&pool, FEED, M, &snapshot("ozone/default", vec![]))
        .await
        .unwrap();
    assert_eq!(r.removed, 1);
    assert_eq!(counts(&pool).await.0, 0);
}

#[crate::testing::cairn_test]
async fn the_same_url_under_two_patterns_is_two_keys(pool: PgPool) {
    let r = sync_source(
        &pool,
        FEED,
        M,
        &snapshot(
            "feedA",
            vec![
                sr("a.example", "domain", "block", "spam"),
                sr("a.example", "url", "warn", "spam"),
            ],
        ),
    )
    .await
    .unwrap();
    assert_eq!(r.added, 2);
}

#[test]
fn the_lexicon_bounds_source() {
    assert!(snapshot(&"s".repeat(128), vec![]).lexicon().is_ok());
    assert_eq!(
        snapshot(&"s".repeat(129), vec![])
            .lexicon()
            .unwrap_err()
            .status()
            .as_u16(),
        400
    );
}

#[crate::testing::cairn_test]
async fn stamps_on_a_skewed_host(pool: PgPool) {
    let url = crate::testing::db_url(&pool).await;
    for offset in skew::SKEWS {
        skew::run_skewed("model::safelink::sync::tests::skewed_child", offset, &url);
        sqlx::query("TRUNCATE safelink_rule, safelink_event")
            .execute(&pool)
            .await
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "run by stamps_on_a_skewed_host in a child process"]
async fn skewed_child() {
    let Some((url, offset)) = skew::child_env() else {
        return;
    };
    let pool = crate::db::connect(&url).await.unwrap();
    skew::assert_skewed(&pool, offset).await;
    hand(&pool, "gone.example", "domain", Some("feedA"), None).await;
    hand(&pool, "kept.example", "domain", Some("feedA"), None).await;
    let mark = last_event(&pool).await;
    let before = skew::db_clock(&pool).await;
    sync_source(
        &pool,
        FEED,
        M,
        &snapshot(
            "feedA",
            vec![
                sr("kept.example", "domain", "warn", "spam"),
                sr("new.example", "domain", "block", "spam"),
            ],
        ),
    )
    .await
    .unwrap();
    let after = skew::db_clock(&pool).await;
    let ev = events_after(&pool, mark).await;
    assert_eq!(ev.len(), 3);
    for e in &ev {
        assert_eq!(e.created_at, ev[0].created_at);
    }
    skew::assert_db_time(ev[0].created_at, before - TimeDelta::milliseconds(1), after);
    skew::ok();
}
