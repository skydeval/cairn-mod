use axum::response::IntoResponse;
use chrono::{DateTime, TimeDelta, Utc};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::{Grants, Role};
use crate::model::safelink::primary::{add_rule, remove_rule, replace_rule, update_rule};
use crate::testing::log_capture::Capture;
use crate::testing::skew;

const MOD: &str = "did:plc:modzaaaaaaaaaaaaaaaaaaaa";
const MOD2: &str = "did:plc:mod2zaaaaaaaaaaaaaaaaaaa";
const M: Option<Grants> = Some(Grants::built_in(Role::Moderator));
const MARKER: &str = "MARKERx9q";

fn rule(url: &str, pattern: &str, action: &str, reason: &str) -> RuleInput {
    RuleInput {
        url: url.to_owned(),
        pattern: pattern.to_owned(),
        action: action.to_owned(),
        reason: reason.to_owned(),
        ..RuleInput::default()
    }
}

fn from(mut r: RuleInput, source: &str) -> RuleInput {
    r.source = Some(source.to_owned());
    r
}

fn removal(url: &str, pattern: &str, source: Option<&str>) -> RemoveInput {
    RemoveInput {
        url: url.to_owned(),
        pattern: pattern.to_owned(),
        source: source.map(str::to_owned),
        ..RemoveInput::default()
    }
}

/// `(rules, events)`.
async fn counts(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM safelink_rule), (SELECT count(*) FROM safelink_event)",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn rules(pool: &PgPool) -> Vec<RuleRow> {
    sqlx::query_as(&format!(
        "SELECT {RULE_COLUMNS} FROM safelink_rule ORDER BY id"
    ))
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Row counts of every table but the two safelink ones.
async fn other_tables(pool: &PgPool) -> Vec<(String, i64)> {
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT tablename::text FROM pg_tables
         WHERE schemaname = 'public' AND tablename NOT IN ('safelink_rule', 'safelink_event')
         ORDER BY tablename",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut out = Vec::new();
    for n in names {
        let c: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM \"{n}\""))
            .fetch_one(pool)
            .await
            .unwrap();
        out.push((n, c));
    }
    out
}

fn xrpc(e: Error) -> XrpcError {
    match e {
        Error::Xrpc(x) => x,
        other => panic!("not an XRPC refusal: {other}"),
    }
}

fn named(e: Error) -> (u16, String, String) {
    let x = xrpc(e);
    (
        x.status().as_u16(),
        x.body().error.to_string(),
        x.body().message.as_deref().unwrap_or("").to_owned(),
    )
}

#[crate::testing::cairn_test]
async fn add_inserts_then_upserts_as_update_rule(pool: PgPool) {
    let first = add_rule(
        &pool,
        MOD,
        M,
        &RuleInput {
            comment: Some("first".into()),
            ..rule("https://a.example/x", "url", "block", "spam")
        },
    )
    .await
    .unwrap();
    assert_eq!(first.event_type, "addRule");
    assert_eq!(first.source, DEFAULT_SOURCE);
    assert_eq!(first.created_by, MOD);
    assert_eq!(first.comment.as_deref(), Some("first"));
    let r0 = rules(&pool).await.remove(0);
    assert_eq!(r0.created_at, first.created_at);
    assert_eq!(r0.updated_at, first.created_at);

    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    // A second add on the same key and source updates it, logged as
    // updateRule; createdBy becomes the updater.
    let second = add_rule(
        &pool,
        MOD2,
        M,
        &rule("https://a.example/x", "url", "warn", "phishing"),
    )
    .await
    .unwrap();
    assert_eq!(second.event_type, "updateRule");
    assert!(second.id > first.id);
    assert_eq!(counts(&pool).await, (1, 2));
    let r = rules(&pool).await.remove(0);
    assert_eq!((r.action.as_str(), r.reason.as_str()), ("warn", "phishing"));
    assert_eq!(r.created_by, MOD2);
    assert_eq!(r.comment, None, "no comment clears it");
    assert_eq!(r.created_at, r0.created_at);
    assert_eq!(r.updated_at, second.created_at, "the upsert sets updatedAt");
    assert!(r.updated_at > r0.updated_at);
}

#[crate::testing::cairn_test]
async fn an_empty_comment_is_stored_as_null(pool: PgPool) {
    let e = add_rule(
        &pool,
        MOD,
        M,
        &RuleInput {
            comment: Some(String::new()),
            ..rule("a.example", "domain", "block", "none")
        },
    )
    .await
    .unwrap();
    assert_eq!(e.comment, None);
    assert_eq!(rules(&pool).await[0].comment, None);
}

#[crate::testing::cairn_test]
async fn source_conflicts_write_nothing(pool: PgPool) {
    add_rule(&pool, MOD, M, &rule("a.example", "domain", "block", "spam"))
        .await
        .unwrap();
    let before = counts(&pool).await;
    let e = add_rule(
        &pool,
        MOD,
        M,
        &from(rule("a.example", "domain", "warn", "spam"), "feed\"A"),
    )
    .await
    .unwrap_err();
    assert_eq!(
        named(e),
        (
            400,
            "RuleSourceConflict".into(),
            "A rule for this URL/domain is owned by source \"ozone/default\". Remove it before \
             adding a rule from \"feed\\\"A\"."
                .into()
        )
    );
    let e = update_rule(
        &pool,
        MOD,
        M,
        &from(rule("a.example", "domain", "warn", "spam"), "feedA"),
    )
    .await
    .unwrap_err();
    assert_eq!(
        named(e),
        (
            400,
            "RuleSourceConflict".into(),
            "A rule for this URL/domain is owned by source \"ozone/default\". Use that source to \
             update it, or remove it before adding a rule from \"feedA\"."
                .into()
        )
    );
    assert_eq!(counts(&pool).await, before);
    assert_eq!(rules(&pool).await[0].action, "block");
}

#[crate::testing::cairn_test]
async fn update_keeps_updated_at_and_clears_a_missing_comment(pool: PgPool) {
    let missing = update_rule(&pool, MOD, M, &rule("a.example", "domain", "warn", "spam"))
        .await
        .unwrap_err();
    assert_eq!(
        named(missing),
        (
            400,
            "RuleNotFound".into(),
            "No active rule found for this URL/domain".into()
        )
    );
    assert_eq!(counts(&pool).await, (0, 0));

    add_rule(
        &pool,
        MOD,
        M,
        &RuleInput {
            comment: Some("keep?".into()),
            ..rule("a.example", "domain", "block", "spam")
        },
    )
    .await
    .unwrap();
    let before = rules(&pool).await.remove(0);
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let e = update_rule(&pool, MOD2, M, &rule("a.example", "domain", "warn", "csam"))
        .await
        .unwrap();
    assert_eq!(e.event_type, "updateRule");
    assert_eq!((e.action.as_str(), e.reason.as_str()), ("warn", "csam"));
    assert_eq!(e.source, DEFAULT_SOURCE);
    let after = rules(&pool).await.remove(0);
    assert_eq!(after.updated_at, before.updated_at, "updated_at unchanged");
    assert_eq!(after.comment, None, "an update without a comment clears it");
    assert_eq!(after.created_by, MOD2);
    assert_eq!(after.action, "warn");
    assert_eq!(counts(&pool).await, (1, 2));
}

#[crate::testing::cairn_test]
async fn remove_needs_the_rules_own_source(pool: PgPool) {
    add_rule(
        &pool,
        MOD,
        M,
        &RuleInput {
            comment: Some("feed comment".into()),
            ..from(rule("a.example", "domain", "warn", "phishing"), "feedA")
        },
    )
    .await
    .unwrap();
    let before = counts(&pool).await;
    // No source means ozone/default: RuleNotFound, not RuleSourceConflict.
    for input in [
        removal("a.example", "domain", None),
        removal("a.example", "domain", Some("feedB")),
        removal("a.example", "url", Some("feedA")),
        removal("b.example", "domain", Some("feedA")),
    ] {
        let e = remove_rule(&pool, MOD, M, &input).await.unwrap_err();
        assert_eq!(named(e).1, "RuleNotFound");
    }
    assert_eq!(counts(&pool).await, before, "the rule is kept");

    let e = remove_rule(
        &pool,
        MOD2,
        M,
        &RemoveInput {
            comment: Some("gone".into()),
            ..removal("a.example", "domain", Some("feedA"))
        },
    )
    .await
    .unwrap();
    assert_eq!(e.event_type, "removeRule");
    assert_eq!(
        (
            e.action.as_str(),
            e.reason.as_str(),
            e.source.as_str(),
            e.created_by.as_str()
        ),
        ("warn", "phishing", "feedA", MOD2)
    );
    assert_eq!(e.comment.as_deref(), Some("gone"), "the input's comment");
    assert_eq!(counts(&pool).await, (0, 2));
}

#[crate::testing::cairn_test]
async fn replace_writes_two_events_in_one_commit(pool: PgPool) {
    add_rule(
        &pool,
        MOD,
        M,
        &from(rule("https://a.example/", "url", "block", "spam"), "feedA"),
    )
    .await
    .unwrap();
    let id = rules(&pool).await[0].id;
    let [removed, added] = replace_rule(
        &pool,
        MOD2,
        M,
        id,
        &ReplaceInput {
            action: "whitelist".into(),
            reason: "none".into(),
            comment: Some("ours now".into()),
        },
    )
    .await
    .unwrap();
    assert_eq!(removed.event_type, "removeRule");
    assert_eq!(removed.source, "feedA");
    assert_eq!(removed.action, "block");
    assert_eq!(removed.comment.as_deref(), Some(REPLACE_COMMENT));
    assert_eq!(added.event_type, "addRule");
    assert_eq!(added.source, DEFAULT_SOURCE);
    assert_eq!(
        (added.action.as_str(), added.reason.as_str()),
        ("whitelist", "none")
    );
    assert_eq!(added.comment.as_deref(), Some("ours now"));
    assert_eq!(added.id, removed.id + 1);
    assert_eq!(added.created_at, removed.created_at, "one clock read");
    let r = rules(&pool).await;
    assert_eq!(r.len(), 1);
    assert_eq!(
        (
            r[0].url.as_str(),
            r[0].source.as_str(),
            r[0].created_by.as_str()
        ),
        ("https://a.example/", DEFAULT_SOURCE, MOD2)
    );
    assert_eq!(r[0].created_at, added.created_at);
    assert_eq!(counts(&pool).await, (1, 3));

    // The old id names no rule now.
    let e = replace_rule(
        &pool,
        MOD,
        M,
        id,
        &ReplaceInput {
            action: "block".into(),
            reason: "spam".into(),
            comment: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(named(e).1, "RuleNotFound");
    assert_eq!(counts(&pool).await, (1, 3));
}

#[crate::testing::cairn_test]
async fn role_before_values_and_nothing_written(pool: PgPool) {
    let long = format!("https://a.example/{}", "x".repeat(2000));
    let bad = rule("a.example", "glob", "block", "spam");
    for role in [None, Some(Grants::built_in(Role::Triage))] {
        for input in [&bad, &rule(&long, "url", "block", "spam")] {
            let e = add_rule(&pool, MOD, role, input).await.unwrap_err();
            assert_eq!(
                named(e),
                (
                    401,
                    "AuthenticationRequired".into(),
                    "Must be a moderator to add URL rules".into()
                )
            );
            let e = update_rule(&pool, MOD, role, input).await.unwrap_err();
            assert_eq!(named(e).2, "Must be a moderator to update URL rules");
        }
        let e = remove_rule(&pool, MOD, role, &removal("a", "glob", None))
            .await
            .unwrap_err();
        assert_eq!(named(e).2, "Must be a moderator to remove URL rules");
        let e = replace_rule(
            &pool,
            MOD,
            role,
            1,
            &ReplaceInput {
                action: "block".into(),
                reason: "spam".into(),
                comment: None,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(named(e).0, 401);
    }
    assert_eq!(counts(&pool).await, (0, 0));
    // An admin may write.
    add_rule(
        &pool,
        MOD,
        Some(Role::Admin.into()),
        &rule("a.example", "domain", "block", "spam"),
    )
    .await
    .unwrap();
}

#[crate::testing::cairn_test]
async fn value_checks_refuse_before_any_write(pool: PgPool) {
    add_rule(
        &pool,
        MOD,
        M,
        &rule("held.example", "domain", "block", "spam"),
    )
    .await
    .unwrap();
    let before = counts(&pool).await;
    let at_bound = format!("https://a.example/{}", "x".repeat(2000 - 18));
    assert_eq!(at_bound.len(), 2000);
    let over = format!("{at_bound}y");
    let cases: Vec<(RuleInput, &str)> = vec![
        (
            rule("a.example", "glob", "block", "spam"),
            "Invalid safelink pattern type",
        ),
        (
            rule("a.example", "domain", "nuke", "spam"),
            "Invalid safelink action type",
        ),
        (
            rule("a.example", "domain", "block", "rude"),
            "Invalid safelink reason type",
        ),
        (
            rule(&over, "url", "block", "spam"),
            "url must be at most 2000 bytes",
        ),
        (
            rule("a\0.example", "domain", "block", "spam"),
            "url must not contain U+0000",
        ),
        (
            RuleInput {
                comment: Some("c\0".into()),
                ..rule("a.example", "domain", "block", "spam")
            },
            "comment must not contain U+0000",
        ),
        (
            from(rule("a.example", "domain", "block", "spam"), "s\0"),
            "source must not contain U+0000",
        ),
        (
            from(
                rule("a.example", "domain", "block", "spam"),
                &"s".repeat(129),
            ),
            "source must be at most 128 bytes",
        ),
    ];
    for (input, msg) in &cases {
        for result in [
            add_rule(&pool, MOD, M, input).await,
            update_rule(&pool, MOD, M, input).await,
        ] {
            let (status, name, m) = named(result.unwrap_err());
            assert_eq!(
                (status, name.as_str(), m.as_str()),
                (400, "InvalidRequest", *msg)
            );
        }
    }
    // On updateRule and removeRule, a long URL is InvalidRequest, not
    // RuleNotFound.
    let e = remove_rule(&pool, MOD, M, &removal(&over, "url", None))
        .await
        .unwrap_err();
    assert_eq!(named(e).1, "InvalidRequest");
    let e = remove_rule(&pool, MOD, M, &removal("held.example", "nope", None))
        .await
        .unwrap_err();
    assert_eq!(named(e).2, "Invalid safelink pattern type");
    assert_eq!(counts(&pool).await, before);
    // The bound itself is accepted.
    add_rule(&pool, MOD, M, &rule(&at_bound, "url", "block", "spam"))
        .await
        .unwrap();
}

#[test]
fn lexicon_bounds_name_the_field_only() {
    assert!(
        lexicon_bounds(
            Some(&"s".repeat(128)),
            Some("did:plc:abczaaaaaaaaaaaaaaaaaaaa")
        )
        .is_ok()
    );
    assert!(lexicon_bounds(None, None).is_ok());
    let e = lexicon_bounds(Some(&format!("{MARKER}{}", "s".repeat(128))), None).unwrap_err();
    assert_eq!(e.status().as_u16(), 400);
    assert!(!e.body().message.as_deref().unwrap().contains(MARKER));
    let e = lexicon_bounds(None, Some(MARKER)).unwrap_err();
    assert_eq!(
        e.body().message.as_deref(),
        Some("Input/createdBy must be a valid did")
    );
}

#[crate::testing::cairn_test]
async fn the_caller_is_the_author_whatever_created_by_says(pool: PgPool) {
    let e = add_rule(
        &pool,
        MOD,
        M,
        &RuleInput {
            created_by: Some("did:plc:someoneelsezaaaaaaaaaaaa".into()),
            ..rule("a.example", "domain", "block", "spam")
        },
    )
    .await
    .unwrap();
    assert_eq!(e.created_by, MOD);
    assert_eq!(rules(&pool).await[0].created_by, MOD);
}

#[crate::testing::cairn_test]
async fn one_line_per_event_with_no_url_comment_or_source(pool: PgPool) {
    let cap = Capture::default();
    let _g = cap.install();
    let url = format!("https://{MARKER}.example/");
    let a = add_rule(
        &pool,
        MOD,
        M,
        &RuleInput {
            comment: Some(format!("c {MARKER}")),
            ..from(
                rule(&url, "url", "block", "csam"),
                &format!("feed-{MARKER}"),
            )
        },
    )
    .await
    .unwrap();
    let id = rules(&pool).await[0].id;
    let [r, n] = replace_rule(
        &pool,
        MOD2,
        M,
        id,
        &ReplaceInput {
            action: "warn".into(),
            reason: "spam".into(),
            comment: Some(MARKER.into()),
        },
    )
    .await
    .unwrap();
    // A refusal logs no line.
    let _ = add_rule(
        &pool,
        MOD,
        M,
        &from(rule(&url, "url", "warn", "spam"), MARKER),
    )
    .await;
    let text = cap.text();
    assert!(!text.contains(MARKER), "{text}");
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("safelink_rule_changed"))
        .collect();
    assert_eq!(lines.len(), 3, "{text}");
    for (line, e, did) in [
        (lines[0], &a, MOD),
        (lines[1], &r, MOD2),
        (lines[2], &n, MOD2),
    ] {
        for want in [
            format!("safelink_event_id={}", e.id),
            format!("event_type={}", e.event_type),
            format!("pattern={}", e.pattern),
            format!("action={}", e.action),
            format!("reason={}", e.reason),
            format!("created_at={}", super::super::time(e.created_at)),
            format!("did={did}"),
        ] {
            assert!(line.contains(&want), "{want} in {line}");
        }
        // Exactly those fields.
        assert_eq!(line.matches('=').count(), 8, "{line}");
    }
}

#[crate::testing::cairn_test]
async fn a_database_error_is_500_logged_by_sqlstate(pool: PgPool) {
    let cap = Capture::default();
    let _g = cap.install();
    pool.close().await;
    let e = add_rule(
        &pool,
        MOD,
        M,
        &rule(
            &format!("https://{MARKER}.example/"),
            "url",
            "block",
            "spam",
        ),
    )
    .await
    .unwrap_err();
    assert!(matches!(e, Error::Database(_)), "{e}");
    let resp = e.into_response();
    assert_eq!(resp.status().as_u16(), 500);
    let text = cap.text();
    assert!(text.contains("internal_error"), "{text}");
    assert!(text.contains("sqlstate"), "{text}");
    assert!(!text.contains(MARKER), "{text}");
}

#[crate::testing::cairn_test]
async fn writes_touch_no_other_table(pool: PgPool) {
    let before = other_tables(&pool).await;
    add_rule(
        &pool,
        MOD,
        M,
        &from(rule("a.example", "domain", "block", "spam"), "f"),
    )
    .await
    .unwrap();
    update_rule(
        &pool,
        MOD,
        M,
        &from(rule("a.example", "domain", "warn", "spam"), "f"),
    )
    .await
    .unwrap();
    let id = rules(&pool).await[0].id;
    replace_rule(
        &pool,
        MOD,
        M,
        id,
        &ReplaceInput {
            action: "block".into(),
            reason: "none".into(),
            comment: None,
        },
    )
    .await
    .unwrap();
    remove_rule(&pool, MOD, M, &removal("a.example", "domain", None))
        .await
        .unwrap();
    assert_eq!(other_tables(&pool).await, before);
    assert_eq!(counts(&pool).await, (0, 5));
}

/// Every stamp is the write's one database clock read, after the lock, on a
/// host whose clock is 5 minutes ahead and then behind.
#[crate::testing::cairn_test]
async fn stamps_on_a_skewed_host(pool: PgPool) {
    let url = crate::testing::db_url(&pool).await;
    for offset in skew::SKEWS {
        skew::run_skewed("model::safelink::write::tests::skewed_child", offset, &url);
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
    let ms = TimeDelta::milliseconds(1);
    let before = skew::db_clock(&pool).await;
    let a = add_rule(
        &pool,
        MOD,
        M,
        &from(rule("a.example", "domain", "block", "spam"), "f"),
    )
    .await
    .unwrap();
    let after = skew::db_clock(&pool).await;
    skew::assert_db_time(a.created_at, before - ms, after);
    let r: (DateTime<Utc>, DateTime<Utc>) =
        sqlx::query_as("SELECT created_at, updated_at FROM safelink_rule")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(r, (a.created_at, a.created_at));

    let before = skew::db_clock(&pool).await;
    let u = update_rule(
        &pool,
        MOD,
        M,
        &from(rule("a.example", "domain", "warn", "spam"), "f"),
    )
    .await
    .unwrap();
    skew::assert_db_time(u.created_at, before - ms, skew::db_clock(&pool).await);

    let id: i64 = sqlx::query_scalar("SELECT id FROM safelink_rule")
        .fetch_one(&pool)
        .await
        .unwrap();
    let before = skew::db_clock(&pool).await;
    let [x, y] = replace_rule(
        &pool,
        MOD,
        M,
        id,
        &ReplaceInput {
            action: "block".into(),
            reason: "spam".into(),
            comment: None,
        },
    )
    .await
    .unwrap();
    skew::assert_db_time(x.created_at, before - ms, skew::db_clock(&pool).await);
    assert_eq!(x.created_at, y.created_at);

    let before = skew::db_clock(&pool).await;
    let d = remove_rule(&pool, MOD, M, &removal("a.example", "domain", None))
        .await
        .unwrap();
    skew::assert_db_time(d.created_at, before - ms, skew::db_clock(&pool).await);
    skew::ok();
}
