use std::collections::HashSet;

use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::model::safelink::primary::{
    add_rule, query_events, query_rules, remove_rule, rule_by_id,
};
use crate::model::safelink::write::{RemoveInput, RuleInput};

const MOD: &str = "did:plc:modzaaaaaaaaaaaaaaaaaaaa";
const MOD2: &str = "did:plc:mod2zaaaaaaaaaaaaaaaaaaa";
const M: Option<Grants> = Some(Grants::built_in(Role::Moderator));
const T: Option<Grants> = Some(Grants::built_in(Role::Triage));

async fn add(
    pool: &PgPool,
    by: &str,
    url: &str,
    pattern: &str,
    action: &str,
    reason: &str,
    source: &str,
) {
    add_rule(
        pool,
        by,
        M,
        &RuleInput {
            url: url.into(),
            pattern: pattern.into(),
            action: action.into(),
            reason: reason.into(),
            source: Some(source.into()),
            comment: None,
            created_by: None,
        },
    )
    .await
    .unwrap();
}

/// Five rules and seven events.
async fn seed(pool: &PgPool) {
    add(
        pool,
        MOD,
        "a.example",
        "domain",
        "block",
        "spam",
        "ozone/default",
    )
    .await;
    add(
        pool,
        MOD,
        "https://b.example/",
        "url",
        "warn",
        "phishing",
        "ozone/default",
    )
    .await;
    add(
        pool,
        MOD2,
        "c.example",
        "domain",
        "whitelist",
        "none",
        "feedA",
    )
    .await;
    add(pool, MOD2, "c.example", "url", "block", "csam", "feedA").await;
    add(pool, MOD, "d.example", "domain", "warn", "spam", "").await;
    add(
        pool,
        MOD,
        "x.example",
        "domain",
        "block",
        "spam",
        "ozone/default",
    )
    .await;
    remove_rule(
        pool,
        MOD,
        M,
        &RemoveInput {
            url: "x.example".into(),
            pattern: "domain".into(),
            ..RemoveInput::default()
        },
    )
    .await
    .unwrap();
}

fn urls_of(p: &Page<RuleRow>) -> Vec<&str> {
    p.rows.iter().map(|r| r.url.as_str()).collect()
}

/// The consumer contract.
#[crate::testing::cairn_test]
async fn events_page_ascending_from_an_empty_cursor(pool: PgPool) {
    seed(&pool).await;
    let all: Vec<i64> = sqlx::query_scalar("SELECT id FROM safelink_event ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(all.len(), 7);
    let mut seen = Vec::new();
    let mut cursor = String::new();
    let mut pages = 0;
    loop {
        let p = query_events(
            &pool,
            T,
            &EventsQuery {
                cursor: Some(cursor.clone()),
                limit: Some(2),
                sort_direction: Some("asc".into()),
                ..EventsQuery::default()
            },
        )
        .await
        .unwrap();
        pages += 1;
        if p.rows.is_empty() {
            assert_eq!(p.cursor, None, "an empty page carries no cursor");
            break;
        }
        let last = p.rows.last().unwrap().id;
        assert_eq!(p.cursor, Some(last.to_string()), "a non-empty page has one");
        seen.extend(p.rows.iter().map(|e| e.id));
        cursor = p.cursor.unwrap();
    }
    assert_eq!(seen, all, "every event once, in id order");
    assert_eq!(pages, 5, "four pages (2+2+2+1), then the empty one");

    // desc paging from the top.
    let first = query_events(
        &pool,
        T,
        &EventsQuery {
            limit: Some(3),
            ..EventsQuery::default()
        },
    )
    .await
    .unwrap();
    let ids: Vec<i64> = first.rows.iter().map(|e| e.id).collect();
    assert_eq!(ids, [all[6], all[5], all[4]]);
    let next = query_events(
        &pool,
        T,
        &EventsQuery {
            limit: Some(3),
            cursor: first.cursor,
            ..EventsQuery::default()
        },
    )
    .await
    .unwrap();
    let ids: Vec<i64> = next.rows.iter().map(|e| e.id).collect();
    assert_eq!(ids, [all[3], all[2], all[1]]);
}

#[crate::testing::cairn_test]
async fn event_filters_are_urls_and_pattern_only(pool: PgPool) {
    seed(&pool).await;
    let p = query_events(
        &pool,
        T,
        &EventsQuery {
            urls: Some(vec!["x.example".into(), "c.example".into()]),
            pattern_type: Some("domain".into()),
            ..EventsQuery::default()
        },
    )
    .await
    .unwrap();
    let got: Vec<(&str, &str)> = p
        .rows
        .iter()
        .map(|e| (e.url.as_str(), e.event_type.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            ("x.example", "removeRule"),
            ("x.example", "addRule"),
            ("c.example", "addRule")
        ]
    );
    // Empty array and empty string are no filter.
    let all = query_events(
        &pool,
        T,
        &EventsQuery {
            urls: Some(vec![]),
            pattern_type: Some(String::new()),
            ..EventsQuery::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(all.rows.len(), 7);
}

#[crate::testing::cairn_test]
async fn rule_filters(pool: PgPool) {
    seed(&pool).await;
    let q = |f: fn(&mut RulesQuery)| {
        let mut q = RulesQuery {
            sort_direction: Some("asc".into()),
            ..RulesQuery::default()
        };
        f(&mut q);
        q
    };
    let run = |q: RulesQuery| {
        let pool = pool.clone();
        async move { query_rules(&pool, T, &q).await.unwrap() }
    };
    let none = run(q(|_| {})).await;
    assert_eq!(
        urls_of(&none),
        [
            "a.example",
            "https://b.example/",
            "c.example",
            "c.example",
            "d.example"
        ]
    );
    // "" patternType and reason are no filter.
    let blank = run(q(|q| {
        q.pattern_type = Some(String::new());
        q.reason = Some(String::new());
        q.actions = Some(vec![]);
        q.urls = Some(vec![]);
    }))
    .await;
    assert_eq!(urls_of(&blank), urls_of(&none));
    assert_eq!(
        urls_of(&run(q(|q| q.pattern_type = Some("url".into()))).await),
        ["https://b.example/", "c.example"]
    );
    assert_eq!(
        urls_of(
            &run(q(
                |q| q.actions = Some(vec!["warn".into(), "whitelist".into()])
            ))
            .await
        ),
        ["https://b.example/", "c.example", "d.example"]
    );
    assert_eq!(
        urls_of(&run(q(|q| q.reason = Some("csam".into()))).await),
        ["c.example"]
    );
    assert_eq!(
        urls_of(&run(q(|q| q.source = Some("feedA".into()))).await),
        ["c.example", "c.example"]
    );
    // An empty source is a filter (Ozone tests `source !== undefined`).
    assert_eq!(
        urls_of(&run(q(|q| q.source = Some(String::new()))).await),
        ["d.example"]
    );
    assert_eq!(
        urls_of(&run(q(|q| q.created_by = Some(MOD2.into()))).await),
        ["c.example", "c.example"]
    );
    assert_eq!(
        urls_of(
            &run(q(
                |q| q.urls = Some(vec!["a.example".into(), "A.example".into()])
            ))
            .await
        ),
        ["a.example"],
        "exact match"
    );
    // desc by default, with a cursor strictly after.
    let d = query_rules(
        &pool,
        T,
        &RulesQuery {
            limit: Some(2),
            ..RulesQuery::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(urls_of(&d), ["d.example", "c.example"]);
    let d2 = query_rules(
        &pool,
        T,
        &RulesQuery {
            limit: Some(2),
            cursor: d.cursor.clone(),
            ..RulesQuery::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(urls_of(&d2), ["c.example", "https://b.example/"]);
    let ids: HashSet<i64> = d.rows.iter().chain(&d2.rows).map(|r| r.id).collect();
    assert_eq!(ids.len(), 4);
}

#[crate::testing::cairn_test]
async fn bad_inputs_are_400_and_non_members_401(pool: PgPool) {
    seed(&pool).await;
    for (q, msg) in [
        (
            RulesQuery {
                pattern_type: Some("glob".into()),
                ..RulesQuery::default()
            },
            "Invalid safelink pattern type",
        ),
        (
            RulesQuery {
                actions: Some(vec!["block".into(), "nuke".into()]),
                ..RulesQuery::default()
            },
            "Invalid safelink action type",
        ),
        (
            RulesQuery {
                reason: Some("rude".into()),
                ..RulesQuery::default()
            },
            "Invalid safelink reason type",
        ),
        (
            RulesQuery {
                sort_direction: Some("up".into()),
                ..RulesQuery::default()
            },
            "sortDirection must be asc or desc",
        ),
        (
            RulesQuery {
                cursor: Some("abc".into()),
                ..RulesQuery::default()
            },
            "cursor must be a decimal integer",
        ),
        (
            RulesQuery {
                urls: Some(vec!["a\0".into()]),
                ..RulesQuery::default()
            },
            "urls must not contain U+0000",
        ),
        (
            RulesQuery {
                source: Some("s\0".into()),
                ..RulesQuery::default()
            },
            "source must not contain U+0000",
        ),
    ] {
        let Err(Error::Xrpc(e)) = query_rules(&pool, T, &q).await else {
            panic!("{msg}")
        };
        assert_eq!(
            (e.status().as_u16(), e.body().message.as_deref()),
            (400, Some(msg))
        );
    }
    let Err(Error::Xrpc(e)) = query_events(
        &pool,
        T,
        &EventsQuery {
            cursor: Some("12abc".into()),
            ..EventsQuery::default()
        },
    )
    .await
    else {
        panic!()
    };
    assert_eq!(e.status().as_u16(), 400);
    for lim in [0, 101] {
        assert!(
            RulesQuery {
                limit: Some(lim),
                ..RulesQuery::default()
            }
            .lexicon()
            .is_err()
        );
        assert!(
            EventsQuery {
                limit: Some(lim),
                ..EventsQuery::default()
            }
            .lexicon()
            .is_err()
        );
    }
    assert!(RulesQuery::default().lexicon().is_ok());
    let Err(Error::Xrpc(e)) = query_rules(&pool, None, &RulesQuery::default()).await else {
        panic!()
    };
    assert_eq!(e.status().as_u16(), 401);
    let Err(Error::Xrpc(e)) = query_events(&pool, None, &EventsQuery::default()).await else {
        panic!()
    };
    assert_eq!(e.status().as_u16(), 401);
    // Every role reads.
    for r in [T, M, Some(Grants::built_in(Role::Admin))] {
        assert_eq!(
            query_rules(&pool, r, &RulesQuery::default())
                .await
                .unwrap()
                .rows
                .len(),
            5
        );
    }
}

#[crate::testing::cairn_test]
async fn rule_by_id_reads_one(pool: PgPool) {
    seed(&pool).await;
    let id: i64 = sqlx::query_scalar("SELECT id FROM safelink_rule WHERE url = 'a.example'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        rule_by_id(&pool, T, id).await.unwrap().unwrap().url,
        "a.example"
    );
    assert!(rule_by_id(&pool, T, id + 1000).await.unwrap().is_none());
    assert!(rule_by_id(&pool, None, id).await.is_err());
}
