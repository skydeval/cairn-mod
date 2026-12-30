//! The workspace.

use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::ui::reports_tests::{ADMIN, MODERATOR, TRIAGE, env, signed_in_as};

const A: &str = "did:plc:workspaceazaaaaaaaaaaaaa";
const B: &str = "did:plc:workspacebzaaaaaaaaaaaaa";

async fn list(pool: &PgPool, member: &str) -> Vec<String> {
    items(pool, member, 0)
        .await
        .unwrap()
        .0
        .into_iter()
        .map(|(s, _)| s)
        .collect()
}

/// Every type's full chunk, the slowest (takedowns, each
/// with a capture and a PDS resolution) included, stays under the 200 s
/// proxy timeout with the margin.
#[test]
fn every_full_chunk_fits_the_budget() {
    let limit = crate::ui::LONG_READ_TIMEOUT_SECS - BUDGET_MARGIN_SECS;
    let mut slowest = 0;
    for (action, _) in TYPES {
        for mode in ["permanent", "suspension", "scheduled"] {
            let b = chunk_bound_secs(action, mode);
            assert!(b <= limit, "{action} {mode}: {b} s");
            slowest = slowest.max(b);
        }
    }
    assert_eq!(chunk_size("modEventTakedown", "permanent"), 25);
    assert_eq!(chunk_size("modEventReverseTakedown", ""), 25);
    assert_eq!(chunk_size("modEventLabel", ""), 50);
    assert_eq!(chunk_size("modEventTakedown", "scheduled"), 50);
    assert_eq!(slowest, 84, "labels and tags: 7 rounds of 12 s");
    assert_eq!(chunk_bound_secs("modEventTakedown", "permanent"), 68);
}

/// With the strike follow-ups: a takedown or reversal
/// chunk is cut so its worst case, each DID's events in order plus its
/// account follow-up (two calls), fits the budget; without follow-ups the
/// chunk is the full 25.
#[test]
fn an_enforcing_chunk_with_follow_ups_fits_the_budget() {
    let limit = crate::ui::LONG_READ_TIMEOUT_SECS - BUDGET_MARGIN_SECS;
    let records = |dids: usize, n: usize| -> Vec<String> {
        (0..n)
            .map(|i| {
                let did = crate::testing::plc(&format!("fit{:02}", i % dids));
                format!("at://{did}/app.bsky.feed.post/{i}")
            })
            .collect()
    };
    let cases = [
        (records(40, 40), true, 14),
        (records(40, 40), false, 25),
        (records(1, 40), true, 6),
        (records(1, 40), false, 8),
        (records(3, 40), true, 12),
        (records(40, 1), true, 1),
    ];
    for (selected, follows, want) in cases {
        let n = enforce_chunk_len(&selected, |_| follows);
        assert_eq!(n, want, "follows {follows}");
        let bound = grouped_bound_secs(&calls_of(&selected[..n], &|_| follows));
        assert!(bound <= limit, "{bound} s");
        if n < selected.len() && n < ENFORCE_CHUNK {
            let over = grouped_bound_secs(&calls_of(&selected[..=n], &|_| follows));
            assert!(over > limit, "the longest prefix: {over} s");
        }
    }
    assert_eq!(grouped_bound_secs(&[3; 14]), (39_u64.div_ceil(8) + 3) * 17);
    assert_eq!(grouped_bound_secs(&[8]), 8 * 17, "one author: in order");
}

/// Only a non-empty string `batchId` links to its batch page.
#[test]
fn batch_links_only_for_a_non_empty_string() {
    use crate::ui::screens::batch_link;
    let b = |v: serde_json::Value| batch_link(Some(&mod_tool::parse(&v).unwrap().into_bytes()));
    assert_eq!(
        b(serde_json::json!({"name": "t", "meta": {"batchId": "a b/c"}})),
        "/ui/activity/batch/a%20b%2Fc"
    );
    assert_eq!(
        b(serde_json::json!({"name": "t", "meta": {"batchId": 5}})),
        ""
    );
    assert_eq!(
        b(serde_json::json!({"name": "t", "meta": {"batchId": ""}})),
        ""
    );
    assert_eq!(b(serde_json::json!({"name": "t"})), "");
    assert_eq!(batch_link(None), "");
}

/// Lists are per member; adding twice keeps one row; Clear
/// regenerates the batch id; a batch id is `<epoch ms>-<uuid v4>`; a
/// removed member's session can do nothing.
#[crate::testing::cairn_test]
async fn the_list_and_the_batch_id(pool: PgPool) {
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    for s in [A, A, B] {
        let (code, loc, _) = e
            .post(
                ADD_PATH,
                &m,
                &[
                    ("csrf", m.csrf.as_str()),
                    ("subject", s),
                    ("back", "/ui/queue"),
                ],
            )
            .await;
        assert_eq!((code, loc.as_str()), (303, "/ui/queue"));
    }
    // Back to where the form was, with its filters; never off the site.
    for (back, to) in [
        ("/ui/queue?tag=a&cursor=2", "/ui/queue?tag=a&cursor=2"),
        ("//evil.example/ui/queue", WORKSPACE_PATH),
        ("https://evil.example/ui/queue", WORKSPACE_PATH),
        ("/\\evil.example", WORKSPACE_PATH),
        ("/ui/../xrpc/x", WORKSPACE_PATH),
        ("/xrpc/x", WORKSPACE_PATH),
    ] {
        let (code, loc, _) = e
            .post(
                ADD_PATH,
                &m,
                &[("csrf", m.csrf.as_str()), ("subject", A), ("back", back)],
            )
            .await;
        assert_eq!((code, loc.as_str()), (303, to), "{back}");
    }
    assert_eq!(list(&pool, MODERATOR).await, [A, B]);
    assert!(list(&pool, TRIAGE).await.is_empty(), "lists are per member");
    let (_, _, _) = e
        .post(ADD_PATH, &t, &[("csrf", t.csrf.as_str()), ("subject", B)])
        .await;
    assert_eq!(list(&pool, TRIAGE).await, [B]);
    let (code, _, _) = e.post(ADD_PATH, &m, &[("subject", B)]).await;
    assert_eq!(code, 403, "CSRF");

    let first = batch_id(&pool, MODERATOR).await.unwrap();
    let (ms, uuid) = first.split_once('-').unwrap();
    assert!(ms.parse::<i64>().unwrap() > 1_700_000_000_000);
    assert_eq!(uuid.len(), 36);
    assert_eq!(&uuid[14..15], "4", "version 4");
    let (_, body) = e.get(WORKSPACE_PATH, &m).await;
    assert!(body.contains(&first) && body.contains(A) && body.contains(B));
    // Edit, regenerate, clear.
    e.post(
        BATCH_PATH,
        &m,
        &[("csrf", m.csrf.as_str()), ("batch", "my-batch")],
    )
    .await;
    assert_eq!(batch_id(&pool, MODERATOR).await.unwrap(), "my-batch");
    e.post(BATCH_PATH, &m, &[("csrf", m.csrf.as_str()), ("batch", "")])
        .await;
    let regenerated = batch_id(&pool, MODERATOR).await.unwrap();
    assert_ne!(regenerated, "my-batch");
    e.post(
        REMOVE_PATH,
        &m,
        &[("csrf", m.csrf.as_str()), ("subject", A)],
    )
    .await;
    assert_eq!(list(&pool, MODERATOR).await, [B]);
    e.post(CLEAR_PATH, &m, &[("csrf", m.csrf.as_str())]).await;
    assert!(list(&pool, MODERATOR).await.is_empty());
    assert_ne!(batch_id(&pool, MODERATOR).await.unwrap(), regenerated);
    // A removed member.
    sqlx::query("DELETE FROM member_role WHERE member_did = $1")
        .bind(TRIAGE)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM member WHERE did = $1")
        .bind(TRIAGE)
        .execute(&pool)
        .await
        .unwrap();
    let (code, _) = e.get(WORKSPACE_PATH, &t).await;
    assert_ne!(code, 200);
    let (_, loc, _) = e
        .post(ADD_PATH, &t, &[("csrf", t.csrf.as_str()), ("subject", A)])
        .await;
    assert_eq!(loc, "/ui/login", "sent to sign in");
    assert_eq!(list(&pool, TRIAGE).await, [B], "unchanged");
}

/// A label batch writes one event per subject with the same
/// `batchId` and `batchSize` and the workspace `modTool`, each on its
/// subject's labeler; a refused subject is listed and the rest proceed;
/// `queryEvents batchId` returns exactly the batch.
#[crate::testing::cairn_test]
async fn a_label_batch(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let kryphocron = "at://did:plc:workspaceazaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/1";
    let public = "at://did:plc:workspaceazaaaaaaaaaaaaa/app.bsky.feed.post/1";
    set_batch_id(&pool, MODERATOR, "batch-1").await.unwrap();
    let (code, _, body) = e
        .post(
            SUBMIT_PATH,
            &m,
            &[
                ("csrf", m.csrf.as_str()),
                ("action", "modEventLabel"),
                ("create", "parody"),
                ("subject", A),
                ("subject", kryphocron),
                ("subject", public),
                ("subject", "not-a-subject"),
            ],
        )
        .await;
    assert_eq!(code, 200, "{body}");
    assert!(body.contains("3 of 4 done"), "{body}");
    let rows: Vec<(String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT subject_did || subject_record_path, mod_tool_name, mod_tool_batch_id
         FROM moderation_event WHERE action = 'modEventLabel' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 3);
    for (_, name, batch) in &rows {
        assert_eq!(name.as_deref(), Some(TOOL));
        assert_eq!(batch.as_deref(), Some("batch-1"));
    }
    let tools: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT mod_tool FROM moderation_event WHERE action = 'modEventLabel'")
            .fetch_all(&pool)
            .await
            .unwrap();
    for t in tools {
        assert_eq!(
            mod_tool::decode(&t).unwrap()["meta"]["batchSize"],
            4,
            "the number selected"
        );
    }
    let srcs: Vec<(String, String)> = sqlx::query_as("SELECT uri, src FROM label ORDER BY uri")
        .fetch_all(&pool)
        .await
        .unwrap();
    let src_of = |u: &str| {
        srcs.iter()
            .find(|(x, _)| x == u)
            .map(|(_, s)| s.clone())
            .unwrap()
    };
    assert_ne!(src_of(kryphocron), src_of(public), "two labelers");
    let p = crate::xrpc::moderation::Params::parse(Some("batchId=batch-1"));
    let (found, _) = crate::xrpc::moderation::query_event_rows(&pool, 1, &p)
        .await
        .unwrap();
    assert_eq!(found.len(), 3);
    // The batch page lists them, and each event links to it; the old
    // address leads there.
    let (_, page) = e.get("/ui/activity/batch/batch-1", &m).await;
    assert_eq!(page.matches("data-event=\"").count(), 3, "{page}");
    assert_eq!(
        page.matches("class=\"chip batch\" href=\"/ui/activity/batch/batch-1\"")
            .count(),
        3,
        "{page}"
    );
    let r = e
        .http
        .get(e.url("/ui/events/batch/batch-1"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 303);
    assert_eq!(
        r.headers()["location"],
        "/ui/activity/batch/batch-1?show=reports%2Chosting"
    );
}

/// More than one chunk is posted chunk by chunk, the next carried in
/// the answer; Scheduled is refused with a record selected and for triage;
/// a scheduled chunk is one `scheduleAction` with the workspace `modTool`,
/// its `executeAt` from the database clock.
#[crate::testing::cairn_test]
async fn chunks_and_scheduled(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let dids: Vec<String> = (0..52)
        .map(|i| crate::testing::plc(&format!("chunk{i:02}")))
        .collect();
    let mut form: Vec<(&str, &str)> = vec![
        ("csrf", m.csrf.as_str()),
        ("action", "modEventComment"),
        ("comment", "c"),
    ];
    for d in &dids {
        form.push(("subject", d.as_str()));
    }
    let (code, _, body) = e.post(SUBMIT_PATH, &m, &form).await;
    assert_eq!(code, 200);
    assert!(body.contains("50 of 50 done"), "{body}");
    assert!(body.contains("2 more selected"));
    assert!(body.contains("name=\"total\" value=\"52\""), "{body}");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM moderation_event")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 50, "no single post exceeds one chunk");
    // The next chunk, as the form carries it.
    let mut next: Vec<(&str, &str)> = vec![
        ("csrf", m.csrf.as_str()),
        ("action", "modEventComment"),
        ("comment", "c"),
        ("total", "52"),
    ];
    for d in &dids[50..] {
        next.push(("subject", d.as_str()));
    }
    let (_, _, body) = e.post(SUBMIT_PATH, &m, &next).await;
    assert!(body.contains("2 of 2 done") && !body.contains("more selected"));
    let sizes: Vec<Vec<u8>> = sqlx::query_scalar("SELECT mod_tool FROM moderation_event")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert!(
        sizes
            .iter()
            .all(|b| mod_tool::decode(b).unwrap()["meta"]["batchSize"] == 52)
    );

    // Scheduled: refused with a record selected, and for triage.
    let sched = |who: &str, subject: &str| {
        vec![
            ("csrf".to_owned(), who.to_owned()),
            ("action".to_owned(), "modEventTakedown".to_owned()),
            ("mode".to_owned(), "scheduled".to_owned()),
            ("days".to_owned(), "1".to_owned()),
            ("subject".to_owned(), subject.to_owned()),
        ]
    };
    let f = sched(
        &m.csrf,
        "at://did:plc:chunkoozaaaaaaaaaaaaaaaa/app.bsky.feed.post/1",
    );
    let refs: Vec<(&str, &str)> = f.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let (code, _, _) = e.post(SUBMIT_PATH, &m, &refs).await;
    assert_eq!(code, 400);
    let f = sched(&t.csrf, A);
    let refs: Vec<(&str, &str)> = f.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let (code, _, _) = e.post(SUBMIT_PATH, &t, &refs).await;
    assert_eq!(code, 400);
    // Randomized by default in the form; here unchecked: an exact time.
    let before: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let f = sched(&m.csrf, A);
    let refs: Vec<(&str, &str)> = f.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let (code, _, body) = e.post(SUBMIT_PATH, &m, &refs).await;
    assert_eq!(code, 200, "{body}");
    assert!(body.contains("1 of 1 done"), "{body}");
    let (at, random, data): (
        Option<chrono::DateTime<chrono::Utc>>,
        bool,
        serde_json::Value,
    ) = sqlx::query_as(
        "SELECT execute_at, randomize_execution, event_data FROM scheduled_action WHERE did = $1",
    )
    .bind(A)
    .fetch_one(&pool)
    .await
    .unwrap();
    let at = at.unwrap();
    assert!(!random);
    assert!(at >= before + chrono::TimeDelta::hours(24));
    assert!(at <= before + chrono::TimeDelta::hours(24) + chrono::TimeDelta::minutes(1));
    assert_eq!(data["modTool"]["name"], TOOL);
    assert!(data.get("durationInHours").is_none(), "permanent");
    // Randomized: an 8-hour window.
    let mut f = sched(&m.csrf, B);
    f.push(("randomize".to_owned(), "on".to_owned()));
    let refs: Vec<(&str, &str)> = f.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    e.post(SUBMIT_PATH, &m, &refs).await;
    let (after, until): (
        Option<chrono::DateTime<chrono::Utc>>,
        Option<chrono::DateTime<chrono::Utc>>,
    ) = sqlx::query_as("SELECT execute_after, execute_until FROM scheduled_action WHERE did = $1")
        .bind(B)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(until.unwrap() - after.unwrap(), chrono::TimeDelta::hours(8));
}

/// The screen: Scheduled is offered only when every listed subject is an
/// account; no comment warning, whatever reveal rows exist; a listed
/// account's pending schedule.
#[crate::testing::cairn_test]
async fn the_screen_offers(pool: PgPool) {
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    add(&pool, MODERATOR, A).await.unwrap();
    let (_, body) = e.get(WORKSPACE_PATH, &m).await;
    assert!(body.contains("value=\"scheduled\""));
    assert!(!body.contains("comment-warning"));
    add(
        &pool,
        MODERATOR,
        "at://did:plc:workspacebzaaaaaaaaaaaaa/app.bsky.feed.post/1",
    )
    .await
    .unwrap();
    let (_, body) = e.get(WORKSPACE_PATH, &m).await;
    assert!(!body.contains("value=\"scheduled\""));
    sqlx::query(
        "INSERT INTO kryphocron_view (moderator_did, subject_uri, cid, basis, rationale, created_at,
                                   chain_seq, prev_hash, hash)
         VALUES ($1, 'at://did:plc:workspaceazaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/1', 'c',
                 'record', 'r', clock_timestamp(), 1, decode(repeat('00', 32), 'hex'),
                 decode(repeat('00', 32), 'hex'))",
    )
    .bind(MODERATOR)
    .execute(&pool)
    .await
    .unwrap();
    let (_, body) = e.get(WORKSPACE_PATH, &m).await;
    assert!(!body.contains("comment-warning"));
    sqlx::query(
        "INSERT INTO scheduled_action (action, did, execute_at, created_by, created_at,
                                       updated_at)
         VALUES ('takedown', $1, '2099-01-01T00:00:00Z', $2, clock_timestamp(),
                 clock_timestamp())",
    )
    .bind(A)
    .bind(MODERATOR)
    .execute(&pool)
    .await
    .unwrap();
    let (_, body) = e.get(WORKSPACE_PATH, &m).await;
    assert!(body.contains("scheduled takedown at 2099-01-01"), "{body}");
}

/// The form offers a role exactly the event types the server takes from it,
/// and a role that may send none is told so.
#[crate::testing::cairn_test]
async fn the_form_offers_what_the_role_may_send(pool: PgPool) {
    for role in [Role::Verifier, Role::Triage, Role::Moderator, Role::Admin] {
        let grants = Grants::from(role);
        let offered: Vec<&str> = types_for(grants).map(|(v, _)| v).collect();
        for (action, _) in TYPES {
            let kind = EventType::from_action(action).unwrap();
            let mut ev = Event::new(kind, Subject::account(A).unwrap(), MODERATOR);
            if kind == EventType::Label {
                ev.create_label_vals = vec!["spam".to_owned()];
            }
            assert_eq!(
                offered.contains(&action),
                crate::xrpc::emit_event::authorize(Some(grants), &ev).is_ok(),
                "{role:?}: {action}"
            );
        }
    }
    let e = env(&pool, false).await;
    let v = signed_in_as(&pool, "did:plc:workspacevzaaaaaaaaaaaaa", Role::Verifier).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    for who in [&v, &t] {
        let (code, _, body) = e
            .post(
                ADD_PATH,
                who,
                &[("csrf", who.csrf.as_str()), ("subject", A)],
            )
            .await;
        assert_eq!(code, 303, "{body}");
    }
    let (_, html) = e.get(WORKSPACE_PATH, &v).await;
    assert!(html.contains("Your role runs no action"), "{html}");
    assert!(!html.contains("name=\"action\""), "{html}");
    let (_, html) = e.get(WORKSPACE_PATH, &t).await;
    assert!(html.contains("value=\"modEventComment\""), "{html}");
    assert!(!html.contains("value=\"modEventTakedown\""), "{html}");
    // A page number past any list's end is an empty page, not an error.
    let (code, _) = e
        .get(&format!("{WORKSPACE_PATH}?page={}", i64::MAX), &t)
        .await;
    assert_eq!(code, 200);
}
