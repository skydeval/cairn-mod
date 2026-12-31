//! The workspace.

use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::ui::reports_tests::{ADMIN, MODERATOR, TRIAGE, env, signed_in_as};
use crate::ui::subject::parse_subject_in;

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
    assert!(data.get("acknowledgeAccountSubjects").is_none(), "unticked");
    // Randomized: an 8-hour window.
    let mut f = sched(&m.csrf, B);
    f.push(("randomize".to_owned(), "on".to_owned()));
    f.push(("cascade".to_owned(), "on".to_owned()));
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
    let cascades: bool = sqlx::query_scalar(
        "SELECT (event_data->>'acknowledgeAccountSubjects')::boolean
         FROM scheduled_action WHERE did = $1",
    )
    .bind(B)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(cascades, "the box is kept for when it fires");
}

/// Scheduled closes the account's own reports as it is made, by reason and
/// with the note, never an appeal; the fields are refused where they would
/// do nothing.
#[crate::testing::cairn_test]
async fn a_scheduled_takedown_closes_the_accounts_reports(pool: PgPool) {
    const SPAM: &str = crate::ui::reports_tests::SPAM;
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let acct = TestSubject::account(A);
    let (spam, _) = ReportFixture::new(&acct).reason(SPAM).insert(&pool).await;
    let (other, _) = ReportFixture::new(&acct)
        .reason("com.atproto.moderation.defs#reasonRude")
        .insert(&pool)
        .await;
    let appeal = "tools.ozone.report.defs#reasonAppeal";
    let (asked, _) = ReportFixture::new(&acct).reason(appeal).insert(&pool).await;
    let send = async |mode: &str, close: &str, types: &str, note: &str| {
        let f = [
            ("csrf", m.csrf.as_str()),
            ("action", "modEventTakedown"),
            ("mode", mode),
            ("days", "1"),
            ("subject", A),
            ("close", close),
            ("close_types", types),
            ("close_note", note),
        ];
        let (code, _, body) = e.post(SUBMIT_PATH, &m, &f).await;
        (code, body)
    };
    let closed = async || -> Vec<i64> {
        sqlx::query_scalar("SELECT id FROM report WHERE status = 'closed' ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap()
    };
    for (mode, close, types, note) in [
        ("permanent", "all", "", ""),
        ("scheduled", "none", SPAM, ""),
        ("scheduled", "none", "", "hello"),
        ("scheduled", "types", "", ""),
        ("scheduled", "types", appeal, ""),
        ("scheduled", "types", "spam", ""),
    ] {
        let (code, _) = send(mode, close, types, note).await;
        assert_eq!(code, 400, "{mode} {close} {types} {note}");
    }
    assert!(closed().await.is_empty());
    let (code, body) = send("scheduled", "types", SPAM, "We acted.").await;
    assert_eq!(code, 200, "{body}");
    assert!(
        body.contains("1 of 1 done") && body.contains("scheduled; 1 report closed"),
        "{body}"
    );
    assert_eq!(closed().await, [spam]);
    let note: Option<String> = sqlx::query_scalar("SELECT action_note FROM report WHERE id = $1")
        .bind(spam)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(note.as_deref(), Some("We acted."));
    sqlx::query("DELETE FROM scheduled_action")
        .execute(&pool)
        .await
        .unwrap();
    let (code, body) = send("scheduled", "all", "", "").await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(closed().await, [spam, other], "the appeal {asked} stays");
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
    assert!(
        body.contains("scheduled takedown at <time datetime=\"2099-01-01"),
        "{body}"
    );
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

/// Post the import form: `items`, and `file` when given.
async fn import(
    e: &crate::ui::reports_tests::Env,
    who: &crate::ui::reports_tests::Who,
    csrf: &str,
    items: &str,
    file: Option<&str>,
) -> (u16, String) {
    let b = "cairnTestBoundary7";
    let mut body = String::new();
    for (k, v) in [("csrf", csrf), ("items", items)] {
        body.push_str(&format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n"
        ));
    }
    if let Some(f) = file {
        body.push_str(&format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.csv\"\r\n\
             Content-Type: text/csv\r\n\r\n{f}\r\n"
        ));
    }
    body.push_str(&format!("--{b}--\r\n"));
    let r = e
        .http
        .post(e.url(IMPORT_PATH))
        .header("cookie", &who.cookie)
        .header("content-type", format!("multipart/form-data; boundary={b}"))
        .body(body)
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    (
        status,
        crate::ui::reports_tests::unescape(&r.text().await.unwrap()),
    )
}

/// An import adds the good items once, says what it refused and why, and
/// takes a kryphocron or Umbrae post alike whether cairn holds it or not;
/// past its limits, or without its CSRF token, it adds nothing.
#[crate::testing::cairn_test]
async fn an_import_takes_addresses_and_says_what_it_refused(pool: PgPool) {
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let held = crate::testing::TestSubject::kryphocron_post(A, "held");
    crate::testing::EventFixture::new("modEventReport", &held)
        .insert(&pool)
        .await;
    let held = held.uri().unwrap();
    let missing = format!("at://{A}/tools.kryphocron.feed.postPrivate/none");
    add(&pool, MODERATOR, B).await.unwrap();

    let (code, held_page) = import(&e, &m, &m.csrf, &held, None).await;
    assert_eq!(code, 200);
    remove(&pool, MODERATOR, std::slice::from_ref(&held))
        .await
        .unwrap();
    let (code, missing_page) = import(&e, &m, &m.csrf, &missing, None).await;
    assert_eq!(code, 200);
    let said = |p: &str| {
        let at = p.find("workspace-imported").unwrap();
        p[at..at + p[at..].find("</section>").unwrap()].to_owned()
    };
    assert_eq!(said(&held_page), said(&missing_page), "nothing told apart");
    clear(&pool, MODERATOR).await.unwrap();
    add(&pool, MODERATOR, B).await.unwrap();

    let file = format!("did,uri\r\n{A},{missing}\r\n{B},\r\nalice.example,\r\n,\r\nx,<b>y\r\n");
    let (code, body) = import(&e, &m, &m.csrf, &format!("{A}, {A}\n{B}"), Some(&file)).await;
    assert_eq!(code, 200, "{body}");
    assert!(
        body.contains("Added 2 subjects. 1 was here already."),
        "{body}"
    );
    assert!(body.contains("looks nothing up"), "{body}");
    assert_eq!(list(&pool, MODERATOR).await, [B, missing.as_str(), A]);

    let many = vec![A; MAX_IMPORT + 1].join(",");
    let big = "x".repeat(MAX_IMPORT_BYTES);
    clear(&pool, MODERATOR).await.unwrap();
    for (csrf, items, want) in [
        ("", A, 403),
        (m.csrf.as_str(), "", 400),
        (m.csrf.as_str(), many.as_str(), 400),
        (m.csrf.as_str(), big.as_str(), 413),
    ] {
        assert_eq!(import(&e, &m, csrf, items, None).await.0, want);
    }
    assert!(list(&pool, MODERATOR).await.is_empty());
}

/// An export holds the columns picked, in order, for the member's own list:
/// a public post's tags and labels, none for a closed post, and never what
/// a post says.
#[crate::testing::cairn_test]
async fn an_export_holds_no_content(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let public = format!("at://{A}/app.bsky.feed.post/1");
    let closed = format!("at://{A}/tools.kryphocron.feed.postPrivate/1");
    for s in [public.as_str(), closed.as_str()] {
        for (action, field, value) in [
            ("modEventLabel", "create", "parody"),
            ("modEventTag", "add", "watch"),
        ] {
            let form = [
                ("csrf", m.csrf.as_str()),
                ("action", action),
                (field, value),
                ("subject", s),
            ];
            let (code, _, body) = e.post(SUBMIT_PATH, &m, &form).await;
            assert!(code == 200 && body.contains("1 of 1 done"), "{body}");
        }
        add(&pool, MODERATOR, s).await.unwrap();
    }
    let path = format!("{EXPORT_PATH}?column=tags&column=uri&column=labels&column=bskyUrl");
    let r = e
        .http
        .get(e.url(&format!("{path}&filename=wave%0D%0A%22")))
        .header("cookie", &m.cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.headers()["content-disposition"],
        "attachment; filename=\"wave.csv\""
    );
    assert_eq!(
        r.text().await.unwrap(),
        format!(
            "\"uri\",\"labels\",\"tags\",\"bskyUrl\"\r\n\
             \"{public}\",\"parody\",\"lang:und|watch\",\"https://bsky.app/profile/{A}/post/1\"\r\n\
             \"{closed}\",\"\",\"\",\"\"\r\n"
        )
    );
    let (_, theirs) = e.get(&path, &t).await;
    assert!(!theirs.contains(A), "each member's own list");
    for bad in ["", "?column=text", "?column=email"] {
        assert_eq!(e.get(&format!("{EXPORT_PATH}{bad}"), &m).await.0, 400);
    }
}

/// A message's address names no conversation, so its line in an export has
/// its tags in every one, as its no-action mark is read; a conversation's
/// tags are its own, and neither is taken for the account.
#[crate::testing::cairn_test]
async fn a_message_keeps_its_tags_whatever_its_conversation(pool: PgPool) {
    crate::testing::labelers::contract_uniqueness(&pool).await;
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let message = format!("at://{A}/chat.bsky.convo.message/m1");
    let convo = format!("at://{A}/chat.bsky.convo/c1");
    let in_convo = |c: &str| parse_subject_in(&message, Some(c)).unwrap();
    for (s, tags) in [
        (in_convo("c1"), vec!["watch", "no-action"]),
        (in_convo("c2"), vec!["watch", "second"]),
        (parse_subject(&convo).unwrap(), vec!["talk"]),
    ] {
        let k = s.status_key();
        let [did, path, c] = k.columns();
        sqlx::query(
            "INSERT INTO moderation_subject_status
                 (did, record_path, convo_id, review_state, tags, created_at, updated_at)
             VALUES ($1, $2, $3, 'open', $4, clock_timestamp(), clock_timestamp())",
        )
        .bind(did)
        .bind(path)
        .bind(c)
        .bind(tags)
        .execute(&pool)
        .await
        .unwrap();
    }
    for s in [message.as_str(), convo.as_str(), A] {
        add(&pool, MODERATOR, s).await.unwrap();
    }
    let path = format!("{EXPORT_PATH}?column=uri&column=tags");
    assert_eq!(
        e.get(&path, &m).await.1,
        format!(
            "\"uri\",\"tags\"\r\n\"{message}\",\"watch|no-action|second\"\r\n\
             \"{convo}\",\"talk\"\r\n\"{A}\",\"\"\r\n"
        )
    );
    let asked = [
        parse_subject(&message).unwrap(),
        in_convo("c1"),
        in_convo("c2"),
        parse_subject(&convo).unwrap(),
        parse_subject(A).unwrap(),
    ];
    let asked: Vec<&Subject> = asked.iter().collect();
    assert_eq!(
        no_action::marked(&pool, &[1], &asked).await.unwrap(),
        [true, true, false, false, false]
    );
}

/// One subject tagged `no-action`, or of an account that is, stops the whole
/// batch, selected or not, email and all; a comment runs. A batch that adds
/// the tag is not stopped by its own work.
#[crate::testing::cairn_test]
async fn a_no_action_tag_stops_the_batch(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let theirs = format!("at://{A}/app.bsky.feed.post/1");
    let send = |action: &'static str,
                field: &'static str,
                value: &'static str,
                to: Vec<String>,
                total: &'static str| {
        let (e, m) = (&e, &m);
        async move {
            let mut form = vec![
                ("csrf", m.csrf.as_str()),
                ("action", action),
                (field, value),
                ("total", total),
            ];
            form.extend(to.iter().map(|t| ("subject", t.as_str())));
            let (code, _, body) = e.post(SUBMIT_PATH, m, &form).await;
            (code, body)
        }
    };
    let b = || vec![B.to_owned()];
    // The tag itself, in two chunks: the second holds a post of the account
    // the first tagged.
    let (code, body) = send("modEventTag", "add", "no-action", vec![A.to_owned()], "2").await;
    assert_eq!(code, 200, "{body}");
    let (code, body) = send(
        "modEventTag",
        "add",
        "x, no-action",
        vec![theirs.clone()],
        "2",
    )
    .await;
    assert!(code == 200 && body.contains("1 of 1 done"), "{body}");
    sqlx::query("DELETE FROM moderation_subject_status WHERE record_path <> ''")
        .execute(&pool)
        .await
        .unwrap();

    // Nothing tagged in the list: the batch runs.
    add(&pool, MODERATOR, B).await.unwrap();
    assert_eq!(
        send("modEventAcknowledge", "comment", "c", b(), "1")
            .await
            .0,
        200
    );
    // The account's post in the list, though not selected.
    add(&pool, MODERATOR, &theirs).await.unwrap();
    let count = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM moderation_event")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let before = count().await;
    for (action, field, value) in [
        ("modEventLabel", "create", "parody"),
        ("modEventTag", "remove", "no-action"),
        ("modEventTakedown", "mode", "scheduled"),
        ("modEventAcknowledge", "comment", "c"),
    ] {
        let (code, body) = send(action, field, value, b(), "1").await;
        assert_eq!(code, 400, "{action}");
        assert!(body.contains("tagged no-action"), "{action}: {body}");
    }
    let mail = [
        ("csrf", m.csrf.as_str()),
        ("content", "hello"),
        ("subject", B),
    ];
    assert_eq!(e.post(EMAIL_PATH, &m, &mail).await.0, 400);
    assert_eq!(count().await, before, "nothing was sent");
    assert_eq!(
        send("modEventComment", "comment", "c", b(), "1").await.0,
        200
    );
    let (_, page) = e.get(WORKSPACE_PATH, &m).await;
    assert!(page.contains("Most actions are blocked"), "{page}");
    assert!(page.contains("Tagged no-action"), "the card's chip");
    // The warning on the account's and its post's screens, not on another's.
    let warned = |s: String| {
        let (e, m) = (&e, &m);
        async move {
            let path = crate::ui::screens::href("/ui/subject", &[("subject", &s)]);
            e.get(&path, m).await.1.contains("no-action-warning")
        }
    };
    assert!(warned(A.to_owned()).await && warned(theirs.clone()).await);
    assert!(!warned(B.to_owned()).await);
    remove(&pool, MODERATOR, &[theirs]).await.unwrap();
    assert_eq!(
        send("modEventAcknowledge", "comment", "c", b(), "1")
            .await
            .0,
        200
    );
}
