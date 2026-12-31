//! Custom actions on the report screen and on Configure: what is offered,
//! a preview that writes nothing, a run and what stops it, the digest, and
//! the editor.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::intake::tests::{AUTHOR, e5_version};
use crate::testing::fixtures::{EventFixture, ReportFixture, TestSubject, VersionFixture};
use crate::testing::labelers::{assign, second_moderation_labeler};
use crate::ui::reports_tests::{
    ADMIN, Env, MODERATOR, RUDE, SPAM, TRIAGE, Who, env, env_verifying, queue, signed_in_as,
};

const SERVICE: &str = "did:web:mod.example";
const EVERYONE: [&str; 3] = [
    roles::TOKEN_ADMIN,
    roles::TOKEN_MODERATOR,
    roles::TOKEN_TRIAGE,
];
const CID: &str = "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm";

fn event(id: &str, kind: &str, mut fields: Value) -> Value {
    fields["$type"] = format!("tools.ozone.moderation.defs#{kind}").into();
    json!({"id": id, "type": "event", "target": "subject", "event": fields})
}

fn comment(id: &str, text: &str) -> Value {
    event(id, "modEventComment", json!({"comment": text}))
}

fn tag(id: &str, tag: &str) -> Value {
    event(id, "modEventTag", json!({"add": [tag], "remove": []}))
}

fn note(id: &str) -> Value {
    json!({"id": id, "type": "activity", "target": "report", "internalNote": "Seen.",
           "activity": {"$type": "tools.ozone.report.defs#noteActivity"}})
}

fn on_account(mut step: Value) -> Value {
    step["target"] = "account".into();
    step
}

/// An action for everyone on accounts and records.
fn action(id: &str, steps: Value) -> Value {
    json!({"id": id, "name": format!("Do {id}"), "allowedRoles": EVERYONE,
           "subjectTypes": ["account", "record"], "actions": steps})
}

/// Store `value` as an import does: with no check.
async fn put(pool: &PgPool, value: &Value) {
    sqlx::query("DELETE FROM setting WHERE key = $1")
        .bind(SETTING_KEY)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO setting (key, did, value, description, manager_role, scope, created_by,
                              last_updated_by, created_at, updated_at, labeler_id)
         VALUES ($1, $2, $3, '', $4, 'instance', $2, $2, clock_timestamp(), clock_timestamp(), 1)",
    )
    .bind(SETTING_KEY)
    .bind(SERVICE)
    .bind(value)
    .bind(roles::TOKEN_ADMIN)
    .execute(pool)
    .await
    .unwrap();
}

async fn offer(pool: &PgPool, actions: Vec<Value>) {
    let v = custom_actions::setting(actions);
    custom_actions::read(&v).unwrap();
    put(pool, &v).await;
}

fn answer(e: &Env) {
    *e.index().answer.lock().unwrap() = Some(e5_version(&json!({
        "$type": "app.bsky.feed.post", "text": "x", "createdAt": "2026-01-01T00:00:00.000Z"
    })));
}

async fn preview(e: &Env, who: &Who, report: i64, action: &str) -> (u16, String) {
    e.get(&preview_link(report, action), who).await
}

/// The digest in a preview that may be run.
#[track_caller]
fn digest_of(page: &str) -> String {
    page.split("name=\"digest\" value=\"")
        .nth(1)
        .unwrap_or_else(|| panic!("no Run button: {page}"))
        .split('"')
        .next()
        .unwrap()
        .to_owned()
}

async fn press(e: &Env, who: &Who, report: i64, action: &str, digest: &str) -> (u16, String) {
    let id = report.to_string();
    let (s, _, page) = e
        .post(
            RUN_PATH,
            who,
            &[
                ("csrf", who.csrf.as_str()),
                ("report", &id),
                ("action", action),
                ("digest", digest),
            ],
        )
        .await;
    (s, page)
}

/// Preview, then run.
async fn run_it(e: &Env, who: &Who, report: i64, action: &str) -> String {
    let (s, page) = preview(e, who, report, action).await;
    assert_eq!(s, 200, "{page}");
    let (s, page) = press(e, who, report, action, &digest_of(&page)).await;
    assert_eq!(s, 200, "{page}");
    page
}

/// Every step's state on a page, in order.
fn states(page: &str) -> Vec<String> {
    page.split(" state\">")
        .skip(1)
        .map(|s| s.split('<').next().unwrap().to_owned())
        .collect()
}

/// Everything the team wrote: events and activities, not reports and not
/// the service's own tags.
async fn written(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM moderation_event
                 WHERE action <> 'modEventReport' AND created_by <> 'did:web:mod.example')
              + (SELECT count(*) FROM report_activity)",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Run `sql` after each event whose comment is `now`.
async fn after_now(pool: &PgPool, sql: &str) {
    for q in [
        format!(
            "CREATE FUNCTION test_now() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN {sql}; RETURN NULL; END $$"
        ),
        "CREATE TRIGGER test_now AFTER INSERT ON moderation_event
         FOR EACH ROW WHEN (NEW.comment = 'now') EXECUTE FUNCTION test_now()"
            .to_owned(),
    ] {
        sqlx::query(&q).execute(pool).await.unwrap();
    }
}

/// An action is offered only where its fields and conditions fit, on the
/// screen and on the preview alike; and one an admin wrote lends a triage
/// member none of the admin's permissions.
#[crate::testing::cairn_test]
async fn an_action_is_offered_where_it_fits_and_lends_nothing(pool: PgPool) {
    let e = env(&pool, true).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let q = queue(&pool, "Spam queue", false).await;
    let post = TestSubject::public_post(AUTHOR, "3kq");
    let (id, _) = ReportFixture::new(&post).queue(q).insert(&pool).await;
    let but = |id: &str, key: &str, v: Value| {
        let mut a = action(id, json!([comment("one", "x")]));
        a[key] = v;
        a
    };
    let mut likes = but("likes", "collections", json!(["app.bsky.feed.like"]));
    likes["subjectTypes"] = json!(["record"]);
    let hidden = [
        but("off", "enabled", json!(false)),
        but("admins", "allowedRoles", json!([roles::TOKEN_ADMIN])),
        but("named", "allowedModeratorDids", json!([ADMIN])),
        but("unmatched", "queueIds", json!([-1])),
        but("rude", "reportTypes", json!([RUDE])),
        but("account", "subjectTypes", json!(["account"])),
        likes,
        but(
            "tagged",
            "when",
            json!([{"target": "account", "requiredTags": ["vip"]}]),
        ),
    ];
    let mut all = hidden.to_vec();
    all.push(but("queue", "queueIds", json!([q])));
    all.push(action(
        "takedown",
        json!([event("down", "modEventTakedown", json!({}))]),
    ));
    offer(&pool, all).await;

    let (s, page) = e.get(&format!("/ui/reports/{id}"), &t).await;
    assert_eq!(s, 200, "{page}");
    for a in &hidden {
        let name = a["name"].as_str().unwrap();
        assert!(!page.contains(name), "{name}");
        let (s, p) = preview(&e, &t, id, a["id"].as_str().unwrap()).await;
        assert_eq!(s, 400, "{name}: {p}");
    }
    assert!(page.contains("Do queue") && page.contains("Do takedown"));
    // Offered to triage, and refused as their own takedown button would be.
    let (s, page) = preview(&e, &t, id, "takedown").await;
    assert_eq!(s, 200, "{page}");
    assert_eq!(states(&page), ["Can't run"]);
    assert!(!page.contains("name=\"digest\""), "{page}");
    let (s, _) = press(&e, &t, id, "takedown", "x").await;
    assert_eq!(s, 409);
    assert_eq!(written(&pool).await, 0);
    // The condition holds once the account has the tag.
    EventFixture::new("modEventTag", &TestSubject::account(AUTHOR))
        .insert(&pool)
        .await;
    sqlx::query(
        "INSERT INTO moderation_subject_status
             (did, record_path, review_state, tags, created_at, updated_at)
         VALUES ($1, '', 'open', '{vip}', clock_timestamp(), clock_timestamp())",
    )
    .bind(AUTHOR)
    .execute(&pool)
    .await
    .unwrap();
    let (_, page) = e.get(&format!("/ui/reports/{id}"), &t).await;
    assert!(page.contains("Do tagged"), "{page}");
}

/// Each thing a preview can tell first is told before anything is written,
/// in the last step as in the first.
#[crate::testing::cairn_test]
async fn a_preview_checks_every_step_and_writes_nothing(pool: PgPool) {
    let e = env(&pool, true).await;
    answer(&e);
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let post = TestSubject::public_post(AUTHOR, "3kq");
    let (id, _) = ReportFixture::new(&post).insert(&pool).await;
    let mut escalates = on_account(event("two", "modEventEscalate", json!({})));
    escalates["reportAction"] = json!({"scope": "current"});
    let cases = [
        (
            "label",
            event(
                "two",
                "modEventLabel",
                json!({"createLabelVals": ["no-such-label"], "negateLabelVals": []}),
            ),
        ),
        (
            "policy",
            event("two", "modEventTakedown", json!({"policies": ["nowhere"]})),
        ),
        ("escalate", escalates),
        (
            "verify",
            json!({"id": "two", "type": "verify", "target": "account"}),
        ),
    ];
    offer(
        &pool,
        cases
            .iter()
            .map(|(id, step)| action(id, json!([comment("one", "x"), step])))
            .collect(),
    )
    .await;
    for (name, _) in &cases {
        let (s, page) = preview(&e, &m, id, name).await;
        assert_eq!(s, 200, "{name}: {page}");
        assert_eq!(states(&page), ["Will run", "Can't run"], "{name}: {page}");
        assert!(!page.contains("name=\"digest\""), "{name}: {page}");
    }
    assert_eq!(written(&pool).await, 0);
}

/// `step`, acting on the report the action is opened from.
fn closing(mut step: Value) -> Value {
    step["reportAction"] = json!({"scope": "current"});
    step
}

fn activity(id: &str, kind: &str) -> Value {
    json!({"id": id, "type": "activity", "target": "report",
           "activity": {"$type": format!("tools.ozone.report.defs#{kind}")}})
}

/// A preview knows the report's status at every step, as the steps before it
/// leave it: what is sure to fail can't run, and the rest does.
#[crate::testing::cairn_test]
async fn a_preview_follows_the_reports_status(pool: PgPool) {
    let e = env(&pool, true).await;
    answer(&e);
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let label = || {
        closing(event(
            "label",
            "modEventLabel",
            json!({"createLabelVals": ["parody"], "negateLabelVals": []}),
        ))
    };
    let down = || event("down", "modEventTakedown", json!({}));
    let mut rest = down();
    rest["reportAction"] = json!({"scope": "matching", "types": [SPAM], "includeCurrent": true});
    let (will, cant) = ("Will run", "Can't run");
    let cases = [
        (
            "closed-by-event",
            json!([comment("one", "x"), label()]),
            [will, cant],
            [will, will],
        ),
        (
            "closed-twice",
            json!([label(), closing(down())]),
            [cant, cant],
            [will, cant],
        ),
        (
            "closed-then-closed",
            json!([label(), activity("two", "closeActivity")]),
            [cant, cant],
            [will, cant],
        ),
        (
            "reopened",
            json!([activity("one", "reopenActivity"), comment("two", "x")]),
            [will, will],
            [cant, will],
        ),
        (
            "escalated",
            json!([activity("one", "escalationActivity"), comment("two", "x")]),
            [cant, will],
            [will, will],
        ),
        (
            "reopened-then-closed",
            json!([activity("one", "reopenActivity"), label()]),
            [will, will],
            [cant, will],
        ),
        (
            "closed-then-the-rest",
            json!([label(), rest]),
            [cant, will],
            [will, will],
        ),
    ];
    offer(
        &pool,
        cases.iter().map(|c| action(c.0, c.1.clone())).collect(),
    )
    .await;
    let n = std::cell::Cell::new(0);
    let report = async |status: &'static str| {
        n.set(n.get() + 1);
        let post = TestSubject::public_post(AUTHOR, &format!("3k{}", n.get()));
        ReportFixture::new(&post)
            .status(status)
            .insert(&pool)
            .await
            .0
    };
    for (name, _, on_closed, on_open) in &cases {
        for (status, want) in [("closed", on_closed), ("open", on_open)] {
            let id = report(status).await;
            let (s, page) = preview(&e, &m, id, name).await;
            assert_eq!(s, 200, "{name}: {page}");
            assert_eq!(states(&page), want, "{name} on {status}: {page}");
            if want.contains(&cant) {
                assert!(!page.contains("name=\"digest\""), "{name}: {page}");
                continue;
            }
            // What it says will run does run.
            let (s, page) = press(&e, &m, id, name, &digest_of(&page)).await;
            assert_eq!(s, 200, "{name}: {page}");
            assert_eq!(
                states(&page),
                ["Done", "Done"],
                "{name} on {status}: {page}"
            );
        }
    }
}

/// Reports in a queue the member may not open close with the others; the
/// preview and the results say so and never which.
#[crate::testing::cairn_test]
async fn a_closed_queues_reports_are_not_named(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let strict = queue(&pool, "Closed queue", true).await;
    let post = TestSubject::public_post(AUTHOR, "3kq");
    let (id, _) = ReportFixture::new(&post).insert(&pool).await;
    let (away, _) = ReportFixture::new(&post).queue(strict).insert(&pool).await;
    let step = json!([{"id": "close", "type": "closeReports", "target": "subject",
                       "reportTypes": [SPAM]}]);
    offer(&pool, vec![action("a", step)]).await;
    let (_, before) = preview(&e, &m, id, "a").await;
    assert!(before.contains("comes in before you press Run"), "{before}");
    let (_, after) = press(&e, &m, id, "a", &digest_of(&before)).await;
    assert_eq!(states(&after), ["Done"], "{after}");
    for page in [before, after] {
        assert!(page.contains(&format!("#{id}")), "{page}");
        assert!(page.contains("some in queues you"), "{page}");
        assert!(!page.contains(&format!("#{away}")), "{page}");
    }
    let open: i64 = sqlx::query_scalar("SELECT count(*) FROM report WHERE status <> 'closed'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(open, 0);
}

/// A run of every kind of step but `verify`: each through its own path, as
/// the member, carrying the run's id; the reports it said it would close
/// are closed.
#[crate::testing::cairn_test]
async fn a_run_does_every_step_in_order(pool: PgPool) {
    let e = env(&pool, true).await;
    answer(&e);
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let post = TestSubject::public_post(AUTHOR, "3kq");
    let (id, _) = ReportFixture::new(&post).insert(&pool).await;
    let (rude, _) = ReportFixture::new(&post).reason(RUDE).insert(&pool).await;
    let mut down = event("down", "modEventTakedown", json!({"durationInHours": 24}));
    down["reportAction"] = json!({"scope": "current", "note": "Thanks."});
    let mut skipped = comment("skipped", "never");
    skipped["when"] = json!([{"target": "subject", "requiredTags": ["vip"]}]);
    offer(
        &pool,
        vec![action(
            "all",
            json!([
                tag("tag", "seen"),
                event(
                    "label",
                    "modEventLabel",
                    json!({"createLabelVals": ["parody"], "negateLabelVals": []})
                ),
                on_account(comment("comment", "hello")),
                skipped,
                note("note"),
                down,
                {"id": "close", "type": "closeReports", "target": "subject",
                 "reportTypes": [RUDE], "internalNote": "Not rude."},
            ]),
        )],
    )
    .await;
    let (s, page) = preview(&e, &m, id, "all").await;
    assert_eq!(s, 200, "{page}");
    assert!(page.contains(&format!("Closes reports: #{id}")), "{page}");
    assert!(
        page.contains(&format!("Closes reports: #{rude}, and any other")),
        "{page}"
    );
    assert_eq!(written(&pool).await, 0);
    let digest = digest_of(&page);
    let (s, page) = press(&e, &m, id, "all", &digest).await;
    assert_eq!(s, 200, "{page}");
    assert_eq!(
        states(&page),
        ["Done", "Done", "Done", "Skipped", "Done", "Done", "Done"],
        "{page}"
    );

    let events: Vec<(String, String, Vec<u8>)> = sqlx::query_as(
        "SELECT action, created_by, mod_tool FROM moderation_event
         WHERE mod_tool IS NOT NULL ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let kinds: Vec<&str> = events.iter().map(|x| x.0.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "modEventTag",
            "modEventLabel",
            "modEventComment",
            "modEventTakedown"
        ]
    );
    let mut batches = Vec::new();
    for ((_, by, tool), step) in events.iter().zip(["tag", "label", "comment", "down"]) {
        assert_eq!(by, MODERATOR);
        let tool = mod_tool::decode(tool).unwrap();
        assert_eq!(tool["name"], "cairn-ui/custom-action/all");
        let meta = &tool["meta"];
        assert_eq!(meta["workflowId"], "all");
        assert_eq!(meta["stepId"], step);
        assert_eq!(meta["operationId"], step);
        assert_eq!(meta["reportId"], id);
        batches.push(meta["batchId"].as_str().unwrap().to_owned());
    }
    batches.dedup();
    assert_eq!(batches.len(), 1, "one run");
    assert!(batches[0].starts_with("custom-action:all:"));
    let metas: Vec<Value> = sqlx::query_scalar(
        "SELECT meta FROM report_activity WHERE meta ->> 'workflowId' = 'all' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let steps: Vec<&Value> = metas.iter().map(|v| &v["stepId"]).collect();
    assert_eq!(steps, ["note", "down", "close"]);
    assert!(metas.iter().all(|v| v["batchId"] == batches[0].as_str()));
    let closed: Vec<i64> =
        sqlx::query_scalar("SELECT id FROM report WHERE status = 'closed' ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(closed, [id, rude]);

    // The results page refreshed: nothing is done twice.
    let before = written(&pool).await;
    let (s, page) = press(&e, &m, id, "all", &digest).await;
    assert_eq!(s, 409, "{page}");
    assert_eq!(written(&pool).await, before);
}

/// The first failure ends the run and undoes nothing; a tag step that says
/// `continueOnError` does not.
#[crate::testing::cairn_test]
async fn a_failure_ends_the_run_unless_the_step_says_not(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let post = TestSubject::public_post(AUTHOR, "3kq");
    let (id, _) = ReportFixture::new(&post).insert(&pool).await;
    let fails = |go_on: bool| {
        let mut s = event(
            "two",
            "modEventTag",
            json!({"add": ["b"], "remove": [], "comment": "now"}),
        );
        s["continueOnError"] = go_on.into();
        json!([comment("one", "x"), s, comment("three", "y")])
    };
    offer(
        &pool,
        vec![action("stops", fails(false)), action("goes", fails(true))],
    )
    .await;
    after_now(&pool, "RAISE EXCEPTION 'test'").await;
    let page = run_it(&e, &m, id, "stops").await;
    assert_eq!(states(&page), ["Done", "Failed", "Not run"], "{page}");
    assert!(page.contains("Stopped before the end"), "{page}");
    assert_eq!(written(&pool).await, 1);
    let page = run_it(&e, &m, id, "goes").await;
    assert_eq!(states(&page), ["Done", "Failed", "Done"], "{page}");
    assert!(page.contains("Finished with errors"), "{page}");
    assert_eq!(written(&pool).await, 3);
}

/// The member's role and sign-in are read again before each step. Switching
/// labeler in another tab moves no step to the other labeler.
#[crate::testing::cairn_test]
async fn a_run_ends_with_the_members_role_or_sign_in(pool: PgPool) {
    let e = env(&pool, true).await;
    let l2 = second_moderation_labeler(&pool).await;
    let post = TestSubject::public_post(AUTHOR, "3kq");
    let (id, _) = ReportFixture::new(&post).insert(&pool).await;
    // `continueOnError` carries a run past no lost role.
    let mut last = tag("three", "c");
    last["continueOnError"] = true.into();
    offer(
        &pool,
        vec![action(
            "run",
            json!([comment("one", "now"), comment("two", "x"), last]),
        )],
    )
    .await;
    for (n, (sql, ends)) in [
        (
            "UPDATE member_role SET disabled = true WHERE member_did = NEW.created_by",
            true,
        ),
        ("DELETE FROM ui_session WHERE did = NEW.created_by", true),
        (
            "UPDATE ui_session SET labeler_id = (SELECT max(id) FROM labeler)
             WHERE did = NEW.created_by",
            false,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let did = format!("did:plc:customrunner{n}zaaaaaaaaaaa");
        let m = signed_in_as(&pool, &did, Role::Moderator).await;
        assign(&pool, &did, l2, "moderator").await;
        after_now(&pool, sql).await;
        let page = run_it(&e, &m, id, "run").await;
        let expected = if ends {
            ["Done", "Not run", "Not run"]
        } else {
            ["Done", "Done", "Done"]
        };
        assert_eq!(states(&page), expected, "{sql}: {page}");
        let on: Vec<i64> =
            sqlx::query_scalar("SELECT labeler_id FROM moderation_event WHERE created_by = $1")
                .bind(&did)
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(on, vec![1; if ends { 1 } else { 3 }], "{sql}");
        sqlx::query("DROP FUNCTION test_now CASCADE")
            .execute(&pool)
            .await
            .unwrap();
    }
}

/// The preview is shown again, and nothing runs, when the action, the
/// record's version, a step to skip or the member's own last work changed;
/// somebody else's comment changes nothing.
#[crate::testing::cairn_test]
async fn a_changed_preview_runs_nothing(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let post = TestSubject::public_post(AUTHOR, "3kq");
    let (id, _) = ReportFixture::new(&post).insert(&pool).await;
    let mut conditional = comment("two", "y");
    conditional["when"] = json!([{"target": "account", "absentTags": ["vip"]}]);
    let steps = json!([note("one"), conditional]);
    offer(&pool, vec![action("a", steps.clone())]).await;

    let (_, page) = preview(&e, &m, id, "a").await;
    let mut seen = digest_of(&page);
    for what in ["action", "version", "skip", "own event"] {
        match what {
            "action" => {
                let mut a = action("a", steps.clone());
                a["helpText"] = "Other words.".into();
                offer(&pool, vec![a]).await;
            }
            "version" => {
                VersionFixture::new(&post, CID).insert(&pool).await;
            }
            "skip" => {
                sqlx::query(
                    "INSERT INTO moderation_subject_status
                         (did, record_path, review_state, tags, created_at, updated_at)
                     VALUES ($1, '', 'open', '{vip}', clock_timestamp(), clock_timestamp())",
                )
                .bind(AUTHOR)
                .execute(&pool)
                .await
                .unwrap();
            }
            _ => {
                EventFixture::new("modEventComment", &post)
                    .by(MODERATOR)
                    .comment("mine")
                    .insert(&pool)
                    .await;
            }
        }
        let before = written(&pool).await;
        let (s, page) = press(&e, &m, id, "a", &seen).await;
        assert_eq!(s, 409, "{what}: {page}");
        assert!(page.contains("Something changed"), "{what}: {page}");
        assert_eq!(written(&pool).await, before, "{what}");
        let now = digest_of(&page);
        assert_ne!(now, seen, "{what}");
        seen = now;
    }
    EventFixture::new("modEventComment", &post)
        .by(ADMIN)
        .comment("theirs")
        .insert(&pool)
        .await;
    let (s, page) = press(&e, &m, id, "a", &seen).await;
    assert_eq!(s, 200, "{page}");
    assert_eq!(states(&page), ["Done", "Skipped"]);
    // A note alone changes the digest too, so a refresh adds no second one.
    let before = written(&pool).await;
    let (s, _) = press(&e, &m, id, "a", &seen).await;
    assert_eq!(s, 409);
    assert_eq!(written(&pool).await, before);
}

/// Two presses at once run it once.
#[crate::testing::cairn_test]
async fn two_presses_run_it_once(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let (id, _) = ReportFixture::new(&TestSubject::account(AUTHOR))
        .insert(&pool)
        .await;
    offer(&pool, vec![action("a", json!([comment("one", "now")]))]).await;
    after_now(&pool, "PERFORM pg_sleep(1)").await;
    let (_, page) = preview(&e, &m, id, "a").await;
    let d = digest_of(&page);
    let (a, b) = tokio::join!(press(&e, &m, id, "a", &d), press(&e, &m, id, "a", &d));
    let mut codes = [a.0, b.0];
    codes.sort_unstable();
    assert_eq!(codes, [200, 409], "{} {}", a.1, b.1);
    assert_eq!(written(&pool).await, 1);
}

/// No custom action on a chat or Umbrae report, nor on one in a queue the
/// member may not open, whatever the form says; a kryphocron post's report
/// opened the post, so it has them.
#[crate::testing::cairn_test]
async fn some_reports_take_no_custom_action(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    offer(&pool, vec![action("a", json!([comment("one", "x")]))]).await;
    let account = TestSubject::account(AUTHOR);
    let (message, _) = ReportFixture::new(&account).insert(&pool).await;
    let (convo, _) = ReportFixture::new(&account).insert(&pool).await;
    for (id, msg) in [(message, Some("m1")), (convo, None)] {
        sqlx::query("UPDATE report SET convo_id = 'c1', subject_message_id = $2 WHERE id = $1")
            .bind(id)
            .bind(msg)
            .execute(&pool)
            .await
            .unwrap();
    }
    let (umbrae, _) = ReportFixture::new(&account).insert(&pool).await;
    sqlx::query("UPDATE report SET record_path = $2 WHERE id = $1")
        .bind(umbrae)
        .bind(format!(
            "at:space/did:plc:ownerzaaaaaaaaaaaaaaaaaa/tools.umbrae.space/3kgroupaaaaa2/{AUTHOR}/tools.umbrae.post/3kpostaaaaaa2"
        ))
        .execute(&pool)
        .await
        .unwrap();
    let strict = queue(&pool, "Closed queue", true).await;
    let (away, _) = ReportFixture::new(&account)
        .queue(strict)
        .insert(&pool)
        .await;
    for id in [message, convo, umbrae, away] {
        let (_, page) = e.get(&format!("/ui/reports/{id}"), &m).await;
        assert!(!page.contains("custom-action"), "{id}: {page}");
        let (s, page) = preview(&e, &m, id, "a").await;
        assert_eq!(s, 400, "{id}: {page}");
        let (s, page) = press(&e, &m, id, "a", "x").await;
        assert_eq!(s, 400, "{id}: {page}");
    }
    assert_eq!(written(&pool).await, 0);
    let (id, _) = ReportFixture::new(&TestSubject::kryphocron_post(AUTHOR, "3kp"))
        .insert(&pool)
        .await;
    let (s, page) = preview(&e, &m, id, "a").await;
    assert_eq!(s, 200, "{page}");
    assert_eq!(states(&page), ["Will run"]);
}

/// The `verify` step writes the account's verification with the profile as
/// it is now; a member with no verification permission can't run it.
#[crate::testing::cairn_test]
async fn a_verify_step_verifies_the_account(pool: PgPool) {
    use crate::testing::Reply;
    use crate::testing::identity::Identity;
    use crate::verification::live::Live;
    use crate::verification::tests::{Fixed, config, doc, pds, verifier};
    let did = crate::testing::plc("customverifier");
    let id = Identity::start().await;
    let (ctl, url) = pds().await;
    ctl.update(|s| {
        s["accounts"][did.as_str()] = json!({"handle": "verifier.test", "password": "app-pass"});
    });
    id.answer(&did, [Reply::json(200, &doc(&did, Some(&url)))]);
    let profiles = Arc::new(Fixed::default());
    profiles.set(AUTHOR, "author.test", "The Author");
    let v = verifier(
        &pool,
        &id,
        config(&did, &url),
        None,
        Some("app-pass"),
        profiles.clone(),
    );
    let e = env_verifying(
        &pool,
        VerificationUi {
            verifier: Live::file(v),
            signin: None,
            profiles,
        },
    )
    .await;
    let post = TestSubject::public_post(AUTHOR, "3kq");
    let (report, _) = ReportFixture::new(&post).insert(&pool).await;
    let step = json!([{"id": "verify", "type": "verify", "target": "account"}]);
    offer(&pool, vec![action("a", step)]).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let (_, page) = preview(&e, &t, report, "a").await;
    assert_eq!(states(&page), ["Can't run"], "{page}");
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let page = run_it(&e, &a, report, "a").await;
    assert_eq!(states(&page), ["Done"], "{page}");
    assert!(page.contains("Verified."), "{page}");
    let page = run_it(&e, &a, report, "a").await;
    assert!(page.contains("verified already"), "{page}");
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

async fn save(e: &Env, who: &Who, form: &[(&str, &str)]) -> (u16, String) {
    let mut all = vec![("csrf", who.csrf.as_str())];
    all.extend_from_slice(form);
    let (s, _, page) = e.post(editor::PATH, who, &all).await;
    (s, page)
}

async fn now_stored(pool: &PgPool) -> Value {
    let mut conn = pool.acquire().await.unwrap();
    settings::instance_value(&mut conn, 1, SERVICE, SETTING_KEY)
        .await
        .unwrap()
        .unwrap_or(Value::Null)
}

/// The digest the open editor carries.
fn opened(page: &str) -> String {
    page.split("name=\"digest\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned()
}

/// Add, edit and remove, one action at a time; a refusal keeps the text;
/// two people editing one action lose nothing; only `settings` may write.
#[crate::testing::cairn_test]
async fn the_editor_saves_one_action_at_a_time(pool: PgPool) {
    let e = env(&pool, true).await;
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let one = action("one", json!([comment("s", "x")]));
    let two = action("two", json!([comment("s", "x")]));
    let (s, _) = save(&e, &m, &[("op", "add"), ("text", &one.to_string())]).await;
    assert_eq!(s, 401);
    assert_eq!(now_stored(&pool).await, Value::Null);
    for v in [&one, &two] {
        let (s, page) = save(&e, &a, &[("op", "add"), ("text", &v.to_string())]).await;
        assert_eq!(s, 303, "{page}");
    }
    assert_eq!(
        now_stored(&pool).await,
        custom_actions::setting(vec![one.clone(), two.clone()])
    );
    let (s, page) = e.get(editor::PATH, &m).await;
    assert_eq!(s, 200);
    assert!(page.contains("Do one") && page.contains("Read only"));
    assert!(!page.contains("?edit="), "{page}");

    let edit = format!("{}?edit=one", editor::PATH);
    let (_, page) = e.get(&edit, &a).await;
    let mine = opened(&page);
    // Bad text comes back as it was typed.
    for bad in ["{\"id\": \"one\",, }", "{\"id\": \"one\", \"id\": \"two\"}"] {
        let form = [
            ("op", "one"),
            ("id", "one"),
            ("digest", &mine),
            ("text", bad),
        ];
        let (s, page) = save(&e, &a, &form).await;
        assert_eq!(s, 400, "{page}");
        assert!(page.contains(bad) && page.contains("Not saved."), "{page}");
    }
    // Format saves nothing.
    let (s, page) = save(
        &e,
        &a,
        &[
            ("op", "one"),
            ("id", "one"),
            ("digest", &mine),
            ("text", "{\"name\":\"n\",\"id\":\"one\"}"),
            ("format", "1"),
        ],
    )
    .await;
    assert_eq!(s, 200);
    assert!(
        page.contains("{\n  \"id\": \"one\",\n  \"name\": \"n\"\n}"),
        "{page}"
    );
    // Somebody saves the other action: no conflict. Then this one: conflict.
    let mut newer = one.clone();
    newer["helpText"] = "First.".into();
    let mut mine_text = one.clone();
    mine_text["helpText"] = "Second.".into();
    let (_, page) = e.get(&format!("{}?edit=two", editor::PATH), &a).await;
    let (s, _) = save(
        &e,
        &a,
        &[("op", "remove"), ("id", "two"), ("digest", &opened(&page))],
    )
    .await;
    assert_eq!(s, 303);
    for (text, code) in [(&newer, 303), (&mine_text, 409)] {
        let form = [
            ("op", "one"),
            ("id", "one"),
            ("digest", mine.as_str()),
            ("text", &text.to_string()),
        ];
        let (s, page) = save(&e, &a, &form).await;
        assert_eq!(s, code, "{page}");
        assert!(code == 303 || page.contains("Second."), "{page}");
    }
    assert_eq!(
        now_stored(&pool).await,
        custom_actions::setting(vec![newer])
    );
}

/// The stored value is Ozone's own: one saved by `upsertOption` is offered,
/// the export saves back unchanged, and an imported one that is not valid
/// offers nothing until it is corrected as a whole.
#[crate::testing::cairn_test]
async fn the_setting_is_ozones(pool: PgPool) {
    let e = env(&pool, true).await;
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let (id, _) = ReportFixture::new(&TestSubject::account(AUTHOR))
        .reason(SPAM)
        .insert(&pool)
        .await;
    let good = custom_actions::setting(vec![action("one", json!([comment("s", "x")]))]);
    let upsert = |value: Value, manager: &'static str| settings::Upsert {
        key: SETTING_KEY.to_owned(),
        scope: settings::Scope::Instance,
        value,
        description: None,
        manager_role: Some(manager.to_owned()),
    };
    for (value, manager, ok) in [
        (
            json!({"version": 2, "customActions": []}),
            roles::TOKEN_ADMIN,
            false,
        ),
        (good.clone(), roles::TOKEN_MODERATOR, false),
        (good.clone(), roles::TOKEN_ADMIN, true),
    ] {
        let u = upsert(value, manager);
        let r = settings::upsert(&pool, 1, SERVICE, ADMIN, Role::Admin, &u).await;
        assert_eq!(r.is_ok(), ok);
    }
    let report = format!("/ui/reports/{id}");
    assert!(e.get(&report, &a).await.1.contains("Do one"));
    let (s, file) = e.get(editor::EXPORT_PATH, &a).await;
    assert_eq!(s, 200);
    assert_eq!(serde_json::from_str::<Value>(&file).unwrap(), good);

    put(
        &pool,
        &json!({"version": 1, "customActions": [{"id": "x"}]}),
    )
    .await;
    assert!(!e.get(&report, &a).await.1.contains("custom-action"));
    let (_, page) = e.get(editor::PATH, &a).await;
    assert!(page.contains("What is stored is not valid"), "{page}");
    let (_, page) = e.get(&format!("{}?open=all", editor::PATH), &a).await;
    let form = [("op", "all"), ("digest", &opened(&page)), ("text", &file)];
    let (s, page) = save(&e, &a, &form).await;
    assert_eq!(s, 303, "{page}");
    assert_eq!(now_stored(&pool).await, good);
}

/// A role with `settings` that does not count as an admin's is told why it
/// may not add an action, before it saves one it could never change.
#[crate::testing::cairn_test]
async fn a_settings_role_below_admin_is_refused_up_front(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    sqlx::query(
        "WITH r AS (INSERT INTO role (name, rank, permissions, ozone_token, created_at,
                                      updated_at, updated_by)
                    VALUES ('tuner', (SELECT max(rank) + 1 FROM role), '{cases.view,settings}', $2,
                            clock_timestamp(), clock_timestamp(), 'operator')
                    RETURNING id)
         UPDATE member_role SET role_id = (SELECT id FROM r) WHERE member_did = $1",
    )
    .bind(MODERATOR)
    .bind(roles::TOKEN_MODERATOR)
    .execute(&pool)
    .await
    .unwrap();
    let (s, page) = e.get(editor::PATH, &m).await;
    assert_eq!(s, 200);
    assert!(page.contains("Ozone token is not admin"), "{page}");
    assert!(!page.contains("?open="), "{page}");
    let one = action("one", json!([comment("s", "x")])).to_string();
    let (s, page) = save(&e, &m, &[("op", "add"), ("text", &one)]).await;
    assert_eq!(s, 401);
    assert!(page.contains("Ozone token is not admin"), "{page}");
    assert_eq!(now_stored(&pool).await, Value::Null);
    let (_, page) = e.get("/ui/configure/policies", &m).await;
    assert!(!page.contains("id=\"add-policy\""), "{page}");
}

/// A save is over the value it was made from, whoever wrote since.
#[crate::testing::cairn_test]
async fn a_save_never_lands_on_a_newer_value(pool: PgPool) {
    signed_in_as(&pool, ADMIN, Role::Admin).await;
    let of = |id: &str| custom_actions::setting(vec![action(id, json!([comment("s", "x")]))]);
    let (a, b, c) = (of("a"), of("b"), of("c"));
    let over = async |value: &Value, was: Option<&Value>| {
        let u = settings::Upsert {
            key: SETTING_KEY.to_owned(),
            scope: settings::Scope::Instance,
            value: value.clone(),
            description: None,
            manager_role: Some(roles::TOKEN_ADMIN.to_owned()),
        };
        let role = Grants::from(Role::Admin);
        settings::upsert_over(&pool, 1, SERVICE, ADMIN, role, &u, was)
            .await
            .unwrap()
            .is_some()
    };
    assert!(!over(&b, Some(&a)).await, "no row to replace");
    assert_eq!(now_stored(&pool).await, Value::Null);
    assert!(over(&a, None).await);
    assert!(!over(&b, None).await, "a row came first");
    assert!(over(&b, Some(&a)).await);
    assert!(!over(&c, Some(&a)).await, "changed since");
    assert_eq!(now_stored(&pool).await, b);
}
