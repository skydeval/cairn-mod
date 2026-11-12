//! The Queues screen: role-gated controls (triage sees the list
//! only), the D2 marks following the effective mode, and every form posting
//! through the queue service functions with CSRF.

use sqlx::PgPool;

use super::queues::{NOT_ADMITTED, admitted, collection_options};
use super::reports_tests::{ADMIN, MODERATOR, SPAM, TRIAGE, env, env_in, queue, signed_in_as};
use crate::auth::roles::Role;
use crate::config::Mode;
use crate::testing::fixtures::{ReportFixture, TestSubject};

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

fn form<'a>(page: &'a str, class: &str) -> &'a str {
    let Some(at) = page.find(&format!("class=\"{class}\"")) else {
        return "";
    };
    let end = page[at..].find("</form>").map_or(page.len(), |e| at + e);
    &page[at..end]
}

#[test]
fn the_d2_marks_follow_the_effective_mode() {
    let pp = "tools.kryphocron.feed.postPrivate";
    let post = "app.bsky.feed.post";
    assert!(admitted(Some(Mode::KryphocronOnly), pp));
    assert!(!admitted(Some(Mode::KryphocronOnly), post));
    assert!(admitted(Some(Mode::Community), post));
    assert!(admitted(Some(Mode::Full), post));
    assert!(
        !admitted(Some(Mode::Full), "com.example.thing"),
        "not moderable"
    );
    assert!(admitted(None, post), "unscoped: nothing to judge by");
    let marks: Vec<(&str, &str)> = collection_options(Some(Mode::KryphocronOnly))
        .iter()
        .map(|c| (c.nsid, c.mark))
        .collect();
    assert_eq!(marks[0], (pp, ""));
    assert!(marks[1..].iter().all(|(_, m)| *m == NOT_ADMITTED));
    assert!(
        collection_options(Some(Mode::Community))
            .iter()
            .all(|c| c.mark.is_empty())
    );
}

/// D2 on the screen: in `kryphocron_only` the picker marks every public
/// collection and a listed queue on one carries the mark; the queue keeps
/// its enabled state. In `community` nothing is marked.
#[crate::testing::cairn_test]
async fn the_screen_marks_collections_outside_the_mode(pool: PgPool) {
    let q = queue(&pool, "Posts", false).await;
    sqlx::query("UPDATE report_queue SET collection = 'app.bsky.feed.post' WHERE id = $1")
        .bind(q)
        .execute(&pool)
        .await
        .unwrap();
    let narrow = env_in(&pool, Mode::KryphocronOnly).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let (_, html) = narrow.get("/ui/queues", &m).await;
    assert!(
        html.contains(&format!(
            "<dd class=\"collection\">app.bsky.feed.post <span class=\"not-admitted\">({NOT_ADMITTED})</span></dd>"
        )),
        "{html}"
    );
    let create = form(&html, "create-form");
    assert!(create.contains(&format!(
        "<option value=\"app.bsky.feed.post\">app.bsky.feed.post ({NOT_ADMITTED})</option>"
    )));
    assert!(create.contains(
        "<option value=\"tools.kryphocron.feed.postPrivate\">tools.kryphocron.feed.postPrivate</option>"
    ));
    assert!(
        !html.contains("class=\"disabled\""),
        "never disabled by a mode"
    );
    let wide = env_in(&pool, Mode::Community).await;
    let (_, html) = wide.get("/ui/queues", &m).await;
    assert!(!html.contains(NOT_ADMITTED));
}

#[crate::testing::cairn_test]
async fn triage_sees_the_list_only(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let q = queue(&pool, "Spam queue", false).await;
    queue(&pool, "Strict queue", true).await;
    sqlx::query("UPDATE report_queue SET collection = 'app.bsky.feed.post', reporter_tags = '{trusted}' WHERE id = $1")
        .bind(q)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO moderator_assignment (did, queue_id, start_at)
         VALUES ($1, $2, clock_timestamp() - interval '1 minute')",
    )
    .bind(MODERATOR)
    .bind(q)
    .execute(&pool)
    .await
    .unwrap();
    crate::auth::roles::add_member(&pool, MODERATOR, Role::Moderator)
        .await
        .unwrap();
    let (s, html) = e.get("/ui/queues", &t).await;
    assert_eq!(s, 200, "{html}");
    assert!(html.contains("Spam queue"));
    assert!(!html.contains("Strict queue"), "hidden by strict access");
    assert!(html.contains("app.bsky.feed.post"));
    assert!(html.contains(SPAM) && html.contains("trusted"));
    assert!(html.contains(&format!("<li class=\"queue-member\">{MODERATOR}")));
    for f in [
        "create-form",
        "edit-form",
        "enable-form",
        "delete-form",
        "route-form",
        "join-form",
        "leave-form",
        "add-member",
        "remove-member",
    ] {
        assert!(form(&html, f).is_empty(), "triage gets no {f}");
    }
    // Posting anyway is refused by the service layer, nothing written.
    let (s, _, _) = e
        .post(
            "/ui/queues/create",
            &t,
            &[
                ("csrf", &t.csrf),
                ("name", "Mine"),
                ("subject_type", "account"),
            ],
        )
        .await;
    assert_eq!(s, 401);
    let (s, _, _) = e
        .post(
            "/ui/queues/join",
            &t,
            &[("csrf", &t.csrf), ("queue", &q.to_string())],
        )
        .await;
    assert_eq!(s, 403);
    assert_eq!(count(&pool, "SELECT count(*) FROM report_queue").await, 2);
    // An admin sees the strict queue.
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let (_, html) = e.get("/ui/queues", &a).await;
    assert!(html.contains("Strict queue"));
}

#[crate::testing::cairn_test]
async fn a_moderator_manages_queues_through_the_service_layer(pool: PgPool) {
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let (_, html) = e.get("/ui/queues", &m).await;
    // The picker offers the moderable collections; the env is unscoped, so
    // none is marked.
    let create = form(&html, "create-form");
    assert!(create.contains("value=\"tools.kryphocron.feed.postPrivate\""));
    assert!(create.contains("value=\"app.bsky.graph.starterpack\""));
    assert!(!create.contains(NOT_ADMITTED));
    assert!(!create.contains("name=\"strict\""), "strict is an admin's");
    // Without the CSRF token: refused, nothing written.
    let (s, _, _) = e
        .post(
            "/ui/queues/create",
            &m,
            &[("name", "Spam"), ("subject_type", "record")],
        )
        .await;
    assert_eq!(s, 403);
    assert_eq!(count(&pool, "SELECT count(*) FROM report_queue").await, 0);
    // Create.
    let (s, loc, body) = e
        .post(
            "/ui/queues/create",
            &m,
            &[
                ("csrf", &m.csrf),
                ("name", "Spam"),
                ("subject_type", "record"),
                ("collection", "app.bsky.feed.post"),
                ("report_types", SPAM),
                ("recommended_labels", "spam, scam"),
            ],
        )
        .await;
    assert_eq!(s, 303, "{body}");
    type Created = (i32, Vec<String>, Vec<String>, Option<String>, bool);
    let (id, types, labels, collection, enabled): Created = sqlx::query_as(
        "SELECT id, report_types, recommended_labels, collection, enabled
         FROM report_queue WHERE name = 'Spam'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    // Without script, the new queue's card.
    assert_eq!(loc, format!("/ui/queues#queue-{id}"));
    assert_eq!(types, [SPAM]);
    assert_eq!(labels, ["spam", "scam"]);
    assert_eq!(collection.as_deref(), Some("app.bsky.feed.post"));
    assert!(enabled);
    // The service layer's checks: a duplicate name conflicts; strict is
    // refused to a moderator.
    let (s, _, body) = e
        .post(
            "/ui/queues/create",
            &m,
            &[
                ("csrf", &m.csrf),
                ("name", "Spam"),
                ("subject_type", "account"),
            ],
        )
        .await;
    assert_eq!(s, 400);
    assert!(body.contains("ConflictingQueue"), "{body}");
    let (s, _, _) = e
        .post(
            "/ui/queues/create",
            &m,
            &[
                ("csrf", &m.csrf),
                ("name", "Hidden"),
                ("subject_type", "account"),
                ("strict", "on"),
            ],
        )
        .await;
    assert_eq!(s, 401);
    let qs = id.to_string();
    // Edit, disable, enable.
    let (s, _, _) = e
        .post(
            "/ui/queues/update",
            &m,
            &[
                ("csrf", &m.csrf),
                ("queue", &qs),
                ("name", "Spam posts"),
                ("description", "spam"),
            ],
        )
        .await;
    assert_eq!(s, 303);
    let (s, _, _) = e
        .post(
            "/ui/queues/update",
            &m,
            &[("csrf", &m.csrf), ("queue", &qs), ("enabled", "false")],
        )
        .await;
    assert_eq!(s, 303);
    let (name, enabled): (String, bool) =
        sqlx::query_as("SELECT name, enabled FROM report_queue WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((name.as_str(), enabled), ("Spam posts", false));
    let (_, html) = e.get("/ui/queues", &m).await;
    assert!(html.contains("<span class=\"disabled\">disabled</span>"));
    assert!(
        form(&html, "join-form").is_empty(),
        "no join on a disabled queue"
    );
    let (s, _, _) = e
        .post(
            "/ui/queues/update",
            &m,
            &[("csrf", &m.csrf), ("queue", &qs), ("enabled", "true")],
        )
        .await;
    assert_eq!(s, 303);
    // Join and leave oneself.
    let (_, html) = e.get("/ui/queues", &m).await;
    assert!(!form(&html, "join-form").is_empty());
    let (s, _, _) = e
        .post("/ui/queues/join", &m, &[("csrf", &m.csrf), ("queue", &qs)])
        .await;
    assert_eq!(s, 303);
    let (_, html) = e.get("/ui/queues", &m).await;
    assert!(html.contains(&format!("<li class=\"queue-member\">{MODERATOR}")));
    assert!(!form(&html, "leave-form").is_empty());
    let (s, _, _) = e
        .post("/ui/queues/leave", &m, &[("csrf", &m.csrf), ("queue", &qs)])
        .await;
    assert_eq!(s, 303);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM moderator_assignment WHERE end_at IS NULL"
        )
        .await,
        0
    );
    // Another member's membership is an admin's.
    let (s, _, _) = e
        .post(
            "/ui/queues/join",
            &m,
            &[("csrf", &m.csrf), ("queue", &qs), ("did", TRIAGE)],
        )
        .await;
    assert_eq!(s, 403);
    // Route reports over a range: an unmatched report into the queue.
    let post = TestSubject::public_post("did:plc:a", "1");
    let (rid, _) = ReportFixture::new(&post).insert(&pool).await;
    let (s, _, body) = e
        .post(
            "/ui/queues/route",
            &m,
            &[
                ("csrf", &m.csrf),
                ("start", &rid.to_string()),
                ("end", &rid.to_string()),
            ],
        )
        .await;
    assert_eq!(s, 303, "{body}");
    let (queue_id, status): (i32, String) =
        sqlx::query_as("SELECT queue_id, status FROM report WHERE id = $1")
            .bind(rid)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((queue_id, status.as_str()), (id, "queued"));
    let (s, _, body) = e
        .post(
            "/ui/queues/route",
            &m,
            &[("csrf", &m.csrf), ("start", "1"), ("end", "6000")],
        )
        .await;
    assert_eq!(s, 400);
    assert!(body.contains("OutOfRange"), "{body}");
    // Delete, moving its reports to Unmatched.
    let (s, _, _) = e
        .post(
            "/ui/queues/delete",
            &m,
            &[("csrf", &m.csrf), ("queue", &qs), ("target", "")],
        )
        .await;
    assert_eq!(s, 303);
    let (queue_id, status): (i32, String) =
        sqlx::query_as("SELECT queue_id, status FROM report WHERE id = $1")
            .bind(rid)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (queue_id, status.as_str()),
        (-1, "queued"),
        "status unchanged"
    );
    let (_, html) = e.get("/ui/queues", &m).await;
    assert!(
        !html.contains("Spam posts"),
        "deleted queues are not listed"
    );
}

#[crate::testing::cairn_test]
async fn an_admin_manages_members_and_strict_access(pool: PgPool) {
    let e = env(&pool, false).await;
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    crate::auth::roles::add_member(&pool, MODERATOR, Role::Moderator)
        .await
        .unwrap();
    let (_, html) = e.get("/ui/queues", &a).await;
    assert!(form(&html, "create-form").contains("name=\"strict\""));
    let (s, _, body) = e
        .post(
            "/ui/queues/create",
            &a,
            &[
                ("csrf", &a.csrf),
                ("name", "Strict"),
                ("subject_type", "account"),
                ("strict", "on"),
            ],
        )
        .await;
    assert_eq!(s, 303, "{body}");
    let id: i32 = sqlx::query_scalar("SELECT id FROM report_queue WHERE strict_access")
        .fetch_one(&pool)
        .await
        .unwrap();
    let qs = id.to_string();
    let (_, html) = e.get("/ui/queues", &a).await;
    let add = form(&html, "add-member");
    assert!(
        add.contains(&format!("<option value=\"{MODERATOR}\">")),
        "{add}"
    );
    let (s, _, _) = e
        .post(
            "/ui/queues/join",
            &a,
            &[("csrf", &a.csrf), ("queue", &qs), ("did", MODERATOR)],
        )
        .await;
    assert_eq!(s, 303);
    // The membership makes the strict queue visible to the moderator, who
    // may leave it but gets no join control on a strict queue.
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let (_, html) = e.get("/ui/queues", &m).await;
    assert!(html.contains("Strict"));
    assert!(!form(&html, "leave-form").is_empty());
    let (_, html) = e.get("/ui/queues", &a).await;
    assert!(!form(&html, "remove-member").is_empty());
    let (s, _, _) = e
        .post(
            "/ui/queues/leave",
            &a,
            &[("csrf", &a.csrf), ("queue", &qs), ("did", MODERATOR)],
        )
        .await;
    assert_eq!(s, 303);
    let (_, html) = e.get("/ui/queues", &m).await;
    assert!(!html.contains("Strict"), "hidden again");
    assert!(form(&html, "join-form").is_empty());
    // Strict access off, from the edit form.
    let (s, _, _) = e
        .post(
            "/ui/queues/update",
            &a,
            &[("csrf", &a.csrf), ("queue", &qs), ("strict", "false")],
        )
        .await;
    assert_eq!(s, 303);
    let (_, html) = e.get("/ui/queues", &m).await;
    assert!(html.contains("Strict"));
}
