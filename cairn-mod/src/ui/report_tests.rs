//! The report detail: header, timeline and its forms, Escalate and
//! Re-open by status, claim and unclaim (an admin for a member, any member's
//! unclaim, the former-member mark), the viewer claim (never made by the
//! `GET`; a failure shows nothing), the viewers line, reassign, previous and
//! next, strict access as `getReport`, CSRF refusals, and a kryphocron
//! post shown decoded on the report screen with its note warnings.

use chrono::{Duration, SubsecRound, Utc};
use serde_json::json;
use sqlx::PgPool;

use super::report::{NOTE_WARNING, PUBLIC_NOTE_WARNING};
use super::reports_tests::{ADMIN, MODERATOR, RUDE, TRIAGE, env, queue, signed_in_as};
use crate::auth::roles::Role;
use crate::testing::fixtures::{ReportFixture, TestSubject, VersionFixture};

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

async fn status_of(pool: &PgPool, id: i64) -> String {
    sqlx::query_scalar("SELECT status FROM report WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The text of the form whose class is `class`, or empty.
fn form<'a>(page: &'a str, class: &str) -> &'a str {
    let Some(at) = page.find(&format!("class=\"{class}\"")) else {
        return "";
    };
    let end = page[at..].find("</form>").map_or(page.len(), |e| at + e);
    &page[at..end]
}

fn path(id: i64, rest: &str) -> String {
    format!("/ui/reports/{id}{rest}")
}

#[crate::testing::cairn_test]
async fn the_detail_shows_the_report_and_its_timeline(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let q = queue(&pool, "Rude queue", false).await;
    let post = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
    let (id, ev) = ReportFixture {
        is_muted: true,
        ..ReportFixture::new(&post)
            .reason(RUDE)
            .status("queued")
            .queue(q)
    }
    .insert(&pool)
    .await;
    sqlx::query("UPDATE moderation_event SET comment = 'this is rude' WHERE id = $1")
        .bind(ev)
        .execute(&pool)
        .await
        .unwrap();
    let (status, html) = e.get(&path(id, ""), &t).await;
    assert_eq!(status, 200, "{html}");
    for want in [
        &format!("Report {id}"),
        "class=\"badge reason\">tools.ozone.report.defs#reasonRude<",
        "class=\"badge status\">queued<",
        "class=\"badge priority\">priority <",
        "class=\"badge muted\">muted<",
        "class=\"badge queue\">Rude queue<",
        "Reported by did:plc:reporterzaaaaaaaaaaaaaaa",
        "<blockquote class=\"reporter-comment\">this is rude</blockquote>",
        "id=\"subject-panel\"",
        "No activity.",
        "Not claimed.",
    ] {
        assert!(html.contains(want), "{want}: {html}");
    }
    assert!(!html.contains("badge automated"));
    // A queued report: neither Escalate nor Re-open (as the stock UI).
    assert!(form(&html, "escalate-form").is_empty());
    assert!(form(&html, "reopen-form").is_empty());
    assert!(!form(&html, "reassign-form").is_empty());

    // An internal and a public note; the timeline lists them newest first.
    let (s, loc, _) = e
        .post(
            &path(id, "/activity"),
            &t,
            &[
                ("csrf", &t.csrf),
                ("kind", "note"),
                ("internal_note", "first look"),
                ("back", "status=queued"),
            ],
        )
        .await;
    assert_eq!(s, 303);
    assert_eq!(loc, format!("/ui/reports/{id}?status=queued"));
    let (s, _, _) = e
        .post(
            &path(id, "/activity"),
            &t,
            &[
                ("csrf", &t.csrf),
                ("kind", "note"),
                ("public_note", "thanks"),
            ],
        )
        .await;
    assert_eq!(s, 303);
    // An empty note is refused and writes nothing.
    let (s, _, _) = e
        .post(
            &path(id, "/activity"),
            &t,
            &[("csrf", &t.csrf), ("kind", "note"), ("internal_note", " ")],
        )
        .await;
    assert_eq!(s, 400);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM report_activity").await,
        2
    );
    let (_, html) = e.get(&path(id, ""), &t).await;
    let first = html.find("Public: thanks").expect("public note");
    let second = html.find("Internal: first look").expect("internal note");
    assert!(first < second, "newest first");
    assert_eq!(html.matches("class=\"activity\"").count(), 2);
    assert_eq!(status_of(&pool, id).await, "queued", "notes change nothing");
}

#[crate::testing::cairn_test]
async fn escalate_and_reopen_follow_the_state_machine(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let post = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
    let (id, _) = ReportFixture::new(&post).insert(&pool).await;
    let (_, html) = e.get(&path(id, ""), &t).await;
    assert!(!form(&html, "escalate-form").is_empty(), "open: Escalate");
    assert!(form(&html, "reopen-form").is_empty());
    let (s, _, _) = e
        .post(
            &path(id, "/activity"),
            &t,
            &[
                ("csrf", &t.csrf),
                ("kind", "escalate"),
                ("internal_note", "needs a lead"),
            ],
        )
        .await;
    assert_eq!(s, 303);
    assert_eq!(status_of(&pool, id).await, "escalated");
    let (_, html) = e.get(&path(id, ""), &t).await;
    assert!(form(&html, "escalate-form").is_empty(), "escalated: none");
    assert!(html.contains("<strong>escalation</strong> (open → escalated)"));
    assert!(html.contains("Internal: needs a lead"));
    // A refused transition answers its name and writes nothing.
    let (s, _, body) = e
        .post(
            &path(id, "/activity"),
            &t,
            &[("csrf", &t.csrf), ("kind", "escalate")],
        )
        .await;
    assert_eq!(s, 400);
    assert!(body.contains("AlreadyInTargetState"), "{body}");
    sqlx::query("UPDATE report SET status = 'closed' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    let (_, html) = e.get(&path(id, ""), &t).await;
    assert!(!form(&html, "reopen-form").is_empty(), "closed: Re-open");
    assert!(form(&html, "escalate-form").is_empty());
    assert!(
        form(&html, "reassign-form").is_empty(),
        "no reassign when closed"
    );
    let (s, _, _) = e
        .post(
            &path(id, "/activity"),
            &t,
            &[("csrf", &t.csrf), ("kind", "reopen")],
        )
        .await;
    assert_eq!(s, 303);
    assert_eq!(status_of(&pool, id).await, "open");
    // An assigned report can be escalated.
    let (assigned, _) = ReportFixture::new(&post)
        .status("assigned")
        .insert(&pool)
        .await;
    let (_, html) = e.get(&path(assigned, ""), &t).await;
    assert!(!form(&html, "escalate-form").is_empty());
}

#[crate::testing::cairn_test]
async fn claims_from_the_detail(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let post = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
    let (id, _) = ReportFixture::new(&post).insert(&pool).await;
    // No member select below admin.
    let (_, html) = e.get(&path(id, ""), &t).await;
    assert!(!form(&html, "claim-form").is_empty());
    assert!(!form(&html, "claim-form").contains("name=\"did\""));
    // Without the CSRF token: refused, nothing written.
    let (s, _, _) = e.post(&path(id, "/claim"), &t, &[]).await;
    assert_eq!(s, 403);
    let (s, _, _) = e.post(&path(id, "/claim"), &t, &[("csrf", "forged")]).await;
    assert_eq!(s, 403);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderator_assignment").await,
        0
    );
    // A non-admin's claim for another member is refused (403), no row.
    let (s, _, body) = e
        .post(
            &path(id, "/claim"),
            &t,
            &[("csrf", &t.csrf), ("did", MODERATOR)],
        )
        .await;
    assert_eq!(s, 403, "{body}");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderator_assignment").await,
        0
    );
    // The member's own permanent claim: assigned, with its activity.
    let (s, _, _) = e.post(&path(id, "/claim"), &t, &[("csrf", &t.csrf)]).await;
    assert_eq!(s, 303);
    assert_eq!(status_of(&pool, id).await, "assigned");
    let (_, html) = e.get(&path(id, ""), &m).await;
    assert!(html.contains(&format!("Claimed by {TRIAGE}")));
    assert!(!html.contains("former member"));
    assert!(
        !form(&html, "unclaim-form").is_empty(),
        "anyone may unclaim"
    );
    // Another member's unclaim of it.
    let (s, _, _) = e
        .post(&path(id, "/unclaim"), &m, &[("csrf", &m.csrf)])
        .await;
    assert_eq!(s, 303);
    assert_eq!(status_of(&pool, id).await, "open");
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM moderator_assignment WHERE end_at IS NULL"
        )
        .await,
        0
    );
    // Unclaiming again: nothing to unclaim.
    let (s, _, body) = e
        .post(&path(id, "/unclaim"), &m, &[("csrf", &m.csrf)])
        .await;
    assert_eq!(s, 400);
    assert!(body.contains("InvalidAssignment"));
    // An admin picks a member.
    let (_, html) = e.get(&path(id, ""), &a).await;
    assert!(form(&html, "claim-form").contains(&format!("<option value=\"{MODERATOR}\"")));
    let (s, _, _) = e
        .post(
            &path(id, "/claim"),
            &a,
            &[("csrf", &a.csrf), ("did", MODERATOR)],
        )
        .await;
    assert_eq!(s, 303);
    let by: String = sqlx::query_scalar("SELECT assigned_to FROM report WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(by, MODERATOR);
    // Once the assignee is no longer an active member, the claim is
    // marked, and still offered for unclaiming.
    sqlx::query("UPDATE member SET disabled = true WHERE did = $1")
        .bind(MODERATOR)
        .execute(&pool)
        .await
        .unwrap();
    let (_, html) = e.get(&path(id, ""), &t).await;
    assert!(html.contains("(claimed by a former member)"), "{html}");
    assert!(!form(&html, "unclaim-form").is_empty());
}

#[crate::testing::cairn_test]
async fn the_viewer_claim_is_a_post_after_load_and_fails_silently(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let post = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
    let (id, _) = ReportFixture::new(&post).insert(&pool).await;
    // The GET makes no claim; the page asks for one by htmx after load.
    let (_, html) = e.get(&path(id, ""), &t).await;
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderator_assignment").await,
        0
    );
    assert!(
        html.contains(&format!(
            "<form hx-post=\"/ui/reports/{id}/view\" hx-trigger=\"load\" hx-target=\"this\" \
             hx-swap=\"none\" hx-headers='{{\"X-Cairn-Live\":\"0\"}}' class=\"viewer-claim\">"
        )),
        "{html}"
    );
    let viewer = form(&html, "viewer-claim");
    assert!(viewer.contains(&format!("value=\"{}\"", t.csrf)));
    assert!(html.contains("No other member is viewing this report."));
    // Without the token: refused, no row.
    let (s, _, _) = e.post(&path(id, "/view"), &t, &[]).await;
    assert_eq!(s, 403);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderator_assignment").await,
        0
    );
    // With it: a temporary claim, no activity, no status change.
    let (s, _, body) = e.post(&path(id, "/view"), &t, &[("csrf", &t.csrf)]).await;
    assert_eq!((s, body.as_str()), (204, ""));
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM moderator_assignment WHERE end_at > clock_timestamp()"
        )
        .await,
        1
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM report_activity").await,
        0
    );
    assert_eq!(status_of(&pool, id).await, "open");
    // The other member sees the viewer, on the page and in the poll.
    let (_, html) = e.get(&path(id, ""), &m).await;
    assert!(html.contains(&format!(
        "Also viewing: <span class=\"viewer\">{TRIAGE}</span>"
    )));
    assert!(html.contains(&format!(
        "hx-get=\"/ui/reports/{id}/viewers\" hx-trigger=\"every 30s\""
    )));
    let (s, partial) = e.get(&path(id, "/viewers"), &m).await;
    assert_eq!(s, 200);
    assert!(partial.starts_with("<p id=\"viewers\""), "{partial}");
    assert!(partial.contains(TRIAGE));
    let (_, own) = e.get(&path(id, "/viewers"), &t).await;
    assert!(own.contains("No other member"), "not one's own claim");
    // The other member's viewer claim fails (AlreadyAssigned): still 204,
    // empty, nothing written.
    let (s, _, body) = e.post(&path(id, "/view"), &m, &[("csrf", &m.csrf)]).await;
    assert_eq!((s, body.as_str()), (204, ""));
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderator_assignment").await,
        1
    );
    // A missing report (InvalidAssignment): the same.
    let (s, _, body) = e
        .post(&path(id + 1000, "/view"), &m, &[("csrf", &m.csrf)])
        .await;
    assert_eq!((s, body.as_str()), (204, ""));
}

#[crate::testing::cairn_test]
async fn reassign_and_previous_next(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let q = queue(&pool, "Spam queue", false).await;
    let strict = queue(&pool, "Strict queue", true).await;
    let post = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
    let base = Utc::now().trunc_subsecs(0) - Duration::hours(3);
    let mut ids = Vec::new();
    for h in 0..3 {
        let (id, _) = ReportFixture {
            created_at: Some(base + Duration::hours(h)),
            ..ReportFixture::new(&post)
        }
        .insert(&pool)
        .await;
        ids.push(id);
    }
    // The list is newest first: ids[2], ids[1], ids[0].
    let (_, html) = e.get(&path(ids[1], "?subject_type=record"), &t).await;
    assert!(html.contains(&format!(
        "class=\"prev\" href=\"/ui/reports/{}?subject_type=record\"",
        ids[2]
    )));
    assert!(html.contains(&format!(
        "class=\"next\" href=\"/ui/reports/{}?subject_type=record\"",
        ids[0]
    )));
    assert!(html.contains("class=\"list\" href=\"/ui/reports?subject_type=record\""));
    let (_, first) = e.get(&path(ids[2], ""), &t).await;
    assert!(!first.contains("class=\"prev\""));
    let (_, last) = e.get(&path(ids[0], ""), &t).await;
    assert!(!last.contains("class=\"next\""));
    // The move offers visible queues and Unmatched; a strict queue is not
    // offered to triage.
    let moves = form(&html, "reassign-form");
    assert!(moves.contains(&format!("<option value=\"{q}\">Spam queue</option>")));
    assert!(!moves.contains("Strict queue"));
    assert!(!moves.contains("value=\"-1\""), "already unmatched");
    let (s, loc, _) = e
        .post(
            &path(ids[1], "/reassign"),
            &t,
            &[
                ("csrf", &t.csrf),
                ("queue", &q.to_string()),
                ("comment", "spam it is"),
                ("back", "subject_type=record"),
            ],
        )
        .await;
    assert_eq!(s, 303);
    assert_eq!(loc, format!("/ui/reports/{}?subject_type=record", ids[1]));
    assert_eq!(status_of(&pool, ids[1]).await, "queued");
    let (_, html) = e.get(&path(ids[1], ""), &t).await;
    assert!(html.contains("<strong>queue</strong> (open → queued)"));
    assert!(html.contains("Internal: spam it is"));
    assert!(form(&html, "reassign-form").contains("value=\"-1\""));
    // Moving it where it is: the backend's refusal.
    let (s, _, body) = e
        .post(
            &path(ids[1], "/reassign"),
            &t,
            &[("csrf", &t.csrf), ("queue", &q.to_string())],
        )
        .await;
    assert_eq!(s, 400);
    assert!(body.contains("AlreadyInTargetQueue"), "{body}");
    // A report in a strict queue hidden from triage is not found, as
    // getReport answers; an admin opens it.
    let (hidden, _) = ReportFixture::new(&post)
        .status("queued")
        .queue(strict)
        .insert(&pool)
        .await;
    let (s, body) = e.get(&path(hidden, ""), &t).await;
    assert_eq!(s, 400);
    assert!(body.contains("Report not found"));
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let (s, _) = e.get(&path(hidden, ""), &a).await;
    assert_eq!(s, 200);
    // Signed out: to the sign-in page.
    let r = e.http.get(e.url(&path(hidden, ""))).send().await.unwrap();
    assert_eq!(r.status(), 303);
}

/// The report screen shows a kryphocron post decoded,
/// also for a report in a strict queue, with no reveal and no audit row;
/// its note inputs carry the note warnings for every member; an account's
/// report names none of its other kryphocron posts.
#[crate::testing::cairn_test]
async fn the_report_screen_shows_kryphocron_posts_decoded_with_the_note_warnings(pool: PgPool) {
    use super::kryphocron_tests::{MARK_TEXT, post, sign_in, stored, views};
    let e = super::kryphocron_tests::env(&pool).await;
    let author = crate::intake::tests::AUTHOR;
    let strict = queue(&pool, "Strict queue", true).await;
    let (cid, block) = stored(&post("3kr1", json!({})));
    let subject = TestSubject::kryphocron_post(author, "3kr1");
    VersionFixture::new(&subject, &cid)
        .value(block)
        .insert(&pool)
        .await;
    let (id, _) = ReportFixture::new(&subject)
        .status("queued")
        .queue(strict)
        .insert(&pool)
        .await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    // A member of the strict queue opens it.
    sqlx::query(
        "INSERT INTO moderator_assignment (did, queue_id, start_at)
         VALUES ($1, $2, clock_timestamp() - interval '1 minute')",
    )
    .bind(MODERATOR)
    .bind(strict)
    .execute(&pool)
    .await
    .unwrap();
    let (s, html) = e.get(&m.0, &path(id, ""), &[]).await;
    assert_eq!(s, 200, "{html}");
    assert!(html.contains(MARK_TEXT), "decoded on the card: {html}");
    assert!(!html.contains("reveal-held") && !html.contains("Rationale"));
    // A queued report: the internal note, the public note (whose warning
    // begins with the same words) and the routing comment.
    assert_eq!(html.matches(NOTE_WARNING).count(), 3, "{html}");
    assert_eq!(html.matches(PUBLIC_NOTE_WARNING).count(), 1);
    for class in ["note-form", "reassign-form", "public-note-form"] {
        let f = form(&html, class);
        assert!(f.contains("class=\"note-warning\""), "{class}: {f}");
    }
    assert!(form(&html, "public-note-form").contains(PUBLIC_NOTE_WARNING));
    assert!(!form(&html, "note-form").contains("reporter may be shown"));
    // Every member sees the same, with no row written.
    let admin = sign_in(&pool, ADMIN, Role::Admin).await;
    let (_, html) = e.get(&admin.0, &path(id, ""), &[]).await;
    assert!(html.contains(MARK_TEXT));
    assert!(html.contains(NOTE_WARNING));
    assert!(views(&pool).await.is_empty());

    // An account's report shows no post of the account's.
    let (acct, _) = ReportFixture::new(&TestSubject::account(author))
        .insert(&pool)
        .await;
    let (cid2, block2) = stored(&post("3kr2", json!({})));
    VersionFixture::new(&TestSubject::kryphocron_post(author, "3kr2"), &cid2)
        .value(block2)
        .insert(&pool)
        .await;
    let t = sign_in(&pool, TRIAGE, Role::Triage).await;
    let (s, html) = e.get(&t.0, &path(acct, ""), &[]).await;
    assert_eq!(s, 200);
    assert!(!html.contains(MARK_TEXT), "{html}");
    assert!(!html.contains("3kr1") && !html.contains("3kr2"), "{html}");
    assert!(!html.contains("kryphocron-posts"), "{html}");
    assert!(views(&pool).await.is_empty());
}

/// A role of the operator's holding `cases.view` alone, given to `did`.
async fn view_only(pool: &PgPool, did: &str) {
    let role: i64 = sqlx::query_scalar(
        "INSERT INTO role (name, rank, permissions, ozone_token, built_in, created_at, updated_at,
                           updated_by)
         VALUES ('Readers', (SELECT max(rank) + 1 FROM role), '{cases.view}',
                 'tools.ozone.team.defs#roleTriage', NULL, clock_timestamp(), clock_timestamp(),
                 'operator')
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query("UPDATE member_role SET role_id = $1 WHERE member_did = $2")
        .bind(role)
        .bind(did)
        .execute(pool)
        .await
        .unwrap();
}

/// A member without `cases.triage` (a verifier; a role with `cases.view`
/// alone) reads a report, is offered none of the forms that write to its
/// ticket, and every one posted anyway is refused with nothing written.
#[crate::testing::cairn_test]
async fn a_member_without_triage_reads_a_report_and_changes_nothing(pool: PgPool) {
    let e = env(&pool, false).await;
    let q = queue(&pool, "Spam queue", false).await;
    let post = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
    let (open, _) = ReportFixture::new(&post).insert(&pool).await;
    let (closed, _) = ReportFixture::new(&post)
        .status("closed")
        .insert(&pool)
        .await;
    let verifier = signed_in_as(&pool, "did:plc:reportsverifierzaaaaaaaa", Role::Verifier).await;
    let viewer = "did:plc:reportsreaderzaaaaaaaaaa";
    let reader = signed_in_as(&pool, viewer, Role::Triage).await;
    view_only(&pool, viewer).await;
    let to = q.to_string();
    for who in [&verifier, &reader] {
        for id in [open, closed] {
            let (s, html) = e.get(&path(id, ""), who).await;
            assert_eq!(s, 200, "{html}");
            assert!(html.contains("Not claimed."));
            for class in [
                "claim-form",
                "unclaim-form",
                "viewer-claim",
                "note-form",
                "public-note-form",
                "escalate-form",
                "reopen-form",
                "no-action-form",
                "reassign-form",
            ] {
                assert!(form(&html, class).is_empty(), "{class} is offered");
            }
        }
        type Post<'a> = (i64, &'a str, &'a [(&'a str, &'a str)]);
        let posts: [Post<'_>; 8] = [
            (open, "/claim", &[]),
            (open, "/unclaim", &[]),
            (
                open,
                "/activity",
                &[("kind", "note"), ("internal_note", "x")],
            ),
            (open, "/activity", &[("kind", "note"), ("public_note", "x")]),
            (open, "/activity", &[("kind", "escalate")]),
            (closed, "/activity", &[("kind", "reopen")]),
            (open, "/no-action", &[("scope", "this")]),
            (open, "/reassign", &[("queue", &to)]),
        ];
        for (id, rest, fields) in posts {
            let mut f = vec![("csrf", who.csrf.as_str())];
            f.extend_from_slice(fields);
            let (s, _, body) = e.post(&path(id, rest), who, &f).await;
            assert_eq!(s, 403, "{rest} {fields:?}: {body}");
            assert!(body.contains("cases.triage"), "{rest}: {body}");
        }
        // The viewer's own claim is not made, and shows nothing.
        let (s, _, body) = e
            .post(&path(open, "/view"), who, &[("csrf", &who.csrf)])
            .await;
        assert_eq!((s, body.as_str()), (204, ""));
    }
    for table in ["report_activity", "moderator_assignment"] {
        assert_eq!(
            count(&pool, &format!("SELECT count(*) FROM {table}")).await,
            0,
            "{table}"
        );
    }
    assert_eq!(status_of(&pool, open).await, "open");
    assert_eq!(status_of(&pool, closed).await, "closed");
}

/// The viewers line of a report in a strict queue is refused to a member
/// the queue is hidden from, as the report itself is.
#[crate::testing::cairn_test]
async fn the_viewers_of_a_hidden_queues_report_are_not_shown(pool: PgPool) {
    let e = env(&pool, false).await;
    let strict = queue(&pool, "Strict queue", true).await;
    let (id, _) = ReportFixture::new(&TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa"))
        .status("queued")
        .queue(strict)
        .insert(&pool)
        .await;
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let (s, _, _) = e.post(&path(id, "/view"), &a, &[("csrf", &a.csrf)]).await;
    assert_eq!(s, 204);
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let (s, body) = e.get(&path(id, "/viewers"), &t).await;
    assert_eq!(s, 400);
    assert!(
        body.contains("Report not found") && !body.contains(ADMIN),
        "{body}"
    );
    let m = signed_in_as(&pool, "did:plc:otheradminzaaaaaaaaaaaaa", Role::Admin).await;
    let (s, body) = e.get(&path(id, "/viewers"), &m).await;
    assert_eq!(s, 200);
    assert!(body.contains(ADMIN), "{body}");
}
