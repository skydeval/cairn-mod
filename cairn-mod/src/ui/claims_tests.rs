//! "Claimed by" and ticket status on the Queue and subject screens: the Queue
//! screen lists the permanent assignees of a subject's non-closed tickets,
//! a former member's marked; the subject screen's report list shows each
//! report's ticket status, queue and claim, linking to its detail.

use sqlx::PgPool;

use super::reports_tests::{MODERATOR, TRIAGE, env, queue, signed_in_as};
use crate::auth::roles::{Role, add_member};
use crate::testing::fixtures::{ReportFixture, TestSubject};

const LEAVER: &str = "did:plc:claimsleaverzaaaaaaaaaaa";

async fn open_status(pool: &PgPool, s: &TestSubject) {
    sqlx::query(
        "INSERT INTO moderation_subject_status
             (did, record_path, review_state, last_reported_at, created_at, updated_at)
         VALUES ($1, $2, 'open', clock_timestamp(), clock_timestamp(), clock_timestamp())",
    )
    .bind(&s.did)
    .bind(&s.record_path)
    .execute(pool)
    .await
    .unwrap();
}

/// Each Queue card's subject with its "claimed by" fact (empty when none).
fn claimed(html: &str) -> Vec<(String, String)> {
    html.split("data-subject=\"")
        .skip(1)
        .map(|card| {
            let subject = card.split('"').next().unwrap().replace("&#x2f;", "/");
            let by = card
                .split("<span class=\"fact claimed\">")
                .nth(1)
                .map_or("", |f| f.split("</span>").next().unwrap());
            (subject, by.to_owned())
        })
        .collect()
}

async fn assigned(pool: &PgPool, s: &TestSubject, status: &'static str, who: &str) -> i64 {
    ReportFixture {
        assigned_to: Some(who.to_owned()),
        ..ReportFixture::new(s).status(status)
    }
    .insert(pool)
    .await
    .0
}

#[crate::testing::cairn_test]
async fn the_queue_lists_who_claimed_each_subjects_open_tickets(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    add_member(&pool, MODERATOR, Role::Moderator).await.unwrap();
    add_member(&pool, LEAVER, Role::Moderator).await.unwrap();
    sqlx::query("UPDATE member SET disabled = true WHERE did = $1")
        .bind(LEAVER)
        .execute(&pool)
        .await
        .unwrap();
    let a = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
    let b = TestSubject::account("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa");
    let c = TestSubject::account("did:plc:czaaaaaaaaaaaaaaaaaaaaaa");
    for s in [&a, &b, &c] {
        open_status(&pool, s).await;
    }
    // a: an assigned and an escalated claimed ticket, a closed one by
    // someone else (left out), an open unclaimed one.
    assigned(&pool, &a, "assigned", MODERATOR).await;
    assigned(&pool, &a, "escalated", LEAVER).await;
    assigned(&pool, &a, "closed", "did:plc:closedclaimzaaaaaaaaaaaa").await;
    ReportFixture::new(&a).insert(&pool).await;
    // b: a queued ticket claimed by the moderator, twice: listed once.
    assigned(&pool, &b, "queued", MODERATOR).await;
    assigned(&pool, &b, "open", MODERATOR).await;
    // c: nothing claimed. A claim on c's record is not c's.
    ReportFixture::new(&c).insert(&pool).await;
    assigned(
        &pool,
        &TestSubject::public_post("did:plc:czaaaaaaaaaaaaaaaaaaaaaa", "9"),
        "assigned",
        MODERATOR,
    )
    .await;
    let (s, html) = e.get("/ui/queue", &t).await;
    assert_eq!(s, 200, "{html}");
    let mut rows = claimed(&html);
    rows.sort();
    assert_eq!(
        rows,
        [
            (
                a.uri_or_did(),
                format!("{LEAVER} (former member), {MODERATOR}")
            ),
            (
                "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                MODERATOR.to_owned()
            ),
            ("did:plc:czaaaaaaaaaaaaaaaaaaaaaa".to_owned(), String::new()),
        ]
    );
}

#[crate::testing::cairn_test]
async fn the_subject_screen_shows_each_reports_ticket(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    add_member(&pool, LEAVER, Role::Moderator).await.unwrap();
    sqlx::query("UPDATE member SET disabled = true WHERE did = $1")
        .bind(LEAVER)
        .execute(&pool)
        .await
        .unwrap();
    let q = queue(&pool, "Spam queue", false).await;
    let post = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
    let (open, _) = ReportFixture::new(&post).insert(&pool).await;
    let (queued, _) = ReportFixture::new(&post)
        .status("queued")
        .queue(q)
        .insert(&pool)
        .await;
    let claimed = assigned(&pool, &post, "assigned", LEAVER).await;
    let (closed, _) = ReportFixture::new(&post)
        .status("closed")
        .insert(&pool)
        .await;
    let path = format!(
        "/ui/subject?subject={}",
        url::form_urlencoded::byte_serialize(post.uri_or_did().as_bytes()).collect::<String>()
    );
    let (s, html) = e.get(&path, &t).await;
    assert_eq!(s, 200, "{html}");
    for (id, rest) in [
        (open, "open</span>, Unmatched".to_owned()),
        (queued, "queued</span>, Spam queue".to_owned()),
        (
            claimed,
            format!("assigned</span>, Unmatched, claimed by {LEAVER} (former member)"),
        ),
        (closed, "closed</span>, Unmatched".to_owned()),
    ] {
        let want = format!(
            "<a class=\"ticket\" href=\"/ui/reports/{id}\">ticket {id}</a>: <span class=\"ticket-status\">{rest}"
        );
        assert!(html.contains(&want), "{want}\n{html}");
    }
    assert_eq!(html.matches("class=\"ticket\"").count(), 4);
}
