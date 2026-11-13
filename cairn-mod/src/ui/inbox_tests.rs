//! The inbox preview tab and the appeal on the
//! author's behalf: each section renders, the tab writes
//! nothing and moves no watermark, a private post shows only its clear
//! fields, and the appeal form files as the member in the author's name,
//! with its CSRF check, L23's warning after a reveal and the step-8
//! refusals.

use serde_json::json;
use sqlx::PgPool;

use super::actions::COMMENT_WARNING;
use super::inbox::{AUTHOR_CAN_STILL, FILED_AS_AUTHOR};
use super::reports_tests::{TRIAGE, cbor, env, signed_in_as};
use crate::auth::roles::Role;
use crate::model::events::{Event, EventType, write_event};
use crate::model::subject::Subject;
use crate::testing::fixtures::{ReportFixture, TestSubject, VersionFixture};

const AUTHOR: &str = "did:plc:inboxtabauthor";
const MOD: &str = "did:plc:inboxtabmod";
const GATED: &str = "INBOX-TAB-GATED-TEXT";

async fn write(pool: &PgPool, ev: &Event) -> i64 {
    let mut tx = crate::db::OrderedTx::begin(pool).await.unwrap();
    if let Some(uri) = ev.subject.uri() {
        tx.lock_uri(&uri).await.unwrap();
    }
    let w = write_event(&mut tx, ev).await.unwrap();
    tx.commit().await.unwrap();
    w.event_id
}

fn account() -> Subject {
    Subject::account(AUTHOR).unwrap()
}

fn tab(did: &str) -> String {
    super::inbox::inbox_link(did)
}

#[crate::testing::cairn_test]
async fn the_tab_shows_each_section_and_writes_nothing(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    // A 48-hour suspension, a public post taken down, a private post taken
    // down with a stored snapshot, and a report the author filed, closed.
    let mut s = Event::new(EventType::Takedown, account(), MOD);
    s.duration_in_hours = Some(48);
    write(&pool, &s).await;
    let public = TestSubject::public_post(AUTHOR, "1");
    let mut td = Event::new(
        EventType::Takedown,
        Subject::record(&public.uri().unwrap()).unwrap(),
        MOD,
    );
    td.subject_cid = Some("bafyreitab1".into());
    write(&pool, &td).await;
    let private = TestSubject::private_post(AUTHOR, "p");
    VersionFixture::new(&private, "bafyreitabp")
        .value(cbor(json!({"$type": "tools.kryphocron.feed.postPrivate",
                           "text": GATED, "createdAt": "2026-01-01T00:00:00Z"})))
        .insert(&pool)
        .await;
    let mut tp = Event::new(
        EventType::Takedown,
        Subject::record(&private.uri().unwrap()).unwrap(),
        MOD,
    );
    tp.subject_cid = Some("bafyreitabp".into());
    write(&pool, &tp).await;
    let other = TestSubject::public_post("did:plc:someoneelse", "9");
    let mut f = ReportFixture::new(&other).reason("tools.ozone.report.defs#reasonRudeness");
    f.reporter = AUTHOR.into();
    let (rid, _) = f.insert(&pool).await;

    let before = crate::xrpc::compat_tests::fingerprint(&pool).await;
    let (status, html) = e.get(&tab(AUTHOR), &t).await;
    assert_eq!(status, 200, "{html}");
    for want in [
        "<h2>Standing</h2>",
        "class=\"standing\">atRisk until ",
        "<h2>Actioned subjects</h2>",
        &public.uri().unwrap(),
        "contentRemoved",
        "accountSuspended",
        &private.uri().unwrap(),
        "<dt>createdAt</dt><dd>2026-01-01T00:00:00Z</dd>",
        "<h2>Reports filed</h2>",
        &format!("<a href=\"/ui/reports/{rid}\">Report {rid}</a>"),
        "<h2>Notifications</h2>",
        "Unread: reports 0, subjects ",
        "<h2>Preferences</h2>",
        "<dt>Reports</dt><dd>on</dd>",
        "aria-current=\"page\">Inbox preview</a>",
    ] {
        assert!(html.contains(want), "{want}: {html}");
    }
    assert!(!html.contains(GATED), "{html}");
    // The tab's own markup: no inline style or script (the CSP refuses
    // both; the layout's htmx script is the shell's).
    let main = &html[html.find("<main").expect("main")..];
    for bad in ["<style", "<script", " style=", "hx-on", " onclick"] {
        assert!(!main.contains(bad), "{bad}");
    }
    // Filters answer too.
    let (status, _) = e
        .get(
            &format!(
                "{}&filter=pending&section=subjects&unread=true",
                tab(AUTHOR)
            ),
            &t,
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        crate::xrpc::compat_tests::fingerprint(&pool).await,
        before,
        "the tab writes nothing"
    );
    let (status, _) = e.get(&tab("not-a-did"), &t).await;
    assert_eq!(status, 400);
    // The account screen links its tab.
    let (_, page) = e.get(&format!("/ui/subject?subject={AUTHOR}"), &t).await;
    assert!(page.contains("Inbox preview"), "{page}");
}

async fn reveal(pool: &PgPool, by: &str, uri: &str) {
    sqlx::query(
        "INSERT INTO private_view
             (moderator_did, subject_uri, cid, basis, anchor_uri, relation, rationale,
              created_at, chain_seq, prev_hash, hash)
         VALUES ($1, $2, 'bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm',
                 'record', NULL, NULL, 'checking', clock_timestamp(),
                 (SELECT 1 + greatest(
                      (SELECT coalesce(max(chain_seq), 0) FROM moderation_event),
                      (SELECT coalesce(max(chain_seq), 0) FROM private_view))),
                 decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex'))",
    )
    .bind(by)
    .bind(uri)
    .execute(pool)
    .await
    .unwrap();
}

#[crate::testing::cairn_test]
async fn the_appeal_on_behalf(pool: PgPool) {
    let e = env(&pool, true).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let td = write(&pool, &Event::new(EventType::Takedown, account(), MOD)).await;
    let (_, html) = e.get(&tab(AUTHOR), &t).await;
    assert!(html.contains("class=\"appeal-form\""), "{html}");
    assert!(html.contains(FILED_AS_AUTHOR), "{html}");
    assert!(!html.contains(COMMENT_WARNING));
    let (_, page) = e.get(&format!("/ui/subject?subject={AUTHOR}"), &t).await;
    assert!(page.contains("Appeal for the account"), "{page}");
    let id = td.to_string();
    let back = tab(AUTHOR);
    let form = |csrf: &str| -> Vec<(String, String)> {
        [
            ("csrf", csrf),
            ("subject", AUTHOR),
            ("cid", ""),
            ("reason", "on their behalf"),
            ("action", id.as_str()),
            ("back", back.as_str()),
        ]
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
    };
    let refs = |f: &[(String, String)]| -> Vec<(String, String)> { f.to_vec() };
    // Without the CSRF token nothing is filed.
    let wrong = refs(&form("wrong"));
    let wrong: Vec<(&str, &str)> = wrong
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let (status, _, _) = e.post(super::inbox::APPEAL_PATH, &t, &wrong).await;
    assert_eq!(status, 403);
    let right = form(&t.csrf);
    let right: Vec<(&str, &str)> = right
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let (status, loc, body) = e.post(super::inbox::APPEAL_PATH, &t, &right).await;
    assert_eq!(status, 303, "{body}");
    assert_eq!(loc, format!("{back}&notice=appealed"));
    let (by, sub): (String, Option<String>) = sqlx::query_as(
        "SELECT created_by, appeal_submitted_by FROM moderation_event
         WHERE action = 'modEventReport'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((by.as_str(), sub.as_deref()), (AUTHOR, Some(TRIAGE)));
    let (_, html) = e.get(&loc, &t).await;
    assert!(html.contains(super::inbox::APPEAL_FILED), "{html}");

    // Another author's private post (the account appeal above would block
    // one of this author's): after the member's reveal its form carries
    // L23's warning; with the author out of the community the member is
    // refused, and told the author can still appeal. (A public post is
    // never refused so,  A6.)
    let post_s = TestSubject::private_post("did:plc:inboxtabother", "2");
    let uri = post_s.uri().unwrap();
    let mut tp = Event::new(EventType::Takedown, Subject::record(&uri).unwrap(), MOD);
    tp.subject_cid = Some("bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm".into());
    let tp = write(&pool, &tp).await;
    reveal(&pool, TRIAGE, &uri).await;
    let (_, page) = e.get(&format!("/ui/subject?subject={uri}"), &t).await;
    let at = page.find("class=\"appeal-on-behalf\"").expect("the form");
    assert!(page[at..].contains(COMMENT_WARNING), "{page}");
    *e.e1.as_ref().unwrap().member.lock().unwrap() = false;
    let tp = tp.to_string();
    let pairs = vec![
        ("csrf", t.csrf.as_str()),
        ("subject", uri.as_str()),
        (
            "cid",
            "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm",
        ),
        ("action", tp.as_str()),
        ("back", "/ui/subject?subject=x"),
    ];
    let (status, _, body) = e.post(super::inbox::APPEAL_PATH, &t, &pairs).await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body.contains("SubjectOutOfScope") && body.contains(AUTHOR_CAN_STILL),
        "{body}"
    );
}
