//! The moment of a video a reporter pointed at.

use base64::Engine;
use serde_json::json;
use sha2::Digest;
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::testing::fixtures::{ReportFixture, TestSubject, VersionFixture};
use crate::ui::reports_tests::{MODERATOR, cbor, env, signed_in_as};

fn moment(v: Value) -> Option<(String, String)> {
    let tool = json!({"name": "app", "meta": {"videoTimestampSeconds": v}});
    Moment::of(None, Some(&tool)).map(|m| (m.at, m.clock))
}

#[test]
fn a_moment_is_a_number_of_seconds() {
    let is = |a: &str, c: &str| Some((a.to_owned(), c.to_owned()));
    assert_eq!(moment(json!(0)), is("0", "0:00"));
    assert_eq!(moment(json!(67.9)), is("67.9", "1:07"));
    assert_eq!(moment(json!(4210)), is("4210", "70:10"));
    for bad in [json!(-1), json!("12"), json!(null), json!(1e300)] {
        assert_eq!(moment(bad.clone()), None, "{bad}");
    }
    assert_eq!(Moment::of(None, Some(&json!({"name": "app"}))), None);
    let digest = base64::engine::general_purpose::STANDARD.encode(sha2::Sha384::digest(SCRIPT));
    assert_eq!(format!("sha384-{digest}"), SCRIPT_INTEGRITY);
}

/// The report's page, its case and the subject's events show it, whether it
/// was sent whole or with a fraction; a report without one shows nothing.
#[crate::testing::cairn_test]
async fn the_screens_show_the_moment(pool: PgPool) {
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let did = "did:plc:momentauthorzaaaaaaaaaaa";
    let (with, event) = ReportFixture::new(&TestSubject::public_post(did, "1"))
        .insert(&pool)
        .await;
    let (without, _) = ReportFixture::new(&TestSubject::public_post(did, "2"))
        .insert(&pool)
        .await;
    sqlx::query("UPDATE moderation_event SET mod_tool_json = $2 WHERE id = $1")
        .bind(event)
        .bind(json!({"name": "app", "meta": {"videoTimestampSeconds": 83.5}}))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE moderation_event SET subject_cid = 'bafyv1' WHERE id = $1")
        .bind(event)
        .execute(&pool)
        .await
        .unwrap();
    let line = "data-video-at=\"83.5\">Go to 1:23";
    let (s, html) = e.get(&format!("/ui/reports/{with}"), &m).await;
    assert_eq!(s, 200);
    assert!(html.contains(line), "{html}");
    let tag = format!("<script src=\"{SCRIPT_PATH}\" integrity=\"{SCRIPT_INTEGRITY}\"></script>");
    assert!(html.contains(&tag));
    let (_, html) = e.get(&format!("/ui/reports/{without}"), &m).await;
    assert!(!html.contains("data-video-at"), "{html}");
    let (s, html) = e
        .get(&format!("/ui/work/case?layout=focus&report={with}"), &m)
        .await;
    assert_eq!(s, 200);
    assert!(html.contains(line), "{html}");
}

/// The button names the reported version's own video: not the video of the
/// post above it, nor the later version's. For a version without one, no video
/// on the page has the button's name.
#[crate::testing::cairn_test]
async fn the_button_names_the_reported_versions_video(pool: PgPool) {
    const VIDEO: &str = "bafkreidm3nz7peth3rjf7rjdon6fq7m7kxuoc2hmryiiofneyo2hjpofmi";
    let did = "did:plc:momentauthorzaaaaaaaaaaa";
    let video = json!({"$type": "app.bsky.embed.video", "video": {
        "$type": "blob", "ref": {"$link": VIDEO}, "mimeType": "video/mp4", "size": 9}});
    let post = |embed: bool, parent: &str| {
        let mut v = json!({"$type": "app.bsky.feed.post", "text": "a",
                           "createdAt": "2026-01-02T03:04:05Z"});
        if embed {
            v["embed"] = video.clone();
        }
        if !parent.is_empty() {
            let to = json!({"uri": parent, "cid": VIDEO});
            v["reply"] = json!({"root": to, "parent": to});
        }
        cbor(v)
    };
    let above = TestSubject::public_post(did, "above");
    let above_uri = format!("at://{did}/app.bsky.feed.post/above");
    let store = async |s: &TestSubject, cid: &str, value: Vec<u8>| {
        VersionFixture::new(s, cid).value(value).insert(&pool).await;
    };
    store(&above, "bafyabove", post(true, "")).await;
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    for (rkey, own) in [("with", true), ("without", false)] {
        let s = TestSubject::public_post(did, rkey);
        let uri = format!("at://{did}/app.bsky.feed.post/{rkey}");
        store(&s, "bafyv1", post(own, &above_uri)).await;
        store(&s, "bafyv2", post(true, &above_uri)).await;
        let (id, event) = ReportFixture::new(&s).insert(&pool).await;
        sqlx::query(
            "UPDATE moderation_event SET subject_cid = 'bafyv1', mod_tool_json = $2 WHERE id = $1",
        )
        .bind(event)
        .bind(json!({"name": "app", "meta": {"videoTimestampSeconds": 83.5}}))
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO report_snapshot (event_id, uri, reported_cid, status)
             VALUES ($1, $2, 'bafyv1', 'matched')",
        )
        .bind(event)
        .bind(&uri)
        .execute(&pool)
        .await
        .unwrap();
        let subject = url::form_urlencoded::byte_serialize(uri.as_bytes()).collect::<String>();
        for page in [
            format!("/ui/reports/{id}"),
            format!("/ui/work/case?layout=focus&report={id}"),
            format!("/ui/subject?subject={subject}"),
        ] {
            let (s, html) = e.get(&page, &m).await;
            assert_eq!(s, 200, "{page}");
            let named = |cid: &str| html.contains(&format!("data-video-in=\"{uri} {cid}\""));
            assert!(
                html.contains(&format!("data-video-of=\"{uri} bafyv1\"")),
                "{page}: {html}"
            );
            assert_eq!(named("bafyv1"), own, "{page}: {html}");
            assert!(named("bafyv2"), "{page}: {html}");
        }
        let (_, html) = e.get(&format!("/ui/reports/{id}"), &m).await;
        assert!(html.contains(&format!("data-video-in=\"{above_uri} bafyabove\"")));
    }
}

/// A report that names no version has the time and no button.
#[test]
fn no_version_no_button() {
    let tool = json!({"meta": {"videoTimestampSeconds": 1}, "name": "app"});
    let m = || Moment::of(None, Some(&tool)).unwrap();
    assert_eq!(m().of_version(Some("at://a/b/c"), None).video, "");
    assert_eq!(m().of_version(None, Some("x")).video, "");
    assert_eq!(
        m().of_version(Some("at://a/b/c"), Some("x")).video,
        "at://a/b/c x"
    );
}
