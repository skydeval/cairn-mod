//! The moment of a video a reporter pointed at.

use base64::Engine;
use serde_json::json;
use sha2::Digest;
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::ui::reports_tests::{MODERATOR, env, signed_in_as};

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
