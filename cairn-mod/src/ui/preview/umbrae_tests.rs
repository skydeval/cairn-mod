//! An Umbrae post's Post card: its text, links and media for the
//! moderation team (triage included) once a report opened it, the closed
//! line before that, [`NOT_SHOWN`] for anyone else, the "no copy yet" line
//! with no version held, and an Umbrae repost's post.

use serde_json::json;
use sqlx::PgPool;

use super::*;
use crate::auth::roles::{Role, add_member};
use crate::config::Mode;
use crate::intake::tests::{intake, scoped};
use crate::model::record::{check_version, encode_block, value_from_json};
use crate::ui::kryphocron_tests::file_report;

const OWNER: &str = "did:plc:ownerzaaaaaaaaaaaaaaaaaa";
const AUTHOR: &str = "did:plc:umbraeauthorzaaaaaaaaaaa";
const REPOSTER: &str = "did:plc:umbraereposterzaaaaaaaaa";
const TRIAGE: &str = "did:plc:umbraetriagezaaaaaaaaaaa";
const OUTSIDER: &str = "did:plc:umbraeoutsiderzaaaaaaaaa";
const AT: &str = "2026-11-15T10:00:00.000Z";
const WORDS: &str = "the hidden words";
const IMAGE: &str = "bafkreidm3nz7peth3rjf7rjdon6fq7m7kxuoc2hmryiiofneyo2hjpofmi";

fn umbrae(author: &str, collection: &str, rkey: &str) -> String {
    format!("at:space/{OWNER}/tools.umbrae.space/3kgroupaaaaa2/{author}/{collection}/{rkey}")
}

/// Store `value` as a version of the Umbrae record `uri` by `did`, as an E5
/// read stores it; its CID.
async fn store(pool: &PgPool, uri: &str, did: &str, value: &serde_json::Value) -> String {
    let cid = check_version(value, None).unwrap().cid.canonical();
    sqlx::query(
        "INSERT INTO subject_snapshot
             (uri, did, cid, value_cbor, source, cid_source, provenance, e5_fallback,
              fetched_at, observed_at)
         VALUES ($1, $2, $3, $4, 'prism_index', 'given', 'index', false,
                 clock_timestamp(), clock_timestamp())",
    )
    .bind(uri)
    .bind(did)
    .bind(&cid)
    .bind(encode_block(&value_from_json(value).unwrap()).unwrap())
    .execute(pool)
    .await
    .unwrap();
    cid
}

/// An Umbrae post with a link facet and an image.
fn post_value() -> serde_json::Value {
    json!({
        "$type": "tools.umbrae.post",
        "text": format!("{WORDS} https://x.example"),
        "createdAt": AT,
        "langs": ["en"],
        "facets": [{"index": {"byteStart": 17, "byteEnd": 34},
                    "features": [{"$type": "app.bsky.richtext.facet#link",
                                  "uri": "https://x.example"}]}],
        "embed": {"$type": "app.bsky.embed.images", "images": [{"alt": "an alt",
            "image": {"$type": "blob", "ref": {"$link": IMAGE},
                      "mimeType": "image/png", "size": 1234}}]}
    })
}

/// The card as a browser reads it (the template escapes `/`).
async fn card_html(pool: &PgPool, subject: &Subject, viewer: &str) -> String {
    let html = render_for(
        pool,
        subject,
        &SubjectView::default(),
        None,
        viewer,
        None,
        false,
    )
    .await
    .unwrap();
    html.replace("&#x2f;", "/").replace("&quot;", "\"")
}

/// A team member (triage) reads a reported Umbrae post's text, its link and
/// its image (veiled, through the Umbrae media path, under the post's
/// author); a closed one, held or not, says only that; anyone off the team
/// gets the not-shown line and nothing of the post; an open post cairn holds
/// no version of says so.
#[crate::testing::cairn_test]
async fn an_umbrae_posts_card_shows_its_content_to_the_team_only(pool: PgPool) {
    add_member(&pool, TRIAGE, Role::Triage).await.unwrap();
    let uri = umbrae(AUTHOR, "tools.umbrae.post", "3kpostaaaaaa2");
    store(&pool, &uri, AUTHOR, &post_value()).await;
    let subject = Subject::umbrae(&uri).unwrap();
    let missing = umbrae(AUTHOR, "tools.umbrae.post", "3kpostaaaaaa3");
    let unheld = Subject::umbrae(&missing).unwrap();

    // Closed: the two cards differ in nothing but the URI.
    let shut = card_html(&pool, &subject, TRIAGE).await;
    assert!(shut.contains(CLOSED_WORDS), "{shut}");
    for leak in [WORDS, "x.example", IMAGE, "media/umbrae"] {
        assert!(!shut.contains(leak), "{leak}: {shut}");
    }
    let shut_too = card_html(&pool, &unheld, TRIAGE).await;
    assert_eq!(
        shut.replace("3kpostaaaaaa2", ""),
        shut_too.replace("3kpostaaaaaa3", "")
    );

    file_report(&pool, &uri).await;
    file_report(&pool, &missing).await;
    let team = card_html(&pool, &subject, TRIAGE).await;
    assert!(team.contains(WORDS), "{team}");
    assert!(
        team.contains("class=\"facet-link\" href=\"https://x.example/\""),
        "{team}"
    );
    assert!(
        team.contains(&format!("/ui/media/umbrae/{AUTHOR}/{IMAGE}")),
        "{team}"
    );
    assert_eq!(unveiled_media(&team), Vec::<String>::new(), "{team}");
    assert!(!team.contains(NOT_SHOWN), "{team}");

    let outsider = card_html(&pool, &subject, OUTSIDER).await;
    assert!(outsider.contains(NOT_SHOWN), "{outsider}");
    for leak in [WORDS, "x.example", IMAGE, "media/umbrae"] {
        assert!(!outsider.contains(leak), "{leak}: {outsider}");
    }

    let none = card_html(&pool, &unheld, TRIAGE).await;
    assert!(none.contains(NO_COPY), "{none}");
}

/// A reported Umbrae repost shows the post it reposts, once that is opened
/// with it: inside the case's card on a work layout and in the Reposted post
/// section, with the post's text.
#[crate::testing::cairn_test]
async fn an_umbrae_repost_shows_its_post(pool: PgPool) {
    add_member(&pool, TRIAGE, Role::Triage).await.unwrap();
    let post = umbrae(AUTHOR, "tools.umbrae.post", "3kpostaaaaaa2");
    let post_cid = store(&pool, &post, AUTHOR, &post_value()).await;
    let repost = umbrae(REPOSTER, "tools.umbrae.repost", "3kpostaaaaaa4");
    store(
        &pool,
        &repost,
        REPOSTER,
        &json!({"$type": "tools.umbrae.repost", "createdAt": AT,
                "subject": {"uri": post, "cid": post_cid}}),
    )
    .await;
    let subject = Subject::umbrae(&repost).unwrap();
    let mut c = pool.acquire().await.unwrap();
    let team = Viewing::of(&mut c, TRIAGE).await.unwrap();
    assert!(team.team, "triage is on the moderation team");
    let p = gather(&mut c, &subject, &SubjectView::default(), None, team)
        .await
        .unwrap();
    assert!(p.reposted.is_none() && p.closed == CLOSED_WORDS, "{p:?}");
    file_report(&pool, &repost).await;
    let h = intake(&pool, scoped(Mode::Community));
    h.opened_pass(&*h.index).await.unwrap();

    let p = gather(&mut c, &subject, &SubjectView::default(), None, team)
        .await
        .unwrap();
    assert!(p.post.as_ref().is_some_and(|c| c.repost), "{p:?}");
    let reposted = p.reposted.as_ref().expect("the reposted post");
    assert_eq!(reposted.uri, post);
    assert_eq!(reposted.author.did, AUTHOR);
    let text: String = reposted
        .post
        .as_ref()
        .unwrap()
        .text
        .iter()
        .map(|s| s.text.as_str())
        .collect();
    assert!(text.contains(WORDS), "{text}");

    // Off the team: no reposted post, the repost not shown.
    let off = Viewing::of(&mut c, OUTSIDER).await.unwrap();
    let p = gather(&mut c, &subject, &SubjectView::default(), None, off)
        .await
        .unwrap();
    assert!(p.reposted.is_none());
    assert!(p.post.is_none() && p.closed == NOT_SHOWN, "{p:?}");

    // The Reposted post section: the post's text.
    let refs = crate::ui::context::umbrae_named(&mut c, &subject, team)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].relation, "repost");
    assert!(refs[0].html.contains(WORDS), "{}", refs[0].html);
}

/// A gallery on an Umbrae post shows its pictures through the Umbrae media
/// path, to the moderation team only.
#[crate::testing::cairn_test]
async fn an_umbrae_gallery_shows_its_pictures(pool: PgPool) {
    let uri = umbrae(AUTHOR, "tools.umbrae.post", "3kpostaaaaaa4");
    let uri = uri.as_str();
    let mut v = post_value();
    let image = v["embed"]["images"][0]["image"].clone();
    v["embed"] = json!({"$type": "app.bsky.embed.gallery", "items": [
        {"$type": "app.bsky.embed.gallery#image", "alt": "a gallery alt", "image": image,
         "aspectRatio": {"width": 1, "height": 1}}]});
    store(&pool, uri, AUTHOR, &v).await;
    file_report(&pool, uri).await;
    add_member(&pool, TRIAGE, Role::Triage).await.unwrap();
    let subject = Subject::umbrae(uri).unwrap();
    let team = card_html(&pool, &subject, TRIAGE).await;
    let img = format!("src=\"/ui/media/umbrae/{AUTHOR}/{IMAGE}\" alt=\"a gallery alt\"");
    assert!(team.contains(&img), "{team}");
    let outsider = card_html(&pool, &subject, OUTSIDER).await;
    assert!(!outsider.contains(IMAGE), "{outsider}");
}
