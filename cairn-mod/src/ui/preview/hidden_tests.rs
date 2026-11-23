//! An Umbrae hidden post's Post card: its text, links and media for the
//! moderation team (triage included), [`NOT_SHOWN`] for anyone else, the
//! "no copy yet" line with no version held, a hidden repost's post, and
//! nothing read from any source but what cairn holds.

use std::sync::Mutex;

use futures_util::future::BoxFuture;
use serde_json::json;
use sqlx::PgPool;

use super::*;
use crate::auth::roles::{Role, add_member};
use crate::clients::appview::{AuthorPage, ThreadItem};
use crate::error::XrpcError;
use crate::model::record::{check_version, encode_block, value_from_json};
use crate::testing::fixtures::{EventFixture, TestSubject};
use crate::ui::service::UiService;

const OWNER: &str = "did:plc:ownerzaaaaaaaaaaaaaaaaaa";
const AUTHOR: &str = "did:plc:hiddenauthorzaaaaaaaaaaa";
const REPOSTER: &str = "did:plc:hiddenreposterzaaaaaaaaa";
const TRIAGE: &str = "did:plc:hiddentriagezaaaaaaaaaaa";
const OUTSIDER: &str = "did:plc:hiddenoutsiderzaaaaaaaaa";
const AT: &str = "2026-11-15T10:00:00.000Z";
const WORDS: &str = "the hidden words";
const IMAGE: &str = "bafkreihwihm6kpd6zuwhhlro75p5qks5qtrcu55jp3gddbfjsieiv7wuka";

fn hidden(author: &str, collection: &str, rkey: &str) -> String {
    format!("at://{OWNER}/space/tools.umbrae.space/3kgroupaaaaa2/{author}/{collection}/{rkey}")
}

/// Store `value` as a version of the hidden record `uri` by `did`, as an E5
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

/// A hidden post with a link facet and an image.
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

/// Records every read a service is asked for: none is expected.
#[derive(Debug, Default)]
struct Reads(Mutex<Vec<&'static str>>);

impl Reads {
    fn note(&self, what: &'static str) {
        self.0.lock().unwrap().push(what);
    }
}

impl UiService for Reads {
    fn refresh<'a>(&'a self, _subject: &'a Subject) -> BoxFuture<'a, Result<bool, XrpcError>> {
        self.note("refresh");
        Box::pin(async { Ok(false) })
    }

    fn emit(
        &self,
        _role: crate::auth::roles::Grants,
        _ev: crate::model::events::Event,
        _raw_cids: Vec<String>,
    ) -> BoxFuture<'_, Result<i64, XrpcError>> {
        Box::pin(async { Err(XrpcError::internal()) })
    }

    fn manual_reread<'a>(
        &'a self,
        _uri: &'a str,
        _did: &'a str,
    ) -> BoxFuture<'a, Result<(), XrpcError>> {
        self.note("manual_reread");
        Box::pin(async { Err(XrpcError::internal()) })
    }

    fn appview_thread<'a>(&'a self, _uri: &'a str) -> BoxFuture<'a, Option<Vec<ThreadItem>>> {
        self.note("appview_thread");
        Box::pin(async { None })
    }

    fn appview_author_replies<'a>(
        &'a self,
        _did: &'a str,
        _cursor: Option<String>,
    ) -> BoxFuture<'a, Option<AuthorPage>> {
        self.note("appview_author_replies");
        Box::pin(async { None })
    }
}

/// A team member (triage) reads a held hidden post's text, its link and its
/// image (veiled, through the hidden media path, under the post's author);
/// anyone off the team gets the not-shown line and nothing of the post; a
/// post cairn holds no version of says so.
#[crate::testing::cairn_test]
async fn a_hidden_posts_card_shows_its_content_to_the_team_only(pool: PgPool) {
    add_member(&pool, TRIAGE, Role::Triage).await.unwrap();
    let uri = hidden(AUTHOR, "tools.umbrae.post", "3kpostaaaaaa2");
    store(&pool, &uri, AUTHOR, &post_value()).await;
    let subject = Subject::hidden(&uri).unwrap();

    let team = card_html(&pool, &subject, TRIAGE).await;
    assert!(team.contains(WORDS), "{team}");
    assert!(
        team.contains("class=\"facet-link\" href=\"https://x.example/\""),
        "{team}"
    );
    assert!(
        team.contains(&format!("/ui/media/hidden/{AUTHOR}/{IMAGE}")),
        "{team}"
    );
    assert_eq!(unveiled_media(&team), Vec::<String>::new(), "{team}");
    assert!(!team.contains(NOT_SHOWN), "{team}");

    let outsider = card_html(&pool, &subject, OUTSIDER).await;
    assert!(outsider.contains(NOT_SHOWN), "{outsider}");
    for leak in [WORDS, "x.example", IMAGE, "media/hidden"] {
        assert!(!outsider.contains(leak), "{leak}: {outsider}");
    }

    let unheld = Subject::hidden(&hidden(AUTHOR, "tools.umbrae.post", "3kpostaaaaaa3")).unwrap();
    let none = card_html(&pool, &unheld, TRIAGE).await;
    assert!(none.contains(NO_COPY), "{none}");
}

/// A hidden repost shows the post it reposts: inside the case's card on a
/// work layout and in the Reposted post section, with the post's text, and
/// nothing is read from any source (the post is held), above all no public
/// appview.
#[crate::testing::cairn_test]
async fn a_hidden_repost_shows_its_post_and_reads_nothing(pool: PgPool) {
    add_member(&pool, TRIAGE, Role::Triage).await.unwrap();
    let post = hidden(AUTHOR, "tools.umbrae.post", "3kpostaaaaaa2");
    let post_cid = store(&pool, &post, AUTHOR, &post_value()).await;
    let repost = hidden(REPOSTER, "tools.umbrae.repost", "3kpostaaaaaa4");
    store(
        &pool,
        &repost,
        REPOSTER,
        &json!({"$type": "tools.umbrae.repost", "createdAt": AT,
                "subject": {"uri": post, "cid": post_cid}}),
    )
    .await;
    let subject = Subject::hidden(&repost).unwrap();
    let mut c = pool.acquire().await.unwrap();
    let team = Viewing::of(&mut c, TRIAGE).await.unwrap();
    assert!(team.decode, "triage is on the moderation team");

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
    assert!(p.post.as_ref().is_some_and(|c| c.hidden), "{p:?}");

    // The Reposted post section (with a basis in cairn's log): the post's
    // text, and no read asked of the service.
    EventFixture::new("modEventLabel", &TestSubject::account(REPOSTER))
        .insert(&pool)
        .await;
    let reads = Reads::default();
    let refs =
        crate::ui::context::hidden_named(&mut c, Some(&reads as &dyn UiService), &subject, team)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].relation, "repost");
    assert!(refs[0].html.contains(WORDS), "{}", refs[0].html);
    assert_eq!(*reads.0.lock().unwrap(), Vec::<&str>::new());
}
