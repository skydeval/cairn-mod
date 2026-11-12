//! The media routes and gates: gate cases and
//! public-path cases, with a recording [`Serve`] standing in for the fetch,
//! so "the source sees no request" is "the gate never reached it".

use std::sync::{Arc, Mutex};

use futures_util::future::BoxFuture;
use proto_blue::lex_data::Cid;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::reveal_tests::{
    MODERATOR, PP, TRIAGE, env_with, event_on, post_with, sign_in, stored, uri,
};
use crate::auth::roles::Role;
use crate::intake::tests::AUTHOR;
use crate::media::gate::{NOT_SHOWN_HERE, Shown, public_path, public_refs, rewrite, set_headers};
use crate::media::kind::MediaType;
use crate::media::token::{
    COVERED, DECODE_ONLY, IN_RECORD_NOT_IN_POST, LISTED_NOT_IN_POST, TOKEN_PREFIX, row_expiry,
};
use crate::media::{Media, MediaRequest, PathKind, Serve};
use crate::model::cid::BlobCid;
use crate::testing::fixtures::{TestSubject, VersionFixture};
use crate::testing::log_capture::Capture;

const OTHER: &str = "did:plc:revealothermoderator";

/// Answers every gated request with a PNG and remembers it.
#[derive(Default)]
struct Recording(Mutex<Vec<MediaRequest>>);

impl Recording {
    fn seen(&self) -> Vec<MediaRequest> {
        self.0.lock().unwrap().clone()
    }
}

impl Serve for Recording {
    fn serve(&self, req: MediaRequest) -> BoxFuture<'static, axum::response::Response> {
        let (path, cid) = (req.path, req.cid.clone());
        self.0.lock().unwrap().push(req);
        Box::pin(async move {
            let mut r = axum::response::Response::new(axum::body::Body::from("png"));
            set_headers(r.headers_mut(), MediaType::Png, path, &cid);
            r
        })
    }
}

fn blob(seed: &str) -> BlobCid {
    BlobCid::from_cid(&Cid::for_raw(seed.as_bytes())).unwrap()
}

fn z(c: &BlobCid) -> String {
    multibase::encode(multibase::Base::Base58Btc, c.cid().to_bytes())
}

fn blob_ref(link: &str, mime: &str) -> Value {
    json!({"$type": "blob", "ref": {"$link": link}, "mimeType": mime, "size": 1234})
}

fn images(refs: &[Value]) -> Value {
    json!({"$type": "app.bsky.embed.images",
           "images": refs.iter().map(|r| json!({"alt": "", "image": r})).collect::<Vec<_>>()})
}

struct Fixture {
    /// In `embedBlobs` (base32) and the record-level `embed` (base58btc).
    a: BlobCid,
    /// Only in the record-level `embed`, which the payload's overrides.
    b: BlobCid,
    /// Only in the decoded payload's `embed`.
    d: BlobCid,
    post: String,
}

/// A content-form private post with the shape above, held, with a basis.
async fn private_post(pool: &PgPool, rkey: &str) -> Fixture {
    let (a, b, d) = (blob("image a"), blob("image b"), blob("video d"));
    let v = post_with(
        rkey,
        &json!({"text": "t", "embed": images(&[blob_ref(&d.canonical(), "video/mp4")])}),
        json!({
            "embedBlobs": [blob_ref(&a.canonical(), "image/png")],
            "embed": images(&[blob_ref(&z(&a), "image/png"), blob_ref(&b.canonical(), "image/jpeg")]),
        }),
    );
    let (cid, block) = stored(&v);
    event_on(pool, AUTHOR, &format!("{PP}/{rkey}")).await;
    VersionFixture::new(&TestSubject::private_post(AUTHOR, rkey), &cid)
        .value(block)
        .insert(pool)
        .await;
    Fixture {
        a,
        b,
        d,
        post: uri(rkey),
    }
}

/// A public post of `AUTHOR` with one image.
async fn public_post(pool: &PgPool, rkey: &str, image: &BlobCid) {
    let v = json!({"$type": "app.bsky.feed.post", "text": "hello",
                   "createdAt": "2026-01-01T00:00:00.000Z",
                   "embed": images(&[blob_ref(&image.canonical(), "image/png")])});
    let (cid, block) = stored(&v);
    VersionFixture::new(&TestSubject::public_post(AUTHOR, rkey), &cid)
        .value(block)
        .insert(pool)
        .await;
}

/// The token URLs on a reveal page, in order.
fn tokens(body: &str) -> Vec<String> {
    body.match_indices(TOKEN_PREFIX)
        .map(|(i, _)| body[i..i + TOKEN_PREFIX.len() + 32].to_owned())
        .collect::<Vec<_>>()
        .into_iter()
        .fold(Vec::new(), |mut acc, t| {
            if !acc.contains(&t) {
                acc.push(t);
            }
            acc
        })
}

async fn get(e: &super::reveal_tests::Env, cookie: Option<&str>, path: &str) -> reqwest::Response {
    let mut r = e.http.get(format!("http://{}{path}", e.addr));
    if let Some(c) = cookie {
        r = r.header("cookie", c);
    }
    r.send().await.unwrap()
}

#[crate::testing::cairn_test]
async fn a_reveal_issues_one_token_per_blob_for_that_moderator_only(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    let rec = Arc::new(Recording::default());
    let media = Media::new(rec.clone());
    let e = env_with(&pool, media.clone()).await;
    let f = private_post(&pool, "3km1").await;
    let x = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let y = sign_in(&pool, OTHER, Role::Moderator).await;

    // Before any reveal: no token exists, a made-up one is refused, and the
    // public path refuses the private post's CIDs.
    assert!(media.tokens.is_empty());
    let r = get(
        &e,
        Some(&x.0),
        &format!("{TOKEN_PREFIX}{}", "ab".repeat(16)),
    )
    .await;
    assert_eq!(r.status(), 404);
    for c in [&f.a, &f.b, &f.d] {
        let r = get(&e, Some(&x.0), &public_path(AUTHOR, c)).await;
        assert_eq!(r.status(), 404);
    }
    assert!(rec.seen().is_empty());

    let page = e.reveal(&x, &f.post, &[]).await;
    assert_eq!(page.status, 200, "{}", page.body);
    let urls = tokens(&page.body);
    assert_eq!(
        urls.len(),
        3,
        "one token per CID, however spelled: {urls:?}"
    );
    assert_eq!(media.tokens.len(), 3);
    // The panel: the decoded embed's media first, then the held refs the
    // post does not show.
    assert!(page.body.contains(&format!("CID {}", f.d.canonical())));
    assert!(page.body.contains(DECODE_ONLY));
    assert!(page.body.contains(LISTED_NOT_IN_POST));
    assert!(page.body.contains(IN_RECORD_NOT_IN_POST));
    assert!(page.body.contains(COVERED));
    assert!(page.body.contains("<video controls preload=\"none\""));
    // No token URL carries a CID.
    for u in &urls {
        for c in [&f.a, &f.b, &f.d] {
            assert!(!u.contains(&c.canonical()));
        }
    }

    // X's browser loads each; each is served with the headers, and the
    // serve sees the right blob, DID and origin.
    for u in &urls {
        let r = get(&e, Some(&x.0), u).await;
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers()["cache-control"], "no-store");
        assert_eq!(r.headers()["x-content-type-options"], "nosniff");
        assert_eq!(
            r.headers()["content-disposition"],
            "inline; filename=\"media.png\""
        );
        assert_eq!(
            r.headers()["content-security-policy"],
            "default-src 'none'; sandbox"
        );
        assert_eq!(r.headers()["cross-origin-resource-policy"], "same-origin");
    }
    let seen = rec.seen();
    assert_eq!(seen.len(), 3);
    let mut cids: Vec<BlobCid> = seen.iter().map(|s| s.cid.clone()).collect();
    cids.sort();
    let mut want = vec![f.a.clone(), f.b.clone(), f.d.clone()];
    want.sort();
    assert_eq!(cids, want);
    for s in &seen {
        assert_eq!(s.did, AUTHOR);
        assert_eq!(s.path, PathKind::Token);
        assert!(s.hard_end.is_some());
        // Stored-value CIDs may be recorded; the decode-only one may not.
        assert_eq!(s.stored_value, s.cid != f.d, "{:?}", s.cid);
    }
    let a = seen.iter().find(|s| s.cid == f.a).unwrap();
    assert!(a.declared.declares_image());
    let d = seen.iter().find(|s| s.cid == f.d).unwrap();
    assert!(!d.declared.declares_image());

    // Y replaying X's URLs is refused, before the serve.
    for u in &urls {
        assert_eq!(get(&e, Some(&y.0), u).await.status(), 404);
    }
    // No session at all: refused before any lookup.
    assert_eq!(get(&e, None, &urls[0]).await.status(), 401);
    assert_eq!(rec.seen().len(), 3);
    // No media request wrote a row.
    let views: i64 = sqlx::query_scalar("SELECT count(*) FROM private_view")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(views, 1);

    // X removed from `member`: refused.
    sqlx::query("UPDATE member SET disabled = true WHERE did = $1")
        .bind(MODERATOR)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(get(&e, Some(&x.0), &urls[0]).await.status(), 401);
    assert_eq!(rec.seen().len(), 3);

    // The request log has the path prefix only: no token, no CID.
    let log = cap.text();
    assert!(
        log.contains("media_request") && log.contains("path=\"/ui/media/t/\""),
        "{log}"
    );
    for u in &urls {
        assert!(!log.contains(&u[TOKEN_PREFIX.len()..]), "token logged");
    }
    for c in [&f.a, &f.b, &f.d] {
        assert!(!log.contains(&c.canonical()), "CID logged: {log}");
    }
}

#[crate::testing::cairn_test]
async fn a_restart_drops_every_token(pool: PgPool) {
    let first = Media::new(Arc::new(Recording::default()));
    let e = env_with(&pool, first).await;
    let f = private_post(&pool, "3km2").await;
    let x = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let page = e.reveal(&x, &f.post, &[]).await;
    let urls = tokens(&page.body);
    assert!(!urls.is_empty());
    // A new process: same database, a fresh token map.
    let rec = Arc::new(Recording::default());
    let e2 = env_with(&pool, Media::new(rec.clone())).await;
    for u in &urls {
        assert_eq!(get(&e2, Some(&x.0), u).await.status(), 404);
    }
    assert!(rec.seen().is_empty());
}

#[crate::testing::cairn_test]
async fn a_token_ends_with_its_rows_hour(pool: PgPool) {
    let e = env_with(&pool, Media::default()).await;
    let f = private_post(&pool, "3km3").await;
    let x = sign_in(&pool, MODERATOR, Role::Moderator).await;
    assert_eq!(e.reveal(&x, &f.post, &[]).await.status, 200);
    let id: i64 = sqlx::query_scalar("SELECT id FROM private_view")
        .fetch_one(&pool)
        .await
        .unwrap();
    let fresh = row_expiry(&pool, id).await.unwrap();
    let left = fresh - tokio::time::Instant::now();
    assert!(
        left > std::time::Duration::from_secs(3590) && left <= std::time::Duration::from_secs(3600)
    );
    sqlx::query("UPDATE private_view SET created_at = clock_timestamp() - interval '61 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(row_expiry(&pool, id).await.unwrap() <= tokio::time::Instant::now());
    sqlx::query("UPDATE private_view SET created_at = clock_timestamp() - interval '59 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    let left = row_expiry(&pool, id).await.unwrap() - tokio::time::Instant::now();
    assert!(
        left > std::time::Duration::from_secs(50) && left <= std::time::Duration::from_secs(60)
    );
}

#[crate::testing::cairn_test]
async fn the_public_path_serves_only_public_refs_to_every_role(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    let rec = Arc::new(Recording::default());
    let e = env_with(&pool, Media::new(rec.clone())).await;
    let public = blob("public image");
    public_post(&pool, "3kp1", &public).await;
    let f = private_post(&pool, "3kp2").await;
    let triage = sign_in(&pool, TRIAGE, Role::Triage).await;

    // A triage session, no reveal: served, as the public type's name.
    let r = get(&e, Some(&triage.0), &public_path(AUTHOR, &public)).await;
    assert_eq!(r.status(), 200);
    assert_eq!(
        r.headers()["content-disposition"],
        format!("inline; filename=\"{}.png\"", public.canonical())
    );
    // Another spelling of the same CID is the same blob.
    let r = get(
        &e,
        Some(&triage.0),
        &format!("/ui/media/public/{AUTHOR}/{}", z(&public)),
    )
    .await;
    assert_eq!(r.status(), 200);
    let seen = rec.seen();
    assert_eq!(seen.len(), 2);
    assert!(
        seen.iter()
            .all(|s| s.cid == public && s.path == PathKind::Public && s.stored_value)
    );
    assert!(seen[0].declared.declares_image());
    // The private post's CIDs, by any role, are refused; so is a CID under
    // another DID, a CID that does not parse, no session, and a removed member.
    let mod_ = sign_in(&pool, MODERATOR, Role::Moderator).await;
    for who in [&triage, &mod_] {
        for c in [&f.a, &f.b, &f.d] {
            assert_eq!(
                get(&e, Some(&who.0), &public_path(AUTHOR, c))
                    .await
                    .status(),
                404
            );
        }
    }
    assert_eq!(
        get(
            &e,
            Some(&triage.0),
            &public_path("did:plc:someoneelse", &public)
        )
        .await
        .status(),
        404
    );
    assert_eq!(
        get(
            &e,
            Some(&triage.0),
            &format!("/ui/media/public/{AUTHOR}/Qmnotacid")
        )
        .await
        .status(),
        404
    );
    assert_eq!(
        get(&e, None, &public_path(AUTHOR, &public)).await.status(),
        401
    );
    sqlx::query("UPDATE member SET disabled = true WHERE did = $1")
        .bind(TRIAGE)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        get(&e, Some(&triage.0), &public_path(AUTHOR, &public))
            .await
            .status(),
        401
    );
    assert_eq!(rec.seen().len(), 2, "no refused request reached the fetch");
    // No row is written by the public path.
    let views: i64 = sqlx::query_scalar("SELECT count(*) FROM private_view")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(views, 0);
    let log = cap.text();
    assert!(log.contains("path=\"/ui/media/public/\""), "{log}");
    assert!(!log.contains(&public.canonical()), "{log}");

    // The public subject screen renders the image through the public path;
    // the private post's screen renders none of its media.
    let screen = e
        .screen(
            &triage_again(&pool).await,
            &format!("at://{AUTHOR}/app.bsky.feed.post/3kp1"),
        )
        .await;
    assert!(
        screen.contains(&format!("<img src=\"{}\"", public_path(AUTHOR, &public))),
        "{screen}"
    );
    let screen = e.screen(&mod_.0, &f.post).await;
    assert!(!screen.contains("/ui/media/"), "{screen}");
}

async fn triage_again(pool: &PgPool) -> String {
    sign_in(pool, "did:plc:mediatriage2", Role::Triage).await.0
}

#[crate::testing::cairn_test]
async fn head_other_methods_and_http_1_0_are_refused(pool: PgPool) {
    let rec = Arc::new(Recording::default());
    let e = env_with(&pool, Media::new(rec.clone())).await;
    let public = blob("public image 2");
    public_post(&pool, "3kh1", &public).await;
    let t = sign_in(&pool, TRIAGE, Role::Triage).await;
    let url = format!("http://{}{}", e.addr, public_path(AUTHOR, &public));
    let r = e
        .http
        .head(&url)
        .header("cookie", &t.0)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 405);
    let r = e
        .http
        .post(&url)
        .header("cookie", &t.0)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 405);
    let r = e
        .http
        .head(format!("http://{}{TOKEN_PREFIX}{}", e.addr, "0".repeat(32)))
        .header("cookie", &t.0)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 405);

    // HTTP/1.0, by hand: 505 and no body.
    let text = http_1_0(&e, &public_path(AUTHOR, &public), &t.0).await;
    assert!(text.lines().next().unwrap().contains(" 505 "), "{text}");
    let body = text.split("\r\n\r\n").nth(1).unwrap_or_default();
    assert!(body.is_empty(), "{text}");
    assert!(rec.seen().is_empty());
}

/// An HTTP/1.0 request for `path` with `cookie`, by hand: the raw answer.
async fn http_1_0(e: &super::reveal_tests::Env, path: &str, cookie: &str) -> String {
    let mut sock = tokio::net::TcpStream::connect(e.addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.0\r\nHost: x\r\nCookie: {cookie}\r\n\r\n");
    sock.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    sock.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

/// #341: with `[dev] media_allow_http10`, HTTP/1.0 is answered (the body
/// ends with the connection), for positive control; the gate is
/// otherwise unchanged. Off (the default), it is `505` as in any build.
#[cfg(feature = "stubs")]
#[crate::testing::cairn_test]
async fn the_http10_switch_answers_http_1_0_only_when_set(pool: PgPool) {
    let public = blob("public image http10");
    public_post(&pool, "3kh2", &public).await;
    let t = sign_in(&pool, TRIAGE, Role::Triage).await;
    let path = public_path(AUTHOR, &public);

    let rec = Arc::new(Recording::default());
    let media = Media::new(rec.clone());
    assert!(!media.allow_http10, "off by default");
    let off = env_with(&pool, media).await;
    let text = http_1_0(&off, &path, &t.0).await;
    assert!(text.lines().next().unwrap().contains(" 505 "), "{text}");
    assert!(rec.seen().is_empty());

    let rec = Arc::new(Recording::default());
    let mut media = Media::new(rec.clone());
    media.allow_http10 = true;
    let on = env_with(&pool, media).await;
    let text = http_1_0(&on, &path, &t.0).await;
    assert!(text.lines().next().unwrap().contains(" 200 "), "{text}");
    assert_eq!(text.split("\r\n\r\n").nth(1), Some("png"), "{text}");
    assert_eq!(rec.seen().len(), 1);
    // The rest of the gate still applies: no session is `401`.
    let mut sock = tokio::net::TcpStream::connect(on.addr).await.unwrap();
    sock.write_all(format!("GET {path} HTTP/1.0\r\nHost: x\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = Vec::new();
    sock.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.lines().next().unwrap().contains(" 401 "), "{text}");
    assert_eq!(rec.seen().len(), 1);
}

/// The HTTP/1.0 switch's detection sees a `stubs` build (the converse of
/// the test below).
#[cfg(feature = "stubs")]
#[test]
#[allow(clippy::assertions_on_constants)]
fn the_http10_switch_detection_sees_a_stubs_build() {
    #[allow(dead_code)]
    trait Absent {
        const HTTP10_SWITCH_BUILT: bool = false;
    }
    impl Absent for Media {}
    assert!(Media::HTTP10_SWITCH_BUILT);
}

/// #314 and : a default or release build has neither media test switch.
/// `Media::HTTP10_SWITCH_BUILT` is an inherent constant that only a `stubs`
/// build defines (as `HttpClient::STUB_ORIGINS_BUILT`);
/// if it were ever built without the feature, this sees `true` and fails.
/// And a `[dev]` section naming both switches is set aside unread: its CA
/// path does not exist, yet the load succeeds.
#[cfg(not(feature = "stubs"))]
#[test]
#[allow(clippy::assertions_on_constants)]
fn a_build_without_the_stubs_feature_has_no_media_test_switches() {
    trait Absent {
        const HTTP10_SWITCH_BUILT: bool = false;
    }
    impl Absent for Media {}
    assert!(
        !Media::HTTP10_SWITCH_BUILT,
        "the HTTP/1.0 switch is compiled into a build without the stubs feature"
    );
    let text = format!(
        r#"
[service]
did = "did:web:mod.example"
public_url = "https://mod.example"
signing_key_path = "/k"
{private}
[prism]
did = "did:web:prism.example"
[ui]
oauth_key_path = "/o"
[dev]
media_root_ca = "/nonexistent/cairn-test-ca.pem"
media_allow_http10 = true
"#,
        private = crate::testing::PRIVATE_LABELER_TOML
    );
    let env = |n: &str| (n == "CAIRN_DATABASE_URL").then(|| "postgres://u@h/d".to_owned());
    let loaded = crate::config::load(&text, &env).unwrap();
    assert!(
        loaded.set_aside.iter().any(|s| s.key == "dev"),
        "{:?}",
        loaded.set_aside
    );
}

#[crate::testing::cairn_test]
async fn hydrated_media_urls_are_rewritten_or_not_shown(pool: PgPool) {
    let public = blob("public image 3");
    let other = blob("not stored");
    public_post(&pool, "3kw1", &public).await;
    let q = public_refs(&pool, AUTHOR).await.unwrap();
    let view = json!({"avatar": format!("https://cdn.example/img/avatar/plain/{AUTHOR}/{}@jpeg", public.canonical()),
                      "embed": {"images": [{"thumb": format!("https://pds.example/xrpc/com.atproto.sync.getBlob?did={AUTHOR}&cid={}", other.canonical()),
                                            "fullsize": "https://cdn.example/no-cid-here"}]}});
    let media = crate::clients::hydration::media_urls(&view);
    let shown = rewrite(&media, AUTHOR, &q);
    let get = |p: &str| {
        shown
            .iter()
            .find(|(ptr, _)| ptr == p)
            .map(|(_, s)| s.clone())
            .unwrap()
    };
    assert_eq!(get("/avatar"), Shown::Public(public_path(AUTHOR, &public)));
    assert_eq!(
        get("/embed/images/0/thumb"),
        Shown::NotShown(Some(other.canonical()))
    );
    assert_eq!(get("/embed/images/0/fullsize"), Shown::NotShown(None));
    assert_eq!(NOT_SHOWN_HERE, "media not shown here");
}
