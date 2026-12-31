//! The media routes and gates: the gate cases on the kryphocron
//! path and the public-path cases, with a recording [`Serve`] standing
//! in for the fetch, so "the source sees no request" is "the gate never
//! reached it".

use std::sync::{Arc, Mutex};

use futures_util::future::BoxFuture;
use proto_blue::lex_data::Cid;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::kryphocron_tests::{
    MODERATOR, PP, TRIAGE, env_with, event_on, file_report, post_with, sign_in, stored, uri,
};
use crate::auth::roles::Role;
use crate::intake::tests::AUTHOR;
use crate::media::gate::{NOT_SHOWN_HERE, Shown, public_path, public_refs, rewrite, set_headers};
use crate::media::kind::MediaType;
use crate::media::kryphocron::{kryphocron_path, kryphocron_refs};
use crate::media::{Media, MediaRequest, PathKind, Serve};
use crate::model::cid::BlobCid;
use crate::model::opened::Reader;
use crate::testing::fixtures::{TestSubject, VersionFixture};
use crate::testing::log_capture::Capture;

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

/// A content-form kryphocron post with the shape above, held and reported.
async fn kryphocron_post(pool: &PgPool, rkey: &str) -> Fixture {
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
    VersionFixture::new(&TestSubject::kryphocron_post(AUTHOR, rkey), &cid)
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

async fn get(
    e: &super::kryphocron_tests::Env,
    cookie: Option<&str>,
    path: &str,
) -> reqwest::Response {
    let mut r = e.http.get(format!("http://{}{path}", e.addr));
    if let Some(c) = cookie {
        r = r.header("cookie", c);
    }
    r.send().await.unwrap()
}

/// A decoded kryphocron post's media loads from the kryphocron path like public
/// media: shown on its card, served to every role of the team for the CIDs
/// its stored versions reference (held or decoded), no row written, no CID
/// logged; refused before the fetch otherwise.
#[crate::testing::cairn_test]
async fn the_kryphocron_path_serves_a_decoded_posts_media(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    let rec = Arc::new(Recording::default());
    let e = env_with(&pool, Media::new(rec.clone())).await;
    let f = kryphocron_post(&pool, "3km1").await;
    let x = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let t = sign_in(&pool, TRIAGE, Role::Triage).await;

    // The card shows the decoded embed's media through the kryphocron path.
    let screen = e.screen(&t.0, &f.post).await;
    assert!(
        screen.contains(&format!("src=\"{}\"", kryphocron_path(AUTHOR, &f.d))),
        "{screen}"
    );
    // The gate's set: every held and decoded ref, decode-only marked.
    let refs = kryphocron_refs(&pool, Reader::Member(TRIAGE), AUTHOR)
        .await
        .unwrap();
    assert_eq!(refs.len(), 3, "one entry per CID, however spelled");
    assert!(refs[&f.a].stored_value && refs[&f.b].stored_value);
    assert!(!refs[&f.d].stored_value);

    for who in [&x, &t] {
        for c in [&f.a, &f.b, &f.d] {
            let r = get(&e, Some(&who.0), &kryphocron_path(AUTHOR, c)).await;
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
    }
    let seen = rec.seen();
    assert_eq!(seen.len(), 6);
    for s in &seen {
        assert_eq!(s.did, AUTHOR);
        assert_eq!(s.path, PathKind::Kryphocron);
        assert!(s.hard_end.is_none());
        // Stored-value CIDs may be recorded; the decode-only one may not.
        assert_eq!(s.stored_value, s.cid != f.d, "{:?}", s.cid);
    }
    let a = seen.iter().find(|s| s.cid == f.a).unwrap();
    assert!(a.declared.declares_image());
    let d = seen.iter().find(|s| s.cid == f.d).unwrap();
    assert!(!d.declared.declares_image());

    // Refused before the fetch: a CID no stored version names, the CIDs
    // under another DID, the public path for the kryphocron CIDs, a CID that
    // does not parse, no session, a removed member.
    let stray = blob("not referenced");
    assert_eq!(
        get(&e, Some(&x.0), &kryphocron_path(AUTHOR, &stray))
            .await
            .status(),
        404
    );
    for c in [&f.a, &f.b, &f.d] {
        assert_eq!(
            get(
                &e,
                Some(&x.0),
                &kryphocron_path("did:plc:someoneelsezaaaaaaaaaaaa", c)
            )
            .await
            .status(),
            404
        );
        assert_eq!(
            get(&e, Some(&x.0), &public_path(AUTHOR, c)).await.status(),
            404
        );
    }
    assert_eq!(
        get(
            &e,
            Some(&x.0),
            &format!("/ui/media/kryphocron/{AUTHOR}/Qmnotacid")
        )
        .await
        .status(),
        404
    );
    assert_eq!(
        get(&e, None, &kryphocron_path(AUTHOR, &f.a)).await.status(),
        401
    );
    sqlx::query("UPDATE member SET disabled = true WHERE did = $1")
        .bind(MODERATOR)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        get(&e, Some(&x.0), &kryphocron_path(AUTHOR, &f.a))
            .await
            .status(),
        401
    );
    assert_eq!(rec.seen().len(), 6, "no refused request reached the fetch");
    let views: i64 = sqlx::query_scalar("SELECT count(*) FROM kryphocron_view")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(views, 0, "no media request wrote a row");

    // The request log has the path prefix only: no CID.
    let log = cap.text();
    assert!(
        log.contains("media_request") && log.contains("path=\"/ui/media/kryphocron/\""),
        "{log}"
    );
    for c in [&f.a, &f.b, &f.d] {
        assert!(!log.contains(&c.canonical()), "CID logged: {log}");
    }
}

#[crate::testing::cairn_test]
async fn the_public_path_serves_only_public_refs_to_every_role(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install();
    let rec = Arc::new(Recording::default());
    let e = env_with(&pool, Media::new(rec.clone())).await;
    let public = blob("public image");
    public_post(&pool, "3kp1", &public).await;
    let f = kryphocron_post(&pool, "3kp2").await;
    let triage = sign_in(&pool, TRIAGE, Role::Triage).await;

    // A triage session: served, as the public type's name.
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
    // The kryphocron post's CIDs, by any role, are refused; so is a CID under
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
            &public_path("did:plc:someoneelsezaaaaaaaaaaaa", &public)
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
    let views: i64 = sqlx::query_scalar("SELECT count(*) FROM kryphocron_view")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(views, 0);
    let log = cap.text();
    assert!(log.contains("path=\"/ui/media/public/\""), "{log}");
    assert!(!log.contains(&public.canonical()), "{log}");

    // The public subject screen renders the image through the public path;
    // the kryphocron post's screen renders its media through the kryphocron path
    // only.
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
    // Every image and video on both screens (the subject panel's and the
    // Post card's) renders blurred behind its own toggle.
    let unveiled = crate::ui::preview::unveiled_media(&screen);
    assert!(unveiled.is_empty(), "{unveiled:?}");
    let screen = e.screen(&mod_.0, &f.post).await;
    assert!(screen.contains("/ui/media/kryphocron/"), "{screen}");
    assert!(!screen.contains("/ui/media/public/"), "{screen}");
    let unveiled = crate::ui::preview::unveiled_media(&screen);
    assert!(unveiled.is_empty(), "{unveiled:?}");
}

async fn triage_again(pool: &PgPool) -> String {
    sign_in(pool, "did:plc:mediatriage2zaaaaaaaaaaa", Role::Triage)
        .await
        .0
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
        .head(format!(
            "http://{}{}",
            e.addr,
            kryphocron_path(AUTHOR, &public)
        ))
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
async fn http_1_0(e: &super::kryphocron_tests::Env, path: &str, cookie: &str) -> String {
    let mut sock = tokio::net::TcpStream::connect(e.addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.0\r\nHost: x\r\nCookie: {cookie}\r\n\r\n");
    sock.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    sock.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

/// With `[dev] media_allow_http10`, HTTP/1.0 is answered (the body
/// ends with the connection), as a positive control; the gate is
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

/// A default or release build has neither media test switch.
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
{kryphocron}
[prism]
did = "did:web:prism.example"
[ui]
oauth_key_path = "/o"
[dev]
media_root_ca = "/nonexistent/cairn-test-ca.pem"
media_allow_http10 = true
"#,
        kryphocron = crate::testing::KRYPHOCRON_LABELER_TOML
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

/// prism's `getUmbraeBlob`, faked: it answers `bytes` for any CID while
/// `reads` is set, and remembers each `(uri, cid)` it was asked for.
struct FakeUmbraeBlobs {
    reads: bool,
    bytes: Vec<u8>,
    asked: Mutex<Vec<(String, BlobCid)>>,
}

impl crate::media::umbrae_blobs::UmbraeBlobs for FakeUmbraeBlobs {
    fn reads(&self) -> bool {
        self.reads
    }

    fn get(
        &self,
        uri: &crate::model::subject::UmbraeUri,
        cid: &BlobCid,
    ) -> BoxFuture<'static, Option<Vec<u8>>> {
        let text = serde_json::to_value(uri)
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned();
        self.asked.lock().unwrap().push((text, cid.clone()));
        let bytes = self.bytes.clone();
        Box::pin(async move { Some(bytes) })
    }
}

/// An Umbrae post by [`AUTHOR`] whose stored version references `image`
/// and `other`; its URI.
async fn umbrae_post(pool: &PgPool, image: &BlobCid, other: &BlobCid) -> String {
    let uri = format!(
        "at:space/did:plc:ownerzaaaaaaaaaaaaaaaaaa/tools.umbrae.space/3kgroupaaaaa2/{AUTHOR}/tools.umbrae.post/3kpostaaaaaa2"
    );
    let v = json!({"$type": "tools.umbrae.post", "text": "hidden",
                   "createdAt": "2026-01-01T00:00:00.000Z",
                   "embed": images(&[blob_ref(&image.canonical(), "image/png"),
                                     blob_ref(&other.canonical(), "image/png")])});
    let (cid, block) = stored(&v);
    sqlx::query(
        "INSERT INTO subject_snapshot
             (uri, did, cid, value_cbor, source, cid_source, provenance, e5_fallback,
              fetched_at, observed_at)
         VALUES ($1, $2, $3, $4, 'prism_index', 'given', 'index', false, clock_timestamp(),
                 clock_timestamp())",
    )
    .bind(&uri)
    .bind(AUTHOR)
    .bind(&cid)
    .bind(&block)
    .execute(pool)
    .await
    .unwrap();
    uri
}

/// The Umbrae media route over HTTP: a member of the team gets a reported
/// Umbrae post's image from prism's `getUmbraeBlob` alone, one call naming the post
/// and the CID, its bytes checked against the CID; never through the
/// ordinary fetch (a PDS or a `[media] sources` host). Refused before any
/// fetch: an unreferenced CID, another DID, the kryphocron and public paths
/// for the same CID, no session. Bytes that do not hash to the CID are
/// `404`. With Umbrae-post reads off, `404` and no call at all. A build
/// without Umbrae support never serves it, whatever the database holds.
#[crate::testing::cairn_test]
async fn the_umbrae_path_serves_only_through_get_umbrae_blob(pool: PgPool) {
    use crate::media::umbrae_blobs::umbrae_path;
    let png = b"\x89PNG\r\n\x1a\nhidden image".to_vec();
    let image = BlobCid::from_cid(&Cid::for_raw(&png)).unwrap();
    let digest: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&png).into();
    assert_eq!(image.digest(), &digest, "the fixture's CID is the bytes'");
    let other = blob("another Umbrae image");
    let rec = Arc::new(Recording::default());
    let fake = Arc::new(FakeUmbraeBlobs {
        reads: true,
        bytes: png.clone(),
        asked: Mutex::default(),
    });
    let e = env_with(&pool, Media::new(rec.clone()).with_umbrae(fake.clone())).await;
    let uri = umbrae_post(&pool, &image, &other).await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    // Nobody reported it: not found, and prism is not asked.
    let r = get(&e, Some(&m.0), &umbrae_path(AUTHOR, &image)).await;
    assert_eq!(r.status(), 404);
    assert!(fake.asked.lock().unwrap().is_empty());
    if cfg!(feature = "umbrae") {
        file_report(&pool, &uri).await;
    } else {
        // This build files no report on it; one with Umbrae support did.
        let event = file_report(&pool, AUTHOR).await;
        sqlx::query(
            "INSERT INTO opened_post
                 (uri, event_id, reported_uri, reason, hops, climb, next_at)
             VALUES ($1, $2, $1, 'evidence', 0, 'done', clock_timestamp())",
        )
        .bind(&uri)
        .bind(event)
        .execute(&pool)
        .await
        .unwrap();
    }

    let r = get(&e, Some(&m.0), &umbrae_path(AUTHOR, &image)).await;
    if cfg!(feature = "umbrae") {
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers()["content-type"], "image/png");
        assert_eq!(r.headers()["cache-control"], "no-store");
        assert_eq!(r.bytes().await.unwrap().to_vec(), png);
        assert_eq!(*fake.asked.lock().unwrap(), [(uri.clone(), image.clone())]);
        // Bytes that are not the CID's.
        let r = get(&e, Some(&m.0), &umbrae_path(AUTHOR, &other)).await;
        assert_eq!(r.status(), 404);
        assert_eq!(fake.asked.lock().unwrap().len(), 2);
    } else {
        assert_eq!(r.status(), 404, "fails closed");
        assert!(fake.asked.lock().unwrap().is_empty());
    }
    let asked = fake.asked.lock().unwrap().len();
    // Refused before any fetch.
    let stray = blob("not referenced");
    for path in [
        umbrae_path(AUTHOR, &stray),
        umbrae_path("did:plc:ownerzaaaaaaaaaaaaaaaaaa", &image),
        kryphocron_path(AUTHOR, &image),
        public_path(AUTHOR, &image),
        format!("/ui/media/umbrae/{AUTHOR}/Qmnotacid"),
    ] {
        assert_eq!(get(&e, Some(&m.0), &path).await.status(), 404, "{path}");
    }
    assert_eq!(
        get(&e, None, &umbrae_path(AUTHOR, &image)).await.status(),
        401
    );
    assert_eq!(fake.asked.lock().unwrap().len(), asked);
    assert!(rec.seen().is_empty(), "the ordinary fetch is never reached");
    let blobs: i64 = sqlx::query_scalar("SELECT count(*) FROM subject_blob")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(blobs, 0);

    // Umbrae-post reads off: 404, and prism is never asked.
    let off = Arc::new(FakeUmbraeBlobs {
        reads: false,
        bytes: png,
        asked: Mutex::default(),
    });
    let e = env_with(&pool, Media::new(rec.clone()).with_umbrae(off.clone())).await;
    assert_eq!(
        get(&e, Some(&m.0), &umbrae_path(AUTHOR, &image))
            .await
            .status(),
        404
    );
    assert!(off.asked.lock().unwrap().is_empty());
    assert!(rec.seen().is_empty());
}

/// The openings log's rows of `member`, as `(post, how)`, oldest first.
async fn openings(pool: &PgPool, member: &str) -> Vec<(String, String)> {
    sqlx::query_as("SELECT uri, how FROM post_opening WHERE member_did = $1 ORDER BY id")
        .bind(member)
        .fetch_all(pool)
        .await
        .unwrap()
}

/// The openings log covers media too: none is added for the media of a page
/// already logged, one for a file asked for directly, and one for a file that
/// several open posts name. A file not served writes none, and one whose entry
/// can't be written is not served.
#[crate::testing::cairn_test]
async fn media_asked_for_directly_is_logged_once(pool: PgPool) {
    let rec = Arc::new(Recording::default());
    let e = env_with(&pool, Media::new(rec.clone())).await;
    let old = kryphocron_post(&pool, "3kl1").await;
    let x = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let t = sign_in(&pool, TRIAGE, Role::Triage).await;
    // The page, then its media.
    e.screen(&x.0, &old.post).await;
    for c in [&old.a, &old.b, &old.d] {
        let r = get(&e, Some(&x.0), &kryphocron_path(AUTHOR, c)).await;
        assert_eq!(r.status(), 200);
    }
    assert_eq!(
        openings(&pool, MODERATOR).await,
        [(old.post.clone(), "case".to_owned())]
    );
    // The media alone, in two posts: the newer one's entry.
    let new = kryphocron_post(&pool, "3kl2").await;
    let stray = kryphocron_path(AUTHOR, &blob("not referenced"));
    assert_eq!(get(&e, Some(&t.0), &stray).await.status(), 404);
    assert!(openings(&pool, TRIAGE).await.is_empty());
    for c in [&old.a, &old.a, &old.b] {
        let r = get(&e, Some(&t.0), &kryphocron_path(AUTHOR, c)).await;
        assert_eq!(r.status(), 200);
    }
    assert_eq!(
        openings(&pool, TRIAGE).await,
        [(new.post, "image".to_owned())]
    );
    // An entry for either post covers it.
    get(&e, Some(&x.0), &kryphocron_path(AUTHOR, &old.a)).await;
    assert_eq!(openings(&pool, MODERATOR).await.len(), 1);

    let served = rec.seen().len();
    for sql in [
        "DELETE FROM post_opening",
        "ALTER TABLE post_opening ADD CONSTRAINT full_disk CHECK (member_did = '')",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    let r = get(&e, Some(&x.0), &kryphocron_path(AUTHOR, &old.a)).await;
    assert_eq!(r.status(), 500);
    assert_eq!(rec.seen().len(), served, "the fetch was not reached");
    let public = blob("public image");
    public_post(&pool, "3kl3", &public).await;
    let r = get(&e, Some(&x.0), &public_path(AUTHOR, &public)).await;
    assert_eq!(r.status(), 200, "public media still loads");
}

/// An Umbrae post is logged as a kryphocron one is: its page, and its image
/// asked for directly, once the checked bytes are in hand.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn an_umbrae_post_and_its_image_are_logged(pool: PgPool) {
    use crate::media::umbrae_blobs::umbrae_path;
    let png = b"\x89PNG\r\n\x1a\nan Umbrae image".to_vec();
    let image = BlobCid::from_cid(&Cid::for_raw(&png)).unwrap();
    let other = blob("another Umbrae image");
    let fake = Arc::new(FakeUmbraeBlobs {
        reads: true,
        bytes: png,
        asked: Mutex::default(),
    });
    let rec = Arc::new(Recording::default());
    let e = env_with(&pool, Media::new(rec).with_umbrae(fake)).await;
    let post = umbrae_post(&pool, &image, &other).await;
    file_report(&pool, &post).await;
    let x = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let t = sign_in(&pool, TRIAGE, Role::Triage).await;
    let html = e.screen(&x.0, &post).await;
    assert!(html.contains("hidden"), "{html}");
    assert_eq!(
        openings(&pool, MODERATOR).await,
        [(post.clone(), "case".to_owned())]
    );
    // Bytes that are not the CID's are not served, nor logged.
    let r = get(&e, Some(&t.0), &umbrae_path(AUTHOR, &other)).await;
    assert_eq!(r.status(), 404);
    assert!(openings(&pool, TRIAGE).await.is_empty());
    let r = get(&e, Some(&t.0), &umbrae_path(AUTHOR, &image)).await;
    assert_eq!(r.status(), 200);
    assert_eq!(openings(&pool, TRIAGE).await, [(post, "image".to_owned())]);
    for sql in [
        "DELETE FROM post_opening",
        "ALTER TABLE post_opening ADD CONSTRAINT full_disk CHECK (member_did = '')",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    let r = get(&e, Some(&t.0), &umbrae_path(AUTHOR, &image)).await;
    assert_eq!(r.status(), 500);
    assert!(r.bytes().await.unwrap().is_empty());
}
