//! The CDN invalidation's paths, rows and worker, against the Bunny,
//! CloudFront and video stubs.

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use sqlx::PgPool;

use super::secrets::CredentialsFile;
use super::worker::{self, Endpoints, Outcome, Retried, Secrets, Worker};
use super::*;
use crate::clients::http::{Answer, FetchError, FetchPolicy, HttpClient};
use crate::config::{CdnBunnyConfig, CdnCloudFrontConfig, CdnVideoConfig};
use crate::stubs::{Ctl, cdn as stub};
use crate::testing::{EventFixture, TestSubject};

const DID: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
const CID: &str = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy";
const DIST: &str = "E2STUB";

fn cfg(endpoint: Option<&str>, paths: &[&str]) -> CdnConfig {
    CdnConfig {
        paths: paths.iter().map(|p| (*p).to_owned()).collect(),
        image_uri_endpoint: endpoint.map(str::to_owned),
        bunny: Some(CdnBunnyConfig {
            access_key_file: "/unused".into(),
        }),
        cloudfront: Some(CdnCloudFrontConfig {
            distribution_id: DIST.to_owned(),
            credentials_file: "/unused".into(),
            profile: "default".to_owned(),
        }),
        video: Some(CdnVideoConfig {
            url: "https://video.example/invalidate".to_owned(),
            key_file: "/unused".into(),
        }),
    }
}

/// Ozone's sequential `replace`: zero, one, two and three `%s`.
#[test]
fn templates_are_substituted_as_ozone_does() {
    assert_eq!(substitute("/fixed", DID, CID), "/fixed");
    assert_eq!(substitute("/a/%s", DID, CID), format!("/a/{DID}"));
    assert_eq!(
        substitute("/img/feed_thumbnail/plain/%s/%s@jpeg", DID, CID),
        format!("/img/feed_thumbnail/plain/{DID}/{CID}@jpeg")
    );
    assert_eq!(
        substitute("/%s/%s/%s", DID, CID),
        format!("/{DID}/{CID}/%s"),
        "a third %s stays"
    );
    let c = cfg(None, &["/fixed", "/a/%s/%s"]);
    assert_eq!(templates_without_placeholder(&c), ["/fixed"]);
}

/// Bunny's URLs are Ozone's (`urlPrefix + path`, `async` before `url`);
/// CloudFront's paths join a bare origin with one slash and a path
/// endpoint as Ozone does.
#[test]
fn bunny_urls_and_cloudfront_paths() {
    let t = "/img/feed_thumbnail/plain/%s/%s@jpeg";
    let bare = cfg(Some("https://cdn.example.com"), &[t]);
    assert_eq!(
        bunny_urls(&bare, "did:plc:x", "bafy1"),
        [
            "https://api.bunny.net/purge?async=true&url=https%3A%2F%2Fcdn.example.com%2Fimg%2Ffeed_thumbnail%2Fplain%2Fdid%3Aplc%3Ax%2Fbafy1%40jpeg"
        ]
    );
    assert_eq!(
        cloudfront_paths(&bare, "did:plc:x", "bafy1"),
        ["/img/feed_thumbnail/plain/did:plc:x/bafy1@jpeg"],
        "one slash, not Ozone's two"
    );
    let with_path = cfg(Some("https://cdn.example.com/img"), &["/feed/%s/%s"]);
    assert_eq!(
        cloudfront_paths(&with_path, "did:plc:x", "bafy1"),
        ["/img/feed/did:plc:x/bafy1"]
    );
    let none = cfg(None, &["/feed/%s/%s"]);
    assert_eq!(
        cloudfront_paths(&none, "did:plc:x", "bafy1"),
        ["/feed/did:plc:x/bafy1"]
    );
    assert_eq!(join_prefix("/img/", "x"), "/img/x");
    assert_eq!(join_prefix("/", "/x"), "/x");
    let at = chrono::DateTime::from_timestamp_millis(1_700_000_000_123).unwrap();
    assert_eq!(
        caller_ref("bafy1", at),
        "cf-invalidator-bafy1-1700000000123"
    );
}

fn answer(status: u16, body: &str) -> Result<Answer, FetchError> {
    Ok(Answer {
        status,
        headers: reqwest::header::HeaderMap::new(),
        body: body.as_bytes().to_vec(),
    })
}

fn cf_error(code: &str) -> String {
    format!("<ErrorResponse><Error><Type>Sender</Type><Code>{code}</Code></Error></ErrorResponse>")
}

/// Each answer's class: Bunny's and video's by status, CloudFront's by its
/// XML code.
#[test]
fn answers_are_classed() {
    use worker::{bunny_outcome, cloudfront_outcome, video_outcome};
    assert_eq!(bunny_outcome(&answer(200, "")), Outcome::Done);
    for s in [401, 403, 400, 404] {
        assert!(
            matches!(bunny_outcome(&answer(s, "")), Outcome::Permanent(_)),
            "{s}"
        );
    }
    for s in [408, 429, 500, 503] {
        assert!(
            matches!(bunny_outcome(&answer(s, "")), Outcome::Retry(_)),
            "{s}"
        );
    }
    assert!(matches!(
        bunny_outcome(&Err(FetchError::Timeout)),
        Outcome::Retry(_)
    ));
    assert!(matches!(
        video_outcome(&answer(404, "")),
        Outcome::Permanent(_)
    ));
    assert!(matches!(video_outcome(&answer(429, "")), Outcome::Retry(_)));
    let new = || "cf-new".to_owned();
    assert_eq!(cloudfront_outcome(&answer(201, ""), new), Outcome::Done);
    for code in [
        "TooManyInvalidationsInProgress",
        "Throttling",
        "ServiceUnavailable",
    ] {
        assert!(
            matches!(
                cloudfront_outcome(&answer(400, &cf_error(code)), new),
                Outcome::Retry(_)
            ),
            "{code}"
        );
    }
    assert!(matches!(
        cloudfront_outcome(&answer(503, ""), new),
        Outcome::Retry(_)
    ));
    assert_eq!(
        cloudfront_outcome(
            &answer(409, &cf_error("InvalidationBatchAlreadyExists")),
            new
        ),
        Outcome::NewReference(
            "cf-new".to_owned(),
            "status 409 InvalidationBatchAlreadyExists".to_owned()
        )
    );
    for code in ["NoSuchDistribution", "AccessDenied", "InvalidArgument"] {
        assert!(matches!(
            cloudfront_outcome(&answer(403, &cf_error(code)), new),
            Outcome::Permanent(_)
        ));
    }
}

#[test]
fn the_video_url_sets_did_and_cid_as_url_search_params_does() {
    let u = worker::video_url("https://v.example/inv?x=1&did=old&did=again", DID, CID).unwrap();
    assert_eq!(
        u.as_str(),
        format!("https://v.example/inv?x=1&did=did%3Aplc%3Aauthorzaaaaaaaaaaaaaaaaa&cid={CID}")
    );
}

// The worker against the stubs.

struct Rig {
    bunny: Ctl,
    cloudfront: Ctl,
    video: Ctl,
    worker: Worker,
    event: i64,
}

async fn up(app: axum::Router) -> url::Url {
    let (addr, _) = crate::stubs::spawn(app, "127.0.0.1:0".parse().unwrap()).await;
    url::Url::parse(&format!("http://{addr}")).unwrap()
}

/// The stubs, a takedown event, and a worker whose secrets are the
/// stubs' (CloudFront's in a 0600 credentials file).
async fn rig(pool: &PgPool) -> (Rig, CdnConfig) {
    let bunny = Ctl::new(stub::bunny_initial());
    let cloudfront = Ctl::new(stub::cloudfront_initial());
    cloudfront.update(|s| s["distributions"] = json!([DIST]));
    let video = Ctl::new(stub::video_initial());
    let bunny_url = up(stub::bunny_router(bunny.clone())).await;
    let cf_url = up(stub::cloudfront_router(cloudfront.clone())).await;
    let video_url = up(stub::video_router(video.clone())).await;
    let dir = crate::testing::key_dir();
    let creds = dir.join("aws-credentials");
    std::fs::write(
        &creds,
        "[default]\naws_access_key_id = AKIDCAIRNSTUB\naws_secret_access_key = cairn-stub-secret-access-key\n",
    )
    .unwrap();
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut c = cfg(
        Some("https://cdn.example.com"),
        &[
            "/img/feed_thumbnail/plain/%s/%s@jpeg",
            "/img/feed_fullsize/plain/%s/%s@jpeg",
        ],
    );
    let video_base = format!("{}invalidate", video_url.as_str());
    c.video.as_mut().unwrap().url.clone_from(&video_base);
    let secrets = Secrets::of(
        Some("bunny-stub-key"),
        Some((video_base.as_str(), "video-stub-key")),
        Some((DIST, CredentialsFile::open(&creds, "default").unwrap())),
    );
    let http = HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    });
    let mut w = Worker::new(
        pool.clone(),
        http,
        Arc::new(secrets),
        Endpoints {
            bunny: bunny_url,
            cloudfront: cf_url,
        },
        Arc::new(crate::clock::SystemClock),
    );
    w.api_timeout = Duration::from_millis(500);
    w.video_timeout = Duration::from_millis(500);
    let subject = TestSubject::public_post(DID, "3kpost");
    let event = EventFixture::new("modEventTakedown", &subject)
        .insert(pool)
        .await;
    (
        Rig {
            bunny,
            cloudfront,
            video,
            worker: w,
            event,
        },
        c,
    )
}

async fn write(pool: &PgPool, c: &CdnConfig, event: i64, cids: &[&str]) -> usize {
    let mut conn = pool.acquire().await.unwrap();
    let now: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    let set: BTreeSet<String> = cids.iter().map(|c| (*c).to_owned()).collect();
    write_rows(&mut conn, c, 1, event, DID, &set, now)
        .await
        .unwrap()
}

async fn states(pool: &PgPool) -> Vec<(String, String, i32)> {
    sqlx::query_as("SELECT sender, state, attempts FROM cdn_invalidation ORDER BY sender, id")
        .fetch_all(pool)
        .await
        .unwrap()
}

async fn make_due(pool: &PgPool) {
    sqlx::query("UPDATE cdn_invalidation SET next_attempt_at = clock_timestamp() - interval '1 second' WHERE state = 'pending'")
        .execute(pool)
        .await
        .unwrap();
}

fn requests(c: &Ctl) -> Vec<Value> {
    c.log()
        .into_iter()
        .filter(|e| e["method"] == "POST")
        .collect()
}

/// Each stub receives Ozone's request: Bunny's query with its
/// `AccessKey`, CloudFront's XML batch under a valid SigV4 signature with
/// the stored reference and paths, the video service's `did` and `cid`
/// with its `helper-key`; every row ends `done`.
#[crate::testing::cairn_test]
async fn each_sender_gets_ozones_request(pool: PgPool) {
    let (r, c) = rig(&pool).await;
    assert_eq!(write(&pool, &c, r.event, &[CID]).await, 3);
    assert_eq!(write(&pool, &c, r.event, &[CID]).await, 0, "kept once");
    let report = r.worker.pass().await.unwrap();
    assert_eq!((report.sent, report.done), (3, 3));
    assert!(
        states(&pool)
            .await
            .iter()
            .all(|(_, s, n)| s == "done" && *n == 1)
    );

    let b = requests(&r.bunny);
    assert_eq!(b.len(), 2, "one purge per template");
    assert_eq!(
        b[0]["query"],
        format!(
            "async=true&url=https%3A%2F%2Fcdn.example.com%2Fimg%2Ffeed_thumbnail%2Fplain%2Fdid%3Aplc%3Aauthorzaaaaaaaaaaaaaaaaa%2F{CID}%40jpeg"
        )
    );
    assert_eq!(b[0]["accessKey"], "bunny-stub-key");

    let cf = requests(&r.cloudfront);
    assert_eq!(cf.len(), 1);
    assert_eq!(cf[0]["signature"], "ok", "SigV4 checked by the stub");
    let (reference, paths): (String, Vec<String>) = sqlx::query_as(
        "SELECT caller_ref, paths FROM cdn_invalidation WHERE sender = 'cloudfront'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(reference.starts_with(&format!("cf-invalidator-{CID}-")));
    assert_eq!(
        paths,
        [
            format!("/img/feed_thumbnail/plain/{DID}/{CID}@jpeg"),
            format!("/img/feed_fullsize/plain/{DID}/{CID}@jpeg")
        ]
    );
    assert_eq!(
        cf[0]["body"],
        worker::invalidation_batch(&reference, &paths)
    );
    assert_eq!(
        cf[0]["path"],
        format!("/2020-05-31/distribution/{DIST}/invalidation")
    );

    let v = requests(&r.video);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0]["path"], "/invalidate");
    assert_eq!(
        v[0]["query"],
        format!("did=did%3Aplc%3Aauthorzaaaaaaaaaaaaaaaaa&cid={CID}")
    );
    assert_eq!(v[0]["helperKey"], "video-stub-key");
}

/// A `503` then a `201`: retried with the same reference and paths, then
/// done. A `403` fails at once, counted for the banner, with its status.
#[crate::testing::cairn_test]
async fn a_retry_resends_the_same_batch_and_a_refusal_fails_at_once(pool: PgPool) {
    let (r, c) = rig(&pool).await;
    r.cloudfront
        .update(|s| s["fail"] = json!([{"status": 503, "code": "ServiceUnavailable"}]));
    r.bunny.update(|s| s["fail"] = json!([403]));
    write(&pool, &c, r.event, &[CID]).await;
    r.worker.pass().await.unwrap();
    assert_eq!(
        states(&pool).await,
        [
            ("bunny".to_owned(), "failed".to_owned(), 1),
            ("cloudfront".to_owned(), "pending".to_owned(), 1),
            ("video".to_owned(), "done".to_owned(), 1),
        ]
    );
    let last: Option<String> =
        sqlx::query_scalar("SELECT last_error FROM cdn_invalidation WHERE sender = 'bunny'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(last.as_deref(), Some("status 403"));
    let mut conn = pool.acquire().await.unwrap();
    assert_eq!(
        worker::failed_counts(&mut conn).await.unwrap(),
        [(1, 1)].into_iter().collect()
    );
    // Not due yet: the backoff holds it.
    assert_eq!(r.worker.pass().await.unwrap().sent, 0);
    make_due(&pool).await;
    r.worker.pass().await.unwrap();
    let cf = requests(&r.cloudfront);
    assert_eq!(cf.len(), 2);
    assert_eq!(cf[0]["body"], cf[1]["body"], "the same reference and paths");
    assert_eq!(cf[1]["signature"], "ok");
    assert_eq!(
        states(&pool).await[1],
        ("cloudfront".to_owned(), "done".to_owned(), 2)
    );
}

/// After a template change, a manual retry recomputes a failed row's paths
/// and gives a CloudFront row a new reference, which CloudFront accepts
/// though the old reference already names the old batch there; a Bunny
/// row gets the new purge URLs.
#[crate::testing::cairn_test]
async fn a_manual_retry_sends_corrected_templates_under_a_new_reference(pool: PgPool) {
    let (r, c) = rig(&pool).await;
    write(&pool, &c, r.event, &[CID]).await;
    let (old_ref, old_paths): (String, Vec<String>) = sqlx::query_as(
        "SELECT caller_ref, paths FROM cdn_invalidation WHERE sender = 'cloudfront'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    // The first batch reached AWS under the old reference, then the row
    // failed.
    r.cloudfront.update(|s| {
        s["invalidations"][DIST][&old_ref] =
            json!({"id": "IOLD", "paths": old_paths, "createTime": "2026-01-01T00:00:00.000Z"});
    });
    sqlx::query("UPDATE cdn_invalidation SET state = 'failed', attempts = 12")
        .execute(&pool)
        .await
        .unwrap();
    let mut fixed = c.clone();
    fixed.paths = vec!["/img/avatar/plain/%s/%s@jpeg".to_owned()];
    // A later millisecond than the row's creation, so the reference differs.
    let now = chrono::Utc::now() + chrono::TimeDelta::seconds(1);
    let cf_id: i64 =
        sqlx::query_scalar("SELECT id FROM cdn_invalidation WHERE sender = 'cloudfront'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        worker::retry(&pool, &fixed, cf_id, now).await.unwrap(),
        Retried::Requeued { recomputed: true }
    );
    assert_eq!(
        worker::retry(&pool, &fixed, cf_id, now).await.unwrap(),
        Retried::NotFailed
    );
    assert_eq!(
        worker::retry(&pool, &fixed, 999_999, now).await.unwrap(),
        Retried::NotFound
    );
    let others = worker::retry_failed(&pool, &fixed, None, now)
        .await
        .unwrap();
    assert_eq!(others.len(), 2, "the Bunny and video rows");
    r.worker.pass().await.unwrap();
    assert!(
        states(&pool)
            .await
            .iter()
            .all(|(_, s, n)| s == "done" && *n == 1)
    );
    let cf = requests(&r.cloudfront);
    assert_eq!(cf.len(), 1);
    let (new_ref, new_paths): (String, Vec<String>) = sqlx::query_as(
        "SELECT caller_ref, paths FROM cdn_invalidation WHERE sender = 'cloudfront'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_ne!(new_ref, old_ref);
    assert_eq!(new_paths, [format!("/img/avatar/plain/{DID}/{CID}@jpeg")]);
    assert_eq!(
        cf[0]["body"],
        worker::invalidation_batch(&new_ref, &new_paths)
    );
    let b = requests(&r.bunny);
    assert_eq!(b.len(), 1);
    assert!(b[0]["query"].as_str().unwrap().contains("avatar"));
}

/// Rows committed but never sent (the worker killed before it ran, or
/// mid-send with its claim held) are sent by the next worker; a pass sends
/// at most four requests at once; `done` rows older than 30 days go.
#[crate::testing::cairn_test]
async fn rows_survive_a_crash_and_old_receipts_are_swept(pool: PgPool) {
    let (r, c) = rig(&pool).await;
    write(&pool, &c, r.event, &[CID, "bafkreibbbb", "bafkreicccc"]).await;
    // A worker claimed some and died.
    let claimed = worker::claim(&pool, 4).await.unwrap();
    assert_eq!(claimed.len(), 4);
    assert_eq!(r.worker.pass().await.unwrap().sent, 5, "the rest now");
    // Its lease ends: the four are due again and sent.
    make_due(&pool).await;
    assert_eq!(r.worker.pass().await.unwrap().sent, 4);
    assert!(states(&pool).await.iter().all(|(_, s, _)| s == "done"));
    sqlx::query("UPDATE cdn_invalidation SET done_at = clock_timestamp() - interval '31 days' WHERE id IN (SELECT id FROM cdn_invalidation ORDER BY id LIMIT 2)")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(worker::sweep(&pool).await.unwrap(), 2);
}

/// A CDN that hangs past its timeout or answers `500` never reaches the
/// takedown: the rows are retried until they end `failed` (counted for
/// the banner), and the event, its labels and its outbox rows are what
/// they were.
#[crate::testing::cairn_test]
async fn a_failing_cdn_ends_failed_and_touches_nothing_else(pool: PgPool) {
    let (r, c) = rig(&pool).await;
    r.bunny.update(|s| s["delayMs"] = json!(2_000));
    r.video.update(|s| s["fail"] = json!(vec![500; 20]));
    r.cloudfront
        .update(|s| s["fail"] = json!(vec![json!({"status": 500, "code": "InternalError"}); 20]));
    write(&pool, &c, r.event, &[CID]).await;
    let before: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM moderation_event), (SELECT count(*) FROM label),
                (SELECT count(*) FROM enforcement_outbox)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    for _ in 0..worker::MAX_ATTEMPTS {
        make_due(&pool).await;
        r.worker.pass().await.unwrap();
    }
    assert_eq!(
        states(&pool).await,
        [
            ("bunny".to_owned(), "failed".to_owned(), 12),
            ("cloudfront".to_owned(), "failed".to_owned(), 12),
            ("video".to_owned(), "failed".to_owned(), 12),
        ]
    );
    let after: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM moderation_event), (SELECT count(*) FROM label),
                (SELECT count(*) FROM enforcement_outbox)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(before, after);
    let mut conn = pool.acquire().await.unwrap();
    assert_eq!(
        worker::failed_counts(&mut conn).await.unwrap(),
        [(1, 3)].into_iter().collect()
    );
    let health = worker::sender_health(&pool).await.unwrap();
    assert!(health["bunny"]["lastFailure"].is_string());
}
