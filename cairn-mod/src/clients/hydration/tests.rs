use std::sync::Arc;

use chrono::Utc;
use serde_json::json;
use sqlx::PgPool;

use super::*;
use crate::auth::key::SigningKey;
use crate::auth::outbound::ServiceSigner;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clients::pds::PdsClient;
use crate::clients::prism::CallClass;
use crate::clients::prism::e5::E5Client;
use crate::clients::prism::test_support::stub_prism;
use crate::clock::ManualClock;
use crate::config::{NormalizedUrl, PublicSource};
use crate::model::snapshot::chain::{ChainInput, apply_read, read_sources};
use crate::model::snapshot::{NewVersion, Provenance, SourceKind, store_version};
use crate::testing::{Reply, StubServer};

const DID: &str = "did:plc:examplerecordsaaaaaaaaaa";
const POST_FIXTURE: &str = include_str!("../../../tests/fixtures/records/bsky-post.json");
const PROFILE_FIXTURE: &str = include_str!("../../../tests/fixtures/records/bsky-profile.json");
const GET_RECORD: &str = "/xrpc/com.atproto.repo.getRecord";
const REPO_STATUS: &str = "/xrpc/com.atproto.sync.getRepoStatus";
const LATEST_COMMIT: &str = "/xrpc/com.atproto.sync.getLatestCommit";

fn fixture(text: &str) -> serde_json::Value {
    serde_json::from_str(text).unwrap()
}

fn http() -> HttpClient {
    HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    })
}

fn pds_client() -> PdsClient {
    let clock = ManualClock::at(Utc::now());
    let signer = ServiceSigner::new(
        "did:web:mod.example",
        Arc::new(SigningKey::from_bytes([0x42; 32])),
        Arc::new(clock.clone()),
    );
    PdsClient::new(http(), signer, Arc::new(clock), Default::default())
}

struct Chain {
    primary: StubServer,
    fallback: StubServer,
    /// The PLC directory and the author's PDS.
    pds: StubServer,
    hydrator: Hydrator<PdsClient>,
}

async fn chain(with_primary: bool) -> Chain {
    let primary = StubServer::start().await;
    let fallback = StubServer::start().await;
    let pds = StubServer::start().await;
    pds.script(
        "GET",
        &format!("/{DID}"),
        [Reply::json(
            200,
            &json!({"id": DID, "service": [{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer",
                                            "serviceEndpoint": pds.url()}]}),
        )],
    );
    // The account is active at its PDS unless a test says otherwise.
    pds.script(
        "GET",
        REPO_STATUS,
        [Reply::json(200, &json!({"did": DID, "active": true}))],
    );
    pds.script(
        "GET",
        LATEST_COMMIT,
        [Reply::json(
            200,
            &json!({"cid": "bafyreicommit", "rev": "3kaaaaaaaaa43"}),
        )],
    );
    let resolver = DidResolver::with(
        http(),
        Url::parse(&pds.url()).unwrap(),
        Arc::new(ManualClock::at(Utc::now())),
    );
    let hydrator = Hydrator::new(
        AppviewClient::new(http()),
        pds_client(),
        resolver,
        with_primary.then(|| Url::parse(&primary.url()).unwrap()),
        Url::parse(&fallback.url()).unwrap(),
    );
    Chain {
        primary,
        fallback,
        pds,
        hydrator,
    }
}

const PROFILE_PATH: &str = "/xrpc/app.bsky.actor.getProfile";

fn profile_view() -> serde_json::Value {
    json!({"did": DID, "handle": "bsky.app",
           "avatar": "https://cdn.example/img/avatar/plain/did:plc:examplerecordsaaaaaaaaaa/bafkreihwihm6kpd6zuwhhlro75p5qks5qtrcu55jp3gddbfjsieiv7wuka@jpeg"})
}

async fn store_profile(pool: &PgPool) -> String {
    let f = fixture(PROFILE_FIXTURE);
    let mut conn = pool.acquire().await.unwrap();
    store_version(
        &mut conn,
        NewVersion {
            uri: f["uri"].as_str().unwrap(),
            did: DID,
            given_cid: f["cid"].as_str(),
            value: &f["value"],
            source: SourceKind::Pds,
            provenance: Provenance::AuthorPds,
            e5_fallback: false,
            source_relay: None,
            indexed_at: None,
            intake: true,
        },
    )
    .await
    .unwrap();
    f["cid"].as_str().unwrap().to_owned()
}

#[crate::testing::cairn_test]
async fn a_profile_falls_through_every_step_to_the_account_snapshot(pool: PgPool) {
    let c = chain(true).await;
    let cid = store_profile(&pool).await;
    c.primary.script(
        "GET",
        PROFILE_PATH,
        [Reply::xrpc_error(501, "MethodNotImplemented", "off")],
    );
    c.fallback.script(
        "GET",
        PROFILE_PATH,
        [Reply::xrpc_error(400, "AccountTakedown", "taken down")],
    );
    c.pds.script(
        "GET",
        GET_RECORD,
        [Reply::xrpc_error(400, "RecordNotFound", "none")],
    );
    let Hydrated::Record {
        source,
        cid: got,
        value,
    } = c.hydrator.profile(&pool, DID).await
    else {
        panic!("a record");
    };
    assert_eq!(source, HydrationSource::AccountSnapshot);
    assert_eq!(got.as_deref(), Some(cid.as_str()));
    assert_eq!(value.0["displayName"], "Bluesky");
    // Every step was tried, in order.
    assert_eq!(c.primary.requests_to(PROFILE_PATH).len(), 1);
    assert_eq!(c.fallback.requests_to(PROFILE_PATH).len(), 1);
    let pds_reads = c.pds.requests_to(GET_RECORD);
    assert_eq!(pds_reads.len(), 1);
    assert_eq!(
        pds_reads[0].query_param("collection").as_deref(),
        Some(PROFILE)
    );
    assert_eq!(pds_reads[0].query_param("rkey").as_deref(), Some("self"));
}

#[crate::testing::cairn_test]
async fn each_failure_kind_at_the_primary_moves_on_to_the_fallback(pool: PgPool) {
    let failures = [
        Reply::xrpc_error(501, "MethodNotImplemented", "public indexing off"),
        Reply::xrpc_error(400, "InvalidRequest", "Profile not found"),
        Reply::xrpc_error(400, "AccountTakedown", "hidden"),
        Reply::xrpc_error(400, "BlockedActor", "blocked"),
        Reply::json(
            200,
            &json!({"did": "did:plc:otherzaaaaaaaaaaaaaaaaaa", "handle": "x"}),
        ),
        Reply::status(500),
    ];
    for (i, failure) in failures.into_iter().enumerate() {
        let c = chain(true).await;
        c.primary.script("GET", PROFILE_PATH, [failure]);
        c.fallback
            .script("GET", PROFILE_PATH, [Reply::json(200, &profile_view())]);
        let Hydrated::View { source, media, .. } = c.hydrator.profile(&pool, DID).await else {
            panic!("case {i}: a view");
        };
        assert_eq!(source, HydrationSource::FallbackAppview, "case {i}");
        assert_eq!(media.len(), 1, "case {i}");
        assert!(c.pds.requests_to(GET_RECORD).is_empty(), "case {i}");
    }
    // No primary configured: the fallback is the first step.
    let c = chain(false).await;
    c.fallback
        .script("GET", PROFILE_PATH, [Reply::json(200, &profile_view())]);
    assert!(matches!(
        c.hydrator.profile(&pool, DID).await,
        Hydrated::View {
            source: HydrationSource::FallbackAppview,
            ..
        }
    ));
    assert!(c.primary.requests().is_empty());
    // The primary answering ends the chain there.
    let c = chain(true).await;
    c.primary
        .script("GET", PROFILE_PATH, [Reply::json(200, &profile_view())]);
    assert!(matches!(
        c.hydrator.profile(&pool, DID).await,
        Hydrated::View {
            source: HydrationSource::PrimaryAppview,
            ..
        }
    ));
    assert!(c.fallback.requests().is_empty());
}

#[crate::testing::cairn_test]
async fn the_author_pds_answers_when_both_appviews_do_not(pool: PgPool) {
    let c = chain(true).await;
    store_profile(&pool).await;
    let f = fixture(PROFILE_FIXTURE);
    c.primary.script("GET", PROFILE_PATH, [Reply::status(502)]);
    c.fallback.script("GET", PROFILE_PATH, [Reply::status(404)]);
    c.pds.script("GET", GET_RECORD, [Reply::json(200, &f)]);
    let Hydrated::Record { source, .. } = c.hydrator.profile(&pool, DID).await else {
        panic!("a record");
    };
    assert_eq!(
        source,
        HydrationSource::AuthorPds,
        "the PDS comes before the snapshot"
    );
    // The account check ran first, and no read carried credentials.
    let xrpc: Vec<_> = c
        .pds
        .requests()
        .into_iter()
        .filter(|r| r.path.starts_with("/xrpc/"))
        .collect();
    let paths: Vec<&str> = xrpc.iter().map(|r| r.path.as_str()).collect();
    assert_eq!(paths, [REPO_STATUS, LATEST_COMMIT, GET_RECORD]);
    assert!(
        xrpc.iter()
            .all(|r| !r.headers.contains_key("authorization")),
        "unauthenticated"
    );
}

/// The reference PDS passes `getRecord` through to its appview for an
/// account it no longer serves, so the stub answers it with a record
/// that must never be shown: an inactive account is no answer at that step,
/// and the chain moves on.
#[crate::testing::cairn_test]
async fn an_inactive_account_at_the_pds_falls_through_without_get_record(pool: PgPool) {
    let f = fixture(PROFILE_FIXTURE);
    let post = fixture(POST_FIXTURE);
    // (step 1 answer, step 2 answer when step 1 says active)
    let cases = [
        (
            Reply::json(
                200,
                &json!({"did": DID, "active": false, "status": "takendown"}),
            ),
            None,
        ),
        (
            Reply::json(
                200,
                &json!({"did": DID, "active": false, "status": "deactivated"}),
            ),
            None,
        ),
        (Reply::xrpc_error(400, "RepoNotFound", "gone"), None),
        (
            Reply::json(200, &json!({"did": DID, "active": true})),
            Some(Reply::xrpc_error(400, "RepoTakendown", "taken down")),
        ),
        (Reply::status(500), None),
    ];
    let cid = store_profile(&pool).await;
    for (i, (status, commit)) in cases.into_iter().enumerate() {
        let c = chain(true).await;
        c.primary.script("GET", PROFILE_PATH, [Reply::status(502)]);
        c.fallback.script("GET", PROFILE_PATH, [Reply::status(404)]);
        c.pds.script("GET", REPO_STATUS, [status]);
        if let Some(commit) = commit {
            c.pds.script("GET", LATEST_COMMIT, [commit]);
        }
        c.pds.script("GET", GET_RECORD, [Reply::json(200, &f)]);
        let Hydrated::Record {
            source, cid: got, ..
        } = c.hydrator.profile(&pool, DID).await
        else {
            panic!("case {i}: a record");
        };
        assert_eq!(source, HydrationSource::AccountSnapshot, "case {i}");
        assert_eq!(got.as_deref(), Some(cid.as_str()), "case {i}");
        assert!(c.pds.requests_to(GET_RECORD).is_empty(), "case {i}");
        assert_eq!(c.pds.requests_to(REPO_STATUS).len(), 1, "case {i}");

        // A record subject's chain ends there.
        let posts = "/xrpc/app.bsky.feed.getPosts";
        c.primary.script("GET", posts, [Reply::status(502)]);
        c.fallback.script("GET", posts, [Reply::status(502)]);
        c.pds.script("GET", GET_RECORD, [Reply::json(200, &post)]);
        let record = RecordRef {
            did: DID,
            collection: "app.bsky.feed.post",
            rkey: "3l6oveex3ii2l",
        };
        assert_eq!(
            c.hydrator.record(&record).await,
            Hydrated::Unavailable,
            "case {i}"
        );
        assert!(c.pds.requests_to(GET_RECORD).is_empty(), "case {i}");
    }
}

#[crate::testing::cairn_test]
async fn a_record_chain_ends_at_the_pds_and_never_shows_the_evidence(pool: PgPool) {
    let c = chain(true).await;
    let post = fixture(POST_FIXTURE);
    let uri = post["uri"].as_str().unwrap();
    // A stored version exists; hydration still does not use it.
    let mut conn = pool.acquire().await.unwrap();
    store_version(
        &mut conn,
        NewVersion {
            uri,
            did: DID,
            given_cid: post["cid"].as_str(),
            value: &post["value"],
            source: SourceKind::Pds,
            provenance: Provenance::AuthorPds,
            e5_fallback: false,
            source_relay: None,
            indexed_at: None,
            intake: true,
        },
    )
    .await
    .unwrap();
    let posts = "/xrpc/app.bsky.feed.getPosts";
    c.primary
        .script("GET", posts, [Reply::json(200, &json!({"posts": []}))]);
    c.fallback.script(
        "GET",
        posts,
        [Reply::xrpc_error(501, "MethodNotImplemented", "x")],
    );
    c.pds.script("GET", GET_RECORD, [Reply::status(500)]);
    let record = RecordRef {
        did: DID,
        collection: "app.bsky.feed.post",
        rkey: "3l6oveex3ii2l",
    };
    assert_eq!(c.hydrator.record(&record).await, Hydrated::Unavailable);
    assert_eq!(
        c.primary.requests_to(posts)[0]
            .query_param("uris")
            .as_deref(),
        Some(uri)
    );

    // The fallback's post view is used, with its media marked.
    let view = json!({"posts": [{"uri": uri, "cid": post["cid"], "record": post["value"],
        "embed": {"images": [{"thumb": "https://cdn.example/img/feed_thumbnail/plain/did:plc:examplerecordsaaaaaaaaaa/bafkreichzyovokfzmymz36p5jibbjrhsur6n7hjnzxrpbt5jaydp2szvna@jpeg",
                              "fullsize": "https://cdn.example/img/feed_fullsize/plain/x/notacid@jpeg",
                              "alt": "https://not.media.example/"}]}}]});
    c.fallback.script("GET", posts, [Reply::json(200, &view)]);
    let Hydrated::View {
        source, mut media, ..
    } = c.hydrator.record(&record).await
    else {
        panic!("a view");
    };
    assert_eq!(source, HydrationSource::FallbackAppview);
    media.sort_by(|a, b| a.pointer.cmp(&b.pointer));
    assert_eq!(
        media,
        vec![
            MediaUrl {
                pointer: "/embed/images/0/fullsize".into(),
                cid: None
            },
            MediaUrl {
                pointer: "/embed/images/0/thumb".into(),
                cid: Some("bafkreichzyovokfzmymz36p5jibbjrhsur6n7hjnzxrpbt5jaydp2szvna".into())
            },
        ]
    );
}

#[test]
fn media_urls_name_their_cid_in_any_url_shape() {
    for url in [
        "https://cdn.example/img/avatar/plain/did:plc:azaaaaaaaaaaaaaaaaaaaaaa/bafkreihwihm6kpd6zuwhhlro75p5qks5qtrcu55jp3gddbfjsieiv7wuka@jpeg",
        "https://pds.example/xrpc/com.atproto.sync.getBlob?did=did:plc:azaaaaaaaaaaaaaaaaaaaaaa&cid=bafkreihwihm6kpd6zuwhhlro75p5qks5qtrcu55jp3gddbfjsieiv7wuka",
    ] {
        assert_eq!(
            cid_in_url(url).as_deref(),
            Some("bafkreihwihm6kpd6zuwhhlro75p5qks5qtrcu55jp3gddbfjsieiv7wuka"),
            "{url}"
        );
    }
    assert_eq!(cid_in_url("https://cdn.example/img/x.jpg"), None);
}

// The public fallback order, with the real clients against stubs.

struct Sources {
    prism: StubServer,
    pds: StubServer,
    cache: StubServer,
    appview: StubServer,
    e5: E5Client,
}

async fn sources() -> Sources {
    let (prism, client) = stub_prism().await;
    Sources {
        prism,
        pds: StubServer::start().await,
        cache: StubServer::start().await,
        appview: StubServer::start().await,
        e5: E5Client::new(client, CallClass::Interactive),
    }
}

const E5_PATH: &str = "/xrpc/tools.cairn.appview.getRecordVersions";
const POSTS_PATH: &str = "/xrpc/app.bsky.feed.getPosts";

fn order(s: &Sources) -> Vec<PublicSource> {
    vec![
        PublicSource::Prism,
        PublicSource::Pds,
        PublicSource::RecordCache(NormalizedUrl::parse(&s.cache.url()).unwrap()),
        PublicSource::Appview(NormalizedUrl::parse(&s.appview.url()).unwrap()),
    ]
}

/// Read `uri` through `public_sources`, store, and return the stored
/// version's source (if any).
async fn read(
    pool: &PgPool,
    s: &Sources,
    uri: &str,
    public_sources: &[PublicSource],
) -> Option<String> {
    let parsed = crate::model::subject::Subject::record(uri).unwrap();
    let rp = parsed.record_path().unwrap();
    let host = Url::parse(&s.pds.url()).unwrap();
    let mut input = ChainInput::new(
        uri,
        parsed.did(),
        rp.collection(),
        rp.rkey(),
        public_sources,
    );
    input.pds_host = Some(&host);
    let outcome = read_sources(&input, &s.e5, &pds_client(), &AppviewClient::new(http())).await;
    let mut conn = pool.acquire().await.unwrap();
    apply_read(
        &mut conn,
        &input,
        &outcome,
        true,
        &crate::testing::own_takedown_rule(),
    )
    .await
    .unwrap();
    sqlx::query_scalar("SELECT source FROM subject_snapshot WHERE uri = $1")
        .bind(uri)
        .fetch_optional(pool)
        .await
        .unwrap()
}

fn post() -> (String, serde_json::Value) {
    let f = fixture(POST_FIXTURE);
    (f["uri"].as_str().unwrap().to_owned(), f)
}

fn e5_version(f: &serde_json::Value) -> Reply {
    Reply::json(
        200,
        &json!({"uri": f["uri"], "versions": [{"cid": f["cid"], "indexedAt": "2026-11-01T00:00:00Z", "value": f["value"]}],
                "live": {"cid": f["cid"], "at": "2026-11-01T00:00:00Z"}, "degraded": false}),
    )
}

#[crate::testing::cairn_test]
async fn public_order_e5_answers(pool: PgPool) {
    let s = sources().await;
    let (uri, f) = post();
    s.prism.script("GET", E5_PATH, [e5_version(&f)]);
    let src = read(&pool, &s, &uri, &order(&s)).await;
    assert_eq!(src.as_deref(), Some("prism_index"));
    assert!(s.pds.requests().is_empty());
}

#[crate::testing::cairn_test]
async fn public_order_e5_not_found_reads_the_pds(pool: PgPool) {
    let s = sources().await;
    let (uri, f) = post();
    s.prism.script(
        "GET",
        E5_PATH,
        [Reply::xrpc_error(400, "RecordNotFound", "x")],
    );
    // Steps 1–2 show the repo active, so step 3 is sent.
    let did = crate::model::subject::Subject::record(&uri)
        .unwrap()
        .did()
        .to_owned();
    s.pds.script(
        "GET",
        "/xrpc/com.atproto.sync.getRepoStatus",
        [Reply::json(200, &json!({"did": did, "active": true}))],
    );
    s.pds.script(
        "GET",
        "/xrpc/com.atproto.sync.getLatestCommit",
        [Reply::json(
            200,
            &json!({"cid": "bafyreicommit", "rev": "3kaaaaaaaaa43"}),
        )],
    );
    s.pds.script("GET", GET_RECORD, [Reply::json(200, &f)]);
    assert_eq!(
        read(&pool, &s, &uri, &order(&s)).await.as_deref(),
        Some("pds")
    );
    assert!(s.cache.requests().is_empty());
    let paths: Vec<String> = s.pds.requests().into_iter().map(|r| r.path).collect();
    assert_eq!(
        paths,
        [
            "/xrpc/com.atproto.sync.getRepoStatus",
            "/xrpc/com.atproto.sync.getLatestCommit",
            GET_RECORD
        ]
    );
}

#[crate::testing::cairn_test]
async fn public_order_e5_and_pds_fail_the_cache_answers(pool: PgPool) {
    let s = sources().await;
    let (uri, f) = post();
    s.prism.script(
        "GET",
        E5_PATH,
        [Reply::xrpc_error(500, "InternalServerError", "x")],
    );
    s.pds.script("GET", GET_RECORD, [Reply::status(502)]);
    s.cache.script("GET", GET_RECORD, [Reply::json(200, &f)]);
    assert_eq!(
        read(&pool, &s, &uri, &order(&s)).await.as_deref(),
        Some("record_cache")
    );
    assert!(s.appview.requests().is_empty());
}

#[crate::testing::cairn_test]
async fn public_order_all_three_fail_the_appview_answers(pool: PgPool) {
    let s = sources().await;
    let (uri, f) = post();
    s.prism.script(
        "GET",
        E5_PATH,
        [Reply::xrpc_error(501, "MethodNotImplemented", "x")],
    );
    s.pds.script("GET", GET_RECORD, [Reply::status(500)]);
    s.cache.script("GET", GET_RECORD, [Reply::status(404)]);
    s.appview.script(
        "GET",
        POSTS_PATH,
        [Reply::json(
            200,
            &json!({"posts": [{"uri": uri, "cid": f["cid"], "record": f["value"]}]}),
        )],
    );
    assert_eq!(
        read(&pool, &s, &uri, &order(&s)).await.as_deref(),
        Some("appview")
    );
}

#[crate::testing::cairn_test]
async fn public_order_a_list_skips_the_appview_and_is_unavailable(pool: PgPool) {
    let s = sources().await;
    let uri = format!("at://{DID}/app.bsky.graph.list/3klist");
    s.prism.script(
        "GET",
        E5_PATH,
        [Reply::xrpc_error(500, "InternalServerError", "x")],
    );
    s.pds.script("GET", GET_RECORD, [Reply::status(500)]);
    let only = vec![
        PublicSource::Prism,
        PublicSource::Pds,
        PublicSource::Appview(NormalizedUrl::parse(&s.appview.url()).unwrap()),
    ];
    assert_eq!(read(&pool, &s, &uri, &only).await, None);
    assert!(
        s.appview.requests().is_empty(),
        "no appview call for a list"
    );
}

#[crate::testing::cairn_test]
async fn public_order_reordering_changes_the_call_order(pool: PgPool) {
    let s = sources().await;
    let (uri, f) = post();
    s.prism.script("GET", E5_PATH, [e5_version(&f)]);
    s.appview.script(
        "GET",
        POSTS_PATH,
        [Reply::json(
            200,
            &json!({"posts": [{"uri": uri, "cid": f["cid"], "record": f["value"]}]}),
        )],
    );
    let mut reordered = order(&s);
    reordered.rotate_right(1); // appview first
    assert_eq!(
        read(&pool, &s, &uri, &reordered).await.as_deref(),
        Some("appview")
    );
    assert!(
        s.prism.requests_to(E5_PATH).is_empty(),
        "E5 not reached once the appview had it"
    );
}
