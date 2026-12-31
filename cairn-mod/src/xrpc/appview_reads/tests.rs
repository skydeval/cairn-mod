//! The AppView reads, against scripted AppViews.

use std::net::SocketAddr;
use std::sync::Arc;

use sqlx::PgPool;

use super::*;
use crate::auth::key::SigningKey;
use crate::auth::outbound::ServiceSigner;
use crate::auth::roles::Role;
use crate::auth::service::tests::Issuer;
use crate::clients::appview::AppviewClient;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::SystemClock;
use crate::config::{Did, PdsIdentity, PdsTarget};
use crate::model::cid::RecordCid;
use crate::model::record::{encode_block, value_from_json};
use crate::testing::{EventFixture, Reply, StubServer, TestSubject, config_with};
use crate::xrpc::compat_tests::fingerprint;
use crate::xrpc::moderation::GET_RECORD;
use crate::xrpc::tests::{Env, env_of};

const URI: &str = "at://did:plc:authorzaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3kedited";
const KRYPHOCRON: &str =
    "at://did:plc:authorzaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/3k1";
const UMBRAE: &str = "at:space/did:plc:authorzaaaaaaaaaaaaaaaaa/x";
const TARGET: &str = "did:plc:appviewzaaaaaaaaaaaaaaaa";

/// An instance over two AppViews: `first` a configured
/// `[[enforcement.appview]]` target, `second` known by its URL alone.
struct Rig {
    env: Env,
    addr: SocketAddr,
    first: StubServer,
    second: StubServer,
    member: Issuer,
    state: AppState,
}

async fn rig(pool: &PgPool) -> Rig {
    let (first, second) = (StubServer::start().await, StubServer::start().await);
    let mut config = config_with("postgres://u@h/d", "/k", "").config;
    // Answered by the stub directory, which knows no such DID.
    config.prism.did = Did::parse("did:plc:prismprismprismprismpris").unwrap();
    config.hydration.appview_url = Some(normalize_url(&first.url()).unwrap());
    config.hydration.fallback_appview_url = normalize_url(&second.url()).unwrap();
    config.enforcement.appview = vec![PdsTarget {
        current: PdsIdentity {
            url: normalize_url(&first.url()).unwrap(),
            did: Did::parse(TARGET).unwrap(),
        },
        previous: Vec::new(),
    }];
    let env = env_of(pool, config).await;
    let member = env
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let state = AppState {
        appview: Some(
            AppviewClient::new(HttpClient::with_policy(FetchPolicy {
                allow_http: true,
                allow_private: true,
            }))
            .signing_as(ServiceSigner::new(
                "did:web:mod.example",
                Arc::new(SigningKey::from_bytes([0x42; 32])),
                Arc::new(SystemClock),
            )),
        ),
        ..env.state.clone()
    };
    let served = state.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, crate::xrpc::router(served)).await;
    });
    Rig {
        env,
        addr,
        first,
        second,
        member,
        state,
    }
}

impl Rig {
    async fn get(&self, nsid: &str, params: &[(&str, &str)], who: Option<&Issuer>) -> (u16, Value) {
        self.get_with(nsid, params, who, None).await
    }

    async fn get_with(
        &self,
        nsid: &str,
        params: &[(&str, &str)],
        who: Option<&Issuer>,
        labelers: Option<&str>,
    ) -> (u16, Value) {
        let mut req = reqwest::Client::new()
            .get(format!("http://{}/xrpc/{nsid}", self.addr))
            .query(params);
        if let Some(i) = who {
            req = req.bearer_auth(i.token(|_, c| c.lxm = nsid.into()));
        }
        if let Some(l) = labelers {
            req = req.header(ACCEPT_LABELERS, l);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    async fn ask(&self, nsid: &str, params: &[(&str, &str)]) -> (u16, Value) {
        self.get(nsid, params, Some(&self.member)).await
    }

    fn calls(&self) -> usize {
        self.first.requests().len() + self.second.requests().len()
    }
}

fn path(nsid: &str) -> String {
    format!("/xrpc/{nsid}")
}

fn cid_of(v: &Value) -> String {
    RecordCid::of_block(&encode_block(&value_from_json(v).unwrap()).unwrap()).canonical()
}

fn post(text: &str) -> Value {
    json!({"$type": POST, "text": text, "createdAt": "2026-11-01T00:00:00.000Z"})
}

/// The history of [`URI`]: "two", then "one".
fn history() -> Value {
    let view = |text: &str| {
        let record = post(text);
        json!({"uri": URI, "cid": cid_of(&record), "record": record,
               "author": {"did": "did:plc:authorzaaaaaaaaaaaaaaaaa", "handle": "author.example"},
               "indexedAt": "2026-11-01T00:00:01.000Z"})
    };
    json!({"uri": URI, "versions": [view("two"), view("one")]})
}

/// The claims of a recorded request's token.
fn claims(r: &crate::testing::Recorded) -> Value {
    use base64::Engine as _;
    let auth = r.headers["authorization"].to_str().unwrap();
    let token = auth.strip_prefix("Bearer ").unwrap();
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(token.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap()
}

/// Both methods need a member; a refused call asks nothing.
#[crate::testing::cairn_test]
async fn only_a_member_may_ask(pool: PgPool) {
    let r = rig(&pool).await;
    let outsider = r.env.issuer("did:plc:xzaaaaaaaaaaaaaaaaaaaaaa");
    for nsid in [GET_POST_VERSIONS, GET_ATMOSPHERE_RECORD_VIEW] {
        for who in [None, Some(&outsider)] {
            assert_eq!(r.get(nsid, &[("uri", URI)], who).await.0, 401, "{nsid}");
        }
    }
    assert_eq!(r.calls(), 0);
}

/// Each AppView gets a token for itself and the method, never the
/// caller's; the second is asked when the first does not serve the method.
#[crate::testing::cairn_test]
async fn each_appview_gets_its_own_token(pool: PgPool) {
    let r = rig(&pool).await;
    let p = path(GET_POST_VERSIONS);
    r.first.script(
        "GET",
        &p,
        [Reply::xrpc_error(501, "MethodNotImplemented", "no")],
    );
    r.second.script("GET", &p, [Reply::json(200, &history())]);
    let (s, v) = r.ask(GET_POST_VERSIONS, &[("uri", URI)]).await;
    assert_eq!((s, v), (200, history()));
    let own = format!("did:web:127.0.0.1%3A{}", r.second.addr().port());
    for (stub, aud) in [(&r.first, TARGET), (&r.second, own.as_str())] {
        let calls = stub.requests();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].query_param("uri").as_deref(), Some(URI));
        assert!(!calls[0].headers.contains_key(ACCEPT_LABELERS));
        let c = claims(&calls[0]);
        assert_eq!(c["aud"], aud);
        assert_eq!(c["lxm"], GET_POST_VERSIONS);
        assert_eq!(c["iss"], "did:web:mod.example#atproto_labeler");
    }
}

/// A `[prism]` AppView is addressed by its DID when its document names the
/// URL asked.
#[crate::testing::cairn_test]
async fn prism_is_addressed_by_its_own_did(pool: PgPool) {
    let r = rig(&pool).await;
    let prism = "did:plc:prismprismprismprismpris";
    let url = normalize_url(&r.second.url()).unwrap();
    r.env.plc.script(
        "GET",
        &format!("/{prism}"),
        [Reply::json(
            200,
            &json!({"id": prism, "service": [{
                "id": "#bsky_appview", "type": "BskyAppView", "serviceEndpoint": r.second.url()}]}),
        )],
    );
    assert_eq!(appview_did(&r.env.state, &url).await, prism);
    let other = normalize_url("https://api.bsky.app").unwrap();
    assert_eq!(
        appview_did(&r.env.state, &other).await,
        "did:web:api.bsky.app"
    );
}

/// A kryphocron post, an Umbrae address, another record and what is no
/// record are answered from the address alone.
#[crate::testing::cairn_test]
async fn closed_addresses_are_never_asked_for(pool: PgPool) {
    let r = rig(&pool).await;
    // A stored, reported kryphocron post answers as one nobody has.
    let held = TestSubject::kryphocron_post("did:plc:authorzaaaaaaaaaaaaaaaaa", "held");
    EventFixture::new("modEventReport", &held)
        .insert(&pool)
        .await;
    let held = held.uri().unwrap();
    let handle = "at://author.example/tools.kryphocron.feed.postPrivate/3k1";
    let old_form = "at://did:plc:authorzaaaaaaaaaaaaaaaaa/space/x/y/z";
    for uri in [held.as_str(), KRYPHOCRON, handle, UMBRAE, old_form] {
        let (s, v) = r.ask(GET_POST_VERSIONS, &[("uri", uri)]).await;
        assert_eq!(
            (s, v),
            (
                400,
                json!({"error": "NotFound", "message": "Post not found"})
            ),
            "{uri}"
        );
        let (s, v) = r.ask(GET_ATMOSPHERE_RECORD_VIEW, &[("uri", uri)]).await;
        assert_eq!((s, v), (200, json!({})), "{uri}");
        let cid = cid_of(&post("x"));
        let (s, v) = r.ask(GET_RECORD, &[("uri", uri), ("cid", &cid)]).await;
        assert_eq!((s, &v["error"]), (400, &json!("RecordNotFound")), "{uri}");
    }
    for (uri, versions) in [
        (
            "at://did:plc:authorzaaaaaaaaaaaaaaaaa/app.bsky.feed.like/1",
            "NotFound",
        ),
        ("at://author.example/app.bsky.feed.post/1", "NotFound"),
        ("at://did:plc:authorzaaaaaaaaaaaaaaaaa", "NotFound"),
        ("https://example.com", "InvalidRequest"),
        ("", "InvalidRequest"),
    ] {
        let (s, v) = r.ask(GET_POST_VERSIONS, &[("uri", uri)]).await;
        assert_eq!((s, &v["error"]), (400, &json!(versions)), "{uri}");
    }
    for q in [
        &[("uri", "at://author.example/app.bsky.feed.post/1")][..],
        &[("uri", "at://did:plc:authorzaaaaaaaaaaaaaaaaa")],
        &[("uri", "junk")],
        &[],
        &[("uri", URI), ("cid", "junk")],
        &[("uri", URI), ("cid", "")],
    ] {
        let (s, v) = r.ask(GET_ATMOSPHERE_RECORD_VIEW, q).await;
        assert_eq!((s, &v["error"]), (400, &json!("InvalidRequest")), "{q:?}");
    }
    assert_eq!(r.calls(), 0);
}

/// A refusal is passed on; a failure, a token refusal, an answer about
/// another post and no AppView at all are `502`.
#[crate::testing::cairn_test]
async fn refusals_pass_and_failures_do_not(pool: PgPool) {
    let r = rig(&pool).await;
    let p = path(GET_POST_VERSIONS);
    let ok = Reply::json(200, &history());
    let gone = Reply::xrpc_error(400, "NotFound", "Post not found");
    let unserved = Reply::xrpc_error(501, "MethodNotImplemented", "no");
    let unauthorized = Reply::xrpc_error(401, "BadJwtAudience", "no");
    let mut other = history();
    other["versions"][1]["uri"] = json!("at://did:plc:x/app.bsky.feed.post/1");
    let other = Reply::json(200, &other);
    let moved = Reply::status(302).header("location", "https://elsewhere.example/");
    for (n, first, second, want) in [
        (0, &gone, &ok, None),
        (1, &unauthorized, &ok, None),
        (2, &other, &ok, None),
        (3, &gone, &unserved, Some((400, "NotFound"))),
        (4, &unserved, &gone, Some((400, "NotFound"))),
        (5, &unauthorized, &gone, Some((502, "UpstreamFailure"))),
        (6, &moved, &unserved, Some((502, "UpstreamFailure"))),
        (7, &unserved, &unserved, Some((502, "UpstreamFailure"))),
    ] {
        r.first.script("GET", &p, [first.clone()]);
        r.second.script("GET", &p, [second.clone()]);
        let (s, v) = r.ask(GET_POST_VERSIONS, &[("uri", URI)]).await;
        match want {
            None => assert_eq!((s, v), (200, history()), "{n}"),
            Some((status, error)) => {
                assert_eq!((s, &v["error"]), (status, &json!(error)), "{n}");
            }
        }
    }
}

/// An author who blocks the service hides nothing: a history refused to the
/// signed call is asked for once more with no token, for `getRecord` too. A
/// record view, which takes no unsigned call, is not.
#[crate::testing::cairn_test]
async fn a_blocked_service_reads_the_history_signed_out(pool: PgPool) {
    let r = rig(&pool).await;
    let p = path(GET_POST_VERSIONS);
    let gone = Reply::xrpc_error(400, "NotFound", "Post not found");
    let ok = Reply::json(200, &history());
    let one = cid_of(&post("one"));
    let refused = Reply::xrpc_error(401, "BadJwt", "no");
    for (n, signed) in [&gone, &refused].into_iter().enumerate() {
        r.first.script("GET", &p, [signed.clone(), ok.clone()]);
        let (s, v) = r.ask(GET_POST_VERSIONS, &[("uri", URI)]).await;
        assert_eq!((s, v), (200, history()), "{n}");
        let calls = r.first.requests();
        assert_eq!(calls.len(), (n + 1) * 2);
        assert!(calls[n * 2].headers.contains_key("authorization"));
        let again = &calls[n * 2 + 1];
        assert!(!again.headers.contains_key("authorization"));
        assert_eq!(again.query_param("uri").as_deref(), Some(URI));
    }
    r.first.script("GET", &p, [gone.clone(), ok]);
    let (s, v) = r.ask(GET_RECORD, &[("uri", URI), ("cid", &one)]).await;
    assert_eq!((s, &v["value"]), (200, &post("one")), "{v}");
    assert_eq!(r.second.requests().len(), 0);

    // An AppView that takes no unsigned call leaves its refusal standing.
    let unserved = Reply::xrpc_error(501, "MethodNotImplemented", "no");
    r.second.script("GET", &p, [unserved]);
    r.first.script("GET", &p, [gone.clone(), refused]);
    let (s, v) = r.ask(GET_POST_VERSIONS, &[("uri", URI)]).await;
    assert_eq!((s, &v["error"]), (400, &json!("NotFound")));

    let p = path(GET_ATMOSPHERE_RECORD_VIEW);
    r.first.script("GET", &p, [gone.clone()]);
    r.second.script("GET", &p, [gone]);
    let before = r.calls();
    let (s, v) = r.ask(GET_ATMOSPHERE_RECORD_VIEW, &[("uri", URI)]).await;
    assert_eq!((s, &v["error"]), (400, &json!("NotFound")));
    assert_eq!(r.calls(), before + 2, "each asked once");
}

/// Only a short identifier is passed on as an error's name.
#[test]
fn an_error_name_is_a_short_identifier() {
    for (name, passed) in [
        ("NotFound".to_owned(), true),
        ("a".repeat(NAME_MAX), true),
        ("a".repeat(NAME_MAX + 1), false),
        ("Not found".to_owned(), false),
        ("<b>No</b>".to_owned(), false),
        (String::new(), false),
    ] {
        let a = Answer {
            status: 400,
            headers: HeaderMap::new(),
            body: json!({"error": name}).to_string().into_bytes(),
        };
        assert_eq!(matches!(sort(&a), Sorted::Refused(_)), passed, "{name}");
    }
}

/// `getAtmosphereRecordView` sends the CID and the caller's labelers on,
/// and holds the answer to the record and version asked.
#[crate::testing::cairn_test]
async fn a_record_view_is_for_the_version_asked(pool: PgPool) {
    let r = rig(&pool).await;
    let p = path(GET_ATMOSPHERE_RECORD_VIEW);
    let uri = "at://did:plc:authorzaaaaaaaaaaaaaaaaa/site.standard.document/test";
    let record = json!({"title": "An article"});
    let cid = cid_of(&record);
    let body = json!({
        "view": {"$type": "app.bsky.embed.external#viewArticle", "uri": "https://example.com/a",
                 "title": "An article", "description": ""},
        "associatedRefs": [{"uri": uri, "cid": cid}],
        "associatedRecords": [record],
    });
    r.first.script("GET", &p, [Reply::json(200, &body)]);
    let labelers = "did:plc:labelerone;redact, did:plc:labelertwo";
    let q = [("uri", uri), ("cid", cid.as_str())];
    let (s, v) = r
        .get_with(
            GET_ATMOSPHERE_RECORD_VIEW,
            &q,
            Some(&r.member),
            Some(labelers),
        )
        .await;
    assert_eq!((s, &v), (200, &body));
    let call = &r.first.requests()[0];
    assert_eq!(call.query_param("cid").as_deref(), Some(cid.as_str()));
    assert_eq!(call.headers[ACCEPT_LABELERS], labelers);
    assert_eq!(claims(call)["lxm"], GET_ATMOSPHERE_RECORD_VIEW);
    assert_eq!(r.second.requests().len(), 0);

    // A view that does not say which record it is of is never served.
    let mut unnamed = body.clone();
    unnamed["associatedRefs"] = json!([]);
    unnamed["associatedRecords"] = json!([]);
    r.second.script("GET", &p, [Reply::status(500)]);
    for b in [unnamed, json!({"view": body["view"]})] {
        r.first.script("GET", &p, [Reply::json(200, &b)]);
        assert_eq!(r.ask(GET_ATMOSPHERE_RECORD_VIEW, &q).await.0, 502, "{b}");
    }

    // A missing record is `{}`; another version is never served.
    r.first.script("GET", &p, [Reply::json(200, &json!({}))]);
    assert_eq!(
        r.ask(GET_ATMOSPHERE_RECORD_VIEW, &q).await,
        (200, json!({}))
    );
    r.first.script("GET", &p, [Reply::json(200, &body)]);
    r.second.script("GET", &p, [Reply::status(500)]);
    let other = cid_of(&json!({"title": "Another"}));
    let q = [("uri", uri), ("cid", other.as_str())];
    assert_eq!(r.ask(GET_ATMOSPHERE_RECORD_VIEW, &q).await.0, 502);

    // A header past the limit is refused, not cut.
    let long = "did:plc:labelerone,".repeat(300);
    let before = r.calls();
    let (s, _) = r
        .get_with(
            GET_ATMOSPHERE_RECORD_VIEW,
            &[("uri", uri)],
            Some(&r.member),
            Some(&long),
        )
        .await;
    assert_eq!((s, r.calls()), (400, before));
}

/// A closed post an AppView put in its answer is not passed on; the
/// record's own reference to it is.
#[crate::testing::cairn_test]
async fn closed_posts_in_an_answer_stay_closed(pool: PgPool) {
    let r = rig(&pool).await;
    let quote = |uri: &str| json!({"record": {"uri": uri, "cid": "bafy", "value": {"text": "closed words"}}});
    let mut h = history();
    for (n, uri) in [KRYPHOCRON, UMBRAE].into_iter().enumerate() {
        h["versions"][n]["embed"] = quote(uri);
        h["versions"][n]["record"]["embed"] = json!({"record": {"uri": uri, "cid": "bafy"}});
    }
    r.first
        .script("GET", &path(GET_POST_VERSIONS), [Reply::json(200, &h)]);
    let (s, v) = r.ask(GET_POST_VERSIONS, &[("uri", URI)]).await;
    assert_eq!(s, 200);
    assert!(!v.to_string().contains("closed words"), "{v}");
    for (n, uri) in [KRYPHOCRON, UMBRAE].into_iter().enumerate() {
        assert_eq!(v["versions"][n]["embed"]["record"]["notFound"], true);
        assert_eq!(v["versions"][n]["record"], h["versions"][n]["record"]);
        assert_eq!(v["versions"][n]["record"]["embed"]["record"]["uri"], uri);
    }

    let uri = "at://did:plc:authorzaaaaaaaaaaaaaaaaa/site.standard.document/test";
    let body = json!({
        "view": {"title": "t", "source": {"uri": KRYPHOCRON, "text": "closed words"}},
        "associatedRefs": [{"uri": uri, "cid": "b"}, {"uri": UMBRAE, "cid": "c"},
                           {"uri": KRYPHOCRON, "cid": "d"}],
        "associatedRecords": [{"title": "t"}, {"text": "closed words"}, {"text": "closed words"}],
    });
    r.first.script(
        "GET",
        &path(GET_ATMOSPHERE_RECORD_VIEW),
        [Reply::json(200, &body)],
    );
    let (s, v) = r.ask(GET_ATMOSPHERE_RECORD_VIEW, &[("uri", uri)]).await;
    assert_eq!(s, 200);
    assert!(!v.to_string().contains("closed words"), "{v}");
    assert_eq!(v["associatedRefs"], json!([{"uri": uri, "cid": "b"}]));
    assert_eq!(v["associatedRecords"], json!([{"title": "t"}]));
}

/// `getRecord` with the CID of a version cairn does not hold answers it
/// from the post's history, its CID checked, and stores nothing; without a
/// CID, for another CID or without an answer it is `RecordNotFound`.
#[crate::testing::cairn_test]
async fn get_record_answers_an_older_version(pool: PgPool) {
    let r = rig(&pool).await;
    let p = path(GET_POST_VERSIONS);
    r.first.script("GET", &p, [Reply::json(200, &history())]);
    let one = cid_of(&post("one"));
    let before = fingerprint(&pool).await;
    let (s, v) = r.ask(GET_RECORD, &[("uri", URI), ("cid", &one)]).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        (&v["uri"], &v["cid"], &v["value"]),
        (&json!(URI), &json!(one), &post("one"))
    );
    assert_eq!(v["repo"]["did"], "did:plc:authorzaaaaaaaaaaaaaaaaa");
    assert_eq!((&v["blobs"], &v["labels"]), (&json!([]), &json!([])));
    assert_eq!(v["moderation"], json!({}));
    assert_eq!(fingerprint(&pool).await, before);

    let missing = json!({"error": "RecordNotFound",
                         "message": format!("Could not locate record: {URI}")});
    let calls = r.calls();
    assert_eq!(
        r.ask(GET_RECORD, &[("uri", URI)]).await,
        (400, missing.clone())
    );
    let q = [("uri", URI), ("cid", "junk")];
    assert_eq!(r.ask(GET_RECORD, &q).await, (400, missing.clone()));
    assert_eq!(r.calls(), calls, "nothing to look for");
    let third = cid_of(&post("three"));
    let q = [("uri", URI), ("cid", third.as_str())];
    assert_eq!(r.ask(GET_RECORD, &q).await, (400, missing.clone()));
    // A value that is not the CID's.
    let mut forged = history();
    forged["versions"][1]["record"]["text"] = json!("forged");
    r.first.script("GET", &p, [Reply::json(200, &forged)]);
    let q = [("uri", URI), ("cid", one.as_str())];
    assert_eq!(r.ask(GET_RECORD, &q).await, (400, missing.clone()));
    r.first.script("GET", &p, [Reply::status(503)]);
    r.second.script("GET", &p, [Reply::status(503)]);
    assert_eq!(r.ask(GET_RECORD, &q).await, (400, missing));
}

/// A page of accounts and a profile are asked with no token, a bad entry is
/// left out, and an answer about someone else is not used.
#[crate::testing::cairn_test]
async fn lists_and_profiles_are_read_signed_out(pool: PgPool) {
    const DID: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
    const FAN: &str = "did:plc:fanzaaaaaaaaaaaaaaaaaaaa";
    let r = rig(&pool).await;
    r.first.script(
        "GET",
        &path(GET_FOLLOWERS),
        [Reply::json(
            200,
            &json!({"subject": {"did": "did:plc:otherzaaaaaaaaaaaaaaaaaa"}, "followers": []}),
        )],
    );
    r.second.script(
        "GET",
        &path(GET_FOLLOWERS),
        [Reply::json(
            200,
            &json!({"subject": {"did": DID}, "cursor": "next", "followers": [
                {"did": FAN, "handle": "handle.invalid", "displayName": "Fan"},
                {"did": "https://evil.example"}, {"handle": "x.example"}, 4]}),
        )],
    );
    let page = people(&r.state, List::Followers, DID, Some("c1"))
        .await
        .unwrap();
    let fan = Person {
        did: FAN.to_owned(),
        handle: String::new(),
        name: "Fan".to_owned(),
    };
    assert_eq!(
        (page.people, page.cursor.as_deref()),
        (vec![fan], Some("next"))
    );
    r.first.script(
        "GET",
        &path(GET_LIKES),
        [Reply::json(
            200,
            &json!({"uri": URI, "likes": [{"actor": {"did": FAN, "handle": "fan.example"}}]}),
        )],
    );
    let page = people(&r.state, List::Likes, URI, None).await.unwrap();
    assert_eq!(page.people[0].handle, "fan.example");
    assert_eq!(page.cursor, None);
    r.first.script(
        "GET",
        &path(GET_PROFILE),
        [Reply::json(200, &json!({"did": DID, "links": []}))],
    );
    assert_eq!(profile(&r.state, DID).await.unwrap()["did"], DID);
    for stub in [&r.first, &r.second] {
        for call in stub.requests() {
            assert!(!call.headers.contains_key("authorization"));
        }
    }
}

/// A kryphocron or Umbrae post's address, and anything else that is not what
/// a list is of, is asked of nobody.
#[crate::testing::cairn_test]
async fn a_guarded_posts_likes_are_asked_of_nobody(pool: PgPool) {
    let r = rig(&pool).await;
    let mut said = Vec::new();
    for uri in [
        KRYPHOCRON,
        UMBRAE,
        "at://did:plc:authorzaaaaaaaaaaaaaaaaa/app.bsky.graph.list/3k1",
    ] {
        let e = people(&r.state, List::Likes, uri, None).await.unwrap_err();
        said.push((e.status(), e.body().error.clone()));
        assert!(
            people(&r.state, List::Follows, uri, None).await.is_err(),
            "{uri}"
        );
        assert!(profile(&r.state, uri).await.is_err(), "{uri}");
    }
    said.dedup();
    assert_eq!(said.len(), 1, "one answer for all of them");
    let long = "c".repeat(MAX_CURSOR + 1);
    assert!(
        people(&r.state, List::Likes, URI, Some(&long))
            .await
            .is_err()
    );
    assert_eq!(r.calls(), 0);
}

/// A search asks its own AppView alone, signed for it; what comes back
/// beside public posts is left out; a search that names a closed post, and
/// one with no source set up, are asked of nobody.
#[crate::testing::cairn_test]
async fn a_search_finds_public_posts_only(pool: PgPool) {
    const DID: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
    let mut r = rig(&pool).await;
    let none = search_posts(&r.state, "cats", Order::Top, None).await;
    assert_eq!(none.unwrap_err().status().as_u16(), 501, "not set up");
    let source = StubServer::start().await;
    let mut config = (*r.state.config).clone();
    config.hydration.search_appview_url = Some(normalize_url(&source.url()).unwrap());
    r.state.config = Arc::new(config);
    let view = |uri: &str, did: &str| {
        json!({"uri": uri, "cid": "x", "author": {"did": did, "handle": "a.example"},
               "record": {"text": "two cats", "createdAt": "2026-01-02T03:04:05Z",
                          "embed": {"$type": "app.bsky.embed.images",
                                    "images": [{"alt": "a cat"}, {"alt": ""}]}}})
    };
    source.script(
        "GET",
        &path(SEARCH_POSTS),
        [Reply::json(
            200,
            &json!({"cursor": "c2", "posts": [
                view(URI, DID), view(KRYPHOCRON, DID), view(UMBRAE, DID),
                view(URI, "did:plc:otherzaaaaaaaaaaaaaaaaaa"), 4]}),
        )],
    );
    let found = search_posts(&r.state, "two cats", Order::Latest, None)
        .await
        .unwrap();
    assert_eq!(found.cursor.as_deref(), Some("c2"));
    assert_eq!(found.posts.len(), 1, "{:?}", found.posts);
    let p = &found.posts[0];
    assert_eq!(
        (p.uri.as_str(), p.text.as_str(), p.media.as_str()),
        (URI, "two cats", "2 pictures")
    );
    assert_eq!(p.alts, ["a cat"]);
    let asked = source.requests();
    assert_eq!(asked.len(), 1);
    assert_eq!(claims(&asked[0])["lxm"], SEARCH_POSTS);
    for q in [
        KRYPHOCRON.to_owned(),
        format!("see {UMBRAE} now"),
        format!("url:{KRYPHOCRON}"),
        UMBRAE.replacen("at:", "At:", 1),
        UMBRAE.to_uppercase(),
        KRYPHOCRON.replacen("at:", "AT:", 1),
        KRYPHOCRON.to_uppercase(),
        UMBRAE.replace(':', "%3A").replace('/', "%2F"),
        KRYPHOCRON.replace(':', "%3a").replace('/', "%2f"),
        KRYPHOCRON.replace(':', "%253A").replace('/', "%25252F"),
        KRYPHOCRON.replace("at://", ""),
        "TOOLS.kryphocron.feed.postPrivate/3k".to_owned(),
        "author.example/tools.umbrae.post".to_owned(),
        "see tools.umbrae.repost%2F3k".to_owned(),
        "at://did:plc:authorzaaaaaaaaaaaaaaaaa/space/x/y".to_owned(),
        "AT://did:plc:authorzaaaaaaaaaaaaaaaaa/Space/x/y".to_owned(),
        "https://client.example/profile/a.example/ppost/3k".to_owned(),
        "https://client.example/profile/a.example/HPOST/3k".to_owned(),
        String::new(),
        "a".repeat(MAX_SEARCH + 1),
    ] {
        let e = search_posts(&r.state, &q, Order::Top, None).await;
        assert_eq!(e.unwrap_err().status().as_u16(), 400, "{q}");
    }
    assert_eq!(source.requests().len(), 1);
    assert_eq!(r.calls(), 0, "the other AppViews");
    let cursor = search_posts(&r.state, "cats", Order::Top, Some(UMBRAE)).await;
    assert_eq!(cursor.unwrap_err().status().as_u16(), 400);
    assert_eq!(source.requests().len(), 1);
    // Words alone name no post.
    for q in [
        "tools.umbrae.post",
        "100%",
        "50%off at:spacecraft",
        "at: space",
    ] {
        assert!(!guarded_words(q), "{q}");
    }

    // An AppView that takes no search from cairn is not a passing fault.
    let errors = [
        (403, json!({"error": "Forbidden"})),
        (501, json!({"error": "MethodNotImplemented"})),
        (404, json!({"error": "XRPCNotSupported"})),
        (500, json!({"error": "Oops"})),
    ];
    for (status, body) in errors {
        source.script("GET", &path(SEARCH_POSTS), [Reply::json(status, &body)]);
        let e = search_posts(&r.state, "cats", Order::Top, None)
            .await
            .unwrap_err();
        assert_eq!(e.status().as_u16(), 502, "{status}");
        assert_eq!(
            e.body().error == SEARCH_NOT_ALLOWED,
            status != 500,
            "{status}"
        );
    }
}
