//! The outside-service stubs: chat, divert, AppView, jetstream, the CDN
//! senders, the https front, the PDS stub's revocation, preferences,
//! proxied reads and password sessions, and prism's read of cairn's
//! trusted verifier.

use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine;
use futures_util::StreamExt;
use serde_json::{Value, json};

use super::*;
use crate::auth::key::SigningKey;
use crate::auth::outbound::ServiceSigner;
use crate::clock::SystemClock;

async fn up(app: Router) -> String {
    let (addr, _task): (SocketAddr, _) = spawn(app, "127.0.0.1:0".parse().unwrap()).await;
    format!("http://{addr}")
}

fn signer() -> ServiceSigner {
    ServiceSigner::new(
        "did:web:mod.example",
        Arc::new(SigningKey::from_bytes([7; 32])),
        Arc::new(SystemClock),
    )
}

async fn get_with(url: &str, bearer: Option<String>) -> (u16, Value) {
    let mut r = reqwest::Client::new().get(url);
    if let Some(b) = bearer {
        r = r.header("authorization", b);
    }
    let resp = r.send().await.unwrap();
    let s = resp.status().as_u16();
    (s, resp.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn the_chat_stub_checks_service_auth_and_answers_message_context() {
    let ctl = Ctl::new(chat::initial());
    ctl.update(|s| {
        s["did"] = json!("did:web:chat.example");
        s["convos"]["c1"] = json!({"members": ["did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa"],
            "messages": (1..=9).map(|i| json!({"id": format!("m{i}"), "sender": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
                                                 "text": format!("t{i}")})).collect::<Vec<_>>()});
    });
    let base = up(chat::router(ctl.clone())).await;
    let url = format!(
        "{base}/xrpc/{}?convoId=c1&messageId=m5&before=2&after=1",
        chat::GET_MESSAGE_CONTEXT
    );
    let wrong_aud = signer().bearer("did:web:other.example", chat::GET_MESSAGE_CONTEXT);
    assert_eq!(get_with(&url, Some(wrong_aud)).await.0, 401);
    let wrong_lxm = signer().bearer("did:web:chat.example", chat::GET_CONVO);
    assert_eq!(get_with(&url, Some(wrong_lxm)).await.0, 401);
    let ok = || Some(signer().bearer("did:web:chat.example", chat::GET_MESSAGE_CONTEXT));
    let (s, body) = get_with(&url, ok()).await;
    assert_eq!(s, 200);
    let ids: Vec<&str> = body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["m3", "m4", "m5", "m6"]);
    ctl.update(|s| s["fail"][chat::GET_MESSAGE_CONTEXT] = json!([502]));
    assert_eq!(get_with(&url, ok()).await.0, 502);
    assert_eq!(get_with(&url, ok()).await.0, 200, "the queue is spent");

    let members = format!("{base}/xrpc/{}?convoId=c1", chat::GET_CONVO_MEMBERS);
    let (s, body) = get_with(
        &members,
        Some(signer().bearer("did:web:chat.example", chat::GET_CONVO_MEMBERS)),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(
        body["members"],
        json!([{"did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa"}, {"did": "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa"}])
    );
    let meta = format!(
        "{base}/xrpc/{}?actor=did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
        chat::GET_ACTOR_METADATA
    );
    let (_, body) = get_with(
        &meta,
        Some(signer().bearer("did:web:chat.example", chat::GET_ACTOR_METADATA)),
    )
    .await;
    assert_eq!(body["all"]["messagesSent"], 0);
}

#[tokio::test]
async fn the_divert_stub_takes_basic_auth_and_keeps_each_upload() {
    let ctl = Ctl::new(divert::initial());
    let base = up(divert::router(ctl.clone())).await;
    let url = format!(
        "{base}{}?did=did:plc:azaaaaaaaaaaaaaaaaaaaaaa&uri=at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1",
        divert::REPORT_BLOB
    );
    let client = reqwest::Client::new();
    let send = |auth: &str| {
        client
            .post(&url)
            .header("authorization", auth.to_owned())
            .header("content-type", "image/png")
            .body(b"blob bytes".to_vec())
            .send()
    };
    let good = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("admin:divert-secret")
    );
    let bad = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("admin:wrong")
    );
    assert_eq!(send(&bad).await.unwrap().status(), 401);
    ctl.update(|s| s["fail"] = json!([503]));
    assert_eq!(send(&good).await.unwrap().status(), 503);
    assert_eq!(send(&good).await.unwrap().status(), 200);
    let uploads = ctl.state()["uploads"].clone();
    assert_eq!(uploads.as_array().unwrap().len(), 1, "{uploads}");
    assert_eq!(uploads[0]["did"], "did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
    assert_eq!(uploads[0]["size"], 10);
    assert_eq!(uploads[0]["contentType"], "image/png");
    assert_eq!(
        uploads[0]["cid"],
        crate::model::labeler::profile::blob_cid(b"blob bytes")
    );
}

#[tokio::test]
async fn the_appview_stub_takes_pushes_under_its_own_did() {
    let ctl = Ctl::new(appview::initial());
    ctl.update(|s| {
        s["did"] = json!("did:web:appview.example");
        s["profiles"]["did:plc:azaaaaaaaaaaaaaaaaaaaaaa"] =
            json!({"did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "handle": "a.test"});
    });
    let base = up(appview::router(ctl.clone())).await;
    let push = |aud: &str| {
        reqwest::Client::new()
            .post(format!("{base}/xrpc/com.atproto.admin.updateSubjectStatus"))
            .header(
                "authorization",
                signer().bearer(aud, "com.atproto.admin.updateSubjectStatus"),
            )
            .json(
                &json!({"subject": {"$type": "com.atproto.admin.defs#repoRef", "did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa"},
                          "takedown": {"applied": true, "ref": "r1"}}),
            )
            .send()
    };
    assert_eq!(push("did:web:pds.example").await.unwrap().status(), 401);
    assert_eq!(push("did:web:appview.example").await.unwrap().status(), 200);
    assert_eq!(
        ctl.state()["takedowns"]["did:plc:azaaaaaaaaaaaaaaaaaaaaaa"]["applied"],
        true
    );
    let (s, body) = get_with(
        &format!("{base}/xrpc/app.bsky.actor.getProfiles?actors=did:plc:azaaaaaaaaaaaaaaaaaaaaaa&actors=b.test"),
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(body["profiles"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn the_jetstream_stub_filters_replays_from_a_cursor_and_streams_live() {
    let ctl = Ctl::new(jetstream::initial());
    let ev = |did: &str, t: i64, coll: &str| {
        json!({"did": did, "time_us": t, "kind": "commit",
               "commit": {"operation": "create", "collection": coll, "rkey": "3k", "record": {}}})
    };
    jetstream::push(
        &ctl,
        ev(
            "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
            10,
            "app.bsky.graph.verification",
        ),
    );
    jetstream::push(
        &ctl,
        ev("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", 20, "app.bsky.feed.post"),
    );
    jetstream::push(
        &ctl,
        ev(
            "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa",
            30,
            "app.bsky.graph.verification",
        ),
    );
    jetstream::push(
        &ctl,
        json!({"did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "time_us": 40, "kind": "identity", "identity": {}}),
    );
    let base = up(jetstream::router(ctl.clone())).await;
    let ws = base.replace("http://", "ws://");
    let url = format!(
        "{ws}{}?wantedCollections=app.bsky.graph.verification&wantedDids=did:plc:azaaaaaaaaaaaaaaaaaaaaaa&cursor=5",
        jetstream::SUBSCRIBE
    );
    let (mut sock, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let mut next = async || -> Value {
        let m = tokio::time::timeout(std::time::Duration::from_secs(5), sock.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        serde_json::from_str(m.to_text().unwrap()).unwrap()
    };
    assert_eq!(next().await["time_us"], 10);
    assert_eq!(
        next().await["kind"],
        "identity",
        "identity frames pass the collection filter"
    );
    jetstream::push(
        &ctl,
        ev(
            "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa",
            50,
            "app.bsky.graph.verification",
        ),
    );
    jetstream::push(
        &ctl,
        ev(
            "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
            60,
            "app.bsky.graph.verification",
        ),
    );
    assert_eq!(next().await["time_us"], 60, "live, filtered by DID");
    let log = ctl.log();
    assert!(log[0]["query"].as_str().unwrap().contains("cursor=5"));
}

#[test]
fn the_sigv4_signer_matches_the_published_get_vanilla_vector() {
    // AWS's SigV4 test suite, `get-vanilla`.
    let headers = vec![
        ("host".to_owned(), "example.amazonaws.com".to_owned()),
        ("x-amz-date".to_owned(), "20150830T123600Z".to_owned()),
    ];
    let signed = vec!["host".to_owned(), "x-amz-date".to_owned()];
    let empty = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b""));
    let canonical = cdn::canonical_request("GET", "/", None, &headers, &signed, &empty);
    assert_eq!(
        canonical,
        "GET\n/\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\n\
         e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        cdn::signature(
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "20150830T123600Z",
            "us-east-1",
            "service",
            &canonical
        ),
        "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
    );
}

/// Sign a CloudFront `CreateInvalidation` as a client does.
fn cf_request(
    base: &str,
    dist: &str,
    caller_ref: &str,
    paths: &[&str],
    secret: &str,
) -> reqwest::RequestBuilder {
    let items: String = paths.iter().map(|p| format!("<Path>{p}</Path>")).collect();
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><InvalidationBatch xmlns=\"http://cloudfront.amazonaws.com/doc/2020-05-31/\">\
         <Paths><Quantity>{}</Quantity><Items>{items}</Items></Paths>\
         <CallerReference>{caller_ref}</CallerReference></InvalidationBatch>",
        paths.len()
    );
    let path = format!("/2020-05-31/distribution/{dist}/invalidation");
    let host = base.trim_start_matches("http://").to_owned();
    let amz_date = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let hash = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(body.as_bytes()));
    let headers = vec![
        ("host".to_owned(), host),
        ("x-amz-date".to_owned(), amz_date.clone()),
    ];
    let signed = vec!["host".to_owned(), "x-amz-date".to_owned()];
    let canonical = cdn::canonical_request("POST", &path, None, &headers, &signed, &hash);
    let sig = cdn::signature(secret, &amz_date, "us-east-1", "cloudfront", &canonical);
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential=AKIDCAIRNSTUB/{}/us-east-1/cloudfront/aws4_request, \
         SignedHeaders=host;x-amz-date, Signature={sig}",
        &amz_date[..8]
    );
    reqwest::Client::new()
        .post(format!("{base}{path}"))
        .header("x-amz-date", amz_date)
        .header("authorization", auth)
        .body(body)
}

#[tokio::test]
async fn the_cloudfront_stub_checks_sigv4_and_reused_references() {
    let ctl = Ctl::new(cdn::cloudfront_initial());
    let base = up(cdn::cloudfront_router(ctl.clone())).await;
    let secret = "cairn-stub-secret-access-key";
    let r = cf_request(&base, "E2STUB", "ref-1", &["/a", "/b"], "wrong")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert!(r.text().await.unwrap().contains("SignatureDoesNotMatch"));

    let r = cf_request(&base, "E2STUB", "ref-1", &["/a", "/b"], secret)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let first = r.text().await.unwrap();
    let id = cdn::xml_texts(&first, "Id")[0].clone();

    // The same batch under the same reference: the same invalidation.
    let r = cf_request(&base, "E2STUB", "ref-1", &["/a", "/b"], secret)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    assert_eq!(cdn::xml_texts(&r.text().await.unwrap(), "Id")[0], id);
    // Another batch under it: 409.
    let r = cf_request(&base, "E2STUB", "ref-1", &["/c"], secret)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 409);
    assert!(
        r.text()
            .await
            .unwrap()
            .contains("InvalidationBatchAlreadyExists")
    );
    // A scripted throttle, then an unknown distribution.
    ctl.update(|s| {
        s["fail"] = json!([{"status": 400, "code": "Throttling"}]);
        s["distributions"] = json!(["E2STUB"]);
    });
    let r = cf_request(&base, "E2STUB", "ref-2", &["/c"], secret)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    assert!(r.text().await.unwrap().contains("Throttling"));
    let r = cf_request(&base, "EOTHER", "ref-3", &["/c"], secret)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
}

#[tokio::test]
async fn the_bunny_and_video_stubs_check_their_keys_and_log_the_query() {
    let bunny = Ctl::new(cdn::bunny_initial());
    let base = up(cdn::bunny_router(bunny.clone())).await;
    let q = "async=true&url=https%3A%2F%2Fcdn.example%2Fimg%2Fa%2Fb%40jpeg";
    let send = |key: &str| {
        reqwest::Client::new()
            .post(format!("{base}/purge?{q}"))
            .header("AccessKey", key.to_owned())
            .send()
    };
    assert_eq!(send("nope").await.unwrap().status(), 401);
    assert_eq!(send("bunny-stub-key").await.unwrap().status(), 200);
    assert_eq!(bunny.log()[1]["query"], q, "the query as sent");

    let video = Ctl::new(cdn::video_initial());
    let base = up(cdn::video_router(video.clone())).await;
    let send = |key: &str| {
        reqwest::Client::new()
            .post(format!(
                "{base}/invalidate?did=did:plc:azaaaaaaaaaaaaaaaaaaaaaa&cid=bafy"
            ))
            .header("helper-key", key.to_owned())
            .send()
    };
    assert_eq!(send("nope").await.unwrap().status(), 401);
    video.update(|s| s["fail"] = json!([500]));
    assert_eq!(send("video-stub-key").await.unwrap().status(), 500);
    assert_eq!(send("video-stub-key").await.unwrap().status(), 200);
    assert_eq!(video.log()[2]["path"], "/invalidate");
}

#[tokio::test]
async fn the_https_front_switches_did_json_and_dispatches_by_host() {
    let web_ctl = Ctl::new(web::initial());
    web_ctl.update(|s| {
        s["didDocs"]["labeler.sandbox.test"] = json!({"id": "did:web:labeler.sandbox.test"});
    });
    let bunny = Ctl::new(cdn::bunny_initial());
    let front = web::dispatch(
        vec![(web::BUNNY_HOST.to_owned(), cdn::bunny_router(bunny.clone()))],
        web::router(web_ctl.clone()),
    );
    let base = up(front).await;
    let did = |host: &str| {
        reqwest::Client::new()
            .get(format!("{base}/.well-known/did.json"))
            .header("host", host.to_owned())
            .send()
    };
    let r = did("labeler.sandbox.test:443").await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(
        r.json::<Value>().await.unwrap()["id"],
        "did:web:labeler.sandbox.test"
    );
    assert_eq!(did("other.sandbox.test").await.unwrap().status(), 404);
    web_ctl.update(|s| s["didJson"] = json!(false));
    assert_eq!(did("labeler.sandbox.test").await.unwrap().status(), 404);

    let r = reqwest::Client::new()
        .post(format!("{base}/purge?async=true&url=x"))
        .header("host", web::BUNNY_HOST)
        .header("AccessKey", "bunny-stub-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(bunny.log().len(), 1, "dispatched to the bunny stub");
}

#[tokio::test]
async fn the_pds_stub_revokes_credentials_answers_preferences_and_proxied_reads() {
    let ctl = Ctl::new(pds::initial());
    ctl.update(|s| {
        s["did"] = json!("did:web:pds.example");
        s["preferences"]["did:plc:azaaaaaaaaaaaaaaaaaaaaaa"] =
            json!([{"$type": "app.bsky.actor.defs#adultContentPref"}]);
    });
    let base = up(pds::router(ctl.clone())).await;
    let revoke = |aud: &str| {
        reqwest::Client::new()
            .post(format!("{base}/xrpc/{}", pds::admin::REVOKE))
            .header("authorization", signer().bearer(aud, pds::admin::REVOKE))
            .json(&json!({"account": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa"}))
            .send()
    };
    assert_eq!(revoke("did:web:other").await.unwrap().status(), 401);
    ctl.update(|s| s["revokeFail"] = json!([502]));
    assert_eq!(revoke("did:web:pds.example").await.unwrap().status(), 502);
    assert_eq!(revoke("did:web:pds.example").await.unwrap().status(), 200);
    assert_eq!(
        ctl.state()["credentialRevocations"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let (s, body) = get_with(
        &format!(
            "{base}/xrpc/{}?did=did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
            pds::admin::GET_PREFERENCES
        ),
        Some(signer().bearer("did:web:pds.example", pds::admin::GET_PREFERENCES)),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(body["preferences"].as_array().unwrap().len(), 1);
    for (nsid, key) in pds::admin::PROXIED {
        let (s, body) = get_with(
            &format!("{base}/xrpc/{nsid}?did=did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
            Some(signer().bearer("did:web:pds.example", nsid)),
        )
        .await;
        assert_eq!(s, 200, "{nsid}");
        assert_eq!(body[key], json!([]), "{nsid}");
    }
}

#[tokio::test]
async fn a_password_session_logs_in_by_did_refreshes_and_writes_records() {
    let ctl = Ctl::new(pds::initial());
    ctl.update(|s| {
        s["accounts"]["did:plc:verifierzaaaaaaaaaaaaaaa"] =
            json!({"handle": "verifier.test", "password": "app-pass", "active": true});
    });
    let base = up(pds::router(ctl.clone())).await;
    let client = reqwest::Client::new();
    let login: Value = client
        .post(format!("{base}/xrpc/com.atproto.server.createSession"))
        .json(&json!({"identifier": "did:plc:verifierzaaaaaaaaaaaaaaa", "password": "app-pass"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let refreshed: Value = client
        .post(format!("{base}/xrpc/com.atproto.server.refreshSession"))
        .bearer_auth(login["refreshJwt"].as_str().unwrap())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let access = refreshed["accessJwt"].as_str().unwrap();
    assert_ne!(access, login["accessJwt"].as_str().unwrap());
    let rkey = "3kabcdefghij2";
    let record = json!({"$type": "app.bsky.graph.verification", "subject": "did:plc:szaaaaaaaaaaaaaaaaaaaaaa",
                        "handle": "s.test", "displayName": "S", "createdAt": "2026-11-15T00:00:00.000Z"});
    let create = |token: &str| {
        client
            .post(format!("{base}/xrpc/com.atproto.repo.createRecord"))
            .bearer_auth(token.to_owned())
            .json(
                &json!({"repo": "did:plc:verifierzaaaaaaaaaaaaaaa", "collection": "app.bsky.graph.verification",
                          "rkey": rkey, "record": record}),
            )
            .send()
    };
    let old = create(login["accessJwt"].as_str().unwrap()).await.unwrap();
    assert_eq!(old.status(), 401, "the old access token is retired");
    assert_eq!(create(access).await.unwrap().status(), 200);
    let uri = format!("at://did:plc:verifierzaaaaaaaaaaaaaaa/app.bsky.graph.verification/{rkey}");
    assert_eq!(ctl.state()["records"][&uri]["value"]["handle"], "s.test");
    assert_eq!(create(access).await.unwrap().status(), 400, "it exists");
}

#[test]
fn the_locus_stub_takes_tid_rkeys_only() {
    assert!(pds::locus::is_tid("3kabcdefghij2"));
    for bad in [
        "self",
        "3kabcdefghij",
        "3kabcdefghij21",
        "zkabcdefghij2",
        "3kABCDEFGHIJ2",
    ] {
        assert!(!pds::locus::is_tid(bad), "{bad}");
    }
}

#[tokio::test]
async fn the_prism_stub_reads_the_trusted_verifier_with_its_own_token() {
    let seen = Arc::new(std::sync::Mutex::new(Vec::<(String, Option<String>)>::new()));
    let s2 = seen.clone();
    let cairn = Router::new().route(
        &format!("/xrpc/{}", prism::GET_TRUSTED_VERIFIER),
        axum::routing::get(move |headers: HeaderMap| {
            let seen = s2.clone();
            async move {
                let auth = headers["authorization"].to_str().unwrap().to_owned();
                let inm = headers
                    .get("if-none-match")
                    .map(|v| v.to_str().unwrap().to_owned());
                seen.lock().unwrap().push((auth, inm.clone()));
                if inm.as_deref() == Some("\"v1\"") {
                    return (
                        StatusCode::NOT_MODIFIED,
                        [("etag", "\"v1\"")],
                        String::new(),
                    )
                        .into_response();
                }
                (
                    StatusCode::OK,
                    [("etag", "\"v1\"")],
                    json!({"verifier": "did:plc:verifierzaaaaaaaaaaaaaaa", "updatedAt": "2026-11-15T00:00:00Z"})
                        .to_string(),
                )
                    .into_response()
            }
        }),
    );
    let cairn_url = up(cairn).await;
    let ctl = Ctl::new(prism::initial());
    ctl.update(|s| s["prismDid"] = json!("did:web:prism.example"));
    let base = up(prism::router(ctl.clone())).await;
    let read = |body: Value| {
        reqwest::Client::new()
            .post(format!("{base}/_stub/read-trusted-verifier"))
            .json(&body)
            .send()
    };
    let first: Value = read(json!({"url": cairn_url, "aud": "did:web:mod.example"}))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(first["status"], 200);
    assert_eq!(
        first["body"]["verifier"],
        "did:plc:verifierzaaaaaaaaaaaaaaa"
    );
    let second: Value = read(json!({"url": cairn_url, "aud": "did:web:mod.example",
                                    "ifNoneMatch": "last"}))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(second["status"], 304);
    let seen = seen.lock().unwrap();
    let token = seen[0].0.strip_prefix("Bearer ").unwrap();
    let p = crate::auth::jwt::parse(token).unwrap();
    assert_eq!(p.claims.iss, "did:web:prism.example");
    assert_eq!(p.claims.aud, "did:web:mod.example");
    assert_eq!(p.claims.lxm, prism::GET_TRUSTED_VERIFIER);
    assert_eq!(seen[1].1.as_deref(), Some("\"v1\""));
    assert_eq!(ctl.state()["trustedVerifier"]["status"], 304);
}
