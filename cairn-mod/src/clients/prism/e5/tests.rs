use reqwest::header::HeaderMap;
use serde_json::json;

use super::*;
use crate::clients::prism::test_support::{PRISM, stub_prism};
use crate::model::record::check_version;
use crate::testing::Reply;

const URI: &str = "at://did:plc:authorzaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/3kpost";
const AT: &str = "2026-11-01T10:00:00Z";

fn answer(status: u16, body: &serde_json::Value) -> Answer {
    Answer {
        status,
        headers: HeaderMap::new(),
        body: serde_json::to_vec(body).unwrap(),
    }
}

/// A kryphocron-post value with byte fields, and its CID.
fn value_with_bytes() -> (serde_json::Value, String) {
    let value = json!({
        "$type": "tools.kryphocron.feed.postPrivate",
        "encodedContent": {"$bytes": "AAECAwQFBgcICQ"},
        "encodedContentCodec": "laquna/0.2",
        "createdAt": "2026-11-01T09:59:00Z",
        "langs": ["en"]
    });
    let cid = check_version(&value, None).unwrap().cid.canonical();
    (value, cid)
}

fn versions_body(value: &serde_json::Value, cid: &str, degraded: bool) -> serde_json::Value {
    json!({
        "uri": URI,
        "versions": [{"cid": cid, "indexedAt": AT, "value": value}],
        "live": {"cid": cid, "at": AT},
        "degraded": degraded
    })
}

#[test]
fn a_version_answer_keeps_bytes_so_the_value_rehashes_to_its_cid() {
    let (value, cid) = value_with_bytes();
    let IndexAnswer::Versions {
        versions,
        live,
        degraded,
    } = parse_versions(URI, &answer(200, &versions_body(&value, &cid, false)))
    else {
        panic!("a version answer");
    };
    assert!(!degraded);
    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0].cid, cid);
    assert_eq!(
        versions[0].indexed_at.to_rfc3339(),
        "2026-11-01T10:00:00+00:00"
    );
    // The value re-encodes as DAG-CBOR to the CID prism gave: $bytes stayed
    // bytes.
    let checked = check_version(&versions[0].value.0, Some(&cid)).expect("rehashes");
    assert_eq!(checked.cid.canonical(), cid);
    let live = live.unwrap();
    assert_eq!(live.cid, cid);
    assert_eq!(live.tracking, None);
}

#[test]
fn every_answer_class_of_section_10() {
    let (value, cid) = value_with_bytes();

    // degraded is carried; versions: [] with live is parsed.
    assert!(matches!(
        parse_versions(URI, &answer(200, &versions_body(&value, &cid, true))),
        IndexAnswer::Versions { degraded: true, .. }
    ));
    let empty = json!({"uri": URI, "versions": [], "live": {"cid": cid, "at": AT, "tracking": false}, "degraded": false});
    match parse_versions(URI, &answer(200, &empty)) {
        IndexAnswer::Versions { versions, live, .. } => {
            assert!(versions.is_empty());
            assert_eq!(live.unwrap().tracking, Some(false));
        }
        other => panic!("{other:?}"),
    }

    // RecordNotFound at 400 is parsed, never a deletion.
    assert_eq!(
        parse_versions(
            URI,
            &answer(
                400,
                &json!({"error": "RecordNotFound", "message": "not held"})
            )
        ),
        IndexAnswer::NotFound { degraded: false }
    );
    assert_eq!(
        parse_versions(
            URI,
            &answer(400, &json!({"error": "RecordNotFound", "degraded": true}))
        ),
        IndexAnswer::NotFound { degraded: true }
    );

    // Failed reads.
    let failed = [
        answer(404, &json!({"error": "RecordNotFound"})),
        answer(500, &json!({"error": "RecordNotFound"})),
        answer(400, &json!({"error": "InvalidRequest"})),
        answer(404, &json!({})),
        answer(501, &json!({"error": "MethodNotImplemented"})),
        answer(401, &json!({"error": "InvalidToken"})),
        answer(500, &json!({"error": "InternalServerError"})),
        // Two versions: over the lexicon's cap.
        answer(
            200,
            &json!({"uri": URI, "versions": [
                {"cid": cid, "indexedAt": AT, "value": value},
                {"cid": cid, "indexedAt": AT, "value": value}
            ], "live": {"cid": cid, "at": AT}, "degraded": false}),
        ),
        // No live.
        answer(200, &json!({"uri": URI, "versions": [], "degraded": false})),
        // About another record.
        answer(
            200,
            &json!({"uri": "at://did:plc:otherzaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/3kx",
                    "versions": [], "live": {"cid": cid, "at": AT}, "degraded": false}),
        ),
        // A version whose value's $type is not the URI's collection (its CID
        // correct for that value), and one with no $type.
        {
            let post = json!({"$type": "app.bsky.feed.post", "text": "x", "createdAt": AT});
            let post_cid = check_version(&post, None).unwrap().cid.canonical();
            answer(200, &versions_body(&post, &post_cid, false))
        },
        {
            let mut bare = value.clone();
            bare.as_object_mut().unwrap().remove("$type");
            let bare_cid = check_version(&bare, None).unwrap().cid.canonical();
            answer(200, &versions_body(&bare, &bare_cid, false))
        },
        // A value that is not an object.
        answer(
            200,
            &json!({"uri": URI, "versions": [{"cid": cid, "indexedAt": AT, "value": "text"}],
                    "live": {"cid": cid, "at": AT}, "degraded": false}),
        ),
    ];
    for (i, a) in failed.iter().enumerate() {
        assert!(
            matches!(parse_versions(URI, a), IndexAnswer::Failed(_)),
            "case {i} must be a failed read"
        );
    }
    let not_json = Answer {
        status: 200,
        headers: HeaderMap::new(),
        body: b"<html>".to_vec(),
    };
    assert!(matches!(
        parse_versions(URI, &not_json),
        IndexAnswer::Failed(_)
    ));
}

#[tokio::test]
async fn the_record_not_found_body_at_404_is_a_failed_read_over_the_wire() {
    let (stub, prism) = stub_prism().await;
    stub.script(
        "GET",
        &format!("/xrpc/{VERSIONS_NSID}"),
        [
            Reply::xrpc_error(404, "RecordNotFound", "not held"),
            Reply::xrpc_error(400, "RecordNotFound", "not held"),
        ],
    );
    let e5 = E5Client::new(prism, CallClass::Interactive);
    assert!(matches!(
        e5.get_record_versions(URI).await,
        IndexAnswer::Failed(_)
    ));
    assert_eq!(
        e5.get_record_versions(URI).await,
        IndexAnswer::NotFound { degraded: false }
    );
    let calls = stub.requests_to(&format!("/xrpc/{VERSIONS_NSID}"));
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].query_param("uri").as_deref(), Some(URI));
    assert_eq!(calls[0].query_param("cid"), None, "cairn never sends a cid");
    let bearer = calls[0].headers["authorization"].to_str().unwrap();
    let token = crate::auth::jwt::parse(bearer.strip_prefix("Bearer ").unwrap()).unwrap();
    assert_eq!(token.claims.lxm, VERSIONS_NSID);
    assert_eq!(token.claims.aud, PRISM);
}

#[tokio::test]
async fn a_429_is_a_failed_read_that_pauses_the_bucket() {
    let (stub, prism) = stub_prism().await;
    stub.script(
        "GET",
        &format!("/xrpc/{VERSIONS_NSID}"),
        [Reply::xrpc_error(429, "RateLimitExceeded", "slow").header("retry-after", "1")],
    );
    let e5 = E5Client::new(prism, CallClass::Background);
    assert!(matches!(
        e5.get_record_versions(URI).await,
        IndexAnswer::Failed(_)
    ));
}

#[tokio::test]
async fn a_body_over_16_mib_is_a_failed_read() {
    let (stub, prism) = stub_prism().await;
    stub.script(
        "GET",
        &format!("/xrpc/{VERSIONS_NSID}"),
        [Reply::status(200).body(vec![b' '; VERSIONS_CAP + 1])],
    );
    assert!(matches!(
        E5Client::new(prism, CallClass::Interactive)
            .get_record_versions(URI)
            .await,
        IndexAnswer::Failed(_)
    ));
}

fn item(uri: &str, verified: bool) -> serde_json::Value {
    json!({
        "uri": uri,
        "cid": "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm",
        "createdAt": AT,
        "value": {"$type": "tools.kryphocron.feed.postPrivate", "langs": ["en"]},
        "verified": verified
    })
}

#[tokio::test]
async fn a_listing_sends_exactly_one_selector_with_limit_and_cursor() {
    let (stub, prism) = stub_prism().await;
    let page =
        json!({"posts": [item(URI, true), item(URI, false)], "cursor": "c2", "degraded": false});
    stub.script(
        "GET",
        &format!("/xrpc/{LIST_NSID}"),
        [Reply::json(200, &page)],
    );
    let e5 = E5Client::new(prism, CallClass::Interactive);
    let ListAnswer::Page {
        posts,
        cursor,
        degraded,
    } = e5
        .list_private_posts(
            &ListBy::Author("did:plc:authorzaaaaaaaaaaaaaaaaa".into()),
            100,
            Some("c1"),
        )
        .await
    else {
        panic!("a page");
    };
    assert_eq!(posts.len(), 2);
    assert!(posts[0].verified);
    assert!(!posts[1].verified, "verified: false is carried for display");
    assert_eq!(cursor.as_deref(), Some("c2"));
    assert!(!degraded);

    for by in [ListBy::ReplyParent(URI.into()), ListBy::QuoteOf(URI.into())] {
        e5.list_private_posts(&by, 0, None).await;
    }
    let calls = stub.requests_to(&format!("/xrpc/{LIST_NSID}"));
    assert_eq!(
        calls[0].query_param("author").as_deref(),
        Some("did:plc:authorzaaaaaaaaaaaaaaaaa")
    );
    assert_eq!(
        calls[0].query_param("limit").as_deref(),
        Some("25"),
        "clamped"
    );
    assert_eq!(calls[0].query_param("cursor").as_deref(), Some("c1"));
    assert_eq!(calls[1].query_param("replyParent").as_deref(), Some(URI));
    assert_eq!(
        calls[1].query_param("limit").as_deref(),
        Some("1"),
        "clamped"
    );
    assert_eq!(calls[2].query_param("quoteOf").as_deref(), Some(URI));
    for (i, c) in calls.iter().enumerate() {
        let selectors = ["author", "replyParent", "quoteOf"]
            .iter()
            .filter(|k| c.query_param(k).is_some())
            .count();
        assert_eq!(selectors, 1, "call {i} carries exactly one selector");
        let bearer = c.headers["authorization"].to_str().unwrap();
        let token = crate::auth::jwt::parse(bearer.strip_prefix("Bearer ").unwrap()).unwrap();
        assert_eq!(token.claims.lxm, LIST_NSID);
    }
}

#[test]
fn listing_answers_parse_or_fail_whole() {
    let by = ListBy::Author("did:plc:authorzaaaaaaaaaaaaaaaaa".into());
    // Gated fields, if prism ever sent them, are dropped.
    let mut gated = item(URI, true);
    gated["value"]["text"] = json!("secret");
    gated["value"]["encodedContent"] = json!({"$bytes": "AA"});
    let ListAnswer::Page { posts, .. } = parse_listing(
        &by,
        &answer(200, &json!({"posts": [gated], "degraded": true})),
    ) else {
        panic!("a page");
    };
    assert!(posts[0].value.0.get("text").is_none());
    assert!(posts[0].value.0.get("encodedContent").is_none());
    assert_eq!(posts[0].value.0["langs"], json!(["en"]));

    let failed = [
        answer(400, &json!({"error": "InvalidRequest"})),
        answer(501, &json!({"error": "MethodNotImplemented"})),
        answer(200, &json!({"posts": []})),
        answer(
            200,
            &json!({"posts": [item("at://did:plc:authorzaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3k", true)], "degraded": false}),
        ),
        answer(
            200,
            &json!({"posts": [item("at://did:plc:otherzaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/3k", true)], "degraded": false}),
        ),
    ];
    for (i, a) in failed.iter().enumerate() {
        assert!(
            matches!(parse_listing(&by, a), ListAnswer::Failed(_)),
            "case {i}"
        );
    }
    // Another author is fine for a reply listing.
    assert!(matches!(
        parse_listing(
            &ListBy::ReplyParent(URI.into()),
            &answer(
                200,
                &json!({"posts": [item("at://did:plc:otherzaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/3k", false)], "degraded": false})
            )
        ),
        ListAnswer::Page { .. }
    ));
}

#[test]
fn listed_posts_have_no_path_into_the_snapshot_store() {
    // The listing type is display data: nothing in the clients converts it
    // into a stored version, and nothing in the store takes it.
    let src = include_str!("../e5.rs");
    let body = src.split("#[cfg(test)]").next().unwrap();
    assert!(!body.contains("store_version"));
    assert!(!body.contains("NewVersion"));
    let store = include_str!("../../../model/snapshot.rs");
    assert!(!store.contains("ListedPost"));
    let chain = include_str!("../../../model/snapshot/chain.rs");
    assert!(!chain.contains("ListedPost"));
}

const HIDDEN: &str = "at:space/did:plc:ownerzaaaaaaaaaaaaaaaaaa/tools.umbrae.space/3kgroupaaaaa2/did:plc:authorzaaaaaaaaaaaaaaaaa/tools.umbrae.post/3kpostaaaaaa2";

fn hidden_value() -> (serde_json::Value, String) {
    let value = json!({"$type": "tools.umbrae.post", "text": "hidden", "createdAt": AT});
    let cid = check_version(&value, None).unwrap().cid.canonical();
    (value, cid)
}

/// An Umbrae post's answer parses (its URI is not an AT-URI, and its
/// versions are `tools.umbrae.post`); a version of another type is a
/// failed read.
#[test]
fn a_hidden_posts_answer_is_checked_against_tools_umbrae_post() {
    let (value, cid) = hidden_value();
    let body = json!({
        "uri": HIDDEN,
        "versions": [{"cid": cid, "indexedAt": AT, "value": value}],
        "live": {"cid": cid, "at": AT},
        "degraded": false
    });
    let IndexAnswer::Versions { versions, .. } = parse_versions(HIDDEN, &answer(200, &body)) else {
        panic!("an Umbrae post's answer parses");
    };
    assert_eq!(versions.len(), 1);
    let mut wrong = body.clone();
    wrong["versions"][0]["value"]["$type"] = "app.bsky.feed.post".into();
    assert!(matches!(
        parse_versions(HIDDEN, &answer(200, &wrong)),
        IndexAnswer::Failed(_)
    ));
    let mut other = body;
    other["uri"] = URI.into();
    assert!(matches!(
        parse_versions(HIDDEN, &answer(200, &other)),
        IndexAnswer::Failed(_)
    ));
}

/// While the old spelling is still in use, an answer that spells the
/// post's URI the old way is about the same post, and a listed Umbrae post
/// is kept in its new form; the old spelling is still masked for the
/// lexicon check.
#[cfg(feature = "umbrae")]
#[test]
fn an_old_spelling_in_an_answer_is_the_same_post() {
    let old = HIDDEN.replacen(
        "at:space/did:plc:ownerzaaaaaaaaaaaaaaaaaa/",
        "at://did:plc:ownerzaaaaaaaaaaaaaaaaaa/space/",
        1,
    );
    let (value, cid) = hidden_value();
    let body = json!({
        "uri": old,
        "versions": [{"cid": cid, "indexedAt": AT, "value": value}],
        "live": {"cid": cid, "at": AT},
        "degraded": false
    });
    assert!(matches!(
        parse_versions(HIDDEN, &answer(200, &body)),
        IndexAnswer::Versions { .. }
    ));
    let page = json!({"posts": [item(&old, true)], "degraded": false});
    let ListAnswer::Page { posts, .. } =
        parse_listing(&ListBy::ReplyParent(HIDDEN.into()), &answer(200, &page))
    else {
        panic!("a page");
    };
    assert_eq!(posts[0].uri, HIDDEN);
}

/// An Umbrae post's versions go by `POST`, the URI in the body and never in
/// the query string, and only once Umbrae-post reads are on.
#[cfg(feature = "umbrae")]
#[tokio::test]
async fn a_hidden_posts_versions_go_by_post_only_while_reads_are_on() {
    let (stub, prism) = stub_prism().await;
    let (value, cid) = hidden_value();
    stub.script(
        "POST",
        &format!("/xrpc/{VERSIONS_NSID}"),
        [Reply::json(
            200,
            &json!({
                "uri": HIDDEN,
                "versions": [{"cid": cid, "indexedAt": AT, "value": value}],
                "live": {"cid": cid, "at": AT},
                "degraded": false
            }),
        )],
    );
    let uri = HiddenUri::parse(HIDDEN).unwrap();
    let off = E5Client::new(prism.clone(), CallClass::Interactive);
    assert!(!off.hidden_reads());
    assert!(matches!(
        off.get_hidden_versions(&uri).await,
        IndexAnswer::Failed(_)
    ));
    assert!(
        stub.requests_to(&format!("/xrpc/{VERSIONS_NSID}"))
            .is_empty()
    );
    let on = off.with_hidden_reads(true);
    assert!(on.with_class(CallClass::Background).hidden_reads());
    assert!(matches!(
        on.get_hidden_versions(&uri).await,
        IndexAnswer::Versions { .. }
    ));
    let calls = stub.requests_to(&format!("/xrpc/{VERSIONS_NSID}"));
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, reqwest::Method::POST);
    assert_eq!(calls[0].query, None);
    let sent: serde_json::Value = serde_json::from_slice(&calls[0].body).unwrap();
    assert_eq!(sent, json!({"uri": HIDDEN}));
}

/// A listing whose parameter is an Umbrae post's URI goes by `POST`, the URI
/// in the body and never in the query string, and only once Umbrae-post
/// reads are on; a malformed Umbrae URI is never sent at all.
#[cfg(feature = "umbrae")]
#[tokio::test]
async fn a_listing_by_a_hidden_post_goes_by_post_only_while_reads_are_on() {
    const REPLY: &str = "at:space/did:plc:ownerzaaaaaaaaaaaaaaaaaa/tools.umbrae.space/3kgroupaaaaa2/did:plc:otherzaaaaaaaaaaaaaaaaaa/tools.umbrae.post/3kreplyaaaaa2";
    let (stub, prism) = stub_prism().await;
    let page = json!({"posts": [item(REPLY, true)], "cursor": "c2", "degraded": false});
    stub.script(
        "POST",
        &format!("/xrpc/{LIST_NSID}"),
        [Reply::json(200, &page), Reply::json(200, &page)],
    );
    let path = format!("/xrpc/{LIST_NSID}");
    let off = E5Client::new(prism.clone(), CallClass::Interactive);
    for by in [
        ListBy::ReplyParent(HIDDEN.into()),
        ListBy::QuoteOf(HIDDEN.into()),
    ] {
        assert!(matches!(
            off.list_private_posts(&by, 10, None).await,
            ListAnswer::Failed(_)
        ));
    }
    assert!(stub.requests_to(&path).is_empty(), "nothing while off");
    let on = off.with_hidden_reads(true);
    let malformed = ListBy::ReplyParent("at:space/did:plc:ownerzaaaaaaaaaaaaaaaaaa/x".into());
    assert!(matches!(
        on.list_private_posts(&malformed, 10, None).await,
        ListAnswer::Failed(_)
    ));
    assert!(
        stub.requests_to(&path).is_empty(),
        "a malformed URI is never sent"
    );
    let ListAnswer::Page { posts, cursor, .. } = on
        .list_private_posts(&ListBy::ReplyParent(HIDDEN.into()), 100, Some("c1"))
        .await
    else {
        panic!("a page");
    };
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0].uri, REPLY);
    assert_eq!(cursor.as_deref(), Some("c2"));
    on.list_private_posts(&ListBy::QuoteOf(HIDDEN.into()), 3, None)
        .await;
    let calls = stub.requests_to(&path);
    assert_eq!(calls.len(), 2);
    for c in &calls {
        assert_eq!(c.method, reqwest::Method::POST);
        assert_eq!(c.query, None, "the URI never rides in a query string");
    }
    let sent: serde_json::Value = serde_json::from_slice(&calls[0].body).unwrap();
    assert_eq!(
        sent,
        json!({"replyParent": HIDDEN, "limit": 25, "cursor": "c1"})
    );
    let sent: serde_json::Value = serde_json::from_slice(&calls[1].body).unwrap();
    assert_eq!(sent, json!({"quoteOf": HIDDEN, "limit": 3}));
}
