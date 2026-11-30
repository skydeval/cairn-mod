use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use futures_util::StreamExt;
use proto_blue::lex_data::LexValue;
use serde_json::{Value, json};

use super::*;
use crate::model::record::check_version;
use crate::relay::frame::{Frame, decode, encode_frame, find_block};

async fn up(app: Router) -> String {
    let (addr, _task): (SocketAddr, _) = spawn(app, "127.0.0.1:0".parse().unwrap()).await;
    format!("http://{addr}")
}

fn token(lxm: &str) -> String {
    let payload = URL_SAFE_NO_PAD
        .encode(json!({"lxm": lxm, "iss": "did:web:mod.example#atproto_labeler"}).to_string());
    format!("e30.{payload}.c2ln")
}

async fn get(url: &str, lxm: Option<&str>) -> (u16, Value) {
    let mut r = reqwest::Client::new().get(url);
    if let Some(l) = lxm {
        r = r.bearer_auth(token(l));
    }
    let resp = r.send().await.unwrap();
    let s = resp.status().as_u16();
    (s, resp.json().await.unwrap_or(Value::Null))
}

const E1: &str = "tools.cairn.appview.getMemberships";
const E5: &str = "tools.cairn.appview.getRecordVersions";
const LIST: &str = "tools.cairn.appview.listKryphocronPosts";
const PRIV: &str = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/3k1";

fn kryphocron_value(n: i64) -> Value {
    json!({"$type": "tools.kryphocron.feed.postPrivate", "encodedContent": {"$bytes": "AAE"},
           "createdAt": format!("2026-11-0{n}T00:00:00Z"), "langs": ["en"],
           "reply": {"parent": {"uri": "at://did:plc:zzaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/p", "cid": "x"}}})
}

#[tokio::test]
async fn the_prism_stub_answers_e1_and_e5_as_prisms_spec_says() {
    let ctl = Ctl::new(prism::initial());
    let v = kryphocron_value(1);
    let cid = check_version(&v, None).unwrap().cid.canonical();
    ctl.update(|s| {
        s["members"]["did:plc:azaaaaaaaaaaaaaaaaaaaaaa"] = json!("member");
        s["members"]["did:plc:bzaaaaaaaaaaaaaaaaaaaaaa"] = json!("reindexing");
        s["records"][PRIV] =
            json!({"cid": cid, "value": v, "indexedAt": "2026-11-01T00:00:00Z", "verified": false});
    });
    let base = up(prism::router(ctl.clone())).await;
    let e1 = format!("{base}/xrpc/{E1}");

    // The method binding: a token for another method is refused.
    assert_eq!(
        get(
            &format!("{e1}?dids=did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
            Some(E5)
        )
        .await
        .0,
        401
    );
    assert_eq!(
        get(&format!("{e1}?dids=did:plc:azaaaaaaaaaaaaaaaaaaaaaa"), None)
            .await
            .0,
        401
    );
    let (s, b) = get(
        &format!("{e1}?dids=did:plc:azaaaaaaaaaaaaaaaaaaaaaa&dids=did:plc:bzaaaaaaaaaaaaaaaaaaaaaa&dids=did:plc:czaaaaaaaaaaaaaaaaaaaaaa&dids=did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
        Some(E1),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(b["publicScope"], "community");
    assert_eq!(
        b["memberships"],
        json!([{"did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "status": "member"}, {"did": "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa", "status": "reindexing"},
               {"did": "did:plc:czaaaaaaaaaaaaaaaaaaaaaa", "status": "notMember"}])
    );
    let many: String = (0..101)
        .map(|i| format!("dids=did:plc:mzaaaaaaaaaaaaaaaaaaaaaa{i}&"))
        .collect();
    assert_eq!(get(&format!("{e1}?{many}"), Some(E1)).await.0, 400);
    ctl.update(|s| s["fail"][E1] = json!(429));
    assert_eq!(get(&e1, Some(E1)).await.0, 429);

    let e5 = format!("{base}/xrpc/{E5}");
    let (s, b) = get(
        &format!(
            "{e5}?uri=at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/none"
        ),
        Some(E5),
    )
    .await;
    assert_eq!((s, b["error"].as_str()), (400, Some("RecordNotFound")));
    let (s, b) = get(&format!("{e5}?uri={PRIV}"), Some(E5)).await;
    assert_eq!(s, 200);
    assert_eq!(b["versions"][0]["cid"], json!(cid));
    assert_eq!(b["live"]["cid"], json!(cid));
    ctl.update(|s| {
        s["records"][PRIV]["pending"] = json!(true);
        s["degraded"] = json!(true);
    });
    let (_, b) = get(&format!("{e5}?uri={PRIV}"), Some(E5)).await;
    assert_eq!(b["versions"], json!([]));
    assert_eq!(b["degraded"], true);

    let list = format!("{base}/xrpc/{LIST}");
    let (s, b) = get(
        &format!("{list}?author=did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
        Some(LIST),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(b["posts"][0]["verified"], false);
    assert!(
        b["posts"][0]["value"].get("encodedContent").is_none(),
        "clear fields only"
    );
    let (_, b) = get(
        &format!("{list}?replyParent=at://did:plc:zzaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/p"),
        Some(LIST),
    )
    .await;
    assert_eq!(b["posts"].as_array().unwrap().len(), 1);
    assert_eq!(
        get(
            &format!("{list}?author=did:plc:azaaaaaaaaaaaaaaaaaaaaaa&quoteOf=x"),
            Some(LIST)
        )
        .await
        .0,
        400
    );
    assert_eq!(get(&list, Some(LIST)).await.0, 400);
    assert_eq!(ctl.log().len(), 12);
}

/// `delayMs` stalls one method while the others answer at once, and
/// the PLC stub's `resolveDelayMs` stalls DID documents.
#[tokio::test]
async fn the_prism_and_plc_stubs_stall_a_method_on_demand() {
    let ctl = Ctl::new(prism::initial());
    ctl.update(|s| s["delayMs"][E5] = json!(1500));
    let base = up(prism::router(ctl.clone())).await;
    let e5 = format!("{base}/xrpc/{E5}?uri={PRIV}");
    let e1 = format!("{base}/xrpc/{E1}?dids=did:plc:azaaaaaaaaaaaaaaaaaaaaaa");

    let t = std::time::Instant::now();
    assert_eq!(get(&e1, Some(E1)).await.0, 200);
    assert!(
        t.elapsed() < Duration::from_millis(1000),
        "E1 answers at once"
    );
    let t = std::time::Instant::now();
    assert_eq!(get(&e5, Some(E5)).await.0, 400, "then answers as usual");
    assert!(t.elapsed() >= Duration::from_millis(1500), "E5 stalls");
    // A client giving up first sees a timeout.
    let short = reqwest::Client::builder()
        .timeout(Duration::from_millis(300))
        .build()
        .unwrap();
    let r = short.get(&e5).bearer_auth(token(E5)).send().await;
    assert!(r.unwrap_err().is_timeout());
    ctl.update(|s| s["delayMs"] = json!({}));
    let t = std::time::Instant::now();
    assert_eq!(get(&e5, Some(E5)).await.0, 400);
    assert!(t.elapsed() < Duration::from_millis(1000), "cleared");

    let plc = Ctl::new(plc::initial());
    plc.update(|s| {
        s["docs"]["did:plc:azaaaaaaaaaaaaaaaaaaaaaa"] = plc::doc(
            "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
            "http://127.0.0.1:1",
            None,
        );
        s["resolveDelayMs"] = json!(1200);
    });
    let base = up(plc::router(plc.clone())).await;
    let t = std::time::Instant::now();
    assert_eq!(
        get(&format!("{base}/did:plc:azaaaaaaaaaaaaaaaaaaaaaa"), None)
            .await
            .0,
        200
    );
    assert!(
        t.elapsed() >= Duration::from_millis(1200),
        "resolution stalls"
    );

    // The PDS stub: one record's getRecord failing, and every read stalling.
    let pds_ctl = Ctl::new(pds::initial());
    let rec = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1";
    pds_ctl.update(|s| {
        s["records"][rec] = json!({"cid": "bafyx", "value": {"$type": "app.bsky.feed.post"}});
        s["read"]["fail"][rec] = json!(502);
    });
    let base = up(pds::router(pds_ctl.clone())).await;
    let gr = format!(
        "{base}/xrpc/com.atproto.repo.getRecord?repo=did:plc:azaaaaaaaaaaaaaaaaaaaaaa&collection=app.bsky.feed.post&rkey=1"
    );
    assert_eq!(get(&gr, None).await.0, 502);
    pds_ctl.update(|s| {
        s["read"] = json!({"delayMs": 1200, "fail": {}});
    });
    let t = std::time::Instant::now();
    assert_eq!(get(&gr, None).await.0, 200);
    let rs =
        format!("{base}/xrpc/com.atproto.sync.getRepoStatus?did=did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
    assert_eq!(get(&rs, None).await.0, 200);
    assert!(
        t.elapsed() >= Duration::from_millis(2400),
        "both reads stall"
    );
}

/// `uriDelayMs` stalls E5 for one URI while another answers
/// at once; `answerUri` makes the E5 and PDS stubs answer a record under
/// another URI (a wrong answer).
#[tokio::test]
async fn one_uri_stalls_and_a_record_can_be_answered_at_another_uri() {
    let other = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/3k2";
    let v = kryphocron_value(1);
    let cid = check_version(&v, None).unwrap().cid.canonical();
    let ctl = Ctl::new(prism::initial());
    ctl.update(|s| {
        for u in [PRIV, other] {
            s["records"][u] = json!({"cid": cid, "value": v, "indexedAt": "2026-11-01T00:00:00Z"});
        }
        s["uriDelayMs"][PRIV] = json!(1500);
    });
    let base = up(prism::router(ctl.clone())).await;
    let t = std::time::Instant::now();
    let (s, b) = get(&format!("{base}/xrpc/{E5}?uri={other}"), Some(E5)).await;
    assert_eq!((s, b["uri"].as_str()), (200, Some(other)));
    assert!(t.elapsed() < Duration::from_millis(1000), "the other URI");
    let t = std::time::Instant::now();
    assert_eq!(
        get(&format!("{base}/xrpc/{E5}?uri={PRIV}"), Some(E5))
            .await
            .0,
        200
    );
    assert!(
        t.elapsed() >= Duration::from_millis(1500),
        "this URI stalls"
    );
    ctl.update(|s| {
        s["uriDelayMs"] = json!({});
        s["records"][PRIV]["answerUri"] = json!(other);
    });
    let (s, b) = get(&format!("{base}/xrpc/{E5}?uri={PRIV}"), Some(E5)).await;
    assert_eq!((s, b["uri"].as_str()), (200, Some(other)), "another URI");

    let pds_ctl = Ctl::new(pds::initial());
    let rec = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1";
    pds_ctl.update(|s| {
        s["records"][rec] = json!({"cid": "bafyx", "value": {"$type": "app.bsky.feed.post"},
                                   "answerUri": "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/2"});
    });
    let base = up(pds::router(pds_ctl)).await;
    let (s, b) = get(
        &format!(
            "{base}/xrpc/com.atproto.repo.getRecord?repo=did:plc:azaaaaaaaaaaaaaaaaaaaaaa&collection=app.bsky.feed.post&rkey=1"
        ),
        None,
    )
    .await;
    assert_eq!(
        (s, b["uri"].as_str()),
        (
            200,
            Some("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/2")
        )
    );
}

const E6: &str = "tools.cairn.appview.getRestoreStates";
const PUBLIC_LABELER: &str = "did:web:mod.example";
const KRYPHOCRON_LABELER: &str = "did:web:kryphocron.mod.example";

/// A GET of `url` with a token of `iss` (the labeler form) bound to `lxm`.
async fn get_as(url: &str, lxm: &str, iss: &str) -> (u16, Value) {
    let payload = URL_SAFE_NO_PAD
        .encode(json!({"lxm": lxm, "iss": format!("{iss}#atproto_labeler")}).to_string());
    let resp = reqwest::Client::new()
        .get(url)
        .bearer_auth(format!("e30.{payload}.c2ln"))
        .send()
        .await
        .unwrap();
    let s = resp.status().as_u16();
    (s, resp.json().await.unwrap_or(Value::Null))
}

fn e6_url(base: &str, subjects: &[&str]) -> String {
    let q: Vec<String> = subjects
        .iter()
        .map(|s| {
            format!(
                "subjects={}",
                url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>()
            )
        })
        .collect();
    format!("{base}/xrpc/{E6}?{}", q.join("&"))
}

/// E6 for both labelers, the per-caller and per-role `none` rule,
/// scripted times kept, on-demand failures, the kryphocron token refused
/// elsewhere, and a wrong `lxm` refused.
#[tokio::test]
async fn the_prism_stub_answers_e6_for_both_labelers() {
    const POST: &str = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1";
    let ctl = Ctl::new(prism::initial());
    ctl.update(|s| {
        s["publicLabeler"] = json!(PUBLIC_LABELER);
        s["kryphocronLabeler"] = json!(KRYPHOCRON_LABELER);
        s["restoreStates"][PUBLIC_LABELER][POST] = json!({"state": "restoring",
            "lastAnswer": "takedown", "changedAt": "2026-11-03T00:00:00.123Z",
            "updatedAt": "2026-11-03T00:02:00Z", "waitingSince": "2026-11-03T00:01:00Z",
            "nextAttemptAt": "2026-11-03T00:10:00Z"});
        s["restoreStates"][PUBLIC_LABELER]["did:plc:azaaaaaaaaaaaaaaaaaaaaaa"] = json!({"state": "active",
            "changedAt": "2026-11-03T00:00:00Z", "updatedAt": "2026-11-03T00:00:00Z"});
        s["restoreStates"][KRYPHOCRON_LABELER][PRIV] = json!({"state": "restored",
            "lastAnswer": "found", "changedAt": "2026-11-03T01:00:00Z",
            "updatedAt": "2026-11-03T01:00:00Z"});
        // Scripted under the wrong role: never answered.
        s["restoreStates"][KRYPHOCRON_LABELER][POST] = json!({"state": "active"});
        s["restoreStates"][PUBLIC_LABELER][PRIV] = json!({"state": "active"});
    });
    let base = up(prism::router(ctl.clone())).await;

    // The public labeler: its own public subjects; the kryphocron post, an
    // unscripted subject and a repeat read none / once.
    let (s, b) = get_as(
        &e6_url(
            &base,
            &[
                POST,
                "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
                PRIV,
                "did:plc:xzaaaaaaaaaaaaaaaaaaaaaa",
                POST,
            ],
        ),
        E6,
        PUBLIC_LABELER,
    )
    .await;
    assert_eq!(s, 200, "{b}");
    let states = b["states"].as_array().unwrap();
    assert_eq!(states.len(), 4, "each distinct subject once");
    assert_eq!(states[0]["subject"], POST);
    assert_eq!(states[0]["state"], "restoring");
    assert_eq!(states[0]["lastAnswer"], "takedown");
    assert_eq!(
        states[0]["changedAt"], "2026-11-03T00:00:00.123Z",
        "times as scripted"
    );
    assert_eq!(states[0]["waitingSince"], "2026-11-03T00:01:00Z");
    assert_eq!(states[0]["nextAttemptAt"], "2026-11-03T00:10:00Z");
    assert_eq!(states[1]["state"], "active");
    assert_eq!(
        states[2],
        json!({"subject": PRIV, "state": "none"}),
        "the other role's subject"
    );
    assert_eq!(
        states[3],
        json!({"subject": "did:plc:xzaaaaaaaaaaaaaaaaaaaaaa", "state": "none"}),
        "unscripted"
    );

    // The kryphocron twin: only its own kryphocron records.
    let (s, b) = get_as(&e6_url(&base, &[PRIV, POST]), E6, KRYPHOCRON_LABELER).await;
    assert_eq!(s, 200, "{b}");
    assert_eq!(b["states"][0]["state"], "restored");
    assert_eq!(b["states"][0]["lastAnswer"], "found");
    assert_eq!(b["states"][1], json!({"subject": POST, "state": "none"}));

    // Another caller is refused; the kryphocron token on every other method.
    assert_eq!(
        get_as(&e6_url(&base, &[POST]), E6, "did:web:other.example")
            .await
            .0,
        401
    );
    for nsid in [E1, E5, LIST] {
        let (s, b) = get_as(&format!("{base}/xrpc/{nsid}"), nsid, KRYPHOCRON_LABELER).await;
        assert_eq!(
            (s, b["error"].as_str()),
            (401, Some("InvalidToken")),
            "{nsid}"
        );
    }
    // A token bound to another method.
    assert_eq!(
        get_as(&e6_url(&base, &[POST]), E1, PUBLIC_LABELER).await.0,
        401
    );
    // Over 100 subjects.
    let many: Vec<String> = (0..101)
        .map(|i| crate::testing::plc(&format!("m{i}")))
        .collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert_eq!(
        get_as(&e6_url(&base, &many), E6, PUBLIC_LABELER).await.0,
        400
    );

    // On-demand failures.
    for status in [414u16, 429, 500, 501] {
        ctl.update(|s| s["fail"][E6] = json!(status));
        assert_eq!(
            get_as(&e6_url(&base, &[POST]), E6, KRYPHOCRON_LABELER)
                .await
                .0,
            status
        );
    }
    // Every request is in the log.
    let logged = ctl
        .log()
        .iter()
        .filter(|r| r["path"].as_str().is_some_and(|p| p.ends_with(E6)))
        .count();
    assert!(logged >= 9, "{logged}");
}

/// An E6 answer outside the lexicon (a state without its subject) is never
/// sent.
#[test]
fn an_invalid_e6_answer_fails_validation() {
    let r = prism::checked(E6, json!({"states": [{"state": "none"}]}));
    assert_eq!(r.status().as_u16(), 500);
    let r = prism::checked(E6, json!({"states": []}));
    assert_eq!(r.status().as_u16(), 200);
}

/// The community check answers from `communityMembers`, refuses a token for
/// another method, and fails on demand as a prism without the method.
#[tokio::test]
async fn the_prism_stub_answers_the_community_check_from_state() {
    const COMMUNITY: &str = "tools.cairn.appview.checkCommunityMembership";
    const LABELER: &str = "did:web:mod.example:labeler:aaaaaaaaaaaaaaaaaaaaaaaaaa";
    let ctl = Ctl::new(prism::initial());
    ctl.update(|s| s["communityMembers"][LABELER] = json!(["did:plc:azaaaaaaaaaaaaaaaaaaaaaa"]));
    let base = up(prism::router(ctl.clone())).await;
    let url = format!("{base}/xrpc/{COMMUNITY}");
    let post = |did: &'static str, lxm: &'static str| {
        let url = url.clone();
        async move {
            let resp = reqwest::Client::new()
                .post(&url)
                .bearer_auth(token(lxm))
                .json(&json!({"labeler": LABELER, "did": did}))
                .send()
                .await
                .unwrap();
            let s = resp.status().as_u16();
            (s, resp.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    assert_eq!(
        post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", COMMUNITY).await,
        (200, json!({"member": true}))
    );
    assert_eq!(
        post("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa", COMMUNITY).await,
        (200, json!({"member": false}))
    );
    assert_eq!(post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", E1).await.0, 401);
    let resp = reqwest::Client::new()
        .post(&url)
        .bearer_auth(token(COMMUNITY))
        .json(&json!({"labeler": LABELER, "did": "not a did"}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.headers()["cache-control"].to_str().unwrap(),
        "private, no-store"
    );
    assert_eq!(
        resp.json::<Value>().await.unwrap(),
        json!({"member": false})
    );
    let bad = reqwest::Client::new()
        .post(&url)
        .bearer_auth(token(COMMUNITY))
        .json(&json!({"labeler": LABELER}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status().as_u16(), 400);
    ctl.update(|s| s["fail"][COMMUNITY] = json!(501));
    assert_eq!(
        post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", COMMUNITY).await.0,
        501
    );
}

#[test]
fn a_stub_answer_for_a_stale_nsid_fails_validation() {
    let r = prism::checked(
        "app.nearhorizon.moderation.getMemberships",
        json!({"publicScope": "community", "memberships": []}),
    );
    assert_eq!(r.status().as_u16(), 500);
    let r = prism::checked(E1, json!({"publicScope": "community"}));
    assert_eq!(
        r.status().as_u16(),
        500,
        "an answer missing a required field"
    );
}

#[tokio::test]
async fn the_pds_stub_serves_records_and_applies_pushes_with_its_controls() {
    let ctl = Ctl::new(pds::initial());
    let uri = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1";
    ctl.update(|s| {
        s["records"][uri] =
            json!({"cid": "bafyx", "value": {"$type": "app.bsky.feed.post", "text": "t"}});
        s["blobs"]["bafkblob"] = json!(STANDARD.encode(vec![7u8; 100_000]));
        s["blobPacing"] = json!({"chunkBytes": 10_000, "delayMs": 5});
        s["push"]["fail"] = json!([429, 502]);
    });
    let base = up(pds::router(ctl.clone())).await;
    let rec = format!(
        "{base}/xrpc/com.atproto.repo.getRecord?repo=did:plc:azaaaaaaaaaaaaaaaaaaaaaa&collection=app.bsky.feed.post&rkey=1"
    );
    assert_eq!(get(&rec, None).await.1["cid"], "bafyx");
    let push = |body: Value| {
        reqwest::Client::new()
            .post(format!("{base}/xrpc/com.atproto.admin.updateSubjectStatus"))
            .bearer_auth(token("com.atproto.admin.updateSubjectStatus"))
            .json(&body)
            .send()
    };
    let body = json!({"subject": {"$type": "com.atproto.repo.strongRef", "uri": uri, "cid": "bafyx"},
                      "takedown": {"applied": true, "ref": "CAIRN-1"}});
    let r = push(body.clone()).await.unwrap();
    assert_eq!(r.status(), 429);
    assert!(r.headers().contains_key("ratelimit-reset"));
    assert_eq!(push(body.clone()).await.unwrap().status(), 502);
    assert_eq!(
        get(&rec, None).await.0,
        200,
        "nothing applied by a failed push"
    );
    assert_eq!(push(body).await.unwrap().status(), 200);
    let (s, b) = get(&rec, None).await;
    assert_eq!((s, b["error"].as_str()), (400, Some("RecordNotFound")));
    let (_, st) = get(
        &format!("{base}/xrpc/com.atproto.admin.getSubjectStatus?uri={uri}"),
        None,
    )
    .await;
    assert_eq!(st["takedown"]["applied"], true);
    assert_eq!(st["takedown"]["ref"], "CAIRN-1");
    ctl.update(|s| s["takedownAnswer"]["record"] = json!("RepoTakendown"));
    assert_eq!(get(&rec, None).await.1["error"], "RepoTakendown");

    let (_, status) = get(
        &format!("{base}/xrpc/com.atproto.sync.getRepoStatus?did=did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
        None,
    )
    .await;
    assert_eq!(status["active"], true);
    let started = std::time::Instant::now();
    let blob = reqwest::get(format!(
        "{base}/xrpc/com.atproto.sync.getBlob?did=did:plc:azaaaaaaaaaaaaaaaaaaaaaa&cid=bafkblob"
    ))
    .await
    .unwrap()
    .bytes()
    .await
    .unwrap();
    assert_eq!(blob.len(), 100_000);
    assert!(started.elapsed() >= Duration::from_millis(40), "paced");
}

/// `push.ignore` accepts a push without applying it; `read.liftLagMs`
/// keeps a lifted record refusing; `did` refuses a token for another target.
#[tokio::test]
async fn the_pds_stub_ignores_pushes_lags_lifts_and_checks_aud() {
    let ctl = Ctl::new(pds::initial());
    let uri = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1";
    ctl.update(|s| {
        s["records"][uri] =
            json!({"cid": "bafyx", "value": {"$type": "app.bsky.feed.post", "text": "t"}});
        s["push"]["ignore"] = json!(true);
        s["did"] = json!("did:web:b.example");
    });
    let base = up(pds::router(ctl.clone())).await;
    let rec = format!(
        "{base}/xrpc/com.atproto.repo.getRecord?repo=did:plc:azaaaaaaaaaaaaaaaaaaaaaa&collection=app.bsky.feed.post&rkey=1"
    );
    let status = format!("{base}/xrpc/com.atproto.admin.getSubjectStatus?uri={uri}");
    let tok = |lxm: &str, aud: &str| {
        let payload = URL_SAFE_NO_PAD.encode(json!({"lxm": lxm, "aud": aud}).to_string());
        format!("e30.{payload}.c2ln")
    };
    let push = |applied: bool, aud: &str| {
        reqwest::Client::new()
            .post(format!("{base}/xrpc/com.atproto.admin.updateSubjectStatus"))
            .bearer_auth(tok("com.atproto.admin.updateSubjectStatus", aud))
            .json(&json!({"subject": {"$type": "com.atproto.repo.strongRef", "uri": uri, "cid": "bafyx"},
                          "takedown": {"applied": applied, "ref": "CAIRN-1"}}))
            .send()
    };
    let read_status = |aud: &str| {
        reqwest::Client::new()
            .get(&status)
            .bearer_auth(tok("com.atproto.admin.getSubjectStatus", aud))
            .send()
    };

    assert_eq!(push(true, "did:web:a.example").await.unwrap().status(), 401);
    assert_eq!(
        read_status("did:web:a.example").await.unwrap().status(),
        401
    );
    assert_eq!(push(true, "did:web:b.example").await.unwrap().status(), 200);
    assert_eq!(
        get(&rec, None).await.0,
        200,
        "an ignored push applies nothing"
    );
    let st: Value = read_status("did:web:b.example")
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(st.get("takedown").is_none(), "{st}");
    let log = ctl.log();
    let last = log
        .iter()
        .rev()
        .find(|e| e["path"] == "/xrpc/com.atproto.admin.updateSubjectStatus")
        .unwrap();
    assert_eq!(last["claims"]["aud"], "did:web:b.example");
    assert_eq!(last["body"]["subject"]["uri"], uri);

    ctl.update(|s| {
        s["push"]["ignore"] = json!(false);
        s["read"]["liftLagMs"] = json!(300);
    });
    assert_eq!(push(true, "did:web:b.example").await.unwrap().status(), 200);
    assert_eq!(get(&rec, None).await.0, 400);
    assert_eq!(
        push(false, "did:web:b.example").await.unwrap().status(),
        200
    );
    let (s, b) = get(&rec, None).await;
    assert_eq!(
        (s, b["error"].as_str()),
        (400, Some("RecordNotFound")),
        "still refusing inside the lag"
    );
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(get(&rec, None).await.0, 200, "served after the lag");
    let st: Value = read_status("did:web:b.example")
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st["takedown"]["applied"], false);
}

/// getLatestCommit and getRepoStatus answer each account state as
/// cairn's PDS reads expect.
#[tokio::test]
async fn the_pds_stub_answers_every_account_state_on_the_sync_reads() {
    let ctl = Ctl::new(pds::initial());
    ctl.update(|s| {
        s["repos"]["did:plc:onzaaaaaaaaaaaaaaaaaaaaa"] =
            json!({"active": true, "rev": "3kaaaaaaaaa43", "commit": "bafyc"});
        s["repos"]["did:plc:offzaaaaaaaaaaaaaaaaaaaa"] =
            json!({"active": false, "status": "deactivated"});
        s["repos"]["did:plc:gonezaaaaaaaaaaaaaaaaaaa"] = json!({"deleted": true});
        s["takedowns"]["did:plc:tdzaaaaaaaaaaaaaaaaaaaaa"] = json!({"applied": true});
        // A takedown wins over a deactivation.
        s["repos"]["did:plc:bothzaaaaaaaaaaaaaaaaaaa"] =
            json!({"active": false, "status": "deactivated"});
        s["takedowns"]["did:plc:bothzaaaaaaaaaaaaaaaaaaa"] = json!({"applied": true});
    });
    let base = up(pds::router(ctl.clone())).await;
    let commit = |d: &str| format!("{base}/xrpc/com.atproto.sync.getLatestCommit?did={d}");
    let status = |d: &str| format!("{base}/xrpc/com.atproto.sync.getRepoStatus?did={d}");

    let (s, b) = get(&commit("did:plc:onzaaaaaaaaaaaaaaaaaaaaa"), None).await;
    assert_eq!(
        (s, b["cid"].as_str(), b["rev"].as_str()),
        (200, Some("bafyc"), Some("3kaaaaaaaaa43"))
    );
    for (did, error) in [
        ("did:plc:tdzaaaaaaaaaaaaaaaaaaaaa", "RepoTakendown"),
        ("did:plc:bothzaaaaaaaaaaaaaaaaaaa", "RepoTakendown"),
        ("did:plc:offzaaaaaaaaaaaaaaaaaaaa", "RepoDeactivated"),
        ("did:plc:gonezaaaaaaaaaaaaaaaaaaa", "RepoNotFound"),
    ] {
        let (s, b) = get(&commit(did), None).await;
        assert_eq!((s, b["error"].as_str()), (400, Some(error)), "{did}");
    }

    let (_, b) = get(&status("did:plc:offzaaaaaaaaaaaaaaaaaaaa"), None).await;
    assert_eq!(
        (b["active"].as_bool(), b["status"].as_str()),
        (Some(false), Some("deactivated"))
    );
    let (_, b) = get(&status("did:plc:bothzaaaaaaaaaaaaaaaaaaa"), None).await;
    assert_eq!(b["status"], "takendown");
    let (s, b) = get(&status("did:plc:gonezaaaaaaaaaaaaaaaaaaa"), None).await;
    assert_eq!((s, b["error"].as_str()), (400, Some("RepoNotFound")));
    let (_, b) = get(&status("did:plc:onzaaaaaaaaaaaaaaaaaaaaa"), None).await;
    assert_eq!(b["active"], true);
    // Five getLatestCommit and four getRepoStatus reads.
    assert_eq!(ctl.log().len(), 9, "every sync read is logged");
}

/// Under an account takedown (and a deactivation or deletion)
/// getRecord and listRecords pass through to the scripted appview answer by
/// default; takedownAnswer.account overrides it for a takedown; with no
/// appview configured the answer is InvalidRequest.
#[tokio::test]
async fn the_pds_stub_passes_an_inactive_accounts_record_reads_through_to_its_appview() {
    let ctl = Ctl::new(pds::initial());
    let uri = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1";
    ctl.update(|s| {
        s["records"][uri] = json!({"cid": "bafyown", "value": {"$type": "app.bsky.feed.post", "text": "pds"}});
        s["appview"]["records"][uri] =
            json!({"cid": "bafyappview", "value": {"$type": "app.bsky.feed.post", "text": "appview"}});
        s["takedowns"]["did:plc:azaaaaaaaaaaaaaaaaaaaaaa"] = json!({"applied": true});
    });
    let base = up(pds::router(ctl.clone())).await;
    let rec = format!(
        "{base}/xrpc/com.atproto.repo.getRecord?repo=did:plc:azaaaaaaaaaaaaaaaaaaaaaa&collection=app.bsky.feed.post&rkey=1"
    );
    let list = format!(
        "{base}/xrpc/com.atproto.repo.listRecords?repo=did:plc:azaaaaaaaaaaaaaaaaaaaaaa&collection=app.bsky.feed.post"
    );
    let (s, b) = get(&rec, None).await;
    assert_eq!(
        (s, b["cid"].as_str()),
        (200, Some("bafyappview")),
        "the appview's version"
    );
    let (_, b) = get(&list, None).await;
    assert_eq!(b["records"][0]["cid"], "bafyappview");

    ctl.update(|s| s["takedownAnswer"]["account"] = json!("RepoTakendown"));
    assert_eq!(get(&rec, None).await.1["error"], "RepoTakendown");
    assert_eq!(get(&list, None).await.1["error"], "RepoTakendown");

    // A deactivation and a deletion pass through too (the override is the
    // takedown's).
    ctl.update(|s| {
        s["takedowns"]["did:plc:azaaaaaaaaaaaaaaaaaaaaaa"] = json!({"applied": false});
        s["repos"]["did:plc:azaaaaaaaaaaaaaaaaaaaaaa"] =
            json!({"active": false, "status": "deactivated"});
    });
    assert_eq!(get(&rec, None).await.1["cid"], "bafyappview");
    ctl.update(|s| s["repos"]["did:plc:azaaaaaaaaaaaaaaaaaaaaaa"] = json!({"deleted": true}));
    assert_eq!(get(&rec, None).await.1["cid"], "bafyappview");
    ctl.update(|s| s["appview"]["configured"] = json!(false));
    assert_eq!(get(&rec, None).await.1["error"], "InvalidRequest");
    assert_eq!(get(&list, None).await.1["error"], "InvalidRequest");

    // Active again: the PDS's own record.
    ctl.update(|s| s["repos"]["did:plc:azaaaaaaaaaaaaaaaaaaaaaa"] = json!({"active": true}));
    assert_eq!(get(&rec, None).await.1["cid"], "bafyown");
}

/// PDS read order: cairn's reader against the stub,
/// read back through the request log: getRepoStatus, getLatestCommit, then
/// getRecord for an active repo; no getRecord for a taken-down one.
#[tokio::test]
async fn the_pds_stub_log_shows_cairns_read_order() {
    use std::sync::Arc;

    use crate::auth::key::SigningKey;
    use crate::auth::outbound::ServiceSigner;
    use crate::clients::http::{FetchPolicy, HttpClient};
    use crate::clients::pds::{PdsClient, RecordAnswer, RecordRef};
    use crate::clock::SystemClock;
    use crate::model::snapshot::chain::{account_check, read_after_check};

    let ctl = Ctl::new(pds::initial());
    let uri = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1";
    ctl.update(|s| {
        s["records"][uri] =
            json!({"cid": "bafyown", "value": {"$type": "app.bsky.feed.post", "text": "t"}});
        s["appview"]["records"][uri] =
            json!({"cid": "bafyappview", "value": {"$type": "app.bsky.feed.post", "text": "a"}});
    });
    let base = up(pds::router(ctl.clone())).await;
    let host = url::Url::parse(&base).unwrap();
    let client = PdsClient::new(
        HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        }),
        ServiceSigner::new(
            "did:web:mod.example",
            Arc::new(SigningKey::from_bytes([0x42; 32])),
            Arc::new(SystemClock),
        ),
        Arc::new(SystemClock),
        Default::default(),
    );
    let record = RecordRef {
        did: "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
        collection: "app.bsky.feed.post",
        rkey: "1",
    };
    let read = |c: &PdsClient| {
        let (c, h, r) = (c.clone(), host.clone(), record.clone());
        async move {
            let a = account_check(&c, &h, r.did, None, None).await;
            read_after_check(&c, &h, &r, &a, None).await
        }
    };
    let r = read(&client).await;
    assert!(
        matches!(r.outcome, RecordAnswer::Version(ref v) if v.cid.as_deref() == Some("bafyown"))
    );
    let paths = |ctl: &Ctl| -> Vec<String> {
        ctl.log()
            .iter()
            .map(|e| e["path"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(
        paths(&ctl),
        [
            "/xrpc/com.atproto.sync.getRepoStatus",
            "/xrpc/com.atproto.sync.getLatestCommit",
            "/xrpc/com.atproto.repo.getRecord"
        ]
    );

    // Taken down: the account check (`getRepoStatus`) ends the read; the
    // appview version is never asked for, so never seen.
    ctl.update(|s| s["takedowns"]["did:plc:azaaaaaaaaaaaaaaaaaaaaaa"] = json!({"applied": true}));
    let before = ctl.log().len();
    let r = read(&client).await;
    assert!(matches!(r.outcome, RecordAnswer::Failed(_)));
    let after: Vec<String> = paths(&ctl)[before..].to_vec();
    assert_eq!(after, ["/xrpc/com.atproto.sync.getRepoStatus"]);
    assert!(
        !after.iter().any(|p| p.ends_with("getRecord")),
        "no getRecord"
    );
}

#[tokio::test]
async fn the_plc_and_media_stubs_serve_their_state() {
    let plc_ctl = Ctl::new(plc::initial());
    plc_ctl.update(|s| {
        s["docs"]["did:plc:azaaaaaaaaaaaaaaaaaaaaaa"] = plc::doc(
            "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
            "https://pds.example",
            None,
        )
    });
    let plc = up(plc::router(plc_ctl)).await;
    let (s, d) = get(&format!("{plc}/did:plc:azaaaaaaaaaaaaaaaaaaaaaa"), None).await;
    assert_eq!(s, 200);
    assert_eq!(d["service"][0]["serviceEndpoint"], "https://pds.example");
    assert_eq!(
        get(&format!("{plc}/did:plc:bzaaaaaaaaaaaaaaaaaaaaaa"), None)
            .await
            .0,
        404
    );

    let media_ctl = Ctl::new(media::initial());
    media_ctl.update(|s| {
        s["blobs"]["did:plc:azaaaaaaaaaaaaaaaaaaaaaa/bafk1"] = json!(STANDARD.encode(b"bytes"))
    });
    let media = up(media::router(media_ctl)).await;
    let b = reqwest::get(format!("{media}/did:plc:azaaaaaaaaaaaaaaaaaaaaaa/bafk1"))
        .await
        .unwrap();
    assert_eq!(b.bytes().await.unwrap().as_ref(), b"bytes");
    let missing = reqwest::get(format!("{media}/did:plc:azaaaaaaaaaaaaaaaaaaaaaa/bafk2"))
        .await
        .unwrap();
    assert_eq!(missing.status(), 404);
}

/// Blob answers honour Range, send a true or declared
/// `Content-Length`, follow per-blob scripts, pacing and cuts, read large
/// blobs from files, and log the range and the bytes sent.
#[tokio::test]
async fn the_blob_stubs_answer_ranges_scripts_and_large_bodies() {
    let data: Vec<u8> = (0..300_000u32)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let dir = std::env::temp_dir().join(format!("cairn-stub-blob-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("big");
    std::fs::write(&file, &data).unwrap();
    let ctl = Ctl::new(media::initial());
    let base = up(media::router(ctl.clone())).await;
    // A state body over axum's 2 MiB default is taken.
    let big = json!({"blobs": {"did:plc:azaaaaaaaaaaaaaaaaaaaaaa/b64": STANDARD.encode(vec![1u8; 3 * 1024 * 1024])},
                     "blobFiles": {"did:plc:azaaaaaaaaaaaaaaaaaaaaaa/f": file.to_str().unwrap()}});
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let r = http
        .patch(format!("{base}/_stub/state"))
        .json(&big)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    let url = format!("{base}/did:plc:azaaaaaaaaaaaaaaaaaaaaaa/f");
    let fetch = |range: Option<&'static str>| {
        let mut r = http.get(&url);
        if let Some(v) = range {
            r = r.header("range", v);
        }
        r.send()
    };
    let whole = fetch(None).await.unwrap();
    assert_eq!(whole.status(), 200);
    assert!(
        whole.headers().get("content-length").is_none(),
        "chunked by default"
    );
    assert_eq!(whole.bytes().await.unwrap().as_ref(), &data[..]);
    let r = fetch(Some("bytes=1000-1999")).await.unwrap();
    assert_eq!(r.status(), 206);
    assert_eq!(r.headers()["content-range"], "bytes 1000-1999/300000");
    assert_eq!(r.bytes().await.unwrap().as_ref(), &data[1000..2000]);
    let r = fetch(Some("bytes=-500")).await.unwrap();
    assert_eq!(r.headers()["content-range"], "bytes 299500-299999/300000");
    let r = fetch(Some("bytes=400000-")).await.unwrap();
    assert_eq!(r.status(), 416);
    assert_eq!(r.headers()["content-range"], "bytes */300000");
    assert_eq!(fetch(Some("bytes=0-1,5-6")).await.unwrap().status(), 200);

    // A true Content-Length; scripted answers taken in order by `when`.
    ctl.update(|s| {
        s["blobCtl"]["did:plc:azaaaaaaaaaaaaaaaaaaaaaa/f"] = json!({"contentLength": true, "answers": [
            {"when": "bytes=0-", "status": 206, "start": 0, "end": 1023},
            {"status": 206, "start": 0, "end": 3, "total": "*"},
            {"status": 200, "corrupt": true},
            {"status": 302, "location": "http://127.0.0.1:1/x"},
        ]});
    });
    let r = fetch(Some("bytes=0-4095")).await.unwrap();
    assert_eq!(
        r.headers()["content-range"],
        "bytes 0-3/*",
        "the first entry waits for bytes=0-"
    );
    assert_eq!(r.headers()["content-length"], "4");
    let r = fetch(Some("bytes=0-")).await.unwrap();
    assert_eq!(r.headers()["content-range"], "bytes 0-1023/300000");
    assert_eq!(r.bytes().await.unwrap().len(), 1024);
    let r = fetch(Some("bytes=0-4095")).await.unwrap();
    assert_eq!(r.status(), 200);
    let wrong = r.bytes().await.unwrap();
    assert_eq!(wrong.len(), 300_000);
    assert_ne!(wrong.as_ref(), &data[..], "corrupt");
    let r = fetch(None).await.unwrap();
    assert_eq!(r.status(), 302);
    assert_eq!(r.headers()["location"], "http://127.0.0.1:1/x");
    let r = fetch(None).await.unwrap();
    assert_eq!(
        r.headers()["content-length"],
        "300000",
        "the scripts are used up"
    );

    // A declared length short of the body: at most that many bytes are sent.
    ctl.update(|s| {
        s["blobCtl"]["did:plc:azaaaaaaaaaaaaaaaaaaaaaa/f"] = json!({"contentLength": 5000})
    });
    assert_eq!(
        fetch(None).await.unwrap().bytes().await.unwrap().len(),
        5000
    );
    // A cut after N bytes, a first-byte delay and a stall.
    ctl.update(|s| {
        s["blobCtl"]["did:plc:azaaaaaaaaaaaaaaaaaaaaaa/f"] = json!({"closeAfterBytes": 100_000, "chunkBytes": 30_000,
                                              "firstByteDelayMs": 100, "stalls": [{"at": 60_000, "ms": 150}]});
    });
    let started = std::time::Instant::now();
    let r = fetch(None).await.unwrap();
    assert!(r.bytes().await.is_err(), "the connection is cut");
    assert!(started.elapsed() >= Duration::from_millis(250));
    // Per-blob pacing segments.
    ctl.update(|s| {
        s["blobCtl"]["did:plc:azaaaaaaaaaaaaaaaaaaaaaa/f"] =
            json!({"pace": [{"until": 4096, "chunkBytes": 4096, "delayMs": 0}],
                   "chunkBytes": 100_000, "delayMs": 50, "ignoreRange": true});
    });
    let r = fetch(Some("bytes=0-1")).await.unwrap();
    assert_eq!(r.status(), 200, "ignoreRange");
    assert!(r.headers().get("accept-ranges").is_none());
    assert_eq!(r.bytes().await.unwrap().len(), 300_000);

    let log = ctl.log();
    assert_eq!(log[1]["range"], "bytes=1000-1999");
    assert_eq!(
        (log[1]["status"].as_u64(), log[1]["sent"].as_u64()),
        (Some(206), Some(1000))
    );
    assert_eq!(log[1]["done"], true);
    let cut = &log[log.len() - 2];
    assert_eq!(
        (cut["sent"].as_u64(), cut["closed"].as_bool()),
        (Some(100_000), Some(true))
    );
    // The PDS stub's getBlob answers the same way, keyed by CID.
    let pctl = Ctl::new(pds::initial());
    pctl.update(|s| s["blobFiles"]["bafkf"] = json!(file.to_str().unwrap()));
    let pds = up(pds::router(pctl)).await;
    let r = http
        .get(format!(
            "{pds}/xrpc/com.atproto.sync.getBlob?did=did:plc:azaaaaaaaaaaaaaaaaaaaaaa&cid=bafkf"
        ))
        .header("range", "bytes=0-1")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 206);
    assert_eq!(r.bytes().await.unwrap().as_ref(), &data[0..2]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_plc_stub_serves_audit_logs_to_cairns_reader() {
    use crate::clients::did::DidResolver;
    use crate::clients::http::{FetchPolicy, HttpClient};

    let ctl = Ctl::new(plc::initial());
    ctl.update(|s| {
        s["audit"]["did:plc:azaaaaaaaaaaaaaaaaaaaaaa"] = json!([
            plc::audit_entry(
                "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
                "create",
                "2024-01-02T03:04:05.000Z"
            ),
            plc::audit_entry(
                "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
                "plc_operation",
                "2025-01-02T03:04:05.000Z"
            ),
        ]);
    });
    let base = up(plc::router(ctl.clone())).await;
    let resolver = DidResolver::with(
        HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        }),
        url::Url::parse(&base).unwrap(),
        std::sync::Arc::new(crate::clock::SystemClock),
    );
    let log = resolver
        .plc_audit_log("did:plc:azaaaaaaaaaaaaaaaaaaaaaa")
        .await
        .unwrap();
    let kinds: Vec<&str> = log.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["create", "plc_operation"]);
    assert!(
        resolver
            .plc_audit_log("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .is_err(),
        "404"
    );

    ctl.update(|s| s["auditDelayMs"] = json!(6000));
    let started = std::time::Instant::now();
    assert!(
        resolver
            .plc_audit_log("did:plc:azaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .is_err(),
        "5 s bound"
    );
    assert!(started.elapsed() < Duration::from_millis(5900));

    let paths: Vec<Value> = ctl.log().iter().map(|r| r["path"].clone()).collect();
    assert_eq!(
        paths,
        [
            json!("/did:plc:azaaaaaaaaaaaaaaaaaaaaaa/log/audit"),
            json!("/did:plc:bzaaaaaaaaaaaaaaaaaaaaaa/log/audit"),
            json!("/did:plc:azaaaaaaaaaaaaaaaaaaaaaa/log/audit")
        ]
    );
}

#[tokio::test]
async fn the_relay_stub_replays_strips_forges_and_answers_outdated_cursors() {
    let ctl = Ctl::new(relay::initial());
    let value =
        json!({"$type": "app.bsky.feed.post", "text": "hi", "createdAt": "2026-11-02T00:00:00Z"});
    let cid = check_version(&value, None).unwrap().cid.canonical();
    let forged = "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm";
    ctl.update(|s| {
        s["frames"] = json!([
            {"seq": 1, "commit": {"repo": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "rev": "3kaaaaaaaaa21", "ops": [{"action": "create", "path": "app.bsky.feed.post/1", "value": value}]}},
            {"seq": 2, "commit": {"repo": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "rev": "3kaaaaaaaaa22", "since": "3kaaaaaaaaa21", "stripBlocks": true, "ops": [{"action": "update", "path": "app.bsky.feed.post/1", "value": value}]}},
            {"seq": 3, "commit": {"repo": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "rev": "3kaaaaaaaaa23", "ops": [{"action": "update", "path": "app.bsky.feed.post/1", "value": value, "cid": forged}]}},
            {"seq": 4, "sync": {"did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "rev": "3kaaaaaaaaa29"}}
        ]);
        s["outdatedCursor"] = json!(true);
    });
    let base = up(relay::router(ctl.clone()))
        .await
        .replace("http://", "ws://");
    let url = format!("{base}/xrpc/com.atproto.sync.subscribeRepos");

    let (mut ws, _) = tokio_tungstenite::connect_async(format!("{url}?cursor=1"))
        .await
        .unwrap();
    let mut frames = Vec::new();
    while frames.len() < 4 {
        let m = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        frames.push(decode(&m.into_data()).unwrap());
    }
    assert_eq!(
        frames[0],
        Frame::Info {
            name: "OutdatedCursor".into()
        }
    );
    let Frame::Commit(stripped) = &frames[1] else {
        panic!("a commit")
    };
    assert_eq!(stripped.seq, 2, "frames after the cursor only");
    assert!(find_block(&stripped.blocks, stripped.ops[0].cid.as_ref().unwrap()).is_none());
    let Frame::Commit(f) = &frames[2] else {
        panic!("a commit")
    };
    let fcid = f.ops[0].cid.as_ref().unwrap();
    assert_eq!(fcid.to_string_base32(), forged);
    let block = find_block(&f.blocks, fcid).unwrap();
    assert_ne!(
        proto_blue::lex_data::Cid::for_cbor(block).to_string_base32(),
        forged,
        "a forged CID"
    );
    assert!(matches!(frames[3], Frame::Sync { seq: 4, .. }));

    // A frame added later reaches the open connection; the first commit
    // carries its genuine block.
    ctl.update(|s| {
        s["frames"].as_array_mut().unwrap().push(json!({"seq": 5, "account": {"did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "active": false, "status": "deleted"}}));
    });
    let m = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(
        decode(&m.into_data()).unwrap(),
        Frame::Account {
            seq: 5,
            active: false,
            ..
        }
    ));
    let (mut ws2, _) = tokio_tungstenite::connect_async(url.clone()).await.unwrap();
    let m = tokio::time::timeout(Duration::from_secs(5), ws2.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Frame::Commit(first) = decode(&m.into_data()).unwrap() else {
        panic!("a commit")
    };
    let c = first.ops[0].cid.as_ref().unwrap();
    assert_eq!(c.to_string_base32(), cid);
    assert!(find_block(&first.blocks, c).is_some());
}

/// In signed mode every frame is genuine under the key
/// `/_stub/authors` names, and each tamper flag gets its class.
#[tokio::test]
async fn the_relay_stubs_signed_mode_sends_genuine_and_tampered_frames() {
    use crate::relay::signed_repo::{Verdict, check_frame, is_genuine};
    use crate::relay::verify::{Class, KeyCheck};

    let ctl = Ctl::new(relay::initial());
    let value = |n: i64| json!({"$type": "app.bsky.feed.post", "text": format!("v{n}"), "createdAt": "2026-11-02T00:00:00Z"});
    let p = "app.bsky.feed.post/1";
    let commit = |seq: i64, did: &str, rev: &str, extra: Value| {
        let mut c = json!({"repo": did, "rev": rev, "ops": [{"action": "update", "path": p, "value": value(seq)}]});
        for (k, v) in extra.as_object().unwrap() {
            c[k] = v.clone();
        }
        json!({"seq": seq, "commit": c})
    };
    ctl.update(|s| {
        s["signed"] = json!(true);
        s["keys"] = json!({"did:plc:bzaaaaaaaaaaaaaaaaaaaaaa": "p256"});
        s["frames"] = json!([
            commit(1, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "3kaaaaaaaaa2a", json!({})),
            commit(2, "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa", "3kaaaaaaaaa22", json!({})),
            commit(3, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "3kaaaaaaaaa23", json!({"stripBlocks": true})),
            {"seq": 4, "sync": {"did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "rev": "3kaaaaaaaaa24"}},
            commit(5, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "3kaaaaaaaaa25", json!({"badSig": true})),
            commit(6, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "3kaaaaaaaaa26", json!({"omitNodes": true})),
            commit(7, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "3kaaaaaaaaa27", json!({"forgeCommit": true})),
            {"seq": 8, "account": {"did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "active": true}}
        ]);
    });
    let base = up(relay::router(ctl.clone())).await;
    let (s, authors) = get(&format!("{base}/_stub/authors"), None).await;
    assert_eq!(s, 200);
    let key = |did: &str| {
        authors[did]["publicKeyMultibase"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(authors["did:plc:bzaaaaaaaaaaaaaaaaaaaaaa"]["curve"], "p256");
    assert_eq!(
        authors["did:plc:azaaaaaaaaaaaaaaaaaaaaaa"]["document"]["verificationMethod"][0]["publicKeyMultibase"],
        json!(key("did:plc:azaaaaaaaaaaaaaaaaaaaaaa"))
    );

    let url = format!(
        "{}/xrpc/com.atproto.sync.subscribeRepos",
        base.replace("http://", "ws://")
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let mut frames = Vec::new();
    while frames.len() < 8 {
        let m = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        frames.push(m.into_data().to_vec());
    }
    let (a, b) = (
        key("did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
        key("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa"),
    );
    assert!(is_genuine(&frames[0], &a));
    assert!(is_genuine(&frames[1], &b) && !is_genuine(&frames[1], &a));
    // Stripped: verified without the record block.
    assert!(is_genuine(&frames[2], &a));
    let Frame::Commit(stripped) = decode(&frames[2]).unwrap() else {
        panic!("a commit")
    };
    assert!(find_block(&stripped.blocks, stripped.ops[0].cid.as_ref().unwrap()).is_none());
    assert_eq!(
        stripped.since.as_deref(),
        Some("3kaaaaaaaaa2a"),
        "from the repo"
    );
    assert!(stripped.ops[0].prev.is_some(), "an update of a held record");
    assert!(is_genuine(&frames[3], &a), "#sync");
    assert_eq!(
        check_frame(&frames[4], Some(&a), true),
        Verdict::Ops {
            key: KeyCheck::Failed,
            classes: vec![Class::BadSignature]
        }
    );
    assert!(matches!(
        check_frame(&frames[5], Some(&a), true),
        Verdict::Ops { classes, .. } if classes == [Class::MstIncomplete]
    ));
    assert_eq!(
        check_frame(&frames[6], Some(&a), true),
        Verdict::Refused(Class::CommitMissing)
    );
    assert!(matches!(
        decode(&frames[7]).unwrap(),
        Frame::Account { seq: 8, .. }
    ));
}

/// Signed mode's controls for the no-`since` commit, a bad CID form (in
/// `data` or a node's `t`) and a bad signature (a 63-byte or a zero-`s`
/// one). A `"since": null` still sends the repo's.
#[test]
fn the_relay_stubs_signed_mode_sends_no_since_bad_cid_forms_and_keyless_bad_sigs() {
    use crate::relay::signed_repo::{AuthorKey, Curve, Verdict, check_frame, is_genuine};
    use crate::relay::verify::{Class, KeyCheck};

    let did = "did:plc:azaaaaaaaaaaaaaaaaaaaaaa";
    let p = "app.bsky.feed.post/1";
    // Revs 3kaaaaaaaaa2b … 3kaaaaaaaaa2h, in seq order.
    let rev = |seq: i64| {
        format!(
            "3kaaaaaaaaa2{}",
            char::from(b'a' + u8::try_from(seq).unwrap())
        )
    };
    let commit = |seq: i64, extra: Value| {
        let mut c = json!({"repo": did, "rev": rev(seq),
            "ops": [{"action": "update", "path": p,
                     "value": {"$type": "app.bsky.feed.post", "text": format!("v{seq}"),
                               "createdAt": "2026-11-02T00:00:00Z"}}]});
        for (k, v) in extra.as_object().unwrap() {
            c[k] = v.clone();
        }
        json!({"seq": seq, "commit": c})
    };
    let mut st = relay::initial();
    st["signed"] = json!(true);
    st["frames"] = json!([
        commit(1, json!({})),
        commit(2, json!({"since": null})),
        commit(3, json!({"noSince": true})),
        commit(4, json!({"sigLen": 63})),
        commit(5, json!({"zeroS": true})),
        commit(6, json!({"rawData": true})),
        commit(7, json!({"rawNodeT": true})),
    ]);
    let frames: Vec<Vec<u8>> = relay::build_all(&st)
        .into_iter()
        .map(|(_, b)| b.expect("every frame builds"))
        .collect();
    assert_eq!(frames.len(), 7);
    let key = AuthorKey::for_did(Curve::K256, did).multibase();
    let since = |i: usize| {
        let Frame::Commit(c) = decode(&frames[i]).unwrap() else {
            panic!("a commit")
        };
        c.since
    };

    // A null `since` keeps the repo's (unchanged); `noSince` sends none,
    // and the commit is still genuine.
    assert_eq!(since(1), Some(rev(1)), "the repo's");
    assert_eq!(since(2), None, "noSince");
    assert!(is_genuine(&frames[2], &key));

    // A bad signature: refused keylessly, whatever the key.
    for i in [3, 4] {
        assert_eq!(
            check_frame(&frames[i], None, false),
            Verdict::Refused(Class::BadSignature),
            "frame {}",
            i + 1
        );
    }

    // A raw CID as `data` is commit_invalid keylessly; one as a
    // node's `t` is mst_invalid under a signature that verifies.
    assert_eq!(
        check_frame(&frames[5], None, false),
        Verdict::Refused(Class::CommitInvalid)
    );
    assert_eq!(
        check_frame(&frames[6], Some(&key), true),
        Verdict::Ops {
            key: KeyCheck::Verified { key: key.clone() },
            classes: vec![Class::MstInvalid]
        }
    );
}

const PUB_DID: &str = "did:web:mod.example";
const PRIV_DID: &str = "did:web:labels-kryphocron.mod.example";

/// prism's source binding, as the stub applies it.
#[test]
fn the_source_binding_drops_misrouted_labels() {
    let post = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1";
    let kryphocron = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/1";
    let cases = [
        (PUB_DID, post, false),
        (PUB_DID, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", false),
        (PUB_DID, kryphocron, true),
        (PRIV_DID, kryphocron, false),
        (PRIV_DID, post, true),
        (PRIV_DID, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", true),
        ("did:web:else.example", kryphocron, false),
        ("", kryphocron, false),
    ];
    for (src, uri, want) in cases {
        assert_eq!(
            labels::misrouted(src, uri, PUB_DID, PRIV_DID),
            want,
            "{src} {uri}"
        );
    }
    let c = Ctl::new(labels::initial());
    c.update(|s| {
        s["publicDid"] = json!(PUB_DID);
        s["kryphocronDid"] = json!(PRIV_DID);
    });
    let frame = encode_frame(
        "#labels",
        &LexValue::Map(BTreeMap::from([
            ("seq".to_owned(), LexValue::Integer(1)),
            (
                "labels".to_owned(),
                LexValue::Array(vec![LexValue::Map(BTreeMap::from([
                    ("src".to_owned(), LexValue::String(PUB_DID.into())),
                    ("uri".to_owned(), LexValue::String(kryphocron.into())),
                    ("val".to_owned(), LexValue::String("!takedown".into())),
                ]))]),
            ),
        ])),
    );
    labels::take_frame(&c, &frame);
    let st = c.state();
    assert_eq!(
        (st["received"].clone(), st["dropped"].clone()),
        (json!(1), json!(1))
    );
    assert!(st["subjects"].get(kryphocron).is_none(), "not applied");
}

/// The consumer replays a labeler from 0 on cairn's `FutureCursor` error
/// frame, as prism does after a restore; any other frame
/// keeps its cursor.
#[test]
fn the_label_consumer_replays_from_zero_on_future_cursor() {
    let err = |e: &str| {
        LexValue::Map(BTreeMap::from([
            ("error".to_owned(), LexValue::String(e.into())),
            ("message".to_owned(), LexValue::String("ahead".into())),
        ]))
    };
    assert!(labels::future_cursor(&err("FutureCursor")));
    assert!(!labels::future_cursor(&err("ConsumerTooSlow")));
    assert!(!labels::future_cursor(&LexValue::Map(BTreeMap::from([(
        "seq".to_owned(),
        LexValue::Integer(7)
    )]))));
}

/// The kryphocron subscribe token is shaped as prism sends it, and cairn's
/// kryphocron verifier accepts it.
#[tokio::test]
async fn the_stubs_kryphocron_token_passes_cairns_kryphocron_verifier() {
    let c = Ctl::new(labels::initial());
    c.update(|s| s["kryphocronDid"] = json!(PRIV_DID));
    let token = labels::prism_token(&c.state()).unwrap();
    let parsed = crate::auth::jwt::parse(&token).unwrap();
    assert_eq!(parsed.header.alg, "ES256K");
    assert_eq!(parsed.claims.iss, "did:plc:prismstubzaaaaaaaaaaaaaa");
    assert_eq!(parsed.claims.aud, PRIV_DID);
    assert_eq!(parsed.claims.lxm, "com.atproto.label.subscribeLabels");
    assert_eq!(parsed.claims.exp - parsed.claims.iat, 60);
    assert!(!parsed.claims.jti.is_empty());
    let again = labels::prism_token(&c.state()).unwrap();
    assert_ne!(
        crate::auth::jwt::parse(&again).unwrap().claims.jti,
        parsed.claims.jti,
        "a fresh jti per token"
    );
    // No kryphocron DID yet: no token, so no connect.
    assert!(labels::prism_token(&labels::initial()).is_none());
}

/// Against cairn's two label endpoints (the kryphocron one behind prism's
/// service auth), the stub receives each labeler's labels on its own
/// stream; a refused token is counted and retried with a fresh one.
#[crate::testing::cairn_test]
async fn the_consumer_reads_both_labelers(pool: sqlx::PgPool) {
    use std::sync::Arc;

    use crate::auth::service::ServiceAuth;
    use crate::clients::did::DidResolver;
    use crate::clients::http::{FetchPolicy, HttpClient};
    use crate::model::labels::sequencer::Sequencer;
    use crate::model::labels::{LabelerKind, Labelers, emit_for_event};
    use crate::xrpc::label::{LabelQuery, LabelStream, routes};

    let c = Ctl::new(labels::initial());
    let st = c.state();
    // prism's DID document at a PLC stub: first a wrong key, then the
    // stub's own.
    let plc = crate::testing::StubServer::start().await;
    let other = crate::auth::key::SigningKey::from_bytes([5; 32]).public_multibase();
    let doc = |mb: &str| {
        json!({"id": "did:plc:prismstubzaaaaaaaaaaaaaa", "verificationMethod": [{
            "id": "did:plc:prismstubzaaaaaaaaaaaaaa#atproto", "type": "Multikey",
            "controller": "did:plc:prismstubzaaaaaaaaaaaaaa", "publicKeyMultibase": mb}]})
    };
    plc.script(
        "GET",
        "/did:plc:prismstubzaaaaaaaaaaaaaa",
        [
            crate::testing::Reply::json(200, &doc(&other)),
            crate::testing::Reply::json(200, &doc(&other)),
            crate::testing::Reply::json(200, &doc(st["prismKey"].as_str().unwrap())),
        ],
    );
    let resolver = DidResolver::with(
        HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        }),
        url::Url::parse(&plc.url()).unwrap(),
        Arc::new(crate::clock::SystemClock),
    );
    let auth = Arc::new(ServiceAuth::kryphocron_labels(
        PRIV_DID,
        "did:plc:prismstubzaaaaaaaaaaaaaa",
        resolver,
        Arc::new(crate::clock::SystemClock),
    ));
    let seq = Sequencer::start(pool.clone(), &[PUB_DID, PRIV_DID])
        .await
        .unwrap();
    let serve = |src: &str, kind, auth: Option<Arc<ServiceAuth>>| {
        let app = routes(
            LabelStream {
                pool: pool.clone(),
                sequencer: seq.clone(),
                src: src.into(),
                kind,
                auth: auth.clone(),
            },
            LabelQuery {
                pool: pool.clone(),
                src: src.into(),
                auth,
            },
        );
        async move {
            let (addr, _t) = spawn(app, "127.0.0.1:0".parse().unwrap()).await;
            format!("ws://{addr}/xrpc/com.atproto.label.subscribeLabels")
        }
    };
    let public_url = serve(PUB_DID, LabelerKind::Public, None).await;
    let kryphocron_url = serve(PRIV_DID, LabelerKind::Kryphocron, Some(auth)).await;

    // One label on each labeler.
    let labelers = Labelers::new(
        PUB_DID,
        Arc::new(crate::auth::key::SigningKey::from_bytes([7; 32])),
        PRIV_DID,
        Arc::new(crate::auth::key::SigningKey::from_bytes([9; 32])),
    );
    let kryphocron_post =
        "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/3k";
    for subject in [
        crate::model::subject::Subject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
        crate::model::subject::Subject::record(kryphocron_post).unwrap(),
    ] {
        let mut ev = crate::model::events::Event::new(
            crate::model::events::EventType::Takedown,
            subject,
            "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
        );
        let mut tx = crate::db::OrderedTx::begin(&pool).await.unwrap();
        if let Some(uri) = ev.subject.uri() {
            ev.subject_cid = Some("bafyv1".into());
            tx.lock_uri(&uri).await.unwrap();
        }
        let w = crate::model::events::write_event(&mut tx, &ev)
            .await
            .unwrap();
        emit_for_event(&mut tx, &labelers, &ev, &w).await.unwrap();
        tx.commit().await.unwrap();
    }

    c.update(|s| {
        s["cairn"] = json!(public_url);
        s["cairnKryphocron"] = json!(kryphocron_url);
        s["publicDid"] = json!(PUB_DID);
        s["kryphocronDid"] = json!(PRIV_DID);
    });
    let task = tokio::spawn(labels::run(c.clone()));
    let mut done = false;
    for _ in 0..100 {
        let st = c.state();
        if st["subjects"].get(kryphocron_post).is_some()
            && st["subjects"]
                .get("did:plc:azaaaaaaaaaaaaaaaaaaaaaa")
                .is_some()
        {
            done = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    task.abort();
    let st = c.state();
    assert!(done, "both labels arrived: {st}");
    assert_eq!(st["subjects"][kryphocron_post]["hidden"], true);
    assert_eq!(
        st["subjects"]["did:plc:azaaaaaaaaaaaaaaaaaaaaaa"]["hidden"],
        true
    );
    assert_eq!(st["received"], 2);
    assert_eq!(st["dropped"], 0);
    assert!(
        st["authRefused"].as_u64().unwrap() >= 1,
        "the first token was refused (wrong key at the PLC): {st}"
    );
}

/// The test labeler's misrouted labels reach the consumer stub over
/// both streams, signed with each labeler's key, and the consumer drops
/// each while applying the correctly routed ones.
#[tokio::test]
async fn the_test_labeler_feeds_misrouted_labels_that_the_consumer_drops() {
    let post = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1";
    let kryphocron = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/1";
    let post2 = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/2";
    let kryphocron2 = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/2";
    let lab = Ctl::new(labeler::initial());
    lab.update(|s| {
        s["publicDid"] = json!(PUB_DID);
        s["kryphocronDid"] = json!(PRIV_DID);
        s["labels"] = json!([
            {"stream": "public", "src": "public", "uri": kryphocron, "val": "!hide"},
            {"stream": "kryphocron", "src": "kryphocron", "uri": post, "val": "!hide"},
            {"stream": "kryphocron", "src": "kryphocron", "uri": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "val": "!hide"},
            {"stream": "public", "src": "public", "uri": post2, "val": "!hide"},
            {"stream": "kryphocron", "src": "kryphocron", "uri": kryphocron2, "val": "!hide"},
        ]);
    });
    // Each frame verifies against its labeler's key.
    let st = lab.state();
    for (stream, n) in [("public", 2), ("kryphocron", 3)] {
        let frames = labeler::frames(&st, stream);
        assert_eq!(frames.len(), n);
        for (_, b) in &frames {
            let (_, body) = crate::relay::frame::decode_parts(b).unwrap();
            let l = &body.as_map().unwrap()["labels"].as_array().unwrap()[0];
            let m = l.as_map().unwrap();
            let s = |k: &str| m.get(k).and_then(LexValue::as_str).map(str::to_owned);
            let label = crate::model::labels::Label {
                ver: 1,
                src: s("src").unwrap(),
                uri: s("uri").unwrap(),
                cid: s("cid"),
                val: s("val").unwrap(),
                neg: false,
                cts: s("cts").unwrap(),
                exp: None,
                sig: m
                    .get("sig")
                    .and_then(LexValue::as_bytes)
                    .map(|b| b.try_into().unwrap()),
            };
            let key = st[format!("{stream}Key")].as_str().unwrap();
            crate::model::labels::verify_label(key, &label).unwrap();
        }
    }
    let base = up(labeler::router(lab.clone())).await;
    let ws = base.replace("http://", "ws://");
    let c = Ctl::new(labels::initial());
    c.update(|s| {
        s["cairn"] = json!(format!("{ws}/xrpc/com.atproto.label.subscribeLabels"));
        s["cairnKryphocron"] = json!(format!(
            "{ws}/kryphocron/xrpc/com.atproto.label.subscribeLabels"
        ));
        s["publicDid"] = json!(PUB_DID);
        s["kryphocronDid"] = json!(PRIV_DID);
    });
    let task = tokio::spawn(labels::run(c.clone()));
    for _ in 0..100 {
        if c.state()["received"] == json!(5) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    task.abort();
    let st = c.state();
    assert_eq!(
        (st["received"].clone(), st["dropped"].clone()),
        (json!(5), json!(3)),
        "{st}"
    );
    for u in [kryphocron, post, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa"] {
        assert!(st["subjects"].get(u).is_none(), "{u} dropped, not applied");
    }
    assert_eq!(st["subjects"][post2]["hidden"], true);
    assert_eq!(st["subjects"][kryphocron2]["hidden"], true);
    // The kryphocron stream was asked with prism's token.
    let kryphocron_connect = lab
        .log()
        .into_iter()
        .find(|e| {
            e["path"]
                .as_str()
                .is_some_and(|p| p.starts_with("/kryphocron/"))
        })
        .unwrap();
    assert_eq!(kryphocron_connect["claims"]["aud"], PRIV_DID);
}

fn labels_frame(labels: &[(&str, &str, bool)]) -> Vec<u8> {
    let items = labels
        .iter()
        .map(|(uri, val, neg)| {
            LexValue::Map(BTreeMap::from([
                ("uri".to_owned(), LexValue::String((*uri).into())),
                ("val".to_owned(), LexValue::String((*val).into())),
                ("neg".to_owned(), LexValue::Bool(*neg)),
            ]))
        })
        .collect();
    encode_frame(
        "#labels",
        &LexValue::Map(BTreeMap::from([
            ("seq".to_owned(), LexValue::Integer(1)),
            ("labels".to_owned(), LexValue::Array(items)),
        ])),
    )
}

#[tokio::test]
async fn the_label_consumer_hides_removes_and_restores_per_prisms_table() {
    let pds_ctl = Ctl::new(pds::initial());
    let present = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1";
    pds_ctl.update(|s| {
        s["records"][present] = json!({"cid": "bafyx", "value": {"$type": "app.bsky.feed.post"}});
        s["takedowns"]["did:plc:heldzaaaaaaaaaaaaaaaaaaa"] = json!({"applied": true});
    });
    let pds = up(pds::router(pds_ctl)).await;
    let c = Ctl::new(labels::initial());
    c.update(|s| {
        s["pds"] = json!(pds);
        s["removeOnTakedown"] = json!(true);
        s["restoreRetryMs"] = json!(20);
        s["restoreWaitMs"] = json!(100);
        s["notFoundWaitMs"] = json!(100);
    });
    let gone = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/2";
    let frame = labels_frame(&[
        (present, "!takedown", false),
        (gone, "!takedown", false),
        ("did:plc:heldzaaaaaaaaaaaaaaaaaaa", "!takedown", false),
        ("did:plc:szaaaaaaaaaaaaaaaaaaaaaa", "!suspend", false),
    ]);
    for (_src, uri, val, neg) in labels::labels_of(&frame) {
        labels::apply(&c, &uri, &val, neg);
    }
    let st = c.state();
    assert_eq!(
        st["subjects"][present],
        json!({"hidden": true, "removed": true, "restore": "none"})
    );
    assert_eq!(
        st["subjects"]["did:plc:szaaaaaaaaaaaaaaaaaaaaaa"]["removed"], false,
        "a suspension only hides"
    );
    let tasks: Vec<_> = [present, gone, "did:plc:heldzaaaaaaaaaaaaaaaaaaa"]
        .into_iter()
        .filter_map(|u| labels::apply(&c, u, "!takedown", true))
        .collect();
    assert_eq!(tasks.len(), 3);
    for t in tasks {
        tokio::time::timeout(Duration::from_secs(5), t)
            .await
            .unwrap()
            .unwrap();
    }
    let st = c.state();
    assert_eq!(st["subjects"][present]["restore"], "restored");
    assert_eq!(st["subjects"][present]["removed"], false);
    assert_eq!(st["subjects"][gone]["restore"], "deleted");
    assert_eq!(
        st["subjects"]["did:plc:heldzaaaaaaaaaaaaaaaaaaa"]["restore"],
        "gave_up"
    );
    assert_eq!(
        st["subjects"]["did:plc:heldzaaaaaaaaaaaaaaaaaaa"]["hidden"],
        false
    );
}
