//! Further stub controls: the PLC stub's operations and hand
//! edits, `listRepos` and `listRecords`, the relay stub's like frames,
//! prism's labeler lists, and the label consumer's signature checks and
//! replay generations. The OAuth server and the PLC calls are in
//! [`super::oauth`]'s tests.

use std::net::SocketAddr;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::StreamExt;
use serde_json::{Value, json};

use super::*;
use crate::model::record::check_version;
use crate::relay::frame::{Frame, decode, find_block};

async fn up(app: Router) -> String {
    let (addr, _task): (SocketAddr, _) = spawn(app, "127.0.0.1:0".parse().unwrap()).await;
    format!("http://{addr}")
}

async fn get(url: &str) -> (u16, Value) {
    let resp = reqwest::Client::new().get(url).send().await.unwrap();
    let s = resp.status().as_u16();
    (s, resp.json().await.unwrap_or(Value::Null))
}

async fn post(url: &str, body: &Value) -> u16 {
    reqwest::Client::new()
        .post(url)
        .json(body)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

const DID: &str = "did:plc:labelerstubzaaaaaaaaaaaa";

fn op(label_key: &str, prev: Option<&str>) -> Value {
    json!({"type": "plc_operation", "rotationKeys": ["did:key:zQ3shrotation"],
           "verificationMethods": {"atproto": "did:key:zQ3shatproto", "atproto_label": label_key},
           "alsoKnownAs": ["at://labeler.example"],
           "services": {"atproto_pds": {"type": "AtprotoPersonalDataServer", "endpoint": "https://pds.example"}},
           "prev": prev, "sig": "c2ln"})
}

fn label_key(doc: &Value) -> Option<String> {
    doc["verificationMethod"]
        .as_array()?
        .iter()
        .find(|m| m["id"] == format!("{DID}#atproto_label"))?["publicKeyMultibase"]
        .as_str()
        .map(str::to_owned)
}

/// The directory side of key rotation: operations applied with their CIDs, the
/// log failing on demand, a document edited by hand, and a nullified
/// entry returning the document to the key before it.
#[tokio::test]
async fn the_plc_stub_applies_operations_fails_its_log_and_takes_hand_edits() {
    let ctl = Ctl::new(plc::initial());
    let base = up(plc::router(ctl.clone())).await;
    let first = op("did:key:zQ3shfirst", None);
    assert_eq!(post(&format!("{base}/{DID}"), &first).await, 200);
    let cid1 = plc::op_cid(&first).unwrap();
    assert_eq!(cid1, check_version(&first, None).unwrap().cid.canonical());
    let (s, doc) = get(&format!("{base}/{DID}")).await;
    assert_eq!(s, 200);
    assert_eq!(label_key(&doc).as_deref(), Some("zQ3shfirst"));
    assert_eq!(doc["alsoKnownAs"], json!(["at://labeler.example"]));

    let second = op("did:key:zQ3shsecond", Some(&cid1));
    assert_eq!(post(&format!("{base}/{DID}"), &second).await, 200);
    let cid2 = plc::op_cid(&second).unwrap();
    let (_, audit) = get(&format!("{base}/{DID}/log/audit")).await;
    let cids: Vec<&str> = audit
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["cid"].as_str().unwrap())
        .collect();
    assert_eq!(cids, [cid1.as_str(), cid2.as_str()]);
    let (_, data) = get(&format!("{base}/{DID}/data")).await;
    assert_eq!(
        data["verificationMethods"]["atproto_label"],
        "did:key:zQ3shsecond"
    );
    assert_eq!(data["rotationKeys"], json!(["did:key:zQ3shrotation"]));
    let (_, ops) = get(&format!("{base}/{DID}/log")).await;
    assert_eq!(ops.as_array().unwrap().len(), 2);
    assert_eq!(
        post(&format!("{base}/{DID}"), &json!({"type": "nonsense"})).await,
        400
    );

    // A log that keeps failing, until cleared.
    ctl.update(|s| s["logFail"] = json!(503));
    for path in ["log/audit", "log"] {
        for _ in 0..3 {
            assert_eq!(get(&format!("{base}/{DID}/{path}")).await.0, 503);
        }
    }
    assert_eq!(
        get(&format!("{base}/{DID}")).await.0,
        200,
        "documents still resolve"
    );
    ctl.update(|s| s["logFail"] = Value::Null);
    assert_eq!(get(&format!("{base}/{DID}/log/audit")).await.0, 200);

    // Nullifying the second returns the document to the first's key; the
    // entry stays in the audit log, marked.
    let nullify = format!("{base}/_stub/nullify");
    assert_eq!(post(&nullify, &json!({"did": DID, "cid": cid2})).await, 204);
    let (_, doc) = get(&format!("{base}/{DID}")).await;
    assert_eq!(label_key(&doc).as_deref(), Some("zQ3shfirst"));
    let (_, audit) = get(&format!("{base}/{DID}/log/audit")).await;
    assert_eq!(audit[1]["nullified"], true);
    assert_eq!(plc::last_cid(&ctl.state(), DID), Some(cid1.clone()));
    let (_, ops) = get(&format!("{base}/{DID}/log")).await;
    assert_eq!(ops.as_array().unwrap().len(), 1);
    assert_eq!(
        post(&nullify, &json!({"did": DID, "cid": "bafynone"})).await,
        404
    );

    // A document made to name a key by hand (either form of the key).
    let edit = format!("{base}/_stub/label-key");
    assert_eq!(
        post(&edit, &json!({"did": DID, "key": "zQ3shbyhand"})).await,
        204
    );
    let (_, doc) = get(&format!("{base}/{DID}")).await;
    assert_eq!(label_key(&doc).as_deref(), Some("zQ3shbyhand"));
    assert_eq!(
        post(&edit, &json!({"did": DID, "key": "did:key:zQ3shagain"})).await,
        204
    );
    let (_, doc) = get(&format!("{base}/{DID}")).await;
    assert_eq!(label_key(&doc).as_deref(), Some("zQ3shagain"));
    assert_eq!(audit_len(&ctl), 2, "a hand edit is not an operation");
    assert_eq!(
        post(
            &edit,
            &json!({"did": "did:plc:unknownzaaaaaaaaaaaaaaaa", "key": "z"})
        )
        .await,
        404
    );

    // A document scripted without `data` is read back as data.
    ctl.update(|s| {
        s["docs"]["did:plc:oldzaaaaaaaaaaaaaaaaaaaa"] = plc::doc(
            "did:plc:oldzaaaaaaaaaaaaaaaaaaaa",
            "https://pds.example",
            None,
        );
    });
    let (s, data) = get(&format!("{base}/did:plc:oldzaaaaaaaaaaaaaaaaaaaa/data")).await;
    assert_eq!(s, 200);
    assert_eq!(
        data["services"]["atproto_pds"]["endpoint"],
        "https://pds.example"
    );
}

fn audit_len(ctl: &Ctl) -> usize {
    ctl.state()["audit"][DID].as_array().map_or(0, Vec::len)
}

/// `listRepos`, paged in DID order with each account's state, and
/// failing on demand; `listRecords` paging a list's items.
#[tokio::test]
async fn the_pds_stub_lists_repos_and_list_items_page_by_page() {
    let ctl = Ctl::new(pds::initial());
    ctl.update(|s| {
        for d in ["did:plc:czaaaaaaaaaaaaaaaaaaaaaa", "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa"] {
            s["repos"][d] = json!({"active": true, "rev": "3kaaaaaaaaa22", "commit": "bafyc"});
        }
        s["repos"]["did:plc:bzaaaaaaaaaaaaaaaaaaaaaa"]["status"] = json!("takendown");
        for i in 0..3 {
            s["records"][format!("at://did:plc:ownerzaaaaaaaaaaaaaaaaaa/app.bsky.graph.listitem/{i}")] = json!({
                "cid": format!("bafy{i}"),
                "value": {"$type": "app.bsky.graph.listitem", "subject": crate::testing::plc(&format!("m{i}")),
                          "list": "at://did:plc:ownerzaaaaaaaaaaaaaaaaaa/app.bsky.graph.list/l"}});
        }
    });
    let base = up(pds::router(ctl.clone())).await;
    let lr = format!("{base}/xrpc/com.atproto.sync.listRepos");
    let (s, page) = get(&format!("{lr}?limit=2")).await;
    assert_eq!(s, 200);
    let dids: Vec<&str> = page["repos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["did"].as_str().unwrap())
        .collect();
    assert_eq!(
        dids,
        [
            "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
            "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa"
        ]
    );
    assert_eq!(page["repos"][0]["active"], true);
    assert_eq!(page["repos"][1]["active"], false);
    assert_eq!(page["repos"][1]["status"], "takendown");
    assert_eq!(page["cursor"], "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa");
    let (_, last) = get(&format!(
        "{lr}?limit=2&cursor=did:plc:bzaaaaaaaaaaaaaaaaaaaaaa"
    ))
    .await;
    assert_eq!(last["repos"][0]["did"], "did:plc:czaaaaaaaaaaaaaaaaaaaaaa");
    assert!(last.get("cursor").is_none(), "the last page");
    assert_eq!(get(&format!("{lr}?limit=0")).await.0, 400);
    ctl.update(|s| s["listReposFail"] = json!(502));
    assert_eq!(get(&lr).await.0, 502);

    let items = format!(
        "{base}/xrpc/com.atproto.repo.listRecords?repo=did:plc:ownerzaaaaaaaaaaaaaaaaaa&collection=app.bsky.graph.listitem&limit=2"
    );
    let (s, p1) = get(&items).await;
    assert_eq!(s, 200);
    assert_eq!(p1["records"].as_array().unwrap().len(), 2);
    let (_, p2) = get(&format!(
        "{items}&cursor={}",
        p1["cursor"].as_str().unwrap()
    ))
    .await;
    assert_eq!(p2["records"].as_array().unwrap().len(), 1);
    assert_eq!(
        p2["records"][0]["value"]["subject"],
        "did:plc:m2zaaaaaaaaaaaaaaaaaaaaa"
    );
    assert!(p2.get("cursor").is_none());
}

fn like_record(bytes: &[u8]) -> Value {
    let Frame::Commit(c) = decode(bytes).unwrap() else {
        panic!("a commit")
    };
    let cid = c.ops[0].cid.as_ref().unwrap();
    let block = find_block(&c.blocks, cid).unwrap();
    crate::model::record::value_to_json(&crate::model::record::decode_block(block).unwrap())
}

/// Like, unlike and forged-like frames, unsigned and signed.
#[tokio::test]
async fn the_relay_stub_sends_likes_unlikes_and_forged_likes() {
    use crate::relay::signed_repo::{Verdict, check_frame, is_genuine};
    use crate::relay::verify::{Class, KeyCheck};

    let post_uri = "at://did:plc:labelerzaaaaaaaaaaaaaaaa/app.bsky.feed.post/req";
    let subject = json!({"uri": post_uri, "cid": "bafyreq"});
    let ctl = Ctl::new(relay::initial());
    ctl.update(|s| {
        s["frames"] = json!([
            {"seq": 1, "like": {"repo": "did:plc:fanzaaaaaaaaaaaaaaaaaaaa", "rkey": "3la", "subject": subject}},
            {"seq": 2, "unlike": {"repo": "did:plc:fanzaaaaaaaaaaaaaaaaaaaa", "rkey": "3la"}},
            {"seq": 3, "like": {"repo": "did:plc:fanzaaaaaaaaaaaaaaaaaaaa", "rkey": "3lb", "subject": subject, "forged": true}},
            {"seq": 4, "identity": {"did": "did:plc:fanzaaaaaaaaaaaaaaaaaaaa", "handle": "fan.example"}},
            {"seq": 5, "account": {"did": "did:plc:fanzaaaaaaaaaaaaaaaaaaaa", "active": false, "status": "deleted"}},
        ]);
    });
    let base = up(relay::router(ctl.clone())).await;
    let url = format!(
        "{}/xrpc/com.atproto.sync.subscribeRepos",
        base.replace("http://", "ws://")
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let mut frames = Vec::new();
    while frames.len() < 5 {
        let m = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        frames.push(m.into_data().to_vec());
    }
    let Frame::Commit(like) = decode(&frames[0]).unwrap() else {
        panic!("a commit")
    };
    assert_eq!(like.repo, "did:plc:fanzaaaaaaaaaaaaaaaaaaaa");
    assert_eq!(
        (like.ops[0].collection.as_str(), like.ops[0].rkey.as_str()),
        ("app.bsky.feed.like", "3la")
    );
    assert_eq!(like.rev, relay::rev_for_seq(1));
    let rec = like_record(&frames[0]);
    assert_eq!(rec["$type"], "app.bsky.feed.like");
    assert_eq!(rec["subject"]["uri"], post_uri);
    let Frame::Commit(unlike) = decode(&frames[1]).unwrap() else {
        panic!("a commit")
    };
    assert_eq!(
        (
            unlike.ops[0].collection.as_str(),
            unlike.ops[0].rkey.as_str()
        ),
        ("app.bsky.feed.like", "3la")
    );
    assert!(unlike.ops[0].cid.is_none(), "a delete");
    assert!(relay::rev_for_seq(1) < relay::rev_for_seq(2));
    assert_eq!(like_record(&frames[2])["subject"]["uri"], post_uri);
    assert!(matches!(
        decode(&frames[3]).unwrap(),
        Frame::Identity { seq: 4, ref handle, .. } if handle.as_deref() == Some("fan.example")
    ));
    assert!(matches!(
        decode(&frames[4]).unwrap(),
        Frame::Account {
            seq: 5,
            active: false,
            ..
        }
    ));

    // Signed: the genuine like and unlike verify under the DID's key; the
    // forged one does not.
    ctl.update(|s| s["signed"] = json!(true));
    let authors = relay::authors(&ctl.state());
    let key = authors["did:plc:fanzaaaaaaaaaaaaaaaaaaaa"]["publicKeyMultibase"]
        .as_str()
        .unwrap()
        .to_owned();
    let built = relay::build_all(&ctl.state());
    let bytes = |i: usize| built[i].1.clone().unwrap();
    assert!(is_genuine(&bytes(0), &key));
    assert!(is_genuine(&bytes(1), &key));
    assert_eq!(
        check_frame(&bytes(2), Some(&key), true),
        Verdict::Ops {
            key: KeyCheck::Failed,
            classes: vec![Class::BadSignature]
        }
    );
    assert_eq!(like_record(&bytes(2))["subject"]["uri"], post_uri);

    // `push` adds after the last frame, to open connections too.
    let seq = relay::push(
        &ctl,
        json!({"identity": {"did": "did:plc:fanzaaaaaaaaaaaaaaaaaaaa"}}),
    );
    assert_eq!(seq, 6);
}

/// prism's labeler lists: an identity prism does not list is refused at
/// E6 (its confirmation probe fails), listed it is answered in its role.
#[tokio::test]
async fn the_prism_stub_answers_e6_only_for_the_labelers_it_lists() {
    const E6: &str = "tools.cairn.appview.getRestoreStates";
    let ctl = Ctl::new(prism::initial());
    ctl.update(|s| {
        s["publicLabeler"] = json!("did:web:mod.example");
        s["kryphocronLabeler"] = json!("did:web:kryphocron.mod.example");
    });
    let base = up(prism::router(ctl.clone())).await;
    let call = |iss: &str| {
        let payload = URL_SAFE_NO_PAD
            .encode(json!({"lxm": E6, "iss": format!("{iss}#atproto_labeler")}).to_string());
        let url = format!("{base}/xrpc/{E6}?subjects={iss}");
        async move {
            let r = reqwest::Client::new()
                .get(url)
                .bearer_auth(format!("e30.{payload}.c2ln"))
                .send()
                .await
                .unwrap();
            let s = r.status().as_u16();
            (s, r.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    let l2 = "did:web:l2.example";
    let twin = "did:web:l2-kryphocron.example";
    assert_eq!(call("did:web:mod.example").await.0, 200);
    assert_eq!(call(l2).await.0, 401, "not listed yet");
    assert_eq!(call(twin).await.0, 401);

    let edit = format!("{base}/_stub/labelers");
    assert_eq!(
        post(&edit, &json!({"list": {l2: "public", twin: "kryphocron"}})).await,
        204
    );
    let (s, b) = call(l2).await;
    assert_eq!(s, 200);
    assert_eq!(b["states"][0], json!({"subject": l2, "state": "none"}));
    assert_eq!(call(twin).await.0, 200);
    // A listed kryphocron identity may call E6 only, as the kryphocron twin.
    let payload = URL_SAFE_NO_PAD
        .encode(json!({"lxm": "tools.cairn.appview.getMemberships", "iss": twin}).to_string());
    let r = reqwest::Client::new()
        .get(format!(
            "{base}/xrpc/tools.cairn.appview.getMemberships?dids=did:plc:azaaaaaaaaaaaaaaaaaaaaaa"
        ))
        .bearer_auth(format!("e30.{payload}.c2ln"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    assert_eq!(post(&edit, &json!({"unlist": [l2]})).await, 204);
    assert_eq!(call(l2).await.0, 401, "delisted");
    assert_eq!(call(twin).await.0, 200);
}

/// The label consumer verifies each label against `labelKeys` (a failing
/// one is not applied) and ends a replay generation at the tip, by
/// `tipSeq` or by `tipIdleMs`, dropping what it did not re-issue.
#[tokio::test]
async fn the_label_consumer_verifies_labels_and_ends_generations_at_the_tip() {
    let pub_did = "did:web:mod.example";
    let lab = Ctl::new(labeler::initial());
    let a = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1";
    let b = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/2";
    lab.update(|s| {
        s["publicDid"] = json!(pub_did);
        s["labels"] = json!([
            {"stream": "public", "src": "public", "uri": a, "val": "!hide"},
            {"stream": "public", "src": "public", "uri": b, "val": "!hide"},
        ]);
    });
    let ws = up(labeler::router(lab.clone()))
        .await
        .replace("http://", "ws://");
    let wrong = crate::auth::key::SigningKey::from_bytes([5; 32]).public_multibase();

    // A wrong key: every label fails and none is applied; the generation
    // ends at `tipSeq`.
    let c = Ctl::new(labels::initial());
    c.update(|s| {
        s["cairn"] = json!(format!("{ws}/xrpc/com.atproto.label.subscribeLabels"));
        s["publicDid"] = json!(pub_did);
        s["labelKeys"][pub_did] = json!(wrong);
        s["endAtTip"] = json!(true);
        s["tipSeq"]["public"] = json!(2);
    });
    let task = tokio::spawn(labels::run(c.clone()));
    let st = wait(&c, |st| st["generations"][0]["endedAt"].is_string()).await;
    task.abort();
    assert_eq!(st["badSig"], 2, "{st}");
    assert_eq!(st["verified"], 0);
    assert_eq!(st["badSigs"].as_array().unwrap().len(), 2);
    assert!(
        st["subjects"].get(a).is_none(),
        "a failing label is not applied"
    );
    let g = &st["generations"][0];
    assert_eq!(
        (g["labels"].clone(), g["badSig"].clone()),
        (json!(2), json!(2))
    );
    assert_eq!(g["lastSeq"], 2);

    // The right key: both verify and apply; with no `tipSeq` the
    // generation ends once the stream has been idle.
    let c = Ctl::new(labels::initial());
    c.update(|s| {
        s["cairn"] = json!(format!("{ws}/xrpc/com.atproto.label.subscribeLabels"));
        s["publicDid"] = json!(pub_did);
        s["labelKeys"][pub_did] = lab.state()["publicKey"].clone();
        s["endAtTip"] = json!(true);
        s["tipIdleMs"] = json!(500);
    });
    let task = tokio::spawn(labels::run(c.clone()));
    let st = wait(&c, |st| st["generations"][0]["endedAt"].is_string()).await;
    assert_eq!(st["verified"], 2, "{st}");
    assert_eq!(st["badSig"], 0);
    assert_eq!(st["subjects"][a]["hidden"], true);
    let g = &st["generations"][0];
    assert_eq!(
        (g["labels"].clone(), g["verified"].clone()),
        (json!(2), json!(2))
    );
    assert_eq!(g["dropped"], 0);
    task.abort();
}

/// The generation's drop, unit by unit: a subject held before the replay
/// and not re-issued in it is no longer hidden.
#[test]
fn a_generation_drops_what_it_did_not_re_issue() {
    let c = Ctl::new(labels::initial());
    labels::apply(&c, "at://x/app.bsky.feed.post/old", "!hide", false);
    labels::apply(&c, "at://x/app.bsky.feed.post/kept", "!hide", false);
    let frame = |uri: &str| {
        use std::collections::BTreeMap;

        use proto_blue::lex_data::LexValue;
        crate::relay::frame::encode_frame(
            "#labels",
            &LexValue::Map(BTreeMap::from([
                ("seq".to_owned(), LexValue::Integer(1)),
                (
                    "labels".to_owned(),
                    LexValue::Array(vec![LexValue::Map(BTreeMap::from([
                        ("uri".to_owned(), LexValue::String(uri.into())),
                        ("val".to_owned(), LexValue::String("!hide".into())),
                    ]))]),
                ),
            ])),
        )
    };
    let old = "at://x/app.bsky.feed.post/old";
    let kept = "at://x/app.bsky.feed.post/kept";
    let held: std::collections::HashSet<String> = [old.to_owned(), kept.to_owned()].into();
    let mut g = labels::start_generation(&c, "public");
    let taken = labels::take_frame_from(&c, &frame(kept), "public");
    assert_eq!(taken[0].verdict, "unverifiable");
    assert_eq!(c.state()["unverifiable"], 1);
    labels::count_generation(&c, &mut g, &taken);
    labels::end_generation(&c, g, &held, 7);
    let st = c.state();
    assert_eq!(st["subjects"][old]["hidden"], false, "dropped at the tip");
    assert_eq!(st["subjects"][kept]["hidden"], true, "re-issued");
    assert_eq!(st["droppedAtTip"], 1);
    let gen0 = &st["generations"][0];
    assert_eq!(
        (gen0["labels"].clone(), gen0["dropped"].clone()),
        (json!(1), json!(1))
    );
    assert_eq!(gen0["lastSeq"], 7);
    assert!(gen0["endedAt"].is_string());
    let (seq, parsed) = labels::full_labels_of(&frame("at://y/app.bsky.feed.post/1"));
    assert_eq!(seq, Some(1));
    assert_eq!(parsed[0].uri, "at://y/app.bsky.feed.post/1");
}

async fn wait(c: &Ctl, done: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..100 {
        let st = c.state();
        if done(&st) {
            return st;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out: {}", c.state());
}
