use serde_json::{Value, json};

use super::*;
use crate::clients::http::FetchPolicy;
use crate::config::NormalizedUrl;
use crate::stubs::Ctl;
use crate::testing::{Reply, StubServer};

fn answer(status: u16) -> Result<Answer, FetchError> {
    Ok(Answer {
        status,
        headers: HeaderMap::new(),
        body: Vec::new(),
    })
}

/// Ozone's transient statuses, a 2xx other than 200 and a redirect may
/// have stored the blob (`unknown`), a 429 included; only an answer
/// outside that set, or an error before sending, is a refusal.
#[test]
fn an_upload_attempt_is_classified_as_ozone_retries_it() {
    for s in [408, 425, 429, 500, 502, 503, 504, 522, 524, 201, 204] {
        let a = upload_attempt(answer(s), None);
        assert!(a.may_have_applied && a.retry && !a.uploaded, "{s}: {a:?}");
    }
    for s in [400, 401, 404, 413, 501] {
        let a = upload_attempt(answer(s), None);
        assert!(!a.may_have_applied && !a.retry, "{s}: {a:?}");
    }
    let ok = upload_attempt(answer(200), None);
    assert!(ok.uploaded && !ok.retry);
    // A redirect: retried, may have applied.
    let r = upload_attempt(Err(FetchError::Redirect(302)), None);
    assert!(r.retry && r.may_have_applied);
    // The headers timeout and a failed answer body: not retried, unknown.
    for e in [
        FetchError::Timeout,
        FetchError::Body,
        FetchError::TooLarge(1),
    ] {
        let a = upload_attempt(Err(e), None);
        assert!(!a.retry && a.may_have_applied, "{a:?}");
    }
    // An error after sending: retried, unknown; a connect error: retried,
    // refused.
    let a = upload_attempt(Err(FetchError::AfterSend), None);
    assert!(a.retry && a.may_have_applied);
    let c = upload_attempt(Err(FetchError::Connect), None);
    assert!(c.retry && !c.may_have_applied);
    // An upload the download aborted is a definite refusal, retried,
    // whatever error it returns; an answer it gave is classified as is.
    let ab = upload_attempt(Err(FetchError::AfterSend), Some("mismatch"));
    assert!(ab.retry && !ab.may_have_applied);
    let given = upload_attempt(answer(500), Some("mismatch"));
    assert!(given.may_have_applied);
}

#[test]
fn a_download_that_opened_no_upload_is_a_refusal() {
    let connect = download_attempt(&Err(FetchError::Connect), 10);
    assert!(connect.retry && !connect.may_have_applied);
    let missing = download_attempt(&Ok((404, None)), 10);
    assert!(!missing.retry && !missing.may_have_applied);
    let busy = download_attempt(&Ok((503, None)), 10);
    assert!(busy.retry && !busy.may_have_applied);
    let big = download_attempt(&Ok((200, Some(11))), 10);
    assert!(!big.retry && !big.may_have_applied);
}

/// A blob is refused only when every attempt was; one attempt that may
/// have applied makes it `unknown`, whichever attempt it was.
#[test]
fn a_blob_is_refused_only_when_every_attempt_was() {
    let refused = Attempt::refused(true, "x");
    let maybe = upload_attempt(answer(502), None);
    let ok = upload_attempt(answer(200), None);
    assert_eq!(
        blob_end(&[refused.clone(), refused.clone()]),
        BlobEnd::Refused
    );
    assert_eq!(
        blob_end(&[maybe.clone(), refused.clone()]),
        BlobEnd::Unknown
    );
    assert_eq!(blob_end(&[refused, maybe, ok]), BlobEnd::Uploaded);
}

struct Rig {
    pds: Ctl,
    divert: Ctl,
    pds_url: Url,
    diverter: HttpDiverter,
}

const DID: &str = "did:plc:alice";
const URI: &str = "at://did:plc:alice/app.bsky.feed.post/3k";

async fn rig(blob: &[u8]) -> (Rig, String) {
    let cid = crate::model::labeler::profile::blob_cid(blob);
    let pds = Ctl::new(crate::stubs::pds::initial());
    pds.update(|s| {
        s["blobs"][cid.as_str()] =
            Value::String(base64::engine::general_purpose::STANDARD.encode(blob));
    });
    let (pds_addr, _) = crate::stubs::spawn(
        crate::stubs::pds::router(pds.clone()),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await;
    let divert = Ctl::new(crate::stubs::divert::initial());
    let (div_addr, _) = crate::stubs::spawn(
        crate::stubs::divert::router(divert.clone()),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await;
    let http = HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    });
    let config = BlobDivertConfig {
        url: NormalizedUrl::parse(&format!("http://{div_addr}")).unwrap(),
        password_file: "/unused".into(),
        max_bytes: 1 << 20,
    };
    let diverter = HttpDiverter::new(
        &config,
        Zeroizing::new("divert-secret".to_owned()),
        &http,
        DidResolver::new(http.clone()),
    )
    .unwrap();
    (
        Rig {
            pds,
            divert,
            pds_url: Url::parse(&format!("http://{pds_addr}")).unwrap(),
            diverter,
        },
        cid,
    )
}

fn uploads(c: &Ctl) -> Vec<Value> {
    c.state()["uploads"].as_array().cloned().unwrap_or_default()
}

fn upload_calls(c: &Ctl) -> usize {
    c.log().iter().filter(|e| e["path"] == REPORT_BLOB).count()
}

#[tokio::test]
async fn a_blob_streams_to_the_service_with_its_credential() {
    let blob: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let (r, cid) = rig(&blob).await;
    let got = r.diverter.divert_blob(&r.pds_url, DID, URI, &cid).await;
    assert_eq!(got.end, BlobEnd::Uploaded, "{got:?}");
    let up = uploads(&r.divert);
    assert_eq!(up.len(), 1);
    assert_eq!(up[0]["cid"], json!(cid));
    assert_eq!(up[0]["did"], json!(DID));
    assert_eq!(up[0]["uri"], json!(URI));
    assert_eq!(up[0]["size"], json!(blob.len()));
    assert!(r.diverter.origin().starts_with("http://127.0.0.1:"));
    assert!(
        r.divert
            .log()
            .iter()
            .all(|e| e["authorized"] == json!(true))
    );
}

#[tokio::test]
async fn a_refusal_is_not_retried_and_a_transient_answer_is_unknown_after_four() {
    let (r, cid) = rig(b"a small blob").await;
    r.divert.update(|s| s["fail"] = json!([401]));
    let got = r.diverter.divert_blob(&r.pds_url, DID, URI, &cid).await;
    assert_eq!(got.end, BlobEnd::Refused);
    assert_eq!(got.attempts.len(), 1);
    assert_eq!(upload_calls(&r.divert), 1);

    let (r, cid) = rig(b"another blob").await;
    r.divert.update(|s| s["fail"] = json!([500, 500, 500, 500]));
    let got = r.diverter.divert_blob(&r.pds_url, DID, URI, &cid).await;
    assert_eq!(got.end, BlobEnd::Unknown);
    assert_eq!(got.attempts.len(), ATTEMPTS);
    assert!(uploads(&r.divert).is_empty());

    let (r, cid) = rig(b"a third blob").await;
    r.divert.update(|s| s["fail"] = json!([502, 500]));
    let got = r.diverter.divert_blob(&r.pds_url, DID, URI, &cid).await;
    assert_eq!(got.end, BlobEnd::Uploaded, "the third attempt lands");
    assert_eq!(got.attempts.len(), 3);
}

#[tokio::test]
async fn bytes_of_another_cid_never_reach_the_service_whole() {
    let (r, cid) = rig(&vec![7u8; 100_000]).await;
    r.pds.update(|s| {
        s["blobCtl"][cid.as_str()] = json!({"answers": [
            {"status": 200, "corrupt": true},
            {"status": 200, "corrupt": true},
            {"status": 200, "corrupt": true},
            {"status": 200, "corrupt": true}
        ]});
    });
    let got = r.diverter.divert_blob(&r.pds_url, DID, URI, &cid).await;
    assert_eq!(got.end, BlobEnd::Refused, "{got:?}");
    assert!(uploads(&r.divert).is_empty());

    // A getBlob 404: one attempt, refused, nothing uploaded.
    let (r, cid) = rig(b"gone").await;
    r.pds.update(|s| {
        s["blobCtl"][cid.as_str()] = json!({"answers": [{"status": 404}]});
    });
    let got = r.diverter.divert_blob(&r.pds_url, DID, URI, &cid).await;
    assert_eq!(got.end, BlobEnd::Refused);
    assert_eq!(got.attempts.len(), 1);
    assert_eq!(upload_calls(&r.divert), 0);
}

/// A PDS that keeps its blobs in object storage answers `getBlob` with a
/// redirect to them.
#[tokio::test]
async fn a_blob_behind_a_redirect_arrives_and_another_cid_there_is_refused() {
    let blob = vec![3u8; 50_000];
    let (r, cid) = rig(&blob).await;
    let (pds, store) = (StubServer::start().await, StubServer::start().await);
    pds.script(
        "GET",
        "/xrpc/com.atproto.sync.getBlob",
        [Reply::status(302).header("location", &format!("{}/b?sig=1", store.url()))],
    );
    let pds_url = Url::parse(&pds.url()).unwrap();
    store.script("GET", "/b", [Reply::status(200).body(blob.clone())]);
    let got = r.diverter.divert_blob(&pds_url, DID, URI, &cid).await;
    assert_eq!(got.end, BlobEnd::Uploaded, "{got:?}");
    let up = uploads(&r.divert);
    assert_eq!(up.len(), 1);
    assert_eq!(up[0]["cid"], json!(cid));
    assert!(
        store.requests()[0].headers.get("authorization").is_none(),
        "the divert password goes to the divert service alone"
    );

    store.script("GET", "/b", [Reply::status(200).body(vec![4u8; 50_000])]);
    let got = r.diverter.divert_blob(&pds_url, DID, URI, &cid).await;
    assert_eq!(got.end, BlobEnd::Refused, "{got:?}");
    assert_eq!(uploads(&r.divert).len(), 1, "only the first");
}

/// The upload carries the password, so its redirect is never followed.
#[tokio::test]
async fn an_upload_is_never_redirected() {
    let blob = b"a blob for a service that moved";
    let (r, cid) = rig(blob).await;
    let (service, moved) = (StubServer::start().await, StubServer::start().await);
    service.script(
        "POST",
        REPORT_BLOB,
        [Reply::status(307).header("location", &format!("{}{REPORT_BLOB}", moved.url()))],
    );
    let diverter = HttpDiverter {
        url: Url::parse(&service.url()).unwrap(),
        ..r.diverter
    };
    let got = diverter.divert_blob(&r.pds_url, DID, URI, &cid).await;
    assert_eq!(got.end, BlobEnd::Unknown, "{got:?}");
    assert_eq!(service.requests().len(), ATTEMPTS);
    assert!(moved.requests().is_empty());
}
