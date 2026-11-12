//! The trust link's signing against
//! the PDS stub, which checks the forms as the contract says.

use std::sync::Arc;

use serde_json::{Value, json};

use super::*;
use crate::clients::http::FetchPolicy;

const CAIRN: &str = "did:web:mod.example";
const DID: &str = "did:web:eu.labelers.test";

fn http() -> HttpClient {
    HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    })
}

fn locus_key() -> SigningKey {
    SigningKey::from_bytes([0x77; 32])
}

fn link() -> TrustLink {
    TrustLink::from(ServiceSigner::new(
        CAIRN,
        Arc::new(SigningKey::from_bytes([0x42; 32])),
        Arc::new(crate::clock::SystemClock),
    ))
    .with_pinned(
        CAIRN,
        Arc::new(locus_key()),
        Arc::new(crate::clock::SystemClock),
    )
}

/// The log entries for `nsid`, in order.
fn calls(ctl: &crate::stubs::Ctl, nsid: &str) -> Vec<Value> {
    ctl.log()
        .into_iter()
        .filter(|l| l["path"] == format!("/xrpc/{nsid}"))
        .collect()
}

#[test]
fn the_body_hash_is_base64url_sha256_without_padding() {
    // SHA-256 of nothing.
    assert_eq!(
        body_hash(b""),
        "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"
    );
    assert!(!body_hash(b"x").contains('='));
}

/// Before pinning the probe in the pinned form is refused (`401 BadJwtIss`)
/// and every call goes in the label key's form; once the key is pinned the
/// probe passes and every call, writes included, is pinned. Each POST's
/// `bodyHash` is the hash of exactly the bytes the PDS received (the stub
/// recomputes it), a blob's over its raw bytes. A key replaced at the PDS
/// after the probe: the account call is sent again with the label key.
#[tokio::test]
async fn calls_use_the_pinned_form_once_pinned_and_bind_their_bodies() {
    let ctl = crate::stubs::Ctl::new(crate::stubs::pds::initial());
    let (addr, _) = crate::stubs::spawn(
        crate::stubs::pds::router(ctl.clone()),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await;
    ctl.update(|s| {
        s["accountCtl"] = json!({"trusted": [CAIRN]});
        s["accounts"][DID] = json!({"handle": "eu.labelers.test", "via": "trusted"});
    });
    let base = format!("http://{addr}");
    let access = Url::parse(&format!("{base}/xrpc/{}", nsid::GET_LABELER_ACCESS)).unwrap();
    let delete = Url::parse(&format!("{base}/xrpc/{}", nsid::DELETE_LABELER_ACCOUNT)).unwrap();
    let mut upload = Url::parse(&format!("{base}/xrpc/{}", nsid::UPLOAD_LABELER_BLOB)).unwrap();
    upload.query_pairs_mut().append_pair("did", DID);
    let aud = "did:web:127.0.0.1";
    let (http, t) = (http(), link());
    let limits = Limits {
        timeout: std::time::Duration::from_secs(5),
        max_bytes: 64 * 1024,
    };

    // Not pinned.
    let (a, form) = t
        .get(&http, &access, aud, nsid::GET_LABELER_ACCESS, limits)
        .await
        .unwrap();
    assert_eq!((a.status, form), (200, Form::LabelKey));
    let probes = calls(&ctl, nsid::GET_LABELER_ACCESS);
    assert_eq!(probes[0]["claims"]["iss"], CAIRN, "the probe is pinned");
    assert_eq!(
        probes[1]["claims"]["iss"],
        format!("{CAIRN}#atproto_labeler")
    );
    let body = json!({"did": "did:web:nobody.example"});
    let (a, form) = t
        .post_json(
            &http,
            &delete,
            aud,
            nsid::DELETE_LABELER_ACCOUNT,
            &body,
            limits,
            Fallback::LabelKey,
        )
        .await
        .unwrap();
    assert_eq!((a.status, form), (404, Form::LabelKey));
    let d = calls(&ctl, nsid::DELETE_LABELER_ACCOUNT).pop().unwrap();
    assert_eq!(d["bodyHashOk"], true, "{d}");
    // The answer stands: no second probe.
    assert_eq!(calls(&ctl, nsid::GET_LABELER_ACCESS).len(), 2);
    // A write is refused until the key is pinned (its caller signs in).
    let png = b"\x89PNG\r\n\x1a\nnot really".to_vec();
    let (a, _) = t
        .post(
            &http,
            &upload,
            aud,
            nsid::UPLOAD_LABELER_BLOB,
            "image/png",
            &png,
            limits,
            Fallback::None,
        )
        .await
        .unwrap();
    assert_eq!((a.status, error_name(&a).as_str()), (403, "KeyNotPinned"));

    // Pinned; the cached answer forgotten (or after PROBE_TTL).
    ctl.update(|s| s["accountCtl"]["pinnedKey"] = locus_key().did_key().into());
    t.forget(&access);
    let (a, form) = t
        .get(&http, &access, aud, nsid::GET_LABELER_ACCESS, limits)
        .await
        .unwrap();
    assert_eq!((a.status, form), (200, Form::Pinned));
    let (a, form) = t
        .post(
            &http,
            &upload,
            aud,
            nsid::UPLOAD_LABELER_BLOB,
            "image/png",
            &png,
            limits,
            Fallback::None,
        )
        .await
        .unwrap();
    assert_eq!(
        (a.status, form),
        (200, Form::Pinned),
        "{:?}",
        String::from_utf8_lossy(&a.body)
    );
    let u = calls(&ctl, nsid::UPLOAD_LABELER_BLOB).pop().unwrap();
    assert_eq!(u["claims"]["iss"], CAIRN);
    assert_eq!(u["bodyHashOk"], true);
    {
        use base64::Engine as _;
        let want = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(<Sha256 as Digest>::digest(&png));
        assert_eq!(u["claims"][BODY_HASH_CLAIM], want, "the raw bytes' hash");
    }
    let (a, form) = t
        .post_json(
            &http,
            &delete,
            aud,
            nsid::DELETE_LABELER_ACCOUNT,
            &body,
            limits,
            Fallback::LabelKey,
        )
        .await
        .unwrap();
    assert_eq!((a.status, form), (404, Form::Pinned));
    assert_eq!(
        calls(&ctl, nsid::DELETE_LABELER_ACCOUNT).pop().unwrap()["bodyHashOk"],
        true
    );

    // The PDS now pins another key: the pinned call is refused for its
    // form, and the account call is sent again with the label key.
    ctl.update(|s| {
        s["accountCtl"]["pinnedKey"] = SigningKey::from_bytes([0x78; 32]).did_key().into();
    });
    let (a, form) = t
        .post_json(
            &http,
            &delete,
            aud,
            nsid::DELETE_LABELER_ACCOUNT,
            &body,
            limits,
            Fallback::LabelKey,
        )
        .await
        .unwrap();
    assert_eq!(form, Form::LabelKey);
    assert_eq!(
        (a.status, error_name(&a).as_str()),
        (401, "BadJwtIss"),
        "pinned: the old form is refused"
    );
    let last: Vec<Value> = calls(&ctl, nsid::DELETE_LABELER_ACCOUNT);
    assert_eq!(last[last.len() - 2]["claims"]["iss"], CAIRN);
    assert_eq!(
        last[last.len() - 1]["claims"]["iss"],
        format!("{CAIRN}#atproto_labeler")
    );
}
