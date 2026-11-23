//! A PDS target's headers against the PDS stub: every call cairn makes to
//! the gated target carries them and succeeds, and no call to another
//! origin carries them.

use std::sync::Arc;

use reqwest::header::HeaderMap;
use serde_json::json;
use url::Url;

use super::*;
use crate::auth::key::SigningKey;
use crate::auth::outbound::ServiceSigner;
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clients::pds::{
    AdminSubject, PdsAdmin, PdsClient, PushOutcome, StatusOutcome, Takedown, revocation_outcome,
};
use crate::clock::SystemClock;
use crate::outside::pds::{HttpPdsCalls, PdsCalls};
use crate::stubs::{Ctl, pds, spawn};

const ACCOUNT: &str = "did:plc:gatedzaaaaaaaaaaaaaaaaaa";
/// The gated PDS's own DID: what its `describeServer` names and every
/// token's `aud` must be.
const GATED_DID: &str = "did:web:gated.example";

async fn up(ctl: &Ctl) -> Url {
    let (addr, _task) = spawn(pds::router(ctl.clone()), "127.0.0.1:0".parse().unwrap()).await;
    Url::parse(&format!("http://{addr}/")).unwrap()
}

fn client(headers: PdsHeaders) -> PdsClient {
    PdsClient::new(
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
        headers,
    )
}

/// The first stub is gated on `x-gate: k:1` (any request without it is
/// `401`) and its target has that headers file; a push, its lift, the
/// reconcile's read, the revocation, the preferences read (addressed to
/// the DID `describeServer` names) and a proxied read all reach it and
/// succeed. The second stub, another target's origin, never sees the
/// header.
#[tokio::test]
async fn a_targets_headers_go_on_every_call_to_its_origin_only() {
    let gated = Ctl::new(pds::initial());
    gated.update(|s| {
        s["did"] = json!(GATED_DID);
        s["email"]["did"] = json!(GATED_DID);
        s["requireHeader"] = json!({"name": "x-gate", "value": "k:1"});
    });
    let other = Ctl::new(pds::initial());
    other.update(|s| s["watchHeader"] = json!("x-gate"));
    let (a, b) = (up(&gated).await, up(&other).await);
    let headers = PdsHeaders::new(vec![(a.clone(), parse("x-gate: k:1\n").unwrap())]);
    let c = client(headers);

    let subject = AdminSubject::Repo {
        did: ACCOUNT.to_owned(),
    };
    for applied in [true, false] {
        let t = Takedown {
            applied,
            r#ref: applied.then(|| "CAIRN-TAKEDOWN-0-1".to_owned()),
        };
        let push = c.update_subject_status(&a, GATED_DID, &subject, &t).await;
        assert_eq!(push.outcome, PushOutcome::Success, "push applied={applied}");
    }
    let read = c.get_subject_status(&a, GATED_DID, &subject).await;
    assert!(
        matches!(read.outcome, StatusOutcome::Status(_)),
        "{:?}",
        read.outcome
    );
    let revoked = revocation_outcome(c.revoke_account_credentials(&a, GATED_DID, ACCOUNT).await);
    assert_eq!(revoked, PushOutcome::Success);
    let calls = HttpPdsCalls::new(
        c.clone(),
        DidResolver::new(HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        })),
    );
    let prefs = calls.get_preferences(&a, ACCOUNT).await.unwrap();
    assert_eq!(prefs.status, 200);
    let proxied = c
        .proxy(
            &a,
            GATED_DID,
            "tools.ozone.hosting.getAccountHistory",
            &[("did", ACCOUNT)],
        )
        .await
        .unwrap();
    assert_eq!(proxied.status, 200);

    // Without the headers the gated stub refuses: the header is what let
    // each call through.
    let bare = client(PdsHeaders::default());
    let refused = bare
        .proxy(&a, GATED_DID, "tools.ozone.hosting.getAccountHistory", &[])
        .await
        .unwrap();
    assert_eq!(refused.status, 401);

    // Another origin never gets them.
    let push = c
        .update_subject_status(
            &b,
            "did:web:other.example",
            &subject,
            &Takedown {
                applied: true,
                r#ref: Some("CAIRN-TAKEDOWN-0-2".to_owned()),
            },
        )
        .await;
    assert_eq!(push.outcome, PushOutcome::Success);
    assert_eq!(other.state()["watchHeaderSeen"].as_u64().unwrap_or(0), 0);
    let direct = c.headers_for(&b.join("/xrpc/x").unwrap(), HeaderMap::new());
    assert!(direct.get("x-gate").is_none());
}

/// A token addressed to the target's configured DID where the PDS names
/// another in `describeServer` is refused, so the preferences read must take
/// the DID `describeServer` answers.
#[tokio::test]
async fn the_preferences_read_is_addressed_to_the_pds_own_did() {
    let ctl = Ctl::new(pds::initial());
    ctl.update(|s| {
        s["did"] = json!(GATED_DID);
        s["email"]["did"] = json!(GATED_DID);
    });
    let a = up(&ctl).await;
    let c = client(PdsHeaders::default());
    let wrong = c
        .get_preferences(&a, "did:web:configured.example", ACCOUNT)
        .await
        .unwrap();
    assert_eq!(wrong.status, 401);
    let calls = HttpPdsCalls::new(
        c,
        DidResolver::new(HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        })),
    );
    assert_eq!(
        calls.get_preferences(&a, ACCOUNT).await.unwrap().status,
        200
    );
}
