use std::sync::Arc;

use chrono::Utc;
use url::Url;

use super::*;
use crate::auth::key::SigningKey;
use crate::auth::outbound::ServiceSigner;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clients::pds::PdsClient;
use crate::clients::pds::email::{
    DescribeOutcome, EmailFailure, EmailInput, EmailSender, SendEmailOutcome,
};
use crate::clock::ManualClock;
use crate::stubs::{pds, prism, spawn};

const SENDER: &str = "did:web:mod.example";

struct Rig {
    pds: Ctl,
    prism: Ctl,
    url: Url,
    client: PdsClient,
}

async fn rig() -> Rig {
    let pds_ctl = Ctl::new(pds::initial());
    let prism_ctl = Ctl::new(prism::initial());
    let app = pds::router_with_prism(pds_ctl.clone(), Some(prism_ctl.clone()));
    let (addr, _task) = spawn(app, "127.0.0.1:0".parse().unwrap()).await;
    let clock = ManualClock::at(Utc::now());
    let client = PdsClient::new(
        HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        }),
        ServiceSigner::new(
            SENDER,
            Arc::new(SigningKey::from_bytes([0x42; 32])),
            Arc::new(clock.clone()),
        ),
        Arc::new(clock),
        Default::default(),
    );
    Rig {
        pds: pds_ctl,
        prism: prism_ctl,
        url: Url::parse(&format!("http://{addr}")).unwrap(),
        client,
    }
}

fn email() -> EmailInput<'static> {
    EmailInput {
        recipient_did: "did:plc:memberzaaaaaaaaaaaaaaaaa",
        content: "body",
        subject: "subject",
        sender_did: SENDER,
    }
}

fn set(ctl: &Ctl, key: &str, v: Value) {
    ctl.update(|s| s["email"][key] = v);
}

#[tokio::test]
async fn describe_server_answers_the_hosts_did_a_scripted_one_or_a_failure() {
    let r = rig().await;
    assert_eq!(
        r.client.describe_server(&r.url).await,
        DescribeOutcome::Did("did:web:127.0.0.1".into())
    );
    set(&r.pds, "describe", json!([503]));
    set(&r.pds, "did", json!("did:web:elsewhere.example"));
    assert_eq!(
        r.client.describe_server(&r.url).await,
        DescribeOutcome::Failed(EmailFailure::Refused {
            status: 503,
            error: "StubFailure".into()
        })
    );
    assert_eq!(
        r.client.describe_server(&r.url).await,
        DescribeOutcome::Did("did:web:elsewhere.example".into())
    );
    assert_eq!(r.pds.log().len(), 3);
}

#[tokio::test]
async fn send_email_follows_its_script_and_logs_claims_and_body() {
    let r = rig().await;
    set(
        &r.pds,
        "send",
        json!([{"status": 503}, {"status": 200, "body": {"sent": false}}]),
    );
    let aud = "did:web:127.0.0.1";
    assert_eq!(
        r.client.send_email(&r.url, aud, &email()).await,
        SendEmailOutcome::Failed(EmailFailure::Refused {
            status: 503,
            error: "StubFailure".into()
        })
    );
    assert_eq!(
        r.client.send_email(&r.url, aud, &email()).await,
        SendEmailOutcome::NotSent
    );
    assert_eq!(
        r.client.send_email(&r.url, aud, &email()).await,
        SendEmailOutcome::Sent,
        "an empty script answers sent: true"
    );
    let log = r.pds.log();
    let last = log.last().unwrap();
    assert_eq!(last["path"], "/xrpc/com.atproto.admin.sendEmail");
    assert_eq!(last["claims"]["aud"], aud);
    assert_eq!(last["claims"]["lxm"], "com.atproto.admin.sendEmail");
    assert_eq!(last["claims"]["iss"], "did:web:mod.example#atproto_labeler");
    assert_eq!(
        last["body"]["recipientDid"],
        "did:plc:memberzaaaaaaaaaaaaaaaaa"
    );
    assert_eq!(last["body"]["senderDid"], SENDER);
    // A token for another method is refused.
    let resp = reqwest::Client::new()
        .post(r.url.join("/xrpc/com.atproto.admin.sendEmail").unwrap())
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401);
}

#[tokio::test]
async fn delays_and_the_concurrency_high_water_mark() {
    let r = rig().await;
    set(&r.pds, "delayMs", json!(200));
    let r = Arc::new(r);
    let tasks: Vec<_> = (0..5)
        .map(|_| {
            let r = r.clone();
            tokio::spawn(async move {
                r.client
                    .send_email(&r.url, "did:web:127.0.0.1", &email())
                    .await
            })
        })
        .collect();
    let start = std::time::Instant::now();
    for t in tasks {
        assert_eq!(t.await.unwrap(), SendEmailOutcome::Sent);
    }
    assert!(start.elapsed() >= Duration::from_millis(150));
    let st = r.pds.state();
    assert_eq!(st["email"]["highWater"], 5);
    assert_eq!(st["email"]["inFlight"], 0);
}

#[tokio::test]
async fn a_hold_waits_for_release_and_can_flip_a_member() {
    let r = Arc::new(rig().await);
    r.prism
        .update(|s| s["members"]["did:plc:memberzaaaaaaaaaaaaaaaaa"] = json!("member"));
    set(&r.pds, "send", json!([{"status": 200, "hold": true}]));
    set(
        &r.pds,
        "holdNotMember",
        json!("did:plc:memberzaaaaaaaaaaaaaaaaa"),
    );
    let held = {
        let r = r.clone();
        tokio::spawn(async move {
            r.client
                .send_email(&r.url, "did:web:127.0.0.1", &email())
                .await
        })
    };
    for _ in 0..100 {
        if r.prism.state()["members"]["did:plc:memberzaaaaaaaaaaaaaaaaa"] == "notMember" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        r.prism.state()["members"]["did:plc:memberzaaaaaaaaaaaaaaaaa"],
        "notMember",
        "flipped while the send holds"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!held.is_finished(), "held until released");
    assert_eq!(r.pds.state()["email"]["inFlight"], 1);
    set(&r.pds, "hold", json!(false));
    assert_eq!(held.await.unwrap(), SendEmailOutcome::Sent);
}
