//! E6 parsing against the committed lexicon, batching and the 414
//! halving, the failed reads, both labelers' tokens and buckets, and the
//! kryphocron client's one method.

use reqwest::header::HeaderMap;
use serde_json::json;

use super::*;
use crate::clients::prism::test_support::{KRYPHOCRON, PRISM, stub_prism, stub_prism_pair};
use crate::testing::{Recorded, Reply};

fn answer(status: u16, body: &serde_json::Value) -> Answer {
    Answer {
        status,
        headers: HeaderMap::new(),
        body: serde_json::to_vec(body).unwrap(),
    }
}

const POST: &str = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1";

#[test]
fn every_state_and_last_answer_parses_with_its_times() {
    let states = [
        "removing",
        "active",
        "restoring",
        "restored",
        "abandoned",
        "none",
    ];
    for s in states {
        let got = parse_answer(
            &answer(200, &json!({"states": [{"subject": POST, "state": s}]})),
            &[POST],
        )
        .unwrap();
        assert_eq!(got[0].state.as_str(), s);
        assert_eq!(RestoreState::parse(s), Some(got[0].state));
        assert_eq!(got[0].last_answer, None);
    }
    for a in [
        "found",
        "deleted",
        "gone",
        "notFound",
        "takedown",
        "transient",
        "refused",
        "failed",
    ] {
        let got = parse_answer(
            &answer(
                200,
                &json!({"states": [{"subject": POST, "state": "restoring", "lastAnswer": a,
                    "changedAt": "2026-11-03T00:00:00.000Z",
                    "updatedAt": "2026-11-03T00:01:00Z",
                    "waitingSince": "2026-11-03T00:00:30Z",
                    "nextAttemptAt": "2026-11-03T00:05:00+00:00"}]}),
            ),
            &[POST],
        )
        .unwrap();
        let st = &got[0];
        assert_eq!(st.last_answer.map(LastAnswer::as_str), Some(a));
        assert_eq!(
            st.changed_at.unwrap().to_rfc3339(),
            "2026-11-03T00:00:00+00:00"
        );
        assert_eq!(
            st.updated_at.unwrap().to_rfc3339(),
            "2026-11-03T00:01:00+00:00"
        );
        assert_eq!(
            st.waiting_since.unwrap().to_rfc3339(),
            "2026-11-03T00:00:30+00:00"
        );
        assert_eq!(
            st.next_attempt_at.unwrap().to_rfc3339(),
            "2026-11-03T00:05:00+00:00"
        );
    }
}

#[test]
fn a_malformed_answer_is_a_failed_read() {
    let cases = [
        (
            json!({"states": [{"subject": POST, "state": "paused"}]}),
            E6ParseError::UnknownState,
        ),
        (
            json!({"states": [{"subject": POST, "state": "restored", "lastAnswer": "maybe"}]}),
            E6ParseError::UnknownAnswer,
        ),
        (
            json!({"states": [{"subject": "did:plc:otherzaaaaaaaaaaaaaaaaaa", "state": "none"}]}),
            E6ParseError::NotAsked,
        ),
    ];
    for (body, want) in cases {
        assert_eq!(
            parse_answer(&answer(200, &body), &[POST]).unwrap_err(),
            want
        );
    }
    // Lexicon failures: no `states`, a state without `subject`, a bad time.
    for body in [
        json!({}),
        json!({"states": [{"state": "none"}]}),
        json!({"states": [{"subject": POST, "state": "active", "changedAt": "yesterday"}]}),
    ] {
        assert!(
            matches!(
                parse_answer(&answer(200, &body), &[POST]).unwrap_err(),
                E6ParseError::Lexicon(_)
            ),
            "{body}"
        );
    }
    for status in [400, 401, 414, 500, 501] {
        assert_eq!(
            parse_answer(&answer(status, &json!({"error": "X"})), &[POST]).unwrap_err(),
            E6ParseError::Status(status)
        );
    }
    let not_json = Answer {
        status: 200,
        headers: HeaderMap::new(),
        body: b"<html>".to_vec(),
    };
    assert_eq!(
        parse_answer(&not_json, &[POST]).unwrap_err(),
        E6ParseError::NotJson
    );
}

fn asked(r: &Recorded) -> Vec<String> {
    url::form_urlencoded::parse(r.query.as_deref().unwrap_or("").as_bytes())
        .filter(|(k, _)| k == "subjects")
        .map(|(_, v)| v.into_owned())
        .collect()
}

fn nones(subjects: &[String]) -> serde_json::Value {
    json!({"states": subjects.iter().map(|s| json!({"subject": s, "state": "none"})).collect::<Vec<_>>()})
}

fn claims(r: &Recorded) -> crate::auth::jwt::Claims {
    let bearer = r.headers["authorization"].to_str().unwrap();
    crate::auth::jwt::parse(bearer.strip_prefix("Bearer ").unwrap())
        .unwrap()
        .claims
}

#[tokio::test]
async fn a_large_set_is_asked_in_batches_of_100_each_subject_once() {
    let (stub, prism) = stub_prism().await;
    let subjects: Vec<String> = (0..150)
        .map(|i| crate::testing::plc(&format!("s{i:03}")))
        .collect();
    stub.script(
        "GET",
        &format!("/xrpc/{NSID}"),
        [
            Reply::json(200, &nones(&subjects[..100])),
            Reply::json(200, &nones(&subjects[100..])),
        ],
    );
    let mut ask = subjects.clone();
    ask.push(subjects[3].clone());
    let got = E6Client::new(prism).restore_states(&ask).await.unwrap();
    assert_eq!(got.len(), 150);
    let calls = stub.requests_to(&format!("/xrpc/{NSID}"));
    assert_eq!(calls.len(), 2);
    assert_eq!(asked(&calls[0]), subjects[..100].to_vec());
    assert_eq!(asked(&calls[1]), subjects[100..].to_vec());
    for c in &calls {
        let cl = claims(c);
        assert_eq!(cl.iss, "did:web:mod.example#atproto_labeler");
        assert_eq!(cl.aud, PRISM, "prism's bare DID");
        assert_eq!(cl.lxm, NSID);
        assert_eq!(cl.exp - cl.iat, 60);
    }
}

#[tokio::test]
async fn an_empty_set_makes_no_call() {
    let (stub, prism) = stub_prism().await;
    assert!(
        E6Client::new(prism)
            .restore_states(&[])
            .await
            .unwrap()
            .is_empty()
    );
    assert!(stub.requests_to(&format!("/xrpc/{NSID}")).is_empty());
}

/// A `414` halves the batch, 100 → 50 → 25, and asks again.
#[tokio::test]
async fn a_414_halves_the_batch() {
    let (stub, prism) = stub_prism().await;
    let subjects: Vec<String> = (0..100)
        .map(|i| crate::testing::plc(&format!("h{i:03}")))
        .collect();
    stub.script(
        "GET",
        &format!("/xrpc/{NSID}"),
        [
            Reply::xrpc_error(414, "URITooLong", "x"),
            Reply::xrpc_error(414, "URITooLong", "x"),
            Reply::json(200, &nones(&subjects[..25])),
            Reply::json(200, &nones(&subjects[25..50])),
            Reply::json(200, &nones(&subjects[50..100])),
        ],
    );
    let got = E6Client::new(prism)
        .restore_states(&subjects)
        .await
        .unwrap();
    assert_eq!(got.len(), 100);
    let sizes: Vec<usize> = stub
        .requests_to(&format!("/xrpc/{NSID}"))
        .iter()
        .map(|r| asked(r).len())
        .collect();
    assert_eq!(sizes, [100, 50, 25, 25, 50]);
}

#[tokio::test]
async fn failures_are_failed_reads_and_a_429_pauses_the_bucket() {
    for reply in [
        Reply::xrpc_error(401, "InvalidToken", "x"),
        Reply::xrpc_error(500, "InternalServerError", "x"),
        Reply::xrpc_error(501, "MethodNotImplemented", "x"),
        Reply::xrpc_error(414, "URITooLong", "x"),
    ] {
        let (stub, prism) = stub_prism().await;
        stub.script("GET", &format!("/xrpc/{NSID}"), [reply]);
        assert!(
            E6Client::new(prism)
                .restore_states(&[POST.to_owned()])
                .await
                .is_err()
        );
    }
    let (stub, prism) = stub_prism().await;
    stub.script(
        "GET",
        &format!("/xrpc/{NSID}"),
        [Reply::xrpc_error(429, "RateLimitExceeded", "x").header("retry-after", "30")],
    );
    let e = E6Client::new(prism.clone())
        .restore_states(&[POST.to_owned()])
        .await
        .unwrap_err();
    assert!(
        matches!(e, E6Failed::Read(PrismReadError::RateLimited)),
        "{e}"
    );
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            prism.bucket().acquire(CallClass::Interactive)
        )
        .await
        .is_err(),
        "the bucket is paused"
    );
}

#[tokio::test]
async fn a_body_over_one_mib_fails() {
    let (stub, prism) = stub_prism().await;
    let big = "x".repeat(SMALL_CAP + 1);
    stub.script(
        "GET",
        &format!("/xrpc/{NSID}"),
        [Reply::json(200, &json!({"states": [], "pad": big}))],
    );
    let e = E6Client::new(prism)
        .restore_states(&[POST.to_owned()])
        .await
        .unwrap_err();
    assert!(matches!(e, E6Failed::Read(PrismReadError::Fetch(_))), "{e}");
}

/// The kryphocron twin's calls carry its own `iss` and key, `aud`
/// prism's bare DID, and draw on their own bucket; its client calls no
/// other method.
#[tokio::test]
async fn the_kryphocron_labelers_client_signs_as_itself_with_its_own_bucket() {
    let (stub, public, kryphocron) = stub_prism_pair().await;
    let p = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/1".to_owned();
    stub.script(
        "GET",
        &format!("/xrpc/{NSID}"),
        [Reply::json(200, &nones(std::slice::from_ref(&p)))],
    );
    E6Client::new(kryphocron.clone())
        .restore_states(std::slice::from_ref(&p))
        .await
        .unwrap();
    let call = stub.requests_to(&format!("/xrpc/{NSID}")).pop().unwrap();
    let cl = claims(&call);
    assert_eq!(cl.iss, format!("{KRYPHOCRON}#atproto_labeler"));
    assert_eq!(cl.aud, PRISM);
    assert_eq!(cl.lxm, NSID);
    assert_eq!(cl.exp - cl.iat, 60);
    assert!(
        !Arc::ptr_eq(public.bucket(), kryphocron.bucket()),
        "two buckets"
    );
    // A paused public bucket leaves the kryphocron one free.
    public.bucket().pause(Duration::from_secs(30));
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            kryphocron.bucket().acquire(CallClass::Interactive)
        )
        .await
        .is_ok()
    );

    // E1 and E5 through the kryphocron client: refused before anything is sent.
    let before = stub.requests().len();
    for nsid in [
        crate::clients::prism::e1::NSID,
        "tools.cairn.appview.getRecordVersions",
        "tools.cairn.appview.listKryphocronPosts",
    ] {
        let e = kryphocron
            .query(nsid, &[], CallClass::Interactive, LIMITS)
            .await
            .unwrap_err();
        assert!(matches!(e, PrismReadError::NotAllowed(_)), "{nsid}: {e}");
    }
    assert_eq!(stub.requests().len(), before, "nothing sent");
}
