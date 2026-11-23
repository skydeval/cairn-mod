//! `revokeAccountCredentialsEvent` through `emitEvent`: every check before
//! the PDS call (the scripted [`FakeCalls`]), the call's classes and the
//! intent row each leaves, and the event that records a revocation.

use std::sync::Mutex;

use super::*;
use crate::clients::http::{Answer, FetchError};
use crate::clients::pds::PushOutcome;
use crate::outside::Stop;
use crate::outside::divert::BoxFut;
use crate::outside::pds::PdsCalls;

/// The PDS side, scripted: the account's PDS and the call's outcome, with
/// every revocation asked.
#[derive(Debug)]
struct FakeCalls {
    pds: Option<url::Url>,
    outcome: Mutex<PushOutcome>,
    asked: Mutex<Vec<(String, String)>>,
}

impl FakeCalls {
    fn at(pds: &str) -> Self {
        Self {
            pds: Some(url::Url::parse(pds).unwrap()),
            outcome: Mutex::new(PushOutcome::Success),
            asked: Mutex::default(),
        }
    }
}

impl PdsCalls for FakeCalls {
    fn resolve_pds<'a>(&'a self, _did: &'a str) -> BoxFut<'a, Option<url::Url>> {
        Box::pin(async move { self.pds.clone() })
    }

    fn revoke<'a>(
        &'a self,
        _host: &'a url::Url,
        target_did: &'a str,
        account: &'a str,
    ) -> BoxFut<'a, PushOutcome> {
        Box::pin(async move {
            self.asked
                .lock()
                .unwrap()
                .push((target_did.to_owned(), account.to_owned()));
            self.outcome.lock().unwrap().clone()
        })
    }

    fn get_preferences<'a>(
        &'a self,
        _host: &'a url::Url,
        _target_did: &'a str,
        _did: &'a str,
    ) -> BoxFut<'a, Result<Answer, FetchError>> {
        Box::pin(async { Err(FetchError::Connect) })
    }

    fn proxy<'a>(
        &'a self,
        _host: &'a url::Url,
        _target_did: &'a str,
        _nsid: &'a str,
        _query: &'a [(String, String)],
    ) -> BoxFut<'a, Result<Answer, FetchError>> {
        Box::pin(async { Err(FetchError::Connect) })
    }
}

fn revoke_route(e: &crate::xrpc::tests::Env, pool: &PgPool, calls: Arc<FakeCalls>) -> Route {
    let app = AppState {
        pds_calls: Some(calls as Arc<dyn PdsCalls>),
        stop: Stop::default(),
        ..e.state.clone()
    };
    route(app, pool, Mode::Community, true)
}

fn revoke_body(comment: Option<&str>, external_id: Option<&str>) -> Value {
    let mut ev = json!({});
    if let Some(c) = comment {
        ev["comment"] = c.into();
    }
    let mut b = body(event("revokeAccountCredentialsEvent", ev), account(AUTHOR));
    if let Some(x) = external_id {
        b["externalId"] = x.into();
    }
    b
}

async fn intents(pool: &PgPool) -> Vec<(String, Option<String>, Option<i64>)> {
    sqlx::query_as("SELECT kind, outcome, event_id FROM outside_call_intent ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// An admin's revocation reaches the account's PDS target and is recorded:
/// one event, its inbox notification and its intent row `recorded`. A
/// moderator is refused, and so are a missing comment, a PDS that is not a
/// target and an `externalId` already used on the account, each before the
/// call, writing nothing.
#[crate::testing::cairn_test]
async fn a_revocation_calls_the_pds_then_records_it(pool: PgPool) {
    let e = env(&pool).await;
    let admin = e.member(ADMIN, Role::Admin).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let calls = Arc::new(FakeCalls::at(T_URL));
    let r = revoke_route(&e, &pool, calls.clone());

    let err = emit(&r, &m, &revoke_body(Some("stolen"), None))
        .await
        .unwrap_err();
    assert_eq!(status_of(&err).0, 401);
    let err = emit(&r, &admin, &revoke_body(None, None))
        .await
        .unwrap_err();
    assert_eq!(status_of(&err), (400, "InvalidRequest".to_owned()));
    assert!(calls.asked.lock().unwrap().is_empty());
    assert!(intents(&pool).await.is_empty());

    let out = ok(&r, &admin, &revoke_body(Some("stolen"), Some("x-1"))).await;
    assert_eq!(out["event"]["$type"], ty("revokeAccountCredentialsEvent"));
    let id = out["id"].as_i64().unwrap();
    assert_eq!(
        *calls.asked.lock().unwrap(),
        [(T_DID.to_owned(), AUTHOR.to_owned())]
    );
    assert_eq!(
        intents(&pool).await,
        [(
            "revocation".to_owned(),
            Some("recorded".to_owned()),
            Some(id)
        )]
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM inbox_notification
             WHERE reason = 'actionTaken' AND target->>'actionType' = 'credentialsRevoked'"
        )
        .await,
        1
    );

    // The same externalId on the account: refused before the call.
    let err = emit(&r, &admin, &revoke_body(Some("again"), Some("x-1")))
        .await
        .unwrap_err();
    assert_eq!(status_of(&err), (400, "DuplicateExternalId".to_owned()));
    assert_eq!(calls.asked.lock().unwrap().len(), 1);

    // An account whose PDS is not a target: Ozone's refusal, no call.
    let elsewhere = Arc::new(FakeCalls::at("https://other.example"));
    let r2 = revoke_route(&e, &pool, elsewhere.clone());
    let err = emit(&r2, &admin, &revoke_body(Some("stolen"), None))
        .await
        .unwrap_err();
    assert_eq!(err.body().message.as_deref(), Some("PDS not configured"));
    assert!(elsewhere.asked.lock().unwrap().is_empty());
    assert_eq!(intents(&pool).await.len(), 1);
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

/// A call that fails answers `502` and writes no event; its intent row is
/// settled by the call's class: a refusal and a `429` `not_sent`, a call
/// that may have reached the PDS `unknown`.
#[crate::testing::cairn_test]
async fn a_failed_revocation_writes_no_event_and_settles_its_intent(pool: PgPool) {
    let e = env(&pool).await;
    let admin = e.member(ADMIN, Role::Admin).await;
    let calls = Arc::new(FakeCalls::at(T_URL));
    let r = revoke_route(&e, &pool, calls.clone());
    for (outcome, want) in [
        (PushOutcome::Failure("InvalidRequest".into()), "not_sent"),
        (PushOutcome::RateLimited { reset: None }, "not_sent"),
        (PushOutcome::MayHaveApplied("status 502".into()), "unknown"),
    ] {
        *calls.outcome.lock().unwrap() = outcome;
        let err = emit(&r, &admin, &revoke_body(Some("stolen"), None))
            .await
            .unwrap_err();
        assert_eq!(status_of(&err), (502, "UpstreamFailure".to_owned()));
        let last = intents(&pool).await.pop().unwrap();
        assert_eq!(last, ("revocation".to_owned(), Some(want.to_owned()), None));
    }
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM moderation_event WHERE action = 'revokeAccountCredentialsEvent'"
        )
        .await,
        0
    );
}

/// The revocation classifier: a `429` is a refusal (the PDS's rate limiter
/// runs before the method), a `500`, `502` or `524` and a `200` body over
/// the cap may have applied, and a `400` is a refusal.
#[test]
fn the_revocation_classifier() {
    use crate::clients::pds::revocation_outcome;
    let answer = |status: u16| {
        Ok(Answer {
            status,
            headers: reqwest::header::HeaderMap::new(),
            body: Vec::new(),
        })
    };
    assert_eq!(revocation_outcome(answer(200)), PushOutcome::Success);
    assert!(matches!(
        revocation_outcome(answer(429)),
        PushOutcome::RateLimited { .. }
    ));
    for s in [500, 502, 503, 504, 522, 524] {
        assert!(
            matches!(
                revocation_outcome(answer(s)),
                PushOutcome::MayHaveApplied(_)
            ),
            "{s}"
        );
    }
    assert!(matches!(
        revocation_outcome(answer(400)),
        PushOutcome::Failure(_)
    ));
    assert!(matches!(
        revocation_outcome(Err(FetchError::Timeout)),
        PushOutcome::MayHaveApplied(_)
    ));
    assert!(matches!(
        revocation_outcome(Err(FetchError::Connect)),
        PushOutcome::Failure(_)
    ));
}
