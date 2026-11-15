//! E1, `tools.cairn.appview.getMemberships`: the scope and membership
//! source ([`MembershipSource`]).
//!
//! - At most [`MAX_DIDS`] DIDs per call: a larger set is split into calls of
//!   at most 100, each a separate call under the bucket. Duplicates are
//!   asked once. An empty set is one call with no `dids`: the scope read.
//! - The watcher's reads take [`CallClass::Exempt`] tokens, a request's
//!   membership check [`CallClass::Interactive`] ones.
//! - Only a `200` that parses against the committed E1 lexicon is used. A
//!   `publicScope` that is not one of the three modes, or a `status` that is
//!   not one of the four, is a failed read too: cairn never guesses a scope
//!   or a membership. Every other answer (`401`, `429`, `500`, `501`,
//!   a redirect, an unresolvable or mismatched endpoint) is a failed read.
//! - When a set takes several calls, any failed call fails the whole read,
//!   and the scope is the last call's.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use super::{CallClass, PrismClient, SMALL_CAP};
use crate::clients::http::{Answer, Limits};
use crate::clients::lexicon::Lexicons;
use crate::config::Mode;
use crate::model::scope::{E1Caller, E1Failed, MemberStatus, MembershipSource, Memberships};

/// The method, also the `lxm`.
pub const NSID: &str = "tools.cairn.appview.getMemberships";
/// The most DIDs one call may carry.
pub const MAX_DIDS: usize = 100;
/// One call's limits: 1 MiB, 10 s (every caller's budget is shorter
/// or equal: the watcher's 10 s, a request's 5 s).
pub const LIMITS: Limits = Limits {
    timeout: Duration::from_secs(10),
    max_bytes: SMALL_CAP,
};

/// Why an E1 answer was not used (never a value).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum E1ParseError {
    /// Not a `200`.
    #[error("status {0}")]
    Status(u16),
    /// Not JSON.
    #[error("the answer is not JSON")]
    NotJson,
    /// Not valid against the lexicon.
    #[error("{0}")]
    Lexicon(#[from] crate::clients::lexicon::LexError),
    /// A `publicScope` that is not a mode.
    #[error("unknown publicScope")]
    UnknownScope,
    /// A `status` that is not one of the four.
    #[error("unknown membership status")]
    UnknownStatus,
}

#[derive(Deserialize)]
struct Body {
    #[serde(rename = "publicScope")]
    public_scope: String,
    memberships: Vec<Item>,
}

#[derive(Deserialize)]
struct Item {
    did: String,
    status: String,
}

/// A membership status's wire spelling.
pub fn parse_status(s: &str) -> Option<MemberStatus> {
    match s {
        "member" => Some(MemberStatus::Member),
        "indexing" => Some(MemberStatus::Indexing),
        "reindexing" => Some(MemberStatus::Reindexing),
        "notMember" => Some(MemberStatus::NotMember),
        _ => None,
    }
}

/// Parse one E1 answer: the scope and the statuses it lists.
///
/// # Errors
///
/// Any [`E1ParseError`]: each is a failed read.
pub fn parse_answer(answer: &Answer) -> Result<Memberships, E1ParseError> {
    if answer.status != 200 {
        return Err(E1ParseError::Status(answer.status));
    }
    let json: serde_json::Value =
        serde_json::from_slice(&answer.body).map_err(|_| E1ParseError::NotJson)?;
    Lexicons::appview().validate_output(NSID, &json)?;
    let body: Body = serde_json::from_value(json).map_err(|_| E1ParseError::NotJson)?;
    let scope = Mode::parse(&body.public_scope).ok_or(E1ParseError::UnknownScope)?;
    let mut statuses = HashMap::with_capacity(body.memberships.len());
    for m in body.memberships {
        let status = parse_status(&m.status).ok_or(E1ParseError::UnknownStatus)?;
        statuses.insert(m.did, status);
    }
    Ok(Memberships { scope, statuses })
}

/// The E1 client.
#[derive(Debug, Clone)]
pub struct E1Client {
    prism: Arc<PrismClient>,
}

impl E1Client {
    /// An E1 client over the shared prism base.
    pub fn new(prism: Arc<PrismClient>) -> Self {
        Self { prism }
    }

    async fn call(&self, dids: &[&str], class: CallClass) -> Result<Memberships, E1Failed> {
        let params: Vec<(&str, &str)> = dids.iter().map(|d| ("dids", *d)).collect();
        let outcome = match self.prism.query(NSID, &params, class, LIMITS).await {
            Ok(answer) => parse_answer(&answer).map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        outcome.map_err(|reason| {
            tracing::warn!(event = "e1_read_failed", reason, dids = dids.len());
            E1Failed
        })
    }
}

impl MembershipSource for E1Client {
    async fn memberships(
        &self,
        dids: &[String],
        caller: E1Caller,
    ) -> Result<Memberships, E1Failed> {
        let class = match caller {
            E1Caller::Watcher => CallClass::Exempt,
            E1Caller::Request => CallClass::Interactive,
            E1Caller::Background => CallClass::Background,
        };
        let mut seen = HashSet::new();
        let unique: Vec<&str> = dids
            .iter()
            .map(String::as_str)
            .filter(|d| seen.insert(*d))
            .collect();
        if unique.is_empty() {
            return self.call(&[], class).await;
        }
        let mut all = Memberships {
            scope: Mode::KryphocronOnly,
            statuses: HashMap::with_capacity(unique.len()),
        };
        for chunk in unique.chunks(MAX_DIDS) {
            let m = self.call(chunk, class).await?;
            all.scope = m.scope;
            all.statuses.extend(m.statuses);
        }
        Ok(all)
    }
}

#[cfg(test)]
mod tests {
    use reqwest::header::HeaderMap;
    use serde_json::json;

    use super::*;
    use crate::clients::prism::test_support::{PRISM, stub_prism};
    use crate::testing::Reply;

    fn answer(status: u16, body: &serde_json::Value) -> Answer {
        Answer {
            status,
            headers: HeaderMap::new(),
            body: serde_json::to_vec(body).unwrap(),
        }
    }

    #[test]
    fn every_answer_class_parses_as_section_10_says() {
        let m = parse_answer(&answer(
            200,
            &json!({"publicScope": "community", "memberships": [
                {"did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "status": "member"},
                {"did": "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa", "status": "indexing"},
                {"did": "did:plc:czaaaaaaaaaaaaaaaaaaaaaa", "status": "reindexing"},
                {"did": "did:plc:dzaaaaaaaaaaaaaaaaaaaaaa", "status": "notMember"}
            ]}),
        ))
        .unwrap();
        assert_eq!(m.scope, Mode::Community);
        assert_eq!(
            m.statuses["did:plc:azaaaaaaaaaaaaaaaaaaaaaa"],
            MemberStatus::Member
        );
        assert_eq!(
            m.statuses["did:plc:bzaaaaaaaaaaaaaaaaaaaaaa"],
            MemberStatus::Indexing
        );
        assert_eq!(
            m.statuses["did:plc:czaaaaaaaaaaaaaaaaaaaaaa"],
            MemberStatus::Reindexing
        );
        assert_eq!(
            m.statuses["did:plc:dzaaaaaaaaaaaaaaaaaaaaaa"],
            MemberStatus::NotMember
        );
        for scope in ["kryphocron_only", "community", "full"] {
            let m = parse_answer(&answer(
                200,
                &json!({"publicScope": scope, "memberships": []}),
            ))
            .unwrap();
            assert_eq!(m.scope.as_str(), scope);
        }

        let failed = [
            (
                answer(
                    200,
                    &json!({"publicScope": "everything", "memberships": []}),
                ),
                E1ParseError::UnknownScope,
            ),
            (
                answer(
                    200,
                    &json!({"publicScope": "full", "memberships": [{"did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "status": "pending"}]}),
                ),
                E1ParseError::UnknownStatus,
            ),
            (
                answer(500, &json!({"error": "InternalServerError"})),
                E1ParseError::Status(500),
            ),
            (
                answer(401, &json!({"error": "InvalidToken"})),
                E1ParseError::Status(401),
            ),
            (
                answer(501, &json!({"error": "MethodNotImplemented"})),
                E1ParseError::Status(501),
            ),
            (
                answer(400, &json!({"error": "InvalidRequest"})),
                E1ParseError::Status(400),
            ),
        ];
        for (a, want) in failed {
            assert_eq!(parse_answer(&a).unwrap_err(), want);
        }
        // Missing publicScope fails the lexicon; a non-JSON body fails parse.
        assert!(matches!(
            parse_answer(&answer(200, &json!({"memberships": []}))).unwrap_err(),
            E1ParseError::Lexicon(_)
        ));
        let not_json = Answer {
            status: 200,
            headers: HeaderMap::new(),
            body: b"<html>".to_vec(),
        };
        assert_eq!(parse_answer(&not_json).unwrap_err(), E1ParseError::NotJson);
    }

    fn statuses_for(dids: &[String]) -> serde_json::Value {
        json!({
            "publicScope": "community",
            "memberships": dids.iter().map(|d| json!({"did": d, "status": "member"})).collect::<Vec<_>>()
        })
    }

    #[tokio::test]
    async fn a_150_did_set_makes_two_calls_of_at_most_100() {
        let (stub, prism) = stub_prism().await;
        let dids: Vec<String> = (0..150)
            .map(|i| crate::testing::plc(&format!("m{i:03}")))
            .collect();
        stub.script(
            "GET",
            &format!("/xrpc/{NSID}"),
            [
                Reply::json(200, &statuses_for(&dids[..100])),
                Reply::json(200, &statuses_for(&dids[100..])),
            ],
        );
        let mut asked = dids.clone();
        asked.push(dids[0].clone()); // a duplicate is asked once
        let m = E1Client::new(prism)
            .memberships(&asked, E1Caller::Request)
            .await
            .unwrap();
        assert_eq!(m.statuses.len(), 150);
        let calls = stub.requests_to(&format!("/xrpc/{NSID}"));
        assert_eq!(calls.len(), 2);
        let sent = |i: usize| -> Vec<String> {
            url::form_urlencoded::parse(calls[i].query.as_deref().unwrap().as_bytes())
                .filter(|(k, _)| k == "dids")
                .map(|(_, v)| v.into_owned())
                .collect()
        };
        assert_eq!(sent(0), dids[..100].to_vec());
        assert_eq!(sent(1), dids[100..].to_vec());
        for c in &calls {
            let bearer = c.headers["authorization"].to_str().unwrap();
            let token = crate::auth::jwt::parse(bearer.strip_prefix("Bearer ").unwrap()).unwrap();
            assert_eq!(token.claims.lxm, NSID);
            assert_eq!(token.claims.aud, PRISM);
        }
    }

    #[tokio::test]
    async fn an_empty_set_is_one_scope_read_without_dids() {
        let (stub, prism) = stub_prism().await;
        stub.script(
            "GET",
            &format!("/xrpc/{NSID}"),
            [Reply::json(
                200,
                &json!({"publicScope": "kryphocron_only", "memberships": []}),
            )],
        );
        let m = E1Client::new(prism)
            .memberships(&[], E1Caller::Watcher)
            .await
            .unwrap();
        assert_eq!(m.scope, Mode::KryphocronOnly);
        let calls = stub.requests_to(&format!("/xrpc/{NSID}"));
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].query, None, "no dids parameter at all");
    }

    #[tokio::test]
    async fn a_failed_second_call_fails_the_whole_read() {
        let (stub, prism) = stub_prism().await;
        let dids: Vec<String> = (0..101)
            .map(|i| crate::testing::plc(&format!("f{i:03}")))
            .collect();
        stub.script(
            "GET",
            &format!("/xrpc/{NSID}"),
            [
                Reply::json(200, &statuses_for(&dids[..100])),
                Reply::xrpc_error(500, "InternalServerError", "db"),
            ],
        );
        assert_eq!(
            E1Client::new(prism)
                .memberships(&dids, E1Caller::Request)
                .await,
            Err(E1Failed)
        );
    }

    #[tokio::test]
    async fn a_429_or_501_is_a_failed_read() {
        for reply in [
            Reply::xrpc_error(429, "RateLimitExceeded", "slow"),
            Reply::xrpc_error(501, "MethodNotImplemented", "later"),
        ] {
            let (stub, prism) = stub_prism().await;
            stub.script("GET", &format!("/xrpc/{NSID}"), [reply]);
            assert_eq!(
                E1Client::new(prism)
                    .memberships(
                        &["did:plc:azaaaaaaaaaaaaaaaaaaaaaa".to_owned()],
                        E1Caller::Request
                    )
                    .await,
                Err(E1Failed)
            );
        }
    }
}
