//! The PDS calls of the email send path:
//! `com.atproto.server.describeServer` (unauthenticated) and
//! `com.atproto.admin.sendEmail` with cairn's outbound service token.
//!
//! Both go through the hardened client (https only, no redirects, no private
//! addresses), 10 s per call, answers capped at 64 KiB. The token is signed
//! by the [`PdsClient`]'s signer, which is the public labeler's (cairn's
//! service identity): `iss = "<public DID>#atproto_labeler"`, `aud` the
//! PDS DID from `describeServer`, `lxm = com.atproto.admin.sendEmail`, 60 s,
//! a fresh `jti` per call. No `comment` is sent.
//!
//! **Nothing from a PDS answer is kept but a bounded name.** A refusal
//! carries its status and the XRPC error name only when the name matches
//! `^[A-Za-z][A-Za-z0-9]{0,63}$`, else `other`. No answer body, message or
//! email text is logged or returned. Callers (the send path) decide the
//! identity check, retries and logging.

use std::future::Future;
use std::time::Duration;

use reqwest::header::HeaderMap;
use serde::Deserialize;
use url::Url;

use super::{PdsClient, xrpc_error_name};
use crate::clients::http::{Answer, FetchError, Limits};

/// `com.atproto.server.describeServer`.
pub const DESCRIBE_SERVER: &str = "com.atproto.server.describeServer";
/// `com.atproto.admin.sendEmail`.
pub const SEND_EMAIL: &str = "com.atproto.admin.sendEmail";

/// The email calls' limits: 10 s per call, 64 KiB.
pub const EMAIL_LIMITS: Limits = Limits {
    timeout: Duration::from_secs(10),
    max_bytes: 64 * 1024,
};

/// The name a refusal carries when the PDS's error name is absent or not a
/// plain name.
pub const OTHER_ERROR: &str = "other";

/// One email for `sendEmail`.
#[derive(Debug, Clone, Copy)]
pub struct EmailInput<'a> {
    /// The account the email is for.
    pub recipient_did: &'a str,
    /// The body.
    pub content: &'a str,
    /// The subject line.
    pub subject: &'a str,
    /// The sender: cairn's service DID.
    pub sender_did: &'a str,
}

/// Why an email call did not succeed. Holds no answer text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmailFailure {
    /// The PDS answered, but not with success: its status and a bounded
    /// error name (or [`OTHER_ERROR`]). A `200` that does not parse as the
    /// method's answer is `{status: 200, error: "other"}`.
    Refused {
        /// The HTTP status.
        status: u16,
        /// The XRPC error name, bounded.
        error: String,
    },
    /// The call ran out of its 10 s.
    Timeout,
    /// The call failed before or while talking to the PDS (connect, a
    /// refused redirect, a blocked address, an oversized answer, …): fixed
    /// text.
    Network(String),
}

impl From<FetchError> for EmailFailure {
    fn from(e: FetchError) -> Self {
        match e {
            FetchError::Timeout => Self::Timeout,
            other => Self::Network(other.to_string()),
        }
    }
}

/// `describeServer`'s outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DescribeOutcome {
    /// The DID the PDS says it is.
    Did(String),
    /// The call failed.
    Failed(EmailFailure),
}

/// `sendEmail`'s outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendEmailOutcome {
    /// `200 {sent: true}`.
    Sent,
    /// `200 {sent: false}`: accepted but not sent.
    NotSent,
    /// Anything else.
    Failed(EmailFailure),
}

/// The two PDS calls of the email send path, as a seam for fakes.
pub trait EmailSender: Send + Sync {
    /// Whether the send path may call `endpoint` at all:
    /// https only. [`PdsClient`] answers as its client's fetch policy does,
    /// so a `stubs` build also admits a configured stub origin.
    fn admits_endpoint(&self, endpoint: &Url) -> bool {
        endpoint.scheme() == "https"
    }

    /// `describeServer` at `endpoint`.
    fn describe_server(&self, endpoint: &Url) -> impl Future<Output = DescribeOutcome> + Send;

    /// `sendEmail` at `endpoint`, with a token for `aud_did`.
    fn send_email(
        &self,
        endpoint: &Url,
        aud_did: &str,
        email: &EmailInput<'_>,
    ) -> impl Future<Output = SendEmailOutcome> + Send;
}

/// A PDS's XRPC error name, kept only when it is a plain name:
/// `^[A-Za-z][A-Za-z0-9]{0,63}$`; otherwise (no error body, or any other
/// text) [`OTHER_ERROR`].
pub fn bounded_error_name(answer: &Answer) -> String {
    match xrpc_error_name(answer) {
        Some(name) if is_plain_name(&name) => name,
        _ => OTHER_ERROR.to_owned(),
    }
}

fn is_plain_name(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && s.len() <= 64
        && chars.all(|c| c.is_ascii_alphanumeric())
}

fn refused(answer: &Answer) -> EmailFailure {
    EmailFailure::Refused {
        status: answer.status,
        error: bounded_error_name(answer),
    }
}

#[derive(Deserialize)]
struct DescribeBody {
    did: String,
}

#[derive(Deserialize)]
struct SendBody {
    sent: bool,
}

impl EmailSender for PdsClient {
    fn admits_endpoint(&self, endpoint: &Url) -> bool {
        self.http.admits_scheme(endpoint)
    }

    async fn describe_server(&self, endpoint: &Url) -> DescribeOutcome {
        let url = match Self::xrpc_url(endpoint, DESCRIBE_SERVER, &[]) {
            Ok(u) => u,
            Err(_) => {
                return DescribeOutcome::Failed(EmailFailure::Network(
                    FetchError::BadUrl.to_string(),
                ));
            }
        };
        match self
            .http
            .get(&url, self.headers_for(&url, HeaderMap::new()), EMAIL_LIMITS)
            .await
        {
            Err(e) => DescribeOutcome::Failed(e.into()),
            Ok(a) if a.status == 200 => match serde_json::from_slice::<DescribeBody>(&a.body) {
                Ok(b) => DescribeOutcome::Did(b.did),
                Err(_) => DescribeOutcome::Failed(refused_unparsed(&a)),
            },
            Ok(a) => DescribeOutcome::Failed(refused(&a)),
        }
    }

    async fn send_email(
        &self,
        endpoint: &Url,
        aud_did: &str,
        email: &EmailInput<'_>,
    ) -> SendEmailOutcome {
        let url = match Self::xrpc_url(endpoint, SEND_EMAIL, &[]) {
            Ok(u) => u,
            Err(_) => {
                return SendEmailOutcome::Failed(EmailFailure::Network(
                    FetchError::BadUrl.to_string(),
                ));
            }
        };
        let body = serde_json::json!({
            "recipientDid": email.recipient_did,
            "content": email.content,
            "subject": email.subject,
            "senderDid": email.sender_did,
        });
        // A fresh token (and jti) for every call.
        let headers = self.auth_headers(aud_did, SEND_EMAIL);
        match self
            .http
            .post_json(&url, self.headers_for(&url, headers), &body, EMAIL_LIMITS)
            .await
        {
            Err(e) => SendEmailOutcome::Failed(e.into()),
            Ok(a) if a.status == 200 => match serde_json::from_slice::<SendBody>(&a.body) {
                Ok(SendBody { sent: true }) => SendEmailOutcome::Sent,
                Ok(SendBody { sent: false }) => SendEmailOutcome::NotSent,
                Err(_) => SendEmailOutcome::Failed(refused_unparsed(&a)),
            },
            Ok(a) => SendEmailOutcome::Failed(refused(&a)),
        }
    }
}

/// A `200` that does not parse: refused, with no name.
fn refused_unparsed(answer: &Answer) -> EmailFailure {
    EmailFailure::Refused {
        status: answer.status,
        error: OTHER_ERROR.to_owned(),
    }
}

#[cfg(test)]
mod tests;
