//! The PDS client: record reads, repo status and
//! the admin subject-status calls, all through the hardened client.
//!
//! **The read order.** A record is
//! read from the author's PDS in three steps, prism's order:
//!
//! 1. `com.atproto.sync.getRepoStatus`, then
//! 2. `com.atproto.sync.getLatestCommit`, together the **account check**
//!    ([`PdsClient::account_state`]), which answers [`AccountStep`]: the
//!    account is [`AccountState::Active`], [`AccountState::Takendown`],
//!    [`AccountState::Deactivated`] or [`AccountState::Gone`]
//!    (`RepoNotFound`), or the read failed (a `suspended` or unknown status,
//!    any other error). Step 2 is sent only when step 1 says active;
//! 3. `com.atproto.repo.getRecord` (or `listRecords` for a listing), only
//!    for an active repo (the caller's side:
//!    `model::snapshot::chain::read_after_check`).
//!
//! The account's state comes from steps 1–2 and **never from getRecord**:
//! the reference PDS passes `getRecord` and `listRecords` for a taken-down,
//! deactivated or deleted account through to its appview, so an answer to
//! step 3 says nothing about the account. The sync endpoints are read for
//! the account's state only: they still serve a record taken down on its
//! own, so they **never judge a record's takedown or deletion**. The check
//! returns step 1's send time, which the own-takedown rule's timing test
//! uses, beside step 2's.
//!
//! **Answers.** `getRecord` (2 MiB, 30 s) answers one of:
//!
//! - [`RecordAnswer::Version`]: a 200 whose `uri` is the one asked and whose
//!   value's `$type` is the URI's collection;
//! - [`RecordAnswer::NotFound`]: an XRPC error body `{"error":
//!   "RecordNotFound"}` (a 4xx): with the account active, the record itself
//!   is gone at that PDS (a record takedown or the author's deletion, which
//!   the own-takedown rule tells apart);
//! - [`RecordAnswer::Failed`]: anything else, each with its reason (a bare
//!   404, a 5xx, a timeout, a parse error, a refused redirect). A 200 about
//!   another record, or with another `$type`, is discarded whole as a failed
//!   read.
//!
//! `com.atproto.repo.listRecords` (8 MiB), `getRepoStatus` and
//! `getLatestCommit` are read the same way. Every read records its **send
//! time** from the process clock before the request leaves; a retried read is a new read
//! with its own.
//!
//! **Admin calls.** `com.atproto.admin.updateSubjectStatus` with a
//! `repoRef`, `strongRef` or `repoBlobRef {did, cid, recordUri}` subject,
//! and `com.atproto.admin.getSubjectStatus`, each with a service JWT whose
//! `aud` is the target's DID, and a 30 s timeout. A push's outcome is one
//! of the pusher's classes ([`PushOutcome`]): success; **may have been
//! applied** (a timeout, a connection error after sending, `502`, `503`,
//! `504`); **rate limited** (`429`, with `ratelimit-reset`); or failure.
//!
//! **Moderation-service calls**: `com.atproto.temp.revokeAccountCredentials`
//! ([`PdsClient::revoke_account_credentials`], classified by
//! `revocation_outcome`), `app.bsky.actor.getPreferences`
//! ([`PdsClient::get_preferences`]) and the reads passed on to a PDS
//! ([`PdsClient::proxy`]), each with a service JWT for the target.
//!
//! **Target headers.** Every request builds its headers through
//! [`PdsClient::headers_for`], which adds a PDS target's `headers_file`
//! entries when the URL has that target's origin ([`headers`]).
//!
//! No answer body is ever logged; record values are held in
//! [`Redacted`].
//!
//! **Email.** `describeServer` and `sendEmail` are in
//! [`email`].

pub mod email;
pub mod headers;

pub use self::headers::PdsHeaders;

use std::future::Future;
use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use serde::Deserialize;
use url::Url;

use super::http::{Answer, FetchError, HttpClient, Limits};
use crate::auth::outbound::ServiceSigner;
use crate::clock::Clock;
use crate::telemetry::Redacted;

/// `com.atproto.repo.getRecord`.
pub const GET_RECORD: &str = "com.atproto.repo.getRecord";
/// `com.atproto.repo.listRecords`.
pub const LIST_RECORDS: &str = "com.atproto.repo.listRecords";
/// `com.atproto.sync.getRepoStatus`.
pub const GET_REPO_STATUS: &str = "com.atproto.sync.getRepoStatus";
/// `com.atproto.sync.getLatestCommit`.
pub const GET_LATEST_COMMIT: &str = "com.atproto.sync.getLatestCommit";
/// `com.atproto.sync.getRecord` (the relay-proof backfill only).
pub const SYNC_GET_RECORD: &str = "com.atproto.sync.getRecord";
/// `com.atproto.admin.updateSubjectStatus`.
pub const UPDATE_SUBJECT_STATUS: &str = "com.atproto.admin.updateSubjectStatus";
/// `com.atproto.admin.getSubjectStatus`.
pub const GET_SUBJECT_STATUS: &str = "com.atproto.admin.getSubjectStatus";
/// `com.atproto.temp.revokeAccountCredentials`.
pub const REVOKE_ACCOUNT_CREDENTIALS: &str = "com.atproto.temp.revokeAccountCredentials";
/// `app.bsky.actor.getPreferences`.
pub const GET_PREFERENCES: &str = "app.bsky.actor.getPreferences";

/// getRecord's limits.
pub const RECORD_LIMITS: Limits = Limits {
    timeout: Duration::from_secs(30),
    max_bytes: 2 * 1024 * 1024,
};
/// listRecords' limits.
pub const LIST_LIMITS: Limits = Limits {
    timeout: Duration::from_secs(30),
    max_bytes: 8 * 1024 * 1024,
};
/// getRepoStatus' limits.
pub const STATUS_LIMITS: Limits = Limits {
    timeout: Duration::from_secs(30),
    max_bytes: 64 * 1024,
};
/// `sync.getRecord`'s limits: getRecord's timeout, and room for a 2 MiB
/// record block beside the commit and the MST path.
pub const SYNC_RECORD_LIMITS: Limits = Limits {
    timeout: Duration::from_secs(30),
    max_bytes: 4 * 1024 * 1024,
};
/// The admin calls' limits (a 30 s push timeout, inside the 60 s
/// lease).
pub const ADMIN_LIMITS: Limits = Limits {
    timeout: Duration::from_secs(30),
    max_bytes: 1024 * 1024,
};

/// One read: when it was sent, which host it went to, and how it ended.
#[derive(Debug, Clone)]
pub struct Read<T> {
    /// The process-clock time just before the request was sent.
    pub sent_at: DateTime<Utc>,
    /// The PDS the read was sent to.
    pub host: Url,
    /// The outcome.
    pub outcome: T,
}

/// Why a read failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReadFailure {
    /// The request failed (timeout, connect, redirect, cap, …).
    #[error("fetch failed: {0}")]
    Fetch(String),
    /// An XRPC error body other than the one a parsed answer allows. The
    /// name is the PDS's (`AccountTakedown`, `RepoTakendown`, …).
    #[error("{status} {error}")]
    Xrpc {
        /// The status.
        status: u16,
        /// The XRPC error name.
        error: String,
    },
    /// A status with no XRPC error body (a bare 404, a 5xx page).
    #[error("status {0} without an error body")]
    Status(u16),
    /// A 200 that does not parse as the method's answer.
    #[error("the answer does not parse")]
    Parse,
    /// A parsed answer about another record (`uri` or `$type` differ).
    #[error("the answer is about another record")]
    WrongRecord,
    /// `getRepoStatus` said inactive with a status the read order does not
    /// accept (`suspended`, an unknown status, or none).
    #[error("account status {0:?}")]
    AccountStatus(Option<String>),
    /// Steps 1–2 showed the account taken down or deactivated at that PDS,
    /// so `getRecord` was not sent.
    #[error("the account is {} at its PDS", .0.as_str())]
    AccountInactive(AccountState),
}

impl ReadFailure {
    /// Whether the host gave no answer of its own: the request failed, or
    /// something in front of it answered `502`, `503` or `504`.
    pub fn is_unanswered(&self) -> bool {
        match self {
            Self::Fetch(_) => true,
            Self::Status(s) | Self::Xrpc { status: s, .. } => matches!(s, 502..=504),
            Self::Parse | Self::WrongRecord | Self::AccountStatus(_) | Self::AccountInactive(_) => {
                false
            }
        }
    }
}

impl From<FetchError> for ReadFailure {
    fn from(e: FetchError) -> Self {
        Self::Fetch(e.to_string())
    }
}

/// A version a source answered with.
#[derive(Debug, Clone, PartialEq)]
pub struct Version {
    /// The record URI.
    pub uri: String,
    /// The CID the source gave, if any.
    pub cid: Option<String>,
    /// The record value as ATProto JSON (never logged).
    pub value: Redacted<serde_json::Value>,
}

/// getRecord's answer classes.
#[derive(Debug, Clone, PartialEq)]
pub enum RecordAnswer {
    /// The source has the record.
    Version(Version),
    /// A parsed `RecordNotFound`.
    NotFound,
    /// A failed read.
    Failed(ReadFailure),
}

/// One page of listRecords.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordPage {
    /// The records on the page, each about the asked collection.
    pub records: Vec<Version>,
    /// The cursor for the next page.
    pub cursor: Option<String>,
}

/// getRepoStatus' answer.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RepoStatus {
    /// The DID.
    pub did: String,
    /// Whether the repo is active.
    pub active: bool,
    /// Why not, when not (`takendown`, `suspended`, `deactivated`, …).
    #[serde(default)]
    pub status: Option<String>,
    /// The repo's current revision.
    #[serde(default)]
    pub rev: Option<String>,
}

/// getLatestCommit's answer.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LatestCommit {
    /// The commit CID.
    pub cid: String,
    /// The repo revision.
    pub rev: String,
}

/// An account's state at its PDS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountState {
    /// The repo is active: step 3 may be sent.
    Active,
    /// An account takedown at that PDS.
    Takendown,
    /// A deactivated account.
    Deactivated,
    /// `RepoNotFound`: the host no longer has the repo.
    Gone,
}

impl AccountState {
    /// The state's name as logs and the subject screen give it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Takendown => "takendown",
            Self::Deactivated => "deactivated",
            Self::Gone => "gone",
        }
    }
}

/// One account-check step's answer, or the check's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountStep {
    /// The account's state.
    State(AccountState),
    /// A failed read of that source.
    Failed(ReadFailure),
}

pub(crate) fn is_xrpc_4xx(f: &ReadFailure, name: &str) -> bool {
    matches!(f, ReadFailure::Xrpc { status, error } if (400..500).contains(status) && error == name)
}

impl AccountStep {
    /// Step 1, from `getRepoStatus`' outcome: `active: true` is active;
    /// `takendown` and `deactivated` end the read; `RepoNotFound` is gone;
    /// any other answer (a `suspended` or unknown status, an error) is a
    /// failed read.
    pub fn of_repo_status(outcome: &Result<RepoStatus, ReadFailure>) -> Self {
        match outcome {
            Ok(s) if s.active => Self::State(AccountState::Active),
            Ok(s) => match s.status.as_deref() {
                Some("takendown") => Self::State(AccountState::Takendown),
                Some("deactivated") => Self::State(AccountState::Deactivated),
                other => Self::Failed(ReadFailure::AccountStatus(other.map(str::to_owned))),
            },
            Err(f) if is_xrpc_4xx(f, "RepoNotFound") => Self::State(AccountState::Gone),
            Err(f) => Self::Failed(f.clone()),
        }
    }

    /// Step 2, from `getLatestCommit`'s outcome: a `200` is active;
    /// `RepoTakendown`, `RepoDeactivated` and `RepoNotFound` end the read;
    /// anything else is a failed read.
    pub fn of_latest_commit(outcome: &Result<LatestCommit, ReadFailure>) -> Self {
        match outcome {
            Ok(_) => Self::State(AccountState::Active),
            Err(f) if is_xrpc_4xx(f, "RepoTakendown") => Self::State(AccountState::Takendown),
            Err(f) if is_xrpc_4xx(f, "RepoDeactivated") => Self::State(AccountState::Deactivated),
            Err(f) if is_xrpc_4xx(f, "RepoNotFound") => Self::State(AccountState::Gone),
            Err(f) => Self::Failed(f.clone()),
        }
    }
}

/// The account check's result.
#[derive(Debug, Clone)]
pub struct AccountRead {
    /// Step 1's send time (the own-takedown rule's timing test uses it).
    pub sent_at: DateTime<Utc>,
    /// Step 2's send time, when step 2 was sent.
    pub latest_commit_sent_at: Option<DateTime<Utc>>,
    /// The PDS.
    pub host: Url,
    /// The account's state, or the failed read.
    pub outcome: AccountStep,
}

/// A record-level subject: a URI split into its parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordRef<'a> {
    /// The author's DID.
    pub did: &'a str,
    /// The collection.
    pub collection: &'a str,
    /// The record key.
    pub rkey: &'a str,
}

impl RecordRef<'_> {
    /// The record's AT-URI.
    pub fn uri(&self) -> String {
        format!("at://{}/{}/{}", self.did, self.collection, self.rkey)
    }
}

/// The subject of an admin call (`com.atproto.admin.updateSubjectStatus`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminSubject {
    /// `com.atproto.admin.defs#repoRef`.
    Repo {
        /// The DID.
        did: String,
    },
    /// `com.atproto.repo.strongRef`.
    Record {
        /// The record URI.
        uri: String,
        /// The CID of the takedown's subject.
        cid: String,
    },
    /// `com.atproto.admin.defs#repoBlobRef`.
    Blob {
        /// The author's DID.
        did: String,
        /// The blob CID.
        cid: String,
        /// The record that names it (the URI of the takedown that last set
        /// the row's ref).
        record_uri: Option<String>,
    },
}

impl AdminSubject {
    /// The lexicon JSON of the subject.
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            Self::Repo { did } => serde_json::json!({
                "$type": "com.atproto.admin.defs#repoRef", "did": did
            }),
            Self::Record { uri, cid } => serde_json::json!({
                "$type": "com.atproto.repo.strongRef", "uri": uri, "cid": cid
            }),
            Self::Blob {
                did,
                cid,
                record_uri,
            } => {
                let mut v = serde_json::json!({
                    "$type": "com.atproto.admin.defs#repoBlobRef", "did": did, "cid": cid
                });
                if let Some(r) = record_uri {
                    v["recordUri"] = serde_json::Value::String(r.clone());
                }
                v
            }
        }
    }

    /// getSubjectStatus' query for this subject (`did`; `uri` for a
    /// record; `did` and `blob` for a blob).
    pub fn status_query(&self) -> Vec<(&'static str, String)> {
        match self {
            Self::Repo { did } => vec![("did", did.clone())],
            Self::Record { uri, .. } => vec![("uri", uri.clone())],
            Self::Blob { did, cid, .. } => vec![("did", did.clone()), ("blob", cid.clone())],
        }
    }
}

/// A desired takedown state: `com.atproto.admin.defs#statusAttr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Takedown {
    /// Taken down or not.
    pub applied: bool,
    /// cairn's ref (`CAIRN-TAKEDOWN-<epoch>-<eventId>`, …), when applied.
    pub r#ref: Option<String>,
}

/// A push's outcome class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushOutcome {
    /// The PDS accepted it.
    Success,
    /// It may have been applied: a timeout, a connection error after
    /// sending, or `502`/`503`/`504`.
    MayHaveApplied(String),
    /// `429`: the target is rate limited until `reset` (`ratelimit-reset`,
    /// Unix seconds), when given.
    RateLimited {
        /// The `ratelimit-reset` time.
        reset: Option<DateTime<Utc>>,
    },
    /// Nothing was sent: no connection to it could be made.
    Unreachable(String),
    /// It was refused, or failed and was not applied.
    Failure(String),
}

/// getSubjectStatus' outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusOutcome {
    /// The PDS's takedown state for the subject.
    Status(Takedown),
    /// `429`.
    RateLimited {
        /// The `ratelimit-reset` time.
        reset: Option<DateTime<Utc>>,
    },
    /// The read failed.
    Failed(ReadFailure),
}

/// Reads a record from a source (here, the author's PDS).
pub trait RecordSource: Send + Sync {
    /// `getRecord` for `record` (optionally at `cid`) at `host`.
    fn get_record(
        &self,
        host: &Url,
        record: &RecordRef<'_>,
        cid: Option<&str>,
    ) -> impl Future<Output = Read<RecordAnswer>> + Send;

    /// The account check at `host` for `did`
    /// ([`PdsClient::account_state`]). Never sends
    /// `getRecord`.
    fn account_state(&self, host: &Url, did: &str) -> impl Future<Output = AccountRead> + Send;
}

/// Lists an author's records at their PDS (`com.atproto.repo.listRecords`,
/// unauthenticated): the Kryphocron posts section's fallback.
pub trait RecordLister: Send + Sync {
    /// One page of `collection` in `did`'s repo at `host`.
    fn list_records(
        &self,
        host: &Url,
        did: &str,
        collection: &str,
        limit: u32,
        cursor: Option<&str>,
    ) -> impl Future<Output = Read<Result<RecordPage, ReadFailure>>> + Send;
}

impl RecordLister for PdsClient {
    async fn list_records(
        &self,
        host: &Url,
        did: &str,
        collection: &str,
        limit: u32,
        cursor: Option<&str>,
    ) -> Read<Result<RecordPage, ReadFailure>> {
        PdsClient::list_records(self, host, did, collection, limit, cursor).await
    }
}

/// The PDS admin calls the pusher and reconcile use.
pub trait PdsAdmin: Send + Sync {
    /// Push `takedown` for `subject` to the target at `host` whose DID is
    /// `target_did`.
    fn update_subject_status(
        &self,
        host: &Url,
        target_did: &str,
        subject: &AdminSubject,
        takedown: &Takedown,
    ) -> impl Future<Output = Read<PushOutcome>> + Send;

    /// Read the target's takedown state for `subject`.
    fn get_subject_status(
        &self,
        host: &Url,
        target_did: &str,
        subject: &AdminSubject,
    ) -> impl Future<Output = Read<StatusOutcome>> + Send;
}

/// The PDS client.
#[derive(Debug, Clone)]
pub struct PdsClient {
    http: HttpClient,
    signer: ServiceSigner,
    clock: std::sync::Arc<dyn Clock>,
    /// The PDS targets' extra headers, by origin ([`headers`]).
    headers: PdsHeaders,
}

#[derive(Deserialize)]
struct ErrorBody {
    error: String,
}

#[derive(Deserialize)]
struct RecordBody {
    uri: String,
    #[serde(default)]
    cid: Option<String>,
    value: serde_json::Value,
}

#[derive(Deserialize)]
struct ListBody {
    #[serde(default)]
    cursor: Option<String>,
    records: Vec<RecordBody>,
}

#[derive(Deserialize)]
struct StatusAttr {
    applied: bool,
    #[serde(rename = "ref", default)]
    r#ref: Option<String>,
}

#[derive(Deserialize)]
struct SubjectStatusBody {
    #[serde(default)]
    takedown: Option<StatusAttr>,
}

/// The XRPC error name of a non-2xx answer, if its body is one.
pub fn xrpc_error_name(answer: &Answer) -> Option<String> {
    serde_json::from_slice::<ErrorBody>(&answer.body)
        .ok()
        .map(|b| b.error)
}

fn failure_of(answer: &Answer) -> ReadFailure {
    match xrpc_error_name(answer) {
        Some(error) => ReadFailure::Xrpc {
            status: answer.status,
            error,
        },
        None => ReadFailure::Status(answer.status),
    }
}

fn reset_of(answer: &Answer) -> Option<DateTime<Utc>> {
    answer
        .header("ratelimit-reset")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .and_then(|s| DateTime::from_timestamp(s, 0))
}

/// Whether `body` is about `record`: same URI, `$type` its collection.
fn about(body: &RecordBody, record: &RecordRef<'_>) -> bool {
    body.uri == record.uri()
        && body.value.get("$type").and_then(|t| t.as_str()) == Some(record.collection)
}

impl PdsClient {
    /// A client signing its admin calls with `signer`, stamping send times
    /// from `clock` (the process clock), and sending each PDS target's
    /// `headers` on every request to that target's origin.
    pub fn new(
        http: HttpClient,
        signer: ServiceSigner,
        clock: std::sync::Arc<dyn Clock>,
        headers: PdsHeaders,
    ) -> Self {
        Self {
            http,
            signer,
            clock,
            headers,
        }
    }

    /// `base` with the extra headers of `url`'s origin, when it is a PDS
    /// target's: every request this client makes builds its headers here.
    pub fn headers_for(&self, url: &Url, base: HeaderMap) -> HeaderMap {
        self.headers.apply(url, base)
    }

    fn xrpc_url(host: &Url, nsid: &str, query: &[(&str, &str)]) -> Result<Url, ReadFailure> {
        let mut url = host
            .join(&format!("/xrpc/{nsid}"))
            .map_err(|_| ReadFailure::Fetch("the host URL is not usable".to_owned()))?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        Ok(url)
    }

    fn auth_headers(&self, target_did: &str, nsid: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&self.signer.bearer(target_did, nsid))
                .expect("a JWT is a valid header value"),
        );
        h
    }

    async fn read_get(
        &self,
        host: &Url,
        nsid: &str,
        query: &[(&str, &str)],
        headers: HeaderMap,
        limits: Limits,
    ) -> Read<Result<Answer, ReadFailure>> {
        let sent_at = self.clock.now();
        let outcome = match Self::xrpc_url(host, nsid, query) {
            Ok(url) => self
                .http
                .get(&url, self.headers_for(&url, headers), limits)
                .await
                .map_err(ReadFailure::from),
            Err(e) => Err(e),
        };
        Read {
            sent_at,
            host: host.clone(),
            outcome,
        }
    }

    /// `com.atproto.repo.listRecords` for one page of `collection`.
    pub async fn list_records(
        &self,
        host: &Url,
        did: &str,
        collection: &str,
        limit: u32,
        cursor: Option<&str>,
    ) -> Read<Result<RecordPage, ReadFailure>> {
        let limit = limit.to_string();
        let mut query = vec![("repo", did), ("collection", collection), ("limit", &limit)];
        if let Some(c) = cursor {
            query.push(("cursor", c));
        }
        let read = self
            .read_get(host, LIST_RECORDS, &query, HeaderMap::new(), LIST_LIMITS)
            .await;
        let outcome = read.outcome.and_then(|a| {
            if a.status != 200 {
                return Err(failure_of(&a));
            }
            let body: ListBody = serde_json::from_slice(&a.body).map_err(|_| ReadFailure::Parse)?;
            let mut records = Vec::with_capacity(body.records.len());
            for r in body.records {
                // Every item must be a record of this collection in this repo.
                let Some(rkey) = r
                    .uri
                    .strip_prefix(&format!("at://{did}/{collection}/"))
                    .map(str::to_owned)
                else {
                    return Err(ReadFailure::WrongRecord);
                };
                let rr = RecordRef {
                    did,
                    collection,
                    rkey: &rkey,
                };
                if !about(&r, &rr) {
                    return Err(ReadFailure::WrongRecord);
                }
                records.push(Version {
                    uri: r.uri,
                    cid: r.cid,
                    value: Redacted(r.value),
                });
            }
            Ok(RecordPage {
                records,
                cursor: body.cursor,
            })
        });
        Read {
            sent_at: read.sent_at,
            host: read.host,
            outcome,
        }
    }

    /// `com.atproto.admin.getSubjectStatus` of account `did` at `host`,
    /// signed for `target_did`, its raw answer kept (status, headers and
    /// body), so a caller can tell one error message from another.
    pub async fn subject_status_raw(
        &self,
        host: &Url,
        target_did: &str,
        did: &str,
    ) -> Read<Result<Answer, ReadFailure>> {
        let nsid = "com.atproto.admin.getSubjectStatus";
        self.read_get(
            host,
            nsid,
            &[("did", did)],
            self.auth_headers(target_did, nsid),
            STATUS_LIMITS,
        )
        .await
    }

    /// `com.atproto.repo.getRecord` of `did`'s `collection/rkey` at `host`,
    /// unauthenticated, its raw answer kept.
    pub async fn repo_get_record_raw(
        &self,
        host: &Url,
        did: &str,
        collection: &str,
        rkey: &str,
    ) -> Read<Result<Answer, ReadFailure>> {
        self.read_get(
            host,
            "com.atproto.repo.getRecord",
            &[("repo", did), ("collection", collection), ("rkey", rkey)],
            HeaderMap::new(),
            STATUS_LIMITS,
        )
        .await
    }

    /// `com.atproto.sync.getRepoStatus` for `did`.
    pub async fn get_repo_status(
        &self,
        host: &Url,
        did: &str,
    ) -> Read<Result<RepoStatus, ReadFailure>> {
        let read = self
            .read_get(
                host,
                GET_REPO_STATUS,
                &[("did", did)],
                HeaderMap::new(),
                STATUS_LIMITS,
            )
            .await;
        let outcome = read.outcome.and_then(|a| {
            if a.status != 200 {
                return Err(failure_of(&a));
            }
            let s: RepoStatus = serde_json::from_slice(&a.body).map_err(|_| ReadFailure::Parse)?;
            if s.did == did {
                Ok(s)
            } else {
                Err(ReadFailure::WrongRecord)
            }
        });
        Read {
            sent_at: read.sent_at,
            host: read.host,
            outcome,
        }
    }

    /// `com.atproto.sync.getLatestCommit` for `did`. An error answer keeps
    /// its XRPC name (`RepoTakendown`, `RepoDeactivated`, `RepoNotFound`)
    /// for [`AccountStep::of_latest_commit`].
    pub async fn get_latest_commit(
        &self,
        host: &Url,
        did: &str,
    ) -> Read<Result<LatestCommit, ReadFailure>> {
        let read = self
            .read_get(
                host,
                GET_LATEST_COMMIT,
                &[("did", did)],
                HeaderMap::new(),
                STATUS_LIMITS,
            )
            .await;
        let outcome = read.outcome.and_then(|a| {
            if a.status != 200 {
                return Err(failure_of(&a));
            }
            serde_json::from_slice(&a.body).map_err(|_| ReadFailure::Parse)
        });
        Read {
            sent_at: read.sent_at,
            host: read.host,
            outcome,
        }
    }

    /// `com.atproto.sync.getRecord` for `record`, unauthenticated: the CAR
    /// of a `200` (its bytes, unchecked here), or the failed read. Sent only
    /// by the relay-proof backfill, after the account check showed the repo
    /// active; its answer never judges a
    /// record's takedown or deletion.
    pub async fn sync_get_record(
        &self,
        host: &Url,
        record: &RecordRef<'_>,
    ) -> Read<Result<Vec<u8>, ReadFailure>> {
        let query = [
            ("did", record.did),
            ("collection", record.collection),
            ("rkey", record.rkey),
        ];
        let read = self
            .read_get(
                host,
                SYNC_GET_RECORD,
                &query,
                HeaderMap::new(),
                SYNC_RECORD_LIMITS,
            )
            .await;
        let outcome = read.outcome.and_then(|a| {
            if a.status == 200 {
                Ok(a.body)
            } else {
                Err(failure_of(&a))
            }
        });
        Read {
            sent_at: read.sent_at,
            host: read.host,
            outcome,
        }
    }

    /// `com.atproto.temp.revokeAccountCredentials {account}` at the PDS
    /// target `host` whose DID is `target_did`, with a service JWT for it:
    /// the raw answer, which `revocation_outcome` classifies.
    ///
    /// # Errors
    ///
    /// The fetch's error.
    pub async fn revoke_account_credentials(
        &self,
        host: &Url,
        target_did: &str,
        account: &str,
    ) -> Result<Answer, FetchError> {
        let url = Self::xrpc_url(host, REVOKE_ACCOUNT_CREDENTIALS, &[])
            .map_err(|_| FetchError::BadUrl)?;
        let headers = self.auth_headers(target_did, REVOKE_ACCOUNT_CREDENTIALS);
        let body = serde_json::json!({ "account": account });
        self.http
            .post_json(&url, self.headers_for(&url, headers), &body, ADMIN_LIMITS)
            .await
    }

    /// `app.bsky.actor.getPreferences` for `did` at the PDS target `host`
    /// (DID `target_did`), with service auth and the `did` parameter a
    /// moderation service sends: the raw answer.
    ///
    /// # Errors
    ///
    /// The fetch's error.
    pub async fn get_preferences(
        &self,
        host: &Url,
        target_did: &str,
        did: &str,
    ) -> Result<Answer, FetchError> {
        self.proxy(host, target_did, GET_PREFERENCES, &[("did", did)])
            .await
    }

    /// A read `nsid` passed on to the PDS target `host` (DID `target_did`)
    /// with service auth and the caller's `query`: the raw answer.
    ///
    /// # Errors
    ///
    /// The fetch's error.
    pub async fn proxy(
        &self,
        host: &Url,
        target_did: &str,
        nsid: &str,
        query: &[(&str, &str)],
    ) -> Result<Answer, FetchError> {
        let url = Self::xrpc_url(host, nsid, query).map_err(|_| FetchError::BadUrl)?;
        let headers = self.auth_headers(target_did, nsid);
        self.http
            .get(&url, self.headers_for(&url, headers), ADMIN_LIMITS)
            .await
    }

    /// The account check:
    /// `getRepoStatus`, then, only when it says active, `getLatestCommit`.
    /// Never sends `getRecord`.
    pub async fn account_state(&self, host: &Url, did: &str) -> AccountRead {
        let status = self.get_repo_status(host, did).await;
        let step1 = AccountStep::of_repo_status(&status.outcome);
        if step1 != AccountStep::State(AccountState::Active) {
            return AccountRead {
                sent_at: status.sent_at,
                latest_commit_sent_at: None,
                host: status.host,
                outcome: step1,
            };
        }
        let commit = self.get_latest_commit(host, did).await;
        AccountRead {
            sent_at: status.sent_at,
            latest_commit_sent_at: Some(commit.sent_at),
            host: status.host,
            outcome: AccountStep::of_latest_commit(&commit.outcome),
        }
    }
}

impl RecordSource for PdsClient {
    async fn get_record(
        &self,
        host: &Url,
        record: &RecordRef<'_>,
        cid: Option<&str>,
    ) -> Read<RecordAnswer> {
        let mut query = vec![
            ("repo", record.did),
            ("collection", record.collection),
            ("rkey", record.rkey),
        ];
        if let Some(c) = cid {
            query.push(("cid", c));
        }
        let read = self
            .read_get(host, GET_RECORD, &query, HeaderMap::new(), RECORD_LIMITS)
            .await;
        let outcome = match read.outcome {
            Err(e) => RecordAnswer::Failed(e),
            Ok(a) if a.status == 200 => match serde_json::from_slice::<RecordBody>(&a.body) {
                Err(_) => RecordAnswer::Failed(ReadFailure::Parse),
                Ok(body) if !about(&body, record) => RecordAnswer::Failed(ReadFailure::WrongRecord),
                Ok(body) if cid.is_some() && body.cid.as_deref() != cid => {
                    RecordAnswer::Failed(ReadFailure::WrongRecord)
                }
                Ok(body) => RecordAnswer::Version(Version {
                    uri: body.uri,
                    cid: body.cid,
                    value: Redacted(body.value),
                }),
            },
            Ok(a)
                if (400..500).contains(&a.status)
                    && xrpc_error_name(&a).as_deref() == Some("RecordNotFound") =>
            {
                RecordAnswer::NotFound
            }
            Ok(a) => RecordAnswer::Failed(failure_of(&a)),
        };
        Read {
            sent_at: read.sent_at,
            host: read.host,
            outcome,
        }
    }

    async fn account_state(&self, host: &Url, did: &str) -> AccountRead {
        PdsClient::account_state(self, host, did).await
    }
}

/// A push's outcome from what the fetch returned.
fn push_outcome(result: Result<Answer, FetchError>) -> PushOutcome {
    match result {
        Ok(a) if a.status == 200 => PushOutcome::Success,
        Ok(a) if a.status == 429 => PushOutcome::RateLimited {
            reset: reset_of(&a),
        },
        Ok(a) if matches!(a.status, 502..=504) => {
            PushOutcome::MayHaveApplied(format!("status {}", a.status))
        }
        Ok(a) => PushOutcome::Failure(failure_of(&a).to_string()),
        Err(e) if e.may_have_been_sent() || matches!(e, FetchError::TooLarge(_)) => {
            PushOutcome::MayHaveApplied(e.to_string())
        }
        Err(e @ FetchError::Connect) => PushOutcome::Unreachable(e.to_string()),
        Err(e) => PushOutcome::Failure(e.to_string()),
    }
}

/// How [`irreversible_outcome`] reads a `429`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum On429 {
    /// The call may have been applied before the answer (a divert's upload,
    /// whose service has the whole blob by the time it answers).
    MayHaveApplied,
    /// The server answered before acting (a PDS's rate limit, which runs
    /// before the method's handler): the credential revocation's.
    Refused,
}

/// The outcome of a call that cannot be undone, by Ozone's rule of what is
/// transient: `200` is [`PushOutcome::Success`]; a status Ozone retries
/// (408, 425, 500, 502, 503, 504, 522, 524), a 2xx other than `200`, a
/// redirect, an error after the request may have been sent, or an answer
/// over the cap may have applied ([`PushOutcome::MayHaveApplied`]); a `429`
/// as `on429` says ([`PushOutcome::RateLimited`] when refused); any other
/// answer or error is a refusal ([`PushOutcome::Failure`]).
pub(crate) fn irreversible_outcome(
    result: Result<Answer, FetchError>,
    on429: On429,
) -> PushOutcome {
    match result {
        Ok(a) if a.status == 200 => PushOutcome::Success,
        Ok(a) if a.status == 429 => match on429 {
            On429::MayHaveApplied => PushOutcome::MayHaveApplied("status 429".to_owned()),
            On429::Refused => PushOutcome::RateLimited {
                reset: reset_of(&a),
            },
        },
        Ok(a)
            if crate::communication::send::RETRY_STATUSES.contains(&a.status)
                || (200..300).contains(&a.status) =>
        {
            PushOutcome::MayHaveApplied(format!("status {}", a.status))
        }
        Ok(a) => PushOutcome::Failure(failure_of(&a).to_string()),
        Err(e @ FetchError::Redirect(_)) => PushOutcome::MayHaveApplied(e.to_string()),
        Err(e) if e.may_have_been_sent() || matches!(e, FetchError::TooLarge(_)) => {
            PushOutcome::MayHaveApplied(e.to_string())
        }
        Err(e) => PushOutcome::Failure(e.to_string()),
    }
}

/// A divert upload attempt's outcome: [`irreversible_outcome`] with a `429`
/// that may have applied. It never returns [`PushOutcome::RateLimited`].
pub(crate) fn divert_upload_outcome(result: Result<Answer, FetchError>) -> PushOutcome {
    irreversible_outcome(result, On429::MayHaveApplied)
}

/// A credential revocation's outcome: [`irreversible_outcome`] with a `429`
/// refused, since a PDS's rate limiter answers before the method runs. Its
/// [`PushOutcome::MayHaveApplied`] settles the intent `unknown`, its
/// [`PushOutcome::Failure`] and [`PushOutcome::RateLimited`] `not_sent`.
pub(crate) fn revocation_outcome(result: Result<Answer, FetchError>) -> PushOutcome {
    irreversible_outcome(result, On429::Refused)
}

impl PdsAdmin for PdsClient {
    async fn update_subject_status(
        &self,
        host: &Url,
        target_did: &str,
        subject: &AdminSubject,
        takedown: &Takedown,
    ) -> Read<PushOutcome> {
        let mut attr = serde_json::json!({ "applied": takedown.applied });
        if let Some(r) = &takedown.r#ref {
            attr["ref"] = serde_json::Value::String(r.clone());
        }
        let body = serde_json::json!({ "subject": subject.to_json(), "takedown": attr });
        let headers = self.auth_headers(target_did, UPDATE_SUBJECT_STATUS);
        let sent_at = self.clock.now();
        let outcome = match Self::xrpc_url(host, UPDATE_SUBJECT_STATUS, &[]) {
            Ok(url) => push_outcome(
                self.http
                    .post_json(&url, self.headers_for(&url, headers), &body, ADMIN_LIMITS)
                    .await,
            ),
            Err(e) => PushOutcome::Failure(e.to_string()),
        };
        Read {
            sent_at,
            host: host.clone(),
            outcome,
        }
    }

    async fn get_subject_status(
        &self,
        host: &Url,
        target_did: &str,
        subject: &AdminSubject,
    ) -> Read<StatusOutcome> {
        let query = subject.status_query();
        let pairs: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let headers = self.auth_headers(target_did, GET_SUBJECT_STATUS);
        let read = self
            .read_get(host, GET_SUBJECT_STATUS, &pairs, headers, ADMIN_LIMITS)
            .await;
        let outcome = match read.outcome {
            Err(e) => StatusOutcome::Failed(e),
            Ok(a) if a.status == 429 => StatusOutcome::RateLimited {
                reset: reset_of(&a),
            },
            Ok(a) if a.status == 200 => {
                match serde_json::from_slice::<SubjectStatusBody>(&a.body) {
                    Ok(b) => StatusOutcome::Status(match b.takedown {
                        Some(t) => Takedown {
                            applied: t.applied,
                            r#ref: t.r#ref,
                        },
                        None => Takedown {
                            applied: false,
                            r#ref: None,
                        },
                    }),
                    Err(_) => StatusOutcome::Failed(ReadFailure::Parse),
                }
            }
            Ok(a) => StatusOutcome::Failed(failure_of(&a)),
        };
        Read {
            sent_at: read.sent_at,
            host: read.host,
            outcome,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use chrono::TimeDelta;

    use super::*;
    use crate::auth::jwt;
    use crate::auth::key::SigningKey;
    use crate::clients::http::FetchPolicy;
    use crate::clock::ManualClock;
    use crate::testing::{Reply, StubServer};

    const DID: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
    const TARGET: &str = "did:web:pds.example";
    const POST: RecordRef<'static> = RecordRef {
        did: DID,
        collection: "app.bsky.feed.post",
        rkey: "3k",
    };

    async fn setup() -> (StubServer, PdsClient, ManualClock, Url) {
        let stub = StubServer::start().await;
        let clock = ManualClock::at(Utc::now());
        let signer = ServiceSigner::new(
            "did:web:mod.example",
            Arc::new(SigningKey::from_bytes([0x42; 32])),
            Arc::new(clock.clone()),
        );
        let client = PdsClient::new(
            HttpClient::with_policy(FetchPolicy {
                allow_http: true,
                allow_private: true,
            }),
            signer,
            Arc::new(clock.clone()),
            PdsHeaders::default(),
        );
        let host = Url::parse(&stub.url()).unwrap();
        (stub, client, clock, host)
    }

    fn record_json(uri: &str, ty: &str) -> serde_json::Value {
        serde_json::json!({
            "uri": uri, "cid": "bafyreicid",
            "value": {"$type": ty, "text": "hello", "createdAt": "2026-11-02T00:00:00Z"}
        })
    }

    const GR: &str = "/xrpc/com.atproto.repo.getRecord";

    #[tokio::test]
    async fn get_record_answer_classes() {
        let (stub, client, _, host) = setup().await;
        let uri = POST.uri();
        stub.script(
            "GET",
            GR,
            [
                Reply::json(200, &record_json(&uri, "app.bsky.feed.post")),
                Reply::xrpc_error(400, "RecordNotFound", "Could not locate record"),
                Reply::xrpc_error(400, "RepoTakendown", "Repo has been takendown"),
                Reply::xrpc_error(400, "AccountTakedown", "Account has been taken down"),
                Reply::status(404),
                Reply::xrpc_error(500, "InternalServerError", "x"),
                Reply::status(502),
                Reply::status(200).body("not json"),
                Reply::json(
                    200,
                    &record_json(
                        "at://did:plc:authorzaaaaaaaaaaaaaaaaa/app.bsky.feed.post/other",
                        "app.bsky.feed.post",
                    ),
                ),
                Reply::json(200, &record_json(&uri, "app.bsky.feed.like")),
                Reply::status(302).header("location", "https://appview.example/x"),
                Reply::xrpc_error(500, "RecordNotFound", "odd"),
            ],
        );
        let mut got = Vec::new();
        for _ in 0..12 {
            got.push(client.get_record(&host, &POST, None).await.outcome);
        }
        let RecordAnswer::Version(v) = &got[0] else {
            panic!("{:?}", got[0]);
        };
        assert_eq!(v.uri, uri);
        assert_eq!(v.cid.as_deref(), Some("bafyreicid"));
        assert_eq!(v.value.0["text"], "hello");
        assert_eq!(got[1], RecordAnswer::NotFound);
        assert_eq!(
            got[2],
            RecordAnswer::Failed(ReadFailure::Xrpc {
                status: 400,
                error: "RepoTakendown".into()
            })
        );
        assert_eq!(
            got[3],
            RecordAnswer::Failed(ReadFailure::Xrpc {
                status: 400,
                error: "AccountTakedown".into()
            })
        );
        assert_eq!(got[4], RecordAnswer::Failed(ReadFailure::Status(404)));
        assert!(matches!(
            got[5],
            RecordAnswer::Failed(ReadFailure::Xrpc { status: 500, .. })
        ));
        assert_eq!(got[6], RecordAnswer::Failed(ReadFailure::Status(502)));
        assert_eq!(got[7], RecordAnswer::Failed(ReadFailure::Parse));
        assert_eq!(
            got[8],
            RecordAnswer::Failed(ReadFailure::WrongRecord),
            "other URI"
        );
        assert_eq!(
            got[9],
            RecordAnswer::Failed(ReadFailure::WrongRecord),
            "other $type"
        );
        assert!(
            matches!(&got[10], RecordAnswer::Failed(ReadFailure::Fetch(m)) if m.contains("redirect")),
            "{:?}",
            got[10]
        );
        assert!(
            matches!(
                got[11],
                RecordAnswer::Failed(ReadFailure::Xrpc { status: 500, .. })
            ),
            "RecordNotFound only counts on a 4xx"
        );
        let req = &stub.requests_to(GR)[0];
        assert_eq!(req.query_param("repo").as_deref(), Some(DID));
        assert_eq!(
            req.query_param("collection").as_deref(),
            Some("app.bsky.feed.post")
        );
        assert_eq!(req.query_param("rkey").as_deref(), Some("3k"));
        assert!(
            req.headers.get("authorization").is_none(),
            "reads are unauthenticated"
        );
    }

    #[tokio::test]
    async fn a_read_at_a_cid_must_answer_that_cid() {
        let (stub, client, _, host) = setup().await;
        stub.script(
            "GET",
            GR,
            [Reply::json(
                200,
                &record_json(&POST.uri(), "app.bsky.feed.post"),
            )],
        );
        let r = client.get_record(&host, &POST, Some("bafyreiother")).await;
        assert_eq!(r.outcome, RecordAnswer::Failed(ReadFailure::WrongRecord));
        assert_eq!(
            stub.requests_to(GR)[0].query_param("cid").as_deref(),
            Some("bafyreiother")
        );
    }

    #[tokio::test]
    async fn a_timeout_and_a_connect_failure_are_failed_reads() {
        let (stub, client, _, host) = setup().await;
        stub.script(
            "GET",
            GR,
            [Reply::status(200).delay(Duration::from_secs(35))],
        );
        let r = client.get_record(&host, &POST, None).await;
        assert!(
            matches!(&r.outcome, RecordAnswer::Failed(ReadFailure::Fetch(m)) if m.contains("timed out")),
            "{:?}",
            r.outcome
        );
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = Url::parse(&format!("http://{}", l.local_addr().unwrap())).unwrap();
        drop(l);
        let r = client.get_record(&closed, &POST, None).await;
        assert!(matches!(
            r.outcome,
            RecordAnswer::Failed(ReadFailure::Fetch(_))
        ));
    }

    #[tokio::test]
    async fn each_attempt_records_its_own_send_time() {
        let (stub, client, clock, host) = setup().await;
        stub.script("GET", GR, [Reply::status(502)]);
        let t0 = clock.now();
        let first = client.get_record(&host, &POST, None).await;
        clock.advance(TimeDelta::seconds(90));
        let second = client.get_record(&host, &POST, None).await;
        assert_eq!(first.sent_at, t0);
        assert_eq!(second.sent_at, t0 + TimeDelta::seconds(90));
        assert_eq!(first.host, host);
        let repo = client.get_repo_status(&host, DID).await;
        assert_eq!(repo.sent_at, t0 + TimeDelta::seconds(90));
    }

    #[tokio::test]
    async fn the_send_time_is_taken_before_the_answer_arrives() {
        let (stub, client, clock, host) = setup().await;
        stub.script(
            "GET",
            GR,
            [Reply::status(502).delay(Duration::from_millis(300))],
        );
        let t0 = clock.now();
        let c = clock.clone();
        let mover = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            c.advance(TimeDelta::seconds(10));
        });
        let read = client.get_record(&host, &POST, None).await;
        mover.await.unwrap();
        assert_eq!(read.sent_at, t0, "stamped at send, not at answer");
    }

    #[tokio::test]
    async fn list_records_pages_and_refuses_foreign_items() {
        let (stub, client, _, host) = setup().await;
        let path = "/xrpc/com.atproto.repo.listRecords";
        stub.script(
            "GET",
            path,
            [
                Reply::json(
                    200,
                    &serde_json::json!({
                        "cursor": "next",
                        "records": [record_json(&POST.uri(), "app.bsky.feed.post")]
                    }),
                ),
                Reply::json(
                    200,
                    &serde_json::json!({
                        "records": [record_json("at://did:plc:otherzaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1", "app.bsky.feed.post")]
                    }),
                ),
                Reply::xrpc_error(400, "RepoTakendown", "x"),
            ],
        );
        let page = client
            .list_records(&host, DID, "app.bsky.feed.post", 50, None)
            .await
            .outcome
            .unwrap();
        assert_eq!(page.records.len(), 1);
        assert_eq!(page.cursor.as_deref(), Some("next"));
        let req = &stub.requests_to(path)[0];
        assert_eq!(req.query_param("limit").as_deref(), Some("50"));
        let foreign = client
            .list_records(&host, DID, "app.bsky.feed.post", 50, Some("next"))
            .await;
        assert_eq!(foreign.outcome.unwrap_err(), ReadFailure::WrongRecord);
        assert_eq!(
            stub.requests_to(path)[1].query_param("cursor").as_deref(),
            Some("next")
        );
        let taken = client
            .list_records(&host, DID, "app.bsky.feed.post", 50, None)
            .await;
        assert!(matches!(taken.outcome, Err(ReadFailure::Xrpc { .. })));
    }

    #[tokio::test]
    async fn repo_status_parses_and_checks_the_did() {
        let (stub, client, _, host) = setup().await;
        let path = "/xrpc/com.atproto.sync.getRepoStatus";
        stub.script(
            "GET",
            path,
            [
                Reply::json(
                    200,
                    &serde_json::json!({"did": DID, "active": false, "status": "takendown"}),
                ),
                Reply::json(
                    200,
                    &serde_json::json!({"did": "did:plc:xzaaaaaaaaaaaaaaaaaaaaaa", "active": true}),
                ),
                Reply::xrpc_error(400, "RepoNotFound", "x"),
            ],
        );
        let s = client.get_repo_status(&host, DID).await.outcome.unwrap();
        assert!(!s.active);
        assert_eq!(s.status.as_deref(), Some("takendown"));
        assert_eq!(
            client
                .get_repo_status(&host, DID)
                .await
                .outcome
                .unwrap_err(),
            ReadFailure::WrongRecord
        );
        assert!(matches!(
            client
                .get_repo_status(&host, DID)
                .await
                .outcome
                .unwrap_err(),
            ReadFailure::Xrpc { status: 400, .. }
        ));
    }

    const RS: &str = "/xrpc/com.atproto.sync.getRepoStatus";
    const LC: &str = "/xrpc/com.atproto.sync.getLatestCommit";

    fn status(active: bool, status: Option<&str>) -> Reply {
        let mut v = serde_json::json!({"did": DID, "active": active});
        if let Some(s) = status {
            v["status"] = s.into();
        }
        Reply::json(200, &v)
    }

    fn commit() -> Reply {
        Reply::json(
            200,
            &serde_json::json!({"cid": "bafyreicommit", "rev": "3l2"}),
        )
    }

    /// Step 1's answer classes: every one but `active` ends the read with no
    /// step 2; no class sends getRecord.
    #[tokio::test]
    async fn the_account_check_step_one_classes() {
        use AccountState::*;
        let cases: Vec<(Reply, AccountStep)> = vec![
            (
                status(false, Some("takendown")),
                AccountStep::State(Takendown),
            ),
            (
                status(false, Some("deactivated")),
                AccountStep::State(Deactivated),
            ),
            (
                Reply::xrpc_error(400, "RepoNotFound", "Could not find repo"),
                AccountStep::State(Gone),
            ),
            (
                status(false, Some("suspended")),
                AccountStep::Failed(ReadFailure::AccountStatus(Some("suspended".into()))),
            ),
            (
                status(false, Some("weird")),
                AccountStep::Failed(ReadFailure::AccountStatus(Some("weird".into()))),
            ),
            (
                status(false, None),
                AccountStep::Failed(ReadFailure::AccountStatus(None)),
            ),
            (
                Reply::xrpc_error(500, "InternalServerError", "x"),
                AccountStep::Failed(ReadFailure::Xrpc {
                    status: 500,
                    error: "InternalServerError".into(),
                }),
            ),
            (
                Reply::xrpc_error(500, "RepoNotFound", "odd"),
                AccountStep::Failed(ReadFailure::Xrpc {
                    status: 500,
                    error: "RepoNotFound".into(),
                }),
            ),
            (
                Reply::status(502),
                AccountStep::Failed(ReadFailure::Status(502)),
            ),
        ];
        for (reply, want) in cases {
            let (stub, client, _, host) = setup().await;
            stub.script("GET", RS, [reply]);
            stub.script("GET", LC, [commit()]);
            let r = client.account_state(&host, DID).await;
            assert_eq!(r.outcome, want);
            assert_eq!(r.latest_commit_sent_at, None);
            assert!(stub.requests_to(LC).is_empty(), "no step 2 after {want:?}");
            assert!(stub.requests_to(GR).is_empty(), "never getRecord");
            assert_eq!(stub.requests_to(RS).len(), 1);
        }
    }

    /// Step 2's classes, with step 1 active.
    #[tokio::test]
    async fn the_account_check_step_two_classes() {
        use AccountState::*;
        let cases: Vec<(Reply, AccountStep)> = vec![
            (commit(), AccountStep::State(Active)),
            (
                Reply::xrpc_error(400, "RepoTakendown", "Repo has been takendown"),
                AccountStep::State(Takendown),
            ),
            (
                Reply::xrpc_error(400, "RepoDeactivated", "Repo has been deactivated"),
                AccountStep::State(Deactivated),
            ),
            (
                Reply::xrpc_error(400, "RepoNotFound", "Could not find repo"),
                AccountStep::State(Gone),
            ),
            (
                Reply::xrpc_error(400, "RepoSuspended", "x"),
                AccountStep::Failed(ReadFailure::Xrpc {
                    status: 400,
                    error: "RepoSuspended".into(),
                }),
            ),
            (
                Reply::xrpc_error(503, "Unavailable", "x"),
                AccountStep::Failed(ReadFailure::Xrpc {
                    status: 503,
                    error: "Unavailable".into(),
                }),
            ),
            (
                Reply::status(200).body("not json"),
                AccountStep::Failed(ReadFailure::Parse),
            ),
        ];
        for (reply, want) in cases {
            let (stub, client, _, host) = setup().await;
            stub.script("GET", RS, [status(true, None)]);
            stub.script("GET", LC, [reply]);
            let r = client.account_state(&host, DID).await;
            assert_eq!(r.outcome, want);
            assert!(r.latest_commit_sent_at.is_some());
            let lc = stub.requests_to(LC);
            assert_eq!(lc.len(), 1);
            assert_eq!(lc[0].query_param("did").as_deref(), Some(DID));
            assert!(stub.requests_to(GR).is_empty(), "never getRecord");
        }
        // An active status with a status string is still active.
        let (stub, client, _, host) = setup().await;
        stub.script("GET", RS, [status(true, Some("whatever"))]);
        stub.script("GET", LC, [commit()]);
        assert_eq!(
            client.account_state(&host, DID).await.outcome,
            AccountStep::State(Active)
        );
        // getLatestCommit parses.
        let c = client.get_latest_commit(&host, DID).await.outcome.unwrap();
        assert_eq!(c.rev, "3l2");
    }

    /// Step 1's send time is taken before its (delayed) answer, and step 2
    /// records its own.
    #[tokio::test]
    async fn the_account_check_returns_step_ones_send_time() {
        let (stub, client, clock, host) = setup().await;
        stub.script(
            "GET",
            RS,
            [status(true, None).delay(Duration::from_millis(300))],
        );
        stub.script("GET", LC, [commit()]);
        let t0 = clock.now();
        let task = {
            let client = client.clone();
            let host = host.clone();
            tokio::spawn(async move { client.account_state(&host, DID).await })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        clock.advance(TimeDelta::hours(1));
        let r = task.await.unwrap();
        assert_eq!(r.sent_at, t0, "step 1's send time, before the answer");
        assert_eq!(r.latest_commit_sent_at, Some(t0 + TimeDelta::hours(1)));
        assert_eq!(r.outcome, AccountStep::State(AccountState::Active));
    }

    const USS: &str = "/xrpc/com.atproto.admin.updateSubjectStatus";

    #[tokio::test]
    async fn pushes_send_each_subject_form_with_service_auth_for_the_target() {
        let (stub, client, _, host) = setup().await;
        stub.script("POST", USS, [Reply::json(200, &serde_json::json!({}))]);
        let subjects = [
            AdminSubject::Repo { did: DID.into() },
            AdminSubject::Record {
                uri: POST.uri(),
                cid: "bafyreicid".into(),
            },
            AdminSubject::Blob {
                did: DID.into(),
                cid: "bafkreiblob".into(),
                record_uri: Some(POST.uri()),
            },
        ];
        let takedown = Takedown {
            applied: true,
            r#ref: Some("CAIRN-TAKEDOWN-0-42".into()),
        };
        for s in &subjects {
            let r = client
                .update_subject_status(&host, TARGET, s, &takedown)
                .await;
            assert_eq!(r.outcome, PushOutcome::Success);
        }
        let reqs = stub.requests_to(USS);
        let bodies: Vec<serde_json::Value> = reqs
            .iter()
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .collect();
        assert_eq!(
            bodies[0],
            serde_json::json!({
                "subject": {"$type": "com.atproto.admin.defs#repoRef", "did": DID},
                "takedown": {"applied": true, "ref": "CAIRN-TAKEDOWN-0-42"}
            })
        );
        assert_eq!(
            bodies[1]["subject"],
            serde_json::json!({"$type": "com.atproto.repo.strongRef",
                               "uri": POST.uri(), "cid": "bafyreicid"})
        );
        assert_eq!(
            bodies[2]["subject"],
            serde_json::json!({"$type": "com.atproto.admin.defs#repoBlobRef",
                               "did": DID, "cid": "bafkreiblob", "recordUri": POST.uri()})
        );
        for r in &reqs {
            let bearer = r.headers["authorization"].to_str().unwrap();
            let t = jwt::parse(bearer.strip_prefix("Bearer ").unwrap()).unwrap();
            assert_eq!(t.claims.aud, TARGET, "aud is the target's DID");
            assert_eq!(t.claims.lxm, "com.atproto.admin.updateSubjectStatus");
            assert_eq!(t.claims.iss, "did:web:mod.example#atproto_labeler");
        }
        // A reversal sends applied: false with no ref.
        client
            .update_subject_status(
                &host,
                TARGET,
                &subjects[0],
                &Takedown {
                    applied: false,
                    r#ref: None,
                },
            )
            .await;
        let last: serde_json::Value =
            serde_json::from_slice(&stub.requests_to(USS)[3].body).unwrap();
        assert_eq!(last["takedown"], serde_json::json!({"applied": false}));
    }

    #[tokio::test]
    async fn push_outcome_classes() {
        let (stub, client, _, host) = setup().await;
        stub.script(
            "POST",
            USS,
            [
                Reply::status(502),
                Reply::status(503),
                Reply::status(504),
                Reply::xrpc_error(429, "RateLimitExceeded", "x")
                    .header("ratelimit-reset", "1800000000"),
                Reply::xrpc_error(429, "RateLimitExceeded", "x"),
                Reply::xrpc_error(400, "InvalidRequest", "x"),
                Reply::xrpc_error(401, "AuthRequired", "x"),
                Reply::status(500),
                Reply::status(301).header("location", "https://elsewhere.example/"),
                Reply::status(200).delay(Duration::from_secs(35)),
            ],
        );
        let s = AdminSubject::Repo { did: DID.into() };
        let t = Takedown {
            applied: true,
            r#ref: Some("CAIRN-TAKEDOWN-0-1".into()),
        };
        let mut got = Vec::new();
        for _ in 0..10 {
            got.push(
                client
                    .update_subject_status(&host, TARGET, &s, &t)
                    .await
                    .outcome,
            );
        }
        for g in &got[0..3] {
            assert!(matches!(g, PushOutcome::MayHaveApplied(_)), "{g:?}");
        }
        assert_eq!(
            got[3],
            PushOutcome::RateLimited {
                reset: DateTime::from_timestamp(1_800_000_000, 0)
            }
        );
        assert_eq!(got[4], PushOutcome::RateLimited { reset: None });
        for g in &got[5..9] {
            assert!(matches!(g, PushOutcome::Failure(_)), "{g:?}");
        }
        assert!(matches!(&got[9], PushOutcome::MayHaveApplied(m) if m.contains("timed out")));

        // A connection that never opens sent nothing: unreachable, no refusal.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = Url::parse(&format!("http://{}", l.local_addr().unwrap())).unwrap();
        drop(l);
        let r = client.update_subject_status(&closed, TARGET, &s, &t).await;
        assert!(
            matches!(r.outcome, PushOutcome::Unreachable(_)),
            "{:?}",
            r.outcome
        );
    }

    #[tokio::test]
    async fn a_reset_after_sending_may_have_applied() {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let _ = sock.read(&mut buf).await;
            // Close without answering, after the request arrived.
            drop(sock);
        });
        let (_stub, client, _, _) = setup().await;
        let host = Url::parse(&format!("http://{addr}")).unwrap();
        let r = client
            .update_subject_status(
                &host,
                TARGET,
                &AdminSubject::Repo { did: DID.into() },
                &Takedown {
                    applied: true,
                    r#ref: None,
                },
            )
            .await;
        assert!(
            matches!(r.outcome, PushOutcome::MayHaveApplied(_)),
            "{:?}",
            r.outcome
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn get_subject_status_reads_the_takedown_attr() {
        let (stub, client, _, host) = setup().await;
        let path = "/xrpc/com.atproto.admin.getSubjectStatus";
        stub.script(
            "GET",
            path,
            [
                Reply::json(
                    200,
                    &serde_json::json!({
                        "subject": {"$type": "com.atproto.admin.defs#repoRef", "did": DID},
                        "takedown": {"applied": true, "ref": "CAIRN-TAKEDOWN-0-7"}
                    }),
                ),
                Reply::json(
                    200,
                    &serde_json::json!({"subject": {"$type": "com.atproto.repo.strongRef",
                                                   "uri": "x", "cid": "y"}}),
                ),
                Reply::xrpc_error(429, "RateLimitExceeded", "x")
                    .header("ratelimit-reset", "1800000000"),
                Reply::xrpc_error(404, "NotFound", "x"),
            ],
        );
        let blob = AdminSubject::Blob {
            did: DID.into(),
            cid: "bafkreiblob".into(),
            record_uri: None,
        };
        let r = client.get_subject_status(&host, TARGET, &blob).await;
        assert_eq!(
            r.outcome,
            StatusOutcome::Status(Takedown {
                applied: true,
                r#ref: Some("CAIRN-TAKEDOWN-0-7".into())
            })
        );
        let req = &stub.requests_to(path)[0];
        assert_eq!(req.query_param("did").as_deref(), Some(DID));
        assert_eq!(req.query_param("blob").as_deref(), Some("bafkreiblob"));
        let bearer = req.headers["authorization"].to_str().unwrap();
        let t = jwt::parse(bearer.strip_prefix("Bearer ").unwrap()).unwrap();
        assert_eq!(t.claims.aud, TARGET);
        assert_eq!(t.claims.lxm, "com.atproto.admin.getSubjectStatus");

        let record = AdminSubject::Record {
            uri: POST.uri(),
            cid: "c".into(),
        };
        assert_eq!(
            client
                .get_subject_status(&host, TARGET, &record)
                .await
                .outcome,
            StatusOutcome::Status(Takedown {
                applied: false,
                r#ref: None
            }),
            "no takedown attr = not taken down"
        );
        assert_eq!(
            stub.requests_to(path)[1].query_param("uri").as_deref(),
            Some(POST.uri().as_str())
        );
        assert!(matches!(
            client
                .get_subject_status(&host, TARGET, &record)
                .await
                .outcome,
            StatusOutcome::RateLimited { reset: Some(_) }
        ));
        assert!(matches!(
            client
                .get_subject_status(&host, TARGET, &record)
                .await
                .outcome,
            StatusOutcome::Failed(ReadFailure::Xrpc { status: 404, .. })
        ));
    }

    #[tokio::test]
    async fn sync_get_record_returns_the_car_bytes_unauthenticated() {
        let (stub, client, _, host) = setup().await;
        let path = "/xrpc/com.atproto.sync.getRecord";
        stub.script(
            "GET",
            path,
            [
                Reply::status(200)
                    .header("content-type", "application/vnd.ipld.car")
                    .body(vec![1u8, 2, 3]),
                Reply::xrpc_error(400, "RecordNotFound", "x"),
                Reply::status(200).body(vec![0u8; 4 * 1024 * 1024 + 1]),
            ],
        );
        let r = client.sync_get_record(&host, &POST).await;
        assert_eq!(r.outcome.unwrap(), vec![1u8, 2, 3]);
        let req = &stub.requests_to(path)[0];
        assert_eq!(req.query_param("did").as_deref(), Some(DID));
        assert_eq!(
            req.query_param("collection").as_deref(),
            Some("app.bsky.feed.post")
        );
        assert_eq!(req.query_param("rkey").as_deref(), Some("3k"));
        assert!(req.headers.get("authorization").is_none());
        assert_eq!(
            client.sync_get_record(&host, &POST).await.outcome,
            Err(ReadFailure::Xrpc {
                status: 400,
                error: "RecordNotFound".into()
            })
        );
        assert!(matches!(
            client.sync_get_record(&host, &POST).await.outcome,
            Err(ReadFailure::Fetch(_))
        ));
        assert!(stub.requests_to(GR).is_empty(), "never repo.getRecord");
    }

    #[test]
    fn values_never_print() {
        let v = Version {
            uri: "at://x".into(),
            cid: None,
            value: Redacted(serde_json::json!({"text": "secretmarker"})),
        };
        assert!(!format!("{v:?}").contains("secretmarker"));
    }
}
