//! E6, `tools.cairn.appview.getRestoreStates`: where prism stands with each subject
//! cairn's own `!takedown` took down there.
//!
//! - `subjects` repeated, at most [`MAX_SUBJECTS`] per call: DIDs, or
//!   at-URIs as cairn labelled them. A larger set is split; duplicates are
//!   asked once; an empty set makes no call.
//! - The poll is background work ([`CallClass::Background`]). The
//!   public labeler's calls share its prism bucket with E1 and E5; the
//!   kryphocron twin's (for `tools.kryphocron.*` records) go through its own
//!   client and bucket ([`PrismClient::kryphocron_labeler`]).
//! - Only a `200` that is valid against the committed lexicon is used, and
//!   only when every `state` and `lastAnswer` is one this client knows and
//!   every time parses: anything else is a failed read, never guessed. A
//!   state is returned only for a subject that was asked.
//! - `414` (the request line too long for prism or a proxy) halves the batch
//!   and asks again, down to one subject; `401`, `429` (the bucket pauses,
//!   as every prism call), `500`, `501` and every other answer are failed
//!   reads. 1 MiB per answer.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Deserialize;

use super::{CallClass, PrismClient, PrismReadError, SMALL_CAP};
use crate::clients::http::{Answer, Limits};
use crate::clients::lexicon::{LexError, Lexicons};

/// The method, also the `lxm`.
pub const NSID: &str = "tools.cairn.appview.getRestoreStates";
/// The most subjects one call may carry.
pub const MAX_SUBJECTS: usize = 100;
/// One call's limits: 1 MiB, 10 s.
pub const LIMITS: Limits = Limits {
    timeout: Duration::from_secs(10),
    max_bytes: SMALL_CAP,
};

/// prism's restore state of one subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreState {
    /// A takedown stands; prism is deleting its copy.
    Removing,
    /// A takedown stands and the copy is gone.
    Active,
    /// No takedown stands; prism is fetching the subject again.
    Restoring,
    /// The fetch finished; `lastAnswer` says how.
    Restored,
    /// prism gave up while the PDS kept answering with a takedown.
    Abandoned,
    /// No state from this caller.
    None,
}

impl RestoreState {
    /// The wire spelling.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "removing" => Self::Removing,
            "active" => Self::Active,
            "restoring" => Self::Restoring,
            "restored" => Self::Restored,
            "abandoned" => Self::Abandoned,
            "none" => Self::None,
            _ => return None,
        })
    }

    /// The wire spelling (as `prism_reindex_check.prism_state` stores it).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Removing => "removing",
            Self::Active => "active",
            Self::Restoring => "restoring",
            Self::Restored => "restored",
            Self::Abandoned => "abandoned",
            Self::None => "none",
        }
    }
}

/// What prism's latest attempt came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastAnswer {
    /// The record is back, or the account's re-indexing is queued.
    Found,
    /// The author deleted the record during the takedown.
    Deleted,
    /// The account is deactivated, deleted or missing.
    Gone,
    /// A plain not-found.
    NotFound,
    /// The PDS still takes the subject down.
    Takedown,
    /// No definitive answer; tried again.
    Transient,
    /// A record whose account prism still holds taken down.
    Refused,
    /// prism's own step failed; tried again.
    Failed,
}

impl LastAnswer {
    /// The wire spelling.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "found" => Self::Found,
            "deleted" => Self::Deleted,
            "gone" => Self::Gone,
            "notFound" => Self::NotFound,
            "takedown" => Self::Takedown,
            "transient" => Self::Transient,
            "refused" => Self::Refused,
            "failed" => Self::Failed,
            _ => return None,
        })
    }

    /// The wire spelling (as the check and note rows store it).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Found => "found",
            Self::Deleted => "deleted",
            Self::Gone => "gone",
            Self::NotFound => "notFound",
            Self::Takedown => "takedown",
            Self::Transient => "transient",
            Self::Refused => "refused",
            Self::Failed => "failed",
        }
    }
}

/// One subject's answer. Times are prism's clock, as served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectState {
    /// The subject, as asked.
    pub subject: String,
    /// Its state.
    pub state: RestoreState,
    /// `lastAnswer`, when given.
    pub last_answer: Option<LastAnswer>,
    /// `changedAt`: when the state began.
    pub changed_at: Option<DateTime<Utc>>,
    /// `updatedAt`: when prism last worked on the subject.
    pub updated_at: Option<DateTime<Utc>>,
    /// `waitingSince` (`restoring` only).
    pub waiting_since: Option<DateTime<Utc>>,
    /// `nextAttemptAt` (`removing` and `restoring` only).
    pub next_attempt_at: Option<DateTime<Utc>>,
}

/// Why an E6 answer was not used (never a value).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum E6ParseError {
    /// Not a `200`.
    #[error("status {0}")]
    Status(u16),
    /// Not JSON.
    #[error("the answer is not JSON")]
    NotJson,
    /// Not valid against the lexicon.
    #[error("{0}")]
    Lexicon(#[from] LexError),
    /// A `state` this client does not know.
    #[error("unknown state")]
    UnknownState,
    /// A `lastAnswer` this client does not know.
    #[error("unknown lastAnswer")]
    UnknownAnswer,
    /// A time that does not parse.
    #[error("a time does not parse")]
    BadTime,
    /// A state for a subject that was not asked.
    #[error("a state for a subject not asked")]
    NotAsked,
}

/// A failed E6 read: the caller keeps its fallback.
#[derive(Debug, thiserror::Error)]
pub enum E6Failed {
    /// The call failed before or without an answer.
    #[error(transparent)]
    Read(#[from] PrismReadError),
    /// The answer was not usable.
    #[error(transparent)]
    Parse(#[from] E6ParseError),
}

#[derive(Deserialize)]
struct Body {
    states: Vec<Item>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    subject: String,
    state: String,
    last_answer: Option<String>,
    changed_at: Option<String>,
    updated_at: Option<String>,
    waiting_since: Option<String>,
    next_attempt_at: Option<String>,
}

fn time(s: Option<String>) -> Result<Option<DateTime<Utc>>, E6ParseError> {
    s.map(|t| {
        DateTime::parse_from_rfc3339(&t)
            .map(|d| d.with_timezone(&Utc))
            .map_err(|_| E6ParseError::BadTime)
    })
    .transpose()
}

/// Parse one E6 answer to a call that asked `asked`.
///
/// # Errors
///
/// Any [`E6ParseError`]: each is a failed read.
pub fn parse_answer(answer: &Answer, asked: &[&str]) -> Result<Vec<SubjectState>, E6ParseError> {
    if answer.status != 200 {
        return Err(E6ParseError::Status(answer.status));
    }
    let json: serde_json::Value =
        serde_json::from_slice(&answer.body).map_err(|_| E6ParseError::NotJson)?;
    Lexicons::appview().validate_output(NSID, &json)?;
    let body: Body = serde_json::from_value(json).map_err(|_| E6ParseError::NotJson)?;
    body.states
        .into_iter()
        .map(|i| {
            if !asked.contains(&i.subject.as_str()) {
                return Err(E6ParseError::NotAsked);
            }
            Ok(SubjectState {
                state: RestoreState::parse(&i.state).ok_or(E6ParseError::UnknownState)?,
                last_answer: i
                    .last_answer
                    .map(|a| LastAnswer::parse(&a).ok_or(E6ParseError::UnknownAnswer))
                    .transpose()?,
                changed_at: time(i.changed_at)?,
                updated_at: time(i.updated_at)?,
                waiting_since: time(i.waiting_since)?,
                next_attempt_at: time(i.next_attempt_at)?,
                subject: i.subject,
            })
        })
        .collect()
}

/// The E6 client over one labeler's prism client.
#[derive(Debug, Clone)]
pub struct E6Client {
    prism: Arc<PrismClient>,
    /// The batch size: [`MAX_SUBJECTS`], halved on each `414` and kept
    /// until restart.
    size: Arc<AtomicUsize>,
}

impl E6Client {
    /// An E6 client over `prism`: the public labeler's shared client, or
    /// the kryphocron twin's ([`PrismClient::kryphocron_labeler`]).
    pub fn new(prism: Arc<PrismClient>) -> Self {
        Self {
            prism,
            size: Arc::new(AtomicUsize::new(MAX_SUBJECTS)),
        }
    }

    /// The batch size now.
    pub fn batch_size(&self) -> usize {
        self.size.load(Ordering::Relaxed)
    }

    /// Keep `half` as the batch size if it is smaller (logged once per
    /// change).
    fn keep_smaller(&self, half: usize) {
        let before = self.size.fetch_min(half, Ordering::Relaxed);
        if half < before {
            tracing::warn!(event = "restore_states_batch_halved", size = half);
        }
    }

    async fn call(&self, subjects: &[&str]) -> Result<Vec<SubjectState>, E6Failed> {
        let params: Vec<(&str, &str)> = subjects.iter().map(|s| ("subjects", *s)).collect();
        let answer = self
            .prism
            .query(NSID, &params, CallClass::Background, LIMITS)
            .await?;
        Ok(parse_answer(&answer, subjects)?)
    }

    /// Batches of at most `size`, each halved on a `414`.
    async fn batch(&self, subjects: &[&str], size: usize) -> Result<Vec<SubjectState>, E6Failed> {
        let mut out = Vec::with_capacity(subjects.len());
        for chunk in subjects.chunks(size.max(1)) {
            match self.call(chunk).await {
                Err(E6Failed::Parse(E6ParseError::Status(414))) if chunk.len() > 1 => {
                    let half = chunk.len().div_ceil(2);
                    self.keep_smaller(half);
                    out.extend(Box::pin(self.batch(chunk, half)).await?);
                }
                r => out.extend(r?),
            }
        }
        Ok(out)
    }

    /// The restore states of `subjects`, each distinct subject asked once,
    /// in batches of at most [`E6Client::batch_size`] (at first
    /// [`MAX_SUBJECTS`]). Any failed call fails the whole read.
    ///
    /// # Errors
    ///
    /// [`E6Failed`]: a failed read.
    pub async fn restore_states(&self, subjects: &[String]) -> Result<Vec<SubjectState>, E6Failed> {
        let mut seen = HashSet::new();
        let unique: Vec<&str> = subjects
            .iter()
            .map(String::as_str)
            .filter(|s| seen.insert(*s))
            .collect();
        if unique.is_empty() {
            return Ok(Vec::new());
        }
        self.batch(&unique, self.batch_size())
            .await
            .inspect_err(|e| {
                tracing::warn!(event = "e6_read_failed", reason = %e, subjects = unique.len());
            })
    }
}

#[cfg(test)]
mod tests;
