//! The status fold: one `moderation_subject_status` row from
//! the row before and one event. Pure; the caller supplies "now", which is
//! the event's own `created_at`.

use chrono::{DateTime, TimeDelta, Utc};

use super::{Event, EventType};
use crate::model::age_assurance as age;
use crate::model::subject::StatusKey;

/// `review_state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReviewState {
    /// `none`: a row created by an event that does not review.
    None,
    /// `open`.
    Open,
    /// `escalated`.
    Escalated,
    /// `closed`.
    Closed,
}

impl ReviewState {
    /// The stored text.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Open => "open",
            Self::Escalated => "escalated",
            Self::Closed => "closed",
        }
    }

    /// Parse the stored text.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "none" => Some(Self::None),
            "open" => Some(Self::Open),
            "escalated" => Some(Self::Escalated),
            "closed" => Some(Self::Closed),
            _ => None,
        }
    }
}

/// A `moderation_subject_status` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// The subject's status key.
    pub key: StatusKey,
    /// The first event's CID.
    pub record_cid: Option<String>,
    /// The latest non-empty blob CID list.
    pub blob_cids: Vec<String>,
    /// The review state.
    pub review_state: ReviewState,
    /// The sticky comment.
    pub comment: Option<String>,
    /// Muted until.
    pub mute_until: Option<DateTime<Utc>>,
    /// A timed takedown's end.
    pub suspend_until: Option<DateTime<Utc>>,
    /// The last reviewer.
    pub last_reviewed_by: Option<String>,
    /// When last reviewed.
    pub last_reviewed_at: Option<DateTime<Utc>>,
    /// When last reported.
    pub last_reported_at: Option<DateTime<Utc>>,
    /// When last appealed.
    pub last_appealed_at: Option<DateTime<Utc>>,
    /// Taken down.
    pub takendown: bool,
    /// Ozone's three states: `None` never appealed, `Some(true)` an appeal
    /// pending, `Some(false)` answered.
    pub appealed: Option<bool>,
    /// Tags, deduplicated, in first-added order.
    pub tags: Vec<String>,
    /// A reporter mute's end.
    pub mute_reporting_until: Option<DateTime<Utc>>,
    /// The subject priority score, 0–100.
    pub priority_score: i32,
    /// The age-assurance state (`unknown` until an age-assurance event).
    pub age_assurance_state: String,
    /// Who set it: `user`, `admin`, or none.
    pub age_assurance_updated_by: Option<String>,
    /// When the row was created.
    pub created_at: DateTime<Utc>,
    /// When the row last changed.
    pub updated_at: DateTime<Utc>,
}

/// How long a reporter mute lasts when its event gives no duration, in hours.
pub const REPORTER_MUTE_HOURS: i32 = 24;

/// The end a permanent reporter mute is stored and served with, Ozone's
/// `9999-12-31T23:59:59.999Z`.
pub fn permanent_end() -> DateTime<Utc> {
    chrono::NaiveDate::from_ymd_opt(9999, 12, 31)
        .and_then(|d| d.and_hms_milli_opt(23, 59, 59, 999))
        .map_or(DateTime::<Utc>::MAX_UTC, |t| t.and_utc())
}

/// Whether a reporter mute's end is the permanent one ([`permanent_end`]).
pub fn is_permanent_end(t: DateTime<Utc>) -> bool {
    t >= permanent_end()
}

fn hours(h: i32) -> TimeDelta {
    TimeDelta::hours(i64::from(h))
}

/// Fold `ev` into `current` (the subject's row, or `None` for a new row) at
/// `now`, the event's `created_at`.
///
/// The rules are Ozone's table and post-rules:
///
/// - `review_state`: report → open (escalated stays escalated); an appeal
///   report → escalated; acknowledge, takedown, reverseTakedown → closed;
///   escalate → escalated; every other type keeps an existing row's state
///   and gives a new row `none`. So escalated is sticky until an event that
///   closes, and an existing row never returns to `none`.
/// - `appealed`: an appeal report sets `true`; an answering event
///   ([`EventType::answers_appeal`]) changes it only when it is `true`, to
///   `false` (a deliberate divergence: Ozone's resolveAppeal writes `false`
///   unconditionally, and Ozone's acknowledge and reverseTakedown leave it).
/// - takedown: `takendown`, `suspend_until = now + duration` or null (a
///   `durationInHours` of 0 is permanent: null);
///   reverseTakedown clears both. Mute sets `mute_until = now + duration`;
///   unmute clears it.
/// - `record_cid` keeps the first event's CID; `blob_cids` is replaced only by
///   a non-empty list; tags are `dedupe(current ++ add) − remove`; a sticky
///   comment is set by a sticky comment event and never cleared by another.
/// - muteReporter sets `mute_reporting_until = now + (duration, or
///   [`REPORTER_MUTE_HOURS`] when absent)`, a duration of 0 (permanent)
///   [`permanent_end`]; unmuteReporter clears it; priorityScore sets
///   `priority_score`;
/// - `last_reviewed_by/at` for acknowledge, escalate, takedown,
///   reverseTakedown, mute, unmute, comment, muteReporter and
///   unmuteReporter; `last_reported_at` for a
///   (non-appeal) report; `last_appealed_at` for an appeal report;
/// - the age-assurance state and setter
///   ([`crate::model::age_assurance::fold_state`]).
// Each type that changes a column is listed; every other type, a new
// one included, changes none.
#[allow(clippy::wildcard_enum_match_arm)]
pub fn fold(current: Option<&Status>, ev: &Event, now: DateTime<Utc>) -> Status {
    let mut s = current.cloned().unwrap_or_else(|| Status {
        key: ev.subject.status_key(),
        record_cid: None,
        blob_cids: Vec::new(),
        review_state: ReviewState::None,
        comment: None,
        mute_until: None,
        suspend_until: None,
        last_reviewed_by: None,
        last_reviewed_at: None,
        last_reported_at: None,
        last_appealed_at: None,
        takendown: false,
        appealed: None,
        tags: Vec::new(),
        mute_reporting_until: None,
        priority_score: 0,
        age_assurance_state: crate::model::age_assurance::UNKNOWN.to_owned(),
        age_assurance_updated_by: None,
        created_at: now,
        updated_at: now,
    });

    // review_state.
    s.review_state = match ev.kind {
        EventType::Report if ev.is_appeal() => ReviewState::Escalated,
        EventType::Report => {
            if s.review_state == ReviewState::Escalated {
                ReviewState::Escalated
            } else {
                ReviewState::Open
            }
        }
        EventType::Acknowledge | EventType::Takedown | EventType::ReverseTakedown => {
            ReviewState::Closed
        }
        EventType::Escalate => ReviewState::Escalated,
        // keep (an existing row) / none (a new row, already `None`).
        EventType::ResolveAppeal
        | EventType::Mute
        | EventType::Unmute
        | EventType::Comment
        | EventType::Tag
        | EventType::Label
        | EventType::PriorityScore
        | EventType::MuteReporter
        | EventType::UnmuteReporter
        // Ozone folds both as nothing.
        | EventType::ScheduleTakedown
        | EventType::CancelScheduledTakedown
        // An email changes no status column but
        // `updated_at`; a new row is `none`.
        | EventType::Email
        // None of these changes the review state in Ozone's fold.
        | EventType::Divert
        | EventType::AgeAssurance
        | EventType::AgeAssuranceOverride
        | EventType::AgeAssurancePurge
        | EventType::RevokeAccountCredentials
        | EventType::Account
        | EventType::Identity
        | EventType::Record => s.review_state,
    };

    // appealed: true-only clears on the answering events.
    if ev.is_appeal() {
        s.appealed = Some(true);
        s.last_appealed_at = Some(now);
    } else if ev.kind.answers_appeal() && s.appealed == Some(true) {
        s.appealed = Some(false);
    }

    if ev.kind == EventType::Report && !ev.is_appeal() {
        s.last_reported_at = Some(now);
    }

    if matches!(
        ev.kind,
        EventType::Acknowledge
            | EventType::Escalate
            | EventType::Takedown
            | EventType::ReverseTakedown
            | EventType::Mute
            | EventType::Unmute
            | EventType::Comment
            | EventType::MuteReporter
            | EventType::UnmuteReporter
    ) {
        s.last_reviewed_by = Some(ev.created_by.clone());
        s.last_reviewed_at = Some(now);
    }

    match ev.kind {
        EventType::Takedown => {
            s.takendown = true;
            // `durationInHours` 0 is permanent.
            s.suspend_until = ev.timed_hours().map(|h| now + hours(h));
        }
        EventType::ReverseTakedown => {
            s.takendown = false;
            s.suspend_until = None;
        }
        EventType::Mute => {
            s.mute_until = ev.duration_in_hours.map(|h| now + hours(h));
        }
        EventType::Unmute => s.mute_until = None,
        EventType::Comment => {
            if ev.sticky && ev.comment.is_some() {
                s.comment.clone_from(&ev.comment);
            }
        }
        EventType::Tag => {
            for t in &ev.add_tags {
                if !s.tags.contains(t) {
                    s.tags.push(t.clone());
                }
            }
            s.tags.retain(|t| !ev.remove_tags.contains(t));
        }
        // A negative duration ends in the past.
        EventType::MuteReporter => {
            s.mute_reporting_until = Some(match ev.duration_in_hours {
                Some(0) => permanent_end(),
                h => now + hours(h.unwrap_or(REPORTER_MUTE_HOURS)),
            });
        }
        EventType::UnmuteReporter => s.mute_reporting_until = None,
        EventType::PriorityScore => s.priority_score = ev.priority_score.unwrap_or(0),
        // Ozone's age-assurance fold: an attempt yields to an admin's
        // state unless it is `reset`; an attempt or override without a
        // status (a stored event read back without its purged detail)
        // changes nothing.
        EventType::AgeAssurance => {
            if let Some(a) = &ev.age_attempt {
                age::fold_state(
                    &mut s.age_assurance_state,
                    &mut s.age_assurance_updated_by,
                    age::Fold::Attempt(&a.status),
                );
            }
        }
        EventType::AgeAssuranceOverride => {
            if let Some(o) = &ev.age_override {
                age::fold_state(
                    &mut s.age_assurance_state,
                    &mut s.age_assurance_updated_by,
                    age::Fold::Override(&o.status),
                );
            }
        }
        EventType::AgeAssurancePurge => age::fold_state(
            &mut s.age_assurance_state,
            &mut s.age_assurance_updated_by,
            age::Fold::Purge,
        ),
        _ => {}
    }

    if s.record_cid.is_none() {
        s.record_cid.clone_from(&ev.subject_cid);
    }
    if !ev.blob_cids.is_empty() {
        s.blob_cids.clone_from(&ev.blob_cids);
    }

    s.updated_at = now;
    s
}
