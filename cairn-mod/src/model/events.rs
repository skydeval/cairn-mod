//! The event log and the status fold, report-based appeals
//! and report reasons.
//!
//! - [`EventType`]: the eleven base event types, the priority score,
//!   reporter mute and unmute,
//!   `scheduleTakedownEvent` and `cancelScheduledTakedownEvent` (logged
//!   only), the email, the divert, the three age-assurance types
//!   ([`crate::model::age_assurance`]), the credential revocation and the
//!   hosting events, all of which cairn writes
//!   ([`EventType::written_live`]); any other `$type` is `400
//!   UnsupportedEvent`.
//! - [`Event`]: one event as cairn writes it, and [`Event::validate`], the
//!   checks that need no stored state (the label value character rule, a
//!   mute's required duration).
//! - [`fold()`]: the pure status fold, Ozone's rules with cairn's
//!   deliberate divergences.
//! - [`write_event`]: the event-write step inside an [`crate::db::OrderedTx`]
//!   (event row and audit link, fold, `tracked_account`, and the
//!   inbox notifications, [`crate::model::inbox::producer`]).
//! - [`mod_tool`]: the `modTool` check and its stored form.
//! - [`appeal`]: the appeal checks and the `acknowledgeAccountSubjects`
//!   cascade.
//!
//! **One clock.** An event's `created_at` is the
//! transaction's one read of the database clock, taken after the chain-tip
//! lock; the fold's "now" (for `suspend_until` and `mute_until`) and every
//! `updated_at` it writes are that same value. Read-time checks
//! ([`muted_now`]) compare with the database clock too.

#![deny(clippy::wildcard_enum_match_arm)]

pub mod appeal;
mod fold;
pub mod mod_tool;
mod write;

#[cfg(test)]
mod tests;

pub use self::fold::{
    REPORTER_MUTE_HOURS, ReviewState, Status, fold, is_permanent_end, permanent_end,
};
pub use self::write::{
    ALREADY_TAKEN_DOWN, EventError, NOT_TAKEN_DOWN, Written, check_external_id, check_taken_down,
    is_already_taken_down, lock_for_event, muted_now, read_status, reporting_muted, write_event,
};

use chrono::{DateTime, Utc};

use crate::error::XrpcError;
use crate::model::subject::{Subject, SubjectKind};

/// The lexicon prefix of Ozone's event `$type`s.
pub const EVENT_TYPE_PREFIX: &str = "tools.ozone.moderation.defs#";

/// The appeal reason tokens: Ozone's and the legacy
/// `com.atproto.moderation` one. Whether either is accepted at all is the
/// configured reason list's question.
pub const APPEAL_REASONS: [&str; 2] = [
    "tools.ozone.report.defs#reasonAppeal",
    "com.atproto.moderation.defs#reasonAppeal",
];

/// The characters a label value may not contain (from Ozone's
/// `emitEvent`): space, comma, semicolon, single and double quote.
pub const LABEL_VALUE_FORBIDDEN: [char; 5] = [' ', ',', ';', '\'', '"'];

/// The event types cairn writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventType {
    /// `modEventReport`.
    Report,
    /// `modEventAcknowledge`.
    Acknowledge,
    /// `modEventEscalate`.
    Escalate,
    /// `modEventTakedown`.
    Takedown,
    /// `modEventReverseTakedown`.
    ReverseTakedown,
    /// `modEventResolveAppeal`.
    ResolveAppeal,
    /// `modEventMute`.
    Mute,
    /// `modEventUnmute`.
    Unmute,
    /// `modEventComment`.
    Comment,
    /// `modEventTag`.
    Tag,
    /// `modEventLabel`.
    Label,
    /// `modEventPriorityScore`.
    PriorityScore,
    /// `modEventMuteReporter`.
    MuteReporter,
    /// `modEventUnmuteReporter`.
    UnmuteReporter,
    /// `scheduleTakedownEvent`: logged only.
    ScheduleTakedown,
    /// `cancelScheduledTakedownEvent`: logged only.
    CancelScheduledTakedown,
    /// `modEventEmail`.
    Email,
    /// `modEventDivert`.
    Divert,
    /// `ageAssuranceEvent`.
    AgeAssurance,
    /// `ageAssuranceOverrideEvent`.
    AgeAssuranceOverride,
    /// `ageAssurancePurgeEvent`.
    AgeAssurancePurge,
    /// `revokeAccountCredentialsEvent`.
    RevokeAccountCredentials,
    /// `accountEvent`.
    Account,
    /// `identityEvent`.
    Identity,
    /// `recordEvent`.
    Record,
}

impl EventType {
    /// Every type the event log holds: the union of Ozone's `emitEvent`.
    pub const ALL: [Self; 25] = [
        Self::Report,
        Self::Acknowledge,
        Self::Escalate,
        Self::Takedown,
        Self::ReverseTakedown,
        Self::ResolveAppeal,
        Self::Mute,
        Self::Unmute,
        Self::Comment,
        Self::Tag,
        Self::Label,
        Self::PriorityScore,
        Self::MuteReporter,
        Self::UnmuteReporter,
        Self::ScheduleTakedown,
        Self::CancelScheduledTakedown,
        Self::Email,
        Self::Divert,
        Self::AgeAssurance,
        Self::AgeAssuranceOverride,
        Self::AgeAssurancePurge,
        Self::RevokeAccountCredentials,
        Self::Account,
        Self::Identity,
        Self::Record,
    ];

    /// Whether cairn writes events of this type from `emitEvent` and the
    /// UI: every type of [`Self::ALL`]. It is the one place where a type the
    /// log can hold but whose behaviour is not in place would be refused, so
    /// none is logged without it.
    pub fn written_live(self) -> bool {
        match self {
            Self::Report
            | Self::Acknowledge
            | Self::Escalate
            | Self::Takedown
            | Self::ReverseTakedown
            | Self::ResolveAppeal
            | Self::Mute
            | Self::Unmute
            | Self::Comment
            | Self::Tag
            | Self::Label
            | Self::PriorityScore
            | Self::MuteReporter
            | Self::UnmuteReporter
            | Self::ScheduleTakedown
            | Self::CancelScheduledTakedown
            | Self::Email
            | Self::Divert
            | Self::AgeAssurance
            | Self::AgeAssuranceOverride
            | Self::AgeAssurancePurge
            | Self::RevokeAccountCredentials
            | Self::Account
            | Self::Identity
            | Self::Record => true,
        }
    }

    /// The short name stored in `moderation_event.action`.
    pub fn action(self) -> &'static str {
        match self {
            Self::Report => "modEventReport",
            Self::Acknowledge => "modEventAcknowledge",
            Self::Escalate => "modEventEscalate",
            Self::Takedown => "modEventTakedown",
            Self::ReverseTakedown => "modEventReverseTakedown",
            Self::ResolveAppeal => "modEventResolveAppeal",
            Self::Mute => "modEventMute",
            Self::Unmute => "modEventUnmute",
            Self::Comment => "modEventComment",
            Self::Tag => "modEventTag",
            Self::Label => "modEventLabel",
            Self::PriorityScore => "modEventPriorityScore",
            Self::MuteReporter => "modEventMuteReporter",
            Self::UnmuteReporter => "modEventUnmuteReporter",
            // The lexicon's short names (they carry no `modEvent`
            // prefix there either).
            Self::ScheduleTakedown => "scheduleTakedownEvent",
            Self::CancelScheduledTakedown => "cancelScheduledTakedownEvent",
            Self::Email => "modEventEmail",
            Self::Divert => "modEventDivert",
            Self::AgeAssurance => "ageAssuranceEvent",
            Self::AgeAssuranceOverride => "ageAssuranceOverrideEvent",
            Self::AgeAssurancePurge => "ageAssurancePurgeEvent",
            Self::RevokeAccountCredentials => "revokeAccountCredentialsEvent",
            Self::Account => "accountEvent",
            Self::Identity => "identityEvent",
            Self::Record => "recordEvent",
        }
    }

    /// Whether this type stores the strike fields:
    /// takedown, reverseTakedown and email.
    pub fn carries_strikes(self) -> bool {
        matches!(self, Self::Takedown | Self::ReverseTakedown | Self::Email)
    }

    /// The type for a stored short name.
    pub fn from_action(action: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.action() == action)
    }

    /// The full lexicon `$type`, `tools.ozone.moderation.defs#<name>`.
    pub fn lexicon_type(self) -> String {
        format!("{EVENT_TYPE_PREFIX}{}", self.action())
    }

    /// The type for an `emitEvent` `$type`.
    ///
    /// # Errors
    ///
    /// `400 UnsupportedEvent` for anything but the types of [`Self::ALL`]
    /// that are [`Self::written_live`].
    pub fn from_lexicon_type(t: &str) -> Result<Self, XrpcError> {
        t.strip_prefix(EVENT_TYPE_PREFIX)
            .and_then(Self::from_action)
            .filter(|k| k.written_live())
            .ok_or_else(|| {
                XrpcError::bad_request("UnsupportedEvent", "this event type is not supported")
            })
    }

    /// Whether this type answers a pending appeal: acknowledge,
    /// takedown, reverseTakedown and resolveAppeal.
    pub fn answers_appeal(self) -> bool {
        matches!(
            self,
            Self::Acknowledge | Self::Takedown | Self::ReverseTakedown | Self::ResolveAppeal
        )
    }
}

/// One event as cairn writes it.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    /// The type.
    pub kind: EventType,
    /// The subject.
    pub subject: Subject,
    /// The subject CID (a record subject's strongRef CID).
    pub subject_cid: Option<String>,
    /// Canonical blob CIDs (`subjectBlobCids`); checked by the caller
    /// against the covered set before the write.
    pub blob_cids: Vec<String>,
    /// The creator's DID (a moderator, a reporter, or the service).
    pub created_by: String,
    /// The comment.
    pub comment: Option<String>,
    /// `modEventComment.sticky`.
    pub sticky: bool,
    /// A report's reason type.
    pub report_type: Option<String>,
    /// `durationInHours` (takedown, mute, label).
    pub duration_in_hours: Option<i32>,
    /// Label values created.
    pub create_label_vals: Vec<String>,
    /// Label values negated.
    pub negate_label_vals: Vec<String>,
    /// Tags added.
    pub add_tags: Vec<String>,
    /// Tags removed.
    pub remove_tags: Vec<String>,
    /// `externalId`.
    pub external_id: Option<String>,
    /// `acknowledgeAccountSubjects` (acknowledge and takedown; the cascade
    /// is [`appeal::acknowledge_account_subjects`], run by the caller).
    pub acknowledge_account_subjects: bool,
    /// The event a cascade event answers for
    /// (`acknowledgeAccountSubjects`), stored in `meta.triggerEventId`.
    pub trigger_event_id: Option<i64>,
    /// A takedown's or reversal's `policies`. A takedown
    /// stores Ozone's joined string `join(",")` in the chained `policies`
    /// column when the list is non-empty ([`Event::policies_joined`]); a
    /// reversal's are accepted and not stored. Rows written before the
    /// `policies` column keep theirs in `meta.policies`.
    pub policies: Vec<String>,
    /// `severityLevel` (takedown, reversal), stored when
    /// non-empty.
    pub severity_level: Option<String>,
    /// `strikeCount` (takedown, reversal), any sign, within
    /// ±[`MAX_STRIKE_COUNT`]; stored when given, 0 included.
    pub strike_count: Option<i32>,
    /// `strikeExpiresAt` (takedown, reversal); absent never expires.
    pub strike_expires_at: Option<DateTime<Utc>>,
    /// `modEventPriorityScore.score`, 0–100.
    pub priority_score: Option<i32>,
    /// A report filed while its reporter's reporting is muted: set by the
    /// report's transaction, never by a caller.
    pub reporter_muted: bool,
    /// `modTool`, checked ([`mod_tool::parse`]): its canonical DAG-CBOR,
    /// stored in `moderation_event.mod_tool`.
    pub mod_tool: Option<Vec<u8>>,
    /// A `modTool` the data model refuses, kept as sent
    /// ([`mod_tool::parse_wire`]), stored in `moderation_event.mod_tool_json`;
    /// set only when `mod_tool` is not.
    pub mod_tool_json: Option<serde_json::Value>,
    /// `reportAction`: the reports this event acts on. The
    /// timed reverser's, the cascade's and the router's events never carry
    /// one.
    pub report_action: Option<crate::model::reports::action::ReportActionSpec>,
    /// A takedown's `target_services`: set by the
    /// server from the target match before the event is inserted, never
    /// from caller input. `None` is `network` (an outbox row is written);
    /// [`TARGET_APPVIEW`] a label-only takedown.
    pub target_services: Option<String>,
    /// An inbox appeal's columns.
    pub appeal: Option<AppealColumns>,
    /// A `scheduleTakedownEvent`'s `executeAt`, `executeAfter` and
    /// `executeUntil`, each when given, at whole
    /// milliseconds; stored for that type only.
    pub schedule: ScheduleTimes,
    /// `modEventEmail.subjectLine`: required on an email,
    /// `""` kept; stored for an email only.
    pub email_subject_line: Option<String>,
    /// `modEventEmail.content`: stored only when non-empty.
    pub email_content: Option<String>,
    /// `modEventEmail.isDelivered`: the send's outcome when `content` was
    /// sent, else the caller's value (`!!isDelivered`).
    pub email_is_delivered: bool,
    /// An `ageAssuranceEvent`'s fields, stored in its detail row (required
    /// on that type, ignored on every other).
    pub age_attempt: Option<crate::model::age_assurance::Attempt>,
    /// An `ageAssuranceOverrideEvent`'s `status` and `access`, stored in
    /// `meta` (required on that type, ignored on every other).
    pub age_override: Option<crate::model::age_assurance::Override>,
    /// The moderation labeler whose case space the event belongs to
    /// (`moderation_event.labeler_id`), and whose identity
    /// signs its labels. [`crate::model::labeler::PRIMARY`] unless
    /// the caller acts for another labeler.
    pub labeler_id: i64,
    /// A divert's record of what was sent where (`meta.divertedCids` and
    /// `meta.divertService`); stored on a `modEventDivert` only.
    pub divert: Option<DivertMeta>,
    /// A hosting event's fields (`accountEvent`, `identityEvent`,
    /// `recordEvent`), stored in `meta` under Ozone's keys.
    pub hosting: Option<HostingMeta>,
    /// A takedown's `targetServices` as the caller sent it (empty: none
    /// sent): stored joined with `,` in `meta.targetServices` when
    /// non-empty, as Ozone stores it, and echoed by the event views.
    pub caller_services: Vec<String>,
}

/// A hosting event's fields, each when given, under Ozone's `meta` keys:
/// `accountEvent` `active`, `status`, `timestamp`; `identityEvent`
/// `handle`, `pdsHost`, `tombstone`, `timestamp`; `recordEvent` `op`,
/// `cid`, `timestamp`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostingMeta {
    /// `timestamp`, an atproto datetime, as given.
    pub timestamp: Option<String>,
    /// `accountEvent.active`.
    pub active: Option<bool>,
    /// `accountEvent.status`.
    pub status: Option<String>,
    /// `identityEvent.handle`.
    pub handle: Option<String>,
    /// `identityEvent.pdsHost`.
    pub pds_host: Option<String>,
    /// `identityEvent.tombstone`.
    pub tombstone: Option<bool>,
    /// `recordEvent.op`: `create`, `update` or `delete`.
    pub op: Option<String>,
    /// `recordEvent.cid`.
    pub cid: Option<String>,
}

impl HostingMeta {
    /// The `meta` entries, under Ozone's keys.
    pub fn entries(&self) -> Vec<(&'static str, serde_json::Value)> {
        let mut out = Vec::new();
        let s = |v: &Option<String>| v.clone().map(serde_json::Value::String);
        for (k, v) in [
            ("timestamp", s(&self.timestamp)),
            ("active", self.active.map(serde_json::Value::Bool)),
            ("status", s(&self.status)),
            ("handle", s(&self.handle)),
            ("pdsHost", s(&self.pds_host)),
            ("tombstone", self.tombstone.map(serde_json::Value::Bool)),
            ("op", s(&self.op)),
            ("cid", s(&self.cid)),
        ] {
            if let Some(v) = v {
                out.push((k, v));
            }
        }
        out
    }
}

/// What a live divert sent, and to which service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DivertMeta {
    /// The canonical CIDs of the blobs sent.
    pub cids: Vec<String>,
    /// The divert service's origin.
    pub service: String,
}

/// The three scheduling times of a `scheduleTakedownEvent`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScheduleTimes {
    /// `executeAt`.
    pub execute_at: Option<DateTime<Utc>>,
    /// `executeAfter`.
    pub execute_after: Option<DateTime<Utc>>,
    /// `executeUntil`.
    pub execute_until: Option<DateTime<Utc>>,
}

/// `t` truncated to whole milliseconds (Ozone's
/// `toDatetimeString` keeps milliseconds, so every incoming scheduling time
/// is compared and stored at that precision).
pub fn truncate_ms(t: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(t.timestamp_millis()).unwrap_or(t)
}

/// An email's `subjectLine` bound in bytes.
pub const MAX_EMAIL_SUBJECT_BYTES: usize = 2000;
/// An email's `content` bound in bytes (256 KiB).
pub const MAX_EMAIL_CONTENT_BYTES: usize = 256 * 1024;
/// The refusal of `content` on a subject that is not an account (Ozone's
/// message).
pub const EMAIL_REPO_ONLY: &str = "Email can only be sent to a repo subject";

/// `target_services` of a label-only takedown: prism, an
/// appview, enforces it.
pub const TARGET_APPVIEW: &str = "appview";

/// The appeal columns an inbox appeal's `modEventReport` stores.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppealColumns {
    /// The input reference's full `$type`, when an `action` was given.
    pub action_type: Option<String>,
    /// `actionRef.id`.
    pub action_id: Option<i64>,
    /// `labelRef.val`.
    pub label: Option<String>,
    /// The member who filed it, when not the subject DID.
    pub submitted_by: Option<String>,
}

impl Event {
    /// An event of `kind` on `subject` by `created_by`, with every optional
    /// field empty.
    pub fn new(kind: EventType, subject: Subject, created_by: &str) -> Self {
        Self {
            kind,
            subject,
            subject_cid: None,
            blob_cids: Vec::new(),
            created_by: created_by.to_owned(),
            comment: None,
            sticky: false,
            report_type: None,
            duration_in_hours: None,
            create_label_vals: Vec::new(),
            negate_label_vals: Vec::new(),
            add_tags: Vec::new(),
            remove_tags: Vec::new(),
            external_id: None,
            acknowledge_account_subjects: false,
            trigger_event_id: None,
            policies: Vec::new(),
            severity_level: None,
            strike_count: None,
            strike_expires_at: None,
            priority_score: None,
            reporter_muted: false,
            mod_tool: None,
            mod_tool_json: None,
            report_action: None,
            target_services: None,
            appeal: None,
            schedule: ScheduleTimes::default(),
            email_subject_line: None,
            email_content: None,
            email_is_delivered: false,
            age_attempt: None,
            age_override: None,
            labeler_id: crate::model::labeler::PRIMARY,
            divert: None,
            hosting: None,
            caller_services: Vec::new(),
        }
    }

    /// Whether this is an email that sends: `modEventEmail` with non-empty
    /// `content` (Ozone's truthiness test).
    pub fn sends_email(&self) -> bool {
        self.kind == EventType::Email
            && self.email_content.as_deref().is_some_and(|c| !c.is_empty())
    }

    /// The duration that times this event out, in hours: `durationInHours`
    /// when it is positive. `0` is **permanent** (the
    /// stock Ozone UI's Permanent takedown sends `0`), so a takedown or label
    /// with `0` gets no `suspend_until`, no `exp` and no `!suspend`, exactly
    /// as one with no duration. The stored event keeps the `0`
    /// ([`Event::duration_in_hours`]), so permanent stays distinguishable
    /// from a positive duration (the inbox maps it to `accountTakedown`).
    pub fn timed_hours(&self) -> Option<i32> {
        self.duration_in_hours.filter(|h| *h > 0)
    }

    /// The duration stored with the event and served from it: the given one,
    /// or for a reporter mute that gives none the 24 hours it lasts
    /// ([`REPORTER_MUTE_HOURS`]). A reporter mute's `0` is permanent.
    pub fn stored_hours(&self) -> Option<i32> {
        match self.duration_in_hours {
            None if self.kind == EventType::MuteReporter => Some(REPORTER_MUTE_HOURS),
            h => h,
        }
    }

    /// Whether this is an appeal report: a report whose reason is an appeal
    /// token.
    pub fn is_appeal(&self) -> bool {
        self.kind == EventType::Report
            && self
                .report_type
                .as_deref()
                .is_some_and(|r| APPEAL_REASONS.contains(&r))
    }

    /// The stored policies string: `join(",")` of a
    /// takedown's or an email's non-empty list, else `None`
    /// (a reversal's are not stored).
    pub fn policies_joined(&self) -> Option<String> {
        (matches!(self.kind, EventType::Takedown | EventType::Email) && !self.policies.is_empty())
            .then(|| self.policies.join(","))
    }

    /// The checks that need no stored state: label values (create and
    /// negate) contain none of [`LABEL_VALUE_FORBIDDEN`]; a mute
    /// carries `durationInHours` (required by the lexicon); the strike
    /// bounds: at most [`MAX_POLICIES`] policies, each policy and
    /// the severity at most [`MAX_POLICY_BYTES`] bytes with no U+0000, a
    /// strike count within ±[`MAX_STRIKE_COUNT`]; a priority score event's
    /// `score` present and 0–100; `durationInHours` within
    /// ±[`MAX_DURATION_HOURS`]; each added tag at most [`MAX_TAG_BYTES`]
    /// bytes, and no added or removed one holding U+0000.
    ///
    /// # Errors
    ///
    /// `400 InvalidRequest`.
    pub fn validate(&self) -> Result<(), XrpcError> {
        for v in self.create_label_vals.iter().chain(&self.negate_label_vals) {
            if v.contains(LABEL_VALUE_FORBIDDEN) {
                return Err(XrpcError::invalid_request(
                    "label values may not contain spaces, commas, semicolons or quotes",
                ));
            }
        }
        if self.kind == EventType::Mute && self.duration_in_hours.is_none() {
            return Err(XrpcError::invalid_request("a mute needs durationInHours"));
        }
        if self
            .duration_in_hours
            .is_some_and(|h| h.unsigned_abs() > MAX_DURATION_HOURS.unsigned_abs())
        {
            return Err(XrpcError::invalid_request(
                "durationInHours may be at most 8760000 (1000 years)",
            ));
        }
        if self.add_tags.iter().any(|t| t.len() > MAX_TAG_BYTES)
            || self
                .add_tags
                .iter()
                .chain(&self.remove_tags)
                .any(|t| t.contains('\0'))
        {
            return Err(XrpcError::invalid_request(
                "a tag may hold at most 2000 bytes and no U+0000",
            ));
        }
        if self.policies.len() > MAX_POLICIES {
            return Err(XrpcError::invalid_request("at most 5 policies"));
        }
        let bad = |s: &str| s.len() > MAX_POLICY_BYTES || s.contains('\0');
        if self.policies.iter().any(|p| bad(p)) {
            return Err(XrpcError::invalid_request(
                "a policy may hold at most 2000 bytes and no U+0000",
            ));
        }
        if self.severity_level.as_deref().is_some_and(bad) {
            return Err(XrpcError::invalid_request(
                "severityLevel may hold at most 2000 bytes and no U+0000",
            ));
        }
        if self
            .strike_count
            .is_some_and(|n| n.unsigned_abs() > MAX_STRIKE_COUNT.unsigned_abs())
        {
            return Err(XrpcError::invalid_request(
                "strikeCount must be between -1000000 and 1000000",
            ));
        }
        if self.kind == EventType::Email {
            self.validate_email()?;
        }
        if matches!(
            self.kind,
            EventType::AgeAssurance
                | EventType::AgeAssuranceOverride
                | EventType::AgeAssurancePurge
        ) {
            self.validate_age_assurance()?;
        }
        if self.kind == EventType::PriorityScore {
            match self.priority_score {
                Some(s) if (0..=100).contains(&s) => {}
                Some(_) => {
                    return Err(XrpcError::invalid_request(
                        "score must be between 0 and 100",
                    ));
                }
                None => {
                    return Err(XrpcError::invalid_request(
                        "a priority score event needs score",
                    ));
                }
            }
        }
        Ok(())
    }

    /// An age-assurance event: an account subject, judged by the input's
    /// kind (Ozone's `subject.isRepo()`); an attempt's `status`,
    /// `createdAt` and `attemptId` and an override's `status` present; an
    /// override's and a purge's `comment` non-empty (the lexicon's
    /// `minLength: 1`); no U+0000 in any field.
    fn validate_age_assurance(&self) -> Result<(), XrpcError> {
        use crate::model::age_assurance::INVALID_SUBJECT;
        if !matches!(self.subject.kind(), SubjectKind::Account) {
            return Err(XrpcError::invalid_request(INVALID_SUBJECT));
        }
        let commented = self.comment.as_deref().is_some_and(|c| !c.is_empty());
        match self.kind {
            EventType::AgeAssurance => match &self.age_attempt {
                Some(a) => a.check(),
                None => Err(XrpcError::invalid_request(
                    "an age-assurance event needs status, createdAt and attemptId",
                )),
            },
            EventType::AgeAssuranceOverride => {
                let Some(o) = &self.age_override else {
                    return Err(XrpcError::invalid_request("an override needs status"));
                };
                if !commented {
                    return Err(XrpcError::invalid_request("an override needs a comment"));
                }
                o.check()
            }
            EventType::AgeAssurancePurge if !commented => {
                Err(XrpcError::invalid_request("a purge needs a comment"))
            }
            EventType::AgeAssurancePurge
            | EventType::Report
            | EventType::Acknowledge
            | EventType::Escalate
            | EventType::Takedown
            | EventType::ReverseTakedown
            | EventType::ResolveAppeal
            | EventType::Mute
            | EventType::Unmute
            | EventType::Comment
            | EventType::Tag
            | EventType::Label
            | EventType::PriorityScore
            | EventType::MuteReporter
            | EventType::UnmuteReporter
            | EventType::ScheduleTakedown
            | EventType::CancelScheduledTakedown
            | EventType::Email
            | EventType::Divert
            | EventType::RevokeAccountCredentials
            | EventType::Account
            | EventType::Identity
            | EventType::Record => Ok(()),
        }
    }

    /// `subjectLine` present (may be empty), at most
    /// [`MAX_EMAIL_SUBJECT_BYTES`]; `content` at most
    /// [`MAX_EMAIL_CONTENT_BYTES`]; neither holding U+0000; non-empty
    /// `content` only on an account subject. Each refusal names the field,
    /// never its value.
    fn validate_email(&self) -> Result<(), XrpcError> {
        let Some(subject_line) = self.email_subject_line.as_deref() else {
            return Err(XrpcError::invalid_request("an email needs subjectLine"));
        };
        if subject_line.len() > MAX_EMAIL_SUBJECT_BYTES || subject_line.contains('\0') {
            return Err(XrpcError::invalid_request(
                "subjectLine may hold at most 2000 bytes and no U+0000",
            ));
        }
        if let Some(c) = self.email_content.as_deref()
            && (c.len() > MAX_EMAIL_CONTENT_BYTES || c.contains('\0'))
        {
            return Err(XrpcError::invalid_request(
                "content may hold at most 262144 bytes and no U+0000",
            ));
        }
        // Judged by the input's kind: a message with an empty id, stored as
        // the account's, is still not a repo subject.
        if self.sends_email() && !matches!(self.subject.kind(), SubjectKind::Account) {
            return Err(XrpcError::invalid_request(EMAIL_REPO_ONLY));
        }
        Ok(())
    }
}

/// At most this many `policies` on an event (Ozone's).
pub const MAX_POLICIES: usize = 5;
/// A policy or severity string's bound in bytes.
pub const MAX_POLICY_BYTES: usize = 2000;
/// An added tag's bound in bytes.
pub const MAX_TAG_BYTES: usize = 2000;
/// The longest `durationInHours`, 1000 years: the end it sets, a label's
/// signed `exp` among them, keeps the four-digit year a datetime needs. The
/// bound holds below zero too, where a tag's or a reporter mute's duration
/// may lie.
pub const MAX_DURATION_HOURS: i32 = 8_760_000;
/// A strike count's bound either side of zero.
pub const MAX_STRIKE_COUNT: i32 = 1_000_000;
