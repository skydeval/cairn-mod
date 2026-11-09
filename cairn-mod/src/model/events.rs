//! The event log and the status fold, report-based appeals
//! and report reasons.
//!
//! - [`EventType`]: the eleven  event types; any other
//!   `$type` is `400 UnsupportedEvent`.
//! - [`Event`]: one event as cairn writes it, and [`Event::validate`], the
//!   checks that need no stored state (the label value character rule, a
//!   mute's required duration).
//! - [`fold()`]: the pure status fold, Ozone's rules with cairn's stated
//!   divergences.
//! - [`write_event`]: the event-write step inside an [`crate::db::OrderedTx`]
//!   (event row and audit link, fold, `tracked_account`, the author
//!   notification of).
//! - [`mod_tool`]: the `modTool` check and its stored form.
//! - [`appeal`]: the appeal checks and the `acknowledgeAccountSubjects`
//!   cascade.
//!
//! **One clock.** An event's `created_at` is the
//! transaction's one read of the database clock, taken after the chain-tip
//! lock; the fold's "now" (for `suspend_until` and `mute_until`) and every
//! `updated_at` it writes are that same value. Read-time checks
//! ([`muted_now`]) compare with the database clock too.

pub mod appeal;
mod fold;
pub mod mod_tool;
mod write;

#[cfg(test)]
mod tests;

pub use self::fold::{ReviewState, Status, fold};
pub use self::write::{
    ALREADY_TAKEN_DOWN, EventError, NOT_TAKEN_DOWN, Written, check_external_id, check_taken_down,
    is_already_taken_down, lock_for_event, muted_now, read_status, write_event,
};

use crate::error::XrpcError;
use crate::model::subject::Subject;

/// The lexicon prefix of Ozone's event `$type`s.
pub const EVENT_TYPE_PREFIX: &str = "tools.ozone.moderation.defs#";

/// The appeal reason tokens: Ozone's and the legacy
/// `com.atproto.moderation` one. Whether either is accepted at all is the
/// configured reason list's question.
pub const APPEAL_REASONS: [&str; 2] = [
    "tools.ozone.report.defs#reasonAppeal",
    "com.atproto.moderation.defs#reasonAppeal",
];

/// The characters a label value may not contain (, from Ozone's
/// `emitEvent`): space, comma, semicolon, single and double quote.
pub const LABEL_VALUE_FORBIDDEN: [char; 5] = [' ', ',', ';', '\'', '"'];

/// The  event types.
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
}

impl EventType {
    /// Every  type.
    pub const ALL: [Self; 11] = [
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
    ];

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
        }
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
    /// `400 UnsupportedEvent` for anything but the eleven  types
    ///.
    pub fn from_lexicon_type(t: &str) -> Result<Self, XrpcError> {
        t.strip_prefix(EVENT_TYPE_PREFIX)
            .and_then(Self::from_action)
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
    /// The event a cascade event answers for (
    /// `acknowledgeAccountSubjects`), stored in `meta.triggerEventId`.
    pub trigger_event_id: Option<i64>,
    /// A takedown's `policies`, stored in `meta.policies` and served from
    /// there ( adds its own chained column; these stay as written).
    pub policies: Vec<String>,
    /// `modTool`, checked ([`mod_tool::parse`]): its canonical DAG-CBOR,
    /// stored in `moderation_event.mod_tool`.
    pub mod_tool: Option<Vec<u8>>,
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
}

/// `target_services` of a label-only takedown ( S11): prism, an
/// appview, enforces it.
pub const TARGET_APPVIEW: &str = "appview";

/// The appeal columns an inbox appeal's `modEventReport` stores (
/// step 9).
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
            mod_tool: None,
            report_action: None,
            target_services: None,
            appeal: None,
        }
    }

    /// The duration that times this event out, in hours: `durationInHours`
    /// when it is positive. `0` is **permanent** (: the
    /// stock Ozone UI's Permanent takedown sends `0`), so a takedown or label
    /// with `0` gets no `suspend_until`, no `exp` and no `!suspend`, exactly
    /// as one with no duration. The stored event keeps the `0`
    /// ([`Event::duration_in_hours`]), so permanent stays distinguishable
    /// from a positive duration ( maps it to `accountTakedown`).
    pub fn timed_hours(&self) -> Option<i32> {
        self.duration_in_hours.filter(|h| *h > 0)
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

    /// Whether the write notifies the subject's author: a takedown, a
    /// reverseTakedown, or a label event that creates a value (a
    /// negation-only label event does not).
    pub fn notifies_author(&self) -> bool {
        match self.kind {
            EventType::Takedown | EventType::ReverseTakedown => true,
            EventType::Label => !self.create_label_vals.is_empty(),
            _ => false,
        }
    }

    /// The checks that need no stored state: label values (create and
    /// negate) contain none of [`LABEL_VALUE_FORBIDDEN`]; a mute
    /// carries `durationInHours` (required by the lexicon).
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
        Ok(())
    }
}
