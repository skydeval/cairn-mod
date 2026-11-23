//! What an Umbrae labeler refuses, whatever the caller's permissions.
//!
//! An Umbrae labeler takes nothing down (it flags to a public labeler
//! instead), sends no email, and has no chat, age-assurance or verification
//! surface. [`event`] is checked at `Intake::emit`'s first step, before any
//! read, lock or outside call:
//!
//! | Event | Answer |
//! |---|---|
//! | a takedown, its reversal, scheduling or cancelling one, a divert, a credential revocation, a `!takedown` or `!suspend` value | `400 UmbraeLabelerCannotTakeDown` |
//! | an email | `400 UmbraeLabelerNoEmail` |
//! | age assurance; any event on a conversation or message | `400 UmbraeLabelerUnsupported` |
//! | any event on a `tools.kryphocron.*` record | `400 SubjectOutOfScope` |
//! | a label on a hidden repost (Umbrae labels hidden posts only) | `400 SubjectOutOfScope` |

#![deny(clippy::wildcard_enum_match_arm)]

use crate::error::XrpcError;
use crate::model::events::{Event, EventType};
use crate::model::label_values::{SUSPEND, TAKEDOWN};
use crate::model::labeler::umbrae_gate;
use crate::model::labels::identity::{LabelerKind, OUT_OF_SCOPE, kind_for_subject};
use crate::model::subject::SubjectKind;

/// The refusal text of a label on a hidden record Umbrae's rules take no
/// label on (a hidden repost, today).
pub const HIDDEN_NOT_LABELABLE: &str =
    "Umbrae takes labels on hidden posts only; label the post itself or flag the account";

/// Whether a label event's subject is one Umbrae's rules take a label on:
/// any subject but a hidden one, and a hidden one only when Umbrae reads it
/// as a hidden post ([`super::subject::is_hidden_post`]), so a repost's
/// label is refused here rather than failing the record check.
fn labelable(ev: &Event) -> bool {
    ev.subject
        .hidden_uri()
        .is_none_or(|h| h.label_uri().is_some_and(super::subject::is_hidden_post))
}

/// Whether an Umbrae labeler may emit `ev`.
///
/// # Errors
///
/// The refusal of the module table.
pub fn event(ev: &Event) -> Result<(), XrpcError> {
    match ev.subject.kind() {
        SubjectKind::Message { .. } | SubjectKind::Convo { .. } => {
            return Err(umbrae_gate::unsupported());
        }
        // An open hidden post is a moderation Umbrae labeler's to act on
        // (the hidden-post checks before this one refuse the rest).
        SubjectKind::Account | SubjectKind::Record(_) | SubjectKind::Hidden(_) => {}
    }
    if kind_for_subject(&ev.subject) == LabelerKind::Private {
        return Err(XrpcError::bad_request("SubjectOutOfScope", OUT_OF_SCOPE));
    }
    match ev.kind {
        EventType::Takedown
        | EventType::ReverseTakedown
        | EventType::ScheduleTakedown
        | EventType::CancelScheduledTakedown
        | EventType::Divert
        | EventType::RevokeAccountCredentials => Err(umbrae_gate::cannot_take_down()),
        EventType::Email => Err(umbrae_gate::no_email()),
        EventType::AgeAssurance
        | EventType::AgeAssuranceOverride
        | EventType::AgeAssurancePurge => Err(umbrae_gate::unsupported()),
        EventType::Label => {
            let takedown = ev
                .create_label_vals
                .iter()
                .chain(&ev.negate_label_vals)
                .any(|v| v == TAKEDOWN || v == SUSPEND);
            if takedown {
                Err(umbrae_gate::cannot_take_down())
            } else if !labelable(ev) {
                Err(XrpcError::bad_request(
                    "SubjectOutOfScope",
                    HIDDEN_NOT_LABELABLE,
                ))
            } else {
                Ok(())
            }
        }
        EventType::Report
        | EventType::Acknowledge
        | EventType::Escalate
        | EventType::Comment
        | EventType::Tag
        | EventType::Mute
        | EventType::Unmute
        | EventType::MuteReporter
        | EventType::UnmuteReporter
        | EventType::PriorityScore
        | EventType::ResolveAppeal
        | EventType::Account
        | EventType::Identity
        | EventType::Record => Ok(()),
    }
}
