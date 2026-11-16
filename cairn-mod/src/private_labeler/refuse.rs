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

#![deny(clippy::wildcard_enum_match_arm)]

use crate::error::XrpcError;
use crate::model::events::{Event, EventType};
use crate::model::label_values::{SUSPEND, TAKEDOWN};
use crate::model::labeler::umbrae_gate;
use crate::model::labels::identity::{LabelerKind, OUT_OF_SCOPE, kind_for_subject};
use crate::model::subject::SubjectKind;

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
