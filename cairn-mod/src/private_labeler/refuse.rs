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
//! | a label on a hidden record Umbrae takes no label on (anything but a hidden post or repost) | `400 SubjectOutOfScope` |
//!
//! One exception ([`event_as`]): a community labeler takes down a hidden
//! post or repost in its own community's Umbrae, permanently, and reverses
//! that takedown. Its takedown is a `!takedown` label there, which Umbrae
//! counts as the community's takedown.
//!
//! A label on a hidden repost is taken here, and written only while cairn
//! holds a version of the repost that names the post it reposts
//! ([`REPOST_NOT_HELD`], checked where the label is stored).

#![deny(clippy::wildcard_enum_match_arm)]

use crate::error::XrpcError;
use crate::model::events::{Event, EventType};
use crate::model::label_values::{SUSPEND, TAKEDOWN};
use crate::model::labeler::umbrae_gate;
use crate::model::labels::identity::{LabelerKind, OUT_OF_SCOPE, kind_for_subject};
use crate::model::subject::SubjectKind;

/// The refusal text of a label on a hidden record Umbrae's rules take no
/// label on.
pub const HIDDEN_NOT_LABELABLE: &str =
    "Umbrae takes labels on hidden posts and reposts only; flag the account instead";

/// The refusal text of a label on a hidden repost cairn holds no version
/// of: without one it can't name the reposted post, and a label on a repost
/// is shown only to people who may see that post too.
pub const REPOST_NOT_HELD: &str = "cairn holds no version of this repost yet, so its label \
     could not be shown to anyone; label the reposted post, or flag the account";

/// `400 SubjectOutOfScope` with [`REPOST_NOT_HELD`].
pub fn repost_not_held() -> XrpcError {
    XrpcError::bad_request("SubjectOutOfScope", REPOST_NOT_HELD)
}

/// The refusal text of a write under a community labeler's policy that fails
/// Umbrae's check.
pub const POLICY_REFUSED: &str = "this community labeler's Umbrae policy fails Umbrae's check, \
     so nothing is written; nothing reaches the community's app until it passes";

/// `400 UmbraeLabelerPolicy` with [`POLICY_REFUSED`].
pub fn policy_refused() -> XrpcError {
    XrpcError::bad_request("UmbraeLabelerPolicy", POLICY_REFUSED)
}

/// Whether a label event's subject is one Umbrae's rules take a label on:
/// any subject but a hidden one, and a hidden one only when Umbrae reads it
/// as a hidden post or repost ([`super::subject::hidden_kind`]).
fn labelable(ev: &Event) -> bool {
    ev.subject.hidden_uri().is_none_or(|h| {
        h.label_uri()
            .is_some_and(|u| super::subject::hidden_kind(u).is_some())
    })
}

/// Whether the community labeler serving `community` may take down (or
/// reverse the takedown of) `ev`'s subject: a hidden post or repost in its
/// community's Umbrae, permanently (no duration). Its takedown is its
/// `!takedown` label there, which Umbrae counts as the community's.
pub fn community_takedown(ev: &Event, community: &super::community::Community) -> bool {
    matches!(ev.kind, EventType::Takedown | EventType::ReverseTakedown)
        && ev.timed_hours().is_none()
        && ev
            .subject
            .label_target()
            .is_some_and(|u| super::in_space::home(&u, community).is_some())
}

/// Whether an Umbrae labeler may emit `ev`, `community` being the community
/// it serves when it is a community labeler: as [`event`], except that a
/// community labeler's [`community_takedown`] is taken.
///
/// # Errors
///
/// The refusal of the module table.
pub fn event_as(
    ev: &Event,
    community: Option<&super::community::Community>,
) -> Result<(), XrpcError> {
    if community.is_some_and(|c| community_takedown(ev, c)) {
        if kind_for_subject(&ev.subject) == LabelerKind::Kryphocron {
            return Err(XrpcError::bad_request("SubjectOutOfScope", OUT_OF_SCOPE));
        }
        return Ok(());
    }
    event(ev)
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
        // An open hidden post or repost is a moderation Umbrae labeler's to
        // act on (the hidden-post checks before this one refuse the rest).
        SubjectKind::Account | SubjectKind::Record(_) | SubjectKind::Hidden(_) => {}
    }
    if kind_for_subject(&ev.subject) == LabelerKind::Kryphocron {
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
