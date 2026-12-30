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
//! | a label on an Umbrae record Umbrae takes no label on (anything but an Umbrae post or repost) | `400 SubjectOutOfScope` |
//!
//! One exception ([`event_as`]): a community labeler takes down an Umbrae
//! post or repost in its own community's Umbrae, permanently, and reverses
//! that takedown. Its takedown is a `!takedown` label there, which Umbrae
//! counts as the community's takedown. A twin may ask to reverse one in a
//! community no longer listed for it too: where the label is stored, that is
//! taken only when the twin made it.
//!
//! A label on an Umbrae repost is taken here, and written only while cairn
//! holds a version of the repost that names the post it reposts
//! ([`REPOST_NOT_HELD`], checked where the label is stored).

#![deny(clippy::wildcard_enum_match_arm)]

use crate::error::XrpcError;
use crate::model::events::{Event, EventType};
use crate::model::label_values::{SUSPEND, TAKEDOWN};
use crate::model::labeler::umbrae_gate;
use crate::model::labels::identity::{LabelerKind, OUT_OF_SCOPE, kind_for_subject};
use crate::model::subject::SubjectKind;

/// The refusal text of a label on an Umbrae record Umbrae's rules take no
/// label on.
pub const UMBRAE_NOT_LABELABLE: &str =
    "Umbrae takes labels on Umbrae posts and reposts only; flag the account instead";

/// The refusal text of a label on an Umbrae repost cairn holds no version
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
/// any subject but an Umbrae one, and an Umbrae one only when Umbrae reads it
/// as an Umbrae post or repost ([`super::subject::umbrae_kind`]).
fn labelable(ev: &Event) -> bool {
    ev.subject.umbrae_uri().is_none_or(|h| {
        h.label_uri()
            .is_some_and(|u| super::subject::umbrae_kind(u).is_some())
    })
}

/// Whether the community labeler serving `community` may take down (or
/// reverse the takedown of) `ev`'s subject: an Umbrae post or repost in its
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

/// The refusal text of an Umbrae twin's event on anything but an Umbrae post
/// or repost.
pub const TWIN_UMBRAE_ONLY: &str = "the Umbrae layer moderates Umbrae posts and reposts only; \
     act on accounts and public records as the public labeler";

/// `400 SubjectOutOfScope` with [`TWIN_UMBRAE_ONLY`].
pub fn twin_umbrae_only() -> XrpcError {
    XrpcError::bad_request("SubjectOutOfScope", TWIN_UMBRAE_ONLY)
}

/// Whether an Umbrae twin may act on `ev`'s subject: an open Umbrae post or
/// repost that Umbrae takes a label on ([`super::twin::umbrae_only`]).
pub fn twin_subject(ev: &Event) -> bool {
    ev.subject
        .umbrae_uri()
        .is_some_and(|h| h.label_uri().is_some_and(super::twin::umbrae_only))
}

/// Whether an Umbrae labeler may emit `ev`. `communities` are where its
/// `!takedown` counts as the community's (a community labeler's own
/// community, or the communities listed for a twin); `twin` is whether it
/// is an Umbrae twin. As [`event`], except that a [`community_takedown`] in
/// one of `communities` is taken, as is a twin's reversal anywhere (module
/// docs), and a twin acts on Umbrae posts and
/// reposts only ([`twin_umbrae_only`]).
///
/// # Errors
///
/// The refusal of the module table.
pub fn event_as(
    ev: &Event,
    communities: &[super::community::Community],
    twin: bool,
) -> Result<(), XrpcError> {
    if twin && !twin_subject(ev) {
        return Err(twin_umbrae_only());
    }
    let reversal = twin && ev.kind == EventType::ReverseTakedown && ev.timed_hours().is_none();
    if reversal || communities.iter().any(|c| community_takedown(ev, c)) {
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
        // An open Umbrae post or repost is a moderation Umbrae labeler's to
        // act on (the Umbrae-post checks before this one refuse the rest).
        SubjectKind::Account | SubjectKind::Record(_) | SubjectKind::Umbrae(_) => {}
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
                    UMBRAE_NOT_LABELABLE,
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
