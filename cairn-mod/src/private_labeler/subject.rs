//! What a label subject is, by Umbrae's rule (`label_subject`).

use umbrae_lexicons::{LabelSubject, label_subject};

use crate::model::subject::HiddenKind;

/// The hidden record `uri` names, when Umbrae's rules take a label on it: a
/// hidden post or a hidden repost (a `tools.umbrae.post` or
/// `tools.umbrae.repost` inside an Umbrae). `None` for a public subject,
/// anything else inside an Umbrae, and a subject kind a later Umbrae adds
/// (fail closed). Such a subject never routes to a public identity.
pub fn hidden_kind(uri: &str) -> Option<HiddenKind> {
    match label_subject(uri) {
        Some(LabelSubject::HiddenPost(_)) => Some(HiddenKind::Post),
        Some(LabelSubject::HiddenRepost(_)) => Some(HiddenKind::Repost),
        Some(LabelSubject::Account(_) | LabelSubject::Record(_)) | None => None,
        Some(_) => None,
    }
}

/// Whether `uri` names an Umbrae hidden post (not a repost).
pub fn is_hidden_post(uri: &str) -> bool {
    hidden_kind(uri) == Some(HiddenKind::Post)
}
