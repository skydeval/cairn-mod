//! What a label subject is, by Umbrae's rule (`label_subject`).

use umbrae_lexicons::{LabelSubject, label_subject};

use crate::model::subject::UmbraeKind;

/// The Umbrae record `uri` names, when Umbrae's rules take a label on it: an
/// Umbrae post or an Umbrae repost (a `tools.umbrae.post` or
/// `tools.umbrae.repost` inside an Umbrae). `None` for a public subject,
/// anything else inside an Umbrae, and a subject kind a later Umbrae adds
/// (fail closed). Such a subject never routes to a public identity.
pub fn umbrae_kind(uri: &str) -> Option<UmbraeKind> {
    match label_subject(uri) {
        Some(LabelSubject::HiddenPost(_)) => Some(UmbraeKind::Post),
        Some(LabelSubject::HiddenRepost(_)) => Some(UmbraeKind::Repost),
        Some(LabelSubject::Account(_) | LabelSubject::Record(_)) | None => None,
        Some(_) => None,
    }
}

/// Whether `uri` names an Umbrae post (not a repost).
pub fn is_umbrae_post(uri: &str) -> bool {
    umbrae_kind(uri) == Some(UmbraeKind::Post)
}
