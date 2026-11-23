//! What a label subject is, by Umbrae's rule (`label_subject`).

use umbrae_lexicons::{LabelSubject, label_subject};

/// Whether `uri` names an Umbrae hidden post (a `tools.umbrae.post` inside
/// an Umbrae). Such a subject never routes to a public identity.
pub fn is_hidden_post(uri: &str) -> bool {
    match label_subject(uri) {
        Some(LabelSubject::HiddenPost(_)) => true,
        Some(LabelSubject::Account(_) | LabelSubject::Record(_)) | None => false,
    }
}
