//! What a label subject is, by Umbrae's rule (`label_subject`).

use umbrae_lexicons::{LabelSubject, label_subject};

/// Whether `uri` names an Umbrae hidden post (a `tools.umbrae.post` inside
/// an Umbrae), the only hidden record Umbrae's rules take a label on. Such a
/// subject never routes to a public identity. A subject kind a later Umbrae
/// adds is no hidden post here (fail closed).
pub fn is_hidden_post(uri: &str) -> bool {
    match label_subject(uri) {
        Some(LabelSubject::HiddenPost(_)) => true,
        Some(LabelSubject::Account(_) | LabelSubject::Record(_)) | None => false,
        Some(_) => false,
    }
}
