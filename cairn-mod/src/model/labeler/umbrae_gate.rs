//! The one question shared code asks about Umbrae labelers, in every build.
//!
//! Umbrae labelers are the `umbrae` cargo feature (`crate::private_labeler`,
//! which exists only with it). The schema and the config keys are the same
//! in every build, so a build without the feature can meet a database that
//! a build with it wrote, Umbrae labelers included. Such a build fails
//! closed: it treats an Umbrae labeler's row as absent ([`loadable`]), so
//! the registry never holds one, and nothing that reads labelers through
//! it can show, serve or route to one. It also refuses `[umbrae] enabled =
//! true` at config load (exit 78).
//!
//! Code shared by both builds asks [`is_umbrae`] or [`loadable`] here and
//! never names the feature itself.

use super::registry::Labeler;

/// Whether this build supports Umbrae labelers (the `umbrae` feature).
pub const SUPPORTED: bool = cfg!(feature = "umbrae");

/// Whether `labeler` is an Umbrae labeler.
pub fn is_umbrae(labeler: &Labeler) -> bool {
    labeler.umbrae_id.is_some()
}

/// Whether this build may load a labeler row whose `labeler.umbrae_id` is
/// `umbrae_id`: every public labeler, and an Umbrae labeler only when the
/// build supports them. A row this refuses is treated as no row at all.
pub fn loadable(umbrae_id: Option<&str>) -> bool {
    umbrae_id.is_none() || SUPPORTED
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A public labeler always loads; an Umbrae labeler only in a build
    /// with the feature.
    #[test]
    fn umbrae_rows_load_only_with_support() {
        assert!(loadable(None));
        assert_eq!(
            loadable(Some(
                "did:web:cairn.example:labeler:aaaaaaaaaaaaaaaaaaaaaaaaaa"
            )),
            cfg!(feature = "umbrae")
        );
    }
}
