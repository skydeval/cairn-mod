//! Umbrae labelers: labelers with no network presence, whose labels and
//! records exist only between cairn, prism and Horizon.
//!
//! This module exists only with the `umbrae` cargo feature. Code shared with
//! the default build asks [`crate::model::labeler::umbrae_gate`] whether a
//! labeler is an Umbrae labeler, and never names this module outside a
//! `#[cfg(feature = "umbrae")]` item.
//!
//! An Umbrae labeler's records are Umbrae's own labeler record types, built
//! here ([`records`]), converted to Umbrae's data model ([`lex::to_drisl`]),
//! and checked with Umbrae's rules before anything stores them
//! ([`check::check`]). cairn's own reads of its labels use Umbrae's
//! current-label rule ([`labels`]). Every write of one is in [`store`],
//! under the chain-tip lock, and the settings saves (profile, audiences) in
//! [`settings`]; what an Umbrae labeler refuses is in [`refuse`]. Umbrae's
//! reading of the Umbrae posts and reposts cairn reads from prism is in
//! [`hidden`]. A community labeler, serving one Umbrae community, is in
//! [`community`], and its labels' second home in the community's own
//! Umbrae, written through the labeler account's kept session, in
//! [`in_space`]. A moderation labeler's Umbrae twin, an Umbrae labeler whose
//! Umbrae id is its parent's public DID, is in [`twin`].
//!
//! The Umbrae crates are `umbrae`, `umbrae_core` and `umbrae_lexicons`. No
//! cairn module is named `umbrae`, so a path never resolves two ways.

pub mod check;
pub mod community;
pub mod hidden;
pub mod in_space;
pub mod labels;
pub mod lex;
pub mod records;
pub mod refuse;
pub mod settings;
pub mod store;
pub mod subject;
pub mod twin;

#[cfg(test)]
mod flow_tests;
#[cfg(test)]
mod in_space_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod twin_tests;
