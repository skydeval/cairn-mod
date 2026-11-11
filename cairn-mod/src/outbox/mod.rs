//! The enforcement outbox: PDS takedown rows, the pusher and
//! reconcile.

pub mod own_takedown;
pub mod pusher;
pub mod release;
pub mod rename;
pub mod restore;
pub mod rows;

/// : several moderation labelers on one
/// subject.
#[cfg(test)]
mod multi_tests;
