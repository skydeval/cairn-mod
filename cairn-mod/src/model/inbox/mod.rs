//! The inbox's model: derivations the read endpoints
//! and the producers share.
//!
//! - [`standing`]: account standing;
//! - [`appeal`]: appeal state, the window and `availableActions`;
//! - [`action`]: the public action vocabulary;
//! - [`store`]: the notification log's writer;
//! - [`producer`]: the notification producers;
//! - [`push`]: the queue a push worker collects;
//! - [`start`]: the inbox start time.

pub mod action;
pub mod appeal;
pub mod inbox_appeal;
pub mod policies;
pub mod producer;
pub mod push;
pub mod standing;
pub mod start;
pub mod store;

#[cfg(test)]
mod one_clock_tests;
