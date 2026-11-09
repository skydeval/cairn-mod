//! The inbox's model: derivations the read endpoints
//! and the producers share.
//!
//! - [`standing`]: account standing;
//! - [`appeal`]: appeal state, the window and `availableActions`.

pub mod appeal;
pub mod standing;
