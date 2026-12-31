//! The core model: what cairn moderates and what it records about
//! it. Nothing here makes a network call; upstream reads come in through the
//! traits the [`crate::clients`] implement.

pub mod age_assurance;
pub mod autotag;
pub mod cid;
pub mod context;
pub mod custom_actions;
pub mod events;
pub mod expiring_tags;
pub mod hosting;
pub mod inbox;
pub mod label_values;
pub mod labeler;
pub mod labels;
pub mod no_action;
pub mod opened;
pub mod openings;
pub mod protected_tags;
pub mod queues;
pub mod reasons;
pub mod record;
pub mod report_closure;
pub mod reports;
pub mod safelink;
pub mod scheduled;
pub mod scope;
pub mod sets;
pub mod settings;
pub mod snapshot;
pub mod strikes;
pub mod subject;
pub mod team;
pub mod text;
