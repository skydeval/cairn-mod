//! Authentication and roles: inbound service JWTs, the replay cache, the
//! team role ladder, outbound service auth and UI sessions.
//!
//! - [`key`]: the label and service-auth signing key file;
//! - [`jwt`]: service-auth token parsing;
//! - [`service`]: inbound service-JWT verification and the replay cache;
//! - [`roles`]: the role ladder, capabilities and the member table;
//! - [`privacy`]: what `privacy.view` hides in every event and
//!   scheduled-action view;
//! - [`outbound`]: the service JWTs cairn signs for prism and PDSes.

pub mod jwt;
pub mod key;
pub mod outbound;
pub mod privacy;
pub mod roles;
pub mod service;
