//! cairn-mod: an ATProto moderation service for kryphocron and public
//! communities, with Ozone-compatible APIs.
//!
//! One binary, `cairn`, with the subcommands `serve`, `migrate`, `admin …`
//! and `publish-service-record`, over one Postgres database.
//!
//! Module map, by layer:
//!
//! - process and plumbing: [`cli`], [`config`], [`db`], [`error`],
//!   [`telemetry`], [`clock`] (the process clock), [`process`] (core-dump
//!   hardening);
//! - inbound surfaces: [`xrpc`] (atproto, `tools.ozone.*` compat and
//!   `tools.cairn.*`), [`ui`] (the server-rendered web UI), [`auth`];
//! - the core model: [`model`] (subjects, the event log and status fold,
//!   labels, snapshots), and [`intake`] (a report with its snapshot);
//! - outbound: [`clients`] (prism, PDS and other upstreams), [`outbox`] (the
//!   enforcement outbox), [`relay`] (cairn's own relay log), [`media`],
//!   [`outside`] (the calls that cannot be undone: their intent rows, the
//!   blob divert, and the stop that waits for them), [`cdn`] (CDN and video
//!   invalidation after a record takedown);
//! - the decode boundary: [`decode`], the only module allowed to decode
//!   kryphocron content;
//! - background work: [`workers`];
//! - the instance's verifier and the verification index: [`verification`].

pub mod auth;
pub mod cdn;
pub mod cli;
pub mod clients;
pub mod clock;
pub mod communication;
pub mod config;
pub mod db;
pub mod decode;
pub mod error;
pub mod import;
pub mod intake;
pub mod media;
pub mod model;
pub mod outbox;
pub mod outside;
#[cfg(all(test, feature = "ozone-sandbox"))]
mod ozone_sandbox;
#[cfg(feature = "umbrae")]
pub mod private_labeler;
pub mod process;
pub mod proxy;
pub mod purge;
pub mod reindex;
pub mod relay;
pub mod stats;
#[cfg(any(test, feature = "stubs"))]
pub mod stubs;
pub mod telemetry;
#[cfg(test)]
pub mod testing;
pub mod ui;
pub mod verification;
pub mod workers;
pub mod xrpc;
