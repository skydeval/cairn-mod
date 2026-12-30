//! cairn-mod: a moderation platform for the AT Protocol.
//!
//! This crate is an application, not a library meant for reuse: install the
//! `cairn` binary (`cargo install cairn-mod`) or use the container image, and
//! see the README for setup. The modules below are documented for
//! contributors; their API can change in any release.
//!
//! One binary, `cairn`, with the subcommands `serve`, `migrate`, `admin …`
//! and `publish-service-record`, over one Postgres database.
//!
//! Module map, by layer:
//!
//! - process and plumbing: [`cli`], [`config`], [`db`], [`error`],
//!   [`telemetry`], [`clock`] (the process clock), [`process`] (core-dump
//!   hardening), [`visitor`] (a request's address, for shared-out limits);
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
#[cfg(feature = "umbrae")]
pub mod umbrae_labeler;
pub mod verification;
pub mod visitor;
pub mod workers;
pub mod xrpc;
