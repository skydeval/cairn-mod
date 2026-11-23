//! `cairn import ozone`: reading an Ozone database into cairn.
//!
//! - [`run`]: a run's steps in order, the instance lock across them, and
//!   the watch beside the import task.
//! - [`target`]: the target database's URL, the target-is-source test, the
//!   emptiness test and the server checks.
//! - [`source`]: the source's connections, catalog, `SHARE` locks, snapshot
//!   and reads.
//! - [`watch`]: the liveness watch and the pre-commit check.
//! - [`refusal`]: every refusal, its name and its exit code.
//! - [`env`](mod@env): Ozone's env file.
//! - [`marker`]: a crashed run's files marker, and which of its files are
//!   that run's own.
//! - [`version`]: the Ozone migration names the import knows, in the order
//!   Ozone runs them, and a source's version.
//! - [`setup`]: the identity, key and configuration steps end to end, over
//!   [`generate`] (the env mapped and the generated `cairn.toml`),
//!   [`identity`] (the DID document, the twin, the owner) and [`files`]
//!   (the files a run creates, under its marker).
//! - [`item`]: the report's items.

pub mod columns;
pub mod env;
pub mod files;
pub mod generate;
pub mod identity;
pub mod item;
pub mod items;
pub mod kinds;
pub mod map;
pub mod marker;
pub mod nulls;
pub mod read;
pub mod refusal;
pub mod run;
pub mod setup;
pub mod source;
pub mod target;
pub mod version;
pub mod watch;
pub mod write;

#[cfg(test)]
mod tests;
