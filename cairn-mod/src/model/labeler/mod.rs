//! Labelers as database rows.
//!
//! - **The registry** ([`registry::Registry`]): every labeler, its
//!   identities, active keys, definitions and reasons, read into an
//!   in-process cache. A change commits and sends `NOTIFY
//!   cairn_labeler_config` ([`CONFIG_CHANNEL`], [`notify`]) in its
//!   transaction; `cairn serve` reloads that labeler's entry on the label
//!   sequencer's existing `LISTEN` connection, so no restart is needed.
//!   Readers hold a [`Live`] slot of a labeler's entry, which a reload
//!   replaces in place.
//! - **Definitions and reasons** are rows per labeler: `[labels]
//!   definitions_file` and `[reports] reasons_file` are read once, as the
//!   primary's import source, and ignored afterwards
//!   (`labeler_config_superseded`, [`store`]).
//! - **The first start** after the migration imports labeler 1 from
//!   `[service]` and `[kryphocron_labeler]`, then backfills the shared tables
//!   ([`import`]).
//! - **Keys**: the key directory, its sidecars, generation and the
//!   operator's remedies ([`keys`]), and the key ring every label write
//!   signs through, with each identity's unable-to-sign verdict
//!   ([`keyring`]).
//! - **Publishing**: the records each identity publishes, their
//!   read-back, drift and the publish plan ([`publish`]); each identity's
//!   profile ([`profile`]); the Locus trust link ([`locus`]) and the
//!   writes it makes for a managed account ([`managed`]).

pub mod account;
pub mod account_delete;
pub mod import;
pub mod keyring;
pub mod keys;
pub mod lifecycle;
pub mod linked_locus;
pub mod locus;
pub mod managed;
pub mod profile;
pub mod publish;
pub mod registry;
pub mod reporting;
pub mod setup;
pub mod store;
pub mod umbrae_gate;

use std::sync::{Arc, PoisonError, RwLock};

use sqlx::PgConnection;

pub use self::registry::Registry;

/// The `NOTIFY` channel of a committed labeler change; the payload is the
/// labeler id.
pub const CONFIG_CHANNEL: &str = "cairn_labeler_config";

/// The `NOTIFY` channel of a committed change to a published record's row
/// (`labeler_publish`: a publish, an unpublish, a read-back); the payload is
/// the identity id. It reloads nothing: it tells the registry's
/// [`Registry::changes`] receivers (the drift in the status header).
pub const PUBLISH_CHANNEL: &str = "cairn_labeler_publish";

/// The primary labeler's id.
pub const PRIMARY: i64 = 1;

/// The `service_state` key set once the first start's backfill has finished.
pub const BACKFILLED_KEY: &str = "labelers_backfilled";

/// The log event of a TOML setting the database has replaced.
pub const SUPERSEDED_EVENT: &str = "labeler_config_superseded";

/// A value a reload can replace while readers hold it: each [`Live::get`]
/// sees the latest one. Cloning shares the slot.
#[derive(Debug)]
pub struct Live<T>(Arc<RwLock<Arc<T>>>);

impl<T> Clone for Live<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> Live<T> {
    /// A slot holding `value`.
    pub fn new(value: T) -> Self {
        Self::from_arc(Arc::new(value))
    }

    /// A slot holding the shared `value`.
    pub fn from_arc(value: Arc<T>) -> Self {
        Self(Arc::new(RwLock::new(value)))
    }

    /// The current value.
    pub fn get(&self) -> Arc<T> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Replace the value for every holder of the slot.
    pub fn set(&self, value: Arc<T>) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = value;
    }
}

impl<T> From<T> for Live<T> {
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

/// Send the registry's change notification for `labeler_id` inside the
/// writing transaction: Postgres delivers it on commit, and not at all on a
/// rollback.
///
/// # Errors
///
/// A database error.
pub async fn notify(conn: &mut PgConnection, labeler_id: i64) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(CONFIG_CHANNEL)
        .bind(labeler_id.to_string())
        .execute(conn)
        .await?;
    Ok(())
}

/// Send [`PUBLISH_CHANNEL`] for identity `identity_id` on `conn` (inside the
/// writing transaction, if there is one).
///
/// # Errors
///
/// A database error.
pub async fn notify_publish(conn: &mut PgConnection, identity_id: i64) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(PUBLISH_CHANNEL)
        .bind(identity_id.to_string())
        .execute(conn)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests;
