//! The test harness (test builds only).
//!
//! - **Database.** Tests that need Postgres use `#[sqlx::test]`: each gets a
//!   fresh database in the scratch Postgres named by `DATABASE_URL`
//!   (`scripts/the build host.sh` sets it), with the migrations applied unless the
//!   test says `migrations = false`.
//! - **Rows.** [`fixtures`] inserts raw subjects' events, stored versions and
//!   outbox rows.
//! - **Clock.** [`crate::clock::ManualClock`] stands in for the process
//!   clock; it can be advanced, set and skewed.
//! - **Upstreams.** [`stub::StubServer`] is an HTTP server on a loopback
//!   port that answers from a script and logs every request.

pub mod fixtures;
pub mod stub;

pub use self::fixtures::{EventFixture, OutboxFixture, TestSubject, VersionFixture};
pub use self::stub::{Recorded, Reply, StubServer};
