//! Running a test with the application host's clock skewed against the
//! database server's (the one-clock rule).
//!
//! [`run_skewed`] starts a fresh copy of the test binary running one
//! `#[ignore]`d child test, with `libfaketime` preloaded so that the child's
//! wall clock (`SystemTime`, `chrono::Utc::now`) is offset from the real
//! one; the monotonic clock is left alone so the async runtime's timers
//! behave. The database server's `clock_timestamp()` is not affected. The
//! child first calls [`assert_skewed`], so a run where the preload did not
//! take effect fails instead of passing on an unskewed clock.
//!
//! `CAIRN_FAKETIME_LIB` names the library (`libfaketimeMT.so.1`). A run
//! without it fails.

use std::process::Command;

use chrono::{DateTime, Utc};
use sqlx::PgPool;

/// Set in the child: the database URL to use.
pub const DB_ENV: &str = "CAIRN_SKEW_DB";
/// Set in the child: the expected skew in seconds (signed).
pub const OFFSET_ENV: &str = "CAIRN_SKEW_OFFSET_SECS";
/// The line a child prints when its checks passed.
pub const OK_MARK: &str = "CAIRN_SKEW_OK";

/// The two skews the skewed-clock tests run: 5 minutes ahead and 5 minutes
/// behind.
pub const SKEWS: [i64; 2] = [300, -300];

/// Run the child test `test_path` (its full path in the test binary) with
/// the wall clock offset by `offset_secs`, against the database `db_url`.
/// Panics unless the child exits 0 and printed [`OK_MARK`].
pub fn run_skewed(test_path: &str, offset_secs: i64, db_url: &str) {
    let lib = std::env::var("CAIRN_FAKETIME_LIB")
        .expect("CAIRN_FAKETIME_LIB names libfaketime (see docs/architecture.md)");
    assert!(
        std::path::Path::new(&lib).exists(),
        "libfaketime missing at {lib}"
    );
    let out = Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "--ignored",
            "--exact",
            test_path,
            "--nocapture",
            "--test-threads=1",
        ])
        .env("LD_PRELOAD", &lib)
        .env("FAKETIME", format!("{offset_secs:+}"))
        .env("FAKETIME_DONT_FAKE_MONOTONIC", "1")
        .env(DB_ENV, db_url)
        .env(OFFSET_ENV, offset_secs.to_string())
        .output()
        .expect("run the skewed child");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains(OK_MARK),
        "skewed child {test_path} ({offset_secs:+} s) failed: {:?}\n--- stdout\n{stdout}\n--- stderr\n{stderr}",
        out.status.code()
    );
}

/// In a child: the database to use and the expected skew, or `None` when
/// the test runs on its own (not started by [`run_skewed`]).
pub fn child_env() -> Option<(String, i64)> {
    let db = std::env::var(DB_ENV).ok()?;
    let offset = std::env::var(OFFSET_ENV).ok()?.parse().ok()?;
    Some((db, offset))
}

/// In a child: the database server's clock now.
pub async fn db_clock(pool: &PgPool) -> DateTime<Utc> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await
        .expect("clock_timestamp")
}

/// In a child: the process clock really is skewed by about `offset_secs`
/// against the database clock (within 60 s), so the test that follows runs
/// on a skewed host.
pub async fn assert_skewed(pool: &PgPool, offset_secs: i64) {
    let db = db_clock(pool).await;
    let app = Utc::now();
    let skew = (app - db).num_seconds();
    assert!(
        (skew - offset_secs).abs() < 60,
        "the process clock is skewed {skew} s against the database, expected {offset_secs}"
    );
}

/// In a child: `t` came from the database clock, not the skewed process
/// clock: it lies between two database clock reads `before` and `after`, and
/// is at least four minutes from the process clock's view of that moment.
pub fn assert_db_time(t: DateTime<Utc>, before: DateTime<Utc>, after: DateTime<Utc>) {
    assert!(
        before <= t && t <= after,
        "{t} is not between the database clock reads {before} and {after}"
    );
    let app = Utc::now();
    assert!(
        (app - t).num_seconds().abs() >= 240,
        "{t} is within 4 minutes of the skewed process clock {app}"
    );
}

/// In a child: print the success mark.
pub fn ok() {
    println!("{OK_MARK}");
}
