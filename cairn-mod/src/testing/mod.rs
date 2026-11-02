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

/// The URL of the test's own database (the one `pool` connects to), for code
/// that opens its own connections.
pub async fn db_url(pool: &sqlx::PgPool) -> String {
    let db: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(pool)
        .await
        .expect("current_database");
    let mut url = url::Url::parse(&std::env::var("DATABASE_URL").expect("DATABASE_URL"))
        .expect("DATABASE_URL is a URL");
    url.set_path(&db);
    url.to_string()
}

/// A minimal valid config whose database is `url` and signing key file
/// `key_path`, plus `extra` TOML appended (sections not in the base).
pub fn config_with(url: &str, key_path: &str, extra: &str) -> crate::config::Loaded {
    let text = format!(
        r#"
[service]
did = "did:web:mod.example"
public_url = "https://mod.example"
signing_key_path = "{key_path}"
[prism]
did = "did:web:prism.example"
[ui]
oauth_key_path = "/etc/cairn/oauth.key"
{extra}
"#
    );
    let url = url.to_owned();
    crate::config::load(&text, &|n| (n == "CAIRN_DATABASE_URL").then(|| url.clone()))
        .expect("test config loads")
}
