//! The test harness (test builds only).
//!
//! - **Database.** Tests that need Postgres use [`cairn_test`]: each gets a
//!   fresh database in the scratch Postgres named by `DATABASE_URL`
//!   (see "Building and testing" in `docs/architecture.md`), cloned from a
//!   migrated template, or empty when the test says `migrations = false`
//!   ([`db`]).
//! - **Rows.** [`fixtures`] inserts raw subjects' events, stored versions and
//!   outbox rows.
//! - **Clock.** [`crate::clock::ManualClock`] stands in for the process
//!   clock; it can be advanced, set and skewed.
//! - **Upstreams.** [`stub::StubServer`] is an HTTP server on a loopback
//!   port that answers from a script and logs every request.
//! - **Relays and identity.** [`relay_stub::RelayStub`] serves scripted
//!   `subscribeRepos` frames (genuine ones come from
//!   `crate::relay::signed_repo`); [`identity::Identity`] is a PLC directory
//!   and a `did:web` host with a resolver over them, which makes an author's
//!   document current without the consumer fetching.
//! - **Skewed host clock.** [`skew::run_skewed`] runs a child test with the
//!   process's wall clock offset from the database server's.
//! - **Logs.** [`log_capture::Capture`] captures what a test logs;
//!   [`log_capture::Statements`] counts the statements it runs.
//! - **The Ozone sandbox** (the `ozone-sandbox` feature): `sandbox` is the
//!   harness side of the cases that run the published Ozone image.

pub mod db;
pub mod fixtures;
pub mod identity;
pub mod labelers;
pub mod log_capture;
pub mod relay_stub;
#[cfg(feature = "ozone-sandbox")]
pub mod sandbox;
pub mod skew;
pub mod stub;

pub use cairn_test_macros::cairn_test;

pub use self::fixtures::{EventFixture, LabelFixture, OutboxFixture, TestSubject, VersionFixture};
pub use self::stub::{Recorded, Reply, StubServer};

/// The public labeler DID of [`own_takedown_rule`].
pub const TEST_PUBLIC_LABELER: &str = "did:web:labeler.test";
/// The kryphocron twin DID of [`own_takedown_rule`].
pub const TEST_KRYPHOCRON_LABELER: &str = "did:web:kryphocron-labeler.test";

/// The own-takedown rule with no `[[enforcement.pds]]` target, the default
/// settle margin (120 s) and restore grace (25 h), and the test labelers.
/// With no outbox row, no restore and no label it holds for nothing.
pub fn own_takedown_rule() -> crate::outbox::own_takedown::OwnTakedownRule {
    crate::outbox::own_takedown::OwnTakedownRule::new(
        Vec::new(),
        120,
        TEST_PUBLIC_LABELER,
        TEST_KRYPHOCRON_LABELER,
        25,
    )
}

/// A valid-shaped `did:plc` for a test name: the name lower-cased, each
/// character outside `[a-z2-7]` replaced (`0` → `o`, `1` → `l`, `8` → `b`,
/// `9` → `g`, anything else → `x`), then `z` and `a`s up to 24 characters.
/// Distinct names of at most 23 characters give distinct DIDs.
///
/// # Panics
///
/// A name longer than 23 characters.
pub fn plc(name: &str) -> String {
    let mut id: String = name
        .chars()
        .map(|c| match c.to_ascii_lowercase() {
            '0' => 'o',
            '1' => 'l',
            '8' => 'b',
            '9' => 'g',
            c @ ('a'..='z' | '2'..='7') => c,
            _ => 'x',
        })
        .collect();
    assert!(id.len() <= 23, "test DID name too long: {name}");
    id.push('z');
    while id.len() < 24 {
        id.push('a');
    }
    format!("did:plc:{id}")
}

/// A fresh path in the system temp directory, unique to this call, whose
/// file name ends in `name`. Nothing is created.
pub fn temp_path(name: &str) -> std::path::PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!("cairn-test-{}-{n}-{name}", std::process::id()))
}

/// A fresh, empty key directory: mode 0700, owned by this
/// process's user.
pub fn key_dir() -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = temp_path("labeler-keys");
    std::fs::create_dir(&path).expect("create key_dir");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    path
}

/// Write a valid signing key file with mode 0600 and return its path. The
/// key is a throwaway test key (the signature corpus's, published in
/// `tests/fixtures/signature-corpus/KEY.json`): it guards nothing.
pub fn key_file() -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = temp_path("label.key");
    std::fs::write(
        &path,
        "b7e3f1c9a2d84ef50712436589bc1d8f023147b68cafed94a8b603c7159d4e2a\n",
    )
    .expect("write key file");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    path
}

/// The test kryphocron twin's key, as 64 hex characters (a different key
/// from [`key_file`]'s): a throwaway test key that guards nothing.
pub const PRIVATE_KEY_HEX: &str =
    "5c1a9e3d7f20486b91ce0a2d4f6b8e1037a5c9d2e4f60718293a4b5c6d7e8f90";

/// Write the test kryphocron twin's key file (mode 0600) and return its
/// path.
pub fn kryphocron_key_file() -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = temp_path("kryphocron-label.key");
    std::fs::write(&path, format!("{PRIVATE_KEY_HEX}\n")).expect("write key file");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    path
}

/// The test configs' `[kryphocron_labeler]` section.
pub const KRYPHOCRON_LABELER_TOML: &str = r#"
[kryphocron_labeler]
did = "did:web:labels-kryphocron.mod.example"
public_url = "https://labels-kryphocron.mod.example"
signing_key_path = "/etc/cairn/kryphocron-label.key"
"#;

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
    config_with_oauth(url, key_path, "/etc/cairn/oauth.key", extra)
}

/// [`config_with`], with the UI's OAuth key file at `oauth_path`.
pub fn config_with_oauth(
    url: &str,
    key_path: &str,
    oauth_path: &str,
    extra: &str,
) -> crate::config::Loaded {
    let text = format!(
        r#"
[service]
did = "did:web:mod.example"
public_url = "https://mod.example"
signing_key_path = "{key_path}"
{KRYPHOCRON_LABELER_TOML}
[prism]
did = "did:web:prism.example"
[ui]
oauth_key_path = "{oauth_path}"
{extra}
"#
    );
    let url = url.to_owned();
    crate::config::load(&text, &|n| (n == "CAIRN_DATABASE_URL").then(|| url.clone()))
        .expect("test config loads")
}
