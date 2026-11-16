//! Rebuild when a migration is added or changed: `sqlx::migrate!` embeds the
//! `migrations/` directory at compile time.
//!
//! The `umbrae` feature needs the Umbrae crates, which the committed manifest
//! does not list: a build that enables the feature adds them first. Without
//! them the feature is refused here, with a message, rather than by a
//! compile error about a missing crate.

fn main() {
    println!("cargo:rerun-if-changed=migrations");
    println!("cargo:rerun-if-changed=Cargo.toml");
    if std::env::var_os("CARGO_FEATURE_UMBRAE").is_some() {
        let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
        let manifest = std::fs::read_to_string(std::path::Path::new(&dir).join("Cargo.toml"))
            .unwrap_or_default();
        if !manifest.contains("\"dep:umbrae\"") {
            panic!(
                "the `umbrae` feature needs the Umbrae crates, and this manifest does not \
                 list them; build without it (this build has no Umbrae support)"
            );
        }
    }
}
