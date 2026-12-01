//! Rebuild when a migration is added or changed: `sqlx::migrate!` embeds the
//! `migrations/` directory at compile time.

fn main() {
    println!("cargo:rerun-if-changed=migrations");
}
