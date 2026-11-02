//! The decode boundary. The only module allowed to
//! decode private content; clippy's `disallowed-methods` and
//! `disallowed-types` (`clippy.toml`) forbid the codec everywhere else, and
//! the `#[expect]` for them appears only here.
