//! Advisory-lock key spaces.
//!
//! cairn uses Postgres's two-key advisory locks, `(class, key)`, with one
//! class per key space, so a key in one space can never equal a key in
//! another:
//!
//! - [`INSTANCE_CLASS`]: the session lock `cairn serve` holds for its whole
//!   life (one instance, L42);
//! - [`URI_CLASS`]: the transaction-scoped per-URI snapshot lock;
//! - [`CHAIN_TIP_CLASS`]: the transaction-scoped chain-tip lock of the audit
//!   chain.

/// The instance lock's class.
pub const INSTANCE_CLASS: i32 = 0x6361_0001;
/// The per-URI lock's class.
pub const URI_CLASS: i32 = 0x6361_0002;
/// The chain-tip lock's class.
pub const CHAIN_TIP_CLASS: i32 = 0x6361_0003;

/// The instance lock's key within its class.
pub const INSTANCE_KEY: i32 = 0;
/// The chain-tip lock's key within its class.
pub const CHAIN_TIP_KEY: i32 = 0;

/// The per-URI lock key for `uri`: the first four bytes of its SHA-256. Two
/// URIs that share a key only serialize each other; a transaction never
/// holds two per-URI locks, so a shared key cannot deadlock.
pub fn uri_key(uri: &str) -> i32 {
    let digest = proto_blue::crypto::sha256(uri.as_bytes());
    i32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_are_distinct() {
        assert_ne!(INSTANCE_CLASS, URI_CLASS);
        assert_ne!(URI_CLASS, CHAIN_TIP_CLASS);
        assert_ne!(INSTANCE_CLASS, CHAIN_TIP_CLASS);
    }

    #[test]
    fn uri_keys_are_stable_and_spread() {
        let a = uri_key("at://did:plc:a/app.bsky.feed.post/1");
        assert_eq!(a, uri_key("at://did:plc:a/app.bsky.feed.post/1"));
        assert_ne!(a, uri_key("at://did:plc:a/app.bsky.feed.post/2"));
    }
}
