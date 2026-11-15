//! Advisory-lock key spaces.
//!
//! cairn uses Postgres's two-key advisory locks, `(class, key)`, with one
//! class per key space, so a key in one space can never equal a key in
//! another:
//!
//! - [`INSTANCE_CLASS`]: the session lock `cairn serve` holds for its whole
//!   life (one instance);
//! - [`URI_CLASS`]: the transaction-scoped per-URI snapshot lock;
//! - [`CHAIN_TIP_CLASS`]: the transaction-scoped chain-tip lock of the audit
//!   chain;
//! - [`QUEUE_CONFIG_CLASS`]: the transaction-scoped queue-config lock that
//!   `createQueue` and `updateQueue` take;
//! - [`SAFELINK_CLASS`]: the transaction-scoped safelink lock every safelink
//!   write takes first ([`super::safelink`]);
//! - [`INDEX_STEP_CLASS`]: the session lock `cairn migrate`'s index step
//!   holds for its whole run ([`super::indexes`]).

/// The instance lock's class.
pub const INSTANCE_CLASS: i32 = 0x6361_0001;
/// The per-URI lock's class.
pub const URI_CLASS: i32 = 0x6361_0002;
/// The chain-tip lock's class.
pub const CHAIN_TIP_CLASS: i32 = 0x6361_0003;
/// The queue-config lock's class.
pub const QUEUE_CONFIG_CLASS: i32 = 0x6361_0004;
/// The safelink lock's class: decimal `1667301381`.
pub const SAFELINK_CLASS: i32 = 0x6361_0005;
/// The index step's class.
pub const INDEX_STEP_CLASS: i32 = 0x6361_0006;

/// The instance lock's key within its class.
pub const INSTANCE_KEY: i32 = 0;
/// The chain-tip lock's key within its class.
pub const CHAIN_TIP_KEY: i32 = 0;
/// The queue-config lock's key within its class (one lock for every queue).
pub const QUEUE_CONFIG_KEY: i32 = 0;
/// The safelink lock's key within its class (one lock for every safelink
/// write).
pub const SAFELINK_KEY: i32 = 0;
/// The index step's key within its class (one step at a time).
pub const INDEX_STEP_KEY: i32 = 0;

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
        let classes = [
            INSTANCE_CLASS,
            URI_CLASS,
            CHAIN_TIP_CLASS,
            QUEUE_CONFIG_CLASS,
            SAFELINK_CLASS,
            INDEX_STEP_CLASS,
        ];
        for (i, a) in classes.iter().enumerate() {
            for b in &classes[i + 1..] {
                assert_ne!(a, b);
            }
        }
        // The value the operator docs state.
        assert_eq!(SAFELINK_CLASS, 1_667_301_381);
        assert_eq!(SAFELINK_KEY, 0);
    }

    #[test]
    fn uri_keys_are_stable_and_spread() {
        let a = uri_key("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1");
        assert_eq!(
            a,
            uri_key("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1")
        );
        assert_ne!(
            a,
            uri_key("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/2")
        );
    }
}
