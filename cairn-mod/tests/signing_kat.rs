//! Known-answer test for label signing, independent of the
//! parity corpus: one hand-written label, one fixed key, one fixed signature.
//! Changing the expected value is a deliberate, reviewed act; never update it
//! without saying why in the commit.

use cairn_mod::auth::key::SigningKey;
use cairn_mod::model::labels::{Label, sign_label};

// A throwaway test key (the signature corpus's, published in
// tests/fixtures/signature-corpus/KEY.json): it guards nothing.
const PRIV_HEX: &str = "b7e3f1c9a2d84ef50712436589bc1d8f023147b68cafed94a8b603c7159d4e2a";

const EXPECTED_SIG_HEX: &str = concat!(
    "330029ce43a27c475b2a4fdc79498f2d45e521950009ff9c3e8f855054ae69ac",
    "7cad7dfcc2002a9941a188170f5831a0128c7263f379199759815d8bd625fa67",
);

#[test]
fn known_answer() {
    let key = SigningKey::from_bytes(hex::decode(PRIV_HEX).unwrap().try_into().unwrap());
    let label = Label {
        ver: 1,
        src: "did:plc:labelsourceexampleaaaaaa".to_owned(),
        uri: "at://did:plc:labelsourceexampleaaaaaa/app.bsky.feed.post/3k5jy6qyfh22".to_owned(),
        cid: None,
        val: "spam".to_owned(),
        neg: false,
        cts: "2026-04-22T12:00:00.000Z".to_owned(),
        exp: None,
        sig: None,
    };
    assert_eq!(
        hex::encode(sign_label(&key, &label).unwrap()),
        EXPECTED_SIG_HEX
    );
}
