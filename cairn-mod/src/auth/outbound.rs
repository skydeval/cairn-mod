//! Outbound service auth: the JWTs cairn signs for its prism
//! calls (E1, E5) and its PDS pushes and reconcile reads.
//!
//! As Ozone signs them: `iss = "<service DID>#atproto_labeler"`, signed with
//! the `#atproto_label` key (the label signing key), `aud` the called
//! service's DID (prism's bare DID; for a PDS push or read, the outbox row's
//! `target_did`), `lxm` the called NSID, and a 60 s lifetime. `alg` is
//! `ES256K`; `jti` is 16 random bytes in hex.

use std::sync::Arc;

use chrono::TimeDelta;

use super::jwt::{self, Claims, Header};
use super::key::SigningKey;
use crate::clock::Clock;
use crate::model::labeler::Live;

/// The lifetime of every token cairn signs.
pub const TOKEN_LIFETIME: TimeDelta = TimeDelta::seconds(60);

/// Signs cairn's outbound service JWTs.
#[derive(Debug, Clone)]
pub struct ServiceSigner {
    iss: String,
    key: Live<SigningKey>,
    clock: Arc<dyn Clock>,
}

impl ServiceSigner {
    /// A signer for `service_did`, with the label key.
    pub fn new(service_did: &str, key: Arc<SigningKey>, clock: Arc<dyn Clock>) -> Self {
        Self::with_slot(service_did, Live::from_arc(key), clock)
    }

    /// A signer for `service_did` with the key in `slot`: every token is
    /// signed with the slot's key at that moment (`cairn serve` fills it
    /// once the key ring has read the database).
    pub fn with_slot(service_did: &str, slot: Live<SigningKey>, clock: Arc<dyn Clock>) -> Self {
        Self {
            iss: format!("{service_did}#atproto_labeler"),
            key: slot,
            clock,
        }
    }

    /// A signer whose `iss` is the bare `did` (no fragment), with `key`: the
    /// Locus trust link's pinned-key form ([`crate::model::labeler::locus`]).
    pub fn bare(did: &str, key: Arc<SigningKey>, clock: Arc<dyn Clock>) -> Self {
        Self {
            iss: did.to_owned(),
            key: Live::from_arc(key),
            clock,
        }
    }

    /// The `iss` every token carries.
    pub fn iss(&self) -> &str {
        &self.iss
    }

    /// The signing key's `did:key`.
    pub fn did_key(&self) -> String {
        self.key.get().did_key()
    }

    /// A token for `aud` bound to method `lxm`.
    pub fn token(&self, aud: &str, lxm: &str) -> String {
        self.token_bound(aud, lxm, None)
    }

    /// A token for `aud` bound to method `lxm` and, when given, to a request
    /// body by its hash (the claim `bodyHash`).
    pub fn token_bound(&self, aud: &str, lxm: &str, body_hash: Option<&str>) -> String {
        let now = self.clock.now().timestamp();
        let header = Header {
            alg: "ES256K".to_owned(),
            typ: Some("JWT".to_owned()),
        };
        let claims = Claims {
            iss: self.iss.clone(),
            aud: aud.to_owned(),
            exp: now + TOKEN_LIFETIME.num_seconds(),
            iat: now,
            jti: hex::encode(proto_blue::crypto::random_bytes(16)),
            lxm: lxm.to_owned(),
        };
        let key = self.key.get();
        match body_hash {
            None => jwt::assemble(&header, &claims, |input| key.sign(input).to_vec()),
            Some(h) => {
                let mut v = serde_json::to_value(&claims).expect("claims json");
                v[crate::model::labeler::locus::BODY_HASH_CLAIM] = serde_json::Value::from(h);
                jwt::assemble(&header, &v, |input| key.sign(input).to_vec())
            }
        }
    }

    /// The `Authorization` header value for a token for `aud` and `lxm`.
    pub fn bearer(&self, aud: &str, lxm: &str) -> String {
        format!("Bearer {}", self.token(aud, lxm))
    }
}

#[cfg(test)]
mod tests {
    use chrono::{DateTime, Utc};
    use proto_blue::crypto::{K256Keypair, Verifier as _, k256_compress_pubkey, parse_multikey};

    use super::*;
    use crate::clock::ManualClock;

    #[test]
    fn claims_and_signature_are_what_prism_and_pdses_check() {
        let at = DateTime::parse_from_rfc3339("2026-11-02T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let key = Arc::new(SigningKey::from_bytes([0x42; 32]));
        let signer = ServiceSigner::new(
            "did:web:mod.example",
            key.clone(),
            Arc::new(ManualClock::at(at)),
        );
        let token = signer.token(
            "did:web:prism.example.com",
            "tools.cairn.appview.getMemberships",
        );
        let p = jwt::parse(&token).unwrap();
        assert_eq!(p.header.alg, "ES256K");
        assert_eq!(p.claims.iss, "did:web:mod.example#atproto_labeler");
        assert_eq!(p.claims.aud, "did:web:prism.example.com");
        assert_eq!(p.claims.lxm, "tools.cairn.appview.getMemberships");
        assert_eq!(p.claims.iat, at.timestamp());
        assert_eq!(p.claims.exp - p.claims.iat, 60);
        assert!(p.claims.exp - p.claims.iat <= 3600, "prism's limit");
        assert_eq!(p.claims.jti.len(), 32);

        // Verifies against the #atproto_label key, low-S.
        let mk = parse_multikey(&key.public_multibase()).unwrap();
        let verifier =
            K256Keypair::verifier_from_compressed(&k256_compress_pubkey(&mk.key_bytes).unwrap())
                .unwrap();
        assert!(verifier.verify(&p.signing_input, &p.signature).unwrap());

        let other = jwt::parse(&signer.token("did:web:pds.example", "x.y.z")).unwrap();
        assert_ne!(other.claims.jti, p.claims.jti, "a fresh jti each time");
        assert!(signer.bearer("a", "b").starts_with("Bearer ey"));
    }
}
