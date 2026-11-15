//! Service-auth JWTs: parsing (the JWT checks).
//!
//! A token is `base64url(header).base64url(payload).base64url(sig)`; the
//! signature covers the first two segments' ASCII bytes with the `.`
//! between them, not their decoded values. The signature is the raw 64-byte
//! `(r, s)` form atproto uses, not DER. Parsing checks structure only; the
//! verifier ([`super::service`]) checks the signature and the claims.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

/// The header fields cairn reads.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Header {
    /// The algorithm: `ES256K` or `ES256`.
    pub alg: String,
    /// `JWT`, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
}

/// The claims of an atproto service-auth token. All are required; unknown
/// claims are ignored.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Claims {
    /// The issuer DID.
    pub iss: String,
    /// The audience.
    pub aud: String,
    /// Expiry, Unix seconds.
    pub exp: i64,
    /// Issued at, Unix seconds.
    pub iat: i64,
    /// A random token id (the replay key with `iss`).
    pub jti: String,
    /// The method the token is bound to.
    pub lxm: String,
}

/// A parsed, unverified token.
#[derive(Debug, Clone)]
pub struct Parsed {
    /// The header.
    pub header: Header,
    /// The claims.
    pub claims: Claims,
    /// Every claim of the payload, the ones [`Claims`] does not name
    /// included (the community claim, [`super::service::COMMUNITY_CLAIM`]).
    pub payload: serde_json::Map<String, serde_json::Value>,
    /// The bytes the signature covers.
    pub signing_input: Vec<u8>,
    /// The signature.
    pub signature: Vec<u8>,
}

/// A token that is not structurally a service-auth JWT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// Not three non-empty segments.
    #[error("not three non-empty segments")]
    Structure,
    /// A segment is not base64url.
    #[error("a segment is not base64url")]
    Base64,
    /// The header is not JSON with an `alg`.
    #[error("the header does not parse")]
    Header,
    /// The payload is not JSON with every required claim.
    #[error("the claims do not parse")]
    Claims,
}

/// Parse `token` without checking its signature or claims.
///
/// # Errors
///
/// Any [`ParseError`].
pub fn parse(token: &str) -> Result<Parsed, ParseError> {
    let mut it = token.split('.');
    let (Some(h), Some(p), Some(s), None) = (it.next(), it.next(), it.next(), it.next()) else {
        return Err(ParseError::Structure);
    };
    if h.is_empty() || p.is_empty() || s.is_empty() {
        return Err(ParseError::Structure);
    }
    let header_bytes = URL_SAFE_NO_PAD.decode(h).map_err(|_| ParseError::Base64)?;
    let claim_bytes = URL_SAFE_NO_PAD.decode(p).map_err(|_| ParseError::Base64)?;
    let signature = URL_SAFE_NO_PAD.decode(s).map_err(|_| ParseError::Base64)?;
    let header: Header = serde_json::from_slice(&header_bytes).map_err(|_| ParseError::Header)?;
    let payload: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(&claim_bytes).map_err(|_| ParseError::Claims)?;
    let claims: Claims = serde_json::from_value(serde_json::Value::Object(payload.clone()))
        .map_err(|_| ParseError::Claims)?;
    let mut signing_input = Vec::with_capacity(h.len() + 1 + p.len());
    signing_input.extend_from_slice(h.as_bytes());
    signing_input.push(b'.');
    signing_input.extend_from_slice(p.as_bytes());
    Ok(Parsed {
        header,
        claims,
        payload,
        signing_input,
        signature,
    })
}

/// Assemble a token from a header, claims and a signing function over the
/// signing input (used by cairn's outbound signer and by tests; a test may
/// pass a JSON object with claims [`Claims`] does not name).
pub fn assemble(
    header: &Header,
    claims: &impl Serialize,
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
) -> String {
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).expect("header json"));
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("claims json"));
    let input = format!("{h}.{p}");
    let sig = URL_SAFE_NO_PAD.encode(sign(input.as_bytes()));
    format!("{input}.{sig}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(header: &str, payload: &str, sig: &[u8]) -> String {
        format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(payload),
            URL_SAFE_NO_PAD.encode(sig)
        )
    }

    const CLAIMS: &str = r#"{"iss":"did:plc:azaaaaaaaaaaaaaaaaaaaaaa","aud":"did:plc:bzaaaaaaaaaaaaaaaaaaaaaa","exp":100,"iat":50,"jti":"j","lxm":"m","x":1}"#;

    #[test]
    fn parses_and_keeps_the_encoded_signing_input() {
        let header = r#"{"alg":"ES256K","typ":"JWT"}"#;
        let token = enc(header, CLAIMS, &[0x42; 64]);
        let p = parse(&token).unwrap();
        assert_eq!(p.header.alg, "ES256K");
        assert_eq!(p.claims.iss, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(p.claims.lxm, "m");
        assert_eq!(p.signature.len(), 64);
        assert_eq!(
            p.signing_input,
            format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(header),
                URL_SAFE_NO_PAD.encode(CLAIMS)
            )
            .into_bytes()
        );
    }

    #[test]
    fn structural_refusals() {
        assert_eq!(parse("a.b").unwrap_err(), ParseError::Structure);
        assert_eq!(parse("a.b.c.d").unwrap_err(), ParseError::Structure);
        assert_eq!(parse("a..c").unwrap_err(), ParseError::Structure);
        assert_eq!(parse("").unwrap_err(), ParseError::Structure);
        assert_eq!(parse("!!!.???.@@@").unwrap_err(), ParseError::Base64);
        assert_eq!(
            parse(&enc(r#"{"typ":"JWT"}"#, CLAIMS, &[0; 64])).unwrap_err(),
            ParseError::Header
        );
        for missing in ["iss", "aud", "exp", "iat", "jti", "lxm"] {
            let mut v: serde_json::Value = serde_json::from_str(CLAIMS).unwrap();
            v.as_object_mut().unwrap().remove(missing);
            let token = enc(r#"{"alg":"ES256K"}"#, &v.to_string(), &[0; 64]);
            assert_eq!(parse(&token).unwrap_err(), ParseError::Claims, "{missing}");
        }
    }

    #[test]
    fn assemble_round_trips() {
        let header = Header {
            alg: "ES256K".into(),
            typ: Some("JWT".into()),
        };
        let claims: Claims = serde_json::from_str(CLAIMS).unwrap();
        let mut seen = Vec::new();
        let token = assemble(&header, &claims, |input| {
            seen = input.to_vec();
            vec![7; 64]
        });
        let p = parse(&token).unwrap();
        assert_eq!(p.signing_input, seen);
        assert_eq!(p.signature, vec![7; 64]);
        assert_eq!(p.claims.jti, "j");
    }
}
