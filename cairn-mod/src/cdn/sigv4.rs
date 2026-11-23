//! AWS Signature Version 4, for the one request cairn sends to AWS
//! (CloudFront's `CreateInvalidation`). Signed by hand rather than with an
//! SDK: the canonical request, the string to sign, the derived signing key
//! and the `Authorization` header, as AWS documents them.

use sha2::{Digest, Sha256};

/// HMAC-SHA256 of `msg` under `key`.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let (mut ipad, mut opad) = ([0x36u8; 64], [0x5cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let inner = Sha256::new()
        .chain_update(ipad)
        .chain_update(msg)
        .finalize();
    Sha256::new()
        .chain_update(opad)
        .chain_update(inner)
        .finalize()
        .into()
}

/// The hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// SigV4's URI encoding: every byte but `A-Za-z0-9-_.~` as `%XX`, upper-case
/// hex.
pub fn uri_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `%XX` escapes decoded (an invalid one kept as written).
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(hex) = s.get(i + 1..i + 3)
            && let Ok(v) = u8::from_str_radix(hex, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The canonical URI of `path` for a service other than S3: each segment,
/// decoded, encoded twice; `/` for an empty path.
pub fn canonical_uri(path: &str) -> String {
    if path.is_empty() {
        return "/".to_owned();
    }
    path.split('/')
        .map(|seg| uri_encode(&uri_encode(&percent_decode(seg))))
        .collect::<Vec<_>>()
        .join("/")
}

/// The canonical query of a raw query: each name and value decoded and
/// encoded again, sorted by name, then value.
pub fn canonical_query(raw: Option<&str>) -> String {
    let mut pairs: Vec<(String, String)> = raw
        .unwrap_or("")
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (
                uri_encode(&percent_decode(k)),
                uri_encode(&percent_decode(v)),
            )
        })
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// One request to sign: its method, path, raw query, the headers to sign
/// (any case; a name given twice is joined with `,`) and its body.
#[derive(Debug, Clone)]
pub struct Request<'a> {
    /// `GET`, `POST`, …
    pub method: &'a str,
    /// The URL path (`/` when empty).
    pub path: &'a str,
    /// The raw query, without `?`.
    pub query: Option<&'a str>,
    /// The headers to sign, `host` among them.
    pub headers: &'a [(String, String)],
    /// The body's hex SHA-256.
    pub payload_hash: &'a str,
}

/// The signed-header list: the names, lower-case, sorted, deduplicated.
pub fn signed_headers(headers: &[(String, String)]) -> Vec<String> {
    let mut names: Vec<String> = headers
        .iter()
        .map(|(n, _)| n.to_ascii_lowercase())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The canonical request.
pub fn canonical_request(r: &Request<'_>) -> String {
    let signed = signed_headers(r.headers);
    let mut canon = String::new();
    for name in &signed {
        let values: Vec<String> = r
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect();
        canon.push_str(&format!("{name}:{}\n", values.join(",")));
    }
    format!(
        "{}\n{}\n{}\n{canon}\n{}\n{}",
        r.method,
        canonical_uri(r.path),
        canonical_query(r.query),
        signed.join(";"),
        r.payload_hash
    )
}

/// The credential scope: `<date>/<region>/<service>/aws4_request`.
pub fn scope(amz_date: &str, region: &str, service: &str) -> String {
    format!(
        "{}/{region}/{service}/aws4_request",
        amz_date.get(..8).unwrap_or_default()
    )
}

/// The string to sign for `canonical` at `amz_date` (`YYYYMMDDTHHMMSSZ`).
pub fn string_to_sign(amz_date: &str, region: &str, service: &str, canonical: &str) -> String {
    format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{}\n{}",
        scope(amz_date, region, service),
        sha256_hex(canonical.as_bytes())
    )
}

/// The derived signing key.
pub fn signing_key(secret: &str, amz_date: &str, region: &str, service: &str) -> [u8; 32] {
    let date = amz_date.get(..8).unwrap_or_default();
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

/// The hex signature of `r` by `secret`.
pub fn signature(
    secret: &str,
    amz_date: &str,
    region: &str,
    service: &str,
    r: &Request<'_>,
) -> String {
    let to_sign = string_to_sign(amz_date, region, service, &canonical_request(r));
    hex::encode(hmac_sha256(
        &signing_key(secret, amz_date, region, service),
        to_sign.as_bytes(),
    ))
}

/// The `Authorization` header of `r`, signed by `access_key_id` and
/// `secret`.
pub fn authorization(
    access_key_id: &str,
    secret: &str,
    amz_date: &str,
    region: &str,
    service: &str,
    r: &Request<'_>,
) -> String {
    format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{}, SignedHeaders={}, Signature={}",
        scope(amz_date, region, service),
        signed_headers(r.headers).join(";"),
        signature(secret, amz_date, region, service, r)
    )
}

/// `YYYYMMDDTHHMMSSZ` for `t`.
pub fn amz_date(t: chrono::DateTime<chrono::Utc>) -> String {
    t.format("%Y%m%dT%H%M%SZ").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
    const DATE: &str = "20150830T123600Z";
    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect()
    }

    /// AWS's published example (the IAM `ListUsers` request of the
    /// Signature Version 4 documentation): the canonical request's hash,
    /// the derived key and the signature.
    #[test]
    fn the_signer_passes_the_documented_iam_example() {
        let headers = h(&[
            (
                "Content-Type",
                "application/x-www-form-urlencoded; charset=utf-8",
            ),
            ("Host", "iam.amazonaws.com"),
            ("X-Amz-Date", DATE),
        ]);
        let r = Request {
            method: "GET",
            path: "/",
            query: Some("Version=2010-05-08&Action=ListUsers"),
            headers: &headers,
            payload_hash: EMPTY,
        };
        assert_eq!(
            sha256_hex(canonical_request(&r).as_bytes()),
            "f536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59"
        );
        assert_eq!(
            hex::encode(signing_key(SECRET, DATE, "us-east-1", "iam")),
            "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"
        );
        assert_eq!(
            authorization("AKIDEXAMPLE", SECRET, DATE, "us-east-1", "iam", &r),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date, \
             Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }

    /// The test suite's `get-vanilla` case.
    #[test]
    fn the_signer_passes_the_suites_get_vanilla() {
        let headers = h(&[("Host", "example.amazonaws.com"), ("X-Amz-Date", DATE)]);
        let r = Request {
            method: "GET",
            path: "/",
            query: None,
            headers: &headers,
            payload_hash: EMPTY,
        };
        assert_eq!(
            signature(SECRET, DATE, "us-east-1", "service", &r),
            "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }

    #[test]
    fn paths_and_queries_are_encoded_as_aws_does() {
        assert_eq!(canonical_uri(""), "/");
        assert_eq!(canonical_uri("/a b/c"), "/a%2520b/c");
        assert_eq!(canonical_query(Some("b=2&a=x y&a=1")), "a=1&a=x%20y&b=2");
        assert_eq!(uri_encode("~-_.:/"), "~-_.%3A%2F");
    }
}
