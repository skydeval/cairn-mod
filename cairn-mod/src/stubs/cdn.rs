//! The CDN invalidation stubs: Bunny's purge API, CloudFront's
//! `CreateInvalidation` (with an AWS Signature Version 4 check) and a
//! video invalidation service. Each keeps every request it received byte
//! for byte (method, path, raw query, the headers that matter, the body)
//! in its log, so a test compares them with what the sender should send.
//!
//! **Bunny** ([`bunny_router`]), state `{"accessKey": "…", "fail": [503],
//! "delayMs": 0}`: `POST /purge?async=true&url=…`. Another `AccessKey`
//! header is `401`; `fail` is a queue of statuses answered in turn;
//! otherwise `200` with an empty body.
//!
//! **CloudFront** ([`cloudfront_router`]), state:
//!
//! ```json
//! {"credentials": {"accessKeyId": "AKIDSTUB", "secretAccessKey": "…",
//!                  "sessionToken": null},
//!  "distributions": ["E2STUB"],
//!  "fail": [{"status": 400, "code": "TooManyInvalidationsInProgress"}],
//!  "invalidations": {"<distribution>": {"<CallerReference>":
//!                     {"id": "I…", "paths": ["/a"], "createTime": "…"}}}}
//! ```
//!
//! `POST /2020-05-31/distribution/<id>/invalidation` with an
//! `InvalidationBatch` XML body. The `Authorization` header must be a
//! SigV4 signature by `credentials` for region `us-east-1` and service
//! `cloudfront` over the request as received (`403 SignatureDoesNotMatch`
//! otherwise, `403 InvalidClientTokenId` for another key id, `403
//! InvalidClientTokenId` for a missing or wrong `x-amz-security-token`
//! when a session token is set). An unknown distribution (when
//! `distributions` lists any) is `404 NoSuchDistribution`; a batch whose
//! `Quantity` is not its item count is `400 InconsistentQuantities`. A
//! `CallerReference` already used on the distribution answers `201` with
//! the existing invalidation when the paths are the same and `409
//! InvalidationBatchAlreadyExists` when they differ, as CloudFront does.
//! `fail` entries (`{status, code}`) answer in turn, after the signature
//! check. Errors are CloudFront's XML `ErrorResponse`.
//!
//! **Video** ([`video_router`]), state `{"key": "…", "fail": [500],
//! "delayMs": 0}`: `POST <any path>?did=…&cid=…` with header `helper-key`.
//! Another key is `401`; `fail` answers in turn; otherwise `200 {}`.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{Ctl, control, param, params, scripted_status, take_scripted, xrpc_error};

/// Bunny's purge path.
pub const BUNNY_PURGE: &str = "/purge";
/// The CloudFront API version in every path.
pub const CLOUDFRONT_API: &str = "2020-05-31";
/// The SigV4 region CloudFront is signed for.
pub const CLOUDFRONT_REGION: &str = "us-east-1";
/// The SigV4 service name.
pub const CLOUDFRONT_SERVICE: &str = "cloudfront";

/// Bunny's starting state.
pub fn bunny_initial() -> Value {
    json!({"accessKey": "bunny-stub-key", "fail": [], "delayMs": 0})
}

/// CloudFront's starting state.
pub fn cloudfront_initial() -> Value {
    json!({"credentials": {"accessKeyId": "AKIDCAIRNSTUB",
                           "secretAccessKey": "cairn-stub-secret-access-key",
                           "sessionToken": null},
           "distributions": [], "fail": [], "invalidations": {}})
}

/// The video service's starting state.
pub fn video_initial() -> Value {
    json!({"key": "video-stub-key", "fail": [], "delayMs": 0})
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

async fn bunny_purge(
    State(c): State<Ctl>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
    body: Bytes,
) -> Response {
    let key = header(&headers, "accesskey").map(str::to_owned);
    c.record_with(
        "POST",
        BUNNY_PURGE,
        q.as_deref(),
        &headers,
        json!({"accessKey": key, "bodyBytes": body.len()}),
    );
    if key.as_deref() != c.state()["accessKey"].as_str() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if let Some(f) = take_scripted(&c, "fail") {
        return StatusCode::from_u16(scripted_status(&f))
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
            .into_response();
    }
    super::scripted_delay(&c, "purge").await;
    StatusCode::OK.into_response()
}

/// The Bunny stub's routes.
pub fn bunny_router(ctl: Ctl) -> Router {
    Router::new()
        .route(BUNNY_PURGE, post(bunny_purge))
        .merge(control())
        .with_state(ctl)
}

async fn video(
    State(c): State<Ctl>,
    uri: Uri,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
    body: Bytes,
) -> Response {
    let key = header(&headers, "helper-key").map(str::to_owned);
    c.record_with(
        "POST",
        uri.path(),
        q.as_deref(),
        &headers,
        json!({"helperKey": key, "bodyBytes": body.len()}),
    );
    if key.as_deref() != c.state()["key"].as_str() {
        return xrpc_error(401, "AuthRequired");
    }
    let p = params(q.as_deref());
    if param(&p, "did").is_none() || param(&p, "cid").is_none() {
        return xrpc_error(400, "InvalidRequest");
    }
    if let Some(f) = take_scripted(&c, "fail") {
        return xrpc_error(scripted_status(&f), "StubFailure");
    }
    super::scripted_delay(&c, "video").await;
    axum::Json(json!({})).into_response()
}

/// The video invalidation stub's routes: a `POST` to any path is an
/// invalidation.
pub fn video_router(ctl: Ctl) -> Router {
    Router::new()
        .merge(control())
        .fallback(post(video))
        .with_state(ctl)
}

// AWS Signature Version 4.

/// HMAC-SHA256.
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

/// SigV4's URI encoding: every byte but the unreserved characters
/// (`A-Za-z0-9-_.~`) as `%XX`, upper-case hex.
pub fn aws_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The canonical query string of a raw query: each decoded name and value
/// encoded again, sorted by name, then value.
pub fn canonical_query(raw: Option<&str>) -> String {
    let mut pairs: Vec<(String, String)> = params(raw)
        .into_iter()
        .map(|(k, v)| (aws_encode(&k), aws_encode(&v)))
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// `%XX` escapes decoded (an invalid one kept as written); `+` is kept.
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

/// The canonical URI of a path for a service other than S3: each decoded
/// segment encoded twice.
pub fn canonical_uri(path: &str) -> String {
    if path.is_empty() {
        return "/".to_owned();
    }
    path.split('/')
        .map(|seg| aws_encode(&aws_encode(&percent_decode(seg))))
        .collect::<Vec<_>>()
        .join("/")
}

/// The canonical request: `method`, the canonical URI and query, each
/// signed header (`signed`, lower-case, sorted) with its trimmed value
/// from `headers`, the signed-header list and the payload's hex SHA-256.
pub fn canonical_request(
    method: &str,
    path: &str,
    query: Option<&str>,
    headers: &[(String, String)],
    signed: &[String],
    payload_hash: &str,
) -> String {
    let mut canon = String::new();
    for name in signed {
        let values: Vec<String> = headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect();
        canon.push_str(&format!("{name}:{}\n", values.join(",")));
    }
    format!(
        "{method}\n{}\n{}\n{canon}\n{}\n{payload_hash}",
        canonical_uri(path),
        canonical_query(query),
        signed.join(";")
    )
}

/// The hex signature of `canonical` by `secret`, at `amz_date`
/// (`YYYYMMDDTHHMMSSZ`), for `region` and `service`.
pub fn signature(
    secret: &str,
    amz_date: &str,
    region: &str,
    service: &str,
    canonical: &str,
) -> String {
    let date = amz_date.get(..8).unwrap_or_default();
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical.as_bytes()))
    );
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    hex::encode(hmac_sha256(&k_signing, to_sign.as_bytes()))
}

/// Why a signature was refused: CloudFront's error code.
fn check_sigv4(
    st: &Value,
    method: &Method,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(), &'static str> {
    let auth = header(headers, "authorization").ok_or("MissingAuthenticationToken")?;
    let rest = auth
        .strip_prefix("AWS4-HMAC-SHA256 ")
        .ok_or("IncompleteSignature")?;
    let mut credential = None;
    let mut signed = None;
    let mut sig = None;
    for part in rest.split(',') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("Credential=") {
            credential = Some(v);
        } else if let Some(v) = part.strip_prefix("SignedHeaders=") {
            signed = Some(v);
        } else if let Some(v) = part.strip_prefix("Signature=") {
            sig = Some(v);
        }
    }
    let (credential, signed, sig) = (
        credential.ok_or("IncompleteSignature")?,
        signed.ok_or("IncompleteSignature")?,
        sig.ok_or("IncompleteSignature")?,
    );
    let creds = &st["credentials"];
    let mut scope = credential.split('/');
    if scope.next() != creds["accessKeyId"].as_str() {
        return Err("InvalidClientTokenId");
    }
    let amz_date = header(headers, "x-amz-date").ok_or("IncompleteSignature")?;
    let date = scope.next().unwrap_or_default();
    if Some(date) != amz_date.get(..8)
        || scope.next() != Some(CLOUDFRONT_REGION)
        || scope.next() != Some(CLOUDFRONT_SERVICE)
        || scope.next() != Some("aws4_request")
    {
        return Err("SignatureDoesNotMatch");
    }
    if let Some(token) = creds["sessionToken"].as_str()
        && header(headers, "x-amz-security-token") != Some(token)
    {
        return Err("InvalidClientTokenId");
    }
    let body_hash = hex::encode(Sha256::digest(body));
    if header(headers, "x-amz-content-sha256").is_some_and(|h| h != body_hash) {
        return Err("SignatureDoesNotMatch");
    }
    let signed: Vec<String> = signed.split(';').map(str::to_owned).collect();
    if !signed.iter().any(|h| h == "host") {
        return Err("SignatureDoesNotMatch");
    }
    let list: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(n, v)| Some((n.as_str().to_owned(), v.to_str().ok()?.to_owned())))
        .collect();
    let canonical = canonical_request(method.as_str(), path, query, &list, &signed, &body_hash);
    let want = signature(
        creds["secretAccessKey"].as_str().unwrap_or_default(),
        amz_date,
        CLOUDFRONT_REGION,
        CLOUDFRONT_SERVICE,
        &canonical,
    );
    if want == sig {
        Ok(())
    } else {
        Err("SignatureDoesNotMatch")
    }
}

/// CloudFront's XML error answer.
fn cf_error(status: u16, code: &str) -> Response {
    let kind = if status >= 500 { "Receiver" } else { "Sender" };
    let body = format!(
        "<?xml version=\"1.0\"?>\n<ErrorResponse xmlns=\"http://cloudfront.amazonaws.com/doc/{CLOUDFRONT_API}/\">\
         <Error><Type>{kind}</Type><Code>{code}</Code><Message>{code}</Message></Error>\
         <RequestId>stub</RequestId></ErrorResponse>"
    );
    (
        StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
        [("content-type", "text/xml")],
        body,
    )
        .into_response()
}

/// The text of every `<name>…</name>` element in `xml`, entities decoded.
pub fn xml_texts(xml: &str, name: &str) -> Vec<String> {
    let (open, close) = (format!("<{name}>"), format!("</{name}>"));
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find(&open) {
        let after = &rest[i + open.len()..];
        let Some(j) = after.find(&close) else {
            break;
        };
        out.push(xml_unescape(&after[..j]));
        rest = &after[j + close.len()..];
    }
    out
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn invalidation_xml(id: &str, created: &str, caller_ref: &str, paths: &[String]) -> String {
    let items: String = paths
        .iter()
        .map(|p| format!("<Path>{}</Path>", xml_escape(p)))
        .collect();
    format!(
        "<?xml version=\"1.0\"?>\n<Invalidation xmlns=\"http://cloudfront.amazonaws.com/doc/{CLOUDFRONT_API}/\">\
         <Id>{id}</Id><Status>InProgress</Status><CreateTime>{created}</CreateTime>\
         <InvalidationBatch><Paths><Quantity>{}</Quantity><Items>{items}</Items></Paths>\
         <CallerReference>{}</CallerReference></InvalidationBatch></Invalidation>",
        paths.len(),
        xml_escape(caller_ref)
    )
}

async fn create_invalidation(
    State(c): State<Ctl>,
    Path(dist): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
    body: Bytes,
) -> Response {
    let text = String::from_utf8_lossy(&body).into_owned();
    let st = c.state();
    let checked = check_sigv4(&st, &method, uri.path(), q.as_deref(), &headers, &body);
    c.record_with(
        "POST",
        uri.path(),
        q.as_deref(),
        &headers,
        json!({"body": text, "signature": checked.err().unwrap_or("ok"),
               "amzDate": header(&headers, "x-amz-date")}),
    );
    if let Err(code) = checked {
        return cf_error(403, code);
    }
    if let Some(f) = take_scripted(&c, "fail") {
        return cf_error(
            scripted_status(&f),
            f["code"].as_str().unwrap_or("ServiceUnavailable"),
        );
    }
    let known = st["distributions"].as_array().cloned().unwrap_or_default();
    if !known.is_empty() && !known.iter().any(|d| d.as_str() == Some(dist.as_str())) {
        return cf_error(404, "NoSuchDistribution");
    }
    let Some(caller_ref) = xml_texts(&text, "CallerReference").into_iter().next() else {
        return cf_error(400, "MalformedInput");
    };
    let paths = xml_texts(&text, "Path");
    let quantity = xml_texts(&text, "Quantity")
        .first()
        .and_then(|n| n.parse::<usize>().ok());
    if quantity != Some(paths.len()) {
        return cf_error(400, "InconsistentQuantities");
    }
    if let Some(existing) = st["invalidations"][&dist].get(&caller_ref) {
        let same: Vec<String> = existing["paths"]
            .as_array()
            .map(|p| {
                p.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        if same != paths {
            return cf_error(409, "InvalidationBatchAlreadyExists");
        }
        let id = existing["id"].as_str().unwrap_or_default().to_owned();
        let created = existing["createTime"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        return created_answer(&dist, &id, &created, &caller_ref, &paths);
    }
    let id = format!(
        "I{}",
        hex::encode_upper(proto_blue::crypto::random_bytes(6))
    );
    let created = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    c.update(|s| {
        s["invalidations"][&dist][&caller_ref] =
            json!({"id": id, "paths": paths, "createTime": created});
    });
    created_answer(&dist, &id, &created, &caller_ref, &paths)
}

fn created_answer(
    dist: &str,
    id: &str,
    created: &str,
    caller_ref: &str,
    paths: &[String],
) -> Response {
    let location = format!(
        "https://cloudfront.amazonaws.com/{CLOUDFRONT_API}/distribution/{dist}/invalidation/{id}"
    );
    (
        StatusCode::CREATED,
        [
            ("content-type", "text/xml".to_owned()),
            ("location", location),
        ],
        invalidation_xml(id, created, caller_ref, paths),
    )
        .into_response()
}

/// The CloudFront stub's routes.
pub fn cloudfront_router(ctl: Ctl) -> Router {
    Router::new()
        .route(
            &format!("/{CLOUDFRONT_API}/distribution/{{dist}}/invalidation"),
            post(create_invalidation),
        )
        .merge(control())
        .with_state(ctl)
}
