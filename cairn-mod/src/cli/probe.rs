//! `cairn probe …`: the first-run probes (what a PDS answers under a
//! takedown, run first, and the inbound and outbound `aud` checks).
//! Built only with the `probe` feature; not part of a release build.
//!
//! Each subcommand does one step and prints what it saw, so the operator can
//! stop and read the result between steps:
//!
//! - `did-doc`: the DID document a `did:web` service DID must serve (the
//!   `#atproto_label` key and the `#atproto_labeler` endpoint);
//! - `serve`: serves that document, and answers every `/xrpc/<nsid>` call by
//!   verifying its service JWT, printing the `aud` form it carried, and
//!   answering `501`. No database: it writes nothing;
//! - `pds-read`: what a PDS answers, right now, to every read cairn
//!   makes of an author's PDS (`getRepoStatus`, `getLatestCommit`,
//!   `getRecord`, `listRecords`, `sync.getRecord`, `getBlob`), each sent
//!   regardless of the others so every answer is seen, plus cairn's account
//!   check (`getRepoStatus`, then `getLatestCommit`); printed as JSON and as
//!   `| Read | Under | Answer |` rows, `--under` naming the case (a record,
//!   blob or account takedown, a deactivation, a deleted account);
//! - `pds-push`: one `updateSubjectStatus` push with cairn's service auth,
//!   then the PDS's `getSubjectStatus` for it;
//! - `pds-reverse-timed`: push a reversal, poll `getSubjectStatus` until it
//!   is confirmed, then poll `getRecord` (and `getRepoStatus` for an
//!   account) until the PDS serves again, and print the interval;
//! - `prism-aud`: one `getMemberships` scope read per `aud` form, printing
//!   prism's answer to each;
//! - `record`: a test record's `{uri, cid, value}` for stub state;
//! - `prism-token`: a service JWT shaped as prism sends one, signed with a
//!   test key (the label-consumer stub's), for the kryphocron stream checks.
//!
//! Nothing here prints a record value or blob bytes: only statuses, XRPC
//! error names, CIDs, `$type`s and sizes.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{Path as AxPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use clap::{Args, Subcommand};
use url::Url;

use crate::auth::jwt;
use crate::auth::key::SigningKey;
use crate::auth::outbound::ServiceSigner;
use crate::auth::service::ServiceAuth;
use crate::clients::did::{DidResolver, Freshness};
use crate::clients::http::{FetchPolicy, HttpClient, Limits};
use crate::clients::pds::{
    AccountStep, AdminSubject, PdsAdmin as _, PdsClient, PushOutcome, ReadFailure, RecordAnswer,
    RecordRef, RecordSource as _, StatusOutcome, Takedown, xrpc_error_name,
};
use crate::clock::SystemClock;
use crate::error::XrpcError;

/// prism's DID.
pub const PRISM_DID: &str = "did:web:prism.nearhorizon.app";
/// The E1 method.
pub const GET_MEMBERSHIPS: &str = "tools.cairn.appview.getMemberships";

/// `cairn probe …`.
#[derive(Debug, Subcommand)]
pub enum ProbeCommand {
    /// Print the DID document a did:web service DID must serve.
    DidDoc(Service),
    /// Serve the DID document and a 501 route that reports each inbound
    /// service JWT's aud form.
    Serve {
        /// cairn's identity.
        #[command(flatten)]
        service: Service,
        /// The address to listen on (behind the TLS proxy for public_url).
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: SocketAddr,
    },
    /// Read a subject from a PDS: getRepoStatus, getLatestCommit, getRecord,
    /// listRecords, sync.getRecord and getBlob, plus cairn's account check,
    /// printed as table rows.
    PdsRead {
        /// The PDS.
        #[command(flatten)]
        pds: Pds,
        /// A record AT-URI (at://did/collection/rkey).
        #[arg(long)]
        uri: String,
        /// A blob CID the record names.
        #[arg(long)]
        blob: Option<String>,
        /// The case the reads are made under, for the table's "Under"
        /// column: none, record takedown, blob takedown, account takedown,
        /// deactivation, deleted account.
        #[arg(long, default_value = "none")]
        under: String,
    },
    /// Push one updateSubjectStatus, then read getSubjectStatus.
    PdsPush {
        /// The PDS.
        #[command(flatten)]
        pds: Pds,
        /// cairn's identity.
        #[command(flatten)]
        service: Signing,
        /// The subject.
        #[command(flatten)]
        subject: SubjectArgs,
        /// Take down (true) or reverse (false).
        #[arg(long, action = clap::ArgAction::Set)]
        applied: bool,
        /// The takedown ref.
        #[arg(long = "ref", default_value = "CAIRN-TAKEDOWN-0-1")]
        takedown_ref: String,
    },
    /// Reverse a takedown, wait for the PDS to confirm it, then time how long
    /// until the PDS serves the record (and, for an account, the repo) again.
    PdsReverseTimed {
        /// The PDS.
        #[command(flatten)]
        pds: Pds,
        /// cairn's identity.
        #[command(flatten)]
        service: Signing,
        /// The subject that was taken down.
        #[command(flatten)]
        subject: SubjectArgs,
        /// The record to poll with getRecord (for an account: one of its
        /// records).
        #[arg(long)]
        uri: String,
        /// Also poll getBlob for this blob CID (of the record's author)
        /// until the PDS serves it.
        #[arg(long)]
        poll_blob: Option<String>,
        /// How often to poll.
        #[arg(long, default_value_t = 500)]
        interval_ms: u64,
        /// Give up after this long.
        #[arg(long, default_value_t = 1800)]
        timeout_secs: u64,
    },
    /// Read prism's scope once per aud form and print each answer.
    PrismAud {
        /// cairn's identity.
        #[command(flatten)]
        service: Signing,
        /// prism's DID: the aud subject of every read.
        #[arg(long, default_value = PRISM_DID)]
        prism_did: String,
        /// Call this URL instead of the #bsky_appview endpoint in prism's
        /// DID document: an https URL, or http to a loopback IP literal
        /// with an explicit port (a local prism, e.g.
        /// http://127.0.0.1:3030). Probe builds only.
        #[arg(long, value_parser = parse_prism_url)]
        prism_url: Option<Url>,
    },
    /// Build a test record and print `{uri, cid, value}`: the JSON record in
    /// `--record` as given, or, with a payload, a `postPrivate` whose
    /// `encodedContent` is that payload encoded with laquna at the URI (the
    /// record's other fields kept). For stub state; test data only.
    Record {
        /// The record's AT-URI (at://did/collection/rkey).
        #[arg(long)]
        uri: String,
        /// A JSON file with the record (its `$type` and clear fields).
        #[arg(long)]
        record: PathBuf,
        /// A text-form payload: these UTF-8 bytes are encoded.
        #[arg(long, conflicts_with = "payload_content")]
        payload_text: Option<String>,
        /// A content-form payload: a JSON file, encoded after the 0xFF marker.
        #[arg(long)]
        payload_content: Option<PathBuf>,
    },
    /// Mint a service JWT signed with a hex secp256k1 key, shaped as prism
    /// sends one (ES256K, low-S, bare `iss` and `aud`, a fresh `jti`): with
    /// the label-consumer stub's `prismKeyHex`, a prism-stub token. Printed
    /// on stdout. Test keys only.
    PrismToken {
        /// The 32-byte private key, hex (the stub's `prismKeyHex`).
        #[arg(long)]
        key_hex: String,
        /// The issuer.
        #[arg(long, default_value = "did:plc:prismstubzaaaaaaaaaaaaaa")]
        iss: String,
        /// The audience (the kryphocron twin's DID for its stream).
        #[arg(long)]
        aud: String,
        /// The method binding.
        #[arg(long, default_value = "com.atproto.label.subscribeLabels")]
        lxm: String,
        /// Lifetime in seconds (negative for an expired token).
        #[arg(long, default_value_t = 60, allow_negative_numbers = true)]
        exp_secs: i64,
    },
}

/// `--prism-url`: an https URL, or plain http to a loopback IP literal
/// (`127.0.0.0/8` or `[::1]`) with an explicit port. Either way only a base:
/// no credentials, path, query or fragment. A host name is refused for http
/// (`localhost` included), so no DNS answer decides whether the loopback
/// rule applies.
///
/// # Errors
///
/// A URL outside those forms, with the reason.
pub fn parse_prism_url(s: &str) -> Result<Url, String> {
    let url = Url::parse(s).map_err(|e| e.to_string())?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("no credentials".into());
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err("a base URL only: no path, query or fragment".into());
    }
    match url.scheme() {
        "https" => Ok(url),
        "http" => {
            let loopback = match url.host() {
                Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
                Some(url::Host::Ipv6(v6)) => v6.is_loopback(),
                _ => false,
            };
            if !loopback {
                return Err("http only to a loopback IP literal (127.0.0.0/8 or [::1])".into());
            }
            if url.port().is_none() {
                return Err("http needs an explicit port other than 80".into());
            }
            Ok(url)
        }
        _ => Err("https, or http to a loopback IP literal".into()),
    }
}

/// The client for a `--prism-url` that [`parse_prism_url`] admitted: strict
/// for https; for a loopback http URL, http and private addresses allowed
/// (the host is an IP literal, so the DNS filter has nothing to do). Still
/// no redirects and the per-call caps. This is the only fetch relaxation of
/// `prism-aud`, and it exists only in a `probe` build.
fn prism_url_client(url: &Url) -> HttpClient {
    if url.scheme() == "http" {
        HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        })
    } else {
        HttpClient::new()
    }
}

impl HttpClient {
    /// Present only in a `probe` build: the `prism-aud --prism-url` loopback
    /// relaxation is compiled in. A default build's test
    /// (`a_build_without_the_probe_feature_has_no_prism_url_relaxation`)
    /// fails if this resolves there.
    #[cfg(test)]
    pub(crate) const PROBE_PRISM_URL_BUILT: bool = true;
}

/// cairn's identity and public URL.
#[derive(Debug, Args)]
pub struct Service {
    /// cairn's signing identity.
    #[command(flatten)]
    pub signing: Signing,
    /// cairn's public https URL (the #atproto_labeler endpoint).
    #[arg(long)]
    pub public_url: Url,
}

/// cairn's service DID and its label key file.
#[derive(Debug, Args)]
pub struct Signing {
    /// cairn's service DID.
    #[arg(long)]
    pub service_did: String,
    /// The label signing key file (mode 0600, owned by you).
    #[arg(long)]
    pub key: PathBuf,
}

/// A PDS and its DID.
#[derive(Debug, Args)]
pub struct Pds {
    /// The PDS's URL.
    #[arg(long)]
    pub pds: Url,
    /// The PDS's own DID (the aud of admin calls; see describeServer).
    #[arg(long)]
    pub target_did: Option<String>,
    /// Allow http and private addresses (a PDS on a private network).
    #[arg(long)]
    pub allow_private: bool,
}

/// The subject of a push: exactly one of account, record or blob.
#[derive(Debug, Args)]
pub struct SubjectArgs {
    /// An account (repoRef).
    #[arg(long, conflicts_with_all = ["record", "blob"])]
    pub account: Option<String>,
    /// A record URI (strongRef, with --cid).
    #[arg(long, requires = "cid", conflicts_with = "blob")]
    pub record: Option<String>,
    /// The record's CID, for --record.
    #[arg(long)]
    pub cid: Option<String>,
    /// A blob CID (repoBlobRef, with --did).
    #[arg(long, requires = "did")]
    pub blob: Option<String>,
    /// The blob's DID, for --blob.
    #[arg(long)]
    pub did: Option<String>,
    /// The record naming the blob (repoBlobRef recordUri), for --blob.
    #[arg(long)]
    pub record_uri: Option<String>,
}

impl SubjectArgs {
    fn subject(&self) -> Option<AdminSubject> {
        if let Some(did) = &self.account {
            return Some(AdminSubject::Repo { did: did.clone() });
        }
        if let (Some(uri), Some(cid)) = (&self.record, &self.cid) {
            return Some(AdminSubject::Record {
                uri: uri.clone(),
                cid: cid.clone(),
            });
        }
        if let (Some(cid), Some(did)) = (&self.blob, &self.did) {
            return Some(AdminSubject::Blob {
                did: did.clone(),
                cid: cid.clone(),
                record_uri: self.record_uri.clone(),
            });
        }
        None
    }
}

fn http(allow_private: bool) -> HttpClient {
    if allow_private {
        HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        })
    } else {
        HttpClient::new()
    }
}

fn load_key(path: &std::path::Path) -> Result<Arc<SigningKey>, ExitCode> {
    SigningKey::load(path).map(Arc::new).map_err(|e| {
        eprintln!("cairn probe: {e}");
        ExitCode::from(crate::error::exit::CONFIG)
    })
}

/// Run one probe.
pub fn run(command: ProbeCommand) -> ExitCode {
    super::runtime().block_on(async move {
        match command {
            ProbeCommand::DidDoc(service) => did_doc_cmd(&service),
            ProbeCommand::Serve { service, listen } => serve_cmd(&service, listen).await,
            ProbeCommand::PdsRead {
                pds,
                uri,
                blob,
                under,
            } => pds_read_cmd(&pds, &uri, blob.as_deref(), &under).await,
            ProbeCommand::PdsPush {
                pds,
                service,
                subject,
                applied,
                takedown_ref,
            } => pds_push_cmd(&pds, &service, &subject, applied, &takedown_ref).await,
            ProbeCommand::PdsReverseTimed {
                pds,
                service,
                subject,
                uri,
                poll_blob,
                interval_ms,
                timeout_secs,
            } => {
                pds_reverse_timed_cmd(
                    &pds,
                    &service,
                    &subject,
                    &uri,
                    poll_blob.as_deref(),
                    Duration::from_millis(interval_ms),
                    Duration::from_secs(timeout_secs),
                )
                .await
            }
            ProbeCommand::PrismAud {
                service,
                prism_did,
                prism_url,
            } => prism_aud_cmd(&service, &prism_did, prism_url.as_ref()).await,
            ProbeCommand::Record {
                uri,
                record,
                payload_text,
                payload_content,
            } => record_cmd(
                &uri,
                &record,
                payload_text.as_deref(),
                payload_content.as_deref(),
            ),
            ProbeCommand::PrismToken {
                key_hex,
                iss,
                aud,
                lxm,
                exp_secs,
            } => match mint_token(&key_hex, &iss, &aud, &lxm, exp_secs) {
                Some(t) => {
                    println!("{t}");
                    ExitCode::SUCCESS
                }
                None => {
                    eprintln!("cairn probe prism-token: --key-hex is not a secp256k1 key");
                    ExitCode::from(2)
                }
            },
        }
    })
}

/// A service JWT signed with the hex key (`None` if it is not a usable
/// secp256k1 key).
pub fn mint_token(key_hex: &str, iss: &str, aud: &str, lxm: &str, exp_secs: i64) -> Option<String> {
    let bytes: [u8; 32] = hex::decode(key_hex.trim()).ok()?.try_into().ok()?;
    proto_blue::crypto::K256Keypair::from_private_key(&bytes).ok()?;
    let key = SigningKey::from_bytes(bytes);
    let now = chrono::Utc::now().timestamp();
    let claims = jwt::Claims {
        iss: iss.to_owned(),
        aud: aud.to_owned(),
        exp: now + exp_secs,
        iat: now,
        jti: hex::encode(proto_blue::crypto::random_bytes(16)),
        lxm: lxm.to_owned(),
    };
    let header = jwt::Header {
        alg: "ES256K".into(),
        typ: Some("JWT".into()),
    };
    Some(jwt::assemble(&header, &claims, |input| {
        key.sign(input).to_vec()
    }))
}

/// `cairn probe record`: a test record's `{uri, cid, value}`.
fn record_cmd(
    uri: &str,
    record: &std::path::Path,
    payload_text: Option<&str>,
    payload_content: Option<&std::path::Path>,
) -> ExitCode {
    use base64::Engine as _;
    let fail = |msg: String| {
        eprintln!("cairn probe record: {msg}");
        ExitCode::from(2)
    };
    let read_json = |p: &std::path::Path| -> Result<serde_json::Value, String> {
        let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))
    };
    let mut rec = match read_json(record) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    let payload = match (payload_text, payload_content) {
        (Some(t), _) => Some(t.as_bytes().to_vec()),
        (None, Some(p)) => match read_json(p) {
            Ok(v) => {
                let mut b = vec![crate::decode::CONTENT_FORM_MARKER];
                b.extend(serde_json::to_vec(&v).unwrap_or_default());
                Some(b)
            }
            Err(e) => return fail(e),
        },
        (None, None) => None,
    };
    if let Some(payload) = payload {
        let parts: Vec<&str> = uri
            .strip_prefix("at://")
            .unwrap_or_default()
            .split('/')
            .collect();
        let [did, collection, rkey] = parts[..] else {
            return fail("--uri must be at://did/collection/rkey".into());
        };
        let enc = match kryphocron::codec::laquna::encode_standalone(
            &payload,
            did,
            collection,
            rkey,
            u64::try_from(chrono::Utc::now().timestamp()).unwrap_or_default(),
        ) {
            Ok(e) => e,
            Err(e) => return fail(format!("encode: {e:?}")),
        };
        rec["encodedContent"] = serde_json::json!({
            "$bytes": base64::engine::general_purpose::STANDARD_NO_PAD.encode(&enc.content)
        });
        rec["encodedContentCodec"] = enc.codec.as_str().into();
        if let Some(g) = enc.generation.as_ref() {
            rec["encodedContentGeneration"] = g.as_str().into();
        }
    }
    let value = match crate::model::record::value_from_json(&rec) {
        Ok(v) => v,
        Err(e) => return fail(format!("record: {e}")),
    };
    let block = match crate::model::record::encode_block(&value) {
        Ok(b) => b,
        Err(e) => return fail(format!("encode block: {e}")),
    };
    let cid = crate::model::cid::RecordCid::of_block(&block);
    println!(
        "{}",
        serde_json::json!({
            "uri": uri,
            "cid": cid.canonical(),
            "value": crate::model::record::value_to_json(&value),
        })
    );
    ExitCode::SUCCESS
}

/// The DID document for `service_did` with `key`'s `#atproto_label` key
/// and `public_url` as the `#atproto_labeler` endpoint.
pub fn did_document(service_did: &str, public_url: &Url, key: &SigningKey) -> serde_json::Value {
    serde_json::json!({
        "id": service_did,
        "verificationMethod": [{
            "id": format!("{service_did}#atproto_label"),
            "type": "Multikey",
            "controller": service_did,
            "publicKeyMultibase": key.public_multibase(),
        }],
        "service": [{
            "id": "#atproto_labeler",
            "type": "AtprotoLabeler",
            "serviceEndpoint": public_url.as_str().trim_end_matches('/'),
        }],
    })
}

fn did_doc_cmd(service: &Service) -> ExitCode {
    let key = match load_key(&service.signing.key) {
        Ok(k) => k,
        Err(c) => return c,
    };
    let doc = did_document(&service.signing.service_did, &service.public_url, &key);
    println!("{}", serde_json::to_string_pretty(&doc).expect("json"));
    eprintln!("label key did:key: {}", key.did_key());
    ExitCode::SUCCESS
}

#[derive(Clone)]
struct ProbeState {
    doc: Arc<serde_json::Value>,
    auth: Arc<ServiceAuth>,
}

/// The probe server's routes.
fn probe_router(doc: serde_json::Value, auth: ServiceAuth) -> Router {
    Router::new()
        .route(
            "/.well-known/did.json",
            get(|State(s): State<ProbeState>| async move { axum::Json((*s.doc).clone()) }),
        )
        .route("/xrpc/{nsid}", get(inbound).post(inbound))
        .with_state(ProbeState {
            doc: Arc::new(doc),
            auth: Arc::new(auth),
        })
}

/// One inbound call: verify, report, answer 501. Writes nothing.
async fn inbound(
    State(s): State<ProbeState>,
    AxPath(nsid): AxPath<String>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let line = inspect(&s.auth, &nsid, &headers).await;
    println!("{line}");
    XrpcError::new(
        StatusCode::NOT_IMPLEMENTED,
        "MethodNotImplemented",
        Some("cairn probe: method not implemented (service JWT recorded)"),
    )
}

/// What the inbound route reports for one call: the token's claims as
/// sent, and the verifier's verdict with the `aud` form.
async fn inspect(auth: &ServiceAuth, nsid: &str, headers: &HeaderMap) -> serde_json::Value {
    let authorization = headers.get("authorization").and_then(|v| v.to_str().ok());
    let claims = authorization
        .and_then(|h| h.strip_prefix("Bearer "))
        .and_then(|t| jwt::parse(t).ok())
        .map(|p| p.claims);
    let verified = auth.verify_header(authorization, nsid).await;
    serde_json::json!({
        "probe": "inbound_service_jwt",
        "lxm_expected": nsid,
        "iss": claims.as_ref().map(|c| c.iss.clone()),
        "aud": claims.as_ref().map(|c| c.aud.clone()),
        "lxm": claims.as_ref().map(|c| c.lxm.clone()),
        "exp_minus_iat": claims.as_ref().map(|c| c.exp - c.iat),
        "atproto_proxy": headers.get("atproto-proxy").and_then(|v| v.to_str().ok()),
        "verified": verified.is_ok(),
        "aud_form": verified.as_ref().ok().map(|v| v.aud_form.as_str()),
        "refusal": verified.as_ref().err().map(ToString::to_string),
    })
}

async fn serve_cmd(service: &Service, listen: SocketAddr) -> ExitCode {
    let key = match load_key(&service.signing.key) {
        Ok(k) => k,
        Err(c) => return c,
    };
    let doc = did_document(&service.signing.service_did, &service.public_url, &key);
    let auth = ServiceAuth::new(
        &service.signing.service_did,
        DidResolver::new(HttpClient::new()),
        Arc::new(SystemClock),
    );
    let listener = match tokio::net::TcpListener::bind(listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cairn probe serve: cannot bind {listen}: {}", e.kind());
            return ExitCode::FAILURE;
        }
    };
    eprintln!("cairn probe serve: listening on {listen}; DID document and /xrpc/* (501)");
    match axum::serve(listener, probe_router(doc, auth)).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cairn probe serve: {}", e.kind());
            ExitCode::FAILURE
        }
    }
}

fn parse_record_uri(uri: &str) -> Option<(String, String, String)> {
    let rest = uri.strip_prefix("at://")?;
    let mut it = rest.splitn(3, '/');
    let (did, collection, rkey) = (it.next()?, it.next()?, it.next()?);
    (!did.is_empty() && !collection.is_empty() && !rkey.is_empty() && !rkey.contains('/'))
        .then(|| (did.to_owned(), collection.to_owned(), rkey.to_owned()))
}

fn describe_record(answer: &RecordAnswer) -> serde_json::Value {
    match answer {
        RecordAnswer::Version(v) => serde_json::json!({
            "class": "version",
            "cid": v.cid,
            "type": v.value.0.get("$type"),
        }),
        RecordAnswer::NotFound => serde_json::json!({"class": "RecordNotFound"}),
        RecordAnswer::Failed(f) => {
            serde_json::json!({"class": "failed", "failure": failure_json(f)})
        }
    }
}

fn failure_json(f: &ReadFailure) -> serde_json::Value {
    match f {
        ReadFailure::Xrpc { status, error } => {
            serde_json::json!({"status": status, "error": error})
        }
        ReadFailure::Status(s) => serde_json::json!({"status": s, "error": null}),
        other => serde_json::json!({"reason": other.to_string()}),
    }
}

fn pds_client(pds: &Pds, signer: ServiceSigner) -> PdsClient {
    // The probe calls stubs: no target headers.
    PdsClient::new(
        http(pds.allow_private),
        signer,
        Arc::new(SystemClock),
        crate::clients::pds::PdsHeaders::default(),
    )
}

/// A signer that is never used to sign (for reads).
fn read_only_signer() -> ServiceSigner {
    ServiceSigner::new(
        "did:web:unused.invalid",
        Arc::new(SigningKey::from_bytes([1; 32])),
        Arc::new(SystemClock),
    )
}

fn failed_json(f: &ReadFailure) -> serde_json::Value {
    serde_json::json!({"class": "failed", "failure": failure_json(f)})
}

fn account_json(step: &AccountStep) -> serde_json::Value {
    match step {
        AccountStep::State(s) => serde_json::json!({"class": "state", "state": s.as_str()}),
        AccountStep::Failed(f) => failed_json(f),
    }
}

/// Every PDS read for `uri` (and `blob`), each
/// sent whatever the others answered, so the run sees every answer; then
/// cairn's own account check (`getRepoStatus`, then `getLatestCommit`; it
/// never sends getRecord).
async fn pds_read_json(
    pds: &Pds,
    uri: &str,
    blob: Option<&str>,
    under: &str,
) -> Result<serde_json::Value, String> {
    let (did, collection, rkey) = parse_record_uri(uri).ok_or("not a record AT-URI")?;
    let client = pds_client(pds, read_only_signer());
    let mut rows = Vec::new();
    let mut row = |read: &str, answer: serde_json::Value| {
        rows.push(serde_json::json!({"read": read, "under": under, "answer": answer}));
    };

    let repo = client.get_repo_status(&pds.pds, &did).await;
    row(
        "getRepoStatus",
        match &repo.outcome {
            Ok(s) => serde_json::json!({
                "class": "parsed", "active": s.active, "status": s.status, "rev": s.rev,
                "step": account_json(&AccountStep::of_repo_status(&repo.outcome)),
            }),
            Err(f) => {
                let mut v = failed_json(f);
                v["step"] = account_json(&AccountStep::of_repo_status(&repo.outcome));
                v
            }
        },
    );
    let commit = client.get_latest_commit(&pds.pds, &did).await;
    row(
        "getLatestCommit",
        match &commit.outcome {
            Ok(c) => serde_json::json!({"class": "parsed", "rev": c.rev, "cid": c.cid}),
            Err(f) => failed_json(f),
        },
    );
    let record = client
        .get_record(
            &pds.pds,
            &RecordRef {
                did: &did,
                collection: &collection,
                rkey: &rkey,
            },
            None,
        )
        .await;
    row("getRecord", describe_record(&record.outcome));
    let page = client
        .list_records(&pds.pds, &did, &collection, 100, None)
        .await;
    row(
        "listRecords",
        match &page.outcome {
            Ok(p) => serde_json::json!({
                "class": "page",
                "count": p.records.len(),
                "uri_listed": p.records.iter().any(|r| r.uri == uri),
            }),
            Err(f) => failed_json(f),
        },
    );
    row(
        "sync.getRecord",
        sync_get_record_json(pds, &did, &collection, &rkey).await,
    );
    if let Some(cid) = blob {
        row("getBlob", get_blob_json(pds, &did, cid).await);
    }
    let check = client.account_state(&pds.pds, &did).await;
    Ok(serde_json::json!({
        "probe": "pds_read",
        "uri": uri,
        "under": under,
        "rows": rows,
        "account_check": account_json(&check.outcome),
    }))
}

/// `com.atproto.sync.getRecord`: a CAR on success (its size only).
async fn sync_get_record_json(
    pds: &Pds,
    did: &str,
    collection: &str,
    rkey: &str,
) -> serde_json::Value {
    let mut url = match pds.pds.join("/xrpc/com.atproto.sync.getRecord") {
        Ok(u) => u,
        Err(_) => return serde_json::json!({"class": "failed", "reason": "bad PDS URL"}),
    };
    url.query_pairs_mut()
        .append_pair("did", did)
        .append_pair("collection", collection)
        .append_pair("rkey", rkey);
    let limits = Limits {
        timeout: Duration::from_secs(30),
        max_bytes: 8 * 1024 * 1024,
    };
    match http(pds.allow_private)
        .get(&url, reqwest::header::HeaderMap::new(), limits)
        .await
    {
        Ok(a) if a.status == 200 => {
            serde_json::json!({"class": "car", "status": 200, "bytes": a.body.len()})
        }
        Ok(a) => serde_json::json!({
            "class": "failed",
            "status": a.status,
            "error": xrpc_error_name(&a),
        }),
        Err(e) => serde_json::json!({"class": "failed", "reason": e.to_string()}),
    }
}

/// One answer as the table's "Answer" cell: status, error name or what was
/// served. Never a value.
fn answer_cell(a: &serde_json::Value) -> String {
    let s = |k: &str| a[k].as_str().unwrap_or("").to_owned();
    let failure = |f: &serde_json::Value| match (&f["status"], f["error"].as_str()) {
        (serde_json::Value::Number(n), Some(e)) => format!("{n} {e}"),
        (serde_json::Value::Number(n), None) => format!("{n}"),
        _ => f["reason"].as_str().unwrap_or("failed").to_owned(),
    };
    match a["class"].as_str().unwrap_or("") {
        "parsed" if a.get("active").is_some() => format!(
            "200 active={} status={}",
            a["active"],
            a["status"].as_str().unwrap_or("-")
        ),
        "parsed" => format!("200 rev={}", s("rev")),
        "version" => format!("200 version {} {}", s("cid"), s("type")),
        "RecordNotFound" => "400 RecordNotFound".to_owned(),
        "page" => format!(
            "200 {} records, uri listed: {}",
            a["count"], a["uri_listed"]
        ),
        "car" => format!("200 CAR, {} bytes", a["bytes"]),
        "bytes" => format!(
            "200 {} bytes, sha256 matches CID: {}",
            a["bytes"], a["sha256_matches_cid"]
        ),
        "state" => s("state"),
        "failed" if a.get("failure").is_some() => failure(&a["failure"]),
        "failed" => failure(a),
        other => other.to_owned(),
    }
}

/// The run as `| Read | Under | Answer |` rows.
fn pds_read_table(v: &serde_json::Value) -> String {
    let mut out = String::from("| Read | Under | Answer |\n|---|---|---|\n");
    for r in v["rows"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "| `{}` | {} | {} |\n",
            r["read"].as_str().unwrap_or(""),
            r["under"].as_str().unwrap_or(""),
            answer_cell(&r["answer"])
        ));
    }
    out.push_str(&format!(
        "| cairn account check (`getRepoStatus`, then `getLatestCommit`) | {} | {} |\n",
        v["under"].as_str().unwrap_or(""),
        answer_cell(&v["account_check"])
    ));
    out
}

async fn get_blob_json(pds: &Pds, did: &str, cid: &str) -> serde_json::Value {
    let mut url = match pds.pds.join("/xrpc/com.atproto.sync.getBlob") {
        Ok(u) => u,
        Err(_) => return serde_json::json!({"class": "failed", "reason": "bad PDS URL"}),
    };
    url.query_pairs_mut()
        .append_pair("did", did)
        .append_pair("cid", cid);
    let limits = Limits {
        timeout: Duration::from_secs(60),
        max_bytes: 64 * 1024 * 1024,
    };
    match http(pds.allow_private)
        .get(&url, reqwest::header::HeaderMap::new(), limits)
        .await
    {
        Ok(a) if a.status == 200 => serde_json::json!({
            "class": "bytes",
            "status": 200,
            "bytes": a.body.len(),
            "content_type": a.header("content-type"),
            "sha256_matches_cid": crate::model::cid::BlobCid::parse(cid)
                .map(|c| *c.digest() == proto_blue::crypto::sha256(&a.body))
                .ok(),
        }),
        Ok(a) => serde_json::json!({
            "class": "failed",
            "status": a.status,
            "error": xrpc_error_name(&a),
        }),
        Err(e) => serde_json::json!({"class": "failed", "reason": e.to_string()}),
    }
}

async fn pds_read_cmd(pds: &Pds, uri: &str, blob: Option<&str>, under: &str) -> ExitCode {
    match pds_read_json(pds, uri, blob, under).await {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).expect("json"));
            println!();
            print!("{}", pds_read_table(&v));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("cairn probe pds-read: {e}");
            ExitCode::FAILURE
        }
    }
}

fn push_json(outcome: &PushOutcome) -> serde_json::Value {
    match outcome {
        PushOutcome::Success => serde_json::json!({"class": "success"}),
        PushOutcome::MayHaveApplied(m) => {
            serde_json::json!({"class": "may_have_applied", "detail": m})
        }
        PushOutcome::RateLimited { reset } => {
            serde_json::json!({"class": "rate_limited", "reset": reset.map(|r| r.to_rfc3339())})
        }
        PushOutcome::Unreachable(m) | PushOutcome::Failure(m) => {
            serde_json::json!({"class": "failure", "detail": m})
        }
    }
}

fn status_json(outcome: &StatusOutcome) -> serde_json::Value {
    match outcome {
        StatusOutcome::Status(t) => {
            serde_json::json!({"class": "parsed", "applied": t.applied, "ref": t.r#ref})
        }
        StatusOutcome::RateLimited { reset } => {
            serde_json::json!({"class": "rate_limited", "reset": reset.map(|r| r.to_rfc3339())})
        }
        StatusOutcome::Failed(f) => {
            serde_json::json!({"class": "failed", "failure": failure_json(f)})
        }
    }
}

fn admin_parts(
    pds: &Pds,
    service: &Signing,
    subject: &SubjectArgs,
) -> Result<(PdsClient, String, AdminSubject), ExitCode> {
    let Some(target) = pds.target_did.clone() else {
        eprintln!("cairn probe: --target-did is required (the PDS's DID, from describeServer)");
        return Err(ExitCode::from(64));
    };
    let Some(admin_subject) = subject.subject() else {
        eprintln!("cairn probe: give --account, --record with --cid, or --blob with --did");
        return Err(ExitCode::from(64));
    };
    let key = load_key(&service.key)?;
    let signer = ServiceSigner::new(&service.service_did, key, Arc::new(SystemClock));
    Ok((pds_client(pds, signer), target, admin_subject))
}

async fn pds_push_cmd(
    pds: &Pds,
    service: &Signing,
    subject: &SubjectArgs,
    applied: bool,
    takedown_ref: &str,
) -> ExitCode {
    let (client, target, admin_subject) = match admin_parts(pds, service, subject) {
        Ok(p) => p,
        Err(c) => return c,
    };
    let takedown = Takedown {
        applied,
        r#ref: applied.then(|| takedown_ref.to_owned()),
    };
    let push = client
        .update_subject_status(&pds.pds, &target, &admin_subject, &takedown)
        .await;
    let status = client
        .get_subject_status(&pds.pds, &target, &admin_subject)
        .await;
    let out = serde_json::json!({
        "probe": "pds_push",
        "subject": admin_subject.to_json(),
        "applied": applied,
        "updateSubjectStatus": push_json(&push.outcome),
        "getSubjectStatus": status_json(&status.outcome),
    });
    println!("{}", serde_json::to_string_pretty(&out).expect("json"));
    if push.outcome == PushOutcome::Success {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

async fn pds_reverse_timed_cmd(
    pds: &Pds,
    service: &Signing,
    subject: &SubjectArgs,
    uri: &str,
    poll_blob: Option<&str>,
    interval: Duration,
    timeout: Duration,
) -> ExitCode {
    let (client, target, admin_subject) = match admin_parts(pds, service, subject) {
        Ok(p) => p,
        Err(c) => return c,
    };
    let Some((did, collection, rkey)) = parse_record_uri(uri) else {
        eprintln!("cairn probe: --uri is not a record AT-URI");
        return ExitCode::from(64);
    };
    let record = RecordRef {
        did: &did,
        collection: &collection,
        rkey: &rkey,
    };
    let is_account = matches!(admin_subject, AdminSubject::Repo { .. });
    let started = Instant::now();
    let push = client
        .update_subject_status(
            &pds.pds,
            &target,
            &admin_subject,
            &Takedown {
                applied: false,
                r#ref: None,
            },
        )
        .await;
    if push.outcome != PushOutcome::Success {
        println!(
            "{}",
            serde_json::json!({"probe": "pds_reverse_timed", "updateSubjectStatus": push_json(&push.outcome)})
        );
        return ExitCode::FAILURE;
    }
    // Confirmed = getSubjectStatus shows the takedown lifted.
    let confirmed = loop {
        let s = client
            .get_subject_status(&pds.pds, &target, &admin_subject)
            .await;
        if matches!(&s.outcome, StatusOutcome::Status(t) if !t.applied) {
            break Instant::now();
        }
        if started.elapsed() > timeout {
            println!(
                "{}",
                serde_json::json!({"probe": "pds_reverse_timed", "confirmed": false,
                                   "last_getSubjectStatus": status_json(&s.outcome)})
            );
            return ExitCode::FAILURE;
        }
        tokio::time::sleep(interval).await;
    };
    let mut record_served: Option<Duration> = None;
    let mut repo_active: Option<Duration> = if is_account {
        None
    } else {
        Some(Duration::ZERO)
    };
    let mut blob_served: Option<Duration> = if poll_blob.is_some() {
        None
    } else {
        Some(Duration::ZERO)
    };
    let mut polls = 0u64;
    let mut first_record = None;
    let mut first_repo = None;
    let mut first_blob = None;
    loop {
        polls += 1;
        if let (None, Some(cid)) = (blob_served, poll_blob) {
            let b = get_blob_json(pds, &did, cid).await;
            if first_blob.is_none() {
                first_blob = Some(b.clone());
            }
            if b["class"] == "bytes" {
                blob_served = Some(confirmed.elapsed());
            }
        }
        if record_served.is_none() {
            let r = client.get_record(&pds.pds, &record, None).await;
            if first_record.is_none() {
                first_record = Some(describe_record(&r.outcome));
            }
            if matches!(r.outcome, RecordAnswer::Version(_)) {
                record_served = Some(confirmed.elapsed());
            }
        }
        if repo_active.is_none() {
            let s = client.get_repo_status(&pds.pds, &did).await;
            if first_repo.is_none() {
                first_repo = Some(match &s.outcome {
                    Ok(st) => serde_json::json!({"active": st.active, "status": st.status}),
                    Err(f) => failure_json(f),
                });
            }
            if s.outcome.as_ref().is_ok_and(|st| st.active) {
                repo_active = Some(confirmed.elapsed());
            }
        }
        if record_served.is_some() && repo_active.is_some() && blob_served.is_some() {
            break;
        }
        if confirmed.elapsed() > timeout {
            break;
        }
        tokio::time::sleep(interval).await;
    }
    let done = record_served.is_some() && repo_active.is_some() && blob_served.is_some();
    let out = serde_json::json!({
        "probe": "pds_reverse_timed",
        "subject": admin_subject.to_json(),
        "push_to_confirmed_ms": (confirmed - started).as_millis() as u64,
        "first_getRecord_after_confirm": first_record,
        "first_getRepoStatus_after_confirm": first_repo,
        "record_served_after_confirm_ms": record_served.map(|d| d.as_millis() as u64),
        "repo_active_after_confirm_ms": if is_account { repo_active.map(|d| d.as_millis() as u64) } else { None },
        "first_getBlob_after_confirm": first_blob,
        "blob_served_after_confirm_ms": if poll_blob.is_some() { blob_served.map(|d| d.as_millis() as u64) } else { None },
        "polls": polls,
        "poll_interval_ms": interval.as_millis() as u64,
        "gave_up": !done,
    });
    println!("{}", serde_json::to_string_pretty(&out).expect("json"));
    if done {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

async fn prism_aud_cmd(service: &Signing, prism_did: &str, prism_url: Option<&Url>) -> ExitCode {
    let key = match load_key(&service.key) {
        Ok(k) => k,
        Err(c) => return c,
    };
    let (http, endpoint) = match prism_url {
        // `--prism-url`: the DID document is not read.
        Some(url) => (prism_url_client(url), url.clone()),
        None => {
            let http = HttpClient::new();
            let resolver = DidResolver::new(http.clone());
            match resolver.resolve(prism_did, Freshness::Fresh).await {
                Ok(doc) => match doc.appview_endpoint() {
                    Some(e) => (http, e),
                    None => {
                        eprintln!(
                            "cairn probe prism-aud: prism's DID document has no #bsky_appview"
                        );
                        return ExitCode::FAILURE;
                    }
                },
                Err(e) => {
                    eprintln!("cairn probe prism-aud: cannot resolve {prism_did}: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
    };
    let signer = ServiceSigner::new(&service.service_did, key, Arc::new(SystemClock));
    match prism_aud_json(&http, &endpoint, &signer, prism_did, prism_url.is_some()).await {
        Some(out) => {
            println!("{}", serde_json::to_string_pretty(&out).expect("json"));
            ExitCode::SUCCESS
        }
        None => ExitCode::FAILURE,
    }
}

/// One `getMemberships` read of `endpoint` per `aud` form, `prism_did` the
/// subject of each; `None` when the endpoint cannot take the method path.
async fn prism_aud_json(
    http: &HttpClient,
    endpoint: &Url,
    signer: &ServiceSigner,
    prism_did: &str,
    endpoint_from_flag: bool,
) -> Option<serde_json::Value> {
    let url = endpoint.join(&format!("/xrpc/{GET_MEMBERSHIPS}")).ok()?;
    let mut results = Vec::new();
    for (form, aud) in [
        ("bare", prism_did.to_owned()),
        ("bsky_appview", format!("{prism_did}#bsky_appview")),
        ("atproto_labeler", format!("{prism_did}#atproto_labeler")),
    ] {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::AUTHORIZATION,
            reqwest::header::HeaderValue::from_str(&signer.bearer(&aud, GET_MEMBERSHIPS))
                .expect("header"),
        );
        let limits = Limits {
            timeout: Duration::from_secs(10),
            max_bytes: 1024 * 1024,
        };
        let r = match http.get(&url, headers, limits).await {
            Ok(a) => {
                let body: serde_json::Value =
                    serde_json::from_slice(&a.body).unwrap_or(serde_json::Value::Null);
                serde_json::json!({
                    "aud_form": form, "aud": aud, "status": a.status,
                    "error": body.get("error"), "publicScope": body.get("publicScope"),
                })
            }
            Err(e) => serde_json::json!({"aud_form": form, "aud": aud, "failed": e.to_string()}),
        };
        results.push(r);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Some(serde_json::json!({
        "probe": "prism_aud",
        "endpoint": endpoint.as_str(),
        "endpoint_source": if endpoint_from_flag { "--prism-url" } else { "did_document" },
        "iss": signer.iss(),
        "results": results,
    }))
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;
    use crate::auth::service::tests::{Issuer, SERVICE, doc as issuer_doc, verifier};
    use crate::clock::ManualClock;
    use crate::testing::{Reply, StubServer};

    #[test]
    fn prism_token_mints_the_claims_asked_and_refuses_a_bad_key() {
        let key = hex::encode([0x42u8; 32]);
        let t = mint_token(
            &key,
            "did:plc:prismstubzaaaaaaaaaaaaaa",
            "did:web:p.example",
            "x.y.z",
            60,
        )
        .unwrap();
        let parsed = jwt::parse(&t).unwrap();
        assert_eq!(parsed.header.alg, "ES256K");
        assert_eq!(parsed.claims.iss, "did:plc:prismstubzaaaaaaaaaaaaaa");
        assert_eq!(parsed.claims.aud, "did:web:p.example");
        assert_eq!(parsed.claims.lxm, "x.y.z");
        assert_eq!(parsed.claims.exp - parsed.claims.iat, 60);
        let again = mint_token(&key, "a", "b", "c", -5).unwrap();
        let again = jwt::parse(&again).unwrap();
        assert_ne!(again.claims.jti, parsed.claims.jti);
        assert!(again.claims.exp < again.claims.iat, "expired on demand");
        assert!(mint_token("zz", "a", "b", "c", 60).is_none());
        assert!(mint_token(&hex::encode([0u8; 32]), "a", "b", "c", 60).is_none());
    }

    #[test]
    fn the_did_document_carries_the_label_key_and_the_labeler_endpoint() {
        let key = SigningKey::from_bytes([0x42; 32]);
        let doc = did_document(
            "did:web:mod.example",
            &Url::parse("https://mod.example/").unwrap(),
            &key,
        );
        let parsed: crate::clients::did::DidDocument = serde_json::from_value(doc).unwrap();
        assert_eq!(
            parsed.verification_key("atproto_label"),
            Some(key.public_multibase().as_str())
        );
        assert_eq!(
            parsed.service_endpoint("atproto_labeler").unwrap().as_str(),
            "https://mod.example/"
        );
    }

    #[tokio::test]
    async fn the_inbound_route_verifies_reports_and_answers_501() {
        let clock = ManualClock::at(Utc::now());
        let (stub, auth) = verifier(clock).await;
        let (alice, mb) = Issuer::k256("did:plc:alicezaaaaaaaaaaaaaaaaaa");
        stub.script(
            "GET",
            "/did:plc:alicezaaaaaaaaaaaaaaaaaa",
            [Reply::json(
                200,
                &issuer_doc("did:plc:alicezaaaaaaaaaaaaaaaaaa", &mb),
            )],
        );
        let key = SigningKey::from_bytes([0x42; 32]);
        let doc = did_document(SERVICE, &Url::parse("https://mod.example").unwrap(), &key);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server =
            tokio::spawn(async move { axum::serve(listener, probe_router(doc, auth)).await });

        let client = reqwest::Client::new();
        let token = alice.token(|_, c| {
            c.lxm = "com.atproto.moderation.createReport".into();
            c.aud = format!("{SERVICE}#atproto_labeler");
        });
        let resp = client
            .post(format!(
                "http://{addr}/xrpc/com.atproto.moderation.createReport"
            ))
            .header("authorization", format!("Bearer {token}"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 501);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"], "MethodNotImplemented");

        let resp = client
            .get(format!("http://{addr}/.well-known/did.json"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let served: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(served["id"], SERVICE);
        server.abort();
    }

    #[tokio::test]
    async fn the_report_names_the_aud_form_or_the_refusal() {
        let clock = ManualClock::at(Utc::now());
        let (stub, auth) = verifier(clock).await;
        let (alice, mb) = Issuer::k256("did:plc:alicezaaaaaaaaaaaaaaaaaa");
        stub.script(
            "GET",
            "/did:plc:alicezaaaaaaaaaaaaaaaaaa",
            [Reply::json(
                200,
                &issuer_doc("did:plc:alicezaaaaaaaaaaaaaaaaaa", &mb),
            )],
        );
        let nsid = "com.atproto.moderation.createReport";
        let headers = |token: String| {
            let mut h = HeaderMap::new();
            h.insert("authorization", format!("Bearer {token}").parse().unwrap());
            h.insert(
                "atproto-proxy",
                format!("{SERVICE}#atproto_labeler").parse().unwrap(),
            );
            h
        };
        let labeler = alice.token(|_, c| {
            c.lxm = nsid.into();
            c.aud = format!("{SERVICE}#atproto_labeler");
        });
        let r = inspect(&auth, nsid, &headers(labeler)).await;
        assert_eq!(r["verified"], true);
        assert_eq!(r["aud_form"], "labeler");
        assert_eq!(r["aud"], format!("{SERVICE}#atproto_labeler"));
        assert_eq!(r["exp_minus_iat"], 60);
        assert_eq!(r["atproto_proxy"], format!("{SERVICE}#atproto_labeler"));

        let bare = alice.token(|_, c| c.lxm = nsid.into());
        let r = inspect(&auth, nsid, &headers(bare)).await;
        assert_eq!(r["aud_form"], "bare");

        let foreign = alice.token(|_, c| {
            c.lxm = nsid.into();
            c.aud = "did:web:other.example".into();
        });
        let r = inspect(&auth, nsid, &headers(foreign)).await;
        assert_eq!(r["verified"], false);
        assert_eq!(
            r["aud"], "did:web:other.example",
            "the sent aud is reported"
        );
        assert_eq!(r["refusal"], "aud is not this service");
    }

    #[tokio::test]
    async fn reverse_timed_waits_for_confirmation_then_for_the_pds_to_serve() {
        let stub = StubServer::start().await;
        stub.script(
            "POST",
            "/xrpc/com.atproto.admin.updateSubjectStatus",
            [Reply::json(200, &serde_json::json!({}))],
        );
        stub.script(
            "GET",
            "/xrpc/com.atproto.admin.getSubjectStatus",
            [
                Reply::json(200, &serde_json::json!({"takedown": {"applied": true}})),
                Reply::json(200, &serde_json::json!({"takedown": {"applied": false}})),
            ],
        );
        stub.script(
            "GET",
            "/xrpc/com.atproto.repo.getRecord",
            [
                Reply::xrpc_error(400, "RepoTakendown", "x"),
                Reply::xrpc_error(400, "RecordNotFound", "x"),
                Reply::json(
                    200,
                    &serde_json::json!({
                        "uri": "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3k", "cid": "bafyrei",
                        "value": {"$type": "app.bsky.feed.post"}
                    }),
                ),
            ],
        );
        stub.script(
            "GET",
            "/xrpc/com.atproto.sync.getRepoStatus",
            [
                Reply::json(
                    200,
                    &serde_json::json!({"did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "active": false}),
                ),
                Reply::json(
                    200,
                    &serde_json::json!({"did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "active": true}),
                ),
            ],
        );
        let pds = Pds {
            pds: Url::parse(&stub.url()).unwrap(),
            target_did: Some("did:web:pds.example".into()),
            allow_private: true,
        };
        let signing = Signing {
            service_did: "did:web:mod.example".into(),
            key: crate::testing::key_file(),
        };
        let subject = SubjectArgs {
            account: Some("did:plc:azaaaaaaaaaaaaaaaaaaaaaa".into()),
            record: None,
            cid: None,
            blob: None,
            did: None,
            record_uri: None,
        };
        let code = pds_reverse_timed_cmd(
            &pds,
            &signing,
            &subject,
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3k",
            None,
            Duration::from_millis(10),
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            stub.requests_to("/xrpc/com.atproto.admin.getSubjectStatus")
                .len(),
            2,
            "polled until the lift was confirmed"
        );
        assert_eq!(
            stub.requests_to("/xrpc/com.atproto.repo.getRecord").len(),
            3
        );
        let push: serde_json::Value = serde_json::from_slice(
            &stub.requests_to("/xrpc/com.atproto.admin.updateSubjectStatus")[0].body,
        )
        .unwrap();
        assert_eq!(push["takedown"], serde_json::json!({"applied": false}));
    }

    #[test]
    fn record_uris_split() {
        assert_eq!(
            parse_record_uri("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3k"),
            Some((
                "did:plc:azaaaaaaaaaaaaaaaaaaaaaa".into(),
                "app.bsky.feed.post".into(),
                "3k".into()
            ))
        );
        assert_eq!(
            parse_record_uri("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post"),
            None
        );
        assert_eq!(parse_record_uri("https://x"), None);
    }

    #[tokio::test]
    async fn pds_read_reports_classes_without_values() {
        let stub = StubServer::start().await;
        stub.script(
            "GET",
            "/xrpc/com.atproto.repo.getRecord",
            [Reply::xrpc_error(400, "RepoTakendown", "taken down")],
        );
        stub.script(
            "GET",
            "/xrpc/com.atproto.sync.getRepoStatus",
            [Reply::json(
                200,
                &serde_json::json!({"did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "active": false, "status": "takendown"}),
            )],
        );
        stub.script(
            "GET",
            "/xrpc/com.atproto.sync.getBlob",
            [Reply::xrpc_error(400, "BlobNotFound", "x")],
        );
        stub.script(
            "GET",
            "/xrpc/com.atproto.sync.getLatestCommit",
            [Reply::xrpc_error(400, "RepoTakendown", "x")],
        );
        stub.script(
            "GET",
            "/xrpc/com.atproto.repo.listRecords",
            [Reply::json(
                200,
                &serde_json::json!({"records": [{
                    "uri": "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3k", "cid": "bafyrei",
                    "value": {"$type": "app.bsky.feed.post", "text": "SECRET-VALUE"}}]}),
            )],
        );
        stub.script(
            "GET",
            "/xrpc/com.atproto.sync.getRecord",
            [Reply::status(200).body(vec![1u8; 77])],
        );
        let pds = Pds {
            pds: Url::parse(&stub.url()).unwrap(),
            target_did: None,
            allow_private: true,
        };
        let v = pds_read_json(
            &pds,
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3k",
            Some("bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"),
            "account takedown",
        )
        .await
        .unwrap();
        let reads: Vec<&str> = v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["read"].as_str().unwrap())
            .collect();
        assert_eq!(
            reads,
            [
                "getRepoStatus",
                "getLatestCommit",
                "getRecord",
                "listRecords",
                "sync.getRecord",
                "getBlob"
            ]
        );
        let row = |i: usize| &v["rows"][i]["answer"];
        assert_eq!(row(0)["status"], "takendown");
        assert_eq!(row(0)["step"]["state"], "takendown");
        assert_eq!(row(1)["failure"]["error"], "RepoTakendown");
        assert_eq!(row(2)["failure"]["error"], "RepoTakendown");
        assert_eq!(row(3)["uri_listed"], true);
        assert_eq!(row(4)["bytes"], 77);
        assert_eq!(row(5)["error"], "BlobNotFound");
        assert_eq!(v["rows"][0]["under"], "account takedown");
        assert_eq!(v["account_check"]["state"], "takendown");
        // The account check stopped at its first read: one more getRepoStatus, no
        // more getLatestCommit, and it sent no getRecord.
        assert_eq!(
            stub.requests_to("/xrpc/com.atproto.sync.getRepoStatus")
                .len(),
            2
        );
        assert_eq!(
            stub.requests_to("/xrpc/com.atproto.sync.getLatestCommit")
                .len(),
            1
        );
        assert_eq!(
            stub.requests_to("/xrpc/com.atproto.repo.getRecord").len(),
            1
        );
        let table = pds_read_table(&v);
        for line in [
            "| Read | Under | Answer |",
            "| `getRepoStatus` | account takedown | 200 active=false status=takendown |",
            "| `getLatestCommit` | account takedown | 400 RepoTakendown |",
            "| `getRecord` | account takedown | 400 RepoTakendown |",
            "| `listRecords` | account takedown | 200 1 records, uri listed: true |",
            "| `sync.getRecord` | account takedown | 200 CAR, 77 bytes |",
            "| `getBlob` | account takedown | 400 BlobNotFound |",
            "| cairn account check (`getRepoStatus`, then `getLatestCommit`) | account takedown | takendown |",
        ] {
            assert!(table.contains(line), "{line}\n{table}");
        }
        let all = format!("{v}{table}");
        assert!(!all.contains("SECRET-VALUE"), "no record value printed");
    }

    #[test]
    fn prism_url_admits_https_and_loopback_http_only() {
        for ok in [
            "https://prism.example",
            "https://prism.example:8443/",
            "http://127.0.0.1:3030",
            "http://127.9.9.9:3030/",
            "http://[::1]:3030",
        ] {
            parse_prism_url(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            // A name, even one that resolves to loopback: no DNS answer
            // decides the rule.
            "http://localhost:3030",
            "http://prism.example:3030",
            // Private but not loopback.
            "http://10.0.0.1:3030",
            "http://192.168.1.10:3030",
            "http://[fd00::1]:3030",
            // No explicit port (80 is the default and dropped).
            "http://127.0.0.1",
            "http://127.0.0.1:80",
            // Other schemes, credentials, non-base URLs.
            "ws://127.0.0.1:3030",
            "ftp://127.0.0.1:3030",
            "http://u:p@127.0.0.1:3030",
            "https://u@prism.example",
            "http://127.0.0.1:3030/xrpc",
            "http://127.0.0.1:3030/?x=1",
            "https://prism.example/#f",
        ] {
            assert!(parse_prism_url(bad).is_err(), "{bad} must be refused");
        }
        // Only the loopback http form relaxes the client.
        assert_eq!(
            prism_url_client(&parse_prism_url("https://prism.example").unwrap()).policy(),
            FetchPolicy::STRICT
        );
        // The flag parses on the command line; a refused URL fails parsing.
        use clap::Parser as _;
        let base = [
            "cairn",
            "probe",
            "prism-aud",
            "--service-did",
            "did:web:mod.example",
            "--key",
            "/k",
            "--prism-did",
            "did:web:prism.example",
        ];
        let ok = super::super::Cli::try_parse_from(
            base.iter()
                .copied()
                .chain(["--prism-url", "http://127.0.0.1:3030"]),
        )
        .unwrap();
        let super::super::Command::Probe { command } = ok.command else {
            panic!("not probe")
        };
        let ProbeCommand::PrismAud { prism_url, .. } = *command else {
            panic!("not prism-aud")
        };
        assert_eq!(prism_url.unwrap().as_str(), "http://127.0.0.1:3030/");
        assert!(
            super::super::Cli::try_parse_from(
                base.iter()
                    .copied()
                    .chain(["--prism-url", "http://10.0.0.1:3030"])
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn prism_url_skips_the_did_document_and_keeps_the_aud_subject() {
        let stub = StubServer::start().await;
        stub.script(
            "GET",
            &format!("/xrpc/{GET_MEMBERSHIPS}"),
            [
                Reply::json(200, &serde_json::json!({"publicScope": []})),
                Reply::xrpc_error(401, "BadAud", "x"),
                Reply::xrpc_error(401, "BadAud", "x"),
            ],
        );
        // The stub speaks http on 127.0.0.1, as a local prism does.
        let endpoint = parse_prism_url(&stub.url()).unwrap();
        let http = prism_url_client(&endpoint);
        let signer = ServiceSigner::new(
            "did:web:mod.example",
            Arc::new(SigningKey::from_bytes([0x42; 32])),
            Arc::new(SystemClock),
        );
        let v = prism_aud_json(&http, &endpoint, &signer, "did:web:prism.example", true)
            .await
            .unwrap();
        assert_eq!(v["endpoint_source"], "--prism-url");
        assert_eq!(v["results"][0]["status"], 200);
        assert_eq!(v["results"][1]["error"], "BadAud");
        // Every request went to the given URL, and nothing else was asked
        // (no DID document fetch).
        let all = stub.requests();
        let sent = stub.requests_to(&format!("/xrpc/{GET_MEMBERSHIPS}"));
        assert_eq!(all.len(), 3);
        assert_eq!(sent.len(), 3);
        let auds: Vec<String> = sent
            .iter()
            .map(|r| {
                let bearer = r.headers["authorization"].to_str().unwrap();
                let token = bearer.strip_prefix("Bearer ").unwrap();
                let claims = jwt::parse(token).unwrap().claims;
                assert_eq!(claims.iss, signer.iss());
                assert_eq!(claims.lxm, GET_MEMBERSHIPS);
                claims.aud
            })
            .collect();
        assert_eq!(
            auds,
            [
                "did:web:prism.example",
                "did:web:prism.example#bsky_appview",
                "did:web:prism.example#atproto_labeler"
            ]
        );
    }

    /// The default-build test's detection works: in a `probe` build the
    /// constant resolves.
    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn the_prism_url_relaxation_detection_sees_a_probe_build() {
        #[allow(dead_code)]
        trait Absent {
            const PROBE_PRISM_URL_BUILT: bool = false;
        }
        impl Absent for HttpClient {}
        assert!(HttpClient::PROBE_PRISM_URL_BUILT);
    }
}
