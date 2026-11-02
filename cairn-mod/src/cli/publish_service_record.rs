//! `cairn publish-service-record`: write the
//! labeler service record and the reason definitions record to the service
//! account's repo, for the effective mode, and record the published mode.
//!
//! Order:
//!
//! 1. Load the reason list and label definitions; refuse (exit 78) if a
//!    reason token is malformed or a label identifier collides with a
//!    system value (or either list has another problem), before any call.
//! 2. The effective mode as `serve` computes it: E1 (10 s), else the
//!    persisted observed scope with a warning, else exit 69. A ceiling wider
//!    than the reading clamps with `mode_ceiling_above_prism`. A
//!    `[prism] url` that does not match prism's DID document is a failed
//!    read.
//! 3. Authenticate to the service account's PDS (the legacy flow, ported,
//!    see below), write `app.bsky.labeler.service` and
//!    `tools.cairn.report.reasonSet`, both at rkey `self`, then end the
//!    session.
//! 4. Record the published mode in `service_state` (`published_mode`),
//!    which clears the drift banner at the next watcher tick.
//!
//! **Authentication (gap choice).** The legacy command logged in with
//! `com.atproto.server.createSession` (an app password, via a separate
//! login command that stored the session in a file) and wrote with
//! `com.atproto.repo.putRecord`. Ported as one step: the app password is
//! read from a file (`--password-file`, mode 0600 and owned by the
//! effective UID, as the key files,), the session is created with the
//! service DID as the identifier, used for the two writes and deleted;
//! nothing about it is kept. The PDS is `[service] pds_url` (the legacy
//! `[operator] pds_url`) or, when unset, the service DID document's
//! `#atproto_pds`. A session for any other DID is refused.
//!
//! The command takes no instance lock and writes nothing but
//! `published_mode`. Neither the password nor a token is ever printed.

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use serde_json::{Value, json};
use sqlx::PgPool;
use url::Url;
use zeroize::Zeroizing;

use crate::clients::did::Freshness;
use crate::clients::http::{HttpClient, Limits};
use crate::config::{Loaded, Mode};
use crate::error::exit;
use crate::model::label_values::LabelValues;
use crate::model::reasons::ReasonList;
use crate::model::scope::{
    E1Caller, MembershipSource, OBSERVED_KEY, PUBLISHED_KEY, STARTUP_TIMEOUT, effective_mode,
};
use crate::model::subject::{POST_PRIVATE, PUBLIC_MODERABLE};

/// The default `--password-file`.
pub const DEFAULT_PASSWORD_FILE: &str = "/etc/cairn/service-account.password";

/// The labeler service record's collection.
pub const SERVICE_COLLECTION: &str = "app.bsky.labeler.service";
/// The reason definitions record's collection.
pub const REASON_SET_COLLECTION: &str = "tools.cairn.report.reasonSet";

const LIMITS: Limits = Limits {
    timeout: Duration::from_secs(30),
    max_bytes: 1024 * 1024,
};

/// Why a publish stopped.
#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    /// A configuration problem (exit 78).
    #[error("{0}")]
    Config(String),
    /// Neither a live nor a persisted scope (exit 69).
    #[error("prism's scope is unknown (E1 unreachable and no persisted scope); nothing to publish")]
    NoScope,
    /// The database failed (exit 70).
    #[error("database error")]
    Database(#[from] sqlx::Error),
    /// The PDS refused or failed (exit 1).
    #[error("{0}")]
    Pds(String),
}

impl PublishError {
    /// The process exit code.
    pub fn exit_code(&self) -> ExitCode {
        ExitCode::from(match self {
            Self::Config(_) => exit::CONFIG,
            Self::NoScope => exit::NO_SCOPE,
            Self::Database(_) => exit::DATABASE,
            Self::Pds(_) => 1,
        })
    }
}

/// What was published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    /// The mode the record declares.
    pub mode: Mode,
    /// The service record's new CID.
    pub service_cid: String,
    /// The reason set record's new CID.
    pub reason_set_cid: String,
}

/// `subjectCollections` for `mode`.
pub fn subject_collections(mode: Mode) -> Vec<&'static str> {
    match mode {
        Mode::KryphocronOnly => vec![POST_PRIVATE],
        Mode::Community | Mode::Full => std::iter::once(POST_PRIVATE)
            .chain(PUBLIC_MODERABLE)
            .collect(),
    }
}

/// The `app.bsky.labeler.service` record for `mode`.
pub fn service_record(
    mode: Mode,
    reasons: &ReasonList,
    labels: &LabelValues,
    created_at: &str,
) -> Value {
    json!({
        "$type": SERVICE_COLLECTION,
        "policies": {
            "labelValues": labels.identifiers(),
            "labelValueDefinitions": labels.service_record_definitions(),
        },
        "reasonTypes": reasons.tokens(),
        "subjectTypes": ["account", "record"],
        "subjectCollections": subject_collections(mode),
        "createdAt": created_at,
    })
}

/// Load and check the reason and label lists (step 1).
///
/// # Errors
///
/// [`PublishError::Config`] naming every problem.
pub fn load_lists(loaded: &Loaded) -> Result<(ReasonList, LabelValues), PublishError> {
    let c = &loaded.config;
    let reasons = ReasonList::load(c.reports.reasons_file.as_deref())
        .map_err(|e| PublishError::Config(format!("[reports] reasons_file: {e}")))?;
    let labels = LabelValues::load(c.labels.definitions_file.as_deref())
        .map_err(|e| PublishError::Config(format!("[labels] definitions_file: {e}")))?;
    let mut problems = reasons.problems();
    problems.extend(labels.problems());
    if problems.is_empty() {
        Ok((reasons, labels))
    } else {
        Err(PublishError::Config(format!(
            "refusing to publish: {}",
            problems.join("; ")
        )))
    }
}

/// The effective mode to publish (step 2).
///
/// # Errors
///
/// [`PublishError::NoScope`]; a database error.
pub async fn publish_mode<M: MembershipSource>(
    pool: &PgPool,
    e1: &M,
    ceiling: Option<Mode>,
) -> Result<Mode, PublishError> {
    let live =
        match tokio::time::timeout(STARTUP_TIMEOUT, e1.memberships(&[], E1Caller::Watcher)).await {
            Ok(Ok(m)) => Some(m.scope),
            _ => None,
        };
    let observed = match live {
        Some(s) => s,
        None => {
            let v: Option<Value> =
                sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
                    .bind(OBSERVED_KEY)
                    .fetch_optional(pool)
                    .await?;
            let persisted = v
                .as_ref()
                .and_then(|v| v.get("scope")?.as_str())
                .and_then(Mode::parse)
                .ok_or(PublishError::NoScope)?;
            tracing::warn!(
                event = "publish_scope_persisted",
                scope = persisted.as_str(),
                "E1 is unreachable; publishing for the last observed scope"
            );
            eprintln!(
                "cairn publish-service-record: E1 unreachable; using the last observed scope {persisted}"
            );
            persisted
        }
    };
    if let Some(c) = ceiling.filter(|c| *c > observed) {
        tracing::warn!(
            event = "mode_ceiling_above_prism",
            ceiling = c.as_str(),
            observed = observed.as_str(),
            "the configured mode is wider than prism's scope; publishing prism's scope"
        );
        eprintln!(
            "cairn publish-service-record: [service] mode {c} is wider than prism's scope {observed}; publishing {observed}"
        );
    }
    Ok(effective_mode(observed, ceiling))
}

/// Read the app password file: mode 0600 and owned by the effective UID
///, surrounding whitespace trimmed.
///
/// # Errors
///
/// [`PublishError::Config`].
pub fn read_password(path: &Path) -> Result<Zeroizing<String>, PublishError> {
    use std::os::unix::fs::MetadataExt;
    let shown = path.display();
    let meta = std::fs::metadata(path)
        .map_err(|e| PublishError::Config(format!("password file {shown}: {}", e.kind())))?;
    if meta.mode() & 0o777 != 0o600 {
        return Err(PublishError::Config(format!(
            "password file {shown} must have mode 0600 (has {:o})",
            meta.mode() & 0o777
        )));
    }
    if meta.uid() != crate::auth::key::euid() {
        return Err(PublishError::Config(format!(
            "password file {shown} must be owned by the user running cairn"
        )));
    }
    let raw = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| PublishError::Config(format!("password file {shown}: {}", e.kind())))?,
    );
    let trimmed = Zeroizing::new(raw.trim().to_owned());
    if trimmed.is_empty() {
        return Err(PublishError::Config(format!(
            "password file {shown} is empty"
        )));
    }
    Ok(trimmed)
}

fn xrpc(pds: &Url, nsid: &str) -> Result<Url, PublishError> {
    let base = pds.as_str().trim_end_matches('/');
    Url::parse(&format!("{base}/xrpc/{nsid}"))
        .map_err(|_| PublishError::Config("the service account's PDS URL is not usable".into()))
}

fn bearer(token: &str) -> Result<HeaderMap, PublishError> {
    let mut h = HeaderMap::new();
    let mut v = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| PublishError::Pds("the PDS returned an unusable token".into()))?;
    v.set_sensitive(true);
    h.insert(AUTHORIZATION, v);
    Ok(h)
}

fn pds_failure(call: &str, status: u16, body: &[u8]) -> PublishError {
    let error = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("error")?.as_str().map(str::to_owned))
        .unwrap_or_default();
    PublishError::Pds(format!("{call} failed: status {status} {error}"))
}

/// The service account's PDS: `[service] pds_url`, else the service DID
/// document's `#atproto_pds`.
///
/// # Errors
///
/// [`PublishError::Pds`] when neither is available.
pub async fn service_pds(loaded: &Loaded, http: &HttpClient) -> Result<Url, PublishError> {
    if let Some(u) = &loaded.config.service.pds_url {
        return Url::parse(u.as_str())
            .map_err(|_| PublishError::Config("[service] pds_url is not usable".into()));
    }
    let resolver = super::serve::upstream_resolver(loaded, http.clone());
    let did = loaded.config.service.did.as_str();
    let doc = resolver.resolve(did, Freshness::Fresh).await.map_err(|e| {
        PublishError::Pds(format!("cannot resolve the service DID's document: {e}"))
    })?;
    doc.pds_endpoint().ok_or_else(|| {
        PublishError::Pds(
            "the service DID document names no #atproto_pds; set [service] pds_url".into(),
        )
    })
}

/// Write both records for `mode` to `pds` as the service account, then
/// record the published mode (steps 3 and 4).
///
/// # Errors
///
/// [`PublishError`]; nothing is recorded unless both writes succeeded.
pub async fn write_records(
    loaded: &Loaded,
    pool: &PgPool,
    http: &HttpClient,
    pds: &Url,
    password: &str,
    mode: Mode,
    (reasons, labels): (&ReasonList, &LabelValues),
) -> Result<Published, PublishError> {
    let did = loaded.config.service.did.as_str();
    let session = http
        .post_json(
            &xrpc(pds, "com.atproto.server.createSession")?,
            HeaderMap::new(),
            &json!({"identifier": did, "password": password}),
            LIMITS,
        )
        .await
        .map_err(|e| PublishError::Pds(format!("createSession failed: {e}")))?;
    if session.status != 200 {
        return Err(pds_failure("createSession", session.status, &session.body));
    }
    let s: Value = serde_json::from_slice(&session.body)
        .map_err(|_| PublishError::Pds("createSession answered no session".into()))?;
    let (Some(access), Some(refresh), Some(session_did)) = (
        s.get("accessJwt").and_then(Value::as_str),
        s.get("refreshJwt").and_then(Value::as_str),
        s.get("did").and_then(Value::as_str),
    ) else {
        return Err(PublishError::Pds(
            "createSession answered no session".into(),
        ));
    };
    let access = Zeroizing::new(access.to_owned());
    let refresh = Zeroizing::new(refresh.to_owned());
    let result = async {
        if session_did != did {
            return Err(PublishError::Pds(format!(
                "the password file signs in as {session_did}, not the service DID {did}"
            )));
        }
        let created_at: chrono::DateTime<chrono::Utc> =
            sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(pool)
                .await?;
        let created_at = crate::model::labels::label_time(created_at);
        let mut cids = Vec::new();
        for (collection, record) in [
            (
                SERVICE_COLLECTION,
                service_record(mode, reasons, labels, &created_at),
            ),
            (REASON_SET_COLLECTION, reasons.reason_set_record(&created_at)),
        ] {
            let put = http
                .post_json(
                    &xrpc(pds, "com.atproto.repo.putRecord")?,
                    bearer(&access)?,
                    &json!({"repo": did, "collection": collection, "rkey": "self", "record": record}),
                    LIMITS,
                )
                .await
                .map_err(|e| PublishError::Pds(format!("putRecord {collection} failed: {e}")))?;
            if put.status != 200 {
                return Err(pds_failure(
                    &format!("putRecord {collection}"),
                    put.status,
                    &put.body,
                ));
            }
            let cid = serde_json::from_slice::<Value>(&put.body)
                .ok()
                .and_then(|v| v.get("cid")?.as_str().map(str::to_owned))
                .unwrap_or_default();
            cids.push(cid);
        }
        sqlx::query(
            "INSERT INTO service_state (key, value, updated_at)
             VALUES ($1, jsonb_build_object('mode', $2::text, 'service_cid', $3::text,
                     'reason_set_cid', $4::text, 'at', clock_timestamp()), clock_timestamp())
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
        )
        .bind(PUBLISHED_KEY)
        .bind(mode.as_str())
        .bind(&cids[0])
        .bind(&cids[1])
        .execute(pool)
        .await?;
        Ok(Published {
            mode,
            service_cid: cids[0].clone(),
            reason_set_cid: cids[1].clone(),
        })
    }
    .await;
    // End the session whatever happened; a failure here changes nothing.
    if let Ok(url) = xrpc(pds, "com.atproto.server.deleteSession")
        && let Ok(h) = bearer(&refresh)
    {
        let _ = http.post_json(&url, h, &json!({}), LIMITS).await;
    }
    result
}

/// The whole command against `pool`, `e1` and `http`.
///
/// # Errors
///
/// [`PublishError`].
pub async fn publish<M: MembershipSource>(
    loaded: &Loaded,
    pool: &PgPool,
    e1: &M,
    http: &HttpClient,
    password_file: &Path,
) -> Result<Published, PublishError> {
    let (reasons, labels) = load_lists(loaded)?;
    let password = read_password(password_file)?;
    let mode = publish_mode(pool, e1, loaded.config.service.mode).await?;
    let pds = service_pds(loaded, http).await?;
    write_records(
        loaded,
        pool,
        http,
        &pds,
        &password,
        mode,
        (&reasons, &labels),
    )
    .await
}

/// Run `cairn publish-service-record`.
pub fn run(config_path: &Path, password_file: &Path) -> ExitCode {
    let loaded = match super::load_config(config_path) {
        Ok(l) => l,
        Err(code) => return code,
    };
    super::runtime().block_on(async move {
        let pool = match super::connect(&loaded).await {
            Ok(p) => p,
            Err(code) => return code,
        };
        // E1 signs with the label key, as `serve` does.
        let key = match super::serve::load_signing_key(&loaded) {
            Ok(k) => Arc::new(k),
            Err(code) => return code,
        };
        let upstreams = super::serve::prism_upstreams(&loaded, key);
        let http = super::serve::upstream_http(&loaded);
        match publish(&loaded, &pool, upstreams.e1.as_ref(), &http, password_file).await {
            Ok(p) => {
                tracing::info!(event = "service_record_published", mode = p.mode.as_str(), service_cid = %p.service_cid, reason_set_cid = %p.reason_set_cid);
                println!(
                    "published {SERVICE_COLLECTION} (cid {}) and {REASON_SET_COLLECTION} (cid {}) for mode {}",
                    p.service_cid, p.reason_set_cid, p.mode
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                tracing::error!(event = "service_record_publish_failed", error = %e);
                eprintln!("cairn publish-service-record: {e}");
                e.exit_code()
            }
        }
    })
}

#[cfg(test)]
mod tests;
