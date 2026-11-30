//! `cairn publish-service-record`:
//! write a labeler identity's records to its repo, and record the publish.
//! The operator's path for automation and recovery (operator-tier,
//! app-password files the operator keeps; cairn stores nothing). The UI's
//! publish signs in as the labeler with OAuth instead ([`crate::ui::publish`]).
//!
//! Order:
//!
//! 1. Load each target identity's lists: its labeler's definitions and
//!    reasons from the database once `cairn serve` has imported labeler 1;
//!    before that first start, the primary pair's TOML
//!    files. Refuse (exit 78) a malformed reason token, a label identifier
//!    that collides with a system value, or any other problem of either
//!    list, before any call.
//! 2. The effective mode as `serve` computes it, when a moderation
//!    labeler's public record is written, for the publish's history only:
//!    the records do not depend on it. E1 (10 s), else the
//!    persisted observed scope with a warning, else none (logged
//!    `publish_scope_unknown`; the publish goes on). A ceiling wider than
//!    the reading clamps with `mode_ceiling_above_prism`. A `[prism]
//!    url` that does not match prism's DID document is a failed read (the E1
//!    client's rule).
//! 3. Per identity: sign in to its account's PDS (an app-password session,
//!    below), **read each record back first** (an unauthenticated
//!    `getRecord`), then write it with `putRecord` and `swapRecord` = the CID
//!    read, or `createRecord` at rkey `self` when there was none; a
//!    changed record
//!    (`InvalidSwap`, or one created meanwhile) stops with exit 1. Then end
//!    the session.
//! 4. Record the publish like the UI (once imported): each record's new CID
//!    and its read-back in `labeler_publish` (`via` `cli`, by `operator`),
//!    and `config_change` rows `publish_started`, `publish_record_written`
//!    (the CID before and after) and `publish_finished` or `publish_stopped`.
//!    The primary's public record also still sets `service_state`
//!    `published_mode` (its import source before the first multi-labeler start).
//!
//! It never changes a DID document.
//!
//! **Which identities (`--labeler`).** `public`, `kryphocron` (the twin) and `both` (default) mean the primary pair; with both, the kryphocron record is
//! written first. `--labeler <did>` names any identity in the database;
//! it signs in with `--password-file`.
//!
//! **Authentication.** One step: the app password is
//! read from a file (`--password-file`, mode 0600 and owned by the
//! effective UID, as the key files), the session is created
//! (`com.atproto.server.createSession`) with the
//! identity's DID as the identifier, used for the reads and writes and
//! deleted; nothing about it is kept. The PDS is the identity's `pds_url`
//! (the TOML's `[service]` / `[kryphocron_labeler] pds_url` before the import)
//! or, when unset, its DID document's `#atproto_pds`. A session for any
//! other DID is refused.
//!
//! The kryphocron twin's `app.bsky.labeler.service` (and a twin's, and a
//! labels-only labeler's) carries the one label value set, with empty
//! `subjectTypes`, `reasonTypes` and `subjectCollections`, independent of
//! the mode.
//!
//! The command takes no instance lock. Neither the password nor a token is
//! ever printed or logged.

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use serde_json::{Value, json};
use sqlx::PgPool;
use url::Url;
use zeroize::Zeroizing;

use crate::clients::did::{DidResolver, Freshness};
use crate::clients::http::{HttpClient, Limits};
use crate::config::{Loaded, Mode};
use crate::error::exit;
use crate::model::label_values::LabelValues;
use crate::model::labeler::publish::{
    self, Publisher, ReadBack, RecordKind, get_record, store_published, store_read,
};
use crate::model::labeler::registry::{Identity, Kind, Labeler, Registry, Side};
use crate::model::labels::LabelerKind;
use crate::model::labels::identity::labeler_did;
use crate::model::reasons::ReasonList;
use crate::model::scope::{
    E1Caller, MembershipSource, OBSERVED_KEY, PUBLISHED_KEY, STARTUP_TIMEOUT, effective_mode,
};
use crate::model::subject::PUBLIC_MODERABLE;

/// The default `--password-file`.
pub const DEFAULT_PASSWORD_FILE: &str = "/etc/cairn/service-account.password";
/// The default `--kryphocron-password-file` (the kryphocron twin's account).
pub const DEFAULT_KRYPHOCRON_PASSWORD_FILE: &str = "/etc/cairn/kryphocron-labeler-account.password";

/// Which identities' records to write (`--labeler`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Which {
    /// The primary's public identity.
    Public,
    /// The primary's twin.
    Kryphocron,
    /// Both, the kryphocron record first.
    Both,
    /// The identity with this DID.
    Did(String),
}

impl Which {
    /// Parse `public`, `kryphocron`, `both` or a DID.
    ///
    /// # Errors
    ///
    /// Anything else.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "public" => Ok(Self::Public),
            "kryphocron" => Ok(Self::Kryphocron),
            "both" => Ok(Self::Both),
            d if d.starts_with("did:") && d.len() > 4 => Ok(Self::Did(d.to_owned())),
            _ => Err("expected public, kryphocron (the twin), both or a DID".into()),
        }
    }

    fn public(&self) -> bool {
        matches!(self, Self::Public | Self::Both)
    }

    fn kryphocron(&self) -> bool {
        matches!(self, Self::Kryphocron | Self::Both)
    }
}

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
    /// Neither a live nor a persisted scope (`publish_mode`'s answer;
    /// `publish` logs it and goes on without a mode).
    #[error(
        "prism's scope is unknown (prism's scope read is unreachable and no scope is stored); nothing to publish"
    )]
    NoScope,
    /// The database failed (exit 70).
    #[error("database error")]
    Database(#[from] sqlx::Error),
    /// The PDS refused or failed (exit 1).
    #[error("{0}")]
    Pds(String),
}

impl From<crate::db::TxError> for PublishError {
    fn from(e: crate::db::TxError) -> Self {
        match e {
            crate::db::TxError::Db(e) => Self::Database(e),
            crate::db::TxError::Order(e) => Self::Config(e.to_string()),
        }
    }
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

/// `subjectCollections` of a moderation labeler's public record, the same
/// in every mode. With a kryphocron twin it is `None`: the
/// list is left out, which apps read as "every record collection", so
/// every public record and the kryphocron posts (routed to the twin) are
/// reportable to the public DID. Without a twin it lists the public
/// collections apps report ([`PUBLIC_MODERABLE`]), so no app offers a
/// kryphocron post it would refuse.
pub fn subject_collections_for(has_kryphocron_twin: bool) -> Option<Vec<&'static str>> {
    (!has_kryphocron_twin).then(|| PUBLIC_MODERABLE.to_vec())
}

/// The primary's `app.bsky.labeler.service` record (it has a twin).
pub fn service_record(reasons: &ReasonList, labels: &LabelValues, created_at: &str) -> Value {
    service_record_for(true, reasons, labels, created_at)
}

/// A moderation labeler's public `app.bsky.labeler.service` record, with
/// or without a twin: accounts and records, and
/// `subjectCollections` as [`subject_collections_for`]. It does not depend
/// on the mode.
pub fn service_record_for(
    has_kryphocron_twin: bool,
    reasons: &ReasonList,
    labels: &LabelValues,
    created_at: &str,
) -> Value {
    let mut record = json!({
        "$type": SERVICE_COLLECTION,
        "policies": {
            "labelValues": labels.identifiers(),
            "labelValueDefinitions": labels.service_record_definitions(),
        },
        "reasonTypes": reasons.tokens(),
        "subjectTypes": ["account", "record"],
        "createdAt": created_at,
    });
    if let Some(c) = subject_collections_for(has_kryphocron_twin) {
        record["subjectCollections"] = json!(c);
    }
    record
}

/// Empty a moderation labeler's report lists in its service record: its
/// "community only" setting's "also hide reporting from other apps"
/// ([`crate::model::labeler::reporting`]). The three lists stay present and
/// empty, as a twin's are, since an absent list may read as "everything".
pub fn hide_report_lists(record: &mut Value) {
    for k in ["reasonTypes", "subjectTypes", "subjectCollections"] {
        record[k] = json!([]);
    }
}

/// The kryphocron twin's `app.bsky.labeler.service` record: the one
/// label value set, and empty subject and reason lists (present, so no
/// client offers it as a report target). It does not depend on the mode.
/// A twin's and a labels-only labeler's record have this shape.
pub fn kryphocron_service_record(labels: &LabelValues, created_at: &str) -> Value {
    json!({
        "$type": SERVICE_COLLECTION,
        "policies": {
            "labelValues": labels.identifiers(),
            "labelValueDefinitions": labels.service_record_definitions(),
        },
        "reasonTypes": [],
        "subjectTypes": [],
        "subjectCollections": [],
        "createdAt": created_at,
    })
}

/// Load and check the reason and label lists from the TOML files (step 1),
/// as before the first multi-labeler start has imported them.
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
    checked(reasons, labels)
}

/// The primary's lists to publish (step 1): its definitions and reasons
/// from the database once `cairn serve` has imported them (a list
/// file still set then logs `labeler_config_superseded` and is
/// not read), else the TOML files as [`load_lists`] reads them.
///
/// # Errors
///
/// [`PublishError::Config`] naming every problem; a database error.
pub async fn current_lists(
    loaded: &Loaded,
    pool: &PgPool,
) -> Result<(ReasonList, LabelValues), PublishError> {
    match crate::model::labeler::registry::primary_lists(pool).await? {
        Some((reasons, labels)) => {
            crate::model::labeler::import::log_superseded(&loaded.config);
            checked(reasons, labels)
        }
        None => load_lists(loaded),
    }
}

fn checked(
    reasons: ReasonList,
    labels: LabelValues,
) -> Result<(ReasonList, LabelValues), PublishError> {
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
                "cairn publish-service-record: prism's scope read is unreachable; using the last observed scope {persisted}"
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
/// (as the key files), surrounding whitespace trimmed.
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
        .map_err(|_| PublishError::Config("the labeler account's PDS URL is not usable".into()))
}

fn bearer(token: &str) -> Result<HeaderMap, PublishError> {
    let mut h = HeaderMap::new();
    let mut v = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| PublishError::Pds("the PDS returned an unusable token".into()))?;
    v.set_sensitive(true);
    h.insert(AUTHORIZATION, v);
    Ok(h)
}

fn xrpc_error_of(body: &[u8]) -> (String, String) {
    let v = serde_json::from_slice::<Value>(body).ok();
    let field = |k: &str| {
        v.as_ref()
            .and_then(|v| v.get(k)?.as_str().map(str::to_owned))
            .unwrap_or_default()
    };
    (field("error"), field("message"))
}

fn pds_failure(call: &str, status: u16, body: &[u8]) -> PublishError {
    let (error, _) = xrpc_error_of(body);
    PublishError::Pds(format!("{call} failed: status {status} {error}"))
}

/// The service account's PDS: `[service] pds_url`, else the service DID
/// document's `#atproto_pds`.
///
/// # Errors
///
/// [`PublishError::Pds`] when neither is available.
pub async fn service_pds(loaded: &Loaded, http: &HttpClient) -> Result<Url, PublishError> {
    labeler_pds(loaded, http, LabelerKind::Public).await
}

/// A primary labeler account's PDS from the TOML: its section's `pds_url`,
/// else its DID document's `#atproto_pds`.
///
/// # Errors
///
/// [`PublishError::Pds`] when neither is available.
pub async fn labeler_pds(
    loaded: &Loaded,
    http: &HttpClient,
    kind: LabelerKind,
) -> Result<Url, PublishError> {
    let c = &loaded.config;
    let (section, pds_url) = match kind {
        LabelerKind::Public => ("[service]", c.service.pds_url.as_ref()),
        LabelerKind::Kryphocron => (
            "[kryphocron_labeler]",
            c.kryphocron_labeler.pds_url.as_ref(),
        ),
    };
    if let Some(u) = pds_url {
        return Url::parse(u.as_str())
            .map_err(|_| PublishError::Config(format!("{section} pds_url is not usable")));
    }
    let resolver = super::serve::upstream_resolver(loaded, http.clone());
    resolved_pds(&resolver, labeler_did(c, kind), section).await
}

async fn resolved_pds(
    resolver: &DidResolver,
    did: &str,
    setting: &str,
) -> Result<Url, PublishError> {
    let doc = resolver
        .resolve(did, Freshness::Fresh)
        .await
        .map_err(|e| PublishError::Pds(format!("cannot resolve {did}'s DID document: {e}")))?;
    doc.pds_endpoint().ok_or_else(|| {
        PublishError::Pds(format!(
            "{did}'s DID document names no #atproto_pds; set {setting} pds_url"
        ))
    })
}

/// An app-password session on a labeler account's PDS.
struct Session {
    access: Zeroizing<String>,
    refresh: Zeroizing<String>,
    did: String,
}

async fn create_session(
    http: &HttpClient,
    pds: &Url,
    did: &str,
    password: &str,
) -> Result<Session, PublishError> {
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
    Ok(Session {
        access: Zeroizing::new(access.to_owned()),
        refresh: Zeroizing::new(refresh.to_owned()),
        did: session_did.to_owned(),
    })
}

/// End a session whatever happened; a failure here changes nothing.
async fn end_session(http: &HttpClient, pds: &Url, s: &Session) {
    if let Ok(url) = xrpc(pds, "com.atproto.server.deleteSession")
        && let Ok(h) = bearer(&s.refresh)
    {
        let _ = http.post_json(&url, h, &json!({}), LIMITS).await;
    }
}

/// The text of a write refused because the record changed at the PDS.
pub const CHANGED_AT_PDS: &str =
    "the record changed at the PDS since it was read; run the command again";

/// Write `record` at rkey `self` of `repo`'s `collection`, swapping `base`
/// (the CID read back first), or creating it when `base` is `None`; the new
/// CID.
async fn write_self(
    http: &HttpClient,
    pds: &Url,
    s: &Session,
    (repo, collection): (&str, &str),
    record: Value,
    base: Option<&str>,
) -> Result<String, PublishError> {
    let (nsid, input) = match base {
        Some(cid) => (
            "com.atproto.repo.putRecord",
            json!({"repo": repo, "collection": collection, "rkey": "self", "record": record,
                   "swapRecord": cid}),
        ),
        None => (
            "com.atproto.repo.createRecord",
            json!({"repo": repo, "collection": collection, "rkey": "self", "record": record}),
        ),
    };
    let put = http
        .post_json(&xrpc(pds, nsid)?, bearer(&s.access)?, &input, LIMITS)
        .await
        .map_err(|e| PublishError::Pds(format!("{nsid} {collection} failed: {e}")))?;
    if put.status != 200 {
        let (error, message) = xrpc_error_of(&put.body);
        if error == "InvalidSwap" || (base.is_none() && message.contains("already exists")) {
            return Err(PublishError::Pds(CHANGED_AT_PDS.into()));
        }
        return Err(pds_failure(
            &format!("{nsid} {collection}"),
            put.status,
            &put.body,
        ));
    }
    Ok(serde_json::from_slice::<Value>(&put.body)
        .ok()
        .and_then(|v| v.get("cid")?.as_str().map(str::to_owned))
        .unwrap_or_default())
}

async fn db_time(pool: &PgPool) -> Result<String, PublishError> {
    let t: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await?;
    Ok(crate::model::labels::label_time(t))
}

/// One identity to publish: its DID, its records, where its repo is, and
/// its registry row once imported.
#[derive(Debug, Clone)]
pub struct Target {
    /// The identity's DID.
    pub did: String,
    /// Its labeler's id and name, once imported.
    pub labeler: Option<(i64, String)>,
    /// Its `labeler_identity.id`, once imported.
    pub identity_id: Option<i64>,
    /// Whether it is a moderation labeler's public identity (its service
    /// record declares what it takes reports on).
    pub public_moderation: bool,
    /// Whether that labeler has a twin.
    pub has_kryphocron_twin: bool,
    /// Whether that labeler hides reporting from other apps (its public
    /// record's report lists are empty).
    pub hides_reporting: bool,
    /// Whether this is the primary's public identity (`published_mode`).
    pub primary_public: bool,
    /// Its side (which password file).
    pub side: Side,
    /// Its `pds_url`, when set.
    pub pds_url: Option<String>,
    /// It has no PDS account (a cairn-hosted `did:web` with no `pds_url`,
    /// [`crate::model::labeler::publish::no_account`]): there is nowhere to
    /// write, which is not a failure. A twin is skipped (none by design); a
    /// public identity is refused before anything is read or written.
    pub no_account: bool,
    /// Its labeler's lists.
    pub lists: (ReasonList, LabelValues),
}

impl Target {
    fn kinds(&self) -> Vec<RecordKind> {
        if self.public_moderation {
            vec![RecordKind::Service, RecordKind::ReasonSet]
        } else {
            vec![RecordKind::Service]
        }
    }

    fn record(&self, kind: RecordKind, created_at: &str) -> Value {
        let (reasons, labels) = (&self.lists.0, &self.lists.1);
        match kind {
            RecordKind::Service if self.public_moderation => {
                let mut r =
                    service_record_for(self.has_kryphocron_twin, reasons, labels, created_at);
                if self.hides_reporting {
                    hide_report_lists(&mut r);
                }
                r
            }
            RecordKind::Service => kryphocron_service_record(labels, created_at),
            RecordKind::ReasonSet => reasons.reason_set_record(created_at),
            // The profile is the UI's to publish; `kinds`
            // never lists it here.
            RecordKind::Profile => Value::Null,
        }
    }
}

fn target_of(l: &Labeler, i: &Identity, lists: (ReasonList, LabelValues)) -> Target {
    Target {
        did: i.did.clone(),
        labeler: Some((l.id, l.display_name.clone())),
        identity_id: Some(i.id),
        public_moderation: l.kind == Kind::Moderation && i.side == Side::Public,
        has_kryphocron_twin: l.identity(Side::Kryphocron).is_some(),
        hides_reporting: l.reporting.hides_from_other_apps(),
        primary_public: l.is_primary && i.side == Side::Public,
        side: i.side,
        pds_url: i.pds_url.clone(),
        no_account: crate::model::labeler::publish::no_account(i),
        lists,
    }
}

/// The identities `which` names, in write order (with both, the twin
/// first), each with its checked lists (step 1).
///
/// # Errors
///
/// [`PublishError::Config`]: a list problem, a DID no identity has, or a
/// DID named before the import; a database error.
pub async fn targets(
    loaded: &Loaded,
    pool: &PgPool,
    which: &Which,
) -> Result<Vec<Target>, PublishError> {
    let imported = crate::model::labeler::import::imported(&mut *pool.acquire().await?).await?;
    if !imported {
        let Which::Did(_) = which else {
            let (reasons, labels) = load_lists(loaded)?;
            let c = &loaded.config;
            let mut out = Vec::new();
            if which.kryphocron() {
                out.push(Target {
                    did: c.kryphocron_labeler.did.as_str().to_owned(),
                    labeler: None,
                    identity_id: None,
                    public_moderation: false,
                    has_kryphocron_twin: true,
                    hides_reporting: false,
                    primary_public: false,
                    side: Side::Kryphocron,
                    pds_url: c.kryphocron_labeler.pds_url.as_ref().map(|u| u.to_string()),
                    no_account: false,
                    lists: (reasons.clone(), labels.clone()),
                });
            }
            if which.public() {
                out.push(Target {
                    did: c.service.did.as_str().to_owned(),
                    labeler: None,
                    identity_id: None,
                    public_moderation: true,
                    has_kryphocron_twin: true,
                    hides_reporting: false,
                    primary_public: true,
                    side: Side::Public,
                    pds_url: c.service.pds_url.as_ref().map(|u| u.to_string()),
                    no_account: false,
                    lists: (reasons, labels),
                });
            }
            return Ok(out);
        };
        return Err(PublishError::Config(
            "--labeler <did> needs the labelers in the database: run cairn serve once first".into(),
        ));
    }
    crate::model::labeler::import::log_superseded(&loaded.config);
    let registry = Registry::load(pool).await?;
    let lists_of = |id: i64| -> Result<(ReasonList, LabelValues), PublishError> {
        let e = registry
            .entry(id)
            .ok_or_else(|| PublishError::Config(format!("labeler {id} is gone")))?;
        checked((*e.reasons.get()).clone(), (*e.definitions.get()).clone())
    };
    let mut out = Vec::new();
    match which {
        Which::Did(did) => {
            let found = registry.labelers().into_iter().find_map(|l| {
                let i = l.identities.iter().find(|i| &i.did == did)?.clone();
                Some((l, i))
            });
            let Some((l, i)) = found else {
                return Err(PublishError::Config(format!(
                    "no labeler identity has the DID {did}"
                )));
            };
            out.push(target_of(&l, &i, lists_of(l.id)?));
        }
        _ => {
            let primary = registry
                .primary()
                .ok_or_else(|| PublishError::Config("labeler 1 is missing".into()))?
                .labeler
                .get();
            let lists = lists_of(primary.id)?;
            for side in [Side::Kryphocron, Side::Public] {
                let wanted = match side {
                    Side::Kryphocron => which.kryphocron(),
                    Side::Public => which.public(),
                };
                if wanted && let Some(i) = primary.identity(side) {
                    out.push(target_of(&primary, i, lists.clone()));
                }
            }
        }
    }
    Ok(out)
}

/// What one identity's publish wrote: each record's collection and new CID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// The identity's DID.
    pub did: String,
    /// `(collection, new CID)`, in write order.
    pub records: Vec<(&'static str, String)>,
    /// The mode its service record declares (a moderation public record).
    pub mode: Option<Mode>,
}

/// Publish `t`'s records to `pds` signed in with `password`, reading each
/// back first and writing with `swapRecord` (step 3), then record the
/// publish (step 4).
///
/// # Errors
///
/// [`PublishError`]; a session for another DID is refused before any read
/// or write, and a failed read before any write.
pub async fn write_identity(
    pool: &PgPool,
    http: &HttpClient,
    pds: &Url,
    password: &str,
    t: &Target,
    mode: Option<Mode>,
) -> Result<Written, PublishError> {
    let did = t.did.as_str();
    let s = create_session(http, pds, did, password).await?;
    let audit = |kind: &'static str, body: Value| async move {
        if let Some((id, _)) = &t.labeler {
            publish::audit_logged(pool, *id, "operator", kind, body).await;
        }
    };
    let result = async {
        if s.did != did {
            return Err(PublishError::Pds(format!(
                "the password file signs in as {}, not {did}",
                s.did
            )));
        }
        audit(
            "publish_started",
            json!({"did": did, "via": "cli", "records": t.kinds().iter().map(|k| k.collection()).collect::<Vec<_>>()}),
        )
        .await;
        // Every read first: a failed read writes nothing.
        let mut bases = Vec::new();
        for kind in t.kinds() {
            match get_record(http, pds, did, kind.collection()).await {
                ReadBack::Found { cid, .. } => bases.push((kind, Some(cid))),
                ReadBack::Missing => bases.push((kind, None)),
                ReadBack::Failed(why) => {
                    return Err(PublishError::Pds(format!(
                        "{} could not be read back first ({why}); nothing was written",
                        kind.collection()
                    )));
                }
                // `get_record` reads a record, not the account's state.
                ReadBack::AccountGone | ReadBack::AccountDown(_) => {
                    return Err(PublishError::Pds(format!(
                        "{} could not be read back first (the account is not active); nothing \
                         was written",
                        kind.collection()
                    )));
                }
            }
        }
        let created_at = db_time(pool).await?;
        let mut written = Vec::new();
        for (kind, base) in bases {
            let cid = write_self(
                http,
                pds,
                &s,
                (did, kind.collection()),
                t.record(kind, &created_at),
                base.as_deref(),
            )
            .await?;
            audit(
                "publish_record_written",
                json!({"did": did, "via": "cli", "collection": kind.collection(),
                       "cidBefore": base, "cidAfter": cid}),
            )
            .await;
            written.push((kind, cid));
        }
        Ok(written)
    }
    .await;
    end_session(http, pds, &s).await;
    let written = match result {
        Ok(w) => w,
        Err(e) => {
            audit(
                "publish_stopped",
                json!({"did": did, "via": "cli", "reason": e.to_string()}),
            )
            .await;
            return Err(e);
        }
    };
    record(pool, http, pds, t, &written, mode).await?;
    audit(
        "publish_finished",
        json!({"did": did, "via": "cli",
               "records": written.iter().map(|(k, c)| json!({"collection": k.collection(), "cid": c})).collect::<Vec<_>>()}),
    )
    .await;
    Ok(Written {
        did: did.to_owned(),
        records: written
            .into_iter()
            .map(|(k, c)| (k.collection(), c))
            .collect(),
        mode: mode.filter(|_| t.public_moderation),
    })
}

/// Record what was written: `labeler_publish` (the new CIDs and a fresh
/// read-back) once imported, and the primary public record's
/// `published_mode`.
async fn record(
    pool: &PgPool,
    http: &HttpClient,
    pds: &Url,
    t: &Target,
    written: &[(RecordKind, String)],
    mode: Option<Mode>,
) -> Result<(), PublishError> {
    if let Some(identity_id) = t.identity_id {
        let mut conn = pool.acquire().await?;
        for (kind, cid) in written {
            let who = Publisher {
                by: "operator",
                via: "cli",
                plan_hash: None,
            };
            store_published(&mut conn, identity_id, *kind, cid, who, mode).await?;
            let read = get_record(http, pds, &t.did, kind.collection()).await;
            store_read(&mut conn, identity_id, *kind, &read).await?;
        }
    }
    if t.primary_public
        && let (Some(mode), Some(service), Some(reasons)) = (
            mode,
            written.iter().find(|(k, _)| *k == RecordKind::Service),
            written.iter().find(|(k, _)| *k == RecordKind::ReasonSet),
        )
    {
        sqlx::query(
            "INSERT INTO service_state (key, value, updated_at)
             VALUES ($1, jsonb_build_object('mode', $2::text, 'service_cid', $3::text,
                     'reason_set_cid', $4::text, 'at', clock_timestamp()), clock_timestamp())
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
        )
        .bind(PUBLISHED_KEY)
        .bind(mode.as_str())
        .bind(&service.1)
        .bind(&reasons.1)
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// The password files: the service account's (and any identity named by
/// DID) and the kryphocron twin account's.
#[derive(Debug, Clone, Copy)]
pub struct PasswordFiles<'a> {
    /// `--password-file`.
    pub public: &'a Path,
    /// `--kryphocron-password-file`.
    pub kryphocron: &'a Path,
}

/// The whole command against `pool`, `e1` and `http`, for `which`
/// identities. Every local check (lists, password files, the mode) comes
/// before any write; with both, the kryphocron record is written first, and a
/// failure there stops before the public records.
///
/// # Errors
///
/// [`PublishError`].
pub async fn publish<M: MembershipSource>(
    loaded: &Loaded,
    pool: &PgPool,
    e1: &M,
    http: &HttpClient,
    passwords: PasswordFiles<'_>,
    which: &Which,
) -> Result<Vec<Written>, PublishError> {
    let mut targets = targets(loaded, pool, which).await?;
    // No account: a twin publishes nothing by design; a public identity has
    // nowhere to publish to, said before any password file is read.
    if let Some(t) = targets
        .iter()
        .find(|t| t.no_account && t.side == Side::Public)
    {
        return Err(PublishError::Config(format!(
            "{} has no PDS account, so nothing is published and apps cannot show it; it needs an \
             account first (its Publish page in the UI)",
            t.did
        )));
    }
    targets.retain(|t| {
        if t.no_account {
            eprintln!(
                "{}: a kryphocron twin with no account publishes nothing (by design: its profile and \
                 label definitions are served to prism alone); skipped",
                t.did
            );
        }
        !t.no_account
    });
    let mut passwords_read = Vec::new();
    for t in &targets {
        let file = match (which, t.side) {
            (Which::Did(_), _) | (_, Side::Public) => passwords.public,
            (_, Side::Kryphocron) => passwords.kryphocron,
        };
        passwords_read.push(read_password(file)?);
    }
    // The mode is recorded with the publish (history only): the records do
    // not depend on it, so an unknown scope publishes all
    // the same.
    let mode = if targets.iter().any(|t| t.public_moderation) {
        match publish_mode(pool, e1, loaded.config.service.mode).await {
            Ok(m) => Some(m),
            Err(PublishError::NoScope) => {
                tracing::warn!(
                    event = "publish_scope_unknown",
                    "prism's scope is unknown; publishing anyway (the records do not depend on it)"
                );
                None
            }
            Err(e) => return Err(e),
        }
    } else {
        None
    };
    let resolver = super::serve::upstream_resolver(loaded, http.clone());
    let mut out = Vec::new();
    for (t, password) in targets.iter().zip(&passwords_read) {
        let pds = match (&t.pds_url, t.identity_id) {
            (Some(u), _) => Url::parse(u)
                .map_err(|_| PublishError::Config(format!("{}'s pds_url is not usable", t.did)))?,
            (None, None) if t.side == Side::Kryphocron => {
                labeler_pds(loaded, http, LabelerKind::Kryphocron).await?
            }
            (None, None) => service_pds(loaded, http).await?,
            (None, Some(_)) => resolved_pds(&resolver, &t.did, "its").await?,
        };
        out.push(write_identity(pool, http, &pds, password, t, mode).await?);
    }
    Ok(out)
}

/// Run `cairn publish-service-record`.
pub fn run(config_path: &Path, passwords: PasswordFiles<'_>, which: &Which) -> ExitCode {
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
        match publish(
            &loaded,
            &pool,
            upstreams.e1.as_ref(),
            &http,
            passwords,
            which,
        )
        .await
        {
            Ok(out) => {
                for w in &out {
                    for (collection, cid) in &w.records {
                        tracing::info!(event = "service_record_published", did = %w.did,
                                       collection, cid = %cid,
                                       mode = w.mode.map_or("none", Mode::as_str));
                        println!("published {collection} of {} (cid {cid})", w.did);
                    }
                }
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
