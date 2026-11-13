//! Publishing a labeler: the records
//! cairn would write, their read-back from each identity's repo, drift, and
//! the publish plan an admin confirms.
//!
//! - **The record cairn writes** for an identity:
//!   a moderation labeler's public identity gets today's
//!   `app.bsky.labeler.service` from its labeler's definitions and reasons,
//!   `subjectCollections` per the effective mode (without
//!   `tools.kryphocron.feed.postPrivate` when it has no twin), and its
//!   `tools.cairn.report.reasonSet`; a twin gets today's private record from
//!   its parent's definitions; a labels-only labeler gets `policies` with
//!   empty `reasonTypes`, `subjectTypes` and `subjectCollections`. While
//!   cairn is unscoped there is no effective mode, so a moderation labeler's
//!   public record is not computed; the twin's and labels-only records do
//!   not depend on the mode.
//! - **Read-back** ([`read_back`]): an unauthenticated
//!   `com.atproto.repo.getRecord` at the identity's `#atproto_pds` (its
//!   registry `pds_url` for a cairn-hosted `did:web`, whose document cairn
//!   serves, else a fresh resolution), stored in `labeler_publish` as `ok`
//!   (CID and value), `missing` or `failed`. It runs after every publish,
//!   with the hourly document check, and on the Publish screen's Refresh.
//!   First, `getRepoStatus` there ([`account_at`]): an account the PDS has
//!   deleted, or holds taken down, suspended or deactivated, is stored for
//!   each record as that state ([`ReadBack::AccountGone`],
//!   [`ReadBack::AccountDown`]), not as a failed read. An identity with no
//!   account at all ([`no_account`]) is not read: its rows' read state is
//!   cleared, so it is neither drift nor a failure.
//! - **Drift** ([`status_of`], [`drift`]): the diff between the record cairn
//!   would write now and the last read-back, ignoring `createdAt`, with
//!   `labelValueDefinitions` compared as a set keyed by `identifier` and
//!   `reasonTypes` as a set of tokens ([`normalized`]). A missing record, a
//!   failed read and a diff are three states. It replaces `design.md`
//!   mode-only comparison: a mode change shows as drift in every moderation
//!   labeler's `subjectCollections`.
//! - **The plan**: per identity, each record's local
//!   value, last read-back and diff, and the DID-document change needed and
//!   how it is made ([`DocHow`]); its content hash ([`IdentityPlan::hash`])
//!   covers what would be written, so a publish writes what was confirmed.
//!
//! Each publish step is a `config_change` row whose body
//! holds no secret.

use std::collections::BTreeMap;

use reqwest::header::HeaderMap;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use url::Url;

use super::registry::{DocMode, Entry, Identity, Kind, Labeler, Registry, Side};
use crate::cli::publish_service_record::{
    REASON_SET_COLLECTION, SERVICE_COLLECTION, hide_report_lists, private_service_record,
    service_record_for,
};
use crate::clients::did::{DidResolver, Freshness};
use crate::clients::http::{HttpClient, Limits};
use crate::config::{Mode, NormalizedUrl};
use crate::db::OrderedTx;
use crate::db::audit::{NewConfigChange, append_config_change};
use crate::model::label_values::LabelValues;
use crate::model::reasons::ReasonList;
use crate::xrpc::discovery::multibase_of;

/// The OAuth scope of an image upload (the profile's avatar and banner).
pub const BLOB_SCOPE: &str = "blob:image/*";

/// A record read's limits (an unauthenticated `getRecord`).
pub const READ_LIMITS: Limits = Limits {
    timeout: std::time::Duration::from_secs(15),
    max_bytes: 1024 * 1024,
};

/// The records a labeler publishes (`labeler_publish.record_kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RecordKind {
    /// `app.bsky.labeler.service`.
    Service,
    /// `tools.cairn.report.reasonSet` (a moderation labeler's public
    /// identity).
    ReasonSet,
    /// `app.bsky.actor.profile` (a public identity whose profile is set in
    /// cairn, A4): only the fields cairn owns ([`super::profile`]).
    Profile,
}

impl RecordKind {
    /// The stored spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::ReasonSet => "reason_set",
            Self::Profile => "profile",
        }
    }

    /// The record's collection.
    pub fn collection(self) -> &'static str {
        match self {
            Self::Service => SERVICE_COLLECTION,
            Self::ReasonSet => REASON_SET_COLLECTION,
            Self::Profile => super::profile::PROFILE_COLLECTION,
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "service" => Some(Self::Service),
            "reason_set" => Some(Self::ReasonSet),
            "profile" => Some(Self::Profile),
            _ => None,
        }
    }
}

/// Whether identity `i` of `l` publishes a profile when one is set: a
/// public identity that publishes records. Never a twin ( A4: its
/// profile is served only to prism).
pub fn publishes_profile(l: &Labeler, i: &Identity) -> bool {
    i.side == Side::Public && !kinds_of(l, i).is_empty()
}

/// The profile fields cairn would write for identity `i` of the labeler in
/// `entry` (`None`: none set, or an identity that publishes none).
pub fn local_profile(entry: &Entry, l: &Labeler, i: &Identity) -> Option<Value> {
    if !publishes_profile(l, i) {
        return None;
    }
    entry
        .profiles
        .get()
        .get(&i.id)
        .and_then(super::profile::local_record)
}

/// The state of the profile fields `local` against `read`: [`status_of`] on
/// the owned fields only.
pub fn profile_status(local: &Value, read: Option<&ReadBack>) -> RecordStatus {
    let read = read.map(|r| match r {
        ReadBack::Found { cid, value } => ReadBack::Found {
            cid: cid.clone(),
            value: super::profile::owned(value, local),
        },
        other => other.clone(),
    });
    status_of(Some(&super::profile::owned(local, local)), read.as_ref())
}

/// Whether identity `i` has no PDS account: a cairn-hosted `did:web` with no
/// `pds_url` (cairn's served document then names no `#atproto_pds`). Its
/// records are not read back (there is nowhere to read them), so it is
/// neither drift nor a failed read: the Publish screen says it has no
/// account. A twin is so by design ( A1: its profile and
/// definitions are served to prism privately).
pub fn no_account(i: &Identity) -> bool {
    i.doc_mode == DocMode::CairnWeb && i.pds_url.is_none()
}

/// The account of an identity, as its last read-back found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Account {
    /// It has one (or its PDS did not say otherwise).
    Present,
    /// It has none ([`no_account`]).
    None,
    /// Its PDS has no such account any more (`RepoNotFound`, or status
    /// `deleted`): cairn can create it again.
    Gone,
    /// Its PDS holds it `takendown`, `suspended` or `deactivated`: only the
    /// PDS admin can restore it.
    Down(String),
}

/// The record kinds identity `i` of labeler `l` publishes. A further
/// labeler's twin with no account (no `pds_url`) publishes none: nothing
/// reads a twin's record (prism verifies its labels with the document's
/// `#atproto_label` key, and the record's report lists are empty), so it
/// has no repo to write to. The primary's twin keeps `design.md`
/// record.
pub fn kinds_of(l: &Labeler, i: &Identity) -> Vec<RecordKind> {
    if !l.is_primary && i.side == Side::Private && i.pds_url.is_none() {
        return Vec::new();
    }
    if l.kind == Kind::Moderation && i.side == Side::Public {
        vec![RecordKind::Service, RecordKind::ReasonSet]
    } else {
        vec![RecordKind::Service]
    }
}

/// One record cairn would write now (`createdAt` set to `created_at`), or
/// `None` when it cannot be computed (a moderation labeler's public records
/// while there is no effective mode).
pub fn local_record(
    l: &Labeler,
    i: &Identity,
    kind: RecordKind,
    (definitions, reasons): (&LabelValues, &ReasonList),
    mode: Option<Mode>,
    created_at: &str,
) -> Option<Value> {
    let public_moderation = l.kind == Kind::Moderation && i.side == Side::Public;
    match kind {
        RecordKind::Service if public_moderation => {
            let has_twin = l.identity(Side::Private).is_some();
            let mut r = service_record_for(mode?, has_twin, reasons, definitions, created_at);
            // "Also hide reporting from other apps" (`super::reporting`).
            if l.reporting.hides_from_other_apps() {
                hide_report_lists(&mut r);
            }
            Some(r)
        }
        // A twin's record and a labels-only record have the same shape:
        // the value set, and the three lists present and empty.
        RecordKind::Service => Some(private_service_record(definitions, created_at)),
        RecordKind::ReasonSet if public_moderation => {
            // The reason set does not depend on the mode, but it is
            // published with the service record, so it waits for it too.
            mode?;
            Some(reasons.reason_set_record(created_at))
        }
        RecordKind::ReasonSet | RecordKind::Profile => None,
    }
}

/// Every record of identity `i`, by kind.
pub fn local_records(
    l: &Labeler,
    i: &Identity,
    lists: (&LabelValues, &ReasonList),
    mode: Option<Mode>,
    created_at: &str,
) -> Vec<(RecordKind, Option<Value>)> {
    kinds_of(l, i)
        .into_iter()
        .map(|k| (k, local_record(l, i, k, lists, mode, created_at)))
        .collect()
}

/// A record as drift compares it: no `createdAt`;
/// `policies.labelValueDefinitions` as an object keyed by `identifier`;
/// `reasonTypes` sorted, each token once.
pub fn normalized(record: &Value) -> Value {
    let mut v = record.clone();
    if let Some(o) = v.as_object_mut() {
        o.remove("createdAt");
    }
    if let Some(defs) = v
        .pointer("/policies/labelValueDefinitions")
        .and_then(Value::as_array)
    {
        let keyed: Map<String, Value> = defs
            .iter()
            .map(|d| {
                let id = d
                    .get("identifier")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                (id, d.clone())
            })
            .collect();
        v["policies"]["labelValueDefinitions"] = Value::Object(keyed);
    }
    if let Some(tokens) = v.get("reasonTypes").and_then(Value::as_array) {
        let mut set: Vec<Value> = tokens.clone();
        set.sort_by_key(Value::to_string);
        set.dedup();
        v["reasonTypes"] = Value::Array(set);
    }
    v
}

/// One differing field: its path, and each side's value as JSON text
/// (`None`: absent on that side).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldDiff {
    /// `subjectCollections`, `policies.labelValueDefinitions.spam`, …
    pub field: String,
    /// What cairn would write.
    pub local: Option<String>,
    /// What the read-back holds.
    pub published: Option<String>,
}

fn diff_into(out: &mut Vec<FieldDiff>, prefix: &str, a: &Value, b: &Value, depth: usize) {
    match (a.as_object(), b.as_object()) {
        (Some(x), Some(y)) if depth > 0 => {
            let keys: std::collections::BTreeSet<&String> = x.keys().chain(y.keys()).collect();
            for k in keys {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                match (x.get(k), y.get(k)) {
                    (Some(p), Some(q)) => diff_into(out, &path, p, q, depth - 1),
                    (p, q) => out.push(FieldDiff {
                        field: path,
                        local: p.map(Value::to_string),
                        published: q.map(Value::to_string),
                    }),
                }
            }
        }
        _ if a == b => {}
        _ => out.push(FieldDiff {
            field: prefix.to_owned(),
            local: Some(a.to_string()),
            published: Some(b.to_string()),
        }),
    }
}

/// The fields where `local` and `published` differ, both normalized (three
/// levels deep: `policies.labelValueDefinitions.<identifier>`).
pub fn diff(local: &Value, published: &Value) -> Vec<FieldDiff> {
    let mut out = Vec::new();
    diff_into(&mut out, "", &normalized(local), &normalized(published), 3);
    out
}

/// A record's last read-back (`labeler_publish.read_state`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadBack {
    /// The record, with its CID.
    Found {
        /// Its CID.
        cid: String,
        /// Its value.
        value: Value,
    },
    /// The repo holds no such record.
    Missing,
    /// The read failed (the reason, fixed text).
    Failed(String),
    /// The account is gone from its PDS ([`Account::Gone`]). Stored as
    /// `read_state = 'failed'` with `read_value = {"account": "gone"}`, so
    /// no migration was needed (an older binary reads it as a failed read).
    AccountGone,
    /// The account is `takendown`, `suspended` or `deactivated` at its PDS
    /// ([`Account::Down`]); stored as `failed` with `{"account": <status>}`.
    AccountDown(String),
}

/// A record's state against its read-back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordStatus {
    /// The published record is what cairn would write.
    InSync,
    /// They differ.
    Drift(Vec<FieldDiff>),
    /// No record is published.
    Missing,
    /// The last read failed.
    Unreadable,
    /// Never read back yet.
    NotRead,
    /// The local record cannot be computed (no effective mode).
    NotComputed,
    /// The account is gone from its PDS.
    AccountGone,
    /// The account is taken down, suspended or deactivated at its PDS.
    AccountDown(String),
}

impl RecordStatus {
    /// Whether this state is drift for the status-header banner: a diff, or
    /// a record missing from a readable repo. A failed read is not: it is
    /// usually a labeler whose DID document names no `#atproto_pds` yet
    /// (setup unfinished), and the labeler's own page shows it. Nor is an
    /// account that is gone or down: the Publish screen says so plainly.
    pub fn drifts(&self) -> bool {
        matches!(self, Self::Drift(_) | Self::Missing)
    }

    /// A short word for screens and logs.
    pub fn word(&self) -> &'static str {
        match self {
            Self::InSync => "in sync",
            Self::Drift(_) => "drift",
            Self::Missing => "missing",
            Self::Unreadable => "unreadable",
            Self::NotRead => "not read yet",
            Self::NotComputed => "not computed",
            Self::AccountGone => "account missing",
            Self::AccountDown(_) => "account down",
        }
    }
}

/// The state of `local` against `read` (`None`: never read).
pub fn status_of(local: Option<&Value>, read: Option<&ReadBack>) -> RecordStatus {
    let Some(local) = local else {
        return RecordStatus::NotComputed;
    };
    match read {
        None => RecordStatus::NotRead,
        Some(ReadBack::Missing) => RecordStatus::Missing,
        Some(ReadBack::Failed(_)) => RecordStatus::Unreadable,
        Some(ReadBack::AccountGone) => RecordStatus::AccountGone,
        Some(ReadBack::AccountDown(s)) => RecordStatus::AccountDown(s.clone()),
        Some(ReadBack::Found { value, .. }) => {
            let d = diff(local, value);
            if d.is_empty() {
                RecordStatus::InSync
            } else {
                RecordStatus::Drift(d)
            }
        }
    }
}

/// One `labeler_publish` row.
#[derive(Debug, Clone, PartialEq)]
pub struct PublishRow {
    /// The identity.
    pub identity_id: i64,
    /// The record.
    pub kind: RecordKind,
    /// The last read-back, when there was one.
    pub read: Option<ReadBack>,
    /// When it was read.
    pub read_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The last publish's CID.
    pub published_cid: Option<String>,
    /// When.
    pub published_at: Option<chrono::DateTime<chrono::Utc>>,
    /// By whom (a member DID, or `operator`).
    pub published_by: Option<String>,
    /// `ui` or `cli`.
    pub published_via: Option<String>,
    /// When cairn last deleted the record from the repo (an unpublish),
    /// unless a publish followed.
    pub unpublished_at: Option<chrono::DateTime<chrono::Utc>>,
}

type RawRow = (
    i64,
    String,
    Option<String>,
    Option<Value>,
    Option<chrono::DateTime<chrono::Utc>>,
    Option<String>,
    Option<String>,
    Option<chrono::DateTime<chrono::Utc>>,
    Option<String>,
    Option<String>,
    Option<chrono::DateTime<chrono::Utc>>,
);

/// The `labeler_publish` rows of `identity_ids`.
///
/// # Errors
///
/// A database error.
pub async fn rows(pool: &PgPool, identity_ids: &[i64]) -> Result<Vec<PublishRow>, sqlx::Error> {
    let raw: Vec<RawRow> = sqlx::query_as(
        "SELECT identity_id, record_kind, read_cid, read_value, read_at, read_state,
                published_cid, published_at, published_by, published_via, unpublished_at
         FROM labeler_publish WHERE identity_id = ANY($1)
         ORDER BY identity_id, record_kind",
    )
    .bind(identity_ids)
    .fetch_all(pool)
    .await?;
    Ok(raw
        .into_iter()
        .filter_map(|r| {
            let kind = RecordKind::parse(&r.1)?;
            let read = match r.5.as_deref() {
                Some("ok") => Some(ReadBack::Found {
                    cid: r.2.unwrap_or_default(),
                    value: r.3.unwrap_or(Value::Null),
                }),
                Some("missing") => Some(ReadBack::Missing),
                Some("failed") => Some(
                    match r.3.as_ref().and_then(|v| v.get("account")?.as_str()) {
                        Some("gone") => ReadBack::AccountGone,
                        Some(s) => ReadBack::AccountDown(s.to_owned()),
                        None => ReadBack::Failed("the last read failed".into()),
                    },
                ),
                _ => None,
            };
            Some(PublishRow {
                identity_id: r.0,
                kind,
                read,
                read_at: r.4,
                published_cid: r.6,
                published_at: r.7,
                published_by: r.8,
                published_via: r.9,
                unpublished_at: r.10,
            })
        })
        .collect())
}

/// Store a read-back. This and the other `labeler_publish` writes send
/// [`super::PUBLISH_CHANNEL`], so a running `cairn serve` recomputes drift
/// at once (from any process: the CLI's publish too).
///
/// # Errors
///
/// A database error.
pub async fn store_read(
    conn: &mut PgConnection,
    identity_id: i64,
    kind: RecordKind,
    read: &ReadBack,
) -> Result<(), sqlx::Error> {
    let account = match read {
        ReadBack::AccountGone => Some(json!({"account": "gone"})),
        ReadBack::AccountDown(s) => Some(json!({"account": s})),
        _ => None,
    };
    let (cid, value, state) = match read {
        ReadBack::Found { cid, value } => (Some(cid.as_str()), Some(value), "ok"),
        ReadBack::Missing => (None, None, "missing"),
        ReadBack::Failed(_) => (None, None, "failed"),
        ReadBack::AccountGone | ReadBack::AccountDown(_) => (None, account.as_ref(), "failed"),
    };
    sqlx::query(
        "INSERT INTO labeler_publish (identity_id, record_kind, read_cid, read_value, read_at,
                                      read_state)
         VALUES ($1, $2, $3, $4, clock_timestamp(), $5)
         ON CONFLICT (identity_id, record_kind) DO UPDATE
         SET read_cid = EXCLUDED.read_cid, read_value = EXCLUDED.read_value,
             read_at = EXCLUDED.read_at, read_state = EXCLUDED.read_state",
    )
    .bind(identity_id)
    .bind(kind.as_str())
    .bind(cid)
    .bind(value)
    .bind(state)
    .execute(&mut *conn)
    .await?;
    super::notify_publish(conn, identity_id).await
}

/// Who published, and how (`labeler_publish.published_*`).
#[derive(Debug, Clone, Copy)]
pub struct Publisher<'a> {
    /// A member DID, or `operator`.
    pub by: &'a str,
    /// `ui` or `cli`.
    pub via: &'a str,
    /// The confirmed plan's hash (the UI's; the CLI has none).
    pub plan_hash: Option<&'a str>,
}

/// Record a publish of one record.
///
/// # Errors
///
/// A database error.
pub async fn store_published(
    conn: &mut PgConnection,
    identity_id: i64,
    kind: RecordKind,
    cid: &str,
    who: Publisher<'_>,
    mode: Option<Mode>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO labeler_publish (identity_id, record_kind, published_cid, published_at,
                                      published_by, published_via, plan_hash, mode)
         VALUES ($1, $2, $3, clock_timestamp(), $4, $5, $6, $7)
         ON CONFLICT (identity_id, record_kind) DO UPDATE
         SET published_cid = EXCLUDED.published_cid, published_at = EXCLUDED.published_at,
             published_by = EXCLUDED.published_by, published_via = EXCLUDED.published_via,
             plan_hash = EXCLUDED.plan_hash, mode = EXCLUDED.mode, unpublished_at = NULL",
    )
    .bind(identity_id)
    .bind(kind.as_str())
    .bind(cid)
    .bind(who.by)
    .bind(who.via)
    .bind(who.plan_hash)
    .bind(
        mode.filter(|_| kind == RecordKind::Service)
            .map(Mode::as_str),
    )
    .execute(&mut *conn)
    .await?;
    super::notify_publish(conn, identity_id).await
}

/// Record that cairn deleted one record from the repo (an unpublish): a
/// missing record is then not drift ([`drift`]) until a publish.
///
/// # Errors
///
/// A database error.
pub async fn store_unpublished(
    conn: &mut PgConnection,
    identity_id: i64,
    kind: RecordKind,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO labeler_publish (identity_id, record_kind, unpublished_at)
         VALUES ($1, $2, clock_timestamp())
         ON CONFLICT (identity_id, record_kind) DO UPDATE
         SET unpublished_at = EXCLUDED.unpublished_at",
    )
    .bind(identity_id)
    .bind(kind.as_str())
    .execute(&mut *conn)
    .await?;
    super::notify_publish(conn, identity_id).await
}

/// The `#atproto_pds` of identity `i`: its registry `pds_url` when cairn
/// hosts its document (that is what the served document names), else a
/// fresh resolution.
///
/// # Errors
///
/// Fixed text naming why there is none.
pub async fn pds_of(resolver: &DidResolver, i: &Identity) -> Result<Url, String> {
    if i.doc_mode == DocMode::CairnWeb {
        let u = i
            .pds_url
            .as_deref()
            .ok_or_else(|| "the identity has no pds_url".to_owned())?;
        return Url::parse(u).map_err(|_| "the identity's pds_url is not usable".to_owned());
    }
    let doc = resolver
        .resolve(&i.did, Freshness::Fresh)
        .await
        .map_err(|e| format!("the DID document cannot be resolved: {e}"))?;
    doc.pds_endpoint()
        .ok_or_else(|| "the DID document names no #atproto_pds".to_owned())
}

/// `com.atproto.repo.getRecord` of `did`'s `collection`/`self` at `pds`,
/// unauthenticated.
pub async fn get_record(http: &HttpClient, pds: &Url, did: &str, collection: &str) -> ReadBack {
    let base = pds.as_str().trim_end_matches('/');
    let Ok(mut url) = Url::parse(&format!("{base}/xrpc/com.atproto.repo.getRecord")) else {
        return ReadBack::Failed("the PDS URL is not usable".into());
    };
    url.query_pairs_mut()
        .append_pair("repo", did)
        .append_pair("collection", collection)
        .append_pair("rkey", "self");
    let a = match http.get(&url, HeaderMap::new(), READ_LIMITS).await {
        Ok(a) => a,
        Err(e) => return ReadBack::Failed(format!("getRecord failed: {e}")),
    };
    let body: Option<Value> = serde_json::from_slice(&a.body).ok();
    if a.status == 200 {
        let cid = body
            .as_ref()
            .and_then(|b| b.get("cid")?.as_str().map(str::to_owned));
        let value = body.as_ref().and_then(|b| b.get("value").cloned());
        return match (cid, value) {
            (Some(cid), Some(value)) if value.is_object() => ReadBack::Found { cid, value },
            _ => ReadBack::Failed("getRecord answered no record".into()),
        };
    }
    let error = body
        .as_ref()
        .and_then(|b| b.get("error")?.as_str().map(str::to_owned));
    if a.status == 400 && error.as_deref() == Some("RecordNotFound") {
        ReadBack::Missing
    } else {
        ReadBack::Failed(format!(
            "getRecord answered status {} {}",
            a.status,
            error.unwrap_or_default()
        ))
    }
}

/// The account's state at `pds`, from an unauthenticated
/// `com.atproto.sync.getRepoStatus`: `Some(AccountGone)` for
/// `RepoNotFound` or status `deleted`; `Some(AccountDown(status))` for
/// `takendown`, `suspended` or `deactivated` (as status, or as the
/// `RepoTakendown`, `RepoSuspended` or `RepoDeactivated` error); `None`
/// for an active account or any answer that says neither (the records are
/// then read as usual, and a failure there is a failed read).
pub async fn account_at(http: &HttpClient, pds: &Url, did: &str) -> Option<ReadBack> {
    let base = pds.as_str().trim_end_matches('/');
    let mut url = Url::parse(&format!("{base}/xrpc/com.atproto.sync.getRepoStatus")).ok()?;
    url.query_pairs_mut().append_pair("did", did);
    let a = http.get(&url, HeaderMap::new(), READ_LIMITS).await.ok()?;
    let body: Value = serde_json::from_slice(&a.body).unwrap_or(Value::Null);
    let word = match a.status {
        200 if body["active"].as_bool() == Some(false) => body["status"].as_str()?.to_owned(),
        400 => match body["error"].as_str()? {
            "RepoNotFound" => "deleted".to_owned(),
            "RepoTakendown" => "takendown".to_owned(),
            "RepoSuspended" => "suspended".to_owned(),
            "RepoDeactivated" => "deactivated".to_owned(),
            _ => return None,
        },
        _ => return None,
    };
    match word.as_str() {
        "deleted" => Some(ReadBack::AccountGone),
        "takendown" | "suspended" | "deactivated" => Some(ReadBack::AccountDown(word)),
        _ => None,
    }
}

/// Forget identity `identity_id`'s read-backs: it has no account, so there
/// is nothing to read and nothing earlier read still holds. Notifies only
/// when a row changed.
async fn forget_reads(pool: &PgPool, identity_id: i64) -> Result<(), sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let changed = sqlx::query(
        "UPDATE labeler_publish
         SET read_state = NULL, read_cid = NULL, read_value = NULL, read_at = NULL
         WHERE identity_id = $1 AND read_state IS NOT NULL",
    )
    .bind(identity_id)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if changed > 0 {
        super::notify_publish(&mut conn, identity_id).await?;
    }
    Ok(())
}

/// Read back every record of identity `i` of `l` and store each. An
/// identity with no account ([`no_account`]) is not read: its earlier
/// read-backs are forgotten and none is returned. An account its PDS says
/// is gone or down is stored so for each record ([`account_at`]), with no
/// record read.
///
/// # Errors
///
/// A database error (a failed read is stored as `failed`, not an error).
pub async fn read_back(
    pool: &PgPool,
    http: &HttpClient,
    resolver: &DidResolver,
    l: &Labeler,
    i: &Identity,
) -> Result<Vec<(RecordKind, ReadBack)>, sqlx::Error> {
    if no_account(i) {
        forget_reads(pool, i.id).await?;
        return Ok(Vec::new());
    }
    let pds = pds_of(resolver, i).await;
    let lost = match &pds {
        Ok(pds) => account_at(http, pds, &i.did).await,
        Err(_) => None,
    };
    if let Some(lost) = &lost {
        tracing::warn!(event = "labeler_account_missing", did = %i.did,
                       state = match lost { ReadBack::AccountDown(s) => s.as_str(), _ => "deleted" });
    }
    let mut out = Vec::new();
    // The profile is read when cairn has one for the identity, or keeps the
    // account's original (an unpublish puts it back).
    let mut kinds = kinds_of(l, i);
    if publishes_profile(l, i) {
        let ours: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM labeler_profile WHERE identity_id = $1)
                 OR EXISTS (SELECT 1 FROM labeler_profile_original WHERE identity_id = $1)",
        )
        .bind(i.id)
        .fetch_one(pool)
        .await?;
        if ours {
            kinds.push(RecordKind::Profile);
        }
    }
    for kind in kinds {
        let read = match (&pds, &lost) {
            (_, Some(lost)) => lost.clone(),
            (Ok(pds), None) => get_record(http, pds, &i.did, kind.collection()).await,
            (Err(why), None) => ReadBack::Failed(why.clone()),
        };
        if let ReadBack::Failed(why) = &read {
            tracing::warn!(event = "service_record_read_failed", did = %i.did,
                           record = kind.collection(), reason = %why);
        }
        store_read(&mut *pool.acquire().await?, i.id, kind, &read).await?;
        out.push((kind, read));
    }
    Ok(out)
}

/// Read back every identity of every labeler.
pub async fn read_back_all(
    pool: &PgPool,
    http: &HttpClient,
    resolver: &DidResolver,
    registry: &Registry,
) {
    for l in registry.labelers() {
        for i in &l.identities {
            if let Err(e) = read_back(pool, http, resolver, &l, i).await {
                tracing::warn!(event = "service_record_read_failed", did = %i.did,
                               error = %crate::error::Error::from(e));
            }
        }
    }
}

/// How an identity's DID document is changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocHow {
    /// cairn serves it from the registry: saving the registry is the
    /// publish.
    CairnServes,
    /// A PLC operation through the labeler's PDS.
    PlcOperation,
    /// The host publishes it; cairn shows the entries and waits for its
    /// document check to see them.
    HostPublishes,
}

impl DocHow {
    /// How a screen says it.
    pub fn words(self) -> &'static str {
        match self {
            Self::CairnServes => "cairn serves it",
            Self::PlcOperation => "PLC operation",
            Self::HostPublishes => "the host publishes it",
        }
    }
}

/// The DID-document entries an identity's document must have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocChange {
    /// `#atproto_labeler`: `(published, wanted)`, when they differ.
    pub labeler_endpoint: Option<(Option<String>, String)>,
    /// `#atproto_label`: `(published, wanted)` as `did:key`s, when they
    /// differ. The wanted key is the identity's active key (a rotation's new
    /// key, shown without its value, is ).
    pub label_key: Option<(Option<String>, String)>,
}

impl DocChange {
    /// Whether anything changes.
    pub fn is_empty(&self) -> bool {
        self.labeler_endpoint.is_none() && self.label_key.is_none()
    }
}

/// An identity's document part of the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocPlan {
    /// How it is changed.
    pub how: DocHow,
    /// What must change; empty when the published document already names
    /// the origin and the active key, or cairn serves it.
    pub change: DocChange,
    /// Why the published document could not be read, when it could not.
    pub unreadable: Option<String>,
}

/// One record's part of the plan.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordPlan {
    /// Which record.
    pub kind: RecordKind,
    /// What cairn would write now (`createdAt` left out); `None` while it
    /// cannot be computed.
    pub local: Option<Value>,
    /// The last read-back.
    pub read: Option<ReadBack>,
    /// Its state.
    pub status: RecordStatus,
}

impl RecordPlan {
    /// Whether the publish writes this record (a diff, or none published).
    pub fn writes(&self) -> bool {
        matches!(self.status, RecordStatus::Drift(_) | RecordStatus::Missing)
    }

    /// The read-back CID the write swaps (`None`: no record, so it is
    /// created).
    pub fn base_cid(&self) -> Option<&str> {
        match &self.read {
            Some(ReadBack::Found { cid, .. }) => Some(cid),
            _ => None,
        }
    }
}

/// One identity's plan.
#[derive(Debug, Clone, PartialEq)]
pub struct IdentityPlan {
    /// The identity.
    pub identity: Identity,
    /// Its records.
    pub records: Vec<RecordPlan>,
    /// Its document.
    pub doc: DocPlan,
    /// The mode a moderation public record declares.
    pub mode: Option<Mode>,
    /// The account's original profile is kept (cairn wrote the profile):
    /// whether it holds an image. An unpublish puts it back.
    pub profile_original: Option<bool>,
    /// The identity's account. Without one ([`Account::None`]) the plan has
    /// no records.
    pub account: Account,
}

impl IdentityPlan {
    /// Why nothing can be written to this identity's account, when it has
    /// none that cairn can write to.
    fn account_blocked(&self) -> Option<String> {
        let twin = self.identity.side == Side::Private;
        match &self.account {
            Account::Present => None,
            Account::None if twin => Some(
                "nothing to publish: a private twin has no account by design; its profile and label \
                 definitions are served to prism privately"
                    .into(),
            ),
            Account::None => Some(
                "nothing to publish: this identity has no PDS account; it needs an account first"
                    .into(),
            ),
            Account::Gone => Some(
                "nothing to publish: the account is gone from its PDS; recreate it first".into(),
            ),
            Account::Down(s) => Some(format!(
                "nothing to publish: the account is {s} on its PDS; the PDS admin must restore it"
            )),
        }
    }

    /// The content hash of what this plan would write: the records
    /// it writes, without `createdAt`, and the document entries it sets, as
    /// hex SHA-256.
    pub fn hash(&self) -> String {
        let records: Vec<Value> = self
            .records
            .iter()
            .filter(|r| r.writes())
            .map(|r| json!({"kind": r.kind.as_str(), "record": r.local}))
            .collect();
        let doc = json!({
            "how": self.doc.how.words(),
            "labeler": self.doc.change.labeler_endpoint.as_ref().map(|(_, w)| w),
            "label": self.doc.change.label_key.as_ref().map(|(_, w)| w),
        });
        let text = json!({"did": self.identity.did, "records": records, "doc": doc}).to_string();
        hex::encode(Sha256::digest(text.as_bytes()))
    }

    /// Whether a PLC operation is part of this plan.
    pub fn plc_planned(&self) -> bool {
        self.doc.how == DocHow::PlcOperation && !self.doc.change.is_empty()
    }

    /// Whether a sign-in has anything to do: a record to write or a PLC
    /// operation.
    pub fn needs_sign_in(&self) -> bool {
        self.records.iter().any(RecordPlan::writes) || self.plc_planned()
    }

    /// Why a publish cannot start from this plan, if it cannot.
    pub fn blocked(&self) -> Option<String> {
        if let Some(why) = self.account_blocked() {
            return Some(why);
        }
        if let Some(r) = self.records.iter().find(|r| {
            matches!(
                r.status,
                RecordStatus::Unreadable | RecordStatus::NotRead | RecordStatus::NotComputed
            )
        }) {
            return Some(match r.status {
                RecordStatus::NotComputed => format!(
                    "{} cannot be computed while prism's scope is unknown",
                    r.kind.collection()
                ),
                _ => format!(
                    "{} has not been read back; press Check again first",
                    r.kind.collection()
                ),
            });
        }
        if self.doc.how == DocHow::PlcOperation && self.doc.unreadable.is_some() {
            return Some("the DID document cannot be read; try again later".into());
        }
        if !self.needs_sign_in() {
            if self.records.is_empty() {
                return Some(
                    "nothing to publish: this twin has no account, so it publishes no record (none is needed)"
                        .into(),
                );
            }
            return Some("nothing to publish: the records and document are in sync".into());
        }
        None
    }

    /// The records an unpublish deletes: every one the last read-back found
    /// (the profile is put back instead, [`Self::restores_profile`]).
    pub fn deletes(&self) -> impl Iterator<Item = &RecordPlan> {
        self.records.iter().filter(|r| {
            r.kind != RecordKind::Profile && matches!(r.read, Some(ReadBack::Found { .. }))
        })
    }

    /// The profile record's plan, when there is one.
    pub fn profile(&self) -> Option<&RecordPlan> {
        self.records.iter().find(|r| r.kind == RecordKind::Profile)
    }

    /// Whether an unpublish puts the account's original profile back.
    pub fn restores_profile(&self) -> bool {
        self.profile_original.is_some() && self.profile().is_some()
    }

    /// The content hash of what an unpublish of this plan deletes: each
    /// record and the CID it swaps, and the profile it restores, as hex
    /// SHA-256.
    pub fn unpublish_hash(&self) -> String {
        let deletes: Vec<Value> = self
            .deletes()
            .map(|r| json!({"kind": r.kind.as_str(), "cid": r.base_cid()}))
            .collect();
        let mut v = json!({"did": self.identity.did, "unpublish": deletes});
        if self.restores_profile() {
            v["restoreProfile"] = json!(self.profile().and_then(RecordPlan::base_cid));
        }
        hex::encode(Sha256::digest(v.to_string().as_bytes()))
    }

    /// Why an unpublish cannot start from this plan, if it cannot.
    pub fn unpublish_blocked(&self) -> Option<String> {
        if self.account != Account::Present {
            return Some("nothing to unpublish: no record is published (no account)".into());
        }
        if let Some(r) = self
            .records
            .iter()
            .find(|r| !matches!(r.read, Some(ReadBack::Found { .. } | ReadBack::Missing)))
        {
            return Some(format!(
                "{} has not been read back; press Check again first",
                r.kind.collection()
            ));
        }
        if self.deletes().next().is_none() && !self.restores_profile() {
            return Some("nothing to unpublish: no record is published".into());
        }
        None
    }

    /// The OAuth scopes an unpublish of this plan needs.
    pub fn unpublish_scopes(&self) -> Vec<String> {
        let mut s = vec!["atproto".to_owned()];
        for r in self.deletes() {
            s.push(format!("repo:{}", r.kind.collection()));
        }
        if self.restores_profile() {
            s.push(format!("repo:{}", RecordKind::Profile.collection()));
            if self.profile_original == Some(true) {
                s.push(BLOB_SCOPE.into());
            }
        }
        s
    }

    /// The OAuth scopes this plan needs.
    pub fn scopes(&self) -> Vec<String> {
        let mut s = vec!["atproto".to_owned()];
        for r in self.records.iter().filter(|r| r.writes()) {
            s.push(format!("repo:{}", r.kind.collection()));
        }
        if self
            .profile()
            .filter(|r| r.writes())
            .and_then(|r| r.local.as_ref())
            .is_some_and(|l| l.get("avatar").is_some() || l.get("banner").is_some())
        {
            s.push(BLOB_SCOPE.into());
        }
        if self.plc_planned() {
            s.push("identity:*".into());
        }
        s
    }
}

/// The document part of identity `i`'s plan: for a cairn-hosted `did:web`,
/// nothing (the served document is built from the registry); otherwise the
/// published document's `#atproto_labeler` and `#atproto_label` against
/// the origin and the active key.
pub async fn doc_plan(resolver: &DidResolver, i: &Identity, fresh: Freshness) -> DocPlan {
    let how = match i.doc_mode {
        DocMode::CairnWeb => DocHow::CairnServes,
        DocMode::Plc => DocHow::PlcOperation,
        DocMode::ExternalWeb => DocHow::HostPublishes,
    };
    let empty = DocChange {
        labeler_endpoint: None,
        label_key: None,
    };
    if how == DocHow::CairnServes {
        return DocPlan {
            how,
            change: empty,
            unreadable: None,
        };
    }
    let doc = match resolver.resolve(&i.did, fresh).await {
        Ok(d) => d,
        Err(e) => {
            return DocPlan {
                how,
                change: empty,
                unreadable: Some(format!("the DID document cannot be resolved: {e}")),
            };
        }
    };
    let origin = NormalizedUrl::parse(&i.origin).ok();
    let published_endpoint = doc
        .service_endpoint("atproto_labeler")
        .and_then(|u| NormalizedUrl::parse(u.as_str()).ok());
    let labeler_endpoint = (published_endpoint != origin).then(|| {
        (
            published_endpoint.map(|u| u.to_string()),
            origin.map_or_else(|| i.origin.clone(), |o| o.to_string()),
        )
    });
    let published_key = doc
        .verification_key("atproto_label")
        .map(|m| format!("did:key:{m}"));
    let label_key = match &i.active_key {
        Some(active) if published_key.as_deref().and_then(multibase_of) != multibase_of(active) => {
            Some((published_key, active.clone()))
        }
        _ => None,
    };
    DocPlan {
        how,
        change: DocChange {
            labeler_endpoint,
            label_key,
        },
        unreadable: None,
    }
}

/// Identity `i`'s plan from its labeler's lists, the effective `mode` and
/// the stored read-backs.
///
/// # Errors
///
/// A database error.
pub async fn identity_plan(
    pool: &PgPool,
    resolver: &DidResolver,
    entry: &Entry,
    i: &Identity,
    mode: Option<Mode>,
    fresh: Freshness,
) -> Result<IdentityPlan, sqlx::Error> {
    let l = entry.labeler.get();
    let (definitions, reasons) = (entry.definitions.get(), entry.reasons.get());
    let stored: BTreeMap<RecordKind, PublishRow> = rows(pool, &[i.id])
        .await?
        .into_iter()
        .map(|r| (r.kind, r))
        .collect();
    let mut records: Vec<RecordPlan> = local_records(&l, i, (&*definitions, &*reasons), mode, "")
        .into_iter()
        .map(|(kind, local)| {
            let local = local.map(|v| normalized_created_at(&v));
            let read = stored.get(&kind).and_then(|r| r.read.clone());
            let status = status_of(local.as_ref(), read.as_ref());
            RecordPlan {
                kind,
                local,
                read,
                status,
            }
        })
        .collect();
    let profile_original = if publishes_profile(&l, i) {
        super::profile::original(pool, i.id)
            .await?
            .map(|o| o.avatar.is_some() || o.banner.is_some())
    } else {
        None
    };
    // The profile's plan: what cairn would write, or (none set any more)
    // only what an unpublish puts back.
    let local = local_profile(entry, &l, i);
    if local.is_some() || profile_original.is_some() {
        let read = stored
            .get(&RecordKind::Profile)
            .and_then(|r| r.read.clone());
        records.push(RecordPlan {
            kind: RecordKind::Profile,
            status: local
                .as_ref()
                .map_or(RecordStatus::InSync, |l| profile_status(l, read.as_ref())),
            local,
            read,
        });
    }
    // No account: nothing to read or write, so no records (the stored rows
    // are stale reads at most).
    let account = if no_account(i) {
        records.clear();
        Account::None
    } else {
        records
            .iter()
            .find_map(|r| match &r.read {
                Some(ReadBack::AccountGone) => Some(Account::Gone),
                Some(ReadBack::AccountDown(s)) => Some(Account::Down(s.clone())),
                _ => None,
            })
            .unwrap_or(Account::Present)
    };
    Ok(IdentityPlan {
        identity: i.clone(),
        records,
        doc: doc_plan(resolver, i, fresh).await,
        mode: (l.kind == Kind::Moderation && i.side == Side::Public)
            .then_some(mode)
            .flatten(),
        profile_original,
        account,
    })
}

/// Whether labeler `l`'s public identity has published its service record:
/// it has an account, and the last read-back found the record there. Until
/// then apps cannot show it, so it is not reportable in apps
/// ([`crate::ui::reportable`]).
///
/// # Errors
///
/// A database error.
pub async fn service_published(pool: &PgPool, l: &Labeler) -> Result<bool, sqlx::Error> {
    let Some(i) = l.identity(Side::Public) else {
        return Ok(false);
    };
    if no_account(i) {
        return Ok(false);
    }
    Ok(rows(pool, &[i.id])
        .await?
        .iter()
        .any(|r| r.kind == RecordKind::Service && matches!(r.read, Some(ReadBack::Found { .. }))))
}

/// A record without `createdAt` (the plan holds it so; the write sets it).
fn normalized_created_at(v: &Value) -> Value {
    let mut v = v.clone();
    if let Some(o) = v.as_object_mut() {
        o.remove("createdAt");
    }
    v
}

/// Every identity's plan of labeler `id`.
///
/// # Errors
///
/// A database error.
pub async fn plan(
    pool: &PgPool,
    resolver: &DidResolver,
    registry: &Registry,
    id: i64,
    mode: Option<Mode>,
) -> Result<Option<Vec<IdentityPlan>>, sqlx::Error> {
    let Some(entry) = registry.entry(id) else {
        return Ok(None);
    };
    let l = entry.labeler.get();
    let mut out = Vec::new();
    for i in &l.identities {
        // A fresh resolution: the screen shows the document as published
        // now, not as cached before a change.
        out.push(identity_plan(pool, resolver, &entry, i, mode, Freshness::Fresh).await?);
    }
    Ok(Some(out))
}

/// One drifting record, for the status header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftLine {
    /// The labeler's display name.
    pub labeler: String,
    /// The identity's DID.
    pub did: String,
    /// The record's collection.
    pub record: &'static str,
    /// `drift`, `missing` or `unreadable`.
    pub state: &'static str,
}

/// Every drifting record of every labeler, from the stored read-backs and
/// the effective `mode` (`None`: unscoped, when moderation public records
/// are not computed).
///
/// # Errors
///
/// A database error.
pub async fn drift(
    pool: &PgPool,
    registry: &Registry,
    mode: Option<Mode>,
) -> Result<Vec<DriftLine>, sqlx::Error> {
    let mut out = Vec::new();
    for id in registry.labelers().iter().map(|l| l.id) {
        let Some(entry) = registry.entry(id) else {
            continue;
        };
        let l = entry.labeler.get();
        // A disabled labeler is not expected to have its records up.
        if l.state == "retired" {
            continue;
        }
        let ids: Vec<i64> = l.identities.iter().map(|i| i.id).collect();
        let all = rows(pool, &ids).await?;
        // A record cairn unpublished is missing on purpose.
        let unpublished: std::collections::BTreeSet<(i64, RecordKind)> = all
            .iter()
            .filter(|r| r.unpublished_at.is_some())
            .map(|r| (r.identity_id, r.kind))
            .collect();
        let stored: BTreeMap<(i64, RecordKind), ReadBack> = all
            .into_iter()
            .filter_map(|r| Some(((r.identity_id, r.kind), r.read?)))
            .collect();
        let (definitions, reasons) = (entry.definitions.get(), entry.reasons.get());
        for i in &l.identities {
            let mut all = local_records(&l, i, (&*definitions, &*reasons), mode, "");
            if let Some(p) = local_profile(&entry, &l, i) {
                all.push((RecordKind::Profile, Some(p)));
            }
            for (kind, local) in all {
                let read = stored.get(&(i.id, kind));
                let status = match (kind, &local) {
                    (RecordKind::Profile, Some(p)) => profile_status(p, read),
                    _ => status_of(local.as_ref(), read),
                };
                // A record cairn unpublished is missing on purpose; a
                // profile it put back differs on purpose.
                if unpublished.contains(&(i.id, kind))
                    && (status == RecordStatus::Missing || kind == RecordKind::Profile)
                {
                    continue;
                }
                if status.drifts() {
                    out.push(DriftLine {
                        labeler: l.display_name.clone(),
                        did: i.did.clone(),
                        record: kind.collection(),
                        state: status.word(),
                    });
                }
            }
        }
    }
    Ok(out)
}

/// Append one publish step's `config_change` row in its own
/// transaction. `body` must hold no secret (no token, code or key
/// material).
///
/// # Errors
///
/// A database error.
pub async fn audit(
    pool: &PgPool,
    labeler_id: i64,
    actor: &str,
    kind: &str,
    body: Value,
) -> Result<(), crate::db::TxError> {
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_chain_tip().await?;
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id: Some(labeler_id),
            actor: actor.to_owned(),
            kind: kind.to_owned(),
            body,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// [`audit`], logging a failure instead of returning it (a publish step's
/// row must not stop the revocation that follows it).
pub async fn audit_logged(pool: &PgPool, labeler_id: i64, actor: &str, kind: &str, body: Value) {
    if let Err(e) = audit(pool, labeler_id, actor, kind, body).await {
        tracing::error!(event = "publish_audit_failed", kind, error = %e);
    }
}

#[cfg(test)]
mod tests;
