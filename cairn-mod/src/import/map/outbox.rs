//! Ozone's push rows → `enforcement_outbox`, then the record rows Ozone
//! never pushed, then the account takedowns that have no PDS row.
//!
//! **Ids are generated**: three source tables feed the one table, and
//! folded blob rows have no single source id. Items name a push row by its
//! table and Ozone id.
//!
//! **A row is held only when no service could act on it at Ozone either**:
//! a target the env does not configure, a subject DID no atproto resolver
//! resolves, a record URI outside repo syntax, a blob CID whose hash is not
//! sha2-256 (all `outbox_subject_unenforceable`), a blob CID text with no
//! canonical form (`outbox_blob_cid_noncanonical`), or a PDS row whose
//! subject lives elsewhere and whose target answers that it holds no such
//! account (`outbox_subject_elsewhere`). Every other row is kept.
//!
//! **States** (Ozone → cairn): confirmed with a ref is applied and pushed
//! once more under cairn's ref; pending is a fresh push; a pending lift
//! keeps the service's takedown as pushed and lifts it; a confirmed lift
//! writes nothing; ten failed attempts or more is dead, its count reset.
//!
//! **Holders follow `applied`**: an applied account or record row holds
//! the primary; a blob row's `parents` are every in-force imported
//! takedown that covers its blob (the per-kind test admitting the row's
//! target kind), so a blob row another takedown still covers is not lifted.
//! Blob rows that meet on one canonical key are folded with the outbox
//! rename's merge (`crate::outbox::rename::merge`).
//!
//! The network answers they need are read before either pass
//! ([`NetAnswers::read`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use super::super::items::DataItem;
use super::super::kinds::{allows_kind, not_held};
use super::super::nulls::{CopyTable, Src, col};
use super::super::read::{Col, SrcRow, Ty, select, strings};
use super::super::refusal::Refusal;
use super::statuses::{Takedown, WALK_COLS, Walk, Walked};
use super::util::Stream;
use super::{CHAT_CONVO, Ctx, Out, fragment};
use crate::config::PdsTarget;
use crate::db::copy::{Batch, Field};
use crate::outbox::rename::{Row as MergeRow, merge};
use crate::outbox::rows::{TargetKind, takedown_ref};

const R: &str = "repo_push_event";
const D: &str = "record_push_event";
const B: &str = "blob_push_event";
const O: &str = "enforcement_outbox";

/// The outbox `COPY` (`id` left to its identity).
pub const COPY: CopyTable = CopyTable {
    table: "enforcement_outbox",
    columns: &[
        col("kind", Src::Const, true),
        col("target_kind", Src::Direct(R, "eventType"), true),
        col("target_did", Src::Const, true),
        col("target_url", Src::Const, true),
        col("did", Src::Direct(R, "subjectDid"), true),
        col("uri", Src::Direct(D, "subjectUri"), false),
        col("blob_cid", Src::Direct(B, "subjectBlobCid"), false),
        col("record_cid", Src::Direct(D, "subjectCid"), false),
        col(
            "ref",
            Src::Derived("outbox_ref", &[(R, "takedownRef")]),
            true,
        ),
        col(
            "applied",
            Src::Derived("outbox_ref", &[(R, "takedownRef")]),
            true,
        ),
        col("generation", Src::Const, true),
        col("pushed_generation", Src::Const, true),
        col("pushed_applied", Src::Const, true),
        col(
            "pushed_confirmed_at",
            Src::Derived("outbox_confirmed_at", &[(R, "confirmedAt")]),
            true,
        ),
        col("uncertain_until", Src::Const, true),
        col("attempts", Src::Const, true),
        col("next_attempt_at", Src::Const, true),
        col("dead", Src::Derived("outbox_ref", &[(R, "attempts")]), true),
        col(
            "holders",
            Src::Derived("outbox_holders", &[(R, "takedownRef")]),
            true,
        ),
        col(
            "parents",
            Src::Derived("outbox_parents", &[(B, "subjectUri")]),
            true,
        ),
        col(
            "created_at",
            Src::Derived("outbox_times", &[(R, "lastAttempted")]),
            true,
        ),
        col(
            "updated_at",
            Src::Derived("outbox_times", &[(R, "lastAttempted")]),
            true,
        ),
    ],
};

// ---------------------------------------------------------------------------
// The network answers
// ---------------------------------------------------------------------------

/// Where a DID's PDS is, by one fresh resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    /// A configured PDS target.
    Target {
        /// Its DID.
        did: String,
        /// Its URL.
        url: String,
    },
    /// Another PDS, by host.
    Elsewhere(String),
    /// The resolution failed, or the document names no PDS (`no_pds`), or
    /// no PDS target is configured (`no_pds_target`), or the resolutions
    /// were stopped (`resolutions_stopped`).
    Unresolved(String),
}

impl Resolution {
    fn detail(&self) -> Value {
        match self {
            Self::Target { did, .. } => json!({"resolution": "target", "target_did": did}),
            Self::Elsewhere(h) => json!({"resolution": "elsewhere", "host": h}),
            Self::Unresolved(e) => json!({"resolution": "unresolved", "error": e}),
        }
    }
}

/// The target's answer about a moved account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// The target knows the account; its takedown state as answered.
    Held(Value),
    /// One of the not-held answers.
    NotHeld,
    /// Any other answer, kept as Ozone had it.
    Other(String),
    /// The reads at this target were stopped.
    Stopped,
}

/// A record's answer at its PDS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordAnswer {
    /// It exists (or the read failed: kept).
    Present,
    /// `RecordNotFound`.
    Deleted,
}

/// Every answer the passes read, made before either.
#[derive(Debug, Clone, Default)]
pub struct NetAnswers {
    /// By DID.
    pub resolutions: HashMap<String, Resolution>,
    /// By (target DID, DID).
    pub statuses: HashMap<(String, String), Status>,
    /// By record URI.
    pub records: HashMap<String, RecordAnswer>,
    /// The targets whose status reads were stopped: the reason and the DIDs
    /// left unasked.
    pub stopped: Vec<(String, String, usize)>,
    /// How many reads were made, and how long they took.
    pub reads: usize,
    /// Milliseconds.
    pub millis: u128,
}

/// Reads in flight at once.
pub const IN_FLIGHT: usize = 16;
/// Consecutive failures that stop the reads at one target.
pub const STOP_AFTER: usize = 32;
/// The longest `429` wait.
pub const MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// The resolver and client the reads use.
#[derive(Clone)]
pub struct Net {
    /// DID documents.
    pub dids: crate::clients::did::DidResolver,
    /// The PDS client, with the targets' headers and the service identity.
    pub pds: crate::clients::pds::PdsClient,
}

impl NetAnswers {
    /// The resolution of `did`, as read.
    pub fn resolution(&self, did: &str) -> Resolution {
        self.resolutions
            .get(did)
            .cloned()
            .unwrap_or_else(|| Resolution::Unresolved("not_resolved".into()))
    }

    /// Make every read (module docs).
    ///
    /// # Errors
    ///
    /// A failed source read.
    pub async fn read(ctx: &mut Ctx<'_>, net: &Net) -> Result<Self, Refusal> {
        let started = std::time::Instant::now();
        let mut out = Self::default();
        let targets = ctx.config.enforcement.pds.clone();
        // The DIDs: PDS push rows not lifted, the record takedowns that
        // admit a PDS row, and the taken-down accounts that have no PDS
        // push row with a ref.
        let mut push_dids: BTreeSet<String> = BTreeSet::new();
        for t in [R, D, B] {
            if !ctx.shape.has_table(t) {
                continue;
            }
            let sql = format!(
                "SELECT DISTINCT \"subjectDid\"::text FROM {t}
                 WHERE \"eventType\" = 'pds_takedown'
                   AND NOT (\"takedownRef\" IS NULL AND \"confirmedAt\" IS NOT NULL)"
            );
            let dids: Vec<String> = sqlx::query_scalar(&sql)
                .fetch_all(&mut *ctx.src)
                .await
                .map_err(|e| Refusal::source_read(&e, t))?;
            push_dids.extend(dids);
        }
        let with_ref: BTreeSet<String> = if ctx.shape.has_table(R) {
            sqlx::query_scalar(
                "SELECT DISTINCT \"subjectDid\"::text FROM repo_push_event
                 WHERE \"eventType\" = 'pds_takedown' AND \"takedownRef\" IS NOT NULL",
            )
            .fetch_all(&mut *ctx.src)
            .await
            .map_err(|e| Refusal::source_read(&e, R))?
            .into_iter()
            .collect()
        } else {
            BTreeSet::new()
        };
        let mut record_dids: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut selector_dids: BTreeSet<String> = BTreeSet::new();
        let mut walk = Walk::open(ctx, "import_net", WALK_COLS).await?;
        loop {
            let batch = walk.next(ctx).await?;
            if batch.is_empty() {
                break;
            }
            for (w, _) in batch {
                if !w.takendown {
                    continue;
                }
                if w.is_record() && w.takedown_in_force() {
                    let admits = w
                        .takedown
                        .as_ref()
                        .is_some_and(|t| allows_kind(&t.meta, TargetKind::Pds));
                    if admits {
                        record_dids
                            .entry(w.key.0.clone())
                            .or_default()
                            .push(w.record_uri());
                    }
                } else if w.is_account()
                    && !w.takedown.as_ref().is_some_and(Takedown::empty_convo)
                    && !with_ref.contains(&w.key.0)
                {
                    selector_dids.insert(w.key.0.clone());
                }
            }
        }
        walk.close(ctx).await?;
        // The resolutions.
        let all: BTreeSet<String> = push_dids
            .iter()
            .chain(record_dids.keys())
            .chain(&selector_dids)
            .cloned()
            .collect();
        if targets.is_empty() {
            for d in &all {
                out.resolutions
                    .insert(d.clone(), Resolution::Unresolved("no_pds_target".into()));
            }
        } else {
            resolve_all(&mut out, net, &targets, all.into_iter().collect()).await;
        }
        // The moved accounts' status reads, per target.
        let mut by_target: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for d in &push_dids {
            if !matches!(out.resolution(d), Resolution::Target { .. }) {
                for t in &targets {
                    by_target
                        .entry(t.current.did.as_str().to_owned())
                        .or_default()
                        .push(d.clone());
                }
            }
        }
        for (target_did, dids) in by_target {
            let Some(t) = targets
                .iter()
                .find(|t| t.current.did.as_str() == target_did)
            else {
                continue;
            };
            status_reads(&mut out, net, t, dids).await;
        }
        // The records on a target PDS: deleted since?
        for uris in record_dids.values() {
            for uri in uris {
                let did = uri
                    .strip_prefix("at://")
                    .and_then(|r| r.split('/').next())
                    .unwrap_or_default();
                if let Resolution::Target { url, .. } = out.resolution(did) {
                    let answer = record_read(net, &url, uri).await;
                    out.reads += 1;
                    out.records.insert(uri.clone(), answer);
                }
            }
        }
        out.millis = started.elapsed().as_millis();
        Ok(out)
    }
}

async fn resolve_one(net: &Net, targets: &[PdsTarget], did: String) -> (String, Resolution) {
    let r = match net
        .dids
        .resolve(&did, crate::clients::did::Freshness::Fresh)
        .await
    {
        Err(e) => Resolution::Unresolved(format!("{e:?}").chars().take(64).collect()),
        Ok(doc) => match doc.pds_endpoint() {
            None => Resolution::Unresolved("no_pds".into()),
            Some(pds) => match crate::outbox::rows::match_target(targets, &pds) {
                Some(t) => Resolution::Target {
                    did: t.did,
                    url: t.url,
                },
                None => Resolution::Elsewhere(pds.host_str().unwrap_or_default().to_owned()),
            },
        },
    };
    (did, r)
}

/// Resolve every DID, [`IN_FLIGHT`] at a time, stopping after
/// [`STOP_AFTER`] consecutive failures (a document with no PDS is an
/// answer, not a failure).
async fn resolve_all(out: &mut NetAnswers, net: &Net, targets: &[PdsTarget], dids: Vec<String>) {
    use futures_util::StreamExt as _;
    let mut failures = 0usize;
    let mut stopped = false;
    let mut pending = dids.into_iter();
    loop {
        let chunk: Vec<String> = pending.by_ref().take(IN_FLIGHT).collect();
        if chunk.is_empty() {
            break;
        }
        if stopped {
            for d in chunk {
                out.resolutions
                    .insert(d, Resolution::Unresolved("resolutions_stopped".into()));
            }
            continue;
        }
        let results: Vec<(String, Resolution)> = futures_util::stream::iter(chunk)
            .map(|d| resolve_one(net, targets, d))
            .buffer_unordered(IN_FLIGHT)
            .collect()
            .await;
        for (d, r) in results {
            out.reads += 1;
            match &r {
                Resolution::Unresolved(e) if e != "no_pds" => failures += 1,
                _ => failures = 0,
            }
            out.resolutions.insert(d, r);
        }
        if failures >= STOP_AFTER {
            stopped = true;
        }
    }
}

/// One status read, with its `429` waits (at most three per DID).
async fn status_read(net: &Net, t: &PdsTarget, did: &str) -> Result<Status, String> {
    let host = url::Url::parse(t.current.url.as_str()).map_err(|_| "target_url".to_owned())?;
    for _ in 0..3 {
        let read = net
            .pds
            .subject_status_raw(&host, t.current.did.as_str(), did)
            .await;
        match read.outcome {
            Err(e) => return Err(format!("{e:?}").chars().take(64).collect()),
            Ok(a) if a.status == 200 => {
                let v: Value = serde_json::from_slice(&a.body).unwrap_or(Value::Null);
                return Ok(Status::Held(
                    v.get("takedown").cloned().unwrap_or(Value::Null),
                ));
            }
            Ok(a) if a.status == 429 => {
                let wait = a
                    .header("ratelimit-reset")
                    .and_then(|v| v.trim().parse::<i64>().ok())
                    .map(|reset| (reset - Utc::now().timestamp()).max(0))
                    .map_or(MAX_WAIT, |s| {
                        std::time::Duration::from_secs(s.unsigned_abs())
                    })
                    .min(MAX_WAIT);
                tokio::time::sleep(wait).await;
            }
            Ok(a) if not_held(a.status, &a.body) => return Ok(Status::NotHeld),
            Ok(a) => return Err(format!("status {}", a.status)),
        }
    }
    Err("429".into())
}

/// The status reads at target `t`, paced and stopped as the module says.
async fn status_reads(out: &mut NetAnswers, net: &Net, t: &PdsTarget, dids: Vec<String>) {
    use futures_util::StreamExt as _;
    let target_did = t.current.did.as_str().to_owned();
    let mut failures = 0usize;
    let mut last = String::new();
    let mut rest = dids.into_iter().peekable();
    while rest.peek().is_some() {
        let chunk: Vec<String> = rest.by_ref().take(IN_FLIGHT).collect();
        let results: Vec<(String, Result<Status, String>)> = futures_util::stream::iter(chunk)
            .map(|d| async move {
                let r = status_read(net, t, &d).await;
                (d, r)
            })
            .buffer_unordered(IN_FLIGHT)
            .collect()
            .await;
        for (d, r) in results {
            out.reads += 1;
            let s = match r {
                Ok(s) => {
                    failures = 0;
                    s
                }
                Err(e) => {
                    failures += 1;
                    last = e.clone();
                    Status::Other(e)
                }
            };
            out.statuses.insert((target_did.clone(), d), s);
        }
        if failures >= STOP_AFTER {
            let left: Vec<String> = rest.collect();
            let n = left.len();
            for d in left {
                out.statuses
                    .insert((target_did.clone(), d), Status::Stopped);
            }
            out.stopped.push((target_did.clone(), last.clone(), n));
            break;
        }
    }
}

async fn record_read(net: &Net, url: &str, uri: &str) -> RecordAnswer {
    let Ok(host) = url::Url::parse(url) else {
        return RecordAnswer::Present;
    };
    let rest = uri.strip_prefix("at://").unwrap_or(uri);
    let mut parts = rest.splitn(3, '/');
    let (did, coll, rkey) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    match net
        .pds
        .repo_get_record_raw(&host, did, coll, rkey)
        .await
        .outcome
    {
        Ok(a)
            if a.status == 400
                && crate::clients::pds::xrpc_error_name(&a).as_deref()
                    == Some("RecordNotFound") =>
        {
            RecordAnswer::Deleted
        }
        _ => RecordAnswer::Present,
    }
}

// ---------------------------------------------------------------------------
// The tests a row must pass to be kept
// ---------------------------------------------------------------------------

/// Whether an atproto resolver resolves `did`: a `did:plc`, or a `did:web`
/// in host form (no `:` in its identifier).
pub fn resolvable(did: &str) -> bool {
    did.starts_with("did:plc:")
        || did
            .strip_prefix("did:web:")
            .is_some_and(|id| !id.is_empty() && !id.contains(':'))
}

fn nsid_ok(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() >= 3
        && s.len() <= 317
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 63
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && parts.last().is_some_and(|n| {
            n.bytes().all(|b| b.is_ascii_alphanumeric()) && !n.as_bytes()[0].is_ascii_digit()
        })
}

fn rkey_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:~-".contains(&b))
}

/// Whether `uri` names a record a repository could hold: a DID authority,
/// an NSID collection and a valid record key, whatever the DID's length.
pub fn record_ok(uri: &str) -> bool {
    let Some(rest) = uri.strip_prefix("at://") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    parts.len() == 3 && resolvable(parts[0]) && nsid_ok(parts[1]) && rkey_ok(parts[2])
}

/// A blob CID's fate: its canonical text, or why it is held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlobCid {
    /// Kept, in this canonical form.
    Canonical(String),
    /// A CID over another hash.
    OtherHash,
    /// No canonical form.
    Noncanonical,
}

/// Classify a blob CID text.
pub fn blob_cid(text: &str) -> BlobCid {
    if let Some(c) = crate::model::cid::canonical_text(text) {
        return BlobCid::Canonical(c);
    }
    let other_hash = multibase::decode(text)
        .ok()
        .and_then(|(_, bytes)| {
            proto_blue::lex_data::Cid::from_bytes(&bytes)
                .ok()
                .map(|c| (c, bytes))
        })
        .is_some_and(|(c, bytes)| {
            c.version == 1 && c.to_bytes() == bytes && c.hash_code != proto_blue::lex_data::SHA2_256
        });
    if other_hash {
        BlobCid::OtherHash
    } else {
        BlobCid::Noncanonical
    }
}

/// The multibase prefix of a CID text, for items (never the text).
fn base_of(text: &str) -> &'static str {
    if text.len() == 46 && text.starts_with("Qm") {
        return "base58btc-v0";
    }
    match text.chars().next() {
        Some('b') => "base32",
        Some('z') => "base58btc",
        Some('f') => "base16",
        Some('m') => "base64",
        Some('u') => "base64url",
        _ => "other",
    }
}

/// The takedown event id an Ozone ref names (`BSKY-TAKEDOWN-<id>`,
/// `BSKY-SUSPEND-<id>`), and whether it is a suspension.
pub fn ozone_ref(r: &str) -> Option<(i64, bool)> {
    let id = r.rsplit('-').next()?.parse().ok()?;
    Some((id, r.contains("SUSPEND")))
}

// ---------------------------------------------------------------------------
// The push rows
// ---------------------------------------------------------------------------

/// One takedown or reversal: its id, whether it is a takedown, its URI,
/// its blob CIDs in canonical form, and its `meta`.
type Ev = (i64, bool, Option<String>, Vec<String>, Value);

/// The takedowns and reversals of a batch's DIDs, by subject key.
struct Events {
    /// By (did, path, convo): (id, is_takedown, uri, blob CIDs canonical,
    /// meta).
    by_key: BTreeMap<(String, String, String), Vec<Ev>>,
}

impl Events {
    async fn of(ctx: &mut Ctx<'_>, dids: &[String]) -> Result<Self, Refusal> {
        let mut by_key: BTreeMap<_, Vec<_>> = BTreeMap::new();
        if dids.is_empty() || !ctx.shape.has_table("moderation_event") {
            return Ok(Self { by_key });
        }
        let cols: &[Col] = &[
            ("id", Ty::Int),
            ("action", Ty::Text),
            ("subjectDid", Ty::Text),
            ("subjectUri", Ty::Text),
            ("subjectMessageId", Ty::Text),
            ("subjectConvoId", Ty::Text),
            ("subjectBlobCids", Ty::Json),
            ("meta", Ty::Json),
        ];
        let sql = select(
            &ctx.shape,
            "moderation_event",
            cols,
            "WHERE t.\"subjectDid\" = ANY($1::text[])
               AND (t.action LIKE '%#modEventTakedown' OR t.action LIKE '%#modEventReverseTakedown')
             ORDER BY t.id",
        )
        .unwrap_or_default();
        let rows = sqlx::query(&sql)
            .bind(dids)
            .fetch_all(&mut *ctx.src)
            .await
            .map_err(|e| Refusal::source_read(&e, "moderation_event"))?;
        for row in &rows {
            let r = SrcRow::new("moderation_event", row);
            let id = r.req_int("id", &"?")?;
            let did = r.text("subjectDid")?.unwrap_or_default();
            let uri = r.text("subjectUri")?;
            let msg = r.text("subjectMessageId")?;
            let convo = r.text("subjectConvoId")?;
            let key = event_key(&did, uri.as_deref(), msg.as_deref(), convo.as_deref());
            let takedown = r
                .text("action")?
                .is_some_and(|a| a.ends_with("#modEventTakedown"));
            let cids: Vec<String> = strings(r.json("subjectBlobCids")?.as_ref())
                .iter()
                .filter_map(|c| crate::model::cid::canonical_text(c))
                .collect();
            let meta = r.json("meta")?.unwrap_or(Value::Null);
            by_key
                .entry(key)
                .or_default()
                .push((id, takedown, uri, cids, meta));
        }
        Ok(Self { by_key })
    }

    /// The takedowns of `key` since its last reversal (all, with none).
    fn in_force(&self, key: &(String, String, String)) -> Vec<&Ev> {
        let Some(evs) = self.by_key.get(key) else {
            return Vec::new();
        };
        let last_rev = evs.iter().filter(|e| !e.1).map(|e| e.0).max().unwrap_or(0);
        evs.iter().filter(|e| e.1 && e.0 > last_rev).collect()
    }

    /// The latest takedown of `key` before its latest reversal that admits
    /// kind `k`.
    fn lift_ref(&self, key: &(String, String, String), k: TargetKind) -> Option<i64> {
        let evs = self.by_key.get(key)?;
        let last_rev = evs
            .iter()
            .filter(|e| !e.1)
            .map(|e| e.0)
            .max()
            .unwrap_or(i64::MAX);
        evs.iter()
            .filter(|e| e.1 && e.0 < last_rev && allows_kind(&e.4, k))
            .map(|e| e.0)
            .max()
    }
}

/// Ozone's status key of an event, as [`super::status_key_sql`] computes it.
fn event_key(
    did: &str,
    uri: Option<&str>,
    msg: Option<&str>,
    convo: Option<&str>,
) -> (String, String, String) {
    if let Some(m) = msg.filter(|m| !m.is_empty()) {
        return (
            did.to_owned(),
            format!("{}/{m}", super::CHAT_MESSAGE),
            convo.unwrap_or_default().to_owned(),
        );
    }
    match uri.filter(|u| u.starts_with("at://")) {
        None => (
            did.to_owned(),
            String::new(),
            convo.unwrap_or_default().to_owned(),
        ),
        Some(u) => {
            let rest = &u[5..];
            let mut p = rest.split('/');
            let _ = p.next();
            let coll = p.next().unwrap_or_default();
            let rkey = p.next().unwrap_or_default();
            if coll == CHAT_CONVO {
                (did.to_owned(), String::new(), rkey.to_owned())
            } else {
                (did.to_owned(), format!("{coll}/{rkey}"), String::new())
            }
        }
    }
}

/// The record statuses of the batch's DIDs that are taken down.
async fn taken_down_records(
    ctx: &mut Ctx<'_>,
    dids: &[String],
) -> Result<BTreeSet<(String, String)>, Refusal> {
    if dids.is_empty() || !ctx.shape.has_table("moderation_subject_status") {
        return Ok(BTreeSet::new());
    }
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT did::text, \"recordPath\"::text FROM moderation_subject_status
         WHERE did = ANY($1::text[]) AND takendown AND \"recordPath\" <> ''
           AND \"recordPath\" NOT LIKE 'chat.bsky.convo.message/%'",
    )
    .bind(dids)
    .fetch_all(&mut *ctx.src)
    .await
    .map_err(|e| Refusal::source_read(&e, "moderation_subject_status"))?;
    Ok(rows.into_iter().collect())
}

/// One row about to be written, before a blob fold.
#[derive(Debug, Clone)]
struct Built {
    kind: &'static str,
    target_kind: TargetKind,
    target_did: String,
    target_url: String,
    did: String,
    uri: Option<String>,
    blob_cid: Option<String>,
    record_cid: Option<String>,
    reference: String,
    applied: bool,
    generation: i64,
    pushed_generation: i64,
    pushed_applied: bool,
    pushed_confirmed_at: Option<DateTime<Utc>>,
    dead: bool,
    holders: Vec<i64>,
    parents: Vec<String>,
    at: DateTime<Utc>,
    source_id: i64,
    base: &'static str,
    ref_event: i64,
}

impl Built {
    fn fields(&self) -> Vec<Field> {
        vec![
            Field::Text(self.kind.to_owned()),
            Field::Text(self.target_kind.as_str().to_owned()),
            Field::Text(self.target_did.clone()),
            Field::Text(self.target_url.clone()),
            Field::Text(self.did.clone()),
            Field::text_opt(self.uri.clone()),
            Field::text_opt(self.blob_cid.clone()),
            Field::text_opt(self.record_cid.clone()),
            Field::Text(self.reference.clone()),
            Field::Bool(self.applied),
            Field::Int8(self.generation),
            Field::Int8(self.pushed_generation),
            Field::Bool(self.pushed_applied),
            self.pushed_confirmed_at
                .map_or(Field::NegInfinity, Field::Timestamptz),
            Field::NegInfinity,
            Field::Int4(0),
            Field::NegInfinity,
            Field::Bool(self.dead),
            Field::Int8Array(self.holders.clone()),
            Field::TextArray(self.parents.clone()),
            Field::Timestamptz(self.at),
            Field::Timestamptz(self.at),
        ]
    }

    fn merge_row(&self, id: i64) -> MergeRow {
        MergeRow {
            id,
            kind: self.kind.to_owned(),
            target_did: self.target_did.clone(),
            target_url: self.target_url.clone(),
            did: self.did.clone(),
            uri: self.uri.clone(),
            blob_cid: self.blob_cid.clone(),
            record_cid: self.record_cid.clone(),
            holders: self.holders.clone(),
            parents: self.parents.clone(),
            reference: self.reference.clone(),
            applied: self.applied,
            generation: self.generation,
            pushed_generation: self.pushed_generation,
            pushed_applied: self.pushed_applied,
            pushed_confirmed_at: self.pushed_confirmed_at,
            uncertain_until: None,
            reconcile_attempts: 0,
            reconcile_failed: false,
            restore_frozen: false,
        }
    }
}

/// What the push passes decided, for the record rows and the account
/// check after them.
#[derive(Debug, Clone, Default)]
pub struct Decided {
    /// DIDs with an applied PDS account row.
    pub pds_accounts: BTreeSet<String>,
    /// (target DID, URI) of the PDS record rows written.
    pub pds_records: BTreeSet<(String, String)>,
}

fn push_cols(table: &'static str) -> Vec<Col> {
    let mut c: Vec<Col> = vec![
        ("id", Ty::Int),
        ("eventType", Ty::Text),
        ("subjectDid", Ty::Text),
        ("takedownRef", Ty::Text),
        ("confirmedAt", Ty::Text),
        ("lastAttempted", Ty::Text),
        ("attempts", Ty::Int),
    ];
    if table == D {
        c.push(("subjectUri", Ty::Text));
        c.push(("subjectCid", Ty::Text));
    }
    if table == B {
        c.push(("subjectBlobCid", Ty::Text));
        c.push(("subjectUri", Ty::Text));
    }
    c
}

/// The configured target of a push row's kind: Ozone pushed to one PDS and
/// one AppView, the first of each list.
fn target_of(ctx: &Ctx<'_>, k: TargetKind) -> Option<(String, String)> {
    let list = match k {
        TargetKind::Pds => &ctx.config.enforcement.pds,
        TargetKind::Appview => &ctx.config.enforcement.appview,
    };
    list.first().map(|t| {
        (
            t.current.did.as_str().to_owned(),
            t.current.url.as_str().to_owned(),
        )
    })
}

/// The push-row pass, then the record rows and the account check.
///
/// # Errors
///
/// A lift row whose subject has no imported takedown to name, a ref
/// naming no imported takedown, or a failed read or write.
pub async fn run(ctx: &mut Ctx<'_>, out: &mut Out<'_>) -> Result<Decided, Refusal> {
    let mut decided = Decided::default();
    for table in [R, D, B] {
        push_table(ctx, out, table, &mut decided).await?;
    }
    records_and_accounts(ctx, out, &decided).await?;
    Ok(decided)
}

#[allow(clippy::too_many_lines)]
async fn push_table(
    ctx: &mut Ctx<'_>,
    out: &mut Out<'_>,
    table: &'static str,
    decided: &mut Decided,
) -> Result<(), Refusal> {
    let cols = push_cols(table);
    let order = if table == B {
        "ORDER BY t.\"eventType\", t.\"subjectDid\", t.id"
    } else {
        "ORDER BY t.id"
    };
    let sql = select(&ctx.shape, table, &cols, order);
    let mut stream = Stream::open(ctx.src, &format!("import_{table}"), table, sql).await?;
    let s = ctx.s;
    let net = Arc::clone(&ctx.net);
    // A blob batch ends only where (eventType, subjectDid) changes.
    let mut carry: Vec<sqlx::postgres::PgRow> = Vec::new();
    let mut done = false;
    while !done {
        let mut rows = std::mem::take(&mut carry);
        let fetched = stream.next(ctx.src).await?;
        if fetched.is_empty() {
            done = true;
        }
        rows.extend(fetched);
        if rows.is_empty() {
            break;
        }
        if table == B && !done {
            let group = |r: &sqlx::postgres::PgRow| {
                let r = SrcRow::new(B, r);
                (
                    r.text("eventType").ok().flatten(),
                    r.text("subjectDid").ok().flatten(),
                )
            };
            let last = group(rows.last().expect("non-empty"));
            let split = rows
                .iter()
                .rposition(|r| group(r) != last)
                .map_or(0, |i| i + 1);
            if split > 0 {
                carry = rows.split_off(split);
            } else {
                // One group larger than a fetch: read on.
                carry = rows;
                continue;
            }
        }
        out.tally.read(O, rows.len() as u64);
        let dids: Vec<String> = rows
            .iter()
            .filter_map(|r| SrcRow::new(table, r).text("subjectDid").ok().flatten())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let events = Events::of(ctx, &dids).await?;
        let records_down = if table == B {
            taken_down_records(ctx, &dids).await?
        } else {
            BTreeSet::new()
        };
        let mut items = Vec::new();
        let mut built: Vec<Built> = Vec::new();
        for row in &rows {
            let r = SrcRow::new(table, row);
            let id = r.req_int("id", &"?")?;
            let sid = id.to_string();
            let held = |reason: &'static str, detail: Value| -> Result<DataItem, Refusal> {
                Ok(DataItem::held(
                    table,
                    &sid,
                    reason,
                    detail,
                    r.to_json(&push_cols(table))?,
                ))
            };
            let event_type = r.req_text("eventType", &id)?;
            let k = match event_type.as_str() {
                "pds_takedown" => TargetKind::Pds,
                "appview_takedown" => TargetKind::Appview,
                other => {
                    return Err(Refusal::SourceInvalid(format!(
                        "{table} {id}: event type {other:?}"
                    )));
                }
            };
            let Some((target_did, target_url)) = target_of(ctx, k) else {
                items.push(held(
                    "outbox_target_not_configured",
                    json!({"kind": k.as_str()}),
                )?);
                out.tally.skipped(O, 1);
                continue;
            };
            let did = r.req_text("subjectDid", &id)?;
            if did.len() > super::MAX_DID_BYTES {
                return Err(Refusal::SourceInvalid(format!(
                    "{table} {id}: a DID over 2048 bytes"
                )));
            }
            if !resolvable(&did) {
                items.push(held(
                    "outbox_subject_unenforceable",
                    json!({"kind": k.as_str(), "test": "did"}),
                )?);
                out.tally.skipped(O, 1);
                continue;
            }
            let (kind, uri, blob, base) = match table {
                D => {
                    let u = r.req_text("subjectUri", &id)?;
                    if !record_ok(&u) {
                        items.push(held(
                            "outbox_subject_unenforceable",
                            json!({"kind": k.as_str(), "test": "uri"}),
                        )?);
                        out.tally.skipped(O, 1);
                        continue;
                    }
                    ("record", Some(u), None, "")
                }
                B => {
                    let text = r.req_text("subjectBlobCid", &id)?;
                    let base = base_of(&text);
                    match blob_cid(&text) {
                        BlobCid::Canonical(c) => {
                            if c != text {
                                items.push(DataItem::transformed(
                                    table,
                                    &sid,
                                    "outbox_blob_cid_canonicalized",
                                    json!({"base": base, "bytes": text.len()}),
                                ));
                            }
                            ("blob", None, Some(c), base)
                        }
                        BlobCid::OtherHash => {
                            items.push(held(
                                "outbox_subject_unenforceable",
                                json!({"kind": k.as_str(), "test": "cid_hash"}),
                            )?);
                            out.tally.skipped(O, 1);
                            continue;
                        }
                        BlobCid::Noncanonical => {
                            items.push(held(
                                "outbox_blob_cid_noncanonical",
                                json!({"base": base, "bytes": text.len()}),
                            )?);
                            out.tally.skipped(O, 1);
                            continue;
                        }
                    }
                }
                _ => ("account", None, None, ""),
            };
            // A PDS row where the target can act on it.
            if k == TargetKind::Pds {
                match net.resolution(&did) {
                    Resolution::Target { did: t, .. } if t == target_did => {}
                    Resolution::Elsewhere(host) => {
                        match net.statuses.get(&(target_did.clone(), did.clone())) {
                            Some(Status::NotHeld) => {
                                items.push(held("outbox_subject_elsewhere", json!({"host": host}))?);
                                out.tally.skipped(O, 1);
                                continue;
                            }
                            Some(Status::Held(state)) => items.push(DataItem::noted(
                                table,
                                &sid,
                                "outbox_subject_moved",
                                json!({"target_did": target_did, "state": state,
                                       "confirmedAt": r.text("confirmedAt")?}),
                            )),
                            other => items.push(DataItem::noted(
                                table,
                                &sid,
                                "outbox_subject_status_unknown",
                                json!({"answer": format!("{other:?}").chars().take(64).collect::<String>()}),
                            )),
                        }
                    }
                    other => items.push(DataItem::noted(
                        table,
                        &sid,
                        "outbox_subject_unresolved",
                        other.detail(),
                    )),
                }
            }
            let reference = r.text("takedownRef")?;
            let confirmed = r.text("confirmedAt")?;
            let attempts = r.int("attempts")?.unwrap_or(0);
            let at = r
                .text("lastAttempted")?
                .as_deref()
                .and_then(super::super::read::ozone_time)
                .unwrap_or(s);
            let dead = attempts >= 10;
            if dead {
                items.push(DataItem::noted(
                    table,
                    &sid,
                    "outbox_dead",
                    json!({"attempts": attempts}),
                ));
            } else if attempts > 0 && confirmed.is_none() {
                items.push(DataItem::noted(
                    table,
                    &sid,
                    "outbox_pending_attempts",
                    json!({"attempts": attempts}),
                ));
            }
            let subject_key = match (&uri, &blob) {
                (Some(u), _) => event_key(&did, Some(u), None, None),
                _ => (did.clone(), String::new(), String::new()),
            };
            // The holder set of a blob row: every record of the DID taken
            // down by an in-force takedown that admits this kind and names
            // the blob.
            let covering: Vec<(String, i64)> = match &blob {
                Some(x) => records_down
                    .iter()
                    .filter(|(d, _)| *d == did)
                    .filter_map(|(d, path)| {
                        let key = (d.clone(), path.clone(), String::new());
                        events
                            .in_force(&key)
                            .iter()
                            .filter(|e| allows_kind(&e.4, k) && e.3.contains(x))
                            .map(|e| e.0)
                            .max()
                            .map(|ev| (format!("at://{d}/{path}"), ev))
                    })
                    .collect(),
                None => Vec::new(),
            };
            let (
                applied,
                ref_event,
                suspend,
                pushed_confirmed_at,
                generation,
                pushed_generation,
                pushed_applied,
            ) = match (&reference, &confirmed) {
                (Some(rf), conf) => {
                    let (ev, suspend) = ozone_ref(rf).ok_or_else(|| {
                        Refusal::SourceInvalid(format!("{table} {id}: its ref names no event"))
                    })?;
                    if !events.by_key.values().flatten().any(|e| e.0 == ev && e.1) {
                        return Err(Refusal::SourceInvalid(format!(
                            "{table} {id}: its ref names no imported takedown"
                        )));
                    }
                    match conf.as_deref().and_then(super::super::read::ozone_time) {
                        Some(t) => (true, ev, suspend, Some(t), 2, 1, true),
                        None => (true, ev, suspend, None, 1, 0, false),
                    }
                }
                (None, Some(_)) if !dead => {
                    // Lifted at the service: nothing to undo.
                    if !covering.is_empty() {
                        items.push(DataItem::noted(
                                table,
                                &sid,
                                "outbox_blob_lifted_while_covered",
                                json!({"records": covering.iter().map(|c| c.0.clone()).collect::<Vec<_>>()}),
                            ));
                    }
                    items.push(DataItem::skipped(
                        table,
                        &sid,
                        "outbox_lifted_skipped",
                        json!({}),
                    ));
                    out.tally.skipped(O, 1);
                    continue;
                }
                (None, _) => {
                    // A pending lift: the service still holds the
                    // takedown it undoes.
                    let ev = match &blob {
                        Some(x) => events
                            .by_key
                            .iter()
                            .filter(|(key, _)| key.0 == did)
                            .flat_map(|(_, evs)| evs.iter())
                            .filter(|e| e.1 && allows_kind(&e.4, k) && e.3.contains(x))
                            .map(|e| e.0)
                            .max()
                            .or_else(|| {
                                let u = r.text("subjectUri").ok().flatten()?;
                                events.lift_ref(&event_key(&did, Some(&u), None, None), k)
                            }),
                        None => events.lift_ref(&subject_key, k),
                    };
                    let ev = ev.ok_or_else(|| {
                            Refusal::SourceInvalid(format!(
                                "{table} {id}: a lift whose subject has no imported takedown for its target"
                            ))
                        })?;
                    (false, ev, false, None, 2, 1, true)
                }
            };
            let mut parents: Vec<String> = Vec::new();
            let mut applied = applied;
            let mut ref_event = ref_event;
            if blob.is_some() {
                if applied {
                    let ref_uri = events
                        .by_key
                        .values()
                        .flatten()
                        .find(|e| e.0 == ref_event)
                        .and_then(|e| e.2.clone());
                    if let Some(u) = ref_uri {
                        parents.push(format!("{} {u}", crate::model::labeler::PRIMARY));
                    }
                }
                let before = parents.len();
                for (u, _) in &covering {
                    let p = format!("{} {u}", crate::model::labeler::PRIMARY);
                    if !parents.contains(&p) {
                        parents.push(p);
                    }
                }
                if parents.len() > before {
                    items.push(DataItem::transformed(
                        table,
                        &sid,
                        "outbox_blob_parents_added",
                        json!({"records": parents[before..].iter().map(|p| p.split_once(' ').map_or(p.clone(), |x| x.1.to_owned())).collect::<Vec<_>>()}),
                    ));
                }
                if !applied && !parents.is_empty() {
                    applied = true;
                    if let Some(latest) = covering.iter().map(|c| c.1).max() {
                        ref_event = latest;
                    }
                    items.push(DataItem::transformed(
                        table,
                        &sid,
                        "outbox_blob_lift_kept",
                        json!({"events": covering.iter().map(|c| c.1).collect::<Vec<_>>()}),
                    ));
                }
                parents.sort();
            }
            let holders = if blob.is_none() && applied {
                vec![crate::model::labeler::PRIMARY]
            } else {
                Vec::new()
            };
            if k == TargetKind::Pds && applied {
                match kind {
                    "account" => {
                        decided.pds_accounts.insert(did.clone());
                    }
                    "record" => {
                        decided
                            .pds_records
                            .insert((target_did.clone(), uri.clone().unwrap_or_default()));
                    }
                    _ => {}
                }
            }
            built.push(Built {
                kind,
                target_kind: k,
                target_did,
                target_url,
                did,
                uri,
                blob_cid: blob,
                record_cid: if table == D {
                    r.text("subjectCid")?
                } else {
                    None
                },
                reference: takedown_ref("0", ref_event, suspend),
                applied,
                generation,
                pushed_generation,
                pushed_applied,
                pushed_confirmed_at,
                dead,
                holders,
                parents,
                at,
                source_id: id,
                base,
                ref_event,
            });
        }
        // Fold the blob rows that meet on one key.
        let rows_out = if table == B {
            fold(built, &mut items)
        } else {
            built
        };
        let mut copy = Batch::new(COPY.columns.len());
        for b in &rows_out {
            copy.push(&b.fields());
        }
        out.copy(&COPY, copy).await?;
        out.items(items).await?;
    }
    stream.close(ctx.src).await?;
    Ok(())
}

/// Fold the blob rows of one `(target_did, did, blob_cid)` into one, by the
/// outbox rename's merge, `dead` only when every row was.
fn fold(rows: Vec<Built>, items: &mut Vec<DataItem>) -> Vec<Built> {
    let mut groups: BTreeMap<(String, String, String), Vec<Built>> = BTreeMap::new();
    for b in rows {
        groups
            .entry((
                b.target_did.clone(),
                b.did.clone(),
                b.blob_cid.clone().unwrap_or_default(),
            ))
            .or_default()
            .push(b);
    }
    let mut out = Vec::new();
    for (_, mut g) in groups {
        if g.len() == 1 {
            out.extend(g);
            continue;
        }
        let merge_rows: Vec<MergeRow> = g.iter().map(|b| b.merge_row(b.source_id)).collect();
        let kept_i = (0..g.len())
            .filter(|i| g[*i].applied)
            .max_by_key(|i| (g[*i].ref_event, g[*i].source_id))
            .or_else(|| (0..g.len()).max_by_key(|i| (g[*i].ref_event, g[*i].source_id)))
            .unwrap_or(0);
        let m = merge(&merge_rows, &merge_rows[kept_i]);
        items.push(DataItem::transformed(
            B,
            g[kept_i].source_id,
            "outbox_blob_rows_folded",
            json!({"rows": g.iter().map(|b| json!({
                "source_id": b.source_id, "base": b.base,
                "ref_event_id": b.ref_event, "applied": b.applied,
            })).collect::<Vec<_>>()}),
        ));
        let all_dead = g.iter().all(|b| b.dead);
        let mut kept = g.swap_remove(kept_i);
        kept.applied = m.applied;
        kept.parents = m.parents;
        kept.holders = Vec::new();
        kept.reference = m.reference;
        kept.generation = m.generation;
        kept.pushed_generation = m.pushed_generation;
        kept.pushed_applied = m.pushed_applied;
        kept.pushed_confirmed_at = m.pushed_confirmed_at;
        kept.dead = all_dead;
        out.push(kept);
    }
    out
}

// ---------------------------------------------------------------------------
// The record rows Ozone never pushed, and the account check
// ---------------------------------------------------------------------------

async fn records_and_accounts(
    ctx: &mut Ctx<'_>,
    out: &mut Out<'_>,
    decided: &Decided,
) -> Result<(), Refusal> {
    let net = Arc::clone(&ctx.net);
    let target = target_of(ctx, TargetKind::Pds);
    let s = ctx.s;
    let mut walk = Walk::open(ctx, "import_q1", WALK_COLS).await?;
    loop {
        let batch = walk.next(ctx).await?;
        if batch.is_empty() {
            break;
        }
        let mut copy = Batch::new(COPY.columns.len());
        let mut items = Vec::new();
        for (w, _) in &batch {
            if !w.takendown {
                continue;
            }
            if w.is_record() {
                record_row(w, &net, target.as_ref(), decided, s, &mut copy, &mut items);
            } else if w.is_account()
                && !w.takedown.as_ref().is_some_and(Takedown::empty_convo)
                && !decided.pds_accounts.contains(&w.key.0)
            {
                let td = w
                    .takedown
                    .as_ref()
                    .filter(|t| t.mapped_kind(&w.key.0) == "account");
                let mut detail = net.resolution(&w.key.0).detail();
                detail["takedown_event_id"] = td.map(|t| t.id).into();
                detail["target_services"] = td
                    .and_then(|t| t.meta.get("targetServices").cloned())
                    .unwrap_or(Value::Null);
                items.push(DataItem::noted(
                    "moderation_subject_status",
                    w.id,
                    "takedown_without_push_row",
                    detail,
                ));
            }
        }
        out.copy(&COPY, copy).await?;
        out.items(items).await?;
    }
    walk.close(ctx).await
}

fn record_row(
    w: &Walked,
    net: &NetAnswers,
    target: Option<&(String, String)>,
    decided: &Decided,
    s: DateTime<Utc>,
    copy: &mut Batch,
    items: &mut Vec<DataItem>,
) {
    const ST: &str = "moderation_subject_status";
    let Some(td) = w.takedown.as_ref().filter(|_| w.takedown_in_force()) else {
        return;
    };
    if fragment(&td.subject_type) != "strongRef" && !td.subject_type.ends_with("strongRef") {
        return;
    }
    if !allows_kind(&td.meta, TargetKind::Pds) {
        items.push(DataItem::noted(
            ST,
            w.id,
            "outbox_record_appview_only",
            json!({"targetServices": td.meta.get("targetServices").cloned()}),
        ));
        return;
    }
    let uri = format!("at://{}/{}", w.key.0, w.key.1);
    if !record_ok(&uri) {
        items.push(DataItem::noted(
            ST,
            w.id,
            "outbox_record_unenforceable",
            json!({}),
        ));
        return;
    }
    let (target_did, target_url) = match (net.resolution(&w.key.0), target) {
        (Resolution::Target { did, url }, _) => (did, url),
        (Resolution::Elsewhere(host), _) => {
            items.push(DataItem::noted(
                ST,
                w.id,
                "outbox_record_elsewhere",
                json!({"host": host}),
            ));
            return;
        }
        (Resolution::Unresolved(e), _) => {
            items.push(DataItem::noted(
                ST,
                w.id,
                "outbox_record_unresolved",
                json!({"error": e}),
            ));
            return;
        }
    };
    if decided
        .pds_records
        .contains(&(target_did.clone(), uri.clone()))
    {
        return;
    }
    if net.records.get(&uri) == Some(&RecordAnswer::Deleted) {
        items.push(DataItem::noted(
            ST,
            w.id,
            "outbox_record_deleted",
            json!({}),
        ));
        return;
    }
    let b = Built {
        kind: "record",
        target_kind: TargetKind::Pds,
        target_did,
        target_url,
        did: w.key.0.clone(),
        uri: Some(uri.clone()),
        blob_cid: None,
        record_cid: w.record_cid.clone().or_else(|| td.cid.clone()),
        reference: takedown_ref("0", td.id, false),
        applied: true,
        generation: 1,
        pushed_generation: 0,
        pushed_applied: false,
        pushed_confirmed_at: None,
        dead: false,
        holders: vec![crate::model::labeler::PRIMARY],
        parents: Vec::new(),
        at: s,
        source_id: w.id,
        base: "",
        ref_event: td.id,
    };
    copy.push(&b.fields());
    items.push(DataItem::noted(
        ST,
        w.id,
        "outbox_record_added",
        json!({"uri": uri}),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subjects_a_service_can_act_on() {
        assert!(resolvable("did:plc:abc"));
        assert!(resolvable(&format!("did:web:{}", "a".repeat(2000))));
        assert!(!resolvable("did:web:host:path"));
        assert!(!resolvable("did:example:x"));
        assert!(record_ok("at://did:plc:a/app.bsky.feed.post/3k"));
        assert!(!record_ok("at://did:plc:a/app.bsky.feed.post"));
        assert!(!record_ok("at://did:plc:a/notansid/3k"));
        assert!(!record_ok("at://did:plc:a/app.bsky.feed.post/.."));
        assert_eq!(ozone_ref("BSKY-TAKEDOWN-12"), Some((12, false)));
        assert_eq!(ozone_ref("BSKY-SUSPEND-7"), Some((7, true)));
        assert_eq!(ozone_ref("other"), None);
    }

    #[test]
    fn blob_cids_are_canonical_or_held() {
        let c = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
        assert_eq!(blob_cid(c), BlobCid::Canonical(c.to_owned()));
        assert_eq!(blob_cid("not a cid"), BlobCid::Noncanonical);
        assert_eq!(base_of(c), "base32");
    }

    #[test]
    fn event_keys_follow_ozones_rule() {
        assert_eq!(
            event_key(
                "did:plc:a",
                Some("at://did:plc:a/chat.bsky.convo/c1"),
                None,
                None
            ),
            ("did:plc:a".into(), String::new(), "c1".into())
        );
        assert_eq!(
            event_key("did:plc:a", None, Some("m"), None),
            (
                "did:plc:a".into(),
                "chat.bsky.convo.message/m".into(),
                String::new()
            )
        );
        assert_eq!(
            event_key(
                "did:plc:a",
                Some("at://did:plc:a/app.bsky.feed.post/1"),
                None,
                None
            )
            .1,
            "app.bsky.feed.post/1"
        );
    }
}
