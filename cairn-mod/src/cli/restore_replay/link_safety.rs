//! Link safety after a restore (steps 0–7 of "Link services" in
//! `docs/restoring.md`), scripted.
//!
//! - **Steps 0 and 1** read a database's safelink log: `cairn admin
//!   safelink-extract` ([`extract`]) writes it as JSON, once against the
//!   database about to be replaced (D, step 0), once against the restored
//!   backup before `cairn serve` starts (step 1: its head M and epoch B).
//! - **The lineage test and branches** ([`lineage`]): D's extract, else the
//!   restore log, else outside; an unfinished earlier restore reuses that
//!   run's exports, reference extract and, when B equals its epoch, its M.
//! - **Steps 2–3** ([`plan`]): each link service's copy (exported while cairn
//!   is stopped) against the backup's events replayed through the consumer's
//!   apply logic ([`normalize`], Horizon's link service's normalization
//!   on a WHATWG parser), newest row per key by `createdAt` then id; E and X,
//!   the list, the tie and cross-check flags.
//! - **Step 4** is the feeds' operators' (fresh syncs, their listings and
//!   syncing accounts): given as input; feed events are facts, not guards.
//! - **Step 5**: per item, the mechanical guard over every event since M
//!   (checked when planning and again just before the item's writes), the
//!   decision rule with its default (restore X as `ozone/default`) unless a
//!   moderator's decision in the input overrides it, the re-add form and its
//!   normalize-back check, writes over XRPC only, each returned event id
//!   recorded in a ledger file (so a re-run leaves them out of the guard).
//! - **Steps 6 and 7** are outside cairn (resetting each link service,
//!   deleting the files): the plan prints them, and the restore log entry
//!   records whether step 6 was completed (`reset_done`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;

use super::{Action, InputError, Stage, Step};
use crate::model::safelink::{DEFAULT_SOURCE, MAX_URL_BYTES};

/// The comment on every step-5 write the script makes (unless a decision
/// keeps a rule's own).
pub const REPLAY_COMMENT: &str = "restore replay (link safety step 5)";
/// The reason a re-added rule carries when no decision names one (the
/// service's copy keeps no reason).
pub const DEFAULT_REASON: &str = "none";

// ---------------------------------------------------------------------------
// Steps 0 and 1: the extract
// ---------------------------------------------------------------------------

/// One `safelink_event` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtractEvent {
    /// `id`.
    pub id: i64,
    /// `event_type`.
    pub event_type: String,
    /// `url`, as written.
    pub url: String,
    /// `pattern`.
    pub pattern: String,
    /// `action`.
    pub action: String,
    /// `reason`.
    pub reason: String,
    /// `source`.
    pub source: String,
    /// `created_by`.
    pub created_by: String,
    /// `created_at`.
    pub created_at: DateTime<Utc>,
    /// `comment`.
    #[serde(default)]
    pub comment: Option<String>,
}

/// A database's whole safelink log, its head and its restore epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Extract {
    /// The highest event id (0 with none): M, for the backup.
    pub head: i64,
    /// `service_state.restore_epoch` (`"0"` before any restore).
    pub epoch: String,
    /// Every event, in id order.
    pub events: Vec<ExtractEvent>,
}

/// Steps 0 and 1: read `pool`'s safelink log.
///
/// # Errors
///
/// A database error.
pub async fn extract(pool: &PgPool) -> Result<Extract, sqlx::Error> {
    type Row = (
        i64,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        DateTime<Utc>,
        Option<String>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, event_type, url, pattern, action, reason, source, created_by, created_at,
                comment
         FROM safelink_event WHERE labeler_id = $1 ORDER BY id",
    )
    // The primary's log: the one the replay's origin serves.
    .bind(crate::model::labeler::PRIMARY)
    .fetch_all(pool)
    .await?;
    let epoch: String = sqlx::query_scalar(
        "SELECT coalesce((SELECT value #>> '{}' FROM service_state WHERE key = 'restore_epoch'),
                         '0')",
    )
    .fetch_one(pool)
    .await?;
    let events: Vec<ExtractEvent> = rows
        .into_iter()
        .map(|r| ExtractEvent {
            id: r.0,
            event_type: r.1,
            url: r.2,
            pattern: r.3,
            action: r.4,
            reason: r.5,
            source: r.6,
            created_by: r.7,
            created_at: r.8,
            comment: r.9,
        })
        .collect();
    Ok(Extract {
        head: events.last().map_or(0, |e| e.id),
        epoch,
        events,
    })
}

// ---------------------------------------------------------------------------
// The consumer's normalization (Horizon's link service, docs/restoring.md step 3)
// ---------------------------------------------------------------------------

/// The length of a leading `scheme://` (Horizon's link service's scheme pattern,
/// `^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/`), if there is one.
fn scheme_len(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    if !b.first()?.is_ascii_alphabetic() {
        return None;
    }
    let mut i = 1;
    while i < b.len() && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'+' | b'.' | b'-')) {
        i += 1;
    }
    s[i..].starts_with("://").then_some(i + 3)
}

fn parse(input: &str) -> Option<url::Url> {
    let input = if scheme_len(input).is_some() {
        input.to_owned()
    } else {
        format!("https://{input}")
    };
    url::Url::parse(&input).ok()
}

/// Horizon's link service's URL key: `https://` when no scheme, the fragment
/// dropped, the scheme stripped, lowercased, one final `/` dropped.
pub fn normalize_url(input: &str) -> Option<String> {
    let mut u = parse(input)?;
    u.set_fragment(None);
    let href = u.as_str();
    let rest = &href[scheme_len(href).unwrap_or(0)..];
    let mut n = rest.to_lowercase();
    if n.ends_with('/') {
        n.pop();
    }
    Some(n)
}

/// Horizon's link service's domain key: the URL's `host` (port included when not
/// the scheme's default), lowercased.
pub fn normalize_domain(input: &str) -> Option<String> {
    let u = parse(input)?;
    let host = u.host_str()?;
    Some(match u.port() {
        Some(p) => format!("{host}:{p}").to_lowercase(),
        None => host.to_lowercase(),
    })
}

/// A rule URL's key under `pattern`, as the consumer keys it; `None` when
/// the consumer cannot parse it (it skips such a rule).
pub fn normalize(pattern: &str, url: &str) -> Option<String> {
    match pattern {
        "url" => normalize_url(url),
        "domain" => normalize_domain(url),
        _ => None,
    }
}

/// A (pattern, normalized URL) key.
pub type Key = (String, String);

// ---------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------

/// One link service's copy (step 2), exported while cairn is stopped.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceCopy {
    /// A name for the report.
    pub name: String,
    /// Its stored cursor (text, as Horizon's link service stores it).
    #[serde(default)]
    pub cursor: Option<String>,
    /// Its `safelink_rule` rows.
    #[serde(default)]
    pub rows: Vec<ServiceRow>,
}

/// One `safelink_rule` row of a link service (its URL already normalized).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ServiceRow {
    /// cairn's event id.
    pub id: i64,
    /// The event type it applied.
    #[serde(default)]
    pub event_type: Option<String>,
    /// The normalized URL.
    pub url: String,
    /// `url` or `domain`.
    pub pattern: String,
    /// The action.
    pub action: String,
    /// The event's `createdAt`.
    pub created_at: DateTime<Utc>,
}

/// One synced source (step 4), from its operator.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Feed {
    /// A name for the report.
    #[serde(default)]
    pub name: Option<String>,
    /// The DIDs its syncs run as.
    pub accounts: Vec<String>,
    /// Every key it listed at any time since the backup, with its action.
    #[serde(default)]
    pub listed: Vec<FeedKey>,
    /// What it lists now.
    #[serde(default)]
    pub lists_now: Vec<FeedKey>,
    /// It has pushed a fresh sync since cairn serves again.
    #[serde(default = "yes")]
    pub synced: bool,
}

fn yes() -> bool {
    true
}

/// A key a feed lists.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedKey {
    /// `url` or `domain`.
    pub pattern: String,
    /// The URL (raw or normalized; normalized here).
    pub url: String,
    /// The action.
    pub action: String,
}

/// One shipped `safelink_rule_changed` line (the team's records).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogLine {
    /// The event id.
    pub id: i64,
    /// `event_type`.
    pub event_type: String,
    /// `pattern`.
    pub pattern: String,
    /// `action`.
    pub action: String,
    /// `created_at`.
    pub created_at: DateTime<Utc>,
    /// `created_by`.
    pub created_by: String,
}

/// What a moderator decided for one item (step 5); without one, the
/// default applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Take {
    /// A moderator made the change: restore it.
    Restore,
    /// A feed made it: the key is the feed's.
    Feed,
    /// Leave the item as cairn holds it.
    Leave,
}

/// A moderator's decision on one item.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    /// `url` or `domain`.
    pub pattern: String,
    /// The normalized key, as the plan prints it.
    pub key: String,
    /// The decision.
    pub take: Take,
    /// The URL to re-add, instead of the form derived from the key.
    #[serde(default)]
    pub url: Option<String>,
    /// The reason a re-add or update carries.
    #[serde(default)]
    pub reason: Option<String>,
    /// The comment a re-add or update carries.
    #[serde(default)]
    pub comment: Option<String>,
}

/// An unfinished earlier restore (branch 2).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unfinished {
    /// The step-0 extract of the run whose exports are reused (H); absent
    /// when it is missing (the restore log decides).
    #[serde(default)]
    pub reference: Option<Extract>,
    /// That run's M, when the backup's epoch equals the epoch it set.
    #[serde(default)]
    pub head: Option<i64>,
}

/// The link-safety input (`--link-safety`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkInput {
    /// A name for the backup, for the restore log.
    #[serde(default)]
    pub backup_name: Option<String>,
    /// Step 1: the backup's extract.
    pub backup: Extract,
    /// Step 0: the replaced database's extract, when it could be read.
    #[serde(default)]
    pub replaced: Option<Extract>,
    /// The restore log (a JSON array of entries); read for the lineage
    /// test, and this restore's entry is written to it.
    #[serde(default)]
    pub restore_log: Option<PathBuf>,
    /// An unfinished earlier restore (branch 2).
    #[serde(default)]
    pub unfinished: Option<Unfinished>,
    /// Step 2: each link service's copy (after an unfinished restore, that
    /// run's exports).
    #[serde(default)]
    pub services: Vec<ServiceCopy>,
    /// Step 4: the feeds.
    #[serde(default)]
    pub feeds: Vec<Feed>,
    /// The shipped `safelink_rule_changed` lines.
    #[serde(default)]
    pub log_lines: Vec<LogLine>,
    /// Moderators' decisions, by key.
    #[serde(default)]
    pub decisions: Vec<Decision>,
    /// Where the script records the event ids of its own writes.
    pub ledger: PathBuf,
    /// Step 6 (every link service reset) is completed.
    #[serde(default)]
    pub reset_done: bool,
}

/// One restore log entry (no rule URLs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogEntry {
    /// The date of the restore (UTC).
    pub date: String,
    /// The backup used.
    pub backup: String,
    /// Its safelink head M.
    pub head: i64,
    /// Its restore epoch B.
    pub epoch: String,
    /// The epoch `cairn admin restored` set.
    pub new_epoch: String,
    /// Link-safety step 6 was completed.
    pub reset_done: bool,
}

// ---------------------------------------------------------------------------
// The lineage test
// ---------------------------------------------------------------------------

/// Which branch applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Branch {
    /// Branch 1: steps 1–7 as written.
    Normal,
    /// Branch 2: an earlier restore is unfinished; its exports are reused.
    Unfinished,
    /// Branch 3: outside the lineage: steps 1–3 and 5 skipped.
    Outside,
}

/// The branch, the head M steps 1, 3 and 5 use, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lineage {
    /// The branch.
    pub branch: Branch,
    /// M.
    pub m: i64,
    /// Why, for the report.
    pub why: String,
}

/// Whether `a` and `b` hold the same events with `id ≤ m`, field by field
/// (id, type, URL, pattern, action, reason, source, `created_at`).
pub fn same_prefix(a: &Extract, b: &Extract, m: i64) -> bool {
    fn cut(e: &Extract, m: i64) -> Vec<&ExtractEvent> {
        let mut v: Vec<&ExtractEvent> = e.events.iter().filter(|x| x.id <= m).collect();
        v.sort_by_key(|x| x.id);
        v
    }
    let (x, y) = (cut(a, m), cut(b, m));
    x.len() == y.len()
        && x.iter().zip(&y).all(|(p, q)| {
            p.id == q.id
                && p.event_type == q.event_type
                && p.url == q.url
                && p.pattern == q.pattern
                && p.action == q.action
                && p.reason == q.reason
                && p.source == q.source
                && p.created_at.timestamp_millis() == q.created_at.timestamp_millis()
        })
}

/// The restore log's answer: every restore logged after this backup was
/// taken used this backup or a later backup of its history (in log order,
/// from the restore that set the backup's epoch, if logged). `skip` leaves
/// entries out (this run's own; branch 2's unfinished restores).
fn log_says_in(log: &[LogEntry], b: &str, m: i64, skip: impl Fn(&LogEntry) -> bool) -> bool {
    let start = log
        .iter()
        .rposition(|e| e.new_epoch == b)
        .map_or(0, |i| i + 1);
    let mut good: BTreeSet<&str> = BTreeSet::from([b]);
    for e in log[start..].iter().filter(|e| !skip(e)) {
        let of_history = good.contains(e.epoch.as_str()) && (e.epoch != b || e.head >= m);
        if !of_history {
            return false;
        }
        good.insert(e.new_epoch.as_str());
    }
    true
}

/// The lineage test (docs/restoring.md, "Is the backup in the link services' lineage?"). `log` is the restore
/// log's entries other than this run's own.
pub fn lineage(input: &LinkInput, log: Option<&[LogEntry]>) -> Lineage {
    let b = &input.backup;
    let out = |branch, m, why: &str| Lineage {
        branch,
        m,
        why: why.to_owned(),
    };
    if let Some(u) = &input.unfinished {
        let m = u.head.unwrap_or(b.head);
        return match (&u.reference, log) {
            (Some(h), _) if same_prefix(b, h, m) => out(
                Branch::Unfinished,
                m,
                "an earlier restore is unfinished; the backup matches the reused run's extract",
            ),
            (Some(_), _) => out(
                Branch::Outside,
                m,
                "an earlier restore is unfinished, and the backup is outside the lineage its \
                 exports followed",
            ),
            (None, Some(l)) if log_says_in(l, &b.epoch, m, |e| !e.reset_done) => out(
                Branch::Unfinished,
                m,
                "an earlier restore is unfinished; the restore log keeps the backup in its lineage",
            ),
            (None, _) => out(
                Branch::Outside,
                m,
                "an earlier restore is unfinished, and neither its extract nor the restore log \
                 settles the lineage",
            ),
        };
    }
    let m = b.head;
    if let Some(d) = &input.replaced {
        if d.epoch == b.epoch {
            return out(
                Branch::Normal,
                m,
                "no restore since the backup (its epoch equals the replaced database's)",
            );
        }
        return if same_prefix(b, d, m) {
            out(
                Branch::Normal,
                m,
                "the lineage test passes against the replaced database",
            )
        } else {
            out(
                Branch::Outside,
                m,
                "the lineage test fails against the replaced database",
            )
        };
    }
    match log {
        Some(l) if log_says_in(l, &b.epoch, m, |_| false) => out(
            Branch::Normal,
            m,
            "the replaced database is unreadable; the restore log keeps the backup in the lineage",
        ),
        Some(_) => out(
            Branch::Outside,
            m,
            "the restore log shows a restore from another history since the backup",
        ),
        None => out(
            Branch::Outside,
            m,
            "neither the replaced database nor a restore log settles the lineage",
        ),
    }
}

// ---------------------------------------------------------------------------
// Steps 2–3: E, X and the list
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Row {
    id: i64,
    event_type: Option<String>,
    action: String,
    created_at: DateTime<Utc>,
}

/// The newest row per key by `createdAt`, then the larger id, and whether
/// another row ties it on `createdAt`.
fn newest(rows: &BTreeMap<Key, Vec<Row>>) -> BTreeMap<Key, (Row, bool)> {
    rows.iter()
        .filter_map(|(k, v)| {
            let best = v.iter().max_by_key(|r| (r.created_at, r.id))?;
            let tie = v.iter().filter(|r| r.created_at == best.created_at).count() > 1;
            Some((k.clone(), (best.clone(), tie)))
        })
        .collect()
}

/// E: the backup's events with `id ≤ m`, in id order, through the
/// consumer's apply logic.
fn expected(backup: &Extract, m: i64) -> BTreeMap<Key, (Row, bool)> {
    let mut events: Vec<&ExtractEvent> = backup.events.iter().filter(|e| e.id <= m).collect();
    events.sort_by_key(|e| e.id);
    let mut rows: BTreeMap<Key, Vec<Row>> = BTreeMap::new();
    for e in events {
        let Some(n) = normalize(&e.pattern, &e.url) else {
            continue;
        };
        let k = (e.pattern.clone(), n);
        match e.event_type.as_str() {
            "addRule" | "updateRule" => rows.entry(k).or_default().push(Row {
                id: e.id,
                event_type: Some(e.event_type.clone()),
                action: e.action.clone(),
                created_at: e.created_at,
            }),
            "removeRule" => {
                rows.remove(&k);
            }
            _ => {}
        }
    }
    newest(&rows)
}

fn service_rows(s: &ServiceCopy) -> BTreeMap<Key, Vec<Row>> {
    let mut rows: BTreeMap<Key, Vec<Row>> = BTreeMap::new();
    for r in &s.rows {
        rows.entry((r.pattern.clone(), r.url.clone()))
            .or_default()
            .push(Row {
                id: r.id,
                event_type: r.event_type.clone(),
                action: r.action.clone(),
                created_at: r.created_at,
            });
    }
    rows
}

/// A service's effective cursor C: the larger of its stored cursor and its
/// highest row id.
pub fn effective_cursor(s: &ServiceCopy) -> i64 {
    let stored = s
        .cursor
        .as_deref()
        .and_then(|c| c.trim().parse::<i64>().ok())
        .unwrap_or(0);
    s.rows.iter().map(|r| r.id).max().unwrap_or(0).max(stored)
}

// ---------------------------------------------------------------------------
// Step 5
// ---------------------------------------------------------------------------

/// One event in cairn since the restore (`queryEvents` from cursor M).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CairnEvent {
    /// `id`.
    pub id: i64,
    /// `eventType`.
    pub event_type: String,
    /// `url`, as written.
    pub url: String,
    /// `pattern`.
    pub pattern: String,
    /// `action`.
    pub action: String,
    /// `createdBy`.
    pub created_by: String,
}

impl CairnEvent {
    /// Its key, if the consumer can parse its URL.
    pub fn key(&self) -> Option<Key> {
        normalize(&self.pattern, &self.url).map(|n| (self.pattern.clone(), n))
    }
}

/// One current rule in cairn (`queryRules`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CairnRule {
    /// `url`, as written.
    pub url: String,
    /// `pattern`.
    pub pattern: String,
    /// `action`.
    pub action: String,
    /// `reason`.
    pub reason: String,
    /// `source`.
    pub source: String,
    /// `comment`.
    pub comment: Option<String>,
}

/// What cairn holds now, read before planning.
#[derive(Debug, Clone, Default)]
pub struct LinkFacts {
    /// Every event with an id above M.
    pub events: Vec<CairnEvent>,
    /// Every current rule.
    pub rules: Vec<CairnRule>,
    /// The ids of the script's own writes (the ledger).
    pub own: BTreeSet<i64>,
    /// The restore log's other entries, if a log is kept.
    pub log: Option<Vec<LogEntry>>,
}

/// One step-5 write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Write {
    /// `addRule` as `ozone/default`.
    Add {
        /// The URL.
        url: String,
        /// The pattern.
        pattern: String,
        /// The action.
        action: String,
        /// The reason.
        reason: String,
        /// The comment.
        comment: Option<String>,
    },
    /// `updateRule` of an `ozone/default` rule.
    Update {
        /// The rule's URL, as written.
        url: String,
        /// The pattern.
        pattern: String,
        /// The action.
        action: String,
        /// The reason (the rule's own, resent).
        reason: String,
        /// The comment (the rule's own, resent).
        comment: Option<String>,
    },
    /// `removeRule` from `source`.
    Remove {
        /// The rule's URL, as written.
        url: String,
        /// The pattern.
        pattern: String,
        /// Its source.
        source: String,
    },
    /// Replace a feed's rule: `removeRule` with its source, then `addRule`
    /// as `ozone/default` (both repeated if a sync lands between them).
    Replace {
        /// The feed rule's URL, as written.
        remove_url: String,
        /// Its source.
        source: String,
        /// The URL to add.
        url: String,
        /// The pattern.
        pattern: String,
        /// The action.
        action: String,
        /// The reason.
        reason: String,
        /// The comment.
        comment: Option<String>,
    },
}

impl Write {
    fn describe(&self) -> String {
        match self {
            Self::Add { url, action, .. } => format!("addRule {url} {action}"),
            Self::Update { url, action, .. } => format!("updateRule {url} to {action}"),
            Self::Remove { url, source, .. } => format!("removeRule {url} (source {source})"),
            Self::Replace {
                remove_url,
                source,
                url,
                action,
                ..
            } => format!("replace {remove_url} (source {source}) with addRule {url} {action}"),
        }
    }
}

/// One step-5 item with its writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// The key's pattern.
    pub pattern: String,
    /// The normalized key.
    pub key: String,
    /// The writes, in order.
    pub writes: Vec<Write>,
}

impl Item {
    /// Its words in the printed plan.
    pub fn describe(&self) -> String {
        self.writes
            .iter()
            .map(Write::describe)
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// What the executor needs for the guard's re-check and the ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkExec {
    /// M.
    pub m: i64,
    /// Every feed's syncing accounts.
    pub feed_accounts: BTreeSet<String>,
    /// The ledger file.
    pub ledger: PathBuf,
}

/// The step's events and report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkPlan {
    /// One step per item with writes.
    pub steps: Vec<Step>,
    /// The report: the branch, the list, items left or open, steps 4, 6, 7.
    pub report: Vec<String>,
    /// The executor's facts (none on branch 3).
    pub exec: Option<LinkExec>,
}

/// The guard: an event since M, not a feed's and not the script's own, on
/// `key`.
pub fn guarded(
    events: &[CairnEvent],
    key: &Key,
    own: &BTreeSet<i64>,
    feeds: &BTreeSet<String>,
    m: i64,
) -> bool {
    events.iter().any(|e| {
        e.id > m
            && !own.contains(&e.id)
            && !feeds.contains(&e.created_by)
            && e.key().as_ref() == Some(key)
    })
}

/// The re-add form of `key` (docs/restoring.md "Re-add form"): `https://`
/// (or the scheme an event of the key shows; `http://` for a host ending
/// `:443`) before a `url` key; a `domain` key as it is (`http://<key>` when
/// it ends `:443`).
fn readd_form(pattern: &str, key: &str, scheme_seen: Option<&str>) -> String {
    let host_443 = {
        let host = key.split('/').next().unwrap_or(key);
        host.ends_with(":443")
    };
    match pattern {
        "domain" if host_443 => format!("http://{key}"),
        "domain" => key.to_owned(),
        _ if host_443 => format!("http://{key}"),
        _ => format!("{}://{key}", scheme_seen.unwrap_or("https")),
    }
}

fn scheme_of(url: &str) -> Option<&str> {
    scheme_len(url).map(|n| &url[..n - 3])
}

/// A re-add's URL that normalizes back to `key` and fits the bound, or
/// why not.
fn readd(pattern: &str, key: &str, url: String) -> Result<String, String> {
    if url.len() > MAX_URL_BYTES {
        return Err(format!(
            "its re-add form is over {MAX_URL_BYTES} bytes: give the original URL from the team's \
             records as the decision's url"
        ));
    }
    if normalize(pattern, &url).as_deref() != Some(key) {
        return Err(format!("{url} does not normalize back to the key"));
    }
    Ok(url)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change<'a> {
    /// In X, not in E or with another action: X's action and row.
    AddedOrChanged(&'a str, i64, Option<&'a str>, DateTime<Utc>),
    /// In E, not in X.
    Removed,
}

/// Why an item plans no write, for the report: only a key cairn
/// holds a rule for is "already held".
fn nothing_to_write(take: Take, change: &Change<'_>, held: bool, lists_now: bool) -> &'static str {
    let none_held = !held;
    match (take, change) {
        (Take::Leave, _) => "nothing written",
        (Take::Feed, Change::AddedOrChanged(..)) if none_held && lists_now => {
            "cairn holds no rule for it; the feed lists it, so its next sync adds it"
        }
        (Take::Feed, Change::AddedOrChanged(..)) if none_held => {
            "cairn holds no rule for it and no feed lists it now; nothing is added"
        }
        (_, Change::Removed) if none_held => "cairn already holds no rule for it",
        (Take::Feed, Change::Removed) => "left to the feed's next sync",
        _ => "cairn already holds it",
    }
}

fn feed_lists(keys: &[FeedKey], key: &Key, action: Option<&str>) -> bool {
    keys.iter().any(|l| {
        l.pattern == key.0
            && normalize(&l.pattern, &l.url).as_deref() == Some(key.1.as_str())
            && action.is_none_or(|a| a == l.action)
    })
}

/// Steps 2–5's plan, from the input and what cairn holds now.
#[allow(clippy::too_many_lines)]
pub fn plan(input: &LinkInput, facts: &LinkFacts) -> LinkPlan {
    let mut report = Vec::new();
    let lin = lineage(input, facts.log.as_deref());
    let m = lin.m;
    let r = |s: String| format!("link safety: {s}");
    report.push(r(format!(
        "backup head M = {m}, epoch {}: {}",
        input.backup.epoch, lin.why
    )));
    let after =
        vec![
        r("step 6 (yours): reset every link service, whatever its cursor: preferably a fresh \
           instance on empty safelink_rule and safelink_cursor with every other table copied, \
           else stop it, empty both tables and start it"
            .to_owned()),
        r("step 7 (yours): once every item is decided and step 6 is done, delete the extracts, \
           the service exports, this plan's output and the ledger; they hold rule URLs"
            .to_owned()),
    ];
    if lin.branch == Branch::Outside {
        report.push(r(
            "branch 3: steps 1-3 and 5 are skipped; run step 4, then step 6. Decisions made in \
             the abandoned history after the backup come back only from the team's records"
                .to_owned(),
        ));
        report.extend(after);
        return LinkPlan {
            steps: Vec::new(),
            report,
            exec: None,
        };
    }
    let feeds: BTreeSet<String> = input
        .feeds
        .iter()
        .flat_map(|f| f.accounts.iter().cloned())
        .collect();
    let exec = LinkExec {
        m,
        feed_accounts: feeds.clone(),
        ledger: input.ledger.clone(),
    };
    report.push(r(
        "step 4: every feed's operator pushes a fresh syncSource and says which keys it listed \
         since the backup and which account it syncs as (given in the input)"
            .to_owned(),
    ));
    // Step 2: the services whose copy is evidence.
    let mut evidence: Vec<(&ServiceCopy, i64)> = input
        .services
        .iter()
        .map(|s| (s, effective_cursor(s)))
        .filter(|(s, c)| {
            if *c <= m {
                report.push(r(format!(
                    "{}: effective cursor {c} <= M: no post-backup event reached it; left out \
                     (still reset in step 6)",
                    s.name
                )));
            }
            *c > m
        })
        .collect();
    // The first of the largest C.
    evidence.sort_by_key(|(_, c)| std::cmp::Reverse(*c));
    let Some(&(p, pc)) = evidence.first() else {
        report.push(r(
            "no link service holds a post-backup event: nothing to recover from their copies"
                .to_owned(),
        ));
        report.extend(after);
        return LinkPlan {
            steps: Vec::new(),
            report,
            exec: Some(exec),
        };
    };
    report.push(r(format!(
        "comparing against {} (effective cursor {pc})",
        p.name
    )));
    let e = expected(&input.backup, m);
    let p_rows = service_rows(p);
    let x = newest(&p_rows);
    let mut flagged: BTreeSet<Key> = x
        .iter()
        .filter(|(_, (_, tie))| *tie)
        .map(|(k, _)| k.clone())
        .collect();
    // Cross-check with every other service whose C > M.
    for &(s, sc) in evidence.iter().skip(1) {
        let xs = newest(&service_rows(s));
        for (k, (row, _)) in &x {
            let disagrees = xs.get(k).is_none_or(|(o, _)| o.action != row.action);
            let p_newer = p_rows.get(k).is_some_and(|v| v.iter().any(|r| r.id > sc));
            if disagrees && !p_newer {
                flagged.insert(k.clone());
            }
        }
    }
    let mut changes: BTreeMap<Key, Change<'_>> = BTreeMap::new();
    for (k, (row, _)) in &x {
        let ea = e.get(k).map(|(r, _)| r.action.as_str());
        if ea != Some(row.action.as_str()) {
            changes.insert(
                k.clone(),
                Change::AddedOrChanged(
                    &row.action,
                    row.id,
                    row.event_type.as_deref(),
                    row.created_at,
                ),
            );
        }
    }
    for k in e.keys() {
        if !x.contains_key(k) {
            changes.insert(k.clone(), Change::Removed);
        }
    }
    if changes.is_empty() {
        report.push(r(
            "E and X agree: no rule change made after the backup to restore".to_owned(),
        ));
    }
    let mut steps = Vec::new();
    for (k, change) in &changes {
        let label = format!("{} {}", k.0, k.1);
        let what = match change {
            Change::AddedOrChanged(a, ..) => format!(
                "added or changed after the backup (E {}, X {a})",
                e.get(k).map_or("none", |(r, _)| r.action.as_str())
            ),
            Change::Removed => format!(
                "removed after the backup (E {}, X none)",
                e.get(k).map_or("none", |(r, _)| r.action.as_str())
            ),
        };
        if guarded(&facts.events, k, &facts.own, &feeds, m) {
            report.push(r(format!(
                "{label}: {what}: left: a newer decision since the restore stands (guard)"
            )));
            continue;
        }
        let decision = input
            .decisions
            .iter()
            .find(|d| d.pattern == k.0 && d.key == k.1);
        if let Some(f) = input.feeds.iter().find(|f| {
            !f.synced && (feed_lists(&f.listed, k, None) || feed_lists(&f.lists_now, k, None))
        }) {
            report.push(r(format!(
                "{label}: {what}: open: feed {} lists the key and has not synced yet",
                f.name.as_deref().unwrap_or("(unnamed)")
            )));
            continue;
        }
        if flagged.contains(k) && decision.is_none() {
            report.push(r(format!(
                "{label}: {what}: open: flagged for a person (a tie at the service, or another \
                 service disagrees); give a decision"
            )));
            continue;
        }
        let current: Vec<&CairnRule> = facts
            .rules
            .iter()
            .filter(|c| {
                c.pattern == k.0 && normalize(&c.pattern, &c.url).as_deref() == Some(k.1.as_str())
            })
            .collect();
        // Who made X: one matching shipped line settles it.
        let feed_made = match change {
            Change::AddedOrChanged(a, id, ty, at) => {
                let lines: Vec<&LogLine> = input
                    .log_lines
                    .iter()
                    .filter(|l| {
                        l.id == *id
                            && l.pattern == k.0
                            && l.action == *a
                            && l.created_at.timestamp_millis() == at.timestamp_millis()
                            && ty.is_none_or(|t| t == l.event_type)
                    })
                    .collect();
                if let [one] = lines.as_slice() {
                    feeds.contains(&one.created_by)
                } else {
                    input
                        .feeds
                        .iter()
                        .any(|f| feed_lists(&f.listed, k, Some(a)))
                }
            }
            Change::Removed => false,
        };
        let take = decision.map_or(if feed_made { Take::Feed } else { Take::Restore }, |d| {
            d.take
        });
        let reason_of = |fallback: &str| {
            decision
                .and_then(|d| d.reason.clone())
                .unwrap_or_else(|| fallback.to_owned())
        };
        let comment_of =
            |fallback: Option<String>| decision.and_then(|d| d.comment.clone()).or(fallback);
        let scheme_seen = input
            .backup
            .events
            .iter()
            .filter(|ev| {
                ev.pattern == k.0
                    && normalize(&ev.pattern, &ev.url).as_deref() == Some(k.1.as_str())
            })
            .filter_map(|ev| scheme_of(&ev.url))
            .next_back()
            .or_else(|| {
                facts
                    .events
                    .iter()
                    .filter(|ev| ev.key().as_ref() == Some(k))
                    .filter_map(|ev| scheme_of(&ev.url))
                    .next_back()
            })
            .map(str::to_owned);
        let mut writes = Vec::new();
        let mut refused = None;
        match (take, change) {
            (Take::Leave, _) => {}
            (Take::Feed, Change::AddedOrChanged(a, ..)) => {
                for c in &current {
                    if c.source == DEFAULT_SOURCE && c.action != *a {
                        writes.push(Write::Update {
                            url: c.url.clone(),
                            pattern: c.pattern.clone(),
                            action: (*a).to_owned(),
                            reason: reason_of(&c.reason),
                            comment: comment_of(c.comment.clone()),
                        });
                    }
                }
            }
            (Take::Feed, Change::Removed) => {}
            (Take::Restore, Change::Removed) => {
                for c in &current {
                    writes.push(Write::Remove {
                        url: c.url.clone(),
                        pattern: c.pattern.clone(),
                        source: c.source.clone(),
                    });
                }
            }
            (Take::Restore, Change::AddedOrChanged(a, ..)) => {
                let form = decision
                    .and_then(|d| d.url.clone())
                    .unwrap_or_else(|| readd_form(&k.0, &k.1, scheme_seen.as_deref()));
                if current.is_empty() {
                    match readd(&k.0, &k.1, form) {
                        Ok(url) => writes.push(Write::Add {
                            url,
                            pattern: k.0.clone(),
                            action: (*a).to_owned(),
                            reason: reason_of(DEFAULT_REASON),
                            comment: comment_of(Some(REPLAY_COMMENT.to_owned())),
                        }),
                        Err(why) => refused = Some(why),
                    }
                }
                for c in &current {
                    if c.action == *a {
                        continue;
                    }
                    if c.source == DEFAULT_SOURCE {
                        writes.push(Write::Update {
                            url: c.url.clone(),
                            pattern: c.pattern.clone(),
                            action: (*a).to_owned(),
                            reason: reason_of(&c.reason),
                            comment: comment_of(c.comment.clone()),
                        });
                    } else {
                        match readd(&k.0, &k.1, c.url.clone()) {
                            Ok(url) => writes.push(Write::Replace {
                                remove_url: c.url.clone(),
                                source: c.source.clone(),
                                url,
                                pattern: k.0.clone(),
                                action: (*a).to_owned(),
                                reason: reason_of(&c.reason),
                                comment: comment_of(Some(REPLAY_COMMENT.to_owned())),
                            }),
                            Err(why) => refused = Some(why),
                        }
                    }
                }
            }
        }
        if let Some(why) = refused {
            report.push(r(format!(
                "{label}: {what}: could not be re-added: {why}; record it"
            )));
            continue;
        }
        let who = match take {
            Take::Leave => "left by a moderator's decision",
            Take::Feed => "the feed's",
            Take::Restore if decision.is_some() => "restored by a moderator's decision",
            Take::Restore => "restored as ozone/default (the default)",
        };
        if writes.is_empty() {
            let lists_now = input
                .feeds
                .iter()
                .any(|f| feed_lists(&f.lists_now, k, None));
            let why = nothing_to_write(take, change, !current.is_empty(), lists_now);
            report.push(r(format!("{label}: {what}: {who}: {why}")));
            continue;
        }
        steps.push(Step::new(
            Stage::LinkSafety,
            &label,
            Action::Link(Box::new(Item {
                pattern: k.0.clone(),
                key: k.1.clone(),
                writes,
            })),
            if matches!(take, Take::Feed) {
                "a feed made the change: the key is handed back to it"
            } else {
                "restore the post-backup effect X (guard re-checked before the writes)"
            },
        ));
    }
    report.extend(after);
    LinkPlan {
        steps,
        report,
        exec: Some(exec),
    }
}

/// The ledger's ids (none when the file does not exist yet).
///
/// # Errors
///
/// An unreadable or malformed file.
pub fn read_ledger(path: &std::path::Path) -> Result<BTreeSet<i64>, InputError> {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b)
            .map_err(|e| InputError(format!("ledger {}: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(e) => Err(InputError(format!(
            "ledger {}: {}",
            path.display(),
            e.kind()
        ))),
    }
}

/// Write the ledger.
///
/// # Errors
///
/// The file cannot be written.
pub fn write_ledger(path: &std::path::Path, own: &BTreeSet<i64>) -> std::io::Result<()> {
    std::fs::write(path, serde_json::to_vec(own).unwrap_or_default())
}

/// The restore log's entries (none when the file does not exist yet).
///
/// # Errors
///
/// An unreadable or malformed file.
pub fn read_log(path: &std::path::Path) -> Result<Vec<LogEntry>, InputError> {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b)
            .map_err(|e| InputError(format!("restore log {}: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(InputError(format!(
            "restore log {}: {}",
            path.display(),
            e.kind()
        ))),
    }
}

/// Write this restore's entry (replacing an earlier one with its
/// `new_epoch`).
///
/// # Errors
///
/// The file cannot be read or written.
pub fn upsert_log(path: &std::path::Path, entry: LogEntry) -> Result<(), InputError> {
    let mut log = read_log(path)?;
    match log.iter_mut().find(|e| e.new_epoch == entry.new_epoch) {
        Some(e) => {
            // Keep the first date; step 6 once done stays done.
            let date = e.date.clone();
            let done = e.reset_done;
            *e = entry;
            e.date = date;
            e.reset_done |= done;
        }
        None => log.push(entry),
    }
    std::fs::write(path, serde_json::to_vec_pretty(&log).unwrap_or_default())
        .map_err(|e| InputError(format!("restore log {}: {}", path.display(), e.kind())))
}
