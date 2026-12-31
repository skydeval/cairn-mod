//! Which kryphocron posts and Umbrae posts are open to the moderation team.
//!
//! **The rule.** A report opens the post it names and the posts above it in
//! its thread, by any author, up to the thread's start. Everything else is
//! closed: a reply below, a side branch, the author's other posts, a quoted
//! post. An appeal opens the one post it is about. A reported Umbrae repost
//! also opens the post it reposts, and nothing above that. A post stays open
//! after its report closes. Public records, accounts and chat subjects are
//! not covered: [`may_read`] answers true for them.
//!
//! **The table.** `opened_post` holds one row per open post per report, and
//! this module alone reads and writes it. Every URI is taken in its new
//! form on the way in. The report's own post is written with the report's
//! event ([`open_reported`]); the posts above it are found by the worker
//! ([`crate::workers::opened`]), one at a time, each from the reply reference
//! of one version of the post below, chosen once (`walked_cid`), so a later
//! edit opens nothing.
//!
//! **The boundary.** Above a kryphocron post only a kryphocron post opens;
//! above an Umbrae post, only an Umbrae post in the same Umbrae or the same
//! community. A public post ends the climb.

#![deny(clippy::wildcard_enum_match_arm)]

#[cfg(test)]
mod guard_tests;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};

use crate::db::{OrderedTx, RowLock, TxError};
use crate::error::{retryable_sqlstate, unavailable_sqlstate};
use crate::model::context;
use crate::model::record::{decode_block, value_to_json};
use crate::model::subject::umbrae_uri::{normalize_stored, same_umbrae};
use crate::model::subject::{
    ReadTier, Subject, SubjectKind, UmbraeKind, UmbraeUri, read_tier, umbrae_author_segment,
    umbrae_collection_segment,
};

/// The most posts above a reported one that open.
pub const MAX_ABOVE: i32 = 50;
/// The posts of a thread one page shows.
pub const CHAIN_PAGE: usize = 10;
/// The public posts read and shown above the post where a climb ended.
pub const PUBLIC_ABOVE: usize = 2;
/// How long a claim keeps a row from another worker.
const CLAIM_MINUTES: i32 = 10;
/// How long a post cairn cannot read is tried.
const GIVE_UP_AFTER: TimeDelta = TimeDelta::days(30);
/// The `service_state` key of the older reports' progress.
pub const BACKFILL_KEY: &str = "opened_post_backfill";
/// The older reports one pass takes.
const BACKFILL_BATCH: i64 = 200;

/// What a closed post's screens say.
pub const CLOSED_WORDS: &str =
    "This post is closed. Only a reported post and the posts above it open here.";

/// Who asks to read a post.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reader<'a> {
    /// A member, by DID: it must be on the moderation team too.
    Member(&'a str),
    /// One of cairn's own workers.
    Worker,
}

/// Why a post is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// A report's own post.
    Reported,
    /// The Umbrae post attached to a report.
    Evidence,
    /// The post an appeal is about.
    Appeal,
    /// A post above a reported one.
    Above,
    /// The post a reported repost names.
    Reposted,
}

impl Reason {
    /// The column value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reported => "reported",
            Self::Evidence => "evidence",
            Self::Appeal => "appeal",
            Self::Above => "above",
            Self::Reposted => "reposted",
        }
    }
}

/// Whether `uri` is a kryphocron post's or in the Umbrae family, so closed
/// unless a report opened it.
pub fn is_guarded(uri: &str) -> bool {
    match read_tier(uri) {
        ReadTier::Kryphocron | ReadTier::Umbrae => true,
        ReadTier::Public => false,
    }
}

/// The subject's URI when it is a kryphocron post or an Umbrae subject.
fn guarded_uri(subject: &Subject) -> Option<String> {
    match subject.kind() {
        SubjectKind::Record(_) => subject.is_kryphocron_post().then(|| subject.to_param()),
        SubjectKind::Umbrae(u) => Some(u.as_bind().to_owned()),
        SubjectKind::Account | SubjectKind::Message { .. } | SubjectKind::Convo { .. } => None,
    }
}

/// Whether `reader` may read `subject`: always for a public record, an
/// account or a chat subject; for a kryphocron post, an Umbrae post or an
/// Umbrae repost, only once a report opened it, and only for a member of the
/// moderation team.
///
/// # Errors
///
/// A database error.
pub async fn may_read(
    conn: &mut PgConnection,
    reader: Reader<'_>,
    subject: &Subject,
) -> Result<bool, sqlx::Error> {
    let Some(uri) = guarded_uri(subject) else {
        return Ok(true);
    };
    Ok(may_read_among(conn, reader, &[uri.as_str()])
        .await?
        .has(&uri))
}

/// The URIs a reader may read, of those asked about.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Readable(HashSet<String>);

impl Readable {
    /// Whether `uri`, spelled as it was asked, may be read. One that was not
    /// asked about may not.
    pub fn has(&self, uri: &str) -> bool {
        self.0.contains(uri)
    }

    /// [`may_read`]'s answer for `subject`, one of those asked about with
    /// [`may_read_subjects`].
    pub fn has_subject(&self, subject: &Subject) -> bool {
        guarded_uri(subject).is_none_or(|u| self.has(&u))
    }
}

/// [`may_read`] for many subjects in one query, read with
/// [`Readable::has_subject`].
///
/// # Errors
///
/// A database error.
pub async fn may_read_subjects<'s>(
    conn: &mut PgConnection,
    reader: Reader<'_>,
    subjects: impl IntoIterator<Item = &'s Subject>,
) -> Result<Readable, sqlx::Error> {
    let uris: Vec<String> = subjects.into_iter().filter_map(guarded_uri).collect();
    may_read_among(conn, reader, &uris).await
}

/// [`may_read`] for many record URIs in one query. A URI in the old Umbrae
/// spelling is answered under that spelling.
///
/// # Errors
///
/// A database error.
pub async fn may_read_among<S: AsRef<str>>(
    conn: &mut PgConnection,
    reader: Reader<'_>,
    uris: &[S],
) -> Result<Readable, sqlx::Error> {
    let mut out = HashSet::new();
    let mut ask: HashMap<String, Vec<&str>> = HashMap::new();
    for uri in uris {
        let uri = uri.as_ref();
        match read_tier(uri) {
            ReadTier::Public => {
                out.insert(uri.to_owned());
            }
            ReadTier::Kryphocron => ask.entry(uri.to_owned()).or_default().push(uri),
            // One this build cannot parse stays closed.
            ReadTier::Umbrae => {
                let new = normalize_stored(uri);
                if UmbraeUri::parse(&new).is_some() {
                    ask.entry(new.into_owned()).or_default().push(uri);
                }
            }
        }
    }
    if ask.is_empty() {
        return Ok(Readable(out));
    }
    if let Reader::Member(did) = reader
        && !crate::auth::roles::on_moderation_team(&mut *conn, did).await?
    {
        return Ok(Readable(out));
    }
    let keys: Vec<&str> = ask.keys().map(String::as_str).collect();
    let open: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT uri FROM opened_post WHERE uri = ANY($1)")
            .bind(&keys)
            .fetch_all(conn)
            .await?;
    for uri in open {
        out.extend(ask.get(&uri).into_iter().flatten().map(|s| (*s).to_owned()));
    }
    Ok(Readable(out))
}

/// The report whose thread a screen about `uri` shows, and how many posts
/// above its reported post `uri` is: `viewed`, the event of the report being
/// viewed, when it opened a thread through `uri`; else the latest event that
/// did; else none. An appeal and a repost open nothing above, so neither is
/// ever chosen.
///
/// # Errors
///
/// A database error.
pub async fn event_for(
    conn: &mut PgConnection,
    uri: &str,
    viewed: Option<i64>,
) -> Result<Option<(i64, i32)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT event_id, hops FROM opened_post
         WHERE uri = $1 AND reason IN ('reported', 'evidence', 'above')
         ORDER BY (event_id = coalesce($2, -1)) DESC, event_id DESC LIMIT 1",
    )
    .bind(normalize_stored(uri).as_ref())
    .bind(viewed)
    .fetch_optional(conn)
    .await
}

/// One page of the open posts above a post, nearest first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Chain {
    /// The posts' URIs.
    pub uris: Vec<String>,
    /// There are more above them.
    pub more: bool,
    /// The page ends at the last post a report opens ([`MAX_ABOVE`]).
    pub at_limit: bool,
    /// The post above the last one is still being looked for.
    pub waiting: bool,
}

/// Page `page` (from 0, [`CHAIN_PAGE`] posts each) of the posts the report
/// `event_id` opened above the one at `from_hops`. Two reports' threads are
/// never merged: each may have been read from another version.
///
/// # Errors
///
/// A database error.
pub async fn chain(
    conn: &mut PgConnection,
    event_id: i64,
    from_hops: i32,
    page: usize,
) -> Result<Chain, sqlx::Error> {
    let size = i64::try_from(CHAIN_PAGE).unwrap_or(i64::MAX);
    let offset = i64::try_from(page).unwrap_or(i64::MAX).saturating_mul(size);
    let mut rows: Vec<(String, i32)> = sqlx::query_as(
        "SELECT uri, hops FROM opened_post
         WHERE event_id = $1 AND reason = 'above' AND hops > $2
         ORDER BY hops, uri LIMIT $3 OFFSET $4",
    )
    .bind(event_id)
    .bind(from_hops)
    .bind(size + 1)
    .bind(offset)
    .fetch_all(&mut *conn)
    .await?;
    let more = rows.len() > CHAIN_PAGE;
    rows.truncate(CHAIN_PAGE);
    let waiting: bool = !more
        && sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM opened_post
                            WHERE event_id = $1 AND climb = 'waiting'
                              AND reason IN ('reported', 'evidence', 'above'))",
        )
        .bind(event_id)
        .fetch_one(conn)
        .await?;
    Ok(Chain {
        at_limit: !more && rows.last().is_some_and(|r| r.1 >= MAX_ABOVE),
        uris: rows.into_iter().map(|r| r.0).collect(),
        more,
        waiting,
    })
}

/// The public posts above the last post the report `event_id` opened, at
/// most [`PUBLIC_ABOVE`], nearest first. It stops at any kryphocron or
/// Umbrae post.
///
/// # Errors
///
/// A database error.
pub async fn public_above(
    conn: &mut PgConnection,
    event_id: i64,
) -> Result<Vec<String>, sqlx::Error> {
    let top: Option<(String, Option<String>, i32)> = sqlx::query_as(
        "SELECT uri, walked_cid, hops FROM opened_post
         WHERE event_id = $1 AND reason IN ('reported', 'evidence', 'above')
         ORDER BY hops DESC, uri LIMIT 1",
    )
    .bind(event_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((uri, Some(cid), hops)) = top else {
        return Ok(Vec::new());
    };
    if hops >= MAX_ABOVE {
        return Ok(Vec::new());
    }
    let mut out: Vec<String> = Vec::new();
    let mut next = version(&mut *conn, &uri, &cid)
        .await?
        .and_then(|v| public_parent(&v));
    while let Some(parent) = next {
        if out.contains(&parent) {
            break;
        }
        next = if out.len() + 1 < PUBLIC_ABOVE {
            stored_public_parent(&mut *conn, &parent).await?
        } else {
            None
        };
        out.push(parent);
    }
    Ok(out)
}

/// The public post a record value replies to.
fn public_parent(v: &Value) -> Option<String> {
    let p = context::reply_parent(v)?;
    if is_guarded(p) {
        return None;
    }
    let s = Subject::record(p).ok()?;
    match s.kind() {
        SubjectKind::Record(r) if r.collection() == "app.bsky.feed.post" => Some(s.to_param()),
        SubjectKind::Record(_)
        | SubjectKind::Account
        | SubjectKind::Message { .. }
        | SubjectKind::Convo { .. }
        | SubjectKind::Umbrae(_) => None,
    }
}

/// The public post the newest stored version of the **public** post `uri`
/// replies to. Nothing is read for a kryphocron or Umbrae `uri`.
///
/// # Errors
///
/// A database error.
pub async fn stored_public_parent(
    conn: &mut PgConnection,
    uri: &str,
) -> Result<Option<String>, sqlx::Error> {
    if is_guarded(uri) {
        return Ok(None);
    }
    let block: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT value_cbor FROM subject_snapshot WHERE uri = $1
         ORDER BY observed_at DESC, id DESC LIMIT 1",
    )
    .bind(uri)
    .fetch_optional(conn)
    .await?;
    Ok(block
        .and_then(|b| decode_block(&b).ok())
        .and_then(|v| public_parent(&value_to_json(&v))))
}

/// The stored version `cid` of `uri` as JSON.
async fn version(
    conn: &mut PgConnection,
    uri: &str,
    cid: &str,
) -> Result<Option<Value>, sqlx::Error> {
    let block: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT value_cbor FROM subject_snapshot WHERE uri = $1 AND cid = $2")
            .bind(uri)
            .bind(cid)
            .fetch_optional(conn)
            .await?;
    Ok(block
        .and_then(|b| decode_block(&b).ok())
        .map(|v| value_to_json(&v)))
}

async fn is_held(
    conn: &mut PgConnection,
    uri: &str,
    cid: Option<&str>,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM subject_snapshot
                        WHERE uri = $1 AND ($2::text IS NULL OR cid = $2))",
    )
    .bind(uri)
    .bind(cid)
    .fetch_one(conn)
    .await
}

/// A CID in the spelling versions are stored under.
fn stored_cid(cid: &str) -> String {
    crate::model::cid::canonical_text(cid).unwrap_or_else(|| cid.to_owned())
}

/// Open the post the report event `event_id` is about, when it is a
/// kryphocron post, an Umbrae post or an Umbrae repost; any other subject
/// opens nothing. Called in the event's own transaction straight after its
/// insert. The version is chosen here: the one the report named if held, else
/// the one current now. None is chosen while cairn holds none.
///
/// It takes no step of the lock order: the row's key and its foreign key both
/// hold an event this transaction made, so nothing can wait on it.
///
/// # Errors
///
/// A database error.
pub async fn open_reported(
    conn: &mut PgConnection,
    event_id: i64,
    subject: &Subject,
    named: Option<&str>,
    appeal: bool,
) -> Result<(), sqlx::Error> {
    let Some(uri) = guarded_uri(subject) else {
        return Ok(());
    };
    let reason = if appeal {
        Reason::Appeal
    } else {
        Reason::Reported
    };
    open_first(conn, event_id, &uri, named, reason).await
}

/// Open the Umbrae post attached to the report event `event_id`, as
/// [`open_reported`] does. One attached to an appeal opens as an appeal's
/// post does.
///
/// # Errors
///
/// A database error.
pub async fn open_evidence(
    conn: &mut PgConnection,
    event_id: i64,
    uri: &UmbraeUri,
    named: Option<&str>,
) -> Result<(), sqlx::Error> {
    let report_type: Option<String> =
        sqlx::query_scalar("SELECT report_type FROM moderation_event WHERE id = $1")
            .bind(event_id)
            .fetch_one(&mut *conn)
            .await?;
    let reason = if is_appeal(report_type.as_deref()) {
        Reason::Appeal
    } else {
        Reason::Evidence
    };
    open_first(conn, event_id, uri.as_bind(), named, reason).await
}

fn is_appeal(report_type: Option<&str>) -> bool {
    report_type.is_some_and(crate::model::reports::is_appeal)
}

async fn open_first(
    conn: &mut PgConnection,
    event_id: i64,
    uri: &str,
    named: Option<&str>,
    reason: Reason,
) -> Result<(), sqlx::Error> {
    let named = named.map(stored_cid);
    let walked = match &named {
        Some(c) if is_held(&mut *conn, uri, Some(c)).await? => Some(c.clone()),
        _ => crate::model::snapshot::current_version(&mut *conn, uri)
            .await?
            .map(|v| v.cid),
    };
    insert_first(
        conn,
        event_id,
        uri,
        reason,
        named.as_deref(),
        walked.as_deref(),
        reason == Reason::Appeal,
    )
    .await
}

async fn insert_first(
    conn: &mut PgConnection,
    event_id: i64,
    uri: &str,
    reason: Reason,
    named: Option<&str>,
    walked: Option<&str>,
    done: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO opened_post
             (uri, event_id, reported_uri, reason, hops, named_cid, walked_cid, climb, next_at)
         VALUES ($1, $2, $1, $3, 0, $4, $5, $6, clock_timestamp())
         ON CONFLICT DO NOTHING",
    )
    .bind(uri)
    .bind(event_id)
    .bind(reason.as_str())
    .bind(named)
    .bind(walked)
    .bind(if done { "done" } else { "waiting" })
    .execute(conn)
    .await?;
    Ok(())
}

/// A version of `uri` cairn did not hold was stored: its rows still looking
/// for one are due now, one given up included.
///
/// A row another transaction holds is passed over, so this never waits: a climb
/// that holds one is finishing it, and one being claimed looks for a stored
/// version after its claim.
///
/// # Errors
///
/// A database error.
pub async fn version_stored(conn: &mut PgConnection, uri: &str) -> Result<(), sqlx::Error> {
    if !is_guarded(uri) {
        return Ok(());
    }
    sqlx::query(
        "UPDATE opened_post o SET next_at = clock_timestamp(), climb = 'waiting'
         FROM (SELECT uri, event_id FROM opened_post
               WHERE uri = $1 AND climb IN ('waiting', 'gave_up')
               FOR UPDATE SKIP LOCKED) w
         WHERE o.uri = w.uri AND o.event_id = w.event_id",
    )
    .bind(normalize_stored(uri).as_ref())
    .execute(conn)
    .await?;
    Ok(())
}

/// Whether cairn reads the record of the `moderation_event` row `alias` by
/// itself (over the relay, after a relay gap, before a takedown of its
/// author): any record but a kryphocron post that no report opened and that has
/// no report, label or takedown of its own. A comment or a tag on one stores no
/// version of it.
pub fn followed_sql(alias: &str) -> String {
    format!(
        "(split_part({alias}.subject_uri, '/', 4) <> '{}'
          OR {alias}.action IN ('modEventReport', 'modEventLabel', 'modEventTakedown')
          OR EXISTS (SELECT 1 FROM opened_post fo WHERE fo.uri = {alias}.subject_uri))",
        crate::model::subject::POST_PRIVATE
    )
}

/// The scalar subquery of the event whose report opened the post `uri`, for
/// the openings log ([`super::openings`]): `viewed` when it did, else the
/// latest that did, a report before an appeal or a repost; NULL when none
/// did. `uri` and `viewed` are SQL terms (a column, a bind).
pub(super) fn report_sql(uri: &str, viewed: &str) -> String {
    format!(
        "(SELECT ro.event_id FROM opened_post ro WHERE ro.uri = {uri}
          ORDER BY (ro.event_id = coalesce({viewed}, -1)) DESC,
                   (ro.reason IN ('reported', 'evidence', 'above')) DESC, ro.event_id DESC
          LIMIT 1)"
    )
}

/// The SQL test that `member` filed a report that opened the post `uri`. An
/// appeal is not counted: a member files one on the author's behalf.
pub(super) fn filed_sql(uri: &str, member: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM opened_post fo JOIN moderation_event fe ON fe.id = fo.event_id
                 WHERE fo.uri = {uri} AND fo.reason <> 'appeal' AND fe.created_by = {member})"
    )
}

/// Delete the rows of every post by `did` (its purge). An Umbrae post's
/// author is its URI's author segment.
///
/// # Errors
///
/// A database error.
pub async fn purge(conn: &mut PgConnection, did: &str) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "DELETE FROM opened_post
         WHERE starts_with(uri, 'at://' || $1 || '/')
            OR (starts_with(uri, 'at:space/') AND split_part(uri, '/', 5) = $1)",
    )
    .bind(did)
    .execute(conn)
    .await?
    .rows_affected())
}

/// The author of a kryphocron or Umbrae post's URI.
fn author_of(uri: &str) -> Option<&str> {
    match read_tier(uri) {
        ReadTier::Umbrae => umbrae_author_segment(uri),
        ReadTier::Kryphocron | ReadTier::Public => {
            uri.strip_prefix("at://").and_then(|r| r.split('/').next())
        }
    }
}

// The worker's side.

/// A row that is due.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub(crate) struct Due {
    uri: String,
    event_id: i64,
    /// Its next step takes a read.
    pub(crate) needs_read: bool,
}

/// A claimed row.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub(crate) struct Claimed {
    /// The post.
    pub(crate) uri: String,
    event_id: i64,
    reported_uri: String,
    reason: String,
    hops: i32,
    named_cid: Option<String>,
    attempts: i32,
    next_at: DateTime<Utc>,
    opened_at: DateTime<Utc>,
}

impl Claimed {
    /// The post's author.
    pub(crate) fn did(&self) -> &str {
        author_of(&self.uri).unwrap_or_default()
    }
}

/// Whether the row `o` must be read before it can climb: it has no version
/// chosen, and either cairn holds none, or it holds others than the one
/// named and has not asked for that one yet.
const NEEDS_READ: &str = "(o.walked_cid IS NULL
     AND NOT EXISTS (SELECT 1 FROM subject_snapshot s WHERE s.uri = o.uri AND s.cid = o.named_cid)
     AND NOT ((o.named_cid IS NULL OR o.attempts > 0)
              AND EXISTS (SELECT 1 FROM subject_snapshot s WHERE s.uri = o.uri)))";

/// The due rows, one per reporter, the longest due first; without `reads`,
/// only those that need none.
pub(crate) async fn due(pool: &PgPool, reads: bool, limit: i64) -> Result<Vec<Due>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT uri, event_id, needs_read FROM (
             SELECT DISTINCT ON (e.created_by) o.uri, o.event_id, o.next_at,
                    {NEEDS_READ} AS needs_read
             FROM opened_post o JOIN moderation_event e ON e.id = o.event_id
             WHERE o.climb = 'waiting' AND o.next_at <= clock_timestamp()
               AND ($1 OR NOT {NEEDS_READ})
             ORDER BY e.created_by, o.next_at, o.event_id, o.uri) q
         ORDER BY next_at, event_id, uri LIMIT $2"
    ))
    .bind(reads)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Claim a due row: a statement of its own moves it ahead, so no lock is
/// held while it is read. `None` when another worker took it.
pub(crate) async fn claim(pool: &PgPool, d: &Due) -> Result<Option<Claimed>, sqlx::Error> {
    sqlx::query_as(
        "UPDATE opened_post o SET next_at = clock_timestamp() + make_interval(mins => $3)
         FROM (SELECT uri, event_id FROM opened_post
               WHERE uri = $1 AND event_id = $2 AND climb = 'waiting'
                 AND next_at <= clock_timestamp()
               FOR UPDATE SKIP LOCKED) p
         WHERE o.uri = p.uri AND o.event_id = p.event_id
         RETURNING o.uri, o.event_id, o.reported_uri, o.reason, o.hops, o.named_cid,
                   o.attempts, o.next_at, o.opened_at",
    )
    .bind(&d.uri)
    .bind(d.event_id)
    .bind(CLAIM_MINUTES)
    .fetch_optional(pool)
    .await
}

/// Put a claimed row off for `wait`, no attempt counted; one another writer
/// has moved since is left alone.
pub(crate) async fn put_off(
    pool: &PgPool,
    row: &Claimed,
    wait: std::time::Duration,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE opened_post SET next_at = clock_timestamp() + make_interval(secs => $4)
         WHERE uri = $1 AND event_id = $2 AND climb = 'waiting' AND next_at = $3",
    )
    .bind(&row.uri)
    .bind(row.event_id)
    .bind(row.next_at)
    .bind(wait.as_secs_f64())
    .execute(pool)
    .await?;
    Ok(())
}

/// Choose the version the row climbs from, once: the named one if held, else
/// the earliest stored. A choice already made stands. `None` while cairn
/// holds no version.
pub(crate) async fn pin(pool: &PgPool, row: &Claimed) -> Result<Option<String>, sqlx::Error> {
    sqlx::query(
        "UPDATE opened_post o SET walked_cid = (
             SELECT s.cid FROM subject_snapshot s WHERE s.uri = o.uri
             ORDER BY (s.cid = coalesce(o.named_cid, '')) DESC, s.id LIMIT 1)
         WHERE o.uri = $1 AND o.event_id = $2 AND o.walked_cid IS NULL",
    )
    .bind(&row.uri)
    .bind(row.event_id)
    .execute(pool)
    .await?;
    Ok(sqlx::query_scalar::<_, Option<String>>(
        "SELECT walked_cid FROM opened_post WHERE uri = $1 AND event_id = $2",
    )
    .bind(&row.uri)
    .bind(row.event_id)
    .fetch_optional(pool)
    .await?
    .flatten())
}

/// Count a read of the row.
pub(crate) async fn note_read(pool: &PgPool, row: &Claimed) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE opened_post SET attempts = attempts + 1
         WHERE uri = $1 AND event_id = $2 AND climb = 'waiting' AND walked_cid IS NULL",
    )
    .bind(&row.uri)
    .bind(row.event_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// The wait after read number `reads` of a post cairn still holds nothing
/// of: 1, 5 and 30 minutes, then 6 hours; `None` once 30 days have passed
/// since it opened.
pub(crate) fn wait_after(reads: i32, opened: TimeDelta) -> Option<TimeDelta> {
    if opened >= GIVE_UP_AFTER {
        return None;
    }
    Some(match reads {
        ..=1 => TimeDelta::minutes(1),
        2 => TimeDelta::minutes(5),
        3 => TimeDelta::minutes(30),
        _ => TimeDelta::hours(6),
    })
}

/// After a read that left cairn with no version: the row's next try, or
/// `gave_up`. A row another writer moved or finished since is left alone.
pub(crate) async fn retry_later(pool: &PgPool, row: &Claimed) -> Result<(), sqlx::Error> {
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await?;
    let wait = wait_after(row.attempts + 1, now - row.opened_at);
    sqlx::query(
        "UPDATE opened_post
         SET climb = CASE WHEN $4::timestamptz IS NULL THEN 'gave_up' ELSE climb END,
             next_at = coalesce($4, next_at)
         WHERE uri = $1 AND event_id = $2 AND climb = 'waiting' AND walked_cid IS NULL
           AND next_at = $3",
    )
    .bind(&row.uri)
    .bind(row.event_id)
    .bind(row.next_at)
    .bind(wait.map(|w| now + w))
    .execute(pool)
    .await?;
    Ok(())
}

/// What stands above a row's post.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Next {
    /// Nothing that opens.
    End,
    /// A post that opens.
    Open {
        /// Its URI, in the new form.
        uri: String,
        /// The version named.
        cid: Option<String>,
        /// [`Reason::Above`] or [`Reason::Reposted`].
        reason: Reason,
    },
    /// A public post, where the climb ends.
    Public(String),
}

/// What the version `cid` of the row's post leads to (the module's
/// boundary).
pub(crate) async fn above(pool: &PgPool, row: &Claimed, cid: &str) -> Result<Next, sqlx::Error> {
    if row.reason == Reason::Reposted.as_str()
        || row.reason == Reason::Appeal.as_str()
        || row.hops >= MAX_ABOVE
    {
        return Ok(Next::End);
    }
    let mut conn = pool.acquire().await?;
    let v = version(&mut conn, &row.uri, cid).await?;
    Ok(v.map_or(Next::End, |v| next_of(&row.uri, &v)))
}

/// [`above`] for the version `v` of `uri`.
fn next_of(uri: &str, v: &Value) -> Next {
    if umbrae_collection_segment(uri).and_then(UmbraeKind::of_collection)
        == Some(UmbraeKind::Repost)
    {
        return reposted(uri, v);
    }
    let Some(parent) = context::reply_parent(v) else {
        return Next::End;
    };
    let parent = normalize_stored(parent).into_owned();
    let opens = match read_tier(uri) {
        ReadTier::Kryphocron => Subject::record(&parent).is_ok_and(|s| s.is_kryphocron_post()),
        ReadTier::Umbrae => UmbraeUri::parse_post(&parent).is_some() && same_umbrae(uri, &parent),
        ReadTier::Public => false,
    };
    if opens {
        let cid = v
            .pointer("/reply/parent/cid")
            .and_then(Value::as_str)
            .map(stored_cid);
        return Next::Open {
            uri: parent,
            cid,
            reason: Reason::Above,
        };
    }
    public_parent(v).map_or(Next::End, Next::Public)
}

/// The post a repost names, as Umbrae's rules read it.
#[cfg(feature = "umbrae")]
fn reposted(uri: &str, v: &Value) -> Next {
    use crate::umbrae_labeler::posts::{UmbraeRecord, classify};
    match classify(uri, v) {
        Some(UmbraeRecord::Repost { subject }) if UmbraeUri::parse_post(&subject.uri).is_some() => {
            Next::Open {
                uri: normalize_stored(&subject.uri).into_owned(),
                cid: Some(stored_cid(&subject.cid)),
                reason: Reason::Reposted,
            }
        }
        Some(UmbraeRecord::Repost { .. } | UmbraeRecord::Post { .. }) | None => Next::End,
    }
}

/// A build without Umbrae support reads no Umbrae record.
#[cfg(not(feature = "umbrae"))]
fn reposted(_uri: &str, _v: &Value) -> Next {
    Next::End
}

/// Lock the author `did` against its purge until `tx` ends. False when it is
/// purged or being purged. A DID cairn does not track has no purge.
async fn holds_off_purge(tx: &mut OrderedTx, did: &str) -> Result<bool, TxError> {
    tx.lock_tracked_account(did, RowLock::Share, false).await?;
    Ok(!crate::purge::marked(tx.conn(), did).await?)
}

/// Finish the row, opening the post `next` names first. It acts only while the
/// row is still waiting, and opens no post by an author purged or being
/// purged. Returns whether a post was opened.
///
/// To open one it locks the author, then the report's event, then the row, and
/// never waits for the row: an event storing a new version of its post holds it
/// and may go on to want the author. Then nothing is done here; that event
/// makes the row due again.
pub(crate) async fn finish(pool: &PgPool, row: &Claimed, next: &Next) -> Result<bool, TxError> {
    let mut tx = OrderedTx::begin(pool).await?;
    let mut opened = false;
    if let Next::Open { uri, cid, reason } = next
        && holds_off_purge(&mut tx, author_of(uri).unwrap_or_default()).await?
    {
        sqlx::query("SELECT 1 FROM moderation_event WHERE id = $1 FOR KEY SHARE")
            .bind(row.event_id)
            .execute(tx.conn())
            .await?;
        let mine = sqlx::query(
            "SELECT 1 FROM opened_post WHERE uri = $1 AND event_id = $2 FOR UPDATE SKIP LOCKED",
        )
        .bind(&row.uri)
        .bind(row.event_id)
        .fetch_optional(tx.conn())
        .await?;
        if mine.is_none() {
            tx.rollback().await?;
            return Ok(false);
        }
        opened = sqlx::query(
            "INSERT INTO opened_post
                 (uri, event_id, reported_uri, reason, hops, named_cid, climb, next_at)
             SELECT $1, $2, $3, $4, $5, $6, 'waiting', clock_timestamp()
             WHERE EXISTS (SELECT 1 FROM opened_post
                           WHERE uri = $7 AND event_id = $2 AND climb = 'waiting')
             ON CONFLICT DO NOTHING",
        )
        .bind(uri)
        .bind(row.event_id)
        .bind(&row.reported_uri)
        .bind(reason.as_str())
        .bind(row.hops + 1)
        .bind(cid)
        .bind(&row.uri)
        .execute(tx.conn())
        .await?
        .rows_affected()
            == 1;
    }
    sqlx::query(
        "UPDATE opened_post SET climb = 'done'
         WHERE uri = $1 AND event_id = $2 AND climb = 'waiting'",
    )
    .bind(&row.uri)
    .bind(row.event_id)
    .execute(tx.conn())
    .await?;
    tx.commit().await?;
    Ok(opened)
}

/// Whether cairn holds a version of `uri`.
pub(crate) async fn held(pool: &PgPool, uri: &str) -> Result<bool, sqlx::Error> {
    let mut c = pool.acquire().await?;
    is_held(&mut c, uri, None).await
}

/// Whether cairn holds a version of `uri`: a screen asks it only of a post
/// the member may read.
///
/// # Errors
///
/// A database error.
pub async fn holds(conn: &mut PgConnection, uri: &str) -> Result<bool, sqlx::Error> {
    is_held(conn, uri, None).await
}

#[derive(Debug, sqlx::FromRow)]
struct Older {
    event_id: i64,
    uri: String,
    cid: Option<String>,
    report_type: Option<String>,
    created_at: DateTime<Utc>,
    evidence: bool,
}

/// Open the posts of the reports filed before the table was there, a batch
/// at a time: each report event about a kryphocron or Umbrae post, and each
/// Umbrae post attached to one, that has no row of its own. The version is
/// the named one if held, else the newest fetched by the report's time; with
/// neither, only the reported post opens. A purged account's posts are passed
/// over. The place reached is kept in `service_state`, so a stopped run goes
/// on where it was, and nothing is read once it is done. A report that fails
/// is logged and passed over, and tried once more after all the others.
/// Returns how many posts it took up.
///
/// # Errors
///
/// A database error other than one report's own.
pub async fn backfill(pool: &PgPool) -> Result<usize, sqlx::Error> {
    let state: Option<Value> = sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
        .bind(BACKFILL_KEY)
        .fetch_optional(pool)
        .await?;
    if state.as_ref().is_some_and(|v| v["done"] == true) {
        return Ok(0);
    }
    let from = state
        .as_ref()
        .and_then(|v| v["event_id"].as_i64())
        .unwrap_or(0);
    let mut rows: Vec<Older> = sqlx::query_as(&format!(
        "SELECT event_id, uri, cid, report_type, created_at, evidence FROM (
             SELECT e.id AS event_id, cairn_umbrae_canonical(e.subject_uri) AS uri,
                    e.subject_cid AS cid, e.report_type, e.created_at, false AS evidence
             FROM moderation_event e
             WHERE e.action = 'modEventReport' AND e.id > $1
               AND (e.subject_uri LIKE $3 OR {umbrae})
             UNION ALL
             SELECT e.id, cairn_umbrae_canonical(v.uri), v.cid, e.report_type, e.created_at, true
             FROM umbrae_evidence v JOIN moderation_event e ON e.id = v.event_id
             WHERE e.action = 'modEventReport' AND e.id > $1) q
         WHERE NOT EXISTS (SELECT 1 FROM opened_post o
                           WHERE o.event_id = q.event_id AND o.uri = q.uri)
         ORDER BY event_id, evidence LIMIT $2",
        umbrae = crate::model::subject::umbrae_uri_sql("e.subject_uri")
    ))
    .bind(from)
    .bind(BACKFILL_BATCH)
    .bind(format!("at://%/{}/%", crate::model::subject::POST_PRIVATE))
    .fetch_all(pool)
    .await?;
    let full = i64::try_from(rows.len()).unwrap_or(i64::MAX) >= BACKFILL_BATCH;
    // The last event of a full batch may have another post in the next one.
    if full && let Some(last) = rows.last().map(|r| r.event_id) {
        rows.retain(|r| r.event_id < last);
    }
    let second = state.as_ref().is_some_and(|v| v["second"] == true);
    let mut failed = state.as_ref().and_then(|v| v["failed"].as_i64());
    let mut taken = 0;
    for r in &rows {
        match open_older(pool, r).await {
            Ok(()) => taken += 1,
            // Not the report's fault: the batch is taken again.
            Err(TxError::Db(e))
                if retryable_sqlstate(&e).is_some() || unavailable_sqlstate(&e).is_some() =>
            {
                return Err(e);
            }
            // The report's event only: an Umbrae URI is never logged.
            Err(e) if second => {
                tracing::error!(
                    event = "opened_backfill_report_left_closed",
                    event_id = r.event_id,
                    error = %e
                );
            }
            Err(e) => {
                tracing::warn!(
                    event = "opened_backfill_report_failed",
                    event_id = r.event_id,
                    error = %e
                );
                failed = failed.or(Some(r.event_id));
            }
        }
    }
    let reached = match (rows.last(), failed) {
        (Some(r), _) if full => {
            json!({"event_id": r.event_id, "failed": failed, "second": second})
        }
        // The reports that failed are tried once more, after all the others.
        (_, Some(first)) if !second => json!({"event_id": first - 1, "second": true}),
        _ => json!({"done": true}),
    };
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         VALUES ($1, $2, clock_timestamp())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
    )
    .bind(BACKFILL_KEY)
    .bind(reached)
    .execute(pool)
    .await?;
    Ok(taken)
}

/// Go through the older reports again from the start (after an import).
///
/// # Errors
///
/// A database error.
pub async fn restart_backfill(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM service_state WHERE key = $1")
        .bind(BACKFILL_KEY)
        .execute(conn)
        .await?;
    Ok(())
}

async fn open_older(pool: &PgPool, r: &Older) -> Result<(), TxError> {
    let moderable = match read_tier(&r.uri) {
        ReadTier::Kryphocron => Subject::record(&r.uri).is_ok_and(|s| s.is_kryphocron_post()),
        ReadTier::Umbrae => umbrae_collection_segment(&r.uri)
            .and_then(UmbraeKind::of_collection)
            .is_some(),
        ReadTier::Public => false,
    };
    let Some(did) = author_of(&r.uri).filter(|_| moderable) else {
        return Ok(());
    };
    let mut tx = OrderedTx::begin(pool).await?;
    if !holds_off_purge(&mut tx, did).await? {
        return Ok(tx.rollback().await?);
    }
    let named = r.cid.as_deref().map(stored_cid);
    let walked: Option<String> = sqlx::query_scalar(
        "SELECT cid FROM subject_snapshot
         WHERE uri = $1 AND (cid = $2 OR fetched_at <= $3)
         ORDER BY (cid = coalesce($2, '')) DESC, fetched_at DESC, id DESC LIMIT 1",
    )
    .bind(&r.uri)
    .bind(&named)
    .bind(r.created_at)
    .fetch_optional(tx.conn())
    .await?;
    let reason = match (is_appeal(r.report_type.as_deref()), r.evidence) {
        (true, _) => Reason::Appeal,
        (false, true) => Reason::Evidence,
        (false, false) => Reason::Reported,
    };
    insert_first(
        tx.conn(),
        r.event_id,
        &r.uri,
        reason,
        named.as_deref(),
        walked.as_deref(),
        reason == Reason::Appeal || walked.is_none(),
    )
    .await?;
    Ok(tx.commit().await?)
}
