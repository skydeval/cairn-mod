//! cairn's own takedown is not a deletion.
//!
//! One predicate, used by every path that reads the author's PDS and by the
//! media handler. It is the same in every mode: a PDS can hold cairn's
//! takedown only where an outbox row was written.
//!
//! **Rows for the host the read was sent to.** A row is for that host when
//! its stored `target_url` or `target_did` equals the host's normalized URL,
//! or equals any identity (`url`, `did`, `previous`
//! entries) of a configured `[[enforcement.pds]]` target one of whose
//! identities is that URL. A row whose target is no longer configured still
//! matches by its stored URL, so a renamed target keeps its rows.
//!
//! **May still be applied.** `applied`, or `pushed_applied` (what the PDS
//! last confirmed holding), or a push not yet confirmed
//! (`pushed_generation < generation`, `uncertain_until` set, `dead`,
//! `reconcile_failed`).
//!
//! **The whole read.** The rule holds for an answer when the
//! predicate holds at the time the answer is judged, or a matching row's
//! `pushed_confirmed_at` is at or after the read's send time less
//! `[enforcement] reversal_settle_secs`, or the send time is in the 7-day
//! restore window and the host is in the restore target set. The send time
//! and `pushed_confirmed_at` are both cairn's process clock; they are compared
//! only with each other.
//!
//! **The restore window.** For 7 days after `cairn admin
//! restored` (`service_state.restore_at`), every read sent to a host in the
//! **restore target set** is under the rule: the targets stored in
//! `service_state.restore_targets`, the stored target URL and DID of every
//! outbox row, and every identity of a target configured now one of whose
//! identities is in that set.
//!
//! **What the rule does to an answer ([`Judgment`]).** Any answer other than
//! a version is a failed read of that source. A version is first-party
//! (`author_pds`, with live state) under a record row or in the window when
//! the same request's account check showed the repo active; under an
//! account row it is `source_asserted`, sets no live state, and still joins
//! a covered set (the account-row rule wins over the window).
//!
//! **The same rule at prism ([`OwnTakedownRule::under_prism_takedown`]).**
//! A URI is under cairn's takedown at prism while cairn has an active
//! `!takedown` on the URI or on its DID from any identity of the instance
//! (with the primary pair alone, the URI's own labeler and the
//! public labeler), and after that label's negation until E5 next serves a
//! version of the URI (`subject_record_state.e5_served_at` later than the
//! negation's row) or `[prism] restore_grace_hours` pass, whichever comes
//! first. Judged on the database clock: the label rows'
//! times and `e5_served_at` are database times.

use std::future::Future;

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::PgConnection;
use url::Url;

use crate::config::{Config, PdsTarget, normalize_url};
use crate::model::label_values::TAKEDOWN;

/// The `service_state` key holding the time `cairn admin restored` ran, a
/// JSON string in RFC 3339.
pub const RESTORE_AT_KEY: &str = "restore_at";
/// The `service_state` key holding the restore target set's configured part:
/// a JSON array of `{"url", "did"}`, the URLs normalized.
pub const RESTORE_TARGETS_KEY: &str = "restore_targets";
/// The restore window's length.
pub const RESTORE_WINDOW: TimeDelta = TimeDelta::days(7);

/// What a PDS read was about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Covered<'a> {
    /// A record: its record row, and the account row of its DID.
    Record {
        /// The record URI.
        uri: &'a str,
        /// Its author.
        did: &'a str,
    },
    /// A blob (the media handler): its blob row, and the account row.
    Blob {
        /// The author.
        did: &'a str,
        /// The blob CID, canonical CIDv1 base32.
        cid: &'a str,
    },
    /// The account alone (a listing): its account row.
    Account {
        /// The DID.
        did: &'a str,
    },
}

impl Covered<'_> {
    fn did(&self) -> &str {
        match self {
            Self::Record { did, .. } | Self::Blob { did, .. } | Self::Account { did } => did,
        }
    }
}

/// The rule's answer for one read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Judgment {
    /// A row of the subject itself (the record's, or the blob's) for that
    /// host may still be applied, or was confirmed during the read.
    pub subject_row: bool,
    /// An account row of the DID for that host may still be applied, or was
    /// confirmed during the read.
    pub account_row: bool,
    /// The send time is in the restore window and the host is in the
    /// restore target set.
    pub window: bool,
}

impl Judgment {
    /// The rule holds: an answer other than a version is a failed read.
    pub fn holds(self) -> bool {
        self.subject_row || self.account_row || self.window
    }

    /// Only the restore window holds (no row may be applied): the media
    /// panel's "within 7 days of a database restore" wording.
    pub fn window_only(self) -> bool {
        self.window && !self.subject_row && !self.account_row
    }

    /// Whether a version from this read is first-party (`author_pds`, sets
    /// the live state): not under an account row, and, in the window, only
    /// when the same request's account check showed the repo active.
    /// Otherwise it is `source_asserted` with no live state.
    pub fn version_first_party(self, account_active: bool) -> bool {
        !self.account_row && (!self.window || account_active)
    }
}

/// The own-takedown rule, as every PDS-reading path and the media handler
/// ask it. The production rule is [`OwnTakedownRule`].
pub trait OwnTakedownCheck: Send + Sync {
    /// The rule for a read about `covered` sent to `host` at `sent_at`
    /// (process clock), judged now, in the caller's transaction (under the
    /// URI's lock where the caller holds one).
    fn judge(
        &self,
        conn: &mut PgConnection,
        host: &Url,
        covered: Covered<'_>,
        sent_at: DateTime<Utc>,
    ) -> impl Future<Output = Result<Judgment, sqlx::Error>> + Send;

    /// Whether `uri` (by `did`) is under cairn's takedown at prism now.
    fn under_prism_takedown(
        &self,
        conn: &mut PgConnection,
        uri: &str,
        did: &str,
    ) -> impl Future<Output = Result<bool, sqlx::Error>> + Send;

    /// Whether the rule holds for a read of the record `uri` (by `did`)
    /// sent to `host` at `sent_at` ([`Judgment::holds`]).
    fn may_be_applied(
        &self,
        conn: &mut PgConnection,
        host: &Url,
        uri: &str,
        did: &str,
        sent_at: DateTime<Utc>,
    ) -> impl Future<Output = Result<bool, sqlx::Error>> + Send {
        async move {
            Ok(self
                .judge(conn, host, Covered::Record { uri, did }, sent_at)
                .await?
                .holds())
        }
    }
}

/// The production rule.
#[derive(Debug, Clone)]
pub struct OwnTakedownRule {
    targets: Vec<PdsTarget>,
    settle: TimeDelta,
    public_labeler: String,
    restore_grace: TimeDelta,
}

impl OwnTakedownRule {
    /// The rule over `targets`, with the settle margin, the primary pair's
    /// DIDs and prism's restore grace. (The label rules read every identity
    /// of the instance, so the twin's DID is not needed.)
    pub fn new(
        targets: Vec<PdsTarget>,
        reversal_settle_secs: u32,
        public_labeler: &str,
        _kryphocron_labeler: &str,
        restore_grace_hours: u32,
    ) -> Self {
        Self {
            targets,
            settle: TimeDelta::seconds(i64::from(reversal_settle_secs)),
            public_labeler: public_labeler.to_owned(),
            restore_grace: TimeDelta::hours(i64::from(restore_grace_hours)),
        }
    }

    /// The rule as configured: `[[enforcement.pds]]`, `[enforcement]
    /// reversal_settle_secs`, both labelers and `[prism]
    /// restore_grace_hours`.
    pub fn from_config(config: &Config) -> Self {
        Self::new(
            config.enforcement.pds.clone(),
            config.enforcement.reversal_settle_secs,
            config.service.did.as_str(),
            config.kryphocron_labeler.did.as_str(),
            config.prism.restore_grace_hours,
        )
    }

    /// The public labeler's DID (a DID's labels are its).
    pub fn public_labeler(&self) -> &str {
        &self.public_labeler
    }

    /// The host's normalized URL and every identity of a configured target
    /// one of whose identities is that URL: what a row's stored
    /// `target_url` or `target_did` is matched against.
    pub fn host_identities(&self, host: &Url) -> Vec<String> {
        let h = normalize_url(host.as_str()).map_or_else(
            |_| host.as_str().trim_end_matches('/').to_owned(),
            |n| n.as_str().to_owned(),
        );
        let mut out = vec![h.clone()];
        for t in &self.targets {
            if t.identities().any(|i| i.url.as_str() == h) {
                for i in t.identities() {
                    out.push(i.url.as_str().to_owned());
                    out.push(i.did.as_str().to_owned());
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// cairn's `!takedown` label rows on `uri` and on `did`, from **every**
    /// identity of the instance (these rules ask what cairn as
    /// a whole may have caused at prism; the `label` table holds only
    /// cairn's own identities' rows, and with the primary pair alone the
    /// rows are exactly the routed labeler's), oldest first per label, with
    /// their times (database clock).
    async fn takedown_rows(
        &self,
        conn: &mut PgConnection,
        uri: &str,
        did: &str,
    ) -> Result<Vec<LabelRow>, sqlx::Error> {
        sqlx::query_as(
            "SELECT src, uri, cid, neg, cts::timestamptz FROM label
             WHERE val = $3 AND ((left(uri, 512) = left($1, 512) AND cairn_key_digest(uri) = cairn_key_digest($1) AND uri = $1)
                    OR (left(uri, 512) = left($2, 512) AND cairn_key_digest(uri) = cairn_key_digest($2) AND uri = $2))
             ORDER BY src, uri, cid, id",
        )
        .bind(uri)
        .bind(did)
        .bind(TAKEDOWN)
        .fetch_all(conn)
        .await
    }

    /// Whether cairn's `!takedown` label on `uri` or its DID is active now
    /// (not negated; a pending negation still counts as active): the E5
    /// re-read is not attempted.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn takedown_label_active(
        &self,
        conn: &mut PgConnection,
        uri: &str,
        did: &str,
    ) -> Result<bool, sqlx::Error> {
        let rows = self.takedown_rows(conn, uri, did).await?;
        Ok(intervals(&rows, TimeDelta::zero(), None, DateTime::<Utc>::MAX_UTC).any_open)
    }

    /// Whether cairn's `!takedown` label on `uri` (its labeler), and on
    /// `did` (the public labeler), is active now, each on its own: what
    /// governs takedown re-reads where no outbox row was written.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn takedown_labels_active(
        &self,
        conn: &mut PgConnection,
        uri: &str,
        did: &str,
    ) -> Result<(bool, bool), sqlx::Error> {
        let (on_uri, on_did): (Vec<LabelRow>, Vec<LabelRow>) = self
            .takedown_rows(conn, uri, did)
            .await?
            .into_iter()
            .partition(|r| r.1 == uri);
        let open = |rows: &[LabelRow]| {
            intervals(rows, TimeDelta::zero(), None, DateTime::<Utc>::MAX_UTC).any_open
        };
        Ok((open(&on_uri), open(&on_did)))
    }

    /// The E5 re-read episode's **paused time** since `since`: the length of
    /// the union of the intervals during
    /// which an active `!takedown` on the URI or its DID existed, from its
    /// label row to its negation's row (still open while not negated), each
    /// extended to the negation plus `restore_grace_hours`, or to
    /// `e5_served_at` when that is after the negation and earlier; counted
    /// up to now (database clock).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn paused_time(
        &self,
        conn: &mut PgConnection,
        uri: &str,
        did: &str,
        since: DateTime<Utc>,
    ) -> Result<TimeDelta, sqlx::Error> {
        let rows = self.takedown_rows(conn, uri, did).await?;
        let (served, now): (Option<DateTime<Utc>>, DateTime<Utc>) = sqlx::query_as(
            "SELECT (SELECT e5_served_at FROM subject_record_state WHERE uri = $1),
                    clock_timestamp()",
        )
        .bind(uri)
        .fetch_one(conn)
        .await?;
        let spans = intervals(&rows, self.restore_grace, served, now).spans;
        Ok(union_length(&spans, since, now))
    }

    /// Whether `sent_at` is in the restore window and a host with
    /// `identities` is in the restore target set.
    async fn in_window(
        conn: &mut PgConnection,
        identities: &[String],
        sent_at: DateTime<Utc>,
    ) -> Result<bool, sqlx::Error> {
        let restore_at: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT (value #>> '{}')::timestamptz FROM service_state WHERE key = $1",
        )
        .bind(RESTORE_AT_KEY)
        .fetch_optional(&mut *conn)
        .await?
        .flatten();
        let Some(restore_at) = restore_at else {
            return Ok(false);
        };
        if sent_at >= restore_at + RESTORE_WINDOW {
            return Ok(false);
        }
        sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM jsonb_array_elements(coalesce(
                     (SELECT CASE WHEN jsonb_typeof(value) = 'array' THEN value END
                      FROM service_state WHERE key = $2), '[]'::jsonb)) e
                 WHERE e->>'url' = ANY($1) OR e->>'did' = ANY($1))
             OR EXISTS (
                 SELECT 1 FROM enforcement_outbox
                 WHERE target_url = ANY($1) OR target_did = ANY($1))",
        )
        .bind(identities)
        .bind(RESTORE_TARGETS_KEY)
        .fetch_one(conn)
        .await
    }
}

impl OwnTakedownCheck for OwnTakedownRule {
    async fn judge(
        &self,
        conn: &mut PgConnection,
        host: &Url,
        covered: Covered<'_>,
        sent_at: DateTime<Utc>,
    ) -> Result<Judgment, sqlx::Error> {
        let identities = self.host_identities(host);
        let (uri, cid) = match covered {
            Covered::Record { uri, .. } => (Some(uri), None),
            Covered::Blob { cid, .. } => (None, Some(cid)),
            Covered::Account { .. } => (None, None),
        };
        let confirmed_since = sent_at - self.settle;
        let (account_row, subject_row): (bool, bool) = sqlx::query_as(
            "SELECT coalesce(bool_or(kind = 'account'), false),
                    coalesce(bool_or(kind <> 'account'), false)
             FROM enforcement_outbox
             WHERE (target_url = ANY($1) OR target_did = ANY($1))
               AND target_kind = 'pds'
               AND ((kind = 'account' AND did = $2)
                    OR (kind = 'record' AND left(uri, 512) = left($3, 512)
                        AND cairn_key_digest(uri) = cairn_key_digest($3) AND uri = $3)
                    OR (kind = 'blob' AND did = $2 AND blob_cid = $4))
               AND (applied OR pushed_applied OR pushed_generation < generation
                    OR uncertain_until <> '-infinity' OR dead OR reconcile_failed
                    OR pushed_confirmed_at >= $5)",
        )
        .bind(&identities)
        .bind(covered.did())
        .bind(uri)
        .bind(cid)
        .bind(confirmed_since)
        .fetch_one(&mut *conn)
        .await?;
        let window = Self::in_window(conn, &identities, sent_at).await?;
        Ok(Judgment {
            subject_row,
            account_row,
            window,
        })
    }

    async fn under_prism_takedown(
        &self,
        conn: &mut PgConnection,
        uri: &str,
        did: &str,
    ) -> Result<bool, sqlx::Error> {
        // Every identity of the instance.
        let grace_secs = self.restore_grace.num_seconds();
        sqlx::query_scalar::<_, bool>(&format!(
            "WITH now AS (SELECT clock_timestamp() AS t),
             served AS (SELECT e5_served_at FROM subject_record_state WHERE uri = $1),
             latest AS (
                 SELECT DISTINCT ON (src, uri, cid) neg, cts, exp
                 FROM label
                 WHERE val = $3 AND ((left(uri, 512) = left($1, 512) AND cairn_key_digest(uri) = cairn_key_digest($1) AND uri = $1)
                    OR (left(uri, 512) = left($2, 512) AND cairn_key_digest(uri) = cairn_key_digest($2) AND uri = $2))
                 ORDER BY src, uri, cid, id DESC)
             SELECT EXISTS (
                 SELECT 1 FROM latest, now
                 WHERE (NOT neg AND (exp IS NULL OR {} > now.t))
                    OR (neg
                        AND cts::timestamptz + $4 * interval '1 second' > now.t
                        AND NOT coalesce(
                            (SELECT e5_served_at FROM served) > cts::timestamptz, false)))",
            crate::model::labels::store::exp_time_sql("exp")
        ))
        .bind(uri)
        .bind(did)
        .bind(TAKEDOWN)
        .bind(grace_secs)
        .fetch_one(conn)
        .await
    }
}

/// One label row: `(src, uri, cid, neg, time)`.
type LabelRow = (String, String, String, bool, DateTime<Utc>);

/// The takedown intervals of a set of label rows.
#[derive(Debug, Default, PartialEq, Eq)]
struct Intervals {
    /// `(from, to)` per interval: from a label row to its negation's row
    /// extended by `grace` (cut at `served` when that falls after the
    /// negation and earlier), or to `now` while not negated.
    spans: Vec<(DateTime<Utc>, DateTime<Utc>)>,
    /// Some label is not negated.
    any_open: bool,
}

/// The intervals of `rows`, ordered by label (`src`, `uri`, `cid`) and then
/// by row id: a label row opens an interval, its negation closes it, and a
/// later label row opens a new one.
fn intervals(
    rows: &[LabelRow],
    grace: TimeDelta,
    served: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Intervals {
    let mut out = Intervals::default();
    let mut i = 0;
    while i < rows.len() {
        let key = (&rows[i].0, &rows[i].1, &rows[i].2);
        let mut open: Option<DateTime<Utc>> = None;
        while i < rows.len() && (&rows[i].0, &rows[i].1, &rows[i].2) == key {
            let (.., neg, at) = &rows[i];
            match (open, *neg) {
                (None, false) => open = Some(*at),
                (Some(from), true) => {
                    let mut to = *at + grace;
                    if let Some(s) = served
                        && s > *at
                        && s < to
                    {
                        to = s;
                    }
                    out.spans.push((from, to));
                    open = None;
                }
                _ => {}
            }
            i += 1;
        }
        if let Some(from) = open {
            out.any_open = true;
            out.spans.push((from, now));
        }
    }
    out
}

/// The length of the union of `spans`, each cut to `[since, now]`.
fn union_length(
    spans: &[(DateTime<Utc>, DateTime<Utc>)],
    since: DateTime<Utc>,
    now: DateTime<Utc>,
) -> TimeDelta {
    let mut cut: Vec<_> = spans
        .iter()
        .map(|&(a, b)| (a.max(since), b.min(now)))
        .filter(|(a, b)| a < b)
        .collect();
    cut.sort();
    let mut total = TimeDelta::zero();
    let mut current: Option<(DateTime<Utc>, DateTime<Utc>)> = None;
    for (a, b) in cut {
        current = match current {
            Some((ca, cb)) if a <= cb => Some((ca, cb.max(b))),
            Some((ca, cb)) => {
                total += cb - ca;
                Some((a, b))
            }
            None => Some((a, b)),
        };
    }
    if let Some((a, b)) = current {
        total += b - a;
    }
    total
}

#[cfg(test)]
mod tests;
