//! A labels-only labeler's labels and why they are held (`label_holding`).
//!
//! A labels-only labeler's label is written by a **source**: the team by
//! hand (`manual`). The set has room for user requests and rules
//! (`request:<id>`, `rule:<id>`), sources no code writes.
//! Per `(labeler, subject, value)` a `label_holding` row keeps
//! the set of sources that want the label and a `suppressed` flag. The label
//! is **in force** while the set is not empty, the row is not suppressed and
//! the labeler's `labels_suppressed` is not set; cairn writes the label when
//! that becomes true and negates it when it becomes false. Adding a source to
//! a label already in force writes nothing.
//!
//! - **Apply by hand** adds `manual` and clears `suppressed`, with an
//!   optional expiry in whole hours kept on the holding (`manual_exp`): the
//!   label itself never carries `exp`. At that time the timed reverser's
//!   tick takes `manual` out of the set ([`expire_due`]), which negates only
//!   if nothing else wants the label.
//! - **Remove by hand** drops only `manual`, sets `suppressed` and negates;
//!   every other source stays. **Restore** clears `suppressed`, so the label
//!   is written again at once if any source remains.
//!
//! **One transaction per write**: the holding row (`FOR UPDATE`), then the
//! chain-tip lock, then the `label` row and its `label_action` audit link,
//! so holding writers and moderation events cannot deadlock and
//! label ids become visible in id order.
//!
//! **Subjects** are a DID (any account, member or not, in every mode) or an
//! `app.bsky.*` record URI; anything else, `tools.kryphocron.*` and
//! `app.nearhorizon.*` included, is `400 SubjectOutOfScope`. Values are the
//! labeler's active definitions, never a `!` value.
//!
//! **Not moderation**: no event, status row, tracking, reveal basis or
//! notification is written, and only a labels-only labeler's labels are
//! written here (a moderation labeler's go through its events).
//!
//! **An Umbrae labeler** has no identity: nothing is routed, and each label
//! is one of its own `tools.umbrae.label` records, never a `label` row,
//! whose `seq` is the `label_action` row's `label_id`. An apply writes a
//! record whenever the value is in force after it (a re-apply with another
//! audience then takes effect), restricted to the audience chosen; a remove
//! or an expiry writes a negation as for any labeler, and every record
//! written is audited. Restore is refused (`400 InvalidRequest`): the holding
//! keeps no audience, so a restored label would lose its own.

use chrono::{DateTime, TimeDelta, Utc};
use proto_blue::syntax::{AtUri, Did};
use sqlx::{PgConnection, PgPool};

use super::identity::{Labelers, RouteError};
use super::store::{self, LabelError, StoredLabel};
use crate::db::audit::{self, NewLabelAction};
use crate::db::txn::{OrderedTx, TxError};

/// The team's own source.
pub const MANUAL: &str = "manual";

/// The `label_action` actor of a manual expiry (the timed reverser's tick).
pub const EXPIRY_ACTOR: &str = "expiry";

/// The longest manual expiry, in hours (ten years).
pub const MAX_EXP_HOURS: u32 = 87_600;

/// How many due manual expiries one tick handles.
pub const EXPIRY_BATCH: i64 = 500;

/// The collection prefix a labels-only labeler may label.
pub const RECORD_PREFIX: &str = "app.bsky.";

/// The refusal of a subject a labels-only labeler may not label.
pub const OUT_OF_SCOPE: &str = "a labels-only labeler labels accounts and app.bsky.* records only";

/// A labels-only label subject: a DID, or an `app.bsky.*` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldSubject {
    /// The account, or the record's author.
    pub did: String,
    /// The record URI; `None` for an account.
    pub uri: Option<String>,
}

impl HoldSubject {
    /// Parse a DID or an `at://` record URI.
    ///
    /// # Errors
    ///
    /// [`HoldError::BadSubject`] for neither; [`HoldError::OutOfScope`] for a
    /// record outside `app.bsky.*`.
    pub fn parse(s: &str) -> Result<Self, HoldError> {
        let s = s.trim();
        if s.starts_with("at://") {
            let parsed = AtUri::new(s).map_err(|_| HoldError::BadSubject)?;
            if parsed.fragment().is_some() {
                return Err(HoldError::BadSubject);
            }
            let did = Did::new(parsed.authority()).map_err(|_| HoldError::BadSubject)?;
            let (Some(collection), Some(rkey)) = (parsed.collection(), parsed.rkey()) else {
                return Err(HoldError::BadSubject);
            };
            if !collection.starts_with(RECORD_PREFIX) {
                return Err(HoldError::OutOfScope);
            }
            let did = did.as_str().to_owned();
            return Ok(Self {
                uri: Some(format!("at://{did}/{collection}/{rkey}")),
                did,
            });
        }
        let did = Did::new(s).map_err(|_| HoldError::BadSubject)?;
        Ok(Self {
            did: did.as_str().to_owned(),
            uri: None,
        })
    }

    /// The label's `uri`: the record URI, else the DID.
    pub fn label_uri(&self) -> &str {
        self.uri.as_deref().unwrap_or(&self.did)
    }
}

/// Why a labels-only write was refused or failed. Nothing was written.
#[derive(Debug, thiserror::Error)]
pub enum HoldError {
    /// Not a DID or a record URI.
    #[error("the subject must be a DID or an at:// record URI")]
    BadSubject,
    /// A subject this labeler may not label.
    #[error("{OUT_OF_SCOPE}")]
    OutOfScope,
    /// No such labeler, or not a labels-only one.
    #[error("this is not a labels-only labeler")]
    NotLabelsOnly,
    /// The labeler is not active (apply and restore only).
    #[error("this labeler is not active")]
    NotActive,
    /// Not one of the labeler's active definitions (a `!` value included).
    #[error("the label value is not one of this labeler's definitions")]
    UnknownValue,
    /// An expiry outside 1..=[`MAX_EXP_HOURS`].
    #[error("the expiry must be between 1 and {MAX_EXP_HOURS} hours")]
    BadExpiry,
    /// Remove or restore of a value the subject has no holding for.
    #[error("this subject holds no such label")]
    NotHeld,
    /// Restore on an Umbrae labeler (the holding keeps no audience).
    #[error("an Umbrae labeler's label is applied again, not restored")]
    UmbraeRestore,
    /// An audience that is not one of the Umbrae labeler's live audiences, or
    /// any audience on a public labeler.
    #[error("the audience is not one of this labeler's audiences")]
    UnknownAudience,
    /// The labeler has no identity for the subject, or its keys are not
    /// loaded.
    #[error(transparent)]
    Route(#[from] RouteError),
    /// The write failed (signing, lock order, database, unable to sign).
    #[error(transparent)]
    Label(#[from] LabelError),
}

impl From<sqlx::Error> for HoldError {
    fn from(e: sqlx::Error) -> Self {
        Self::Label(e.into())
    }
}

impl From<TxError> for HoldError {
    fn from(e: TxError) -> Self {
        Self::Label(e.into())
    }
}

impl HoldError {
    /// Whether the caller's request is at fault (a `400`-class refusal),
    /// rather than the service.
    pub fn is_refusal(&self) -> bool {
        !matches!(self, Self::Label(_) | Self::Route(RouteError::Unavailable))
    }
}

/// One holding, as the Labels screen shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holding {
    /// The label value.
    pub identifier: String,
    /// The sources that want it.
    pub sources: Vec<String>,
    /// When `manual` leaves the set, if it carries an expiry.
    pub manual_exp: Option<DateTime<Utc>>,
    /// Removed by hand.
    pub suppressed: bool,
    /// The label is in force.
    pub in_force: bool,
}

/// `id, sources, manual_exp, suppressed`.
type HoldingRow = (i64, Vec<String>, Option<DateTime<Utc>>, bool);

/// `identifier, sources, manual_exp, suppressed, labels_suppressed`.
type ShownRow = (String, Vec<String>, Option<DateTime<Utc>>, bool, bool);

fn in_force(sources: &[String], suppressed: bool, labeler_suppressed: bool) -> bool {
    !sources.is_empty() && !suppressed && !labeler_suppressed
}

/// What a write does to a holding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    /// Add `manual`, clear `suppressed`, set (or clear) the expiry.
    Apply { hours: Option<u32> },
    /// Drop `manual`, set `suppressed`.
    Remove,
    /// Clear `suppressed`.
    Restore,
    /// Drop `manual` when its expiry is due.
    Expire,
}

/// What a write did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// The holding after the write.
    pub holding: Holding,
    /// The label row written, when the label came into or went out of
    /// force (`None` on an Umbrae labeler, which writes no `label` row).
    pub label: Option<StoredLabel>,
    /// On an Umbrae labeler, the `seq` of the label record written, when one
    /// was.
    pub umbrae_seq: Option<i64>,
}

/// Apply `value` to `subject` by hand as labeler `labeler_id`, for the member
/// `actor`, with an optional expiry in whole hours.
///
/// # Errors
///
/// Any [`HoldError`]; nothing is written.
pub async fn apply(
    pool: &PgPool,
    labelers: &Labelers,
    labeler_id: i64,
    subject: &HoldSubject,
    value: &str,
    hours: Option<u32>,
    actor: &str,
) -> Result<Written, HoldError> {
    apply_to(
        pool, labelers, labeler_id, subject, value, hours, None, actor,
    )
    .await
}

/// [`apply`], on an Umbrae labeler restricted to `audience` (one of its live
/// audiences) when given; a public labeler takes no audience.
///
/// # Errors
///
/// Any [`HoldError`]; nothing is written.
#[allow(clippy::too_many_arguments)]
pub async fn apply_to(
    pool: &PgPool,
    labelers: &Labelers,
    labeler_id: i64,
    subject: &HoldSubject,
    value: &str,
    hours: Option<u32>,
    audience: Option<&str>,
    actor: &str,
) -> Result<Written, HoldError> {
    if hours.is_some_and(|h| h == 0 || h > MAX_EXP_HOURS) {
        return Err(HoldError::BadExpiry);
    }
    write(
        pool,
        labelers,
        labeler_id,
        subject,
        value,
        Op::Apply { hours },
        audience,
        actor,
    )
    .await?
    .ok_or(HoldError::NotHeld)
}

/// Remove `value` from `subject` by hand (drops `manual`, suppresses).
///
/// # Errors
///
/// Any [`HoldError`]; nothing is written.
pub async fn remove(
    pool: &PgPool,
    labelers: &Labelers,
    labeler_id: i64,
    subject: &HoldSubject,
    value: &str,
    actor: &str,
) -> Result<Written, HoldError> {
    write(
        pool,
        labelers,
        labeler_id,
        subject,
        value,
        Op::Remove,
        None,
        actor,
    )
    .await?
    .ok_or(HoldError::NotHeld)
}

/// Restore `value` on `subject` (clears `suppressed`).
///
/// # Errors
///
/// Any [`HoldError`]; nothing is written.
pub async fn restore(
    pool: &PgPool,
    labelers: &Labelers,
    labeler_id: i64,
    subject: &HoldSubject,
    value: &str,
    actor: &str,
) -> Result<Written, HoldError> {
    write(
        pool,
        labelers,
        labeler_id,
        subject,
        value,
        Op::Restore,
        None,
        actor,
    )
    .await?
    .ok_or(HoldError::NotHeld)
}

/// The one write path. `None` when the holding does not exist (remove,
/// restore, expire).
#[allow(clippy::too_many_arguments)]
async fn write(
    pool: &PgPool,
    labelers: &Labelers,
    labeler_id: i64,
    subject: &HoldSubject,
    value: &str,
    op: Op,
    audience: Option<&str>,
    actor: &str,
) -> Result<Option<Written>, HoldError> {
    if value.starts_with('!') {
        return Err(HoldError::UnknownValue);
    }
    let uri = subject.label_uri();
    // Routing first, before any read or lock. An Umbrae labeler routes
    // nowhere: its labels are its own records.
    let umbrae = labelers.umbrae_id(labeler_id);
    match &umbrae {
        None => {
            labelers.route_uri(labeler_id, uri)?;
            if audience.is_some() {
                return Err(HoldError::UnknownAudience);
            }
        }
        Some(_) if op == Op::Restore => return Err(HoldError::UmbraeRestore),
        Some(_) => {}
    }
    let mut tx = OrderedTx::begin(pool).await?;
    let labeler: Option<(String, String, bool, Option<String>)> = sqlx::query_as(
        "SELECT kind, state, labels_suppressed, umbrae_id FROM labeler WHERE id = $1",
    )
    .bind(labeler_id)
    .fetch_optional(tx.conn())
    .await?;
    let Some((kind, state, labeler_suppressed, stored_umbrae)) = labeler else {
        return Err(HoldError::NotLabelsOnly);
    };
    // The retirement's "negate every label in force" reads `label`, which
    // holds no Umbrae label, so it is not an Umbrae labeler's option: its
    // labels are its records alone.
    let labeler_suppressed = labeler_suppressed && stored_umbrae.is_none();
    // The row and the routing labelers agree, or nothing is written (an
    // Umbrae labeler's label is never written as a public one).
    if kind != "labels_only" || stored_umbrae != umbrae {
        return Err(HoldError::NotLabelsOnly);
    }
    if matches!(op, Op::Apply { .. } | Op::Restore) && state != "active" {
        return Err(HoldError::NotActive);
    }
    if let Op::Apply { .. } = op {
        // A removed definition never gains a source.
        let defined: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM label_definition
                            WHERE labeler_id = $1 AND identifier = $2 AND state = 'active')",
        )
        .bind(labeler_id)
        .bind(value)
        .fetch_one(tx.conn())
        .await?;
        if !defined {
            return Err(HoldError::UnknownValue);
        }
        sqlx::query(
            "INSERT INTO label_holding (labeler_id, subject_did, subject_uri, identifier)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (labeler_id, subject_did, (coalesce(subject_uri, '')), identifier)
             DO NOTHING",
        )
        .bind(labeler_id)
        .bind(&subject.did)
        .bind(&subject.uri)
        .bind(value)
        .execute(tx.conn())
        .await?;
    }
    // The holding row first, then the chain-tip lock.
    let row: Option<HoldingRow> = sqlx::query_as(
        "SELECT id, sources, manual_exp, suppressed FROM label_holding
         WHERE labeler_id = $1 AND subject_did = $2
           AND coalesce(subject_uri, '') = coalesce($3, '') AND identifier = $4
         FOR UPDATE",
    )
    .bind(labeler_id)
    .bind(&subject.did)
    .bind(&subject.uri)
    .bind(value)
    .fetch_optional(tx.conn())
    .await?;
    let Some((id, mut sources, mut manual_exp, mut suppressed)) = row else {
        tx.rollback().await?;
        return Ok(None);
    };
    tx.lock_chain_tip().await?;
    let now = tx.db_now().await?;
    let before = in_force(&sources, suppressed, labeler_suppressed);
    let drop_manual = |sources: &mut Vec<String>| sources.retain(|s| s != MANUAL);
    match op {
        Op::Apply { hours } => {
            suppressed = false;
            if !sources.iter().any(|s| s == MANUAL) {
                sources.push(MANUAL.to_owned());
            }
            manual_exp = hours.map(|h| now + TimeDelta::hours(i64::from(h)));
        }
        Op::Remove => {
            drop_manual(&mut sources);
            manual_exp = None;
            suppressed = true;
        }
        Op::Restore => suppressed = false,
        Op::Expire => {
            if manual_exp.is_none_or(|e| e > now) {
                tx.rollback().await?;
                return Ok(None);
            }
            drop_manual(&mut sources);
            manual_exp = None;
        }
    }
    sqlx::query(
        "UPDATE label_holding SET sources = $2, manual_exp = $3, suppressed = $4 WHERE id = $1",
    )
    .bind(id)
    .bind(&sources)
    .bind(manual_exp)
    .bind(suppressed)
    .execute(tx.conn())
    .await?;
    let after = in_force(&sources, suppressed, labeler_suppressed);
    let action = |label_id: i64| NewLabelAction {
        labeler_id,
        subject_did: subject.did.clone(),
        subject_uri: subject.uri.clone(),
        identifier: value.to_owned(),
        neg: !after,
        exp: if after { manual_exp } else { None },
        source: MANUAL.to_owned(),
        actor: actor.to_owned(),
        label_id,
    };
    let mut umbrae_seq = None;
    let label = match &umbrae {
        // An apply writes whenever the value is in force after it, so a
        // re-apply with another audience takes effect.
        Some(id) => {
            let writes = match op {
                Op::Apply { .. } => after,
                Op::Remove | Op::Restore | Op::Expire => before != after,
            };
            if writes {
                let audience = audience.filter(|_| after);
                if let Some(a) = audience {
                    let conn = tx.after_chain_tip().map_err(TxError::from)?;
                    if !crate::model::labeler::umbrae_gate::audience_live(conn, labeler_id, a)
                        .await?
                    {
                        tx.rollback().await?;
                        return Err(HoldError::UnknownAudience);
                    }
                }
                let seq = crate::model::labeler::umbrae_gate::write_label(
                    &mut tx, labeler_id, id, uri, value, !after, now, audience,
                )
                .await?;
                audit::append_label_action(&mut tx, &action(seq)).await?;
                umbrae_seq = Some(seq);
            }
            None
        }
        None if before == after => None,
        None => {
            let identity = labelers.route_uri(labeler_id, uri)?;
            let l =
                store::write_plain(&mut tx, identity.labeler(), uri, value, !after, now).await?;
            audit::append_label_action(&mut tx, &action(l.id)).await?;
            Some(l)
        }
    };
    tx.commit().await?;
    let wrote = label
        .as_ref()
        .map(|l| l.label.neg)
        .or(umbrae_seq.map(|_| !after))
        .map(|neg| if neg { "negation" } else { "label" });
    if umbrae.is_some() {
        // An Umbrae labeler's line: DEBUG, its numeric id only.
        tracing::debug!(event = "labels_only_write", labeler_id, op = ?op, wrote);
    } else {
        tracing::info!(
            event = "labels_only_write",
            labeler_id,
            uri,
            value,
            op = ?op,
            wrote,
        );
    }
    Ok(Some(Written {
        holding: Holding {
            identifier: value.to_owned(),
            sources,
            manual_exp,
            suppressed,
            in_force: after,
        },
        label,
        umbrae_seq,
    }))
}

/// A due holding: its labeler, subject (DID and URI), value, expiry and id.
type DueRow = (i64, String, Option<String>, String, DateTime<Utc>, i64);

/// The timed step (the timed reverser's tick): take `manual` out of every
/// holding whose manual expiry is due, each in its own transaction, at most
/// [`EXPIRY_BATCH`] per tick. Returns how many were expired; one failure is
/// logged and leaves it due, and is read past, so it holds up no other.
///
/// # Errors
///
/// A database error reading the due holdings.
pub async fn expire_due(pool: &PgPool, labelers: &Labelers) -> Result<usize, sqlx::Error> {
    let batch = usize::try_from(EXPIRY_BATCH).unwrap_or(usize::MAX);
    let mut n = 0;
    let mut after: (Option<DateTime<Utc>>, i64) = (None, 0);
    while n < batch {
        let due: Vec<DueRow> = sqlx::query_as(
            "SELECT labeler_id, subject_did, subject_uri, identifier, manual_exp, id
         FROM label_holding
         WHERE manual_exp <= clock_timestamp()
           AND (manual_exp, id) > (coalesce($2, '-infinity'::timestamptz), $3)
         ORDER BY manual_exp, id LIMIT $1",
        )
        .bind(EXPIRY_BATCH)
        .bind(after.0)
        .bind(after.1)
        .fetch_all(pool)
        .await?;
        let Some(last) = due.last() else {
            break;
        };
        after = (Some(last.4), last.5);
        for (labeler_id, did, uri, value, _, _) in due {
            let subject = HoldSubject { did, uri };
            match write(
                pool,
                labelers,
                labeler_id,
                &subject,
                &value,
                Op::Expire,
                None,
                EXPIRY_ACTOR,
            )
            .await
            {
                Ok(Some(_)) => n += 1,
                Ok(None) => {}
                Err(e) if labelers.umbrae_id(labeler_id).is_some() => {
                    tracing::debug!(event = "labels_only_expiry_failed", labeler_id, error = %e);
                }
                Err(e) => tracing::warn!(
                    event = "labels_only_expiry_failed",
                    labeler_id,
                    uri = subject.label_uri(),
                    value,
                    error = %e
                ),
            }
        }
    }
    Ok(n)
}

/// `subject`'s holdings on labeler `labeler_id`, by value.
///
/// # Errors
///
/// A database error.
pub async fn holdings(
    conn: &mut PgConnection,
    labeler_id: i64,
    subject: &HoldSubject,
) -> Result<Vec<Holding>, sqlx::Error> {
    let rows: Vec<ShownRow> = sqlx::query_as(
        "SELECT h.identifier, h.sources, h.manual_exp, h.suppressed, l.labels_suppressed
         FROM label_holding h JOIN labeler l ON l.id = h.labeler_id
         WHERE h.labeler_id = $1 AND h.subject_did = $2
           AND coalesce(h.subject_uri, '') = coalesce($3, '')
         ORDER BY h.identifier",
    )
    .bind(labeler_id)
    .bind(&subject.did)
    .bind(&subject.uri)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(identifier, sources, manual_exp, suppressed, labeler_suppressed)| Holding {
                in_force: in_force(&sources, suppressed, labeler_suppressed),
                identifier,
                sources,
                manual_exp,
                suppressed,
            },
        )
        .collect())
}

#[cfg(test)]
#[path = "holding_tests.rs"]
mod tests;
