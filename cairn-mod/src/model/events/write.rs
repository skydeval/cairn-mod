//! The event-write step, inside the caller's
//! [`OrderedTx`].
//!
//! [`write_event`] takes, in cairn's lock order (the numbered steps of
//! [`OrderedTx`]'s module):
//!
//! 1. step 2, the DID's `tracked_account` row: created if absent (`INSERT …
//!    ON CONFLICT DO NOTHING`), locked `FOR UPDATE`, and its `purging_at` /
//!    `purged_at` marks cleared with one conditional update (an event
//!    tracks the DID again);
//! 2. step 5, the chain-tip lock;
//!
//! then reads the one clock (the event's `created_at`), reads the
//! subject's status row, runs the checks that need it (takedown on a
//! taken-down subject, reverse on one that is not, `externalId`), appends the
//! event at the audit-chain tip, upserts the folded status row, and runs
//! the moderation-event producer (`inbox_notification`, which replaced
//! `author_notification`).
//!
//! A record event's caller takes the per-URI lock (step 1) and stores its
//! versions before calling this. Labels and outbox rows are written by the
//! caller after it returns, in the same transaction. On any error the
//! caller rolls the transaction back (dropping it does), so a refused event
//! writes no row.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;

use super::fold::{ReviewState, Status, fold};
use super::{Event, EventType};
use crate::db::audit::{self, NewEvent};
use crate::db::txn::{LockOrderError, OrderedTx, RowLock, Step, TxError};
use crate::error::XrpcError;
use crate::model::age_assurance;
use crate::model::inbox::producer;
use crate::model::subject::{StatusKey, Subject, sql};

/// An event written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// The `moderation_event` id.
    pub event_id: i64,
    /// Its `created_at`: the transaction's one clock read.
    pub created_at: DateTime<Utc>,
    /// The folded status row, as stored.
    pub status: Status,
    /// Whether an inbox notification (action or standing) was written.
    pub notified: bool,
}

/// Why an event was not written. The caller rolls back.
#[derive(Debug, thiserror::Error)]
pub enum EventError {
    /// Refused, with the XRPC answer for the caller.
    #[error("{0}")]
    Refused(XrpcError),
    /// A lock-order or database failure.
    #[error(transparent)]
    Tx(#[from] TxError),
}

impl From<sqlx::Error> for EventError {
    fn from(e: sqlx::Error) -> Self {
        Self::Tx(TxError::Db(e))
    }
}

impl From<LockOrderError> for EventError {
    fn from(e: LockOrderError) -> Self {
        Self::Tx(TxError::Order(e))
    }
}

impl From<XrpcError> for EventError {
    fn from(e: XrpcError) -> Self {
        Self::Refused(e)
    }
}

const STATUS_COLUMNS: &str = "did, record_path, convo_id, record_cid, blob_cids, review_state, comment, \
     mute_until, suspend_until, last_reviewed_by, last_reviewed_at, last_reported_at, \
     last_appealed_at, takendown, appealed, tags, created_at, updated_at, mute_reporting_until, \
     priority_score, age_assurance_state, age_assurance_updated_by";

#[derive(sqlx::FromRow)]
struct StatusRow {
    #[sqlx(flatten)]
    key: StatusKey,
    record_cid: Option<String>,
    blob_cids: Vec<String>,
    review_state: String,
    comment: Option<String>,
    mute_until: Option<DateTime<Utc>>,
    suspend_until: Option<DateTime<Utc>>,
    last_reviewed_by: Option<String>,
    last_reviewed_at: Option<DateTime<Utc>>,
    last_reported_at: Option<DateTime<Utc>>,
    last_appealed_at: Option<DateTime<Utc>>,
    takendown: bool,
    appealed: Option<bool>,
    tags: Vec<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    mute_reporting_until: Option<DateTime<Utc>>,
    priority_score: i32,
    age_assurance_state: String,
    age_assurance_updated_by: Option<String>,
}

fn from_row(r: StatusRow) -> Result<Status, sqlx::Error> {
    let review_state = ReviewState::parse(&r.review_state)
        .ok_or_else(|| sqlx::Error::Decode("unknown review_state".into()))?;
    Ok(Status {
        key: r.key,
        record_cid: r.record_cid,
        blob_cids: r.blob_cids,
        review_state,
        comment: r.comment,
        mute_until: r.mute_until,
        suspend_until: r.suspend_until,
        last_reviewed_by: r.last_reviewed_by,
        last_reviewed_at: r.last_reviewed_at,
        last_reported_at: r.last_reported_at,
        last_appealed_at: r.last_appealed_at,
        takendown: r.takendown,
        appealed: r.appealed,
        tags: r.tags,
        created_at: r.created_at,
        updated_at: r.updated_at,
        mute_reporting_until: r.mute_reporting_until,
        priority_score: r.priority_score,
        age_assurance_state: r.age_assurance_state,
        age_assurance_updated_by: r.age_assurance_updated_by,
    })
}

/// Whether `did`'s reporting is muted at `now` on labeler `labeler_id`:
/// its account row's `mute_reporting_until` is later.
///
/// # Errors
///
/// A database error.
pub async fn reporting_muted(
    conn: &mut PgConnection,
    labeler_id: i64,
    did: &str,
    now: DateTime<Utc>,
) -> Result<bool, sqlx::Error> {
    let muted: Option<bool> = sqlx::query_scalar(&format!(
        "SELECT mute_reporting_until > $2 FROM moderation_subject_status
         WHERE did = $1 AND {} AND labeler_id = $3",
        sql::account_status_sql("")
    ))
    .bind(did)
    .bind(now)
    .bind(labeler_id)
    .fetch_optional(conn)
    .await?
    .flatten();
    Ok(muted.unwrap_or(false))
}

/// Read a subject's status row in labeler `labeler_id`'s case space.
///
/// # Errors
///
/// A database error.
pub async fn read_status(
    conn: &mut PgConnection,
    labeler_id: i64,
    subject: &Subject,
) -> Result<Option<Status>, sqlx::Error> {
    let key = subject.status_key().pred("");
    let row: Option<StatusRow> = key
        .bind(
            sqlx::query_as(&format!(
                "SELECT {STATUS_COLUMNS} FROM moderation_subject_status
                 WHERE labeler_id = $1 AND {}",
                key.render(2)
            ))
            .bind(labeler_id),
        )
        .fetch_optional(conn)
        .await?;
    row.map(from_row).transpose()
}

/// Whether the subject is muted now: `mute_until > now` on the database
/// clock (read-time mute expiry), so an expired mute reads
/// unmuted before the timed reverser's unmute. In labeler `labeler_id`'s
/// case space.
///
/// # Errors
///
/// A database error.
pub async fn muted_now(
    conn: &mut PgConnection,
    labeler_id: i64,
    subject: &Subject,
) -> Result<bool, sqlx::Error> {
    let key = subject.status_key().pred("");
    let muted: Option<bool> = key
        .bind(
            sqlx::query_scalar(&format!(
                "SELECT mute_until IS NOT NULL AND mute_until > clock_timestamp()
                 FROM moderation_subject_status WHERE labeler_id = $1 AND {}",
                key.render(2)
            ))
            .bind(labeler_id),
        )
        .fetch_optional(conn)
        .await?;
    Ok(muted.unwrap_or(false))
}

// The columns a type sets are listed by type; every other type, a new one
// included, leaves them unset.
#[allow(clippy::wildcard_enum_match_arm)]
fn new_event(
    ev: &Event,
    created_at: DateTime<Utc>,
    detail_commitment: Option<Vec<u8>>,
) -> NewEvent {
    let mut meta = serde_json::Map::new();
    // An override's `status` and `access`, as Ozone keeps them; an
    // attempt's fields are in its detail row, behind the commitment.
    if let Some(o) = ev
        .age_override
        .as_ref()
        .filter(|_| ev.kind == EventType::AgeAssuranceOverride)
    {
        o.meta(&mut meta);
    }
    if ev.sticky {
        meta.insert("sticky".into(), serde_json::Value::Bool(true));
    }
    if ev.acknowledge_account_subjects {
        meta.insert(
            "acknowledgeAccountSubjects".into(),
            serde_json::Value::Bool(true),
        );
    }
    if let Some(id) = ev.trigger_event_id {
        meta.insert("triggerEventId".into(), serde_json::Value::from(id));
    }
    // The strike fields on the types that carry them, the
    // other types' ignored; `policies` as Ozone's joined string on a
    // takedown only (not in `meta`).
    let strikes = ev.kind.carries_strikes();
    let stored = ev.subject.storage();
    // A message's or conversation's convo id, when not '', in `meta` too, as
    // Ozone writes it (an event view reads a message's from there).
    if let Some(c) = stored.convo_id.as_deref().filter(|c| !c.is_empty()) {
        meta.insert("convoId".into(), serde_json::Value::String(c.to_owned()));
    }
    // A live divert's CIDs and service origin, so the subject screen can
    // say what was sent where (cairn's addition; imported diverts carry
    // none).
    if let Some(d) = ev.divert.as_ref().filter(|_| ev.kind == EventType::Divert) {
        meta.insert("divertedCids".into(), serde_json::json!(d.cids));
        meta.insert(
            "divertService".into(),
            serde_json::Value::String(d.service.clone()),
        );
    }
    // A hosting event's fields, under Ozone's keys.
    if let Some(h) = ev
        .hosting
        .as_ref()
        .filter(|_| crate::model::hosting::is_hosting(ev.kind))
    {
        for (k, v) in h.entries() {
            meta.insert(k.into(), v);
        }
    }
    // A takedown's `targetServices` as the caller sent it, joined with `,`
    // as Ozone stores it (the enforcement encoding is `target_services`).
    if ev.kind == EventType::Takedown && !ev.caller_services.is_empty() {
        meta.insert(
            "targetServices".into(),
            serde_json::Value::String(ev.caller_services.join(",")),
        );
    }
    NewEvent {
        action: ev.kind.action().to_owned(),
        subject_type: stored.subject_type.as_str().to_owned(),
        subject_did: stored.did,
        subject_record_path: stored.record_path,
        subject_uri: stored.uri,
        subject_cid: ev.subject_cid.clone(),
        subject_blob_cids: ev.blob_cids.clone(),
        create_label_vals: ev.create_label_vals.clone(),
        negate_label_vals: ev.negate_label_vals.clone(),
        added_tags: ev.add_tags.clone(),
        removed_tags: ev.remove_tags.clone(),
        comment: ev.comment.clone(),
        report_type: ev.report_type.clone(),
        duration_in_hours: ev.duration_in_hours,
        // The end a duration sets, from the same clock read as the fold's. A
        // takedown's or label's 0 is permanent; a mute's
        // duration is always its end.
        // A tag's duration lives in `expiring_tag`, not here.
        expires_at: match ev.kind {
            EventType::Mute => ev.duration_in_hours,
            EventType::Takedown | EventType::Label => ev.timed_hours(),
            _ => None,
        }
        .map(|h| created_at + chrono::TimeDelta::hours(i64::from(h))),
        external_id: ev.external_id.clone(),
        meta: serde_json::Value::Object(meta),
        created_by: ev.created_by.clone(),
        mod_tool: ev.mod_tool.clone(),
        appeal_action_type: ev.appeal.as_ref().and_then(|a| a.action_type.clone()),
        appeal_action_id: ev.appeal.as_ref().and_then(|a| a.action_id),
        appeal_label: ev.appeal.as_ref().and_then(|a| a.label.clone()),
        appeal_submitted_by: ev.appeal.as_ref().and_then(|a| a.submitted_by.clone()),
        // Only a takedown records where it was enforced.
        target_services: match ev.kind {
            EventType::Takedown => ev.target_services.clone(),
            _ => None,
        },
        severity_level: ev
            .severity_level
            .clone()
            .filter(|s| strikes && !s.is_empty()),
        strike_count: ev.strike_count.filter(|_| strikes),
        strike_expires_at: ev.strike_expires_at.filter(|_| strikes),
        policies: ev.policies_joined(),
        priority_score: ev
            .priority_score
            .filter(|_| ev.kind == EventType::PriorityScore),
        reporter_muted: (ev.kind == EventType::Report && ev.reporter_muted).then_some(true),
        // A scheduleTakedownEvent's times, each when given.
        execute_at: ev
            .schedule
            .execute_at
            .filter(|_| ev.kind == EventType::ScheduleTakedown),
        execute_after: ev
            .schedule
            .execute_after
            .filter(|_| ev.kind == EventType::ScheduleTakedown),
        execute_until: ev
            .schedule
            .execute_until
            .filter(|_| ev.kind == EventType::ScheduleTakedown),
        // An email's subject line always (`""` kept), its
        // content only when non-empty, `isDelivered` always.
        email_subject_line: (ev.kind == EventType::Email)
            .then(|| ev.email_subject_line.clone().unwrap_or_default()),
        email_content: ev
            .email_content
            .clone()
            .filter(|c| ev.kind == EventType::Email && !c.is_empty()),
        email_is_delivered: (ev.kind == EventType::Email).then_some(ev.email_is_delivered),
        // Hashed only when not the primary.
        labeler_id: Some(ev.labeler_id),
        subject_message_id: stored.message_id,
        subject_convo_id: stored.convo_id,
        // A `modTool` the data model refuses, kept as sent.
        mod_tool_json: ev.mod_tool_json.clone(),
        detail_commitment,
    }
}

/// The checks that read the status row and the log, under the chain-tip
/// lock (Ozone's validation, `externalId`).
async fn check_against_state(
    conn: &mut PgConnection,
    ev: &Event,
    current: Option<&Status>,
) -> Result<(), EventError> {
    check_taken_down(ev.kind, current.is_some_and(|s| s.takendown))?;
    check_external_id(conn, ev).await
}

/// The refusal of a takedown on a taken-down subject, as text a
/// background caller can tell apart ([`is_already_taken_down`]).
pub const ALREADY_TAKEN_DOWN: &str = "the subject is already taken down";
/// The refusal of a reverseTakedown on a subject that is not taken down.
pub const NOT_TAKEN_DOWN: &str = "the subject is not taken down";

/// Ozone's takedown-state validation: `400 InvalidRequest` for a
/// takedown of a taken-down subject or a reversal of one that is not. Run
/// lock-free before a request's reads and again under the chain-tip lock.
///
/// # Errors
///
/// `400 InvalidRequest` ([`ALREADY_TAKEN_DOWN`], [`NOT_TAKEN_DOWN`]).
// Only a takedown and its reversal are checked against the state.
#[allow(clippy::wildcard_enum_match_arm)]
pub fn check_taken_down(kind: EventType, taken_down: bool) -> Result<(), XrpcError> {
    match kind {
        EventType::Takedown if taken_down => Err(XrpcError::invalid_request(ALREADY_TAKEN_DOWN)),
        EventType::ReverseTakedown if !taken_down => {
            Err(XrpcError::invalid_request(NOT_TAKEN_DOWN))
        }
        _ => Ok(()),
    }
}

/// Whether `e` is the [`ALREADY_TAKEN_DOWN`] refusal (the scheduler
/// stores Ozone's "Account is already taken down" for it).
pub fn is_already_taken_down(e: &XrpcError) -> bool {
    e.body().error == "InvalidRequest" && e.body().message.as_deref() == Some(ALREADY_TAKEN_DOWN)
}

/// The lock-free `externalId` check (the pre-transaction twin of the
/// one under the chain-tip lock): a repeat of (event type, externalId,
/// subject) is `400 DuplicateExternalId`.
///
/// # Errors
///
/// `400 DuplicateExternalId`; a database error.
pub async fn check_external_id(conn: &mut PgConnection, ev: &Event) -> Result<(), EventError> {
    let Some(external_id) = &ev.external_id else {
        return Ok(());
    };
    // Ozone's key, `(action, externalId, subjectDid)`, within the labeler:
    // the same id on another record or conversation of the DID is a
    // duplicate too. The `left(external_id, 128)` test states the lookup
    // key's expression.
    let seen: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM moderation_event
         WHERE action = $1 AND left(external_id, 128) = left($2, 128) AND external_id = $2
           AND subject_did = $3 AND labeler_id = $4
         LIMIT 1",
    )
    .bind(ev.kind.action())
    .bind(external_id)
    .bind(ev.subject.did())
    .bind(ev.labeler_id)
    .fetch_optional(conn)
    .await?;
    if seen.is_some() {
        return Err(duplicate_external_id().into());
    }
    Ok(())
}

fn duplicate_external_id() -> XrpcError {
    XrpcError::bad_request(
        "DuplicateExternalId",
        "an event of this type with this externalId exists for this subject",
    )
}

/// Write `ev` in `tx` (see the module docs for the steps).
///
/// The transaction may already hold the per-URI lock (a record event) and,
/// for a second event in one transaction (the `acknowledgeAccountSubjects`
/// cascade), the same DID's `tracked_account` row and the chain-tip lock;
/// such steps are not taken again. Every event in one transaction shares its
/// one clock read.
///
/// # Errors
///
/// [`EventError::Refused`] (`400 InvalidRequest`, `400
/// DuplicateExternalId`); a lock-order error (step 2 for another DID after
/// it was taken); a database error. The caller rolls back.
pub async fn write_event(tx: &mut OrderedTx, ev: &Event) -> Result<Written, EventError> {
    ev.validate()?;
    let did = ev.subject.did();
    lock_for_event(tx, did).await?;
    let now = tx.db_now().await?;

    let conn = tx.after_chain_tip()?;
    let current = read_status(conn, ev.labeler_id, &ev.subject).await?;
    check_against_state(conn, ev, current.as_ref()).await?;
    // A report by a reporter whose reporting is muted at
    // this transaction's clock read is written flagged and changes no
    // status row.
    let flagged;
    let ev = if ev.kind == EventType::Report
        && !ev.reporter_muted
        && reporting_muted(conn, ev.labeler_id, &ev.created_by, now).await?
    {
        flagged = Event {
            reporter_muted: true,
            ..ev.clone()
        };
        &flagged
    } else {
        ev
    };

    // An attempt's fields go to its detail row with a fresh salt; the event
    // carries the commitment, which the chain hashes.
    let detail = ev
        .age_attempt
        .as_ref()
        .filter(|_| ev.kind == EventType::AgeAssurance)
        .map(|a| (age_assurance::fresh_salt(), a.payload()));
    let commitment = detail
        .as_ref()
        .map(|(salt, payload)| age_assurance::commitment(salt, payload).to_vec());
    let appended = match audit::append_event(tx, &new_event(ev, now, commitment)).await {
        Ok(a) => a,
        Err(TxError::Db(e)) if is_external_id_conflict(&e) => {
            return Err(duplicate_external_id().into());
        }
        Err(e) => return Err(e.into()),
    };
    debug_assert_eq!(appended.created_at, now);

    let conn = tx.after_chain_tip()?;
    // A report opens its post to the moderation team, before the
    // auto-tagger or anything else that locks a row.
    if ev.kind == EventType::Report {
        crate::model::opened::open_reported(
            conn,
            appended.id,
            &ev.subject,
            ev.subject_cid.as_deref(),
            ev.is_appeal(),
        )
        .await?;
    }
    if let Some((salt, payload)) = &detail {
        age_assurance::insert_detail(conn, appended.id, ev.labeler_id, did, salt, payload).await?;
    }
    // A purge, in its own event's transaction: the details of the DID on
    // this labeler deleted, their events marked.
    if ev.kind == EventType::AgeAssurancePurge {
        age_assurance::purge(conn, ev.labeler_id, did, appended.id).await?;
    }

    // The producer, step 1: standing before the fold, under the
    // chain-tip lock, at the event's clock read.
    let before = producer::standing_before(conn, ev, now).await?;

    let status = if ev.reporter_muted {
        // Nothing folds; the row (if any) is as it was.
        current.clone().unwrap_or_else(|| fold(None, ev, now))
    } else {
        let status = fold(current.as_ref(), ev, now);
        upsert_status(conn, ev.labeler_id, &status).await?;
        // A hosting event's hosting columns, on the row just written.
        crate::model::hosting::apply(conn, ev, now).await?;
        status
    };
    // A tag event's expiring-tag rows.
    crate::model::expiring_tags::apply(conn, ev, appended.id, now).await?;
    // An event that stored a strike count recomputes the
    // DID's totals before standing is read again.
    if ev.kind.carries_strikes() && ev.strike_count.is_some() {
        crate::model::strikes::recompute(conn, ev.labeler_id, ev.subject.did(), now).await?;
    }

    // Steps 2 and 3: the action and standing notifications, in this
    // transaction; an insert error fails it.
    let notified = producer::after_event(
        conn,
        ev,
        appended.id,
        now,
        before,
        status.record_cid.as_deref(),
    )
    .await?
        > 0;

    Ok(Written {
        event_id: appended.id,
        created_at: now,
        status,
        notified,
    })
}

/// Steps 2 and 5 of an event write for `did`: the DID's `tracked_account`
/// row (created if absent, locked, its purge marks cleared) and the
/// chain-tip lock, each unless the transaction already holds it. A caller
/// that must read under the chain-tip lock before the event (an appeal's
/// check) calls this first; [`write_event`] then skips both.
///
/// # Errors
///
/// A lock-order error (step 2 for another DID after it was taken), or a
/// database error.
pub async fn lock_for_event(tx: &mut OrderedTx, did: &str) -> Result<(), EventError> {
    // Step 2: the DID's tracked_account row.
    match tx.tracked_did() {
        Some(t) if t == did => {}
        Some(_) => {
            return Err(LockOrderError::OutOfOrder {
                attempted: Step::TrackedAccount,
                held: tx.step(),
            }
            .into());
        }
        None => {
            tx.lock_tracked_account(did, RowLock::Update, true).await?;
            sqlx::query(
                "UPDATE tracked_account SET purging_at = NULL, purged_at = NULL
                 WHERE did = $1 AND (purging_at IS NOT NULL OR purged_at IS NOT NULL)",
            )
            .bind(did)
            .execute(tx.conn())
            .await?;
        }
    }

    // Step 5: the chain-tip lock (the one clock is read after it).
    if !tx.holds_chain_tip() {
        tx.lock_chain_tip().await?;
    }
    Ok(())
}

fn is_external_id_conflict(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(|d| d.constraint())
        .is_some_and(|c| {
            c == "moderation_event_external_id_idx"
                || c == "moderation_event_labeler_external_id_idx"
        })
}

/// Write the folded row of labeler `labeler_id`: one row per
/// `(labeler_id, did, record_path, convo_id)`. An update by the full status
/// key, then an insert when no row was there: the caller holds the DID's
/// `tracked_account` row and the chain-tip lock, which every event write
/// takes, so no other writer can insert the row between the two. The status
/// key's index is a lookup index, not unique, so this is the table's one
/// writer.
async fn upsert_status(
    conn: &mut PgConnection,
    labeler_id: i64,
    s: &Status,
) -> Result<(), sqlx::Error> {
    let key = s.key.pred("");
    let updated = key
        .bind(
            sqlx::query(&format!(
                "UPDATE moderation_subject_status SET
                     record_cid = $2, blob_cids = $3, review_state = $4, comment = $5,
                     mute_until = $6, suspend_until = $7, last_reviewed_by = $8,
                     last_reviewed_at = $9, last_reported_at = $10, last_appealed_at = $11,
                     takendown = $12, appealed = $13, tags = $14, updated_at = $15,
                     mute_reporting_until = $16, priority_score = $17,
                     age_assurance_state = $18, age_assurance_updated_by = $19
                 WHERE labeler_id = $1 AND {}",
                key.render(20)
            ))
            .bind(labeler_id)
            .bind(&s.record_cid)
            .bind(&s.blob_cids)
            .bind(s.review_state.as_str())
            .bind(&s.comment)
            .bind(s.mute_until)
            .bind(s.suspend_until)
            .bind(&s.last_reviewed_by)
            .bind(s.last_reviewed_at)
            .bind(s.last_reported_at)
            .bind(s.last_appealed_at)
            .bind(s.takendown)
            .bind(s.appealed)
            .bind(&s.tags)
            .bind(s.updated_at)
            .bind(s.mute_reporting_until)
            .bind(s.priority_score)
            .bind(&s.age_assurance_state)
            .bind(&s.age_assurance_updated_by),
        )
        .execute(&mut *conn)
        .await?
        .rows_affected();
    if updated > 0 {
        return Ok(());
    }
    let [did, path, convo] = s.key.columns();
    sqlx::query(&format!(
        "INSERT INTO moderation_subject_status ({STATUS_COLUMNS}, labeler_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
                 $18, $19, $20, $21, $22, $23)"
    ))
    .bind(did)
    .bind(path)
    .bind(convo)
    .bind(&s.record_cid)
    .bind(&s.blob_cids)
    .bind(s.review_state.as_str())
    .bind(&s.comment)
    .bind(s.mute_until)
    .bind(s.suspend_until)
    .bind(&s.last_reviewed_by)
    .bind(s.last_reviewed_at)
    .bind(s.last_reported_at)
    .bind(s.last_appealed_at)
    .bind(s.takendown)
    .bind(s.appealed)
    .bind(&s.tags)
    .bind(s.created_at)
    .bind(s.updated_at)
    .bind(s.mute_reporting_until)
    .bind(s.priority_score)
    .bind(&s.age_assurance_state)
    .bind(&s.age_assurance_updated_by)
    .bind(labeler_id)
    .execute(conn)
    .await?;
    Ok(())
}
