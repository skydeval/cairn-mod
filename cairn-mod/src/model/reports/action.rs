//! `reportAction` on `emitEvent` (ported from Ozone's `emitEvent` and
//! its report service).
//!
//! - [`ReportActionSpec::check`]: the shape check, with the other stateless
//!   checks: at least one of a non-empty `ids`, a non-empty `types` or
//!   `all: true`, and no U+0000 in `note`.
//! - [`precheck`]: the same `ids` check as [`apply`], with no lock, run
//!   before the event path's external reads to spare them on a request
//!   that will fail; only [`apply`]'s check decides.
//! - [`apply`]: inside the event transaction, after the event is written
//!   and folded (so after the chain-tip lock) and before label, outbox and
//!   notification rows: the subject's matching reports locked `FOR UPDATE`
//!   in ascending id (closing or not, a deliberate divergence from Ozone),
//!   the `ids` check
//!   (either error fails the whole event transaction), the event rule per
//!   report (refused transitions skipped silently), and per updated report
//!   the event id appended to `action_event_ids`, `action_note` set (null
//!   without a `note`), the status columns, and one activity with the linked
//!   meta, all stamped with the report clock (never earlier than the
//!   event's `created_at`).
//!
//! **Which reports**: exactly the event's subject (an account event reaches
//! only account-level reports). When the event *closes*, the union of the
//! `ids` among the non-closed reports and, with `all` or `types`, the
//! non-closed reports that are not `assigned` or `escalated` and have no
//! permanent claim (of a listed type unless `all`); otherwise, in Ozone's
//! precedence, `all`, else `ids`, else `types`, among the non-closed ones.

use serde_json::{Map, Value};
use sqlx::{PgConnection, Postgres, QueryBuilder};

use super::store::{BULK_ELIGIBLE, NewActivity, apply_transition, insert_activity};
use super::{
    ModToolRef, ReportAction, ReportStatus, check_no_nul, event_target, linked_activity_meta,
    transition,
};
use crate::db::OrderedTx;
use crate::error::{Error, XrpcError};
use crate::model::events::{Event, mod_tool};

/// A `reportAction` input.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReportActionSpec {
    /// Report ids.
    pub ids: Vec<i64>,
    /// Report types.
    pub types: Vec<String>,
    /// Every report on the subject.
    pub all: bool,
    /// The note (to the reporter).
    pub note: Option<String>,
    /// Automated.
    pub is_automated: bool,
}

impl ReportActionSpec {
    /// The shape check.
    ///
    /// # Errors
    ///
    /// `400 InvalidRequest`.
    pub fn check(&self) -> Result<(), XrpcError> {
        if self.ids.is_empty() && self.types.is_empty() && !self.all {
            return Err(XrpcError::invalid_request(
                "reportAction must specify ids, types, or all",
            ));
        }
        if let Some(n) = &self.note {
            check_no_nul("reportAction.note", n)?;
        }
        for t in &self.types {
            check_no_nul("reportAction.types", t)?;
        }
        Ok(())
    }
}

fn db(e: sqlx::Error) -> XrpcError {
    Error::from(e).to_xrpc()
}

/// Whether events of `ev`'s type close reports.
fn closes(ev: &Event) -> bool {
    event_target(ev.kind).is_some_and(|(s, _)| s == ReportStatus::Closed)
}

/// The matching reports of `ev`'s subject in `ev`'s labeler's case space
/// (another labeler's report ids match nothing) for `spec`,
/// `(id, status)` by ascending id; within `within` when given.
async fn matching(
    conn: &mut PgConnection,
    ev: &Event,
    spec: &ReportActionSpec,
    within: Option<&[i64]>,
) -> Result<Vec<(i64, String, String)>, sqlx::Error> {
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "SELECT r.id, r.status, r.report_type FROM report r WHERE r.labeler_id = ",
    );
    // The subject's reports by its kind (a message's under its convo id,
    // a conversation's without a message, the account's by the account key).
    qb.push_bind(ev.labeler_id).push(" AND ");
    ev.subject.report_key().push_where(&mut qb, "r");
    qb.push(" AND r.status <> 'closed'");
    if closes(ev) {
        qb.push(" AND (false");
        if !spec.ids.is_empty() {
            qb.push(" OR r.id = ANY(")
                .push_bind(spec.ids.clone())
                .push(")");
        }
        if spec.all || !spec.types.is_empty() {
            qb.push(format!(" OR ({BULK_ELIGIBLE}"));
            if !spec.all {
                qb.push(" AND r.report_type = ANY(")
                    .push_bind(spec.types.clone())
                    .push(")");
            }
            qb.push(")");
        }
        qb.push(")");
    } else if !spec.all {
        if spec.ids.is_empty() {
            qb.push(" AND r.report_type = ANY(")
                .push_bind(spec.types.clone())
                .push(")");
        } else {
            qb.push(" AND r.id = ANY(")
                .push_bind(spec.ids.clone())
                .push(")");
        }
    }
    if let Some(w) = within {
        qb.push(" AND r.id = ANY(").push_bind(w.to_vec()).push(")");
    }
    qb.push(" ORDER BY r.id");
    qb.build_query_as().fetch_all(conn).await
}

/// The `ids` check over the matched reports.
fn check_ids(spec: &ReportActionSpec, matched: &[(i64, String, String)]) -> Result<(), XrpcError> {
    if spec.ids.is_empty() {
        return Ok(());
    }
    if matched.is_empty() {
        return Err(XrpcError::invalid_request(
            "No matching reports found for the specified report IDs on this subject",
        ));
    }
    let mut missing: Vec<i64> = spec
        .ids
        .iter()
        .copied()
        .filter(|id| !matched.iter().any(|(m, _, _)| m == id))
        .collect();
    missing.sort_unstable();
    missing.dedup();
    if !missing.is_empty() {
        let list: Vec<String> = missing.iter().map(i64::to_string).collect();
        return Err(XrpcError::invalid_request(format!(
            "Report IDs {} do not exist, are already closed, or do not belong to this subject",
            list.join(", ")
        )));
    }
    Ok(())
}

/// The email branch acts only on a non-empty `ids` with no
/// `types` and no `all` (Ozone's); the ids, deduplicated, in
/// ascending order.
fn email_ids(spec: &ReportActionSpec) -> Option<Vec<i64>> {
    if spec.ids.is_empty() || !spec.types.is_empty() || spec.all {
        return None;
    }
    let mut ids = spec.ids.clone();
    ids.sort_unstable();
    ids.dedup();
    Some(ids)
}

/// The listed reports on the email's subject DID in labeler `labeler_id`'s
/// case space, whatever their `record_path` and status
/// (Ozone's), ascending.
async fn email_matching(
    conn: &mut PgConnection,
    labeler_id: i64,
    did: &str,
    ids: &[i64],
) -> Result<Vec<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM report WHERE did = $1 AND id = ANY($2) AND labeler_id = $3 ORDER BY id",
    )
    .bind(did)
    .bind(ids)
    .bind(labeler_id)
    .fetch_all(conn)
    .await
}

/// The email branch's id check (Ozone's).
fn check_email_ids(ids: &[i64], found: &[i64]) -> Result<(), XrpcError> {
    if found.is_empty() {
        return Err(XrpcError::invalid_request(
            "No matching reports found for the specified report IDs on this subject",
        ));
    }
    let missing: Vec<String> = ids
        .iter()
        .filter(|id| !found.contains(id))
        .map(i64::to_string)
        .collect();
    if !missing.is_empty() {
        return Err(XrpcError::invalid_request(format!(
            "Report IDs {} do not exist or do not belong to this subject",
            missing.join(", ")
        )));
    }
    Ok(())
}

/// An email's `reportAction`, in the event transaction after the chain-tip
/// lock: the listed reports locked `FOR UPDATE` in ascending id, checked again, and
/// the event's id appended to each one's `action_event_ids` in one
/// statement. No status, `updated_at`, `action_note`, activity or reporter
/// notification changes: an email never reopens or closes a report.
async fn apply_email(
    tx: &mut OrderedTx,
    ev: &Event,
    spec: &ReportActionSpec,
    event_id: i64,
) -> Result<usize, XrpcError> {
    let Some(ids) = email_ids(spec) else {
        return Ok(0);
    };
    let did = ev.subject.did();
    let candidates = email_matching(tx.conn(), ev.labeler_id, did, &ids)
        .await
        .map_err(db)?;
    tx.lock_report_rows(&candidates)
        .await
        .map_err(crate::intake::tx_error)?;
    let found = email_matching(tx.conn(), ev.labeler_id, did, &candidates)
        .await
        .map_err(db)?;
    check_email_ids(&ids, &found)?;
    let n = sqlx::query(
        "UPDATE report SET action_event_ids = coalesce(action_event_ids, '{}') || $2::bigint
         WHERE id = ANY($1)",
    )
    .bind(&found)
    .bind(event_id)
    .execute(tx.conn())
    .await
    .map_err(db)?;
    Ok(usize::try_from(n.rows_affected()).unwrap_or(usize::MAX))
}

/// The lock-free `ids` check (module docs).
///
/// # Errors
///
/// The `ids` errors, or `500`.
pub async fn precheck(pool: &sqlx::PgPool, ev: &Event) -> Result<(), XrpcError> {
    let Some(spec) = &ev.report_action else {
        return Ok(());
    };
    // The email branch's id test, before the send.
    if ev.kind == crate::model::events::EventType::Email {
        let Some(ids) = email_ids(spec) else {
            return Ok(());
        };
        let mut c = pool.acquire().await.map_err(db)?;
        let found = email_matching(&mut c, ev.labeler_id, ev.subject.did(), &ids)
            .await
            .map_err(db)?;
        return check_email_ids(&ids, &found);
    }
    if spec.ids.is_empty() {
        return Ok(());
    }
    let mut c = pool.acquire().await.map_err(db)?;
    let matched = matching(&mut c, ev, spec, None).await.map_err(db)?;
    check_ids(spec, &matched)
}

/// The event's `modTool`, decoded, as the meta builder reads it.
fn tool_json(ev: &Event) -> Option<Value> {
    mod_tool::view(ev.mod_tool.as_deref(), ev.mod_tool_json.as_ref())
}

/// [`apply`]'s work on `ev` (written as `event_id`) in `tx`, which holds
/// the chain-tip lock. Returns the number of reports updated.
///
/// # Errors
///
/// The `ids` errors (`400 InvalidRequest`), or `500`; the caller rolls the
/// whole event transaction back.
pub async fn apply(tx: &mut OrderedTx, ev: &Event, event_id: i64) -> Result<usize, XrpcError> {
    let Some(spec) = &ev.report_action else {
        return Ok(0);
    };
    if ev.kind == crate::model::events::EventType::Email {
        return apply_email(tx, ev, spec, event_id).await;
    }
    let candidates: Vec<i64> = matching(tx.conn(), ev, spec, None)
        .await
        .map_err(db)?
        .into_iter()
        .map(|(id, _, _)| id)
        .collect();
    tx.lock_report_rows(&candidates)
        .await
        .map_err(crate::intake::tx_error)?;
    // Under the lock: the set as it now stands.
    let matched = matching(tx.conn(), ev, spec, Some(&candidates))
        .await
        .map_err(db)?;
    check_ids(spec, &matched)?;
    let now = tx.report_now().await.map_err(db)?;
    let tool = tool_json(ev);
    let tool_ref = tool.as_ref().and_then(|t| {
        Some(ModToolRef {
            name: t.get("name")?.as_str()?,
            meta: t.get("meta").and_then(Value::as_object),
        })
    });
    let mut updated = 0;
    for (id, status, _) in &matched {
        let from = ReportStatus::parse(status).unwrap_or(ReportStatus::Open);
        let Ok(Some(t)) = transition(from, ReportAction::Event(ev.kind)) else {
            continue;
        };
        apply_transition(tx.conn(), *id, &t, now, true)
            .await
            .map_err(db)?;
        sqlx::query(
            "UPDATE report SET action_event_ids = coalesce(action_event_ids, '{}') || $2::bigint,
                               action_note = $3
             WHERE id = $1",
        )
        .bind(id)
        .bind(event_id)
        .bind(&spec.note)
        .execute(tx.conn())
        .await
        .map_err(db)?;
        insert_activity(
            tx.conn(),
            &NewActivity {
                report_id: *id,
                activity: t.activity,
                previous_status: Some(t.from),
                internal_note: None,
                public_note: spec.note.as_deref(),
                meta: linked_activity_meta(t.activity, tool_ref, event_id),
                is_automated: spec.is_automated,
                created_by: &ev.created_by,
                created_at: now,
            },
        )
        .await
        .map_err(db)?;
        // A closeActivity's reporter notification was written with it, in
        // the event transaction (`insert_activity`).
        updated += 1;
    }
    Ok(updated)
}

/// The UI's Resolve section on reports that are not the event's subject (an
/// account action resolving a record report): after event `event_id` (of
/// type `kind`, a closing type) is written, each of `ids` that is a
/// non-closed report of `did` in labeler `labeler_id`'s case space is
/// closed as [`apply`] closes one, in its own transaction: locked `FOR
/// UPDATE` in ascending id, the event rule, the event id appended to
/// `action_event_ids`, `action_note` set, and a `closeActivity` linking the
/// event (so the reporter's inbox reads the action). Returns the ids closed.
///
/// # Errors
///
/// `500` on a database error.
#[allow(clippy::too_many_arguments)]
pub async fn close_linked(
    pool: &sqlx::PgPool,
    labeler_id: i64,
    did: &str,
    ids: &[i64],
    kind: crate::model::events::EventType,
    event_id: i64,
    note: Option<&str>,
    created_by: &str,
) -> Result<Vec<i64>, XrpcError> {
    async fn open(
        conn: &mut PgConnection,
        labeler_id: i64,
        did: &str,
        ids: &[i64],
    ) -> Result<Vec<(i64, String)>, sqlx::Error> {
        sqlx::query_as(
            "SELECT id, status FROM report
             WHERE labeler_id = $1 AND did = $2 AND id = ANY($3) AND status <> 'closed'
             ORDER BY id",
        )
        .bind(labeler_id)
        .bind(did)
        .bind(ids)
        .fetch_all(conn)
        .await
    }
    if let Some(n) = note {
        check_no_nul("reportAction.note", n)?;
    }
    let mut tx = OrderedTx::begin(pool).await.map_err(db)?;
    let result = async {
        let candidates: Vec<i64> = open(tx.conn(), labeler_id, did, ids)
            .await
            .map_err(db)?
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        tx.lock_report_rows(&candidates)
            .await
            .map_err(crate::intake::tx_error)?;
        let rows = open(tx.conn(), labeler_id, did, &candidates)
            .await
            .map_err(db)?;
        let now = tx.report_now().await.map_err(db)?;
        let mut closed = Vec::new();
        for (id, status) in &rows {
            let from = ReportStatus::parse(status).unwrap_or(ReportStatus::Open);
            let Ok(Some(t)) = transition(from, ReportAction::Event(kind)) else {
                continue;
            };
            apply_transition(tx.conn(), *id, &t, now, true)
                .await
                .map_err(db)?;
            sqlx::query(
                "UPDATE report SET action_event_ids = coalesce(action_event_ids, '{}') || $2::bigint,
                                   action_note = $3
                 WHERE id = $1",
            )
            .bind(id)
            .bind(event_id)
            .bind(note)
            .execute(tx.conn())
            .await
            .map_err(db)?;
            insert_activity(
                tx.conn(),
                &NewActivity {
                    report_id: *id,
                    activity: t.activity,
                    previous_status: Some(t.from),
                    internal_note: None,
                    public_note: note,
                    meta: linked_activity_meta(t.activity, None, event_id),
                    is_automated: false,
                    created_by,
                    created_at: now,
                },
            )
            .await
            .map_err(db)?;
            closed.push(*id);
        }
        Ok::<_, XrpcError>(closed)
    }
    .await;
    match result {
        Ok(closed) => {
            tx.commit().await.map_err(db)?;
            Ok(closed)
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

/// A `reportAction` JSON object, as `emitEvent` receives it.
///
/// # Errors
///
/// `400 InvalidRequest` for a value of the wrong shape.
pub fn parse(v: &Value) -> Result<ReportActionSpec, XrpcError> {
    let bad = || XrpcError::invalid_request("reportAction is malformed");
    let o: &Map<String, Value> = v.as_object().ok_or_else(bad)?;
    let ids = match o.get("ids") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|i| i.as_i64().ok_or_else(bad))
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(bad()),
    };
    let types = match o.get("types") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|t| t.as_str().map(str::to_owned).ok_or_else(bad))
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(bad()),
    };
    let flag = |k: &str| match o.get(k) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(bad()),
    };
    let note = match o.get("note") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(bad()),
    };
    let spec = ReportActionSpec {
        ids,
        types,
        all: flag("all")?,
        note,
        is_automated: flag("isAutomated")?,
    };
    spec.check()?;
    Ok(spec)
}
