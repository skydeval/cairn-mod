//! The index step: the indexes the expand migration needs but cannot build
//! itself.
//!
//! `CONCURRENTLY` cannot run inside a transaction, and sqlx sends even a
//! `-- no-transaction` file as one simple query (an implicit transaction),
//! and never re-runs a recorded file. So `cairn migrate`, after the sqlx set,
//! runs [`build`] on **every** run:
//!
//! - it holds a session-level advisory lock of its own
//!   ([`super::locks::INDEX_STEP_CLASS`]) for the whole run, so two `cairn
//!   migrate` runs never build at once;
//! - for each index of [`LABELER_INDEXES`], in order, it reads `pg_index`: a
//!   valid and ready index is left; an invalid one (left by a failed or
//!   cancelled earlier build) is dropped with `DROP INDEX CONCURRENTLY`, and
//!   then, like a missing one, built with `CREATE … INDEX CONCURRENTLY`, each
//!   one statement per call;
//! - a failure stops the step with the index named ([`IndexError`]); the next
//!   run resumes.
//!
//! Each new unique index sits beside the old uniqueness it will replace,
//! which stays until the contract step (`cairn migrate --contract`,
//! [`super::contract`]) drops it: [`CONTRACT_DROPS`] lists each one, and whether it is a
//! table constraint (`ALTER TABLE … DROP CONSTRAINT`) or a plain index
//! (`DROP INDEX`). The old binary's writes satisfy both, since every row it
//! writes gets `labeler_id` 1.
//!
//! `cairn serve` refuses to start (exit 78) unless every index here is valid
//! and ready ([`not_ready`]).

use sqlx::{PgConnection, PgPool};

use super::locks;

/// One index the step builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LabelerIndex {
    /// The index name.
    pub name: &'static str,
    /// The table.
    pub table: &'static str,
    /// The `CREATE … INDEX CONCURRENTLY` statement.
    pub create: &'static str,
}

/// Every index of the step, in build order. Each per-labeler uniqueness key
/// gains `labeler_id` in front; `label_signed_by_key_idx` is the
/// re-sign's read path, built here since `label` is the largest
/// table.
pub const LABELER_INDEXES: &[LabelerIndex] = &[
    LabelerIndex {
        name: "moderation_subject_status_labeler_subject_idx",
        table: "moderation_subject_status",
        create: "CREATE UNIQUE INDEX CONCURRENTLY moderation_subject_status_labeler_subject_idx
                 ON moderation_subject_status (labeler_id, did, record_path)",
    },
    LabelerIndex {
        name: "moderation_event_labeler_external_id_idx",
        table: "moderation_event",
        create: "CREATE UNIQUE INDEX CONCURRENTLY moderation_event_labeler_external_id_idx
                 ON moderation_event (labeler_id, action, external_id, subject_did,
                                      subject_record_path)
                 WHERE external_id IS NOT NULL",
    },
    LabelerIndex {
        name: "report_queue_labeler_live_name_idx",
        table: "report_queue",
        create: "CREATE UNIQUE INDEX CONCURRENTLY report_queue_labeler_live_name_idx
                 ON report_queue (labeler_id, name) WHERE deleted_at IS NULL",
    },
    LabelerIndex {
        name: "setting_labeler_did_scope_key_idx",
        table: "setting",
        create: "CREATE UNIQUE INDEX CONCURRENTLY setting_labeler_did_scope_key_idx
                 ON setting (labeler_id, did, scope, key)",
    },
    LabelerIndex {
        name: "set_detail_labeler_name_idx",
        table: "set_detail",
        create: "CREATE UNIQUE INDEX CONCURRENTLY set_detail_labeler_name_idx
                 ON set_detail (labeler_id, name)",
    },
    LabelerIndex {
        name: "account_strike_labeler_did_idx",
        table: "account_strike",
        create: "CREATE UNIQUE INDEX CONCURRENTLY account_strike_labeler_did_idx
                 ON account_strike (labeler_id, did)",
    },
    LabelerIndex {
        name: "scheduled_action_labeler_unique_pending_subject",
        table: "scheduled_action",
        create: "CREATE UNIQUE INDEX CONCURRENTLY scheduled_action_labeler_unique_pending_subject
                 ON scheduled_action (labeler_id, did, action) WHERE status = 'pending'",
    },
    LabelerIndex {
        name: "communication_template_labeler_unique_name",
        table: "communication_template",
        create: "CREATE UNIQUE INDEX CONCURRENTLY communication_template_labeler_unique_name
                 ON communication_template (labeler_id, name, disabled)",
    },
    LabelerIndex {
        name: "report_stat_labeler_date_group_idx",
        table: "report_stat",
        create: "CREATE UNIQUE INDEX CONCURRENTLY report_stat_labeler_date_group_idx
                 ON report_stat (labeler_id, date, group_key)",
    },
    LabelerIndex {
        name: "safelink_rule_labeler_url_pattern_idx",
        table: "safelink_rule",
        create: "CREATE UNIQUE INDEX CONCURRENTLY safelink_rule_labeler_url_pattern_idx
                 ON safelink_rule (labeler_id, url, pattern)",
    },
    LabelerIndex {
        name: "label_signed_by_key_idx",
        table: "label",
        create: "CREATE INDEX CONCURRENTLY label_signed_by_key_idx
                 ON label (src, signed_by_key, id)",
    },
];

/// How the contract step removes one old uniqueness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OldUniqueness {
    /// A `UNIQUE` table constraint: `ALTER TABLE <table> DROP CONSTRAINT`.
    Constraint,
    /// A primary key: swapped for one that leads with `labeler_id`
    /// (`DROP CONSTRAINT`, then `ADD PRIMARY KEY USING INDEX` the new one).
    PrimaryKey,
    /// A plain unique index: `DROP INDEX`.
    Index,
}

/// One old uniqueness the contract step removes, and the new index that
/// replaces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractDrop {
    /// The table.
    pub table: &'static str,
    /// The old constraint's or index's name.
    pub old: &'static str,
    /// What it is.
    pub kind: OldUniqueness,
    /// The new index (one of [`LABELER_INDEXES`]).
    pub replaced_by: &'static str,
}

/// Every old uniqueness that the per-labeler indexes replace. Tables whose
/// uniqueness is a surrogate key or a key to a per-labeler parent row
/// (`report.event_id`,
/// `report_snapshot.event_id`, `set_value (set_id, value)`,
/// `inbox_notification.source_key`, which names a global event or activity
/// id) keep theirs.
pub const CONTRACT_DROPS: &[ContractDrop] = &[
    ContractDrop {
        table: "moderation_subject_status",
        old: "moderation_subject_status_did_record_path_key",
        kind: OldUniqueness::Constraint,
        replaced_by: "moderation_subject_status_labeler_subject_idx",
    },
    ContractDrop {
        table: "moderation_event",
        old: "moderation_event_external_id_idx",
        kind: OldUniqueness::Index,
        replaced_by: "moderation_event_labeler_external_id_idx",
    },
    ContractDrop {
        table: "report_queue",
        old: "report_queue_live_name_idx",
        kind: OldUniqueness::Index,
        replaced_by: "report_queue_labeler_live_name_idx",
    },
    ContractDrop {
        table: "setting",
        old: "setting_did_scope_key_key",
        kind: OldUniqueness::Constraint,
        replaced_by: "setting_labeler_did_scope_key_idx",
    },
    ContractDrop {
        table: "set_detail",
        old: "set_detail_name_key",
        kind: OldUniqueness::Constraint,
        replaced_by: "set_detail_labeler_name_idx",
    },
    ContractDrop {
        table: "account_strike",
        old: "account_strike_pkey",
        kind: OldUniqueness::PrimaryKey,
        replaced_by: "account_strike_labeler_did_idx",
    },
    ContractDrop {
        table: "scheduled_action",
        old: "scheduled_action_unique_pending_subject",
        kind: OldUniqueness::Index,
        replaced_by: "scheduled_action_labeler_unique_pending_subject",
    },
    ContractDrop {
        table: "communication_template",
        old: "communication_template_unique_name",
        kind: OldUniqueness::Constraint,
        replaced_by: "communication_template_labeler_unique_name",
    },
    ContractDrop {
        table: "report_stat",
        old: "report_stat_date_group_key_key",
        kind: OldUniqueness::Constraint,
        replaced_by: "report_stat_labeler_date_group_idx",
    },
    ContractDrop {
        table: "safelink_rule",
        old: "safelink_rule_url_pattern_key",
        kind: OldUniqueness::Constraint,
        replaced_by: "safelink_rule_labeler_url_pattern_idx",
    },
];

/// The foreign keys the expand migration added `NOT VALID`, which the
/// contract step validates: `(table, constraint)`.
pub const NOT_VALID_FOREIGN_KEYS: &[(&str, &str)] = &[
    ("moderation_event", "moderation_event_labeler_id_fkey"),
    (
        "moderation_subject_status",
        "moderation_subject_status_labeler_id_fkey",
    ),
    (
        "label_negation_pending",
        "label_negation_pending_labeler_id_fkey",
    ),
    ("report_snapshot", "report_snapshot_labeler_id_fkey"),
    ("report_queue", "report_queue_labeler_id_fkey"),
    ("report", "report_labeler_id_fkey"),
    ("report_activity", "report_activity_labeler_id_fkey"),
    (
        "moderator_assignment",
        "moderator_assignment_labeler_id_fkey",
    ),
    ("inbox_notification", "inbox_notification_labeler_id_fkey"),
    ("setting", "setting_labeler_id_fkey"),
    ("set_detail", "set_detail_labeler_id_fkey"),
    ("set_value", "set_value_labeler_id_fkey"),
    ("account_strike", "account_strike_labeler_id_fkey"),
    ("expiring_tag", "expiring_tag_labeler_id_fkey"),
    ("scheduled_action", "scheduled_action_labeler_id_fkey"),
    (
        "communication_template",
        "communication_template_labeler_id_fkey",
    ),
    ("report_stat", "report_stat_labeler_id_fkey"),
    ("safelink_rule", "safelink_rule_labeler_id_fkey"),
    ("safelink_event", "safelink_event_labeler_id_fkey"),
    ("ui_session", "ui_session_labeler_id_fkey"),
    ("member", "member_instance_role_id_fkey"),
    ("label", "label_signed_by_key_fkey"),
];

/// The CHECKs migration 0030 added `NOT VALID`, which the contract step
/// validates: `(table, constraint)`.
pub const NOT_VALID_CHECKS: &[(&str, &str)] = &[
    ("moderation_event", "moderation_event_action_check"),
    ("moderation_event", "moderation_event_subject_type_check"),
    ("moderation_event", "moderation_event_kind_path_check"),
    ("moderation_event", "moderation_event_kind_uri_check"),
    ("moderation_event", "moderation_event_kind_message_check"),
    (
        "moderation_event",
        "moderation_event_convo_id_required_check",
    ),
    (
        "moderation_event",
        "moderation_event_convo_id_chat_only_check",
    ),
    (
        "moderation_event",
        "moderation_event_detail_commitment_check",
    ),
    (
        "moderation_subject_status",
        "moderation_subject_status_hosting_status_check",
    ),
    (
        "moderation_subject_status",
        "moderation_subject_status_age_assurance_state_check",
    ),
    (
        "moderation_subject_status",
        "moderation_subject_status_age_assurance_updated_by_check",
    ),
    ("labeler", "labeler_undefined_values_check"),
    ("enforcement_outbox", "enforcement_outbox_target_kind_check"),
    ("role", "role_ozone_token_check"),
    ("role", "role_built_in_check"),
    ("ozone_wire_default", "ozone_wire_default_token_check"),
];

/// A failed index step: the index it stopped at, and why.
#[derive(Debug, thiserror::Error)]
#[error("index step at {index}: {source}")]
pub struct IndexError {
    /// The index (or `advisory lock` for the step's lock).
    pub index: &'static str,
    /// The database error.
    #[source]
    pub source: sqlx::Error,
}

/// What the step did to one index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Built {
    /// Valid and ready already: left as it was.
    Left,
    /// Missing: built.
    Created,
    /// Invalid: dropped and built again.
    Rebuilt,
}

/// An index's `(indisvalid, indisready)`, or `None` when no index has the
/// name.
async fn state(conn: &mut PgConnection, name: &str) -> Result<Option<(bool, bool)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT i.indisvalid, i.indisready FROM pg_index i
         WHERE i.indexrelid = to_regclass($1)",
    )
    .bind(name)
    .fetch_optional(conn)
    .await
}

async fn build_one(conn: &mut PgConnection, idx: &LabelerIndex) -> Result<Built, sqlx::Error> {
    let built = match state(conn, idx.name).await? {
        Some((true, true)) => return Ok(Built::Left),
        Some(_) => {
            // One statement per call: `CONCURRENTLY` outside a transaction.
            sqlx::raw_sql(&format!("DROP INDEX CONCURRENTLY IF EXISTS {}", idx.name))
                .execute(&mut *conn)
                .await?;
            Built::Rebuilt
        }
        None => Built::Created,
    };
    sqlx::raw_sql(idx.create).execute(&mut *conn).await?;
    Ok(built)
}

/// Run the index step: build every index of [`LABELER_INDEXES`] that is
/// missing or invalid, under the step's session advisory lock. Returns what
/// it did to each.
///
/// # Errors
///
/// [`IndexError`] naming the index the step stopped at; what it built before
/// stays, and the next run resumes.
pub async fn build(pool: &PgPool) -> Result<Vec<(&'static str, Built)>, IndexError> {
    let lock_err = |source| IndexError {
        index: "advisory lock",
        source,
    };
    let mut conn = pool.acquire().await.map_err(lock_err)?;
    sqlx::query("SELECT pg_advisory_lock($1, $2)")
        .bind(locks::INDEX_STEP_CLASS)
        .bind(locks::INDEX_STEP_KEY)
        .execute(&mut *conn)
        .await
        .map_err(lock_err)?;
    let mut out = Vec::with_capacity(LABELER_INDEXES.len());
    let mut failed = None;
    for idx in LABELER_INDEXES {
        match build_one(&mut conn, idx).await {
            Ok(b) => {
                if b != Built::Left {
                    tracing::info!(
                        event = "labelers_index_built",
                        index = idx.name,
                        rebuilt = b == Built::Rebuilt
                    );
                }
                out.push((idx.name, b));
            }
            Err(source) => {
                failed = Some(IndexError {
                    index: idx.name,
                    source,
                });
                break;
            }
        }
    }
    let unlocked = sqlx::query("SELECT pg_advisory_unlock($1, $2)")
        .bind(locks::INDEX_STEP_CLASS)
        .bind(locks::INDEX_STEP_KEY)
        .execute(&mut *conn)
        .await;
    if unlocked.is_err() {
        // A session lock must never go back to the pool held.
        let _ = conn.detach();
    }
    match failed {
        Some(e) => Err(e),
        None => Ok(out),
    }
}

/// The indexes of [`LABELER_INDEXES`] that are not both valid and ready
/// (missing ones included), in list order. Empty means `cairn serve` may
/// start.
///
/// # Errors
///
/// A database error.
pub async fn not_ready(pool: &PgPool) -> Result<Vec<&'static str>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let mut out = Vec::new();
    for idx in LABELER_INDEXES {
        if state(&mut conn, idx.name).await? != Some((true, true)) {
            out.push(idx.name);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
