//! Nulls and missing columns, by one rule: a column missing from the source
//! reads as the value its Ozone migration filled into the rows that existed
//! when it was added (its default; null when it had none); a null reads as
//! Ozone's own reader reads it; and the result goes into a nullable target
//! as it is, or into a `NOT NULL` one as the value given here, never as
//! null.
//!
//! - [`NULL_MAP`]: every source column that is nullable, or missing, in
//!   some known Ozone version and feeds a `NOT NULL` target, with what is
//!   written for a missing column (an SQL literal the reader selects in its
//!   place) and for a null (done by the table's mapper).
//! - [`COPY_COLUMNS`]: each `COPY`'s columns, each with its declared
//!   source, from which the statement is built.
//! - The tests hold both, and [`NOT_CARRIED`], against the column inventory
//!   ([`super::columns::OZONE_COLUMNS`]) at every prefix of the known
//!   migrations.

/// One entry of [`NULL_MAP`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NullRule {
    /// The Ozone table.
    pub table: &'static str,
    /// The Ozone column.
    pub column: &'static str,
    /// The SQL literal read in place of a missing column; `None` reads a
    /// missing column as null, which `null` then fills.
    pub missing: Option<&'static str>,
    /// What a null is written as (done by the mapper; named here for the
    /// test and the docs).
    pub null: &'static str,
}

const fn rule(
    table: &'static str,
    column: &'static str,
    missing: Option<&'static str>,
    null: &'static str,
) -> NullRule {
    NullRule {
        table,
        column,
        missing,
        null,
    }
}

/// Every nullable or missing source column feeding a `NOT NULL` target.
pub const NULL_MAP: &[NullRule] = &[
    rule("moderation_event", "meta", None, "{} with meta_null"),
    rule("moderation_event", "createLabelVals", None, "'{}'"),
    rule("moderation_event", "negateLabelVals", None, "'{}'"),
    rule(
        "moderation_event",
        "subjectBlobCids",
        Some("'[]'::jsonb"),
        "'{}'",
    ),
    rule("moderation_event", "addedTags", Some("'[]'::jsonb"), "'{}'"),
    rule(
        "moderation_event",
        "removedTags",
        Some("'[]'::jsonb"),
        "'{}'",
    ),
    rule(
        "moderation_event",
        "subjectUri",
        None,
        "'' path; refused on a strongRef",
    ),
    rule("moderation_subject_status", "blobCids", None, "'{}'"),
    rule(
        "moderation_subject_status",
        "tags",
        Some("'[]'::jsonb"),
        "'{}'",
    ),
    rule(
        "moderation_subject_status",
        "hostingStatus",
        Some("'unknown'"),
        "'unknown'",
    ),
    rule("moderation_subject_status", "priorityScore", Some("0"), "0"),
    rule(
        "moderation_subject_status",
        "ageAssuranceState",
        Some("'unknown'"),
        "'unknown'",
    ),
    rule("moderation_subject_status", "convoId", Some("''"), "''"),
    rule("label", "sig", None, "re-signed"),
    rule("repo_push_event", "takedownRef", None, "the lift's ref"),
    rule("record_push_event", "takedownRef", None, "the lift's ref"),
    rule("blob_push_event", "takedownRef", None, "the lift's ref"),
    rule("repo_push_event", "confirmedAt", None, "'-infinity'"),
    rule("record_push_event", "confirmedAt", None, "'-infinity'"),
    rule("blob_push_event", "confirmedAt", None, "'-infinity'"),
    rule(
        "repo_push_event",
        "lastAttempted",
        None,
        "the snapshot time",
    ),
    rule(
        "record_push_event",
        "lastAttempted",
        None,
        "the snapshot time",
    ),
    rule(
        "blob_push_event",
        "lastAttempted",
        None,
        "the snapshot time",
    ),
    rule("report", "queueId", None, "-1 with report_queue_unassigned"),
    rule("report", "isAutomated", Some("false"), "false"),
    rule("report", "reporterDid", None, "the event's created_by"),
    rule("report_queue", "reporterTags", Some("'[]'::jsonb"), "'{}'"),
    rule("report_queue", "accountTags", Some("'[]'::jsonb"), "'{}'"),
    rule(
        "report_queue",
        "recommendedPolicies",
        Some("'[]'::jsonb"),
        "'{}'",
    ),
    rule(
        "report_queue",
        "recommendedLabels",
        Some("'[]'::jsonb"),
        "'{}'",
    ),
    rule("report_queue", "strictAccess", Some("false"), "false"),
    rule("setting", "description", None, "''"),
    rule(
        "communication_template",
        "createdAt",
        None,
        "updatedAt, else the snapshot time",
    ),
    rule(
        "communication_template",
        "updatedAt",
        None,
        "createdAt, else the snapshot time",
    ),
    rule(
        "safelink_rule",
        "source",
        Some("'ozone/default'"),
        "'ozone/default'",
    ),
    rule(
        "safelink_event",
        "source",
        Some("'ozone/default'"),
        "'ozone/default'",
    ),
    rule("expiring_tag", "convoId", Some("''"), "''"),
];

/// The literal read in place of `table.column` when the source lacks it.
pub fn missing(table: &str, column: &str) -> Option<&'static str> {
    NULL_MAP
        .iter()
        .find(|r| r.table == table && r.column == column)
        .and_then(|r| r.missing)
}

/// Whether [`NULL_MAP`] names `table.column`.
pub fn covered(table: &str, column: &str) -> bool {
    NULL_MAP
        .iter()
        .any(|r| r.table == table && r.column == column)
}

/// Where one `COPY` column's value comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Src {
    /// One source column, possibly reshaped.
    Direct(&'static str, &'static str),
    /// Computed by the named derivation from these source columns.
    Derived(&'static str, &'static [(&'static str, &'static str)]),
    /// A constant, or a value the import computes without a source column.
    Const,
}

/// One column a `COPY` lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyColumn {
    /// The target column.
    pub name: &'static str,
    /// Its source.
    pub src: Src,
    /// Whether the target column is `NOT NULL`.
    pub not_null: bool,
}

/// A `COPY` column.
pub const fn col(name: &'static str, src: Src, not_null: bool) -> CopyColumn {
    CopyColumn {
        name,
        src,
        not_null,
    }
}

/// One target table's `COPY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyTable {
    /// The target table.
    pub table: &'static str,
    /// Its columns, in the order its rows are encoded.
    pub columns: &'static [CopyColumn],
}

impl CopyTable {
    /// The column names, for the statement.
    pub fn names(&self) -> Vec<&'static str> {
        self.columns.iter().map(|c| c.name).collect()
    }
}

/// The derivations a `Derived` column may name: each returns a value for
/// every input null or missing, or a named `ImportSourceInvalid`.
pub const TOTAL_DERIVATIONS: &[&str] = &[
    "subject_record_path",
    "label_sig",
    "outbox_ref",
    "outbox_times",
    "outbox_confirmed_at",
    "outbox_holders",
    "outbox_parents",
    "report_reporter_did",
    "report_stat_group_key",
    "template_times",
    "event_subject",
    "event_meta",
];

/// Source columns the import reads but does not copy to a column of their
/// own, each with where it goes.
pub const NOT_CARRIED: &[(&str, &str, &str)] = &[
    ("moderation_event", "reversedAt", "meta.ozoneReversedAt"),
    ("moderation_event", "reversedBy", "meta.ozoneReversedBy"),
    (
        "moderation_event",
        "reversedReason",
        "meta.ozoneReversedReason",
    ),
    ("moderation_event", "legacyRefId", "meta.legacyRefId"),
    (
        "label",
        "signingKeyId",
        "the re-sign rule; signed_by_key is null",
    ),
    (
        "blob_push_event",
        "subjectUri",
        "the pending-lift ref's fallback",
    ),
    (
        "repo_push_event",
        "id",
        "outbox ids are generated; items name it",
    ),
    (
        "record_push_event",
        "id",
        "outbox ids are generated; items name it",
    ),
    (
        "blob_push_event",
        "id",
        "outbox ids are generated; items name it",
    ),
    ("record_push_event", "eventType", "the target kind"),
    ("blob_push_event", "eventType", "the target kind"),
    ("record_push_event", "subjectDid", "the row's did"),
    ("blob_push_event", "subjectDid", "the row's did"),
    ("record_push_event", "takedownRef", "the ref"),
    ("blob_push_event", "takedownRef", "the ref"),
    ("record_push_event", "confirmedAt", "the push state"),
    ("blob_push_event", "confirmedAt", "the push state"),
    ("record_push_event", "lastAttempted", "the row's times"),
    ("blob_push_event", "lastAttempted", "the row's times"),
    ("repo_push_event", "attempts", "an item; attempts are reset"),
    (
        "record_push_event",
        "attempts",
        "an item; attempts are reset",
    ),
    ("blob_push_event", "attempts", "an item; attempts are reset"),
    ("account_strike", "*", "recomputed from the events"),
    ("job_cursor", "*", "service_state cursors"),
    ("firehose_cursor", "*", "service_state cursors"),
    ("signing_key", "*", "the identity's keys"),
    ("member", "role", "member_role"),
    (
        "inbox_notification_preference",
        "push",
        "each null category",
    ),
];

/// Every `COPY` the import makes.
pub const COPY_COLUMNS: &[CopyTable] = &[
    super::map::events::COPY,
    super::map::statuses::COPY,
    super::map::outbox::COPY,
    super::map::reports::QUEUE_COPY,
    super::map::reports::REPORT_COPY,
    super::map::reports::ACTIVITY_COPY,
    super::map::reports::ASSIGNMENT_COPY,
    super::map::reports::STAT_COPY,
    super::map::misc::SETTING_COPY,
    super::map::misc::SET_DETAIL_COPY,
    super::map::misc::SET_VALUE_COPY,
    super::map::misc::TEMPLATE_COPY,
    super::map::misc::SAFELINK_RULE_COPY,
    super::map::misc::SAFELINK_EVENT_COPY,
    super::map::misc::SCHEDULED_COPY,
    super::map::misc::EXPIRING_TAG_COPY,
    super::map::misc::INBOX_NOTIFICATION_COPY,
    super::map::misc::INBOX_PREFERENCE_COPY,
    super::map::misc::INBOX_SEEN_COPY,
    super::map::misc::VERIFICATION_COPY,
];

#[cfg(test)]
mod tests {
    use super::super::columns::{OZONE_COLUMNS, OzoneColumn};
    use super::super::version::{OZONE_MIGRATIONS, position};
    use super::*;

    /// The column's state at prefix `p` (the first `p + 1` migrations):
    /// `None` when missing, else whether it is nullable.
    fn at(table: &str, column: &str, p: usize) -> Option<bool> {
        let mut state = None;
        for c in OZONE_COLUMNS
            .iter()
            .filter(|c: &&OzoneColumn| c.table == table && c.column == column)
        {
            if position(c.at).is_some_and(|q| q <= p) {
                state = if c.dropped { None } else { Some(c.nullable) };
            }
        }
        state
    }

    fn table_at(table: &str, p: usize) -> bool {
        OZONE_COLUMNS
            .iter()
            .any(|c| c.table == table && position(c.at).is_some_and(|q| q <= p))
    }

    fn inventory_has(table: &str, column: &str) -> bool {
        column == "*" && OZONE_COLUMNS.iter().any(|c| c.table == table)
            || OZONE_COLUMNS
                .iter()
                .any(|c| c.table == table && c.column == column)
    }

    /// Every `NOT NULL` target fed directly from a source column has a value
    /// at every prefix where its table exists: the column is there and `NOT
    /// NULL`, or the map says what a null or a missing column is written as.
    #[test]
    fn every_not_null_copy_column_has_a_value_at_every_version() {
        for t in COPY_COLUMNS {
            for c in t.columns {
                if let Src::Direct(st, sc) = c.src {
                    assert!(
                        inventory_has(st, sc),
                        "{}.{} names {st}.{sc}",
                        t.table,
                        c.name
                    );
                }
                if let Src::Derived(f, inputs) = c.src {
                    assert!(
                        TOTAL_DERIVATIONS.contains(&f),
                        "{}.{}: {f}",
                        t.table,
                        c.name
                    );
                    for (st, sc) in inputs {
                        assert!(inventory_has(st, sc), "{f} reads {st}.{sc}");
                    }
                }
                let Src::Direct(st, sc) = c.src else { continue };
                if !c.not_null {
                    continue;
                }
                for (p, name) in OZONE_MIGRATIONS.iter().enumerate() {
                    if !table_at(st, p) {
                        continue;
                    }
                    match at(st, sc, p) {
                        Some(false) => {}
                        Some(true) => assert!(
                            covered(st, sc),
                            "{st}.{sc} is nullable at {} and feeds {}.{}",
                            name,
                            t.table,
                            c.name
                        ),
                        None => assert!(
                            covered(st, sc),
                            "{st}.{sc} is missing at {} and feeds {}.{}",
                            name,
                            t.table,
                            c.name
                        ),
                    }
                }
            }
        }
    }

    /// Every inventory column of a table a `COPY` reads is a source, an input
    /// or listed as not carried, so a new Ozone column cannot pass unseen.
    #[test]
    fn every_read_column_is_carried_or_named() {
        let mut read: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        let mut used: std::collections::BTreeSet<(&str, &str)> = std::collections::BTreeSet::new();
        for t in COPY_COLUMNS {
            for c in t.columns {
                match c.src {
                    Src::Direct(st, sc) => {
                        read.insert(st);
                        used.insert((st, sc));
                    }
                    Src::Derived(_, inputs) => {
                        for (st, sc) in inputs {
                            read.insert(st);
                            used.insert((st, sc));
                        }
                    }
                    Src::Const => {}
                }
            }
        }
        let mut unseen = Vec::new();
        for c in OZONE_COLUMNS {
            if !read.contains(c.table) {
                continue;
            }
            let named = used.contains(&(c.table, c.column))
                || NOT_CARRIED
                    .iter()
                    .any(|(t, col, _)| *t == c.table && (*col == c.column || *col == "*"));
            if !named {
                unseen.push(format!("{}.{}", c.table, c.column));
            }
        }
        assert!(
            unseen.is_empty(),
            "read by no COPY and not listed: {unseen:?}"
        );
    }

    #[test]
    fn missing_values_are_literals() {
        assert_eq!(
            missing("moderation_subject_status", "hostingStatus"),
            Some("'unknown'")
        );
        assert_eq!(missing("moderation_event", "modTool"), None);
        for r in NULL_MAP {
            assert!(
                OZONE_COLUMNS
                    .iter()
                    .any(|c| c.table == r.table && c.column == r.column),
                "{}.{} is not in the inventory",
                r.table,
                r.column
            );
        }
    }
}
