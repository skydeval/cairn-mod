//! The data passes' items and held rows, their counts, and the stored
//! report: the `import_run` row, its items, and the hash that anchors them.
//!
//! **Items never hold PII or secrets**: ids and reason codes, with `detail`
//! limited to structural facts.
//!
//! **The hash** is SHA-256 of [`crate::db::audit::canonical_json`] of
//! `{"run": {…}, "items": […]}`, read back from the target in the import's
//! transaction: `run` has exactly eleven keys, named as the columns (times
//! as RFC 3339 UTC with six fractional digits and `Z`), and `items` is every
//! item in id order with exactly `source_table`, `source_id`, `action`,
//! `reason` and `detail`.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::PgConnection;

use super::kinds::is_held;

/// An item's action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Action {
    /// The row was not written as a row of its table.
    Skipped,
    /// The row was written changed.
    Transformed,
    /// The row was written as it was, with something to know.
    Noted,
    /// A status the re-fold of its events gives differently.
    RefoldDiff,
}

impl Action {
    /// The stored value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Skipped => "skipped",
            Self::Transformed => "transformed",
            Self::Noted => "noted",
            Self::RefoldDiff => "refold_diff",
        }
    }
}

/// One item of a data pass, with the source row when it is held.
#[derive(Debug, Clone, PartialEq)]
pub struct DataItem {
    /// The Ozone table the row was read from (or a pseudo-table: `env`,
    /// `service_record`, …).
    pub source_table: &'static str,
    /// The row's key, never its content.
    pub source_id: String,
    /// What was done.
    pub action: Action,
    /// The reason's code.
    pub reason: &'static str,
    /// Structural facts.
    pub detail: Value,
    /// The source row as read, when the row is held.
    pub held: Option<Value>,
}

impl DataItem {
    /// A noted item.
    pub fn noted(
        source_table: &'static str,
        source_id: impl ToString,
        reason: &'static str,
        detail: Value,
    ) -> Self {
        Self {
            source_table,
            source_id: source_id.to_string(),
            action: Action::Noted,
            reason,
            detail,
            held: None,
        }
    }

    /// A transformed item.
    pub fn transformed(
        source_table: &'static str,
        source_id: impl ToString,
        reason: &'static str,
        detail: Value,
    ) -> Self {
        Self {
            action: Action::Transformed,
            ..Self::noted(source_table, source_id, reason, detail)
        }
    }

    /// A skipped row's item (nothing held).
    pub fn skipped(
        source_table: &'static str,
        source_id: impl ToString,
        reason: &'static str,
        detail: Value,
    ) -> Self {
        Self {
            action: Action::Skipped,
            ..Self::noted(source_table, source_id, reason, detail)
        }
    }

    /// A held row's item: `reason` must be one of the held codes.
    pub fn held(
        source_table: &'static str,
        source_id: impl ToString,
        reason: &'static str,
        detail: Value,
        row: Value,
    ) -> Self {
        debug_assert!(is_held(reason), "{reason} is not a held code");
        Self {
            action: Action::Skipped,
            held: Some(row),
            ..Self::noted(source_table, source_id, reason, detail)
        }
    }
}

/// One table's counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TableCount {
    /// Source rows read.
    pub read: u64,
    /// Target rows written.
    pub written: u64,
    /// Source rows held or skipped.
    pub skipped: u64,
}

/// A pass's counts: per target table, and per item reason. The plan pass
/// and the write pass must give the same.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tally {
    /// Per table.
    pub tables: BTreeMap<&'static str, TableCount>,
    /// Items per reason.
    pub reasons: BTreeMap<&'static str, u64>,
}

impl Tally {
    /// Count `n` source rows of `table` read.
    pub fn read(&mut self, table: &'static str, n: u64) {
        self.tables.entry(table).or_default().read += n;
    }

    /// Count `n` rows of `table` written.
    pub fn written(&mut self, table: &'static str, n: u64) {
        self.tables.entry(table).or_default().written += n;
    }

    /// Count `n` rows of `table` held or skipped.
    pub fn skipped(&mut self, table: &'static str, n: u64) {
        self.tables.entry(table).or_default().skipped += n;
    }

    /// Count the items.
    pub fn items(&mut self, items: &[DataItem]) {
        for i in items {
            *self.reasons.entry(i.reason).or_default() += 1;
        }
    }

    /// The `counts` column: per table, read, written and skipped.
    pub fn counts_json(&self) -> Value {
        let mut m = serde_json::Map::new();
        for (t, c) in &self.tables {
            m.insert(
                (*t).to_owned(),
                json!({"read": c.read, "written": c.written, "skipped": c.skipped}),
            );
        }
        Value::Object(m)
    }

    /// The first difference from `other` (the plan's), named; reasons in
    /// `except` are not compared.
    pub fn difference(&self, other: &Self, except: &[&str]) -> Option<String> {
        for t in self.tables.keys().chain(other.tables.keys()) {
            let (a, b) = (
                self.tables.get(t).copied().unwrap_or_default(),
                other.tables.get(t).copied().unwrap_or_default(),
            );
            if a != b {
                return Some(format!(
                    "{t}: the write pass counted {a:?}, the plan pass {b:?}"
                ));
            }
        }
        for r in self.reasons.keys().chain(other.reasons.keys()) {
            if except.contains(r) {
                continue;
            }
            let (a, b) = (
                self.reasons.get(r).copied().unwrap_or_default(),
                other.reasons.get(r).copied().unwrap_or_default(),
            );
            if a != b {
                return Some(format!(
                    "{r}: the write pass made {a} item(s), the plan pass {b}"
                ));
            }
        }
        None
    }
}

/// Write a batch's items, and each held item's row after its item (whose id
/// it names), on the import's connection with no `COPY` open.
///
/// # Errors
///
/// A database error.
pub async fn write(
    conn: &mut PgConnection,
    run_id: i64,
    items: &[DataItem],
) -> Result<(), sqlx::Error> {
    // The plain items in one statement, in order; each held one by itself.
    let mut plain: Vec<&DataItem> = Vec::new();
    for item in items {
        if item.held.is_none() {
            plain.push(item);
            continue;
        }
        flush(conn, run_id, &plain).await?;
        plain.clear();
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO import_item (run_id, source_table, source_id, action, reason, detail)
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
        )
        .bind(run_id)
        .bind(item.source_table)
        .bind(&item.source_id)
        .bind(item.action.as_str())
        .bind(item.reason)
        .bind(&item.detail)
        .fetch_one(&mut *conn)
        .await?;
        sqlx::query(
            "INSERT INTO import_held_row (run_id, item_id, source_table, row)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(run_id)
        .bind(id)
        .bind(item.source_table)
        .bind(&item.held)
        .execute(&mut *conn)
        .await?;
    }
    flush(conn, run_id, &plain).await
}

async fn flush(
    conn: &mut PgConnection,
    run_id: i64,
    items: &[&DataItem],
) -> Result<(), sqlx::Error> {
    if items.is_empty() {
        return Ok(());
    }
    let tables: Vec<&str> = items.iter().map(|i| i.source_table).collect();
    let ids: Vec<&str> = items.iter().map(|i| i.source_id.as_str()).collect();
    let actions: Vec<&str> = items.iter().map(|i| i.action.as_str()).collect();
    let reasons: Vec<&str> = items.iter().map(|i| i.reason).collect();
    let details: Vec<Value> = items.iter().map(|i| i.detail.clone()).collect();
    sqlx::query(
        "INSERT INTO import_item (run_id, source_table, source_id, action, reason, detail)
         SELECT $1, t, s, a, r, d
         FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::jsonb[])
              WITH ORDINALITY AS u (t, s, a, r, d, n)
         ORDER BY n",
    )
    .bind(run_id)
    .bind(&tables)
    .bind(&ids)
    .bind(&actions)
    .bind(&reasons)
    .bind(&details)
    .execute(conn)
    .await?;
    Ok(())
}

/// The run row's first form: `counts` and `summary` `{}`, `label_head` 0,
/// `finished_at` the snapshot time, no hash. Returns its id.
///
/// # Errors
///
/// A database error.
pub async fn insert_run(
    conn: &mut PgConnection,
    source_version: &str,
    source_schema: &str,
    snapshot_at: DateTime<Utc>,
    options: &Value,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO import_run (source_kind, source_version, source_schema, snapshot_at,
                                 finished_at, options, counts, label_head, summary)
         VALUES ('ozone', $1, $2, $3, $3, $4, '{}', 0, '{}')
         RETURNING id",
    )
    .bind(source_version)
    .bind(source_schema)
    .bind(snapshot_at)
    .bind(options)
    .fetch_one(conn)
    .await
}

/// The run row's final columns, written once every item is.
#[derive(Debug, Clone)]
pub struct Final {
    /// When the write pass ended.
    pub finished_at: DateTime<Utc>,
    /// Per table.
    pub counts: Value,
    /// The report's other contents.
    pub summary: Value,
    /// `max(seq)` of the service DID after the import.
    pub label_head: i64,
    /// The source label sequence's last value.
    pub label_seq_last: Option<i64>,
    /// `max(enforcement_outbox.id)`.
    pub outbox_id_max: Option<i64>,
}

/// Write the run row's final columns, then compute and store its hash;
/// returns the hash.
///
/// # Errors
///
/// A database error.
pub async fn finish_run(
    conn: &mut PgConnection,
    run_id: i64,
    f: &Final,
) -> Result<[u8; 32], sqlx::Error> {
    sqlx::query(
        "UPDATE import_run SET finished_at = $2, counts = $3, summary = $4, label_head = $5,
                               label_seq_last = $6, outbox_id_max = $7
         WHERE id = $1",
    )
    .bind(run_id)
    .bind(f.finished_at)
    .bind(&f.counts)
    .bind(&f.summary)
    .bind(f.label_head)
    .bind(f.label_seq_last)
    .bind(f.outbox_id_max)
    .execute(&mut *conn)
    .await?;
    let hash = report_hash(conn, run_id).await?;
    sqlx::query("UPDATE import_run SET report_sha256 = $2 WHERE id = $1")
        .bind(run_id)
        .bind(&hash[..])
        .execute(&mut *conn)
        .await?;
    Ok(hash)
}

/// A time as the hash writes it.
pub fn hash_time(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}

/// The stored report of run `run_id`, as the hash covers it.
///
/// # Errors
///
/// A database error, or no such run.
pub async fn stored_report(conn: &mut PgConnection, run_id: i64) -> Result<Value, sqlx::Error> {
    type RunRow = (
        String,
        String,
        String,
        DateTime<Utc>,
        DateTime<Utc>,
        Value,
        Value,
        Value,
        i64,
        Option<i64>,
        Option<i64>,
    );
    let r: RunRow = sqlx::query_as(
        "SELECT source_kind, source_version, source_schema, snapshot_at, finished_at, options,
                counts, summary, label_head, label_seq_last, outbox_id_max
         FROM import_run WHERE id = $1",
    )
    .bind(run_id)
    .fetch_one(&mut *conn)
    .await?;
    let run = json!({
        "source_kind": r.0,
        "source_version": r.1,
        "source_schema": r.2,
        "snapshot_at": hash_time(r.3),
        "finished_at": hash_time(r.4),
        "options": r.5,
        "counts": r.6,
        "summary": r.7,
        "label_head": r.8,
        "label_seq_last": r.9,
        "outbox_id_max": r.10,
    });
    let mut items = Vec::new();
    let mut after = 0_i64;
    loop {
        let rows: Vec<(i64, String, String, String, String, Value)> = sqlx::query_as(
            "SELECT id, source_table, source_id, action, reason, detail FROM import_item
             WHERE run_id = $1 AND id > $2 ORDER BY id LIMIT 10000",
        )
        .bind(run_id)
        .bind(after)
        .fetch_all(&mut *conn)
        .await?;
        let Some(last) = rows.last() else { break };
        after = last.0;
        for (_, t, s, a, r, d) in rows {
            items.push(json!({
                "source_table": t, "source_id": s, "action": a, "reason": r, "detail": d,
            }));
        }
    }
    Ok(json!({"run": run, "items": items}))
}

/// The hash of run `run_id`'s stored report.
///
/// # Errors
///
/// A database error.
pub async fn report_hash(conn: &mut PgConnection, run_id: i64) -> Result<[u8; 32], sqlx::Error> {
    let report = stored_report(conn, run_id).await?;
    Ok(proto_blue::crypto::sha256(
        crate::db::audit::canonical_json(&report).as_bytes(),
    ))
}

/// A URL with its user information and password removed; a text that is
/// not a URL (`host[:port]`) loses everything up to its last `@`.
pub fn strip_credentials(s: &str) -> String {
    match url::Url::parse(s) {
        Ok(mut u) if u.has_host() => {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.to_string()
        }
        _ => s.rsplit_once('@').map_or(s, |(_, rest)| rest).to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hash_time_has_six_digits_and_z() {
        let t = DateTime::parse_from_rfc3339("2026-11-14T09:30:00.123456Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(hash_time(t), "2026-11-14T09:30:00.123456Z");
        let t = DateTime::parse_from_rfc3339("2026-11-14T09:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(hash_time(t), "2026-11-14T09:30:00.000000Z");
    }

    #[test]
    fn credentials_never_reach_the_options() {
        assert_eq!(
            strip_credentials("postgresql://ozone:pw@db:5432/ozone"),
            "postgresql://db:5432/ozone"
        );
        assert_eq!(strip_credentials("user:pw@postgres:5432"), "postgres:5432");
        assert_eq!(strip_credentials("postgres"), "postgres");
    }

    #[test]
    fn tallies_name_their_first_difference() {
        let mut a = Tally::default();
        a.read("label", 2);
        a.items(&[DataItem::noted("label", 1, "x", json!({}))]);
        let b = a.clone();
        assert_eq!(a.difference(&b, &[]), None);
        let mut c = a.clone();
        c.items(&[DataItem::noted("label", 2, "x", json!({}))]);
        assert!(c.difference(&a, &[]).unwrap().contains("x:"));
        assert_eq!(c.difference(&a, &["x"]), None);
    }
}
