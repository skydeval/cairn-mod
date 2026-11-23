//! Reading source rows by presence: each table's select built from the
//! columns the source has, a missing column read as the value its Ozone
//! migration filled ([`super::nulls::NULL_MAP`]), and typed getters over the
//! rows a cursor fetches.
//!
//! Every column is read through one of four types: text (`::text`, which
//! covers Ozone's `varchar` times, kept verbatim and parsed here), a
//! `bigint`, a `boolean`, or JSON (`to_jsonb`, which covers Ozone's `jsonb`
//! lists and objects and any SQL array).

use chrono::{DateTime, NaiveDate, Utc};
use serde_json::Value;
use sqlx::Row;
use sqlx::postgres::PgRow;

use super::refusal::Refusal;
use super::source::{Shape, ident};

/// A column's read type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ty {
    /// `::text`.
    Text,
    /// `::bigint`.
    Int,
    /// `::boolean`.
    Bool,
    /// `to_jsonb(…)`.
    Json,
}

impl Ty {
    fn null(self) -> &'static str {
        match self {
            Self::Text => "NULL::text",
            Self::Int => "NULL::bigint",
            Self::Bool => "NULL::boolean",
            Self::Json => "NULL::jsonb",
        }
    }

    fn cast(self, expr: &str) -> String {
        match self {
            Self::Text => format!("({expr})::text"),
            Self::Int => format!("({expr})::bigint"),
            Self::Bool => format!("({expr})::boolean"),
            Self::Json => format!("to_jsonb({expr})"),
        }
    }
}

/// One column a select reads.
pub type Col = (&'static str, Ty);

/// The select list of `cols` of `table` (aliased `alias`), each as its
/// read type: a present column as it is, a missing one as
/// [`super::nulls::missing`] gives it, else null. Each is aliased by its
/// Ozone name.
pub fn select_list(shape: &Shape, table: &str, alias: &str, cols: &[Col]) -> String {
    cols.iter()
        .map(|(c, ty)| {
            let expr = if shape.has_column(table, c) {
                ty.cast(&format!("{alias}.{}", ident(c)))
            } else {
                match super::nulls::missing(table, c) {
                    Some(lit) => ty.cast(lit),
                    None => ty.null().to_owned(),
                }
            };
            format!("{expr} AS {}", ident(c))
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// `SELECT <cols> FROM <table> <alias> <rest>`, or `None` when the source
/// has no such table (it reads as empty).
pub fn select(shape: &Shape, table: &str, cols: &[Col], rest: &str) -> Option<String> {
    shape.has_table(table).then(|| {
        format!(
            "SELECT {} FROM {} t {rest}",
            select_list(shape, table, "t", cols),
            ident(table)
        )
    })
}

/// A fetched source row, read by its Ozone column names.
#[derive(Clone, Copy)]
pub struct SrcRow<'a> {
    /// The table, for errors.
    pub table: &'static str,
    row: &'a PgRow,
}

impl<'a> SrcRow<'a> {
    /// The row.
    pub fn new(table: &'static str, row: &'a PgRow) -> Self {
        Self { table, row }
    }

    fn get<T>(&self, c: &str) -> Result<Option<T>, Refusal>
    where
        T: for<'r> sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres>,
    {
        self.row.try_get::<Option<T>, _>(c).map_err(|e| {
            Refusal::SourceInvalid(format!(
                "{}.{c} could not be read: {e}",
                self.table
            ))
        })
    }

    /// A text column.
    ///
    /// # Errors
    ///
    /// The value could not be decoded.
    pub fn text(&self, c: &str) -> Result<Option<String>, Refusal> {
        self.get::<String>(c)
    }

    /// A `bigint` column.
    ///
    /// # Errors
    ///
    /// The value could not be decoded.
    pub fn int(&self, c: &str) -> Result<Option<i64>, Refusal> {
        self.get::<i64>(c)
    }

    /// A `boolean` column.
    ///
    /// # Errors
    ///
    /// The value could not be decoded.
    pub fn boolean(&self, c: &str) -> Result<Option<bool>, Refusal> {
        self.get::<bool>(c)
    }

    /// A JSON column.
    ///
    /// # Errors
    ///
    /// The value could not be decoded.
    pub fn json(&self, c: &str) -> Result<Option<Value>, Refusal> {
        self.get::<Value>(c)
    }

    /// A required text column.
    ///
    /// # Errors
    ///
    /// Null, or undecodable: `ImportSourceInvalid`.
    pub fn req_text(&self, c: &str, key: &dyn std::fmt::Display) -> Result<String, Refusal> {
        self.text(c)?.ok_or_else(|| self.null(c, key))
    }

    /// A required `bigint` column.
    ///
    /// # Errors
    ///
    /// Null, or undecodable: `ImportSourceInvalid`.
    pub fn req_int(&self, c: &str, key: &dyn std::fmt::Display) -> Result<i64, Refusal> {
        self.int(c)?.ok_or_else(|| self.null(c, key))
    }

    /// A required time, parsed as Ozone stores times.
    ///
    /// # Errors
    ///
    /// Null or unparseable: `ImportSourceInvalid`.
    pub fn req_time(&self, c: &str, key: &dyn std::fmt::Display) -> Result<DateTime<Utc>, Refusal> {
        let t = self.req_text(c, key)?;
        ozone_time(&t).ok_or_else(|| {
            Refusal::SourceInvalid(format!(
                "{} {key}: {c} is not a time ({} bytes)",
                self.table,
                t.len()
            ))
        })
    }

    /// An optional time: `Ok(None)` for null, `Err(text length)` when the
    /// text does not parse (the caller writes null with an item).
    ///
    /// # Errors
    ///
    /// Undecodable.
    pub fn opt_time(&self, c: &str) -> Result<Result<Option<DateTime<Utc>>, usize>, Refusal> {
        Ok(match self.text(c)? {
            None => Ok(None),
            Some(t) => ozone_time(&t).map(Some).ok_or(t.len()),
        })
    }

    /// The row as JSON, by `cols`, for a held row.
    ///
    /// # Errors
    ///
    /// A value could not be decoded.
    pub fn to_json(&self, cols: &[Col]) -> Result<Value, Refusal> {
        let mut m = serde_json::Map::new();
        for (c, ty) in cols {
            let v = match ty {
                Ty::Text => self.text(c)?.map(Value::String),
                Ty::Int => self.int(c)?.map(Value::from),
                Ty::Bool => self.boolean(c)?.map(Value::Bool),
                Ty::Json => self.json(c)?,
            };
            m.insert((*c).to_owned(), v.unwrap_or(Value::Null));
        }
        Ok(Value::Object(m))
    }

    fn null(&self, c: &str, key: &dyn std::fmt::Display) -> Refusal {
        Refusal::SourceInvalid(format!("{} {key}: {c} is null", self.table))
    }
}

/// A time Ozone stored as text: an ISO 8601 time (`toISOString()`), or the
/// text of a `now()` default or a `timestamptz` cast
/// (`2026-01-01 00:00:00.123+00`).
pub fn ozone_time(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    DateTime::parse_from_rfc3339(s)
        .or_else(|_| DateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f%#z"))
        .or_else(|_| DateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f%#z"))
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

/// An ISO calendar date (`YYYY-MM-DD`).
pub fn ozone_date(s: &str) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(s.trim(), "%Y-%m-%d").ok()
}

/// A JSON list of strings, null and missing as empty; a non-string
/// element is kept as its JSON text.
pub fn strings(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| match x {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Ozone's space-separated label values: split on spaces, empties dropped.
pub fn label_vals(v: Option<&str>) -> Vec<String> {
    v.map(|s| {
        s.split(' ')
            .filter(|x| !x.is_empty())
            .map(str::to_owned)
            .collect()
    })
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ozone_times_parse_in_both_forms() {
        let a = ozone_time("2026-01-01T00:00:00.123Z").unwrap();
        let b = ozone_time("2026-01-01 00:00:00.123+00").unwrap();
        assert_eq!(a, b);
        assert!(ozone_time("yesterday").is_none());
        assert_eq!(ozone_date("2026-03-18").unwrap().to_string(), "2026-03-18");
        assert!(ozone_date("2026-3-18x").is_none());
    }

    #[test]
    fn lists_and_values_split_as_ozone_stores_them() {
        assert_eq!(label_vals(Some("a  b ")), ["a", "b"]);
        assert!(label_vals(None).is_empty());
        let v = serde_json::json!(["x", 1]);
        assert_eq!(strings(Some(&v)), ["x", "1"]);
        assert!(strings(Some(&Value::Null)).is_empty());
    }
}
