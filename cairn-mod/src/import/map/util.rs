//! Small helpers the table mappings share: streaming one source select in
//! batches, and turning Ozone's optional times into fields with an item
//! when they do not parse.

use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::PgConnection;
use sqlx::postgres::PgRow;

use super::super::items::DataItem;
use super::super::read::SrcRow;
use super::super::refusal::Refusal;
use super::super::source::Cursor;
use crate::db::copy::Field;

/// A declared cursor over `sql` on the source, read batch by batch.
pub struct Stream {
    cur: Option<Cursor>,
    table: &'static str,
}

impl Stream {
    /// Declare cursor `name` over `sql` (`None`: the source has no such
    /// table, so the stream is empty).
    ///
    /// # Errors
    ///
    /// The declare failed.
    pub async fn open(
        src: &mut PgConnection,
        name: &str,
        table: &'static str,
        sql: Option<String>,
    ) -> Result<Self, Refusal> {
        let cur = match sql {
            Some(s) => Some(
                Cursor::declare(src, name, &s)
                    .await
                    .map_err(|e| Refusal::source_read(&e, table))?,
            ),
            None => None,
        };
        Ok(Self { cur, table })
    }

    /// The next batch; empty when done.
    ///
    /// # Errors
    ///
    /// The fetch failed.
    pub async fn next(&mut self, src: &mut PgConnection) -> Result<Vec<PgRow>, Refusal> {
        match &mut self.cur {
            Some(c) => c
                .next(src)
                .await
                .map_err(|e| Refusal::source_read(&e, self.table)),
            None => Ok(Vec::new()),
        }
    }

    /// Close the cursor.
    ///
    /// # Errors
    ///
    /// The close failed.
    pub async fn close(self, src: &mut PgConnection) -> Result<(), Refusal> {
        if let Some(c) = self.cur {
            c.close(src).await.map_err(|e| Refusal::source(&e))?;
        }
        Ok(())
    }
}

/// An optional time: the field, and an item (`time_unparsed`, with the
/// column and the text's length) when the text does not parse, which is
/// then written as null.
///
/// # Errors
///
/// The value could not be decoded.
pub fn opt_time(
    r: &SrcRow<'_>,
    c: &str,
    table: &'static str,
    id: &str,
    items: &mut Vec<DataItem>,
) -> Result<Option<DateTime<Utc>>, Refusal> {
    match r.opt_time(c)? {
        Ok(t) => Ok(t),
        Err(len) => {
            items.push(DataItem::transformed(
                table,
                id,
                "time_unparsed",
                json!({"column": c, "bytes": len}),
            ));
            Ok(None)
        }
    }
}

/// [`opt_time`] as a field.
///
/// # Errors
///
/// The value could not be decoded.
pub fn opt_time_field(
    r: &SrcRow<'_>,
    c: &str,
    table: &'static str,
    id: &str,
    items: &mut Vec<DataItem>,
) -> Result<Field, Refusal> {
    Ok(Field::time_opt(opt_time(r, c, table, id, items)?))
}

/// A JSON list of integers as `bigint[]` elements (null and missing as
/// none); a non-integer element is `ImportSourceInvalid`.
///
/// # Errors
///
/// A non-integer element.
pub fn ints(v: Option<&serde_json::Value>, what: &str) -> Result<Option<Vec<i64>>, Refusal> {
    match v {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Array(a)) => a
            .iter()
            .map(|x| {
                x.as_i64()
                    .ok_or_else(|| Refusal::SourceInvalid(format!("{what}: a non-integer id")))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        Some(_) => Err(Refusal::SourceInvalid(format!("{what}: not a list of ids"))),
    }
}

/// An `i64` that must fit an `integer` column.
///
/// # Errors
///
/// Out of range.
pub fn int4(v: Option<i64>, what: &str) -> Result<Option<i32>, Refusal> {
    v.map(|n| {
        i32::try_from(n).map_err(|_| Refusal::SourceInvalid(format!("{what}: {n} is out of range")))
    })
    .transpose()
}
