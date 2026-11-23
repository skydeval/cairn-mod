//! `COPY … FROM STDIN (FORMAT binary)`: the encoder of PostgreSQL's binary
//! copy format, and one call that streams a batch of rows into a table.
//!
//! A batch is encoded in memory and sent in one stream; the caller bounds it
//! (the import's batches are one source fetch). Every column a statement
//! lists is sent, a null included; a column it does not list takes its
//! default, so a caller leaves out an identity column to have it assigned.

use chrono::{DateTime, NaiveDate, Utc};
use sqlx::PgConnection;

/// The binary format's signature, flags and header extension length.
const HEADER: &[u8] = b"PGCOPY\n\xff\r\n\0\0\0\0\0\0\0\0\0";

/// Microseconds between the Unix epoch and PostgreSQL's (2000-01-01).
const PG_EPOCH_MICROS: i64 = 946_684_800_000_000;

/// The type OIDs of array elements.
const TEXT_OID: u32 = 25;
const INT8_OID: u32 = 20;

/// One field's value.
#[derive(Debug, Clone, PartialEq)]
pub enum Field {
    /// SQL null.
    Null,
    /// `boolean`.
    Bool(bool),
    /// `smallint`.
    Int2(i16),
    /// `integer`.
    Int4(i32),
    /// `bigint`.
    Int8(i64),
    /// `text` or `varchar`.
    Text(String),
    /// `bytea`.
    Bytes(Vec<u8>),
    /// `jsonb`.
    Jsonb(serde_json::Value),
    /// `timestamptz`; `-infinity` and `infinity` as PostgreSQL's sentinels.
    Timestamptz(DateTime<Utc>),
    /// `timestamptz` `-infinity`.
    NegInfinity,
    /// `date`.
    Date(NaiveDate),
    /// `text[]`.
    TextArray(Vec<String>),
    /// `bigint[]`.
    Int8Array(Vec<i64>),
}

impl Field {
    /// A text field, or null.
    pub fn text_opt(v: Option<impl Into<String>>) -> Self {
        v.map_or(Self::Null, |s| Self::Text(s.into()))
    }

    /// A `bigint` field, or null.
    pub fn int8_opt(v: Option<i64>) -> Self {
        v.map_or(Self::Null, Self::Int8)
    }

    /// An `integer` field, or null.
    pub fn int4_opt(v: Option<i32>) -> Self {
        v.map_or(Self::Null, Self::Int4)
    }

    /// A `boolean` field, or null.
    pub fn bool_opt(v: Option<bool>) -> Self {
        v.map_or(Self::Null, Self::Bool)
    }

    /// A `timestamptz` field, or null.
    pub fn time_opt(v: Option<DateTime<Utc>>) -> Self {
        v.map_or(Self::Null, Self::Timestamptz)
    }

    /// A `bytea` field, or null.
    pub fn bytes_opt(v: Option<Vec<u8>>) -> Self {
        v.map_or(Self::Null, Self::Bytes)
    }

    /// A `jsonb` field, or null.
    pub fn jsonb_opt(v: Option<serde_json::Value>) -> Self {
        v.map_or(Self::Null, Self::Jsonb)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        fn with_len(out: &mut Vec<u8>, body: &[u8]) {
            let n = i32::try_from(body.len()).expect("a field under 2 GiB");
            out.extend_from_slice(&n.to_be_bytes());
            out.extend_from_slice(body);
        }
        match self {
            Self::Null => out.extend_from_slice(&(-1_i32).to_be_bytes()),
            Self::Bool(b) => with_len(out, &[u8::from(*b)]),
            Self::Int2(n) => with_len(out, &n.to_be_bytes()),
            Self::Int4(n) => with_len(out, &n.to_be_bytes()),
            Self::Int8(n) => with_len(out, &n.to_be_bytes()),
            Self::Text(s) => with_len(out, s.as_bytes()),
            Self::Bytes(b) => with_len(out, b),
            Self::Jsonb(v) => {
                let mut body = vec![1_u8];
                body.extend_from_slice(v.to_string().as_bytes());
                with_len(out, &body);
            }
            Self::Timestamptz(t) => {
                with_len(out, &(t.timestamp_micros() - PG_EPOCH_MICROS).to_be_bytes());
            }
            Self::NegInfinity => with_len(out, &i64::MIN.to_be_bytes()),
            Self::Date(d) => {
                let epoch = NaiveDate::from_ymd_opt(2000, 1, 1).expect("a date");
                let days = i32::try_from((*d - epoch).num_days()).expect("a date in range");
                with_len(out, &days.to_be_bytes());
            }
            Self::TextArray(items) => {
                let elems: Vec<Vec<u8>> = items.iter().map(|s| s.as_bytes().to_vec()).collect();
                with_len(out, &array(TEXT_OID, &elems));
            }
            Self::Int8Array(items) => {
                let elems: Vec<Vec<u8>> = items.iter().map(|n| n.to_be_bytes().to_vec()).collect();
                with_len(out, &array(INT8_OID, &elems));
            }
        }
    }
}

/// A one-dimensional array of non-null elements in the binary format (an
/// empty one has no dimension).
fn array(oid: u32, elems: &[Vec<u8>]) -> Vec<u8> {
    let mut b = Vec::new();
    let dims: i32 = i32::from(!elems.is_empty());
    b.extend_from_slice(&dims.to_be_bytes());
    b.extend_from_slice(&0_i32.to_be_bytes());
    b.extend_from_slice(&oid.to_be_bytes());
    if !elems.is_empty() {
        let n = i32::try_from(elems.len()).expect("an array under 2^31 elements");
        b.extend_from_slice(&n.to_be_bytes());
        b.extend_from_slice(&1_i32.to_be_bytes());
        for e in elems {
            let len = i32::try_from(e.len()).expect("an element under 2 GiB");
            b.extend_from_slice(&len.to_be_bytes());
            b.extend_from_slice(e);
        }
    }
    b
}

/// One batch of rows for one statement, encoded.
#[derive(Debug)]
pub struct Batch {
    columns: usize,
    rows: u64,
    buf: Vec<u8>,
}

impl Batch {
    /// An empty batch of rows of `columns` fields each.
    pub fn new(columns: usize) -> Self {
        Self {
            columns,
            rows: 0,
            buf: HEADER.to_vec(),
        }
    }

    /// Add one row.
    ///
    /// # Panics
    ///
    /// The row's length is not the batch's column count: a writer's bug,
    /// caught before anything is sent.
    pub fn push(&mut self, row: &[Field]) {
        assert_eq!(
            row.len(),
            self.columns,
            "a COPY row has one field per listed column"
        );
        let n = i16::try_from(row.len()).expect("under 32 768 columns");
        self.buf.extend_from_slice(&n.to_be_bytes());
        for f in row {
            f.encode(&mut self.buf);
        }
        self.rows += 1;
    }

    /// The rows added.
    pub fn len(&self) -> u64 {
        self.rows
    }

    /// Whether no row was added.
    pub fn is_empty(&self) -> bool {
        self.rows == 0
    }

    /// The encoded stream, with its trailer.
    pub fn finish(mut self) -> Vec<u8> {
        self.buf.extend_from_slice(&(-1_i16).to_be_bytes());
        self.buf
    }
}

/// The statement that copies into `table`'s `columns`.
pub fn statement(table: &str, columns: &[&str]) -> String {
    let cols: Vec<String> = columns
        .iter()
        .map(|c| format!("\"{}\"", c.replace('"', "\"\"")))
        .collect();
    format!(
        "COPY {table} ({}) FROM STDIN (FORMAT binary)",
        cols.join(", ")
    )
}

/// Copy `batch` into `table`'s `columns` on `conn`, ending the `COPY`
/// before returning; an empty batch sends nothing. Returns the rows copied.
///
/// # Errors
///
/// The server refused the stream or a row.
pub async fn copy_in(
    conn: &mut PgConnection,
    table: &str,
    columns: &[&str],
    batch: Batch,
) -> Result<u64, sqlx::Error> {
    if batch.is_empty() {
        return Ok(0);
    }
    let mut copy = conn.copy_in_raw(&statement(table, columns)).await?;
    copy.send(batch.finish()).await?;
    copy.finish().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_encode_as_the_binary_format_does() {
        let mut out = Vec::new();
        Field::Null.encode(&mut out);
        assert_eq!(out, (-1_i32).to_be_bytes());
        out.clear();
        Field::Int8(1).encode(&mut out);
        assert_eq!(out, [0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 1]);
        out.clear();
        Field::Text("ab".into()).encode(&mut out);
        assert_eq!(out, [0, 0, 0, 2, b'a', b'b']);
        out.clear();
        Field::Jsonb(serde_json::json!({})).encode(&mut out);
        assert_eq!(out, [0, 0, 0, 3, 1, b'{', b'}']);
        out.clear();
        let t = DateTime::parse_from_rfc3339("2000-01-01T00:00:01Z")
            .unwrap()
            .with_timezone(&Utc);
        Field::Timestamptz(t).encode(&mut out);
        assert_eq!(&out[4..], 1_000_000_i64.to_be_bytes());
        out.clear();
        Field::Date(NaiveDate::from_ymd_opt(2000, 1, 2).unwrap()).encode(&mut out);
        assert_eq!(out, [0, 0, 0, 4, 0, 0, 0, 1]);
        out.clear();
        Field::TextArray(Vec::new()).encode(&mut out);
        assert_eq!(&out[4..], [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 25]);
        out.clear();
        Field::TextArray(vec!["x".into()]).encode(&mut out);
        assert_eq!(
            &out[4..],
            [
                0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 25, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, b'x'
            ]
        );
    }

    #[test]
    fn a_batch_has_the_header_and_trailer() {
        let mut b = Batch::new(1);
        b.push(&[Field::Bool(true)]);
        assert_eq!(b.len(), 1);
        let bytes = b.finish();
        assert!(bytes.starts_with(HEADER));
        assert!(bytes.ends_with(&[0xff, 0xff]));
        assert_eq!(
            statement("label", &["src", "a\"b"]),
            "COPY label (\"src\", \"a\"\"b\") FROM STDIN (FORMAT binary)"
        );
    }
}
