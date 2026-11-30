//! cairn's own reads of an Umbrae labeler's labels: the subject screen's
//! labels panel, the action panel's negation choices and the labels-only
//! lists. They use Umbrae's current-label rule, never cairn's `label` table,
//! which holds no Umbrae label.
//!
//! The rule (`umbrae::labeler::current_labels`): per `(uri, cid, val, src)`
//! the latest record wins, by `cts` and then rkey, and a negation or an
//! expired label drops out. cairn writes every Umbrae label with no `cid`,
//! so in effect the key is `(uri, val, src)`: each apply, re-apply or
//! negation of a value on a subject replaces the last, whichever version of
//! the subject the moderator was looking at. `audience` is not part of the
//! key either: a later restricted label replaces an open one for everyone.

use sqlx::PgConnection;
use umbrae_lexicons::{Label, LabelerRecord};

use super::check::check;
use super::records::Collection;

/// One stored label record: its rkey and the label as Umbrae reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    /// The record's rkey (a TID).
    pub rkey: String,
    /// The label.
    pub label: Label,
}

/// The Umbrae labeler `labeler_id`'s label records (tombstones left out),
/// on `subject` when given, else on every subject. `umbrae_id` is the
/// labeler's Umbrae id, which every record is checked against.
///
/// # Errors
///
/// A database error, or a stored record that fails the record check (a
/// bug: the read fails rather than show labels a record it can't read
/// might have negated).
pub async fn stored(
    conn: &mut PgConnection,
    labeler_id: i64,
    umbrae_id: &str,
    subject: Option<&str>,
) -> Result<Vec<Stored>, sqlx::Error> {
    // A label record on the old spelling of an Umbrae URI is kept, never
    // read: Umbrae's rules no longer take it, and the ones in force were
    // issued again in the new form ([`super::reissue`]).
    let rows: Vec<(String, serde_json::Value)> = sqlx::query_as(&format!(
        "SELECT rkey, value FROM umbrae_record
         WHERE labeler_id = $1 AND collection = $2 AND value IS NOT NULL
           AND ($3::text IS NULL OR subject = $3)
           AND NOT coalesce({}, false)
         ORDER BY seq",
        crate::model::subject::umbrae_uri::legacy_sql("subject")
    ))
    .bind(labeler_id)
    .bind(Collection::Label.nsid())
    .bind(subject)
    .fetch_all(conn)
    .await?;
    rows.into_iter()
        .map(|(rkey, value)| {
            let checked = check(umbrae_id, Collection::Label, &rkey, &value)
                .map_err(|e| unreadable(&rkey, &e))?;
            match checked.record {
                LabelerRecord::Label(label) => Ok(Stored {
                    rkey,
                    label: *label,
                }),
                // Any other type, one a later Umbrae adds included.
                _ => Err(unreadable(&rkey, &"not a label")),
            }
        })
        .collect()
}

fn unreadable(rkey: &str, e: &dyn std::fmt::Display) -> sqlx::Error {
    sqlx::Error::Decode(format!("umbrae_record label {rkey:?}: {e}").into())
}

/// The labels in effect at `now_ms` (Unix milliseconds) among `rows`,
/// ordered by subject, then value.
pub fn current(rows: &[Stored], now_ms: i64) -> Vec<&Label> {
    umbrae::labeler::current_labels(rows.iter().map(|r| (r.rkey.as_str(), &r.label)), now_ms)
}
