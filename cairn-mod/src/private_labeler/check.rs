//! The check every Umbrae record passes before it is stored.
//!
//! A record is validated with Umbrae's own labeler rules
//! (`umbrae_lexicons::validate_labeler_record`), against a validation key:
//! the record's URI as Umbrae addresses a labeler's records, built from the
//! labeler's Umbrae id, the collection and the rkey. That URI is never
//! stored, sent or resolved. The rules check, among others, that the author is the labeler
//! and a label's `src` its id, that labels and audiences have TID rkeys and
//! the singletons rkey `self`, that a label's subject is a public account
//! or record, an Umbrae post or an Umbrae repost, and that a label's audience
//! is a TID.
//!
//! A record that fails is a bug in the builder: the write fails, and with
//! it the event or the save that asked for it. The error carries the rule,
//! never the record's content.

use umbrae_core::drisl::{self, DrislError, Value};
use umbrae_core::uri::UriError;
use umbrae_lexicons::{Invalid, LabelerRecord, validate_labeler_record};

use super::lex::{LexError, to_drisl};
use super::records::Collection;

/// A record that passed: what Umbrae read it as, and its CID.
#[derive(Debug, Clone, PartialEq)]
pub struct Checked {
    /// The record as Umbrae's rules read it.
    pub record: LabelerRecord,
    /// Its CID: the DRISL record CID of its data-model form.
    pub cid: String,
}

/// Why a record may not be stored.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum RecordError {
    /// The id, collection or rkey makes no record URI.
    #[error("not an Umbrae record key: {0}")]
    Key(UriError),
    /// The value has no data-model form.
    #[error("not an Umbrae record value: {0}")]
    Lex(#[from] LexError),
    /// The value is not an object.
    #[error("not an Umbrae record value: a record must be an object")]
    NotAnObject,
    /// Umbrae's rules refuse it.
    #[error("{0}")]
    Invalid(Invalid),
    /// It does not encode as a DRISL record.
    #[error("not an Umbrae record value: {0}")]
    Encode(DrislError),
    /// Umbrae's rules do not read the collection as a labeler record.
    #[error("not an Umbrae labeler collection")]
    NotLabelerRecord,
}

/// Check `value`, the record at `collection`/`rkey` of the Umbrae labeler
/// whose id is `umbrae_id`.
///
/// # Errors
///
/// [`RecordError`]: the record must not be stored.
pub fn check(
    umbrae_id: &str,
    collection: Collection,
    rkey: &str,
    value: &serde_json::Value,
) -> Result<Checked, RecordError> {
    let uri = umbrae::labeler::labeler_space(umbrae_id)
        .and_then(|labeler| labeler.record(umbrae_id, collection.nsid(), rkey))
        .map_err(RecordError::Key)?;
    let data = to_drisl(value)?;
    let Value::Map(map) = &data else {
        return Err(RecordError::NotAnObject);
    };
    // Umbrae's labeler record types are open: a type a later Umbrae adds is
    // refused here (`_`), never stored as one cairn knows.
    let record = match validate_labeler_record(&uri, map).map_err(RecordError::Invalid)? {
        Some(
            r @ (LabelerRecord::Label(_)
            | LabelerRecord::Profile(_)
            | LabelerRecord::Policies(_)
            | LabelerRecord::Reasons(_)
            | LabelerRecord::Audience(_)),
        ) => r,
        Some(_) | None => return Err(RecordError::NotLabelerRecord),
    };
    let bytes = drisl::encode(&data).map_err(RecordError::Encode)?;
    let cid = drisl::record_cid(&bytes).map_err(RecordError::Encode)?;
    Ok(Checked {
        record,
        cid: cid.to_string(),
    })
}
