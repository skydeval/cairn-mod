//! The SQL that tells subject kinds apart: kind filters and joins that
//! mean a kind rather than one subject, each a function of the relation's
//! alias (`""` for none). Every comparison of a prefix-keyed column states
//! the key's prefix and digest beside the exact one, so the lookup keys
//! serve it; a comparison with `''` binds the digest of `''`.

#![deny(clippy::wildcard_enum_match_arm)]

use sqlx::{Postgres, QueryBuilder};

use super::keys::{Pred, dot, pre_empty};
use super::{CHAT_CONVO_COLLECTION, MESSAGE_PATH_PREFIX, Subject, SubjectKind};

/// The account's status: `record_path = '' AND convo_id = ''`, with both
/// prefixes and digests.
pub fn account_status_sql(alias: &str) -> String {
    let a = dot(alias);
    format!(
        "{} AND {}",
        pre_empty(&format!("{a}record_path"), 64),
        pre_empty(&format!("{a}convo_id"), 64)
    )
}

/// Record statuses: a non-empty path that is not a message's.
pub fn record_status_sql(alias: &str) -> String {
    let a = dot(alias);
    format!("{a}record_path <> '' AND {a}record_path NOT LIKE 'chat.bsky.convo.message/%'")
}

/// Every status but the account's: records, messages and conversations
/// (Ozone's `resolveSubjectsForAccount`).
pub fn non_account_status_sql(alias: &str) -> String {
    let a = dot(alias);
    format!("({a}record_path <> '' OR {a}convo_id <> '')")
}

/// Ozone's `conversation` status filter, which takes message statuses too.
pub fn chat_status_sql(alias: &str) -> String {
    let a = dot(alias);
    format!(
        "(({a}convo_id <> '' AND {a}record_path = '') \
         OR {a}record_path LIKE 'chat.bsky.convo.message/%')"
    )
}

/// Account events: `subject_type = 'account'` with the path's empty prefix
/// and digest, for a DID-bound read.
pub fn account_event_sql(alias: &str) -> String {
    let a = dot(alias);
    format!(
        "{a}subject_type = 'account' AND left({a}subject_record_path, 64) = '' \
         AND cairn_key_digest({a}subject_record_path) = cairn_key_digest('')"
    )
}

/// Record events: `subject_type = 'record'`, which the event CHECKs make
/// equal to `subject_uri IS NOT NULL`.
pub fn record_event_sql(alias: &str) -> String {
    format!("{}subject_type = 'record'", dot(alias))
}

/// The events that fold into a DID's account status: its account events
/// and its conversation events with convo id `''`. The path's prefix and
/// digest stand outside the kind test, so every arm binds them; the caller
/// binds the DID.
pub fn account_status_events_sql(alias: &str) -> String {
    let a = dot(alias);
    format!(
        "left({a}subject_record_path, 64) = '' \
         AND cairn_key_digest({a}subject_record_path) = cairn_key_digest('') \
         AND ({a}subject_type = 'account' \
              OR ({a}subject_type = 'convo' AND {a}subject_convo_id = ''))"
    )
}

/// The status key an event row folds into, as two expressions of the row:
/// a record event on a synthetic conversation URI pairs with the
/// conversation's `('', c)`, every other row with `(path, convo id or '')`.
/// An Umbrae post's old-form path is read in its new form
/// (`cairn_umbrae_canonical`, migration 0035): an event keeps the text it
/// was written with, a status was rewritten.
fn event_status_parts(e: &str) -> (String, String) {
    let synthetic =
        format!("{e}subject_type = 'record' AND {e}subject_record_path LIKE 'chat.bsky.convo/%'");
    (
        format!(
            "(CASE WHEN {synthetic} THEN '' ELSE cairn_umbrae_canonical({e}subject_record_path) END)"
        ),
        format!(
            "(CASE WHEN {synthetic} THEN substr({e}subject_record_path, 17) \
             ELSE coalesce({e}subject_convo_id, '') END)"
        ),
    )
}

/// The event-to-status join: status `s` of event `e`, every status-key
/// column bound outside any `CASE`. Pairs the subject key only; a site
/// that pairs by labeler states that beside it.
pub fn event_status_join(s: &str, e: &str) -> String {
    let (s, e) = (dot(s), dot(e));
    let (kp, kc) = event_status_parts(&e);
    format!(
        "{s}did = {e}subject_did \
         AND left({s}record_path, 64) = left({kp}, 64) \
         AND cairn_key_digest({s}record_path) = cairn_key_digest({kp}) \
         AND left({s}convo_id, 64) = left({kc}, 64) \
         AND cairn_key_digest({s}convo_id) = cairn_key_digest({kc}) \
         AND {s}record_path = {kp} AND {s}convo_id = {kc}"
    )
}

/// The status key event `e` folds into, as a row expression `(did, path,
/// convo_id)`, by which a re-fold groups.
pub fn event_status_key_sql(e: &str) -> String {
    let e = dot(e);
    let (kp, kc) = event_status_parts(&e);
    format!("({e}subject_did, {kp}, {kc})")
}

/// The status-to-event join, written from the status side (status `s`
/// outer, event `r` inner): `r`'s subject key bound against the status
/// row's own columns. Three arms: the event whose key is the status's, an
/// event on an Umbrae post written with the old spelling of its URI
/// (`cairn_umbrae_legacy`, migration 0035), and an imported record event on
/// the conversation's synthetic URI.
pub fn status_event_join(s: &str, r: &str) -> String {
    let (s, r) = (dot(s), dot(r));
    format!(
        "{r}subject_did = {s}did AND (\
         (left({r}subject_record_path, 64) = left({s}record_path, 64) \
          AND cairn_key_digest({r}subject_record_path) = cairn_key_digest({s}record_path) \
          AND {r}subject_record_path = {s}record_path \
          AND coalesce({r}subject_convo_id, '') = {s}convo_id \
          AND NOT ({r}subject_type = 'record' AND {r}subject_record_path LIKE 'chat.bsky.convo/%')) \
         OR (left({r}subject_record_path, 64) = left(cairn_umbrae_legacy({s}record_path), 64) \
          AND cairn_key_digest({r}subject_record_path) \
              = cairn_key_digest(cairn_umbrae_legacy({s}record_path)) \
          AND {r}subject_record_path = cairn_umbrae_legacy({s}record_path) \
          AND {r}subject_type = 'record' AND {s}convo_id = '') \
         OR ({s}record_path = '' AND {s}convo_id <> '' \
          AND left({r}subject_record_path, 64) = left('chat.bsky.convo/' || {s}convo_id, 64) \
          AND cairn_key_digest({r}subject_record_path) \
              = cairn_key_digest('chat.bsky.convo/' || {s}convo_id) \
          AND {r}subject_record_path = 'chat.bsky.convo/' || {s}convo_id \
          AND {r}subject_type = 'record'))"
    )
}

/// The status-to-report join: report `r` of status `s`, by the report key
/// of the status's kind. A message status takes its message's reports under
/// its own convo id; every other status the reports of its path with no
/// message, the convo id compared as Ozone's `?? ''`.
pub fn status_report_join(s: &str, r: &str) -> String {
    let (s, r) = (dot(s), dot(r));
    let message = format!("{s}record_path LIKE 'chat.bsky.convo.message/%'");
    let rp = format!("(CASE WHEN {message} THEN '' ELSE {s}record_path END)");
    format!(
        "{r}did = {s}did \
         AND left({r}record_path, 64) = left({rp}, 64) \
         AND cairn_key_digest({r}record_path) = cairn_key_digest({rp}) \
         AND {r}record_path = {rp} \
         AND CASE WHEN {message} \
             THEN {r}subject_message_id = substr({s}record_path, 25) \
                  AND coalesce({r}convo_id, '') = {s}convo_id \
             ELSE coalesce({r}convo_id, '') = {s}convo_id AND {r}subject_message_id IS NULL END"
    )
}

/// The inbox's ticket join: status `s`'s appeal reports `r` with neither
/// chat id, as Ozone's inbox pairs them (an account or record status).
pub fn inbox_ticket_join(s: &str, r: &str) -> String {
    let (s, r) = (dot(s), dot(r));
    format!(
        "{r}did = {s}did \
         AND left({r}record_path, 64) = left({s}record_path, 64) \
         AND cairn_key_digest({r}record_path) = cairn_key_digest({s}record_path) \
         AND {r}record_path = {s}record_path \
         AND {r}convo_id IS NULL AND {r}subject_message_id IS NULL \
         AND {r}{}",
        crate::model::inbox::appeal::APPEAL_REPORT_SQL
    )
}

/// The reports whose stored kind is the account: the account key's and a
/// conversation's with convo id `''`.
pub fn account_kind_report_sql(alias: &str) -> String {
    let a = dot(alias);
    format!(
        "{} AND ({a}convo_id IS NULL OR {a}convo_id = '') AND {a}subject_message_id IS NULL",
        pre_empty(&format!("{a}record_path"), 64)
    )
}

/// `queryReports`' `account` filter: the account key.
pub fn account_report_sql(alias: &str) -> String {
    let a = dot(alias);
    format!(
        "{} AND {a}convo_id IS NULL AND {a}subject_message_id IS NULL",
        pre_empty(&format!("{a}record_path"), 64)
    )
}

/// The rows a list reads: one labeler's, or a moderation labeler's with its
/// Umbrae layer's (a labeler row of its own), all of them or one layer's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rows {
    /// The labeler rows read.
    pub labelers: Vec<i64>,
    /// `Some(true)`: kryphocron records only; `Some(false)`: everything
    /// but them; `None`: both.
    pub kryphocron: Option<bool>,
}

impl From<i64> for Rows {
    fn from(labeler_id: i64) -> Self {
        Self {
            labelers: vec![labeler_id],
            kryphocron: None,
        }
    }
}

impl Rows {
    /// Push `<alias>.labeler_id = ANY(…)` and the layer test on
    /// `<alias>.record_path` (a column the report and status tables share).
    pub fn push_where(&self, qb: &mut QueryBuilder<'_, Postgres>, alias: &str) {
        let a = dot(alias);
        qb.push(format!("{a}labeler_id = ANY("))
            .push_bind(self.labelers.clone())
            .push(")");
        if let Some(only) = self.kryphocron {
            let not = if only { "" } else { "NOT " };
            qb.push(format!(" AND {not}starts_with({a}record_path, "))
                .push_bind(crate::model::labels::identity::KRYPHOCRON_COLLECTION_PREFIX)
                .push(")");
        }
    }
}

/// `queryReports`' `record` filter: a non-empty path, which the storage
/// rule keeps to records.
pub fn record_report_sql(alias: &str) -> String {
    format!("{}record_path <> ''", dot(alias))
}

/// The reports of Umbrae records: their stored path is the record's whole
/// Umbrae URI.
pub fn umbrae_report_sql(alias: &str) -> String {
    super::umbrae_uri_sql(&format!("{}record_path", dot(alias)))
}

/// `queryReports`' `message` filter.
pub fn message_report_sql(alias: &str) -> String {
    let a = dot(alias);
    format!(
        "{} AND {a}subject_message_id IS NOT NULL",
        pre_empty(&format!("{a}record_path"), 64)
    )
}

/// `queryReports`' `conversation` filter.
pub fn convo_report_sql(alias: &str) -> String {
    let a = dot(alias);
    format!(
        "{} AND {a}convo_id IS NOT NULL AND {a}subject_message_id IS NULL",
        pre_empty(&format!("{a}record_path"), 64)
    )
}

/// The reports of message `message_id`, under any convo id:
/// `getMessageContext`'s check, served by the message index's 128-byte
/// prefix and digest.
pub fn message_report_event_sql(alias: &str, message_id: &str) -> Pred {
    let a = dot(alias);
    Pred::sql(format!("{a}action = 'modEventReport'")).and(Pred::prefixed(
        &format!("{a}subject_message_id"),
        128,
        message_id,
    ))
}

/// The events a subject string means in `queryEvents`, as Ozone matches
/// it: a record URI its record events by path, a message URI the message's
/// events by id with no convo-id test, a conversation URI the
/// conversation's events, and a DID the account's.
pub fn events_by_param_sql(alias: &str, subject: &Subject) -> Pred {
    let a = dot(alias);
    let did = Pred::sql(format!("{a}subject_did = ")).and_text(subject.did());
    match subject.kind() {
        SubjectKind::Account => did.and(Pred::sql(account_event_sql(alias))),
        SubjectKind::Record(r) => did
            .and(Pred::sql(record_event_sql(alias)))
            .and(Pred::prefixed(
                &format!("{a}subject_record_path"),
                64,
                &r.path(),
            )),
        SubjectKind::Message { message_id, .. } => did
            .and(Pred::sql(format!("{a}subject_type = 'message'")))
            .and(Pred::prefixed(
                &format!("{a}subject_record_path"),
                64,
                &format!("{MESSAGE_PATH_PREFIX}{message_id}"),
            ))
            .and(Pred::sql(format!("{a}subject_message_id = ")).and_text(message_id)),
        SubjectKind::Convo { convo_id } => did
            .and(Pred::sql(format!("{a}subject_type = 'convo'")))
            .and(Pred::sql(pre_empty(&format!("{a}subject_record_path"), 64)))
            .and(Pred::sql(format!("{a}subject_convo_id = ")).and_text(convo_id)),
        // Either spelling: an event keeps the text it was written with.
        SubjectKind::Umbrae(_) => did
            .and(Pred::sql(record_event_sql(alias)))
            .and(subject.event_key().path_pred(alias)),
    }
}

/// The statuses a subject string means in `queryStatuses` and
/// `getSubjects`, as Ozone's `getSubjectStatuses` matches it: a DID the
/// account's status, a record or message URI its path alone (no convo-id
/// test), a conversation URI `(did, '', c)`.
pub fn statuses_by_param_sql(alias: &str, subject: &Subject) -> Pred {
    let a = dot(alias);
    let did = Pred::sql(format!("{a}did = ")).and_text(subject.did());
    match subject.kind() {
        SubjectKind::Account => did.and(Pred::sql(account_status_sql(alias))),
        SubjectKind::Record(r) => {
            did.and(Pred::prefixed(&format!("{a}record_path"), 64, &r.path()))
        }
        SubjectKind::Message { message_id, .. } => did.and(Pred::prefixed(
            &format!("{a}record_path"),
            64,
            &format!("{MESSAGE_PATH_PREFIX}{message_id}"),
        )),
        SubjectKind::Convo { convo_id } => did
            .and(Pred::sql(pre_empty(&format!("{a}record_path"), 64)))
            .and(Pred::prefixed(&format!("{a}convo_id"), 64, convo_id)),
        SubjectKind::Umbrae(h) => {
            did.and(Pred::prefixed(&format!("{a}record_path"), 64, h.as_bind()))
        }
    }
}

/// `queryStatuses`' `collections`: `record_path LIKE ANY` of `c/%` for each
/// collection. A filter, as no index serves `LIKE ANY` over an array.
pub fn status_collections_sql(
    qb: &mut QueryBuilder<'_, Postgres>,
    alias: &str,
    collections: &[String],
) {
    let patterns: Vec<String> = collections.iter().map(|c| format!("{c}/%")).collect();
    qb.push(format!(" AND {}record_path LIKE ANY(", dot(alias)))
        .push_bind(patterns)
        .push(")");
}

/// `queryStatuses`' `ignoreSubjects`: a DID leaves out every status of the
/// DID; a URI the statuses of its path. A string that does not parse is
/// ignored.
pub fn status_ignore_subjects_sql(
    qb: &mut QueryBuilder<'_, Postgres>,
    alias: &str,
    subjects: &[String],
) {
    let a = dot(alias);
    for s in subjects {
        let Ok(subject) = Subject::parse_stored(s) else {
            continue;
        };
        match subject.kind() {
            SubjectKind::Account => {
                qb.push(format!(" AND {a}did <> "))
                    .push_bind(subject.did().to_owned());
            }
            SubjectKind::Record(_)
            | SubjectKind::Message { .. }
            | SubjectKind::Convo { .. }
            | SubjectKind::Umbrae(_) => {
                // A conversation's synthetic URI names the path Ozone
                // compares, `chat.bsky.convo/<c>`, which no status has.
                let path = match subject.kind() {
                    SubjectKind::Convo { convo_id } => {
                        format!("{CHAT_CONVO_COLLECTION}/{convo_id}")
                    }
                    SubjectKind::Account
                    | SubjectKind::Record(_)
                    | SubjectKind::Message { .. }
                    | SubjectKind::Umbrae(_) => subject.storage().record_path,
                };
                qb.push(format!(" AND NOT ({a}did = "))
                    .push_bind(subject.did().to_owned())
                    .push(format!(" AND {a}record_path = "))
                    .push_bind(path)
                    .push(")");
            }
        }
    }
}

/// `queryReports`' `collections`: per collection `c`, the range
/// `left(record_path, 512) ~>=~ 'c/' AND left(record_path, 512) ~<~ 'c0'`
/// (`0` is the byte after `/`), the ranges `OR`ed, which the report path
/// pattern key serves, and `record_path LIKE ANY` beside them for the exact
/// answer.
pub fn report_collections_sql(
    qb: &mut QueryBuilder<'_, Postgres>,
    alias: &str,
    collections: &[String],
) {
    let a = dot(alias);
    qb.push(" AND (");
    for (i, c) in collections.iter().enumerate() {
        if i > 0 {
            qb.push(" OR ");
        }
        qb.push(format!("(left({a}record_path, 512) ~>=~ "))
            .push_bind(format!("{c}/"))
            .push(format!(" AND left({a}record_path, 512) ~<~ "))
            .push_bind(format!("{c}0"))
            .push(")");
    }
    let patterns: Vec<String> = collections.iter().map(|c| format!("{c}/%")).collect();
    qb.push(format!(") AND {a}record_path LIKE ANY("))
        .push_bind(patterns)
        .push(")");
}

/// Report events of the listed reason types: `alias.action =
/// 'modEventReport'` (which proves the reason key's partial predicate),
/// the 128-character prefixes bound as an array cut here, and the exact
/// types.
pub fn report_types_sql(qb: &mut QueryBuilder<'_, Postgres>, alias: &str, types: &[String]) {
    let a = dot(alias);
    let cuts: Vec<String> = types.iter().map(|t| super::cut(t, 128)).collect();
    qb.push(format!(
        "{a}action = 'modEventReport' AND left({a}report_type, 128) = ANY("
    ))
    .push_bind(cuts)
    .push(format!(") AND {a}report_type = ANY("))
    .push_bind(types.to_vec())
    .push(")");
}

/// `alias.mod_tool_batch_id = $b` with its 128-character prefix (the
/// batch-id key carries no digest).
pub fn batch_id_sql(alias: &str, batch_id: &str) -> Pred {
    let a = dot(alias);
    Pred::sql(format!("left({a}mod_tool_batch_id, 128) = left("))
        .and_text(batch_id)
        .and_sql(&format!(", 128) AND {a}mod_tool_batch_id = "))
        .and_text(batch_id)
}

/// A record subject's collection, for the queues' collection test; `None`
/// for every other kind.
pub fn record_collection(subject: &Subject) -> Option<&str> {
    match subject.kind() {
        SubjectKind::Record(r) => Some(r.collection()),
        SubjectKind::Umbrae(h) => Some(h.collection()),
        SubjectKind::Account | SubjectKind::Message { .. } | SubjectKind::Convo { .. } => None,
    }
}

/// Account and record statuses only: no conversation and no message
/// status (the author inbox lists these).
pub fn account_or_record_status_sql(alias: &str) -> String {
    let a = dot(alias);
    format!(
        "{} AND {a}record_path NOT LIKE 'chat.bsky.convo.message/%'",
        pre_empty(&format!("{a}convo_id"), 64)
    )
}
