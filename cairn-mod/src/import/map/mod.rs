//! The table mappings, each run twice over the one source snapshot: by the
//! **plan pass**, which writes nothing and counts what it would, and by the
//! **write pass**, inside the data transaction. Both run the same
//! functions with the same inputs, so their counts agree by construction;
//! the write pass's are compared with the plan's before the commit.
//!
//! Every table is written by one pattern: fetch a source batch, answer its
//! lookups, one `COPY` of the batch, then its items and held rows, before
//! the next batch's lookups. No query runs while a `COPY` is open.
//!
//! The lookups a mapping needs are answered from the source snapshot in
//! both passes, through the same queries, so neither pass reads a target
//! table the transaction has not yet closed.

pub mod events;
pub mod finish;
pub mod labels;
pub mod misc;
pub mod outbox;
pub mod reports;
pub mod statuses;
pub mod team;
pub mod util;

use std::sync::Arc;

use chrono::{DateTime, Utc};
use sqlx::PgConnection;

use super::items::{DataItem, Tally};
use super::refusal::Refusal;
use super::source::Shape;
use crate::auth::key::SigningKey;
use crate::db::OrderedTx;
use crate::db::audit::{ImportedEvent, Tip};
use crate::db::copy::Batch;

/// What every mapping reads: the source snapshot and the run's identity.
pub struct Ctx<'s> {
    /// The source's main connection, inside the snapshot.
    pub src: &'s mut PgConnection,
    /// The source's tables and columns.
    pub shape: Shape,
    /// The snapshot's time, `S`.
    pub s: DateTime<Utc>,
    /// The service DID (Ozone's server DID).
    pub service_did: String,
    /// The current label key.
    pub key: Arc<SigningKey>,
    /// The public identity's older keys, each a `did:key`, with their
    /// `labeler_key` ids once written (`None` in the plan pass).
    pub older_keys: Vec<(String, Option<i64>)>,
    /// The id of the current key's `labeler_key` row (`None` in the plan
    /// pass, or with no key row).
    pub current_key_id: Option<i64>,
    /// The configuration the first serve loads.
    pub config: Arc<crate::config::Config>,
    /// The network reads' answers, made before either pass.
    pub net: Arc<outbox::NetAnswers>,
}

/// Where a pass's rows go: nowhere (the plan pass), or the data
/// transaction.
pub struct Out<'a> {
    tx: Option<&'a mut OrderedTx>,
    run_id: i64,
    /// What was read, written and itemised.
    pub tally: Tally,
    /// The chain's tip, carried from batch to batch.
    pub tip: Tip,
    /// The canonical-`meta` cutoff every imported event is hashed with.
    pub cutoff: i64,
}

fn target(e: &sqlx::Error) -> Refusal {
    Refusal::target(e)
}

fn order(e: &crate::db::LockOrderError) -> Refusal {
    Refusal::SelfCheck(e.to_string())
}

impl<'a> Out<'a> {
    /// The plan pass's sink.
    pub fn plan() -> Self {
        Self {
            tx: None,
            run_id: 0,
            tally: Tally::default(),
            tip: Tip {
                next_seq: 1,
                prev_hash: crate::db::audit::GENESIS,
            },
            cutoff: 1,
        }
    }

    /// The write pass's sink: `tx` holds the chain-tip lock, `run_id` is the
    /// run row, `tip` the chain's tip before the first event and `cutoff`
    /// the canonical-`meta` cutoff written before it.
    pub fn write(tx: &'a mut OrderedTx, run_id: i64, tip: Tip, cutoff: i64) -> Self {
        Self {
            tx: Some(tx),
            run_id,
            tally: Tally::default(),
            tip,
            cutoff,
        }
    }

    /// Whether this is the write pass.
    pub fn writing(&self) -> bool {
        self.tx.is_some()
    }

    /// The transaction's connection, in the write pass.
    ///
    /// # Errors
    ///
    /// The chain-tip lock is not held: a bug.
    pub fn conn(&mut self) -> Result<Option<&mut PgConnection>, Refusal> {
        match &mut self.tx {
            Some(tx) => tx.after_chain_tip().map(Some).map_err(|e| order(&e)),
            None => Ok(None),
        }
    }

    /// One `COPY` of `batch` into `table` (counted in both passes).
    ///
    /// # Errors
    ///
    /// The target refused it.
    pub async fn copy(
        &mut self,
        table: &super::nulls::CopyTable,
        batch: Batch,
    ) -> Result<(), Refusal> {
        self.tally.written(table.table, batch.len());
        if let Some(conn) = self.conn()? {
            crate::db::copy::copy_in(conn, table.table, &table.names(), batch)
                .await
                .map_err(|e| target(&e))?;
        }
        Ok(())
    }

    /// One batch of historical events, chained from the carried tip.
    ///
    /// # Errors
    ///
    /// The target refused it.
    pub async fn events(&mut self, rows: &[ImportedEvent]) -> Result<(), Refusal> {
        self.tally.written("moderation_event", rows.len() as u64);
        let tip = match &mut self.tx {
            Some(tx) => {
                let mut held = tx.chain_tip_conn().map_err(|e| order(&e))?;
                crate::db::audit::append_imported(&mut held, self.tip, self.cutoff, rows)
                    .await
                    .map_err(|e| target(&e))?
            }
            None => crate::db::audit::chain_imported(self.tip, self.cutoff, rows).1,
        };
        self.tip = tip;
        Ok(())
    }

    /// One batch of historical label rows.
    ///
    /// # Errors
    ///
    /// The target refused it.
    pub async fn labels(
        &mut self,
        rows: &[crate::model::labels::store::ImportedLabel],
    ) -> Result<(), Refusal> {
        self.tally.written("label", rows.len() as u64);
        if let Some(tx) = &mut self.tx {
            let mut held = tx.chain_tip_conn().map_err(|e| order(&e))?;
            crate::model::labels::store::copy_imported(&mut held, rows)
                .await
                .map_err(|e| Refusal::SelfCheck(e.to_string()))?;
        }
        Ok(())
    }

    /// A batch's items and held rows, after its `COPY`.
    ///
    /// # Errors
    ///
    /// The target refused them.
    pub async fn items(&mut self, items: Vec<DataItem>) -> Result<(), Refusal> {
        self.tally.items(&items);
        let run_id = self.run_id;
        if let Some(conn) = self.conn()? {
            super::items::write(conn, run_id, &items)
                .await
                .map_err(|e| target(&e))?;
        }
        Ok(())
    }
}

/// The fragment after `#` of an Ozone type name (the whole name without
/// one).
pub fn fragment(t: &str) -> &str {
    t.rsplit_once('#').map_or(t, |(_, f)| f)
}

/// A subject as cairn stores it, mapped from Ozone's columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    /// `account`, `record`, `message` or `convo`.
    pub kind: &'static str,
    /// The DID.
    pub did: String,
    /// `''`, a record's `collection/rkey`, or a message's
    /// `chat.bsky.convo.message/<id>`.
    pub record_path: String,
    /// A record's URI.
    pub uri: Option<String>,
    /// A message's id.
    pub message_id: Option<String>,
    /// A conversation's or message's convo id.
    pub convo_id: Option<String>,
    /// The original type, for a chat subject stored as another kind.
    pub ozone_type: Option<String>,
    /// The items the mapping gives (reason, detail).
    pub items: Vec<(&'static str, serde_json::Value)>,
}

/// The longest DID any column may hold.
pub const MAX_DID_BYTES: usize = 2048;

/// Whether `did` is within the live subject bound: a `did:plc` or a
/// `did:web`.
pub fn live_did(did: &str) -> bool {
    did.starts_with("did:plc:") || did.starts_with("did:web:")
}

/// A record's path from its URI, as Ozone's `RecordSubject` builds it:
/// `` `${collection}/${rkey}` `` from the URI's parts, never refused. The
/// second value is whether cairn's own parser would refuse the URI.
pub fn record_path(uri: &str) -> (String, bool) {
    let rest = uri.strip_prefix("at://").unwrap_or(uri);
    let mut parts = rest.split('/');
    let authority = parts.next().unwrap_or_default();
    let collection = parts.next().unwrap_or_default();
    let rkey = parts.next().unwrap_or_default();
    let extra = parts.next().is_some();
    let parsed = uri.starts_with("at://")
        && authority.starts_with("did:")
        && !collection.is_empty()
        && !rkey.is_empty()
        && !extra;
    (format!("{collection}/{rkey}"), !parsed)
}

/// The synthetic chat collections a record URI can name.
pub const CHAT_CONVO: &str = "chat.bsky.convo";
/// A message's collection.
pub const CHAT_MESSAGE: &str = "chat.bsky.convo.message";

/// Map an event's (or a report's) subject columns. `uri` is
/// `subjectUri`; the rest as named.
///
/// # Errors
///
/// A DID over [`MAX_DID_BYTES`], a `strongRef` with no URI, or a subject
/// type no Ozone writer produces: `ImportSourceInvalid`, `key` naming the
/// row.
pub fn map_subject(
    subject_type: &str,
    did: &str,
    uri: Option<&str>,
    message_id: Option<&str>,
    convo_id: Option<&str>,
    key: &str,
) -> Result<Subject, Refusal> {
    if did.len() > MAX_DID_BYTES {
        return Err(Refusal::SourceInvalid(format!(
            "{key}: its subject DID is {} bytes, over atproto's 2048",
            did.len()
        )));
    }
    let mut s = Subject {
        kind: "account",
        did: did.to_owned(),
        record_path: String::new(),
        uri: None,
        message_id: None,
        convo_id: None,
        ozone_type: None,
        items: Vec::new(),
    };
    if !live_did(did) {
        s.items.push((
            "subject_live_unbounded",
            serde_json::json!({"column": "subjectDid", "bytes": did.len()}),
        ));
    }
    let empty = |v: Option<&str>| v.is_none_or(str::is_empty);
    match fragment(subject_type) {
        "repoRef" => {}
        "com.atproto.repo.strongRef" | "strongRef" => {
            let Some(u) = uri else {
                return Err(Refusal::SourceInvalid(format!(
                    "{key}: a strongRef subject with no subjectUri"
                )));
            };
            let (path, unparsed) = record_path(u);
            s.kind = "record";
            s.record_path = path;
            s.uri = Some(u.to_owned());
            if unparsed {
                s.items
                    .push(("record_uri_unparsed", serde_json::json!({"bytes": u.len()})));
            }
            let collection = s.record_path.split('/').next().unwrap_or_default();
            if collection == CHAT_CONVO || collection == CHAT_MESSAGE {
                s.items.push((
                    "record_ref_chat_uri",
                    serde_json::json!({"collection": collection}),
                ));
            }
        }
        "messageRef" => {
            if !empty(message_id) {
                let m = message_id.unwrap_or_default();
                s.kind = "message";
                s.record_path = format!("{CHAT_MESSAGE}/{m}");
                s.message_id = Some(m.to_owned());
                s.convo_id = convo_id.map(str::to_owned);
            } else if !empty(convo_id) {
                s.kind = "convo";
                s.convo_id = convo_id.map(str::to_owned);
                s.ozone_type = Some(subject_type.to_owned());
                s.items
                    .push(("message_ref_empty_id", serde_json::json!({})));
            } else {
                s.ozone_type = Some(subject_type.to_owned());
                s.items.push((
                    "chat_ref_as_account",
                    serde_json::json!({"type": "messageRef"}),
                ));
            }
        }
        "convoRef" => match convo_id {
            Some(c) => {
                s.kind = "convo";
                s.convo_id = Some(c.to_owned());
            }
            None => {
                s.ozone_type = Some(subject_type.to_owned());
                s.items.push((
                    "chat_ref_as_account",
                    serde_json::json!({"type": "convoRef"}),
                ));
            }
        },
        _ => {
            return Err(Refusal::SourceInvalid(format!(
                "{key}: subject type {subject_type:?} is not one Ozone writes"
            )));
        }
    }
    Ok(s)
}

/// Ozone's status key of a source event (`getStatusIdentifierFromEvent`),
/// as three SQL expressions over the alias `e`: the DID, the record path
/// and the convo id. `msg` and `convo` are the column expressions (`NULL`
/// on a source without them).
pub fn status_key_sql(msg: &str, convo: &str) -> (String, String, String) {
    let uri = "e.\"subjectUri\"";
    let coll = format!("split_part(substr({uri}, 6), '/', 2)");
    let rkey = format!("split_part(substr({uri}, 6), '/', 3)");
    let did = "e.\"subjectDid\"::text".to_owned();
    let path = format!(
        "(CASE WHEN coalesce({msg}, '') <> '' THEN '{CHAT_MESSAGE}/' || {msg}
               WHEN {uri} IS NULL OR {uri} NOT LIKE 'at://%' THEN ''
               WHEN {coll} = '{CHAT_CONVO}' THEN ''
               ELSE {coll} || '/' || {rkey} END)::text"
    );
    let convo_key = format!(
        "(CASE WHEN coalesce({msg}, '') <> '' THEN coalesce({convo}, '')
               WHEN {uri} IS NULL OR {uri} NOT LIKE 'at://%' THEN coalesce({convo}, '')
               WHEN {coll} = '{CHAT_CONVO}' THEN {rkey}
               ELSE '' END)::text"
    );
    (did, path, convo_key)
}

/// The column expression of `table.column` over alias `a`, or `NULL` when
/// the source lacks it.
pub fn col_or_null(shape: &Shape, table: &str, alias: &str, column: &str) -> String {
    if shape.has_column(table, column) {
        format!("{alias}.{}", super::source::ident(column))
    } else {
        "NULL".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subjects_map_as_ozone_reads_them() {
        let s = map_subject(
            "com.atproto.admin.defs#repoRef",
            "did:plc:a",
            None,
            None,
            None,
            "e1",
        )
        .unwrap();
        assert_eq!((s.kind, s.record_path.as_str()), ("account", ""));
        let s = map_subject(
            "com.atproto.repo.strongRef",
            "did:plc:a",
            Some("at://did:plc:a/app.bsky.feed.post/1"),
            None,
            None,
            "e2",
        )
        .unwrap();
        assert_eq!(
            (s.kind, s.record_path.as_str()),
            ("record", "app.bsky.feed.post/1")
        );
        assert!(s.items.is_empty());
        let s = map_subject(
            "com.atproto.repo.strongRef",
            "did:plc:a",
            Some("at://alice.test/app.bsky.feed.post"),
            None,
            None,
            "e3",
        )
        .unwrap();
        assert_eq!(s.record_path, "app.bsky.feed.post/");
        assert_eq!(s.items[0].0, "record_uri_unparsed");
        let s = map_subject(
            "chat.bsky.convo.defs#messageRef",
            "did:plc:a",
            None,
            Some(""),
            Some("c"),
            "e4",
        )
        .unwrap();
        assert_eq!((s.kind, s.convo_id.as_deref()), ("convo", Some("c")));
        assert_eq!(s.items[0].0, "message_ref_empty_id");
        let s = map_subject(
            "chat.bsky.convo.defs#messageRef",
            "did:plc:a",
            None,
            None,
            Some(""),
            "e5",
        )
        .unwrap();
        assert_eq!(s.kind, "account");
        assert_eq!(s.items[0].0, "chat_ref_as_account");
        let s = map_subject(
            "chat.bsky.convo.defs#convoRef",
            "did:plc:a",
            None,
            None,
            Some(""),
            "e6",
        )
        .unwrap();
        assert_eq!((s.kind, s.convo_id.as_deref()), ("convo", Some("")));
        let s = map_subject(
            "chat.bsky.convo.defs#convoRef",
            "did:plc:a",
            None,
            None,
            None,
            "e7",
        )
        .unwrap();
        assert_eq!(s.kind, "account");
        let s = map_subject(
            "chat.bsky.convo.defs#messageRef",
            "did:example:x",
            None,
            Some("m"),
            None,
            "e8",
        )
        .unwrap();
        assert_eq!(
            (s.kind, s.record_path.as_str()),
            ("message", "chat.bsky.convo.message/m")
        );
        assert_eq!(s.items[0].0, "subject_live_unbounded");
        assert!(
            map_subject(
                "com.atproto.repo.strongRef",
                "did:plc:a",
                None,
                None,
                None,
                "e9"
            )
            .is_err()
        );
        assert!(map_subject("x#other", "did:plc:a", None, None, None, "e10").is_err());
        let long = format!("did:web:{}", "a".repeat(2050));
        assert!(map_subject("#repoRef", &long, None, None, None, "e11").is_err());
    }
}
