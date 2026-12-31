//! The stored subject keys, and the predicates that bind them.
//!
//! A typed row that reads a subject decodes its key columns into one of
//! these, never into strings: [`StatusKey`] (`did`, `record_path`,
//! `convo_id`), [`ReportKey`] (`did`, `record_path`, `convo_id`,
//! `subject_message_id`) or [`EventKey`] (the event's subject columns),
//! and a stored `subject_type` into [`SubjectType`]. The keys have kryphocron
//! fields and no accessor for the path: what they offer is `kind()`,
//! `to_subject()`, `to_param()` and their predicates.
//!
//! **Predicates.** A key's predicate ([`Pred`]) compares each free-text
//! column three ways, as the lookup keys need: `left(col, n) = left($x, n)`
//! (the index's prefix), `cairn_key_digest(col) = cairn_key_digest($x)` (the
//! digest after it, so a lookup visits only its own value's rows) and
//! `col = $x` (the exact answer). A comparison with `''` binds the digest of
//! `''` too, so the key's later columns still bound the scan.

#![deny(clippy::wildcard_enum_match_arm)]

use serde_json::Value;
use sqlx::encode::IsNull;
use sqlx::error::BoxDynError;
use sqlx::postgres::{PgArgumentBuffer, PgArguments, PgRow, PgTypeInfo, PgValueRef};
use sqlx::{Decode, Encode, FromRow, Postgres, QueryBuilder, Row, Type};

use super::{MESSAGE_PATH_PREFIX, Subject};

/// A stored `subject_type`: `account`, `record`, `message` or `convo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubjectType {
    /// `account`.
    Account,
    /// `record`.
    Record,
    /// `message`.
    Message,
    /// `convo`.
    Convo,
}

impl SubjectType {
    /// The stored text.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::Record => "record",
            Self::Message => "message",
            Self::Convo => "convo",
        }
    }

    /// The type of a stored text.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "account" => Some(Self::Account),
            "record" => Some(Self::Record),
            "message" => Some(Self::Message),
            "convo" => Some(Self::Convo),
            _ => None,
        }
    }

    /// The report router's and the queues' name for the kind: `account`,
    /// `record`, `message` or `conversation`.
    pub fn queue_name(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::Record => "record",
            Self::Message => "message",
            Self::Convo => "conversation",
        }
    }
}

impl Type<Postgres> for SubjectType {
    fn type_info() -> PgTypeInfo {
        <&str as Type<Postgres>>::type_info()
    }

    fn compatible(ty: &PgTypeInfo) -> bool {
        <&str as Type<Postgres>>::compatible(ty)
    }
}

impl<'r> Decode<'r, Postgres> for SubjectType {
    fn decode(value: PgValueRef<'r>) -> Result<Self, BoxDynError> {
        let s = <&str as Decode<Postgres>>::decode(value)?;
        Self::parse(s).ok_or_else(|| format!("unknown subject_type {s:?}").into())
    }
}

impl Encode<'_, Postgres> for SubjectType {
    fn encode_by_ref(&self, buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
        <&str as Encode<Postgres>>::encode_by_ref(&self.as_str(), buf)
    }
}

/// A query that takes text binds: `sqlx::query`, `query_as` and
/// `query_scalar` over Postgres.
pub trait Binder<'q>: Sized {
    /// Bind one text value.
    fn bind_text(self, v: &'q str) -> Self;
}

impl<'q> Binder<'q> for sqlx::query::Query<'q, Postgres, PgArguments> {
    fn bind_text(self, v: &'q str) -> Self {
        self.bind(v)
    }
}

impl<'q, O> Binder<'q> for sqlx::query::QueryAs<'q, Postgres, O, PgArguments> {
    fn bind_text(self, v: &'q str) -> Self {
        self.bind(v)
    }
}

impl<'q, O> Binder<'q> for sqlx::query::QueryScalar<'q, Postgres, O, PgArguments> {
    fn bind_text(self, v: &'q str) -> Self {
        self.bind(v)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Sql(String),
    Text(String),
}

/// A predicate: SQL text with text parameters, rendered either into a
/// [`QueryBuilder`] ([`Pred::push`]) or as numbered parameters
/// ([`Pred::render`], then [`Pred::bind`] in the same order). Each
/// parameter occurrence is its own bind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pred {
    parts: Vec<Part>,
}

impl Pred {
    /// SQL text with no parameter.
    pub fn sql(s: impl Into<String>) -> Self {
        Self {
            parts: vec![Part::Sql(s.into())],
        }
    }

    /// This predicate followed by one text parameter.
    #[must_use]
    pub fn and_text(mut self, v: &str) -> Self {
        self.push_text(v);
        self
    }

    /// This predicate followed by more SQL text, with no `AND` between.
    #[must_use]
    pub fn and_sql(mut self, sql: &str) -> Self {
        self.push_sql(sql);
        self
    }

    /// `left(col, n) = left($v, n) AND cairn_key_digest(col) =
    /// cairn_key_digest($v) AND col = $v`, the comparison a digest-carrying
    /// prefix key serves.
    pub fn prefixed(col: &str, n: usize, v: &str) -> Self {
        let mut p = Self::default();
        p.pre(col, n, v);
        p
    }

    fn push_sql(&mut self, s: &str) -> &mut Self {
        match self.parts.last_mut() {
            Some(Part::Sql(t)) => t.push_str(s),
            Some(Part::Text(_)) | None => self.parts.push(Part::Sql(s.to_owned())),
        }
        self
    }

    fn push_text(&mut self, v: &str) -> &mut Self {
        self.parts.push(Part::Text(v.to_owned()));
        self
    }

    /// `col = $v`.
    fn equals(&mut self, col: &str, v: &str) -> &mut Self {
        self.push_sql(&format!("{col} = ")).push_text(v)
    }

    /// `left(col, n) = left($v, n) AND cairn_key_digest(col) =
    /// cairn_key_digest($v) AND col = $v`; for `''`, the digest of `''`
    /// written as a constant the planner folds.
    fn pre(&mut self, col: &str, n: usize, v: &str) -> &mut Self {
        if v.is_empty() {
            return self.push_sql(&pre_empty(col, n));
        }
        self.push_sql(&format!("left({col}, {n}) = left("))
            .push_text(v)
            .push_sql(&format!(
                ", {n}) AND cairn_key_digest({col}) = cairn_key_digest("
            ))
            .push_text(v)
            .push_sql(&format!(") AND {col} = "))
            .push_text(v)
    }

    fn and_(&mut self) -> &mut Self {
        self.push_sql(" AND ")
    }

    /// This predicate `AND` `other`.
    #[must_use]
    pub fn and(mut self, other: Self) -> Self {
        if self.parts.is_empty() {
            return other;
        }
        if other.parts.is_empty() {
            return self;
        }
        self.and_();
        for p in other.parts {
            match p {
                Part::Sql(s) => {
                    self.push_sql(&s);
                }
                Part::Text(t) => self.parts.push(Part::Text(t)),
            }
        }
        self
    }

    /// The number of parameters [`Pred::render`] numbers.
    pub fn params(&self) -> usize {
        self.parts
            .iter()
            .filter(|p| matches!(p, Part::Text(_)))
            .count()
    }

    /// The SQL text with its parameters numbered from `$first`.
    pub fn render(&self, first: usize) -> String {
        let mut out = String::new();
        let mut n = first;
        for p in &self.parts {
            match p {
                Part::Sql(s) => out.push_str(s),
                Part::Text(_) => {
                    out.push('$');
                    out.push_str(&n.to_string());
                    n += 1;
                }
            }
        }
        out
    }

    /// Bind the parameters, in [`Pred::render`]'s order.
    pub fn bind<'q, Q: Binder<'q>>(&'q self, mut q: Q) -> Q {
        for p in &self.parts {
            if let Part::Text(t) = p {
                q = q.bind_text(t);
            }
        }
        q
    }

    /// Append the predicate to `qb`, binding its parameters there.
    pub fn push(&self, qb: &mut QueryBuilder<'_, Postgres>) {
        for p in &self.parts {
            match p {
                Part::Sql(s) => {
                    qb.push(s);
                }
                Part::Text(t) => {
                    qb.push_bind(t.clone());
                }
            }
        }
    }
}

/// `left(col, n) = '' AND cairn_key_digest(col) = cairn_key_digest('') AND
/// col = ''`.
pub(crate) fn pre_empty(col: &str, n: usize) -> String {
    format!(
        "left({col}, {n}) = '' AND cairn_key_digest({col}) = cairn_key_digest('') AND {col} = ''"
    )
}

/// `alias.` for a non-empty alias, else nothing.
pub(crate) fn dot(alias: &str) -> String {
    if alias.is_empty() {
        String::new()
    } else {
        format!("{alias}.")
    }
}

/// A status row's key: Ozone's `(did, record_path, convo_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StatusKey {
    did: String,
    record_path: String,
    convo_id: String,
}

/// The [`StatusKey`] columns, unqualified.
pub const STATUS_KEY_COLUMNS: &str = "did, record_path, convo_id";

impl StatusKey {
    /// A key from its three columns.
    pub fn new(did: &str, record_path: &str, convo_id: &str) -> Self {
        Self {
            did: did.to_owned(),
            record_path: record_path.to_owned(),
            convo_id: convo_id.to_owned(),
        }
    }

    /// The DID.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The kind of the status row: `record_path = ''` is the account when
    /// `convo_id = ''`, else a conversation; the message prefix a message;
    /// anything else a record.
    pub fn kind(&self) -> SubjectType {
        if self.record_path.is_empty() {
            if self.convo_id.is_empty() {
                SubjectType::Account
            } else {
                SubjectType::Convo
            }
        } else if self.record_path.starts_with(MESSAGE_PATH_PREFIX) {
            SubjectType::Message
        } else {
            SubjectType::Record
        }
    }

    /// Whether the row is a message's or a conversation's (the queue's chat
    /// badge).
    pub fn is_chat(&self) -> bool {
        match self.kind() {
            SubjectType::Message | SubjectType::Convo => true,
            SubjectType::Account | SubjectType::Record => false,
        }
    }

    /// Whether this is a message's key that names no conversation, so it
    /// stands for the message in any ([`Subject::to_param`] holds none).
    pub fn in_any_convo(&self) -> bool {
        match self.kind() {
            SubjectType::Message => self.convo_id.is_empty(),
            SubjectType::Account | SubjectType::Record | SubjectType::Convo => false,
        }
    }

    /// The subject of the row, rebuilt with [`Subject::from_stored`].
    pub fn to_subject(&self) -> Subject {
        let ty = self.kind();
        let convo = match ty {
            SubjectType::Message | SubjectType::Convo => Some(self.convo_id.as_str()),
            SubjectType::Account | SubjectType::Record => None,
        };
        let uri = match ty {
            SubjectType::Record => Some(format!("at://{}/{}", self.did, self.record_path)),
            SubjectType::Account | SubjectType::Message | SubjectType::Convo => None,
        };
        Subject::from_stored(
            ty,
            &self.did,
            &self.record_path,
            uri.as_deref(),
            convo,
            None,
        )
    }

    /// The subject's form and link string ([`Subject::to_param`]).
    pub fn to_param(&self) -> String {
        self.to_subject().to_param()
    }

    /// The key's predicate over `alias`'s status columns.
    pub fn pred(&self, alias: &str) -> Pred {
        let a = dot(alias);
        let mut p = Pred::default();
        p.equals(&format!("{a}did"), &self.did)
            .and_()
            .pre(&format!("{a}record_path"), 64, &self.record_path)
            .and_()
            .pre(&format!("{a}convo_id"), 64, &self.convo_id);
        p
    }

    /// Append the key's predicate over `alias` to `qb`.
    pub fn push_where(&self, qb: &mut QueryBuilder<'_, Postgres>, alias: &str) {
        self.pred(alias).push(qb);
    }

    /// The three values in column order, for an insert.
    pub fn columns(&self) -> [&str; 3] {
        [&self.did, &self.record_path, &self.convo_id]
    }
}

impl<'r> FromRow<'r, PgRow> for StatusKey {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            did: row.try_get("did")?,
            record_path: row.try_get("record_path")?,
            convo_id: row.try_get("convo_id")?,
        })
    }
}

/// One subject's events: `subject_did`, `subject_record_path` (its prefix,
/// digest and value), `subject_type` and the convo id, Ozone's
/// `eventSubjectFilter`.
///
/// An Umbrae post's events match either spelling of its URI: an event is
/// never rewritten (the audit chain covers its columns), so one written
/// before the `at:space/` form holds the old one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EventMatch {
    did: String,
    subject_type: SubjectType,
    record_path: String,
    /// The old spelling of an Umbrae post's path.
    legacy_path: Option<String>,
    convo_id: String,
}

impl EventMatch {
    pub(crate) fn new(
        did: &str,
        subject_type: SubjectType,
        record_path: &str,
        convo_id: &str,
    ) -> Self {
        let record_path = super::umbrae_uri::normalize_stored(record_path).into_owned();
        let legacy_path = super::umbrae_uri::UmbraeRecordUri::parse(&record_path)
            .ok()
            .map(|r| r.legacy_spelling());
        Self {
            did: did.to_owned(),
            subject_type,
            record_path,
            legacy_path,
            convo_id: convo_id.to_owned(),
        }
    }

    /// The predicate over `alias`'s event columns: `subject_did = $d AND
    /// pre(subject_record_path, 64, $p) AND subject_type = $t AND
    /// coalesce(subject_convo_id, '') = $c`, with `(pre(…, $p) OR pre(…,
    /// $old))` for an Umbrae post.
    pub fn pred(&self, alias: &str) -> Pred {
        let a = dot(alias);
        let mut p = Pred::default();
        p.equals(&format!("{a}subject_did"), &self.did);
        let mut p = p.and(self.path_pred(alias));
        p.and_()
            .push_sql(&format!(
                "{a}subject_type = '{}'",
                self.subject_type.as_str()
            ))
            .and_()
            .equals(
                &format!("coalesce({a}subject_convo_id, '')"),
                &self.convo_id,
            );
        p
    }

    /// Append the predicate over `alias` to `qb`.
    pub fn push_where(&self, qb: &mut QueryBuilder<'_, Postgres>, alias: &str) {
        self.pred(alias).push(qb);
    }

    /// The path part of [`EventMatch::pred`]: `pre(subject_record_path, 64,
    /// $p)`, or `(pre(…, $p) OR pre(…, $old))` for an Umbrae post.
    pub fn path_pred(&self, alias: &str) -> Pred {
        let col = format!("{}subject_record_path", dot(alias));
        let mut p = Pred::default();
        match &self.legacy_path {
            None => {
                p.pre(&col, 64, &self.record_path);
            }
            Some(old) => {
                p.push_sql("((")
                    .pre(&col, 64, &self.record_path)
                    .push_sql(") OR (")
                    .pre(&col, 64, old)
                    .push_sql("))");
            }
        }
        p
    }

    /// The stored type the predicate matches.
    pub fn subject_type(&self) -> SubjectType {
        self.subject_type
    }
}

/// An event row's subject columns.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EventKey {
    did: String,
    subject_type: SubjectType,
    record_path: String,
    uri: Option<String>,
    message_id: Option<String>,
    convo_id: Option<String>,
}

/// The [`EventKey`] columns, unqualified.
pub const EVENT_KEY_COLUMNS: &str = "subject_did, subject_type, subject_record_path, subject_uri, subject_message_id, subject_convo_id";

/// The [`EventKey`] columns over `alias`.
pub fn event_key_columns(alias: &str) -> String {
    let a = dot(alias);
    format!(
        "{a}subject_did, {a}subject_type, {a}subject_record_path, {a}subject_uri, \
         {a}subject_message_id, {a}subject_convo_id"
    )
}

/// `chat.bsky.convo/`, the path of a record event on a synthetic
/// conversation URI.
const CONVO_RECORD_PREFIX: &str = "chat.bsky.convo/";

impl EventKey {
    /// A key from an event's columns.
    pub fn new(
        did: &str,
        subject_type: SubjectType,
        record_path: &str,
        uri: Option<&str>,
        message_id: Option<&str>,
        convo_id: Option<&str>,
    ) -> Self {
        Self {
            did: did.to_owned(),
            subject_type,
            record_path: record_path.to_owned(),
            uri: uri.map(str::to_owned),
            message_id: message_id.map(str::to_owned),
            convo_id: convo_id.map(str::to_owned),
        }
        .normalized()
    }

    /// The key with an Umbrae post's old-form path and URI read in the new
    /// form: an event row keeps the text it was written with (the audit
    /// chain covers it), and every key, status and report built from it
    /// takes the one identity of the post.
    fn normalized(mut self) -> Self {
        if self.subject_type != SubjectType::Record {
            return self;
        }
        if let Some(p) = super::umbrae_uri::upgrade_legacy(&self.record_path) {
            self.record_path = p;
        }
        if let Some(u) = self
            .uri
            .as_deref()
            .and_then(super::umbrae_uri::upgrade_legacy)
        {
            self.uri = Some(u);
        }
        self
    }

    /// The DID.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The stored type.
    pub fn kind(&self) -> SubjectType {
        self.subject_type
    }

    /// The record URI of a record event.
    pub fn record_uri(&self) -> Option<&str> {
        match self.subject_type {
            SubjectType::Record => self.uri.as_deref(),
            SubjectType::Account | SubjectType::Message | SubjectType::Convo => None,
        }
    }

    /// The subject from the columns ([`Subject::from_stored`]).
    pub fn to_subject(&self) -> Subject {
        Subject::from_stored(
            self.subject_type,
            &self.did,
            &self.record_path,
            self.uri.as_deref(),
            self.convo_id.as_deref(),
            self.message_id.as_deref(),
        )
    }

    /// The subject an event renders with, as Ozone's
    /// `subjectFromEventRow`: a message's convo id from `meta.convoId` when
    /// that is a string, else `''`; a conversation with convo id `''`, or
    /// one marked `meta.ozoneSubjectType = "chat.bsky.convo.defs#messageRef"`
    /// (an imported message reference with an empty message id), as the
    /// account; every other row from its columns.
    pub fn view_subject(&self, meta: &Value) -> Subject {
        match self.subject_type {
            SubjectType::Message => {
                let convo = meta.get("convoId").and_then(Value::as_str).unwrap_or("");
                Subject::from_stored(
                    SubjectType::Message,
                    &self.did,
                    &self.record_path,
                    None,
                    Some(convo),
                    self.message_id.as_deref(),
                )
            }
            SubjectType::Convo => {
                let marked = meta.get("ozoneSubjectType").and_then(Value::as_str)
                    == Some("chat.bsky.convo.defs#messageRef");
                if marked || self.convo_id.as_deref().unwrap_or("").is_empty() {
                    Subject::from_stored(SubjectType::Account, &self.did, "", None, None, None)
                } else {
                    self.to_subject()
                }
            }
            SubjectType::Account | SubjectType::Record => self.to_subject(),
        }
    }

    /// The status key the event folds into, as Ozone's
    /// `getStatusIdentifierFromEvent`: a record event on a synthetic
    /// conversation URI the conversation's `(did, '', c)`, every other event
    /// `(did, path, convo id or '')`.
    pub fn status_key(&self) -> StatusKey {
        match self.subject_type {
            SubjectType::Record => match self.record_path.strip_prefix(CONVO_RECORD_PREFIX) {
                Some(c) => StatusKey::new(&self.did, "", c),
                None => StatusKey::new(&self.did, &self.record_path, ""),
            },
            SubjectType::Account | SubjectType::Message | SubjectType::Convo => StatusKey::new(
                &self.did,
                &self.record_path,
                self.convo_id.as_deref().unwrap_or(""),
            ),
        }
    }

    /// The columns a report on this event stores, `(record_path, convo_id,
    /// subject_message_id)`, by the storage rule: a record's path and `''`
    /// for every other kind; a message's id; the convo id as the event holds
    /// it (null included) for a message or a conversation.
    pub fn report_storage(&self) -> (String, Option<String>, Option<String>) {
        match self.subject_type {
            SubjectType::Record => (self.record_path.clone(), None, None),
            SubjectType::Account => (String::new(), None, None),
            SubjectType::Message => (
                String::new(),
                self.convo_id.clone(),
                self.message_id.clone(),
            ),
            SubjectType::Convo => (String::new(), self.convo_id.clone(), None),
        }
    }

    /// The key of this event's own subject ([`EventMatch`]).
    pub fn event_match(&self) -> EventMatch {
        EventMatch::new(
            &self.did,
            self.subject_type,
            &self.record_path,
            self.convo_id.as_deref().unwrap_or(""),
        )
    }

    /// The subject's form and link string, from [`EventKey::to_subject`].
    pub fn to_param(&self) -> String {
        self.to_subject().to_param()
    }
}

impl<'r> FromRow<'r, PgRow> for EventKey {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            did: row.try_get("subject_did")?,
            subject_type: row.try_get("subject_type")?,
            record_path: row.try_get("subject_record_path")?,
            uri: row.try_get("subject_uri")?,
            message_id: row.try_get("subject_message_id")?,
            convo_id: row.try_get("subject_convo_id")?,
        }
        .normalized())
    }
}

/// How a [`ReportKey`] matches reports: Ozone's `queryReports` and
/// `findReportsForSubject` by kind.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ReportMatch {
    /// `record_path = '' AND convo_id IS NULL AND subject_message_id IS NULL`.
    Account,
    /// `record_path = $p`.
    Record(String),
    /// `subject_message_id = $m`, with the convo-id test the input carries:
    /// a non-empty one by equality, `''` as null or `''`, none at all for a
    /// synthetic URI.
    Message {
        message_id: String,
        convo_id: Option<String>,
    },
    /// `convo_id = $c AND subject_message_id IS NULL`.
    Convo(String),
}

/// The reports of one subject, or a stored report's key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReportKey {
    did: String,
    matches: ReportMatch,
}

/// The [`ReportKey`] columns, unqualified.
pub const REPORT_KEY_COLUMNS: &str = "did, record_path, convo_id, subject_message_id";

impl ReportKey {
    /// An account's reports.
    pub fn account(did: &str) -> Self {
        Self {
            did: did.to_owned(),
            matches: ReportMatch::Account,
        }
    }

    /// A record's reports, by its path.
    pub fn record(did: &str, record_path: &str) -> Self {
        Self {
            did: did.to_owned(),
            matches: ReportMatch::Record(record_path.to_owned()),
        }
    }

    /// A message's reports; `convo_id` `None` tests no convo id.
    pub fn message(did: &str, message_id: &str, convo_id: Option<&str>) -> Self {
        Self {
            did: did.to_owned(),
            matches: ReportMatch::Message {
                message_id: message_id.to_owned(),
                convo_id: convo_id.map(str::to_owned),
            },
        }
    }

    /// A conversation's reports.
    pub fn convo(did: &str, convo_id: &str) -> Self {
        Self {
            did: did.to_owned(),
            matches: ReportMatch::Convo(convo_id.to_owned()),
        }
    }

    /// The key of a subject string read leniently ([`Subject::parse_stored`]):
    /// a DID the account, a record URI its path, and the synthetic chat URIs
    /// as Ozone matches them (a message URI by its id with no convo-id
    /// test).
    ///
    /// # Errors
    ///
    /// The string does not parse.
    pub fn from_param(s: &str) -> Result<Self, super::SubjectError> {
        let subject = Subject::parse_stored(s)?;
        Ok(match subject.kind() {
            super::SubjectKind::Message { message_id, .. } => {
                Self::message(subject.did(), message_id, None)
            }
            super::SubjectKind::Account
            | super::SubjectKind::Record(_)
            | super::SubjectKind::Convo { .. }
            | super::SubjectKind::Umbrae(_) => subject.report_key(),
        })
    }

    /// The key of a stored report row.
    pub fn from_columns(
        did: &str,
        record_path: &str,
        convo_id: Option<&str>,
        message_id: Option<&str>,
    ) -> Self {
        let matches = match (message_id, convo_id) {
            (Some(m), c) => ReportMatch::Message {
                message_id: m.to_owned(),
                convo_id: Some(c.unwrap_or("").to_owned()),
            },
            (None, Some(c)) => ReportMatch::Convo(c.to_owned()),
            (None, None) if record_path.is_empty() => ReportMatch::Account,
            (None, None) => ReportMatch::Record(record_path.to_owned()),
        };
        Self {
            did: did.to_owned(),
            matches,
        }
    }

    /// The DID.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The kind of a stored report, in Ozone's router order: a message id
    /// a message; else a non-empty convo id a conversation; else a
    /// non-empty path a record; else the account (a conversation report
    /// with convo id `''` routes and renders as the account's).
    pub fn kind(&self) -> SubjectType {
        match &self.matches {
            ReportMatch::Account => SubjectType::Account,
            ReportMatch::Record(p) if p.is_empty() => SubjectType::Account,
            ReportMatch::Record(_) => SubjectType::Record,
            ReportMatch::Message { .. } => SubjectType::Message,
            ReportMatch::Convo(c) if c.is_empty() => SubjectType::Account,
            ReportMatch::Convo(_) => SubjectType::Convo,
        }
    }

    /// The subject of the report, by its stored kind.
    pub fn to_subject(&self) -> Subject {
        match (&self.matches, self.kind()) {
            (ReportMatch::Record(p), SubjectType::Record) => {
                let uri = format!("at://{}/{p}", self.did);
                Subject::from_stored(SubjectType::Record, &self.did, p, Some(&uri), None, None)
            }
            (
                ReportMatch::Message {
                    message_id,
                    convo_id,
                },
                SubjectType::Message,
            ) => Subject::from_stored(
                SubjectType::Message,
                &self.did,
                "",
                None,
                Some(convo_id.as_deref().unwrap_or("")),
                Some(message_id),
            ),
            (ReportMatch::Convo(c), SubjectType::Convo) => {
                Subject::from_stored(SubjectType::Convo, &self.did, "", None, Some(c), None)
            }
            (
                ReportMatch::Account
                | ReportMatch::Record(_)
                | ReportMatch::Message { .. }
                | ReportMatch::Convo(_),
                SubjectType::Account
                | SubjectType::Record
                | SubjectType::Message
                | SubjectType::Convo,
            ) => Subject::from_stored(SubjectType::Account, &self.did, "", None, None, None),
        }
    }

    /// The subject's form and link string, from [`ReportKey::to_subject`].
    pub fn to_param(&self) -> String {
        self.to_subject().to_param()
    }

    /// The key's predicate over `alias`'s report columns. Every kind binds
    /// `did` and the path's prefix and digest, so the subject key serves
    /// each.
    pub fn pred(&self, alias: &str) -> Pred {
        let a = dot(alias);
        let mut p = Pred::default();
        p.equals(&format!("{a}did"), &self.did).and_();
        match &self.matches {
            ReportMatch::Account => {
                p.pre(&format!("{a}record_path"), 64, "").push_sql(&format!(
                    " AND {a}convo_id IS NULL AND {a}subject_message_id IS NULL"
                ));
            }
            ReportMatch::Record(path) => {
                p.pre(&format!("{a}record_path"), 64, path);
            }
            ReportMatch::Message {
                message_id,
                convo_id,
            } => {
                p.pre(&format!("{a}record_path"), 64, "")
                    .and_()
                    .equals(&format!("{a}subject_message_id"), message_id);
                match convo_id.as_deref() {
                    None => {}
                    Some("") => {
                        p.push_sql(&format!(" AND ({a}convo_id IS NULL OR {a}convo_id = '')"));
                    }
                    Some(c) => {
                        p.and_().equals(&format!("{a}convo_id"), c);
                    }
                }
            }
            ReportMatch::Convo(c) => {
                p.pre(&format!("{a}record_path"), 64, "")
                    .and_()
                    .equals(&format!("{a}convo_id"), c)
                    .push_sql(&format!(" AND {a}subject_message_id IS NULL"));
            }
        }
        p
    }

    /// Append the key's predicate over `alias` to `qb`.
    pub fn push_where(&self, qb: &mut QueryBuilder<'_, Postgres>, alias: &str) {
        self.pred(alias).push(qb);
    }

    /// The columns a report about this key stores: `record_path`,
    /// `convo_id`, `subject_message_id` (the storage rule: a record's path
    /// and `''` for every other kind; the message id for a message; the
    /// convo id as given for a message or a conversation, null otherwise).
    pub fn storage(&self) -> (String, Option<String>, Option<String>) {
        match &self.matches {
            ReportMatch::Account => (String::new(), None, None),
            ReportMatch::Record(p) => (p.clone(), None, None),
            ReportMatch::Message {
                message_id,
                convo_id,
            } => (String::new(), convo_id.clone(), Some(message_id.clone())),
            ReportMatch::Convo(c) => (String::new(), Some(c.clone()), None),
        }
    }
}

impl<'r> FromRow<'r, PgRow> for ReportKey {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        let did: String = row.try_get("did")?;
        let path: String = row.try_get("record_path")?;
        let convo: Option<String> = row.try_get("convo_id")?;
        let message: Option<String> = row.try_get("subject_message_id")?;
        Ok(Self::from_columns(
            &did,
            &path,
            convo.as_deref(),
            message.as_deref(),
        ))
    }
}
