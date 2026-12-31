//! Row builders for tests: subjects, events, stored versions and outbox
//! rows, inserted straight into the schema.
//!
//! These write **raw rows**. An event inserted here is not a valid audit
//! chain link (its hashes are zero) and runs no fold; tests of the event
//! pipeline itself go through the pipeline, not these builders.

use sqlx::PgPool;

/// A test subject: an account `(did, '')` or a record
/// `(did, collection/rkey)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestSubject {
    /// The DID.
    pub did: String,
    /// `''` for an account, else `collection/rkey`.
    pub record_path: String,
}

impl TestSubject {
    /// An account subject.
    pub fn account(did: &str) -> Self {
        Self {
            did: did.to_owned(),
            record_path: String::new(),
        }
    }

    /// A record subject.
    pub fn record(did: &str, collection: &str, rkey: &str) -> Self {
        Self {
            did: did.to_owned(),
            record_path: format!("{collection}/{rkey}"),
        }
    }

    /// A `tools.kryphocron.feed.postPrivate` record.
    pub fn kryphocron_post(did: &str, rkey: &str) -> Self {
        Self::record(did, "tools.kryphocron.feed.postPrivate", rkey)
    }

    /// An `app.bsky.feed.post` record.
    pub fn public_post(did: &str, rkey: &str) -> Self {
        Self::record(did, "app.bsky.feed.post", rkey)
    }

    /// Whether this is a record subject.
    pub fn is_record(&self) -> bool {
        !self.record_path.is_empty()
    }

    /// The record's AT-URI, if a record.
    pub fn uri(&self) -> Option<String> {
        self.is_record()
            .then(|| format!("at://{}/{}", self.did, self.record_path))
    }

    /// The label/subject string: the URI for a record, else the DID.
    pub fn uri_or_did(&self) -> String {
        self.uri().unwrap_or_else(|| self.did.clone())
    }
}

/// A raw `moderation_event` row. A report on a kryphocron post opens it, as
/// the event pipeline does ([`crate::model::opened::open_reported`]), unless
/// [`EventFixture::before_opened_posts`].
#[derive(Debug, Clone)]
pub struct EventFixture {
    action: String,
    subject: TestSubject,
    subject_cid: Option<String>,
    created_by: String,
    comment: Option<String>,
    report_type: Option<String>,
    duration_in_hours: Option<i32>,
    mod_tool: Option<Vec<u8>>,
    labeler_id: i64,
    opens: bool,
}

/// Every open post as `(event, URI, reason)`, by event and hop.
pub async fn opened_posts(pool: &PgPool) -> Vec<(i64, String, String)> {
    sqlx::query_as("SELECT event_id, uri, reason FROM opened_post ORDER BY event_id, hops, uri")
        .fetch_all(pool)
        .await
        .expect("read the open posts")
}

impl EventFixture {
    /// Write the event as it was before cairn kept open posts: it opens
    /// nothing by itself.
    pub fn before_opened_posts(mut self) -> Self {
        self.opens = false;
        self
    }

    /// Set the event's labeler (default 1, the primary).
    pub fn labeler(mut self, id: i64) -> Self {
        self.labeler_id = id;
        self
    }

    /// An event of `action` (e.g. `modEventReport`) on `subject`.
    pub fn new(action: &str, subject: &TestSubject) -> Self {
        Self {
            action: action.to_owned(),
            subject: subject.clone(),
            subject_cid: None,
            created_by: "did:plc:testmoderatorzaaaaaaaaaa".to_owned(),
            comment: None,
            report_type: None,
            duration_in_hours: None,
            mod_tool: None,
            labeler_id: 1,
            opens: true,
        }
    }

    /// Set `durationInHours`.
    pub fn duration(mut self, hours: i32) -> Self {
        self.duration_in_hours = Some(hours);
        self
    }

    /// Set the stored `modTool` bytes.
    pub fn mod_tool(mut self, bytes: Vec<u8>) -> Self {
        self.mod_tool = Some(bytes);
        self
    }

    /// Set the subject CID.
    pub fn cid(mut self, cid: &str) -> Self {
        self.subject_cid = Some(cid.to_owned());
        self
    }

    /// Set the creator.
    pub fn by(mut self, did: &str) -> Self {
        self.created_by = did.to_owned();
        self
    }

    /// Set the comment.
    pub fn comment(mut self, comment: &str) -> Self {
        self.comment = Some(comment.to_owned());
        self
    }

    /// Set the report reason.
    pub fn report_type(mut self, reason: &str) -> Self {
        self.report_type = Some(reason.to_owned());
        self
    }

    /// Insert the row and return its id.
    pub async fn insert(self, pool: &PgPool) -> i64 {
        let subject_type = if self.subject.is_record() {
            "record"
        } else {
            "account"
        };
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO moderation_event
                 (action, subject_type, subject_did, subject_record_path, subject_uri,
                  subject_cid, comment, report_type, created_by, duration_in_hours, mod_tool,
                  created_at, chain_seq, prev_hash, hash, labeler_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, clock_timestamp(),
                     (SELECT 1 + greatest(
                          (SELECT coalesce(max(chain_seq), 0) FROM moderation_event),
                          (SELECT coalesce(max(chain_seq), 0) FROM kryphocron_view))),
                     decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex'), $12)
             RETURNING id",
        )
        .bind(&self.action)
        .bind(subject_type)
        .bind(&self.subject.did)
        .bind(&self.subject.record_path)
        .bind(self.subject.uri())
        .bind(&self.subject_cid)
        .bind(&self.comment)
        .bind(&self.report_type)
        .bind(&self.created_by)
        .bind(self.duration_in_hours)
        .bind(&self.mod_tool)
        .bind(self.labeler_id)
        .fetch_one(pool)
        .await
        .expect("insert event fixture");
        if self.opens && self.action == "modEventReport" {
            self.open(pool, id).await;
        }
        id
    }

    /// Open the reported post, in a database that has the table.
    async fn open(&self, pool: &PgPool, id: i64) {
        let Some(Ok(subject)) = self
            .subject
            .uri()
            .map(|u| crate::model::subject::Subject::record(&u))
        else {
            return;
        };
        let there: bool = sqlx::query_scalar("SELECT to_regclass('opened_post') IS NOT NULL")
            .fetch_one(pool)
            .await
            .expect("look for opened_post");
        if there {
            let appeal = self
                .report_type
                .as_deref()
                .is_some_and(crate::model::reports::is_appeal);
            let mut c = pool.acquire().await.expect("acquire");
            crate::model::opened::open_reported(
                &mut c,
                id,
                &subject,
                self.subject_cid.as_deref(),
                appeal,
            )
            .await
            .expect("open the reported post");
        }
    }
}

/// A raw `report` row with its `modEventReport` event.
#[derive(Debug, Clone)]
pub struct ReportFixture {
    /// The subject.
    pub subject: TestSubject,
    /// The status.
    pub status: &'static str,
    /// A queue id, or `-1`.
    pub queue_id: i32,
    /// The reason.
    pub report_type: String,
    /// Muted.
    pub is_muted: bool,
    /// The permanent assignee.
    pub assigned_to: Option<String>,
    /// The reporter.
    pub reporter: String,
    /// `created_at` (and the event's); now when `None`.
    pub created_at: Option<chrono::DateTime<chrono::Utc>>,
    /// `updated_at`; `created_at` when `None`.
    pub updated_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl ReportFixture {
    /// An `open`, unrouted report on `subject` with a spam reason.
    pub fn new(subject: &TestSubject) -> Self {
        Self {
            subject: subject.clone(),
            status: "open",
            queue_id: -1,
            report_type: "tools.ozone.report.defs#reasonMisleadingSpam".to_owned(),
            is_muted: false,
            assigned_to: None,
            reporter: "did:plc:reporterzaaaaaaaaaaaaaaa".to_owned(),
            created_at: None,
            updated_at: None,
        }
    }

    /// Set the status.
    pub fn status(mut self, status: &'static str) -> Self {
        self.status = status;
        self
    }

    /// Set the queue.
    pub fn queue(mut self, id: i32) -> Self {
        self.queue_id = id;
        self
    }

    /// Set the reason.
    pub fn reason(mut self, reason: &str) -> Self {
        self.report_type = reason.to_owned();
        self
    }

    /// Insert the event and the report; returns `(report id, event id)`.
    pub async fn insert(&self, pool: &PgPool) -> (i64, i64) {
        let ev = EventFixture::new("modEventReport", &self.subject)
            .report_type(&self.report_type)
            .by(&self.reporter)
            .insert(pool)
            .await;
        let id = sqlx::query_scalar(
            "INSERT INTO report
                 (event_id, queue_id, queued_at, is_muted, status, report_type, did, record_path,
                  reporter_did, created_at, updated_at, assigned_to, assigned_at)
             SELECT $1, $2, CASE WHEN $2 > 0 THEN t.c END, $3, $4, $5, $6, $7, $8, t.c,
                    coalesce($10, t.c), $11, CASE WHEN $11::text IS NULL THEN NULL ELSE t.c END
             FROM (SELECT coalesce($9, clock_timestamp()) AS c) t
             RETURNING id",
        )
        .bind(ev)
        .bind(self.queue_id)
        .bind(self.is_muted)
        .bind(self.status)
        .bind(&self.report_type)
        .bind(&self.subject.did)
        .bind(&self.subject.record_path)
        .bind(&self.reporter)
        .bind(self.created_at)
        .bind(self.updated_at)
        .bind(&self.assigned_to)
        .fetch_one(pool)
        .await
        .expect("insert report fixture");
        sqlx::query(
            "UPDATE moderation_event SET created_at = r.created_at
             FROM report r WHERE r.id = $1 AND moderation_event.id = r.event_id",
        )
        .bind(id)
        .execute(pool)
        .await
        .expect("align the event's time");
        (id, ev)
    }
}

/// A raw `subject_snapshot` row (one stored version).
#[derive(Debug, Clone)]
pub struct VersionFixture {
    subject: TestSubject,
    cid: String,
    value_cbor: Vec<u8>,
    source: String,
    provenance: String,
    e5_fallback: bool,
}

impl VersionFixture {
    /// A version of `subject` with `cid`, from E5 (`prism_index`, `index`).
    pub fn new(subject: &TestSubject, cid: &str) -> Self {
        assert!(subject.is_record(), "versions belong to record subjects");
        Self {
            subject: subject.clone(),
            cid: cid.to_owned(),
            value_cbor: vec![0xa0], // the empty DAG-CBOR map
            source: "prism_index".to_owned(),
            provenance: "index".to_owned(),
            e5_fallback: false,
        }
    }

    /// Set the stored value bytes.
    pub fn value(mut self, cbor: Vec<u8>) -> Self {
        self.value_cbor = cbor;
        self
    }

    /// Served by the author's PDS (`pds`, `author_pds`).
    pub fn from_pds(mut self) -> Self {
        self.source = "pds".to_owned();
        self.provenance = "author_pds".to_owned();
        self
    }

    /// A flagged PDS fallback version.
    pub fn fallback(mut self) -> Self {
        self = self.from_pds();
        self.e5_fallback = true;
        self
    }

    /// Insert the row and return its id.
    pub async fn insert(self, pool: &PgPool) -> i64 {
        sqlx::query_scalar(
            "INSERT INTO subject_snapshot
                 (uri, did, cid, value_cbor, source, cid_source, provenance, e5_fallback,
                  fetched_at, observed_at)
             VALUES ($1, $2, $3, $4, $5, 'given', $6, $7, clock_timestamp(), clock_timestamp())
             RETURNING id",
        )
        .bind(self.subject.uri())
        .bind(&self.subject.did)
        .bind(&self.cid)
        .bind(&self.value_cbor)
        .bind(&self.source)
        .bind(&self.provenance)
        .bind(self.e5_fallback)
        .fetch_one(pool)
        .await
        .expect("insert version fixture")
    }
}

/// A raw `enforcement_outbox` row.
#[derive(Debug, Clone)]
pub struct OutboxFixture {
    kind: &'static str,
    did: String,
    uri: Option<String>,
    blob_cid: Option<String>,
    record_cid: Option<String>,
    /// A blob row's `parents` pairs.
    parents: Vec<String>,
    /// An account or record row's holders; `None`: the primary's when
    /// applied (as the holders backfill leaves a row).
    holders: Option<Vec<i64>>,
    target_did: String,
    target_url: String,
    applied: bool,
    generation: i64,
    pushed_generation: i64,
    pushed_applied: bool,
    /// Written as the pre-holders binary writes it ([`Self::legacy`]).
    legacy: bool,
}

impl OutboxFixture {
    fn base(kind: &'static str, did: &str) -> Self {
        Self {
            kind,
            did: did.to_owned(),
            uri: None,
            blob_cid: None,
            record_cid: None,
            parents: Vec::new(),
            holders: None,
            target_did: "did:web:pds.example".to_owned(),
            target_url: "https://pds.example".to_owned(),
            applied: true,
            generation: 1,
            pushed_generation: 0,
            pushed_applied: false,
            legacy: false,
        }
    }

    /// Write the row as the pre-holders binary does: `parent_uris` (the
    /// URIs of the blob pairs) and no `holders` or `parents`, for the tests
    /// of the holders backfill (and of databases before its expand step).
    pub fn legacy(mut self) -> Self {
        self.legacy = true;
        self
    }

    /// An account row.
    pub fn account(did: &str) -> Self {
        Self::base("account", did)
    }

    /// A record row for `subject` at `cid`.
    pub fn record(subject: &TestSubject, cid: &str) -> Self {
        let mut row = Self::base("record", &subject.did);
        row.uri = subject.uri();
        row.record_cid = Some(cid.to_owned());
        row
    }

    /// A blob row covered by `parent`'s takedown.
    pub fn blob(parent: &TestSubject, blob_cid: &str) -> Self {
        let mut row = Self::base("blob", &parent.did);
        row.blob_cid = Some(blob_cid.to_owned());
        row.parents = parent
            .uri()
            .into_iter()
            .map(|u| format!("{} {u}", crate::model::labeler::PRIMARY))
            .collect();
        row
    }

    /// Set an account or record row's holders.
    pub fn holders(mut self, holders: &[i64]) -> Self {
        self.holders = Some(holders.to_vec());
        self
    }

    /// Set the target.
    pub fn target(mut self, did: &str, url: &str) -> Self {
        self.target_did = did.to_owned();
        self.target_url = url.to_owned();
        self
    }

    /// Set the desired state.
    pub fn applied(mut self, applied: bool) -> Self {
        self.applied = applied;
        self
    }

    /// Mark generation `generation` as confirmed by the PDS with `applied`.
    pub fn confirmed(mut self, generation: i64, applied: bool) -> Self {
        self.generation = generation;
        self.pushed_generation = generation;
        self.pushed_applied = applied;
        self
    }

    /// Insert the row and return its id.
    pub async fn insert(self, pool: &PgPool) -> i64 {
        if self.legacy {
            let uris: Vec<String> = self
                .parents
                .iter()
                .map(|p| p.split_once(' ').map_or(p.as_str(), |(_, u)| u).to_owned())
                .collect();
            return sqlx::query_scalar(
                "INSERT INTO enforcement_outbox
                     (kind, target_did, target_url, did, uri, blob_cid, record_cid, parent_uris,
                      ref, applied, generation, pushed_generation, pushed_applied,
                      created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'CAIRN-TAKEDOWN-0-0', $9, $10, $11,
                         $12, clock_timestamp(), clock_timestamp())
                 RETURNING id",
            )
            .bind(self.kind)
            .bind(&self.target_did)
            .bind(&self.target_url)
            .bind(&self.did)
            .bind(&self.uri)
            .bind(&self.blob_cid)
            .bind(&self.record_cid)
            .bind(&uris)
            .bind(self.applied)
            .bind(self.generation)
            .bind(self.pushed_generation)
            .bind(self.pushed_applied)
            .fetch_one(pool)
            .await
            .expect("insert legacy outbox fixture");
        }
        sqlx::query_scalar(
            "INSERT INTO enforcement_outbox
                 (kind, target_did, target_url, did, uri, blob_cid, record_cid, parents,
                  ref, applied, generation, pushed_generation, pushed_applied,
                  created_at, updated_at, holders)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'CAIRN-TAKEDOWN-0-0', $9, $10, $11, $12,
                     clock_timestamp(), clock_timestamp(), $13)
             RETURNING id",
        )
        .bind(self.kind)
        .bind(&self.target_did)
        .bind(&self.target_url)
        .bind(&self.did)
        .bind(&self.uri)
        .bind(&self.blob_cid)
        .bind(&self.record_cid)
        .bind(&self.parents)
        .bind(self.applied)
        .bind(self.generation)
        .bind(self.pushed_generation)
        .bind(self.pushed_applied)
        .bind(self.holders.clone().unwrap_or_else(|| {
            if self.applied && self.kind != "blob" {
                vec![crate::model::labeler::PRIMARY]
            } else {
                Vec::new()
            }
        }))
        .fetch_one(pool)
        .await
        .expect("insert outbox fixture")
    }
}

/// A raw, unsigned label row (`sig` is one zero byte), for tests that read
/// label state without the event pipeline. Never served: the label
/// endpoints' own tests write through the store.
#[derive(Debug, Clone)]
pub struct LabelFixture {
    src: String,
    uri: String,
    val: String,
    neg: bool,
    cts: chrono::DateTime<chrono::Utc>,
    exp: Option<chrono::DateTime<chrono::Utc>>,
}

impl LabelFixture {
    /// A label of `val` on `uri` (a URI or a DID) by the labeler `src`,
    /// stamped `cts`.
    pub fn new(src: &str, uri: &str, val: &str, cts: chrono::DateTime<chrono::Utc>) -> Self {
        Self {
            src: src.to_owned(),
            uri: uri.to_owned(),
            val: val.to_owned(),
            neg: false,
            cts,
            exp: None,
        }
    }

    /// Give it an expiry.
    pub fn expires(mut self, exp: chrono::DateTime<chrono::Utc>) -> Self {
        self.exp = Some(exp);
        self
    }

    /// Make it a negation.
    pub fn negation(mut self) -> Self {
        self.neg = true;
        self
    }

    /// Insert the row (next `seq` of its labeler) and return its id.
    pub async fn insert(self, pool: &PgPool) -> i64 {
        sqlx::query_scalar(
            "INSERT INTO label (src, seq, uri, val, neg, cts, exp, sig)
             VALUES ($1, (SELECT coalesce(max(seq), 0) + 1 FROM label WHERE src = $1),
                     $2, $3, $4, $5, $6, '\\x00')
             RETURNING id",
        )
        .bind(&self.src)
        .bind(&self.uri)
        .bind(&self.val)
        .bind(self.neg)
        .bind(crate::model::labels::label_time(self.cts))
        .bind(self.exp.map(crate::model::labels::label_time))
        .fetch_one(pool)
        .await
        .expect("insert label fixture")
    }
}

/// `n` open reports of the default reason on `did`, each on a record of its
/// own (or all on the account), written in one statement each for the
/// events and the reports. Returns the report ids, ascending.
pub async fn bulk_reports(pool: &PgPool, did: &str, n: i64, on_records: bool) -> Vec<i64> {
    sqlx::query_scalar(
        "WITH e AS (
             INSERT INTO moderation_event
                 (action, subject_type, subject_did, subject_record_path, subject_uri,
                  subject_cid, report_type, created_by, created_at, chain_seq, prev_hash, hash,
                  labeler_id)
             SELECT 'modEventReport', CASE WHEN $3 THEN 'record' ELSE 'account' END, $1,
                    CASE WHEN $3 THEN 'app.bsky.feed.post/bulk' || g ELSE '' END,
                    CASE WHEN $3 THEN 'at://' || $1 || '/app.bsky.feed.post/bulk' || g END,
                    CASE WHEN $3 THEN 'bafybulk' || g END,
                    'tools.ozone.report.defs#reasonMisleadingSpam',
                    'did:plc:bulkreporterzaaaaaaaaaaa', clock_timestamp(), s.top + g,
                    decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex'), 1
             FROM generate_series(1, $2::bigint) g,
                  (SELECT greatest(
                       (SELECT coalesce(max(chain_seq), 0) FROM moderation_event),
                       (SELECT coalesce(max(chain_seq), 0) FROM kryphocron_view)) AS top) s
             RETURNING id, subject_record_path, report_type, created_by, created_at
         ), r AS (
             INSERT INTO report
                 (event_id, queue_id, is_muted, status, report_type, did, record_path,
                  reporter_did, created_at, updated_at)
             SELECT id, -1, false, 'open', report_type, $1, subject_record_path, created_by,
                    created_at, created_at
             FROM e ORDER BY id
             RETURNING id
         )
         SELECT id FROM r ORDER BY id",
    )
    .bind(did)
    .bind(n)
    .bind(on_records)
    .fetch_all(pool)
    .await
    .expect("insert bulk reports")
}

/// An open status on every record of `did` that has a report.
pub async fn open_reported_records(pool: &PgPool, did: &str) {
    sqlx::query(
        "INSERT INTO moderation_subject_status
             (did, record_path, review_state, created_at, updated_at)
         SELECT DISTINCT did, record_path, 'open', clock_timestamp(), clock_timestamp()
         FROM report WHERE did = $1 AND record_path <> ''",
    )
    .bind(did)
    .execute(pool)
    .await
    .expect("insert open statuses");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subjects() {
        let a = TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
        assert!(!a.is_record());
        assert_eq!(a.uri(), None);
        assert_eq!(a.uri_or_did(), "did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
        let r = TestSubject::kryphocron_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "3k");
        assert_eq!(r.record_path, "tools.kryphocron.feed.postPrivate/3k");
        assert_eq!(
            r.uri().as_deref(),
            Some("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/3k")
        );
    }

    #[crate::testing::cairn_test]
    async fn builders_insert_rows(pool: PgPool) {
        let post = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
        let e1 = EventFixture::new("modEventReport", &post)
            .cid("bafyv1")
            .report_type("tools.ozone.report.defs#reasonSpam")
            .insert(&pool)
            .await;
        let e2 = EventFixture::new(
            "modEventComment",
            &TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
        )
        .comment("note")
        .insert(&pool)
        .await;
        let rows: Vec<(i64, String, String, Option<String>, i64)> = sqlx::query_as(
            "SELECT id, action, subject_record_path, subject_uri, chain_seq
             FROM moderation_event ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, e1);
        assert_eq!(rows[0].2, "app.bsky.feed.post/1");
        assert_eq!(
            rows[0].3.as_deref(),
            Some("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1")
        );
        assert_eq!(rows[1].0, e2);
        assert_eq!(rows[1].2, "");
        assert_eq!(rows[1].3, None);
        assert_eq!((rows[0].4, rows[1].4), (1, 2));

        VersionFixture::new(&post, "bafyv1").insert(&pool).await;
        VersionFixture::new(&post, "bafyv2")
            .fallback()
            .insert(&pool)
            .await;
        let versions: Vec<(String, String, bool)> = sqlx::query_as(
            "SELECT cid, provenance, e5_fallback FROM subject_snapshot ORDER BY cid",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            versions,
            [
                ("bafyv1".to_owned(), "index".to_owned(), false),
                ("bafyv2".to_owned(), "author_pds".to_owned(), true)
            ]
        );

        OutboxFixture::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa")
            .insert(&pool)
            .await;
        OutboxFixture::record(&post, "bafyv1")
            .confirmed(1, true)
            .insert(&pool)
            .await;
        OutboxFixture::blob(&post, "bafkreiblob")
            .insert(&pool)
            .await;
        let kinds: Vec<(String, Vec<String>, i64)> = sqlx::query_as(
            "SELECT kind, parents, pushed_generation FROM enforcement_outbox ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(kinds[0], ("account".to_owned(), vec![], 0));
        assert_eq!(kinds[1], ("record".to_owned(), vec![], 1));
        assert_eq!(
            kinds[2],
            (
                "blob".to_owned(),
                vec!["1 at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1".to_owned()],
                0
            )
        );
    }
}
