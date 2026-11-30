//! Intake against in-process fakes: each snapshot status (`matched`,
//! `not_found`, `gone`, `unavailable`), the refusals and the budget.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::time::Instant;
use url::Url;

use super::*;
use crate::clients::did::{DidDocument, Service};
use crate::clients::pds::{
    AccountRead, AccountState, AccountStep, Read, ReadFailure, RecordAnswer, RecordLister,
    RecordPage, RecordRef, Version,
};
use crate::clients::prism::e5::{KryphocronListing, ListAnswer, ListBy};
use crate::config::{Mode, PublicSource};
use crate::model::record::check_version;
use crate::model::scope::{E1Caller, E1Failed, MemberStatus, Memberships, ModeView};
use crate::model::snapshot::chain::{AppviewAnswer, IndexAnswer, IndexLive, IndexVersion};
use crate::relay::tracked::Class;
use crate::telemetry::Redacted;

pub(crate) const AUTHOR: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
pub(crate) const REPORTER: &str = "did:plc:reporterzaaaaaaaaaaaaaaa";
pub(crate) const PDS: &str = "https://pds.example";
pub(crate) const REASON: &str = "tools.ozone.report.defs#reasonOther";

pub(crate) fn priv_uri() -> String {
    format!("at://{AUTHOR}/tools.kryphocron.feed.postPrivate/3kp")
}

pub(crate) fn pub_uri() -> String {
    format!("at://{AUTHOR}/app.bsky.feed.post/3kq")
}

pub(crate) fn value(collection: &str, n: u32) -> Value {
    json!({"$type": collection, "createdAt": "2026-01-01T00:00:00.000Z", "n": n})
}

pub(crate) fn cid_of(v: &Value) -> String {
    check_version(v, None).unwrap().cid.canonical()
}

pub(crate) fn e5_version(v: &Value) -> IndexAnswer {
    let at = Utc::now() - TimeDelta::hours(1);
    IndexAnswer::Versions {
        versions: vec![IndexVersion {
            cid: cid_of(v),
            indexed_at: at,
            value: Redacted(v.clone()),
        }],
        live: Some(IndexLive {
            cid: cid_of(v),
            at,
            tracking: None,
        }),
        degraded: false,
    }
}

/// What E5's parser makes of a `getRecordVersions` answer for `uri` whose one
/// version is an `app.bsky.feed.post` value (its CID correct for that value):
/// the wrong `$type` for a `uri` of any other collection.
pub(crate) fn e5_wrong_type(uri: &str) -> IndexAnswer {
    let v = value("app.bsky.feed.post", 1);
    let at = (Utc::now() - TimeDelta::hours(1)).to_rfc3339();
    let body = json!({
        "uri": uri,
        "versions": [{"cid": cid_of(&v), "indexedAt": at, "value": v}],
        "live": {"cid": cid_of(&v), "at": at},
        "degraded": false
    });
    crate::clients::prism::e5::parse_versions(
        uri,
        &crate::clients::http::Answer {
            status: 200,
            headers: reqwest::header::HeaderMap::new(),
            body: serde_json::to_vec(&body).unwrap(),
        },
    )
}

/// The URI's live CID, if it has a live-state row.
pub(crate) async fn live_cid(pool: &PgPool, uri: &str) -> Option<String> {
    sqlx::query_scalar::<_, Option<String>>(
        "SELECT current_cid FROM subject_record_state WHERE uri = $1",
    )
    .bind(uri)
    .fetch_optional(pool)
    .await
    .unwrap()
    .flatten()
}

pub(crate) fn pds_version(uri: &str, v: &Value) -> RecordAnswer {
    RecordAnswer::Version(Version {
        uri: uri.to_owned(),
        cid: Some(cid_of(v)),
        value: Redacted(v.clone()),
    })
}

async fn pause(d: Duration) {
    if !d.is_zero() {
        tokio::time::sleep(d).await;
    }
}

/// E5: one scripted answer, an optional stall; records each call and how
/// the URI stood in the tracked set at the call.
#[derive(Default)]
pub(crate) struct Index {
    pub(crate) answer: Mutex<Option<IndexAnswer>>,
    pub(crate) delay: Mutex<Duration>,
    pub(crate) calls: Mutex<usize>,
    pub(crate) watch: Mutex<Option<Arc<TrackedSet>>>,
    pub(crate) seen: Mutex<Option<Class>>,
    /// The listing's scripted page (failing when unset) and its calls.
    pub(crate) list: Mutex<Option<ListAnswer>>,
    pub(crate) list_calls: Mutex<Vec<ListBy>>,
    /// Every URI asked by `GET` (`getRecordVersions`).
    pub(crate) uris: Mutex<Vec<String>>,
    /// Umbrae-post reads are on (`[prism] umbrae_posts = "read"`), and each
    /// Umbrae post asked by `POST`.
    pub(crate) umbrae: Mutex<bool>,
    pub(crate) umbrae_calls: Mutex<Vec<String>>,
}

impl KryphocronListing for Index {
    async fn list_kryphocron_posts(&self, by: &ListBy, _limit: u8, _c: Option<&str>) -> ListAnswer {
        self.list_calls.lock().unwrap().push(by.clone());
        self.list
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(ListAnswer::Failed("unscripted".into()))
    }
}

impl IndexSource for Index {
    fn umbrae_reads(&self) -> bool {
        *self.umbrae.lock().unwrap()
    }

    async fn get_umbrae_versions(&self, uri: &crate::model::subject::UmbraeUri) -> IndexAnswer {
        self.umbrae_calls
            .lock()
            .unwrap()
            .push(uri.as_bind().to_owned());
        self.answer
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(IndexAnswer::Failed("unscripted".into()))
    }

    async fn get_record_versions(&self, uri: &str) -> IndexAnswer {
        *self.calls.lock().unwrap() += 1;
        self.uris.lock().unwrap().push(uri.to_owned());
        let watch = self.watch.lock().unwrap().clone();
        if let Some(t) = watch {
            *self.seen.lock().unwrap() = Some(t.uri_class(uri));
        }
        let d = *self.delay.lock().unwrap();
        pause(d).await;
        self.answer
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(IndexAnswer::Failed("unscripted".into()))
    }
}

/// The author's PDS: one scripted `getRecord` answer (failing when unset),
/// an active account, an optional stall on both.
#[derive(Default)]
pub(crate) struct Records {
    pub(crate) answer: Mutex<Option<RecordAnswer>>,
    pub(crate) delay: Mutex<Duration>,
    pub(crate) get_calls: Mutex<usize>,
    /// The account check's state (active when unset).
    pub(crate) account: Mutex<Option<AccountState>>,
    /// The `listRecords` page (failing when unset) and its calls.
    pub(crate) page: Mutex<Option<RecordPage>>,
    pub(crate) list_calls: Mutex<usize>,
    /// Every `getRecord` asked, as `host did/collection/rkey`.
    pub(crate) refs: Mutex<Vec<String>>,
}

impl RecordLister for Records {
    async fn list_records(
        &self,
        host: &Url,
        _did: &str,
        _collection: &str,
        _limit: u32,
        _cursor: Option<&str>,
    ) -> Read<Result<RecordPage, ReadFailure>> {
        *self.list_calls.lock().unwrap() += 1;
        Read {
            sent_at: Utc::now(),
            host: host.clone(),
            outcome: self
                .page
                .lock()
                .unwrap()
                .clone()
                .ok_or(ReadFailure::Status(502)),
        }
    }
}

impl RecordSource for Records {
    async fn get_record(
        &self,
        host: &Url,
        r: &RecordRef<'_>,
        _cid: Option<&str>,
    ) -> Read<RecordAnswer> {
        *self.get_calls.lock().unwrap() += 1;
        self.refs
            .lock()
            .unwrap()
            .push(format!("{host} {}/{}/{}", r.did, r.collection, r.rkey));
        let d = *self.delay.lock().unwrap();
        pause(d).await;
        Read {
            sent_at: Utc::now(),
            host: host.clone(),
            outcome: self
                .answer
                .lock()
                .unwrap()
                .clone()
                .unwrap_or(RecordAnswer::Failed(ReadFailure::Status(502))),
        }
    }

    async fn account_state(&self, host: &Url, _did: &str) -> AccountRead {
        let d = *self.delay.lock().unwrap();
        pause(d).await;
        AccountRead {
            sent_at: Utc::now(),
            latest_commit_sent_at: None,
            host: host.clone(),
            outcome: AccountStep::State(
                self.account.lock().unwrap().unwrap_or(AccountState::Active),
            ),
        }
    }
}

/// An appview that never has the record. Its author feeds are scripted by
/// host (a host not listed does not answer); each feed call's host and DID
/// is recorded.
#[derive(Default)]
pub(crate) struct Appview {
    pub(crate) calls: Mutex<usize>,
    pub(crate) feeds: Mutex<Vec<(String, Vec<Vec<String>>)>>,
    pub(crate) feed_calls: Mutex<Vec<(String, String)>>,
    /// Every record URI asked.
    pub(crate) uris: Mutex<Vec<String>>,
}

impl AppviewSource for Appview {
    async fn get_record(&self, _host: &Url, uri: &str) -> AppviewAnswer {
        *self.calls.lock().unwrap() += 1;
        self.uris.lock().unwrap().push(uri.to_owned());
        AppviewAnswer::Failed("no appview".into())
    }

    async fn author_feed_langs(&self, host: &Url, did: &str) -> Option<Vec<Vec<String>>> {
        self.feed_calls
            .lock()
            .unwrap()
            .push((host.as_str().to_owned(), did.to_owned()));
        self.feeds
            .lock()
            .unwrap()
            .iter()
            .find(|(h, _)| h == host.as_str())
            .map(|(_, f)| f.clone())
    }
}

/// DID resolution: a document naming [`PDS`], an optional stall; with
/// `gone`, the DID does not resolve.
pub(crate) struct Resolver {
    pub(crate) delay: Mutex<Duration>,
    pub(crate) gone: Mutex<bool>,
}

pub(crate) fn author_doc(did: &str) -> DidDocument {
    DidDocument {
        id: did.to_owned(),
        also_known_as: vec!["at://author.example".to_owned()],
        verification_method: Vec::new(),
        service: vec![Service {
            id: "#atproto_pds".to_owned(),
            kind: "AtprotoPersonalDataServer".to_owned(),
            service_endpoint: json!(PDS),
        }],
    }
}

impl AuthorResolver for Resolver {
    async fn resolve_author(&self, did: &str) -> Option<Arc<DidDocument>> {
        let d = *self.delay.lock().unwrap();
        pause(d).await;
        if *self.gone.lock().unwrap() {
            return None;
        }
        Some(Arc::new(author_doc(did)))
    }
}

/// E1: every DID a member (or not), failing or stalling on demand.
pub(crate) struct E1 {
    pub(crate) member: Mutex<bool>,
    pub(crate) fail: Mutex<bool>,
    pub(crate) delay: Mutex<Duration>,
    /// DIDs that are never members (the scheduler's mixed batches).
    pub(crate) outsiders: Mutex<Vec<String>>,
    /// Each call's class and DIDs, in order.
    pub(crate) calls: Mutex<Vec<(E1Caller, Vec<String>)>>,
    /// The DIDs prism counts among every community's members.
    pub(crate) community_members: Mutex<Vec<String>>,
    /// Whether the community check fails.
    pub(crate) community_fail: Mutex<bool>,
    /// Each community check's labeler and DID, in order.
    pub(crate) community_calls: Mutex<Vec<(String, String)>>,
}

impl E1 {
    pub(crate) fn new() -> Self {
        Self {
            member: Mutex::new(true),
            fail: Mutex::new(false),
            delay: Mutex::new(Duration::ZERO),
            outsiders: Mutex::new(Vec::new()),
            calls: Mutex::new(Vec::new()),
            community_members: Mutex::new(Vec::new()),
            community_fail: Mutex::new(false),
            community_calls: Mutex::new(Vec::new()),
        }
    }
}

impl MembershipSource for E1 {
    async fn memberships(&self, dids: &[String], c: E1Caller) -> Result<Memberships, E1Failed> {
        self.calls.lock().unwrap().push((c, dids.to_vec()));
        let d = *self.delay.lock().unwrap();
        pause(d).await;
        if *self.fail.lock().unwrap() {
            return Err(E1Failed);
        }
        let member = *self.member.lock().unwrap();
        let outsiders = self.outsiders.lock().unwrap().clone();
        Ok(Memberships {
            scope: Mode::Community,
            statuses: dids
                .iter()
                .map(|d| {
                    let s = if member && !outsiders.contains(d) {
                        MemberStatus::Member
                    } else {
                        MemberStatus::NotMember
                    };
                    (d.clone(), s)
                })
                .collect(),
        })
    }

    async fn community_member(&self, labeler: &str, did: &str) -> Result<bool, E1Failed> {
        self.community_calls
            .lock()
            .unwrap()
            .push((labeler.to_owned(), did.to_owned()));
        if *self.community_fail.lock().unwrap() {
            return Err(E1Failed);
        }
        Ok(self
            .community_members
            .lock()
            .unwrap()
            .iter()
            .any(|d| d == did))
    }
}

pub(crate) type FakeIntake = Intake<E1, Index, Records, Appview, Resolver>;

pub(crate) fn scoped(mode: Mode) -> ModeView {
    ModeView::Scoped {
        effective: mode,
        observed: mode,
        ceiling: None,
        confirmed_at: Utc::now(),
    }
}

/// An intake in `mode` over fakes, `public_sources = ["prism", "pds"]`.
pub(crate) fn intake(pool: &PgPool, mode: ModeView) -> FakeIntake {
    let mut config = crate::testing::config_with("postgres://u@h/d", "/k", "").config;
    config.snapshot.public_sources = vec![PublicSource::Prism, PublicSource::Pds];
    let tracked = TrackedSet::new();
    let index = Index::default();
    *index.watch.lock().unwrap() = Some(tracked.clone());
    Intake {
        pool: pool.clone(),
        config: Arc::new(config),
        scope: ScopeHandle::fixed(mode),
        membership: Arc::new(E1::new()),
        index: Arc::new(index),
        pds: Arc::new(Records::default()),
        appview: Arc::new(Appview::default()),
        resolver: Arc::new(Resolver {
            delay: Mutex::new(Duration::ZERO),
            gone: Mutex::new(false),
        }),
        own: Arc::new(crate::testing::own_takedown_rule()),
        e5_clock: Arc::new(InstanceClock::default()),
        tracked,
    }
}

pub(crate) fn report(uri: &str, cid: Option<String>) -> Report {
    Report {
        subject: Subject::record(uri).unwrap(),
        cid,
        reason_type: REASON.to_owned(),
        reason: Some("it is spam".to_owned()),
        created_by: REPORTER.to_owned(),
        path: Path::CreateReport { appeal: false },
        mod_tool: None,
        mod_tool_json: None,
        labeler_id: crate::model::labeler::PRIMARY,
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

/// `(source, provenance, e5_fallback)` of a stored version.
async fn version(pool: &PgPool, uri: &str, cid: &str) -> Option<(String, String, bool)> {
    sqlx::query_as(
        "SELECT source, provenance, e5_fallback FROM subject_snapshot WHERE uri = $1 AND cid = $2",
    )
    .bind(uri)
    .bind(cid)
    .fetch_optional(pool)
    .await
    .unwrap()
}

async fn versions(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM subject_snapshot")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Rows in every table a report can write.
pub(crate) async fn rows(pool: &PgPool) -> Vec<(&'static str, i64)> {
    let mut out = Vec::new();
    for t in [
        "moderation_event",
        "moderation_subject_status",
        "report_snapshot",
        "subject_snapshot",
        "subject_record_state",
        "stored_did_document",
        "tracked_account",
        "inbox_notification",
    ] {
        let n: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {t}"))
            .fetch_one(pool)
            .await
            .unwrap();
        out.push((t, n));
    }
    out
}

pub(crate) async fn no_rows(pool: &PgPool) {
    for (t, n) in rows(pool).await {
        assert_eq!(n, 0, "{t} has rows after a refusal");
    }
}

async fn reread_due(pool: &PgPool, uri: &str) -> bool {
    sqlx::query_scalar("SELECT e5_reread_due FROM subject_record_state WHERE uri = $1")
        .bind(uri)
        .fetch_optional(pool)
        .await
        .unwrap()
        .unwrap_or(false)
}

#[crate::testing::cairn_test]
async fn a_report_on_the_version_e5_holds_is_matched_and_writes_its_rows(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let uri = priv_uri();
    let v1 = value(crate::model::subject::POST_PRIVATE, 1);
    *h.index.answer.lock().unwrap() = Some(e5_version(&v1));
    let filed = h
        .file_report(&report(&uri, Some(cid_of(&v1))), deadline())
        .await
        .unwrap();
    assert_eq!(filed.snapshot, Some(SnapshotStatus::Matched));

    // The event and its fold.
    let (action, cid, reason, comment, by): (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    ) = sqlx::query_as(
        "SELECT action, subject_cid, report_type, comment, created_by FROM moderation_event
             WHERE id = $1",
    )
    .bind(filed.event_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(action, "modEventReport");
    assert_eq!(cid.as_deref(), Some(cid_of(&v1).as_str()));
    assert_eq!(reason.as_deref(), Some(REASON));
    assert_eq!(comment.as_deref(), Some("it is spam"));
    assert_eq!(by, REPORTER);
    let state: String = sqlx::query_scalar(
        "SELECT review_state FROM moderation_subject_status WHERE did = $1 AND record_path <> ''",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(state, "open");

    // The snapshot: E5's version, the PDS never asked for the record.
    assert_eq!(
        version(&pool, &uri, &cid_of(&v1)).await,
        Some(("prism_index".into(), "index".into(), false))
    );
    assert_eq!(*h.pds.get_calls.lock().unwrap(), 0);

    // The row: matched, first retry slot one minute after the report.
    let (event_id, reported, next): (i64, Option<String>, DateTime<Utc>) = sqlx::query_as(
        "SELECT event_id, reported_cid, next_attempt_at FROM report_snapshot WHERE uri = $1",
    )
    .bind(&uri)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(event_id, filed.event_id);
    assert_eq!(reported.as_deref(), Some(cid_of(&v1).as_str()));
    assert_eq!(next, filed.created_at + TimeDelta::minutes(1));

    // The author's DID document is kept with the snapshot, with its handle.
    let handle: Option<String> =
        sqlx::query_scalar("SELECT handle FROM stored_did_document WHERE did = $1")
            .bind(AUTHOR)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(handle.as_deref(), Some("author.example"));

    // Pre-added before the read, tracked once committed.
    assert_eq!(*h.index.seen.lock().unwrap(), Some(Class::Pending));
    assert_eq!(h.tracked.uri_class(&uri), Class::Tracked);
    assert_eq!(h.tracked.did_class(AUTHOR), Class::Tracked);
}

#[crate::testing::cairn_test]
async fn a_version_e5_has_not_indexed_is_captured_from_the_pds(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let uri = priv_uri();
    let v1 = value(crate::model::subject::POST_PRIVATE, 1);
    let v2 = value(crate::model::subject::POST_PRIVATE, 2);
    *h.index.answer.lock().unwrap() = Some(e5_version(&v1));
    *h.pds.answer.lock().unwrap() = Some(pds_version(&uri, &v2));
    let filed = h
        .file_report(&report(&uri, Some(cid_of(&v2))), deadline())
        .await
        .unwrap();
    assert_eq!(filed.snapshot, Some(SnapshotStatus::Matched));
    assert_eq!(*h.pds.get_calls.lock().unwrap(), 1, "one PDS read");
    assert_eq!(
        version(&pool, &uri, &cid_of(&v2)).await,
        Some(("pds".into(), "author_pds".into(), true)),
        "stored author_pds with e5_fallback"
    );
    assert_eq!(
        version(&pool, &uri, &cid_of(&v1)).await,
        Some(("prism_index".into(), "index".into(), false)),
        "E5's version is stored too"
    );
    assert!(
        reread_due(&pool, &uri).await,
        "the E5 re-read will settle it"
    );
    let fallback: bool =
        sqlx::query_scalar("SELECT live_from_fallback FROM subject_record_state WHERE uri = $1")
            .bind(&uri)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(fallback, "its live state is a PDS reading's");
}

#[crate::testing::cairn_test]
async fn l57_with_the_pds_failing_keeps_e5s_version_and_is_not_found(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let uri = priv_uri();
    let v1 = value(crate::model::subject::POST_PRIVATE, 1);
    let v2 = value(crate::model::subject::POST_PRIVATE, 2);
    *h.index.answer.lock().unwrap() = Some(e5_version(&v1));
    let filed = h
        .file_report(&report(&uri, Some(cid_of(&v2))), deadline())
        .await
        .unwrap();
    assert_eq!(filed.snapshot, Some(SnapshotStatus::NotFound));
    assert_eq!(*h.pds.get_calls.lock().unwrap(), 1, "the PDS was tried");
    assert_eq!(versions(&pool).await, 1);
    assert!(version(&pool, &uri, &cid_of(&v1)).await.is_some());
    assert!(
        !reread_due(&pool, &uri).await,
        "a failed read changes nothing"
    );
}

#[crate::testing::cairn_test]
async fn a_post_deleted_before_capture_is_gone(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let uri = priv_uri();
    let v1 = value(crate::model::subject::POST_PRIVATE, 1);
    *h.index.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
    *h.pds.answer.lock().unwrap() = Some(RecordAnswer::NotFound);
    let filed = h
        .file_report(&report(&uri, Some(cid_of(&v1))), deadline())
        .await
        .unwrap();
    assert_eq!(filed.snapshot, Some(SnapshotStatus::Gone));
    let deleted: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT deleted_at FROM subject_record_state WHERE uri = $1")
            .bind(&uri)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(deleted.is_some(), "the PDS reported the deletion");
    assert_eq!(versions(&pool).await, 0);
}

#[crate::testing::cairn_test]
async fn e5_not_found_with_the_pds_failing_is_unavailable_never_gone(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let uri = priv_uri();
    let v1 = value(crate::model::subject::POST_PRIVATE, 1);
    *h.index.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
    let filed = h
        .file_report(&report(&uri, Some(cid_of(&v1))), deadline())
        .await
        .unwrap();
    assert_eq!(filed.snapshot, Some(SnapshotStatus::Unavailable));
    assert_eq!(*h.pds.get_calls.lock().unwrap(), 1);
}

#[crate::testing::cairn_test]
async fn intake_reads_the_pds_at_once_when_e5_fails(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let uri = priv_uri();
    let v1 = value(crate::model::subject::POST_PRIVATE, 1);
    // E5 failing for the first time: both clocks were clear, so the
    // fallback is closed for every other path; intake reads the PDS anyway.
    *h.index.answer.lock().unwrap() = Some(IndexAnswer::Failed("timeout".into()));
    *h.pds.answer.lock().unwrap() = Some(pds_version(&uri, &v1));
    let filed = h
        .file_report(&report(&uri, Some(cid_of(&v1))), deadline())
        .await
        .unwrap();
    assert_eq!(filed.snapshot, Some(SnapshotStatus::Matched));
    assert_eq!(
        version(&pool, &uri, &cid_of(&v1)).await,
        Some(("pds".into(), "author_pds".into(), true))
    );
    assert!(
        h.e5_clock.since().is_some(),
        "the failure set the instance clock"
    );
    let uri_clock: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT e5_failing_since FROM subject_record_state WHERE uri = $1")
            .bind(&uri)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(uri_clock.is_some(), "and the URI clock");
}

/// An E5 version whose value's `$type` is not the URI's collection is
/// a failed read, discarded whole: nothing stored, no live state.
#[crate::testing::cairn_test]
async fn an_e5_version_of_another_collection_is_a_failed_read_at_intake(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let uri = priv_uri();
    let answer = e5_wrong_type(&uri);
    assert!(matches!(answer, IndexAnswer::Failed(_)), "{answer:?}");
    *h.index.answer.lock().unwrap() = Some(answer);
    let reported = cid_of(&value("app.bsky.feed.post", 1));
    let filed = h
        .file_report(&report(&uri, Some(reported)), deadline())
        .await
        .unwrap();
    assert_eq!(filed.snapshot, Some(SnapshotStatus::Unavailable));
    assert_eq!(*h.pds.get_calls.lock().unwrap(), 1, "the PDS was tried");
    assert_eq!(versions(&pool).await, 0, "nothing stored");
    assert_eq!(live_cid(&pool, &uri).await, None, "no live state");
}

#[crate::testing::cairn_test]
async fn a_public_record_reads_the_pds_for_l57_only_when_pds_is_listed(pool: PgPool) {
    let uri = pub_uri();
    let v1 = value("app.bsky.feed.post", 1);
    let v2 = value("app.bsky.feed.post", 2);

    let h = intake(&pool, scoped(Mode::Community));
    *h.index.answer.lock().unwrap() = Some(e5_version(&v1));
    *h.pds.answer.lock().unwrap() = Some(pds_version(&uri, &v2));
    let filed = h
        .file_report(&report(&uri, Some(cid_of(&v2))), deadline())
        .await
        .unwrap();
    assert_eq!(filed.snapshot, Some(SnapshotStatus::Matched));
    assert_eq!(
        version(&pool, &uri, &cid_of(&v2)).await,
        Some(("pds".into(), "author_pds".into(), true))
    );

    // `"pds"` not listed: E5's answer stands, the PDS is not read.
    let mut h = intake(&pool, scoped(Mode::Community));
    let mut config = (*h.config).clone();
    config.snapshot.public_sources = vec![PublicSource::Prism];
    h.config = Arc::new(config);
    let other = format!("at://{AUTHOR}/app.bsky.feed.post/3kr");
    *h.index.answer.lock().unwrap() = Some(e5_version(&v1));
    *h.pds.answer.lock().unwrap() = Some(pds_version(&other, &v2));
    let filed = h
        .file_report(&report(&other, Some(cid_of(&v2))), deadline())
        .await
        .unwrap();
    assert_eq!(filed.snapshot, Some(SnapshotStatus::NotFound));
    assert_eq!(*h.pds.get_calls.lock().unwrap(), 0);
}

#[crate::testing::cairn_test]
async fn an_account_report_snapshots_the_profile_and_the_did_document(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let profile = value(PROFILE_COLLECTION, 1);
    *h.index.answer.lock().unwrap() = Some(e5_version(&profile));
    let r = Report {
        subject: Subject::account(AUTHOR).unwrap(),
        cid: None,
        ..report(&priv_uri(), None)
    };
    let filed = h.file_report(&r, deadline()).await.unwrap();
    assert_eq!(filed.snapshot, None, "accounts have no report_snapshot row");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM report_snapshot")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
    assert_eq!(
        version(&pool, &profile_uri(AUTHOR), &cid_of(&profile)).await,
        Some(("prism_index".into(), "index".into(), false)),
        "the profile is stored under its own URI"
    );
    let (doc, handle): (Value, Option<String>) =
        sqlx::query_as("SELECT document, handle FROM stored_did_document WHERE did = $1")
            .bind(AUTHOR)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(doc["id"], AUTHOR);
    assert_eq!(handle.as_deref(), Some("author.example"));
    let path: String =
        sqlx::query_scalar("SELECT subject_record_path FROM moderation_event WHERE id = $1")
            .bind(filed.event_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(path, "", "an account event");
    assert_eq!(h.tracked.did_class(AUTHOR), Class::Tracked);
}

#[crate::testing::cairn_test]
async fn scope_refusals_write_no_rows_and_read_nothing(pool: PgPool) {
    let uri = priv_uri();
    let cid = Some(cid_of(&value(crate::model::subject::POST_PRIVATE, 1)));

    // Not a member in `community`.
    let h = intake(&pool, scoped(Mode::Community));
    *h.membership.member.lock().unwrap() = false;
    let e = h
        .file_report(&report(&uri, cid.clone()), deadline())
        .await
        .unwrap_err();
    assert_eq!(
        (e.status().as_u16(), &*e.body().error),
        (400, "SubjectOutOfScope")
    );
    // E1 failing.
    *h.membership.member.lock().unwrap() = true;
    *h.membership.fail.lock().unwrap() = true;
    let e = h
        .file_report(&report(&uri, cid.clone()), deadline())
        .await
        .unwrap_err();
    assert_eq!(
        (e.status().as_u16(), &*e.body().error),
        (503, "MembershipUnavailable")
    );
    assert_eq!(*h.index.calls.lock().unwrap(), 0, "no source read");
    assert_eq!(
        h.tracked.uri_class(&uri),
        Class::Untracked,
        "the pre-add was not made"
    );

    // Unscoped (first boot with E1 unreachable).
    let h = intake(&pool, ModeView::Unscoped);
    let e = h
        .file_report(&report(&uri, cid), deadline())
        .await
        .unwrap_err();
    assert_eq!(
        (e.status().as_u16(), &*e.body().error),
        (503, "ScopeUnavailable")
    );

    no_rows(&pool).await;
}

/// Intake: a non-member's public post,
/// a non-member's list and a non-member's account are filed in
/// `kryphocron_only`, unscoped and with E1 down, with no E1 call; the
/// snapshot comes from the author's PDS (prism holds none of them).
#[crate::testing::cairn_test]
async fn a_non_members_public_subjects_are_filed_in_every_mode(pool: PgPool) {
    for (n, mode) in [scoped(Mode::KryphocronOnly), ModeView::Unscoped]
        .into_iter()
        .enumerate()
    {
        let h = intake(&pool, mode);
        *h.membership.member.lock().unwrap() = false;
        *h.membership.fail.lock().unwrap() = true;
        let uri = format!("at://{AUTHOR}/app.bsky.feed.post/3kn{n}");
        let v = value("app.bsky.feed.post", 10 + u32::try_from(n).unwrap());
        // prism does not hold it; the author's PDS does.
        *h.index.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
        *h.pds.answer.lock().unwrap() = Some(pds_version(&uri, &v));
        let filed = h
            .file_report(&report(&uri, Some(cid_of(&v))), deadline())
            .await
            .unwrap();
        assert_eq!(filed.snapshot, Some(SnapshotStatus::Matched));
        // Whatever the reads find, the report is filed.
        *h.pds.answer.lock().unwrap() = Some(RecordAnswer::NotFound);
        let list = format!("at://{AUTHOR}/app.bsky.graph.list/3kl{n}");
        h.file_report(&report(&list, None), deadline())
            .await
            .unwrap();
        let account = Report {
            subject: Subject::account(AUTHOR).unwrap(),
            cid: None,
            ..report(&priv_uri(), None)
        };
        h.file_report(&account, deadline()).await.unwrap();
        assert!(h.membership.calls.lock().unwrap().is_empty(), "no E1 call");
    }
    let reports: i64 =
        sqlx::query_scalar("SELECT count(*) FROM moderation_event WHERE action = 'modEventReport'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(reports, 6);
}

#[crate::testing::cairn_test]
async fn a_stalling_e1_is_refused_within_its_5_s(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    *h.membership.delay.lock().unwrap() = Duration::from_secs(60);
    let start = std::time::Instant::now();
    let e = h
        .file_report(&report(&priv_uri(), None), deadline())
        .await
        .unwrap_err();
    assert_eq!(e.status().as_u16(), 503);
    assert!(
        start.elapsed() < Duration::from_secs(7),
        "{:?}",
        start.elapsed()
    );
    no_rows(&pool).await;
}

#[crate::testing::cairn_test]
async fn the_budget_bounds_a_read_whose_sources_all_stall(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    *h.index.delay.lock().unwrap() = Duration::from_secs(60);
    *h.pds.delay.lock().unwrap() = Duration::from_secs(60);
    *h.resolver.delay.lock().unwrap() = Duration::from_secs(60);
    let start = std::time::Instant::now();
    let filed = h
        .file_report(
            &report(
                &priv_uri(),
                Some(cid_of(&value(crate::model::subject::POST_PRIVATE, 1))),
            ),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(filed.snapshot, Some(SnapshotStatus::Unavailable));
}

#[crate::testing::cairn_test]
async fn a_stalling_did_resolution_still_stores_e5s_version(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let uri = priv_uri();
    let v1 = value(crate::model::subject::POST_PRIVATE, 1);
    *h.index.answer.lock().unwrap() = Some(e5_version(&v1));
    *h.resolver.delay.lock().unwrap() = Duration::from_secs(60);
    let filed = h
        .file_report(
            &report(&uri, Some(cid_of(&v1))),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(filed.snapshot, Some(SnapshotStatus::Matched));
    let docs: i64 = sqlx::query_scalar("SELECT count(*) FROM stored_did_document")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(docs, 0, "no document was resolved");
}

/// The refresh is not a capture
/// read. In an outage under 30 minutes a failed E5 read makes no PDS call;
/// past 30 minutes the refresh reads the PDS as the flagged fallback.
#[crate::testing::cairn_test]
async fn a_refresh_in_an_outage_reads_the_pds_only_once_the_fallback_opens(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let uri = priv_uri();
    let v1 = value(crate::model::subject::POST_PRIVATE, 1);
    *h.index.answer.lock().unwrap() = Some(IndexAnswer::Failed("timeout".into()));
    *h.pds.answer.lock().unwrap() = Some(pds_version(&uri, &v1));
    let subject = Subject::record(&uri).unwrap();

    // Both clocks clear: the failure starts the outage; no PDS call.
    assert!(!h.refresh(&subject, deadline()).await.unwrap());
    assert_eq!(*h.pds.get_calls.lock().unwrap(), 0, "no PDS call at once");
    assert_eq!(versions(&pool).await, 0);
    assert!(h.e5_clock.since().is_some(), "the instance clock is set");
    let uri_clock: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT e5_failing_since FROM subject_record_state WHERE uri = $1")
            .bind(&uri)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(uri_clock.is_some(), "and the URI clock");

    // Same outage, still under 30 minutes: still no PDS call.
    assert!(!h.refresh(&subject, deadline()).await.unwrap());
    assert_eq!(*h.pds.get_calls.lock().unwrap(), 0, "none under 30 min");

    // The URI clock 31 minutes old: the fallback is open.
    sqlx::query(
        "UPDATE subject_record_state
         SET e5_failing_since = clock_timestamp() - interval '31 minutes' WHERE uri = $1",
    )
    .bind(&uri)
    .execute(&pool)
    .await
    .unwrap();
    assert!(h.refresh(&subject, deadline()).await.unwrap(), "completed");
    assert_eq!(*h.pds.get_calls.lock().unwrap(), 1, "the fallback read");
    assert_eq!(
        version(&pool, &uri, &cid_of(&v1)).await,
        Some(("pds".into(), "author_pds".into(), true))
    );
    assert!(reread_due(&pool, &uri).await);
}

/// The subject screen's refresh: a completed read stores the
/// version and re-evaluates the URI's report rows, writing no event; a
/// purged DID is not read.
#[crate::testing::cairn_test]
async fn a_refresh_is_a_completed_read_that_writes_no_event(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let uri = priv_uri();
    let v1 = value(crate::model::subject::POST_PRIVATE, 1);
    *h.index.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
    let filed = h
        .file_report(&report(&uri, Some(cid_of(&v1))), deadline())
        .await
        .unwrap();
    assert_eq!(filed.snapshot, Some(SnapshotStatus::Unavailable));
    let events = |pool: PgPool| async move {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM moderation_event")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    // The report and its `report:` auto-tag event.
    assert_eq!(events(pool.clone()).await, 2);

    *h.index.answer.lock().unwrap() = Some(e5_version(&v1));
    let subject = Subject::record(&uri).unwrap();
    assert!(h.refresh(&subject, deadline()).await.unwrap(), "completed");
    assert!(version(&pool, &uri, &cid_of(&v1)).await.is_some());
    let status: String =
        sqlx::query_scalar("SELECT status FROM report_snapshot WHERE event_id = $1")
            .bind(filed.event_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(status, "matched", "the refresh re-evaluated the row");
    assert_eq!(events(pool.clone()).await, 2, "no event written");

    let calls = *h.index.calls.lock().unwrap();
    sqlx::query(
        "INSERT INTO tracked_account (did, purged_at) VALUES ($1, clock_timestamp())
         ON CONFLICT (did) DO UPDATE SET purged_at = clock_timestamp()",
    )
    .bind(AUTHOR)
    .execute(&pool)
    .await
    .unwrap();
    assert!(!h.refresh(&subject, deadline()).await.unwrap());
    assert_eq!(
        *h.index.calls.lock().unwrap(),
        calls,
        "a purged DID is not read"
    );
}
