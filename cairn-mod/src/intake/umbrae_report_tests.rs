//! Umbrae posts on the read paths: E5 alone, by `POST`, and nothing
//! while Umbrae-post reads are off. Never the author's PDS, a record cache,
//! the AppView or a media host.

// The full path needs a build that parses Umbrae posts; the rest of this
// file serves it there.
#![cfg_attr(not(feature = "umbrae"), allow(dead_code, unused_imports))]

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use sqlx::PgPool;
use tokio::time::Instant;

use super::Report;
use super::tests::{AUTHOR, Index, REASON, REPORTER, cid_of, e5_version, intake, scoped};
use crate::config::{Mode, PublicSource, UmbraePosts};
use crate::model::scope::Path;
use crate::model::snapshot::chain::IndexAnswer;
use crate::model::subject::Subject;

const OWNER: &str = "did:plc:ownerzaaaaaaaaaaaaaaaaaa";
const BLOB: &str = "bafkreidm3nz7peth3rjf7rjdon6fq7m7kxuoc2hmryiiofneyo2hjpofmi";

fn umbrae_uri() -> String {
    format!(
        "at:space/{OWNER}/tools.umbrae.space/3kgroupaaaaa2/{AUTHOR}/tools.umbrae.post/3kpostaaaaaa2"
    )
}

/// An Umbrae post's value, with an image.
fn umbrae_value() -> serde_json::Value {
    json!({
        "$type": "tools.umbrae.post",
        "text": "an Umbrae post",
        "createdAt": "2026-01-01T00:00:00.000Z",
        "embed": {"$type": "app.bsky.embed.images", "images": [{
            "alt": "",
            "image": {"$type": "blob", "ref": {"$link": BLOB}, "mimeType": "image/png", "size": 10}
        }]}
    })
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

/// An intake over the fakes with every public source an Umbrae post must
/// never reach (`prism`, the author's PDS, a record cache, an AppView), and
/// `[prism] umbrae_posts` set to `reads`; its E5 fake reads Umbrae posts
/// when `reads` is `Read`.
fn umbrae_intake(pool: &PgPool, reads: UmbraePosts) -> super::tests::FakeIntake {
    let mut h = intake(pool, scoped(Mode::Community));
    let mut config = (*h.config).clone();
    config.snapshot.public_sources = vec![
        PublicSource::Prism,
        PublicSource::Pds,
        PublicSource::parse("record_cache:https://cache.example").unwrap(),
        PublicSource::parse("appview:https://appview.example").unwrap(),
    ];
    config.prism.umbrae_posts = reads;
    h.config = Arc::new(config);
    *h.index.umbrae.lock().unwrap() = reads == UmbraePosts::Read;
    h
}

/// Nothing but E5's `POST` named the Umbrae post: no `GET`, no PDS or
/// record-cache `getRecord`, no AppView read. A record read of an Umbrae
/// URI on a public path would name its `space` segment.
fn only_posts(h: &super::tests::FakeIntake) {
    let uri = umbrae_uri();
    assert!(
        !h.index
            .uris
            .lock()
            .unwrap()
            .iter()
            .any(|u| crate::model::subject::umbrae_uri::contains_umbrae_uri(u)),
        "E5 was asked by GET"
    );
    assert!(
        !h.pds
            .refs
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.contains("space")),
        "a PDS or record cache was asked: {:?}",
        h.pds.refs.lock().unwrap()
    );
    assert!(
        !h.appview.uris.lock().unwrap().iter().any(|u| u == &uri),
        "the AppView was asked"
    );
}

async fn blob_rows(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM subject_blob WHERE did = $1")
        .bind(AUTHOR)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn report_on(subject: Subject) -> Report {
    Report {
        subject,
        cid: None,
        reason_type: REASON.to_owned(),
        reason: Some("umbrae".to_owned()),
        created_by: REPORTER.to_owned(),
        path: Path::CreateReport { appeal: false },
        mod_tool: None,
        mod_tool_json: None,
        labeler_id: crate::model::labeler::PRIMARY,
    }
}

/// The whole read path of an Umbrae post that references a blob: the
/// report's capture read, its snapshot's retries, a Reveal fetch, then an
/// account takedown's capture of its author. E5 sees the URI only by
/// `POST`; no PDS, record cache, AppView or media source is asked about it;
/// no blob row is written; the account capture and the takedown re-reads
/// leave it out. Then, with Umbrae-post reads off, the same reads ask
/// nothing at all.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn an_umbrae_post_is_read_only_from_e5_by_post(pool: PgPool) {
    let uri = umbrae_uri();
    let h = umbrae_intake(&pool, UmbraePosts::Read);
    let subject = Subject::umbrae(&uri).unwrap();
    // The capture read fails first, so the report snapshot is due again.
    *h.index.answer.lock().unwrap() = Some(IndexAnswer::Failed("down".into()));
    h.file_report(&report_on(subject.clone()), deadline())
        .await
        .unwrap();
    assert_eq!(h.index.umbrae_calls.lock().unwrap().len(), 1);
    // The snapshot's retry, now with the version.
    *h.index.answer.lock().unwrap() = Some(e5_version(&umbrae_value()));
    sqlx::query(
        "UPDATE report_snapshot SET next_attempt_at = clock_timestamp() - interval '1 second'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let pass = h.retry_pass(&*h.index).await.unwrap();
    assert_eq!(pass.attempted, 1);
    assert_eq!(h.index.umbrae_calls.lock().unwrap().len(), 2);
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM subject_snapshot WHERE uri = $1 AND cid = $2")
            .bind(&uri)
            .bind(cid_of(&umbrae_value()))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored, 1, "the version E5 served is stored");
    // A Reveal fetch.
    h.reveal_read(&uri, AUTHOR).await.unwrap();
    assert_eq!(h.index.umbrae_calls.lock().unwrap().len(), 3);
    // The stored version names a blob, yet no blob row is written, so the
    // blob check never fetches it; the Umbrae route serves it from the
    // stored versions alone.
    assert_eq!(blob_rows(&pool).await, 0);
    let refs = crate::media::umbrae_blobs::umbrae_refs(
        &pool,
        crate::model::opened::Reader::Worker,
        AUTHOR,
    )
    .await
    .unwrap();
    assert_eq!(refs.len(), 1);
    assert_eq!(*refs.values().next().unwrap(), [uri.as_str()]);
    // A public labeler's account takedown of the author captures its
    // profile and records, never the Umbrae post.
    let uris = h.account_capture_uris(AUTHOR).await.unwrap();
    assert!(!uris.contains(&uri), "{uris:?}");
    let background = Index::default();
    h.capture_account(AUTHOR, deadline(), 8, &background)
        .await
        .unwrap();
    assert!(background.umbrae_calls.lock().unwrap().is_empty());
    assert_eq!(h.index.umbrae_calls.lock().unwrap().len(), 3);
    // No takedown re-read is flagged for it.
    let mut c = pool.acquire().await.unwrap();
    crate::model::snapshot::takedown_reread::flag(&mut c, &uri, AUTHOR, false)
        .await
        .unwrap();
    let flagged: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM subject_record_state
         WHERE uri = $1 AND takedown_reread_next_at <> '-infinity'",
    )
    .bind(&uri)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(flagged, 0);
    let tracked = crate::relay::followup::tracked_uris_of(&pool, AUTHOR)
        .await
        .unwrap();
    assert!(!tracked.contains(&uri), "{tracked:?}");
    only_posts(&h);

    // Umbrae-post reads off: the same reads ask nothing about it.
    let off = umbrae_intake(&pool, UmbraePosts::Off);
    *off.index.answer.lock().unwrap() = Some(e5_version(&umbrae_value()));
    off.read(&subject, None, deadline()).await.unwrap();
    sqlx::query(
        "UPDATE report_snapshot SET next_attempt_at = clock_timestamp() - interval '1 second'",
    )
    .execute(&pool)
    .await
    .unwrap();
    off.retry_pass(&*off.index).await.unwrap();
    off.reveal_read(&uri, AUTHOR).await.unwrap();
    off.refresh(&subject, deadline()).await.unwrap();
    assert!(off.index.umbrae_calls.lock().unwrap().is_empty());
    assert_eq!(*off.index.calls.lock().unwrap(), 0);
    assert_eq!(*off.pds.get_calls.lock().unwrap(), 0);
    assert_eq!(*off.appview.calls.lock().unwrap(), 0);
}

/// A build without Umbrae support parses no Umbrae post, so even with its
/// E5 source reading Umbrae posts it asks nothing about one, and acts on
/// none.
#[cfg(not(feature = "umbrae"))]
#[crate::testing::cairn_test]
async fn a_build_without_umbrae_support_reads_no_umbrae_post(pool: PgPool) {
    let uri = umbrae_uri();
    let h = umbrae_intake(&pool, UmbraePosts::Read);
    *h.index.answer.lock().unwrap() = Some(e5_version(&umbrae_value()));
    assert!(Subject::umbrae(&uri).is_err());
    let subject = Subject::umbrae_screen(&uri).unwrap();
    let reads = h.read(&subject, None, deadline()).await.unwrap();
    assert!(!reads.outcome.completed);
    h.reveal_read(&uri, AUTHOR).await.unwrap();
    h.refresh(&subject, deadline()).await.unwrap();
    assert!(h.index.umbrae_calls.lock().unwrap().is_empty());
    assert_eq!(*h.index.calls.lock().unwrap(), 0);
    assert_eq!(*h.pds.get_calls.lock().unwrap(), 0);
    assert_eq!(*h.appview.calls.lock().unwrap(), 0);
    only_posts(&h);
}

fn labelers() -> crate::model::labels::Labelers {
    crate::model::labels::Labelers::new(
        "did:web:mod.example",
        Arc::new(crate::auth::key::SigningKey::from_bytes([7; 32])),
        "did:web:labels-kryphocron.mod.example",
        Arc::new(crate::auth::key::SigningKey::from_bytes([9; 32])),
    )
}

fn opts<'a>(
    labelers: &'a crate::model::labels::Labelers,
    background: &'a Index,
    evidence: Option<(crate::model::subject::UmbraeUri, Option<String>)>,
) -> super::emit::EmitOptions<'a, Index> {
    super::emit::EmitOptions {
        outside: Default::default(),
        umbrae_evidence: evidence,
        labelers,
        deadline: deadline(),
        interactive_first: 0,
        background,
        cascade: false,
        caller: None,
        scheduled: None,
        mailer: None,
        audience: None,
    }
}

fn account_report() -> crate::model::events::Event {
    let mut ev = crate::model::events::Event::new(
        crate::model::events::EventType::Report,
        Subject::account(AUTHOR).unwrap(),
        REPORTER,
    );
    ev.report_type = Some(REASON.to_owned());
    ev
}

async fn count(pool: &PgPool, table: &str) -> i64 {
    sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The whole path through the event pipeline: an Umbrae moderation
/// labeler's report on an Umbrae post whose stored version references a blob,
/// then a public labeler's full account takedown of the author (the emitted
/// event, its capture and its re-read flags). The takedown never reads the
/// Umbrae post: no E5 call on either class, no PDS, record-cache or AppView
/// request naming it, no re-read row or blob row for it, and the takedown's
/// own rows name only the account.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn a_public_account_takedown_leaves_an_umbrae_post_out(pool: PgPool) {
    use crate::model::events::{Event, EventType};
    const UMBRAE: &str = "did:web:mod.example:labeler:aaaaaaaaaaaaaaaaaaaaaaaaaa";
    let uri = umbrae_uri();
    let h = umbrae_intake(&pool, UmbraePosts::Read);
    *h.index.answer.lock().unwrap() = Some(e5_version(&umbrae_value()));
    let u = crate::testing::labelers::umbrae_labeler(
        &pool,
        crate::model::labeler::registry::Kind::Moderation,
        "umbrae",
        UMBRAE,
    )
    .await;
    let labelers = labelers().with_umbrae(u, UMBRAE);
    let background = Index::default();
    let mut ev = Event::new(
        EventType::Report,
        Subject::umbrae(&uri).unwrap(),
        "did:plc:umbraemoderatorzaaaaaaaa",
    );
    ev.labeler_id = u;
    ev.report_type = Some(REASON.to_owned());
    h.emit(&ev, &opts(&labelers, &background, None))
        .await
        .unwrap();
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM subject_snapshot WHERE uri = $1")
        .bind(&uri)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 1, "the Umbrae report captured the post from E5");
    let e5_calls = h.index.umbrae_calls.lock().unwrap().len();
    assert!(e5_calls >= 1);

    // The public labeler's account takedown of the author.
    let mut takedown = Event::new(
        EventType::Takedown,
        Subject::account(AUTHOR).unwrap(),
        "did:plc:publicmoderatorzaaaaaaaa",
    );
    takedown.duration_in_hours = Some(0);
    let done = h
        .emit(&takedown, &opts(&labelers, &background, None))
        .await
        .unwrap();
    assert_eq!(h.index.umbrae_calls.lock().unwrap().len(), e5_calls);
    assert!(background.umbrae_calls.lock().unwrap().is_empty());
    only_posts(&h);
    let (labeler, path, subject_uri): (i64, String, Option<String>) = sqlx::query_as(
        "SELECT labeler_id, subject_record_path, subject_uri FROM moderation_event WHERE id = $1",
    )
    .bind(done.event_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((labeler, path.as_str(), subject_uri), (1, "", None));
    let flagged: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM subject_record_state
         WHERE uri = $1 AND takedown_reread_next_at <> '-infinity'",
    )
    .bind(&uri)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(flagged, 0, "no takedown re-read for the Umbrae post");
    assert_eq!(blob_rows(&pool).await, 0);
    let named: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM enforcement_outbox
                 WHERE uri = $1 OR $1 = ANY(parent_uris) OR blob_cid = $2)
              + (SELECT count(*) FROM moderation_event WHERE labeler_id = 1 AND subject_uri = $1)",
    )
    .bind(&uri)
    .bind(BLOB)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(named, 0, "the public labeler's rows never name it");
}

/// An Umbrae repost is an Umbrae subject like a post: a report on it reads it
/// from E5 alone, by `POST`, and stores the version E5 served; filed to a
/// public labeler, it is an ordinary report on the reposter's account with
/// the repost as evidence, the repost itself not read for it.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn an_umbrae_repost_is_read_only_from_e5_and_filed_on_the_account(pool: PgPool) {
    let repost = umbrae_uri().replace(
        "tools.umbrae.post/3kpostaaaaaa2",
        "tools.umbrae.repost/3krepostaaaa2",
    );
    let value = json!({
        "$type": "tools.umbrae.repost",
        "subject": {"uri": umbrae_uri(), "cid": cid_of(&umbrae_value())},
        "createdAt": "2026-01-01T00:00:00.000Z"
    });
    let h = umbrae_intake(&pool, UmbraePosts::Read);
    let subject = Subject::umbrae(&repost).unwrap();
    assert_eq!(subject.did(), AUTHOR);
    *h.index.answer.lock().unwrap() = Some(e5_version(&value));
    h.file_report(&report_on(subject), deadline())
        .await
        .unwrap();
    assert_eq!(h.index.umbrae_calls.lock().unwrap().len(), 1);
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM subject_snapshot WHERE uri = $1 AND cid = $2")
            .bind(&repost)
            .bind(cid_of(&value))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored, 1, "the version E5 served is stored");
    only_posts(&h);
    assert!(
        !h.appview.uris.lock().unwrap().iter().any(|u| u == &repost),
        "the AppView was asked"
    );

    // To a public labeler: the reposter's account, the repost attached.
    let (labelers, background) = (labelers(), Index::default());
    let calls = h.index.umbrae_calls.lock().unwrap().len();
    let report = super::umbrae_report::UmbraeReport {
        labeler_id: crate::model::labeler::PRIMARY,
        umbrae: crate::model::subject::UmbraeUri::parse(&repost).unwrap(),
        cid: None,
        reporter: REPORTER.to_owned(),
        reason_type: REASON.to_owned(),
        reason: None,
    };
    let emitted = h
        .file_umbrae_account_report(&report, &labelers, &background, deadline())
        .await
        .unwrap();
    let (kind, did, path): (String, String, String) = sqlx::query_as(
        "SELECT subject_type, subject_did, subject_record_path FROM moderation_event WHERE id = $1",
    )
    .bind(emitted.event_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (kind.as_str(), did.as_str(), path.as_str()),
        ("account", AUTHOR, "")
    );
    let evidence: String =
        sqlx::query_scalar("SELECT uri FROM umbrae_evidence WHERE event_id = $1")
            .bind(emitted.event_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(evidence, repost);
    assert_eq!(h.index.umbrae_calls.lock().unwrap().len(), calls);
    assert!(background.umbrae_calls.lock().unwrap().is_empty());
}

/// While Umbrae-post reads are off, an event on an Umbrae post and a report
/// carrying one as evidence are refused `UmbraePostsUnavailable` before
/// anything is read or written; evidence on any other event type is a bug
/// (`500`); and an Umbrae post this build cannot parse is never acted on.
#[crate::testing::cairn_test]
async fn umbrae_writes_are_refused_before_any_write(pool: PgPool) {
    let uri = umbrae_uri();
    let screen = Subject::umbrae_screen(&uri).unwrap();
    let h = umbrae_intake(&pool, UmbraePosts::Off);
    let (labelers, background) = (labelers(), Index::default());
    let refusal = |e: crate::error::XrpcError| e.body().error.to_string();
    let ev = crate::model::events::Event::new(
        crate::model::events::EventType::Comment,
        screen.clone(),
        REPORTER,
    );
    let e = h
        .emit(&ev, &opts(&labelers, &background, None))
        .await
        .unwrap_err();
    assert_eq!(refusal(e), "UmbraePostsUnavailable");
    let evidence = Some((screen.umbrae_uri().unwrap().clone(), None));
    let e = h
        .emit(
            &account_report(),
            &opts(&labelers, &background, evidence.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(refusal(e), "UmbraePostsUnavailable");
    let mut comment = account_report();
    comment.kind = crate::model::events::EventType::Comment;
    let on = umbrae_intake(&pool, UmbraePosts::Read);
    let e = on
        .emit(&comment, &opts(&labelers, &background, evidence))
        .await
        .unwrap_err();
    assert_eq!(e.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    if !cfg!(feature = "umbrae") {
        // Closed in this build: refused even with reads on.
        let e = on
            .emit(&ev, &opts(&labelers, &background, None))
            .await
            .unwrap_err();
        assert_eq!(refusal(e), "InvalidRequest");
    }
    assert_eq!(count(&pool, "moderation_event").await, 0);
    assert_eq!(count(&pool, "umbrae_evidence").await, 0);
    assert!(h.index.umbrae_calls.lock().unwrap().is_empty());
    assert!(on.index.umbrae_calls.lock().unwrap().is_empty());
}

/// An Umbrae-post report to a public labeler: an ordinary report on the
/// author's account, with the Umbrae post as a `umbrae_evidence` row keyed
/// by the report event's id, written in its transaction; the post itself
/// is not read for it.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn umbrae_evidence_is_written_with_its_report_event(pool: PgPool) {
    let uri = umbrae_uri();
    let h = umbrae_intake(&pool, UmbraePosts::Read);
    let (labelers, background) = (labelers(), Index::default());
    let umbrae = crate::model::subject::UmbraeUri::parse(&uri).unwrap();
    let report = super::umbrae_report::UmbraeReport {
        labeler_id: crate::model::labeler::PRIMARY,
        umbrae,
        cid: Some("bafycid".to_owned()),
        reporter: REPORTER.to_owned(),
        reason_type: REASON.to_owned(),
        reason: Some("look".to_owned()),
    };
    let emitted = h
        .file_umbrae_account_report(&report, &labelers, &background, deadline())
        .await
        .unwrap();
    let comment: Option<String> =
        sqlx::query_scalar("SELECT comment FROM moderation_event WHERE id = $1")
            .bind(emitted.event_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        comment.as_deref(),
        Some(super::umbrae_report::umbrae_report_comment(Some("look")).as_str())
    );
    let (event_id, stored, cid): (i64, String, Option<String>) =
        sqlx::query_as("SELECT event_id, uri, cid FROM umbrae_evidence")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(event_id, emitted.event_id);
    assert_eq!(stored, uri);
    assert_eq!(cid.as_deref(), Some("bafycid"));
    let (kind, did, path): (String, String, String) = sqlx::query_as(
        "SELECT subject_type, subject_did, subject_record_path FROM moderation_event WHERE id = $1",
    )
    .bind(event_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (kind.as_str(), did.as_str(), path.as_str()),
        ("account", AUTHOR, "")
    );
    assert!(h.index.umbrae_calls.lock().unwrap().is_empty());
}
