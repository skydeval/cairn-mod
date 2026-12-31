//! Kryphocron posts decoded on capture: a captured kryphocron post shows decoded
//! on its screens with no reveal step and no audit row; Capture
//! (`POST /ui/capture`) of an open post cairn does not hold and its
//! refusals; and the markers (no decoded value in any table, column or
//! log line; each fetched version stored byte for byte as published).

use std::sync::Arc;

use base64::Engine;
use chrono::Utc;
use serde_json::{Value, json};
use sqlx::PgPool;
use url::Url;

use super::actions::{GATED_CIDS_WARNING, PanelConfig};
use super::capture::CAPTURE_PATH;
use super::oauth::{Client, EcKey};
use super::*;
use crate::auth::roles::{Role, add_member};
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clients::pds::{ReadFailure, RecordAnswer};
use crate::clock::ManualClock;
use crate::config::Mode;
use crate::db::OrderedTx;
use crate::db::audit::{NewEvent, append_event};
use crate::intake::tests::{
    AUTHOR, Index, Records, Resolver, e5_version, intake, live_cid, scoped,
};
use crate::model::events::{Event, EventType, write_event};
use crate::model::label_values::LabelValues;
use crate::model::opened;
use crate::model::reasons::ReasonList;
use crate::model::record::check_version;
use crate::model::snapshot::chain::IndexAnswer;
use crate::model::subject::Subject;
use crate::outbox::pusher::PusherHandle;
use crate::testing::config_with;
use crate::testing::fixtures::{TestSubject, VersionFixture};
use crate::testing::log_capture::Capture;
use crate::xrpc::emit_event::EmitRoute;

pub(super) const PP: &str = "tools.kryphocron.feed.postPrivate";
pub(super) const TRIAGE: &str = "did:plc:revealtriagezaaaaaaaaaaa";
pub(super) const MODERATOR: &str = "did:plc:revealmoderatorzaaaaaaaa";
pub(super) const MARK_TEXT: &str = "zq-reveal-marker-text";
pub(super) const MARK_FACET: &str = "zq-reveal-marker-facet";
pub(super) const MARK_EMBED: &str = "zq-reveal-marker-embed";
pub(super) const BLOB: &str = "bafkreidm3nz7peth3rjf7rjdon6fq7m7kxuoc2hmryiiofneyo2hjpofmi";

pub(super) fn uri(rkey: &str) -> String {
    format!("at://{AUTHOR}/{PP}/{rkey}")
}

/// An encoded `postPrivate` value (ATProto JSON) at `rkey`: a content-form
/// payload with a marker in its text, facets and embed, plus `extra` record
/// fields.
pub(super) fn post(rkey: &str, extra: Value) -> Value {
    post_with(
        rkey,
        &json!({
            "text": MARK_TEXT,
            // The tag spans the whole text, so the rendered text keeps the
            // marker in one run.
            "facets": [{"index": {"byteStart": 0, "byteEnd": MARK_TEXT.len()},
                        "features": [{"$type": "app.bsky.richtext.facet#tag", "tag": MARK_FACET}]}],
            "embed": {"$type": "app.bsky.embed.external",
                      "external": {"uri": "https://example.com", "title": MARK_EMBED, "description": ""}}
        }),
        extra,
    )
}

/// An encoded post whose content-form payload `embed` quotes `target`
/// (marker in its text), with no clear `quote` and no record-level `embed`.
pub(super) fn post_quoting(rkey: &str, target: &str) -> Value {
    post_with(
        rkey,
        &json!({
            "text": MARK_TEXT,
            "embed": {"$type": "app.bsky.embed.record",
                      "record": {"uri": target, "cid": "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"}}
        }),
        json!({}),
    )
}

/// An encoded post at `rkey` with the content-form `content`, plus `extra`.
pub(super) fn post_with(rkey: &str, content: &Value, extra: Value) -> Value {
    let mut payload = vec![crate::decode::CONTENT_FORM_MARKER];
    payload.extend(serde_json::to_vec(content).unwrap());
    let enc =
        kryphocron::codec::laquna::encode_standalone(&payload, AUTHOR, PP, rkey, 1_700_000_000)
            .expect("encode");
    let mut rec = json!({
        "$type": PP,
        "createdAt": "2026-01-01T00:00:00.000Z",
        "encodedContent": {"$bytes": base64::engine::general_purpose::STANDARD_NO_PAD.encode(&enc.content)},
        "encodedContentCodec": enc.codec.as_str(),
        "encodedContentGeneration": enc.generation.as_ref().map(|g| g.as_str().to_owned()),
    });
    if let Value::Object(e) = extra {
        for (k, v) in e {
            rec[k] = v;
        }
    }
    rec
}

/// `(canonical CID, stored block)` of a value.
pub(super) fn stored(v: &Value) -> (String, Vec<u8>) {
    let c = check_version(v, None).unwrap();
    (c.cid.canonical(), c.block)
}

/// The block holds none of the markers (else the dump checks prove
/// nothing).
pub(super) fn assert_opaque(block: &[u8]) {
    for m in [MARK_TEXT, MARK_FACET, MARK_EMBED] {
        assert!(
            !block.windows(m.len()).any(|w| w == m.as_bytes()),
            "{m} is visible in the encoded block"
        );
    }
}

/// A report event on `(did, path)`, which opens the post it is on.
pub(super) async fn event_on(pool: &PgPool, did: &str, path: &str) {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    let written = append_event(
        &mut tx,
        &NewEvent {
            action: "modEventReport".into(),
            subject_type: if path.is_empty() { "account" } else { "record" }.into(),
            subject_did: did.into(),
            subject_record_path: path.into(),
            subject_uri: (!path.is_empty()).then(|| format!("at://{did}/{path}")),
            report_type: Some("tools.ozone.report.defs#reasonOther".into()),
            created_by: "did:plc:reporterzaaaaaaaaaaaaaaa".into(),
            ..NewEvent::default()
        },
    )
    .await
    .unwrap();
    if !path.is_empty() {
        let subject = Subject::record(&format!("at://{did}/{path}")).unwrap();
        opened::open_reported(tx.conn(), written.id, &subject, None, false)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
}

/// A report on `subject` (a DID or a record URI) by a member of the public,
/// as every route writes one. Returns its event's id.
pub(super) async fn file_report(pool: &PgPool, subject: &str) -> i64 {
    file_report_by(pool, subject, "did:plc:reporterzaaaaaaaaaaaaaaa", false).await
}

/// [`file_report`] by `by`, whose reports are `muted` or not.
pub(super) async fn file_report_by(pool: &PgPool, subject: &str, by: &str, muted: bool) -> i64 {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    let mut ev = Event::new(
        EventType::Report,
        Subject::parse_live(subject, None).unwrap(),
        by,
    );
    ev.reporter_muted = muted;
    ev.report_type = Some("tools.ozone.report.defs#reasonOther".to_owned());
    let w = write_event(&mut tx, &ev).await.unwrap();
    tx.commit().await.unwrap();
    w.event_id
}

/// A session of the roster's `did`, working on labeler `labeler_id`.
pub(super) async fn session_on(pool: &PgPool, did: &str, labeler_id: i64) -> (String, String) {
    let token = session::create(pool, did).await.unwrap();
    sqlx::query("UPDATE ui_session SET labeler_id = $1 WHERE did = $2")
        .bind(labeler_id)
        .bind(did)
        .execute(pool)
        .await
        .unwrap();
    (
        format!("{}={token}", session::COOKIE),
        session::csrf_of(&token),
    )
}

/// The session of a member whose only role is on a labels-only labeler, so
/// it is not on the moderation team.
pub(super) async fn labels_only_member(pool: &PgPool) -> (String, String) {
    const ONLY: &str = "did:plc:labelsonlyzaaaaaaaaaaaaa";
    let tags: i64 = sqlx::query_scalar(
        "INSERT INTO labeler (slug, display_name, kind, state, created_at, created_by)
         VALUES ('tags', 'Tags', 'labels_only', 'active', clock_timestamp(), 'operator') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    crate::testing::labelers::assign(pool, ONLY, tags, "admin").await;
    assert!(roles::can_sign_in(pool, ONLY).await.unwrap());
    assert!(!roles::on_moderation_team(pool, ONLY).await.unwrap());
    session_on(pool, ONLY, tags).await
}

pub(super) struct Env {
    _xrpc: crate::xrpc::tests::Env,
    pub(super) addr: std::net::SocketAddr,
    pub(super) http: reqwest::Client,
    pub(super) index: Arc<Index>,
    pub(super) pds: Arc<Records>,
    pub(super) resolver: Arc<Resolver>,
}

pub(super) async fn env(pool: &PgPool) -> Env {
    env_with(pool, crate::media::Media::default()).await
}

/// [`env`] with `media` as the UI's media state.
pub(super) async fn env_with(pool: &PgPool, media: crate::media::Media) -> Env {
    let xrpc = crate::xrpc::tests::env(pool).await;
    let h = intake(pool, scoped(Mode::Community));
    let index = h.index.clone();
    let pds = h.pds.clone();
    let author_resolver = h.resolver.clone();
    let route = EmitRoute {
        app: xrpc.state.clone(),
        intake: Arc::new(h),
        background: Arc::new(Index::default()),
        reasons: ReasonList::default_list().into(),
        label_values: LabelValues::default_set().into(),
        pusher: Some(PusherHandle::new()),
        mailer: None,
    };
    let loaded = config_with("postgres://u@h/d", "/k", "");
    let http = HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    });
    let resolver = DidResolver::with(
        http.clone(),
        Url::parse("http://127.0.0.1:9").unwrap(),
        Arc::new(ManualClock::at(Utc::now())),
    );
    let client = Arc::new(Client::new(
        &loaded.config,
        EcKey::from_bytes(&[9u8; 32]).unwrap(),
    ));
    let state = UiState {
        pool: pool.clone(),
        flows: Flows::new(client, http, resolver),
        status: StatusSources {
            scope: route.intake.scope.clone(),
            prism: None,
            relays: Arc::new(crate::relay::RelayStatus::new(false)),
            started: tokio::time::Instant::now(),
            doc_check: None,
            keys: None,
        },
        reasons: ReasonList::default_list().into(),
        service_did: loaded.config.service.did.as_str().to_owned(),
        kryphocron_labeler_did: loaded.config.kryphocron_labeler.did.as_str().to_owned(),
        public_sources: Arc::new(loaded.config.snapshot.public_sources.clone()),
        service: Some(Arc::new(route)),
        refresh_gate: Arc::default(),
        panel: Arc::new(PanelConfig::default()),
        media,
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router(state)).await;
    });
    Env {
        _xrpc: xrpc,
        addr,
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        index,
        pds,
        resolver: author_resolver,
    }
}

/// A member's session: `(cookie, csrf)`.
pub(super) async fn sign_in(pool: &PgPool, did: &str, role: Role) -> (String, String) {
    if roles::lookup(pool, did).await.unwrap().is_none() {
        add_member(pool, did, role).await.unwrap();
    }
    let token = session::create(pool, did).await.unwrap();
    (
        format!("{}={token}", session::COOKIE),
        session::csrf_of(&token),
    )
}

pub(super) struct Answer {
    pub(super) status: u16,
    pub(super) cache: String,
    pub(super) location: String,
    pub(super) body: String,
}

impl Env {
    /// GET `path` with `query`: `(status, body)`.
    pub(super) async fn get(
        &self,
        cookie: &str,
        path: &str,
        query: &[(&str, &str)],
    ) -> (u16, String) {
        let r = self
            .http
            .get(format!("http://{}{path}", self.addr))
            .query(query)
            .header("cookie", cookie)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        (status, unescape(&r.text().await.unwrap()))
    }

    async fn post(&self, cookie: &str, form: &[(&str, &str)]) -> Answer {
        let r = self
            .http
            .post(format!("http://{}{CAPTURE_PATH}", self.addr))
            .header("cookie", cookie)
            .form(form)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        let header = |n: &str| {
            r.headers()
                .get(n)
                .map(|v| v.to_str().unwrap().to_owned())
                .unwrap_or_default()
        };
        let cache = header("cache-control");
        let location = header("location");
        Answer {
            status,
            cache,
            location,
            body: unescape(&r.text().await.unwrap()),
        }
    }

    /// A capture of `uri` by the session `(cookie, csrf)`, with `extra`
    /// fields.
    pub(super) async fn capture(
        &self,
        who: &(String, String),
        uri: &str,
        extra: &[(&str, &str)],
    ) -> Answer {
        let mut form = vec![("csrf", who.1.as_str()), ("uri", uri)];
        form.extend_from_slice(extra);
        self.post(&who.0, &form).await
    }

    pub(super) async fn screen(&self, cookie: &str, subject: &str) -> String {
        let r = self
            .http
            .get(format!("http://{}/ui/subject", self.addr))
            .query(&[("subject", subject)])
            .header("cookie", cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 200);
        unescape(&r.text().await.unwrap())
    }
}

fn unescape(s: &str) -> String {
    s.replace("&#x2f;", "/")
        .replace("&#x27;", "'")
        .replace("&#x60;", "`")
        .replace("&quot;", "\"")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

pub(super) async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

/// Row counts of every table of the schema.
pub(super) async fn all_rows(pool: &PgPool) -> Vec<(String, i64)> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables
         WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut out = Vec::new();
    for t in tables {
        let n = count(pool, &format!("SELECT count(*) FROM \"{t}\"")).await;
        out.push((t, n));
    }
    out
}

/// Every `(table.column)` of the schema whose value contains `needle`: text
/// forms of every column, and the raw bytes of `bytea` columns.
async fn dump_hits(pool: &PgPool, needle: &str) -> Vec<String> {
    let cols: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT table_name::text, column_name::text, data_type::text
         FROM information_schema.columns
         WHERE table_schema = 'public'
         ORDER BY table_name, ordinal_position",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut hits = Vec::new();
    for (t, c, ty) in cols {
        let sql = if ty == "bytea" {
            format!(
                "SELECT count(*) FROM \"{t}\" WHERE position(convert_to($1, 'UTF8') in \"{c}\") > 0"
            )
        } else {
            format!("SELECT count(*) FROM \"{t}\" WHERE position($1 in \"{c}\"::text) > 0")
        };
        let n: i64 = sqlx::query_scalar(&sql)
            .bind(needle)
            .fetch_one(pool)
            .await
            .unwrap();
        if n > 0 {
            hits.push(format!("{t}.{c}"));
        }
    }
    hits
}

async fn assert_no_marker_at_rest(pool: &PgPool, log: &str) {
    for m in [MARK_TEXT, MARK_FACET, MARK_EMBED] {
        assert_eq!(
            dump_hits(pool, m).await,
            Vec::<String>::new(),
            "{m} at rest"
        );
        assert!(!log.contains(m), "{m} logged: {log}");
    }
}

/// `(moderator, uri, cid, basis, rationale)` of every `kryphocron_view` row.
pub(super) async fn views(pool: &PgPool) -> Vec<(String, String, String, String, String)> {
    sqlx::query_as(
        "SELECT moderator_did, subject_uri, cid, basis, rationale FROM kryphocron_view ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// A captured kryphocron post shows decoded on its subject screen to every
/// role of the moderation team, with no POST, no form and no audit row;
/// nothing decoded is at rest or in a log line.
#[crate::testing::cairn_test]
async fn a_captured_kryphocron_post_shows_decoded_with_no_reveal(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install_at(tracing::Level::TRACE);
    let e = env(&pool).await;
    let p1 = uri("3kr1");
    let v = post("3kr1", json!({}));
    let (cid, block) = stored(&v);
    assert_opaque(&block);
    event_on(&pool, AUTHOR, &format!("{PP}/3kr1")).await;
    let subject = TestSubject::kryphocron_post(AUTHOR, "3kr1");
    VersionFixture::new(&subject, &cid)
        .value(block)
        .insert(&pool)
        .await;
    let triage = sign_in(&pool, TRIAGE, Role::Triage).await;
    let screen = e.screen(&triage.0, &p1).await;
    // The positive control: every marker is rendered, with the facet and
    // the external card in place.
    for m in [MARK_TEXT, MARK_EMBED] {
        assert!(screen.contains(m), "{m} not rendered: {screen}");
    }
    assert!(screen.contains("class=\"facet-tag\""), "{screen}");
    for gone in [
        "held for a reveal",
        "Rationale",
        "action=\"/ui/reveal\"",
        "Reveal current version",
    ] {
        assert!(!screen.contains(gone), "{gone}: {screen}");
    }
    // A record's trail leads to its account.
    let account = crate::ui::nav::subject_href(AUTHOR);
    assert!(
        screen.contains(&format!("<p class=\"eyebrow\"><a href=\"{account}\">")),
        "{screen}"
    );
    assert!(views(&pool).await.is_empty(), "no reveal row");
    // Nothing decoded at rest or in the logs; the author is not notified.
    assert_no_marker_at_rest(&pool, &cap.text()).await;
    assert_eq!(
        count(&pool, "SELECT count(*) FROM inbox_notification").await,
        0
    );
}

/// The capture of a post cairn never captured: one read, the version
/// stored as published (`reveal_fetch`), the live state updated, no audit
/// row, and a redirect to the post's screen, where it shows decoded.
#[crate::testing::cairn_test]
async fn a_capture_stores_the_published_version_and_shows_it_decoded(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install_at(tracing::Level::TRACE);
    let e = env(&pool).await;
    event_on(&pool, AUTHOR, &format!("{PP}/3kp3")).await;
    let v = post("3kp3", json!({}));
    let (cid, block) = stored(&v);
    assert_opaque(&block);
    *e.index.answer.lock().unwrap() = Some(e5_version(&v));
    let m = sign_in(&pool, TRIAGE, Role::Triage).await;

    let a = e.capture(&m, &uri("3kp3"), &[]).await;
    assert_eq!(a.status, 303, "{}", a.body);
    assert_eq!(a.cache, "no-store");
    assert_eq!(a.location, crate::ui::nav::subject_href(uri("3kp3")));
    assert_eq!(
        *e.pds.get_calls.lock().unwrap(),
        0,
        "E5 held it: no PDS read"
    );
    let row: (String, String, Vec<u8>) = sqlx::query_as(
        "SELECT source, provenance, value_cbor FROM subject_snapshot WHERE uri = $1",
    )
    .bind(uri("3kp3"))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((row.0.as_str(), row.1.as_str()), ("reveal_fetch", "index"));
    assert_eq!(row.2, block, "stored byte for byte as published");
    assert_eq!(
        live_cid(&pool, &uri("3kp3")).await.as_deref(),
        Some(cid.as_str())
    );
    assert!(views(&pool).await.is_empty(), "no reveal row");
    let screen = e.screen(&m.0, &uri("3kp3")).await;
    assert!(screen.contains(MARK_TEXT), "{screen}");
    assert_no_marker_at_rest(&pool, &cap.text()).await;
}

/// Refusals write nothing and read nothing: a closed post, no CSRF, signed out,
/// a public record, a purged DID, a member off the moderation team.
#[crate::testing::cairn_test]
async fn refused_captures_read_and_write_nothing(pool: PgPool) {
    let e = env(&pool).await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let pu = uri("3kn1");
    // Nothing reported.
    let a = e.capture(&m, &pu, &[]).await;
    assert_eq!(a.status, 403, "{}", a.body);
    assert!(a.body.contains("NotRevealable"), "{}", a.body);
    // A report on the account, or on another post of it, opens it no more.
    event_on(&pool, AUTHOR, "").await;
    event_on(&pool, AUTHOR, &format!("{PP}/3kother")).await;
    assert_eq!(e.capture(&m, &pu, &[]).await.status, 403);
    // Nor does naming a reported post beside it.
    event_on(&pool, AUTHOR, &format!("{PP}/3kanchor")).await;
    let (acid, ablock) = stored(&post("3kanchor", json!({})));
    VersionFixture::new(&TestSubject::kryphocron_post(AUTHOR, "3kanchor"), &acid)
        .value(ablock)
        .insert(&pool)
        .await;
    let a = e
        .capture(
            &m,
            &pu,
            &[("anchor", &uri("3kanchor")), ("relation", "parent")],
        )
        .await;
    assert_eq!(a.status, 403, "{}", a.body);
    assert_eq!(*e.index.calls.lock().unwrap(), 0, "no upstream call");

    event_on(&pool, AUTHOR, &format!("{PP}/3kn1")).await;
    let no_csrf = e.post(&m.0, &[("uri", &pu)]).await;
    assert_eq!(no_csrf.status, 403);
    let signed_out = e.post("", &[("uri", &pu)]).await;
    assert_eq!(signed_out.status, 401);
    // A public record is never captured here.
    let a = e
        .capture(&m, &format!("at://{AUTHOR}/app.bsky.feed.post/3kn1"), &[])
        .await;
    assert_eq!(a.status, 403);
    // A purged DID is not read.
    sqlx::query("INSERT INTO tracked_account (did, purged_at) VALUES ($1, clock_timestamp())")
        .bind(AUTHOR)
        .execute(&pool)
        .await
        .unwrap();
    let a = e.capture(&m, &pu, &[]).await;
    assert_eq!(a.status, 404, "{}", a.body);
    assert!(a.body.contains("SnapshotPurged"), "{}", a.body);
    assert_eq!(*e.index.calls.lock().unwrap(), 0, "nothing was read");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM subject_snapshot").await,
        1,
        "only the anchor's fixture"
    );
}

/// A read that stores nothing says why and keeps nothing: the post deleted,
/// E5 failing with the fallback closed, the author's DID not resolving.
#[crate::testing::cairn_test]
async fn a_capture_that_reads_no_version_says_why(pool: PgPool) {
    let e = env(&pool).await;
    event_on(&pool, AUTHOR, &format!("{PP}/3kd1")).await;
    let m = sign_in(&pool, TRIAGE, Role::Triage).await;
    let u = uri("3kd1");

    *e.index.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
    *e.pds.answer.lock().unwrap() = Some(RecordAnswer::NotFound);
    let a = e.capture(&m, &u, &[]).await;
    assert_eq!(a.status, 404, "{}", a.body);
    assert!(a.body.contains("RecordDeleted"), "{}", a.body);

    sqlx::query("UPDATE subject_record_state SET deleted_at = NULL, source = NULL WHERE uri = $1")
        .bind(&u)
        .execute(&pool)
        .await
        .unwrap();
    *e.index.answer.lock().unwrap() = Some(IndexAnswer::Failed("down".into()));
    let a = e.capture(&m, &u, &[]).await;
    assert_eq!(a.status, 502, "{}", a.body);
    assert!(a.body.contains("CaptureFailed"), "{}", a.body);

    *e.index.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
    *e.pds.answer.lock().unwrap() = Some(RecordAnswer::Failed(ReadFailure::WrongRecord));
    *e.resolver.gone.lock().unwrap() = true;
    let a = e.capture(&m, &u, &[]).await;
    assert_eq!(a.status, 502, "{}", a.body);
    assert!(
        a.body
            .contains("The author's DID did not resolve, so the author's PDS could not be read."),
        "{}",
        a.body
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM subject_snapshot").await,
        0
    );
    assert!(views(&pool).await.is_empty());
}

/// The subject screen's panel offers a kryphocron post's gated-field blob CIDs
/// of the covered set on the label and mute checkboxes, marked gated, with
/// the warning; no comment warning is shown.
#[crate::testing::cairn_test]
async fn the_panel_offers_gated_blob_cids(pool: PgPool) {
    let e = env(&pool).await;
    event_on(&pool, AUTHOR, &format!("{PP}/3kg1")).await;
    let v = post(
        "3kg1",
        json!({"embed": {"$type": "app.bsky.embed.images", "images": [{"alt": "",
            "image": {"$type": "blob", "ref": {"$link": BLOB}, "mimeType": "image/jpeg", "size": 10}}]}}),
    );
    let (cid, block) = stored(&v);
    VersionFixture::new(&TestSubject::kryphocron_post(AUTHOR, "3kg1"), &cid)
        .value(block)
        .insert(&pool)
        .await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let screen = e.screen(&m.0, &uri("3kg1")).await;
    assert!(
        screen.contains(&format!("value=\"{BLOB}\"> {BLOB} (gated field)")),
        "{screen}"
    );
    assert!(screen.contains(GATED_CIDS_WARNING));
    assert!(!screen.contains("Do not paste revealed content"));
}

/// A member whose only role is on a labels-only labeler is
/// not on the moderation team: its capture is refused and nothing is read.
#[crate::testing::cairn_test]
async fn a_labels_only_member_captures_nothing(pool: PgPool) {
    let e = env(&pool).await;
    event_on(&pool, AUTHOR, &format!("{PP}/3klo")).await;
    let m = labels_only_member(&pool).await;
    let a = e.capture(&m, &uri("3klo"), &[]).await;
    assert_ne!(a.status, 303, "{}", a.body);
    assert_eq!(*e.index.calls.lock().unwrap(), 0);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM subject_snapshot").await,
        0
    );
}
