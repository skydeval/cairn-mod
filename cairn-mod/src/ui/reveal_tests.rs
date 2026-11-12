//! The reveal flow: (rationale, every role, the row committed
//! before decode, `no-store`, the refused-INSERT ordering for a held reveal
//! and a reveal-time fetch), record and account basis bullets and
//! refusals, and markers on this path (no decoded value in any
//! table, column or log line; each fetched version stored byte for byte as
//! published).

use std::sync::Arc;

use base64::Engine;
use chrono::Utc;
use serde_json::{Value, json};
use sqlx::PgPool;
use url::Url;

use super::actions::{GATED_CIDS_WARNING, PanelConfig};
use super::oauth::{Client, EcKey};
use super::reveal::REVEAL_PATH;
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
    AUTHOR, Index, Records, Resolver, e5_version, e5_wrong_type, intake, live_cid, scoped,
};
use crate::model::label_values::LabelValues;
use crate::model::reasons::ReasonList;
use crate::model::record::check_version;
use crate::model::snapshot::chain::IndexAnswer;
use crate::outbox::pusher::PusherHandle;
use crate::testing::config_with;
use crate::testing::fixtures::{TestSubject, VersionFixture};
use crate::testing::log_capture::Capture;
use crate::xrpc::emit_event::EmitRoute;

pub(super) const PP: &str = "tools.kryphocron.feed.postPrivate";
pub(super) const TRIAGE: &str = "did:plc:revealtriage";
pub(super) const MODERATOR: &str = "did:plc:revealmoderator";
pub(super) const MARK_TEXT: &str = "zq-reveal-marker-text";
const MARK_FACET: &str = "zq-reveal-marker-facet";
const MARK_EMBED: &str = "zq-reveal-marker-embed";
const BLOB: &str = "bafkreihwihm6kpd6zuwhhlro75p5qks5qtrcu55jp3gddbfjsieiv7wuka";
pub(super) const RATIONALE: &str = "reviewing the report on this post";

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
            "facets": [{"index": {"byteStart": 0, "byteEnd": 1},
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
fn assert_opaque(block: &[u8]) {
    for m in [MARK_TEXT, MARK_FACET, MARK_EMBED] {
        assert!(
            !block.windows(m.len()).any(|w| w == m.as_bytes()),
            "{m} is visible in the encoded block"
        );
    }
}

/// A chained `moderation_event` on `(did, path)` (a basis).
pub(super) async fn event_on(pool: &PgPool, did: &str, path: &str) {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    append_event(
        &mut tx,
        &NewEvent {
            action: "modEventReport".into(),
            subject_type: if path.is_empty() { "account" } else { "record" }.into(),
            subject_did: did.into(),
            subject_record_path: path.into(),
            subject_uri: (!path.is_empty()).then(|| format!("at://{did}/{path}")),
            report_type: Some("tools.ozone.report.defs#reasonOther".into()),
            created_by: "did:plc:reporter".into(),
            ..NewEvent::default()
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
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
        private_labeler_did: loaded.config.private_labeler.did.as_str().to_owned(),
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

    /// A reveal with every field given as owned values.
    pub(super) async fn reveal_owned(
        &self,
        who: &(String, String),
        fields: &[(&str, String)],
    ) -> Answer {
        let mut form: Vec<(&str, &str)> = vec![("csrf", who.1.as_str()), ("rationale", RATIONALE)];
        form.extend(fields.iter().map(|(k, v)| (*k, v.as_str())));
        self.post(&who.0, &form).await
    }

    async fn post(&self, cookie: &str, form: &[(&str, &str)]) -> Answer {
        let r = self
            .http
            .post(format!("http://{}{REVEAL_PATH}", self.addr))
            .header("cookie", cookie)
            .form(form)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        let cache = r
            .headers()
            .get("cache-control")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        Answer {
            status,
            cache,
            body: unescape(&r.text().await.unwrap()),
        }
    }

    /// A reveal of `uri` by the session `(cookie, csrf)`, with `extra`
    /// fields.
    pub(super) async fn reveal(
        &self,
        who: &(String, String),
        uri: &str,
        extra: &[(&str, &str)],
    ) -> Answer {
        let mut form = vec![
            ("csrf", who.1.as_str()),
            ("uri", uri),
            ("rationale", RATIONALE),
        ];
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

/// `(moderator, uri, cid, basis, rationale)` of every `private_view` row.
pub(super) async fn views(pool: &PgPool) -> Vec<(String, String, String, String, String)> {
    sqlx::query_as(
        "SELECT moderator_did, subject_uri, cid, basis, rationale FROM private_view ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn fail_private_view_inserts(pool: &PgPool) {
    sqlx::query(
        "CREATE FUNCTION fail_insert() RETURNS trigger AS $$
         BEGIN RAISE EXCEPTION 'injected fault'; END $$ LANGUAGE plpgsql",
    )
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TRIGGER fault BEFORE INSERT ON private_view
         FOR EACH ROW EXECUTE FUNCTION fail_insert()",
    )
    .execute(pool)
    .await
    .unwrap();
}

#[crate::testing::cairn_test]
async fn a_triage_member_reveals_a_held_version_audit_row_first(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install_at(tracing::Level::TRACE);
    let e = env(&pool).await;
    let p1 = uri("3kr1");
    let v = post("3kr1", json!({}));
    let (cid, block) = stored(&v);
    assert_opaque(&block);
    event_on(&pool, AUTHOR, &format!("{PP}/3kr1")).await;
    let subject = TestSubject::private_post(AUTHOR, "3kr1");
    VersionFixture::new(&subject, &cid)
        .value(block)
        .insert(&pool)
        .await;
    let triage = sign_in(&pool, TRIAGE, Role::Triage).await;

    // The screen offers the reveal; nothing gated is on it.
    let screen = e.screen(&triage.0, &p1).await;
    assert!(screen.contains("class=\"reveal-held\""), "{screen}");
    assert!(screen.contains("Reveal current version"));
    assert!(!screen.contains(MARK_TEXT));
    // A record's trail leads to its account. Its way back is the screen it
    // was opened from (a `return_to`, else a same-origin Referer), checked;
    // else the account.
    let account = crate::ui::nav::subject_href(AUTHOR);
    let back =
        |to: &str, label: &str| format!("<p class=\"back\"><a href=\"{to}\">← {label}</a></p>");
    assert!(screen.contains(&back(&account, "The account")), "{screen}");
    assert!(screen.contains(&format!("<p class=\"eyebrow\"><a href=\"{account}\">")));
    let here = format!("http://{}", e.addr);
    for (referer, return_to, want) in [
        (
            format!("{here}/ui/reports?status=open"),
            "",
            back("/ui/reports?status=open", "Reports"),
        ),
        (
            format!("{here}/ui/queue"),
            "/ui/events?type=x",
            back("/ui/events?type=x", "Events"),
        ),
        (
            "https://evil.example/ui/reports".to_owned(),
            "",
            back(&account, "The account"),
        ),
        (
            format!("{here}//evil.example"),
            "https://evil.example/",
            back(&account, "The account"),
        ),
        (
            format!("{here}/ui/subject?subject=did%3Aplc%3Aa"),
            "",
            back(&account, "The account"),
        ),
    ] {
        let mut q = vec![("subject", p1.as_str())];
        if !return_to.is_empty() {
            q.push(("return_to", return_to));
        }
        let r = e
            .http
            .get(format!("{here}/ui/subject"))
            .query(&q)
            .header("cookie", &triage.0)
            .header("referer", &referer)
            .send()
            .await
            .unwrap();
        let body = unescape(&r.text().await.unwrap());
        assert!(body.contains(&want), "{referer} {return_to}: {want}");
    }

    let a = e.reveal(&triage, &p1, &[]).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert_eq!(a.cache, "no-store");
    // The positive control: the rendered reveal carries every marker.
    for m in [MARK_TEXT, MARK_FACET, MARK_EMBED] {
        assert!(a.body.contains(m), "{m} not rendered");
    }
    assert!(a.body.contains("The author is not notified"));
    // Kept out of htmx's history (no snapshot of the revealed page is
    // stored, and the screens keep no history cache at all), and every
    // reveal form is a full navigation, never a swap into another page.
    assert!(a.body.contains("<div hx-history=\"false\" hidden></div>"));
    assert!(a.body.contains("\"historyCacheSize\":0"));
    for s in [&a.body, &screen] {
        for f in s.split("<form").skip(1) {
            let f = &f[..f.find("</form>").unwrap_or(f.len())];
            if f.contains("action=\"/ui/reveal\"") {
                assert!(!f.contains("hx-post") && !f.contains("hx-push-url"), "{f}");
            }
        }
    }
    // The way back to the post, and its trail.
    assert!(a.body.contains(&format!(
        "<p class=\"back\"><a href=\"{}\">← The post</a></p>",
        crate::ui::nav::subject_href(&p1)
    )));
    assert_eq!(
        views(&pool).await,
        [(
            TRIAGE.to_owned(),
            p1.clone(),
            cid.clone(),
            "record".to_owned(),
            RATIONALE.to_owned()
        )]
    );
    // The row is a link of the one audit chain.
    let report = crate::db::audit::verify(&pool).await.unwrap();
    assert!(report.is_clean(), "{report:?}");
    // With the env's import `config_change` row ().
    assert_eq!(report.rows, 3);
    // The row was committed before the decode ran.
    let log = cap.text();
    let written = log.find("private_view_written").expect("row logged");
    let decoded = log.find("reveal_decode").expect("decode logged");
    assert!(written < decoded, "{log}");
    // Nothing decoded at rest or in the logs; the author is not notified.
    assert_no_marker_at_rest(&pool, &log).await;
    assert_eq!(
        count(&pool, "SELECT count(*) FROM inbox_notification").await,
        0
    );
    // A second reveal is a second row: no "reveal once, see forever".
    let a = e.reveal(&triage, &p1, &[("cid", &cid)]).await;
    assert_eq!(a.status, 200);
    assert_eq!(views(&pool).await.len(), 2);
}

#[crate::testing::cairn_test]
async fn the_account_basis_covers_every_post_by_the_author(pool: PgPool) {
    let e = env(&pool).await;
    let v = post("3ka1", json!({}));
    let (cid, block) = stored(&v);
    event_on(&pool, AUTHOR, "").await;
    VersionFixture::new(&TestSubject::private_post(AUTHOR, "3ka1"), &cid)
        .value(block)
        .insert(&pool)
        .await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let a = e.reveal(&m, &uri("3ka1"), &[]).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert!(a.body.contains(MARK_TEXT));
    assert_eq!(views(&pool).await[0].3, "account");
}

#[crate::testing::cairn_test]
async fn refusals_write_no_row(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install_at(tracing::Level::TRACE);
    let e = env(&pool).await;
    let v = post("3kn1", json!({}));
    let (cid, block) = stored(&v);
    let p = TestSubject::private_post(AUTHOR, "3kn1");
    VersionFixture::new(&p, &cid)
        .value(block)
        .insert(&pool)
        .await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let pu = uri("3kn1");

    // An author cairn has no events for: no basis.
    let a = e.reveal(&m, &pu, &[]).await;
    assert_eq!(a.status, 403);
    assert!(a.body.contains("NotRevealable"), "{}", a.body);
    // A record event on the author's *other* post is no account basis.
    event_on(&pool, AUTHOR, &format!("{PP}/3kother")).await;
    let a = e.reveal(&m, &pu, &[]).await;
    assert_eq!(a.status, 403);
    // A refused reveal writes nothing that counts as an event: still refused.
    let a = e.reveal(&m, &pu, &[("fetch", "1")]).await;
    assert_eq!(a.status, 403);
    assert_eq!(*e.index.calls.lock().unwrap(), 0, "no upstream call");

    // Now with a basis: the rationale, the session and CSRF.
    event_on(&pool, AUTHOR, &format!("{PP}/3kn1")).await;
    let none = e
        .post(&m.0, &[("csrf", &m.1), ("uri", &pu), ("rationale", "")])
        .await;
    assert_eq!(none.status, 400, "{}", none.body);
    let blank = e
        .post(&m.0, &[("csrf", &m.1), ("uri", &pu), ("rationale", "   ")])
        .await;
    assert_eq!(blank.status, 400);
    let long = "r".repeat(4097);
    let too_long = e
        .post(&m.0, &[("csrf", &m.1), ("uri", &pu), ("rationale", &long)])
        .await;
    assert_eq!(too_long.status, 400);
    let no_csrf = e
        .post(&m.0, &[("uri", &pu), ("rationale", RATIONALE)])
        .await;
    assert_eq!(no_csrf.status, 403);
    let signed_out = e.post("", &[("uri", &pu), ("rationale", RATIONALE)]).await;
    assert_eq!(signed_out.status, 401);
    assert!(signed_out.body.contains("AuthenticationRequired"));
    // A public record is never revealable.
    let a = e
        .reveal(&m, &format!("at://{AUTHOR}/app.bsky.feed.post/3kn1"), &[])
        .await;
    assert_eq!(a.status, 403);
    // A version cairn does not hold.
    let a = e
        .reveal(
            &m,
            &pu,
            &[(
                "cid",
                "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm",
            )],
        )
        .await;
    assert_eq!(a.status, 404);
    // A DID removed from the team.
    sqlx::query("UPDATE member SET disabled = true WHERE did = $1")
        .bind(MODERATOR)
        .execute(&pool)
        .await
        .unwrap();
    let a = e.reveal(&m, &pu, &[]).await;
    assert_eq!(a.status, 401);
    assert_eq!(views(&pool).await.len(), 0, "no refusal wrote a row");
    let log = cap.text();
    assert!(!log.contains("reveal_decode"), "nothing was decoded: {log}");
    assert!(!log.contains(MARK_TEXT));

    // A max-length rationale is accepted.
    let m2 = sign_in(&pool, TRIAGE, Role::Triage).await;
    let full = "r".repeat(4096);
    let ok = e
        .post(
            &m2.0,
            &[("csrf", &m2.1), ("uri", &pu), ("rationale", &full)],
        )
        .await;
    assert_eq!(ok.status, 200, "{}", ok.body);
}

#[crate::testing::cairn_test]
async fn a_purged_version_is_snapshot_purged_and_writes_nothing(pool: PgPool) {
    let e = env(&pool).await;
    event_on(&pool, AUTHOR, "").await;
    sqlx::query("INSERT INTO tracked_account (did, purged_at) VALUES ($1, clock_timestamp())")
        .bind(AUTHOR)
        .execute(&pool)
        .await
        .unwrap();
    let m = sign_in(&pool, TRIAGE, Role::Triage).await;
    for extra in [&[][..], &[("fetch", "1")][..]] {
        let a = e.reveal(&m, &uri("3kgone"), extra).await;
        assert_eq!(a.status, 404, "{}", a.body);
        assert!(a.body.contains("SnapshotPurged"), "{}", a.body);
    }
    assert_eq!(views(&pool).await.len(), 0);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM subject_snapshot").await,
        0
    );
    assert_eq!(
        *e.index.calls.lock().unwrap(),
        0,
        "a purged DID is not read"
    );
}

/// ordering: with the `private_view` INSERT refused, a reveal fails,
/// shows nothing decoded and decodes nothing; a reveal-time fetch also
/// keeps no `reveal_fetch` snapshot.
#[crate::testing::cairn_test]
async fn with_the_row_refused_nothing_is_decoded_or_kept(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install_at(tracing::Level::TRACE);
    let e = env(&pool).await;
    event_on(&pool, AUTHOR, "").await;
    let held = post("3kh1", json!({}));
    let (cid, block) = stored(&held);
    VersionFixture::new(&TestSubject::private_post(AUTHOR, "3kh1"), &cid)
        .value(block)
        .insert(&pool)
        .await;
    let fetched = post("3kf1", json!({}));
    *e.index.answer.lock().unwrap() = Some(e5_version(&fetched));
    fail_private_view_inserts(&pool).await;
    let m = sign_in(&pool, TRIAGE, Role::Triage).await;

    let a = e.reveal(&m, &uri("3kh1"), &[]).await;
    assert_eq!(a.status, 500, "{}", a.body);
    assert!(!a.body.contains(MARK_TEXT));
    let a = e.reveal(&m, &uri("3kf1"), &[("fetch", "1")]).await;
    assert_eq!(a.status, 500, "{}", a.body);
    assert!(!a.body.contains(MARK_TEXT));
    assert_eq!(*e.index.calls.lock().unwrap(), 1, "the fetch did read");

    assert_eq!(views(&pool).await.len(), 0);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM subject_snapshot WHERE source = 'reveal_fetch'"
        )
        .await,
        0
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM subject_snapshot").await,
        1
    );
    let log = cap.text();
    assert!(log.contains("reveal_failed"), "the capture works: {log}");
    assert!(!log.contains("reveal_decode"), "no decode call: {log}");
    assert_no_marker_at_rest(&pool, &log).await;
}

/// account basis: a post cairn never snapshotted is fetched and
/// revealed; the `reveal_fetch` version and the row commit in one
/// transaction; the version is stored as published.
#[crate::testing::cairn_test]
async fn a_reveal_time_fetch_stores_the_published_version_with_the_row(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install_at(tracing::Level::TRACE);
    let e = env(&pool).await;
    event_on(&pool, AUTHOR, "").await;
    let v = post("3kp3", json!({}));
    let (cid, block) = stored(&v);
    assert_opaque(&block);
    *e.index.answer.lock().unwrap() = Some(e5_version(&v));
    let m = sign_in(&pool, TRIAGE, Role::Triage).await;

    let a = e.reveal(&m, &uri("3kp3"), &[("fetch", "1")]).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert_eq!(a.cache, "no-store");
    assert!(a.body.contains(MARK_TEXT));
    assert_eq!(
        *e.pds.get_calls.lock().unwrap(),
        0,
        "E5 held it: no PDS read"
    );
    let row: (String, String, Vec<u8>, String) = sqlx::query_as(
        "SELECT source, provenance, value_cbor, xmin::text FROM subject_snapshot WHERE uri = $1",
    )
    .bind(uri("3kp3"))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((row.0.as_str(), row.1.as_str()), ("reveal_fetch", "index"));
    assert_eq!(row.2, block, "stored byte for byte as published");
    let (basis, view_cid, view_xmin): (String, String, String) =
        sqlx::query_as("SELECT basis, cid, xmin::text FROM private_view")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (basis.as_str(), view_cid.as_str()),
        ("account", cid.as_str())
    );
    assert_eq!(view_xmin, row.3, "one transaction");
    let live: Option<String> =
        sqlx::query_scalar("SELECT current_cid FROM subject_record_state WHERE uri = $1")
            .bind(uri("3kp3"))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        live.as_deref(),
        Some(cid.as_str()),
        "the live state updated"
    );
    assert_no_marker_at_rest(&pool, &cap.text()).await;
    // Intake later relabels the row as its own: the fetch is not
    // permanent provenance.
}

/// #296 on the reveal-time fetch: E5 answering with a version of another
/// collection is a failed fetch: no version, no row, no live state.
#[crate::testing::cairn_test]
async fn a_reveal_time_fetch_of_a_version_of_another_collection_fails(pool: PgPool) {
    let e = env(&pool).await;
    event_on(&pool, AUTHOR, "").await;
    let u = uri("3kw1");
    *e.index.answer.lock().unwrap() = Some(e5_wrong_type(&u));
    let m = sign_in(&pool, TRIAGE, Role::Triage).await;
    let a = e.reveal(&m, &u, &[("fetch", "1")]).await;
    assert_eq!(a.status, 502, "{}", a.body);
    assert!(a.body.contains("RevealFetchFailed"), "{}", a.body);
    assert_eq!(*e.pds.get_calls.lock().unwrap(), 0, "fallback closed");
    assert_eq!(views(&pool).await.len(), 0);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM subject_snapshot").await,
        0
    );
    assert_eq!(live_cid(&pool, &u).await, None);
}

#[crate::testing::cairn_test]
async fn a_fetch_that_reads_no_version_offers_the_held_ones(pool: PgPool) {
    let e = env(&pool).await;
    event_on(&pool, AUTHOR, &format!("{PP}/3kd1")).await;
    let v = post("3kd1", json!({}));
    let (cid, block) = stored(&v);
    VersionFixture::new(&TestSubject::private_post(AUTHOR, "3kd1"), &cid)
        .value(block)
        .insert(&pool)
        .await;
    let m = sign_in(&pool, TRIAGE, Role::Triage).await;
    let u = uri("3kd1");

    // Deleted: prism purged it and the author's PDS no longer has it. The
    // completed read still updates the live state.
    *e.index.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
    *e.pds.answer.lock().unwrap() = Some(RecordAnswer::NotFound);
    let a = e.reveal(&m, &u, &[("fetch", "1")]).await;
    assert_eq!(a.status, 404, "{}", a.body);
    assert!(a.body.contains("RecordDeleted"));
    assert!(a.body.contains(&cid), "the held version is offered");
    assert!(!a.body.contains(MARK_TEXT));
    let deleted: bool = sqlx::query_scalar(
        "SELECT deleted_at IS NOT NULL FROM subject_record_state WHERE uri = $1",
    )
    .bind(&u)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(deleted);
    // The screen no longer offers "Reveal current version".
    let screen = e.screen(&m.0, &u).await;
    assert!(!screen.contains("Reveal current version"));
    assert!(screen.contains("class=\"reveal-held\""));

    // A read whose PDS answers about another record fails as a fetch.
    *e.pds.answer.lock().unwrap() = Some(RecordAnswer::Failed(ReadFailure::WrongRecord));
    sqlx::query("UPDATE subject_record_state SET deleted_at = NULL, source = NULL WHERE uri = $1")
        .bind(&u)
        .execute(&pool)
        .await
        .unwrap();
    let a = e.reveal(&m, &u, &[("fetch", "1")]).await;
    assert_eq!(a.status, 502, "{}", a.body);
    // E5 failing with the fallback closed: a failed read.
    *e.index.answer.lock().unwrap() = Some(IndexAnswer::Failed("down".into()));
    let a = e.reveal(&m, &u, &[("fetch", "1")]).await;
    assert_eq!(a.status, 502, "{}", a.body);
    assert!(a.body.contains("RevealFetchFailed"));
    assert_eq!(views(&pool).await.len(), 0);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM subject_snapshot").await,
        1
    );

    // The held version reveals on the same basis.
    let a = e.reveal(&m, &u, &[("cid", &cid)]).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert!(a.body.contains(MARK_TEXT));
}

/// #306: a fetch that reads no version names what failed. E5 without the
/// post and the author's DID not resolving: the DID; with the PDS failing
/// instead: the PDS; neither says "CID check".
#[crate::testing::cairn_test]
async fn a_failed_fetch_names_the_source_that_failed(pool: PgPool) {
    let e = env(&pool).await;
    event_on(&pool, AUTHOR, "").await;
    let u = uri("3kn1");
    let m = sign_in(&pool, TRIAGE, Role::Triage).await;
    *e.index.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });

    *e.resolver.gone.lock().unwrap() = true;
    let a = e.reveal(&m, &u, &[("fetch", "1")]).await;
    assert_eq!(a.status, 502, "{}", a.body);
    assert!(a.body.contains("RevealFetchFailed"), "{}", a.body);
    assert!(
        a.body
            .contains("The author's DID did not resolve, so the author's PDS could not be read."),
        "{}",
        a.body
    );
    assert!(!a.body.contains("CID check"), "{}", a.body);
    assert_eq!(*e.pds.get_calls.lock().unwrap(), 0, "no PDS to read");

    *e.resolver.gone.lock().unwrap() = false;
    let a = e.reveal(&m, &u, &[("fetch", "1")]).await;
    assert_eq!(a.status, 502, "{}", a.body);
    assert!(
        a.body
            .contains("prism does not hold the post and the author's PDS could not be read."),
        "{}",
        a.body
    );
    assert!(!a.body.contains("CID check"), "{}", a.body);
    assert_eq!(*e.pds.get_calls.lock().unwrap(), 1);
    assert_eq!(views(&pool).await.len(), 0);
}

/// The reveal panel adds the version's gated-field blob CIDs of the covered
/// set to the label and mute checkboxes, marked gated, with the warning.
#[crate::testing::cairn_test]
async fn the_reveal_panel_offers_gated_blob_cids(pool: PgPool) {
    let e = env(&pool).await;
    event_on(&pool, AUTHOR, &format!("{PP}/3kg1")).await;
    let v = post(
        "3kg1",
        json!({"embed": {"$type": "app.bsky.embed.images", "images": [{"alt": "",
            "image": {"$type": "blob", "ref": {"$link": BLOB}, "mimeType": "image/jpeg", "size": 10}}]}}),
    );
    let (cid, block) = stored(&v);
    VersionFixture::new(&TestSubject::private_post(AUTHOR, "3kg1"), &cid)
        .value(block)
        .insert(&pool)
        .await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let screen = e.screen(&m.0, &uri("3kg1")).await;
    assert!(!screen.contains(BLOB), "not offered before a reveal");
    let a = e.reveal(&m, &uri("3kg1"), &[]).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert!(
        a.body
            .contains(&format!("value=\"{BLOB}\"> {BLOB} (gated field)")),
        "{}",
        a.body
    );
    assert!(a.body.contains(GATED_CIDS_WARNING));
    // The panel's warning now shows on the subject's comment inputs.
    let screen = e.screen(&m.0, &uri("3kg1")).await;
    assert!(screen.contains(super::actions::COMMENT_WARNING));
}

/// , : a member whose only role is on a labels-only
/// labeler is not on the moderation team: it may sign in, but gets no
/// reveal, and no `private_view` row is written; the same member with a
/// triage role on the primary reveals (readability, no reveal permission).
#[crate::testing::cairn_test]
async fn a_labels_only_role_gets_no_reveal(pool: PgPool) {
    let e = env(&pool).await;
    let v = post("3klo", json!({}));
    let (cid, block) = stored(&v);
    let p = TestSubject::private_post(AUTHOR, "3klo");
    VersionFixture::new(&p, &cid)
        .value(block)
        .insert(&pool)
        .await;
    event_on(&pool, AUTHOR, &format!("{PP}/3klo")).await;
    let tags: i64 = sqlx::query_scalar(
        "INSERT INTO labeler (slug, display_name, kind, state, created_at, created_by)
         VALUES ('tags', 'Tags', 'labels_only', 'active', clock_timestamp(), 'operator') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    const ONLY: &str = "did:plc:labelsonly";
    sqlx::query(
        "INSERT INTO member (did, disabled, created_at, updated_at) VALUES ($1, false, clock_timestamp(), clock_timestamp())",
    )
    .bind(ONLY)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO member_role (member_did, labeler_id, role_id, granted_by, granted_at)
         SELECT $1, $2, id, 'operator', clock_timestamp() FROM role WHERE built_in = 'admin'",
    )
    .bind(ONLY)
    .bind(tags)
    .execute(&pool)
    .await
    .unwrap();
    assert!(roles::can_sign_in(&pool, ONLY).await.unwrap());
    let token = session::create(&pool, ONLY).await.unwrap();
    let m = (
        format!("{}={token}", session::COOKIE),
        session::csrf_of(&token),
    );
    let pu = uri("3klo");
    let a = e.reveal(&m, &pu, &[]).await;
    assert_ne!(a.status, 200, "{}", a.body);
    assert!(!a.body.contains(MARK_TEXT));
    assert_eq!(views(&pool).await.len(), 0, "no private_view row");
    // A triage role on the primary puts it on the team: it reveals.
    add_member(&pool, ONLY, Role::Triage).await.unwrap();
    let a = e.reveal(&m, &pu, &[]).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert_eq!(views(&pool).await.len(), 1);
}
