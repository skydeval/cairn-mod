//! The members-only rule on every public surface cairn serves: an Umbrae
//! labeler of each kind with labels (one with an audience), a full profile
//! and events on a public post and an account leaves every public read as it
//! was. No label stream, `queryLabels`, DID document or host names it, no
//! `label` row has its id as `src`, the PDS-proxied `createReport` cannot
//! reach it, and the author's inbox is unchanged. The rows are written as a
//! build with Umbrae support writes them, so a build without it must answer
//! the same (fail closed).

use std::time::Duration;

use futures_util::StreamExt;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::tests::{Env, env_of};
use crate::auth::service::tests::Issuer;
use crate::config::Did;
use crate::model::labeler::registry::Kind;
use crate::testing::fixtures::ReportFixture;
use crate::testing::labelers::umbrae_labeler;
use crate::testing::{EventFixture, TestSubject, config_with};

const PRIMARY_DID: &str = "did:web:mod.example";
const MODERATION: &str = "did:web:mod.example:labeler:mmmmmmmmmmmmmmmmmmmmmmmmmm";
const LABELS_ONLY: &str = "did:web:mod.example:labeler:llllllllllllllllllllllllll";
const UNUSED: &str = "did:web:mod.example:labeler:uuuuuuuuuuuuuuuuuuuuuuuuuu";
const AUTHOR: &str = "did:plc:umbraeauthorzaaaaaaaaaaa";
const REPORTER: &str = "did:plc:umbraereporterzaaaaaaaaa";
/// A label value only the Umbrae labelers use, so any answer that carried
/// one of their labels would carry it.
const VAL: &str = "umbrae-only-value";
/// Their display name, which no public answer may carry.
const NAME: &str = crate::testing::labelers::UMBRAE_NAME;

fn post() -> String {
    format!("at://{AUTHOR}/app.bsky.feed.post/3kumbraepost2")
}

async fn env(pool: &PgPool) -> Env {
    let mut config = config_with("postgres://u@h/d", "/k", "").config;
    config.prism.did = Did::parse("did:plc:prismprismprismprismpris").unwrap();
    env_of(pool, config).await
}

/// `GET path` on `host`, with `bearer`: `(status, body)`.
async fn get(e: &Env, host: &str, path: &str, bearer: Option<&str>) -> (u16, String) {
    let mut req = reqwest::Client::new().get(e.url(path)).header("host", host);
    if let Some(t) = bearer {
        req = req.bearer_auth(t);
    }
    let resp = req.send().await.unwrap();
    (resp.status().as_u16(), resp.text().await.unwrap())
}

fn token(i: &Issuer, aud: &str, lxm: &str) -> String {
    i.token(|_, c| {
        c.aud = aud.into();
        c.lxm = lxm.into();
    })
}

/// Every frame `subscribeLabels` sends from seq 0 within 2 s of quiet.
async fn stream_from_zero(e: &Env) -> Vec<Vec<u8>> {
    let (mut ws, _) = tokio_tungstenite::connect_async(format!(
        "ws://{}/xrpc/com.atproto.label.subscribeLabels?cursor=0",
        e.addr
    ))
    .await
    .unwrap();
    let mut frames = Vec::new();
    while let Ok(Some(msg)) = tokio::time::timeout(Duration::from_secs(2), ws.next()).await {
        frames.push(msg.unwrap().into_data().to_vec());
    }
    frames
}

/// Every public read this test compares, by name: the label routes and
/// documents on each host, and the author's and the reporter's inbox lists
/// on the primary.
async fn public_reads(e: &Env, inbox: [&Issuer; 2]) -> Vec<(String, (u16, String))> {
    let unused_path = format!("/labeler/{}/did.json", UNUSED.rsplit(':').next().unwrap());
    let mut out = Vec::new();
    for host in [
        "mod.example",
        "elsewhere.example",
        "labels-kryphocron.mod.example",
    ] {
        for path in [
            "/.well-known/did.json".to_owned(),
            "/.well-known/atproto-did".to_owned(),
            "/xrpc/com.atproto.label.queryLabels?uriPatterns=*".to_owned(),
            format!("/xrpc/com.atproto.label.queryLabels?uriPatterns=*&sources={MODERATION}"),
            format!("/xrpc/com.atproto.label.queryLabels?uriPatterns={AUTHOR}"),
            unused_path.clone(),
        ] {
            out.push((format!("{host}{path}"), get(e, host, &path, None).await));
        }
    }
    for who in inbox {
        for nsid in [
            "tools.ozone.inbox.listActionedSubjects",
            "tools.ozone.inbox.listNotifications",
            "tools.ozone.inbox.getUnreadCount",
            "tools.ozone.inbox.listReports",
            "tools.ozone.inbox.getAccountStatus",
        ] {
            let t = token(who, PRIMARY_DID, nsid);
            let a = get(e, "mod.example", &format!("/xrpc/{nsid}"), Some(&t)).await;
            assert_eq!(a.0, 200, "{nsid}: {}", a.1);
            out.push((nsid.to_owned(), a));
        }
    }
    out
}

/// A raw `umbrae_record` row.
async fn record(pool: &PgPool, labeler: i64, collection: &str, rkey: &str, value: Value) {
    sqlx::query(
        "INSERT INTO umbrae_record (labeler_id, collection, rkey, value, cid, seq, updated_at)
         VALUES ($1, $2, $3, $4, $5, nextval('umbrae_record_seq'), clock_timestamp())",
    )
    .bind(labeler)
    .bind(collection)
    .bind(rkey)
    .bind(value)
    .bind(crate::model::labeler::profile::blob_cid(rkey.as_bytes()))
    .execute(pool)
    .await
    .unwrap();
}

/// The two Umbrae labelers and everything a build with Umbrae support
/// writes for them: a profile with an avatar, an audience, label records on
/// the account and
/// the post (one restricted to the audience), label and mute events, and a
/// member's report, closed and reopened through the report layer.
async fn umbrae_work(pool: &PgPool) -> [i64; 2] {
    let m = umbrae_labeler(pool, Kind::Moderation, "umbrae", MODERATION).await;
    let l = umbrae_labeler(pool, Kind::LabelsOnly, "umbrae-tags", LABELS_ONLY).await;
    for (id, src) in [(m, MODERATION), (l, LABELS_ONLY)] {
        record(
            pool,
            id,
            "tools.umbrae.labelerProfile",
            "self",
            json!({"$type": "tools.umbrae.labelerProfile", "displayName": NAME,
                   "description": "members only"}),
        )
        .await;
        sqlx::query(
            "INSERT INTO umbrae_image (labeler_id, cid, mime, bytes)
             VALUES ($1, $2, 'image/png', '\\x89504e47')",
        )
        .bind(id)
        .bind(format!("bafkavatar{id}"))
        .execute(pool)
        .await
        .unwrap();
        record(
            pool,
            id,
            "tools.umbrae.labelerAudience",
            "3kaudienceaa2",
            json!({"$type": "tools.umbrae.labelerAudience", "name": "Trusted",
                   "members": [REPORTER], "createdAt": "2026-11-01T00:00:00.000Z"}),
        )
        .await;
        for (n, uri) in [AUTHOR.to_owned(), post()].iter().enumerate() {
            let mut v = json!({"$type": "tools.umbrae.label", "src": src, "uri": uri,
                               "val": VAL, "cts": "2026-11-01T00:00:00.000Z"});
            if n == 1 {
                v["audience"] = "3kaudienceaa2".into();
            }
            record(
                pool,
                id,
                "tools.umbrae.label",
                &format!("3klabel{n}aaaa2"),
                v,
            )
            .await;
        }
    }
    for (action, subject) in [
        ("modEventLabel", TestSubject::account(AUTHOR)),
        (
            "modEventLabel",
            TestSubject::public_post(AUTHOR, "3kumbraepost2"),
        ),
        ("modEventMute", TestSubject::account(AUTHOR)),
    ] {
        let id = EventFixture::new(action, &subject)
            .labeler(m)
            .duration(24)
            .insert(pool)
            .await;
        sqlx::query(
            "UPDATE moderation_event SET create_label_vals = ARRAY[$2]
             WHERE id = $1 AND action = 'modEventLabel'",
        )
        .bind(id)
        .bind(VAL)
        .execute(pool)
        .await
        .unwrap();
    }
    let mut f = ReportFixture::new(&TestSubject::account(AUTHOR));
    f.reporter = REPORTER.to_owned();
    let (report, event) = f.insert(pool).await;
    for (table, id) in [("report", report), ("moderation_event", event)] {
        sqlx::query(&format!("UPDATE {table} SET labeler_id = $2 WHERE id = $1"))
            .bind(id)
            .bind(m)
            .execute(pool)
            .await
            .unwrap();
    }
    for activity in [
        crate::model::reports::ActivityType::Close,
        crate::model::reports::ActivityType::Reopen,
    ] {
        let req = super::report::activities::ActivityRequest {
            report: crate::model::reports::store::ReportRef::Id(report),
            activity,
            internal_note: None,
            public_note: None,
            is_automated: false,
            meta: None,
        };
        super::report::activities::create_activity_as(
            pool,
            m,
            &req,
            "did:plc:closerzaaaaaaaaaaaaaaaaa",
        )
        .await
        .unwrap();
    }
    [m, l]
}

/// No public surface names an Umbrae labeler or carries its labels, profile
/// or existence, whatever rows it has.
#[crate::testing::cairn_test]
async fn no_public_surface_carries_an_umbrae_labeler(pool: PgPool) {
    let e = env(&pool).await;
    let author = e.issuer(AUTHOR);
    let reporter = e.issuer(REPORTER);
    // A public label, signed and sequenced as the event path writes one, so
    // the stream and queryLabels have something to say.
    {
        use crate::model::events::{Event, EventType, write_event};
        let ev = Event::new(
            EventType::Takedown,
            crate::model::subject::Subject::account("did:plc:publicsubjectzaaaaaaaaaa").unwrap(),
            "did:plc:publicmoderatorzaaaaaaaa",
        );
        let mut tx = crate::db::OrderedTx::begin(&pool).await.unwrap();
        let w = write_event(&mut tx, &ev).await.unwrap();
        crate::model::labels::emit_for_event(&mut tx, &e.state.labelers, &ev, &w)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let before = public_reads(&e, [&author, &reporter]).await;
    let stream_before = stream_from_zero(&e).await;
    assert!(!stream_before.is_empty(), "the public label is streamed");
    let ids = umbrae_work(&pool).await;
    for id in ids {
        // A build with Umbrae support loads it; one without does not.
        let _ = e.state.registry.reload(id).await;
    }

    // Every read answers as before, byte for byte.
    let after = public_reads(&e, [&author, &reporter]).await;
    for ((what, a), (_, b)) in after.iter().zip(&before) {
        assert_eq!(a, b, "{what}");
        for needle in [MODERATION, LABELS_ONLY, VAL, NAME, "labeler:"] {
            assert!(!a.1.contains(needle), "{what} names {needle}: {}", a.1);
        }
    }
    // The stream from seq 0: the same frames, none naming them.
    let stream = stream_from_zero(&e).await;
    assert_eq!(stream, stream_before);
    for f in &stream {
        for needle in [MODERATION, LABELS_ONLY, VAL] {
            assert!(
                !f.windows(needle.len()).any(|w| w == needle.as_bytes()),
                "a frame names {needle}"
            );
        }
    }
    // No identity, no label row, no notification.
    let n = |sql: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(sql)
                .bind(&ids[..])
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    assert_eq!(
        n("SELECT count(*) FROM labeler_identity WHERE labeler_id = ANY($1)").await,
        0
    );
    assert_eq!(
        n("SELECT count(*) FROM inbox_notification WHERE labeler_id = ANY($1)").await,
        0
    );
    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM label WHERE src = ANY($1) OR val = $2")
            .bind(&[MODERATION, LABELS_ONLY][..])
            .bind(VAL)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(rows, 0);
    // The Umbrae id's own did:web path is a 404, as an unused id's.
    for id in [MODERATION, LABELS_ONLY] {
        let path = format!("/labeler/{}/did.json", id.rsplit(':').next().unwrap());
        let unused = format!("/labeler/{}/did.json", UNUSED.rsplit(':').next().unwrap());
        let a = get(&e, "mod.example", &path, None).await;
        assert_eq!(a, get(&e, "mod.example", &unused, None).await, "{path}");
        assert_eq!(a.0, 404, "{path}");
    }
    // The PDS-proxied createReport addressed to an Umbrae id is
    // `direct_report::tests::a_pds_proxied_report_cannot_reach_an_umbrae_labeler`
    // (this env mounts no intake routes).
}
