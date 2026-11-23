//! CDN and video invalidation rows through `emitEvent`: written in a
//! record takedown's transaction from its blob set, for every configured
//! sender, whatever the author's PDS; none for an account takedown or a
//! reversal; and a takedown with senders configured is the same takedown.

use super::*;
use crate::config::{CdnBunnyConfig, CdnCloudFrontConfig, CdnConfig, CdnVideoConfig};

fn all_senders() -> CdnConfig {
    CdnConfig {
        paths: vec!["/img/feed_thumbnail/plain/%s/%s@jpeg".to_owned()],
        image_uri_endpoint: Some("https://cdn.example.com".to_owned()),
        bunny: Some(CdnBunnyConfig {
            access_key_file: "/unused".into(),
        }),
        cloudfront: Some(CdnCloudFrontConfig {
            distribution_id: "E2EXAMPLE".to_owned(),
            credentials_file: "/unused".into(),
            profile: "default".to_owned(),
        }),
        video: Some(CdnVideoConfig {
            url: "https://video.example/invalidate".to_owned(),
            key_file: "/unused".into(),
        }),
    }
}

/// A route with `cdn` (and an AppView target when `appview`).
fn cdn_route(
    e: &crate::xrpc::tests::Env,
    pool: &PgPool,
    targets: bool,
    cdn: CdnConfig,
    appview: bool,
) -> Route {
    let mut r = route(e.state.clone(), pool, Mode::Community, targets);
    let mut h = crate::intake::tests::intake(pool, scoped(Mode::Community));
    let mut c = (*r.intake.config).clone();
    c.cdn = cdn;
    if appview {
        c.enforcement.appview = vec![PdsTarget {
            current: PdsIdentity {
                url: normalize_url("https://appview.example").unwrap(),
                did: Did::parse("did:web:appview.example").unwrap(),
            },
            previous: Vec::new(),
        }];
    }
    h.config = Arc::new(c);
    r.intake = Arc::new(h);
    r
}

fn post_with_images(cids: &[String]) -> Value {
    let images: Vec<Value> = cids
        .iter()
        .map(|c| {
            json!({"alt": "", "image": {"$type": "blob", "ref": {"$link": c},
                                        "mimeType": "image/jpeg", "size": 10}})
        })
        .collect();
    json!({
        "$type": "app.bsky.feed.post",
        "text": "post",
        "createdAt": "2026-01-01T00:00:00.000Z",
        "embed": {"$type": "app.bsky.embed.images", "images": images},
    })
}

async fn cdn_rows(pool: &PgPool) -> Vec<(i64, String, String, String, bool)> {
    sqlx::query_as(
        "SELECT event_id, blob_cid, sender, state, paths IS NULL FROM cdn_invalidation
         ORDER BY blob_cid, sender",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Two blobs and three senders: six pending rows of the takedown event,
/// written with it; the caller's narrower list does not narrow them. A
/// reversal and an account takedown write none.
#[crate::testing::cairn_test]
async fn a_record_takedown_writes_one_row_per_blob_and_sender(pool: PgPool) {
    let e = env(&pool).await;
    let r = cdn_route(&e, &pool, true, all_senders(), false);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let uri = pub_uri();
    let v = post_with_images(&[blob(1), blob(2)]);
    *r.intake.index.answer.lock().unwrap() = Some(e5_version(&v));
    let mut b = body(
        event("modEventTakedown", json!({})),
        record(&uri, &cid_of(&v)),
    );
    b["subjectBlobCids"] = json!([blob(1)]);
    let out = ok(&r, &m, &b).await;
    let id = out["id"].as_i64().unwrap();
    let rows = cdn_rows(&pool).await;
    assert_eq!(rows.len(), 6, "{rows:?}");
    assert!(
        rows.iter()
            .all(|(ev, _, _, state, _)| *ev == id && state == "pending")
    );
    let mut blobs: Vec<String> = vec![blob(1), blob(2)];
    blobs.sort();
    assert_eq!(rows[0].1, blobs[0]);
    assert_eq!(rows[5].1, blobs[1]);
    assert!(
        rows.iter()
            .all(|(_, _, s, _, no_paths)| (s == "video") == *no_paths)
    );

    ok(
        &r,
        &m,
        &body(
            event("modEventReverseTakedown", json!({})),
            record(&uri, &cid_of(&v)),
        ),
    )
    .await;
    ok(
        &r,
        &m,
        &body(event("modEventTakedown", json!({})), account(AUTHOR)),
    )
    .await;
    assert_eq!(cdn_rows(&pool).await.len(), 6, "nothing for either");
}

/// A record whose author's PDS is not a target (label-only at the PDS)
/// still invalidates its blobs, beside its AppView blob rows.
#[crate::testing::cairn_test]
async fn a_label_only_takedown_still_invalidates(pool: PgPool) {
    let e = env(&pool).await;
    let r = cdn_route(&e, &pool, false, all_senders(), true);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let uri = pub_uri();
    let v = post_with_image(&blob(3));
    *r.intake.index.answer.lock().unwrap() = Some(e5_version(&v));
    ok(
        &r,
        &m,
        &body(
            event("modEventTakedown", json!({})),
            record(&uri, &cid_of(&v)),
        ),
    )
    .await;
    assert_eq!(cdn_rows(&pool).await.len(), 3);
    let kinds: Vec<(String, String)> =
        sqlx::query_as("SELECT kind, target_kind FROM enforcement_outbox ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(kinds, [("blob".to_owned(), "appview".to_owned())]);
}

/// The takedown is the same with senders configured: the same answer
/// shape, labels and outbox rows as without; only the CDN rows are added.
#[crate::testing::cairn_test]
async fn senders_change_nothing_about_the_takedown(pool: PgPool) {
    let e = env(&pool).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let mut seen = Vec::new();
    for (n, cdn) in [(1u16, CdnConfig::default()), (2, all_senders())] {
        let r = cdn_route(&e, &pool, true, cdn, false);
        let uri = format!("at://{AUTHOR}/app.bsky.feed.post/3kcdn{n}");
        let v = post_with_image(&blob(10 + n));
        *r.intake.index.answer.lock().unwrap() = Some(e5_version(&v));
        let out = ok(
            &r,
            &m,
            &body(
                event("modEventTakedown", json!({})),
                record(&uri, &cid_of(&v)),
            ),
        )
        .await;
        let outbox: Vec<(String, bool, i64)> = sqlx::query_as(
            "SELECT kind, applied, generation FROM enforcement_outbox
             WHERE uri = $1 OR $2 = ANY(parents) ORDER BY kind DESC",
        )
        .bind(&uri)
        .bind(format!("1 {uri}"))
        .fetch_all(&pool)
        .await
        .unwrap();
        seen.push((
            active(&pool, &uri).await,
            outbox,
            out["subjectBlobCids"].as_array().map(Vec::len),
        ));
    }
    assert_eq!(seen[0], seen[1]);
    assert_eq!(cdn_rows(&pool).await.len(), 3, "the second takedown's");
}
