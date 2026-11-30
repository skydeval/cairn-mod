//! Umbrae twins: the same-DID labeler Umbrae of a moderation labeler. The
//! safety rules: a twin labels hidden posts and reposts only, never an
//! account or a public record; its labels are Umbrae records with `src` the
//! public DID and never reach `label` (so never subscribeLabels); its policy
//! is checked before every write; its records follow the parent's; its
//! `!takedown` counts only in a community listed for it; nothing is written
//! in-space outside those communities.

use chrono::Utc;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::community::Community;
use super::records::Collection;
use super::store::{self, StoreError};
use super::twin::{self, Settings};
use crate::db::txn::OrderedTx;
use crate::model::events::{Event, EventType};
use crate::model::label_values::LabelValues;
use crate::model::subject::Subject;
use crate::testing::labelers::{L2_DID, second_moderation_labeler};

const APPS: &str = "https://prism.example/umbrae/client-metadata.json";
const APP: &str = "did:web:prism.example#umbrae_app";
const KEY: &str = "art";
const AUTHOR: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";

fn settings(communities: Vec<Community>) -> Settings {
    Settings {
        apps: vec![APPS.to_owned()],
        communities,
    }
}

fn group_post() -> String {
    umbrae_core::uri::SpaceRef::new(AUTHOR, umbrae_lexicons::SPACE_TYPE, "3kgroupaaaaa2")
        .unwrap()
        .record(AUTHOR, umbrae_lexicons::POST, "3kpostaaaaaa2")
        .unwrap()
        .to_string()
}

fn community_post() -> String {
    let c = umbrae_lexicons::CommunityRef::new(APP, KEY).unwrap();
    umbrae::space::community_space(AUTHOR, &c)
        .unwrap()
        .record(AUTHOR, umbrae_lexicons::POST, "3kpostaaaaaa2")
        .unwrap()
        .to_string()
}

/// Labeler 2 (public DID [`L2_DID`]) with one definition and a public
/// profile, and its twin turned on. Returns `(parent, twin)`.
async fn with_twin(pool: &PgPool, communities: Vec<Community>) -> (i64, i64) {
    let parent = second_moderation_labeler(pool).await;
    let defs = LabelValues::from_toml(
        "[[values]]\nidentifier = \"spam-ish\"\nseverity = \"alert\"\nblurs = \"content\"\n",
    )
    .unwrap();
    let mut conn = pool.acquire().await.unwrap();
    crate::model::labeler::store::insert_definitions(
        &mut conn,
        parent,
        &defs,
        "operator",
        Utc::now(),
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO labeler_profile (identity_id, display_name, description, updated_at, updated_by)
         SELECT id, 'EU moderation', 'Moderation for the EU', clock_timestamp(), 'operator'
         FROM labeler_identity WHERE labeler_id = $1 AND side = 'public'",
    )
    .bind(parent)
    .execute(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    let id = twin::enable(pool, "operator", parent, &settings(communities))
        .await
        .unwrap();
    (parent, id)
}

async fn write(pool: &PgPool, twin: i64, uri: &str, val: &str) -> Result<i64, StoreError> {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    let r = store::write_label(&mut tx, twin, L2_DID, uri, val, false, Utc::now(), None).await;
    if r.is_ok() {
        tx.commit().await.unwrap();
    }
    r
}

async fn record(pool: &PgPool, twin: i64, c: Collection) -> Option<Value> {
    let mut conn = pool.acquire().await.unwrap();
    store::live(&mut conn, twin, c, "self").await.unwrap()
}

/// The policy is a memberspace one naming the serving apps that Umbrae's
/// labeler rule accepts; no app, a managed policy and a public one are
/// refused.
#[test]
fn the_twin_policy_is_a_private_memberspace() {
    let p = twin::policy_for(&[APPS.to_owned()]);
    assert_eq!(p["$type"], "com.atproto.memberspace.policy");
    assert_eq!(p["publicRead"], false);
    assert_eq!(p["publicWrite"], false);
    assert_eq!(p["publishPolicy"], true);
    assert_eq!(twin::allowed_apps(&p), [APPS]);
    assert!(twin::check(L2_DID, &p).is_ok());
    assert!(twin::check(L2_DID, &twin::policy_for(&[])).is_err());
    assert!(twin::check(L2_DID, &super::community::policy_for(APP)).is_err());
    let mut public = p.clone();
    public["publicRead"] = json!(true);
    assert!(twin::check(L2_DID, &public).is_err());
    assert!(twin::parse_apps("").is_err());
    assert!(twin::parse_apps("http://prism.example/c.json").is_err());
    assert_eq!(
        twin::parse_apps(&format!("{APPS}\n{APPS}\n")).unwrap(),
        [APPS]
    );
    assert!(twin::parse_communities("only-one-part").is_err());
    assert_eq!(
        twin::parse_communities(&format!("{APP} {KEY}\n\n")).unwrap(),
        [Community {
            app: APP.into(),
            key: KEY.into()
        }]
    );
}

/// Only a hidden post or repost is a twin's subject: never an account, a
/// public record, another hidden record or an Umbrae URI Umbrae can't read.
#[test]
fn a_twin_labels_hidden_posts_and_reposts_only() {
    assert!(twin::hidden_only(&group_post()));
    assert!(twin::hidden_only(
        &group_post().replace(umbrae_lexicons::POST, umbrae_lexicons::REPOST)
    ));
    for no in [
        AUTHOR.to_owned(),
        format!("at://{AUTHOR}"),
        format!("at://{AUTHOR}/app.bsky.feed.post/3kabcdefghij2"),
        format!("at://{AUTHOR}/tools.kryphocron.feed.postPrivate/3kabcdefghij2"),
        group_post().replace(umbrae_lexicons::POST, umbrae_lexicons::LIKE),
        group_post().replace(umbrae_lexicons::POST, umbrae_lexicons::FEED_GENERATOR),
        "at:space/nonsense".to_owned(),
    ] {
        assert!(!twin::hidden_only(&no), "{no}");
    }
    // The event rule says the same, before any read or lock.
    let account = Subject::account(AUTHOR).unwrap();
    let mut ev = Event::new(
        EventType::Label,
        account,
        "did:plc:moderatorzaaaaaaaaaaaaaa",
    );
    ev.create_label_vals = vec!["spam-ish".into()];
    let e = super::refuse::event_as(&ev, &[], true).unwrap_err();
    assert_eq!(e.body().error, "SubjectOutOfScope");
    let public =
        Subject::record(&format!("at://{AUTHOR}/app.bsky.feed.post/3kabcdefghij2")).unwrap();
    let ev = Event {
        subject: public,
        ..ev.clone()
    };
    assert!(super::refuse::event_as(&ev, &[], true).is_err());
    let ev = Event {
        subject: Subject::hidden(&group_post()).unwrap(),
        ..ev
    };
    assert!(super::refuse::event_as(&ev, &[], true).is_ok());
    // The same subject on a standalone Umbrae labeler is still taken.
    assert!(super::refuse::event_as(&ev, &[], false).is_ok());
}

/// Turning the twin on writes its labeler row with the public DID as its
/// Umbrae id, and its records from the parent's: the parent's values, a
/// hidden-only report scope, and the parent's profile.
#[crate::testing::cairn_test]
async fn turning_the_twin_on_writes_its_records_from_the_parent(pool: PgPool) {
    let (parent, id) = with_twin(&pool, Vec::new()).await;
    let (umbrae_id, of, state): (String, i64, String) =
        sqlx::query_as("SELECT umbrae_id, umbrae_twin_of, state FROM labeler WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (umbrae_id.as_str(), of, state.as_str()),
        (L2_DID, parent, "active")
    );
    let policies = record(&pool, id, Collection::Policies).await.unwrap();
    assert_eq!(policies["policies"]["labelValues"], json!(["spam-ish"]));
    assert_eq!(policies["subjectTypes"], json!(["record"]));
    assert_eq!(
        policies["subjectCollections"],
        json!([umbrae_lexicons::POST, umbrae_lexicons::REPOST])
    );
    let profile = record(&pool, id, Collection::Profile).await.unwrap();
    assert_eq!(profile["displayName"], "EU moderation");
    assert_eq!(profile["description"], "Moderation for the EU");
    assert!(record(&pool, id, Collection::Reasons).await.is_some());
    // A change to the parent's profile follows to the twin.
    crate::model::labeler::profile::save_text(
        &pool,
        "operator",
        parent,
        sqlx::query_scalar(
            "SELECT id FROM labeler_identity WHERE labeler_id = $1 AND side = 'public'",
        )
        .bind(parent)
        .fetch_one(&pool)
        .await
        .unwrap(),
        "EU mods",
        "",
    )
    .await
    .unwrap();
    let profile = record(&pool, id, Collection::Profile).await.unwrap();
    assert_eq!(profile["displayName"], "EU mods");
    assert!(profile.get("description").is_none());
    // A second "on" finds the same twin; "off" retires it, keeping it.
    twin::disable(&pool, "operator", parent).await.unwrap();
    let again = twin::enable(&pool, "operator", parent, &settings(Vec::new()))
        .await
        .unwrap();
    assert_eq!(again, id);
    // A labels-only labeler, an Umbrae labeler and an unknown one get none.
    assert!(
        twin::enable(&pool, "operator", 999, &settings(Vec::new()))
            .await
            .is_err()
    );
    assert!(
        twin::enable(&pool, "operator", id, &settings(Vec::new()))
            .await
            .is_err()
    );
}

/// The hard rule at the store: a twin's label on an account or a public
/// record is refused and writes nothing; one on a hidden post is an Umbrae
/// record with `src` the public DID, and no `label` row exists (nothing for
/// subscribeLabels).
#[crate::testing::cairn_test]
async fn a_twins_labels_are_hidden_only_and_never_public(pool: PgPool) {
    let (_, id) = with_twin(&pool, Vec::new()).await;
    for uri in [
        AUTHOR.to_owned(),
        format!("at://{AUTHOR}/app.bsky.feed.post/3kabcdefghij2"),
    ] {
        let e = write(&pool, id, &uri, "spam-ish").await.unwrap_err();
        assert!(matches!(e, StoreError::TwinSubject), "{uri}: {e}");
    }
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM umbrae_record WHERE labeler_id = $1 AND collection = $2",
    )
    .bind(id)
    .bind(Collection::Label.nsid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 0);
    write(&pool, id, &group_post(), "spam-ish").await.unwrap();
    let v: Value = sqlx::query_scalar(
        "SELECT value FROM umbrae_record WHERE labeler_id = $1 AND collection = $2",
    )
    .bind(id)
    .bind(Collection::Label.nsid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(v["src"], L2_DID);
    assert_eq!(v["uri"], group_post());
    let public: i64 = sqlx::query_scalar("SELECT count(*) FROM label")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(public, 0);
    // A group post never goes in-space, and a takedown there is refused.
    let queued: i64 = sqlx::query_scalar("SELECT count(*) FROM umbrae_space_label")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(queued, 0);
    let e = write(&pool, id, &group_post(), "!takedown")
        .await
        .unwrap_err();
    assert!(matches!(e, StoreError::TakedownValue), "{e}");
}

/// A policy that fails Umbrae's check stops every write of the twin's,
/// labels included.
#[crate::testing::cairn_test]
async fn a_failing_policy_writes_nothing(pool: PgPool) {
    let (_, id) = with_twin(&pool, Vec::new()).await;
    sqlx::query("UPDATE labeler SET umbrae_twin_policy = $2 WHERE id = $1")
        .bind(id)
        .bind(twin::policy_for(&[]))
        .execute(&pool)
        .await
        .unwrap();
    let e = write(&pool, id, &group_post(), "spam-ish")
        .await
        .unwrap_err();
    assert!(matches!(e, StoreError::Policy(_)), "{e}");
}

/// In-space writes and the community's takedown only where a community is
/// listed for the twin: an open label on its post is queued for the post's
/// Umbrae, a restricted one is not, and its `!takedown` is taken there.
#[crate::testing::cairn_test]
async fn in_space_only_in_listed_communities(pool: PgPool) {
    let c = Community {
        app: APP.into(),
        key: KEY.into(),
    };
    let (_, id) = with_twin(&pool, vec![c]).await;
    write(&pool, id, &community_post(), "spam-ish")
        .await
        .unwrap();
    let wanted: Vec<bool> =
        sqlx::query_scalar("SELECT wanted FROM umbrae_space_label WHERE labeler_id = $1")
            .bind(id)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(wanted, [true]);
    write(&pool, id, &community_post(), "!takedown")
        .await
        .unwrap();
    // A group post still has no in-space home.
    write(&pool, id, &group_post(), "spam-ish").await.unwrap();
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM umbrae_space_label WHERE labeler_id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n, 2);
}

/// The rename changed no stored or wire spelling.
#[test]
fn the_kryphocron_twin_keeps_its_stored_names() {
    use crate::model::labeler::registry::Side;
    use crate::model::labels::identity::LabelerKind;
    assert_eq!(Side::Kryphocron.as_str(), "private");
    assert_eq!(Side::parse("private"), Some(Side::Kryphocron));
    assert_eq!(LabelerKind::Kryphocron.as_str(), "private");
}
