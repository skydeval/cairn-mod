//! In-space labels: which labels go into a community post's Umbrae, and the
//! outbox writer's safety rules against a fake session (the account's PDS
//! and the community's app): nothing is written without a session holding
//! the grant, or into an Umbrae whose app doesn't name the account; removal
//! deletes and nothing carries `neg`; a failure keeps the direct label and
//! stays retryable; only a community labeler's `!takedown` on its own
//! community's post is written.

use std::sync::Mutex;

use chrono::Utc;
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::community::{Community, policy_for};
use super::in_space::{self, CREATE_RECORD, DELETE_RECORD, GET_COMMUNITY, NO_SESSION, Session};
use super::records::Collection;
use super::store::{self, StoreError};
use crate::clients::http::Answer;
use crate::db::txn::OrderedTx;
use crate::verification::OAuthFail;

const ID: &str = "did:web:cairn.example:labeler:abcdefghijklmnopqrstuvwxyz";
const APP: &str = "did:web:prism.example#umbrae_app";
const KEY: &str = "art";
const AUTHOR: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
const WRITER: &str = "did:plc:labelwriterzaaaaaaaaaaaa";

fn community() -> Community {
    Community {
        app: APP.into(),
        key: KEY.into(),
    }
}

fn community_post(app: &str, key: &str, rkey: &str) -> String {
    let c = umbrae_lexicons::CommunityRef::new(app, key).unwrap();
    umbrae::space::community_space(AUTHOR, &c)
        .unwrap()
        .record(AUTHOR, umbrae_lexicons::POST, rkey)
        .unwrap()
        .to_string()
}

fn post() -> String {
    community_post(APP, KEY, "3kpostaaaaaa2")
}

fn group_post() -> String {
    umbrae_core::uri::SpaceRef::new(AUTHOR, umbrae_lexicons::SPACE_TYPE, "3kgroupaaaaa2")
        .unwrap()
        .record(AUTHOR, umbrae_lexicons::POST, "3kpostaaaaaa2")
        .unwrap()
        .to_string()
}

/// Only an unrestricted label on a post or repost in this labeler's own
/// community Umbrae has an in-space home: never an account, a public
/// record, a group post, or another community's (another key or app).
#[test]
fn only_this_communitys_posts_have_an_in_space_home() {
    let c = community();
    assert!(in_space::home(&post(), &c).is_some());
    let repost = {
        let r = umbrae_lexicons::CommunityRef::new(APP, KEY).unwrap();
        umbrae::space::community_space(AUTHOR, &r)
            .unwrap()
            .record(AUTHOR, umbrae_lexicons::REPOST, "3krepostaaaa2")
            .unwrap()
            .to_string()
    };
    assert!(in_space::home(&repost, &c).is_some());
    for other in [
        AUTHOR.to_owned(),
        format!("at://{AUTHOR}"),
        format!("at://{AUTHOR}/app.bsky.feed.post/3kabcdefghij2"),
        group_post(),
        community_post(APP, "music", "3kpostaaaaaa2"),
        community_post("did:web:other.example#umbrae_app", KEY, "3kpostaaaaaa2"),
    ] {
        assert!(in_space::home(&other, &c).is_none(), "{other}");
    }
}

/// The record cairn writes: the lexicon's fields, its subject in its own
/// Umbrae, never `neg`, `src` or `sig`, and Umbrae's check passes it.
#[test]
fn the_record_carries_no_negation() {
    let subject = umbrae_core::uri::SpaceRecordUri::parse(&post()).unwrap();
    let (at, v) =
        in_space::record(&subject, WRITER, "3kabcdefghij2", "spam", Utc::now(), None).unwrap();
    assert_eq!(at.author(), WRITER);
    assert_eq!(at.space(), subject.space());
    assert_eq!(v["$type"], umbrae_lexicons::SPACE_LABEL);
    assert_eq!(v["uri"], post());
    for k in ["neg", "src", "sig", "ver"] {
        assert!(v.get(k).is_none(), "{k}");
    }
}

/// The scope checks read a granted token, however it is spelled: the
/// grant cairn asks for, one with both actions, and `*` collections pass; no
/// grant, a single authority, the wrong type or only `create` fail.
#[test]
fn the_space_grant_is_read_from_the_token_answer() {
    use crate::ui::oauth::{
        GET_COMMUNITY_SCOPE, SPACE_LABEL_SCOPE, grants_get_community, grants_space_labels,
    };
    assert!(grants_space_labels(&format!("atproto {SPACE_LABEL_SCOPE}")));
    assert!(grants_space_labels(
        "atproto space:tools.umbrae.space?authority=*&collection=com.atproto.label.record&action=create&action=delete"
    ));
    assert!(grants_space_labels(
        "space:tools.umbrae.space?collection=*&authority=*"
    ));
    for no in [
        "atproto",
        "atproto transition:generic",
        "space:tools.umbrae.space?authority=did:plc:x&collection=com.atproto.label.record",
        "space:tools.umbrae.kryphocron?authority=*&collection=com.atproto.label.record",
        "space:tools.umbrae.space?authority=*&collection=tools.umbrae.post",
        "space:tools.umbrae.space?authority=*&collection=com.atproto.label.record&action=create",
    ] {
        assert!(!grants_space_labels(no), "{no}");
    }
    assert!(grants_get_community(GET_COMMUNITY_SCOPE));
    assert!(!grants_get_community("atproto"));
    assert!(!grants_get_community(
        "rpc:tools.umbrae.community.getCommunity?aud=did:web:x%23y"
    ));
}

async fn community_labeler(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO labeler (slug, display_name, kind, state, created_at, created_by, umbrae_id,
                              umbrae_community_app, umbrae_community_key, umbrae_policy)
         VALUES ('art', 'Art', 'labels_only', 'active', clock_timestamp(), 'operator', $1,
                 $2, $3, $4)
         RETURNING id",
    )
    .bind(ID)
    .bind(APP)
    .bind(KEY)
    .bind(policy_for(APP))
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn label(
    pool: &PgPool,
    labeler: i64,
    uri: &str,
    val: &str,
    neg: bool,
    audience: Option<&str>,
) -> Result<i64, StoreError> {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    let r = store::write_label(&mut tx, labeler, ID, uri, val, neg, Utc::now(), audience).await;
    if r.is_ok() {
        tx.commit().await.unwrap();
    }
    r
}

async fn direct_labels(pool: &PgPool, labeler: i64) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM umbrae_record WHERE labeler_id = $1 AND collection = $2
           AND value IS NOT NULL",
    )
    .bind(labeler)
    .bind(Collection::Label.nsid())
    .fetch_one(pool)
    .await
    .unwrap()
}

type Row = (bool, Option<String>, Option<String>, i32, Option<String>);

async fn row(pool: &PgPool, labeler: i64, val: &str) -> Option<Row> {
    sqlx::query_as(
        "SELECT wanted, record_uri, writer, attempts, last_error FROM umbrae_space_label
         WHERE labeler_id = $1 AND val = $2",
    )
    .bind(labeler)
    .bind(val)
    .fetch_optional(pool)
    .await
    .unwrap()
}

/// A fake session: who it is for (none: not signed in), what the app names
/// as the labeler, and what the PDS answers; every call recorded.
#[derive(Default)]
struct Fake {
    writer: Option<String>,
    named: Option<String>,
    pds_status: u16,
    /// The PDS does the write, and its answer is lost.
    lost: bool,
    calls: Mutex<Vec<(String, Value)>>,
}

fn answer(status: u16, body: &Value) -> Answer {
    Answer {
        status,
        headers: reqwest::header::HeaderMap::new(),
        body: serde_json::to_vec(body).unwrap(),
    }
}

impl Fake {
    fn signed_in(named: Option<&str>) -> Self {
        Self {
            writer: Some(WRITER.into()),
            named: named.map(Into::into),
            pds_status: 200,
            ..Self::default()
        }
    }

    fn calls(&self) -> Vec<(String, Value)> {
        self.calls.lock().unwrap().clone()
    }

    fn space_calls(&self) -> Vec<(String, Value)> {
        self.calls()
            .into_iter()
            .filter(|(n, _)| n.starts_with("com.atproto.space."))
            .collect()
    }
}

impl Session for Fake {
    fn writer(&self, _: i64) -> Option<String> {
        self.writer.clone()
    }

    fn post<'a>(
        &'a self,
        _: i64,
        nsid: &'a str,
        body: &'a Value,
    ) -> BoxFuture<'a, Result<Answer, OAuthFail>> {
        Box::pin(async move {
            self.calls
                .lock()
                .unwrap()
                .push((nsid.to_owned(), body.clone()));
            if self.writer.is_none() {
                return Err(OAuthFail::Closed("not signed in".into()));
            }
            if self.lost {
                return Err(OAuthFail::Unanswered("timed out".into()));
            }
            if self.pds_status != 200 {
                return Ok(answer(
                    self.pds_status,
                    &json!({"error": "InternalServerError"}),
                ));
            }
            let uri = format!(
                "{}/{}/{}/{}",
                body["space"].as_str().unwrap_or_default(),
                body["repo"].as_str().unwrap_or_default(),
                body["collection"].as_str().unwrap_or_default(),
                body["rkey"].as_str().unwrap_or_default()
            );
            Ok(answer(200, &json!({"uri": uri, "cid": "bafyfake"})))
        })
    }

    fn get<'a>(
        &'a self,
        _: i64,
        nsid: &'a str,
        query: &'a [(&'a str, &'a str)],
        proxy: &'a str,
    ) -> BoxFuture<'a, Result<Answer, OAuthFail>> {
        Box::pin(async move {
            self.calls
                .lock()
                .unwrap()
                .push((nsid.to_owned(), json!({"query": query, "proxy": proxy})));
            let mut v = json!({"community": {"app": APP, "key": KEY}, "name": "Art",
                               "joinMode": "invite", "listed": true,
                               "appClientId": "https://prism.example/client-metadata.json",
                               "viewer": {"state": "none", "moderator": false}});
            if let Some(n) = &self.named {
                v["labeler"] = json!(n);
            }
            Ok(answer(200, &v))
        })
    }
}

/// A community labeler's label on a community post goes to the outbox; a
/// restricted one, or one on a group post, doesn't. With nobody signed in,
/// nothing is written in-space, the direct label stands, and the failure
/// is kept for the Overview.
#[crate::testing::cairn_test]
async fn no_session_writes_nothing_in_space(pool: PgPool) {
    let l = community_labeler(&pool).await;
    label(&pool, l, &post(), "spam", false, None).await.unwrap();
    label(&pool, l, &group_post(), "rude", false, None)
        .await
        .unwrap();
    assert!(
        row(&pool, l, "rude").await.is_none(),
        "a group post stays in the labeler Umbrae"
    );
    assert_eq!(direct_labels(&pool, l).await, 2);

    let fake = Fake::default();
    let w = in_space::Worker::new(pool.clone());
    assert_eq!(w.run_once(&fake).await.unwrap(), 0);
    assert!(fake.calls().is_empty(), "no call at all without a session");
    let (wanted, uri, _, attempts, why) = row(&pool, l, "spam").await.unwrap();
    assert!(wanted && uri.is_none());
    assert_eq!(attempts, 1);
    assert_eq!(why.as_deref(), Some(NO_SESSION));
    assert_eq!(direct_labels(&pool, l).await, 2, "the direct labels stand");
    let s = in_space::summary(&mut pool.acquire().await.unwrap(), l)
        .await
        .unwrap();
    assert_eq!((s.written, s.waiting), (0, 1));
}

/// The app is asked first, through the account's PDS at the community's
/// app; while it doesn't name the account as the community's labeler,
/// nothing is written into the Umbrae.
#[crate::testing::cairn_test]
async fn nothing_is_written_where_the_app_does_not_name_the_account(pool: PgPool) {
    let l = community_labeler(&pool).await;
    label(&pool, l, &post(), "spam", false, None).await.unwrap();
    let fake = Fake::signed_in(Some("did:plc:someoneelsezaaaaaaaaaaaa"));
    let w = in_space::Worker::new(pool.clone());
    assert_eq!(w.run_once(&fake).await.unwrap(), 0);
    let calls = fake.calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(calls[0].0, GET_COMMUNITY);
    assert_eq!(calls[0].1["proxy"], APP);
    assert!(fake.space_calls().is_empty());
    let (_, uri, _, _, why) = row(&pool, l, "spam").await.unwrap();
    assert!(uri.is_none());
    assert!(why.unwrap().contains("does not name"));
}

/// Signed in and named: the label is created in the post's own Umbrae, as
/// the account, with no `neg`; the record's URI and CID are kept. Removing
/// it deletes that record (no negation is ever written in-space), and a
/// restricted re-apply removes the open copy too. A failing PDS leaves the
/// row waiting, with its reason, and the direct label intact.
#[crate::testing::cairn_test]
async fn labels_are_created_then_deleted_never_negated(pool: PgPool) {
    let l = community_labeler(&pool).await;
    label(&pool, l, &post(), "spam", false, None).await.unwrap();
    let fake = Fake::signed_in(Some(WRITER));
    let w = in_space::Worker::new(pool.clone());
    assert_eq!(w.run_once(&fake).await.unwrap(), 1);
    let creates = fake.space_calls();
    assert_eq!(creates.len(), 1);
    let (nsid, body) = &creates[0];
    assert_eq!(nsid, CREATE_RECORD);
    assert_eq!(body["repo"], WRITER);
    assert_eq!(body["collection"], umbrae_lexicons::SPACE_LABEL);
    let subject = umbrae_core::uri::SpaceRecordUri::parse(&post()).unwrap();
    assert_eq!(body["space"], subject.space().to_string());
    assert_eq!(body["record"]["uri"], post());
    assert_eq!(body["record"]["val"], "spam");
    assert!(body["record"].get("neg").is_none());
    let (_, uri, by, _, _) = row(&pool, l, "spam").await.unwrap();
    assert!(uri.is_some());
    assert_eq!(by.as_deref(), Some(WRITER));
    // Nothing more to do.
    assert_eq!(w.run_once(&fake).await.unwrap(), 0);
    assert_eq!(fake.space_calls().len(), 1);

    // The negation deletes the record it wrote.
    label(&pool, l, &post(), "spam", true, None).await.unwrap();
    assert_eq!(w.run_once(&fake).await.unwrap(), 1);
    let calls = fake.space_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].0, DELETE_RECORD);
    assert_eq!(calls[1].1["repo"], WRITER);
    assert_eq!(calls[1].1["collection"], umbrae_lexicons::SPACE_LABEL);
    assert_eq!(calls[1].1["rkey"], body["rkey"]);
    let (wanted, uri, _, _, _) = row(&pool, l, "spam").await.unwrap();
    assert!(!wanted && uri.is_none());
    assert!(
        fake.space_calls()
            .iter()
            .all(|(_, b)| b["record"].get("neg").is_none()),
        "no negation in-space"
    );

    // A restricted label is never written in-space, and replaces the open
    // one there.
    label(&pool, l, &post(), "rude", false, None).await.unwrap();
    assert_eq!(w.run_once(&fake).await.unwrap(), 1);
    let members: std::collections::BTreeSet<String> = [AUTHOR.to_owned()].into_iter().collect();
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    let audience = store::save_audience(&mut tx, l, ID, None, Some("mods"), &members, Utc::now())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    label(&pool, l, &post(), "rude", false, Some(&audience))
        .await
        .unwrap();
    let before = fake.space_calls().len();
    assert_eq!(w.run_once(&fake).await.unwrap(), 1);
    let calls = fake.space_calls();
    assert_eq!(calls.len(), before + 1);
    assert_eq!(calls[before].0, DELETE_RECORD);

    // A failing PDS: waiting, with its reason; the direct label stands.
    let failing = Fake {
        pds_status: 500,
        ..Fake::signed_in(Some(WRITER))
    };
    label(&pool, l, &post(), "lewd", false, None).await.unwrap();
    let direct = direct_labels(&pool, l).await;
    assert_eq!(w.run_once(&failing).await.unwrap(), 0);
    let (wanted, uri, _, attempts, why) = row(&pool, l, "lewd").await.unwrap();
    // It may have been written all the same: the record is kept to delete.
    assert!(wanted && uri.is_some());
    assert_eq!(attempts, 1);
    let sum = in_space::summary(&mut pool.acquire().await.unwrap(), l)
        .await
        .unwrap();
    assert_eq!(sum.waiting, 1);
    assert!(why.unwrap().contains("500"));
    assert_eq!(direct_labels(&pool, l).await, direct);
    // Retried: the Overview's retry makes it due, and it is written.
    in_space::retry_now(&pool, l).await.unwrap();
    assert_eq!(w.run_once(&fake).await.unwrap(), 1);
    assert!(row(&pool, l, "lewd").await.unwrap().1.is_some());
}

/// A create whose answer never comes may have been written: the next pass
/// deletes that very record before it writes another, or only deletes it
/// when the label is gone. A refused create leaves nothing to delete.
#[crate::testing::cairn_test]
async fn a_create_with_no_answer_leaves_no_copy_behind(pool: PgPool) {
    let l = community_labeler(&pool).await;
    let lost = || Fake {
        lost: true,
        ..Fake::signed_in(Some(WRITER))
    };
    let w = in_space::Worker::new(pool.clone());
    label(&pool, l, &post(), "spam", false, None).await.unwrap();
    label(&pool, l, &post(), "rude", false, None).await.unwrap();
    let first = lost();
    assert_eq!(w.run_once(&first).await.unwrap(), 0);
    let sent = first.space_calls();
    assert_eq!(sent.len(), 2);
    let rkey_of = |val: &str| {
        sent.iter()
            .find(|(_, b)| b["record"]["val"] == val)
            .unwrap()
            .1["rkey"]
            .clone()
    };
    // Gone meanwhile: only deleted. Still wanted: deleted, then written.
    label(&pool, l, &post(), "rude", true, None).await.unwrap();
    in_space::retry_now(&pool, l).await.unwrap();
    let ok = Fake::signed_in(Some(WRITER));
    assert_eq!(w.run_once(&ok).await.unwrap(), 2);
    let calls = ok.space_calls();
    assert_eq!(calls.len(), 3);
    let deleted: Vec<&Value> = calls
        .iter()
        .filter(|(n, _)| n == DELETE_RECORD)
        .map(|(_, b)| &b["rkey"])
        .collect();
    assert_eq!(deleted.len(), 2);
    assert!(deleted.contains(&&rkey_of("spam")) && deleted.contains(&&rkey_of("rude")));
    let at = |n: &str, rkey: Option<&Value>| {
        calls
            .iter()
            .position(|(c, b)| c == n && rkey.is_none_or(|r| b["rkey"] == *r))
            .unwrap()
    };
    assert!(at(DELETE_RECORD, Some(&rkey_of("spam"))) < at(CREATE_RECORD, None));
    assert_eq!(w.run_once(&ok).await.unwrap(), 0, "settled");

    let refusing = Fake {
        pds_status: 400,
        ..Fake::signed_in(Some(WRITER))
    };
    label(&pool, l, &post(), "lewd", false, None).await.unwrap();
    assert_eq!(w.run_once(&refusing).await.unwrap(), 0);
    let (wanted, uri, by, attempts, _) = row(&pool, l, "lewd").await.unwrap();
    assert!(wanted && uri.is_none() && by.is_none());
    assert_eq!(attempts, 1);
}

/// A community labeler's `!takedown` on its community's post is written
/// (to its records and the outbox); on a group post, or restricted, it is
/// refused; a labeler serving no community takes nothing down.
#[crate::testing::cairn_test]
async fn only_a_community_takedown_of_its_own_post_is_written(pool: PgPool) {
    let l = community_labeler(&pool).await;
    label(&pool, l, &post(), "!takedown", false, None)
        .await
        .unwrap();
    assert!(row(&pool, l, "!takedown").await.unwrap().0);
    for uri in [group_post(), community_post(APP, "music", "3kpostaaaaaa2")] {
        assert!(matches!(
            label(&pool, l, &uri, "!takedown", false, None).await,
            Err(StoreError::TakedownValue)
        ));
    }
    assert!(matches!(
        label(&pool, l, &post(), "!suspend", false, None).await,
        Err(StoreError::TakedownValue)
    ));
    let plain: i64 = sqlx::query_scalar(
        "INSERT INTO labeler (slug, display_name, kind, state, created_at, created_by, umbrae_id)
         VALUES ('plain', 'Plain', 'labels_only', 'active', clock_timestamp(), 'operator',
                 'did:web:cairn.example:labeler:bcdefghijklmnopqrstuvwxyza')
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    assert!(matches!(
        store::write_label(
            &mut tx,
            plain,
            "did:web:cairn.example:labeler:bcdefghijklmnopqrstuvwxyza",
            &post(),
            "!takedown",
            false,
            Utc::now(),
            None
        )
        .await,
        Err(StoreError::TakedownValue)
    ));
    let _ = tx.rollback().await;
}

/// A delete needs the session alone: the copy goes even when the community's
/// app no longer names the account, and without asking it.
#[crate::testing::cairn_test]
async fn a_label_is_removed_where_the_app_no_longer_names_the_account(pool: PgPool) {
    let l = community_labeler(&pool).await;
    label(&pool, l, &post(), "spam", false, None).await.unwrap();
    let w = in_space::Worker::new(pool.clone());
    assert_eq!(w.run_once(&Fake::signed_in(Some(WRITER))).await.unwrap(), 1);
    label(&pool, l, &post(), "spam", true, None).await.unwrap();
    // Signed out, the reason is kept.
    assert_eq!(w.run_once(&Fake::default()).await.unwrap(), 0);
    let (_, uri, _, _, why) = row(&pool, l, "spam").await.unwrap();
    assert!(uri.is_some());
    assert_eq!(why.as_deref(), Some(NO_SESSION));
    in_space::retry_now(&pool, l).await.unwrap();
    let unnamed = Fake::signed_in(None);
    assert_eq!(w.run_once(&unnamed).await.unwrap(), 1);
    let calls = unnamed.calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(calls[0].0, DELETE_RECORD);
    assert!(row(&pool, l, "spam").await.unwrap().1.is_none());
}
