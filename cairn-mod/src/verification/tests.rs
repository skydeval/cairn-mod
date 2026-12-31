//! The verifier against the stubs: both write paths (the entryway login
//! among them), the "already verified" skip, the listener and the
//! reconcile.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use sqlx::PgPool;

use super::record::{COLLECTION, Fields};
use super::write::GrantInput;
use super::*;
use crate::auth::key::SigningKey;
use crate::auth::outbound::ServiceSigner;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::config::{Did, NormalizedUrl};
use crate::stubs::Ctl;
use crate::testing::identity::Identity;
use crate::testing::{Reply, StubServer};

/// cairn's DID (the trust link's issuer).
pub(crate) const CAIRN: &str = "did:web:mod.example";
/// The member acting.
pub(crate) const MEMBER: &str = "did:plc:verifymemberzaaaaaaaaaaa";

/// A loopback client.
pub(crate) fn http() -> HttpClient {
    HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    })
}

/// Profiles from a fixed map.
#[derive(Debug, Clone, Default)]
pub(crate) struct Fixed(pub(crate) Arc<std::sync::Mutex<HashMap<String, Profile>>>);

impl Fixed {
    pub(crate) fn set(&self, did: &str, handle: &str, name: &str) {
        self.0.lock().unwrap().insert(
            did.to_owned(),
            Profile {
                handle: Some(handle.to_owned()),
                display_name: name.to_owned(),
            },
        );
    }
}

impl Profiles for Fixed {
    fn current<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Option<Profile>> {
        let p = self.0.lock().unwrap().get(did).cloned();
        Box::pin(async move { p })
    }
}

/// A `[verification]` for `did` logging in at `login_url`.
pub(crate) fn config(did: &str, login_url: &str) -> VerificationConfig {
    VerificationConfig {
        did: Did::parse(did).unwrap(),
        login_url: NormalizedUrl::parse(login_url).unwrap(),
        password_file: None,
        issuers_to_index: Vec::new(),
        jetstream_url: None,
        publish_to_prism: true,
    }
}

/// A DID document naming `pds` as `#atproto_pds` (none when `None`).
pub(crate) fn doc(did: &str, pds: Option<&str>) -> Value {
    let service: Vec<Value> = pds
        .map(|p| {
            json!({"id": "#atproto_pds", "type": "AtprotoPersonalDataServer",
                         "serviceEndpoint": p})
        })
        .into_iter()
        .collect();
    json!({"id": did, "alsoKnownAs": ["at://verifier.test"], "verificationMethod": [],
           "service": service})
}

/// A PDS stub: its control and its base URL.
pub(crate) async fn pds() -> (Ctl, String) {
    let ctl = Ctl::new(crate::stubs::pds::initial());
    let (addr, _) = crate::stubs::spawn(
        crate::stubs::pds::router(ctl.clone()),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await;
    (ctl, format!("http://{addr}"))
}

fn locus_key() -> SigningKey {
    SigningKey::from_bytes([0x77; 32])
}

/// cairn's trust link, with its Locus key.
pub(crate) fn trust() -> TrustLink {
    TrustLink::from(ServiceSigner::new(
        CAIRN,
        Arc::new(SigningKey::from_bytes([0x42; 32])),
        Arc::new(crate::clock::SystemClock),
    ))
    .with_pinned(
        CAIRN,
        Arc::new(locus_key()),
        Arc::new(crate::clock::SystemClock),
    )
}

/// A Locus (the PDS stub) that manages `did` for cairn and writes its
/// verification records.
pub(crate) fn locus_manages(ctl: &Ctl, did: &str, password: Option<&str>) {
    ctl.update(|s| {
        s["accountCtl"] = json!({"trusted": [CAIRN], "pinnedKey": locus_key().did_key(),
                                 "verificationWrites": true, "verifiers": [did]});
        s["accounts"][did] = json!({"handle": "verifier.test", "managed": true, "active": true,
                                    "password": password});
    });
}

pub(crate) fn verifier(
    pool: &PgPool,
    id: &Identity,
    config: VerificationConfig,
    trust: Option<TrustLink>,
    password: Option<&str>,
    profiles: Arc<dyn Profiles>,
) -> Arc<Verifier> {
    Arc::new(Verifier::new(
        pool.clone(),
        config,
        http(),
        id.resolver.clone(),
        trust,
        password.map(|p| Zeroizing::new(p.to_owned())),
        profiles,
    ))
}

fn item(subject: &str, handle: &str) -> GrantInput {
    GrantInput {
        subject: subject.to_owned(),
        handle: handle.to_owned(),
        display_name: "Someone".to_owned(),
        created_at: None,
    }
}

fn paths(ctl: &Ctl, path: &str) -> usize {
    ctl.log().iter().filter(|l| l["path"] == path).count()
}

const CREATE_RECORD: &str = "/xrpc/com.atproto.repo.createRecord";
const DELETE_RECORD: &str = "/xrpc/com.atproto.repo.deleteRecord";
const CREATE_SESSION: &str = "/xrpc/com.atproto.server.createSession";
const REFRESH_SESSION: &str = "/xrpc/com.atproto.server.refreshSession";

async fn rows(pool: &PgPool) -> Vec<store::Row> {
    store::list(
        pool,
        &store::Filter {
            limit: 100,
            ascending: true,
            ..store::Filter::default()
        },
    )
    .await
    .unwrap()
    .0
}

/// An entryway login: `login_url` a login service that answers only the
/// session calls, the DID document naming a second stub as the PDS. The
/// login and the refresh go to the login service, the record writes to the
/// PDS; a trailing slash on `login_url` changes nothing; a document naming
/// no PDS is `503 VerifierUnavailable` with nothing sent anywhere; and a
/// document changed to name a third stub is followed at the next login.
#[crate::testing::cairn_test]
async fn the_entryway_logs_in_and_the_documents_pds_takes_the_writes(pool: PgPool) {
    let did = crate::testing::plc("entryverifier");
    let id = Identity::start().await;
    let login = StubServer::start().await;
    login.script(
        "POST",
        CREATE_SESSION,
        [Reply::json(
            200,
            &json!({"did": did, "handle": "verifier.test", "accessJwt": "entry-access-1",
                    "refreshJwt": "entry-refresh-1"}),
        )],
    );
    login.script(
        "POST",
        REFRESH_SESSION,
        [Reply::json(
            200,
            &json!({"did": did, "accessJwt": "entry-access-2", "refreshJwt": "entry-refresh-2"}),
        )],
    );
    // The PDS takes only the refreshed token: the first write is refused
    // as expired, so the refresh is exercised too.
    let (b, b_url) = pds().await;
    b.update(|s| s["accessTokens"] = json!({"entry-access-2": did}));
    id.answer(&did, [Reply::json(200, &doc(&did, Some(&b_url)))]);
    let profiles = Arc::new(Fixed::default());
    let v = verifier(
        &pool,
        &id,
        config(&did, &format!("{}/", login.url())),
        None,
        Some("app-pass"),
        profiles.clone(),
    );
    let subject = crate::testing::plc("entrysubject");
    let done = v
        .grant(MEMBER, 1, &[item(&subject, "s.test")])
        .await
        .unwrap();
    assert_eq!(done.granted.len(), 1, "{:?}", done.failed);
    let uri = done.granted[0].uri.clone();
    assert!(b.state()["records"][&uri].is_object(), "written at the PDS");
    assert_eq!(login.requests_to(CREATE_SESSION).len(), 1);
    assert_eq!(
        login.requests_to(REFRESH_SESSION).len(),
        1,
        "the refresh at the login service"
    );
    assert_eq!(paths(&b, CREATE_SESSION), 0, "no login at the PDS");
    assert!(
        login.requests_to(CREATE_RECORD).is_empty(),
        "no write at the login service"
    );
    let body: Value = serde_json::from_slice(&login.requests_to(CREATE_SESSION)[0].body).unwrap();
    assert_eq!(body["identifier"], did, "the verifier logs in by its DID");

    // The revoke's delete goes to the PDS too.
    let r = v
        .revoke(MEMBER, 1, std::slice::from_ref(&uri), Some("test"))
        .await
        .unwrap();
    assert_eq!(r.revoked, vec![uri.clone()], "{:?}", r.failed);
    assert_eq!(paths(&b, DELETE_RECORD), 1);
    assert!(b.state()["records"].get(&uri).is_none());
    let row = store::by_uri(&pool, &uri).await.unwrap().unwrap();
    assert_eq!(row.revoked_by.as_deref(), Some(MEMBER));
    assert_eq!(row.revoke_reason.as_deref(), Some("test"));

    // A document naming no PDS: 503, nothing sent to either stub.
    id.answer(&did, [Reply::json(200, &doc(&did, None))]);
    let fresh = verifier(
        &pool,
        &id,
        config(&did, &login.url()),
        None,
        Some("app-pass"),
        profiles.clone(),
    );
    let (before_login, before_pds) = (login.requests().len(), b.log().len());
    let e = fresh
        .grant(
            MEMBER,
            1,
            &[item(&crate::testing::plc("entrysubject2"), "t.test")],
        )
        .await
        .unwrap_err();
    assert!(matches!(e, write::CallError::Unavailable(_)), "{e:?}");
    assert_eq!(e.to_xrpc().status().as_u16(), 503);
    assert_eq!(e.to_xrpc().body().error, UNAVAILABLE);
    assert_eq!(
        login.requests().len(),
        before_login,
        "nothing sent to the login service"
    );
    assert_eq!(b.log().len(), before_pds, "nothing sent to the PDS");
    assert!(fresh.check_document().await.is_err(), "the banner's reason");

    // The document now names a third stub: once the session is refused and
    // its refresh fails, the next login's writes go there.
    let (c, c_url) = pds().await;
    c.update(|s| s["accessTokens"] = json!({"entry-access-1": did}));
    id.answer(&did, [Reply::json(200, &doc(&did, Some(&c_url)))]);
    b.update(|s| s["accessTokens"] = json!({}));
    login.script(
        "POST",
        REFRESH_SESSION,
        [Reply::xrpc_error(400, "ExpiredToken", "expired")],
    );
    let done = v
        .grant(
            MEMBER,
            1,
            &[item(&crate::testing::plc("entrysubject3"), "u.test")],
        )
        .await
        .unwrap();
    assert_eq!(done.granted.len(), 1, "{:?}", done.failed);
    assert!(
        c.state()["records"][&done.granted[0].uri].is_object(),
        "written at the third stub"
    );
    assert_eq!(
        login.requests_to(CREATE_SESSION).len(),
        2,
        "logged in again"
    );
}

/// Two grants through the managed path get two records at two TID rkeys;
/// a grant retried after a lost answer (the same rkey written again) is
/// done once; revoking one leaves the other. Each write is in the ledger
/// with its rkey.
#[crate::testing::cairn_test]
async fn the_managed_path_writes_each_grant_at_its_own_key(pool: PgPool) {
    let did = crate::testing::plc("managedverifier");
    let id = Identity::start().await;
    let (a, a_url) = pds().await;
    locus_manages(&a, &did, None);
    id.answer(&did, [Reply::json(200, &doc(&did, Some(&a_url)))]);
    let v = verifier(
        &pool,
        &id,
        config(&did, &a_url),
        Some(trust()),
        None,
        Arc::new(Fixed::default()),
    );
    let (s1, s2) = (
        crate::testing::plc("managedsub1"),
        crate::testing::plc("managedsub2"),
    );
    let done = v
        .grant(MEMBER, 1, &[item(&s1, "one.test"), item(&s2, "two.test")])
        .await
        .unwrap();
    assert_eq!(done.granted.len(), 2, "{:?}", done.failed);
    let (u1, u2) = (done.granted[0].uri.clone(), done.granted[1].uri.clone());
    assert_ne!(u1, u2);
    for u in [&u1, &u2] {
        let rkey = u.rsplit('/').next().unwrap();
        assert!(crate::stubs::pds::locus::is_tid(rkey), "{u}");
        assert!(a.state()["records"][u].is_object(), "{u}");
    }
    assert_eq!(paths(&a, CREATE_RECORD), 0, "no password write");
    let keyed: i64 = sqlx::query_scalar(
        "SELECT count(DISTINCT rkey) FROM labeler_write_pending WHERE collection = $1",
    )
    .bind(COLLECTION)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(keyed, 2, "the ledger tells the two writes apart");

    // A retried grant after a lost answer: the record is already there and
    // is ours, so it is done, once.
    let rkey = record::next_tid();
    let fields = Fields {
        subject: crate::testing::plc("managedsub3"),
        handle: "three.test".into(),
        display_name: "Three".into(),
        created_at: "2026-11-23T00:00:00.000Z".into(),
        badge: None,
    };
    let first = v.grant_at(MEMBER, 1, &rkey, &fields).await.unwrap();
    let again = v.grant_at(MEMBER, 1, &rkey, &fields).await.unwrap();
    assert_eq!(first.uri, again.uri);
    assert_eq!(first.cid, again.cid);
    let held = rows(&pool).await;
    assert_eq!(held.iter().filter(|r| r.uri == first.uri).count(), 1);
    // Another value at that key is not ours.
    let other = Fields {
        handle: "other.test".into(),
        ..fields.clone()
    };
    let refused = v.grant_at(MEMBER, 1, &rkey, &other).await.unwrap_err();
    assert!(refused.contains(write::ALREADY_EXISTS), "{refused}");

    // Revoking one leaves the other.
    let r = v
        .revoke(MEMBER, 1, std::slice::from_ref(&u1), None)
        .await
        .unwrap();
    assert_eq!(r.revoked, vec![u1.clone()], "{:?}", r.failed);
    assert!(a.state()["records"].get(&u1).is_none());
    assert!(a.state()["records"][&u2].is_object());
    let route = store::state(&pool, store::ROUTE_KEY)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(route["route"], "locus");
    // Ozone's per-item refusals.
    let r = v
        .revoke(
            MEMBER,
            1,
            &[
                format!("at://{did}/app.bsky.feed.post/3k"),
                format!("at://{s1}/{COLLECTION}/3k"),
            ],
            None,
        )
        .await
        .unwrap();
    assert_eq!(r.failed[0].1, "Only verification records can be revoked");
    assert!(
        r.failed[1]
            .1
            .starts_with("Cannot revoke verification record")
    );
}

/// The managed path falls back to the app password on `KeyNotPinned` (not
/// remembered) and on `CollectionNotAllowed` (remembered, so the next write
/// goes straight to the password); with no password either, `503`.
#[crate::testing::cairn_test]
async fn the_managed_path_falls_back_to_the_password(pool: PgPool) {
    let did = crate::testing::plc("fallbackverifier");
    let id = Identity::start().await;
    let (a, a_url) = pds().await;
    locus_manages(&a, &did, Some("app-pass"));
    id.answer(&did, [Reply::json(200, &doc(&did, Some(&a_url)))]);
    let v = verifier(
        &pool,
        &id,
        config(&did, &a_url),
        Some(trust()),
        Some("app-pass"),
        Arc::new(Fixed::default()),
    );
    // Not pinned.
    a.update(|s| {
        if let Some(o) = s["accountCtl"].as_object_mut() {
            o.remove("pinnedKey");
        }
    });
    let done = v
        .grant(
            MEMBER,
            1,
            &[item(&crate::testing::plc("fallbacksub1"), "a.test")],
        )
        .await
        .unwrap();
    assert_eq!(done.granted.len(), 1, "{:?}", done.failed);
    assert_eq!(paths(&a, CREATE_RECORD), 1, "written with the password");
    assert!(
        store::state(&pool, store::ROUTE_KEY)
            .await
            .unwrap()
            .is_none(),
        "KeyNotPinned is never remembered"
    );

    // Pinned, but this Locus does not write verification records.
    locus_manages(&a, &did, Some("app-pass"));
    a.update(|s| s["accountCtl"]["verificationWrites"] = json!(false));
    let fresh = verifier(
        &pool,
        &id,
        config(&did, &a_url),
        Some(trust()),
        Some("app-pass"),
        Arc::new(Fixed::default()),
    );
    let done = fresh
        .grant(
            MEMBER,
            1,
            &[item(&crate::testing::plc("fallbacksub2"), "b.test")],
        )
        .await
        .unwrap();
    assert_eq!(done.granted.len(), 1, "{:?}", done.failed);
    assert_eq!(paths(&a, CREATE_RECORD), 2);
    let route = store::state(&pool, store::ROUTE_KEY)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(route["route"], "password", "{route}");
    let puts = paths(&a, "/xrpc/app.nearhorizon.locus.putLabelerRecord");
    let done = fresh
        .grant(
            MEMBER,
            1,
            &[item(&crate::testing::plc("fallbacksub3"), "c.test")],
        )
        .await
        .unwrap();
    assert_eq!(done.granted.len(), 1);
    assert_eq!(
        paths(&a, "/xrpc/app.nearhorizon.locus.putLabelerRecord"),
        puts,
        "the remembered answer skips the trust link"
    );

    // No password and the trust link closed: nothing written, 503.
    let none = verifier(
        &pool,
        &id,
        config(&did, &a_url),
        Some(trust()),
        None,
        Arc::new(Fixed::default()),
    );
    let e = none
        .grant(
            MEMBER,
            1,
            &[item(&crate::testing::plc("fallbacksub4"), "d.test")],
        )
        .await
        .unwrap_err();
    assert!(matches!(e, write::CallError::Unavailable(_)), "{e:?}");
}

/// A subject already verified in cairn's table (unrevoked, naming its
/// current handle and display name) is skipped with nothing written; once
/// its profile changes it is granted again; `handle.invalid` is refused.
#[crate::testing::cairn_test]
async fn a_subject_already_verified_here_is_skipped(pool: PgPool) {
    let did = crate::testing::plc("skipverifier");
    let id = Identity::start().await;
    let (a, a_url) = pds().await;
    a.update(|s| {
        s["accounts"][did.as_str()] = json!({"handle": "verifier.test", "password": "app-pass"});
    });
    id.answer(&did, [Reply::json(200, &doc(&did, Some(&a_url)))]);
    let profiles = Arc::new(Fixed::default());
    let subject = crate::testing::plc("skipsubject");
    profiles.set(&subject, "s.test", "Someone");
    let v = verifier(
        &pool,
        &id,
        config(&did, &a_url),
        None,
        Some("app-pass"),
        profiles.clone(),
    );
    let done = v
        .grant(MEMBER, 1, &[item(&subject, "s.test")])
        .await
        .unwrap();
    assert_eq!(done.granted.len(), 1, "{:?}", done.failed);
    let again = v
        .grant(MEMBER, 1, &[item(&subject, "s.test")])
        .await
        .unwrap();
    assert!(again.granted.is_empty() && again.failed.is_empty());
    assert_eq!(again.skipped, vec![subject.clone()]);
    assert_eq!(paths(&a, CREATE_RECORD), 1, "nothing written");
    profiles.set(&subject, "renamed.test", "Someone");
    let renamed = v
        .grant(MEMBER, 1, &[item(&subject, "renamed.test")])
        .await
        .unwrap();
    assert_eq!(renamed.granted.len(), 1);
    let bad = v
        .grant(
            MEMBER,
            1,
            &[item(&crate::testing::plc("skipsubject2"), "handle.invalid")],
        )
        .await
        .unwrap();
    assert_eq!(bad.failed[0].1, "Cannot verify with invalid handle");
    // Each grant has its audit row on the acting labeler's chain.
    let audits: i64 =
        sqlx::query_scalar("SELECT count(*) FROM config_change WHERE kind = $1 AND labeler_id = 1")
            .bind(store::GRANTED)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(audits, 2);
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

/// `[verification]`: off without `did` and `login_url`; one without the
/// other, or a bad value, fails the load; a trailing slash on `login_url`
/// is dropped.
#[test]
fn the_section_takes_did_and_login_url_together() {
    let load = |section: &str| {
        let text = format!(
            "[service]\ndid = \"did:web:mod.example\"\npublic_url = \"https://mod.example\"\n{}\n\
             [prism]\ndid = \"did:web:prism.example\"\n[ui]\noauth_key_path = \"/k\"\n{section}\n",
            crate::testing::KRYPHOCRON_LABELER_TOML
        );
        crate::config::load(&text, &|n| {
            (n == "CAIRN_DATABASE_URL").then(|| "postgres://u@h/d".to_owned())
        })
    };
    assert_eq!(load("").unwrap().config.verification, None);
    let did = "did:plc:sectionverifierzaaaaaaa";
    let ok = load(&format!(
        "[verification]\ndid = \"{did}\"\nlogin_url = \"https://bsky.social/\"\n\
         issuers_to_index = [\"{did}\"]\njetstream_url = \"wss://jet.example/subscribe\"\n"
    ))
    .unwrap()
    .config
    .verification
    .unwrap();
    assert_eq!(ok.login_url.as_str(), "https://bsky.social");
    assert!(!ok.every_issuer());
    for bad in [
        format!("[verification]\ndid = \"{did}\"\n"),
        "[verification]\nlogin_url = \"https://bsky.social\"\n".to_owned(),
        format!("[verification]\ndid = \"{did}\"\nlogin_url = \"http://bsky.social\"\n"),
        format!(
            "[verification]\ndid = \"{did}\"\nlogin_url = \"https://bsky.social\"\nissuers_to_index = [\"x\"]\n"
        ),
        "[verification]\ndid = \"nope\"\nlogin_url = \"https://bsky.social\"\n".to_owned(),
    ] {
        assert!(load(&bad).is_err(), "{bad}");
    }
}

async fn until<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..100 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out: {what}");
}

fn create_frame(issuer: &str, rkey: &str, t: i64, subject: &str) -> Value {
    json!({"did": issuer, "time_us": t, "kind": "commit",
           "commit": {"rev": "3k", "operation": "create", "collection": COLLECTION, "rkey": rkey,
                      "cid": "bafyreiverificationcid",
                      "record": {"$type": COLLECTION, "subject": subject, "handle": "s.test",
                                 "displayName": "S", "createdAt": "2026-11-23T00:00:00.000Z"}}})
}

/// Every-issuer mode: the listener subscribes with no `wantedDids`; a
/// create and a delete from an issuer that is neither the verifier nor
/// listed index a row and then revoke it (`revoked_by` the issuer), the
/// `#identity` and `#account` frames between write nothing, and the cursor
/// follows the verification commits. The first connection starts just before
/// the listener did, and a reconnect just before the cursor: the replay of
/// both frames changes nothing, and an event another server stamped a little
/// before the cursor is read.
#[crate::testing::cairn_test]
async fn the_listener_indexes_every_issuer(pool: PgPool) {
    let did = crate::testing::plc("listenverifier");
    let id = Identity::start().await;
    let ctl = Ctl::new(crate::stubs::jetstream::initial());
    let (addr, _) = crate::stubs::spawn(
        crate::stubs::jetstream::router(ctl.clone()),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await;
    let base = url::Url::parse(&format!(
        "ws://{addr}{}",
        crate::stubs::jetstream::SUBSCRIBE
    ))
    .unwrap();
    let v = verifier(
        &pool,
        &id,
        config(&did, "https://login.example"),
        None,
        None,
        Arc::new(Fixed::default()),
    );
    let policy = FetchPolicy {
        allow_http: true,
        allow_private: true,
    };
    let t0 = Utc::now().timestamp_micros();
    let task = tokio::spawn(listener::run(v.clone(), base.clone(), policy));
    let c = &ctl;
    until(
        "the listener connects",
        || async move { !c.log().is_empty() },
    )
    .await;
    let q = ctl.log()[0]["query"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert!(
        q.contains("wantedCollections=app.bsky.graph.verification")
            && q.contains("wantedCollections=app.nearhorizon.verification.badge"),
        "{q}"
    );
    assert!(!q.contains("wantedDids"), "every issuer: {q}");
    let started = store::cursor(&pool).await.unwrap().expect("saved first");
    assert!(started >= t0, "{started} {t0}");
    assert!(
        q.ends_with(&format!("cursor={}", started - listener::OVERLAP_US)),
        "{q}"
    );

    let issuer = crate::testing::plc("otherissuer");
    let rkey = record::next_tid();
    let uri = record::uri(&issuer, &rkey);
    crate::stubs::jetstream::push(
        &ctl,
        create_frame(
            &issuer,
            &rkey,
            started + 100,
            "did:plc:szaaaaaaaaaaaaaaaaaaaaaa",
        ),
    );
    let (p, u) = (&pool, uri.as_str());
    until("the create is indexed", || async move {
        store::by_uri(p, u).await.unwrap().is_some()
    })
    .await;
    crate::stubs::jetstream::push(
        &ctl,
        json!({"did": issuer, "time_us": started + 101, "kind": "identity", "identity": {}}),
    );
    crate::stubs::jetstream::push(
        &ctl,
        json!({"did": issuer, "time_us": started + 102, "kind": "account", "account": {"active": true}}),
    );
    crate::stubs::jetstream::push(
        &ctl,
        json!({"did": issuer, "time_us": started + 103, "kind": "commit",
               "commit": {"rev": "3l", "operation": "delete", "collection": COLLECTION, "rkey": rkey}}),
    );
    until("the delete revokes the row", || async move {
        store::by_uri(p, u)
            .await
            .unwrap()
            .is_some_and(|r| r.revoked_at.is_some())
    })
    .await;
    let row = store::by_uri(&pool, &uri).await.unwrap().unwrap();
    assert_eq!(row.revoked_by.as_deref(), Some(issuer.as_str()));
    assert_eq!(row.revoke_reason, None);
    assert_eq!(rows(&pool).await.len(), 1, "the other frames wrote nothing");
    // The cursor moves after the row is written.
    until("the cursor follows the delete", || async move {
        store::cursor(p).await.unwrap() == Some(started + 103)
    })
    .await;
    // An invalid create is skipped and does not move the cursor.
    let mut bad = create_frame(
        &issuer,
        &record::next_tid(),
        started + 200,
        "did:plc:szaaaaaaaaaaaaaaaaaaaaaa",
    );
    bad["commit"]["record"]
        .as_object_mut()
        .unwrap()
        .remove("displayName");
    assert_eq!(
        listener::apply(&v, &bad.to_string()).await.unwrap(),
        listener::Applied::Invalid
    );
    assert_eq!(store::cursor(&pool).await.unwrap(), Some(started + 103));

    // A dropped connection resumes from the stored cursor.
    let before = rows(&pool).await;
    let late = record::next_tid();
    crate::stubs::jetstream::push(
        &ctl,
        create_frame(
            &issuer,
            &late,
            started - 2_000_000,
            "did:plc:szaaaaaaaaaaaaaaaaaaaaaa",
        ),
    );
    ctl.update(|s| s["generation"] = json!(1));
    until(
        "the listener reconnects",
        || async move { c.log().len() >= 2 },
    )
    .await;
    let q = ctl.log()[1]["query"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert!(
        q.ends_with(&format!("cursor={}", started + 103 - listener::OVERLAP_US)),
        "{q}"
    );
    // The late frame follows the replayed ones in the stub's order, so once
    // it is indexed they have been read again.
    let (p, u) = (&pool, record::uri(&issuer, &late));
    let u = u.as_str();
    until("the late frame is indexed", || async move {
        store::by_uri(p, u).await.unwrap().is_some()
    })
    .await;
    task.abort();
    let mut after = rows(&pool).await;
    after.retain(|r| r.uri != u);
    assert_eq!(after, before, "the replay changed nothing");
    assert_eq!(store::cursor(&pool).await.unwrap(), Some(started + 103));
}

/// The jetstream refuses every connection until after the listener has gone:
/// what an issuer cairn never saw published meanwhile is read by the next
/// one, from the position saved before the first attempt.
#[crate::testing::cairn_test]
async fn an_outage_before_the_first_commit_loses_nothing(pool: PgPool) {
    let id = Identity::start().await;
    let ctl = Ctl::new(crate::stubs::jetstream::initial());
    ctl.update(|s| s["refuse"] = json!(503));
    let (addr, _) = crate::stubs::spawn(
        crate::stubs::jetstream::router(ctl.clone()),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await;
    let base = url::Url::parse(&format!(
        "ws://{addr}{}",
        crate::stubs::jetstream::SUBSCRIBE
    ))
    .unwrap();
    let v = verifier(
        &pool,
        &id,
        config(
            &crate::testing::plc("outageverifier"),
            "https://login.example",
        ),
        None,
        None,
        Arc::new(Fixed::default()),
    );
    let policy = FetchPolicy {
        allow_http: true,
        allow_private: true,
    };
    let c = &ctl;
    let first = tokio::spawn(listener::run(v.clone(), base.clone(), policy));
    until("the first attempt", || async move { !c.log().is_empty() }).await;
    first.abort();
    let saved = store::cursor(&pool).await.unwrap().expect("saved first");
    let issuer = crate::testing::plc("outageissuer");
    let rkey = record::next_tid();
    crate::stubs::jetstream::push(
        &ctl,
        create_frame(
            &issuer,
            &rkey,
            saved + 1,
            "did:plc:szaaaaaaaaaaaaaaaaaaaaaa",
        ),
    );
    ctl.update(|s| s["refuse"] = Value::Null);
    let second = tokio::spawn(listener::run(v.clone(), base, policy));
    let (p, uri) = (&pool, record::uri(&issuer, &rkey));
    let u = uri.as_str();
    until("the missed create is indexed", || async move {
        store::by_uri(p, u).await.unwrap().is_some()
    })
    .await;
    // The position is saved after the row.
    until("the position moves on", || async move {
        store::cursor(p).await.unwrap() == Some(saved + 1)
    })
    .await;
    second.abort();
}

/// A stored cursor is never replaced by a start, and a value that is no
/// cursor is; a replay of a create and its delete over a row a member
/// revoked keeps the member and the reason.
#[crate::testing::cairn_test]
async fn a_start_and_a_replay_keep_what_is_stored(pool: PgPool) {
    assert_eq!(store::cursor(&pool).await.unwrap(), None);
    store::set_state(&pool, store::CURSOR_KEY, &Value::Null)
        .await
        .unwrap();
    assert_eq!(store::cursor_or_start(&pool, 500).await.unwrap(), 500);
    assert_eq!(store::cursor_or_start(&pool, 900).await.unwrap(), 500);
    assert_eq!(store::cursor_or_start(&pool, 100).await.unwrap(), 500);
    assert_eq!(store::cursor(&pool).await.unwrap(), Some(500));

    let id = Identity::start().await;
    let v = verifier(
        &pool,
        &id,
        config(
            &crate::testing::plc("replayverifier"),
            "https://login.example",
        ),
        None,
        None,
        Arc::new(Fixed::default()),
    );
    let issuer = crate::testing::plc("replayissuer");
    let rkey = record::next_tid();
    let create = create_frame(&issuer, &rkey, 501, "did:plc:szaaaaaaaaaaaaaaaaaaaaaa");
    let delete = json!({"did": issuer, "time_us": 502, "kind": "commit",
        "commit": {"rev": "3l", "operation": "delete", "collection": COLLECTION, "rkey": rkey}});
    listener::apply(&v, &create.to_string()).await.unwrap();
    store::record_revocation(
        &pool,
        &record::uri(&issuer, &rkey),
        MEMBER,
        Some("impersonation"),
        1,
    )
    .await
    .unwrap();
    listener::apply(&v, &delete.to_string()).await.unwrap();
    let before = rows(&pool).await;
    assert_eq!(before[0].revoked_by.as_deref(), Some(MEMBER));
    for frame in [&create, &delete, &create] {
        listener::apply(&v, &frame.to_string()).await.unwrap();
    }
    assert_eq!(rows(&pool).await, before);
    assert_eq!(store::cursor(&pool).await.unwrap(), Some(502));
}

/// Listed mode: `wantedDids` is the list plus the verifier.
#[tokio::test]
async fn the_listed_mode_subscribes_to_the_list_and_the_verifier() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://u@h/d")
        .unwrap();
    let id = Identity::start().await;
    let did = "did:plc:listedverifierzaaaaaaaaa";
    let issuer = "did:plc:listedissuerzaaaaaaaaaaa";
    let mut c = config(did, "https://login.example");
    c.issuers_to_index = vec![Did::parse(issuer).unwrap()];
    let v = verifier(&pool, &id, c, None, None, Arc::new(Fixed::default()));
    let base = url::Url::parse("wss://jetstream.example/subscribe").unwrap();
    let u = listener::subscribe_url(&v, &base, 5_000_042);
    let pairs: Vec<(String, String)> = u.query_pairs().into_owned().collect();
    let wanted: Vec<&str> = pairs
        .iter()
        .filter(|(k, _)| k == "wantedDids")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(wanted, vec![issuer, did], "the list, then the verifier");
    assert!(pairs.contains(&("cursor".to_owned(), "42".to_owned())));
    assert!(pairs.contains(&("wantedCollections".to_owned(), COLLECTION.to_owned())));
}

/// The reconcile lists the verifier's repo and each issuer holding a row, at
/// each one's PDS: a missing row is added, a row whose record is gone is
/// revoked, an invalid record is skipped, and an issuer whose listing fails
/// keeps its rows as they were. A run stopped before an issuer's listing
/// applies none of it, keeps `verification_reconcile_after`, and lists that
/// issuer first next time.
#[crate::testing::cairn_test]
async fn the_reconcile_lists_every_known_repo(pool: PgPool) {
    let did = crate::testing::plc("reconcileverifier");
    let (b_did, c_did) = (
        crate::testing::plc("reconcileb"),
        crate::testing::plc("reconcilec"),
    );
    let id = Identity::start().await;
    let (a, a_url) = pds().await;
    for d in [&did, &b_did] {
        id.answer(d, [Reply::json(200, &doc(d, Some(&a_url)))]);
    }
    id.answer(&c_did, [Reply::status(404)]);
    let v = verifier(
        &pool,
        &id,
        config(&did, &a_url),
        None,
        None,
        Arc::new(Fixed::default()),
    );
    let rec = |subject: &str| {
        json!({"$type": COLLECTION, "subject": subject, "handle": "s.test", "displayName": "S",
               "createdAt": "2026-11-23T00:00:00.000Z"})
    };
    let fields = |subject: &str| Fields {
        subject: subject.to_owned(),
        handle: "s.test".into(),
        display_name: "S".into(),
        created_at: "2026-11-23T00:00:00.000Z".into(),
        badge: None,
    };
    let sub = "did:plc:szaaaaaaaaaaaaaaaaaaaaaa";
    // The verifier: one record listed and not held; one held whose record is gone.
    let (v_new, v_gone) = (
        record::uri(&did, &record::next_tid()),
        record::uri(&did, &record::next_tid()),
    );
    // B: one held and listed, one listed and invalid, one held and gone.
    let (b_kept, b_bad, b_gone) = (
        record::uri(&b_did, &record::next_tid()),
        record::uri(&b_did, &record::next_tid()),
        record::uri(&b_did, &record::next_tid()),
    );
    // C: one held, its DID does not resolve.
    let c_held = record::uri(&c_did, &record::next_tid());
    a.update(|s| {
        s["records"][&v_new] = json!({"cid": "bafyreia", "value": rec(sub)});
        s["records"][&b_kept] = json!({"cid": "bafyreib", "value": rec(sub)});
        s["records"][&b_bad] =
            json!({"cid": "bafyreic", "value": {"$type": COLLECTION, "subject": sub}});
    });
    for (u, issuer) in [
        (&v_gone, &did),
        (&b_kept, &b_did),
        (&b_gone, &b_did),
        (&c_held, &c_did),
    ] {
        store::insert_indexed(&pool, u, "bafyreiold", issuer, &fields(sub))
            .await
            .unwrap();
    }
    let run = reconcile::run_once(&v, reconcile::Budget::default())
        .await
        .unwrap();
    assert!(
        run.listed.contains(&did) && run.listed.contains(&b_did),
        "{run:?}"
    );
    assert_eq!(run.failed, vec![c_did.clone()]);
    let revoked = |u: &str| {
        let pool = pool.clone();
        let u = u.to_owned();
        async move {
            store::by_uri(&pool, &u)
                .await
                .unwrap()
                .map(|r| r.revoked_at.is_some())
        }
    };
    assert_eq!(revoked(&v_new).await, Some(false), "added");
    assert_eq!(revoked(&v_gone).await, Some(true), "revoked");
    assert_eq!(revoked(&b_kept).await, Some(false));
    assert_eq!(revoked(&b_bad).await, None, "the invalid record is skipped");
    assert_eq!(revoked(&b_gone).await, Some(true));
    assert_eq!(
        revoked(&c_held).await,
        Some(false),
        "a failed listing changes nothing"
    );
    let gone = store::by_uri(&pool, &b_gone).await.unwrap().unwrap();
    assert_eq!(gone.revoked_by.as_deref(), Some(b_did.as_str()));

    // A run whose stop comes before the first issuer: nothing of it is
    // applied, the start point is kept, and it is listed first next time.
    let after = store::state(&pool, store::AFTER_KEY).await.unwrap();
    a.update(|s| {
        if let Some(o) = s["records"].as_object_mut() {
            o.remove(&b_kept);
        }
    });
    let stopped = reconcile::run_once(
        &v,
        reconcile::Budget {
            issuers: 2_000,
            duration: Duration::ZERO,
        },
    )
    .await
    .unwrap();
    assert!(
        stopped.listed.contains(&did),
        "the verifier's repo is never cut"
    );
    let first = stopped.interrupted.clone().unwrap();
    assert_eq!(store::state(&pool, store::AFTER_KEY).await.unwrap(), after);
    assert_eq!(
        revoked(&b_kept).await,
        Some(false),
        "nothing of the cut listing applied"
    );
    let state = store::state(&pool, store::RECONCILE_KEY)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state["interruptedLast"], json!(first));
    let next = reconcile::run_once(&v, reconcile::Budget::default())
        .await
        .unwrap();
    assert_eq!(
        next.listed.get(1),
        Some(&first),
        "listed first, after the verifier"
    );
}

/// A prism `name` serving `list` from `getBadges` (none: the method is not
/// there), its DID document on `id`, and the list read from it.
pub(crate) async fn prism_badges(id: &Identity, name: &str, list: Option<Value>) -> badges::Badges {
    let prism = crate::testing::plc(name);
    let stub = StubServer::start().await;
    id.answer(
        &prism,
        [Reply::json(
            200,
            &json!({"id": prism, "service": [{"id": "#bsky_appview", "type": "BskyAppView",
                                               "serviceEndpoint": stub.url()}]}),
        )],
    );
    let path = format!("/xrpc/{}", badges::GET_BADGES);
    match list {
        Some(b) => stub.script("GET", &path, [Reply::json(200, &json!({"badges": b}))]),
        None => stub.script(
            "GET",
            &path,
            [Reply::xrpc_error(501, "MethodNotImplemented", "no")],
        ),
    }
    let source = badges::PrismBadges::new(http(), id.resolver.clone(), &prism, None);
    // The stub lives as long as the test: leaked on purpose.
    std::mem::forget(stub);
    badges::Badges::new(Arc::new(source))
}

/// The badge list prism serves in these tests.
pub(crate) fn badge_list() -> Value {
    json!([{"id": "verified", "name": "Verified", "description": "Who they say",
            "color": "#1D9BF0", "default": true},
           {"id": "founder", "name": "Founder", "description": "Was there first",
            "color": "#AABBCC"}])
}

/// A badge award through the Locus: written only by the verifier, as an
/// `app.nearhorizon.verification.badge` record at a TID naming the
/// subject's current handle and display name (empty when it has none),
/// whatever the item says; skipped only when the same badge is held
/// validly; a badge prism does not list is refused, and so is one for a
/// subject whose profile cannot be read. A Locus `InvalidRecord` fails the
/// item without falling back. The listener and the reconcile index badge
/// records; a removal deletes the record from its own collection, and
/// Ozone's revoke does not take one.
#[crate::testing::cairn_test]
async fn a_badge_is_awarded_indexed_and_removed(pool: PgPool) {
    use super::record::{BADGE_COLLECTION, DEFAULT_BADGE};
    let did = crate::testing::plc("badgeverifier");
    let id = Identity::start().await;
    let (a, a_url) = pds().await;
    locus_manages(&a, &did, Some("app-pass"));
    id.answer(&did, [Reply::json(200, &doc(&did, Some(&a_url)))]);
    let profiles = Arc::new(Fixed::default());
    let subject = crate::testing::plc("badgesubject");
    profiles.set(&subject, "s.test", "");
    let v = Arc::new(
        Verifier::new(
            pool.clone(),
            config(&did, &a_url),
            http(),
            id.resolver.clone(),
            Some(trust()),
            Some(Zeroizing::new("app-pass".to_owned())),
            profiles.clone(),
        )
        .with_badges(prism_badges(&id, "badgeprism", Some(badge_list())).await),
    );
    let typed = GrantInput {
        subject: subject.clone(),
        handle: "typed.test".into(),
        display_name: "Typed".into(),
        created_at: None,
    };
    let done = v
        .award(MEMBER, 1, "founder", std::slice::from_ref(&typed))
        .await
        .unwrap();
    assert_eq!(done.granted.len(), 1, "{:?}", done.failed);
    let row = done.granted[0].clone();
    assert_eq!(row.badge.as_deref(), Some("founder"));
    let prefix = format!("at://{did}/{BADGE_COLLECTION}/");
    let rkey = row.uri.strip_prefix(&prefix).unwrap();
    assert!(crate::stubs::pds::locus::is_tid(rkey), "{}", row.uri);
    let written = &a.state()["records"][&row.uri]["value"];
    assert_eq!(
        written,
        &json!({"$type": BADGE_COLLECTION, "subject": subject, "badge": "founder",
                "handle": "s.test", "displayName": "", "createdAt": row.created_at}),
        "the current profile's values, every field"
    );
    assert_eq!(paths(&a, CREATE_RECORD), 0, "through the Locus");
    let body: Value = sqlx::query_scalar(
        "SELECT body FROM config_change WHERE kind = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(store::GRANTED)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(body["badge"], "founder");

    // The same badge again: skipped. The default one is another badge.
    let again = v
        .award(MEMBER, 1, "founder", std::slice::from_ref(&typed))
        .await
        .unwrap();
    assert_eq!(again.skipped, vec![subject.clone()]);
    let stock = v
        .award(MEMBER, 1, DEFAULT_BADGE, std::slice::from_ref(&typed))
        .await
        .unwrap();
    assert_eq!(stock.granted.len(), 1, "{:?}", stock.failed);
    assert_eq!(stock.granted[0].badge, None);
    assert!(
        stock.granted[0]
            .uri
            .contains("/app.bsky.graph.verification/")
    );

    // Refusals: a badge prism does not list, a profile that cannot be read.
    let unknown = v
        .award(MEMBER, 1, "astronaut", std::slice::from_ref(&typed))
        .await
        .unwrap();
    assert_eq!(
        unknown.failed[0].1,
        "prism does not list the badge astronaut"
    );
    let stranger = GrantInput {
        subject: crate::testing::plc("badgestranger"),
        ..typed.clone()
    };
    let unread = v
        .award(MEMBER, 1, "founder", std::slice::from_ref(&stranger))
        .await
        .unwrap();
    assert!(unread.granted.is_empty() && unread.failed.len() == 1);

    // A Locus InvalidRecord is a real error: no password write.
    let other = crate::testing::plc("badgeother");
    profiles.set(&other, "o.test", "O");
    a.update(|s| {
        s["accountCtl"]["writeFail"] = json!({"status": 400, "error": "InvalidRecord"});
    });
    let bad = v
        .award(
            MEMBER,
            1,
            "founder",
            &[GrantInput {
                subject: other.clone(),
                ..typed.clone()
            }],
        )
        .await
        .unwrap();
    assert!(
        bad.failed[0].1.contains("InvalidRecord"),
        "{:?}",
        bad.failed
    );
    assert_eq!(paths(&a, CREATE_RECORD), 0, "never the password");
    a.update(|s| {
        if let Some(o) = s["accountCtl"].as_object_mut() {
            o.remove("writeFail");
        }
    });

    // Ozone's revoke leaves a badge alone; a removal deletes it.
    let r = v
        .revoke(MEMBER, 1, std::slice::from_ref(&row.uri), None)
        .await
        .unwrap();
    assert_eq!(r.failed[0].1, "Only verification records can be revoked");
    let r = v
        .remove(MEMBER, 1, std::slice::from_ref(&row.uri), Some("done"))
        .await
        .unwrap();
    assert_eq!(r.revoked, vec![row.uri.clone()], "{:?}", r.failed);
    assert!(a.state()["records"].get(&row.uri).is_none());
    assert!(
        store::by_uri(&pool, &row.uri)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );

    // Indexed: a streamed badge create, and one the reconcile lists.
    let issuer = crate::testing::plc("badgeissuer");
    let streamed = record::next_tid();
    let frame = json!({"did": issuer, "time_us": 500, "kind": "commit",
        "commit": {"rev": "3k", "operation": "create", "collection": BADGE_COLLECTION,
                   "rkey": streamed, "cid": "bafyreibadge",
                   "record": {"$type": BADGE_COLLECTION, "subject": subject, "badge": "founder",
                              "handle": "s.test", "displayName": "",
                              "createdAt": "2026-11-23T00:00:00.000Z"}}});
    assert_eq!(
        listener::apply(&v, &frame.to_string()).await.unwrap(),
        listener::Applied::Applied
    );
    let indexed = store::by_uri(&pool, &record::uri_in(&issuer, BADGE_COLLECTION, &streamed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(indexed.badge.as_deref(), Some("founder"));
    let listed = record::uri_in(&did, BADGE_COLLECTION, &record::next_tid());
    a.update(|s| {
        s["records"][&listed] = json!({"cid": "bafyreilisted", "value":
            {"$type": BADGE_COLLECTION, "subject": subject, "badge": "founder",
             "handle": "s.test", "displayName": "", "createdAt": "2026-11-23T00:00:00.000Z"}});
    });
    let out = reconcile::reconcile_repo(&v, &did, None).await.unwrap();
    assert!(matches!(out, reconcile::Listing::Applied { .. }), "{out:?}");
    let held = store::by_uri(&pool, &listed).await.unwrap().unwrap();
    assert_eq!(held.badge.as_deref(), Some("founder"));
    assert!(held.revoked_at.is_none());
    // Ozone's list leaves badge records out.
    let (ozone, _) = store::list(
        &pool,
        &store::Filter {
            stock_only: true,
            limit: 100,
            ..store::Filter::default()
        },
    )
    .await
    .unwrap();
    assert!(ozone.iter().all(|r| r.badge.is_none()) && !ozone.is_empty());
}

/// prism without the method: the default badge alone, so a badge grant is
/// refused and the stock grant still works.
#[crate::testing::cairn_test]
async fn without_prism_badges_only_the_default_is_given(pool: PgPool) {
    let id = Identity::start().await;
    let b = prism_badges(&id, "oldprism", None).await;
    let l = b.list().await;
    assert_eq!(l.badges, badges::fallback());
    assert!(!l.from_prism);
    let served = prism_badges(&id, "newprism", Some(badge_list()))
        .await
        .list()
        .await;
    assert!(served.from_prism);
    assert_eq!(served.default_id(), "verified");
    assert_eq!(
        served.find("founder").unwrap().color.as_deref(),
        Some("#AABBCC")
    );
    let did = crate::testing::plc("nobadgeverifier");
    let (a, a_url) = pds().await;
    locus_manages(&a, &did, None);
    id.answer(&did, [Reply::json(200, &doc(&did, Some(&a_url)))]);
    let profiles = Arc::new(Fixed::default());
    let subject = crate::testing::plc("nobadgesubject");
    profiles.set(&subject, "s.test", "S");
    let v = Arc::new(
        Verifier::new(
            pool.clone(),
            config(&did, &a_url),
            http(),
            id.resolver.clone(),
            Some(trust()),
            None,
            profiles,
        )
        .with_badges(b),
    );
    let refused = v
        .award(MEMBER, 1, "founder", &[item(&subject, "s.test")])
        .await
        .unwrap();
    assert!(refused.granted.is_empty());
    let done = v
        .grant(MEMBER, 1, &[item(&subject, "s.test")])
        .await
        .unwrap();
    assert_eq!(done.granted.len(), 1, "{:?}", done.failed);
}

/// A create cairn cannot store (U+0000 in a name, or a row the database
/// refuses) is skipped, and the frames after it are applied.
#[crate::testing::cairn_test]
async fn a_record_that_cannot_be_stored_is_skipped(pool: PgPool) {
    let did = crate::testing::plc("skipverifier");
    let id = Identity::start().await;
    let v = verifier(
        &pool,
        &id,
        config(&did, "https://login.example"),
        None,
        None,
        Arc::new(Fixed::default()),
    );
    let issuer = crate::testing::plc("skipissuer");
    let sub = "did:plc:szaaaaaaaaaaaaaaaaaaaaaa";
    sqlx::query(
        "ALTER TABLE verification ADD CONSTRAINT refused_by_the_test
             CHECK (handle <> 'refused.test') NOT VALID",
    )
    .execute(&pool)
    .await
    .unwrap();
    let mut nul = create_frame(&issuer, &record::next_tid(), 100, sub);
    nul["commit"]["record"]["displayName"] = json!("S\0");
    let mut refused = create_frame(&issuer, &record::next_tid(), 101, sub);
    refused["commit"]["record"]["handle"] = json!("refused.test");
    for bad in [nul, refused] {
        assert_eq!(
            listener::apply(&v, &bad.to_string()).await.unwrap(),
            listener::Applied::Invalid
        );
    }
    let good = create_frame(&issuer, &record::next_tid(), 102, sub);
    assert_eq!(
        listener::apply(&v, &good.to_string()).await.unwrap(),
        listener::Applied::Applied
    );
    assert_eq!(rows(&pool).await.len(), 1);
    assert_eq!(store::cursor(&pool).await.unwrap(), Some(102));
}

/// The reconcile lists an account at the PDS its document names now, not at
/// the one in the cache, where an emptied repo would revoke its every row;
/// and a listed record the database refuses stops neither its repo's other
/// records nor the run.
#[crate::testing::cairn_test]
async fn the_reconcile_follows_a_moved_account(pool: PgPool) {
    let did = crate::testing::plc("movedverifier");
    let id = Identity::start().await;
    let (_old, old_url) = pds().await;
    let (new, new_url) = pds().await;
    id.answer(&did, [Reply::json(200, &doc(&did, Some(&old_url)))]);
    id.resolver
        .resolve(&did, crate::clients::did::Freshness::Fresh)
        .await
        .unwrap();
    id.answer(&did, [Reply::json(200, &doc(&did, Some(&new_url)))]);
    let v = verifier(
        &pool,
        &id,
        config(&did, &new_url),
        None,
        None,
        Arc::new(Fixed::default()),
    );
    let rec = |handle: &str| {
        json!({"$type": COLLECTION, "subject": "did:plc:szaaaaaaaaaaaaaaaaaaaaaa",
               "handle": handle, "displayName": "S", "createdAt": "2026-11-23T00:00:00.000Z"})
    };
    let (held, refused, added) = (
        record::uri(&did, "3kaaaaaaaaaa2"),
        record::uri(&did, "3kaaaaaaaaab2"),
        record::uri(&did, "3kaaaaaaaaac2"),
    );
    store::insert_indexed(
        &pool,
        &held,
        "bafyreiheld",
        &did,
        &record::parse(COLLECTION, &rec("s.test")).unwrap(),
    )
    .await
    .unwrap();
    sqlx::query(
        "ALTER TABLE verification ADD CONSTRAINT refused_by_the_test
             CHECK (handle <> 'refused.test') NOT VALID",
    )
    .execute(&pool)
    .await
    .unwrap();
    new.update(|s| {
        s["records"][&held] = json!({"cid": "bafyreiheld", "value": rec("s.test")});
        s["records"][&refused] = json!({"cid": "bafyreirefused", "value": rec("refused.test")});
        s["records"][&added] = json!({"cid": "bafyreiadded", "value": rec("s.test")});
    });
    let run = reconcile::run_once(&v, reconcile::Budget::default())
        .await
        .unwrap();
    assert_eq!(run.listed, std::slice::from_ref(&did), "{run:?}");
    let held = store::by_uri(&pool, &held).await.unwrap().unwrap();
    assert!(held.revoked_at.is_none(), "still in the repo it moved to");
    assert!(store::by_uri(&pool, &refused).await.unwrap().is_none());
    assert!(store::by_uri(&pool, &added).await.unwrap().is_some());
}
