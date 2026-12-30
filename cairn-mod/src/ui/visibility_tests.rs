//! The visibility rule in cairn's UI: a member without a role on an Umbrae
//! labeler gets, on every route that names it, the answer an unused id gets,
//! and no list, switcher or labels panel shows it. A role holder, an owner
//! and an instance-role holder see it, in a build with Umbrae support only:
//! a build without it shows an Umbrae labeler to nobody. The wizard's
//! kryphocron path, and a delete that takes the Umbrae tables with it.

use std::net::SocketAddr;
use std::sync::Arc;

use sqlx::PgPool;

use crate::auth::roles::{Role, add_member};
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::config::Mode;
use crate::model::labeler::Registry;
use crate::model::labeler::registry::Kind;
use crate::model::labeler::umbrae_gate::SUPPORTED;
use crate::model::scope::{ModeView, ScopeHandle};
use crate::testing::config_with;
use crate::testing::labelers::{UMBRAE_NAME, assign, import_primary, umbrae_labeler};
use crate::ui::labelers::NEW_PATH;
use crate::ui::oauth::{Client, EcKey};
use crate::ui::publish::Publisher;
use crate::ui::session;
use crate::ui::status::StatusSources;
use crate::ui::{Flows, UiState, router};

const UMBRAE_ID: &str = "did:web:mod.example:labeler:abcdefghijklmnopqrstuvwxyz";
const OUTSIDER: &str = "did:plc:umbraeoutsiderzaaaaaaaaa";
const HOLDER: &str = "did:plc:umbraeholderzaaaaaaaaaaa";
const OWNER: &str = "did:plc:umbraeownerzaaaaaaaaaaaa";

struct Env {
    pool: PgPool,
    addr: SocketAddr,
    http: reqwest::Client,
    registry: Registry,
}

/// `(cookie, csrf)`.
type Who = (String, String);

async fn session_of(pool: &PgPool, did: &str) -> Who {
    let token = session::create(pool, did).await.unwrap();
    (
        format!("{}={token}", session::COOKIE),
        session::csrf_of(&token),
    )
}

/// The UI with a publisher; Umbrae labelers on when `umbrae_host` is set.
async fn env(pool: &PgPool, umbrae_host: Option<&str>) -> Env {
    let loaded = config_with("postgres://u@h/d", "/k", "");
    let registry = import_primary(pool, &loaded.config).await;
    let http = HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    });
    let resolver = DidResolver::new(http.clone());
    let scope = ScopeHandle::fixed(ModeView::Scoped {
        effective: Mode::Community,
        observed: Mode::Community,
        ceiling: None,
        confirmed_at: chrono::Utc::now(),
    });
    let mut publisher = Publisher::new(pool.clone(), registry.clone(), scope.clone())
        .with_key_dir(Some(crate::testing::key_dir()));
    if let Some(h) = umbrae_host {
        publisher = publisher.with_umbrae(h);
    }
    let c = Client::new(&loaded.config, EcKey::from_bytes(&[9u8; 32]).unwrap());
    let state = UiState {
        pool: pool.clone(),
        flows: Flows::new(Arc::new(c), http, resolver).with_publisher(Arc::new(publisher)),
        status: StatusSources {
            scope,
            prism: None,
            relays: Arc::new(crate::relay::RelayStatus::new(true)),
            started: tokio::time::Instant::now(),
            doc_check: None,
            keys: None,
        },
        reasons: crate::model::reasons::ReasonList::default_list().into(),
        service_did: loaded.config.service.did.as_str().to_owned(),
        kryphocron_labeler_did: loaded.config.kryphocron_labeler.did.as_str().to_owned(),
        public_sources: Arc::new(loaded.config.snapshot.public_sources.clone()),
        service: None,
        refresh_gate: Arc::default(),
        panel: Arc::default(),
        media: crate::media::Media::default(),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router(state)).await;
    });
    Env {
        pool: pool.clone(),
        addr,
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        registry,
    }
}

impl Env {
    /// The status and the `Location`, or the body.
    async fn answer(r: reqwest::Response) -> (u16, String) {
        let status = r.status().as_u16();
        match r.headers().get("location") {
            Some(l) => (status, l.to_str().unwrap().to_owned()),
            None => (status, r.text().await.unwrap()),
        }
    }

    async fn get(&self, who: &Who, p: &str) -> (u16, String) {
        let r = self
            .http
            .get(format!("http://{}{p}", self.addr))
            .header("cookie", &who.0)
            .send()
            .await
            .unwrap();
        Self::answer(r).await
    }

    async fn post(&self, who: &Who, p: &str, form: &[(&str, &str)]) -> (u16, String) {
        let mut f: Vec<(&str, &str)> = vec![("csrf", who.1.as_str())];
        f.extend_from_slice(form);
        let r = self
            .http
            .post(format!("http://{}{p}", self.addr))
            .header("cookie", &who.0)
            .form(&f)
            .send()
            .await
            .unwrap();
        Self::answer(r).await
    }

    async fn n(&self, sql: &str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(&self.pool).await.unwrap()
    }
}

/// The Umbrae labeler with one definition, in the registry; its id.
async fn the_umbrae_labeler(e: &Env, kind: Kind) -> i64 {
    let u = umbrae_labeler(&e.pool, kind, "hidden", UMBRAE_ID).await;
    let defs = crate::model::label_values::LabelValues::from_toml(
        "[[values]]\nidentifier = \"she-her\"\nseverity = \"inform\"\nblurs = \"none\"\n",
    )
    .unwrap();
    let mut conn = e.pool.acquire().await.unwrap();
    crate::model::labeler::store::insert_definitions(
        &mut conn,
        u,
        &defs,
        "operator",
        chrono::Utc::now(),
    )
    .await
    .unwrap();
    e.registry.reload(u).await.unwrap();
    u
}

/// The three members: one with no role on the Umbrae labeler, one with a
/// role on it, and an owner (instance role).
async fn members(e: &Env, u: i64) -> (Who, Who, Who) {
    add_member(&e.pool, OUTSIDER, Role::Moderator)
        .await
        .unwrap();
    add_member(&e.pool, HOLDER, Role::Moderator).await.unwrap();
    assign(&e.pool, HOLDER, u, "moderator").await;
    add_member(&e.pool, OWNER, Role::Admin).await.unwrap();
    sqlx::query(
        "UPDATE member SET instance_role_id = (SELECT id FROM role WHERE built_in = 'owner')
         WHERE did = $1",
    )
    .bind(OWNER)
    .execute(&e.pool)
    .await
    .unwrap();
    (
        session_of(&e.pool, OUTSIDER).await,
        session_of(&e.pool, HOLDER).await,
        session_of(&e.pool, OWNER).await,
    )
}

/// Every gated GET route, of labeler `id`.
fn get_routes(id: i64) -> Vec<String> {
    [
        "",
        "/definitions",
        "/reasons",
        "/keys",
        "/team",
        "/profile",
        "/profile/image/0/avatar",
        "/labels",
        "/labels?subject=did:plc:umbraeauthorzaaaaaaaaaaa",
        "/disable",
        "/publish",
        "/setup",
        "/setup/7",
        "/setup/10",
        "/audiences",
    ]
    .iter()
    .map(|t| format!("/ui/labelers/{id}{t}"))
    .chain([format!("/ui/team?labeler={id}")])
    .collect()
}

/// `id` as a path may spell it, every spelling the routes read as `id`.
fn spellings(id: i64) -> Vec<String> {
    let digits = id.to_string();
    let escaped: String = digits.bytes().map(|b| format!("%{b:02X}")).collect();
    vec![
        escaped,
        format!("+{id}"),
        format!("%2B{id}"),
        format!("0{id}"),
        format!("%30{id}"),
    ]
}

/// An id spelled another way (escaped, signed, with a leading zero) is
/// gated as its plain digits are.
#[crate::testing::cairn_test]
async fn every_spelling_of_an_id_is_gated(pool: PgPool) {
    let e = env(&pool, None).await;
    let u = the_umbrae_labeler(&e, Kind::LabelsOnly).await;
    let unused = u + 7_340_000;
    let (outsider, holder, _) = members(&e, u).await;
    for (a, b) in spellings(u).iter().zip(spellings(unused)) {
        for t in ["", "/definitions", "/team", "/labels"] {
            let seen = e.get(&outsider, &format!("/ui/labelers/{a}{t}")).await;
            let none = e.get(&outsider, &format!("/ui/labelers/{b}{t}")).await;
            assert_eq!(seen.0, none.0, "{a}{t}: {}", seen.1);
            assert!(!seen.1.contains(UMBRAE_NAME), "{a}{t}: {}", seen.1);
            assert!(!seen.1.contains(UMBRAE_ID), "{a}{t}");
        }
        if SUPPORTED {
            let (code, page) = e.get(&holder, &format!("/ui/labelers/{a}")).await;
            assert_eq!(code, 200, "{a}: {page}");
            assert!(page.contains(UMBRAE_NAME), "{a}");
        }
    }
}

/// Every gated POST route, of labeler `id`, with its form.
fn post_routes(id: i64) -> Vec<(String, Vec<(&'static str, String)>)> {
    let l = |t: &str| format!("/ui/labelers/{id}{t}");
    vec![
        (
            l("/definitions"),
            vec![("op", "add".into()), ("identifier", "x".into())],
        ),
        (l("/reasons"), vec![("op", "add".into())]),
        (l("/definitions/order"), vec![("order", "she-her".into())]),
        (
            l("/profile"),
            vec![("identity", "0".into()), ("display_name", "renamed".into())],
        ),
        (l("/disable"), vec![("op", "disable".into())]),
        (l("/setup/7"), vec![("source", "default".into())]),
        (l("/setup/10"), vec![]),
        (l("/publish/refresh"), vec![]),
        (
            l("/labels"),
            vec![
                ("subject", "did:plc:umbraeauthorzaaaaaaaaaaa".into()),
                ("value", "she-her".into()),
                ("op", "apply".into()),
            ],
        ),
        (
            l("/audiences"),
            vec![("op", "create".into()), ("name", "x".into())],
        ),
        (
            "/ui/team/role".into(),
            vec![
                ("did", HOLDER.into()),
                ("role", "triage".into()),
                ("labeler", id.to_string()),
            ],
        ),
        (
            "/ui/team/flag".into(),
            vec![
                ("did", HOLDER.into()),
                ("disabled", "true".into()),
                ("labeler", id.to_string()),
            ],
        ),
    ]
}

/// What only a write leaves: the audit rows, the records, the roles.
async fn writes(e: &Env) -> (i64, i64, i64, i64) {
    (
        e.n("SELECT count(*) FROM config_change").await,
        e.n("SELECT count(*) FROM umbrae_record").await,
        e.n("SELECT count(*) FROM member_role WHERE disabled OR role_id IS NULL")
            .await,
        e.n("SELECT count(*) FROM labeler WHERE state = 'active'")
            .await,
    )
}

/// A member with no role on an Umbrae labeler gets byte-identical answers
/// for its id and an unused id on every gated route, writes nothing, and
/// finds it in no list or switcher. Its role holder, an owner and an
/// instance-role holder see it, in a build with Umbrae support only.
#[crate::testing::cairn_test]
async fn a_member_without_a_role_gets_an_unknown_ids_answers(pool: PgPool) {
    let e = env(&pool, None).await;
    let u = the_umbrae_labeler(&e, Kind::LabelsOnly).await;
    // An unused id whose digits appear nowhere else on a page.
    let unused = u + 7_340_000;
    let (outsider, holder, owner) = members(&e, u).await;
    let (us, uns) = (u.to_string(), unused.to_string());
    let same = |a: &(u16, String), b: &(u16, String), what: &str| {
        assert_eq!(a.0, b.0, "{what}: {}", a.1);
        assert_eq!(a.1, b.1.replace(&uns, &us), "{what}");
        assert!(!a.1.contains(UMBRAE_NAME), "{what}: {}", a.1);
        assert!(!a.1.contains(UMBRAE_ID), "{what}");
    };
    let before = writes(&e).await;
    // In a build without Umbrae support nobody sees it: every viewer gets
    // the unknown id's answers. With it, only the outsider does.
    let blind: Vec<&Who> = if SUPPORTED {
        vec![&outsider]
    } else {
        vec![&outsider, &holder, &owner]
    };
    for who in blind {
        for (r, r2) in get_routes(u).iter().zip(get_routes(unused)) {
            let (a, b) = (e.get(who, r).await, e.get(who, &r2).await);
            same(&a, &b, r);
        }
    }
    if SUPPORTED {
        for who in [&holder, &owner] {
            for t in ["", "/definitions"] {
                let (code, page) = e.get(who, &format!("/ui/labelers/{u}{t}")).await;
                assert_eq!(code, 200, "{t}: {page}");
                assert!(page.contains(UMBRAE_NAME), "{t}");
            }
        }
    }
    for ((r, f), (r2, f2)) in post_routes(u).iter().zip(post_routes(unused)) {
        let f: Vec<(&str, &str)> = f.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let f2: Vec<(&str, &str)> = f2.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let (a, b) = (
            e.post(&outsider, r, &f).await,
            e.post(&outsider, &r2, &f2).await,
        );
        same(&a, &b, r);
    }
    assert_eq!(writes(&e).await, before, "nothing written");
    // The lists, the instance view and the switcher.
    for r in [
        "/ui/configure/labelers",
        "/ui/team",
        "/ui/team?scope=instance",
        "/ui/labeler",
        "/ui/labelers/new",
    ] {
        let (_, page) = e.get(&outsider, r).await;
        assert!(!page.contains(UMBRAE_NAME), "{r}");
        let (_, page) = e.get(&holder, r).await;
        if r != "/ui/labelers/new" {
            assert_eq!(page.contains(UMBRAE_NAME), SUPPORTED, "{r} for its holder");
        }
    }
    let (_, page) = e.get(&owner, "/ui/configure/labelers").await;
    assert_eq!(page.contains(UMBRAE_NAME), SUPPORTED);
}

/// A public subject carrying an Umbrae label shows a member without a role
/// on it the labels panel it showed before the label; its holder sees the
/// label.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn the_labels_panel_shows_an_umbrae_label_to_its_holders_only(pool: PgPool) {
    use crate::model::labels::Labelers;
    use crate::model::labels::holding::{self, HoldSubject};
    use crate::ui::subject::{GatherCtx, SubjectView};
    const AUTHOR: &str = "did:plc:umbraeauthorzaaaaaaaaaaa";
    let e = env(&pool, None).await;
    let u = the_umbrae_labeler(&e, Kind::LabelsOnly).await;
    members(&e, u).await;
    let subject = crate::model::subject::Subject::account(AUTHOR).unwrap();
    let view = |viewer: &'static str| {
        let (pool, subject) = (pool.clone(), subject.clone());
        async move {
            let mut conn = pool.acquire().await.unwrap();
            SubjectView::gather(
                &mut conn,
                &subject,
                GatherCtx {
                    labeler_id: 1,
                    kryphocron_labeler: "did:web:labels-kryphocron.mod.example",
                    public_sources: &[],
                    relay_reachable: true,
                    viewer,
                },
            )
            .await
            .unwrap()
        }
    };
    let outsider_before = view(OUTSIDER).await;
    let k = Arc::new(crate::auth::key::SigningKey::from_bytes([1; 32]));
    let labelers = Labelers::new("did:web:a", k.clone(), "did:web:b", k).with_umbrae(u, UMBRAE_ID);
    let s = HoldSubject::parse(AUTHOR).unwrap();
    holding::apply(&pool, &labelers, u, &s, "she-her", None, "operator")
        .await
        .unwrap();
    assert_eq!(view(OUTSIDER).await, outsider_before);
    let held = view(HOLDER).await;
    assert!(
        held.labels
            .iter()
            .any(|l| l.val == "she-her" && l.source.contains(UMBRAE_NAME)),
        "{:?}",
        held.labels
    );
    assert!(view(OWNER).await.labels.iter().any(|l| l.val == "she-her"));
}

/// The wizard's kryphocron path: offered with Umbrae labelers on, it makes a
/// draft with a random Umbrae id and its three singleton records, skips
/// every identity, account, key, proxy, twin and publish step, and
/// activates from its lists. Off, or in a build without Umbrae support, it
/// is refused. A public `did:web` of the Umbrae id's shape is refused.
#[crate::testing::cairn_test]
async fn the_wizard_makes_an_umbrae_labeler_with_no_identity(pool: PgPool) {
    let e = env(&pool, Some("mod.example")).await;
    let (_, _, owner) = members(&e, crate::model::labeler::PRIMARY).await;
    let (_, page) = e.get(&owner, NEW_PATH).await;
    assert_eq!(page.contains("name=\"umbrae\""), SUPPORTED);
    let made = e
        .post(
            &owner,
            NEW_PATH,
            &[
                ("kind", "labels_only"),
                ("name", "Circle"),
                ("slug", "circle"),
                ("umbrae", "1"),
            ],
        )
        .await;
    // A public draft for the shape refusal.
    let (code, to) = e
        .post(
            &owner,
            NEW_PATH,
            &[("kind", "labels_only"), ("name", "Open"), ("slug", "open")],
        )
        .await;
    assert_eq!(code, 303, "{to}");
    let public: i64 = e.n("SELECT id FROM labeler WHERE slug = 'open'").await;
    let (code, page) = e
        .post(
            &owner,
            &format!("/ui/labelers/{public}/setup/2"),
            &[
                ("doc_mode", "external_web"),
                ("did", "did:web:other.example:labeler:abc"),
                ("host", "open.example"),
            ],
        )
        .await;
    assert_eq!(code, 400, "{page}");
    assert!(page.contains(":labeler: segment"), "{page}");
    if !SUPPORTED {
        assert_eq!(made.0, 400, "{}", made.1);
        assert_eq!(
            e.n("SELECT count(*) FROM labeler WHERE slug = 'circle'")
                .await,
            0
        );
        return;
    }
    let id: i64 = e.n("SELECT id FROM labeler WHERE slug = 'circle'").await;
    assert_eq!(made, (303, format!("/ui/labelers/{id}/setup/7")));
    let umbrae_id: String = sqlx::query_scalar("SELECT umbrae_id FROM labeler WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let r = umbrae_id
        .strip_prefix("did:web:mod.example:labeler:")
        .unwrap();
    assert_eq!(r.len(), 26);
    assert!(
        r.bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    );
    let records: Vec<String> = sqlx::query_scalar(
        "SELECT collection FROM umbrae_record WHERE labeler_id = $1 ORDER BY collection",
    )
    .bind(id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        records,
        [
            "tools.umbrae.labelerPolicies",
            "tools.umbrae.labelerProfile",
            "tools.umbrae.labelerReasons"
        ]
    );
    assert_eq!(
        e.n(&format!(
            "SELECT count(*) FROM labeler_identity WHERE labeler_id = {id}"
        ))
        .await,
        0
    );
    for step in [2, 3, 4, 5, 6, 8, 9] {
        let (code, _) = e
            .post(&owner, &format!("/ui/labelers/{id}/setup/{step}"), &[])
            .await;
        assert_eq!(code, 400, "step {step}");
    }
    let lists = e
        .post(
            &owner,
            &format!("/ui/labelers/{id}/setup/7"),
            &[("source", "default")],
        )
        .await;
    assert_eq!(lists, (303, format!("/ui/labelers/{id}/setup/10")));
    let active = e
        .post(&owner, &format!("/ui/labelers/{id}/setup/10"), &[])
        .await;
    assert_eq!(active, (303, format!("/ui/labelers/{id}")));
    assert_eq!(
        e.n(&format!(
            "SELECT count(*) FROM labeler WHERE id = {id} AND state = 'active'"
        ))
        .await,
        1
    );
}

/// Deleting a flagged public target drops the flag and keeps the Umbrae
/// case's escalate event; deleting an Umbrae labeler takes its records,
/// images, flags and Umbrae-post evidence with it.
#[crate::testing::cairn_test]
async fn a_delete_takes_the_umbrae_tables_in_order(pool: PgPool) {
    use crate::model::labeler::keys::KeyDir;
    use crate::model::labeler::lifecycle;
    use crate::testing::{EventFixture, TestSubject};
    let e = env(&pool, None).await;
    let u = umbrae_labeler(&pool, Kind::Moderation, "hidden", UMBRAE_ID).await;
    let target = crate::testing::labelers::second_moderation_labeler(&pool).await;
    let subject = TestSubject::account("did:plc:umbraeauthorzaaaaaaaaaaa");
    let escalate = EventFixture::new("modEventEscalate", &subject)
        .labeler(u)
        .insert(&pool)
        .await;
    let flag = |target: i64, report: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO umbrae_flag (labeler_id, target_id, escalate_event, report_event,
                                          created_at)
                 VALUES ($1, $2, $3, $4, clock_timestamp())",
            )
            .bind(u)
            .bind(target)
            .bind(escalate)
            .bind(report)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    let on_target = EventFixture::new("modEventReport", &subject)
        .labeler(target)
        .insert(&pool)
        .await;
    flag(target, on_target).await;
    let on_primary = EventFixture::new("modEventReport", &subject)
        .insert(&pool)
        .await;
    flag(1, on_primary).await;
    sqlx::query("INSERT INTO umbrae_evidence (event_id, uri) VALUES ($1, $2)")
        .bind(escalate)
        .bind("at:space/did:plc:umbraeauthorzaaaaaaaaaaa/tools.umbrae.space/x")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO umbrae_record (labeler_id, collection, rkey, value, cid, event_id, seq,
                                    updated_at)
         VALUES ($1, 'tools.umbrae.labelerProfile', 'self', '{}', 'bafy', $2,
                 nextval('umbrae_record_seq'), clock_timestamp())",
    )
    .bind(u)
    .bind(escalate)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO umbrae_image (labeler_id, cid, mime, bytes)
         VALUES ($1, 'bafyimage', 'image/png', '\\x00')",
    )
    .bind(u)
    .execute(&pool)
    .await
    .unwrap();
    let dir = KeyDir::open(None);
    lifecycle::disable(&pool, "operator", target).await.unwrap();
    lifecycle::delete(&pool, &dir, "operator", target)
        .await
        .unwrap();
    assert_eq!(
        e.n(&format!(
            "SELECT count(*) FROM umbrae_flag WHERE target_id = {target}"
        ))
        .await,
        0
    );
    assert_eq!(
        e.n(&format!(
            "SELECT count(*) FROM moderation_event WHERE id = {escalate}"
        ))
        .await,
        1,
        "the Umbrae case's escalate event stays"
    );
    lifecycle::disable(&pool, "operator", u).await.unwrap();
    lifecycle::delete(&pool, &dir, "operator", u).await.unwrap();
    for table in [
        "umbrae_flag",
        "umbrae_record",
        "umbrae_image",
        "umbrae_evidence",
    ] {
        assert_eq!(
            e.n(&format!("SELECT count(*) FROM {table}")).await,
            0,
            "{table}"
        );
    }
    assert_eq!(
        e.n(&format!("SELECT count(*) FROM labeler WHERE id = {u}"))
            .await,
        0
    );
}

/// The other order: deleting a flagged Umbrae labeler first takes its flag
/// and leaves the target's report, which is the target's own; the target is
/// then deleted as any labeler.
#[crate::testing::cairn_test]
async fn deleting_a_flagged_umbrae_labeler_then_its_target(pool: PgPool) {
    use crate::model::labeler::keys::KeyDir;
    use crate::model::labeler::lifecycle;
    use crate::testing::{EventFixture, TestSubject};
    let e = env(&pool, None).await;
    let u = umbrae_labeler(&pool, Kind::Moderation, "hidden", UMBRAE_ID).await;
    let target = crate::testing::labelers::second_moderation_labeler(&pool).await;
    let subject = TestSubject::account("did:plc:umbraeauthorzaaaaaaaaaaa");
    let escalate = EventFixture::new("modEventEscalate", &subject)
        .labeler(u)
        .insert(&pool)
        .await;
    let report = EventFixture::new("modEventReport", &subject)
        .labeler(target)
        .insert(&pool)
        .await;
    sqlx::query(
        "INSERT INTO umbrae_flag (labeler_id, target_id, escalate_event, report_event, created_at)
         VALUES ($1, $2, $3, $4, clock_timestamp())",
    )
    .bind(u)
    .bind(target)
    .bind(escalate)
    .bind(report)
    .execute(&pool)
    .await
    .unwrap();
    let dir = KeyDir::open(None);
    lifecycle::disable(&pool, "operator", u).await.unwrap();
    lifecycle::delete(&pool, &dir, "operator", u).await.unwrap();
    assert_eq!(e.n("SELECT count(*) FROM umbrae_flag").await, 0);
    assert_eq!(
        e.n(&format!(
            "SELECT count(*) FROM moderation_event WHERE id = {report} AND labeler_id = {target}"
        ))
        .await,
        1,
        "the target's report stays"
    );
    lifecycle::disable(&pool, "operator", target).await.unwrap();
    lifecycle::delete(&pool, &dir, "operator", target)
        .await
        .unwrap();
    assert_eq!(
        e.n(&format!(
            "SELECT count(*) FROM labeler WHERE id IN ({u}, {target})"
        ))
        .await,
        0
    );
}
