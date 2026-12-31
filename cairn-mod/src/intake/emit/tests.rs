//! The emit path as a background caller uses it (the scheduler): no
//! role check, an explicit cascade flag, the background E5 class, and a
//! distinguishable "already taken down".

use std::sync::Arc;

use sqlx::PgPool;

use super::*;
use crate::auth::key::SigningKey;
use crate::clients::did::DidDocument;
use crate::config::Mode;
use crate::intake::tests::{AUTHOR, Index, Resolver, author_doc, intake, scoped};
use crate::model::events::is_already_taken_down;
use crate::model::subject::Subject;

/// The intake fakes' resolver also answers the target match, with the same
/// document.
impl TargetResolver for Resolver {
    async fn resolve_for_target(
        &self,
        did: &str,
        _pool: &sqlx::PgPool,
    ) -> Result<Option<Arc<DidDocument>>, sqlx::Error> {
        Ok(Some(Arc::new(author_doc(did))))
    }
}

const SCHEDULER: &str = "did:web:mod.example";

fn labelers() -> Labelers {
    Labelers::new(
        "did:web:mod.example",
        Arc::new(SigningKey::from_bytes([7; 32])),
        "did:web:labels-kryphocron.mod.example",
        Arc::new(SigningKey::from_bytes([9; 32])),
    )
}

/// A takedown's `target_services` is decided from the
/// target match before the insert, in every mode: `appview` with no
/// target or no match, null when a target matched and rows were written.
/// Any caller value is ignored, and the chained content holds it at insert.
#[crate::testing::cairn_test]
async fn takedown_target_services_follow_the_target_match(pool: PgPool) {
    use crate::config::{Did, NormalizedUrl, PdsIdentity, PdsTarget};
    let background = Index::default();
    let labelers = labelers();
    let opts = EmitOptions {
        outside: Default::default(),
        umbrae_evidence: None,
        labelers: &labelers,
        deadline: Instant::now() + std::time::Duration::from_secs(10),
        interactive_first: 0,
        background: &background,
        cascade: false,
        caller: None,
        scheduled: None,
        mailer: None,
        audience: None,
    };
    let stored = |id: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT target_services FROM moderation_event WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let target = |url: &str| PdsTarget {
        current: PdsIdentity {
            url: NormalizedUrl::https(url).unwrap(),
            did: Did::parse("did:web:pds.example").unwrap(),
        },
        previous: Vec::new(),
    };
    let account = |n: u32| Subject::account(&crate::testing::plc(&format!("author{n}"))).unwrap();
    for (n, mode, targets, want) in [
        (1, Mode::Community, vec![], Some("appview")),
        (
            2,
            Mode::Full,
            vec![target("https://other.example")],
            Some("appview"),
        ),
        (3, Mode::Full, vec![target(crate::intake::tests::PDS)], None),
        (
            4,
            Mode::Community,
            vec![target(crate::intake::tests::PDS)],
            None,
        ),
    ] {
        let mut h = intake(&pool, scoped(mode));
        let mut config = (*h.config).clone();
        config.enforcement.pds = targets;
        h.config = Arc::new(config);
        let mut ev = Event::new(EventType::Takedown, account(n), SCHEDULER);
        // A caller value never reaches the row (the handler drops it; the
        // builder overwrites it).
        ev.target_services = Some("pds".to_owned());
        let done = h.emit(&ev, &opts).await.unwrap();
        assert_eq!(stored(done.event_id).await.as_deref(), want, "case {n}");
        let rows: i64 =
            sqlx::query_scalar("SELECT count(*) FROM enforcement_outbox WHERE did = $1")
                .bind(crate::testing::plc(&format!("author{n}")))
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(rows > 0, want.is_none(), "case {n}: rows iff network");
    }
    // The chained content is final at insert: the chain verifies.
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

/// A scheduled account takedown: stored with its flag but not cascaded,
/// attributed to the DID passed in, its capture on the background class
/// only; a second one is the distinguishable refusal and writes nothing.
#[crate::testing::cairn_test]
async fn a_background_account_takedown(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let background = Index::default();
    let labelers = labelers();
    let opts = EmitOptions {
        outside: Default::default(),
        umbrae_evidence: None,
        labelers: &labelers,
        deadline: Instant::now() + std::time::Duration::from_secs(10),
        interactive_first: 0,
        background: &background,
        cascade: false,
        caller: None,
        scheduled: None,
        mailer: None,
        audience: None,
    };
    // An open record of the author, to show the cascade does not run.
    let post = Subject::record(&format!("at://{AUTHOR}/app.bsky.feed.post/1")).unwrap();
    let mut report = Event::new(EventType::Report, post, "did:plc:reporterzaaaaaaaaaaaaaaa");
    report.subject_cid = Some(crate::intake::tests::cid_of(&crate::intake::tests::value(
        "app.bsky.feed.post",
        1,
    )));
    report.report_type = Some(crate::intake::tests::REASON.to_owned());
    h.emit(&report, &opts).await.unwrap();
    let interactive = *h.index.calls.lock().unwrap();

    let mut ev = Event::new(
        EventType::Takedown,
        Subject::account(AUTHOR).unwrap(),
        SCHEDULER,
    );
    ev.acknowledge_account_subjects = true;
    ev.duration_in_hours = Some(0);
    let done = h.emit(&ev, &opts).await.unwrap();
    assert_eq!(done.target, Some(TargetMatch::NoTargets));
    let (by, meta): (String, serde_json::Value) =
        sqlx::query_as("SELECT created_by, meta FROM moderation_event WHERE id = $1")
            .bind(done.event_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(by, SCHEDULER);
    assert_eq!(meta["acknowledgeAccountSubjects"], true, "stored");
    let state: String = sqlx::query_scalar(
        "SELECT review_state FROM moderation_subject_status WHERE record_path <> ''",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(state, "open", "not cascaded");
    assert_eq!(
        *h.index.calls.lock().unwrap(),
        interactive,
        "no interactive E5 call"
    );
    assert!(*background.calls.lock().unwrap() >= 2, "profile and post");

    let events: i64 = sqlx::query_scalar("SELECT count(*) FROM moderation_event")
        .fetch_one(&pool)
        .await
        .unwrap();
    let err = h.emit(&ev, &opts).await.unwrap_err();
    assert!(is_already_taken_down(&err));
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM moderation_event")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(after, events);
}

/// An event of a moderation labeler with no
/// kryphocron twin on a `postPrivate` is `400 SubjectOutOfScope` before any read
/// or lock, every event type, and writes nothing; a public post routes to
/// its public identity.
#[crate::testing::cairn_test]
async fn a_labeler_without_a_twin_refuses_a_kryphocron_post(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let background = Index::default();
    let labelers = labelers().with_labeler(
        3,
        (
            "did:web:notwin.example",
            Arc::new(SigningKey::from_bytes([5; 32])),
        ),
        None,
    );
    let opts = moderator_opts(&labelers, &background);
    let kryphocron = Subject::record(&format!(
        "at://{AUTHOR}/tools.kryphocron.feed.postPrivate/3kp"
    ))
    .unwrap();
    for kind in [EventType::Takedown, EventType::Label, EventType::Comment] {
        let mut ev = Event::new(kind, kryphocron.clone(), "did:plc:moderatorzaaaaaaaaaaaaaa");
        ev.labeler_id = 3;
        if kind == EventType::Label {
            ev.create_label_vals = vec!["spam".to_owned()];
        }
        ev.comment = Some("x".to_owned());
        let err = h.emit(&ev, &opts).await.unwrap_err();
        assert_eq!(err.body().error, "SubjectOutOfScope", "{kind:?}");
    }
    crate::intake::tests::no_rows(&pool).await;
    assert_eq!(*h.index.calls.lock().unwrap(), 0, "no read");
}

/// Wait until a session of this database waits on a lock in a statement
/// matching `like`.
async fn wait_for_lock(pool: &PgPool, like: &str) {
    let until = Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                            WHERE datname = current_database() AND wait_event_type = 'Lock'
                              AND query LIKE $1)",
        )
        .bind(like)
        .fetch_one(pool)
        .await
        .unwrap();
        if waiting {
            return;
        }
        assert!(Instant::now() < until, "no session waited on {like}");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// A moderator's options (no scheduler row).
fn moderator_opts<'a>(labelers: &'a Labelers, background: &'a Index) -> EmitOptions<'a, Index> {
    EmitOptions {
        outside: Default::default(),
        umbrae_evidence: None,
        labelers,
        deadline: Instant::now() + std::time::Duration::from_secs(10),
        interactive_first: 8,
        background,
        cascade: false,
        caller: None,
        scheduled: None,
        mailer: None,
        audience: None,
    }
}

/// Post 1 of the author, reported (so tracked, and captured by an account
/// takedown), with its `subject_record_state` row. Returns its URI.
async fn reported_post(
    h: &crate::intake::tests::FakeIntake,
    opts: &EmitOptions<'_, Index>,
) -> String {
    let uri = format!("at://{AUTHOR}/app.bsky.feed.post/1");
    let mut report = Event::new(
        EventType::Report,
        Subject::record(&uri).unwrap(),
        "did:plc:reporterzaaaaaaaaaaaaaaa",
    );
    report.subject_cid = Some(crate::intake::tests::cid_of(&crate::intake::tests::value(
        "app.bsky.feed.post",
        1,
    )));
    report.report_type = Some(crate::intake::tests::REASON.to_owned());
    h.emit(&report, opts).await.unwrap();
    sqlx::query(
        "INSERT INTO subject_record_state (uri, did) VALUES ($1, $2) ON CONFLICT (uri) DO NOTHING",
    )
    .bind(&uri)
    .bind(AUTHOR)
    .execute(&h.pool)
    .await
    .unwrap();
    uri
}

async fn takedown_events(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM moderation_event WHERE action = 'modEventTakedown'")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Hold the chain-tip lock in a transaction of its own.
async fn hold_chain_tip(pool: &PgPool) -> sqlx::Transaction<'static, sqlx::Postgres> {
    use crate::db::locks::{CHAIN_TIP_CLASS, CHAIN_TIP_KEY};
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
        .bind(CHAIN_TIP_CLASS)
        .bind(CHAIN_TIP_KEY)
        .execute(&mut *gate)
        .await
        .unwrap();
    gate
}

/// An account takedown's event transaction never waits on a captured
/// URI's `subject_record_state` row while it holds the chain tip. Another
/// transaction takes post 1's row (as a record takedown or report of it
/// does under its URI lock) once the takedown's capture is stored and its
/// event transaction waits on the chain tip, then asks for the chain-tip
/// lock: the order that deadlocked with the outcome writes. It gets the
/// lock with no deadlock, and the takedown, run again, commits once with
/// post 1's outcome.
#[crate::testing::cairn_test]
async fn an_account_takedown_never_waits_on_a_held_row(pool: PgPool) {
    use crate::db::locks::{CHAIN_TIP_CLASS, CHAIN_TIP_KEY};
    let h = intake(&pool, scoped(Mode::Community));
    let background = Index::default();
    let labelers = labelers();
    let opts = moderator_opts(&labelers, &background);
    let post = reported_post(&h, &opts).await;
    let gate = hold_chain_tip(&pool).await;
    let ev = Event::new(
        EventType::Takedown,
        Subject::account(AUTHOR).unwrap(),
        SCHEDULER,
    );
    let driver = async {
        wait_for_lock(&pool, "SELECT pg_advisory_xact_lock%").await;
        let mut other = pool.begin().await.unwrap();
        // This side checks for a cycle first where the role may say so, so
        // a takedown that waited on the row would make it the victim.
        let superuser: bool =
            sqlx::query_scalar("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
                .fetch_one(&mut *other)
                .await
                .unwrap();
        if superuser {
            sqlx::query("SET LOCAL deadlock_timeout = '10ms'")
                .execute(&mut *other)
                .await
                .unwrap();
        }
        sqlx::query("SELECT 1 FROM subject_record_state WHERE uri = $1 FOR UPDATE")
            .bind(&post)
            .execute(&mut *other)
            .await
            .unwrap();
        gate.rollback().await.unwrap();
        // Time for the takedown to reach its outcome writes.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
            .bind(CHAIN_TIP_CLASS)
            .bind(CHAIN_TIP_KEY)
            .execute(&mut *other)
            .await
            .expect("no deadlock: the takedown never waited on the row");
        other.rollback().await.unwrap();
    };
    let (done, ()) = tokio::join!(h.emit(&ev, &opts), driver);
    done.expect("the takedown commits on a later run");
    assert_eq!(takedown_events(&pool).await, 1);
    let outcome: Option<String> =
        sqlx::query_scalar("SELECT takedown_capture FROM subject_record_state WHERE uri = $1")
            .bind(&post)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(outcome.is_some(), "post 1's outcome is written");
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

/// While another transaction keeps holding a captured URI's row, every
/// run of the account takedown's event transaction is refused at once, and
/// the moderator gets `503 SubjectBusy` with nothing written (never a
/// `500`). Once the row is free the takedown commits.
#[crate::testing::cairn_test]
async fn an_account_takedown_on_a_row_held_throughout_is_busy(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let background = Index::default();
    let labelers = labelers();
    let opts = moderator_opts(&labelers, &background);
    let post = reported_post(&h, &opts).await;
    let gate = hold_chain_tip(&pool).await;
    let ev = Event::new(
        EventType::Takedown,
        Subject::account(AUTHOR).unwrap(),
        SCHEDULER,
    );
    let driver = async {
        wait_for_lock(&pool, "SELECT pg_advisory_xact_lock%").await;
        let mut other = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM subject_record_state WHERE uri = $1 FOR UPDATE")
            .bind(&post)
            .execute(&mut *other)
            .await
            .unwrap();
        gate.rollback().await.unwrap();
        other
    };
    let emit = tokio::time::timeout(std::time::Duration::from_secs(5), h.emit(&ev, &opts));
    let (done, other) = tokio::join!(emit, driver);
    let err = done.expect("never waits on the row").unwrap_err();
    assert_eq!(err.status().as_u16(), 503);
    assert_eq!(err.body().error, "SubjectBusy");
    assert_eq!(takedown_events(&pool).await, 0);
    other.rollback().await.unwrap();
    let opts = moderator_opts(&labelers, &background);
    h.emit(&ev, &opts).await.unwrap();
    assert_eq!(takedown_events(&pool).await, 1);
}

/// A record takedown that is a deadlock's victim (SQLSTATE `40P01`)
/// runs again and commits; the moderator never sees the deadlock. The
/// deadlock is forced: another transaction holds the chain-tip lock the
/// takedown waits on while it holds post 1's row, then asks for that row.
#[crate::testing::cairn_test]
async fn a_record_takedown_that_loses_a_deadlock_runs_again(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let background = Index::default();
    let labelers = labelers();
    let opts = moderator_opts(&labelers, &background);
    let post = reported_post(&h, &opts).await;
    let mut gate = hold_chain_tip(&pool).await;
    // The takedown's backend is the one that detects the cycle (it waits
    // first, and this one waits longer before checking where the role may
    // say so).
    let superuser: bool =
        sqlx::query_scalar("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
            .fetch_one(&mut *gate)
            .await
            .unwrap();
    if superuser {
        sqlx::query("SET LOCAL deadlock_timeout = '30s'")
            .execute(&mut *gate)
            .await
            .unwrap();
    }
    let ev = Event::new(
        EventType::Takedown,
        Subject::record(&post).unwrap(),
        SCHEDULER,
    );
    let driver = async {
        wait_for_lock(&pool, "SELECT pg_advisory_xact_lock%").await;
        sqlx::query("UPDATE subject_record_state SET did = did WHERE uri = $1")
            .bind(&post)
            .execute(&mut *gate)
            .await
            .expect("the takedown is the deadlock's victim");
        gate.rollback().await.unwrap();
    };
    let (done, ()) = tokio::join!(h.emit(&ev, &opts), driver);
    done.expect("the takedown commits on a later run");
    assert_eq!(takedown_events(&pool).await, 1);
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

/// A report about a kryphocron post carries no attached Umbrae post: each
/// would open a thread of its own under one event. One about the author's
/// account does.
#[cfg(feature = "umbrae")]
#[test]
fn evidence_is_attached_to_an_account_report_only() {
    use crate::config::UmbraePosts;
    let umbrae = UmbraeUri::parse_post(&format!(
        "at:space/{AUTHOR}/tools.umbrae.space/3kgroupaaaaa2/{AUTHOR}/tools.umbrae.post/3kpostaaaaaa2"
    ))
    .unwrap();
    let evidence = (umbrae, None);
    let check = |subject: &str| {
        let ev = Event::new(
            EventType::Report,
            Subject::parse_live(subject, None).unwrap(),
            SCHEDULER,
        );
        check_umbrae(&ev, Some(&evidence), UmbraePosts::Read)
    };
    let post = format!("at://{AUTHOR}/tools.kryphocron.feed.postPrivate/3kpost");
    assert!(check(AUTHOR).is_ok());
    assert!(check(&post).is_err());
}
