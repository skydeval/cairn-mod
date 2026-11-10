//! The emit path as a background caller uses it ( scheduler): no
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
        "did:web:labels-private.mod.example",
        Arc::new(SigningKey::from_bytes([9; 32])),
    )
}

///  S11 (S3-04): a takedown's `target_services` is decided from the
/// target match before the insert, in every mode: `appview` with no
/// target or no match, null when a target matched and rows were written.
/// Any caller value is ignored, and the chained content holds it at insert.
#[sqlx::test]
async fn takedown_target_services_follow_the_target_match(pool: PgPool) {
    use crate::config::{Did, NormalizedUrl, PdsIdentity, PdsTarget};
    let background = Index::default();
    let labelers = labelers();
    let opts = EmitOptions {
        labelers: &labelers,
        deadline: Instant::now() + std::time::Duration::from_secs(10),
        interactive_first: 0,
        background: &background,
        cascade: false,
        caller: None,
        scheduled: None,
        mailer: None,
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
    let account = |n: u32| Subject::account(&format!("did:plc:author{n}")).unwrap();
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
                .bind(format!("did:plc:author{n}"))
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
#[sqlx::test]
async fn a_background_account_takedown(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    let background = Index::default();
    let labelers = labelers();
    let opts = EmitOptions {
        labelers: &labelers,
        deadline: Instant::now() + std::time::Duration::from_secs(10),
        interactive_first: 0,
        background: &background,
        cascade: false,
        caller: None,
        scheduled: None,
        mailer: None,
    };
    // An open record of the author, to show the cascade does not run.
    let post = Subject::record(&format!("at://{AUTHOR}/app.bsky.feed.post/1")).unwrap();
    let mut report = Event::new(EventType::Report, post, "did:plc:reporter");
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
