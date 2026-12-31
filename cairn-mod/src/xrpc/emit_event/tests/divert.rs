//! `modEventDivert` through `emitEvent`: every check before the uploads,
//! the uploads (the scripted [`FakeDiverter`]), the divert event on its own,
//! the follow-up takedown, and the intent row of each.

use super::*;
use crate::config::{BlobDivertConfig, NormalizedUrl};
use crate::intake::emit::DIVERT_SIDE_EFFECT;
use crate::outside::Stop;
use crate::outside::divert::{BlobEnd, FakeDiverter};

/// A route whose intake has `[blob_divert]` and whose state holds
/// `diverter` (none: no section and no diverter).
fn divert_route(
    e: &crate::xrpc::tests::Env,
    pool: &PgPool,
    diverter: Option<Arc<FakeDiverter>>,
) -> Route {
    let app = AppState {
        divert: diverter
            .clone()
            .map(|d| d as Arc<dyn crate::outside::divert::Diverter>),
        stop: Stop::default(),
        ..e.state.clone()
    };
    let mut r = route(app, pool, Mode::Community, true);
    if diverter.is_some() {
        let mut h = crate::intake::tests::intake(pool, scoped(Mode::Community));
        let mut c = (*r.intake.config).clone();
        c.blob_divert = Some(BlobDivertConfig {
            url: NormalizedUrl::https("https://divert.example").unwrap(),
            password_file: "/unused".into(),
            max_bytes: 1 << 20,
        });
        h.config = Arc::new(c);
        r.intake = Arc::new(h);
    }
    r
}

fn divert_body(uri: &str, v: &Value, cids: &[String]) -> Value {
    json!({"event": event("modEventDivert", json!({"comment": "csam"})),
           "subject": record(uri, &cid_of(v)), "subjectBlobCids": cids})
}

async fn intents(pool: &PgPool) -> Vec<(String, Option<i64>, Option<String>)> {
    sqlx::query_as("SELECT outcome, event_id, host FROM outside_call_intent ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// Without `[blob_divert]`, Ozone's refusal; with it, the blobs go out,
/// the divert event records them (`meta.divertedCids`, `meta.divertService`)
/// and its intent row, then the follow-up takedown takes the record down.
/// The answer is the divert event.
#[crate::testing::cairn_test]
async fn a_divert_uploads_records_and_takes_the_record_down(pool: PgPool) {
    let e = env(&pool).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let uri = pub_uri();
    let v = post_with_image(&blob(3));

    let none = divert_route(&e, &pool, None);
    *none.intake.index.answer.lock().unwrap() = Some(e5_version(&v));
    let err = emit(&none, &m, &divert_body(&uri, &v, &[blob(3)]))
        .await
        .unwrap_err();
    assert_eq!(status_of(&err), (400, "InvalidRequest".to_owned()));
    assert_eq!(
        err.body().message.as_deref(),
        Some("BlobDiverter not configured for this service")
    );

    let fake = Arc::new(FakeDiverter::default());
    let r = divert_route(&e, &pool, Some(fake.clone()));
    *r.intake.index.answer.lock().unwrap() = Some(e5_version(&v));
    let out = ok(&r, &m, &divert_body(&uri, &v, &[blob(3)])).await;
    assert_eq!(out["event"]["$type"], ty("modEventDivert"));
    assert_eq!(*fake.asked.lock().unwrap(), [blob(3)]);
    let divert_id = out["id"].as_i64().unwrap();
    let meta: Value = sqlx::query_scalar("SELECT meta FROM moderation_event WHERE id = $1")
        .bind(divert_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(meta["divertedCids"], json!([blob(3)]));
    assert_eq!(meta["divertService"], "https://divert.example");
    let (td, comment, by): (i64, Option<String>, String) = sqlx::query_as(
        "SELECT id, comment, created_by FROM moderation_event WHERE action = 'modEventTakedown'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(td > divert_id);
    assert_eq!(comment.as_deref(), Some(DIVERT_SIDE_EFFECT));
    assert_eq!(by, MODERATOR);
    assert_eq!(active(&pool, &uri).await, ["!takedown"]);
    assert_eq!(
        intents(&pool).await,
        [(
            "recorded".to_owned(),
            Some(divert_id),
            Some("https://divert.example".to_owned())
        )]
    );
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());

    // Already taken down: the blobs still go out and the divert is
    // recorded; the follow-up answers the takedown's refusal and writes no
    // second takedown.
    let err = emit(&r, &m, &divert_body(&uri, &v, &[blob(3)]))
        .await
        .unwrap_err();
    assert!(is_already_taken_down(&err), "{err:?}");
    assert_eq!(fake.asked.lock().unwrap().len(), 2);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM moderation_event WHERE action = 'modEventDivert'"
        )
        .await,
        2
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM moderation_event WHERE action = 'modEventTakedown'"
        )
        .await,
        1
    );
}

/// Every refusal cairn can give comes before the first upload: a CID the
/// record does not name, a divert while the server is stopping, an author
/// whose PDS does not resolve. Nothing is sent, and no event or intent row
/// is written.
#[crate::testing::cairn_test]
async fn the_checks_run_before_anything_is_sent(pool: PgPool) {
    let e = env(&pool).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let uri = pub_uri();
    let v = post_with_image(&blob(3));
    let fake = Arc::new(FakeDiverter::default());
    let r = divert_route(&e, &pool, Some(fake.clone()));
    *r.intake.index.answer.lock().unwrap() = Some(e5_version(&v));

    let err = emit(&r, &m, &divert_body(&uri, &v, &[blob(4)]))
        .await
        .unwrap_err();
    assert_eq!(status_of(&err), (400, "BlobNotInRecord".to_owned()));

    r.app.stop.begin();
    let err = emit(&r, &m, &divert_body(&uri, &v, &[blob(3)]))
        .await
        .unwrap_err();
    assert_eq!(status_of(&err), (503, "Unavailable".to_owned()));
    assert_eq!(
        err.body().message.as_deref(),
        Some("the server is stopping")
    );

    let gone = Arc::new(FakeDiverter {
        unresolvable: true,
        ..FakeDiverter::default()
    });
    let r = divert_route(&e, &pool, Some(gone.clone()));
    *r.intake.index.answer.lock().unwrap() = Some(e5_version(&v));
    let err = emit(&r, &m, &divert_body(&uri, &v, &[blob(3)]))
        .await
        .unwrap_err();
    assert_eq!(err.status().as_u16(), 500);

    assert!(fake.asked.lock().unwrap().is_empty());
    assert!(gone.asked.lock().unwrap().is_empty());
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        0
    );
    assert!(intents(&pool).await.is_empty());
}

/// A blob that did not go out answers `502 UpstreamFailure` and writes no
/// event; the intent row says what may have been sent: `not_sent` when
/// every blob was definitely refused, `unknown` when one may have reached
/// the service, `unrecorded` when some blobs went out.
#[crate::testing::cairn_test]
async fn a_failed_upload_writes_no_event_and_settles_its_intent(pool: PgPool) {
    let e = env(&pool).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let uri = pub_uri();
    let mut v = post_with_image(&blob(3));
    v["embed"]["images"].as_array_mut().unwrap().push(
        json!({"alt": "", "image": {"$type": "blob", "ref": {"$link": blob(5)},
                                          "mimeType": "image/jpeg", "size": 10}}),
    );
    let cases = [
        (
            vec![(blob(3), BlobEnd::Refused), (blob(5), BlobEnd::Refused)],
            "not_sent",
        ),
        (
            vec![(blob(3), BlobEnd::Refused), (blob(5), BlobEnd::Unknown)],
            "unknown",
        ),
        (vec![(blob(3), BlobEnd::Refused)], "unrecorded"),
    ];
    for (ends, want) in cases {
        let fake = Arc::new(FakeDiverter {
            ends: ends.into_iter().collect(),
            ..FakeDiverter::default()
        });
        let r = divert_route(&e, &pool, Some(fake.clone()));
        *r.intake.index.answer.lock().unwrap() = Some(e5_version(&v));
        let err = emit(&r, &m, &divert_body(&uri, &v, &[blob(3), blob(5)]))
            .await
            .unwrap_err();
        assert_eq!(
            status_of(&err),
            (502, "UpstreamFailure".to_owned()),
            "{want}"
        );
        assert_eq!(fake.asked.lock().unwrap().len(), 2, "every blob settles");
        let last = intents(&pool).await.pop().unwrap();
        assert_eq!((last.0.as_str(), last.1), (want, None));
    }
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        0
    );
}

/// A recording run that finds its intent row already `recorded` (an
/// earlier run's commit landed unseen) writes nothing and answers that
/// event: the divert then goes on to its one follow-up takedown.
#[crate::testing::cairn_test]
async fn a_run_after_a_landed_commit_records_nothing_twice(pool: PgPool) {
    use crate::outside::intent::{self, Kind, NewIntent};
    let e = env(&pool).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    // An email event, then an intent row already settled `recorded` with it.
    let (r, _mailer) = {
        let mailer = Arc::new(crate::communication::send::fake::FakeMailer::default());
        let mut r = route(e.state.clone(), &pool, Mode::Community, false);
        r.mailer = Some(mailer.clone());
        (r, mailer)
    };
    let out = ok(
        &r,
        &m,
        &body(
            event("modEventEmail", json!({"subjectLine": "s", "content": "c"})),
            account(AUTHOR),
        ),
    )
    .await;
    let first = out["id"].as_i64().unwrap();
    let id = intent::insert(
        &pool,
        crate::outside::NO_SERVE,
        &NewIntent {
            kind: Kind::Email,
            labeler_id: crate::model::labeler::PRIMARY,
            subject_did: AUTHOR,
            subject_uri: None,
            host: None,
            created_by: MODERATOR,
        },
    )
    .await
    .unwrap();
    let mut s = intent::Settlement::of(intent::Outcome::Recorded, json!({}));
    s.event_id = Some(first);
    assert_eq!(
        intent::settle(&pool, id, &s).await,
        intent::Settled::Updated
    );
    // The scheduler's fired email, recorded under that row.
    let background = Index::default();
    let opts = crate::intake::emit::EmitOptions {
        outside: crate::intake::emit::OutsideCalls {
            retry: crate::intake::emit::RetryBudget::PostCall(crate::intake::emit::Landed::Intent(
                id,
            )),
            ..Default::default()
        },
        umbrae_evidence: None,
        labelers: &e.state.labelers,
        deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(10),
        interactive_first: 0,
        background: &background,
        cascade: false,
        caller: None,
        scheduled: Some(1),
        mailer: None,
        audience: None,
    };
    let mut ev = crate::model::events::Event::new(
        EventType::Email,
        crate::model::subject::Subject::account(AUTHOR).unwrap(),
        MODERATOR,
    );
    ev.email_subject_line = Some("s".into());
    ev.email_content = Some("c".into());
    let before = count(&pool, "SELECT count(*) FROM moderation_event").await;
    let done = r.intake.emit(&ev, &opts).await.unwrap();
    assert_eq!(done.event_id, first, "the landed event, not a second one");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        before
    );
}

/// A divert of a closed kryphocron post is refused before anything is read
/// or sent, whether or not cairn holds the post; once a report opened it,
/// its blobs go out.
#[crate::testing::cairn_test]
async fn a_closed_post_is_never_diverted(pool: PgPool) {
    let e = env(&pool).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let fake = Arc::new(FakeDiverter::default());
    let r = divert_route(&e, &pool, Some(fake.clone()));
    let v = kryphocron_with_image(&blob(5));
    *r.intake.index.answer.lock().unwrap() = Some(e5_version(&v));
    let held = TestSubject::kryphocron_post(AUTHOR, "3kheld");
    VersionFixture::new(&held, &cid_of(&v))
        .value(encode_block(&value_from_json(&v).unwrap()).unwrap())
        .insert(&pool)
        .await;
    let absent = TestSubject::kryphocron_post(AUTHOR, "3knone");
    for s in [&held, &absent] {
        let err = emit(&r, &m, &divert_body(&s.uri().unwrap(), &v, &[blob(5)]))
            .await
            .unwrap_err();
        assert_eq!(status_of(&err), (403, "NotRevealable".to_owned()));
    }
    assert!(fake.asked.lock().unwrap().is_empty());
    assert_eq!(*r.intake.index.calls.lock().unwrap(), 0);
    assert!(intents(&pool).await.is_empty());
    EventFixture::new("modEventReport", &held)
        .insert(&pool)
        .await;
    ok(&r, &m, &divert_body(&held.uri().unwrap(), &v, &[blob(5)])).await;
    assert_eq!(*fake.asked.lock().unwrap(), [blob(5)]);
}

/// A divert's `reportAction` is its takedown's: the reports close with the
/// takedown and link to it. What the takedown would refuse is refused before
/// the first upload; a report closed while the blobs go out refuses the
/// takedown, leaves the divert recorded and the other report open.
#[crate::testing::cairn_test]
async fn a_divert_closes_with_its_takedown(pool: PgPool) {
    use crate::testing::fixtures::{ReportFixture, TestSubject};
    let e = env(&pool).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let uri = pub_uri();
    let path = uri.split('/').skip(3).collect::<Vec<_>>().join("/");
    let subject = TestSubject {
        did: AUTHOR.to_owned(),
        record_path: path,
    };
    let (a, _) = ReportFixture::new(&subject).insert(&pool).await;
    let (b, _) = ReportFixture::new(&subject).insert(&pool).await;
    let v = post_with_image(&blob(3));
    let body = |ra: Value| {
        let mut b = divert_body(&uri, &v, &[blob(3)]);
        b["reportAction"] = ra;
        b
    };
    let hold = Arc::new(tokio::sync::Notify::new());
    let fake = Arc::new(FakeDiverter {
        hold: Some(hold.clone()),
        ..FakeDiverter::default()
    });
    let r = divert_route(&e, &pool, Some(fake.clone()));
    *r.intake.index.answer.lock().unwrap() = Some(e5_version(&v));
    for (ra, code) in [
        (json!({"ids": [b + 1000]}), "InvalidRequest"),
        (json!({"allOwned": true}), "InvalidRequest"),
        (
            json!({"all": true, "subjectTypes": ["record"]}),
            "InvalidRequest",
        ),
        (
            json!({"ids": [a], "note": format!(
                "see at://{AUTHOR}/space/tools.umbrae.post/3kg/{AUTHOR}/tools.umbrae.post/3kp")}),
            "UmbraePostUriInText",
        ),
    ] {
        // A build without Umbrae support knows of no Umbrae post.
        if code == "UmbraePostUriInText" && !cfg!(feature = "umbrae") {
            continue;
        }
        let err = emit(&r, &m, &body(ra.clone())).await.unwrap_err();
        assert_eq!(status_of(&err), (400, code.to_owned()), "{ra}");
    }
    assert!(fake.asked.lock().unwrap().is_empty(), "nothing was sent");
    let events = "SELECT count(*) FROM moderation_event WHERE action <> 'modEventReport'";
    assert_eq!(count(&pool, events).await, 0);

    // One report closed while the blobs are on their way.
    let racing = async {
        // Bounded: a request refused before the send would wait here for good.
        for _ in 0..12_000 {
            if !fake.asked.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        sqlx::query("UPDATE report SET status = 'closed' WHERE id = $1")
            .bind(a)
            .execute(&pool)
            .await
            .unwrap();
        hold.notify_one();
    };
    let sent = body(json!({"ids": [a, b]}));
    let (out, ()) = tokio::join!(emit(&r, &m, &sent), racing);
    let refused = status_of(&out.unwrap_err());
    assert_eq!(refused.0, 400, "{refused:?}");
    assert!(!fake.asked.lock().unwrap().is_empty(), "{refused:?}");
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM moderation_event WHERE action <> 'modEventReport' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(actions, ["modEventDivert"], "the divert stays recorded");
    let state = |id: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (String, Option<Vec<i64>>)>(
                "SELECT status, action_event_ids FROM report WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(state(b).await, ("open".to_owned(), None));

    // And one that goes through.
    hold.notify_one();
    ok(&r, &m, &body(json!({"ids": [b], "note": "gone"}))).await;
    let td: i64 =
        sqlx::query_scalar("SELECT id FROM moderation_event WHERE action = 'modEventTakedown'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(state(b).await, ("closed".to_owned(), Some(vec![td])));
}
