//! The case model: grouping by subject, an appeal on its own, the order,
//! and the visibility rules (strict-access queues, a labeler the member
//! does not see, kryphocron posts read only by the team); the story's
//! sentences for every event and activity type.

use axum::http::HeaderMap;
use chrono::{Duration, SubsecRound, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::story::{
    EventFacts, activity_sentence, event_sentence, for_how_long, reported_line, short_reason,
};
use super::*;
use crate::auth::roles::{Role, add_member};
use crate::model::events::{APPEAL_REASONS, EventType};
use crate::model::reports::ActivityType;
use crate::testing::fixtures::{ReportFixture, TestSubject, VersionFixture};
use crate::ui::reports_tests::{ADMIN, MODERATOR, RUDE, SPAM, queue, signed_in_as};

const A: &str = "did:plc:caseazaaaaaaaaaaaaaaaaaa";
const B: &str = "did:plc:casebzaaaaaaaaaaaaaaaaaa";
const OTHER: &str = "did:plc:caseotherzaaaaaaaaaaaaaa";
const R1: &str = "did:plc:casereporteronezaaaaaaa";
const R2: &str = "did:plc:casereportertwozaaaaaaa";

fn viewer(did: &str, role: Role) -> Viewer<'_> {
    Viewer {
        did,
        role: role.into(),
        labeler_id: 1,
        umbrae: None,
        kryphocron: None,
    }
}

async fn report(pool: &PgPool, s: &TestSubject, reason: &str, reporter: &str) -> i64 {
    ReportFixture {
        reporter: reporter.to_owned(),
        ..ReportFixture::new(s).reason(reason)
    }
    .insert(pool)
    .await
    .0
}

async fn set(pool: &PgPool, id: i64, sql: &str) {
    sqlx::query(&format!("UPDATE report SET {sql} WHERE id = $1"))
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
}

async fn cases(pool: &PgPool, v: Viewer<'_>, filter: CaseFilter) -> Vec<CaseSummary> {
    CaseQueue::gather(pool, v, filter).await.unwrap().cases
}

fn keys(c: &[CaseSummary]) -> Vec<String> {
    c.iter().map(|c| c.key.to_param()).collect()
}

/// A signed-in member's session, as a screen gets it.
async fn session(pool: &PgPool, did: &str, role: Role) -> Session {
    let who = signed_in_as(pool, did, role).await;
    let mut h = HeaderMap::new();
    h.insert("cookie", who.cookie.parse().unwrap());
    crate::ui::signed_in(pool, &h).await.unwrap()
}

#[test]
fn a_key_reads_back() {
    for p in [
        "a:12",
        "r:did:plc:x",
        "r:at://did:plc:x/app.bsky.feed.post/1",
        "r:at://did:plc:x/chat.bsky.convo.message/m c1",
    ] {
        assert_eq!(CaseKey::parse(1, p).unwrap().to_param(), p);
    }
    for bad in ["", "x:1", "a:", "a:x", "r:"] {
        assert!(CaseKey::parse(1, bad).is_none(), "{bad}");
    }
}

#[test]
fn the_order_is_overdue_then_priority_then_age() {
    let t = Utc::now();
    let rank = |overdue, priority, mins: i64, tie: &str| Rank {
        overdue,
        priority,
        oldest: t - Duration::minutes(mins),
        tie: tie.to_owned(),
    };
    let mut v = [
        rank(false, None, 100, "old-unscored"),
        rank(false, Some(5), 1, "new-high"),
        rank(true, None, 1, "overdue"),
        rank(false, Some(5), 50, "old-high"),
        rank(false, Some(1), 500, "oldest-low"),
    ];
    v.sort();
    let order: Vec<&str> = v.iter().map(|r| r.tie.as_str()).collect();
    assert_eq!(
        order,
        [
            "overdue",
            "old-high",
            "new-high",
            "oldest-low",
            "old-unscored"
        ]
    );
}

/// A subject's reports are one case, a record of the account another, an
/// appeal its own; the tabs, the order and paging.
#[crate::testing::cairn_test]
async fn cases_group_by_subject_and_appeals_stand_alone(pool: PgPool) {
    add_member(&pool, MODERATOR, Role::Moderator).await.unwrap();
    let v = viewer(MODERATOR, Role::Moderator);
    let acct = TestSubject::account(A);
    let post = TestSubject::public_post(A, "3cs1");
    let a1 = report(&pool, &acct, SPAM, R1).await;
    let a2 = report(&pool, &acct, RUDE, R2).await;
    let a3 = report(&pool, &acct, SPAM, R1).await;
    let p1 = report(&pool, &post, SPAM, R1).await;
    let appeal = report(&pool, &acct, APPEAL_REASONS[0], A).await;
    let b1 = report(&pool, &TestSubject::account(B), SPAM, R1).await;
    // A closed report and a muted one are no part of any case.
    let closed = report(&pool, &acct, SPAM, R2).await;
    set(&pool, closed, "status = 'closed'").await;
    let muted = report(&pool, &TestSubject::account(OTHER), SPAM, R1).await;
    set(&pool, muted, "is_muted = true").await;
    // B's report is overdue; the post's has the highest score.
    set(
        &pool,
        b1,
        "priority_target_minutes = 1, created_at = clock_timestamp() - interval '1 hour'",
    )
    .await;
    set(&pool, p1, "priority_score = 9").await;
    set(&pool, a2, "priority_score = 3").await;

    let all = cases(&pool, v, CaseFilter::default()).await;
    assert_eq!(
        keys(&all),
        [
            format!("r:{B}"),
            format!("r:at://{A}/app.bsky.feed.post/3cs1"),
            format!("r:{A}"),
            format!("a:{appeal}"),
        ]
    );
    let a = &all[2];
    assert_eq!((a.report_count, a.reporter_count), (3, 2));
    assert_eq!(a.reasons, [(SPAM.to_owned(), 2), (RUDE.to_owned(), 1)]);
    assert_eq!(a.top_reason, "misleading spam");
    assert_eq!(a.anchor_report, a2, "the highest priority");
    assert_eq!(a.priority_score, Some(3));
    assert!(all[0].overdue && !a.overdue);
    assert_eq!(all[3].key.kind, CaseKind::Appeal);
    assert_eq!(all[3].report_count, 1);
    assert!(!keys(&all).iter().any(|k| k.contains(OTHER)), "muted");
    let _ = a1;

    // Appeals only; Mine; Escalated.
    let appeals = cases(
        &pool,
        v,
        CaseFilter {
            tab: CaseTab::Appeals,
            ..CaseFilter::default()
        },
    )
    .await;
    assert_eq!(keys(&appeals), [format!("a:{appeal}")]);
    set(
        &pool,
        p1,
        &format!("assigned_to = '{MODERATOR}', status = 'assigned'"),
    )
    .await;
    set(&pool, a3, "status = 'escalated'").await;
    let mine = cases(
        &pool,
        v,
        CaseFilter {
            tab: CaseTab::Mine,
            ..CaseFilter::default()
        },
    )
    .await;
    assert_eq!(keys(&mine), [format!("r:at://{A}/app.bsky.feed.post/3cs1")]);
    assert_eq!(mine[0].claimed_by.as_deref(), Some(MODERATOR));
    let esc = cases(
        &pool,
        v,
        CaseFilter {
            tab: CaseTab::Escalated,
            ..CaseFilter::default()
        },
    )
    .await;
    assert_eq!(keys(&esc), [format!("r:{A}")]);
    assert_eq!(esc[0].report_count, 1, "the escalated report only");

    // Paging: one at a time after a key, skipping one; a key no longer
    // listed starts from the top.
    let q = CaseQueue::gather(
        &pool,
        v,
        CaseFilter {
            after: Some(format!("r:{B}")),
            skip: vec![format!("r:{A}")],
            limit: 1,
            ..CaseFilter::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        keys(&q.cases),
        [format!("r:at://{A}/app.bsky.feed.post/3cs1")]
    );
    assert_eq!(q.remaining, 3, "the skipped case is not counted");
    assert_eq!(q.next_cursor, Some(q.cases[0].key.to_param()));
    let q = CaseQueue::gather(
        &pool,
        v,
        CaseFilter {
            after: Some("r:did:plc:gonezaaaaaaaaaaaaaaaaaaa".to_owned()),
            limit: 1,
            ..CaseFilter::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(keys(&q.cases), [format!("r:{B}")]);
}

/// A report in a strict queue hidden from the member is in no case, no
/// count, no claim and no full case; choosing the queue is refused; a
/// member of the queue and an admin see it.
#[crate::testing::cairn_test]
async fn a_strict_queue_report_is_never_in_a_members_case(pool: PgPool) {
    let strict = queue(&pool, "Strict queue", true).await;
    let acct = TestSubject::account(A);
    let visible = report(&pool, &acct, SPAM, R1).await;
    let hidden_a = report(&pool, &acct, RUDE, R2).await;
    set(
        &pool,
        hidden_a,
        &format!("queue_id = {strict}, status = 'assigned', assigned_to = '{OTHER}', priority_score = 50, priority_target_minutes = 1, created_at = clock_timestamp() - interval '1 day'"),
    )
    .await;
    let hidden_b = report(&pool, &TestSubject::account(B), SPAM, R1).await;
    set(
        &pool,
        hidden_b,
        &format!("queue_id = {strict}, status = 'queued'"),
    )
    .await;
    let hidden_appeal = report(&pool, &acct, APPEAL_REASONS[0], A).await;
    set(
        &pool,
        hidden_appeal,
        &format!("queue_id = {strict}, status = 'queued'"),
    )
    .await;

    let s = session(&pool, MODERATOR, Role::Moderator).await;
    let v = Viewer::from(&s);
    for tab in [
        CaseTab::All,
        CaseTab::Mine,
        CaseTab::Escalated,
        CaseTab::Appeals,
    ] {
        let q = CaseQueue::gather(
            &pool,
            v,
            CaseFilter {
                tab,
                ..CaseFilter::default()
            },
        )
        .await
        .unwrap();
        for c in &q.cases {
            assert_eq!(c.key.subject, A, "{tab:?}: {:?}", c.key);
            assert_eq!(c.key.kind, CaseKind::Reports, "{tab:?}");
        }
    }
    let q = CaseQueue::gather(&pool, v, CaseFilter::default())
        .await
        .unwrap();
    assert_eq!(q.remaining, 1);
    let a = &q.cases[0];
    assert_eq!(a.report_count, 1);
    assert_eq!(a.anchor_report, visible);
    assert_eq!(a.reasons, [(SPAM.to_owned(), 1)]);
    assert!(a.claimed_by.is_none(), "the hidden report's claim");
    assert!(!a.overdue && a.priority_score.is_none(), "its priority");
    // The hidden queue itself: refused, as on the Reports screen.
    let e = CaseQueue::gather(
        &pool,
        v,
        CaseFilter {
            queue: Some(strict),
            ..CaseFilter::default()
        },
    )
    .await
    .unwrap_err();
    assert!(format!("{e:?}").contains("QueueNotFound"), "{e:?}");
    // The full case: only the visible report; no case for B or the appeal.
    let cfg = PanelConfig::default();
    let key = |p: &str| CaseKey::parse(1, p).unwrap();
    let case = Case::load(&pool, &cfg, &s, &key(&format!("r:{A}")))
        .await
        .unwrap()
        .expect("A's case");
    let ids: Vec<i64> = case.reports.iter().map(|r| r.id).collect();
    assert_eq!(ids, [visible]);
    assert!(
        case.story
            .iter()
            .all(|l| !l.text.contains(&format!("#{hidden_a}"))),
        "{:?}",
        case.story
    );
    assert!(
        Case::load(&pool, &cfg, &s, &key(&format!("r:{B}")))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        Case::load(&pool, &cfg, &s, &key(&format!("a:{hidden_appeal}")))
            .await
            .unwrap()
            .is_none()
    );
    // Another labeler's key: none.
    let mut other = key(&format!("r:{A}"));
    other.labeler_id = 2;
    assert!(Case::load(&pool, &cfg, &s, &other).await.unwrap().is_none());

    // An admin sees every report.
    let admin = viewer(ADMIN, Role::Admin);
    add_member(&pool, ADMIN, Role::Admin).await.unwrap();
    let all = cases(&pool, admin, CaseFilter::default()).await;
    assert_eq!(all.len(), 3, "{:?}", keys(&all));
    let a = all
        .iter()
        .find(|c| c.key.to_param() == format!("r:{A}"))
        .unwrap();
    assert_eq!(a.report_count, 2);
    assert_eq!(a.claimed_by.as_deref(), Some(OTHER));
    // A member of the strict queue too.
    sqlx::query(
        "INSERT INTO moderator_assignment (did, queue_id, start_at)
         VALUES ($1, $2, clock_timestamp() - interval '1 minute')",
    )
    .bind(MODERATOR)
    .bind(strict)
    .execute(&pool)
    .await
    .unwrap();
    let all = cases(&pool, v, CaseFilter::default()).await;
    assert_eq!(all.len(), 3);
}

/// The case lists by layer. A viewer whose labeler has an Umbrae layer (a
/// labeler row of its own) lists that row's cases beside its own, each case
/// keyed on the row it is stored on; narrowed to the labeler's own rows it
/// lists the kryphocron posts' cases only, or everything but them, and
/// never the Umbrae layer's; on the layer's row, that row's alone. A case
/// from a link (keyed on the labeler) is found among them whichever row
/// holds it.
#[crate::testing::cairn_test]
async fn the_case_lists_read_each_layer(pool: PgPool) {
    use crate::model::labeler::registry::Kind;
    use crate::testing::labelers::{assign, umbrae_labeler};
    let u = umbrae_labeler(
        &pool,
        Kind::Moderation,
        "layer",
        "did:web:mod.example:labeler:abcdefghijklmnopqrstuvwxyz",
    )
    .await;
    add_member(&pool, MODERATOR, Role::Moderator).await.unwrap();
    assign(&pool, MODERATOR, u, "moderator").await;
    let public = TestSubject::account(A);
    let kryphocron = TestSubject::kryphocron_post(B, "3klayer");
    let umbrae = TestSubject::account(OTHER);
    report(&pool, &public, SPAM, R1).await;
    report(&pool, &kryphocron, SPAM, R1).await;
    let on_layer = report(&pool, &umbrae, SPAM, R1).await;
    sqlx::query("UPDATE report SET labeler_id = $2 WHERE id = $1")
        .bind(on_layer)
        .bind(u)
        .execute(&pool)
        .await
        .unwrap();
    let base = viewer(MODERATOR, Role::Moderator);
    let subjects = |c: &[CaseSummary]| {
        let mut s: Vec<String> = c.iter().map(|c| c.key.subject.clone()).collect();
        s.sort();
        s
    };
    let sorted = |mut v: Vec<String>| {
        v.sort();
        v
    };
    let (p, k, um) = (
        public.uri_or_did(),
        kryphocron.uri_or_did(),
        umbrae.uri_or_did(),
    );

    // Every layer.
    let all = Viewer {
        umbrae: Some(u),
        ..base
    };
    let listed = cases(&pool, all, CaseFilter::default()).await;
    assert_eq!(
        subjects(&listed),
        sorted(vec![p.clone(), k.clone(), um.clone()])
    );
    for c in &listed {
        let row = if c.key.subject == um { u } else { 1 };
        assert_eq!(c.key.labeler_id, row, "{}", c.key.subject);
    }
    // A key as a link names it (the labeler's) still finds the layer's case.
    let after = CaseKey::parse(1, &format!("r:{um}")).unwrap();
    assert!(listed.iter().any(|c| after.same(&c.key)));

    // The labeler's own rows alone, then each of their two layers.
    let own = cases(&pool, base, CaseFilter::default()).await;
    assert_eq!(subjects(&own), sorted(vec![p.clone(), k.clone()]));
    let only_public = Viewer {
        kryphocron: Some(false),
        ..base
    };
    assert_eq!(
        subjects(&cases(&pool, only_public, CaseFilter::default()).await),
        [p]
    );
    let only_kryphocron = Viewer {
        kryphocron: Some(true),
        ..base
    };
    assert_eq!(
        subjects(&cases(&pool, only_kryphocron, CaseFilter::default()).await),
        [k]
    );
    // The Umbrae layer's row alone.
    let only_umbrae = Viewer {
        labeler_id: u,
        ..base
    };
    let listed = cases(&pool, only_umbrae, CaseFilter::default()).await;
    assert_eq!(
        subjects(&listed),
        if crate::model::labeler::umbrae_gate::SUPPORTED {
            vec![um]
        } else {
            Vec::new()
        }
    );
}

/// A labeler the member does not see has no cases for them: an Umbrae
/// labeler without their role (and, without Umbrae support, for anyone).
#[crate::testing::cairn_test]
async fn a_labeler_the_member_does_not_see_has_no_cases(pool: PgPool) {
    use crate::model::labeler::registry::Kind;
    use crate::model::labeler::umbrae_gate::SUPPORTED;
    use crate::testing::labelers::{assign, umbrae_labeler};
    let u = umbrae_labeler(
        &pool,
        Kind::Moderation,
        "hidden",
        "did:web:mod.example:labeler:abcdefghijklmnopqrstuvwxyz",
    )
    .await;
    let id = report(&pool, &TestSubject::account(A), SPAM, R1).await;
    sqlx::query("UPDATE report SET labeler_id = $2 WHERE id = $1")
        .bind(id)
        .bind(u)
        .execute(&pool)
        .await
        .unwrap();
    add_member(&pool, OTHER, Role::Moderator).await.unwrap();
    add_member(&pool, MODERATOR, Role::Moderator).await.unwrap();
    assign(&pool, MODERATOR, u, "moderator").await;
    let on_u = |did| Viewer {
        did,
        role: Role::Moderator.into(),
        labeler_id: u,
        umbrae: None,
        kryphocron: None,
    };
    assert!(
        cases(&pool, on_u(OTHER), CaseFilter::default())
            .await
            .is_empty()
    );
    let holder = cases(&pool, on_u(MODERATOR), CaseFilter::default()).await;
    assert_eq!(holder.len(), usize::from(SUPPORTED), "{:?}", keys(&holder));
}

/// A kryphocron post's excerpt is decoded for a member of the moderation team
/// only, with its media; anyone else gets the not-shown line and no media.
#[crate::testing::cairn_test]
async fn a_kryphocron_posts_excerpt_is_the_teams_only(pool: PgPool) {
    use crate::ui::kryphocron_tests::{MARK_TEXT, post, stored};
    let author = crate::intake::tests::AUTHOR;
    let (cid, block) = stored(&post("3cs9", json!({})));
    let subject = TestSubject::kryphocron_post(author, "3cs9");
    VersionFixture::new(&subject, &cid)
        .value(block)
        .insert(&pool)
        .await;
    report(&pool, &subject, SPAM, R1).await;
    add_member(&pool, MODERATOR, Role::Moderator).await.unwrap();
    let team = cases(
        &pool,
        viewer(MODERATOR, Role::Moderator),
        CaseFilter::default(),
    )
    .await;
    assert_eq!(team.len(), 1);
    assert!(team[0].excerpt.contains(MARK_TEXT), "{:?}", team[0].excerpt);
    let outsider = cases(&pool, viewer(OTHER, Role::Triage), CaseFilter::default()).await;
    assert_eq!(outsider[0].excerpt, preview::NOT_SHOWN);
    assert!(outsider[0].media.is_empty());
    assert!(!format!("{outsider:?}").contains(MARK_TEXT));
}

/// A gallery post's case carries every picture of the gallery with its alt
/// text, each a blob the media path serves for its author; a kryphocron
/// one's are the moderation team's only.
#[crate::testing::cairn_test]
async fn a_gallery_posts_case_carries_its_pictures(pool: PgPool) {
    use crate::ui::kryphocron_tests::{post_with, stored};
    let author = crate::intake::tests::AUTHOR;
    let cids: Vec<String> = (0..10)
        .map(|n| {
            let raw = proto_blue::lex_data::Cid::for_raw(format!("gallery {n}").as_bytes());
            crate::model::cid::BlobCid::from_cid(&raw)
                .unwrap()
                .canonical()
        })
        .collect();
    let items: Vec<Value> = cids
        .iter()
        .enumerate()
        .map(|(n, cid)| {
            json!({"$type": "app.bsky.embed.gallery#image", "alt": format!("picture {n}"),
                   "aspectRatio": {"width": 1, "height": 1},
                   "image": {"$type": "blob", "ref": {"$link": cid},
                             "mimeType": "image/png", "size": 10}})
        })
        .collect();
    let gallery = json!({"$type": "app.bsky.embed.gallery", "items": items});
    // The public one quotes a post too, so its gallery is the embed's media.
    let public = json!({"$type": "app.bsky.feed.post", "text": "ten pictures",
        "createdAt": "2026-12-01T00:00:00.000Z",
        "embed": {"$type": "app.bsky.embed.recordWithMedia", "media": gallery,
                  "record": {"$type": "app.bsky.embed.record", "record": {
                      "uri": format!("at://{author}/app.bsky.feed.post/3kquoted"),
                      "cid": stored(&json!({"n": 1})).0}}}});
    let kryphocron = post_with(
        "3kgal",
        &json!({"text": "ten", "embed": gallery}),
        json!({}),
    );
    let team = "did:plc:gallerymodzaaaaaaaaaaaaa";
    add_member(&pool, team, Role::Triage).await.unwrap();
    let mut c = pool.acquire().await.unwrap();
    let on = Viewing::of(&mut c, team).await.unwrap();
    let off = Viewing::of(&mut c, OTHER).await.unwrap();
    for (subject, value, layer) in [
        (TestSubject::public_post(author, "3kgal"), public, "public"),
        (
            TestSubject::kryphocron_post(author, "3kgal"),
            kryphocron,
            "kryphocron",
        ),
    ] {
        let (cid, block) = stored(&value);
        VersionFixture::new(&subject, &cid)
            .value(block)
            .insert(&pool)
            .await;
        if layer == "kryphocron" {
            crate::ui::kryphocron_tests::file_report(&pool, &subject.uri().unwrap()).await;
        }
        let s = Subject::record(&subject.uri().unwrap()).unwrap();
        let (_, _, media, _) = content(&mut c, &s, on).await.unwrap();
        let got: Vec<(String, String, bool)> = media
            .into_iter()
            .map(|m| (m.src, m.alt, m.veiled))
            .collect();
        let want: Vec<(String, String, bool)> = cids
            .iter()
            .enumerate()
            .map(|(n, cid)| {
                (
                    format!("/ui/media/{layer}/{author}/{cid}"),
                    format!("picture {n}"),
                    true,
                )
            })
            .collect();
        assert_eq!(got, want, "{layer}");
        let (_, _, media, _) = content(&mut c, &s, off).await.unwrap();
        assert_eq!(media.is_empty(), layer == "kryphocron", "{layer}");
    }
    // The public media path's own check knows the gallery's blobs, and only
    // as this author's.
    let refs = crate::media::gate::public_refs(&pool, author)
        .await
        .unwrap();
    for cid in &cids {
        assert!(refs.contains_key(&crate::model::cid::BlobCid::parse(cid).unwrap()));
    }
    let others = crate::media::gate::public_refs(&pool, OTHER).await.unwrap();
    assert!(others.is_empty());
}

/// An Umbrae post's case (every work layout's) carries its text and its
/// media for a team member, triage included, once a report opened it, and
/// the closed line before that; the not-shown line for anyone else; with no
/// version held, the no-copy line.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn an_umbrae_posts_case_content_is_the_teams_only(pool: PgPool) {
    use crate::model::record::{check_version, encode_block, value_from_json};
    let author = "did:plc:caseumbraeauthorzaaaaaaa";
    let triage = "did:plc:caseumbraetriagezaaaaaaa";
    let image = "bafkreidm3nz7peth3rjf7rjdon6fq7m7kxuoc2hmryiiofneyo2hjpofmi";
    let uri = |rkey: &str| {
        format!(
            "at:space/did:plc:ownerzaaaaaaaaaaaaaaaaaa/tools.umbrae.space/3kgroupaaaaa2/{author}/tools.umbrae.post/{rkey}"
        )
    };
    let held = uri("3kpostaaaaaa2");
    let value = json!({"$type": "tools.umbrae.post", "text": "case hidden words",
        "createdAt": "2026-11-15T10:00:00.000Z",
        "embed": {"$type": "app.bsky.embed.images", "images": [{"alt": "",
            "image": {"$type": "blob", "ref": {"$link": image},
                      "mimeType": "image/png", "size": 1}}]}});
    sqlx::query(
        "INSERT INTO subject_snapshot
             (uri, did, cid, value_cbor, source, cid_source, provenance, e5_fallback,
              fetched_at, observed_at)
         VALUES ($1, $2, $3, $4, 'prism_index', 'given', 'index', false,
                 clock_timestamp(), clock_timestamp())",
    )
    .bind(&held)
    .bind(author)
    .bind(check_version(&value, None).unwrap().cid.canonical())
    .bind(encode_block(&value_from_json(&value).unwrap()).unwrap())
    .execute(&pool)
    .await
    .unwrap();
    add_member(&pool, triage, Role::Triage).await.unwrap();
    let mut c = pool.acquire().await.unwrap();
    let subject = Subject::umbrae(&held).unwrap();

    let team = Viewing::of(&mut c, triage).await.unwrap();
    let (_, excerpt, media, post) = content(&mut c, &subject, team).await.unwrap();
    assert_eq!(excerpt, crate::model::opened::CLOSED_WORDS);
    assert_eq!(post, None);
    assert!(media.is_empty());
    for u in [&held, &uri("3kpostaaaaaa3")] {
        crate::ui::kryphocron_tests::file_report(&pool, u).await;
    }
    let (who, excerpt, media, post) = content(&mut c, &subject, team).await.unwrap();
    assert_eq!(who.did, author);
    assert_eq!(excerpt, "case hidden words");
    assert_eq!(post.as_deref(), Some(held.as_str()));
    assert_eq!(media.len(), 1);
    assert_eq!(media[0].src, format!("/ui/media/umbrae/{author}/{image}"));

    let off = Viewing::of(&mut c, OTHER).await.unwrap();
    let (_, excerpt, media, post) = content(&mut c, &subject, off).await.unwrap();
    assert_eq!(excerpt, preview::NOT_SHOWN);
    assert_eq!(post, None);
    assert!(media.is_empty());

    let unheld = Subject::umbrae(&uri("3kpostaaaaaa3")).unwrap();
    let (_, excerpt, _, post) = content(&mut c, &unheld, team).await.unwrap();
    assert_eq!(excerpt, preview::NO_COPY);
    assert_eq!(post, None);
}

#[test]
fn every_event_and_activity_has_a_sentence() {
    let by = "did:plc:modzaaaaaaaaaaaaaaaaaaaa";
    let no_actor = [
        EventType::AgeAssurance,
        EventType::Account,
        EventType::Identity,
        EventType::Record,
    ];
    for kind in EventType::ALL {
        let s = event_sentence(&EventFacts {
            action: kind.action().to_owned(),
            by: by.to_owned(),
            what: "the post".to_owned(),
            ..EventFacts::default()
        });
        assert!(!s.is_empty() && !s.contains("recorded"), "{kind:?}: {s}");
        assert_eq!(s.contains(by), !no_actor.contains(&kind), "{kind:?}: {s}");
    }
    let f = |action: &str| EventFacts {
        action: action.to_owned(),
        by: "M".to_owned(),
        what: "the post".to_owned(),
        ..EventFacts::default()
    };
    for (facts, want) in [
        (
            EventFacts {
                hours: Some(168),
                policies: Some("spam".to_owned()),
                ..f("modEventTakedown")
            },
            "M took the post down for 7 days (policy: spam)",
        ),
        (f("modEventTakedown"), "M took the post down permanently"),
        (
            EventFacts {
                labels_added: vec!["spam".to_owned(), "rude".to_owned()],
                ..f("modEventLabel")
            },
            "M labeled the post spam, rude",
        ),
        (
            EventFacts {
                labels_removed: vec!["spam".to_owned()],
                ..f("modEventLabel")
            },
            "M removed the label spam from the post",
        ),
        (
            EventFacts {
                reason: Some(RUDE.to_owned()),
                ..f("modEventReport")
            },
            "M reported the post for rude",
        ),
        (
            EventFacts {
                hours: Some(5),
                ..f("modEventMute")
            },
            "M muted the post for 5 hours",
        ),
        (
            EventFacts {
                tags_added: vec!["a".to_owned()],
                tags_removed: vec!["b".to_owned()],
                ..f("modEventTag")
            },
            "M tagged the post: added a; removed b",
        ),
        (
            EventFacts {
                score: Some(7),
                ..f("modEventPriorityScore")
            },
            "M set the priority of the post to 7",
        ),
        (f("recordEvent"), "The post changed at the author's PDS"),
        (f("somethingNew"), "M recorded somethingNew"),
    ] {
        assert_eq!(event_sentence(&facts), want);
    }
    for kind in ActivityType::ALL {
        let a = ActivityRow {
            id: 1,
            report_id: 42,
            activity_type: kind.as_str().to_owned(),
            previous_status: None,
            internal_note: Some("secret note".to_owned()),
            public_note: None,
            meta: None,
            is_automated: false,
            created_by: by.to_owned(),
            created_at: Utc::now(),
        };
        let s = activity_sentence(&a);
        assert!(s.starts_with(by) && s.contains("#42"), "{kind:?}: {s}");
        assert!(!s.contains("secret"), "notes are not quoted: {s}");
    }
    let mute = |hours| {
        event_sentence(&EventFacts {
            action: "modEventMuteReporter".to_owned(),
            by: "M".to_owned(),
            hours,
            ..EventFacts::default()
        })
    };
    assert_eq!(mute(Some(0)), "M muted the account's reports permanently");
    assert_eq!(mute(None), "M muted the account's reports for 1 day");
    assert_eq!(mute(Some(5)), "M muted the account's reports for 5 hours");
    assert_eq!(for_how_long(Some(24)), "for 1 day");
    assert_eq!(for_how_long(Some(1)), "for 1 hour");
    assert_eq!(short_reason(SPAM), "misleading spam");
    assert!(!short_reason(APPEAL_REASONS[0]).is_empty());
    let now = Utc::now().trunc_subsecs(0);
    assert_eq!(
        reported_line(3, RUDE, now - Duration::minutes(1), now)
            .split(" for ")
            .next(),
        Some("Reported 3 times")
    );
    assert!(
        reported_line(1, SPAM, now - Duration::days(400), now)
            .starts_with("Reported once for misleading spam since ")
    );
}
