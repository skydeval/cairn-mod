//! Preferences: resolution order and the narrow-screen pick (pure); one
//! member's choices never touching another's and following the member
//! across labelers; a lead's defaults set only where their permission
//! reaches and applied only there; hidden sections leaving the menu but not
//! the routes; pins removed with their labeler or queue.

use axum::http::{HeaderMap, HeaderValue};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::testing::labelers::{assign, second_moderation_labeler, umbrae_labeler};
use crate::ui::reports_tests::{Who, env, queue, signed_in_as};

const ALICE: &str = "did:plc:prefsalicezaaaaaaaaaaaaa";
const BOB: &str = "did:plc:prefsbobzaaaaaaaaaaaaaaa";
const LEAD: &str = "did:plc:prefsleadzaaaaaaaaaaaaaa";
const OWNER: &str = "did:plc:prefsownerzaaaaaaaaaaaaa";
const MEMBER: &str = "did:plc:prefsmemberzaaaaaaaaaaaa";

fn team(landing: Option<Landing>, hidden: &[Section]) -> TeamDefault {
    TeamDefault {
        choices: Choices {
            landing,
            ..Choices::default()
        },
        hidden: hidden.to_vec(),
    }
}

#[test]
fn each_field_resolves_member_then_labeler_then_instance_then_built_in() {
    let none = TeamDefault::default();
    assert_eq!(
        Prefs::resolve(&Choices::default(), &none, &none),
        Prefs::default()
    );
    let b = Prefs::default();
    assert_eq!(
        (
            b.layout,
            b.narrow_layout,
            b.density,
            b.landing,
            b.keys,
            b.veil_classic
        ),
        (
            Layout::Classic,
            NarrowLayout::Stack,
            Density::Comfortable,
            Landing::Home,
            true,
            true
        )
    );
    let lab = TeamDefault {
        choices: Choices {
            landing: Some(Landing::Queue),
            density: Some(Density::Compact),
            ..Choices::default()
        },
        hidden: vec![Section::Events],
    };
    let inst = TeamDefault {
        choices: Choices {
            landing: Some(Landing::Reports),
            layout: Some(Layout::Focus),
            ..Choices::default()
        },
        hidden: vec![Section::Outbox, Section::Events],
    };
    let mine = Choices {
        density: Some(Density::Comfortable),
        keys: Some(false),
        ..Choices::default()
    };
    let p = Prefs::resolve(&mine, &lab, &inst);
    assert_eq!(p.density, Density::Comfortable, "the member's own");
    assert_eq!(
        p.landing,
        Landing::Queue,
        "the labeler's over the instance's"
    );
    assert_eq!(p.layout, Layout::Focus, "the instance's");
    assert_eq!(p.narrow_layout, NarrowLayout::Stack, "the built-in");
    assert!(!p.keys && p.veil_classic);
    assert_eq!(p.hidden, [Section::Events, Section::Outbox], "both, once");
    // The instance's alone.
    let p = Prefs::resolve(&Choices::default(), &none, &inst);
    assert_eq!(p.landing, Landing::Reports);
    assert_eq!(p.hidden, [Section::Events, Section::Outbox]);
}

#[test]
fn a_narrow_screen_picks_the_narrow_layout_unless_same() {
    let p = Prefs {
        layout: Layout::Inbox,
        narrow_layout: NarrowLayout::Rows,
        ..Prefs::default()
    };
    assert_eq!(
        p.choose(Viewport::Narrow, false),
        Work::Narrow(NarrowLayout::Rows)
    );
    assert_eq!(p.choose(Viewport::Wide, false), Work::Wide(Layout::Inbox));
    assert_eq!(p.choose(Viewport::Narrow, true), Work::Wide(Layout::Inbox));
    let same = Prefs {
        narrow_layout: NarrowLayout::Same,
        ..p.clone()
    };
    assert_eq!(
        same.choose(Viewport::Narrow, false),
        Work::Wide(Layout::Inbox)
    );
    // A pick that is not built opens the wide layout, else Classic.
    let wide = if Layout::Inbox.built() {
        Work::Wide(Layout::Inbox)
    } else {
        Work::Wide(Layout::Classic)
    };
    let narrow = if NarrowLayout::Rows.built() {
        Work::Narrow(NarrowLayout::Rows)
    } else {
        wide
    };
    assert_eq!(p.work_layout(Viewport::Wide, false), wide);
    assert_eq!(p.work_layout(Viewport::Narrow, false), narrow);
    assert_eq!(
        Work::Wide(Layout::Classic).path(),
        crate::ui::reports::REPORTS_PATH
    );
    // A hidden layout opens Classic too.
    let hidden = Prefs {
        layout: Layout::Board,
        hidden: vec![Section::Board],
        ..Prefs::default()
    };
    assert_eq!(
        hidden.work_layout(Viewport::Wide, false),
        Work::Wide(Layout::Classic)
    );
}

#[test]
fn the_viewport_is_the_cookie_else_the_mobile_hint() {
    let h = |pairs: &[(&'static str, &'static str)]| {
        let mut m = HeaderMap::new();
        for (k, v) in pairs {
            m.append(*k, HeaderValue::from_static(v));
        }
        m
    };
    assert_eq!(Viewport::of(&h(&[])), Viewport::Wide);
    assert_eq!(
        Viewport::of(&h(&[("sec-ch-ua-mobile", "?1")])),
        Viewport::Narrow
    );
    assert_eq!(
        Viewport::of(&h(&[("sec-ch-ua-mobile", "?0")])),
        Viewport::Wide
    );
    // The cookie wins over the hint; an unknown value is no cookie.
    assert_eq!(
        Viewport::of(&h(&[
            ("cookie", "a=b; cairn_vw=wide"),
            ("sec-ch-ua-mobile", "?1")
        ])),
        Viewport::Wide
    );
    assert_eq!(
        Viewport::of(&h(&[("cookie", "cairn_vw=narrow")])),
        Viewport::Narrow
    );
    assert_eq!(
        Viewport::of(&h(&[
            ("cookie", "cairn_vw=huge"),
            ("sec-ch-ua-mobile", "?1")
        ])),
        Viewport::Narrow
    );
}

async fn on_labeler(pool: &PgPool, did: &str, labeler: i64) {
    sqlx::query("UPDATE ui_session SET labeler_id = $1 WHERE did = $2")
        .bind(labeler)
        .bind(did)
        .execute(pool)
        .await
        .unwrap();
}

async fn landing_of(e: &crate::ui::reports_tests::Env, who: &Who) -> (u16, String) {
    let r = e
        .http
        .get(e.url("/ui"))
        .header("cookie", &who.cookie)
        .send()
        .await
        .unwrap();
    let loc = r
        .headers()
        .get("location")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    (r.status().as_u16(), loc)
}

/// One member's choices are theirs alone: saving, changing and clearing
/// them never moves another member's, and they follow the member to
/// another labeler.
#[crate::testing::cairn_test]
async fn one_members_choices_never_change_anothers(pool: PgPool) {
    let e = env(&pool, false).await;
    let l2 = second_moderation_labeler(&pool).await;
    let a = signed_in_as(&pool, ALICE, Role::Triage).await;
    let b = signed_in_as(&pool, BOB, Role::Triage).await;
    assign(&pool, ALICE, l2, "triage").await;
    assign(&pool, BOB, l2, "triage").await;

    // The screen, with the team's default checked; the script is served.
    let (s, html) = e.get(PREFS_PATH, &a).await;
    assert_eq!(s, 200, "{html}");
    assert!(
        html.contains("name=\"landing\" value=\"\" checked"),
        "{html}"
    );
    assert!(html.contains("<a class=\"item\" href=\"/ui/preferences\" aria-current=\"page\">"));
    let layouts = Layout::ALL.iter().filter(|l| l.built()).count();
    let narrows = NarrowLayout::ALL.iter().filter(|l| l.built()).count();
    assert_eq!(
        html.contains("name=\"narrow_layout\""),
        narrows >= 2,
        "a choice once a narrow layout is built"
    );
    assert_eq!(
        html.contains("name=\"layout\""),
        layouts >= 2,
        "a choice once a layout besides Classic is built"
    );
    let r = e.http.get(e.url(SCRIPT_PATH)).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(
        r.headers()["cache-control"]
            .to_str()
            .unwrap()
            .contains("immutable")
    );
    assert_eq!(r.bytes().await.unwrap().as_ref(), SCRIPT);

    // Alice lands on Reports; Bob keeps the home screen.
    let (s, loc, _) = e
        .post(PREFS_PATH, &a, &[("csrf", &a.csrf), ("landing", "reports")])
        .await;
    assert_eq!((s, loc.as_str()), (303, "/ui/preferences?saved=1"));
    assert_eq!(landing_of(&e, &a).await, (303, "/ui/reports".to_owned()));
    assert_eq!(landing_of(&e, &b).await, (200, String::new()));
    assert_eq!(
        member_choices(&pool, BOB).await.unwrap(),
        Choices::default()
    );

    // Every field of Alice's row, then Bob's own: neither moves the other.
    let alice = Choices {
        layout: Some(Layout::Focus),
        narrow_layout: Some(NarrowLayout::Same),
        density: Some(Density::Compact),
        landing: Some(Landing::Reports),
        keys: Some(false),
        veil_classic: Some(false),
    };
    save_member(&pool, ALICE, &alice).await.unwrap();
    let bob = Choices {
        landing: Some(Landing::Queue),
        keys: Some(true),
        ..Choices::default()
    };
    save_member(&pool, BOB, &bob).await.unwrap();
    assert_eq!(member_choices(&pool, ALICE).await.unwrap(), alice);
    assert_eq!(member_choices(&pool, BOB).await.unwrap(), bob);
    let pb = Prefs::for_member(&pool, BOB, 1).await.unwrap();
    assert_eq!(
        (pb.layout, pb.density, pb.landing, pb.keys, pb.veil_classic),
        (
            Layout::Classic,
            Density::Comfortable,
            Landing::Queue,
            true,
            true
        )
    );
    // The page's attributes are the member's own.
    let (_, html) = e.get("/ui/queue", &a).await;
    assert!(html.contains("data-density=\"compact\" data-keys=\"off\" data-veil=\"off\""));
    let (_, html) = e.get("/ui/queue", &b).await;
    assert!(html.contains("data-density=\"comfortable\" data-keys=\"on\" data-veil=\"on\""));

    // A team default on labeler 2 for an unset field: it fills Bob's gap
    // there, never Alice's own choice.
    save_team_default(
        &pool,
        Some(l2),
        &TeamDefault {
            choices: Choices {
                layout: Some(Layout::Inbox),
                landing: Some(Landing::Home),
                ..Choices::default()
            },
            hidden: Vec::new(),
        },
        LEAD,
    )
    .await
    .unwrap();
    // Alice's choices follow her to labeler 2.
    on_labeler(&pool, ALICE, l2).await;
    on_labeler(&pool, BOB, l2).await;
    let pa1 = Prefs::for_member(&pool, ALICE, 1).await.unwrap();
    let pa2 = Prefs::for_member(&pool, ALICE, l2).await.unwrap();
    assert_eq!(pa1, pa2);
    assert_eq!(pa2.layout, Layout::Focus);
    assert_eq!(landing_of(&e, &a).await, (303, "/ui/reports".to_owned()));
    let pb2 = Prefs::for_member(&pool, BOB, l2).await.unwrap();
    assert_eq!((pb2.layout, pb2.landing), (Layout::Inbox, Landing::Queue));
    assert_eq!(landing_of(&e, &b).await, (303, "/ui/queue".to_owned()));

    // Alice clears her landing through the form and shows media again: Bob's
    // row is untouched, and the fields the form does not offer keep what
    // Alice stored.
    let (s, _, _) = e
        .post(
            PREFS_PATH,
            &a,
            &[("csrf", &a.csrf), ("landing", ""), ("veil_classic", "on")],
        )
        .await;
    assert_eq!(s, 303);
    assert_eq!(
        member_choices(&pool, ALICE).await.unwrap(),
        Choices {
            landing: None,
            veil_classic: Some(true),
            // An offered field the post leaves out is cleared.
            layout: alice.layout.filter(|_| layouts < 2),
            narrow_layout: alice.narrow_layout.filter(|_| narrows < 2),
            density: alice.density.filter(|_| !DENSITY_SHIPPED),
            keys: alice.keys.filter(|_| !KEYS_SHIPPED),
        }
    );
    assert_eq!(member_choices(&pool, BOB).await.unwrap(), bob);
    assert_eq!(landing_of(&e, &a).await, (200, String::new()));

    // Refused: no CSRF token, a value not offered; nothing changes.
    let (s, _, _) = e.post(PREFS_PATH, &a, &[("landing", "queue")]).await;
    assert_eq!(s, 403);
    for bad in ["elsewhere", "nowhere"] {
        let (s, _, body) = e
            .post(PREFS_PATH, &a, &[("csrf", &a.csrf), ("landing", bad)])
            .await;
        assert_eq!(s, 400, "{bad}");
        assert!(body.contains(UNKNOWN_CHOICE), "{body}");
    }
    assert_eq!(member_choices(&pool, ALICE).await.unwrap().landing, None);
}

async fn stored(
    pool: &PgPool,
    labeler: Option<i64>,
) -> Option<(Option<String>, Vec<String>, String)> {
    sqlx::query_as(
        "SELECT landing, hidden_sections, updated_by FROM ui_team_default
         WHERE coalesce(labeler_id, -1) = coalesce($1, -1)",
    )
    .bind(labeler)
    .fetch_optional(pool)
    .await
    .unwrap()
}

/// A lead sets the defaults their permission covers and no others:
/// `reports.manage` on a labeler for that labeler's row, `instance.members`
/// for the instance's. A labeler's row applies on that labeler alone.
#[crate::testing::cairn_test]
async fn a_leads_defaults_apply_only_where_their_permission_reaches(pool: PgPool) {
    let e = env(&pool, false).await;
    let l2 = second_moderation_labeler(&pool).await;
    // The lead: moderator (reports.manage) on the primary, triage on
    // labeler 2. The owner: an instance admin. The member: triage on both.
    let lead = signed_in_as(&pool, LEAD, Role::Moderator).await;
    assign(&pool, LEAD, l2, "triage").await;
    let owner = signed_in_as(&pool, OWNER, Role::Triage).await;
    sqlx::query(
        "UPDATE member SET instance_role_id = (SELECT id FROM role WHERE built_in = 'admin')
         WHERE did = $1",
    )
    .bind(OWNER)
    .execute(&pool)
    .await
    .unwrap();
    let m = signed_in_as(&pool, MEMBER, Role::Triage).await;
    assign(&pool, MEMBER, l2, "triage").await;
    let path = TEAM_DEFAULTS_PATH;
    let l2s = l2.to_string();

    // The lead's own labeler: saved.
    let (s, loc, _) = e
        .post(
            path,
            &lead,
            &[
                ("csrf", &lead.csrf),
                ("scope", "1"),
                ("landing", "queue"),
                ("hidden", "scheduled"),
            ],
        )
        .await;
    assert_eq!(
        (s, loc.as_str()),
        (303, "/ui/configure/team-defaults?labeler=1&saved=1")
    );
    assert_eq!(
        stored(&pool, Some(1)).await,
        Some((Some("queue".into()), vec!["scheduled".into()], LEAD.into()))
    );
    // Labeler 2 (triage there) and the instance row: refused, nothing
    // written. Nor may the member set labeler 1's.
    for (who, scope) in [(&lead, l2s.as_str()), (&lead, "instance"), (&m, "1")] {
        let (s, _, body) = e
            .post(
                path,
                who,
                &[
                    ("csrf", &who.csrf),
                    ("scope", scope),
                    ("landing", "reports"),
                ],
            )
            .await;
        assert_eq!(s, 403, "{scope}");
        assert!(body.contains(NOT_YOURS), "{body}");
    }
    assert_eq!(stored(&pool, Some(l2)).await, None);
    assert_eq!(stored(&pool, None).await, None);
    assert_eq!(
        stored(&pool, Some(1)).await.unwrap().0.as_deref(),
        Some("queue")
    );
    // An unknown labeler is refused too, even for the instance admin.
    let (s, _, _) = e
        .post(
            path,
            &owner,
            &[
                ("csrf", &owner.csrf),
                ("scope", "987654"),
                ("landing", "reports"),
            ],
        )
        .await;
    assert_eq!(s, 403);
    // The screen: editable where the lead may, read only elsewhere.
    let (s, html) = e.get(&format!("{path}?labeler=1"), &lead).await;
    assert_eq!(s, 200, "{html}");
    assert!(html.contains("<button type=\"submit\">Save</button>"));
    assert!(html.contains("value=\"scheduled\" checked"));
    let (s, html) = e.get(&format!("{path}?scope=instance"), &lead).await;
    assert_eq!(s, 200);
    assert!(html.contains("Read only") && !html.contains("<button type=\"submit\">Save"));

    // The instance admin sets the instance row.
    let (s, _, _) = e
        .post(
            path,
            &owner,
            &[
                ("csrf", &owner.csrf),
                ("scope", "instance"),
                ("landing", "reports"),
                ("hidden", "outbox"),
            ],
        )
        .await;
    assert_eq!(s, 303);
    assert_eq!(
        stored(&pool, None).await,
        Some((Some("reports".into()), vec!["outbox".into()], OWNER.into()))
    );

    // The member on labeler 1: the lead's landing and both hidden sets.
    let p1 = Prefs::for_member(&pool, MEMBER, 1).await.unwrap();
    assert_eq!(p1.landing, Landing::Queue);
    assert_eq!(p1.hidden, [Section::Scheduled, Section::Outbox]);
    assert_eq!(landing_of(&e, &m).await, (303, "/ui/queue".to_owned()));
    let (s, html) = e.get("/ui/queue", &m).await;
    assert_eq!(s, 200);
    assert!(!html.contains("<a class=\"item\" href=\"/ui/scheduled-actions\""));
    assert!(!html.contains("<a class=\"item\" href=\"/ui/outbox\""));
    assert!(html.contains("<a class=\"item\" href=\"/ui/workspace\""));
    // Hidden is presentation only: the screen itself still opens.
    let (s, _) = e.get("/ui/scheduled-actions", &m).await;
    assert_eq!(s, 200);
    // On labeler 2 the lead's row does not apply: the instance's does.
    on_labeler(&pool, MEMBER, l2).await;
    let p2 = Prefs::for_member(&pool, MEMBER, l2).await.unwrap();
    assert_eq!(p2.landing, Landing::Reports);
    assert_eq!(p2.hidden, [Section::Outbox]);
    assert_eq!(landing_of(&e, &m).await, (303, "/ui/reports".to_owned()));
    let (_, html) = e.get("/ui/queue", &m).await;
    assert!(html.contains("<a class=\"item\" href=\"/ui/scheduled-actions\""));
    assert!(!html.contains("<a class=\"item\" href=\"/ui/outbox\""));
    // A member's own choice comes first on both.
    save_member(
        &pool,
        MEMBER,
        &Choices {
            landing: Some(Landing::Home),
            ..Choices::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(landing_of(&e, &m).await, (200, String::new()));
    on_labeler(&pool, MEMBER, 1).await;
    assert_eq!(landing_of(&e, &m).await, (200, String::new()));

    // The lead's later save keeps what the form does not offer, and refuses
    // what it does not know; no CSRF token is refused.
    sqlx::query(
        "UPDATE ui_team_default SET hidden_sections = '{scheduled,audiences}' WHERE labeler_id = 1",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (s, _, _) = e
        .post(
            path,
            &lead,
            &[("csrf", &lead.csrf), ("scope", "1"), ("landing", "")],
        )
        .await;
    assert_eq!(s, 303);
    assert_eq!(
        stored(&pool, Some(1)).await.unwrap().1,
        ["audiences"],
        "a section not offered keeps its state"
    );
    for (k, v) in [
        ("landing", "elsewhere"),
        ("hidden", "audiences"),
        ("hidden", "nope"),
    ] {
        let (s, _, _) = e
            .post(path, &lead, &[("csrf", &lead.csrf), ("scope", "1"), (k, v)])
            .await;
        assert_eq!(s, 400, "{k}={v}");
    }
    let (s, _, _) = e
        .post(path, &lead, &[("scope", "1"), ("landing", "queue")])
        .await;
    assert_eq!(s, 403);
    assert_eq!(stored(&pool, Some(1)).await.unwrap().0, None);
}

/// Pins keep their order, leave out a queue on another labeler and a
/// deleted queue, and go with their queue's or labeler's delete.
#[crate::testing::cairn_test]
async fn pins_go_with_their_labeler_or_queue(pool: PgPool) {
    let q = queue(&pool, "Pinned queue", false).await;
    let other = umbrae_labeler(
        &pool,
        crate::model::labeler::registry::Kind::Moderation,
        "pinned",
        "did:web:umbrae.example:labeler:pinned",
    )
    .await;
    set_pins(&pool, ALICE, 1, &[Some(q), None]).await.unwrap();
    set_pins(&pool, ALICE, other, &[None, Some(q)])
        .await
        .unwrap();
    set_pins(&pool, BOB, 1, &[None]).await.unwrap();
    assert_eq!(
        pins(&pool, ALICE).await.unwrap(),
        [
            Pin {
                labeler_id: 1,
                queue_id: Some(q)
            },
            Pin {
                labeler_id: 1,
                queue_id: None
            },
            Pin {
                labeler_id: other,
                queue_id: None
            },
        ],
        "labeler 1's queue is not labeler {other}'s"
    );
    // A soft-deleted queue's pin is left out; its hard delete removes it.
    sqlx::query("UPDATE report_queue SET deleted_at = clock_timestamp() WHERE id = $1")
        .bind(q)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(pins(&pool, ALICE).await.unwrap().len(), 2);
    sqlx::query("DELETE FROM report_queue WHERE id = $1")
        .bind(q)
        .execute(&pool)
        .await
        .unwrap();
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM ui_pin WHERE queue_id IS NOT NULL")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 0);
    // A labeler's delete removes its pins and its team default.
    save_team_default(&pool, Some(other), &team(Some(Landing::Queue), &[]), LEAD)
        .await
        .unwrap();
    sqlx::query("DELETE FROM labeler WHERE id = $1")
        .bind(other)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        pins(&pool, ALICE).await.unwrap(),
        [Pin {
            labeler_id: 1,
            queue_id: None
        }]
    );
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM ui_team_default")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
    // Bob's pins were never Alice's.
    assert_eq!(pins(&pool, BOB).await.unwrap().len(), 1);
}

/// The screen's sections save apart: the Look (a cookie) never touches the
/// member's row, and Layout and Start on each keep the other's fields, even
/// when the post carries them.
#[crate::testing::cairn_test]
async fn each_section_saves_only_its_own_fields(pool: PgPool) {
    use crate::ui::appearance::{LOOK_PATH, SAVED_PATH};
    let e = env(&pool, false).await;
    let a = signed_in_as(&pool, ALICE, Role::Triage).await;
    let mine = Choices {
        layout: Some(Layout::Focus),
        narrow_layout: Some(NarrowLayout::Same),
        density: Some(Density::Compact),
        landing: Some(Landing::Reports),
        keys: Some(false),
        veil_classic: Some(false),
    };
    save_member(&pool, ALICE, &mine).await.unwrap();

    // Three sections, each its own form.
    let (s, html) = e.get(PREFS_PATH, &a).await;
    assert_eq!(s, 200, "{html}");
    for id in ["look", "layout", "start"] {
        assert!(html.contains(&format!("id=\"{id}\"")), "{id}");
    }
    assert!(html.contains(&format!("action=\"{LOOK_PATH}\"")));
    assert!(html.contains("name=\"section\" value=\"layout\""));
    assert!(html.contains("name=\"section\" value=\"start\""));
    assert_eq!(html.matches("<form class=\"prefs\"").count(), 2);

    // The Look: a cookie, and the row as it was.
    let (s, loc, _) = e
        .post(
            LOOK_PATH,
            &a,
            &[
                ("csrf", &a.csrf),
                ("mode", "dark"),
                ("scheme", "teal"),
                ("font", "plex"),
            ],
        )
        .await;
    assert_eq!((s, loc.as_str()), (303, SAVED_PATH));
    assert_eq!(member_choices(&pool, ALICE).await.unwrap(), mine);

    // Layout, with a landing in the post too: the landing is not its own.
    let (s, loc, _) = e
        .post(
            PREFS_PATH,
            &a,
            &[
                ("csrf", &a.csrf),
                ("section", "layout"),
                ("layout", "inbox"),
                ("narrow_layout", ""),
                ("density", ""),
                ("keys", "on"),
                ("veil_classic", "on"),
                ("landing", "queue"),
            ],
        )
        .await;
    assert_eq!(
        (s, loc.as_str()),
        (303, "/ui/preferences?saved=layout#layout")
    );
    let narrows = NarrowLayout::ALL.iter().filter(|l| l.built()).count();
    let laid = Choices {
        layout: Some(Layout::Inbox),
        narrow_layout: mine.narrow_layout.filter(|_| narrows < 2),
        density: mine.density.filter(|_| !DENSITY_SHIPPED),
        keys: if KEYS_SHIPPED { Some(true) } else { mine.keys },
        veil_classic: Some(true),
        landing: mine.landing,
    };
    assert_eq!(member_choices(&pool, ALICE).await.unwrap(), laid);

    // Start on, with layout fields in the post: only the landing moves.
    let (s, loc, _) = e
        .post(
            PREFS_PATH,
            &a,
            &[
                ("csrf", &a.csrf),
                ("section", "start"),
                ("landing", "queue"),
                ("layout", "focus"),
                ("density", "compact"),
            ],
        )
        .await;
    assert_eq!(
        (s, loc.as_str()),
        (303, "/ui/preferences?saved=start#start")
    );
    let started = Choices {
        landing: Some(Landing::Queue),
        ..laid.clone()
    };
    assert_eq!(member_choices(&pool, ALICE).await.unwrap(), started);
    let (_, html) = e.get("/ui/preferences?saved=start", &a).await;
    assert_eq!(html.matches("Saved. cairn now uses it.").count(), 1);

    // An unknown section, or a bad value in the section: refused, nothing
    // saved. A bad value outside the section is not read.
    for form in [
        vec![("section", "everything"), ("landing", "home")],
        vec![("section", "start"), ("landing", "nowhere")],
        vec![("section", "layout"), ("layout", "nope")],
    ] {
        let mut form = form;
        form.push(("csrf", a.csrf.as_str()));
        let (s, _, body) = e.post(PREFS_PATH, &a, &form).await;
        assert_eq!(s, 400, "{form:?}");
        assert!(body.contains(UNKNOWN_CHOICE), "{body}");
    }
    let (s, _, _) = e
        .post(
            PREFS_PATH,
            &a,
            &[
                ("csrf", &a.csrf),
                ("section", "start"),
                ("landing", "home"),
                ("layout", "nope"),
            ],
        )
        .await;
    assert_eq!(s, 303);
    assert_eq!(
        member_choices(&pool, ALICE).await.unwrap(),
        Choices {
            landing: Some(Landing::Home),
            ..laid
        }
    );
}

/// The layout switcher, on each case layout and on Classic's Reports
/// screen: built layouts only, one press sets the member's own layout (no
/// one else's, no other field) and lands in it, with the queue and tab
/// carried over from a checked `return_to`. Anything else is refused.
#[crate::testing::cairn_test]
async fn the_switcher_sets_only_the_members_layout(pool: PgPool) {
    let e = env(&pool, false).await;
    let a = signed_in_as(&pool, ALICE, Role::Moderator).await;
    let b = signed_in_as(&pool, BOB, Role::Moderator).await;
    let mine = Choices {
        layout: Some(Layout::Focus),
        landing: Some(Landing::Queue),
        density: Some(Density::Compact),
        ..Choices::default()
    };
    save_member(&pool, ALICE, &mine).await.unwrap();
    let bob = Choices {
        layout: Some(Layout::Focus),
        ..Choices::default()
    };
    save_member(&pool, BOB, &bob).await.unwrap();

    // On Focus: its name, the other built layouts as buttons, none unbuilt.
    let (s, html) = e.get("/ui/work/focus", &a).await;
    assert_eq!(s, 200, "{html}");
    assert!(
        html.contains("Layout: <span class=\"layout-switch-name\">Focus</span>"),
        "{html}"
    );
    assert!(html.contains(&format!("action=\"{SWITCH_PATH}\"")));
    assert!(html.contains("name=\"return_to\" value=\"/ui/work/focus\""));
    for l in Layout::ALL {
        let button = format!("name=\"layout\" value=\"{}\"", l.as_str());
        assert_eq!(
            html.contains(&button),
            l.built() && *l != Layout::Focus,
            "{l:?}"
        );
    }
    // Classic's Reports screen and the Card stack have one too.
    let (_, html) = e.get("/ui/reports", &a).await;
    assert!(html.contains("Layout: <span class=\"layout-switch-name\">Classic</span>"));
    assert!(html.contains("name=\"layout\" value=\"focus\""));
    let (_, html) = e.get("/ui/work/stack", &a).await;
    assert!(html.contains("Layout: <span class=\"layout-switch-name\">Card stack</span>"));
    assert!(html.contains("name=\"narrow_layout\" value=\"same\""));

    // Switch to Inbox from a queue's tab: saved, and in the Inbox there.
    let (s, loc, _) = e
        .post(
            SWITCH_PATH,
            &a,
            &[
                ("csrf", &a.csrf),
                ("layout", "inbox"),
                ("return_to", "/ui/work/focus?queue=7&tab=mine"),
            ],
        )
        .await;
    assert_eq!((s, loc.as_str()), (303, "/ui/work/inbox?queue=7&tab=mine"));
    let inbox = Choices {
        layout: Some(Layout::Inbox),
        ..mine.clone()
    };
    assert_eq!(member_choices(&pool, ALICE).await.unwrap(), inbox);
    assert_eq!(member_choices(&pool, BOB).await.unwrap(), bob);
    let (_, html) = e.get("/ui/work/focus", &b).await;
    assert!(html.contains("Layout: <span class=\"layout-switch-name\">Focus</span>"));

    // Classic, with a return_to that leaves cairn: the Reports screen,
    // nothing carried.
    let (s, loc, _) = e
        .post(
            SWITCH_PATH,
            &a,
            &[
                ("csrf", &a.csrf),
                ("layout", "classic"),
                ("return_to", "//elsewhere.example/ui/work?queue=7"),
            ],
        )
        .await;
    assert_eq!((s, loc.as_str()), (303, "/ui/reports"));
    // A narrow layout: that field alone.
    let (s, loc, _) = e
        .post(
            SWITCH_PATH,
            &a,
            &[("csrf", &a.csrf), ("narrow_layout", "stack")],
        )
        .await;
    assert_eq!((s, loc.as_str()), (303, "/ui/work/stack"));
    let switched = Choices {
        layout: Some(Layout::Classic),
        narrow_layout: Some(NarrowLayout::Stack),
        ..mine.clone()
    };
    assert_eq!(member_choices(&pool, ALICE).await.unwrap(), switched);

    // Refused, and nothing saved: a layout not built, an unknown one,
    // "not set", none at all; no CSRF token.
    let mut bad: Vec<&str> = Layout::ALL
        .iter()
        .filter(|l| !l.built())
        .map(|l| l.as_str())
        .collect();
    bad.extend(["nope", ""]);
    for v in bad {
        let (s, _, body) = e
            .post(SWITCH_PATH, &a, &[("csrf", &a.csrf), ("layout", v)])
            .await;
        assert_eq!(s, 400, "{v:?}");
        assert!(body.contains(UNKNOWN_CHOICE), "{body}");
    }
    for v in NarrowLayout::ALL.iter().filter(|l| !l.built()) {
        let (s, _, _) = e
            .post(
                SWITCH_PATH,
                &a,
                &[("csrf", &a.csrf), ("narrow_layout", v.as_str())],
            )
            .await;
        assert_eq!(s, 400, "{v:?}");
    }
    let (s, _, _) = e.post(SWITCH_PATH, &a, &[("layout", "focus")]).await;
    assert_eq!(s, 403);
    assert_eq!(member_choices(&pool, ALICE).await.unwrap(), switched);
    assert_eq!(member_choices(&pool, BOB).await.unwrap(), bob);
}
