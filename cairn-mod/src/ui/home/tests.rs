//! The home screen: the sentence's counts, urgent work first, pinned queues
//! and labelers first, the quiet line, and the side menu (every former
//! destination still linked; hidden sections gone from the menu and the
//! lanes).

use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::model::events::APPEAL_REASONS;
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::testing::labelers::{assign, second_moderation_labeler};
use crate::ui::case::CaseKey;
use crate::ui::prefs::{TeamDefault, save_team_default, set_pins};
use crate::ui::reports_tests::{MODERATOR, env, queue, signed_in_as};
use crate::ui::status::{ModeLine, StatusTemplate};

const A: &str = "did:plc:homeazaaaaaaaaaaaaaaaaaa";
const B: &str = "did:plc:homebzaaaaaaaaaaaaaaaaaa";
const C: &str = "did:plc:homeczaaaaaaaaaaaaaaaaaa";
const D: &str = "did:plc:homedzaaaaaaaaaaaaaaaaaa";
const E: &str = "did:plc:homeezaaaaaaaaaaaaaaaaaa";
const LEAD: &str = "did:plc:homeleadzaaaaaaaaaaaaaaa";

#[test]
fn the_sentence_counts_what_needs_the_member() {
    assert_eq!(sentence(0, 0, 0), "Nothing needs you right now.");
    assert_eq!(sentence(1, 0, 0), "1 report needs you.");
    assert_eq!(sentence(4, 0, 1), "4 reports need you, 1 is overdue.");
    assert_eq!(
        sentence(4, 2, 3),
        "4 reports and 2 appeals need you, 3 are overdue."
    );
    assert_eq!(sentence(0, 1, 0), "1 appeal needs you.");
    assert_eq!(sentence(1, 1, 0), "1 report and 1 appeal need you.");
}

fn fact(subject: &str, overdue: bool, escalated: bool, mine: bool, queues: &[i32]) -> CaseFacts {
    CaseFacts {
        key: CaseKey {
            labeler_id: 1,
            kind: CaseKind::Reports,
            subject: subject.to_owned(),
            convo: None,
            appeal_report: None,
        },
        overdue,
        escalated,
        mine,
        queues: queues.to_vec(),
    }
}

#[test]
fn urgent_work_comes_first_each_case_once() {
    let facts = [
        fact("plain", false, false, false, &[-1]),
        fact("mine", false, false, true, &[-1]),
        fact("escalated-mine", false, true, true, &[-1]),
        fact("escalated", false, true, false, &[-1]),
        fact("overdue-mine", true, false, true, &[-1]),
        fact("overdue", true, false, false, &[-1]),
    ];
    let got: Vec<(&str, Why)> = urgent(&facts)
        .into_iter()
        .map(|(i, w)| (facts[i].key.subject.as_str(), w))
        .collect();
    assert_eq!(
        got,
        [
            ("overdue-mine", Why::Overdue),
            ("overdue", Why::Overdue),
            ("escalated-mine", Why::EscalatedToYou),
            ("mine", Why::Yours),
        ],
        "an escalated case nobody holds and a plain one are not urgent"
    );
}

#[test]
fn pinned_queues_come_first_in_their_order() {
    let mut appeal = fact("appeal", false, false, false, &[-1]);
    appeal.key.kind = CaseKind::Appeal;
    let facts = [
        fact("q3", false, false, false, &[3]),
        fact("q5-escalated", false, true, false, &[5]),
        fact("both", false, false, false, &[3, 5]),
        appeal,
    ];
    let got: Vec<(LaneKind, Vec<usize>)> = lanes(&facts, &[5, 3]);
    assert_eq!(
        got,
        [
            (LaneKind::Pinned(5), vec![1, 2]),
            (LaneKind::Pinned(3), vec![0, 2]),
            (LaneKind::Reports, vec![0, 1, 2]),
            (LaneKind::Escalated, vec![1]),
            (LaneKind::Appeals, vec![3]),
        ]
    );
}

fn header(v: &StatusView) -> String {
    StatusTemplate { status: v }.render().unwrap()
}

/// Condensed, a healthy header is one quiet line; with a problem, only the
/// problem shows. The other screens keep the full header.
#[test]
fn the_quiet_line_shows_only_while_all_is_well() {
    let well = StatusView {
        mode: Some(ModeLine {
            effective: "community".into(),
            observed: "community".into(),
            ceiling: "full".into(),
            confirmed_at: "2026-11-02T12:00:00Z".into(),
        }),
        ..StatusView::default()
    };
    assert!(well.healthy());
    let h = header(&well.clone().condense());
    assert!(h.contains("class=\"quiet-line\""), "{h}");
    assert!(h.contains("All quiet: cairn is running normally, and"));
    assert!(!h.contains("community"), "{h}");
    assert!(!h.contains("banner"), "{h}");
    let full = header(&well);
    assert!(
        !full.contains("banner") && !full.contains("quiet-line"),
        "{full}"
    );
    let silent = StatusView {
        relays_silent: true,
        ..well
    };
    assert!(!silent.healthy());
    let h = header(&silent.condense());
    assert!(h.contains("banner relays-down"), "{h}");
    assert!(
        !h.contains("quiet-line") && !h.contains("banner ok mode"),
        "{h}"
    );
    let h = header(&StatusView::default().condense());
    assert!(h.contains("banner unscoped") && !h.contains("quiet-line"));
}

/// Report `f` in `queue`, changed by `sql` (a `SET` list).
async fn report(pool: &PgPool, queue: i32, f: ReportFixture, sql: &str) -> i64 {
    let id = ReportFixture {
        queue_id: queue,
        ..f
    }
    .insert(pool)
    .await
    .0;
    if !sql.is_empty() {
        sqlx::query(&format!("UPDATE report SET {sql} WHERE id = $1"))
            .bind(id)
            .execute(pool)
            .await
            .unwrap();
    }
    id
}

/// The part of `html` from `from` to the next `to`.
fn part<'a>(html: &'a str, from: &str, to: &str) -> &'a str {
    let at = html
        .find(from)
        .unwrap_or_else(|| panic!("no {from}: {html}"));
    let end = html[at..].find(to).map_or(html.len(), |i| at + i);
    &html[at..end]
}

/// The report ids `html` links to, in order.
fn linked_reports(html: &str) -> Vec<i64> {
    html.split("href=\"/ui/reports/")
        .skip(1)
        .filter_map(|s| s.split('"').next()?.parse().ok())
        .collect()
}

/// The lanes of `html`, in order.
fn lane_keys(html: &str) -> Vec<String> {
    html.split("data-lane=\"")
        .skip(1)
        .map(|s| s.split('"').next().unwrap().to_owned())
        .collect()
}

/// The home screen end to end: the sentence, urgent work first, pinned
/// queues and labelers first, the refresh partial; then a team that hides
/// sections: gone from the menu and the lanes, the screens still open.
#[crate::testing::cairn_test]
async fn the_home_screen_says_what_needs_the_member(pool: PgPool) {
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let l2 = second_moderation_labeler(&pool).await;
    assign(&pool, MODERATOR, l2, "moderator").await;
    let q = queue(&pool, "Spam queue", false).await;
    let new = |did: &str| ReportFixture::new(&TestSubject::account(did));
    report(&pool, -1, new(D), "").await;
    let c = report(
        &pool,
        -1,
        ReportFixture {
            assigned_to: Some(MODERATOR.to_owned()),
            ..new(C).status("assigned")
        },
        "",
    )
    .await;
    let b = report(
        &pool,
        -1,
        ReportFixture {
            assigned_to: Some(MODERATOR.to_owned()),
            ..new(B).status("escalated")
        },
        "",
    )
    .await;
    let a = report(
        &pool,
        q,
        new(A),
        "priority_target_minutes = 1, created_at = clock_timestamp() - interval '1 hour'",
    )
    .await;
    let appeal = report(
        &pool,
        -1,
        ReportFixture {
            reporter: E.to_owned(),
            ..new(E).reason(APPEAL_REASONS[0])
        },
        "",
    )
    .await;
    set_pins(&pool, MODERATOR, 1, &[Some(q), None])
        .await
        .unwrap();
    set_pins(&pool, MODERATOR, l2, &[None]).await.unwrap();

    let (s, html) = e.get("/ui", &m).await;
    assert_eq!(s, 200, "{html}");
    assert!(
        html.contains("4 reports and 1 appeal need you, 1 is overdue."),
        "{html}"
    );
    // Urgent: the overdue case, then the escalated one the member holds,
    // then their claim; the plain one and the appeal are not urgent.
    let urgent = part(&html, "class=\"home-urgent\"", "</section>");
    assert_eq!(linked_reports(urgent), [a, b, c], "{urgent}");
    assert!(urgent.contains("Overdue") && urgent.contains("Escalated to you"));
    // The urgent section comes before the lanes.
    assert!(html.find("home-urgent").unwrap() < html.find("data-lane=").unwrap());
    // The pinned queue's lane first, then Reports, Escalated, Appeals.
    assert_eq!(
        lane_keys(&html),
        [
            format!("queue-{q}"),
            "reports".into(),
            "escalated".into(),
            "appeals".into()
        ]
    );
    let pinned = part(&html, &format!("data-lane=\"queue-{q}\""), "</section>");
    assert!(pinned.contains("Spam queue") && pinned.contains("Pinned"));
    assert_eq!(linked_reports(pinned), [a]);
    assert!(pinned.contains("href=\"/ui/work?queue="), "{pinned}");
    let reports = part(&html, "data-lane=\"reports\"", "</section>");
    assert!(
        reports.contains("<span class=\"home-count\">4</span>"),
        "{reports}"
    );
    let top = linked_reports(reports);
    assert_eq!((top.len(), top[0]), (TOP, a), "the overdue case first");
    assert!(!top.contains(&appeal));
    assert!(reports.contains("See all 4"));
    let appeals = part(&html, "data-lane=\"appeals\"", "</section>");
    assert_eq!(linked_reports(appeals), [appeal]);
    let escalated = part(&html, "data-lane=\"escalated\"", "</section>");
    assert_eq!(linked_reports(escalated), [b]);
    assert!(escalated.contains("href=\"/ui/work?tab=escalated\""));
    // The pinned labelers: this one here now, labeler 2 with a switch.
    let chips = part(&html, "class=\"home-labelers\"", "</section>");
    assert!(chips.contains("here now"), "{chips}");
    assert!(chips.contains(&format!("name=\"labeler\" value=\"{l2}\"")));
    assert!(chips.contains("action=\"/ui/labeler\""));
    // The partial refreshes itself, and carries the same body.
    assert!(html.contains("hx-get=\"/ui/home/lanes\" hx-trigger=\"every 60s\""));
    let (s, partial) = e.get(LANES_PATH, &m).await;
    assert_eq!(s, 200);
    assert!(partial.starts_with("<div id=\"home-lanes\""), "{partial}");
    assert!(!partial.contains("<nav class=\"sidebar\""));
    assert_eq!(lane_keys(&partial), lane_keys(&html));

    // The menu: Home, Work and the search box first; every screen the
    // menu linked before still linked; setup screens folded under Setup.
    let nav = part(&html, "<nav class=\"sidebar\"", "</nav>");
    assert!(nav.contains("<form class=\"nav-search\" role=\"search\" method=\"get\" action=\"/ui/subject\"><input type=\"search\" name=\"subject\""));
    assert!(nav.contains("<a class=\"item\" href=\"/ui\" aria-current=\"page\"><span>Home</span>"));
    for path in [
        "/ui/work",
        "/ui/queue",
        "/ui/reports",
        "/ui/queues",
        "/ui/activity",
        "/ui/scheduled-actions",
        "/ui/workspace",
        "/ui/analytics",
        "/ui/communication-templates",
        "/ui/team",
        "/ui/configure/roles",
        "/ui/labeler",
        "/ui/outbox",
        "/ui/configure",
        "/ui/preferences",
    ] {
        assert!(
            nav.contains(&format!("href=\"{path}\"")),
            "{path} left the menu"
        );
    }
    let setup = part(nav, "<details class=\"nav-setup\"", "</details>");
    assert!(
        setup.starts_with("<details class=\"nav-setup\">"),
        "folded: {setup}"
    );
    for path in [
        "/ui/queues",
        "/ui/team",
        "/ui/configure/roles",
        "/ui/configure",
    ] {
        assert!(setup.contains(&format!("href=\"{path}\"")), "{path}");
    }
    // A setup screen opens the group.
    let (_, team) = e.get("/ui/team", &m).await;
    assert!(team.contains("<details class=\"nav-setup\" open>"));
    // The home screen's other links, before anything is hidden.
    let more = part(&html, "class=\"home-more\"", "</nav>");
    assert!(more.contains("href=\"/ui/analytics\"") && more.contains("href=\"/ui/workspace\""));

    // The team hides Analytics, Workspace and Outbox: gone from the menu and
    // from the lanes (the screen and its refresh), the screens still open.
    save_team_default(
        &pool,
        None,
        &TeamDefault {
            hidden: vec![Section::Workspace, Section::Analytics, Section::Outbox],
            ..TeamDefault::default()
        },
        LEAD,
    )
    .await
    .unwrap();
    let (_, html) = e.get("/ui", &m).await;
    let (_, partial) = e.get(LANES_PATH, &m).await;
    for page in [&html, &partial] {
        for path in ["/ui/analytics", "/ui/workspace", "/ui/outbox"] {
            assert!(
                !page.contains(&format!("href=\"{path}\"")),
                "{path}: {page}"
            );
        }
        assert!(page.contains("href=\"/ui/scheduled-actions\""));
    }
    let (s, _) = e.get("/ui/analytics", &m).await;
    assert_eq!(s, 200, "hidden is presentation only");
}
