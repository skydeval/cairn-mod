//! The analytics screens, the Queues screen's figures and the account
//! panels.

use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use sqlx::PgPool;

use super::analytics::*;
use super::reports_tests::{ADMIN, MODERATOR, TRIAGE, env, queue, signed_in_as, unescape};
use crate::auth::roles::Role;
use crate::stats::groups::{Group, report_type_groups};
use crate::stats::testkit::{R, db_now, db_today};
use crate::stats::view::StatRow;
use crate::testing::fixtures::TestSubject;

fn d(s: &str) -> NaiveDate {
    NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
}

fn row(date: &str, g: Group, f: impl FnOnce(&mut StatRow)) -> StatRow {
    let t: DateTime<Utc> = d(date).and_hms_opt(12, 0, 0).unwrap().and_utc();
    let mut r = StatRow {
        date: d(date),
        group: g,
        inbound_count: Some(0),
        pending_count: Some(0),
        closure_target_overdue_count: Some(0),
        closure_target_met_count: Some(0),
        closure_target_missed_count: Some(0),
        closed_count: Some(0),
        actioned_count: Some(0),
        acknowledged_count: Some(0),
        escalated_count: Some(0),
        label_action_count: Some(0),
        tag_action_count: Some(0),
        takedown_action_count: Some(0),
        aht_duration_sec: Some(0),
        aht_sample_count: Some(0),
        resolution_duration_sec: Some(0),
        resolution_sample_count: Some(0),
        action_rate: None,
        avg_handling_time_sec: None,
        avg_resolution_time_sec: None,
        computed_at: t,
    };
    f(&mut r);
    r
}

#[test]
fn windows_follow_the_stock_ui() {
    let w = window(Period::Today, d("2026-05-17"));
    assert_eq!(
        (w.start, w.days.len(), w.label.as_str()),
        (d("2026-05-17"), 1, "Today")
    );
    let w = window(Period::Week, d("2026-05-17"));
    assert_eq!(
        (w.start, w.days.len(), w.label.as_str()),
        (d("2026-05-11"), 7, "Last 7 days")
    );
    let w = window(Period::Month, d("2026-03-01"));
    assert_eq!((w.start, w.days.len()), (d("2026-01-31"), 30));
    // QTD at and around a quarter boundary.
    let w = window(Period::Quarter, d("2026-04-01"));
    assert_eq!(
        (w.start, w.days.len(), w.label.as_str()),
        (d("2026-04-01"), 1, "Quarter to date")
    );
    let w = window(Period::Quarter, d("2026-03-31"));
    assert_eq!((w.start, w.days.len()), (d("2026-01-01"), 90));
    let w = window(Period::Quarter, d("2026-12-31"));
    assert_eq!(w.start, d("2026-10-01"));
    assert_eq!(Period::parse("junk"), Period::Today);
}

/// `summarizeStats`: flow counts summed, rates and averages from the sums,
/// pending and overdue from the live row only.
#[test]
fn a_window_sums_its_days() {
    let g = Group::aggregate();
    let a = row("2026-05-01", g.clone(), |r| {
        r.inbound_count = Some(10);
        r.closed_count = Some(100);
        r.actioned_count = Some(14);
        r.aht_duration_sec = Some(100);
        r.aht_sample_count = Some(2);
        r.closure_target_met_count = Some(1);
        r.closure_target_missed_count = Some(1);
        r.pending_count = Some(50);
    });
    let b = row("2026-05-02", g, |r| {
        r.inbound_count = Some(5);
        r.closed_count = Some(100);
        r.actioned_count = Some(15);
        r.aht_duration_sec = Some(201);
        r.aht_sample_count = Some(2);
        r.closure_target_met_count = Some(2);
        r.closure_target_missed_count = Some(0);
        r.pending_count = Some(7);
        r.closure_target_overdue_count = Some(3);
    });
    let s = summarize(&[&a, &b], Some(&b));
    assert_eq!(s.inbound, Some(15));
    assert_eq!(s.closed, Some(200));
    // 29 of 200 is 14.499999999999998 as a double: 14.
    assert_eq!(s.action_rate, Some(14));
    // 301 / 4 = 75.25.
    assert_eq!(s.avg_handling, Some(75));
    // 3 of 4: 75%.
    assert_eq!(s.met_rate, Some(75));
    assert_eq!((s.pending, s.overdue), (Some(7), Some(3)));
    let none = summarize(&[], None);
    assert_eq!(
        (none.inbound, none.action_rate, none.pending),
        (None, None, None)
    );
    assert_eq!(duration(Some(75)), "1m 15s");
    assert_eq!(duration(Some(7350)), "2h 02m");
    assert_eq!(duration(None), "—");
}

/// The derived row: counts only, the aggregate minus the nine groups, on
/// days whose ten rows share one computed_at.
#[test]
fn other_reasons_are_derived_from_consistent_days_only() {
    let nine = report_type_groups();
    let mut rows = Vec::new();
    for day in ["2026-05-01", "2026-05-02"] {
        rows.push(row(day, Group::aggregate(), |r| {
            r.inbound_count = Some(10);
            r.closed_count = Some(4);
            r.actioned_count = Some(2);
        }));
        for (i, g) in nine.iter().enumerate() {
            rows.push(row(day, g.clone(), |r| {
                r.inbound_count = Some(if i == 0 { 3 } else { 0 });
                r.closed_count = Some(if i == 0 { 1 } else { 0 });
                if day == "2026-05-02" && i == 5 {
                    r.computed_at += TimeDelta::seconds(1);
                }
            }));
        }
    }
    let w = Window {
        period: Some(Period::Week),
        start: d("2026-05-01"),
        end: d("2026-05-02"),
        today: d("2026-05-02"),
        days: vec![d("2026-05-01"), d("2026-05-02")],
        label: String::new(),
    };
    let (lines, other) = categories(&rows, &w);
    assert_eq!(lines.len(), 9);
    assert_eq!(lines[0].inbound, "6");
    assert_eq!(other.name, OTHER_REASONS);
    assert_eq!(other.inbound, "7", "one consistent day: 10 - 3");
    assert_eq!(other.closed, "3");
    assert_eq!(other.action_rate, "67%");
    assert_eq!(other.avg_handling, "not available");
    assert_eq!(other.avg_resolution, "not available");
    assert_eq!(other.note, "1 of 2 days");
    let today = Window {
        period: Some(Period::Today),
        start: d("2026-05-02"),
        end: d("2026-05-02"),
        today: d("2026-05-02"),
        days: vec![d("2026-05-02")],
        label: String::new(),
    };
    let (_, other) = categories(&rows, &today);
    assert_eq!(other.note, "not available for this day");
    // A day with no report outside the nine derives zeros.
    let a = row("2026-05-03", Group::aggregate(), |_| {});
    let ns: Vec<StatRow> = nine
        .iter()
        .map(|g| row("2026-05-03", g.clone(), |_| {}))
        .collect();
    let refs: Vec<&StatRow> = ns.iter().collect();
    let o = other_row(&a, &refs).unwrap();
    assert_eq!(
        (o.inbound_count, o.closed_count, o.aht_duration_sec),
        (Some(0), Some(0), None)
    );
}

async fn refresh_today(pool: &PgPool) {
    let t = db_today(pool).await;
    crate::stats::refresh::refresh(pool, 1, t, t, &[])
        .await
        .unwrap();
}

async fn stat_rows(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM report_stat")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Signed out is a redirect; the screen is no-store; the Moderators tab is
/// an admin's only (absent, and 403 by URL, for the others).
#[crate::testing::cairn_test]
async fn the_overview_and_its_tabs(pool: PgPool) {
    let e = env(&pool, false).await;
    let r = e.http.get(e.url(ANALYTICS_PATH)).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 303);
    R::new(
        &TestSubject::account("did:plc:szaaaaaaaaaaaaaaaaaaaaaa"),
        "tools.ozone.report.defs#reasonOther",
        db_now(&pool).await,
    )
    .insert(&pool)
    .await;
    refresh_today(&pool).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let r = e
        .http
        .get(e.url(ANALYTICS_PATH))
        .header("cookie", &t.cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.headers()["cache-control"], "no-store");
    let html = r.text().await.unwrap();
    assert!(html.contains("Inbound"), "{html}");
    assert!(html.contains("<svg class=\"chart\""));
    assert!(!html.contains("style="), "no inline style");
    assert!(html.contains("Updated "));
    assert!(!html.contains("tab=moderators"));
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    for who in [&t, &m] {
        let (s, _) = e
            .get(&format!("{ANALYTICS_PATH}?tab=moderators"), who)
            .await;
        assert_eq!(s, 403);
    }
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let (s, html) = e.get(ANALYTICS_PATH, &a).await;
    assert_eq!(s, 200);
    assert!(html.contains("tab=moderators"));
    let (s, html) = e
        .get(&format!("{ANALYTICS_PATH}?tab=moderators&period=30d"), &a)
        .await;
    assert_eq!(s, 200);
    assert!(html.contains(TRIAGE), "{html}");
    let (s, html) = e
        .get(&format!("{ANALYTICS_PATH}?tab=categories&period=7d"), &t)
        .await;
    assert_eq!(s, 200);
    assert!(html.contains(OTHER_REASONS));
    assert!(html.contains("Harassment"));
}

/// A strict queue is hidden from a member without access.
#[crate::testing::cairn_test]
async fn the_queues_tab_lists_visible_queues(pool: PgPool) {
    let e = env(&pool, false).await;
    queue(&pool, "Open queue", false).await;
    queue(&pool, "Strict queue", true).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let (s, html) = e.get(&format!("{ANALYTICS_PATH}?tab=queues"), &t).await;
    assert_eq!(s, 200);
    assert!(html.contains("Open queue"));
    assert!(html.contains("Unqueued"));
    assert!(!html.contains("Strict queue"));
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let (_, html) = e.get(&format!("{ANALYTICS_PATH}?tab=queues"), &a).await;
    assert!(html.contains("Strict queue"));
}

/// The detail: ranges up to 100 days, a member group for admins only, the
/// recompute form for moderator+ with CSRF and at most 31 days.
#[crate::testing::cairn_test]
async fn the_detail_and_the_recompute_form(pool: PgPool) {
    assert!(super::LONG_READ_ROUTES.contains(&REFRESH_PATH));
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let today = db_today(&pool).await;
    let start = today - TimeDelta::days(100);
    let (s, _) = e
        .get(&format!("{DETAIL_PATH}?start={start}&end={today}"), &t)
        .await;
    assert_eq!(s, 400, "101 days");
    // A date at the calendar's end is no date: it once stopped the server.
    for q in [
        "end=-262143-01-01",
        "end=%2B262142-12-31",
        "start=2026-01-01&end=-262143-01-01",
    ] {
        let (s, _) = e.get(&format!("{DETAIL_PATH}?{q}"), &t).await;
        assert!(s == 200 || s == 400, "{q}: {s}");
    }
    let (s, _) = e.get(&format!("{DETAIL_PATH}?end=0000-01-01"), &t).await;
    assert_eq!(s, 200);
    let (s, html) = e
        .get(
            &format!("{DETAIL_PATH}?group=moderator&member={MODERATOR}"),
            &t,
        )
        .await;
    assert_eq!(s, 200);
    assert!(html.contains("<h1>All reports</h1>"), "the aggregate");
    assert!(!html.contains("refresh-form"), "triage has no form");
    let (s, _, _) = e
        .post(
            REFRESH_PATH,
            &t,
            &[
                ("csrf", &t.csrf),
                ("start", &today.to_string()),
                ("end", &today.to_string()),
            ],
        )
        .await;
    assert_eq!(s, 403);
    assert_eq!(
        stat_rows(&pool).await,
        0,
        "a refused recompute writes nothing"
    );
    let (_, html) = e
        .get(&format!("{DETAIL_PATH}?group=queue&queue=-1"), &m)
        .await;
    assert!(html.contains("refresh-form"));
    assert!(html.contains("this queue only"));
    let (s, _, _) = e
        .post(
            REFRESH_PATH,
            &m,
            &[
                ("csrf", "forged"),
                ("start", &today.to_string()),
                ("end", &today.to_string()),
            ],
        )
        .await;
    assert_eq!(s, 403, "forged CSRF");
    let (s, _, _) = e
        .post(
            REFRESH_PATH,
            &m,
            &[("start", &today.to_string()), ("end", &today.to_string())],
        )
        .await;
    assert_eq!(s, 403, "missing CSRF");
    let long = (today - TimeDelta::days(31)).to_string();
    let (s, _, _) = e
        .post(
            REFRESH_PATH,
            &m,
            &[
                ("csrf", &m.csrf),
                ("start", &long),
                ("end", &today.to_string()),
            ],
        )
        .await;
    assert_eq!(s, 400, "32 days");
    assert_eq!(stat_rows(&pool).await, 0);
    let (s, loc, _) = e
        .post(
            REFRESH_PATH,
            &m,
            &[
                ("csrf", &m.csrf),
                ("start", &today.to_string()),
                ("end", &today.to_string()),
                ("queue", "-1"),
                ("back", "group=queue&queue=-1"),
            ],
        )
        .await;
    assert_eq!(s, 303);
    assert!(
        loc.starts_with(&format!("{DETAIL_PATH}?group=queue&queue=-1&")),
        "{loc}"
    );
    assert!(loc.ends_with("&refreshed=1"), "{loc}");
    assert_eq!(stat_rows(&pool).await, 1, "that queue only");
    let (_, html) = e.get(&loc, &m).await;
    assert!(html.contains("Recomputed: 1 rows written."));
    assert!(html.contains("Pending now: 0; past target: 0."));
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let (_, html) = e
        .get(
            &format!("{DETAIL_PATH}?group=moderator&member={MODERATOR}"),
            &a,
        )
        .await;
    assert!(html.contains(&format!("<h1>{MODERATOR}</h1>")));
    assert!(!html.contains("Pending now"), "no backlog for a member");
}

/// The Queues screen: a queue's live figures, none for a queue without a
/// row today.
#[crate::testing::cairn_test]
async fn the_queues_screen_shows_live_figures(pool: PgPool) {
    let e = env(&pool, false).await;
    let q1 = queue(&pool, "With stats", false).await;
    R::new(
        &TestSubject::account("did:plc:szaaaaaaaaaaaaaaaaaaaaaa"),
        "tools.ozone.report.defs#reasonMisleadingSpam",
        db_now(&pool).await,
    )
    .queue(q1)
    .insert(&pool)
    .await;
    refresh_today(&pool).await;
    queue(&pool, "Without stats", false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let (s, html) = e.get("/ui/queues", &t).await;
    assert_eq!(s, 200);
    let with = &html[html.find("With stats").unwrap()..html.find("Without stats").unwrap()];
    assert!(
        with.contains("<span class=\"l\">Pending</span><span class=\"n\">1</span>"),
        "{with}"
    );
    assert!(with.contains("Updated "));
    assert!(with.contains(&format!("{DETAIL_PATH}?group=queue&queue={q1}")));
    let without = &html[html.find("Without stats").unwrap()..];
    assert!(without.contains("No figures yet today."));
}

/// The account panels: reporter stats with the window named, the timeline
/// counts, "PLC history unavailable" when the read fails, and none of the
/// reports' comment text.
#[crate::testing::cairn_test]
async fn the_account_screen_panels(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let me = "did:plc:accountpanelszaaaaaaaaaa";
    let path = |did: &str| format!("/ui/subject?subject={did}");
    let (s, html) = e.get(&path(me), &t).await;
    assert_eq!(s, 200);
    assert!(html.contains("No reports in the last 180 days."), "{html}");
    assert!(html.contains("PLC history unavailable."));
    assert!(html.contains("No events."));
    let target = TestSubject::account("did:plc:targetzaaaaaaaaaaaaaaaaa");
    R::new(
        &target,
        "tools.ozone.report.defs#reasonMisleadingSpam",
        db_now(&pool).await,
    )
    .by(me)
    .insert(&pool)
    .await;
    sqlx::query("UPDATE moderation_event SET comment = 'KNOWN-COMMENT-TEXT'")
        .execute(&pool)
        .await
        .unwrap();
    crate::testing::fixtures::EventFixture::new("modEventLabel", &TestSubject::account(me))
        .comment("KNOWN-NOTE-TEXT")
        .insert(&pool)
        .await;
    let (_, html) = e.get(&path(me), &t).await;
    let panels = &html[html
        .find("<section class=\"card reporter-stats\">")
        .expect("panels")..];
    assert!(
        panels.contains("<span class=\"l\">Reports on accounts</span><span class=\"v\">1</span>"),
        "{panels}"
    );
    assert!(panels.contains("<td>modEventLabel</td><td>account</td><td class=\"num\">1</td>"));
    assert!(!panels.contains("KNOWN-COMMENT-TEXT"));
    assert!(!panels.contains("KNOWN-NOTE-TEXT"));
    // A record screen has no account panels.
    let (_, html) = e
        .get(
            &path("at://did:plc:accountpanelszaaaaaaaaaa/app.bsky.feed.post/1"),
            &t,
        )
        .await;
    assert!(!html.contains("Reporter stats"));
}

/// A custom range keeps itself in every link, and its pending figures are
/// today's, not its last day's.
#[crate::testing::cairn_test]
async fn a_custom_range_on_the_overview(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    R::new(
        &TestSubject::account("did:plc:szaaaaaaaaaaaaaaaaaaaaaa"),
        "tools.ozone.report.defs#reasonOther",
        db_now(&pool).await,
    )
    .insert(&pool)
    .await;
    refresh_today(&pool).await;
    let today = db_today(&pool).await;
    let (a, b) = (today - TimeDelta::days(9), today - TimeDelta::days(2));
    let range = format!("start={a}&end={b}");
    for tab in ["overview", "queues", "categories"] {
        let url = format!("{ANALYTICS_PATH}?period=custom&{range}&tab={tab}");
        let (s, html) = e.get(&url, &t).await;
        assert_eq!(s, 200, "{html}");
        let html = unescape(&html);
        assert!(html.contains(&format!("Custom range ({a} to {b})")));
        assert!(
            html.contains(&format!("?period=custom&{range}&tab=queues")),
            "{html}"
        );
        if tab == "overview" {
            assert!(html.contains("No data for this period."));
            assert!(html.contains("<span class=\"l\">Pending</span><span class=\"n\">1</span>"));
        } else {
            assert!(html.contains(&format!("&{range}\">")), "{html}");
        }
    }
    let (s, html) = e
        .get(
            &format!("{ANALYTICS_PATH}?period=custom&start=yesterday"),
            &t,
        )
        .await;
    assert!(s == 400 && html.contains("is not a date"), "{html}");
}

/// A queue's reports by reason: the queue's own reasons at 0 too, no other
/// queue's reports; a queue that is hidden or missing reads the same.
#[crate::testing::cairn_test]
async fn a_queue_detail_counts_its_reasons(pool: PgPool) {
    let e = env(&pool, false).await;
    let open = crate::stats::testkit::queue(&pool, "Open queue").await;
    let strict = queue(&pool, "Strict queue", true).await;
    let s = TestSubject::account("did:plc:szaaaaaaaaaaaaaaaaaaaaaa");
    let now = db_now(&pool).await;
    let report = |reason: &'static str| R::new(&s, reason, now);
    for _ in 0..2 {
        report("tools.ozone.report.defs#reasonMisleadingSpam")
            .queue(open)
            .insert(&pool)
            .await;
    }
    report("com.example.custom#reason")
        .queue(open)
        .insert(&pool)
        .await;
    report("com.example.elsewhere#reason")
        .queue(strict)
        .insert(&pool)
        .await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let page = |q: i32| format!("{DETAIL_PATH}?group=queue&queue={q}");
    let (code, html) = e.get(&page(open), &t).await;
    assert_eq!(code, 200, "{html}");
    assert!(html.contains("<h1>Open queue</h1>"), "{html}");
    let rows = &html[html.find("id=\"reasons\"").expect("reasons")..];
    let at = |token: &str, cells: &str| {
        let i = rows
            .find(token)
            .unwrap_or_else(|| panic!("{token}: {rows}"));
        assert!(
            rows[i..].lines().next().is_some_and(|l| l.contains(cells)),
            "{token}: {rows}"
        );
        i
    };
    let two = at(
        "#reasonMisleadingSpam",
        "<td class=\"num\">2</td><td class=\"num\">66.7%</td>",
    );
    let one = at(
        "com.example.custom#reason",
        "<td class=\"num\">1</td><td class=\"num\">33.3%</td>",
    );
    let none = at(
        "#reasonHarassmentTargeted",
        "<td class=\"num\">0</td><td class=\"num\">0.0%</td>",
    );
    assert!(two < one && one < none);
    assert!(!rows.contains("elsewhere"));
    let hidden = e.get(&page(strict), &t).await;
    assert_eq!(hidden.0, 404);
    assert_eq!(hidden, e.get(&page(999_999), &t).await);
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let (code, html) = e.get(&page(strict), &a).await;
    assert!(code == 200 && html.contains("elsewhere"), "{html}");
}

/// A member's history: admins only; their events and work on reports, newest
/// first, paged; nothing of another member's, nothing automated, and nothing
/// of the openings log.
#[crate::testing::cairn_test]
async fn a_members_history(pool: PgPool) {
    use crate::testing::fixtures::EventFixture;
    let e = env(&pool, false).await;
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let me = format!("{HISTORY_PATH}?member={MODERATOR}&period=today");
    for who in [&m, &t] {
        assert_eq!(e.get(&me, who).await.0, 403);
    }
    let s = TestSubject::account("did:plc:szaaaaaaaaaaaaaaaaaaaaaa");
    let id = R::new(
        &s,
        "tools.ozone.report.defs#reasonOther",
        db_now(&pool).await,
    )
    .insert(&pool)
    .await;
    for (by, note) in [(MODERATOR, "MY-COMMENT"), (TRIAGE, "THEIR-COMMENT")] {
        let ev = EventFixture::new("modEventComment", &s)
            .comment(note)
            .insert(&pool)
            .await;
        sqlx::query(
            "UPDATE moderation_event SET created_by = $2, created_at = clock_timestamp()
             WHERE id = $1",
        )
        .bind(ev)
        .bind(by)
        .execute(&pool)
        .await
        .unwrap();
    }
    for (kind, auto, meta, note) in [
        ("noteActivity", false, "null", "MY-NOTE"),
        ("noteActivity", true, "null", "AUTOMATED-NOTE"),
        (
            "closeActivity",
            false,
            r#"{"resolution": "noAction"}"#,
            "CLOSED-NOTE",
        ),
    ] {
        sqlx::query(
            "INSERT INTO report_activity (report_id, activity_type, is_automated, meta,
                                          internal_note, created_by, created_at)
             VALUES ($1, $2, $3, $4::text::jsonb, $5, $6, clock_timestamp())",
        )
        .bind(id)
        .bind(kind)
        .bind(auto)
        .bind(meta)
        .bind(note)
        .bind(MODERATOR)
        .execute(&pool)
        .await
        .unwrap();
    }
    let opened = "at://did:plc:openedzaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/1";
    sqlx::query(
        "INSERT INTO post_opening (opened_at, member_did, uri, how, own_report)
         VALUES (clock_timestamp(), $1, $2, 'case', false)",
    )
    .bind(MODERATOR)
    .bind(opened)
    .execute(&pool)
    .await
    .unwrap();
    let (code, html) = e.get(&me, &a).await;
    assert_eq!(code, 200, "{html}");
    let at = |w: &str| html.find(w).unwrap_or_else(|| panic!("{w}: {html}"));
    assert!(at("CLOSED-NOTE") < at("MY-NOTE") && at("MY-NOTE") < at("MY-COMMENT"));
    at("<span class=\"chip\">No action</span>");
    at(&format!("<a href=\"/ui/reports/{id}\">Report #{id}</a>"));
    for absent in [
        "THEIR-COMMENT",
        "AUTOMATED-NOTE",
        "did:plc:openedzaaaaaaaaaaaaaaaaa",
        "Older entries",
    ] {
        assert!(!html.contains(absent), "{absent}: {html}");
    }
    let (_, html) = e
        .get(
            &format!("{me}&types=modEventComment&types=closeActivity"),
            &a,
        )
        .await;
    assert!(html.contains("MY-COMMENT") && html.contains("CLOSED-NOTE"));
    assert!(
        !html.contains("MY-NOTE") && html.contains("2 chosen"),
        "{html}"
    );
    // A second page.
    sqlx::query(
        "INSERT INTO report_activity (report_id, activity_type, is_automated, internal_note,
                                      created_by, created_at)
         SELECT $1, 'noteActivity', false, 'MANY', $2, clock_timestamp()
         FROM generate_series(1, 24)",
    )
    .bind(id)
    .bind(MODERATOR)
    .execute(&pool)
    .await
    .unwrap();
    let (_, html) = e.get(&me, &a).await;
    assert_eq!(html.matches("<li><article").count(), 25);
    let html = unescape(&html);
    let link = &html[html.find("class=\"next\" href=\"").expect("older") + 19..];
    let (code, html) = e.get(link.split('"').next().unwrap(), &a).await;
    assert_eq!(code, 200);
    assert_eq!(html.matches("<li><article").count(), 2, "{html}");
    assert!(html.contains("MY-COMMENT") && html.contains("Newest entries"));
    let (code, _) = e.get(&format!("{me}&cursor=nonsense"), &a).await;
    assert_eq!(code, 400);
    // No member yet, and no figures for anyone.
    let (code, html) = e.get(HISTORY_PATH, &a).await;
    assert!(code == 200 && html.contains("Choose a member."), "{html}");
}
