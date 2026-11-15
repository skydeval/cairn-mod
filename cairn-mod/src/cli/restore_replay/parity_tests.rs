//! The later restore steps as pure plans: strikes and the
//! `suspensionStart` marker, scheduled actions, the statistics refresh,
//! link safety, and the standing report (the inbox and email).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use chrono::{DateTime, NaiveDate, TimeDelta, Utc};

use super::link_safety::{
    self, Branch, CairnEvent, CairnRule, Decision, Extract, ExtractEvent, Feed, FeedKey, LinkFacts,
    LinkInput, LogEntry, LogLine, ServiceCopy, ServiceRow, Take, Unfinished, Write, normalize,
};
use super::scheduled::{ScheduleRecord, Times};
use super::strikes::{Counted, Origin, StrikeRecord};
use super::*;

const ACCT: &str = "did:plc:strikeaccountzaaaaaaaaaa";

fn t0() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-08T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn at(h: i64) -> DateTime<Utc> {
    t0() + TimeDelta::hours(h)
}

fn rfc(t: DateTime<Utc>) -> String {
    t.to_rfc3339()
}

fn record(subject: &str) -> TeamRecord {
    TeamRecord {
        subject: subject.to_owned(),
        cid: None,
        taken_down: false,
        until: None,
        permanent: false,
        taken_down_after_backup: false,
        suspension_start: None,
        labels: Vec::new(),
    }
}

fn facts(record: TeamRecord, current: Current) -> Facts {
    Facts {
        record,
        current,
        on_target: false,
        removed: false,
    }
}

fn strike(did: &str, count: i32, exp: Option<DateTime<Utc>>) -> StrikeRecord {
    StrikeRecord {
        did: did.to_owned(),
        count,
        expires_at: exp.map(rfc),
        severity: Some("sev-1".into()),
        policies: vec!["spam".into()],
        event: Some("modEventTakedown".into()),
    }
}

// ---------------------------------------------------------------------------
// Strikes and suspensionStart
// ---------------------------------------------------------------------------

/// Strikes ride only on the takedowns and reversals passes' events, one
/// expiry per event; same-expiry strikes add up; a record already in the
/// history, an email's strikes and a zero sum are dropped; the rest is
/// reported lost; the ends pass's re-takedown never carries any.
#[test]
fn strikes_attach_only_to_new_actions_one_expiry_each() {
    let c = "did:plc:carrierzaaaaaaaaaaaaaaaa";
    let down = TeamRecord {
        taken_down: true,
        permanent: true,
        ..record(c)
    };
    // An account whose end changed: only the ends pass acts on it.
    let ended = TeamRecord {
        taken_down: true,
        until: Some(rfc(at(48))),
        ..record(ACCT)
    };
    let email = StrikeRecord {
        event: Some("tools.ozone.moderation.defs#modEventEmail".into()),
        ..strike(c, 5, Some(at(500)))
    };
    let input = Input {
        facts: vec![
            facts(down, Current::default()),
            facts(
                ended,
                Current {
                    takedown: Some(End::Until(at(10))),
                    ..Current::default()
                },
            ),
        ],
        strikes: vec![
            strike(c, 1, Some(at(100))),
            strike(c, 1, Some(at(100))),
            strike(c, 1, Some(at(200))),
            // In the backup already.
            strike(c, 3, Some(at(300))),
            email,
            strike(c, 2, Some(at(400))),
            strike(c, -2, Some(at(400))),
            strike(ACCT, 1, Some(at(100))),
        ],
        strike_history: BTreeMap::from([(
            c.to_owned(),
            vec![Counted {
                count: 3,
                expires_at: Some(at(300)),
                origin: Origin::Backup,
            }],
        )]),
        ..Input::default()
    };
    let p = plan_with(&input, t0()).unwrap();
    let takedown = p
        .steps
        .iter()
        .find(|s| s.subject == c)
        .expect("the takedowns pass re-issues it");
    assert_eq!(takedown.stage, Stage::Takedowns);
    let s = takedown.strike.as_ref().expect("it carries strikes");
    assert_eq!(s.count, 2, "two strikes of one expiry add up");
    assert_eq!(s.expires_at, Some(at(100)));
    assert_eq!(s.policies, vec!["spam".to_owned()]);
    for e in p.steps.iter().filter(|s| s.stage == Stage::Ends) {
        assert!(e.strike.is_none(), "never on the ends pass: {e:?}");
    }
    let report = p.report.join("\n");
    assert!(
        report.contains(&format!("{c}: 1 strike(s) expiring")),
        "{report}"
    );
    assert!(report.contains("not re-attached"), "{report}");
    assert!(
        report.contains(
            "3 strike(s) expiring 2026-11-21T00:00:00Z are already in cairn's strike \
             history (in the backup)"
        ),
        "{report}"
    );
    assert!(report.contains("lost email event"), "{report}");
    assert!(report.contains("sum to zero"), "{report}");
    assert!(
        report.contains(&format!("{ACCT}: 1 strike(s)")),
        "the ends pass carries none: {report}"
    );
    // The body carries the fields.
    let b = emit_body(takedown, None, "did:plc:modzaaaaaaaaaaaaaaaaaaaa").unwrap();
    assert_eq!(b["event"]["strikeCount"], json!(2));
    assert_eq!(
        b["event"]["strikeExpiresAt"],
        json!(crate::xrpc::compat::time(at(100)))
    );
    assert_eq!(b["event"]["severityLevel"], json!("sev-1"));
    assert_eq!(b["event"]["policies"], json!(["spam"]));
    assert!(takedown.describe().contains("carrying 2 strike(s)"));
}

/// A re-run sends nothing twice: the group the first run attached is in
/// the history now, so it is not attached again.
#[test]
fn a_rerun_does_not_attach_strikes_again() {
    let c = "did:plc:carrierzaaaaaaaaaaaaaaaa";
    let down = TeamRecord {
        taken_down: true,
        permanent: true,
        ..record(c)
    };
    let input = Input {
        facts: vec![facts(down, Current::default())],
        strikes: vec![strike(c, 1, Some(at(100))), strike(c, 1, Some(at(100)))],
        strike_history: BTreeMap::from([(
            c.to_owned(),
            vec![Counted {
                count: 2,
                expires_at: Some(at(100)),
                origin: Origin::EarlierRun,
            }],
        )]),
        ..Input::default()
    };
    let p = plan_with(&input, t0()).unwrap();
    assert!(p.steps.iter().all(|s| s.strike.is_none()));
    assert!(p.report.join("\n").contains("sent by an earlier run"));
}

/// A one-record group an earlier run sent matches on its record already:
/// the report says an earlier run sent it, never "in the backup";
/// another event made since the restore is named as such.
#[test]
fn a_strike_an_earlier_run_sent_is_not_reported_as_in_the_backup() {
    let c = "did:plc:carrierzaaaaaaaaaaaaaaaa";
    let down = TeamRecord {
        taken_down: true,
        permanent: true,
        ..record(c)
    };
    let counted = |count, h, origin| Counted {
        count,
        expires_at: Some(at(h)),
        origin,
    };
    let input = Input {
        facts: vec![facts(down, Current::default())],
        strikes: vec![strike(c, 2, Some(at(100))), strike(c, 1, Some(at(200)))],
        strike_history: BTreeMap::from([(
            c.to_owned(),
            vec![
                counted(2, 100, Origin::EarlierRun),
                counted(1, 200, Origin::SinceRestore),
            ],
        )]),
        ..Input::default()
    };
    let p = plan_with(&input, t0()).unwrap();
    assert!(p.steps.iter().all(|s| s.strike.is_none()));
    let report = p.report.join("\n");
    assert!(
        report.contains(
            "2 strike(s) expiring 2026-11-12T16:00:00Z are already in cairn's strike \
             history (sent by an earlier run)"
        ),
        "{report}"
    );
    assert!(
        report.contains(
            "1 strike(s) expiring 2026-11-16T20:00:00Z are already in cairn's strike \
             history (made since the restore)"
        ),
        "{report}"
    );
    assert!(!report.contains("in the backup"), "{report}");
}

/// The ends pass's re-takedown of a running account suspension carries the
/// original start (cairn's, or the records'); a record's re-takedown does
/// not; a takedowns-pass suspension carries one only from the records.
#[test]
fn a_reissued_suspension_keeps_its_original_start() {
    let s = at(-100);
    let timed = |subject: &str| TeamRecord {
        taken_down: true,
        until: Some(rfc(at(48))),
        ..record(subject)
    };
    let current = Current {
        takedown: Some(End::Until(at(10))),
        suspension_start: Some(s),
        ..Current::default()
    };
    let post = "at://did:plc:xzaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1";
    let fresh = TeamRecord {
        suspension_start: Some(rfc(at(-5))),
        ..timed("did:plc:freshzaaaaaaaaaaaaaaaaaa")
    };
    let p = plan(
        &[
            facts(timed(ACCT), current.clone()),
            facts(timed(post), current),
            facts(fresh, Current::default()),
            facts(
                timed("did:plc:nostartzaaaaaaaaaaaaaaaa"),
                Current::default(),
            ),
        ],
        t0(),
    )
    .unwrap();
    let find = |subject: &str, stage| {
        p.steps
            .iter()
            .find(|x| {
                x.subject == subject
                    && x.stage == stage
                    && matches!(x.action, Action::Takedown { .. })
            })
            .unwrap()
    };
    let re = find(ACCT, Stage::Ends);
    assert_eq!(re.suspension_start, Some(s));
    let b = emit_body(re, None, "did:plc:modzaaaaaaaaaaaaaaaaaaaa").unwrap();
    assert_eq!(
        b["modTool"],
        json!({"name": "cairn-ui", "meta": {"suspensionStart": "2026-11-04T08:00:00.000Z"}})
    );
    assert_eq!(find(post, Stage::Ends).suspension_start, None);
    assert_eq!(
        find("did:plc:freshzaaaaaaaaaaaaaaaaaa", Stage::Takedowns).suspension_start,
        Some(at(-5))
    );
    let none = find("did:plc:nostartzaaaaaaaaaaaaaaaa", Stage::Takedowns);
    assert_eq!(none.suspension_start, None);
    assert!(
        emit_body(none, None, "d").unwrap().get("modTool").is_none(),
        "no marker without a known start"
    );
}

// ---------------------------------------------------------------------------
// Scheduled actions
// ---------------------------------------------------------------------------

fn sched(subject: &str, pending: bool, at_: Option<DateTime<Utc>>) -> ScheduleRecord {
    ScheduleRecord {
        subject: subject.to_owned(),
        pending,
        execute_at: at_.map(rfc),
        execute_after: None,
        execute_until: None,
        duration_in_hours: Some(24),
        comment: Some("spam wave".into()),
        policies: Vec::new(),
        severity_level: None,
        strike_count: None,
        strike_expires_at: None,
        acknowledge_account_subjects: None,
    }
}

fn times(t: DateTime<Utc>) -> Times {
    Times {
        execute_at: Some(t),
        ..Times::default()
    }
}

/// By final state per account: cancel what ended after the backup,
/// schedule what is pending and absent, cancel and re-schedule a changed
/// time, nothing when it already matches (a re-run).
#[test]
fn the_scheduled_step_brings_each_account_to_its_schedule() {
    let window = ScheduleRecord {
        execute_at: None,
        execute_after: Some(rfc(at(1))),
        execute_until: Some(rfc(at(5))),
        ..sched("did:plc:windowzaaaaaaaaaaaaaaaaa", true, None)
    };
    let input = Input {
        scheduled: vec![
            (
                sched("did:plc:endedzaaaaaaaaaaaaaaaaaa", false, None),
                Some(times(at(3))),
            ),
            (
                sched("did:plc:newzaaaaaaaaaaaaaaaaaaaa", true, Some(at(6))),
                None,
            ),
            (
                sched("did:plc:movedzaaaaaaaaaaaaaaaaaa", true, Some(at(9))),
                Some(times(at(2))),
            ),
            (
                sched("did:plc:samezaaaaaaaaaaaaaaaaaaa", true, Some(at(4))),
                Some(times(at(4) + TimeDelta::milliseconds(300))),
            ),
            (sched("did:plc:gonezaaaaaaaaaaaaaaaaaaa", false, None), None),
            (window, None),
        ],
        ..Input::default()
    };
    let p = plan_with(&input, t0()).unwrap();
    let a: Vec<(&str, &Action)> = p
        .steps
        .iter()
        .map(|s| (s.subject.as_str(), &s.action))
        .collect();
    assert_eq!(a.len(), 5, "{a:?}");
    assert!(matches!(
        a[0],
        (
            "did:plc:endedzaaaaaaaaaaaaaaaaaa",
            Action::CancelSchedule { .. }
        )
    ));
    assert!(matches!(
        a[1],
        ("did:plc:newzaaaaaaaaaaaaaaaaaaaa", Action::Schedule(_))
    ));
    assert!(matches!(
        a[2],
        (
            "did:plc:movedzaaaaaaaaaaaaaaaaaa",
            Action::CancelSchedule { .. }
        )
    ));
    assert!(matches!(
        a[3],
        ("did:plc:movedzaaaaaaaaaaaaaaaaaa", Action::Schedule(_))
    ));
    let Action::Schedule(w) = a[4].1 else {
        panic!("{a:?}")
    };
    let body = w.body(
        "did:plc:windowzaaaaaaaaaaaaaaaaa",
        "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
    );
    assert_eq!(
        body["scheduling"],
        json!({"executeAfter": crate::xrpc::compat::time(at(1)),
               "executeUntil": crate::xrpc::compat::time(at(5))})
    );
    assert_eq!(body["action"]["$type"], json!(scheduled::TAKEDOWN_TYPE));
    assert_eq!(body["action"]["durationInHours"], json!(24));
    assert_eq!(body["createdBy"], json!("did:plc:modzaaaaaaaaaaaaaaaaaaaa"));
    assert!(body["action"].get("emailSubject").is_none());
    assert!(p.steps.iter().all(|s| s.stage == Stage::Scheduled));

    // A pending schedule with no time, a record subject, a duplicate: refused.
    for bad in [
        vec![(sched("did:plc:xzaaaaaaaaaaaaaaaaaaaaaa", true, None), None)],
        vec![(
            sched("at://did:plc:xzaaaaaaaaaaaaaaaaaaaaaa/a.b/1", false, None),
            None,
        )],
        vec![
            (sched("did:plc:xzaaaaaaaaaaaaaaaaaaaaaa", false, None), None),
            (sched("did:plc:xzaaaaaaaaaaaaaaaaaaaaaa", false, None), None),
        ],
    ] {
        let input = Input {
            scheduled: bad,
            ..Input::default()
        };
        assert!(plan_with(&input, t0()).is_err());
    }
}

/// The records refuse email fields on a schedule (the replay never
/// arranges an email).
#[test]
fn a_schedule_record_takes_no_email_fields() {
    let r: Result<TeamRecords, _> = serde_json::from_value(json!({
        "subjects": [],
        "scheduled": [{"subject": "did:plc:xzaaaaaaaaaaaaaaaaaaaaaa", "pending": true, "execute_at": "2026-12-01T00:00:00Z",
                       "email_subject": "hi"}]
    }));
    assert!(r.is_err());
}

// ---------------------------------------------------------------------------
// Statistics refresh
// ---------------------------------------------------------------------------

/// From the backup's date to yesterday, in ranges of at most 100 days, only
/// once the router has caught up.
#[test]
fn the_stats_refresh_runs_in_ranges_of_at_most_100_days() {
    let d = |s: &str| NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap();
    let input = Input {
        stats: Some(StatsFacts {
            from: d("2026-01-01"),
            yesterday: d("2026-06-30"),
            caught_up: true,
        }),
        ..Input::default()
    };
    let p = plan_with(&input, t0()).unwrap();
    let ranges: Vec<(NaiveDate, NaiveDate)> = p
        .steps
        .iter()
        .map(|s| match s.action {
            Action::RefreshStats { start, end } => (start, end),
            _ => panic!("{s:?}"),
        })
        .collect();
    assert_eq!(
        ranges,
        vec![
            (d("2026-01-01"), d("2026-04-10")),
            (d("2026-04-11"), d("2026-06-30"))
        ]
    );
    for (s, e) in &ranges {
        assert!((*e - *s).num_days() < crate::stats::refresh::MAX_DAYS);
    }
    let input = Input {
        stats: Some(StatsFacts {
            from: d("2026-01-01"),
            yesterday: d("2026-06-30"),
            caught_up: false,
        }),
        ..Input::default()
    };
    let p = plan_with(&input, t0()).unwrap();
    assert!(p.steps.is_empty());
    assert!(p.report.join("\n").contains("has not caught up"));
}

/// Every plan reports the inbox's losses and the email rules, dry run
/// included.
#[test]
fn every_plan_reports_the_inbox_losses_and_the_email_rules() {
    let p = plan(&[], t0()).unwrap();
    let text = render(&p);
    assert!(text.contains("report: inbox: inbox appeals"));
    assert!(text.contains("seen markers"));
    assert!(text.contains("restore-done only after this replay"));
    assert!(text.contains("never re-sends a lost modEventEmail"));
    assert!(text.contains("re-create any made or changed"));
}

// ---------------------------------------------------------------------------
// Link safety
// ---------------------------------------------------------------------------

/// Horizon's link service's normalization, on the WHATWG parser.
#[test]
fn urls_normalize_as_the_consumer_does() {
    for (input, want) in [
        ("Example.com/Path/", Some("example.com/path")),
        ("https://a.example/x#frag", Some("a.example/x")),
        ("http://a.example:443/x", Some("a.example:443/x")),
        ("https://a.example:443/", Some("a.example")),
        ("https://a.example/?q=1", Some("a.example/?q=1")),
        ("https://exa mple.com", None),
        ("http://", None),
    ] {
        assert_eq!(normalize("url", input).as_deref(), want, "{input}");
    }
    for (input, want) in [
        (
            "HTTP://Sub.Example.com:8080/x",
            Some("sub.example.com:8080"),
        ),
        ("example.com", Some("example.com")),
        ("https://example.com:443", Some("example.com")),
        ("http://example.com:443", Some("example.com:443")),
    ] {
        assert_eq!(normalize("domain", input).as_deref(), want, "{input}");
    }
    assert_eq!(normalize("other", "example.com"), None);
}

fn ev(id: i64, ty: &str, url: &str, pattern: &str, action: &str, mins: i64) -> ExtractEvent {
    ExtractEvent {
        id,
        event_type: ty.into(),
        url: url.into(),
        pattern: pattern.into(),
        action: action.into(),
        reason: "spam".into(),
        source: "ozone/default".into(),
        created_by: "did:plc:modzaaaaaaaaaaaaaaaaaaaa".into(),
        created_at: t0() + TimeDelta::minutes(mins),
        comment: None,
    }
}

fn backup() -> Extract {
    let events = vec![
        ev(1, "addRule", "https://keep.example/a", "url", "block", 1),
        ev(2, "addRule", "gone.example", "domain", "warn", 2),
        ev(3, "addRule", "https://Changed.example/", "url", "warn", 3),
    ];
    Extract {
        head: 3,
        epoch: "11".into(),
        events,
    }
}

fn row(id: i64, url: &str, pattern: &str, action: &str, mins: i64) -> ServiceRow {
    ServiceRow {
        id,
        event_type: Some("addRule".into()),
        url: url.into(),
        pattern: pattern.into(),
        action: action.into(),
        created_at: t0() + TimeDelta::minutes(mins),
    }
}

fn service(rows: Vec<ServiceRow>, cursor: Option<&str>) -> ServiceCopy {
    ServiceCopy {
        name: "p".into(),
        cursor: cursor.map(str::to_owned),
        rows,
    }
}

fn input(services: Vec<ServiceCopy>) -> LinkInput {
    LinkInput {
        backup_name: Some("nightly".into()),
        backup: backup(),
        replaced: Some(Extract {
            epoch: "11".into(),
            ..backup()
        }),
        restore_log: None,
        unfinished: None,
        services,
        feeds: Vec::new(),
        log_lines: Vec::new(),
        decisions: Vec::new(),
        ledger: PathBuf::from("/nonexistent/ledger.json"),
        reset_done: false,
    }
}

/// The service after the lost events: `keep` as it was, `gone` removed,
/// `changed` updated to block, `added` new.
fn p_rows() -> Vec<ServiceRow> {
    vec![
        row(1, "keep.example/a", "url", "block", 1),
        row(3, "changed.example", "url", "warn", 3),
        row(5, "changed.example", "url", "block", 5),
        row(6, "added.example/x", "url", "block", 6),
    ]
}

fn items(p: &link_safety::LinkPlan) -> Vec<(String, Vec<Write>)> {
    p.steps
        .iter()
        .map(|s| match &s.action {
            Action::Link(i) => (format!("{} {}", i.pattern, i.key), i.writes.clone()),
            _ => panic!("{s:?}"),
        })
        .collect()
}

fn rule(url: &str, pattern: &str, action: &str, source: &str) -> CairnRule {
    CairnRule {
        url: url.into(),
        pattern: pattern.into(),
        action: action.into(),
        reason: "phishing".into(),
        source: source.into(),
        comment: Some("kept".into()),
    }
}

/// Steps 3 and 5 with the default: E against X, then per item the writes
/// that bring cairn's current rules to X as `ozone/default`, each re-add
/// normalizing back to its key; the update resends the rule's reason and
/// comment; a removal removes every spelling.
#[test]
fn link_safety_restores_the_post_backup_effect_by_default() {
    let li = input(vec![service(p_rows(), Some("6"))]);
    let facts = LinkFacts {
        // cairn as restored: the backup's rules.
        rules: vec![
            rule("https://keep.example/a", "url", "block", "ozone/default"),
            rule("gone.example", "domain", "warn", "ozone/default"),
            rule("GONE.example", "domain", "warn", "ozone/default"),
            rule("https://Changed.example/", "url", "warn", "ozone/default"),
        ],
        ..LinkFacts::default()
    };
    let p = link_safety::plan(&li, &facts);
    assert!(p.exec.is_some());
    let got = items(&p);
    assert_eq!(got.len(), 3, "{got:?}\n{:?}", p.report);
    assert_eq!(got[0].0, "domain gone.example");
    assert_eq!(
        got[0].1,
        vec![
            Write::Remove {
                url: "gone.example".into(),
                pattern: "domain".into(),
                source: "ozone/default".into()
            },
            Write::Remove {
                url: "GONE.example".into(),
                pattern: "domain".into(),
                source: "ozone/default".into()
            },
        ]
    );
    assert_eq!(got[1].0, "url added.example/x");
    match &got[1].1[..] {
        [
            Write::Add {
                url,
                action,
                reason,
                ..
            },
        ] => {
            assert_eq!(url, "https://added.example/x");
            assert_eq!(action, "block");
            assert_eq!(reason, "none");
            assert_eq!(normalize("url", url).as_deref(), Some("added.example/x"));
        }
        w => panic!("{w:?}"),
    }
    assert_eq!(got[2].0, "url changed.example");
    assert_eq!(
        got[2].1,
        vec![Write::Update {
            url: "https://Changed.example/".into(),
            pattern: "url".into(),
            action: "block".into(),
            reason: "phishing".into(),
            comment: Some("kept".into()),
        }]
    );
    assert!(p.report.join("\n").contains("step 6 (yours)"));
}

/// The guard leaves an item another moderator changed since the restore,
/// but not for a feed's event or the script's own write; a re-run against
/// rules already at X writes nothing.
#[test]
fn the_guard_and_a_rerun() {
    let mut li = input(vec![service(p_rows(), Some("6"))]);
    li.feeds = vec![Feed {
        name: Some("f".into()),
        accounts: vec!["did:plc:feedzaaaaaaaaaaaaaaaaaaa".into()],
        listed: Vec::new(),
        lists_now: Vec::new(),
        synced: true,
    }];
    let e = |id: i64, by: &str| CairnEvent {
        id,
        event_type: "addRule".into(),
        url: "HTTPS://added.example/x/".into(),
        pattern: "url".into(),
        action: "warn".into(),
        created_by: by.into(),
    };
    let mut facts = LinkFacts {
        events: vec![e(4, "did:plc:otherzaaaaaaaaaaaaaaaaaa")],
        ..LinkFacts::default()
    };
    let p = link_safety::plan(&li, &facts);
    assert!(!items(&p).iter().any(|(k, _)| k == "url added.example/x"));
    assert!(p.report.join("\n").contains("added.example/x"));
    assert!(p.report.join("\n").contains("(guard)"));
    // A feed's event and the script's own write are not guards.
    facts.events = vec![
        e(4, "did:plc:feedzaaaaaaaaaaaaaaaaaaa"),
        e(5, "did:plc:modzaaaaaaaaaaaaaaaaaaaa"),
    ];
    facts.own = BTreeSet::from([5]);
    let p = link_safety::plan(&li, &facts);
    assert!(items(&p).iter().any(|(k, _)| k == "url added.example/x"));
    // Re-run: cairn already holds X everywhere.
    facts.events.clear();
    facts.rules = vec![
        rule("https://keep.example/a", "url", "block", "ozone/default"),
        rule("https://changed.example", "url", "block", "ozone/default"),
        rule("https://added.example/x", "url", "block", "ozone/default"),
    ];
    let p = link_safety::plan(&li, &facts);
    assert!(items(&p).is_empty(), "{:?}", items(&p));
    let report = p.report.join("\n");
    assert!(report.contains("cairn already holds it"), "{report}");
    // A removed key cairn holds no rule for is not "held".
    assert!(
        report.contains(
            "domain gone.example: removed after the backup (E warn, X none): restored \
             as ozone/default (the default): cairn already holds no rule for it"
        ),
        "{report}"
    );
}

/// Who made X: one matching shipped line naming a feed's account hands the
/// key back (no write when no hand rule holds it); without a line, a feed
/// that listed the key with X's action decides the same; an unsynced feed
/// listing the key keeps it open; a tie is flagged until decided; a
/// decision overrides.
#[test]
fn feeds_ties_and_decisions() {
    let mut li = input(vec![service(p_rows(), Some("6"))]);
    li.feeds = vec![Feed {
        name: Some("f".into()),
        accounts: vec!["did:plc:feedzaaaaaaaaaaaaaaaaaaa".into()],
        listed: Vec::new(),
        lists_now: Vec::new(),
        synced: true,
    }];
    li.log_lines = vec![LogLine {
        id: 6,
        event_type: "addRule".into(),
        pattern: "url".into(),
        action: "block".into(),
        created_at: t0() + TimeDelta::minutes(6),
        created_by: "did:plc:feedzaaaaaaaaaaaaaaaaaaa".into(),
    }];
    let p = link_safety::plan(&li, &LinkFacts::default());
    assert!(!items(&p).iter().any(|(k, _)| k == "url added.example/x"));
    // cairn holds no rule for the key, and the feed lists it no longer
    // (never "cairn already holds it").
    let line = |p: &link_safety::LinkPlan| {
        p.report
            .iter()
            .find(|l| l.contains("url added.example/x"))
            .cloned()
            .unwrap_or_default()
    };
    assert!(
        line(&p).ends_with(
            "the feed's: cairn holds no rule for it and no feed lists it now; nothing is added"
        ),
        "{}",
        line(&p)
    );
    // Without a line, the feed's listing decides.
    li.log_lines.clear();
    let key = FeedKey {
        pattern: "url".into(),
        url: "https://added.example/x".into(),
        action: "block".into(),
    };
    li.feeds[0].listed = vec![key.clone()];
    let p = link_safety::plan(&li, &LinkFacts::default());
    assert!(!items(&p).iter().any(|(k, _)| k == "url added.example/x"));
    // Listed now: the feed's next sync adds it.
    li.feeds[0].lists_now = vec![key];
    let p = link_safety::plan(&li, &LinkFacts::default());
    assert!(
        line(&p).ends_with(
            "the feed's: cairn holds no rule for it; the feed lists it, so its next sync adds it"
        ),
        "{}",
        line(&p)
    );
    // cairn holds the feed's rule: then it is already held.
    let held = LinkFacts {
        rules: vec![rule("https://added.example/x", "url", "block", "feed/a")],
        ..LinkFacts::default()
    };
    let p = link_safety::plan(&li, &held);
    assert!(
        line(&p).ends_with("the feed's: cairn already holds it"),
        "{}",
        line(&p)
    );
    // Not synced yet: open.
    li.feeds[0].synced = false;
    let p = link_safety::plan(&li, &LinkFacts::default());
    assert!(p.report.join("\n").contains("has not synced yet"));
    // A moderator's decision restores it, with the reason given.
    li.feeds[0].synced = true;
    li.decisions = vec![Decision {
        pattern: "url".into(),
        key: "added.example/x".into(),
        take: Take::Restore,
        url: None,
        reason: Some("phishing".into()),
        comment: None,
    }];
    let p = link_safety::plan(&li, &LinkFacts::default());
    let got = items(&p);
    let added = got
        .iter()
        .find(|(k, _)| k == "url added.example/x")
        .unwrap();
    assert!(matches!(&added.1[..], [Write::Add { reason, .. }] if reason == "phishing"));
    // A tie at the service is flagged until decided.
    let mut tied = p_rows();
    tied.push(row(7, "keep.example/a", "url", "warn", 1));
    let li = input(vec![service(tied, Some("7"))]);
    let p = link_safety::plan(&li, &LinkFacts::default());
    assert!(p.report.join("\n").contains("flagged for a person"));
}

/// A feed's rule holding the key is replaced (remove with its source, then
/// add as `ozone/default`); a re-add form over the bound or that does not
/// normalize back is refused and reported.
#[test]
fn a_feed_rule_is_replaced_and_a_bad_readd_is_refused() {
    let li = input(vec![service(p_rows(), Some("6"))]);
    let facts = LinkFacts {
        rules: vec![rule("https://added.example/x", "url", "warn", "feed/a")],
        ..LinkFacts::default()
    };
    let p = link_safety::plan(&li, &facts);
    let got = items(&p);
    let added = got
        .iter()
        .find(|(k, _)| k == "url added.example/x")
        .unwrap();
    assert!(
        matches!(&added.1[..], [Write::Replace { source, action, .. }]
        if source == "feed/a" && action == "block")
    );
    let mut li = input(vec![service(p_rows(), Some("6"))]);
    li.decisions = vec![Decision {
        pattern: "url".into(),
        key: "added.example/x".into(),
        take: Take::Restore,
        url: Some("https://other.example/x".into()),
        reason: None,
        comment: None,
    }];
    let p = link_safety::plan(&li, &LinkFacts::default());
    assert!(p.report.join("\n").contains("does not normalize back"));
    assert!(!items(&p).iter().any(|(k, _)| k == "url added.example/x"));
}

/// A service whose effective cursor (stored cursor or highest row id) is at
/// or below M is no evidence; with none above M nothing is listed.
#[test]
fn a_service_at_or_below_m_is_no_evidence() {
    let s = service(vec![row(2, "keep.example/a", "url", "block", 1)], Some("3"));
    assert_eq!(link_safety::effective_cursor(&s), 3);
    let p = link_safety::plan(&input(vec![s]), &LinkFacts::default());
    assert!(items(&p).is_empty());
    let r = p.report.join("\n");
    assert!(r.contains("effective cursor 3 <= M"), "{r}");
    assert!(r.contains("nothing to recover"), "{r}");
}

/// The lineage test's branches: D's epoch equal, D's prefix equal or not,
/// the restore log, neither, an unfinished earlier restore (its M kept).
#[test]
fn the_lineage_branches() {
    let mut li = input(Vec::new());
    assert_eq!(link_safety::lineage(&li, None).branch, Branch::Normal);
    // Another epoch: the prefix decides.
    li.replaced = Some(Extract {
        epoch: "99".into(),
        head: 9,
        events: {
            let mut e = backup().events;
            e.push(ev(9, "addRule", "x.example", "domain", "block", 9));
            e
        },
    });
    assert_eq!(link_safety::lineage(&li, None).branch, Branch::Normal);
    li.replaced.as_mut().unwrap().events[0].action = "warn".into();
    assert_eq!(link_safety::lineage(&li, None).branch, Branch::Outside);
    // D unreadable: the restore log.
    li.replaced = None;
    assert_eq!(link_safety::lineage(&li, None).branch, Branch::Outside);
    let entry = |epoch: &str, head, new: &str| LogEntry {
        date: "2026-11-01".into(),
        backup: "b".into(),
        head,
        epoch: epoch.into(),
        new_epoch: new.into(),
        reset_done: true,
    };
    let good = [entry("11", 3, "20"), entry("20", 7, "30")];
    assert_eq!(
        link_safety::lineage(&li, Some(&good)).branch,
        Branch::Normal
    );
    let other = [entry("5", 3, "20")];
    assert_eq!(
        link_safety::lineage(&li, Some(&other)).branch,
        Branch::Outside
    );
    let older = [entry("11", 2, "20")];
    assert_eq!(
        link_safety::lineage(&li, Some(&older)).branch,
        Branch::Outside,
        "a restore from below M left the lineage"
    );
    // Unfinished: the reused run's M and extract.
    li.unfinished = Some(Unfinished {
        reference: Some(backup()),
        head: Some(2),
    });
    let l = link_safety::lineage(&li, None);
    assert_eq!((l.branch, l.m), (Branch::Unfinished, 2));
    li.unfinished = Some(Unfinished {
        reference: None,
        head: None,
    });
    assert_eq!(link_safety::lineage(&li, None).branch, Branch::Outside);
    // Branch 3 plans nothing but steps 4 and 6.
    li.unfinished = None;
    let p = link_safety::plan(&li, &LinkFacts::default());
    assert!(p.steps.is_empty() && p.exec.is_none());
    assert!(p.report.join("\n").contains("branch 3"));
}

/// The restore log entry is upserted by the new epoch, keeping a done
/// step 6; the ledger round-trips.
#[test]
fn the_restore_log_and_the_ledger() {
    let dir = crate::testing::temp_path("replay-link");
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("restore-log.json");
    let _ = std::fs::remove_file(&log);
    let e = |done| LogEntry {
        date: "2026-11-01".into(),
        backup: "nightly".into(),
        head: 3,
        epoch: "11".into(),
        new_epoch: "42".into(),
        reset_done: done,
    };
    link_safety::upsert_log(&log, e(true)).unwrap();
    link_safety::upsert_log(&log, e(false)).unwrap();
    let got = link_safety::read_log(&log).unwrap();
    assert_eq!(got, vec![e(true)]);
    let ledger = dir.join("ledger.json");
    let _ = std::fs::remove_file(&ledger);
    assert!(link_safety::read_ledger(&ledger).unwrap().is_empty());
    link_safety::write_ledger(&ledger, &BTreeSet::from([4, 9])).unwrap();
    assert_eq!(
        link_safety::read_ledger(&ledger).unwrap(),
        BTreeSet::from([4, 9])
    );
}
