//! The automated strike email's text.

use chrono::TimeZone;

use super::*;

fn input() -> Input {
    Input {
        subject_name: "post".into(),
        handle: "alice.example".into(),
        is_permanent: false,
        policy: PolicyConfig {
            name: "spam".into(),
            url: String::new(),
            summary: "Spam summary.".into(),
            bullets: "- {{handle}}{{recordContent}}".into(),
            extra_notes: String::new(),
        },
        severity: Some(SeverityConfig {
            account_summary: "Acct.".into(),
            content_summary: "This post {{recordContent}} is bad.".into(),
            strikes: Severity {
                strike_count: Some(1),
                ..Severity::default()
            },
        }),
        strikes: 1,
        previous: 0,
        crossed: None,
        next: None,
        ban_at: None,
        now: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
        service_name: "Mods".into(),
    }
}

#[test]
fn the_text_has_no_record_content_and_no_bluesky() {
    let i = input();
    let c = i.content();
    assert!(c.contains("a post on your account @alice.example"), "{c}");
    assert!(c.contains("the community guidelines on spam"));
    assert!(c.contains("- alice.example"), "placeholders filled: {c}");
    assert!(c.contains("This post  is bad."), "{c}");
    assert!(!c.contains("Bluesky"));
    assert!(!c.to_lowercase().contains("recordcontent"));
    assert!(c.ends_with("Mods"));
    assert_eq!(
        i.subject_line(),
        "Account Notice - Community Guidelines Violation"
    );
}

#[test]
fn suspension_ban_and_approaching_sentences() {
    let mut i = input();
    i.previous = 5;
    i.crossed = Some((6, Hours::Finite(72)));
    i.next = Some((9, Hours::Infinite));
    let c = i.content();
    assert!(c.contains("You now have 6 total strikes."), "{c}");
    assert!(
        c.contains("Because you reached 6 strikes, your account has been suspended for 3 days. You will be able to access your account again on 4th Jan, 2026."),
        "{c}"
    );
    assert_eq!(
        i.subject_line(),
        "Account Suspended - Community Guidelines Violation"
    );
    // Within 4 of the ban threshold.
    let mut i = input();
    i.previous = 7;
    i.ban_at = Some(10);
    assert!(
        i.content()
            .contains("At 10 strikes, your account will be permanently banned.")
    );
    // At the ban threshold.
    let mut i = input();
    i.previous = 9;
    i.ban_at = Some(10);
    assert!(
        i.content()
            .contains("Because you reached 10 strikes, your account has been permanently removed.")
    );
    // No Infinity tier: neither sentence.
    let mut i = input();
    i.previous = 20;
    assert!(!i.content().contains("permanently"));
    // A permanent takedown.
    let mut i = input();
    i.is_permanent = true;
    assert!(
        i.content()
            .contains("You will no longer be able to access this account.")
    );
    // The next finite threshold.
    let mut i = input();
    i.next = Some((3, Hours::Finite(24)));
    assert!(
        i.content()
            .contains("Please note that at 3 strikes, your account will be suspended for 1 day.")
    );
}

#[test]
fn days_and_dates() {
    assert_eq!(days(24), "1 day");
    assert_eq!(days(72), "3 days");
    assert_eq!(days(36), "1.5 days");
    let t = |d| Utc.with_ymd_and_hms(2026, 3, d, 0, 0, 0).unwrap();
    assert_eq!(end_date(t(1)), "1st Mar, 2026");
    assert_eq!(end_date(t(2)), "2nd Mar, 2026");
    assert_eq!(end_date(t(11)), "11th Mar, 2026");
    assert_eq!(end_date(t(22)), "22nd Mar, 2026");
    assert_eq!(end_date(t(13)), "13th Mar, 2026");
}

#[test]
fn ban_and_next_tiers() {
    let t = Thresholds::parse("3:24,6:72,9:Infinity").unwrap();
    assert_eq!(ban_threshold(&t), Some(9));
    assert_eq!(next_tier(&t, 3), Some((6, Hours::Finite(72))));
    assert_eq!(next_tier(&t, 9), None);
    assert_eq!(ban_threshold(&Thresholds::parse("3:24").unwrap()), None);
}
