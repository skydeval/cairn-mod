//! The Age assurance card: the IPs and user agents only for
//! `privacy.view`, a purged attempt shown as purged.

use askama::Template;
use chrono::DateTime;
use serde_json::json;

use super::*;

fn stored(action: &str, payload: Option<serde_json::Value>, purged: Option<i64>) -> StoredEvent {
    StoredEvent {
        id: 7,
        action: action.into(),
        created_at: DateTime::from_timestamp(1_800_000_000, 0).unwrap(),
        created_by: "did:plc:ageflowzaaaaaaaaaaaaaaaa".into(),
        comment: None,
        meta: json!({}),
        detail_purged_by: purged,
        payload,
    }
}

fn render(lines: &[CardLine]) -> String {
    CardTemplate {
        state: "assured",
        tone: tone("assured"),
        set_by: &set_by(Some(age::BY_USER)),
        lines,
        can_override: true,
        can_purge: false,
    }
    .render()
    .unwrap()
}

#[test]
fn the_card_shows_private_fields_to_privacy_view_only() {
    let payload = json!({"status": "assured", "createdAt": "2026-11-01T10:00:00.000Z",
                         "attemptId": "a1", "initIp": "192.0.2.55", "completeUa": "UA-DONE"});
    let attempt = stored("ageAssuranceEvent", Some(payload), None);

    let shown = render(&[line_of(&attempt, Privacy::Shown)]);
    assert!(shown.contains("Show details"), "{shown}");
    assert!(
        shown.contains("192.0.2.55") && shown.contains("UA-DONE"),
        "{shown}"
    );
    assert!(shown.contains("<code>a1</code>"), "{shown}");

    let hidden = render(&[line_of(&attempt, Privacy::Hidden)]);
    assert!(
        !hidden.contains("192.0.2.55") && !hidden.contains("UA-DONE"),
        "{hidden}"
    );
    assert!(!hidden.contains("Show details"), "{hidden}");
    assert!(hidden.contains("need privacy.view"), "{hidden}");
    assert!(
        hidden.contains("<code>a1</code>"),
        "the attempt id stays: {hidden}"
    );

    let purged = render(&[line_of(
        &stored("ageAssuranceEvent", None, Some(9)),
        Privacy::Shown,
    )]);
    assert!(purged.contains("details purged by event 9"), "{purged}");
    assert!(purged.contains("Override in the Actions panel"), "{purged}");

    assert_eq!(tone("blocked"), "red");
    assert_eq!(tone("something else"), "");
    assert_eq!(set_by(None), "nobody yet");
    assert_eq!(set_by(Some("admin")), "a moderator");
}
