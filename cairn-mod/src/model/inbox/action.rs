//! The public action vocabulary (Ozone's).

/// The public events (Ozone's `PUBLIC_EVENT_ACTIONS`), as stored short
/// names. cairn writes the takedown, label and reversal; email and
/// reporter mute are mapped too.
pub const PUBLIC_EVENTS: [&str; 6] = [
    "modEventTakedown",
    "modEventLabel",
    "modEventEmail",
    "modEventMuteReporter",
    "revokeAccountCredentialsEvent",
    "modEventReverseTakedown",
];

/// The SQL list of [`PUBLIC_EVENTS`], for `action IN (…)`.
pub const PUBLIC_EVENTS_SQL: &str = "('modEventTakedown', 'modEventLabel', 'modEventEmail', \
     'modEventMuteReporter', 'revokeAccountCredentialsEvent', 'modEventReverseTakedown')";

/// Whether any of `vals` is non-blank.
pub fn non_blank(vals: &[String]) -> bool {
    vals.iter().any(|v| !v.trim().is_empty())
}

/// The public action type of a message takedown: a decision was recorded,
/// and the message is still where it was. Served with no `scope`.
pub const ACTION_TAKEN: &str = "actionTaken";

/// The public action type of an event (`action` its stored short name) on a
/// record or account subject; `None` for an event with none. A takedown of
/// an account is `accountSuspended` only with a positive `durationInHours`
/// (`0` is permanent). A reversal maps to
/// `contentRestored` / `accountRestored`.
pub fn action_type(
    action: &str,
    record: bool,
    duration_in_hours: Option<i32>,
    create_label_vals: &[String],
    negate_label_vals: &[String],
) -> Option<&'static str> {
    action_type_with(
        action,
        false,
        record,
        record,
        duration_in_hours,
        create_label_vals,
        negate_label_vals,
    )
}

/// [`action_type`] with the takedown's and the reversal's tests apart:
/// `removes_content` (a takedown of anything but an account is
/// `contentRemoved`) and `restores_content` (a reversal with a subject URI
/// is `contentRestored`), as Ozone's `publicActionType` and
/// `latestReportAction` test them. On a `message` a takedown is
/// [`ACTION_TAKEN`] and its reversal nothing.
pub fn action_type_with(
    action: &str,
    message: bool,
    removes_content: bool,
    restores_content: bool,
    duration_in_hours: Option<i32>,
    create_label_vals: &[String],
    negate_label_vals: &[String],
) -> Option<&'static str> {
    let record = restores_content;
    Some(match action {
        "modEventTakedown" if message => ACTION_TAKEN,
        "modEventReverseTakedown" if message => return None,
        "modEventTakedown" if removes_content => "contentRemoved",
        "modEventTakedown" if duration_in_hours.is_some_and(|h| h > 0) => "accountSuspended",
        "modEventTakedown" => "accountTakedown",
        "modEventReverseTakedown" if record => "contentRestored",
        "modEventReverseTakedown" => "accountRestored",
        "modEventLabel" if non_blank(create_label_vals) => "labelApplied",
        "modEventLabel" if non_blank(negate_label_vals) => "labelRemoved",
        "modEventEmail" => "communicationSent",
        "modEventMuteReporter" => "reportingRestricted",
        "revokeAccountCredentialsEvent" => "credentialsRevoked",
        _ => return None,
    })
}

/// The notification reason for an action type: `actionReversed` for a
/// reversal or a label removal, else `actionTaken`.
pub fn reason_for(action_type: &str) -> &'static str {
    match action_type {
        "contentRestored" | "accountRestored" | "labelRemoved" => "actionReversed",
        _ => "actionTaken",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn the_mapping() {
        let t = |a, r, d, c: &[&str], n: &[&str]| action_type(a, r, d, &s(c), &s(n));
        assert_eq!(
            t("modEventTakedown", true, Some(24), &[], &[]),
            Some("contentRemoved")
        );
        assert_eq!(
            t("modEventTakedown", false, Some(48), &[], &[]),
            Some("accountSuspended")
        );
        assert_eq!(
            t("modEventTakedown", false, Some(0), &[], &[]),
            Some("accountTakedown")
        );
        assert_eq!(
            t("modEventTakedown", false, None, &[], &[]),
            Some("accountTakedown")
        );
        let m = |a| action_type_with(a, true, true, false, Some(24), &[], &[]);
        assert_eq!(m("modEventTakedown"), Some(ACTION_TAKEN));
        assert_eq!(m("modEventReverseTakedown"), None);
        assert_eq!(
            t("modEventReverseTakedown", true, None, &[], &[]),
            Some("contentRestored")
        );
        assert_eq!(
            t("modEventReverseTakedown", false, None, &[], &[]),
            Some("accountRestored")
        );
        assert_eq!(
            t("modEventLabel", true, None, &["spam"], &["x"]),
            Some("labelApplied")
        );
        assert_eq!(
            t("modEventLabel", true, None, &[" "], &["x"]),
            Some("labelRemoved")
        );
        assert_eq!(t("modEventLabel", true, None, &[" "], &[""]), None);
        assert_eq!(
            t("modEventEmail", false, None, &[], &[]),
            Some("communicationSent")
        );
        assert_eq!(
            t("modEventMuteReporter", false, None, &[], &[]),
            Some("reportingRestricted")
        );
        assert_eq!(
            t("revokeAccountCredentialsEvent", false, None, &[], &[]),
            Some("credentialsRevoked")
        );
        for a in [
            "modEventAcknowledge",
            "modEventEscalate",
            "modEventComment",
            "modEventTag",
            "modEventMute",
            "modEventUnmute",
            "modEventResolveAppeal",
            "modEventReport",
        ] {
            assert_eq!(t(a, false, None, &[], &[]), None, "{a}");
        }
        assert_eq!(reason_for("labelRemoved"), "actionReversed");
        assert_eq!(reason_for("accountRestored"), "actionReversed");
        assert_eq!(reason_for("labelApplied"), "actionTaken");
    }
}
