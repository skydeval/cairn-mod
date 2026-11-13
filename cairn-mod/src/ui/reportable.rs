//! What a moderation labeler accepts reports for in apps, and why, in plain
//! words (the Overview, the Publish screen and the wizard's publish step).
//! It is read from the `app.bsky.labeler.service` record cairn would
//! publish: its `subjectTypes`, `subjectCollections` and `reasonTypes`.

use serde_json::Value;

use crate::config::Mode;
use crate::model::labeler::publish::{RecordKind, local_record};
use crate::model::labeler::registry::{Entry, Kind, Side};

/// The reminder every summary carries.
pub const SUBSCRIBERS_ONLY: &str =
    "Apps only offer a labeler as a place to send reports to people who subscribe to it.";

/// What a labeler is reportable for, and why.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reportable {
    /// `accounts, posts, …`, or `nothing`.
    pub what: String,
    /// Why, in a sentence, or empty.
    pub why: String,
    /// Nothing is reportable.
    pub nothing: bool,
    /// No post (public or private) is reportable.
    pub no_posts: bool,
    /// The labeler is not published (its public identity has no account,
    /// or its service record is not in it): apps cannot show it, so nothing
    /// is reportable yet; `what` and `why` are what it would be once
    /// published ([`Self::unless_published`]).
    pub unpublished: bool,
}

impl Reportable {
    /// This summary, marked not published unless `published`.
    #[must_use]
    pub fn unless_published(mut self, published: bool) -> Self {
        self.unpublished = !published;
        self
    }
}

fn collection_words(nsid: &str) -> &str {
    match nsid {
        "app.bsky.feed.post" => "posts",
        "app.bsky.actor.profile" => "profiles",
        "app.bsky.feed.generator" => "feeds",
        "app.bsky.graph.list" => "lists",
        "app.bsky.graph.starterpack" => "starter packs",
        "tools.kryphocron.feed.postPrivate" => "private posts",
        other => other,
    }
}

fn strings<'a>(record: &'a Value, field: &str) -> Vec<&'a str> {
    record
        .get(field)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// The summary of `record` (a moderation labeler's public service record,
/// `None` while it cannot be computed), under `mode`, for a labeler with or
/// without a private twin.
pub fn of_record(record: Option<&Value>, mode: Option<Mode>, has_twin: bool) -> Reportable {
    let Some(record) = record else {
        return Reportable {
            what: "not known yet".into(),
            why: "prism has not told cairn this instance's mode yet.".into(),
            nothing: false,
            no_posts: false,
            unpublished: false,
        };
    };
    let types = strings(record, "subjectTypes");
    let reasons = strings(record, "reasonTypes");
    let mut what: Vec<&str> = Vec::new();
    if !reasons.is_empty() {
        if types.contains(&"account") {
            what.push("accounts");
        }
        if types.contains(&"record") {
            what.extend(
                strings(record, "subjectCollections")
                    .into_iter()
                    .map(collection_words),
            );
        }
    }
    let mode_words =
        mode.map(|m| format!("This instance is in {} mode (set by prism)", m.as_str()));
    let mut why = Vec::new();
    if reasons.is_empty() {
        why.push("this labeler has no report reasons (add them on its Reasons tab)".to_owned());
    }
    if mode == Some(Mode::KryphocronOnly) {
        why.push(if has_twin {
            "only private posts and accounts are moderated".to_owned()
        } else {
            "only private posts are moderated, and this labeler has no private twin to take them"
                .to_owned()
        });
    }
    let why = match (mode_words, why.is_empty()) {
        (Some(m), true) => format!("{m}."),
        (Some(m), false) => format!("{m}; {}.", why.join("; ")),
        (None, false) => format!("{}.", capitalized(&why.join("; "))),
        (None, true) => String::new(),
    };
    Reportable {
        nothing: what.is_empty(),
        no_posts: !what.iter().any(|w| w.ends_with("posts")),
        unpublished: false,
        what: if what.is_empty() {
            "nothing".into()
        } else {
            what.join(", ")
        },
        why,
    }
}

fn capitalized(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().chain(c).collect())
        .unwrap_or_default()
}

/// The summary for labeler `entry` under `mode`; `None` for a labels-only
/// labeler or one without a public identity yet.
pub fn of_labeler(entry: &Entry, mode: Option<Mode>) -> Option<Reportable> {
    let l = entry.labeler.get();
    if l.kind != Kind::Moderation {
        return None;
    }
    let public = l.identity(Side::Public)?;
    // "Who can report" (`crate::model::labeler::reporting`): hidden on
    // purpose is not a setup problem, and community only is said plainly.
    if l.reporting.hides_from_other_apps() {
        return Some(Reportable {
            what: "nothing in other apps, on purpose".into(),
            why: format!("{HIDDEN} {COMMUNITY_ONLY}"),
            nothing: false,
            no_posts: false,
            unpublished: false,
        });
    }
    let (definitions, reasons) = (entry.definitions.get(), entry.reasons.get());
    let record = local_record(
        &l,
        public,
        RecordKind::Service,
        (&*definitions, &*reasons),
        mode,
        "",
    );
    let mut r = of_record(record.as_ref(), mode, l.identity(Side::Private).is_some());
    if l.reporting.community_only {
        r.why = if r.why.is_empty() {
            COMMUNITY_ONLY.to_owned()
        } else {
            format!("{} {COMMUNITY_ONLY}", r.why)
        };
    }
    Some(r)
}

/// Said when a labeler hides reporting from other apps.
const HIDDEN: &str = "Its Who can report tab hides reporting from other apps.";

/// Said when a labeler is community only.
const COMMUNITY_ONLY: &str = "Only community members signed in to Horizon through an Aurora \
     Locus PDS can send reports; cairn refuses the rest (its Who can report tab).";

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_kryphocron_only_labeler_without_a_twin_says_why() {
        let record = json!({"subjectTypes": ["account", "record"], "subjectCollections": [],
                            "reasonTypes": ["x#spam"]});
        let r = of_record(Some(&record), Some(Mode::KryphocronOnly), false);
        assert_eq!(r.what, "accounts");
        assert!(r.no_posts && !r.nothing);
        assert!(
            r.why.contains("kryphocron_only mode (set by prism)"),
            "{}",
            r.why
        );
        assert!(r.why.contains("no private twin"), "{}", r.why);
        let empty = json!({"subjectTypes": [], "subjectCollections": [], "reasonTypes": []});
        let r = of_record(Some(&empty), Some(Mode::KryphocronOnly), false);
        assert!(r.nothing && r.what == "nothing", "{r:?}");
        let community = json!({"subjectTypes": ["account", "record"],
            "subjectCollections": ["app.bsky.feed.post", "app.bsky.graph.list"],
            "reasonTypes": ["x#spam"]});
        let r = of_record(Some(&community), Some(Mode::Community), false);
        assert_eq!(r.what, "accounts, posts, lists");
        assert_eq!(r.why, "This instance is in community mode (set by prism).");
    }
}
