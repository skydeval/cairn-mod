//! What a moderation labeler accepts reports for in apps, and why, in plain
//! words (the Overview, the Publish screen and the wizard's publish step).
//! It is read from the `app.bsky.labeler.service` record cairn would
//! publish: its `subjectTypes`, `subjectCollections` and `reasonTypes`.

use serde_json::Value;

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
    /// No post (public or kryphocron) is reportable.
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
        "app.bsky.feed.post" => "public posts",
        "app.bsky.actor.profile" => "profiles",
        "app.bsky.feed.generator" => "feeds",
        "app.bsky.graph.list" => "lists",
        "app.bsky.graph.starterpack" => "starter packs",
        "tools.kryphocron.feed.postPrivate" => "kryphocron posts",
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

/// Said for every public record when `subjectCollections` is left out.
pub const PUBLIC_RECORDS: &str =
    "public posts and other public records (lists, feeds, starter packs and the rest)";
/// Said for the kryphocron posts a twin takes.
pub const KRYPHOCRON_POSTS: &str = "kryphocron posts (through its kryphocron twin)";

/// The summary of `record` (a moderation labeler's public service record,
/// `None` while it cannot be computed), for a labeler with or without a
/// kryphocron twin. It describes what the labeler accepts, the same in every
/// mode: a left-out `subjectCollections` is every record
/// collection, so every public record, and the kryphocron posts with a twin.
pub fn of_record(record: Option<&Value>, has_kryphocron_twin: bool) -> Reportable {
    let Some(record) = record else {
        return Reportable {
            what: "not known yet".into(),
            why: "cairn could not compute this labeler's service record.".into(),
            nothing: false,
            no_posts: false,
            unpublished: false,
        };
    };
    let types = strings(record, "subjectTypes");
    let reasons = strings(record, "reasonTypes");
    let mut what: Vec<&str> = Vec::new();
    let mut posts = false;
    if !reasons.is_empty() {
        if types.contains(&"account") {
            what.push("accounts");
        }
        if types.contains(&"record") {
            match record.get("subjectCollections").and_then(Value::as_array) {
                None => {
                    what.push(PUBLIC_RECORDS);
                    posts = true;
                    if has_kryphocron_twin {
                        what.push(KRYPHOCRON_POSTS);
                    }
                }
                Some(_) => {
                    let listed = strings(record, "subjectCollections");
                    posts = listed
                        .iter()
                        .any(|c| c.ends_with(".post") || c.ends_with("Kryphocron"));
                    what.extend(listed.into_iter().map(collection_words));
                }
            }
        }
    }
    let mut why = Vec::new();
    if reasons.is_empty() {
        why.push("this labeler has no report reasons (add them on its Reasons tab)".to_owned());
    } else if !has_kryphocron_twin && types.contains(&"record") {
        why.push("it takes no kryphocron posts: it has no kryphocron twin".to_owned());
    }
    let why = if why.is_empty() {
        String::new()
    } else {
        format!("{}.", capitalized(&why.join("; ")))
    };
    Reportable {
        nothing: what.is_empty(),
        no_posts: !posts,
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

/// The summary for labeler `entry`; `None` for a labels-only labeler or one
/// without a public identity yet.
pub fn of_labeler(entry: &Entry) -> Option<Reportable> {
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
        "",
    );
    let mut r = of_record(record.as_ref(), l.identity(Side::Kryphocron).is_some());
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
const COMMUNITY_ONLY: &str = "Only community members signed in to an accepted app through an \
     Aurora Locus PDS can send reports; cairn refuses the rest (its Who can report tab).";

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// What a labeler accepts, with no mode in it.
    #[test]
    fn the_summary_says_what_the_labeler_accepts() {
        // With a twin: every collection (the list left out).
        let twin = json!({"subjectTypes": ["account", "record"], "reasonTypes": ["x#spam"]});
        let r = of_record(Some(&twin), true);
        assert_eq!(
            r.what,
            format!("accounts, {PUBLIC_RECORDS}, {KRYPHOCRON_POSTS}")
        );
        assert!(!r.no_posts && !r.nothing);
        assert_eq!(r.why, "");
        assert!(!r.what.contains("mode") && !r.why.contains("mode"));
        // Without one: the public collections listed, and why no kryphocron
        // posts.
        let no_twin = json!({"subjectTypes": ["account", "record"],
            "subjectCollections": ["app.bsky.feed.post", "app.bsky.graph.list"],
            "reasonTypes": ["x#spam"]});
        let r = of_record(Some(&no_twin), false);
        assert_eq!(r.what, "accounts, public posts, lists");
        assert!(!r.no_posts);
        assert!(r.why.contains("no kryphocron twin"), "{}", r.why);
        // Reporting hidden, or no reasons: nothing.
        let empty = json!({"subjectTypes": [], "subjectCollections": [], "reasonTypes": []});
        let r = of_record(Some(&empty), true);
        assert!(r.nothing && r.no_posts && r.what == "nothing", "{r:?}");
    }
}
