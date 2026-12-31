//! Navigation on every screen: where a screen sits, the way back, and where each
//! action lands.
//!
//! - **The trail:** a screen below a top-level section names its ancestors in
//!   its eyebrow, each one a link, the screen itself plain text
//!   (`Configure · Labelers · name`). A top-level screen (one in the sidebar)
//!   keeps its plain eyebrow.
//! - **The back link:** under the eyebrow, `<p class="back">` with one link,
//!   `← <the parent>`, so no screen needs the browser's back button.
//! - **Where an action lands:**
//!   - a save, confirm or apply stays on its screen and section: live
//!     editing ([`super::live`]) swaps the section in place, and without
//!     script the redirect comes back to the same screen with `#<section>`;
//!   - creating something lands on the new thing's screen, whose trail
//!     leads back to its list;
//!   - deleting or removing lands on the parent, with a notice: the redirect
//!     carries `?outcome=<word>` ([`OUTCOME`]) and `screen.html` shows the
//!     fixed sentence for that word ([`outcome`]); no text from the request
//!     is ever shown;
//!   - an action started on another screen goes back to it: the form names
//!     it in a field (`back`, `to`, [`RETURN_TO`]), checked by
//!     [`return_to`] before any redirect goes there.
//! - **Back to where you were:** a screen many others link to (the subject
//!   screen) offers the way back to the one it was opened from
//!   ([`came_from`]): a `return_to` in its query, else the page that linked
//!   to it (its `Referer`, same origin only), each checked by [`return_to`].
//!   A message page (a refusal without script) links back the same way
//!   ([`referer`]).
//!
//! [`scope`] reads the request's part of this once, for the templates and
//! the message pages; no screen passes it along.

use axum::extract::Request;
use axum::http::{HeaderMap, header};
use axum::middleware::Next;
use axum::response::Response;

/// The query or form field that names the screen to go back to.
pub const RETURN_TO: &str = "return_to";
/// The query field that names what an action just did ([`outcome`]).
pub const OUTCOME: &str = "outcome";
/// The longest path [`return_to`] admits.
pub const MAX_RETURN: usize = 2048;

/// The sentences [`outcome`] shows, by word.
const OUTCOMES: [(&str, &str); 18] = [
    (
        "umbrae-layer-on",
        "The Umbrae layer is on: this labeler's labels and reports on Umbrae posts go to it, \
         under the labeler's own DID.",
    ),
    (
        "umbrae-layer-off",
        "The Umbrae layer is off: it takes no new label or report. The labels it wrote stay.",
    ),
    (
        "writer-signed-in",
        "Signed in as the labeler account: cairn writes this labeler's labels into community \
         posts with this session.",
    ),
    (
        "writer-signed-out",
        "Signed out of the labeler account: the session was revoked. Labels still reach the \
         community's app.",
    ),
    ("retrying", "Trying the waiting labels again now."),
    (
        "signed-in",
        "Signed in as the verifier: cairn writes its records with this session.",
    ),
    (
        "signed-out",
        "Signed out of the verifier: the session was revoked.",
    ),
    ("done", "Done."),
    ("in-workspace", "Added to your workspace."),
    ("deleted", "Deleted."),
    ("removed", "Removed."),
    ("created", "Created."),
    ("saved", "Saved."),
    ("replaced", "Replaced: the rule now has a new entry."),
    ("cancelled", "Cancelled."),
    ("granted", "Verification granted."),
    ("revoked", "Verification revoked."),
    (
        "already",
        "Already verified by the verifier, under the current handle and display name. Nothing was written.",
    ),
];

/// `raw` when it is a path on cairn's own UI, `/ui` or under `/ui/`, safe to
/// redirect to or link to; `None` for anything else: another site
/// (`//host`, `https://…`), a backslash, whitespace or control characters,
/// non-ASCII, a dot segment (`..`, encoded or not), an empty segment, or a
/// path longer than [`MAX_RETURN`].
#[must_use]
pub fn return_to(raw: &str) -> Option<&str> {
    if raw.is_empty() || raw.len() > MAX_RETURN {
        return None;
    }
    let rest = raw.strip_prefix("/ui")?;
    if !(rest.is_empty() || rest.starts_with(['/', '?', '#'])) {
        return None;
    }
    if raw.bytes().any(|b| b <= b' ' || b >= 0x7f || b == b'\\') {
        return None;
    }
    let path = raw.split(['?', '#']).next().unwrap_or_default();
    if path.contains("//")
        || path.to_ascii_lowercase().contains("%2e")
        || path.split('/').any(|seg| seg == "." || seg == "..")
    {
        return None;
    }
    Some(raw)
}

/// [`return_to`] of `raw`, else `default` (a fixed path).
#[must_use]
pub fn return_to_or<'a>(raw: &'a str, default: &'a str) -> &'a str {
    return_to(raw).unwrap_or(default)
}

/// `to` with `?outcome=<word>` (or `&…`) added.
#[must_use]
pub fn with_outcome(to: &str, word: &str) -> String {
    let (base, anchor) = to.split_once('#').unwrap_or((to, ""));
    let sep = if base.contains('?') { '&' } else { '?' };
    if anchor.is_empty() {
        format!("{base}{sep}{OUTCOME}={word}")
    } else {
        format!("{base}{sep}{OUTCOME}={word}#{anchor}")
    }
}

/// The outcome word for an action that also closed `n` other reports.
#[must_use]
pub fn others_closed(n: usize) -> String {
    format!("{OTHERS_CLOSED}{n}")
}

const OTHERS_CLOSED: &str = "others-closed-";

/// The sentence of an [`others_closed`] word, or empty.
fn others_words(word: &str) -> String {
    match word
        .strip_prefix(OTHERS_CLOSED)
        .and_then(|n| n.parse::<u32>().ok())
    {
        Some(1) => "Done. 1 other report closed as no action.".to_owned(),
        Some(n) => format!("Done. {n} other reports closed as no action."),
        None => String::new(),
    }
}

/// What [`scope`] reads from the request.
#[derive(Debug, Clone, Default)]
struct Here {
    /// The query's `return_to`, checked.
    return_to: Option<String>,
    /// The `Referer`'s path and query, same origin, checked.
    referer: Option<String>,
    /// The query's `outcome` sentence, or empty.
    outcome: String,
    /// The query's `outcome` word, when it is a known one; else empty.
    outcome_word: &'static str,
    /// The query's `layer` ([`super::layer`]), or empty.
    layer: String,
    /// The request's own path and query, checked.
    path: Option<String>,
}

impl Here {
    fn of(req: &Request) -> Self {
        let mut here = Self {
            referer: referer_of(req.headers()),
            path: req
                .uri()
                .path_and_query()
                .and_then(|p| return_to(p.as_str()))
                .map(str::to_owned),
            ..Self::default()
        };
        if let Some(q) = req.uri().query() {
            for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
                if k == RETURN_TO {
                    here.return_to = return_to(&v).map(str::to_owned);
                } else if k == OUTCOME {
                    let known = OUTCOMES.iter().find(|(w, _)| *w == v);
                    here.outcome = known.map_or_else(|| others_words(&v), |(_, s)| (*s).to_owned());
                    here.outcome_word = known.map_or("", |(w, _)| w);
                } else if k == super::layer::PARAM {
                    here.layer = v.into_owned();
                }
            }
        }
        here
    }
}

/// The `Referer`'s path and query when it is this site's (its host is the
/// request's `Host`) and [`return_to`] admits it.
fn referer_of(h: &HeaderMap) -> Option<String> {
    let r = url::Url::parse(h.get(header::REFERER)?.to_str().ok()?).ok()?;
    let host = h.get(header::HOST)?.to_str().ok()?;
    let authority = match r.port() {
        Some(p) => format!("{}:{p}", r.host_str()?),
        None => r.host_str()?.to_owned(),
    };
    if !authority.eq_ignore_ascii_case(host) {
        return None;
    }
    let to = match r.query() {
        Some(q) => format!("{}?{q}", r.path()),
        None => r.path().to_owned(),
    };
    return_to(&to).map(str::to_owned)
}

tokio::task_local! {
    /// The request being answered.
    static HERE: Here;
}

/// The middleware every `/ui` route runs under: the request's navigation
/// facts, read once, for the templates and the message pages.
pub async fn scope(req: Request, next: Next) -> Response {
    let here = Here::of(&req);
    HERE.scope(here, super::layer::scope(next.run(req))).await
}

/// The notice for the request's `?outcome=` word, or empty (an unknown word,
/// or none).
#[must_use]
pub fn outcome() -> String {
    HERE.try_with(|h| h.outcome.clone()).unwrap_or_default()
}

/// The request's `?outcome=` word when it is a known one, or empty: what a
/// redirect passes on so the notice is shown where it lands.
#[must_use]
pub fn outcome_word() -> &'static str {
    HERE.try_with(|h| h.outcome_word).unwrap_or_default()
}

/// The request's `?layer=`, or empty.
#[must_use]
pub fn layer_param() -> String {
    HERE.try_with(|h| h.layer.clone()).unwrap_or_default()
}

/// `to`, with the request's own outcome word passed on ([`outcome_word`]).
#[must_use]
pub fn keeping_outcome(to: &str) -> String {
    match outcome_word() {
        "" => to.to_owned(),
        word => with_outcome(to, word),
    }
}

/// The page this request came from (its `Referer`), when it is a screen of
/// cairn's UI: the screen a refused form was on.
#[must_use]
pub fn referer() -> Option<String> {
    HERE.try_with(|h| h.referer.clone()).ok().flatten()
}

/// The page being answered, its path and query, when [`return_to`] admits
/// it (else empty): what a form on it names as the way back.
#[must_use]
pub fn here() -> String {
    HERE.try_with(|h| h.path.clone())
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn path_part(to: &str) -> &str {
    to.split(['?', '#']).next().unwrap_or_default()
}

/// A back link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Back {
    /// Where it goes.
    pub href: String,
    /// What it says after the arrow.
    pub label: String,
}

/// The screens of one subject (its own views, which never count as where it
/// was opened from).
const SUBJECT_VIEWS: [&str; 6] = [
    "/ui/subject",
    "/ui/inbox",
    "/ui/subject/standing",
    super::network::NETWORK_PATH,
    "/ui/capture",
    super::context::ABOVE_PATH,
];

/// The way back from a subject's screen: the query's `return_to`, else the
/// screen that linked here (not one of the subject's own views), else
/// `default_href`, labelled `default_label`.
#[must_use]
pub fn came_from(default_href: impl AsRef<str>, default_label: impl AsRef<str>) -> Back {
    let (default_href, default_label) = (default_href.as_ref(), default_label.as_ref());
    let from = HERE
        .try_with(|h| {
            h.return_to.clone().or_else(|| {
                h.referer
                    .clone()
                    .filter(|r| !SUBJECT_VIEWS.contains(&path_part(r)))
            })
        })
        .ok()
        .flatten();
    match from {
        Some(href) => Back {
            label: label_of(&href).to_owned(),
            href,
        },
        None => Back {
            href: default_href.to_owned(),
            label: default_label.to_owned(),
        },
    }
}

/// The name of the screen at `to`, for a back link.
#[must_use]
pub fn label_of(to: impl AsRef<str>) -> &'static str {
    let to = to.as_ref();
    const NAMES: [(&str, &str); 22] = [
        ("/ui/search", "Search posts"),
        ("/ui/verifications", "Verifications"),
        ("/ui/queues", "Queues"),
        ("/ui/queue", "Queue"),
        ("/ui/activity", "Activity"),
        ("/ui/manual", "Manual labeling"),
        ("/ui/reports/", "Report"),
        ("/ui/reports", "Reports"),
        ("/ui/scheduled-actions", "Scheduled actions"),
        ("/ui/workspace", "Workspace"),
        ("/ui/analytics", "Analytics"),
        ("/ui/communication-templates", "Templates"),
        ("/ui/team/online", "Who is online"),
        ("/ui/team", "Team"),
        ("/ui/configure/roles", "Roles"),
        ("/ui/outbox", "Outbox"),
        ("/ui/openings", "Openings log"),
        ("/ui/configure", "Configure"),
        ("/ui/labelers/", "Labeler"),
        ("/ui/subject/standing", "Standing"),
        ("/ui/subject", "Subject"),
        ("/ui/inbox", "Inbox preview"),
    ];
    let path = path_part(to);
    NAMES
        .iter()
        .find(|(p, _)| {
            path.strip_prefix(p)
                .is_some_and(|r| p.ends_with('/') || r.is_empty() || r.starts_with('/'))
        })
        .map_or("Back", |(_, n)| n)
}

/// The account DID of a subject (a DID, a record at-URI's authority, or an
/// Umbrae record's author; `''` for another Umbrae URI).
#[must_use]
pub fn account_of(subject: impl AsRef<str>) -> String {
    let subject = subject.as_ref();
    if crate::model::subject::is_umbrae_uri(subject) {
        return crate::model::subject::umbrae_author_segment(subject)
            .unwrap_or_default()
            .to_owned();
    }
    subject
        .strip_prefix("at://")
        .map_or(subject, |rest| rest.split('/').next().unwrap_or_default())
        .to_owned()
}

/// The subject screen's link for `subject`.
#[must_use]
pub fn subject_href(subject: impl AsRef<str>) -> String {
    href("/ui/subject", "subject", subject)
}

/// The subject screen's link for `subject`: its string, and a message's
/// convo id as `convo` when it has one.
#[must_use]
pub fn subject_link(subject: &crate::model::subject::Subject) -> String {
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    q.append_pair("subject", &subject.to_param());
    if let Some(c) = subject.convo_param() {
        q.append_pair("convo", c);
    }
    format!("/ui/subject?{}", q.finish())
}

/// `path?key=value`, the value form-encoded.
#[must_use]
pub fn href(path: impl AsRef<str>, key: impl AsRef<str>, value: impl AsRef<str>) -> String {
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    q.append_pair(key.as_ref(), value.as_ref());
    format!("{}?{}", path.as_ref(), q.finish())
}

#[cfg(test)]
mod tests;
