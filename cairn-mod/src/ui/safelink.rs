//! The Link safety tab of the Configure screen, over the same service layer
//! as `tools.ozone.safelink.*` ([`crate::model::safelink`]).
//!
//! The tab is mounted at [`SAFELINK_PATH`] under the Configure screen.
//! `GET /ui/configure` opens the first tab, Labelers.
//!
//! - **Rules** (`GET` [`SAFELINK_PATH`], every role): 25 per page, newest
//!   first, with URL or domain, pattern, action (coloured as the stock UI),
//!   reason, source, author, created and updated times, and comment. Filters
//!   (URLs or domains, exact and comma-separated; pattern; actions; reason;
//!   source; author; sort direction) and paging submit by `POST` to
//!   [`RULES_PATH`], with the CSRF token, and the page is rendered from the
//!   form, so no filter value is ever in a request line, a history entry or
//!   an access log. Each rule is a card: its URL or domain first, its
//!   action and reason as pills, who and when quietly. The filters in use
//!   show as chips, each a form that posts the filter again without it.
//! - **Events** (`GET`/`POST` [`EVENTS_PATH`]): type (Add, Update, Remove),
//!   URL or domain, pattern, action, reason, source, author, time and
//!   comment; filters URLs or domains, pattern and sort direction, by `POST`.
//!   Each rule row posts to its events, filtered to its exact `url` and
//!   `pattern`.
//! - **A rule** (`GET /ui/configure/safelink/rules/<id>`): addressed by its
//!   internal id, never its URL. Moderator+ get the edit form (an
//!   `ozone/default` rule: `updateRule`; another source's: cairn's
//!   one-transaction replace) and the remove form (`removeRule` with the
//!   rule's own source).
//! - **Add** (moderator+, on the Rules view): URL or domain, pattern,
//!   action, reason and comment; source always `ozone/default`.
//!
//! **Inert URLs.** A rule's URL, comment and source are escaped text
//! only, never an `href`, a `src` or any attribute a browser follows or
//! loads. The Copy button names the element holding the text by id; the
//! vendored script at [`COPY_SCRIPT_PATH`] copies that element's text.
//!
//! **Sharing note.** Every add, edit and remove form shows
//! [`SHARING_NOTE`]. No form is pre-filled from a post's content, and no
//! other screen offers a rule action.

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};

use super::actions::Fields;
use super::report::{posted, refusal};
use super::status::StatusView;
use super::{UiState, nav, no_store, page, render, see_other, signed_in};
use crate::auth::roles::{Grants, Permission};
use crate::error::Error;
use crate::model::safelink::read::{self, EventsQuery, RulesQuery};
use crate::model::safelink::write::{self, RemoveInput, ReplaceInput, RuleInput};
use crate::model::safelink::{Action, DEFAULT_SOURCE, EventRow, Pattern, Reason, RuleRow, time};

/// The tab.
pub const SAFELINK_PATH: &str = "/ui/configure/safelink";
/// The Configure screen (opens its first tab, Labelers).
pub const CONFIGURE_PATH: &str = "/ui/configure";
/// The rules list's filters and paging (`POST`).
pub const RULES_PATH: &str = "/ui/configure/safelink/rules";
/// The events list (`GET`, and `POST` for filters and paging).
pub const EVENTS_PATH: &str = "/ui/configure/safelink/events";
/// The add form's target.
pub const ADD_PATH: &str = "/ui/configure/safelink/add";
/// Rows per page, as the stock UI.
pub const PAGE: i64 = 25;

/// The copy script's path.
pub const COPY_SCRIPT_PATH: &str = "/ui/static/safelink-copy-2.js";
/// Its subresource-integrity hash (the templates carry the same string).
pub const COPY_SCRIPT_INTEGRITY: &str =
    "sha384-g65I5YOEST4/Av7t0Il9ZKDEzhhDpilXyXDxhHo2SCI56iH+UGVfzqS/5OFvZqdt";
/// The copy script, byte for byte.
pub static COPY_SCRIPT: &[u8] = include_bytes!("../../static/safelink-copy-2.js");

/// The fixed sharing note on every rule form, word for word.
pub const SHARING_NOTE: &str = "A rule's URL and comment are shown to every team member, and are \
     sent to every link service that follows cairn's rules. A link service may tell anyone who \
     asks whether a URL has a rule.";
/// The edit form's note for an `ozone/default` rule.
pub const CLEARS_NOTE: &str = "Saving without a comment clears the rule's comment.";
/// The replace notice (the stock UI's).
pub const REPLACE_NOTE: &str = "Submitting removes this rule and adds a new ozone/default rule. \
     Rules from other sources will not override this after replacing the rule.";
/// The remove form's note for a rule of another source.
pub const RESYNC_NOTE: &str = "This rule belongs to another source: its next sync adds it back. \
     To keep the source from overriding it, edit it instead, which replaces it with an \
     ozone/default rule.";

/// `GET /ui/static/safelink-copy-2.js`.
pub async fn copy_script() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        COPY_SCRIPT,
    )
        .into_response()
}

/// A choice in a select or a checkbox group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    /// The submitted value.
    pub value: &'static str,
    /// The label.
    pub label: &'static str,
    /// Chosen.
    pub selected: bool,
}

fn pattern_label(s: &str) -> &'static str {
    match s {
        "domain" => "Domain",
        "url" => "URL",
        _ => "?",
    }
}

fn action_label(s: &str) -> &'static str {
    match s {
        "block" => "Block",
        "warn" => "Warn",
        "whitelist" => "Whitelist",
        _ => "?",
    }
}

fn reason_label(s: &str) -> &'static str {
    match s {
        "csam" => "CSAM",
        "spam" => "Spam",
        "phishing" => "Phishing",
        "none" => "None",
        _ => "?",
    }
}

fn event_label(s: &str) -> &'static str {
    match s {
        "addRule" => "Add",
        "updateRule" => "Update",
        "removeRule" => "Remove",
        _ => "?",
    }
}

fn choices<T: Copy>(
    all: &[T],
    value: impl Fn(T) -> &'static str,
    label: impl Fn(&str) -> &'static str,
    chosen: impl Fn(&str) -> bool,
) -> Vec<Choice> {
    all.iter()
        .map(|v| {
            let value = value(*v);
            Choice {
                value,
                label: label(value),
                selected: chosen(value),
            }
        })
        .collect()
}

fn pattern_choices(chosen: &str) -> Vec<Choice> {
    choices(Pattern::ALL, Pattern::as_str, pattern_label, |v| {
        v == chosen
    })
}

fn action_choices(chosen: &[String]) -> Vec<Choice> {
    choices(Action::ALL, Action::as_str, action_label, |v| {
        chosen.iter().any(|c| c == v)
    })
}

fn reason_choices(chosen: &str) -> Vec<Choice> {
    choices(Reason::ALL, Reason::as_str, reason_label, |v| v == chosen)
}

/// One rule as the lists show it; every string is rendered as escaped text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleLine {
    /// The internal id (the edit page's address).
    pub id: i64,
    /// The URL or domain.
    pub url: String,
    /// `domain` or `url`.
    pub pattern: String,
    /// Its label.
    pub pattern_label: &'static str,
    /// The action (the colour class).
    pub action: String,
    /// Its label.
    pub action_label: &'static str,
    /// The reason's label.
    pub reason_label: &'static str,
    /// The reason.
    pub reason: String,
    /// The source.
    pub source: String,
    /// The author.
    pub created_by: String,
    /// Created, as served.
    pub created_at: String,
    /// Updated, as served.
    pub updated_at: String,
    /// The comment, or empty.
    pub comment: String,
    /// Owned by `ozone/default`.
    pub default_source: bool,
}

impl From<&RuleRow> for RuleLine {
    fn from(r: &RuleRow) -> Self {
        Self {
            id: r.id,
            url: r.url.clone(),
            pattern: r.pattern.clone(),
            pattern_label: pattern_label(&r.pattern),
            action: r.action.clone(),
            action_label: action_label(&r.action),
            reason_label: reason_label(&r.reason),
            reason: r.reason.clone(),
            source: r.source.clone(),
            created_by: r.created_by.clone(),
            created_at: time(r.created_at),
            updated_at: time(r.updated_at),
            comment: r.comment.clone().unwrap_or_default(),
            default_source: r.source == DEFAULT_SOURCE,
        }
    }
}

/// One event as the list shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventLine {
    /// The event id.
    pub id: i64,
    /// Add, Update or Remove.
    pub kind: &'static str,
    /// The URL or domain.
    pub url: String,
    /// The pattern's label.
    pub pattern_label: &'static str,
    /// The action (the colour class).
    pub action: String,
    /// Its label.
    pub action_label: &'static str,
    /// The reason's label.
    pub reason_label: &'static str,
    /// The source.
    pub source: String,
    /// The author.
    pub created_by: String,
    /// When, as served.
    pub created_at: String,
    /// The comment, or empty.
    pub comment: String,
}

impl From<&EventRow> for EventLine {
    fn from(e: &EventRow) -> Self {
        Self {
            id: e.id,
            kind: event_label(&e.event_type),
            url: e.url.clone(),
            pattern_label: pattern_label(&e.pattern),
            action: e.action.clone(),
            action_label: action_label(&e.action),
            reason_label: reason_label(&e.reason),
            source: e.source.clone(),
            created_by: e.created_by.clone(),
            created_at: time(e.created_at),
            comment: e.comment.clone().unwrap_or_default(),
        }
    }
}

/// The rules filter, as submitted (and rendered back into the form).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleFilter {
    /// URLs or domains, comma-separated.
    pub urls: String,
    /// `domain`, `url` or empty.
    pub pattern: String,
    /// Actions.
    pub actions: Vec<String>,
    /// A reason or empty.
    pub reason: String,
    /// A source or empty (any).
    pub source: String,
    /// An author or empty.
    pub created_by: String,
    /// `asc` or `desc`.
    pub sort: String,
}

impl RuleFilter {
    fn parse(f: &Fields) -> Self {
        Self {
            urls: f.get("urls").trim().to_owned(),
            pattern: f.get("pattern").to_owned(),
            actions: f.all("actions"),
            reason: f.get("reason").to_owned(),
            source: f.get("source").trim().to_owned(),
            created_by: f.get("created_by").trim().to_owned(),
            sort: sort_of(f.get("sort")),
        }
    }

    fn query(&self, cursor: Option<String>) -> RulesQuery {
        RulesQuery {
            cursor,
            limit: Some(PAGE),
            urls: Some(comma_list(&self.urls)),
            pattern_type: Some(self.pattern.clone()),
            actions: Some(self.actions.clone()),
            reason: Some(self.reason.clone()),
            source: (!self.source.is_empty()).then(|| self.source.clone()),
            created_by: (!self.created_by.is_empty()).then(|| self.created_by.clone()),
            sort_direction: Some(sort_of(&self.sort)),
        }
    }
}

/// The events filter, as submitted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventFilter {
    /// URLs or domains, comma-separated.
    pub urls: String,
    /// One exact URL (a rule row's Events button), or empty.
    pub url: String,
    /// `domain`, `url` or empty.
    pub pattern: String,
    /// `asc` or `desc`.
    pub sort: String,
}

impl EventFilter {
    fn parse(f: &Fields) -> Self {
        Self {
            urls: f.get("urls").trim().to_owned(),
            url: f.get("url").to_owned(),
            pattern: f.get("pattern").to_owned(),
            sort: sort_of(f.get("sort")),
        }
    }

    fn query(&self, cursor: Option<String>) -> EventsQuery {
        let mut urls = comma_list(&self.urls);
        if !self.url.is_empty() {
            urls.push(self.url.clone());
        }
        EventsQuery {
            cursor,
            limit: Some(PAGE),
            urls: Some(urls),
            pattern_type: Some(self.pattern.clone()),
            sort_direction: Some(sort_of(&self.sort)),
        }
    }
}

impl RuleFilter {
    /// The filter as form fields, one per action.
    fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut p = vec![
            ("urls", self.urls.clone()),
            ("pattern", self.pattern.clone()),
        ];
        p.extend(self.actions.iter().map(|a| ("actions", a.clone())));
        p.extend([
            ("reason", self.reason.clone()),
            ("source", self.source.clone()),
            ("created_by", self.created_by.clone()),
            ("sort", self.sort.clone()),
        ]);
        p
    }

    /// The filters in use, as chips.
    fn chips(&self) -> Vec<FilterChip> {
        chips(&self.pairs(), |k, v| match k {
            "urls" => Some(("URLs or domains", v.to_owned())),
            "pattern" => Some(("Pattern", pattern_label(v).to_owned())),
            "actions" => Some(("Action", action_label(v).to_owned())),
            "reason" => Some(("Reason", reason_label(v).to_owned())),
            "source" => Some(("Source", v.to_owned())),
            "created_by" => Some(("Author", v.to_owned())),
            "sort" if v == "asc" => Some(("Order", "oldest first".to_owned())),
            _ => None,
        })
    }
}

impl EventFilter {
    /// The filter as form fields.
    fn pairs(&self) -> Vec<(&'static str, String)> {
        vec![
            ("urls", self.urls.clone()),
            ("url", self.url.clone()),
            ("pattern", self.pattern.clone()),
            ("sort", self.sort.clone()),
        ]
    }

    /// The filters in use, as chips.
    fn chips(&self) -> Vec<FilterChip> {
        chips(&self.pairs(), |k, v| match k {
            "urls" => Some(("URLs or domains", v.to_owned())),
            "url" => Some(("Rule", v.to_owned())),
            "pattern" => Some(("Pattern", pattern_label(v).to_owned())),
            "sort" if v == "asc" => Some(("Order", "oldest first".to_owned())),
            _ => None,
        })
    }
}

/// One filter in use, as a chip that removes it: its form posts the
/// filter again without it, so no filter value is ever in a link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterChip {
    /// The filter's name.
    pub name: &'static str,
    /// Its value, as shown.
    pub value: String,
    /// The fields the chip's form posts: every other filter.
    pub keep: Vec<(&'static str, String)>,
}

/// The filters of `pairs` in use, each a chip keeping every other pair;
/// `label` gives a pair's name and shown value, or `None` for one that is
/// never a chip.
fn chips(
    pairs: &[(&'static str, String)],
    label: impl Fn(&str, &str) -> Option<(&'static str, String)>,
) -> Vec<FilterChip> {
    pairs
        .iter()
        .enumerate()
        .filter(|(_, (_, v))| !v.is_empty())
        .filter_map(|(i, (k, v))| {
            let (name, value) = label(k, v)?;
            let keep = pairs
                .iter()
                .enumerate()
                .filter(|(j, (_, w))| *j != i && !w.is_empty())
                .map(|(_, p)| p.clone())
                .collect();
            Some(FilterChip { name, value, keep })
        })
        .collect()
}

fn sort_of(s: &str) -> String {
    if s == "asc" { "asc" } else { "desc" }.to_owned()
}

fn comma_list(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The Link safety tab.
#[derive(Template)]
#[template(path = "safelink.html")]
pub struct SafelinkTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// Moderator+: the add form and edit links.
    pub edit: bool,
    /// The Rules view (else Events).
    pub rules_view: bool,
    /// The rules filter.
    pub rf: &'a RuleFilter,
    /// The events filter.
    pub ef: &'a EventFilter,
    /// The active view's filters in use, as chips.
    pub chips: Vec<FilterChip>,
    /// Pattern choices (for the active view's filter).
    pub patterns: Vec<Choice>,
    /// Action choices.
    pub actions: Vec<Choice>,
    /// Reason choices.
    pub reasons: Vec<Choice>,
    /// The rules page.
    pub rules: &'a [RuleLine],
    /// The events page.
    pub events: &'a [EventLine],
    /// The next page's cursor, or empty when this page is not full.
    pub next: String,
    /// The add form's choices.
    pub add_patterns: Vec<Choice>,
    /// The add form's actions.
    pub add_actions: Vec<Choice>,
    /// The add form's reasons.
    pub add_reasons: Vec<Choice>,
    /// [`SHARING_NOTE`].
    pub sharing_note: &'static str,
    /// [`COPY_SCRIPT_PATH`].
    pub copy_path: &'static str,
    /// [`COPY_SCRIPT_INTEGRITY`].
    pub copy_integrity: &'static str,
}

/// One rule's page.
#[derive(Template)]
#[template(path = "safelink_rule.html")]
pub struct RuleTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// Moderator+: the edit and remove forms.
    pub edit: bool,
    /// The rule.
    pub r: &'a RuleLine,
    /// The edit form's actions (the rule's selected).
    pub actions: Vec<Choice>,
    /// The edit form's reasons.
    pub reasons: Vec<Choice>,
    /// [`SHARING_NOTE`].
    pub sharing_note: &'static str,
    /// [`CLEARS_NOTE`].
    pub clears_note: &'static str,
    /// [`REPLACE_NOTE`].
    pub replace_note: &'static str,
    /// [`RESYNC_NOTE`].
    pub resync_note: &'static str,
    /// [`COPY_SCRIPT_PATH`].
    pub copy_path: &'static str,
    /// [`COPY_SCRIPT_INTEGRITY`].
    pub copy_integrity: &'static str,
}

fn can_edit(role: Grants) -> bool {
    role.has(Permission::Safelink)
}

/// A service failure: a refusal page for an XRPC refusal, else the `500`.
fn failed(e: Error) -> Response {
    match e {
        Error::Xrpc(x) => refusal(&x),
        other => other.into_response(),
    }
}

fn bad(msg: &str) -> Response {
    no_store(page(StatusCode::BAD_REQUEST, "refused", msg))
}

/// The page of the tab for one view, of the selected labeler `labeler_id`.
#[allow(clippy::too_many_arguments)]
async fn tab(
    st: &UiState,
    labeler_id: i64,
    did: &str,
    role: Grants,
    csrf: &str,
    rules_view: bool,
    rf: &RuleFilter,
    ef: &EventFilter,
    cursor: Option<String>,
) -> Response {
    let r = async {
        if rules_view {
            let p = read::query_rules(&st.pool, labeler_id, Some(role), &rf.query(cursor)).await?;
            let full = p.rows.len() as i64 == PAGE;
            let lines: Vec<RuleLine> = p.rows.iter().map(RuleLine::from).collect();
            Ok::<_, Error>((lines, Vec::new(), full.then_some(p.cursor).flatten()))
        } else {
            let p = read::query_events(&st.pool, labeler_id, Some(role), &ef.query(cursor)).await?;
            let full = p.rows.len() as i64 == PAGE;
            let lines: Vec<EventLine> = p.rows.iter().map(EventLine::from).collect();
            Ok((Vec::new(), lines, full.then_some(p.cursor).flatten()))
        }
    }
    .await;
    let (rules, events, next) = match r {
        Ok(x) => x,
        Err(e) => return failed(e),
    };
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    let pattern = if rules_view { &rf.pattern } else { &ef.pattern };
    no_store(render(
        StatusCode::OK,
        &SafelinkTemplate {
            status: &status,
            did,
            role: role.as_str(),
            csrf,
            edit: can_edit(role),
            rules_view,
            rf,
            ef,
            chips: if rules_view { rf.chips() } else { ef.chips() },
            patterns: pattern_choices(pattern),
            actions: action_choices(&rf.actions),
            reasons: reason_choices(&rf.reason),
            rules: &rules,
            events: &events,
            next: next.unwrap_or_default(),
            add_patterns: pattern_choices("domain"),
            add_actions: action_choices(&["block".to_owned()]),
            add_reasons: reason_choices("spam"),
            sharing_note: SHARING_NOTE,
            copy_path: COPY_SCRIPT_PATH,
            copy_integrity: COPY_SCRIPT_INTEGRITY,
        },
    ))
}

/// `GET /ui/configure`: opens the first tab, Labelers.
pub async fn configure() -> Response {
    no_store(see_other(crate::ui::labelers::LIST_PATH))
}

/// `GET /ui/configure/safelink`: the rules, first page, no filter.
pub async fn rules_page(State(st): State<UiState>, headers: HeaderMap) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    tab(
        &st,
        s.labeler_id,
        &s.did,
        s.role,
        &s.csrf,
        true,
        &RuleFilter::default(),
        &EventFilter::default(),
        None,
    )
    .await
}

/// `POST /ui/configure/safelink/rules` (CSRF): the rules filter
/// (`urls`, `pattern`, `actions` repeated, `reason`, `source`, `created_by`,
/// `sort`) and `cursor`.
pub async fn rules_filtered(
    State(st): State<UiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (s, f) = match posted(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let mut rf = RuleFilter::parse(&f);
    // A handle as the author: its DID, resolved both ways.
    if let Some(did) = super::handles::account_input(&st.flows, &rf.created_by).await {
        rf.created_by = did;
    }
    let q = rf.query(None);
    if let Err(e) = q.lexicon() {
        return refusal(&e);
    }
    tab(
        &st,
        s.labeler_id,
        &s.did,
        s.role,
        &s.csrf,
        true,
        &rf,
        &EventFilter::default(),
        f.text("cursor"),
    )
    .await
}

/// `GET /ui/configure/safelink/events`: the events, first page.
pub async fn events_page(State(st): State<UiState>, headers: HeaderMap) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    tab(
        &st,
        s.labeler_id,
        &s.did,
        s.role,
        &s.csrf,
        false,
        &RuleFilter::default(),
        &EventFilter::default(),
        None,
    )
    .await
}

/// `POST /ui/configure/safelink/events` (CSRF): `urls`, `url` (one exact
/// URL), `pattern`, `sort` and `cursor`.
pub async fn events_filtered(
    State(st): State<UiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (s, f) = match posted(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let ef = EventFilter::parse(&f);
    tab(
        &st,
        s.labeler_id,
        &s.did,
        s.role,
        &s.csrf,
        false,
        &RuleFilter::default(),
        &ef,
        f.text("cursor"),
    )
    .await
}

/// `GET /ui/configure/safelink/rules/{id}`.
pub async fn rule_page(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let rule = match read::rule_by_id(&st.pool, s.labeler_id, Some(s.role), id).await {
        Ok(Some(r)) => r,
        Ok(None) => return no_such_rule(),
        Err(e) => return failed(e),
    };
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    let line = RuleLine::from(&rule);
    no_store(render(
        StatusCode::OK,
        &RuleTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            edit: can_edit(s.role),
            actions: action_choices(std::slice::from_ref(&line.action)),
            reasons: reason_choices(&line.reason),
            r: &line,
            sharing_note: SHARING_NOTE,
            clears_note: CLEARS_NOTE,
            replace_note: REPLACE_NOTE,
            resync_note: RESYNC_NOTE,
            copy_path: COPY_SCRIPT_PATH,
            copy_integrity: COPY_SCRIPT_INTEGRITY,
        },
    ))
}

fn no_such_rule() -> Response {
    no_store(page(StatusCode::NOT_FOUND, "link safety", "No such rule."))
}

/// The rule `url` and `pattern` name now: its screen at `anchor` (a new
/// rule's, or a replaced one's new entry), else the rules list with
/// `outcome`.
async fn landing(
    st: &UiState,
    labeler_id: i64,
    url: &str,
    pattern: &str,
    anchor: &str,
    outcome: &str,
) -> Response {
    let id: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM safelink_rule WHERE labeler_id = $1 AND url = $2 AND pattern = $3",
    )
    .bind(labeler_id)
    .bind(url)
    .bind(pattern)
    .fetch_optional(&st.pool)
    .await
    .ok()
    .flatten();
    match id {
        Some(id) => no_store(see_other(&format!(
            "/ui/configure/safelink/rules/{id}#{anchor}"
        ))),
        None => no_store(see_other(&nav::with_outcome(SAFELINK_PATH, outcome))),
    }
}

/// The stock form's check: not empty; a `url`
/// pattern starts with `http://` or `https://` (any case); a `domain`
/// pattern does not.
///
/// # Errors
///
/// The stock UI's message.
pub fn check_pattern_input(url: &str, pattern: &str) -> Result<(), &'static str> {
    if url.is_empty() {
        return Err("URL/domain cannot be empty");
    }
    let lower = url.get(..8).unwrap_or(url).to_ascii_lowercase();
    let is_url = lower.starts_with("http://") || lower.starts_with("https://");
    match pattern {
        "url" if !is_url => Err(
            "Pattern is set to URL but input is not a valid URL (must start with http:// or https://)",
        ),
        "domain" if is_url => Err(
            "Pattern is set to Domain but input appears to be a URL. Please use only the domain name (e.g., example.com)",
        ),
        _ => Ok(()),
    }
}

/// `POST /ui/configure/safelink/add` (CSRF, moderator+): `url`, `pattern`,
/// `action`, `reason`, `comment`. The URL and comment are trimmed, as the
/// stock form does; the source is `ozone/default`.
pub async fn add(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match posted(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if let Err(r) = write::require_moderator(Some(s.role), write::Verb::Add) {
        return refusal(&r);
    }
    let url = f.get("url").trim().to_owned();
    let pattern = f.get("pattern").to_owned();
    if let Err(m) = check_pattern_input(&url, &pattern) {
        return bad(m);
    }
    let input = RuleInput {
        url,
        pattern,
        action: f.get("action").to_owned(),
        reason: f.get("reason").to_owned(),
        source: None,
        comment: f.text("comment"),
        created_by: None,
    };
    match write::add_rule(&st.pool, s.labeler_id, &s.did, Some(s.role), &input).await {
        // The new rule's screen.
        Ok(ev) => landing(&st, s.labeler_id, &ev.url, &ev.pattern, "rule", "created").await,
        Err(e) => failed(e),
    }
}

/// `POST /ui/configure/safelink/rules/{id}/edit` (CSRF, moderator+):
/// `action`, `reason`, `comment` (trimmed). An `ozone/default` rule is
/// updated (`updateRule`); another source's is replaced.
pub async fn edit(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    body: Bytes,
) -> Response {
    let (s, f) = match posted(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let role = Some(s.role);
    if let Err(r) = write::require_moderator(role, write::Verb::Update) {
        return refusal(&r);
    }
    let rule = match read::rule_by_id(&st.pool, s.labeler_id, role, id).await {
        Ok(Some(r)) => r,
        Ok(None) => return no_such_rule(),
        Err(e) => return failed(e),
    };
    let action = f.get("action").to_owned();
    let reason = f.get("reason").to_owned();
    let comment = f.text("comment");
    let (url, pattern) = (rule.url.clone(), rule.pattern.clone());
    let r = if rule.source == DEFAULT_SOURCE {
        write::update_rule(
            &st.pool,
            s.labeler_id,
            &s.did,
            role,
            &RuleInput {
                url: rule.url,
                pattern: rule.pattern,
                action,
                reason,
                source: Some(rule.source),
                comment,
                created_by: None,
            },
        )
        .await
        .map(|_| ())
    } else {
        write::replace_rule(
            &st.pool,
            s.labeler_id,
            &s.did,
            role,
            id,
            &ReplaceInput {
                action,
                reason,
                comment,
            },
        )
        .await
        .map(|_| ())
    };
    match r {
        // Back to the rule's screen, at the form (a replaced rule's new
        // entry has a new id).
        Ok(()) => landing(&st, s.labeler_id, &url, &pattern, "rule-edit", "replaced").await,
        Err(e) => failed(e),
    }
}

/// `POST /ui/configure/safelink/rules/{id}/remove` (CSRF, moderator+):
/// `comment` (optional, trimmed); sent with the rule's own source.
pub async fn remove(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    body: Bytes,
) -> Response {
    let (s, f) = match posted(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let role = Some(s.role);
    if let Err(r) = write::require_moderator(role, write::Verb::Remove) {
        return refusal(&r);
    }
    let rule = match read::rule_by_id(&st.pool, s.labeler_id, role, id).await {
        Ok(Some(r)) => r,
        Ok(None) => return no_such_rule(),
        Err(e) => return failed(e),
    };
    let input = RemoveInput {
        url: rule.url,
        pattern: rule.pattern,
        source: Some(rule.source),
        comment: f.text("comment"),
        created_by: None,
    };
    match write::remove_rule(&st.pool, s.labeler_id, &s.did, role, &input).await {
        // The rules list, with a notice.
        Ok(_) => no_store(see_other(&nav::with_outcome(SAFELINK_PATH, "removed"))),
        Err(e) => failed(e),
    }
}

#[cfg(test)]
mod tests;
