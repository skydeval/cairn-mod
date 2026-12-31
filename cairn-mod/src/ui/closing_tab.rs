//! Configure → Report closing: the rules that fill in which reports an
//! action on a report closes ([`crate::model::report_closure`]), each a card
//! with a form, in the order they are tried.
//!
//! `GET` shows them to every member; `?rule=N` opens rule N in the form. A
//! post needs `settings`, and goes through [`crate::model::settings::upsert`]
//! as `upsertOption` does. Each form says which version of the settings it
//! was drawn from (`stamp`), so an edit of a list someone else has changed
//! since is refused. The check is made just before the write, so of two saves
//! at the same moment the later one can still replace the earlier.
//!
//! What `global` holds beside its exclusions has no form here: it is kept as
//! it is, and the page says it is there. A rule is saved with its own answer
//! for what the form shows, except an empty list of reasons: the format has
//! no way to say "none of my own" there, so the lists `global` holds
//! (`actioned.types`, `no-actioned.reportTypes`) stand in for it, and the
//! form's labels say so.

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::Value;
use sha2::Digest;

use super::actions::Fields;
use super::session::Session;
use super::status::StatusView;
use super::{UiState, csrf_field, csrf_refusal, no_store, page, render, see_other_at, signed_in};
use crate::auth::roles::Permission;
use crate::error::Error;
use crate::model::report_closure::{
    Actioned, Config, EVENTS, NoActioned, Reasons, Rule, SUBJECTS, TAKEDOWN, When, WhenEvent,
    WhenSubject,
};
use crate::model::settings::{self, ROLE_ADMIN, Scope, Upsert};

/// `GET` the screen, `POST` an edit.
pub const PATH: &str = "/ui/configure/report-closing";

/// `actioned.subjectTypes`' values, in plain words.
const KINDS: [(&str, &str); 4] = [
    ("account", "the account"),
    ("record", "its posts and other records"),
    ("message", "its chat messages"),
    ("conversation", "its conversations"),
];

/// The screen's query.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct TabQuery {
    /// The rule in the form, from 1.
    pub rule: String,
}

/// One rule's card.
struct Card {
    /// From 1.
    n: usize,
    /// The event and its subject.
    title: String,
    /// It never matches: it says nothing about reasons.
    off: bool,
    /// Labelled values.
    facts: Vec<(&'static str, Vec<String>)>,
}

/// A checkbox: value, words, ticked.
type Tick = (String, String, bool);

/// The rule form, empty or holding a rule.
#[derive(Default)]
struct Form {
    /// The rule it changes, from 1; 0 for a new one.
    n: usize,
    events: Vec<Tick>,
    subjects: Vec<Tick>,
    /// `any`, `permanent` or `hours`.
    length: &'static str,
    hours: String,
    /// `all`, `listed` or `off`.
    when: &'static str,
    reasons: String,
    policies: Vec<Tick>,
    actioned: bool,
    types: String,
    kinds: Vec<Tick>,
    others: bool,
    all_owned: bool,
    only: String,
    never: String,
}

#[derive(Template)]
#[template(path = "closing_configure.html")]
struct TabTemplate<'a> {
    status: &'a StatusView,
    did: &'a str,
    role: &'a str,
    csrf: &'a str,
    /// The member may edit.
    edit: bool,
    /// Why the stored value can't be read, or empty.
    broken: String,
    /// [`stamp`] of the stored value.
    stamp: String,
    cards: Vec<Card>,
    /// The reasons no rule closes as no action, one a line.
    never: String,
    /// `global` holds more than those.
    more_global: bool,
    form: Form,
    /// The reasons every rule closes with the action when it lists none,
    /// comma-separated, or empty.
    shared_types: String,
    /// The same for the other reports.
    shared_only: String,
    /// The labeler's reasons: ID and name.
    known: Vec<(String, String)>,
}

/// Names the stored value `v`.
fn stamp(v: Option<&Value>) -> String {
    let text = v.map(ToString::to_string).unwrap_or_default();
    hex::encode(&sha2::Sha256::digest(text.as_bytes())[..8])
}

fn lines(v: Option<&Vec<String>>) -> String {
    v.map(|v| v.join("\n")).unwrap_or_default()
}

/// The reasons typed, by lines or commas; `None` for none.
fn typed(f: &Fields, name: &str) -> Option<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for r in f.get(name).split(['\n', ',']).map(str::trim) {
        if !r.is_empty() && !out.iter().any(|x| x == r) {
            out.push(r.to_owned());
        }
    }
    (!out.is_empty()).then_some(out)
}

fn words(options: &[(&str, &str)], v: &str) -> String {
    options
        .iter()
        .find(|(k, _)| *k == v)
        .map_or(v, |(_, w)| w)
        .to_owned()
}

fn length_words(e: &WhenEvent) -> String {
    match e.duration_in_hours {
        None => "any length".to_owned(),
        Some(0) => "permanent".to_owned(),
        Some(1) => "1 hour".to_owned(),
        Some(h) => format!("{h} hours"),
    }
}

/// Rule `n`'s card; `r` with what `global` adds.
fn card(n: usize, r: &Rule) -> Card {
    let w = &r.when;
    let mut facts = Vec::new();
    if w.event.kind == TAKEDOWN {
        facts.push(("Length", vec![length_words(&w.event)]));
    }
    facts.push((
        "Reported for",
        match &w.report_types {
            Some(Reasons::Every(_)) => vec!["any reason".to_owned()],
            Some(Reasons::Listed(v)) => v.clone(),
            None => vec!["nothing: the rule is off".to_owned()],
        },
    ));
    if let Some(p) = &w.policies {
        facts.push(("Policy", p.clone()));
    }
    if let Some(a) = &r.actioned {
        facts.push((
            "Closes with the action",
            a.types
                .clone()
                .unwrap_or_else(|| vec!["the report's own reason".to_owned()]),
        ));
        let kinds: Vec<String> = a
            .subject_types
            .iter()
            .flatten()
            .map(|k| words(&KINDS, k))
            .collect();
        if !kinds.is_empty() {
            facts.push(("On", kinds));
        }
    }
    if let Some(o) = &r.no_actioned {
        let on = if o.include_all_owned == Some(true) {
            "every other eligible report on the account and what it owns"
        } else {
            "every other eligible report on the subject"
        };
        facts.push((
            "Closes as no action",
            o.report_types
                .clone()
                .unwrap_or_else(|| vec![on.to_owned()]),
        ));
        if let Some(never) = o.excluded_report_types.clone().filter(|v| !v.is_empty()) {
            facts.push(("But not", never));
        }
    }
    Card {
        n,
        title: format!(
            "{} of {}",
            words(&EVENTS, &w.event.kind),
            words(&SUBJECTS, &w.subject.kind)
        ),
        off: w.report_types.is_none(),
        facts,
    }
}

/// The form for rule `n` of `c` (0 for a new one), the labeler's policies
/// being `policies`: key and name.
fn form(c: &Config, n: usize, policies: Vec<(String, String)>) -> Form {
    let own = n.checked_sub(1).and_then(|i| c.defaults.get(i));
    let r = own.map(|r| r.with_global(&c.global)).unwrap_or_default();
    let w = &r.when;
    let tick = |options: &[(&str, &str)], on: &dyn Fn(&str) -> bool| -> Vec<Tick> {
        options
            .iter()
            .map(|(v, t)| ((*v).to_owned(), (*t).to_owned(), on(v)))
            .collect()
    };
    let picked = w.policies.clone().unwrap_or_default();
    let mut policies: Vec<Tick> = policies
        .into_iter()
        .map(|(k, name)| {
            let on = picked.contains(&k);
            (k, name, on)
        })
        .collect();
    for p in &picked {
        if !policies.iter().any(|(k, _, _)| k == p) {
            policies.push((p.clone(), format!("{p} (not in your policies)"), true));
        }
    }
    let a = r.actioned.clone().unwrap_or_default();
    let o = r.no_actioned.clone().unwrap_or_default();
    let kinds = a.subject_types.clone().unwrap_or_default();
    Form {
        n: own.map_or(0, |_| n),
        events: tick(&EVENTS, &|v| w.event.kind == v),
        subjects: tick(&SUBJECTS, &|v| w.subject.kind == v),
        length: match w.event.duration_in_hours {
            None => "any",
            Some(0) => "permanent",
            Some(_) => "hours",
        },
        hours: w
            .event
            .duration_in_hours
            .filter(|h| *h > 0)
            .map(|h| h.to_string())
            .unwrap_or_default(),
        when: match (&w.report_types, own) {
            (Some(Reasons::Listed(_)), _) => "listed",
            (None, Some(_)) => "off",
            (Some(Reasons::Every(_)), _) | (None, None) => "all",
        },
        reasons: match &w.report_types {
            Some(Reasons::Listed(v)) => v.join("\n"),
            Some(Reasons::Every(_)) | None => String::new(),
        },
        policies,
        actioned: r.actioned.is_some(),
        types: lines(a.types.as_ref()),
        kinds: tick(&KINDS, &|v| kinds.iter().any(|k| k == v)),
        others: r.no_actioned.is_some(),
        all_owned: o.include_all_owned == Some(true),
        only: lines(o.report_types.as_ref()),
        // The rule's own: the ones for every rule are in their own form.
        never: lines(
            own.and_then(|r| r.no_actioned.as_ref())
                .and_then(|o| o.excluded_report_types.as_ref()),
        ),
    }
}

/// The rule form `f` holds.
fn rule_of(f: &Fields) -> Result<Rule, &'static str> {
    let kind = f.get("event").to_owned();
    let duration_in_hours = match f.get("length") {
        _ if kind != TAKEDOWN => None,
        "permanent" => Some(0),
        "hours" => Some(
            f.get("hours")
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|h| *h > 0)
                .ok_or("Give the length in whole hours above 0.")?,
        ),
        _ => None,
    };
    let report_types = match f.get("when") {
        "all" => Some(Reasons::Every("all".to_owned())),
        "listed" => Some(Reasons::Listed(
            typed(f, "reasons").ok_or("List the reasons the rule is for, or pick any reason.")?,
        )),
        _ => None,
    };
    let (types, kinds) = (typed(f, "types"), f.all("kind"));
    let (only, never) = (typed(f, "only"), typed(f, "never"));
    let all_owned = f.on("all_owned");
    if !f.on("actioned") && (types.is_some() || !kinds.is_empty()) {
        return Err("Tick \"Close reports with the action\", or clear what is under it.");
    }
    if !f.on("others") && (only.is_some() || never.is_some() || all_owned) {
        return Err("Tick \"Close the other reports as no action\", or clear what is under it.");
    }
    let policies = f.all("policy");
    Ok(Rule {
        when: When {
            event: WhenEvent {
                kind,
                duration_in_hours,
            },
            subject: WhenSubject {
                kind: f.get("subject").to_owned(),
            },
            report_types,
            policies: (!policies.is_empty()).then_some(policies),
        },
        actioned: f.on("actioned").then_some(Actioned {
            types,
            subject_types: Some(kinds),
        }),
        no_actioned: f.on("others").then_some(NoActioned {
            include_all_owned: Some(all_owned),
            report_types: only,
            excluded_report_types: never,
        }),
    })
}

/// One edit of `c`, by the form's `op`.
fn edit(c: &mut Config, f: &Fields) -> Result<(), &'static str> {
    let at = f
        .get("rule")
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_sub(1))
        .filter(|i| *i < c.defaults.len());
    match (f.get("op"), at) {
        ("never", _) => {
            let mut n = c.global.no_actioned.take().unwrap_or_default();
            n.excluded_report_types = Some(typed(f, "never").unwrap_or_default());
            c.global.no_actioned = Some(n);
        }
        ("save", Some(i)) => c.defaults[i] = rule_of(f)?,
        ("save", None) => c.defaults.push(rule_of(f)?),
        ("remove", Some(i)) => {
            c.defaults.remove(i);
        }
        ("up", Some(i)) if i > 0 => c.defaults.swap(i, i - 1),
        ("down", Some(i)) if i + 1 < c.defaults.len() => c.defaults.swap(i, i + 1),
        _ => return Err("Nothing to do."),
    }
    Ok(())
}

async fn stored(st: &UiState, s: &Session) -> Result<Option<Value>, sqlx::Error> {
    let mut c = st.pool.acquire().await?;
    settings::instance_value(
        &mut c,
        s.labeler_id,
        &st.service_did,
        settings::REPORT_CLOSURE,
    )
    .await
}

/// `GET /ui/configure/report-closing`.
pub async fn configure(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<TabQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let view = async {
        let status = StatusView::gather(&st.pool, &st.status).await?;
        let v = stored(&st, &s).await?;
        let (config, broken) = match v.as_ref().map(Config::parse) {
            None => (Config::default(), String::new()),
            Some(Ok(c)) => (c, String::new()),
            Some(Err(e)) => (Config::default(), e),
        };
        let mut c = st.pool.acquire().await?;
        let policies = settings::policy_list(&mut c, s.labeler_id, &st.service_did)
            .await?
            .into_iter()
            .filter_map(|(_, v)| {
                let name = v.get("name")?.as_str()?.to_owned();
                Some((crate::model::inbox::policies::name_to_key(&name), name))
            })
            .collect();
        let known = crate::model::labeler::store::reasons(&mut c, s.labeler_id)
            .await?
            .reasons
            .into_iter()
            .filter(|r| !crate::model::reports::is_appeal(&r.token))
            .map(|r| {
                let name = r.locales.first().map(|l| l.name.clone());
                (r.token, name.unwrap_or_default())
            })
            .collect();
        let mut more = config.global.clone();
        if let Some(n) = &mut more.no_actioned {
            n.excluded_report_types = None;
        }
        Ok::<_, Error>(no_store(render(
            StatusCode::OK,
            &TabTemplate {
                status: &status,
                did: &s.did,
                role: s.role.as_str(),
                csrf: &s.csrf,
                edit: s.role.has(Permission::Settings),
                broken,
                stamp: stamp(v.as_ref()),
                cards: config
                    .defaults
                    .iter()
                    .enumerate()
                    .map(|(i, r)| card(i + 1, &r.with_global(&config.global)))
                    .collect(),
                never: lines(
                    config
                        .global
                        .no_actioned
                        .as_ref()
                        .and_then(|n| n.excluded_report_types.as_ref()),
                ),
                more_global: more.actioned.is_some()
                    || more.no_actioned.is_some_and(|n| n != NoActioned::default()),
                shared_types: config
                    .global
                    .actioned
                    .as_ref()
                    .and_then(|a| a.types.as_ref())
                    .map(|v| v.join(", "))
                    .unwrap_or_default(),
                shared_only: config
                    .global
                    .no_actioned
                    .as_ref()
                    .and_then(|n| n.report_types.as_ref())
                    .map(|v| v.join(", "))
                    .unwrap_or_default(),
                form: form(&config, q.rule.parse().unwrap_or(0), policies),
                known,
            },
        )))
    };
    view.await.unwrap_or_else(IntoResponse::into_response)
}

/// `POST /ui/configure/report-closing` (CSRF, `settings`): one edit, by its
/// `op`.
pub async fn post(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    if !s.role.has(Permission::Settings) {
        tracing::warn!(event = "ui_configure_refused", did = %s.did, tab = "report-closing");
        return crate::error::XrpcError::authentication_required().into_response();
    }
    let refused = |m: &str| no_store(page(StatusCode::BAD_REQUEST, "refused", m));
    let f = Fields::parse(&body);
    let v = match stored(&st, &s).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    if f.get("stamp") != stamp(v.as_ref()) {
        return refused("Someone else changed these settings. Reload the page and try again.");
    }
    // Settings cairn can't read are replaced, as the page says.
    let mut config = v
        .as_ref()
        .and_then(|v| Config::parse(v).ok())
        .unwrap_or_default();
    if let Err(m) = edit(&mut config, &f) {
        return refused(m);
    }
    let Ok(value) = serde_json::to_value(&config) else {
        return crate::error::XrpcError::internal().into_response();
    };
    let saved = settings::upsert(
        &st.pool,
        s.labeler_id,
        &st.service_did,
        &s.did,
        s.role,
        &Upsert {
            key: settings::REPORT_CLOSURE.to_owned(),
            scope: Scope::Instance,
            value,
            description: None,
            manager_role: Some(ROLE_ADMIN.to_owned()),
        },
    )
    .await;
    match saved {
        Ok(_) => {
            tracing::info!(event = "ui_setting_saved", did = %s.did, key = settings::REPORT_CLOSURE);
            no_store(see_other_at(PATH, "closing-rules"))
        }
        Err(e) => {
            let x = e.to_xrpc();
            let b = x.body();
            let m = b.message.as_deref().unwrap_or(b.error.as_ref()).to_owned();
            no_store(page(x.status(), "refused", &m))
        }
    }
}

#[cfg(test)]
mod tests;
