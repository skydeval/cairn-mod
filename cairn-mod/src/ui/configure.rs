//! The Configure screen's settings tabs: policies,
//! protected tags, severity levels, priority levels, sets and the strike
//! thresholds, beside the link-safety tab.
//!
//! Every write goes through the same service layer as the XRPC methods
//! ([`crate::model::settings::upsert`], [`crate::model::sets`]), with CSRF.
//! The settings tabs edit for an admin only: another member sees
//! the values and no edit controls, and a forged POST is `401` (the screen
//! checks the role before the service layer, which would let a moderator
//! create a key that is absent). The Sets tab edits for moderator+, as
//! the server's endpoints do. The thresholds are the configured `[strikes]
//! suspension`, read-only.
//!
//! Each settings write replaces the whole key, as the stock UI writes it,
//! with `managerRole` admin. The policy form keys a policy by `nameToKey`
//! of its name and refuses a name containing a comma: stored
//! policies are Ozone's comma-joined string, so such a name would never
//! resolve for the author. Priority levels are written as the stock UI
//! writes them: a level is removed by rewriting the mapping first, then the
//! levels.

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::actions::Fields;
use super::labelers::StatusPill;
use super::session::Session;
use super::status::StatusView;
use super::{
    UiState, csrf_field, csrf_refusal, nav, no_store, page, render, see_other, see_other_at,
    signed_in,
};
#[cfg(test)]
use crate::auth::roles::Role;
use crate::auth::roles::{Grants, Permission};
use crate::error::Error;
use crate::model::inbox::policies::name_to_key;
use crate::model::sets;
use crate::model::settings::{self, ROLE_ADMIN, ROLE_MODERATOR, ROLE_TRIAGE, Scope, Upsert};
use crate::model::strikes::Hours;

/// The tabs, in order: `(path segment, label)`.
pub const TABS: [(&str, &str); 7] = [
    ("policies", "Policies"),
    ("protected-tags", "Protected tags"),
    ("severity-levels", "Severity levels"),
    ("priority-levels", "Priority levels"),
    ("sets", "Sets"),
    ("thresholds", "Strike thresholds"),
    ("integrations", "Integrations"),
];

/// One tab link.
#[derive(Debug, Clone)]
pub struct Tab {
    /// Its path.
    pub href: String,
    /// Its label.
    pub label: &'static str,
    /// The current tab.
    pub current: bool,
}

/// One entry of a settings tab, shown as a small card: its name, its
/// flags as pills, a line of text, its values as chips, and quiet facts.
#[derive(Debug, Clone, Default)]
pub struct Row {
    /// The entry's key (what Remove sends).
    pub key: String,
    /// Its shown name (the key when it has none of its own).
    pub title: String,
    /// Its flags, as pills.
    pub pills: Vec<StatusPill>,
    /// A line of text (a description), or empty.
    pub note: String,
    /// Its values, each a label and chips; an empty one is left out.
    pub fields: Vec<Field>,
    /// Quiet facts (when it was updated), or empty.
    pub facts: String,
    /// A set's values link (the Sets tab).
    pub href: String,
}

/// One labelled group of chips on a settings card.
#[derive(Debug, Clone)]
pub struct Field {
    /// What the values are.
    pub label: &'static str,
    /// The values, one chip each.
    pub values: Vec<String>,
}

impl Row {
    fn new(key: impl Into<String>) -> Self {
        let key = key.into();
        Self {
            title: key.clone(),
            key,
            ..Self::default()
        }
    }

    /// Adds a field of `values`, unless it has none.
    fn field(mut self, label: &'static str, values: Vec<String>) -> Self {
        let values: Vec<String> = values.into_iter().filter(|v| !v.is_empty()).collect();
        if !values.is_empty() {
            self.fields.push(Field { label, values });
        }
        self
    }

    fn pill(mut self, text: impl Into<String>, tone: &'static str) -> Self {
        self.pills.push(StatusPill::new(text, tone));
        self
    }
}

fn set_link(name: &str, cursor: Option<&str>) -> String {
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    q.append_pair("set", name);
    if let Some(c) = cursor {
        q.append_pair("cursor", c);
    }
    format!("/ui/configure/sets?{}", q.finish())
}

/// The Configure page for one tab.
#[derive(Template)]
#[template(path = "configure.html")]
pub struct ConfigureTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The tabs.
    pub tabs: Vec<Tab>,
    /// The current tab's segment.
    pub tab: &'static str,
    /// Whether the member may edit this tab.
    pub edit: bool,
    /// The entries, one card each.
    pub rows: Vec<Row>,
    /// A second list (the priority mapping).
    pub rows2: Vec<Row>,
    /// The add form's id, which an entry's "Change" links to, or empty.
    pub add_anchor: &'static str,
    /// The sets tab: the open set's name, values and next cursor.
    pub set_name: String,
    /// Its values.
    pub set_values: Vec<String>,
    /// The next page's cursor, or empty.
    pub next: String,
    /// The thresholds' configured text.
    pub thresholds_raw: String,
}

fn tabs(current: &str) -> Vec<Tab> {
    TABS.iter()
        .map(|(seg, label)| Tab {
            href: format!("/ui/configure/{seg}"),
            label,
            current: *seg == current,
        })
        .collect()
}

fn tab_of(seg: &str) -> Option<&'static str> {
    TABS.iter().map(|(s, _)| *s).find(|s| *s == seg)
}

fn text(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_owned))
            .collect::<Vec<_>>()
            .join(", "),
        Some(v) => v.to_string(),
    }
}

fn may_edit(tab: &str, role: Grants) -> bool {
    match tab {
        "sets" => role.has(Permission::Sets),
        "thresholds" | "integrations" => false,
        _ => role.has(Permission::Settings),
    }
}

/// The query of the Sets tab.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct SetQuery {
    /// The open set.
    pub set: String,
    /// Its values' cursor.
    pub cursor: String,
}

/// `GET /ui/configure/{tab}`.
pub async fn tab(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(seg): Path<String>,
    Query(q): Query<SetQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(tab) = tab_of(&seg) else {
        return no_store(page(StatusCode::NOT_FOUND, "configure", "No such tab."));
    };
    if tab == "sets" && !s.role.has(Permission::Sets) {
        return no_store(page(
            StatusCode::FORBIDDEN,
            "configure",
            "Sets are for moderators and admins.",
        ));
    }
    if tab == "integrations" {
        // `labeler.setup` on the primary reads it: the configuration
        // is the instance's.
        let allowed = async {
            let mut c = st.pool.acquire().await?;
            crate::auth::roles::grants_on(&mut c, &s.did, crate::model::labeler::PRIMARY).await
        };
        match allowed.await {
            Ok(g) if g.is_some_and(|g| g.has(Permission::LabelerSetup)) => {}
            Ok(_) => {
                return no_store(page(
                    StatusCode::FORBIDDEN,
                    "configure",
                    "Integrations are for members who set up the primary labeler.",
                ));
            }
            Err(e) => return Error::from(e).into_response(),
        }
    }
    match view(&st, &s, tab, &q).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn view(
    st: &UiState,
    s: &Session,
    tab: &'static str,
    q: &SetQuery,
) -> Result<Response, Error> {
    let status = StatusView::gather(&st.pool, &st.status).await?;
    let mut conn = st.pool.acquire().await?;
    let svc = st.service_did.as_str();
    // The selected labeler's settings and sets.
    let lid = s.labeler_id;
    let mut t = ConfigureTemplate {
        status: &status,
        did: &s.did,
        role: s.role.as_str(),
        csrf: &s.csrf,
        tabs: tabs(tab),
        tab,
        edit: may_edit(tab, s.role),
        rows: Vec::new(),
        rows2: Vec::new(),
        add_anchor: match tab {
            "policies" => "add-policy",
            "protected-tags" => "add-protected-tag",
            "severity-levels" => "add-severity-level",
            "priority-levels" => "add-priority-level",
            _ => "",
        },
        set_name: String::new(),
        set_values: Vec::new(),
        next: String::new(),
        thresholds_raw: st.panel.thresholds.raw().to_owned(),
    };
    match tab {
        "policies" => {
            for (k, v) in settings::policy_list(&mut conn, lid, svc).await? {
                let sev = v
                    .get("severityLevels")
                    .and_then(Value::as_object)
                    .map(|m| {
                        m.iter()
                            .map(|(sk, sv)| {
                                let mut parts = vec![sk.clone()];
                                let d = text(sv.get("description"));
                                if !d.is_empty() {
                                    parts.push(d);
                                }
                                if sv.get("isDefault").and_then(Value::as_bool) == Some(true) {
                                    parts.push("default".into());
                                }
                                let ts = text(sv.get("targetServices"));
                                if !ts.is_empty() {
                                    parts.push(format!("targets {ts}"));
                                }
                                parts.join(" · ")
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let mut row = Row::new(k)
                    .field("URL", vec![text(v.get("url"))])
                    .field("Severity levels", sev);
                let name = text(v.get("name"));
                if !name.is_empty() {
                    row.title = name;
                }
                row.note = text(v.get("description"));
                t.rows.push(row);
            }
        }
        "protected-tags" => {
            for (tag, rule) in settings::protected_tags(&mut conn, lid, svc).await? {
                t.rows.push(
                    Row::new(tag)
                        .field("Roles", rule.roles.unwrap_or_default())
                        .field("Moderators", rule.moderators.unwrap_or_default()),
                );
            }
        }
        "severity-levels" => {
            for (k, v) in settings::severity_levels(&mut conn, lid, svc).await? {
                let mut row = Row::new(k)
                    .field("Strike count", vec![text(v.get("strikeCount"))])
                    .field(
                        "First occurrence",
                        vec![text(v.get("firstOccurrenceStrikeCount"))],
                    )
                    .field(
                        "Strike on occurrence",
                        vec![text(v.get("strikeOnOccurrence"))],
                    )
                    .field("Expiry (days)", vec![text(v.get("expiryInDays"))]);
                if v.get("needsTakedown").and_then(Value::as_bool) == Some(true) {
                    row = row.pill("needs takedown", "amber");
                }
                t.rows.push(row);
            }
        }
        "priority-levels" => {
            let levels = settings::instance_value(&mut conn, lid, svc, settings::PRIORITY_LEVELS)
                .await?
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default();
            for (k, v) in levels {
                let mut row = Row::new(k)
                    .field(
                        "Target (minutes)",
                        vec![text(v.get("targetResolutionMinutes"))],
                    )
                    .field("Score", vec![text(v.get("score"))]);
                let name = text(v.get("name"));
                if !name.is_empty() {
                    row.title = name;
                }
                t.rows.push(row);
            }
            let mapping =
                settings::instance_value(&mut conn, lid, svc, settings::REPORT_PRIORITY_LEVELS)
                    .await?
                    .and_then(|v| v.as_object().cloned())
                    .unwrap_or_default();
            for (k, v) in mapping {
                t.rows2
                    .push(Row::new(k).field("Level", vec![text(Some(&v))]));
            }
        }
        "sets" => {
            let (rows, _) =
                sets::query(&st.pool, lid, 100, None, None, sets::SortBy::Name, true).await?;
            for r in rows {
                let n = r.set_size;
                let count = if n == 1 {
                    "1 value".to_owned()
                } else {
                    format!("{n} values")
                };
                let mut row = Row::new(r.name.clone()).pill(count, "");
                row.note = r.description.clone().unwrap_or_default();
                row.facts = format!("updated {}", crate::xrpc::compat::time(r.updated_at));
                row.href = set_link(&r.name, None);
                t.rows.push(row);
            }
            if !q.set.is_empty() {
                let cursor = (!q.cursor.is_empty()).then_some(q.cursor.as_str());
                let (_, values, next) = sets::values(&st.pool, lid, &q.set, 100, cursor).await?;
                t.set_name.clone_from(&q.set);
                t.next = next
                    .filter(|_| values.len() == 100)
                    .map(|c| set_link(&q.set, Some(&c)))
                    .unwrap_or_default();
                t.set_values = values;
            }
        }
        "integrations" => {
            // The CDN senders, from the configuration (read-only), with
            // each one's last success and failure as the worker wrote them.
            let cdn = &st.panel.cdn;
            let health = crate::cdn::worker::sender_health(&st.pool).await?;
            let templates = if cdn.paths.is_empty() {
                "no path templates".to_owned()
            } else {
                cdn.paths.join(", ")
            };
            let endpoint = cdn.image_uri_endpoint.as_deref().unwrap_or("no endpoint");
            for sender in crate::cdn::Sender::ALL {
                let on = sender.on(cdn);
                let sends = match sender {
                    _ if !on => String::new(),
                    crate::cdn::Sender::Bunny => format!("{templates} at {endpoint}"),
                    crate::cdn::Sender::Cloudfront => format!(
                        "{templates} on distribution {}",
                        cdn.cloudfront
                            .as_ref()
                            .map_or("", |c| c.distribution_id.as_str())
                    ),
                    crate::cdn::Sender::Video => cdn
                        .video
                        .as_ref()
                        .map(|v| v.url.clone())
                        .unwrap_or_default(),
                };
                let h = &health[sender.as_str()];
                let mut row = Row::new(sender.as_str())
                    .pill(if on { "on" } else { "off" }, if on { "on" } else { "" })
                    .field("Sends", vec![sends])
                    .field(
                        "Last success",
                        vec![h["lastSuccess"].as_str().unwrap_or("never").to_owned()],
                    )
                    .field(
                        "Last failure",
                        vec![h["lastFailure"].as_str().unwrap_or("never").to_owned()],
                    );
                row.title = sender.label().to_owned();
                t.rows.push(row);
            }
        }
        _ => {
            for (c, h) in st.panel.thresholds.tiers() {
                let suspension = match h {
                    Hours::Finite(h) => format!("{h} hours"),
                    Hours::Infinite => "permanent".to_owned(),
                };
                let mut row = Row::new(c.to_string()).field("Suspension", vec![suspension]);
                row.title = if c == 1 {
                    "1 strike".to_owned()
                } else {
                    format!("{c} strikes")
                };
                t.rows.push(row);
            }
        }
    }
    Ok(no_store(render(StatusCode::OK, &t)))
}

fn refused(msg: &str) -> Response {
    no_store(page(StatusCode::BAD_REQUEST, "refused", msg))
}

fn xrpc_refusal(e: &Error) -> Response {
    let x = e.to_xrpc();
    let b = x.body();
    let msg = b.message.as_deref().unwrap_or(b.error.as_ref()).to_owned();
    no_store(page(x.status(), "refused", &msg))
}

async fn current(st: &UiState, s: &Session, key: &str) -> Result<Map<String, Value>, Error> {
    let mut c = st.pool.acquire().await?;
    Ok(
        settings::instance_value(&mut c, s.labeler_id, &st.service_did, key)
            .await?
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default(),
    )
}

async fn write(
    st: &UiState,
    s: &Session,
    key: &str,
    value: Map<String, Value>,
) -> Result<(), Error> {
    settings::upsert(
        &st.pool,
        s.labeler_id,
        &st.service_did,
        &s.did,
        s.role,
        &Upsert {
            key: key.to_owned(),
            scope: Scope::Instance,
            value: Value::Object(value),
            description: None,
            manager_role: Some(ROLE_ADMIN.to_owned()),
        },
    )
    .await
    .map(|_| ())
}

fn int(f: &Fields, name: &str) -> Result<Option<Value>, &'static str> {
    let v = f.get(name).trim();
    if v.is_empty() {
        return Ok(None);
    }
    v.parse::<i64>()
        .map(|n| Some(Value::from(n)))
        .map_err(|_| "Counts and days are whole numbers.")
}

/// `POST /ui/configure/{tab}` (CSRF): one edit of the tab, by its `op`.
pub async fn post(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(seg): Path<String>,
    body: Bytes,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let Some(tab) = tab_of(&seg) else {
        return no_store(page(StatusCode::NOT_FOUND, "configure", "No such tab."));
    };
    if !may_edit(tab, s.role) {
        tracing::warn!(event = "ui_configure_refused", did = %s.did, tab);
        return crate::error::XrpcError::authentication_required().into_response();
    }
    let f = Fields::parse(&body);
    // Back to the tab, at the section the form was in.
    let back = format!("/ui/configure/{tab}");
    let section = match (tab, f.get("op")) {
        (_, "remove") => "configure-rows",
        ("policies", _) => "add-policy",
        ("protected-tags", _) => "add-protected-tag",
        ("severity-levels", _) => "add-severity-level",
        (_, "map") => "map-reason",
        _ => "add-priority-level",
    };
    let r = match tab {
        "policies" => policies(&st, &s, &f).await,
        "protected-tags" => protected(&st, &s, &f).await,
        "severity-levels" => severity(&st, &s, &f).await,
        "priority-levels" => priority(&st, &s, &f).await,
        _ => return sets_post(&st, &s, &f).await,
    };
    match r {
        Ok(Ok(())) => {
            tracing::info!(event = "ui_configure_saved", did = %s.did, tab);
            no_store(see_other_at(&back, section))
        }
        Ok(Err(m)) => refused(m),
        Err(e) => xrpc_refusal(&e),
    }
}

type Outcome = Result<Result<(), &'static str>, Error>;

async fn policies(st: &UiState, s: &Session, f: &Fields) -> Outcome {
    let mut list = current(st, s, settings::POLICY_LIST).await?;
    if f.get("op") == "remove" {
        list.remove(f.get("key"));
        write(st, s, settings::POLICY_LIST, list).await?;
        return Ok(Ok(()));
    }
    let Some(name) = f.text("name") else {
        return Ok(Err("A policy needs a name."));
    };
    if name.contains(',') {
        return Ok(Err("A policy name may not contain a comma."));
    }
    let Some(description) = f.text("description") else {
        return Ok(Err("A policy needs a description."));
    };
    let mut entry = json!({"name": name, "description": description});
    if let Some(u) = f.text("url") {
        entry["url"] = u.into();
    }
    // One severity per line: `level | description | default | targets`.
    let mut sev = Map::new();
    for line in f
        .get("severities")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
    {
        let parts: Vec<&str> = line.split('|').map(str::trim).collect();
        let mut v = json!({});
        if let Some(d) = parts.get(1).filter(|d| !d.is_empty()) {
            v["description"] = (*d).into();
        }
        if parts
            .get(2)
            .is_some_and(|d| d.eq_ignore_ascii_case("default"))
        {
            v["isDefault"] = true.into();
        }
        if let Some(t) = parts.get(3).filter(|t| !t.is_empty()) {
            v["targetServices"] = json!(t.split(',').map(str::trim).collect::<Vec<_>>());
        }
        sev.insert(parts[0].to_owned(), v);
    }
    if !sev.is_empty() {
        entry["severityLevels"] = Value::Object(sev);
    }
    list.insert(name_to_key(&name), entry);
    write(st, s, settings::POLICY_LIST, list).await?;
    Ok(Ok(()))
}

async fn protected(st: &UiState, s: &Session, f: &Fields) -> Outcome {
    let mut tags = current(st, s, settings::PROTECTED_TAGS).await?;
    if f.get("op") == "remove" {
        tags.remove(f.get("key"));
        write(st, s, settings::PROTECTED_TAGS, tags).await?;
        return Ok(Ok(()));
    }
    let Some(tag) = f.text("tag") else {
        return Ok(Err("A protected tag needs its tag."));
    };
    let roles: Vec<&str> = [ROLE_ADMIN, ROLE_MODERATOR, ROLE_TRIAGE]
        .into_iter()
        .filter(|r| f.all("roles").iter().any(|x| x == r))
        .collect();
    // Each moderator by DID; a handle is resolved both ways to its DID.
    let mut mods = Vec::new();
    for typed in f.list("moderators") {
        match super::handles::account_input(&st.flows, &typed).await {
            Some(did) if did.starts_with("did:") => mods.push(did),
            _ => {
                return Ok(Err(
                    "A moderator is not a DID or a handle that resolves to one.",
                ));
            }
        }
    }
    if roles.is_empty() && mods.is_empty() {
        return Ok(Err("Name at least one role or moderator."));
    }
    let mut rule = json!({});
    if !roles.is_empty() {
        rule["roles"] = json!(roles);
    }
    if !mods.is_empty() {
        rule["moderators"] = json!(mods);
    }
    tags.insert(tag, rule);
    write(st, s, settings::PROTECTED_TAGS, tags).await?;
    Ok(Ok(()))
}

async fn severity(st: &UiState, s: &Session, f: &Fields) -> Outcome {
    let mut levels = current(st, s, settings::SEVERITY_LEVELS).await?;
    if f.get("op") == "remove" {
        levels.remove(f.get("key"));
        write(st, s, settings::SEVERITY_LEVELS, levels).await?;
        return Ok(Ok(()));
    }
    let Some(level) = f.text("level") else {
        return Ok(Err("A severity level needs its name."));
    };
    let mut v = json!({});
    for (field, key) in [
        ("strike_count", "strikeCount"),
        ("first_count", "firstOccurrenceStrikeCount"),
        ("on_occurrence", "strikeOnOccurrence"),
        ("expiry_days", "expiryInDays"),
    ] {
        match int(f, field) {
            Ok(Some(n)) => v[key] = n,
            Ok(None) => {}
            Err(m) => return Ok(Err(m)),
        }
    }
    if f.on("needs_takedown") {
        v["needsTakedown"] = true.into();
    }
    levels.insert(level, v);
    write(st, s, settings::SEVERITY_LEVELS, levels).await?;
    Ok(Ok(()))
}

async fn priority(st: &UiState, s: &Session, f: &Fields) -> Outcome {
    let mut levels = current(st, s, settings::PRIORITY_LEVELS).await?;
    let mut mapping = current(st, s, settings::REPORT_PRIORITY_LEVELS).await?;
    match f.get("op") {
        "remove" => {
            // The mapping first, then the levels (as the stock UI writes).
            let key = f.get("key");
            mapping.retain(|_, l| l.as_str() != Some(key));
            write(st, s, settings::REPORT_PRIORITY_LEVELS, mapping).await?;
            levels.remove(key);
            write(st, s, settings::PRIORITY_LEVELS, levels).await?;
        }
        "map" => {
            let Some(reason) = f.text("reason") else {
                return Ok(Err("A mapping needs a report reason."));
            };
            match f.text("level") {
                Some(l) => {
                    mapping.insert(reason, l.into());
                }
                None => {
                    mapping.remove(&reason);
                }
            }
            write(st, s, settings::PRIORITY_LEVELS, levels).await?;
            write(st, s, settings::REPORT_PRIORITY_LEVELS, mapping).await?;
        }
        _ => {
            let Some(id) = f.text("level") else {
                return Ok(Err("A priority level needs its id."));
            };
            let (Ok(Some(target)), Ok(Some(score))) = (int(f, "target"), int(f, "score")) else {
                return Ok(Err("A priority level needs a target and a score."));
            };
            levels.insert(
                id,
                json!({"name": f.get("name").trim(), "targetResolutionMinutes": target,
                       "score": score}),
            );
            // Both keys in one save, as the stock UI writes them.
            write(st, s, settings::PRIORITY_LEVELS, levels).await?;
            write(st, s, settings::REPORT_PRIORITY_LEVELS, mapping).await?;
        }
    }
    Ok(Ok(()))
}

async fn sets_post(st: &UiState, s: &Session, f: &Fields) -> Response {
    let name = f.get("name").trim().to_owned();
    let values: Vec<String> = f
        .get("values")
        .split(['\n', ','])
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .collect();
    let r = match f.get("op") {
        "create" => {
            if !(3..=128).contains(&name.chars().count()) {
                return refused("A set name has 3 to 128 characters.");
            }
            sets::upsert(
                &st.pool,
                s.labeler_id,
                &s.did,
                &name,
                f.text("description").as_deref(),
            )
            .await
            .map(|_| ())
        }
        "add" if !values.is_empty() => {
            sets::add_values(&st.pool, s.labeler_id, &s.did, &name, &values).await
        }
        "remove" if !values.is_empty() => {
            sets::delete_values(&st.pool, s.labeler_id, &s.did, &name, &values).await
        }
        "delete" => sets::delete_set(&st.pool, s.labeler_id, &s.did, &name).await,
        _ => return refused("Nothing to do."),
    };
    match r {
        Ok(()) => {
            tracing::info!(event = "ui_set_changed", did = %s.did, op = f.get("op"));
            // A new or changed set: its values; a deleted one: the list,
            // with a notice.
            // The trail names the set shown: a set created or deleted
            // redraws the page (`super::live::Navigate`).
            if f.get("op") == "delete" {
                return super::live::navigate(no_store(see_other(&nav::with_outcome(
                    "/ui/configure/sets",
                    "deleted",
                ))));
            }
            let mut q = url::form_urlencoded::Serializer::new(String::new());
            q.append_pair("set", &name);
            let back = no_store(see_other_at(
                &format!("/ui/configure/sets?{}", q.finish()),
                "set-values",
            ));
            if f.get("op") == "create" && super::live::renamed(&name, f.get("was")) {
                super::live::navigate(back)
            } else {
                back
            }
        }
        Err(e) => xrpc_refusal(&e),
    }
}

#[cfg(test)]
mod tests;
