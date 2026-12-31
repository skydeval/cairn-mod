//! Configure → Custom actions: the labeler's custom actions, listed, and
//! edited one at a time as JSON.
//!
//! - **The list** says who and what each action is for, and what is wrong
//!   with a stored setting that is not valid (an import brings what it
//!   finds). A queue the member may not open is shown by its number.
//! - **Edit**, **Add** (a starter that is switched off) and **Edit all as
//!   JSON** open one text box. **Format** lays the text out and saves
//!   nothing. A refusal comes back with the text as it was typed.
//! - **Export** is the stored setting as a file. **Edit all** takes it, or a
//!   file from Ozone's own export.
//!
//! Everybody signed in may read the screen; Export needs `settings`. A change
//! needs the CSRF token and a role that may change it again afterwards
//! ([`settings::may_configure`]); it is `upsertOption`'s write, over the value
//! that was read and no other ([`settings::upsert_over`]). A save carries a
//! digest of what was opened, so two people editing one action, here or in the
//! stock UI, get a message and not a lost change. A moderator may be named by handle; their DID is stored.

use std::collections::HashMap;

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::auth::roles::Permission;
use crate::error::Error;
use crate::model::custom_actions::{self, CustomAction, SETTING_KEY, StepKind};
use crate::model::queues::QueueAccess;
use crate::model::settings::{self, ROLE_ADMIN, Scope, Upsert};
use crate::ui::actions::Fields;
use crate::ui::reports::{queue_label, queue_names};
use crate::ui::session::Session;
use crate::ui::status::StatusView;
use crate::ui::{
    UiState, csrf_field, csrf_refusal, handles, nav, no_store, page, render, see_other, signed_in,
};
use crate::xrpc::input::DEFAULT_JSON_LIMIT;

/// `GET` the screen, `POST` a change.
pub const PATH: &str = "/ui/configure/custom-actions";
/// `GET` the stored setting as a file.
pub const EXPORT_PATH: &str = "/ui/configure/custom-actions/export";

/// How often one save starts over when another lands first.
const SAVES: u32 = 5;

/// Why a holder of `settings` may still not change them.
const NOT_ADMIN: &str = "Custom actions are kept for admins, as in Ozone. Your role may change \
     settings, but its Ozone token is not admin, so you could not change what you \
     saved. Ask an admin to add it, or to give your role the admin Ozone token.";

const CONFLICT: &str = "Somebody changed or removed this while you were editing. Nothing was \
     saved. Your text is below: copy it, open the action again, and make your change there.";

/// One action on the list.
struct ActionView {
    id: String,
    name: String,
    help: String,
    enabled: bool,
    /// Who and what it is for: label and values.
    facts: Vec<(&'static str, String)>,
    /// Its steps, in words.
    steps: Vec<String>,
    edit: String,
    digest: String,
}

/// The open text box.
struct EditorView {
    title: String,
    /// `one`, `add` or `all`.
    op: &'static str,
    /// The action opened, for `one`.
    id: String,
    digest: String,
    text: String,
    /// Why the text was not saved.
    error: String,
}

#[derive(Template)]
#[template(path = "custom_actions_configure.html")]
struct ScreenTemplate<'a> {
    status: &'a StatusView,
    did: &'a str,
    role: &'a str,
    csrf: &'a str,
    path: &'static str,
    export: &'static str,
    /// The member may change them.
    edit: bool,
    /// Why a holder of `settings` may not, or empty.
    why_not: &'static str,
    /// The member may export them.
    may_export: bool,
    /// What is wrong with the stored setting, or empty.
    invalid: String,
    /// A setting is stored.
    any: bool,
    actions: Vec<ActionView>,
    editor: Option<EditorView>,
    saved: bool,
}

fn digest(v: &Value) -> String {
    hex::encode(Sha256::digest(v.to_string().as_bytes()))
}

fn short(token: &str) -> &str {
    token.split_once('#').map_or(token, |(_, t)| t)
}

/// A step in a few words.
fn step_words(s: &custom_actions::Step) -> String {
    let on = |account: bool| {
        if account {
            "the account"
        } else {
            "the subject"
        }
    };
    let what = match &s.kind {
        StepKind::Event { account, event, .. } => super::describe(event, on(*account)).0,
        StepKind::Activity { activity, .. } => {
            match short(activity["$type"].as_str().unwrap_or_default()) {
                "closeActivity" => "Close the report with no action".to_owned(),
                "reopenActivity" => "Open the report again".to_owned(),
                "escalationActivity" => "Escalate the report".to_owned(),
                _ => "Add a note to the report".to_owned(),
            }
        }
        StepKind::CloseReports { account, .. } => {
            format!("Close open reports on {} with no action", on(*account))
        }
        StepKind::Verify => "Verify the account".to_owned(),
    };
    if s.when.is_empty() {
        what
    } else {
        format!("{what}, on a condition")
    }
}

/// The names of the queues the actions list, for a member with `access`.
async fn names(
    st: &UiState,
    access: &QueueAccess,
    actions: &[CustomAction],
) -> Result<HashMap<i32, String>, sqlx::Error> {
    let ids: Vec<i32> = actions
        .iter()
        .flat_map(|a| a.queue_ids.iter().flatten())
        .filter_map(|id| i32::try_from(*id).ok())
        .filter(|id| *id > 0 && access.can_access(*id))
        .collect();
    queue_names(&st.pool, &ids).await
}

fn view(a: &CustomAction, queues: &HashMap<i32, String>) -> ActionView {
    let mut facts = Vec::new();
    let mut fact = |label, v: Vec<String>| {
        if !v.is_empty() {
            facts.push((label, v.join(", ")));
        }
    };
    fact(
        "Roles",
        a.roles
            .iter()
            .map(|r| short(r).trim_start_matches("role").to_lowercase())
            .collect(),
    );
    fact(
        "Only these members",
        a.moderators.clone().unwrap_or_default(),
    );
    fact(
        "Queues",
        a.queue_ids
            .iter()
            .flatten()
            .map(|id| match i32::try_from(*id) {
                Ok(id) => queue_label(queues, id),
                Err(_) => format!("#{id}"),
            })
            .collect(),
    );
    fact(
        "Report types",
        a.report_types
            .iter()
            .flatten()
            .map(|t| short(t).to_owned())
            .collect(),
    );
    let mut on = Vec::new();
    if a.accounts {
        on.push("accounts".to_owned());
    }
    if a.records {
        on.push("records".to_owned());
    }
    fact("On", on);
    fact("Collections", a.collections.clone().unwrap_or_default());
    if !a.when.is_empty() {
        fact("Offered", vec!["on a condition".to_owned()]);
    }
    ActionView {
        id: a.id.clone(),
        name: a.name.clone(),
        help: a
            .help_text
            .clone()
            .or_else(|| a.description.clone())
            .unwrap_or_default(),
        enabled: a.enabled,
        facts,
        steps: a.steps.iter().map(step_words).collect(),
        edit: nav::href(PATH, "edit", &a.id),
        digest: digest(&a.raw),
    }
}

/// The stored setting.
async fn stored(st: &UiState, s: &Session) -> Result<Option<Value>, Error> {
    let mut conn = st.pool.acquire().await?;
    Ok(settings::instance_value(&mut conn, s.labeler_id, &st.service_did, SETTING_KEY).await?)
}

async fn screen(
    st: &UiState,
    s: &Session,
    code: StatusCode,
    editor: Option<EditorView>,
    saved: bool,
) -> Result<Response, Error> {
    let value = stored(st, s).await?;
    let (actions, invalid) = match value.as_ref().map(custom_actions::read) {
        None => (Vec::new(), String::new()),
        Some(Ok(a)) => (a, String::new()),
        Some(Err(why)) => (Vec::new(), why),
    };
    let access = QueueAccess::for_caller(&st.pool, &s.did, s.role).await?;
    let queues = names(st, &access, &actions).await?;
    let status = StatusView::gather(&st.pool, &st.status).await?;
    Ok(no_store(render(
        code,
        &ScreenTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            path: PATH,
            export: EXPORT_PATH,
            edit: settings::may_configure(s.role),
            why_not: if s.role.has(Permission::Settings) && !settings::may_configure(s.role) {
                NOT_ADMIN
            } else {
                ""
            },
            may_export: s.role.has(Permission::Settings),
            invalid,
            any: value.is_some(),
            actions: actions.iter().map(|a| view(a, &queues)).collect(),
            editor,
            saved,
        },
    )))
}

/// What to open.
#[derive(Debug, Default, Deserialize)]
pub struct ScreenQuery {
    /// An action's id.
    #[serde(default)]
    edit: String,
    /// `add` or `all`.
    #[serde(default)]
    open: String,
    #[serde(default)]
    saved: String,
}

/// What `q` opens in `value`, for a member who may edit.
fn open(q: &ScreenQuery, value: Option<&Value>) -> Option<EditorView> {
    let empty = custom_actions::setting(Vec::new());
    let actions = value
        .and_then(|v| custom_actions::read(v).ok())
        .unwrap_or_default();
    if !q.edit.is_empty() {
        let a = actions.iter().find(|a| a.id == q.edit)?;
        return Some(EditorView {
            title: format!("Edit {}", a.name),
            op: "one",
            id: a.id.clone(),
            digest: digest(&a.raw),
            text: custom_actions::pretty(&a.raw),
            error: String::new(),
        });
    }
    match q.open.as_str() {
        "add" => Some(EditorView {
            title: "Add a custom action".to_owned(),
            op: "add",
            id: String::new(),
            digest: String::new(),
            text: custom_actions::pretty(&custom_actions::starter(&actions)),
            error: String::new(),
        }),
        "all" => {
            let v = value.unwrap_or(&empty);
            Some(EditorView {
                title: "Edit all as JSON".to_owned(),
                op: "all",
                id: String::new(),
                digest: digest(v),
                text: custom_actions::pretty(v),
                error: String::new(),
            })
        }
        _ => None,
    }
}

/// `GET /ui/configure/custom-actions`.
pub async fn configure(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<ScreenQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let r = async {
        let editor = if settings::may_configure(s.role) {
            open(&q, stored(&st, &s).await?.as_ref())
        } else {
            None
        };
        screen(&st, &s, StatusCode::OK, editor, q.saved == "1").await
    };
    r.await.unwrap_or_else(IntoResponse::into_response)
}

/// `GET /ui/configure/custom-actions/export`: the stored setting.
pub async fn export(State(st): State<UiState>, headers: HeaderMap) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !s.role.has(Permission::Settings) {
        return crate::error::XrpcError::authentication_required().into_response();
    }
    match stored(&st, &s).await {
        Ok(v) => {
            let v = v.unwrap_or_else(|| custom_actions::setting(Vec::new()));
            no_store(
                (
                    [
                        (header::CONTENT_TYPE, "application/json"),
                        (
                            header::CONTENT_DISPOSITION,
                            "attachment; filename=\"custom-actions.json\"",
                        ),
                    ],
                    custom_actions::pretty(&v),
                )
                    .into_response(),
            )
        }
        Err(e) => e.into_response(),
    }
}

/// `action` with the handles in `allowedModeratorDids` made DIDs.
async fn with_dids(st: &UiState, mut action: Value) -> Result<Value, String> {
    let Some(list) = action
        .get_mut("allowedModeratorDids")
        .and_then(Value::as_array_mut)
    else {
        return Ok(action);
    };
    for m in list {
        let Some(typed) = m.as_str() else { continue };
        match handles::account_input(&st.flows, typed).await {
            Some(did) => *m = did.into(),
            None => return Err(format!("The handle \"{typed}\" was not found.")),
        }
    }
    Ok(action)
}

/// Why a change was not saved.
enum Refused {
    /// The text is wrong.
    Text(String),
    /// Somebody changed it first.
    Conflict,
}

/// The whole setting after the change in `f`.
async fn changed(st: &UiState, f: &Fields, value: Option<Value>) -> Result<Value, Refused> {
    let op = f.get("op");
    let value = value.unwrap_or_else(|| custom_actions::setting(Vec::new()));
    let text = |f: &Fields| custom_actions::parse_text(f.get("text")).map_err(Refused::Text);
    if op == "all" {
        if digest(&value) != f.get("digest") {
            return Err(Refused::Conflict);
        }
        let mut new = custom_actions::unwrap_export(text(f)?);
        if let Some(list) = new.get_mut("customActions").and_then(Value::as_array_mut) {
            for a in list {
                *a = with_dids(st, a.take()).await.map_err(Refused::Text)?;
            }
        }
        return Ok(new);
    }
    // What is stored is changed action by action only while it is valid.
    let mut actions: Vec<Value> = custom_actions::read(&value)
        .map_err(|why| Refused::Text(format!("What is stored is not valid: {why}")))?
        .into_iter()
        .map(|a| a.raw)
        .collect();
    if op == "add" {
        let new = with_dids(st, text(f)?).await.map_err(Refused::Text)?;
        actions.push(new);
        return Ok(custom_actions::setting(actions));
    }
    let at = actions
        .iter()
        .position(|a| a["id"] == f.get("id") && digest(a) == f.get("digest"))
        .ok_or(Refused::Conflict)?;
    if op == "remove" {
        actions.remove(at);
    } else {
        actions[at] = with_dids(st, text(f)?).await.map_err(Refused::Text)?;
    }
    Ok(custom_actions::setting(actions))
}

/// Save `value` in place of `was`, as `upsertOption` does.
async fn save(
    st: &UiState,
    s: &Session,
    value: Value,
    was: Option<&Value>,
) -> Result<Result<(), Refused>, Error> {
    // As much as `upsertOption` takes, so the stock UI can save it too.
    if value.to_string().len() > DEFAULT_JSON_LIMIT {
        return Ok(Err(Refused::Text(
            "All the custom actions together are over 100 KiB. Make them shorter.".to_owned(),
        )));
    }
    let r = settings::upsert_over(
        &st.pool,
        s.labeler_id,
        &st.service_did,
        &s.did,
        s.role,
        &Upsert {
            key: SETTING_KEY.to_owned(),
            scope: Scope::Instance,
            value,
            description: None,
            manager_role: Some(ROLE_ADMIN.to_owned()),
        },
        was,
    )
    .await;
    match r {
        Ok(Some(_)) => Ok(Ok(())),
        Ok(None) => Ok(Err(Refused::Conflict)),
        Err(e) => {
            let x = e.to_xrpc();
            if x.status().is_client_error() {
                Ok(Err(Refused::Text(super::words(&x))))
            } else {
                Err(e)
            }
        }
    }
}

/// `POST /ui/configure/custom-actions` (CSRF, an admin's `settings`): `op` is `one`,
/// `add`, `all` or `remove`; with `format`, the text laid out and nothing
/// saved.
pub async fn post(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    if !settings::may_configure(s.role) {
        tracing::warn!(event = "ui_configure_refused", did = %s.did, tab = "custom-actions");
        if s.role.has(Permission::Settings) {
            return no_store(page(StatusCode::UNAUTHORIZED, "refused", NOT_ADMIN));
        }
        return crate::error::XrpcError::authentication_required().into_response();
    }
    let f = Fields::parse(&body);
    let (op, title) = match f.get("op") {
        "one" => ("one", "Edit the custom action"),
        "add" => ("add", "Add a custom action"),
        "all" => ("all", "Edit all as JSON"),
        "remove" => ("remove", ""),
        _ => return no_store(page(StatusCode::BAD_REQUEST, "refused", "Unknown change.")),
    };
    let again = |text: String, error: String| EditorView {
        title: title.to_owned(),
        op,
        id: f.get("id").to_owned(),
        digest: f.get("digest").to_owned(),
        text,
        error,
    };
    let typed = || f.get("text").to_owned();
    let result = async {
        if f.on("format") {
            let (text, error) = match custom_actions::parse_text(f.get("text")) {
                Ok(v) => (custom_actions::pretty(&v), String::new()),
                Err(why) => (typed(), why),
            };
            return screen(&st, &s, StatusCode::OK, Some(again(text, error)), false).await;
        }
        // Somebody may save another action between the read and the write:
        // then this change is made again on what they left.
        let mut tries = 0;
        let saved = loop {
            tries += 1;
            let was = stored(&st, &s).await?;
            let saved = match changed(&st, &f, was.clone()).await {
                Ok(value) => save(&st, &s, value, was.as_ref()).await?,
                Err(e) => break Err(e),
            };
            if !matches!(saved, Err(Refused::Conflict)) || tries == SAVES {
                break saved;
            }
        };
        let refused = match saved {
            Ok(()) => None,
            Err(Refused::Text(why)) => Some((StatusCode::BAD_REQUEST, why)),
            Err(Refused::Conflict) => Some((StatusCode::CONFLICT, CONFLICT.to_owned())),
        };
        let Some((code, why)) = refused else {
            tracing::info!(event = "ui_configure_saved", did = %s.did, tab = "custom-actions");
            return Ok(no_store(see_other(&format!("{PATH}?saved=1"))));
        };
        if op == "remove" {
            return Ok(no_store(page(
                code,
                "refused",
                if code == StatusCode::CONFLICT {
                    "Somebody changed or removed this action. Nothing was removed. Open the page \
                     again to see it as it is now."
                } else {
                    &why
                },
            )));
        }
        screen(&st, &s, code, Some(again(typed(), why)), false).await
    };
    result.await.unwrap_or_else(IntoResponse::into_response)
}
