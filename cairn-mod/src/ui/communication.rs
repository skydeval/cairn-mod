//! The templates screen, as the stock UI's
//! `/communication-template`: the list (name, subject, language, disabled,
//! last updated by and when), create, edit and delete with a confirmation;
//! moderator+ (triage gets a `403` page and no screen). Every write goes
//! through [`crate::communication::templates`], the XRPC methods' service
//! layer, so the same bounds, the same `DuplicateTemplateName` refusal
//! (shown on the form) and the same stamps apply.
//!
//! Unlike the stock editor, cairn's keeps the template's language on edit.
//! The editor shows the placeholders cairn's composer fills and carries
//! [`TEMPLATE_NOTE`].
//!
//! Routes: `GET` [`TEMPLATES_PATH`], `POST <it>/create`, `GET <it>/{id}`,
//! `POST <it>/{id}/edit`, `POST <it>/{id}/delete` (the delete form needs
//! its confirmation box ticked; HTML enforces it, the server checks again).
//! Every post carries the CSRF token. A create lands on the new template's
//! screen, a save on the same one, a delete on the list with a notice
//! ([`super::nav`]).

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use super::actions::Fields;
use super::screens::when;
use super::session::Session;
use super::status::StatusView;
use super::{
    UiState, csrf_field, csrf_refusal, nav, no_store, page, render, see_other, see_other_at,
    signed_in,
};
use crate::communication::templates::{
    self, NewTemplate, Template as Row, TemplatePatch, Verb, require_moderator,
};
use crate::error::Error;

/// The screen.
pub const TEMPLATES_PATH: &str = "/ui/communication-templates";

/// The fixed note on the editor, word for word.
pub const TEMPLATE_NOTE: &str = "Templates are sent to many accounts and are visible to every \
     moderator. Do not put the text of any kryphocron post in a template.";

/// The placeholders cairn's composer fills.
pub const PLACEHOLDERS: &str = "{{handle}}";

/// One template in the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateLine {
    /// The id.
    pub id: i64,
    /// The name.
    pub name: String,
    /// The subject.
    pub subject: String,
    /// The language, or empty.
    pub lang: String,
    /// Retired.
    pub disabled: bool,
    /// Last updated by.
    pub by: String,
    /// Last updated when.
    pub at: String,
}

impl From<&Row> for TemplateLine {
    fn from(t: &Row) -> Self {
        Self {
            id: t.id,
            name: t.name.clone(),
            subject: t.subject.clone().unwrap_or_default(),
            lang: t.lang.clone().unwrap_or_default(),
            disabled: t.disabled,
            by: t.last_updated_by.clone(),
            at: when(Some(t.updated_at)),
        }
    }
}

/// The editor's values (create or edit).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EditorValues {
    /// The template id (edit), or `None` (create).
    pub id: Option<i64>,
    /// The name.
    pub name: String,
    /// The subject.
    pub subject: String,
    /// The language.
    pub lang: String,
    /// The markdown body.
    pub content: String,
    /// Retired.
    pub disabled: bool,
    /// A refusal to show on the form, or empty.
    pub error: String,
}

impl From<&Row> for EditorValues {
    fn from(t: &Row) -> Self {
        Self {
            id: Some(t.id),
            name: t.name.clone(),
            subject: t.subject.clone().unwrap_or_default(),
            lang: t.lang.clone().unwrap_or_default(),
            content: t.content_markdown.clone(),
            disabled: t.disabled,
            error: String::new(),
        }
    }
}

/// The list screen with the create form.
#[derive(Template)]
#[template(path = "communication_templates.html")]
pub struct TemplatesTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The templates, by id.
    pub rows: &'a [TemplateLine],
    /// The create form.
    pub form: &'a EditorValues,
    /// [`TEMPLATE_NOTE`].
    pub note: &'a str,
    /// [`PLACEHOLDERS`].
    pub placeholders: &'a str,
}

/// One template's editor.
#[derive(Template)]
#[template(path = "communication_template.html")]
pub struct TemplateEditTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The editor.
    pub form: &'a EditorValues,
    /// The form's id (the edit and delete targets).
    pub id: i64,
    /// [`TEMPLATE_NOTE`].
    pub note: &'a str,
    /// [`PLACEHOLDERS`].
    pub placeholders: &'a str,
}

fn forbidden() -> Response {
    no_store(page(
        StatusCode::FORBIDDEN,
        "refused",
        "Message templates are for moderators and admins.",
    ))
}

/// The signed-in moderator+, or the response to return.
async fn moderator(st: &UiState, headers: &HeaderMap, verb: Verb) -> Result<Session, Response> {
    let s = signed_in(&st.pool, headers).await?;
    if require_moderator(Some(s.role), verb).is_err() {
        tracing::info!(event = "ui_templates_refused", did = %s.did, role = s.role.as_str());
        return Err(forbidden());
    }
    Ok(s)
}

/// A write's refusal: the form shown again with the message (a `400`), or
/// any other failure as is.
fn form_error(e: Error) -> Result<String, Error> {
    match e {
        Error::Xrpc(x) if x.status() == StatusCode::BAD_REQUEST => {
            let b = x.body();
            Ok(b.message.as_deref().unwrap_or(b.error.as_ref()).to_owned())
        }
        e => Err(e),
    }
}

async fn list_page(st: &UiState, s: &Session, form: &EditorValues, code: StatusCode) -> Response {
    let rows = match templates::list(&st.pool, s.labeler_id).await {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let lines: Vec<TemplateLine> = rows.iter().map(TemplateLine::from).collect();
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    no_store(render(
        code,
        &TemplatesTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            rows: &lines,
            form,
            note: TEMPLATE_NOTE,
            placeholders: PLACEHOLDERS,
        },
    ))
}

async fn edit_page(st: &UiState, s: &Session, form: &EditorValues, code: StatusCode) -> Response {
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    no_store(render(
        code,
        &TemplateEditTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            form,
            id: form.id.unwrap_or_default(),
            note: TEMPLATE_NOTE,
            placeholders: PLACEHOLDERS,
        },
    ))
}

/// `GET /ui/communication-templates`.
pub async fn list(State(st): State<UiState>, headers: HeaderMap) -> Response {
    let s = match moderator(&st, &headers, Verb::List).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    list_page(&st, &s, &EditorValues::default(), StatusCode::OK).await
}

fn values(f: &Fields, id: Option<i64>) -> EditorValues {
    EditorValues {
        id,
        name: f.get("name").to_owned(),
        subject: f.get("subject").to_owned(),
        lang: f.get("lang").trim().to_owned(),
        content: f.get("content").to_owned(),
        disabled: f.on("disabled"),
        error: String::new(),
    }
}

async fn after_write(st: &UiState) {
    templates::check_strike_template(&st.pool, st.panel.strike_email_template_id).await;
}

/// `POST /ui/communication-templates/create`.
pub async fn create(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match moderator(&st, &headers, Verb::Create).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let f = Fields::parse(&body);
    let mut v = values(&f, None);
    let t = NewTemplate {
        name: v.name.clone(),
        content_markdown: v.content.clone(),
        subject: v.subject.clone(),
        lang: Some(v.lang.clone()),
    };
    match templates::create(&st.pool, s.labeler_id, &s.did, &t).await {
        // The new template's own screen (its trail leads back to the list).
        Ok(t) => {
            after_write(&st).await;
            no_store(see_other(&nav::with_outcome(
                &format!("{TEMPLATES_PATH}/{}", t.id),
                "created",
            )))
        }
        Err(e) => match form_error(e) {
            Ok(msg) => {
                v.error = msg;
                list_page(&st, &s, &v, StatusCode::BAD_REQUEST).await
            }
            Err(e) => e.into_response(),
        },
    }
}

/// `GET /ui/communication-templates/{id}`.
pub async fn edit_form(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let s = match moderator(&st, &headers, Verb::Update).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Ok(id) = templates::parse_id(&id) else {
        return no_store(page(
            StatusCode::NOT_FOUND,
            "not found",
            "No such template.",
        ));
    };
    match templates::get(&st.pool, s.labeler_id, id).await {
        Ok(Some(t)) => edit_page(&st, &s, &EditorValues::from(&t), StatusCode::OK).await,
        Ok(None) => no_store(page(
            StatusCode::NOT_FOUND,
            "not found",
            "No such template.",
        )),
        Err(e) => e.into_response(),
    }
}

/// `POST /ui/communication-templates/{id}/edit`: every field of the form is
/// written (the language as shown, so it is kept unless changed).
pub async fn edit(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let s = match moderator(&st, &headers, Verb::Update).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let Ok(id) = templates::parse_id(&id) else {
        return no_store(page(
            StatusCode::NOT_FOUND,
            "not found",
            "No such template.",
        ));
    };
    let f = Fields::parse(&body);
    let mut v = values(&f, Some(id));
    let p = TemplatePatch {
        name: Some(v.name.clone()),
        content_markdown: Some(v.content.clone()),
        subject: Some(v.subject.clone()),
        lang: Some(v.lang.clone()),
        disabled: Some(v.disabled),
    };
    match templates::update(&st.pool, s.labeler_id, &s.did, id, &p).await {
        // Back to this template's screen, at the form.
        Ok(_) => {
            after_write(&st).await;
            let back = no_store(see_other_at(
                &format!("{TEMPLATES_PATH}/{id}"),
                "template-edit",
            ));
            // The trail names the template: a rename redraws the page.
            if super::live::renamed(&v.name, f.get("was")) {
                super::live::navigate(back)
            } else {
                back
            }
        }
        Err(e) => match form_error(e) {
            Ok(msg) => {
                v.error = msg;
                edit_page(&st, &s, &v, StatusCode::BAD_REQUEST).await
            }
            Err(e) => e.into_response(),
        },
    }
}

/// `POST /ui/communication-templates/{id}/delete`: hard, as the XRPC
/// method, once the confirmation box is ticked.
pub async fn delete(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let s = match moderator(&st, &headers, Verb::Delete).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let Ok(id) = templates::parse_id(&id) else {
        return no_store(page(
            StatusCode::NOT_FOUND,
            "not found",
            "No such template.",
        ));
    };
    if !Fields::parse(&body).on("confirm") {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Tick the box to confirm the deletion.",
        ));
    }
    match templates::delete(&st.pool, s.labeler_id, &s.did, id).await {
        // The list, with a notice.
        Ok(()) => {
            after_write(&st).await;
            no_store(see_other(&nav::with_outcome(TEMPLATES_PATH, "deleted")))
        }
        Err(e) => e.into_response(),
    }
}
