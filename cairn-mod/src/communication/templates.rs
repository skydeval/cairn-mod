//! Message templates, ported from
//! `ozone/communication-service/template.ts` and
//! `ozone/api/communication/*.ts`. The XRPC handlers
//! ([`crate::xrpc::communication`]) and the templates screen call the same
//! functions here.
//!
//! - Moderator+ for every call, reads included, with Ozone's `401` messages
//!   ([`require_moderator`]).
//! - Templates are stored and served as Ozone has them; the server never
//!   compiles, renders or sends one. `last_updated_by` is always the
//!   caller: a body's `createdBy` / `updatedBy` must be present and is
//!   then ignored.
//! - Bounds (cairn's; Ozone sets none): `name` and `subject` at most
//!   [`MAX_NAME_BYTES`], `contentMarkdown` at most [`MAX_CONTENT_BYTES`], none
//!   with U+0000; `lang` a BCP-47 tag or `""` (stored null).
//! - Each write is one transaction; its stamps are one read of the database
//!   clock taken after the row lock. No advisory lock, no audit
//!   chain.
//! - No template text reaches a log line or an error message: errors
//!   name the field, never its value (the duplicate name, which Ozone's
//!   message quotes, is the one value echoed back to the caller, as Ozone).
//! - Gap: every template write checks `[ui] strike_email_template_id`
//!   and logs `strike_email_template_missing` when it names no template
//!   ([`check_strike_template`]); `cairn serve` runs the same check at start.

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};

use crate::auth::roles::{Grants, Permission};
use crate::error::{Error, XrpcError};
use crate::xrpc::compat::time;

#[cfg(test)]
mod tests;

/// A template `name` or `subject`'s bound in bytes.
pub const MAX_NAME_BYTES: usize = 2000;
/// A template's `contentMarkdown` bound in bytes (256 KiB).
pub const MAX_CONTENT_BYTES: usize = 256 * 1024;

/// One `communication_template` row.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Template {
    /// The id.
    pub id: i64,
    /// The name.
    pub name: String,
    /// The markdown body.
    pub content_markdown: String,
    /// The email subject.
    pub subject: Option<String>,
    /// The language, null when none.
    pub lang: Option<String>,
    /// Retired.
    pub disabled: bool,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
    /// The member who last wrote it.
    pub last_updated_by: String,
}

const COLUMNS: &str = "id, name, content_markdown, subject, lang, disabled, created_at, \
     updated_at, last_updated_by";

/// `tools.ozone.communication.defs#templateView` ():
/// `id` as a decimal string, `lang` and `subject` only when non-empty,
/// millisecond UTC times.
pub fn template_view(t: &Template) -> Value {
    let mut v = json!({
        "id": t.id.to_string(),
        "name": t.name,
        "contentMarkdown": t.content_markdown,
        "disabled": t.disabled,
        "createdAt": time(t.created_at),
        "updatedAt": time(t.updated_at),
        "lastUpdatedBy": t.last_updated_by,
    });
    if let Some(l) = t.lang.as_deref().filter(|l| !l.is_empty()) {
        v["lang"] = l.into();
    }
    if let Some(s) = t.subject.as_deref().filter(|s| !s.is_empty()) {
        v["subject"] = s.into();
    }
    v
}

/// The verb of a template call, for Ozone's `401` message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    /// `listTemplates`.
    List,
    /// `createTemplate`.
    Create,
    /// `updateTemplate`.
    Update,
    /// `deleteTemplate`.
    Delete,
}

/// Moderator+ (`email`), else `401 AuthenticationRequired`
/// with Ozone's message ( and its siblings).
///
/// # Errors
///
/// `401 AuthenticationRequired`.
pub fn require_moderator(role: Option<Grants>, verb: Verb) -> Result<Grants, XrpcError> {
    match role {
        Some(r) if r.has(Permission::Email) => Ok(r),
        _ => Err(XrpcError::authentication_required_msg(match verb {
            Verb::List => "Must be a full moderator to view list of communication template",
            Verb::Create => "Must be a moderator to create a communication template",
            Verb::Update => "Must be a moderator to update a communication template",
            Verb::Delete => "Must be a moderator to delete a communication template",
        })),
    }
}

/// A BCP-47 language tag as the lexicon's `language` format reads it
/// (syntax only): a primary subtag of 2–8 letters (or `x` / `i`), then
/// subtags of 1–8 letters or digits, at most 128 characters in all.
pub fn is_language_tag(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 {
        return false;
    }
    let mut parts = s.split('-');
    let first = parts.next().unwrap_or_default();
    let primary = first.bytes().all(|b| b.is_ascii_alphabetic())
        && ((2..=8).contains(&first.len())
            || first.eq_ignore_ascii_case("x")
            || first.eq_ignore_ascii_case("i"));
    primary
        && parts.all(|p| (1..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn bounded(field: &'static str, v: &str, max: usize) -> Result<(), XrpcError> {
    if v.len() > max || v.contains('\0') {
        return Err(XrpcError::invalid_request(format!(
            "{field} may hold at most {max} bytes and no U+0000"
        )));
    }
    Ok(())
}

/// A `lang` input: a tag, or `""` (none, stored null).
fn check_lang(lang: Option<&str>) -> Result<Option<Option<String>>, XrpcError> {
    match lang {
        None => Ok(None),
        Some("") => Ok(Some(None)),
        Some(l) if is_language_tag(l) => Ok(Some(Some(l.to_owned()))),
        Some(_) => Err(XrpcError::invalid_request(
            "lang must be a BCP-47 language tag",
        )),
    }
}

/// A decimal template id, else `400 InvalidRequest`.
///
/// # Errors
///
/// `400 InvalidRequest`.
pub fn parse_id(id: &str) -> Result<i64, XrpcError> {
    crate::config::parse_template_id(id)
        .ok_or_else(|| XrpcError::invalid_request("id must be a decimal template id"))
}

fn duplicate(name: &str) -> XrpcError {
    XrpcError::bad_request(
        "DuplicateTemplateName",
        format!("{name} already exists. Please choose a different name."),
    )
}

/// A duplicate `(name, disabled)`: the old uniqueness, or the per-labeler
/// index that replaces it.
fn is_unique_name(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(|d| d.constraint())
        .is_some_and(|c| {
            c == "communication_template_unique_name"
                || c == "communication_template_labeler_unique_name"
        })
}

async fn now(conn: &mut PgConnection) -> Result<DateTime<Utc>, sqlx::Error> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(conn)
        .await
}

/// `listTemplates`: every row of labeler `labeler_id`, `id`
/// ascending, no paging.
///
/// # Errors
///
/// A database error.
pub async fn list(pool: &PgPool, labeler_id: i64) -> Result<Vec<Template>, Error> {
    Ok(sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM communication_template WHERE labeler_id = $1 ORDER BY id"
    ))
    .bind(labeler_id)
    .fetch_all(pool)
    .await?)
}

/// One template of labeler `labeler_id` by id; another labeler's is `None`.
///
/// # Errors
///
/// A database error.
pub async fn get(pool: &PgPool, labeler_id: i64, id: i64) -> Result<Option<Template>, Error> {
    Ok(sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM communication_template WHERE id = $1 AND labeler_id = $2"
    ))
    .bind(id)
    .bind(labeler_id)
    .fetch_optional(pool)
    .await?)
}

/// A new template's fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NewTemplate {
    /// The name.
    pub name: String,
    /// The markdown body.
    pub content_markdown: String,
    /// The subject (required by the lexicon).
    pub subject: String,
    /// The language, `""` for none.
    pub lang: Option<String>,
}

/// `createTemplate` by `caller`.
///
/// # Errors
///
/// `400 InvalidRequest` (bounds), `400 DuplicateTemplateName`, or a
/// database error; nothing is written.
pub async fn create(
    pool: &PgPool,
    labeler_id: i64,
    caller: &str,
    t: &NewTemplate,
) -> Result<Template, Error> {
    bounded("name", &t.name, MAX_NAME_BYTES)?;
    bounded("subject", &t.subject, MAX_NAME_BYTES)?;
    bounded("contentMarkdown", &t.content_markdown, MAX_CONTENT_BYTES)?;
    let lang = check_lang(t.lang.as_deref())?.flatten();
    let mut tx = pool.begin().await?;
    let n = now(&mut tx).await?;
    let row = sqlx::query_as(&format!(
        "INSERT INTO communication_template
             (name, content_markdown, subject, lang, disabled, created_at, updated_at,
              last_updated_by, labeler_id)
         VALUES ($1, $2, $3, $4, false, $5, $5, $6, $7)
         RETURNING {COLUMNS}"
    ))
    .bind(&t.name)
    .bind(&t.content_markdown)
    .bind(&t.subject)
    .bind(lang)
    .bind(n)
    .bind(caller)
    .bind(labeler_id)
    .fetch_one(&mut *tx)
    .await;
    let row: Template = match row {
        Ok(r) => r,
        Err(e) if is_unique_name(&e) => return Err(duplicate(&t.name).into()),
        Err(e) => return Err(e.into()),
    };
    tx.commit().await?;
    tracing::info!(
        event = "template_changed",
        op = "create",
        id = row.id,
        by = caller
    );
    Ok(row)
}

/// An update's fields: each `Some` is written, `None` left as stored.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TemplatePatch {
    /// The name.
    pub name: Option<String>,
    /// The markdown body.
    pub content_markdown: Option<String>,
    /// The subject.
    pub subject: Option<String>,
    /// The language; `""` clears it.
    pub lang: Option<String>,
    /// Retired.
    pub disabled: Option<bool>,
}

impl TemplatePatch {
    /// Whether no known field is given.
    pub fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.content_markdown.is_none()
            && self.subject.is_none()
            && self.lang.is_none()
            && self.disabled.is_none()
    }
}

/// `updateTemplate` by `caller`: a patch of the given fields under the row lock.
///
/// # Errors
///
/// `400 InvalidRequest` ("Missing update data in request body", the
/// bounds, "Template not found"), `400 DuplicateTemplateName` naming the
/// row's resulting name, or a database error; nothing is written.
pub async fn update(
    pool: &PgPool,
    labeler_id: i64,
    caller: &str,
    id: i64,
    p: &TemplatePatch,
) -> Result<Template, Error> {
    if p.is_empty() {
        return Err(XrpcError::invalid_request("Missing update data in request body").into());
    }
    if let Some(v) = &p.name {
        bounded("name", v, MAX_NAME_BYTES)?;
    }
    if let Some(v) = &p.subject {
        bounded("subject", v, MAX_NAME_BYTES)?;
    }
    if let Some(v) = &p.content_markdown {
        bounded("contentMarkdown", v, MAX_CONTENT_BYTES)?;
    }
    let lang = check_lang(p.lang.as_deref())?;
    let mut tx = pool.begin().await?;
    let current: Option<Template> = sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM communication_template WHERE id = $1 AND labeler_id = $2
         FOR UPDATE"
    ))
    .bind(id)
    .bind(labeler_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(current) = current else {
        return Err(XrpcError::invalid_request("Template not found").into());
    };
    let n = now(&mut tx).await?;
    let name = p.name.clone().unwrap_or(current.name);
    let row = sqlx::query_as(&format!(
        "UPDATE communication_template SET
             name = $2, content_markdown = $3, subject = $4, lang = $5, disabled = $6,
             updated_at = $7, last_updated_by = $8
         WHERE id = $1
         RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(&name)
    .bind(
        p.content_markdown
            .clone()
            .unwrap_or(current.content_markdown),
    )
    .bind(p.subject.clone().or(current.subject))
    .bind(lang.unwrap_or(current.lang))
    .bind(p.disabled.unwrap_or(current.disabled))
    .bind(n)
    .bind(caller)
    .fetch_one(&mut *tx)
    .await;
    let row: Template = match row {
        Ok(r) => r,
        Err(e) if is_unique_name(&e) => return Err(duplicate(&name).into()),
        Err(e) => return Err(e.into()),
    };
    tx.commit().await?;
    tracing::info!(event = "template_changed", op = "update", id, by = caller);
    Ok(row)
}

/// `deleteTemplate`: hard; a missing id deletes nothing.
///
/// # Errors
///
/// A database error.
pub async fn delete(pool: &PgPool, labeler_id: i64, caller: &str, id: i64) -> Result<(), Error> {
    let n = sqlx::query("DELETE FROM communication_template WHERE id = $1 AND labeler_id = $2")
        .bind(id)
        .bind(labeler_id)
        .execute(pool)
        .await?
        .rows_affected();
    if n > 0 {
        tracing::info!(event = "template_changed", op = "delete", id, by = caller);
    }
    Ok(())
}

/// A `[ui] strike_email_template_id` that names no template turns the
/// automated email off; log it (`strike_email_template_missing`, the id
/// only). Run at startup and after every template write. Returns whether
/// the configured template exists (`true` when none is configured). The id
/// names one of the primary's templates (the setting is the
/// instance configuration's, read as the primary's).
pub async fn check_strike_template(pool: &PgPool, configured: Option<i64>) -> bool {
    let Some(id) = configured else {
        return true;
    };
    match get(pool, crate::model::labeler::PRIMARY, id).await {
        Ok(Some(_)) => true,
        Ok(None) => {
            tracing::warn!(event = "strike_email_template_missing", id);
            false
        }
        Err(e) => {
            tracing::warn!(event = "strike_email_template_check_failed", id, error = %e);
            false
        }
    }
}
