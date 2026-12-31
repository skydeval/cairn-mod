//! A member's saved Activity filters: a name for a set of the screen's
//! filters, Show and layer, opened with one press.
//!
//! **A member's own.** They are kept under the member's DID with their other
//! screen layouts (`ui_layout`, page [`PAGE`]), and every read and write names
//! the session's DID: nobody sees or changes another's.
//!
//! **Checked twice.** [`checked`] takes only the screen's own filters, each
//! with a value the screen can use, when one is saved and again each time it
//! is listed. One that no longer passes (a report reason taken out of the
//! configuration) is listed with the reason and no link, so it can be
//! deleted. A link is built from the checked values, and the screen reads it
//! as any other request.
//!
//! `POST /ui/activity/filters/save` and `POST /ui/activity/filters/delete`
//! (CSRF), both `cases.view` as the screen. At most [`MAX`] each; saving
//! under a name in use replaces that one.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use sqlx::PgPool;

use super::{ACTIVITY_PATH, ActivityForm, show_of, show_param};
use crate::auth::roles::Permission;
use crate::error::Error;
use crate::ui::actions::Fields;
use crate::ui::layer::{self, Layer};
use crate::ui::nav;
use crate::ui::screens::{href, reason_options};
use crate::ui::session::Session;
use crate::ui::{UiState, csrf_field, csrf_refusal, no_store, page, see_other, signed_in};
use crate::xrpc::moderation::{EVENT_TYPES, HOSTING_TYPES};

#[cfg(test)]
mod tests;

/// Saves the filters it is sent under `name`.
pub const SAVE_PATH: &str = "/ui/activity/filters/save";
/// Deletes the one named `name`.
pub const DELETE_PATH: &str = "/ui/activity/filters/delete";
/// The most a member keeps.
pub const MAX: i32 = 30;
/// The longest name, in characters.
pub const NAME_MAX: usize = 60;
/// Their key among a member's layouts.
const PAGE: &str = "activity-filters";
/// The longest value, in characters.
const VALUE_MAX: usize = 300;
/// The longest saved filter as it is stored, in bytes.
const STORED_MAX: usize = 2048;

/// One in the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    /// Its name.
    pub name: String,
    /// The screen with it, or empty when it no longer works.
    pub href: String,
    /// Why it no longer works, or empty.
    pub broken: &'static str,
    /// It is the one in use.
    pub current: bool,
}

/// `raw`, a query string of the screen's filters, as its link's query: each
/// key one of the screen's, once, each value one the screen can use.
fn checked(st: &UiState, raw: &str) -> Result<String, &'static str> {
    let mut f = ActivityForm::default();
    let mut layer = Layer::All;
    let mut seen: Vec<String> = Vec::new();
    for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
        let v = v.trim();
        if seen.iter().any(|s| *s == k) {
            return Err("It names a filter twice.");
        }
        seen.push(k.clone().into_owned());
        if v.chars().count() > VALUE_MAX || v.chars().any(char::is_control) {
            return Err("One of its values is too long or can't be read.");
        }
        let slot = match k.as_ref() {
            "subject" => &mut f.subject,
            "type" => &mut f.kind,
            "by" => &mut f.by,
            "reason" => &mut f.reason,
            "label" => &mut f.label,
            "tag" => &mut f.tag,
            "comment" => &mut f.comment,
            "batch" => &mut f.batch,
            "tool" => &mut f.tool,
            "undelivered" => &mut f.undelivered,
            "age" => &mut f.age,
            "show" => {
                if v.split(',')
                    .any(|w| !matches!(w, "" | "reports" | "hosting"))
                {
                    return Err("It shows something this screen doesn't have.");
                }
                continue;
            }
            layer::PARAM => {
                layer = Layer::parse(v);
                if layer.as_str() != v {
                    return Err("It names a layer this screen doesn't have.");
                }
                continue;
            }
            _ => return Err("It has a filter this screen doesn't have."),
        };
        v.clone_into(slot);
    }
    if !f.subject.is_empty()
        && crate::ui::subject::parse_shown(&f.subject, None).is_none()
        && !crate::model::subject::is_umbrae_uri(&f.subject)
    {
        return Err("Its subject is not an account or an address.");
    }
    if !f.by.is_empty() && proto_blue::syntax::Did::new(&f.by).is_err() {
        return Err("Its member is not an account.");
    }
    let kind = f.kind.as_str();
    if !kind.is_empty() && !EVENT_TYPES.contains(&kind) && !HOSTING_TYPES.contains(&kind) {
        return Err("Its type is not one cairn has.");
    }
    if !f.reason.is_empty() && !reason_options(st, &f.reason).iter().any(|r| r.selected) {
        return Err("Its report reason is not in use any more.");
    }
    if !f.age.is_empty() && !crate::model::age_assurance::STATES.contains(&f.age.as_str()) {
        return Err("Its age assurance state is not one cairn has.");
    }
    if !matches!(f.undelivered.as_str(), "" | "on") {
        return Err("It has a filter this screen doesn't have.");
    }
    let show = show_param(show_of(Some(raw)));
    if !f.any_in_use() && show.is_empty() && layer == Layer::All {
        return Err("It has no filter in use.");
    }
    let link = href("", &f.pairs(show, layer.as_str()));
    Ok(link.trim_start_matches('?').to_owned())
}

/// `name` as it starts a stored filter.
fn prefix(name: &str) -> String {
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    q.append_pair("name", name);
    q.finish() + "&"
}

/// `s` as a name, or `None`.
fn name_of(s: &str) -> Option<&str> {
    let s = s.trim();
    let n = s.chars().count();
    ((1..=NAME_MAX).contains(&n) && !s.chars().any(char::is_control)).then_some(s)
}

/// Session `s`'s saved filters, by name; `now` is the query the screen shows.
pub(super) async fn list(st: &UiState, s: &Session, now: &str) -> Result<Vec<Saved>, sqlx::Error> {
    let stored: Option<Vec<String>> =
        sqlx::query_scalar("SELECT cards FROM ui_layout WHERE member_did = $1 AND page = $2")
            .bind(&s.did)
            .bind(PAGE)
            .fetch_optional(&st.pool)
            .await?;
    let mut out: Vec<Saved> = stored
        .unwrap_or_default()
        .iter()
        .filter_map(|c| {
            let (head, rest) = c.split_once('&')?;
            let name = url::form_urlencoded::parse(head.as_bytes())
                .find(|(k, _)| k == "name")
                .map(|(_, v)| v.into_owned())?;
            let (query, broken) = match checked(st, rest) {
                Ok(q) => (q, ""),
                Err(e) => (String::new(), e),
            };
            Some(Saved {
                name,
                current: !query.is_empty() && query == now,
                href: if query.is_empty() {
                    query
                } else {
                    format!("{ACTIVITY_PATH}?{query}")
                },
                broken,
            })
        })
        .collect();
    out.sort_by_key(|f| f.name.to_lowercase());
    Ok(out)
}

/// Keep `query` as `name` for `member`, in place of one of that name;
/// whether there was room.
async fn save(pool: &PgPool, member: &str, name: &str, query: &str) -> Result<bool, sqlx::Error> {
    let start = prefix(name);
    let done = sqlx::query(
        "INSERT INTO ui_layout AS l (member_did, page, cards, updated_at)
         VALUES ($1, $2, ARRAY[$4 || $5], clock_timestamp())
         ON CONFLICT (member_did, page) DO UPDATE
         SET cards = array(SELECT c FROM unnest(l.cards) c WHERE NOT starts_with(c, $4))
                     || excluded.cards,
             updated_at = excluded.updated_at
         WHERE (SELECT count(*) FROM unnest(l.cards) c WHERE NOT starts_with(c, $4)) < $3",
    )
    .bind(member)
    .bind(PAGE)
    .bind(MAX)
    .bind(start)
    .bind(query)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

async fn delete(pool: &PgPool, member: &str, name: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE ui_layout l
         SET cards = array(SELECT c FROM unnest(l.cards) c WHERE NOT starts_with(c, $3)),
             updated_at = clock_timestamp()
         WHERE member_did = $1 AND page = $2",
    )
    .bind(member)
    .bind(PAGE)
    .bind(prefix(name))
    .execute(pool)
    .await?;
    Ok(())
}

fn refused(status: StatusCode, msg: &str) -> Response {
    no_store(page(status, "refused", msg))
}

/// The signed-in member and the form of a post.
async fn posted(
    st: &UiState,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<(Session, Fields), Response> {
    let s = signed_in(&st.pool, headers).await?;
    if let Some(r) = csrf_refusal(&s, headers, csrf_field(body).as_deref()) {
        return Err(r);
    }
    if !s.role.has(Permission::CasesView) {
        return Err(refused(
            StatusCode::FORBIDDEN,
            "Activity needs the cases.view permission on this labeler.",
        ));
    }
    Ok((s, Fields::parse(body)))
}

/// The filters of a save form, as a query string.
fn sent(f: &Fields) -> String {
    let mut raw = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in f.pairs() {
        if !matches!(k.as_str(), "csrf" | "name") {
            raw.append_pair(k, v);
        }
    }
    raw.finish()
}

/// `POST /ui/activity/filters/save`: `name` and the screen's filters; back to
/// the screen with them.
pub async fn save_post(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match posted(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Some(name) = name_of(f.get("name")) else {
        return refused(
            StatusCode::BAD_REQUEST,
            "Give it a name of at most 60 characters.",
        );
    };
    let query = match checked(&st, &sent(&f)) {
        Ok(q) => q,
        Err(e) => {
            return refused(
                StatusCode::BAD_REQUEST,
                &format!("These filters can't be saved. {e}"),
            );
        }
    };
    if prefix(name).len() + query.len() > STORED_MAX {
        return refused(
            StatusCode::BAD_REQUEST,
            "These filters are too long to save.",
        );
    }
    match save(&st.pool, &s.did, name, &query).await {
        Ok(true) => no_store(see_other(&nav::with_outcome(
            &format!("{ACTIVITY_PATH}?{query}"),
            "saved",
        ))),
        Ok(false) => refused(
            StatusCode::CONFLICT,
            "You have 30 saved filters, the most there can be. Delete one first.",
        ),
        Err(e) => Error::from(e).into_response(),
    }
}

/// `POST /ui/activity/filters/delete`: `name`, `back`.
pub async fn delete_post(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match posted(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    match delete(&st.pool, &s.did, f.get("name")).await {
        Ok(()) => no_store(see_other(&nav::with_outcome(
            nav::return_to_or(f.get("back"), ACTIVITY_PATH),
            "deleted",
        ))),
        Err(e) => Error::from(e).into_response(),
    }
}
