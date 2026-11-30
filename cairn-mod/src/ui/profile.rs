//! A labeler's Profile tab: each identity's
//! display name, bio, avatar and banner, public identity and twin alike,
//! over [`crate::model::labeler::profile`].
//!
//! - `GET /ui/labelers/{id}/profile`: readable by every member.
//! - `POST /ui/labelers/{id}/profile` (form: `csrf`, `identity`, and
//!   `display_name` and `description`, or `remove` = `avatar` | `banner`).
//! - `POST /ui/labelers/{id}/profile/image` (multipart: `csrf`,
//!   `identity`, `which`, `file`), its body capped at [`IMAGE_BODY_LIMIT`]
//!   on this route alone. The image is checked from its bytes (PNG or JPEG,
//!   at most 1,000,000 bytes).
//! - `GET /ui/labelers/{id}/profile/image/{identity}/{which}`: the stored
//!   image (the previews), for every member.
//!
//! An Umbrae labeler has no identity: its one profile, identity `0`
//! ([`UMBRAE_PROFILE`]), is its profile record, with its images in
//! `umbrae_image`; nothing about it is ever published.
//!
//! Every write needs `labeler.definitions` on the labeler (the permission
//! of everything else a publish writes) and the CSRF token, and writes
//! nothing without them. Saving changes nothing published: the Publish tab
//! then shows the profile's drift.

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};

use super::labelers::{Perm, may, sub_tabs};
use super::status::StatusView;
use super::{UiState, csrf_refusal, no_store, page, render, see_other, signed_in};
use crate::error::Error;
use crate::model::labeler::profile::{self, MAX_IMAGE_BYTES, Which};
use crate::model::labeler::registry::Side;
use crate::model::labeler::setup::SetupError;
use crate::model::labeler::umbrae_gate;

/// The image route's body limit: the image and the form's few fields.
pub const IMAGE_BODY_LIMIT: usize = MAX_IMAGE_BYTES + 64 * 1024;

/// The `identity` an Umbrae labeler's one profile goes by: it has no
/// identity, and its profile is its profile record.
pub const UMBRAE_PROFILE: i64 = 0;

/// Whether labeler `id` is an Umbrae labeler (in the registry).
fn is_umbrae(st: &UiState, id: i64) -> bool {
    st.flows
        .publisher()
        .and_then(|p| p.registry().entry(id))
        .is_some_and(|e| umbrae_gate::is_umbrae(&e.labeler.get()))
}

/// One image of a profile, as the tab shows it.
#[derive(Debug, Clone)]
pub struct ImageView {
    /// `avatar` or `banner`.
    pub which: &'static str,
    /// Its title.
    pub title: &'static str,
    /// Its blob CID, or empty.
    pub cid: String,
    /// Its type.
    pub mime: String,
    /// Its size.
    pub size: i64,
}

/// One identity's profile, as the tab shows it.
#[derive(Debug, Clone)]
pub struct ProfileView {
    /// `labeler_identity.id`.
    pub identity_id: i64,
    /// `public` or `kryphocron`.
    pub side: &'static str,
    /// Its heading.
    pub heading: &'static str,
    /// The DID.
    pub did: String,
    /// The handle, or empty.
    pub handle: String,
    /// The display name, or empty.
    pub display_name: String,
    /// The bio, or empty.
    pub description: String,
    /// The avatar and the banner.
    pub images: Vec<ImageView>,
}

#[derive(Template)]
#[template(path = "labeler_profile.html")]
struct ProfileTemplate<'a> {
    status: &'a StatusView,
    did: &'a str,
    role: &'a str,
    csrf: &'a str,
    id: i64,
    name: String,
    tabs: Vec<super::labelers::SubTab>,
    identities: Vec<ProfileView>,
    can_edit: bool,
    notice: &'a str,
}

fn not_found() -> Response {
    no_store(page(StatusCode::NOT_FOUND, "labelers", "No such labeler."))
}

fn refusal(e: SetupError) -> Response {
    match e {
        SetupError::Refused(m) => no_store(page(StatusCode::BAD_REQUEST, "refused", &m)),
        other => {
            tracing::error!(event = "labeler_profile_save_failed", error = %other);
            no_store(page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "labelers",
                "The change could not be saved.",
            ))
        }
    }
}

async fn tab_response(
    st: &UiState,
    s: &super::session::Session,
    id: i64,
    code: StatusCode,
    notice: &str,
) -> Response {
    let Some(p) = st.flows.publisher() else {
        return not_found();
    };
    let Some(entry) = p.registry().entry(id) else {
        return not_found();
    };
    let l = entry.labeler.get();
    let gathered = async {
        let status = StatusView::gather(&st.pool, &st.status).await?;
        let can = may(&st.pool, &s.did, Perm::Definitions, id).await?;
        // An Umbrae labeler has no identity: its one profile is its profile
        // record, shown as identity 0.
        let umbrae = match &l.umbrae_id {
            Some(u) => {
                let mut c = st.pool.acquire().await?;
                Some((u.clone(), umbrae_gate::profile(&mut c, id).await?))
            }
            None => None,
        };
        Ok::<_, sqlx::Error>((status, can, umbrae))
    };
    let (status, can_edit, umbrae) = match gathered.await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    let profiles = entry.profiles.get();
    let view = |identity_id: i64,
                side: &'static str,
                heading: &'static str,
                did: &str,
                handle: &str,
                pr: &profile::Profile| ProfileView {
        identity_id,
        side,
        heading,
        did: did.to_owned(),
        handle: handle.to_owned(),
        display_name: pr.display_name.clone().unwrap_or_default(),
        description: pr.description.clone().unwrap_or_default(),
        images: Which::ALL
            .into_iter()
            .map(|w| {
                let img = pr.image(w);
                ImageView {
                    which: w.as_str(),
                    title: match w {
                        Which::Avatar => "Avatar",
                        Which::Banner => "Banner",
                    },
                    cid: img.map(|i| i.cid.clone()).unwrap_or_default(),
                    mime: img.map(|i| i.mime.clone()).unwrap_or_default(),
                    size: img.map_or(0, |i| i.size),
                }
            })
            .collect(),
    };
    let identities = match &umbrae {
        Some((u, pr)) => vec![view(UMBRAE_PROFILE, "umbrae", "Umbrae profile", u, "", pr)],
        None => l
            .identities
            .iter()
            .map(|i| {
                let pr = profiles.get(&i.id).cloned().unwrap_or_default();
                view(
                    i.id,
                    i.side.slug(),
                    match i.side {
                        Side::Public => "Public identity",
                        Side::Kryphocron => "Kryphocron twin",
                    },
                    &i.did,
                    i.handle.as_deref().unwrap_or_default(),
                    &pr,
                )
            })
            .collect(),
    };
    no_store(render(
        code,
        &ProfileTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            id,
            name: l.display_name.clone(),
            tabs: sub_tabs(&l, "profile"),
            identities,
            can_edit,
            notice,
        },
    ))
}

/// `GET /ui/labelers/{id}/profile`.
pub async fn tab(State(st): State<UiState>, Path(id): Path<i64>, headers: HeaderMap) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    tab_response(&st, &s, id, StatusCode::OK, "").await
}

/// The permission check of every write: `None` when it may go on.
async fn denied(st: &UiState, did: &str, id: i64) -> Option<Response> {
    match may(&st.pool, did, Perm::Definitions, id).await {
        Ok(true) => None,
        Ok(false) => Some(no_store(page(
            StatusCode::FORBIDDEN,
            "refused",
            "Editing the profile needs the labeler.definitions permission.",
        ))),
        Err(e) => Some(Error::from(e).into_response()),
    }
}

/// After a save: the registry re-read (the notification does it too), back
/// to the tab.
async fn saved(st: &UiState, id: i64) -> Response {
    if let Some(p) = st.flows.publisher()
        && let Err(e) = p.registry().reload(id).await
    {
        return Error::from(e).into_response();
    }
    no_store(see_other(&format!("/ui/labelers/{id}/profile")))
}

/// `POST /ui/labelers/{id}/profile`.
pub async fn post(
    State(st): State<UiState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let f: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(&body).into_owned().collect();
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, f.get("csrf").map(String::as_str)) {
        return r;
    }
    if let Some(r) = denied(&st, &s.did, id).await {
        return r;
    }
    let Some(identity) = f.get("identity").and_then(|v| v.parse::<i64>().ok()) else {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Name the identity.",
        ));
    };
    let umbrae = identity == UMBRAE_PROFILE && is_umbrae(&st, id);
    let g = |k: &str| f.get(k).map(String::as_str).unwrap_or_default();
    let r = match (
        f.get("remove").map(String::as_str).and_then(Which::parse),
        umbrae,
    ) {
        (Some(w), true) => umbrae_gate::save_profile_image(&st.pool, &s.did, id, w, None).await,
        (Some(w), false) => profile::save_image(&st.pool, &s.did, id, identity, w, None).await,
        (None, true) => {
            umbrae_gate::save_profile_text(
                &st.pool,
                &s.did,
                id,
                g("display_name"),
                g("description"),
            )
            .await
        }
        (None, false) => {
            profile::save_text(
                &st.pool,
                &s.did,
                id,
                identity,
                g("display_name"),
                g("description"),
            )
            .await
        }
    };
    match r {
        Ok(()) => saved(&st, id).await,
        Err(e) => refusal(e),
    }
}

/// `POST /ui/labelers/{id}/profile/image` (multipart).
pub async fn image_post(
    State(st): State<UiState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let parts = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(multipart::boundary)
        .and_then(|b| multipart::parts(&body, &b));
    let Some(parts) = parts else {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "The upload is not a multipart form.",
        ));
    };
    let field = |k: &str| {
        parts
            .iter()
            .find(|p| p.name == k)
            .map(|p| String::from_utf8_lossy(&p.data).into_owned())
    };
    if let Some(r) = csrf_refusal(&s, &headers, field("csrf").as_deref()) {
        return r;
    }
    if let Some(r) = denied(&st, &s.did, id).await {
        return r;
    }
    let identity = field("identity").and_then(|v| v.trim().parse::<i64>().ok());
    let which = field("which").as_deref().and_then(Which::parse);
    let file = parts.iter().find(|p| p.name == "file");
    let (Some(identity), Some(which), Some(file)) = (identity, which, file) else {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Choose an image to upload.",
        ));
    };
    if file.data.is_empty() {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Choose an image to upload.",
        ));
    }
    let r = if identity == UMBRAE_PROFILE && is_umbrae(&st, id) {
        umbrae_gate::save_profile_image(&st.pool, &s.did, id, which, Some(&file.data)).await
    } else {
        profile::save_image(&st.pool, &s.did, id, identity, which, Some(&file.data)).await
    };
    match r {
        Ok(()) => saved(&st, id).await,
        Err(e) => refusal(e),
    }
}

/// `GET /ui/labelers/{id}/profile/image/{identity}/{which}`.
pub async fn image_get(
    State(st): State<UiState>,
    Path((id, identity, which)): Path<(i64, i64, String)>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = signed_in(&st.pool, &headers).await {
        return r;
    }
    let Some(which) = Which::parse(&which) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let found = if identity == UMBRAE_PROFILE && is_umbrae(&st, id) {
        let read = async {
            let mut c = st.pool.acquire().await?;
            umbrae_gate::profile_image(&mut c, id, which).await
        };
        Some(read.await)
    } else {
        None
    };
    let found = match found {
        Some(f) => f,
        None => {
            let ours = st
                .flows
                .publisher()
                .and_then(|p| p.registry().entry(id))
                .is_some_and(|e| e.labeler.get().identities.iter().any(|i| i.id == identity));
            if !ours {
                return StatusCode::NOT_FOUND.into_response();
            }
            profile::image(&st.pool, identity, which).await
        }
    };
    match found {
        Ok(Some((bytes, mime))) => no_store(
            (
                [
                    (header::CONTENT_TYPE, mime),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_owned()),
                ],
                bytes,
            )
                .into_response(),
        ),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => Error::from(e).into_response(),
    }
}

/// A small `multipart/form-data` reader for the one upload form: its
/// fields' names and bytes, nothing streamed (the body is already capped).
pub mod multipart {
    /// One part.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Part {
        /// Its `name`.
        pub name: String,
        /// Its bytes.
        pub data: Vec<u8>,
    }

    /// The boundary of a `multipart/form-data` content type.
    pub fn boundary(content_type: &str) -> Option<String> {
        let mut it = content_type.split(';');
        if !it
            .next()?
            .trim()
            .eq_ignore_ascii_case("multipart/form-data")
        {
            return None;
        }
        it.find_map(|p| {
            let (k, v) = p.split_once('=')?;
            k.trim()
                .eq_ignore_ascii_case("boundary")
                .then(|| v.trim().trim_matches('"').to_owned())
        })
        .filter(|b| !b.is_empty() && b.len() <= 200)
    }

    fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
        if needle.is_empty() || hay.len() < needle.len() {
            return None;
        }
        (from..=hay.len() - needle.len()).find(|&i| hay[i..].starts_with(needle))
    }

    fn name_of(head: &str) -> Option<String> {
        head.lines()
            .find(|l| l.to_ascii_lowercase().starts_with("content-disposition:"))?
            .split(';')
            .find_map(|p| {
                let (k, v) = p.split_once('=')?;
                (k.trim() == "name").then(|| v.trim().trim_matches('"').to_owned())
            })
    }

    /// Every part of `body` under `boundary`, or `None` when it is not
    /// well formed.
    pub fn parts(body: &[u8], boundary: &str) -> Option<Vec<Part>> {
        let delim = format!("--{boundary}").into_bytes();
        let mut at = find(body, &delim, 0)?;
        let mut out = Vec::new();
        loop {
            let start = at + delim.len();
            if body.get(start..start + 2) == Some(b"--") {
                return Some(out);
            }
            let start = start + 2; // the line break after the delimiter
            let next = find(body, &[b"\r\n".as_slice(), &delim].concat(), start)?;
            let part = body.get(start..next)?;
            let split = find(part, b"\r\n\r\n", 0)?;
            let head = std::str::from_utf8(&part[..split]).ok()?;
            out.push(Part {
                name: name_of(head)?,
                data: part[split + 4..].to_vec(),
            });
            at = next + 2;
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_form_with_a_file_reads_back() {
            let b = "XyZ";
            let mut body = Vec::new();
            body.extend_from_slice(
                b"--XyZ\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\ntok\r\n",
            );
            body.extend_from_slice(b"--XyZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n");
            body.extend_from_slice(b"\x89PNG\r\n\x1a\n\r\n--X");
            body.extend_from_slice(b"\r\n--XyZ--\r\n");
            assert_eq!(
                boundary("multipart/form-data; boundary=XyZ").as_deref(),
                Some(b)
            );
            let p = parts(&body, b).unwrap();
            assert_eq!(p[0].name, "csrf");
            assert_eq!(p[0].data, b"tok");
            assert_eq!(p[1].name, "file");
            assert_eq!(p[1].data, b"\x89PNG\r\n\x1a\n\r\n--X");
            assert!(boundary("application/x-www-form-urlencoded").is_none());
        }
    }
}
