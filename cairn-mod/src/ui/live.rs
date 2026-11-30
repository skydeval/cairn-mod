//! Live editing: a change saved on a screen updates the
//! section it was made in, where it is, with no page load and no jump to the
//! top.
//!
//! - **Templates:** a live form carries `hx-post` (its `action` again). The
//!   element it updates is the nearest one with `hx-target="this"`
//!   (`screen.html` makes `<main>` the default; a tab panel, card or list
//!   names itself), swapped `outerHTML`, and every request from inside
//!   `<main>` carries [`LIVE_HEADER`] (`hx-headers`). The CSRF token goes
//!   as before, in each form's hidden `csrf` field, which htmx sends.
//! - **Handlers** are unchanged: they redirect back to their screen or
//!   render it, as they do without script. [`layer`] turns a live request's
//!   answer into what htmx swaps:
//!   - a redirect to the screen the request came from is left for the
//!     browser to follow (it keeps the htmx headers); one to another screen
//!     (the wizard's next step, a new labeler's setup) or off the site is
//!     `HX-Redirect`, a real navigation;
//!   - a whole page: the element `HX-Target` names, alone. The page's
//!     notices (`data-notice`) outside it are moved into it, at its top,
//!     and its other parts that a change can alter (`data-oob`, with an id)
//!     come along as `hx-swap-oob`. After a followed redirect the address
//!     bar is set to where it landed (`HX-Replace-Url`). A page without that
//!     element is another screen: a change's answer replaces the body, and
//!     a followed redirect's is loaded as a navigation (`HX-Redirect`);
//!   - a refusal (a message page, [`Message`], or any other failure):
//!     the message as a notice at the top of the section, which keeps what
//!     was typed in it.
//! - **Script:** [`SCRIPT_PATH`] clears the last change's notices before
//!   the next is sent and says "Saved." in the updated section when the
//!   answer has no notice of its own. A drawer (`details.drawer` with an
//!   id) that is open when a swap lands, or holds the form just sent, is
//!   open again after it.
//!
//! - **Every form is live**, a filter too (`hx-get`, the results section
//!   swapped and the address bar set), except the ones that are a real
//!   navigation by nature: sign-in and sign-out, the labeler switcher, the
//!   Preferences forms and the layout switcher (the page draws in the new
//!   theme, the menu or the new layout), publish and
//!   unpublish (they leave for the account's OAuth), Add and Recreate
//!   account (the whole Publish screen changes), a reveal of kryphocron
//!   content (its own `no-store` page, kept out of htmx's history with
//!   `hx-history="false"`), the wizard's steps, and Link safety's Events
//!   button (it opens the Events view for one rule).
//!
//! - **A rename is a navigation** ([`Navigate`]): a live change that alters
//!   a name the page shows outside the section it updates (the eyebrow
//!   trail, the `<h1>`, the `<title>` or another section) answers with
//!   [`navigate`], so its redirect is `HX-Redirect` even back to the same
//!   screen and the whole page is drawn with the new name. The rename forms
//!   send the name as shown in a hidden `was` field, so only a save that
//!   changes it navigates ([`renamed`]): a template's, a queue's and a
//!   role's edit form; a set's create and delete do too (the trail names
//!   the set shown).
//!
//! Without script, every form is a plain POST and redirect, as before; the
//! redirect comes back to the section the form was in (`#<id>`, see
//! [`super::nav`]).

use std::ops::Range;

use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

/// The header that marks a live request (set by `hx-headers` on `<main>`).
pub const LIVE_HEADER: &str = "x-cairn-live";
/// Where cairn serves the live-editing script.
pub const SCRIPT_PATH: &str = "/ui/static/live-4.js";
/// Its subresource-integrity hash (`screen.html` carries the same string).
pub const SCRIPT_INTEGRITY: &str =
    "sha384-OOfxFHswtNpXvmHow7QxWrjxtydGRultoXrb9AxddhhRE+3ByB/lMfaPrl+M3wBd";
/// `cairn-mod/static/live-4.js`.
pub static SCRIPT: &[u8] = include_bytes!("../../static/live-4.js");

/// The largest page [`layer`] reads to cut a section from.
const MAX_PAGE: usize = 16 * 1024 * 1024;

/// A message page's text, left on its response for [`layer`].
#[derive(Debug, Clone)]
pub struct Message {
    /// What it says.
    pub text: String,
    /// A success, not a refusal.
    pub ok: bool,
}

/// Left on a change's redirect: a live request follows it as a real
/// navigation (`HX-Redirect`) even when it is back to the same screen (see
/// the module docs).
#[derive(Debug, Clone, Copy)]
pub struct Navigate;

/// `r`, marked as a [`Navigate`].
pub fn navigate(mut r: Response) -> Response {
    r.extensions_mut().insert(Navigate);
    r
}

/// Whether a rename form's save changes the name: its `name` field against
/// the name it showed (`was`). An empty `name` leaves the name unchanged.
pub fn renamed(name: &str, was: &str) -> bool {
    let name = name.trim();
    !name.is_empty() && name != was.trim()
}

/// `GET /ui/static/live-4.js`: versioned, so cacheable.
pub async fn script() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, super::assets::IMMUTABLE),
        ],
        SCRIPT,
    )
        .into_response()
}

/// The request's facts [`layer`] needs, read before it runs.
struct Live {
    /// Not a GET (a change, not a read).
    change: bool,
    /// The id of the element to update.
    target: Option<String>,
    /// The path of the page the request came from.
    current: Option<String>,
    /// This request's path and query.
    uri: String,
}

fn header_str<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

/// The path of an absolute or root-relative URL, without query or fragment.
fn path_of(url: &str) -> &str {
    let rest = match url.find("://") {
        Some(i) => {
            let after = &url[i + 3..];
            after.find('/').map_or("", |j| &after[j..])
        }
        None => url,
    };
    rest.split(['?', '#']).next().unwrap_or("")
}

impl Live {
    fn of(req: &Request) -> Option<Self> {
        let h = req.headers();
        if !h.contains_key("hx-request")
            // `0`: an element that opts out (a request that fails silently).
            || header_str(h, LIVE_HEADER) != Some("1")
            || h.contains_key("hx-history-restore-request")
        {
            return None;
        }
        Some(Self {
            change: req.method() != Method::GET && req.method() != Method::HEAD,
            target: header_str(h, "hx-target")
                .filter(|t| !t.is_empty() && *t != "null")
                .map(str::to_owned),
            current: header_str(h, "hx-current-url").map(|u| path_of(u).to_owned()),
            uri: req
                .uri()
                .path_and_query()
                .map_or_else(|| req.uri().path().to_owned(), |p| p.as_str().to_owned()),
        })
    }
}

/// The live-editing layer on the UI routes (see the module docs).
pub async fn layer(req: Request, next: Next) -> Response {
    let Some(live) = Live::of(&req) else {
        return next.run(req).await;
    };
    let r = next.run(req).await;
    if live.change && r.status().is_redirection() {
        return redirect(r, live.current.as_deref());
    }
    let message = r.extensions().get::<Message>().cloned();
    if live.change
        && let Some(m) = &message
        && !m.ok
    {
        return notice(r.headers(), &m.text);
    }
    let html = r
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| t.starts_with("text/html"));
    if !html {
        if live.change && !r.status().is_success() {
            return failed(r);
        }
        return r;
    }
    let (parts, body) = r.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, MAX_PAGE).await else {
        return crate::error::XrpcError::internal().into_response();
    };
    let page = String::from_utf8_lossy(&bytes);
    if !page
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("<!doctype")
    {
        // A fragment already (a results section, a panel).
        if live.change && !parts.status.is_success() {
            return notice(&parts.headers, &failure_words(parts.status));
        }
        return Response::from_parts(parts, Body::from(bytes));
    }
    if let Some(cut) = live.target.as_deref().and_then(|t| fragment(&page, t)) {
        // A redirect the browser followed: the address bar shows where it
        // landed, as it would without script.
        let replace = if live.change {
            Vec::new()
        } else {
            vec![("hx-replace-url", live.uri.clone())]
        };
        return html_response(&parts.headers, StatusCode::OK, cut, &replace);
    }
    // The page has no such section: it is another screen.
    if live.change {
        html_response(
            &parts.headers,
            StatusCode::OK,
            page.into_owned(),
            &[
                ("hx-retarget", "body".to_owned()),
                ("hx-reswap", "innerHTML show:window:top".to_owned()),
            ],
        )
    } else {
        let mut r = StatusCode::OK.into_response();
        copy_headers(&parts.headers, r.headers_mut());
        set(r.headers_mut(), "hx-redirect", &live.uri);
        r
    }
}

/// A live change's redirect: the same screen is followed by the browser,
/// anything else is a navigation.
fn redirect(mut r: Response, current: Option<&str>) -> Response {
    let Some(to) = r
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return r;
    };
    let local = to.starts_with('/') && !to.starts_with("//");
    if local && current == Some(path_of(&to)) && r.extensions().get::<Navigate>().is_none() {
        return r;
    }
    *r.status_mut() = StatusCode::OK;
    r.headers_mut().remove(header::LOCATION);
    set(r.headers_mut(), "hx-redirect", &to);
    r
}

fn set(h: &mut HeaderMap, name: &'static str, value: &str) {
    if let Ok(v) = HeaderValue::from_str(value) {
        h.insert(name, v);
    }
}

fn copy_headers(from: &HeaderMap, to: &mut HeaderMap) {
    for (k, v) in from {
        if k != header::CONTENT_LENGTH && k != header::CONTENT_TYPE {
            to.insert(k.clone(), v.clone());
        }
    }
}

fn html_response(
    from: &HeaderMap,
    status: StatusCode,
    body: String,
    extra: &[(&'static str, String)],
) -> Response {
    let mut r = (status, axum::response::Html(body)).into_response();
    copy_headers(from, r.headers_mut());
    for (k, v) in extra {
        set(r.headers_mut(), k, v);
    }
    r
}

fn failure_words(status: StatusCode) -> String {
    format!(
        "That did not go through (HTTP {}). Reload the page and try again.",
        status.as_u16()
    )
}

fn failed(r: Response) -> Response {
    notice(r.headers(), &failure_words(r.status()))
}

/// A refusal as a notice at the top of the section the request updates.
fn notice(from: &HeaderMap, text: &str) -> Response {
    let body = format!(
        "<p class=\"banner live-notice\" data-notice role=\"alert\">{}</p>",
        escape(text)
    );
    html_response(
        from,
        StatusCode::OK,
        body,
        &[("hx-reswap", "afterbegin".to_owned())],
    )
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Cutting a section from a page
// ---------------------------------------------------------------------------

/// Elements with no end tag.
const VOID: [&str; 8] = ["input", "br", "img", "hr", "meta", "link", "source", "wbr"];

/// Whether `s` begins with `pat` (a tag's `<name` or `</name`) followed by
/// the end of that name.
fn tag_at(s: &str, pat: &str) -> bool {
    s.len() > pat.len()
        && s.as_bytes()[..pat.len()].eq_ignore_ascii_case(pat.as_bytes())
        && matches!(
            s.as_bytes()[pat.len()],
            b'>' | b' ' | b'\n' | b'\t' | b'\r' | b'/'
        )
}

/// The element whose start tag's `<` is at `lt`, through its end tag.
/// askama escapes `<` in every value it writes, so the only tags in a page
/// are the templates' own.
fn element_at(html: &str, lt: usize) -> Option<Range<usize>> {
    let rest = html.get(lt + 1..)?;
    let len = rest
        .find(|c: char| !c.is_ascii_alphanumeric())
        .unwrap_or(rest.len());
    let name = rest.get(..len).filter(|n| !n.is_empty())?;
    let open_end = lt + html[lt..].find('>')? + 1;
    if VOID.iter().any(|v| v.eq_ignore_ascii_case(name)) || html[..open_end].ends_with("/>") {
        return Some(lt..open_end);
    }
    let open = format!("<{name}");
    let close = format!("</{name}");
    let mut depth = 1usize;
    let mut i = open_end;
    loop {
        let next = i + html[i..].find('<')?;
        let s = &html[next..];
        if tag_at(s, &close) {
            let end = next + s.find('>')? + 1;
            depth -= 1;
            if depth == 0 {
                return Some(lt..end);
            }
            i = end;
        } else {
            if tag_at(s, &open) {
                depth += 1;
            }
            i = next + 1;
        }
    }
}

/// The `<` of the start tag that holds the attribute text at `at`.
fn tag_start(html: &str, at: usize) -> Option<usize> {
    let lt = html[..at].rfind('<')?;
    (!html[lt..at].contains('>')).then_some(lt)
}

/// The element with `id="{id}"`.
fn by_id(html: &str, id: &str) -> Option<Range<usize>> {
    let pat = format!(" id=\"{id}\"");
    let mut from = 0;
    while let Some(i) = html[from..].find(&pat) {
        let at = from + i;
        if let Some(lt) = tag_start(html, at) {
            return element_at(html, lt);
        }
        from = at + pat.len();
    }
    None
}

/// Every element carrying the bare attribute `attr`, outermost first.
fn with_attr(html: &str, attr: &str) -> Vec<Range<usize>> {
    let pat = format!(" {attr}");
    let mut out: Vec<Range<usize>> = Vec::new();
    let mut from = 0;
    while let Some(i) = html[from..].find(&pat) {
        let at = from + i;
        from = at + pat.len();
        let ends = html
            .as_bytes()
            .get(at + pat.len())
            .is_some_and(|b| matches!(b, b'>' | b' ' | b'=' | b'/' | b'\n'));
        if !ends {
            continue;
        }
        let Some(r) = tag_start(html, at).and_then(|lt| element_at(html, lt)) else {
            continue;
        };
        if !out.iter().any(|o| o.start <= r.start && r.end <= o.end) {
            out.push(r);
        }
    }
    out
}

fn overlaps(a: &Range<usize>, b: &Range<usize>) -> bool {
    a.start < b.end && b.start < a.end
}

/// The element `target` names, with the page's notices outside it moved to
/// its top and the page's `data-oob` parts outside it as `hx-swap-oob`.
fn fragment(page: &str, target: &str) -> Option<String> {
    let t = by_id(page, target)?;
    let mut cut = page[t.clone()].to_owned();
    let notices: String = with_attr(page, "data-notice")
        .into_iter()
        .filter(|r| !overlaps(r, &t))
        .map(|r| &page[r])
        .collect();
    if !notices.is_empty() {
        let at = cut.find('>')? + 1;
        cut.insert_str(at, &notices);
    }
    for r in with_attr(page, "data-oob") {
        if overlaps(&r, &t) {
            continue;
        }
        let part = &page[r];
        let open = &part[..part.find('>').unwrap_or(part.len())];
        if !open.contains(" id=\"") {
            continue;
        }
        let name_end = 1 + part[1..]
            .find(|c: char| !c.is_ascii_alphanumeric())
            .unwrap_or(part.len() - 1);
        cut.push_str(&part[..name_end]);
        cut.push_str(" hx-swap-oob=\"true\"");
        cut.push_str(&part[name_end..]);
    }
    Some(cut)
}

#[cfg(test)]
mod tests;
