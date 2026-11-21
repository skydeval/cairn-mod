//! The UI's look and its response headers.
//!
//! - **Stylesheet:** `cairn-mod/static/cairn.css` (Aurora Locus's admin
//!   stylesheet, MIT OR Apache-2.0), compiled in and served at a
//!   content-hashed path, [`css_href`]. Each case layout adds its own small
//!   stylesheet (`cairn-mod/static/work/<layout>.css`), served the same way
//!   ([`work_css_href`]).
//! - **Fonts:** Atkinson Hyperlegible and JetBrains Mono (the default), and
//!   IBM Plex Sans and Mono (a choice on the Appearance screen,
//!   [`super::appearance`]), all SIL Open Font License 1.1, compiled in and
//!   served under [`FONTS_PREFIX`] by their versioned file names, each
//!   licence beside its files.
//! - **Cache:** the stylesheet and the fonts are `immutable` for a year
//!   (their names change with their content), as are the two vendored
//!   scripts ([`super::screens::HTMX_PATH`],
//!   [`super::safelink::COPY_SCRIPT_PATH`]); every page stays `no-store`.
//! - **Headers:** [`security_headers`] gives every `/ui` answer that has no
//!   `Content-Security-Policy` of its own [`CSP`], or [`CSP_SCRIPTS`] when it
//!   is a page that loads a script, plus `X-Frame-Options: DENY`,
//!   `Referrer-Policy: same-origin` and `nosniff`. A media answer keeps its
//!   own sandbox CSP.

use std::sync::LazyLock;

use axum::extract::{Path, Request};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use sha2::Digest;

/// The one stylesheet.
pub const CSS: &str = include_str!("../../static/cairn.css");

static CSS_HREF: LazyLock<String> = LazyLock::new(|| {
    let hash = hex::encode(sha2::Sha256::digest(CSS.as_bytes()));
    format!("/ui/static/cairn-{}.css", &hash[..12])
});

/// The stylesheet's path: its content hash in the name.
#[must_use]
pub fn css_href() -> &'static str {
    CSS_HREF.as_str()
}

/// Where the case layouts' stylesheets are served.
pub const WORK_CSS_PREFIX: &str = "/ui/static/work/";

macro_rules! work_css {
    ($($name:literal),* $(,)?) => {
        /// Each case layout's own stylesheet, by layout name.
        pub static WORK_CSS: &[(&str, &str)] = &[
            $(($name, include_str!(concat!("../../static/work/", $name, ".css")))),*
        ];
    };
}

work_css!(
    "focus", "inbox", "board", "wall", "thread", "stack", "rows", "thumb",
);

static WORK_CSS_HREFS: LazyLock<Vec<(&'static str, String)>> = LazyLock::new(|| {
    WORK_CSS
        .iter()
        .map(|(name, css)| {
            let hash = hex::encode(sha2::Sha256::digest(css.as_bytes()));
            (
                *name,
                format!("{WORK_CSS_PREFIX}{name}-{}.css", &hash[..12]),
            )
        })
        .collect()
});

/// Layout `name`'s stylesheet path, its content hash in the name; `None`
/// for a name with no stylesheet.
#[must_use]
pub fn work_css_href(name: &str) -> Option<&'static str> {
    WORK_CSS_HREFS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, href)| href.as_str())
}

/// `GET /ui/static/work/{file}`: a layout's stylesheet by the name
/// [`work_css_href`] gives it, else `404`.
pub async fn work_css(Path(file): Path<String>) -> Response {
    let found = WORK_CSS
        .iter()
        .zip(WORK_CSS_HREFS.iter())
        .find(|(_, (_, href))| href.strip_prefix(WORK_CSS_PREFIX) == Some(file.as_str()));
    let Some(((_, css), _)) = found else {
        return StatusCode::NOT_FOUND.into_response();
    };
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, IMMUTABLE),
        ],
        *css,
    )
        .into_response()
}

/// Where the fonts and their licences are served.
pub const FONTS_PREFIX: &str = "/ui/static/fonts/";

macro_rules! fonts {
    ($($name:literal),* $(,)?) => {
        /// The bundled font files and their licences, by file name.
        pub static FONTS: &[(&str, &[u8])] = &[
            $(($name, include_bytes!(concat!("../../static/fonts/", $name)))),*
        ];
    };
}

fonts!(
    "atkinson-hyperlegible-1.006-400.woff2",
    "atkinson-hyperlegible-1.006-400-italic.woff2",
    "atkinson-hyperlegible-1.006-700.woff2",
    "jetbrains-mono-2.304-400.woff2",
    "jetbrains-mono-2.304-600.woff2",
    "ibm-plex-sans-1.1.0-400.woff2",
    "ibm-plex-sans-1.1.0-600.woff2",
    "ibm-plex-sans-1.1.0-700.woff2",
    "ibm-plex-mono-2.5.0-400.woff2",
    "ibm-plex-mono-2.5.0-600.woff2",
    "OFL-atkinson-hyperlegible-1.006.txt",
    "OFL-jetbrains-mono-2.304.txt",
    "OFL-ibm-plex-sans-1.1.0.txt",
    "OFL-ibm-plex-mono-2.5.0.txt",
);

/// Every page's `Content-Security-Policy`: nothing from anywhere else, no
/// scripts, no inline anything. `media-src` lets a screen play the media
/// cairn serves itself.
pub const CSP: &str = "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; \
     media-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// A page that loads a script (htmx, the Link safety copy script): [`CSP`]
/// plus scripts and htmx's requests, from this site only.
pub const CSP_SCRIPTS: &str = "default-src 'none'; style-src 'self'; font-src 'self'; \
     img-src 'self'; media-src 'self'; script-src 'self'; connect-src 'self'; \
     form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// An asset's `Cache-Control`: its name changes with its content.
pub const IMMUTABLE: &str = "public, max-age=31536000, immutable";

/// The mark the UI's page renderer leaves on a page that loads a script.
#[derive(Debug, Clone, Copy)]
pub struct Scripted;

/// `GET` [`css_href`].
pub async fn css() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, IMMUTABLE),
        ],
        CSS,
    )
        .into_response()
}

/// `GET /ui/static/fonts/{name}`: a bundled font or licence, else `404`.
pub async fn font(Path(name): Path<String>) -> Response {
    let Some((_, bytes)) = FONTS.iter().find(|(n, _)| *n == name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let kind = if name.ends_with(".woff2") {
        "font/woff2"
    } else {
        "text/plain; charset=utf-8"
    };
    (
        [
            (header::CONTENT_TYPE, kind),
            (header::CACHE_CONTROL, IMMUTABLE),
        ],
        *bytes,
    )
        .into_response()
}

/// The headers every `/ui` answer carries (see the module docs); one that
/// already sets a header keeps its own.
pub async fn security_headers(req: Request, next: Next) -> Response {
    let mut r = next.run(req).await;
    let csp = if r.extensions().get::<Scripted>().is_some() {
        CSP_SCRIPTS
    } else {
        CSP
    };
    let h = r.headers_mut();
    h.entry(header::CONTENT_SECURITY_POLICY)
        .or_insert(HeaderValue::from_static(csp));
    h.entry(header::X_FRAME_OPTIONS)
        .or_insert(HeaderValue::from_static("DENY"));
    // `same-origin`, not `no-referrer`: a form post keeps its Origin.
    h.entry(header::REFERRER_POLICY)
        .or_insert(HeaderValue::from_static("same-origin"));
    h.entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert(HeaderValue::from_static("nosniff"));
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_font_the_stylesheet_names_is_bundled_and_used() {
        assert!(css_href().starts_with("/ui/static/cairn-"));
        assert_eq!(css_href().len(), "/ui/static/cairn-".len() + 12 + 4);
        for url in CSS.split("url(").skip(1) {
            let url = &url[..url.find(')').unwrap()];
            let name = url
                .strip_prefix(FONTS_PREFIX)
                .unwrap_or_else(|| panic!("{url}"));
            assert!(FONTS.iter().any(|(n, _)| *n == name), "{url} isn't served");
        }
        for (name, _) in FONTS.iter().filter(|(n, _)| n.ends_with(".woff2")) {
            assert!(CSS.contains(name), "{name} is bundled but unused");
        }
        // Each family ships its licence.
        for family in [
            "atkinson-hyperlegible-1.006",
            "jetbrains-mono-2.304",
            "ibm-plex-sans-1.1.0",
            "ibm-plex-mono-2.5.0",
        ] {
            let ofl = format!("OFL-{family}.txt");
            assert!(FONTS.iter().any(|(n, _)| *n == ofl), "{ofl}");
        }
    }

    #[test]
    fn the_script_csp_is_the_strict_one_plus_this_sites_scripts() {
        assert_eq!(
            CSP_SCRIPTS.replace(" script-src 'self'; connect-src 'self';", ""),
            CSP
        );
        for part in [
            "default-src 'none'",
            "frame-ancestors 'none'",
            "base-uri 'none'",
            "form-action 'self'",
        ] {
            assert!(CSP.contains(part), "{part}");
        }
        assert!(!CSP.contains("unsafe"));
    }

    #[test]
    fn nothing_hard_codes_a_colour_after_the_tokens() {
        let rules = &CSS[CSS.find("/* Top bar").expect("the token blocks end")..];
        for bad in [
            "#0", "#1", "#2", "#3", "#4", "#5", "#6", "#7", "#8", "#9", "#a", "#b", "#c", "#d",
            "#e", "#f", "rgb(",
        ] {
            for (i, _) in rules.match_indices(bad) {
                let line = rules[..i].rsplit('\n').next().unwrap_or("");
                let next = rules[i..].split('\n').next().unwrap_or("");
                // The sidebar's menu shadow is the one literal the design keeps.
                assert!(
                    next.contains("rgba(0, 0, 0, .35)") || line.contains("box-shadow: 0 8px 24px"),
                    "a colour outside the tokens: {line}{next}"
                );
            }
        }
    }
}
