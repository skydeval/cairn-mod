//! The look of the UI, a member's own: light, dark or the device's choice,
//! a colour scheme and a font. Ported from Aurora Locus's appearance page
//! (MIT OR Apache-2.0, as cairn); it is now the Look section of the
//! Preferences screen ([`super::prefs`]).
//!
//! - **Kept per device**, in the [`COOKIE`] cookie (`HttpOnly; Secure;
//!   SameSite=Lax; Path=/ui`, a year), as `<mode>.<scheme>.<font>`; no
//!   member column. Every read checks each name against the choices below,
//!   and an unknown one is the default ([`Theme::from_cookie`]).
//! - **Written on `<html>`** as three classes ([`Theme::class`]), so the page
//!   draws in its colours and font from the first paint, with no script and
//!   no inline style. [`scope`] reads the cookie once per `/ui` request, and
//!   `base.html` asks [`html_class`] for it; no screen passes it along.
//! - **Routes:** `POST` [`LOOK_PATH`] (signed in, any role, with the
//!   session's CSRF token) saves the Look section and goes back to it. The
//!   old screen's path, [`APPEARANCE_PATH`], answers a `GET` with a `308` to
//!   the Preferences screen ([`moved`]) and still takes the old form's
//!   `POST`, which lands there too.

use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};

use super::{UiState, csrf_field, csrf_refusal, no_store, page, see_other, signed_in};

/// The old Appearance screen's path: a `GET` is redirected to the
/// Preferences screen; a `POST` saves, as [`LOOK_PATH`] does.
pub const APPEARANCE_PATH: &str = "/ui/appearance";
/// Where the Preferences screen's Look section posts.
pub const LOOK_PATH: &str = "/ui/preferences/look";
/// Where a save of the look lands: the Look section, saved.
pub const SAVED_PATH: &str = "/ui/preferences?saved=look#look";
/// The cookie that keeps the choice.
pub const COOKIE: &str = "cairn_theme";
/// The cookie's lifetime: a year.
pub const MAX_AGE_SECS: i64 = 365 * 24 * 3600;

/// Light or dark.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Mode {
    /// Follow the device.
    #[default]
    System,
    /// Light.
    Light,
    /// Dark.
    Dark,
}

impl Mode {
    /// Every mode, in the screen's order.
    pub const ALL: [Self; 3] = [Self::System, Self::Light, Self::Dark];

    /// The name in the class and the cookie.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    /// The screen's label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::System => "Same as the device",
            Self::Light => "Light",
            Self::Dark => "Dark",
        }
    }

    /// From a name; `None` when unknown.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.as_str() == s)
    }
}

/// The accent of links, buttons and the current page.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Scheme {
    /// Sky, the default.
    #[default]
    Sky,
    /// Violet.
    Violet,
    /// Teal.
    Teal,
    /// Graphite.
    Graphite,
}

impl Scheme {
    /// Every scheme, in the screen's order.
    pub const ALL: [Self; 4] = [Self::Sky, Self::Violet, Self::Teal, Self::Graphite];

    /// The name in the class and the cookie.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sky => "sky",
            Self::Violet => "violet",
            Self::Teal => "teal",
            Self::Graphite => "graphite",
        }
    }

    /// The screen's label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Sky => "Sky (the default)",
            Self::Violet => "Violet",
            Self::Teal => "Teal",
            Self::Graphite => "Graphite",
        }
    }

    /// From a name; `None` when unknown.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.as_str() == s)
    }
}

/// One face for text and one for code, bundled, or the device's own.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Font {
    /// Atkinson Hyperlegible, with JetBrains Mono for code.
    #[default]
    Hyperlegible,
    /// The device's fonts.
    System,
    /// IBM Plex Sans, with IBM Plex Mono for code.
    Plex,
}

impl Font {
    /// Every font, in the screen's order.
    pub const ALL: [Self; 3] = [Self::Hyperlegible, Self::System, Self::Plex];

    /// The name in the class and the cookie.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hyperlegible => "hyperlegible",
            Self::System => "system",
            Self::Plex => "plex",
        }
    }

    /// The screen's label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Hyperlegible => "Atkinson Hyperlegible (the default)",
            Self::System => "Your device's fonts, for text and code",
            Self::Plex => "IBM Plex",
        }
    }

    /// From a name; `None` when unknown.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.as_str() == s)
    }
}

/// One member's choice, on one device.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Theme {
    /// Light or dark.
    pub mode: Mode,
    /// The colour scheme.
    pub scheme: Scheme,
    /// The font.
    pub font: Font,
}

impl Theme {
    /// From stored names; an unknown one is the default.
    #[must_use]
    pub fn from_stored(mode: &str, scheme: &str, font: &str) -> Self {
        Self {
            mode: Mode::parse(mode).unwrap_or_default(),
            scheme: Scheme::parse(scheme).unwrap_or_default(),
            font: Font::parse(font).unwrap_or_default(),
        }
    }

    /// The classes on `<html>`.
    #[must_use]
    pub fn class(self) -> String {
        format!(
            "mode-{} scheme-{} font-{}",
            self.mode.as_str(),
            self.scheme.as_str(),
            self.font.as_str()
        )
    }

    /// The cookie's value: `<mode>.<scheme>.<font>`.
    #[must_use]
    pub fn cookie_value(self) -> String {
        format!(
            "{}.{}.{}",
            self.mode.as_str(),
            self.scheme.as_str(),
            self.font.as_str()
        )
    }

    /// From a cookie value; anything but three known names is the default,
    /// name by name.
    #[must_use]
    pub fn from_value(v: &str) -> Self {
        let mut parts = v.split('.');
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(m), Some(s), Some(f), None) => Self::from_stored(m, s, f),
            _ => Self::default(),
        }
    }

    /// From the request's [`COOKIE`]; none is the default.
    #[must_use]
    pub fn from_cookie(headers: &HeaderMap) -> Self {
        headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|c| c.trim().split_once('='))
            .find(|(k, _)| *k == COOKIE)
            .map_or_else(Self::default, |(_, v)| Self::from_value(v))
    }

    /// The `Set-Cookie` value that keeps this choice.
    #[must_use]
    pub fn set_cookie(self) -> String {
        format!(
            "{COOKIE}={}; HttpOnly; Secure; SameSite=Lax; Path=/ui; Max-Age={MAX_AGE_SECS}",
            self.cookie_value()
        )
    }
}

tokio::task_local! {
    /// The theme of the request being answered.
    static THEME: Theme;
}

/// The middleware every `/ui` route runs under: the request's theme, read
/// once from its cookie, for [`html_class`].
pub async fn scope(req: Request, next: Next) -> Response {
    let theme = Theme::from_cookie(req.headers());
    THEME.scope(theme, next.run(req)).await
}

/// The classes `base.html` writes on `<html>`: the request's theme, or the
/// default outside a request (a template rendered on its own).
#[must_use]
pub fn html_class() -> String {
    THEME.try_with(|t| *t).unwrap_or_default().class()
}

/// One radio choice.
#[derive(Debug)]
pub struct Choice {
    /// Its name (the field's value).
    pub value: &'static str,
    /// Its label.
    pub label: &'static str,
    /// Whether it is the current one.
    pub checked: bool,
}

/// The Look section's choices, the current ones checked.
#[derive(Debug)]
pub struct Look {
    /// The modes.
    pub modes: Vec<Choice>,
    /// The colour schemes.
    pub schemes: Vec<Choice>,
    /// The fonts.
    pub fonts: Vec<Choice>,
}

impl Look {
    /// The choices, with `t`'s checked.
    #[must_use]
    pub fn of(t: Theme) -> Self {
        Self {
            modes: Mode::ALL
                .iter()
                .map(|m| Choice {
                    value: m.as_str(),
                    label: m.label(),
                    checked: *m == t.mode,
                })
                .collect(),
            schemes: Scheme::ALL
                .iter()
                .map(|m| Choice {
                    value: m.as_str(),
                    label: m.label(),
                    checked: *m == t.scheme,
                })
                .collect(),
            fonts: Font::ALL
                .iter()
                .map(|m| Choice {
                    value: m.as_str(),
                    label: m.label(),
                    checked: *m == t.font,
                })
                .collect(),
        }
    }
}

/// `GET /ui/appearance`: a `308` to the Preferences screen, so an old
/// bookmark still opens it.
pub async fn moved() -> Response {
    no_store(Redirect::permanent(super::prefs::PREFS_PATH).into_response())
}

/// `POST /ui/preferences/look` (and the old `POST /ui/appearance`): `csrf`,
/// `mode`, `scheme`, `font`. Sets the cookie and goes back to the Look
/// section; an unknown name is refused. It touches no other preference.
pub async fn save(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let field = |name: &str| {
        url::form_urlencoded::parse(&body)
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default()
    };
    let (Some(mode), Some(scheme), Some(font)) = (
        Mode::parse(&field("mode")),
        Scheme::parse(&field("scheme")),
        Font::parse(&field("font")),
    ) else {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Unknown appearance choice.",
        ));
    };
    let theme = Theme { mode, scheme, font };
    let mut r = see_other(SAVED_PATH);
    r.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&theme.set_cookie()).expect("a cookie value"),
    );
    no_store(r)
}

#[cfg(test)]
mod tests;
