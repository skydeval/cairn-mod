//! Times on the screens: UTC from the server, the reader's own zone in the
//! browser.
//!
//! Screens write a time as `<time datetime="…">` holding plain UTC with
//! "UTC" written ([`html`]). The script at [`SCRIPT_PATH`] rewrites each one
//! in the browser's time zone, names the zone, and keeps the exact UTC time
//! as the tooltip. Without script the UTC stays. The server never learns the
//! reader's zone.
//!
//! Not for whole UTC days (statistics, date filters), exports, email or API
//! answers, nor for text a person wrote: [`html`] reads only cairn's own
//! words. A field typed in UTC says so in its label and carries
//! `data-utc`, and the script shows below it what was typed in the reader's
//! zone.

use axum::http::header;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};

/// Where cairn serves the script.
pub const SCRIPT_PATH: &str = "/ui/static/times-1.js";
/// Its subresource-integrity hash (`screen.html` carries the same string).
pub const SCRIPT_INTEGRITY: &str =
    "sha384-D2S89TzGQeHa4eHIxn8q6ZvYutcZR1daxYwdMDOpBLMfDaDGsDv528V0m9CKt9V2";
/// `cairn-mod/static/times-1.js`.
pub static SCRIPT: &[u8] = include_bytes!("../../static/times-1.js");

/// `GET /ui/static/times-1.js`: versioned, so cacheable.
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

/// The time at the start of `s`: its length there, its `datetime` value and
/// its text. Either RFC 3339 or cairn's `2026-11-03 14:31[:05] UTC`.
fn time_at(s: &str) -> Option<(usize, String, String)> {
    let rest = s.get(11..)?;
    let (len, attr, t, seconds) = match s.as_bytes().get(10)? {
        b'T' => {
            let zone = rest.find(|c: char| !(c.is_ascii_digit() || matches!(c, ':' | '.')))?;
            let zone_len = if rest[zone..].starts_with('Z') { 1 } else { 6 };
            let len = 11 + zone + zone_len;
            let token = s.get(..len)?;
            let t = DateTime::parse_from_rfc3339(token).ok()?;
            (len, token.to_owned(), t.with_timezone(&Utc), true)
        }
        b' ' => {
            let clock = rest.find(" UTC")?;
            let seconds = match clock {
                5 => "",
                8 => rest.get(5..8)?,
                _ => return None,
            };
            let (day, hm) = (s.get(..10)?, rest.get(..5)?);
            let attr = format!("{day}T{hm}{seconds}Z");
            let whole = if seconds.is_empty() { ":00" } else { seconds };
            let t = DateTime::parse_from_rfc3339(&format!("{day}T{hm}{whole}Z")).ok()?;
            (15 + clock, attr, t.with_timezone(&Utc), clock == 8)
        }
        _ => return None,
    };
    // Not the start of a longer word.
    if s[len..].starts_with(|c: char| c.is_alphanumeric()) {
        return None;
    }
    let format = if seconds {
        "%Y-%m-%d %H:%M:%S UTC"
    } else {
        "%Y-%m-%d %H:%M UTC"
    };
    Some((len, attr, t.format(format).to_string()))
}

/// `text`, words cairn wrote, as HTML: escaped, with each time in it (RFC
/// 3339, or `2026-11-03 14:31 UTC`) as a `<time>` showing UTC. Text without
/// one is only escaped.
#[must_use]
pub fn html(text: &str) -> String {
    use super::live::escape;
    let mut out = String::with_capacity(text.len() + 64);
    let (mut from, mut last) = (0, ' ');
    let mut i = 0;
    while let Some(c) = text[i..].chars().next() {
        // Not inside a longer word or number.
        let free = !(last.is_alphanumeric() || matches!(last, '-' | ':' | '.' | '/'));
        if free
            && c.is_ascii_digit()
            && let Some((len, attr, shown)) = time_at(&text[i..])
        {
            out.push_str(&escape(&text[from..i]));
            out.push_str(&format!("<time datetime=\"{attr}\">{shown}</time>"));
            i += len;
            from = i;
            last = 'Z';
        } else {
            i += c.len_utf8();
            last = c;
        }
    }
    out.push_str(&escape(&text[from..]));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_in_cairns_words_become_time_elements() {
        assert_eq!(
            html("suspended until 2026-11-03T14:31:05Z."),
            "suspended until <time datetime=\"2026-11-03T14:31:05Z\">2026-11-03 14:31:05 UTC</time>."
        );
        // An offset is shown in UTC, and the exact value kept.
        assert_eq!(
            html("2026-11-03T23:31:05.120-05:00"),
            "<time datetime=\"2026-11-03T23:31:05.120-05:00\">2026-11-04 04:31:05 UTC</time>"
        );
        assert_eq!(
            html("Updated 2026-11-03 14:31 UTC (2 hours ago)"),
            "Updated <time datetime=\"2026-11-03T14:31Z\">2026-11-03 14:31 UTC</time> (2 hours ago)"
        );
        assert_eq!(
            html("2026-11-03 14:31:05 UTC"),
            "<time datetime=\"2026-11-03T14:31:05Z\">2026-11-03 14:31:05 UTC</time>"
        );
        let two = html("between 2026-01-01T00:00:00.000Z and 2026-01-02T00:00:00.000Z");
        assert_eq!(two.matches("<time ").count(), 2, "{two}");
    }

    #[test]
    fn everything_else_is_only_escaped() {
        for same in [
            "",
            "never",
            "2026-11-03",
            "2026-11-03 to 2026-11-04",
            "2026-11-03 14:31",
            "2026-13-03T14:31:05Z",
            "2026-11-03T14:31:05",
            "2026-11-03T14:31:05Zulu",
            "x2026-11-03T14:31:05Z",
            "2026-11-03T14:31:05+é",
            "12026-11-03 14:31 UTC",
            "é 2026-11-0é",
        ] {
            assert_eq!(html(same), same);
        }
        assert_eq!(html("<b>'&"), "&lt;b&gt;&#x27;&amp;");
    }

    /// The hash is the served file's, and every screen carries it.
    #[test]
    fn the_script_is_the_one_the_page_names() {
        use base64::Engine;
        use sha2::Digest;
        let digest = base64::engine::general_purpose::STANDARD.encode(sha2::Sha384::digest(SCRIPT));
        assert_eq!(format!("sha384-{digest}"), SCRIPT_INTEGRITY);
        let tag =
            format!("<script src=\"{SCRIPT_PATH}\" integrity=\"{SCRIPT_INTEGRITY}\"></script>");
        assert!(include_str!("../../templates/screen.html").contains(&tag));
    }
}
