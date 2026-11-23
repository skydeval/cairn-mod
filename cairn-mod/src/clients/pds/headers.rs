//! Extra headers for a PDS target (`[[enforcement.pds]] headers_file`):
//! what a PDS gated on a header needs on every call cairn sends it.
//!
//! **The file.** UTF-8 text, one `name: value` entry per line. One final
//! line feed is dropped, then each line is parsed as Ozone parses an
//! `OZONE_PDS_HEADERS` entry: the separator is the first `:`, at an index
//! above 0; the name before it and the value after it are trimmed as
//! JavaScript's `trim` trims (so a CRLF line's `\r` goes), and both must be
//! non-empty. So `x-api-key: abc:def` sends `x-api-key` with `abc:def`.
//!
//! **What refuses the start** ([`load`], exit 78): a file that cannot be
//! read, is not mode `0600` and owned by the effective UID, is over
//! [`MAX_FILE_BYTES`], is not UTF-8 or holds no entry; a line Ozone's
//! parser refuses (no `:`, one at index 0, an empty name or value, an empty
//! line); a name that is not an HTTP token or a value that is not a valid
//! header value; a name given twice (case-insensitively); a name cairn sets
//! itself on these calls ([`RESERVED`]); and two targets whose current
//! URLs share an origin when either has a file, since the headers are
//! attached by origin. A refusal names the key, the path, the line number
//! and the reason, never a value.
//!
//! **Where they go.** [`PdsHeaders::apply`] adds a target's headers to a
//! request whose URL has that target's origin (scheme, host and port) and
//! to no other. Every value is marked sensitive, and [`PdsHeaders`]'
//! `Debug` prints the origins and the names only.

use std::collections::HashSet;
use std::path::Path;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use url::{Origin, Url};

use crate::config::EnforcementConfig;

/// The largest headers file read.
pub const MAX_FILE_BYTES: u64 = 64 * 1024;

/// The names cairn sets itself on its PDS calls: the service JWT, the JSON
/// body's type and the framing.
pub const RESERVED: [&str; 6] = [
    "authorization",
    "content-type",
    "content-length",
    "transfer-encoding",
    "host",
    "connection",
];

/// One target's headers.
type Entries = Vec<(HeaderName, HeaderValue)>;

/// Every PDS target's extra headers, by the origin of its current URL.
/// Empty when no target has a file.
#[derive(Clone, Default)]
pub struct PdsHeaders {
    by_origin: std::sync::Arc<Vec<(Origin, Entries)>>,
}

impl std::fmt::Debug for PdsHeaders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut m = f.debug_map();
        for (o, h) in self.by_origin.iter() {
            let names: Vec<&str> = h.iter().map(|(n, _)| n.as_str()).collect();
            m.entry(&o.ascii_serialization(), &names);
        }
        m.finish()
    }
}

impl PdsHeaders {
    /// Headers from `(origin URL, entries)` pairs.
    pub fn new(entries: Vec<(Url, Entries)>) -> Self {
        Self {
            by_origin: std::sync::Arc::new(
                entries.into_iter().map(|(u, h)| (u.origin(), h)).collect(),
            ),
        }
    }

    /// Whether no target has headers.
    pub fn is_empty(&self) -> bool {
        self.by_origin.is_empty()
    }

    /// `base` with the headers of `url`'s origin appended, when a target
    /// has that origin; `base` unchanged otherwise.
    pub fn apply(&self, url: &Url, mut base: HeaderMap) -> HeaderMap {
        let origin = url.origin();
        if let Some((_, h)) = self.by_origin.iter().find(|(o, _)| *o == origin) {
            for (n, v) in h {
                base.append(n.clone(), v.clone());
            }
        }
        base
    }
}

/// Why a headers file refuses the start. Its `Display` never holds a value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{key}: {path}{}: {reason}", .line.map(|n| format!(", line {n}")).unwrap_or_default())]
pub struct HeadersRefused {
    /// The key (`enforcement.pds[i].headers_file`).
    pub key: String,
    /// The file.
    pub path: String,
    /// The line, when one line refused.
    pub line: Option<usize>,
    /// What is wrong.
    pub reason: String,
}

/// Whether JavaScript's `String.prototype.trim` removes `c`: Unicode
/// `White_Space` without U+0085, and U+FEFF.
fn js_space(c: char) -> bool {
    c == '\u{feff}' || (c.is_whitespace() && c != '\u{85}')
}

/// Parse a headers file's text (module docs). The error is a line number
/// (or `None` for the whole file) and a reason naming no value.
///
/// # Errors
///
/// The file's or a line's refusal.
pub fn parse(text: &str) -> Result<Entries, (Option<usize>, String)> {
    let body = text.strip_suffix('\n').unwrap_or(text);
    if body.is_empty() {
        return Err((None, "the file holds no entry".to_owned()));
    }
    let mut out: Entries = Vec::new();
    let mut seen = HashSet::new();
    for (i, line) in body.split('\n').enumerate() {
        let n = i + 1;
        let bad = |why: &str| Err((Some(n), why.to_owned()));
        let Some(at) = line.find(':').filter(|at| *at > 0) else {
            return bad("expected name: value, with a name before the first colon");
        };
        let name = line[..at].trim_matches(js_space);
        let value = line[at + 1..].trim_matches(js_space);
        if name.is_empty() {
            return bad("the name is empty");
        }
        if value.is_empty() {
            return bad("the value is empty");
        }
        let Ok(name) = HeaderName::from_bytes(name.as_bytes()) else {
            return bad("the name is not an HTTP header name");
        };
        let Ok(mut value) = HeaderValue::from_str(value) else {
            return bad("the value is not a valid header value");
        };
        value.set_sensitive(true);
        if RESERVED.contains(&name.as_str()) {
            return Err((
                Some(n),
                format!("{} is set by cairn on these calls", name.as_str()),
            ));
        }
        if !seen.insert(name.clone()) {
            return Err((Some(n), format!("{} is given twice", name.as_str())));
        }
        out.push((name, value));
    }
    Ok(out)
}

/// Read and parse one headers file under the key-file rules.
fn read_file(key: &str, path: &Path) -> Result<Entries, HeadersRefused> {
    use std::os::unix::fs::MetadataExt as _;
    let refuse = |line: Option<usize>, reason: String| HeadersRefused {
        key: key.to_owned(),
        path: path.display().to_string(),
        line,
        reason,
    };
    let meta = std::fs::metadata(path)
        .map_err(|e| refuse(None, format!("cannot be read: {}", e.kind())))?;
    crate::auth::key::check_mode_and_owner(path, meta.mode(), meta.uid(), crate::auth::key::euid())
        .map_err(|e| refuse(None, e.to_string()))?;
    if meta.len() > MAX_FILE_BYTES {
        return Err(refuse(None, "is over 64 KiB".to_owned()));
    }
    let bytes =
        std::fs::read(path).map_err(|e| refuse(None, format!("cannot be read: {}", e.kind())))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
        return Err(refuse(None, "is over 64 KiB".to_owned()));
    }
    let text = String::from_utf8(bytes).map_err(|_| refuse(None, "is not UTF-8".to_owned()))?;
    parse(&text).map_err(|(line, reason)| refuse(line, reason))
}

/// Every PDS target's headers file, read and checked (module docs), at
/// `cairn serve`'s and `cairn admin backfill`'s start.
///
/// # Errors
///
/// The first refusal; the caller exits 78.
pub fn load(e: &EnforcementConfig) -> Result<PdsHeaders, HeadersRefused> {
    let mut entries = Vec::new();
    for (i, (t, file)) in e.pds.iter().zip(e.pds_headers.iter()).enumerate() {
        let Some(path) = file else { continue };
        let key = format!("enforcement.pds[{i}].headers_file");
        let h = read_file(&key, path)?;
        let Ok(url) = Url::parse(t.current.url.as_str()) else {
            continue;
        };
        // No other target may share the origin the headers go to.
        let origin = url.origin();
        let others = e
            .pds
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, o)| o)
            .chain(e.appview.iter());
        for o in others {
            if Url::parse(o.current.url.as_str()).is_ok_and(|u| u.origin() == origin) {
                return Err(HeadersRefused {
                    key,
                    path: path.display().to_string(),
                    line: None,
                    reason: format!(
                        "another enforcement target has the origin {}; headers go by origin",
                        origin.ascii_serialization()
                    ),
                });
            }
        }
        entries.push((url, h));
    }
    Ok(PdsHeaders::new(entries))
}

#[cfg(test)]
mod stub_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_parse_as_ozone_parses_an_entry() {
        let h = parse("x-api-key: abc:def\r\nx-b:  c:d \n").unwrap();
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].0.as_str(), "x-api-key");
        assert_eq!(h[0].1.to_str().unwrap(), "abc:def");
        assert_eq!(h[1].1.to_str().unwrap(), "c:d");
        assert!(h[0].1.is_sensitive());
        // Each refused line is named by its number.
        for (text, line) in [
            ("x-gate", Some(1)),
            (":v", Some(1)),
            ("x-gate:", Some(1)),
            ("a:1\n\nb:2", Some(2)),
            ("a:1\nA:2", Some(2)),
            ("Authorization: x", Some(1)),
            ("content-type: x", Some(1)),
            ("bad name: x", Some(1)),
            ("", None),
            ("\n", None),
        ] {
            assert_eq!(parse(text).unwrap_err().0, line, "{text:?}");
        }
    }

    #[test]
    fn headers_go_to_their_origin_only_and_debug_prints_no_value() {
        let h = PdsHeaders::new(vec![(
            Url::parse("https://pds.example/").unwrap(),
            parse("x-gate: k:1").unwrap(),
        )]);
        let on = h.apply(
            &Url::parse("https://pds.example:443/xrpc/a").unwrap(),
            HeaderMap::new(),
        );
        assert_eq!(on.get("x-gate").unwrap().to_str().unwrap(), "k:1");
        let off = h.apply(
            &Url::parse("https://other.example/xrpc/a").unwrap(),
            HeaderMap::new(),
        );
        assert!(off.get("x-gate").is_none());
        let shown = format!("{h:?} {:?}", on.get("x-gate").unwrap());
        assert!(
            shown.contains("x-gate") && !shown.contains("k:1"),
            "{shown}"
        );
    }
}
