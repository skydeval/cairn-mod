//! Accounts by handle on every screen.
//!
//! Screens render an account as its DID. On the way out, [`layer`] finds
//! each account DID in a page's text and shows it as `@handle`, the DID kept
//! as the tooltip (`title`), when the handle verifies both ways (the handle
//! names the DID, and the DID's document claims the handle:
//! [`super::who::verified_handle`]). A DID with no verified handle, or with
//! `handle.invalid`, stays the DID. Links and form values are attributes and
//! never change.
//!
//! - **Which DIDs.** A `did:plc` or a `did:web` without a path, in text, not
//!   in an at-URI. A labeler's own identities (each identity's DID, an Umbrae
//!   id, the kryphocron twin's DID) are not accounts and are left as they are;
//!   a `did:web` with a path (an Umbrae id's shape) is never one. Nothing in
//!   `<script>`, `<style>`, `<textarea>` or `<title>`, nor under an element
//!   with [`RAW_ATTR`] (a DID shown on purpose beside its handle). In an
//!   `<option>` the handle is plain text.
//! - **Cache.** [`Names`]: each DID's verified handle (or none) for
//!   [`FRESH`] ([`FRESH_NONE`] when none verified). An older answer is still
//!   shown while it is checked again in the background.
//! - **Waiting.** A page waits at most [`WAIT`] for the DIDs it has never
//!   seen; one not answered by then is shown as the DID and its lookup goes
//!   on in the background, for the next page. At most [`PARALLEL`] lookups
//!   run at once, each bounded by [`LOOKUP_LIMIT`].
//! - **Only by DID.** A lookup resolves the account's DID document and its
//!   handle, nothing else: no labeler id, no record URI leaves cairn. Lookups
//!   run only once `cairn serve` has installed the sign-in flows
//!   ([`super::who::install`]); before that (and in tests) only the cache
//!   answers.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::Request;
use axum::http::header;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use futures_util::future::BoxFuture;
use sqlx::PgPool;
use tokio::sync::Semaphore;

/// How long a verified handle is kept before it is checked again.
pub const FRESH: Duration = Duration::from_secs(30 * 60);
/// How long "no verified handle" is kept before it is checked again.
pub const FRESH_NONE: Duration = Duration::from_secs(5 * 60);
/// The longest a page waits for handles it has never seen.
pub const WAIT: Duration = Duration::from_millis(250);
/// The longest one lookup runs.
pub const LOOKUP_LIMIT: Duration = Duration::from_secs(10);
/// Lookups running at once, at most.
pub const PARALLEL: usize = 8;
/// DIDs kept at most before old answers are dropped.
const MAX: usize = 50_000;
/// The largest page rewritten (the live layer's bound).
const MAX_PAGE: usize = 16 * 1024 * 1024;

/// The attribute that keeps an element's DIDs as DIDs, its descendants'
/// too.
pub const RAW_ATTR: &str = "data-did-raw";

/// The handle Bluesky gives an account whose handle does not verify.
pub const INVALID: &str = "handle.invalid";

/// One DID's verified handle, as a lookup: `None` when none verifies.
pub type Lookup = Arc<dyn Fn(String) -> BoxFuture<'static, Option<String>> + Send + Sync>;

#[derive(Debug, Clone)]
struct Known {
    handle: Option<String>,
    at: Instant,
}

impl Known {
    fn fresh(&self) -> bool {
        let ttl = if self.handle.is_some() {
            FRESH
        } else {
            FRESH_NONE
        };
        self.at.elapsed() < ttl
    }
}

/// The DID → verified handle cache, with the lookups in flight.
#[derive(Debug)]
pub struct Names {
    known: Mutex<HashMap<String, Known>>,
    pending: Mutex<HashSet<String>>,
    permits: Arc<Semaphore>,
}

impl Default for Names {
    fn default() -> Self {
        Self {
            known: Mutex::default(),
            pending: Mutex::default(),
            permits: Arc::new(Semaphore::new(PARALLEL)),
        }
    }
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether `handle` may be shown: not empty, not [`INVALID`].
fn showable(handle: &str) -> bool {
    !handle.is_empty() && !handle.eq_ignore_ascii_case(INVALID)
}

impl Names {
    /// An empty cache.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Keep `handle` as `did`'s verified handle (`None`: none verified). An
    /// empty handle or [`INVALID`] counts as none.
    pub fn note(&self, did: &str, handle: Option<String>) {
        let handle = handle.filter(|h| showable(h));
        let mut known = locked(&self.known);
        if known.len() >= MAX && !known.contains_key(did) {
            known.retain(|_, k| k.fresh());
            if known.len() >= MAX {
                known.clear();
            }
        }
        known.insert(
            did.to_owned(),
            Known {
                handle,
                at: Instant::now(),
            },
        );
    }

    /// The handle shown for `did`, if one is known.
    pub fn shown(&self, did: &str) -> Option<String> {
        locked(&self.known).get(did).and_then(|k| k.handle.clone())
    }

    /// Start looking `did` up unless a lookup is already running; the task,
    /// when one was started.
    fn start(self: &Arc<Self>, did: &str, lookup: &Lookup) -> Option<tokio::task::JoinHandle<()>> {
        if !locked(&self.pending).insert(did.to_owned()) {
            return None;
        }
        let (names, lookup, did) = (Arc::clone(self), Arc::clone(lookup), did.to_owned());
        Some(tokio::spawn(async move {
            let handle = match Arc::clone(&names.permits).acquire_owned().await {
                Ok(_permit) => tokio::time::timeout(LOOKUP_LIMIT, lookup(did.clone()))
                    .await
                    .ok()
                    .flatten(),
                Err(_) => None,
            };
            names.note(&did, handle);
            locked(&names.pending).remove(&did);
        }))
    }

    /// The handles to show for `dids`, by DID (a DID without one is left
    /// out). A DID never seen is looked up through `lookup` and waited for
    /// at most `wait`; one seen before is answered from the cache, and
    /// checked again in the background once stale. Without `lookup`, the
    /// cache alone answers.
    pub async fn lookup(
        self: &Arc<Self>,
        dids: &[String],
        wait: Duration,
        lookup: Option<&Lookup>,
    ) -> HashMap<String, String> {
        if let Some(lookup) = lookup {
            let mut waits = Vec::new();
            for did in dids {
                let seen = locked(&self.known).get(did).map(Known::fresh);
                match seen {
                    Some(true) => {}
                    // Stale: the older answer now, a fresh one later (not
                    // waited for: the task runs on).
                    Some(false) => drop(self.start(did, lookup)),
                    None => waits.extend(self.start(did, lookup)),
                }
            }
            if !waits.is_empty() {
                let _ = tokio::time::timeout(wait, futures_util::future::join_all(waits)).await;
            }
        }
        dids.iter()
            .filter_map(|d| self.shown(d).map(|h| (d.clone(), h)))
            .collect()
    }
}

static NAMES: LazyLock<Arc<Names>> = LazyLock::new(Names::new);
static LOOKUP: OnceLock<Lookup> = OnceLock::new();

/// The UI's cache.
pub fn names() -> &'static Arc<Names> {
    &NAMES
}

/// The lookup through the installed sign-in flows, once installed.
fn installed_lookup() -> Option<&'static Lookup> {
    if let Some(l) = LOOKUP.get() {
        return Some(l);
    }
    let flows = super::who::flows()?.clone();
    Some(LOOKUP.get_or_init(move || -> Lookup {
        Arc::new(move |did: String| {
            let flows = flows.clone();
            Box::pin(async move { super::who::verified_handle(&flows, &did, None).await })
        })
    }))
}

/// Whether `b` may be part of a `did:web` host (`%3A` encodes a port).
fn host_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'%'
}

/// Whether `b` may be part of any DID.
fn did_byte(b: u8) -> bool {
    host_byte(b) || b == b':' || b == b'_'
}

/// The account DID at the start of `s` (which starts with `did:`), if it is
/// one: its length.
fn account_did(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    if let Some(rest) = s.strip_prefix("did:plc:") {
        let n = rest.bytes().take_while(u8::is_ascii_alphanumeric).count();
        let ok = n == 24
            && rest
                .bytes()
                .take(24)
                .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c));
        let end = 8 + n;
        return (ok && b.get(end).is_none_or(|c| !did_byte(*c) || *c == b'.')).then_some(end);
    }
    let rest = s.strip_prefix("did:web:")?;
    let run = rest.bytes().take_while(|c| host_byte(*c)).count();
    // A path (`did:web:host:path`, an Umbrae id's shape) is not an account.
    if b.get(8 + run).is_some_and(|c| *c == b':' || *c == b'_') {
        return None;
    }
    let host = rest[..run].trim_end_matches('.');
    (host.contains('.') && !host.starts_with('.')).then_some(8 + host.len())
}

/// The account DIDs in `text` (one text node): `(start, end)` each.
fn dids_in(text: &str) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(at) = text[from..].find("did:") {
        let start = from + at;
        // Not inside a longer token: an at-URI's DID, `did=…`, `x-did:`.
        let before = text[..start].bytes().next_back();
        let free = before.is_none_or(|c| !(did_byte(c) || c == b'/' || c == b'=' || c == b'@'));
        match account_did(&text[start..]).filter(|_| free) {
            Some(n) => {
                found.push((start, start + n));
                from = start + n;
            }
            None => from = start + 4,
        }
    }
    found
}

/// A tag's name, lowercased, and whether it closes (`</…`).
fn tag_name(tag: &str) -> (bool, String) {
    let t = tag.trim_start_matches('<');
    let (closing, t) = match t.strip_prefix('/') {
        Some(t) => (true, t),
        None => (false, t),
    };
    let name = t
        .bytes()
        .take_while(u8::is_ascii_alphanumeric)
        .map(|c| char::from(c.to_ascii_lowercase()))
        .collect();
    (closing, name)
}

/// Elements whose text is never read.
const RAW_TEXT: [&str; 4] = ["script", "style", "textarea", "title"];

/// Walk `html`'s text nodes, calling `on` with each account DID and whether
/// it is in an `<option>`; its answer replaces the DID, `None` keeps it.
fn walk(html: &str, mut on: impl FnMut(&str, bool) -> Option<String>) -> String {
    let mut out = String::with_capacity(html.len() + html.len() / 8);
    let mut i = 0;
    let mut in_option = false;
    // The element under [`RAW_ATTR`]: its name and nesting depth.
    let mut raw: Option<(String, usize)> = None;
    while i < html.len() {
        let rest = &html[i..];
        if rest.starts_with("<!--") {
            let end = rest.find("-->").map_or(html.len(), |e| i + e + 3);
            out.push_str(&html[i..end]);
            i = end;
            continue;
        }
        if rest.starts_with('<') {
            let end = rest.find('>').map_or(html.len(), |e| i + e + 1);
            let tag = &html[i..end];
            out.push_str(tag);
            i = end;
            let (closing, name) = tag_name(tag);
            if name.is_empty() {
                continue;
            }
            if !closing && RAW_TEXT.contains(&name.as_str()) {
                let close = format!("</{name}");
                let stop = html[i..]
                    .to_ascii_lowercase()
                    .find(&close)
                    .map_or(html.len(), |s| i + s);
                out.push_str(&html[i..stop]);
                i = stop;
                continue;
            }
            match name.as_str() {
                "option" => in_option = !closing,
                "select" | "optgroup" if closing => in_option = false,
                _ => {}
            }
            let self_closing = tag.ends_with("/>");
            let mut leave = false;
            if raw.is_none() {
                if !closing && !self_closing && tag.contains(RAW_ATTR) {
                    raw = Some((name, 1));
                }
            } else if let Some((n, depth)) = raw.as_mut()
                && *n == name
            {
                if closing {
                    *depth -= 1;
                    leave = *depth == 0;
                } else if !self_closing {
                    *depth += 1;
                }
            }
            if leave {
                raw = None;
            }
            continue;
        }
        let next = rest.find('<').map_or(html.len(), |n| i + n);
        let text = &html[i..next];
        if raw.is_some() {
            out.push_str(text);
        } else {
            let mut last = 0;
            for (s, e) in dids_in(text) {
                out.push_str(&text[last..s]);
                match on(&text[s..e], in_option) {
                    Some(r) => out.push_str(&r),
                    None => out.push_str(&text[s..e]),
                }
                last = e;
            }
            out.push_str(&text[last..]);
        }
        i = next;
    }
    out
}

/// The account DIDs `html` shows, each once, in order, without those in
/// `skip`.
pub fn account_dids(html: &str, skip: &HashSet<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut dids = Vec::new();
    walk(html, |did, _| {
        if !skip.contains(did) && seen.insert(did.to_owned()) {
            dids.push(did.to_owned());
        }
        None
    });
    dids
}

/// `s` escaped for HTML text and attribute values.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// `html` with each DID in `names` shown as `@handle`: in a span whose
/// `title` is the DID, or as plain text in an `<option>`.
pub fn rewrite(html: &str, names: &HashMap<String, String>) -> String {
    walk(html, |did, in_option| {
        let handle = escape(names.get(did)?);
        let mut r = String::new();
        if in_option {
            let _ = write!(r, "@{handle}");
        } else {
            let _ = write!(
                r,
                "<span class=\"acct\" title=\"{}\">@{handle}</span>",
                escape(did)
            );
        }
        Some(r)
    })
}

/// An account typed into a form: a handle (with or without `@`) resolved
/// both ways to its DID, `None` when it does not resolve. Anything else (empty,
/// a DID, an at-URI, a word that is not a handle) comes back trimmed, as it
/// is.
pub async fn account_input(flows: &super::Flows, input: &str) -> Option<String> {
    let t = input.trim();
    let bare = t.trim_start_matches('@');
    if t.starts_with("did:")
        || !bare.contains('.')
        || bare.contains(|c: char| c == ':' || c == '/' || c.is_whitespace())
    {
        return Some(t.to_owned());
    }
    flows.account(bare).await.ok().map(|a| a.did)
}

/// A labeler's own identities: each identity's DID, each Umbrae id, and
/// `kryphocron` (the kryphocron twin's DID).
async fn labeler_dids(pool: &PgPool, kryphocron: &str) -> Result<HashSet<String>, sqlx::Error> {
    let mut dids: HashSet<String> = sqlx::query_scalar::<_, String>(
        "SELECT did FROM labeler_identity
         UNION SELECT umbrae_id FROM labeler WHERE umbrae_id IS NOT NULL",
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .collect();
    dids.insert(kryphocron.to_owned());
    Ok(dids)
}

/// The layer on the UI routes (see the module docs): an HTML answer's
/// account DIDs shown by handle. `kryphocron` is the kryphocron twin's DID.
pub async fn layer(pool: PgPool, kryphocron: String, req: Request, next: Next) -> Response {
    let r = next.run(req).await;
    let html = r
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| t.starts_with("text/html"));
    if !html {
        return r;
    }
    let (mut parts, body) = r.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, MAX_PAGE).await else {
        return crate::error::XrpcError::internal().into_response();
    };
    let Ok(page) = std::str::from_utf8(&bytes) else {
        return Response::from_parts(parts, Body::from(bytes));
    };
    if !page.contains("did:") {
        return Response::from_parts(parts, Body::from(bytes));
    }
    let skip = match labeler_dids(&pool, &kryphocron).await {
        Ok(s) => s,
        Err(e) => {
            // Unsure which DIDs are labelers: show every DID as it is.
            tracing::warn!(event = "ui_handles_failed", error = %crate::error::Error::from(e));
            return Response::from_parts(parts, Body::from(bytes));
        }
    };
    let dids = account_dids(page, &skip);
    if dids.is_empty() {
        return Response::from_parts(parts, Body::from(bytes));
    }
    let shown = names().lookup(&dids, WAIT, installed_lookup()).await;
    if shown.is_empty() {
        return Response::from_parts(parts, Body::from(bytes));
    }
    let out = rewrite(page, &shown);
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: &str = "did:plc:handlealicezaaaaaaaaaaaa";
    const NOBODY: &str = "did:plc:handlenobodyzaaaaaaaaaaa";
    const LIAR: &str = "did:plc:handleinvalidzaaaaaaaaaa";
    const SLOW: &str = "did:plc:handleslowzaaaaaaaaaaaaa";

    /// Known handle, unknown DID, an invalid handle and a lookup that never
    /// answers in time: the handle, the DID, the DID and the DID, and the
    /// page does not wait past [`WAIT`].
    #[tokio::test]
    async fn the_helper_shows_only_verified_handles_and_never_stalls() {
        for d in [ALICE, NOBODY, LIAR, SLOW] {
            assert_eq!(account_did(d), Some(d.len()), "{d}");
        }
        let names = Names::new();
        let lookup: Lookup = Arc::new(|did: String| {
            Box::pin(async move {
                match did.as_str() {
                    ALICE => Some("alice.test".to_owned()),
                    LIAR => Some(INVALID.to_owned()),
                    SLOW => {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        Some("slow.test".to_owned())
                    }
                    _ => None,
                }
            })
        });
        let dids: Vec<String> = [ALICE, NOBODY, LIAR, SLOW].map(str::to_owned).into();
        let started = Instant::now();
        let shown = names
            .lookup(&dids, Duration::from_millis(200), Some(&lookup))
            .await;
        assert!(started.elapsed() < Duration::from_secs(5), "it waited");
        assert_eq!(
            shown,
            HashMap::from([(ALICE.to_owned(), "alice.test".to_owned())])
        );
        let page = format!("<p>{ALICE} {NOBODY} {LIAR} {SLOW}</p>");
        assert_eq!(
            rewrite(&page, &shown),
            format!(
                "<p><span class=\"acct\" title=\"{ALICE}\">@alice.test</span> {NOBODY} {LIAR} {SLOW}</p>"
            )
        );
        // Answered from the cache now, without a lookup.
        let again = names.lookup(&dids, Duration::ZERO, None).await;
        assert_eq!(again, shown);
        // The slow lookup is still running: not started twice.
        assert!(names.start(SLOW, &lookup).is_none());
    }

    /// Attributes, at-URIs, Umbrae ids, raw text, [`RAW_ATTR`] and options.
    #[test]
    fn only_account_dids_in_text_change() {
        let umbrae = "did:web:cairn.example:labeler:abc";
        let page = format!(
            "<a href=\"/ui/subject?did={ALICE}\" title=\"{ALICE}\">{ALICE}</a>\
             <p>at://{ALICE}/app.bsky.feed.post/1 {umbrae} did=did:web:x.example</p>\
             <textarea name=\"m\">{ALICE}</textarea><span class=\"d\" {RAW_ATTR}><code>{ALICE}</code></span>\
             <select><option value=\"{ALICE}\">{ALICE}</option></select><p>did:web:bob.example.</p>"
        );
        assert_eq!(
            account_dids(&page, &HashSet::new()),
            [ALICE, "did:web:bob.example"]
        );
        assert_eq!(
            account_dids(&page, &HashSet::from([ALICE.to_owned()])),
            ["did:web:bob.example"]
        );
        let shown = HashMap::from([
            (ALICE.to_owned(), "alice.test".to_owned()),
            ("did:web:bob.example".to_owned(), "bob.example".to_owned()),
        ]);
        let out = rewrite(&page, &shown);
        assert!(out.starts_with(&format!(
            "<a href=\"/ui/subject?did={ALICE}\" title=\"{ALICE}\"><span class=\"acct\" title=\"{ALICE}\">@alice.test</span></a>"
        )));
        assert!(out.contains(&format!("at://{ALICE}/app.bsky.feed.post/1 {umbrae}")));
        assert!(out.contains(&format!("<textarea name=\"m\">{ALICE}</textarea>")));
        assert!(out.contains(&format!("<code>{ALICE}</code></span>")));
        assert!(out.contains(&format!("<option value=\"{ALICE}\">@alice.test</option>")));
        assert!(out.contains("@bob.example</span>.</p>"));
    }
}
