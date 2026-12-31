//! Another app's record as text and links: an article, a publication, a
//! gallery, a photo, a livestream or a profile link, from the version cairn
//! captured.
//!
//! The record is anyone's to write, so everything in it is hostile. Each
//! value is read by name and type, cut to a length, escaped by its template
//! and isolated from the text around it. A URL is a link only when it is
//! `http` or `https` and names no user or password ([`web_link`]); any other
//! is text. No image, script or frame is drawn, and nothing named in a
//! record is fetched.
//!
//! Public records only: [`card`] knows no kryphocron or Umbrae collection.

use serde_json::Value;

/// The longest text of a line, in characters.
const LINE_MAX: usize = 1000;
/// The longest body text, in characters.
const BODY_MAX: usize = 5000;
/// The most tags shown.
const TAGS_MAX: usize = 20;

const DOCUMENT: &str = "site.standard.document";
const PUBLICATION: &str = "site.standard.publication";
const GALLERY: &str = "social.grain.gallery";
const PHOTO: &str = "social.grain.photo";
const LIVESTREAM: &str = "place.stream.livestream";
const PROFILE_LINK: &str = "app.bsky.actor.link";

/// One named line of a card.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Line {
    /// Its name.
    pub name: &'static str,
    /// Its text.
    pub text: String,
    /// An outside link, or empty.
    pub href: String,
    /// A subject screen, or empty.
    pub subject: String,
    /// The text is a time, shown in the reader's zone.
    pub time: bool,
}

/// A record as its card shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppRecord {
    /// What it is ("Article").
    pub kind: &'static str,
    /// Its title, or empty.
    pub title: String,
    /// What to be careful about.
    pub warnings: Vec<&'static str>,
    /// Its lines.
    pub lines: Vec<Line>,
    /// Its plain text, or empty.
    pub body: String,
    /// What the card leaves out, or empty.
    pub note: &'static str,
}

/// Whether an AppView makes a view of `collection`
/// (`getAtmosphereRecordView`).
#[must_use]
pub fn has_view(collection: &str) -> bool {
    [DOCUMENT, PUBLICATION, GALLERY, LIVESTREAM].contains(&collection)
}

/// `s` cut to `max` characters.
fn cut(s: &str, max: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= max {
        return s.to_owned();
    }
    format!("{}…", s.chars().take(max).collect::<String>())
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// `s` as a link: an `http` or `https` URL with no user or password, else
/// empty.
#[must_use]
pub fn web_link(s: &str) -> String {
    match url::Url::parse(s) {
        Ok(u)
            if matches!(u.scheme(), "http" | "https")
                && u.username().is_empty()
                && u.password().is_none() =>
        {
            u.to_string()
        }
        _ => String::new(),
    }
}

/// What to be careful about in the URL `s`.
#[must_use]
pub fn url_warnings(s: &str) -> Vec<&'static str> {
    let Some(u) = url::Url::parse(s)
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https"))
    else {
        return vec!["No usable web address."];
    };
    let mut out = Vec::new();
    if u.scheme() == "http" {
        out.push("Not encrypted (http).");
    }
    if !u.username().is_empty() || u.password().is_some() {
        out.push(
            "The address holds a user name or password, so it isn't a link here. Check the host.",
        );
    }
    if u.host_str()
        .is_some_and(|h| h.split('.').any(|p| p.starts_with("xn--")))
    {
        out.push("The host has letters outside plain Latin, which can imitate another name.");
    }
    out
}

/// The address of a document: its site's, then its path as it is written, so
/// a path can't change the host.
fn document_url(site: &str, path: Option<&Value>) -> Option<String> {
    let base = url::Url::parse(site)
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .filter(|u| u.query().is_none() && u.fragment().is_none())?;
    let Some(path) = path else {
        return Some(base.to_string());
    };
    let path = path.as_str().filter(|p| p.starts_with('/'))?;
    Some(format!("{}{path}", base.as_str().trim_end_matches('/')))
}

/// Builds a card's lines from its record.
struct Lines<'a> {
    v: &'a Value,
    out: Vec<Line>,
}

impl Lines<'_> {
    fn put(&mut self, name: &'static str, s: &str) {
        if !s.trim().is_empty() {
            self.out.push(Line {
                name,
                text: cut(s, LINE_MAX),
                ..Line::default()
            });
        }
    }

    fn field(&mut self, name: &'static str, key: &str) {
        let s = text(self.v, key).to_owned();
        self.put(name, &s);
    }

    fn time(&mut self, name: &'static str, key: &str) {
        let s = text(self.v, key);
        let long = super::preview::long_time(s);
        let is_time = !long.is_empty();
        self.put(name, if is_time { &long } else { s });
        if let Some(l) = self.out.last_mut().filter(|l| l.name == name) {
            l.time = is_time;
        }
    }

    fn url(&mut self, name: &'static str, s: &str) {
        // The address as it opens: written raw, a direction mark in it could
        // draw it as another.
        let href = web_link(s);
        self.put(name, if href.is_empty() { s } else { &href });
        if let Some(l) = self.out.last_mut().filter(|l| l.name == name) {
            l.href = href;
        }
    }

    /// A record this one names, linking to its subject screen, which decides
    /// what the member may read.
    fn record(&mut self, name: &'static str, uri: &str) {
        self.put(name, uri);
        if let Some(l) = self.out.last_mut().filter(|l| l.name == name) {
            l.subject = super::subject::parse_subject(uri)
                .map(|s| super::nav::subject_link(&s))
                .unwrap_or_default();
        }
    }

    fn tags(&mut self) {
        let tags: Vec<String> = self
            .v
            .get("tags")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .take(TAGS_MAX)
            .map(|t| cut(t, 100))
            .collect();
        self.put("Tags", &tags.join(", "));
    }
}

/// `v`, a record of `collection`, as a card; `None` for a collection with
/// none.
#[must_use]
pub fn card(collection: &str, v: &Value) -> Option<AppRecord> {
    let mut l = Lines { v, out: Vec::new() };
    let mut c = AppRecord {
        title: cut(text(v, "title"), 300),
        ..AppRecord::default()
    };
    match collection {
        DOCUMENT => {
            c.kind = "Article";
            l.field("About", "description");
            l.time("Published", "publishedAt");
            l.time("Updated", "updatedAt");
            let site = text(v, "site");
            if site.starts_with("at://") {
                l.record("Publication", site);
            } else {
                l.url("Site", site);
            }
            if let Some(u) = document_url(site, v.get("path")) {
                l.url("Address", &u);
            } else {
                l.field("Path", "path");
            }
            l.record(
                "Its post",
                v["bskyPostRef"]["uri"].as_str().unwrap_or_default(),
            );
            l.tags();
            c.body = cut(text(v, "textContent"), BODY_MAX);
            if c.body.is_empty() {
                c.note = "The record holds no plain text of the article.";
            }
        }
        PUBLICATION => {
            c.kind = "Publication";
            c.title = cut(text(v, "name"), 300);
            l.field("About", "description");
            l.url("Address", text(v, "url"));
        }
        GALLERY => {
            c.kind = "Gallery";
            l.field("About", "description");
            l.time("Created", "createdAt");
            c.note = "A gallery's photos are records of their own.";
        }
        PHOTO => {
            c.kind = "Photo";
            c.title = String::new();
            l.field("Alt text", "alt");
            if let (Some(w), Some(h)) = (
                v["aspectRatio"]["width"].as_u64(),
                v["aspectRatio"]["height"].as_u64(),
            ) {
                l.put("Shape", &format!("{w} by {h}"));
            }
            l.time("Created", "createdAt");
            c.note = "The photo itself isn't shown here.";
        }
        LIVESTREAM => {
            c.kind = "Livestream";
            l.time("Created", "createdAt");
            l.time("Last seen", "lastSeenAt");
            l.time("Ended", "endedAt");
            l.url("Address", text(v, "canonicalUrl"));
            l.url("Server", text(v, "url"));
            l.field("Made with", "agent");
            l.record("Its post", v["post"]["uri"].as_str().unwrap_or_default());
            l.tags();
            c.note = "These times are the streamer's own. They don't prove the stream is live.";
        }
        PROFILE_LINK => {
            c.kind = "Profile link";
            let u = text(v, "url");
            c.warnings = url_warnings(u);
            l.url("Address", u);
            if let Some(h) = url::Url::parse(u)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
            {
                l.put("Host", &h);
            }
            l.time("Created", "createdAt");
        }
        _ => return None,
    }
    c.lines = l.out;
    Some(c)
}

/// What an AppView adds to a record of `collection` in its view `v`: the
/// addresses it worked out, and a gallery's alt texts. Empty when the view
/// is not one of that collection.
#[must_use]
pub fn view_lines(collection: &str, v: &Value) -> Vec<Line> {
    let mut l = Lines { v, out: Vec::new() };
    let kind = match collection {
        DOCUMENT => "viewArticle",
        PUBLICATION => "viewArticlePublication",
        GALLERY => "viewGallery",
        LIVESTREAM => "viewLivestream",
        _ => return Vec::new(),
    };
    if v["$type"].as_str() != Some(&format!("app.bsky.embed.external#{kind}")) {
        return Vec::new();
    }
    l.url("Address", text(v, "uri"));
    if collection == DOCUMENT {
        l.put(
            "Publisher",
            v["publisher"]["title"].as_str().unwrap_or_default(),
        );
        l.url(
            "Publisher's address",
            v["publisher"]["uri"].as_str().unwrap_or_default(),
        );
    }
    if collection == GALLERY {
        let items = v["items"].as_array().map(Vec::as_slice).unwrap_or_default();
        l.put(
            "Photos",
            &format!("{} (the AppView gives at most 10)", items.len()),
        );
        for i in items.iter().take(10) {
            l.put("A photo's alt text", text(i, "alt"));
        }
    }
    l.out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_link_is_plain_http_without_a_user() {
        assert_eq!(web_link("https://a.example/x"), "https://a.example/x");
        for s in [
            "javascript:alert(1)",
            "data:text/html,x",
            "https://bank.example@evil.example/",
            "//evil.example",
            "",
        ] {
            assert_eq!(web_link(s), "", "{s}");
        }
    }

    #[test]
    fn a_profile_links_address_is_warned_about() {
        let of = |url: &str| card(PROFILE_LINK, &json!({"title": "T", "url": url})).unwrap();
        assert!(of("https://a.example/").warnings.is_empty());
        assert_eq!(of("http://a.example/").warnings.len(), 1);
        assert_eq!(of("https://bank.example@evil.example/").warnings.len(), 1);
        assert_eq!(of("https://xn--80ak6aa92e.example/").warnings.len(), 1);
        let bad = of("javascript:alert(1)");
        assert_eq!(bad.warnings, ["No usable web address."]);
        assert_eq!(bad.lines[0].text, "javascript:alert(1)");
        assert_eq!(bad.lines[0].href, "");
    }

    #[test]
    fn an_articles_path_never_changes_its_host() {
        let of = |site: &str, path: Value| {
            let v = json!({"title": "T", "site": site, "path": path});
            card(DOCUMENT, &v)
                .unwrap()
                .lines
                .into_iter()
                .find(|l| l.name == "Address")
                .map(|l| l.href)
        };
        assert_eq!(
            of("https://a.example/blog/", json!("//evil.example/x")).as_deref(),
            Some("https://a.example/blog//evil.example/x")
        );
        assert_eq!(of("https://a.example", json!("@evil.example")), None);
        assert_eq!(of("https://a.example", json!(4)), None);
    }

    #[test]
    fn malformed_records_still_make_a_card() {
        for c in [
            DOCUMENT,
            PUBLICATION,
            GALLERY,
            PHOTO,
            LIVESTREAM,
            PROFILE_LINK,
        ] {
            for v in [
                json!({}),
                json!({"title": 1, "tags": "x", "post": [], "aspectRatio": "x"}),
                json!("text"),
            ] {
                assert!(card(c, &v).is_some(), "{c}");
            }
        }
        assert!(card("app.bsky.feed.post", &json!({})).is_none());
        assert!(card("tools.kryphocron.feed.postPrivate", &json!({})).is_none());
    }

    #[test]
    fn a_view_of_another_kind_adds_nothing() {
        let v = json!({"$type": "app.bsky.embed.external#viewGallery", "uri": "https://a.example/",
                       "items": [{"alt": "a cat", "thumbnail": "https://cdn.example/t"}]});
        assert!(view_lines(DOCUMENT, &v).is_empty());
        let lines = view_lines(GALLERY, &v);
        assert!(lines.iter().any(|l| l.text == "a cat"));
        assert!(!format!("{lines:?}").contains("cdn.example"));
    }
}
