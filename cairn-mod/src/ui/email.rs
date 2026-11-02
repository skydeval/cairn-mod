//! The email composer's helpers ( and
//! "Placeholder guard", placeholder map, replace-then-render,
//!; C10).
//!
//! - [`render_markdown`]: the composer's markdown to the HTML sent as an
//!   email event's `content`. CommonMark, as the stock UI's `remark`.
//!   **Raw HTML is dropped**, as the stock UI's `remark-html` does (its
//!   sanitizer removes it), not escaped (a cairn choice made at
//!   implementation,  noteN1; is replaced
//!   by the stock UI's behaviour). Link URLs other than relative, `http`,
//!   `https` and `mailto`, and image URLs other than relative, `http` and
//!   `https`, are dropped (the link keeps its text, the image its alt text),
//!   so a `javascript:`, `data:` or `vbscript:` URL never reaches the HTML.
//! - [`fill_placeholders`]: `{{key}}` replaced case-insensitively, as the
//!   stock UI's `compileTemplateContent`; a key not in the map is left as
//!   typed.
//! - [`needs_confirmation`]: the `###.*###` guard of the stock composer.
//! - [`AutomatedEmailValues`]: the automated strike email's placeholder map,
//!   exactly the fixed keys of plus `recordContent` mapped to `""`. No
//!   field can hold a value read from a record.

use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd, html};

#[cfg(test)]
mod tests;

/// The URL schemes a link may use (the stock UI's sanitizer schema).
const LINK_SCHEMES: [&str; 3] = ["http", "https", "mailto"];
/// The URL schemes an image may use.
const IMAGE_SCHEMES: [&str; 2] = ["http", "https"];

/// Whether `url` is relative or uses one of `allowed`. Control characters
/// and whitespace are ignored when reading the scheme, as browsers ignore
/// them (`java\tscript:`), and the scheme is compared case-insensitively.
fn url_allowed(url: &str, allowed: &[&str]) -> bool {
    let cleaned: String = url
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    let end = cleaned.find([':', '/', '?', '#']);
    match end {
        Some(i) if cleaned[i..].starts_with(':') => {
            let scheme = cleaned[..i].to_ascii_lowercase();
            allowed.contains(&scheme.as_str())
        }
        // No scheme: a relative URL.
        _ => true,
    }
}

/// Render the composer's markdown to HTML: CommonMark, raw HTML dropped,
/// unsafe link and image URLs dropped.
pub fn render_markdown(markdown: &str) -> String {
    let mut skip_link = Vec::new();
    let mut skip_image = Vec::new();
    let events = Parser::new_ext(markdown, Options::empty()).filter_map(|e| match e {
        Event::Html(_) | Event::InlineHtml(_) => None,
        Event::Start(Tag::HtmlBlock) | Event::End(TagEnd::HtmlBlock) => None,
        Event::Start(Tag::Link { ref dest_url, .. }) => {
            let ok = url_allowed(dest_url, &LINK_SCHEMES);
            skip_link.push(!ok);
            ok.then_some(e)
        }
        Event::End(TagEnd::Link) => {
            let skipped = skip_link.pop().unwrap_or(false);
            (!skipped).then_some(e)
        }
        Event::Start(Tag::Image { ref dest_url, .. }) => {
            let ok = url_allowed(dest_url, &IMAGE_SCHEMES);
            skip_image.push(!ok);
            ok.then_some(e)
        }
        Event::End(TagEnd::Image) => {
            let skipped = skip_image.pop().unwrap_or(false);
            (!skipped).then_some(e)
        }
        other => Some(other),
    });
    let mut out = String::new();
    html::push_html(&mut out, events);
    out
}

/// Replace every `{{key}}` of `replacements` in `content`, keys matched
/// case-insensitively, in the order given (each key's pass does not
/// re-read its own replacements). A `{{key}}` not in the list stays as
/// typed. Values are inserted literally.
pub fn fill_placeholders<'a>(
    content: &str,
    replacements: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> String {
    let mut text = content.to_owned();
    for (key, value) in replacements {
        let needle = format!("{{{{{}}}}}", key.to_ascii_lowercase());
        // ASCII lowercasing keeps every byte offset, so positions found in
        // the lowered copy are positions in the text.
        let lowered = text.to_ascii_lowercase();
        let mut out = String::with_capacity(text.len());
        let mut from = 0;
        while let Some(i) = lowered[from..].find(&needle) {
            let at = from + i;
            out.push_str(&text[from..at]);
            out.push_str(value);
            from = at + needle.len();
        }
        out.push_str(&text[from..]);
        text = out;
    }
    text
}

/// The stock composer's placeholder guard: some line holds `###`, anything,
/// then `###` again (`/###.*###/m`). Such content must be confirmed before
/// it is sent.
pub fn needs_confirmation(content: &str) -> bool {
    content.lines().any(|line| {
        line.find("###")
            .is_some_and(|i| line[i + 3..].contains("###"))
    })
}

/// The automated strike email's placeholder values. Each comes from
/// configuration, the account or the strike recommendation; none from a
/// record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutomatedEmailValues {
    /// `handle`.
    pub handle: String,
    /// `subjectName`.
    pub subject_name: String,
    /// `isPermanent`.
    pub is_permanent: String,
    /// `strikeCount`.
    pub strike_count: String,
    /// `totalStrikes`.
    pub total_strikes: String,
    /// `previousStrikes`.
    pub previous_strikes: String,
    /// `thresholdCrossed`.
    pub threshold_crossed: String,
    /// `nextThreshold`.
    pub next_threshold: String,
    /// `nextThresholdSuspensionDuration`.
    pub next_threshold_suspension_duration: String,
    /// `suspensionDuration`.
    pub suspension_duration: String,
    /// `suspensionEndDate`.
    pub suspension_end_date: String,
    /// `isFirstSev1ForPolicy`.
    pub is_first_sev1_for_policy: String,
}

/// The keys of the automated email's map, in replacement order:
/// `recordContent` last, always empty.
pub const AUTOMATED_EMAIL_KEYS: [&str; 13] = [
    "handle",
    "subjectName",
    "isPermanent",
    "strikeCount",
    "totalStrikes",
    "previousStrikes",
    "thresholdCrossed",
    "nextThreshold",
    "nextThresholdSuspensionDuration",
    "suspensionDuration",
    "suspensionEndDate",
    "isFirstSev1ForPolicy",
    "recordContent",
];

impl AutomatedEmailValues {
    /// The map, as `(key, value)` pairs in [`AUTOMATED_EMAIL_KEYS`] order;
    /// `recordContent` is `""`, so a `{{recordContent}}` in policy or
    /// severity text is removed.
    pub fn pairs(&self) -> [(&'static str, &str); 13] {
        let k = AUTOMATED_EMAIL_KEYS;
        [
            (k[0], &self.handle),
            (k[1], &self.subject_name),
            (k[2], &self.is_permanent),
            (k[3], &self.strike_count),
            (k[4], &self.total_strikes),
            (k[5], &self.previous_strikes),
            (k[6], &self.threshold_crossed),
            (k[7], &self.next_threshold),
            (k[8], &self.next_threshold_suspension_duration),
            (k[9], &self.suspension_duration),
            (k[10], &self.suspension_end_date),
            (k[11], &self.is_first_sev1_for_policy),
            (k[12], ""),
        ]
    }

    /// Fill `text` with this map.
    pub fn fill(&self, text: &str) -> String {
        fill_placeholders(text, self.pairs())
    }
}

/// per-recipient order: `{{handle}}` replaced first, then rendered.
pub fn fill_handle_and_render(markdown: &str, handle: &str) -> String {
    render_markdown(&fill_placeholders(markdown, [("handle", handle)]))
}
