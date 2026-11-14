//! Label values: the configured `labelValueDefinitions`, their
//! default, the operator's `[labels] definitions_file`, and the check on a
//! label event's values.
//!
//! The default set mirrors the cairn reasons as lowercase-hyphenated
//! identifiers (`antiblack-harassment`, `transphobia`, …) plus `parody`.
//! The design does not give their severity, blurs or default setting; the
//! defaults here are `alert` / `content` / `warn` for the reason values and
//! `inform` / `none` / `warn` for `parody` (an informational label), none
//! adult-only, with an English locale.
//!
//! **The definitions file** (`[labels] definitions_file`, TOML), one entry
//! per value in Bluesky's `labelValueDefinition` shape:
//!
//! ```toml
//! [[values]]
//! identifier = "spam"
//! severity = "alert"        # inform | alert | none
//! blurs = "none"            # content | media | none
//! default_setting = "warn"  # ignore | warn | hide; default warn
//! adult_only = false        # default false
//! locales = [{ lang = "en", name = "Spam", description = "Unwanted posts" }]
//! ```
//!
//! **A label event** ([`LabelValues::check_event`]) creates only configured
//! values and `!`-prefixed system values, and never `!takedown` or
//! `!suspend` (created or negated): those are `400 UseTakedownEvent`, a
//! stated divergence from Ozone, so every takedown is captured first
//! and every negation follows the reversal order. Negated values are not
//! checked against the configured set, so a value removed from the
//! configuration can still be negated.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::reasons::{CAIRN_REASONS, Locale};
use crate::error::XrpcError;

/// The system takedown value.
pub const TAKEDOWN: &str = "!takedown";
/// The system suspension value.
pub const SUSPEND: &str = "!suspend";

/// `severity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// `inform`.
    Inform,
    /// `alert`.
    Alert,
    /// `none`.
    None,
}

/// `blurs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Blurs {
    /// `content`.
    Content,
    /// `media`.
    Media,
    /// `none`.
    None,
}

/// `defaultSetting`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DefaultSetting {
    /// `ignore`.
    Ignore,
    /// `warn`.
    #[default]
    Warn,
    /// `hide`.
    Hide,
}

/// One label value definition.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabelDefinition {
    /// The value: lowercase ASCII letters and `-`, at most 100 bytes.
    pub identifier: String,
    /// How a client presents it.
    pub severity: Severity,
    /// What a client blurs.
    pub blurs: Blurs,
    /// The client default.
    #[serde(default)]
    pub default_setting: DefaultSetting,
    /// Whether only adults may opt in.
    #[serde(default)]
    pub adult_only: bool,
    /// Its names (each needs a description in the service record).
    #[serde(default)]
    pub locales: Vec<Locale>,
}

/// The configured label values.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabelValues {
    /// The definitions.
    #[serde(default)]
    pub values: Vec<LabelDefinition>,
}

/// A definitions file that cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum LabelFileError {
    /// The file could not be read.
    #[error("cannot read the label definitions file: {}", .0.kind())]
    Io(#[from] std::io::Error),
    /// The file is not a definitions list.
    #[error("the label definitions file is not a definitions list: {0}")]
    Parse(String),
}

/// `reasonAntiblackHarassment` → `antiblack-harassment`.
pub fn identifier_for_reason(name: &str) -> String {
    let stem = name.strip_prefix("reason").unwrap_or(name);
    let mut out = String::new();
    for (i, c) in stem.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('-');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// Whether `v` is a well-formed configured identifier.
pub fn well_formed_identifier(v: &str) -> bool {
    !v.is_empty() && v.len() <= 100 && v.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
}

/// Whether `v` is a system value: `!` and a well-formed identifier.
pub fn is_system_value(v: &str) -> bool {
    v.strip_prefix('!').is_some_and(well_formed_identifier)
}

fn use_takedown_event() -> XrpcError {
    XrpcError::bad_request(
        "UseTakedownEvent",
        "!takedown and !suspend are applied by a takedown and lifted by a reversal",
    )
}

impl LabelValues {
    /// The default set.
    pub fn default_set() -> Self {
        let mut values: Vec<LabelDefinition> = CAIRN_REASONS
            .iter()
            .map(|(name, _, display, description)| LabelDefinition {
                identifier: identifier_for_reason(name),
                severity: Severity::Alert,
                blurs: Blurs::Content,
                default_setting: DefaultSetting::Warn,
                adult_only: false,
                locales: vec![Locale {
                    lang: "en".to_owned(),
                    name: (*display).to_owned(),
                    description: Some((*description).to_owned()),
                }],
            })
            .collect();
        values.push(LabelDefinition {
            identifier: "parody".to_owned(),
            severity: Severity::Inform,
            blurs: Blurs::None,
            default_setting: DefaultSetting::Warn,
            adult_only: false,
            locales: vec![Locale {
                lang: "en".to_owned(),
                name: "Parody".to_owned(),
                description: Some("A parody or satire account or post".to_owned()),
            }],
        });
        Self { values }
    }

    /// Parse a definitions file's text.
    ///
    /// # Errors
    ///
    /// Not a definitions list (unknown keys and unknown severity, blurs or
    /// default setting values included).
    pub fn from_toml(text: &str) -> Result<Self, LabelFileError> {
        toml::from_str(text).map_err(|e| LabelFileError::Parse(e.message().to_owned()))
    }

    /// The configured set: the file at `path`, or the default.
    ///
    /// # Errors
    ///
    /// The file cannot be read or parsed.
    pub fn load(path: Option<&Path>) -> Result<Self, LabelFileError> {
        match path {
            None => Ok(Self::default_set()),
            Some(p) => Self::from_toml(&std::fs::read_to_string(p)?),
        }
    }

    /// Whether `v` is a configured, well-formed value.
    pub fn is_configured(&self, v: &str) -> bool {
        well_formed_identifier(v) && self.values.iter().any(|d| d.identifier == v)
    }

    /// Check a `modEventLabel`'s values (after the role check).
    ///
    /// # Errors
    ///
    /// `400 UseTakedownEvent` if either list names `!takedown` or
    /// `!suspend`; `400 InvalidRequest` for a created value that is neither
    /// configured nor a system value.
    pub fn check_event(&self, create: &[String], negate: &[String]) -> Result<(), XrpcError> {
        if create
            .iter()
            .chain(negate)
            .any(|v| v == TAKEDOWN || v == SUSPEND)
        {
            return Err(use_takedown_event());
        }
        for v in create {
            if !(self.is_configured(v) || is_system_value(v)) {
                return Err(XrpcError::invalid_request(
                    "the label value is not configured on this service",
                ));
            }
        }
        Ok(())
    }

    /// What is wrong with the set: malformed identifiers, identifiers that
    /// collide with system values (a leading `!`), duplicates, and values
    /// with no locale or a locale with no description. Empty for a set fit
    /// to publish.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for d in &self.values {
            let id = &d.identifier;
            if id.starts_with('!') {
                out.push(format!(
                    "label value {id:?} collides with the system values"
                ));
            } else if !well_formed_identifier(id) {
                out.push(format!("malformed label value {id:?}"));
            }
            if !seen.insert(id.as_str()) {
                out.push(format!("duplicate label value {id:?}"));
            }
            if d.locales.is_empty() {
                out.push(format!("label value {id:?} has no locales"));
            }
            if d.locales.iter().any(|l| l.description.is_none()) {
                out.push(format!(
                    "label value {id:?} has a locale with no description"
                ));
            }
        }
        out
    }

    /// `labelValueDefinitions` for `app.bsky.labeler.service`.
    pub fn service_record_definitions(&self) -> Vec<serde_json::Value> {
        self.values
            .iter()
            .map(|d| {
                let locales: Vec<serde_json::Value> = d
                    .locales
                    .iter()
                    .map(|l| {
                        serde_json::json!({
                            "lang": l.lang,
                            "name": l.name,
                            "description": l.description.clone().unwrap_or_default(),
                        })
                    })
                    .collect();
                serde_json::json!({
                    "identifier": d.identifier,
                    "severity": d.severity,
                    "blurs": d.blurs,
                    "defaultSetting": d.default_setting,
                    "adultOnly": d.adult_only,
                    "locales": locales,
                })
            })
            .collect()
    }

    /// The configured identifiers.
    pub fn identifiers(&self) -> Vec<&str> {
        self.values.iter().map(|d| d.identifier.as_str()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn the_default_set_mirrors_the_cairn_reasons_plus_parody() {
        let d = LabelValues::default_set();
        assert_eq!(d.values.len(), 22);
        let ids = d.identifiers();
        for expected in [
            "antiblack-harassment",
            "transphobia",
            "white-supremacy",
            "digital-blackface",
            "sexual-violence-normalization",
            "synthetic-media",
            "misinformation",
            "parody",
        ] {
            assert!(ids.contains(&expected), "{expected}");
        }
        assert!(d.problems().is_empty(), "{:?}", d.problems());
        let parody = d.values.iter().find(|x| x.identifier == "parody").unwrap();
        assert_eq!(
            (parody.severity, parody.blurs),
            (Severity::Inform, Blurs::None)
        );
    }

    #[test]
    fn takedown_and_suspend_need_a_takedown_event() {
        let d = LabelValues::default_set();
        for (c, n) in [
            (v(&["!takedown"]), v(&[])),
            (v(&[]), v(&["!takedown"])),
            (v(&["!suspend"]), v(&[])),
            (v(&["transphobia"]), v(&["!suspend"])),
        ] {
            let e = d.check_event(&c, &n).unwrap_err();
            assert_eq!(e.status().as_u16(), 400);
            assert_eq!(e.body().error, "UseTakedownEvent");
        }
    }

    #[test]
    fn created_values_are_configured_or_system_values() {
        let d = LabelValues::default_set();
        d.check_event(&v(&["transphobia", "parody", "!hide", "!warn"]), &v(&[]))
            .unwrap();
        for bad in ["spam", "Transphobia", "!", "!Hide", "!no promote"] {
            let e = d.check_event(&v(&[bad]), &v(&[])).unwrap_err();
            assert_eq!(e.body().error, "InvalidRequest", "{bad}");
        }
        // A value no longer configured can still be negated.
        d.check_event(&v(&[]), &v(&["spam"])).unwrap();
    }

    #[test]
    fn a_definitions_file_loads_and_collisions_are_detected() {
        let text = r#"
[[values]]
identifier = "spam"
severity = "alert"
blurs = "none"
locales = [{ lang = "en", name = "Spam", description = "Unwanted posts" }]

[[values]]
identifier = "!hide"
severity = "alert"
blurs = "content"
default_setting = "hide"
locales = [{ lang = "en", name = "Hidden", description = "x" }]

[[values]]
identifier = "Bad Value"
severity = "none"
blurs = "media"
adult_only = true
locales = [{ lang = "en", name = "Bad" }]

[[values]]
identifier = "spam"
severity = "inform"
blurs = "none"
"#;
        let d = LabelValues::from_toml(text).unwrap();
        assert_eq!(d.values[0].default_setting, DefaultSetting::Warn);
        assert_eq!(d.values[1].default_setting, DefaultSetting::Hide);
        assert!(d.values[2].adult_only);
        let p = d.problems();
        assert!(p.iter().any(|x| x.contains("\"!hide\" collides")), "{p:?}");
        assert!(
            p.iter()
                .any(|x| x.contains("malformed label value \"Bad Value\"")),
            "{p:?}"
        );
        assert!(
            p.iter()
                .any(|x| x.contains("duplicate label value \"spam\"")),
            "{p:?}"
        );
        assert!(p.iter().any(|x| x.contains("no description")), "{p:?}");
        assert!(p.iter().any(|x| x.contains("no locales")), "{p:?}");
        // The colliding and malformed ones are never accepted as configured.
        assert!(!d.is_configured("Bad Value"));
        assert!(d.is_configured("spam"));
        d.check_event(&v(&["spam"]), &v(&[])).unwrap();
    }

    #[test]
    fn unknown_keys_and_values_are_file_errors() {
        for text in [
            "[[values]]\nidentifier = \"a\"\nseverity = \"loud\"\nblurs = \"none\"\n",
            "[[values]]\nidentifier = \"a\"\nseverity = \"alert\"\nblurs = \"none\"\ncolor = 1\n",
            "values = 3\n",
        ] {
            assert!(matches!(
                LabelValues::from_toml(text),
                Err(LabelFileError::Parse(_))
            ));
        }
        assert!(matches!(
            LabelValues::load(Some(Path::new("/nonexistent/labels.toml"))),
            Err(LabelFileError::Io(_))
        ));
        assert_eq!(LabelValues::load(None).unwrap(), LabelValues::default_set());
    }

    #[test]
    fn service_record_definitions_have_the_bluesky_shape() {
        let defs = LabelValues::default_set().service_record_definitions();
        let first = &defs[0];
        assert_eq!(
            first,
            &serde_json::json!({
                "identifier": "antiblack-harassment",
                "severity": "alert",
                "blurs": "content",
                "defaultSetting": "warn",
                "adultOnly": false,
                "locales": [{
                    "lang": "en",
                    "name": "Antiblack harassment",
                    "description": "Derogatory or dehumanizing content targeting Black people"
                }]
            })
        );
    }

    #[test]
    fn reason_names_become_identifiers() {
        assert_eq!(
            identifier_for_reason("reasonAntiblackHarassment"),
            "antiblack-harassment"
        );
        assert_eq!(identifier_for_reason("reasonFatphobia"), "fatphobia");
    }
}
