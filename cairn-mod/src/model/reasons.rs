//! Report reasons: the accepted reason list, its
//! default, the operator's `[reports] reasons_file`, and the
//! `tools.cairn.report.reasonSet` record built from it.
//!
//! The default list is Bluesky's 40 `tools.ozone.report.defs#reason*`
//! tokens plus the 21 cairn tokens of `tools.cairn.report.defs`, in groups.
//! `createReport` and `emitEvent` `modEventReport` accept only listed,
//! well-formed tokens ([`ReasonList::check`], `400 InvalidReasonType`) and
//! store the token verbatim. A legacy `com.atproto.moderation.defs#reason*`
//! token is accepted only if listed. An appeal
//! ([`crate::model::reports::is_appeal`]) always passes, listed or not: the
//! list says what may be reported, not whether an action may be appealed.
//!
//! **The reasons file** (`[reports] reasons_file`, TOML):
//!
//! ```toml
//! [[groups]]
//! id = "identity-hate"
//! locales = [{ lang = "en", name = "Identity-based hate" }]
//!
//! [[reasons]]
//! token = "tools.ozone.report.defs#reasonMisleadingSpam"
//! group = "misleading"
//! locales = [{ lang = "en", name = "Spam", description = "Spam" }]
//! ```
//!
//! A file that cannot be read or parsed is a [`ReasonFileError`]. A
//! malformed token, a duplicate or a reason naming no group is kept but
//! never accepted, and is listed by [`ReasonList::problems`] so
//! `publish-service-record` can refuse it.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::XrpcError;
use crate::model::reports::is_appeal;

/// A name in one language.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Locale {
    /// A BCP-47 language tag.
    pub lang: String,
    /// The display name.
    pub name: String,
    /// A longer description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// A reason group.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReasonGroup {
    /// The group's id.
    pub id: String,
    /// Its names.
    #[serde(default)]
    pub locales: Vec<Locale>,
}

/// A listed reason.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reason {
    /// The token, stored verbatim on a report.
    pub token: String,
    /// The id of its group.
    pub group: String,
    /// Its names.
    #[serde(default)]
    pub locales: Vec<Locale>,
}

/// The accepted reasons.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReasonList {
    /// The groups, in display order.
    #[serde(default)]
    pub groups: Vec<ReasonGroup>,
    /// The reasons, in display order.
    #[serde(default)]
    pub reasons: Vec<Reason>,
}

/// A reasons file that cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum ReasonFileError {
    /// The file could not be read.
    #[error("cannot read the reasons file: {}", .0.kind())]
    Io(#[from] std::io::Error),
    /// The file is not a reason list.
    #[error("the reasons file is not a reason list: {0}")]
    Parse(String),
}

/// Whether `token` is a well-formed reason token: an NSID, `#`, and a def
/// name (an ASCII letter, then ASCII letters and digits).
pub fn well_formed_token(token: &str) -> bool {
    let Some((nsid, name)) = token.split_once('#') else {
        return false;
    };
    proto_blue::syntax::Nsid::new(nsid).is_ok()
        && name.len() <= 128
        && name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name.chars().all(|c| c.is_ascii_alphanumeric())
}

const OZONE: &str = "tools.ozone.report.defs#";
const CAIRN: &str = "tools.cairn.report.defs#";

/// The default groups: `(id, English name)`.
const DEFAULT_GROUPS: [(&str, &str); 9] = [
    ("violence", "Violence"),
    ("sexual", "Sexual"),
    ("child-safety", "Child safety"),
    ("harassment", "Harassment"),
    ("identity-hate", "Identity-based hate"),
    ("misleading", "Misleading"),
    ("rule-violations", "Rule violations"),
    ("self-harm", "Self-harm"),
    ("other", "Other"),
];

/// Bluesky's 40 `tools.ozone.report.defs` reasons: `(name, group,
/// description)`, the description as the lexicon has it.
const BLUESKY: [(&str, &str, &str); 40] = [
    (
        "reasonAppeal",
        "other",
        "Appeal a previously taken moderation action",
    ),
    (
        "reasonOther",
        "other",
        "An issue not included in these options",
    ),
    (
        "reasonViolenceAnimal",
        "violence",
        "Animal welfare violations",
    ),
    ("reasonViolenceThreats", "violence", "Threats or incitement"),
    (
        "reasonViolenceGraphicContent",
        "violence",
        "Graphic violent content",
    ),
    (
        "reasonViolenceGlorification",
        "violence",
        "Glorification of violence",
    ),
    (
        "reasonViolenceExtremistContent",
        "violence",
        "Extremist content. These reports will be sent only be sent to the application's Moderation Authority.",
    ),
    ("reasonViolenceTrafficking", "violence", "Human trafficking"),
    ("reasonViolenceOther", "violence", "Other violent content"),
    (
        "reasonSexualAbuseContent",
        "sexual",
        "Adult sexual abuse content",
    ),
    (
        "reasonSexualNCII",
        "sexual",
        "Non-consensual intimate imagery",
    ),
    ("reasonSexualDeepfake", "sexual", "Deepfake adult content"),
    ("reasonSexualAnimal", "sexual", "Animal sexual abuse"),
    (
        "reasonSexualUnlabeled",
        "sexual",
        "Unlabelled adult content",
    ),
    (
        "reasonSexualOther",
        "sexual",
        "Other sexual violence content",
    ),
    (
        "reasonChildSafetyCSAM",
        "child-safety",
        "Child sexual abuse material (CSAM). These reports will be sent only be sent to the application's Moderation Authority.",
    ),
    (
        "reasonChildSafetyGroom",
        "child-safety",
        "Grooming or predatory behavior. These reports will be sent only be sent to the application's Moderation Authority.",
    ),
    (
        "reasonChildSafetyPrivacy",
        "child-safety",
        "Privacy violation involving a minor",
    ),
    (
        "reasonChildSafetyHarassment",
        "child-safety",
        "Harassment or bullying of minors",
    ),
    (
        "reasonChildSafetyOther",
        "child-safety",
        "Other child safety. These reports will be sent only be sent to the application's Moderation Authority.",
    ),
    ("reasonHarassmentTroll", "harassment", "Trolling"),
    (
        "reasonHarassmentTargeted",
        "harassment",
        "Targeted harassment",
    ),
    ("reasonHarassmentHateSpeech", "harassment", "Hate speech"),
    ("reasonHarassmentDoxxing", "harassment", "Doxxing"),
    (
        "reasonHarassmentOther",
        "harassment",
        "Other harassing or hateful content",
    ),
    ("reasonMisleadingBot", "misleading", "Fake account or bot"),
    (
        "reasonMisleadingImpersonation",
        "misleading",
        "Impersonation",
    ),
    ("reasonMisleadingSpam", "misleading", "Spam"),
    ("reasonMisleadingScam", "misleading", "Scam"),
    (
        "reasonMisleadingElections",
        "misleading",
        "False information about elections",
    ),
    (
        "reasonMisleadingOther",
        "misleading",
        "Other misleading content",
    ),
    (
        "reasonRuleSiteSecurity",
        "rule-violations",
        "Hacking or system attacks",
    ),
    (
        "reasonRuleProhibitedSales",
        "rule-violations",
        "Promoting or selling prohibited items or services",
    ),
    (
        "reasonRuleBanEvasion",
        "rule-violations",
        "Banned user returning",
    ),
    ("reasonRuleOther", "rule-violations", "Other"),
    (
        "reasonSelfHarmContent",
        "self-harm",
        "Content promoting or depicting self-harm",
    ),
    ("reasonSelfHarmED", "self-harm", "Eating disorders"),
    (
        "reasonSelfHarmStunts",
        "self-harm",
        "Dangerous challenges or activities",
    ),
    (
        "reasonSelfHarmSubstances",
        "self-harm",
        "Dangerous substances or drug abuse",
    ),
    (
        "reasonSelfHarmOther",
        "self-harm",
        "Other dangerous content",
    ),
];

/// The 21 cairn reasons of `tools.cairn.report.defs`: `(name, group,
/// English name, description)`.
pub const CAIRN_REASONS: [(&str, &str, &str, &str); 21] = [
    (
        "reasonAntiblackHarassment",
        "identity-hate",
        "Antiblack harassment",
        "Derogatory or dehumanizing content targeting Black people",
    ),
    (
        "reasonMisogynoir",
        "identity-hate",
        "Misogynoir",
        "Hatred of or prejudice against Black women",
    ),
    (
        "reasonWhiteSupremacy",
        "identity-hate",
        "White supremacy",
        "Promotion of white supremacist ideology, symbols or groups",
    ),
    (
        "reasonDigitalBlackface",
        "identity-hate",
        "Digital blackface",
        "Use of Black people's images, voices or vernacular as caricature or costume",
    ),
    (
        "reasonRacism",
        "identity-hate",
        "Racism",
        "Hatred of or prejudice against people because of race or ethnicity",
    ),
    (
        "reasonAntisemitism",
        "identity-hate",
        "Antisemitism",
        "Hatred of or prejudice against Jewish people",
    ),
    (
        "reasonIslamophobia",
        "identity-hate",
        "Islamophobia",
        "Hatred of or prejudice against Muslims",
    ),
    (
        "reasonXenophobia",
        "identity-hate",
        "Xenophobia",
        "Hatred of or prejudice against immigrants or people seen as foreign",
    ),
    (
        "reasonMisogyny",
        "identity-hate",
        "Misogyny",
        "Hatred of or prejudice against women",
    ),
    (
        "reasonHomophobia",
        "identity-hate",
        "Homophobia",
        "Hatred of or prejudice against gay and lesbian people",
    ),
    (
        "reasonBiphobia",
        "identity-hate",
        "Biphobia",
        "Hatred of or prejudice against bisexual people",
    ),
    (
        "reasonTransphobia",
        "identity-hate",
        "Transphobia",
        "Hatred of or prejudice against transgender people",
    ),
    (
        "reasonEnbyphobia",
        "identity-hate",
        "Enbyphobia",
        "Hatred of or prejudice against nonbinary people",
    ),
    (
        "reasonQueerphobia",
        "identity-hate",
        "Queerphobia",
        "Hatred of or prejudice against queer people",
    ),
    (
        "reasonAcephobia",
        "identity-hate",
        "Acephobia",
        "Hatred of or prejudice against asexual and aromantic people",
    ),
    (
        "reasonAbleism",
        "identity-hate",
        "Ableism",
        "Hatred of or prejudice against disabled people",
    ),
    (
        "reasonFatphobia",
        "identity-hate",
        "Fatphobia",
        "Hatred of or prejudice against fat people",
    ),
    (
        "reasonWhorephobia",
        "identity-hate",
        "Whorephobia",
        "Hatred of or prejudice against sex workers",
    ),
    (
        "reasonSexualViolenceNormalization",
        "sexual",
        "Sexual violence normalization",
        "Content that trivializes, excuses or promotes sexual violence",
    ),
    (
        "reasonSyntheticMedia",
        "misleading",
        "Synthetic media",
        "AI-generated or manipulated media presented as real",
    ),
    (
        "reasonMisinformation",
        "misleading",
        "Misinformation",
        "False or misleading claims presented as fact",
    ),
];

fn en(name: &str, description: Option<&str>) -> Vec<Locale> {
    vec![Locale {
        lang: "en".to_owned(),
        name: name.to_owned(),
        description: description.map(str::to_owned),
    }]
}

/// The first sentence of a lexicon description, as a display name.
fn short_name(description: &str) -> &str {
    description.split_once(". ").map_or(description, |(a, _)| a)
}

impl ReasonList {
    /// The default list: Bluesky's 40 and the 21 cairn reasons.
    pub fn default_list() -> Self {
        let groups = DEFAULT_GROUPS
            .iter()
            .map(|(id, name)| ReasonGroup {
                id: (*id).to_owned(),
                locales: en(name, None),
            })
            .collect();
        let bluesky = BLUESKY.iter().map(|(name, group, description)| Reason {
            token: format!("{OZONE}{name}"),
            group: (*group).to_owned(),
            locales: en(short_name(description), Some(description)),
        });
        let cairn = CAIRN_REASONS
            .iter()
            .map(|(name, group, display, description)| Reason {
                token: format!("{CAIRN}{name}"),
                group: (*group).to_owned(),
                locales: en(display, Some(description)),
            });
        Self {
            groups,
            reasons: bluesky.chain(cairn).collect(),
        }
    }

    /// Parse a reasons file's text.
    ///
    /// # Errors
    ///
    /// Not a reason list (unknown keys included).
    pub fn from_toml(text: &str) -> Result<Self, ReasonFileError> {
        toml::from_str(text).map_err(|e| ReasonFileError::Parse(e.message().to_owned()))
    }

    /// The configured list: the file at `path`, or the default when none is
    /// configured.
    ///
    /// # Errors
    ///
    /// The file cannot be read or parsed.
    pub fn load(path: Option<&Path>) -> Result<Self, ReasonFileError> {
        match path {
            None => Ok(Self::default_list()),
            Some(p) => Self::from_toml(&std::fs::read_to_string(p)?),
        }
    }

    /// Whether `token` is listed and well-formed (what a reason picker
    /// shows; a report's check is [`ReasonList::check`]).
    pub fn accepts(&self, token: &str) -> bool {
        well_formed_token(token) && self.reasons.iter().any(|r| r.token == token)
    }

    /// Check a report's reason: listed, or either appeal token.
    ///
    /// # Errors
    ///
    /// `400 InvalidReasonType` for any other token that is not listed (or
    /// not well-formed).
    pub fn check(&self, token: &str) -> Result<(), XrpcError> {
        if is_appeal(token) || self.accepts(token) {
            Ok(())
        } else {
            Err(XrpcError::bad_request(
                "InvalidReasonType",
                "this reason type is not accepted here",
            ))
        }
    }

    /// The accepted tokens, in order (`reasonTypes` of the service record).
    pub fn tokens(&self) -> Vec<&str> {
        let mut seen = BTreeSet::new();
        self.reasons
            .iter()
            .map(|r| r.token.as_str())
            .filter(|t| well_formed_token(t) && seen.insert(*t))
            .collect()
    }

    /// What is wrong with the list: malformed tokens, duplicate tokens or
    /// group ids, reasons naming no group, groups with no name. Empty for a
    /// list fit to publish.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut group_ids = BTreeSet::new();
        for g in &self.groups {
            if !group_ids.insert(g.id.as_str()) {
                out.push(format!("duplicate group id {:?}", g.id));
            }
            if g.locales.is_empty() {
                out.push(format!("group {:?} has no locales", g.id));
            }
        }
        let mut tokens = BTreeSet::new();
        for r in &self.reasons {
            if !well_formed_token(&r.token) {
                out.push(format!("malformed reason token {:?}", r.token));
            }
            if !tokens.insert(r.token.as_str()) {
                out.push(format!("duplicate reason token {:?}", r.token));
            }
            if !group_ids.contains(r.group.as_str()) {
                out.push(format!(
                    "reason {:?} names unknown group {:?}",
                    r.token, r.group
                ));
            }
        }
        out
    }

    /// The `tools.cairn.report.reasonSet` record (rkey `self`) for this
    /// list, with `createdAt` as given. Only accepted reasons appear.
    pub fn reason_set_record(&self, created_at: &str) -> serde_json::Value {
        let groups: Vec<serde_json::Value> = self
            .groups
            .iter()
            .map(|g| {
                let mut seen = BTreeSet::new();
                let reasons: Vec<serde_json::Value> = self
                    .reasons
                    .iter()
                    .filter(|r| {
                        r.group == g.id && well_formed_token(&r.token) && seen.insert(&r.token)
                    })
                    .map(|r| serde_json::json!({"token": r.token, "locales": r.locales}))
                    .collect();
                serde_json::json!({"id": g.id, "locales": g.locales, "reasons": reasons})
            })
            .collect();
        serde_json::json!({
            "$type": "tools.cairn.report.reasonSet",
            "groups": groups,
            "createdAt": created_at,
        })
    }
}

#[cfg(test)]
mod tests;
