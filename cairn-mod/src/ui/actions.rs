//! The Subject screen's action panels.
//!
//! `POST /ui/subject/action` (CSRF) builds the event from the form
//! and hands it to [`super::service::UiService::emit`]: the same role and
//! value checks as `emitEvent` and then [`crate::intake::Intake::emit`], so
//! a panel's event is refused, written and folded exactly as the XRPC
//! method's. A refusal is answered with its status and cairn's own fixed
//! message (never a submitted CID); a written event redirects back to the
//! screen. The panels: acknowledge (with the account cascade), escalate,
//! comment (sticky), tag, label, mute, unmute, takedown (with the cascade),
//! reverseTakedown and resolveAppeal; the enforcing ones only for
//! moderator+, a feed generator's takedown and reversal only for an admin
//! (the server checks again in any case).
//!
//! What the panels show, from stored rows only:
//!
//! - **a record takedown** has no blob checkboxes: it says
//!   [`COVERS_MEDIA`], lists the covered set's clear-field CIDs (a kryphocron
//!   post's gated fields are never walked here) and the other records whose
//!   stored versions name a covered blob in a clear field or in a public
//!   record (the shared-blob list). On a `postPrivate` whose takedown may
//!   write outbox rows, in any mode, it carries [`GATED_CIDS_WARNING`]
//!   whether or not the post has gated blobs;
//! - **an account takedown** asks [`SUSPENSION_PATH`] as the duration is
//!   typed: [`crate::reindex::suspension_warns`] from stored check rows
//!   (no E5 or prism call), advisory, writing nothing;
//! - **on a kryphocron post the member may not read**
//!   ([`crate::model::opened`]) nothing comes from its stored versions: no
//!   current version, blob or CDN line, no divert and no manual re-read. The
//!   rest is offered as on any post, and the panel is the same whether or not
//!   cairn holds it. A closed post is left out of another's shared-blob list;
//! - **label and mute** offer blob checkboxes limited to the covered set's
//!   CIDs: the clear-field ones, and on a kryphocron post its gated-field ones,
//!   marked gated with [`GATED_CIDS_WARNING`].
//!
//! "May write outbox rows" is read from the DID document cairn stores with
//! the subject's snapshots against `[[enforcement.pds]]`, with no
//! resolution: with targets configured and no stored document it counts as
//! yes, so the advisory warnings err toward showing.

#![deny(clippy::wildcard_enum_match_arm)]

use std::collections::BTreeSet;

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::TimeDelta;
use proto_blue::lex_data::LexValue;
use serde::Deserialize;
use sqlx::{PgConnection, PgPool};

use super::session::Session;
use super::subject::{parse_subject, parse_subject_in};
use super::{UiState, csrf_field, csrf_refusal, no_store, page, render, see_other, signed_in};
use crate::auth::roles::{self, Grants, Permission};
use crate::clients::did;
use crate::config::{Config, PdsTarget};
use crate::error::{Error, XrpcError};
use crate::model::events::{Event, EventType};
use crate::model::opened::{self, Reader};
use crate::model::record::{blob_cids, decode_block};
use crate::model::subject::{Subject, SubjectKind};
use crate::outbox::rows::match_target;
use crate::reindex;
use crate::xrpc::compat::{GATED_FIELDS, is_kryphocron_collection, split_uri};

/// The panels' form target.
pub const ACTION_PATH: &str = "/ui/subject/action";

/// The account takedown's suspension-warning partial.
pub const SUSPENSION_PATH: &str = "/ui/subject/suspension-warning";

/// The manual re-read's form target.
pub const REREAD_PATH: &str = "/ui/subject/reread";

/// A record takedown's media line.
pub const COVERS_MEDIA: &str = "Every media file this post's record names is taken down with it";

/// The gated-field CID warning: on every `postPrivate` takedown
/// that may write outbox rows, and on a label or mute with a gated-field
/// CID checked.
pub const GATED_CIDS_WARNING: &str = "This post's media CIDs, including any in its gated fields, \
     will be stored in the event log and visible to every team member.";

/// The shared-blob list's lead and tail.
pub const SHARED_LEAD: &str = "This media also appears in: ";
/// See [`SHARED_LEAD`].
pub const SHARED_TAIL: &str = "; it will stop loading there too.";

/// What the panels read from the configuration.
#[derive(Debug, Clone)]
pub struct PanelConfig {
    /// `[[enforcement.pds]]`.
    pub targets: Vec<PdsTarget>,
    /// `[prism] restore_grace_hours`.
    pub restore_grace: TimeDelta,
    /// `[assignments] report_claim_minutes` (the report screen's viewer
    /// claims).
    pub report_claim_minutes: u32,
    /// `[inbox] appeal_window_months` (the inbox preview's appeal state).
    pub appeal_window_months: u32,
    /// `[inbox] policy_default_url`.
    pub policy_default_url: String,
    /// `[stats] reporter_window_days` (the account screen's reporter
    /// stats).
    pub reporter_window_days: u32,
    /// `[strikes] suspension`.
    pub thresholds: crate::model::strikes::Thresholds,
    /// `[ui] email_pds_domains` (the receive check).
    pub email_pds_domains: Vec<String>,
    /// `[ui] strike_email_template_id` (checked after every
    /// template write; turns on the automated strike email).
    pub strike_email_template_id: Option<i64>,
    /// The service's name signing the automated strike email (`[ui]
    /// oauth_client_name`).
    pub service_name: String,
    /// `[service] horizon_url`: the client while none is set in the UI
    /// ([`super::client`]).
    pub horizon_url: Option<String>,
    /// The blob divert service's origin (`[blob_divert] url`), when one is
    /// configured: the divert is offered only then.
    pub divert: Option<String>,
    /// An `[[enforcement.appview]]` target is configured: the takedown form
    /// asks where to push.
    pub appview: bool,
    /// `[cdn]`: the takedown form's invalidation note, the Outbox screen's
    /// Retry (which recomputes from it) and Configure → Integrations.
    pub cdn: crate::config::CdnConfig,
    /// `[team] online_window_secs` (the Who is online page).
    pub online_window_secs: u32,
    /// `[team] online_excluded_dids`: never listed there.
    pub online_excluded: Vec<String>,
}

impl Default for PanelConfig {
    /// No targets, the default 25-hour grace, 5-minute claims and 6-month
    /// appeal window, Ozone's default policy link, no thresholds, no
    /// email domains and a 5-minute online window.
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            restore_grace: TimeDelta::hours(25),
            report_claim_minutes: 5,
            appeal_window_months: 6,
            policy_default_url: crate::config::DEFAULT_POLICY_URL.to_owned(),
            reporter_window_days: 180,
            thresholds: crate::model::strikes::Thresholds::default(),
            email_pds_domains: Vec::new(),
            strike_email_template_id: None,
            service_name: "cairn".to_owned(),
            horizon_url: None,
            divert: None,
            appview: false,
            cdn: crate::config::CdnConfig::default(),
            online_window_secs: 300,
            online_excluded: Vec::new(),
        }
    }
}

impl PanelConfig {
    /// From the loaded configuration.
    pub fn from_config(c: &Config) -> Self {
        Self {
            targets: c.enforcement.pds.clone(),
            restore_grace: TimeDelta::hours(i64::from(c.prism.restore_grace_hours)),
            report_claim_minutes: c.assignments.report_claim_minutes,
            appeal_window_months: c.inbox.appeal_window_months,
            policy_default_url: c.inbox.policy_default_url.as_str().to_owned(),
            reporter_window_days: c.stats.reporter_window_days,
            thresholds: c.strikes.suspension.clone(),
            email_pds_domains: c.ui.email_pds_domains.clone(),
            strike_email_template_id: c.ui.strike_email_template_id,
            service_name: c.ui.oauth_client_name.clone(),
            horizon_url: c.service.horizon_url.clone(),
            divert: c
                .blob_divert
                .as_ref()
                .map(|d| format!("{}://{}", d.url.scheme(), d.url.authority())),
            appview: !c.enforcement.appview.is_empty(),
            cdn: c.cdn.clone(),
            online_window_secs: c.team.online_window_secs,
            online_excluded: c
                .team
                .online_excluded_dids
                .iter()
                .map(|d| d.as_str().to_owned())
                .collect(),
        }
    }
}

/// Whether a takedown of one of `did`'s subjects may write outbox rows (a
/// matching target, any mode), from the stored DID document only (no
/// resolution): no targets is no; targets and no stored document is yes.
///
/// # Errors
///
/// A database error.
pub async fn may_write_rows(
    pool: &PgPool,
    targets: &[PdsTarget],
    did: &str,
) -> Result<bool, sqlx::Error> {
    if targets.is_empty() {
        return Ok(false);
    }
    Ok(match did::load_stored(pool, did).await? {
        None => true,
        Some(doc) => doc
            .pds_endpoint()
            .is_some_and(|u| match_target(targets, &u).is_some()),
    })
}

/// The blob CIDs a stored version names in its clear fields: every blob ref
/// of a public record; for a kryphocron-tier value (or any value carrying
/// `encodedContent`), every blob ref outside the gated fields.
fn clear_field_cids(collection: &str, block: &[u8]) -> BTreeSet<String> {
    let Ok(mut value) = decode_block(block) else {
        return BTreeSet::new();
    };
    if let LexValue::Map(map) = &mut value {
        let kryphocron = is_kryphocron_collection(collection)
            || map.contains_key(crate::model::record::ENCODED_CONTENT);
        if kryphocron {
            for f in GATED_FIELDS {
                map.remove(f);
            }
        }
    }
    blob_cids(&value).iter().map(|c| c.canonical()).collect()
}

/// The "taken down by cairn" words when only the restore window holds,
/// word for word.
pub const OWN_TAKEDOWN_WINDOW: &str = "Refused by the author's PDS within 7 days of a database \
     restore; this may be a takedown of cairn's lost in the restore (re-issue it) or the author's \
     deletion.";

/// The lead of the covering record URIs on the "taken down by cairn" line.
pub const OWN_TAKEDOWN_COVERING: &str = "Taken down with: ";

/// A media panel's facts line for `(did, cid)`'s row. For `own_takedown`
/// it is judged again from the stored rows:
///
/// - when no blob row of `(did, cid)` and no account row of `did` may still
///   be applied, on any target, and the restore window is open (database
///   clock), only the window holds: [`OWN_TAKEDOWN_WINDOW`];
/// - otherwise the "taken down by cairn" words, followed by the covering
///   record URIs (the URIs of the `parents` of the blob rows that may be
///   applied, of any labeler)
///   whose stored versions name the CID in a clear field, or anywhere in a
///   public record, as the shared-blob list does; a post `reader` may not
///   read is left out.
///
/// # Errors
///
/// A database error.
pub(crate) async fn media_facts(
    conn: &mut PgConnection,
    reader: Reader<'_>,
    did: &str,
    cid: &crate::model::cid::BlobCid,
    row: &crate::media::facts::Row,
) -> Result<String, sqlx::Error> {
    use crate::media::facts::{facts_line, words};
    let line = facts_line(cid, row);
    if row.last_failure.as_deref() != Some("own_takedown") {
        return Ok(line);
    }
    let canonical = cid.canonical();
    let (any_row, parents, window): (bool, Vec<String>, bool) = sqlx::query_as(
        "WITH may AS (
             SELECT kind, parents FROM enforcement_outbox
             WHERE did = $1 AND (kind = 'account' OR (kind = 'blob' AND blob_cid = $2))
               AND target_kind = 'pds'
               AND (applied OR pushed_applied OR pushed_generation < generation
                    OR uncertain_until <> '-infinity' OR dead OR reconcile_failed))
         SELECT EXISTS (SELECT 1 FROM may),
                coalesce((SELECT array_agg(DISTINCT substr(p, strpos(p, ' ') + 1)
                                           ORDER BY substr(p, strpos(p, ' ') + 1))
                          FROM may, unnest(may.parents) p WHERE may.kind = 'blob'),
                         '{}'::text[]),
                coalesce((SELECT (value #>> '{}')::timestamptz + interval '7 days'
                                 > clock_timestamp()
                          FROM service_state WHERE key = $3), false)",
    )
    .bind(did)
    .bind(&canonical)
    .bind(crate::outbox::own_takedown::RESTORE_AT_KEY)
    .fetch_one(&mut *conn)
    .await?;
    let own = words("own_takedown");
    if !any_row && window {
        return Ok(line.replace(own, OWN_TAKEDOWN_WINDOW));
    }
    let open = opened::may_read_among(&mut *conn, reader, &parents).await?;
    let mut covering = Vec::new();
    for uri in parents.into_iter().filter(|u| open.has(u)) {
        let blocks = snapshot_blocks(conn, &uri).await?;
        let collection = split_uri(&uri).map(|(_, c, _)| c).unwrap_or_default();
        if blocks
            .iter()
            .any(|b| clear_field_cids(collection, b).contains(&canonical))
        {
            covering.push(uri);
        }
    }
    if covering.is_empty() {
        return Ok(line);
    }
    Ok(line.replace(
        own,
        &format!("{own} {OWN_TAKEDOWN_COVERING}{}.", covering.join(", ")),
    ))
}

/// Every stored version of `uri`, as DAG-CBOR blocks.
async fn snapshot_blocks(conn: &mut PgConnection, uri: &str) -> Result<Vec<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar("SELECT value_cbor FROM subject_snapshot WHERE uri = $1")
        .bind(uri)
        .fetch_all(conn)
        .await
}

/// One blob checkbox of the label and mute panels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobChoice {
    /// The canonical CID.
    pub cid: String,
    /// It is a gated-field reference (offered only in a reveal panel, with
    /// [`GATED_CIDS_WARNING`]).
    pub gated: bool,
}

/// What the panel says on a kryphocron post of a labeler with no twin.
pub const NO_TWIN_PANEL: &str = "This labeler does not moderate kryphocron posts.";

/// The `!` system values the label panel offers a member whose role may
/// apply them (`!takedown` and `!suspend` are the
/// takedown's own).
pub const SYSTEM_VALUES: [(&str, &str); 3] = [
    ("!hide", "Hide"),
    ("!warn", "Warn"),
    ("!no-unauthenticated", "No unauthenticated access"),
];

/// One label the label panel offers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LabelChoice {
    /// The value.
    pub val: String,
    /// Its locale name (English first).
    pub name: String,
    /// Its severity, or `system`.
    pub severity: String,
}

/// What the box on an acknowledge or takedown says where it closes reports: on
/// an account, on a public labeler ([`crate::model::reports::action`]).
pub const CASCADE_CLOSES: &str = "Also close the account's open reports, and those on its \
     posts and chats, appeals included, and acknowledge its records and chats. Assigned, escalated \
     and claimed reports stay open.";
/// What it says elsewhere, where it closes none.
pub const CASCADE_ACKNOWLEDGES: &str =
    "Also acknowledge the account's records. Its reports stay open.";

/// What it adds on a chat subject's report, whose event can be the account's.
pub const CASCADE_APPLIED: &str = "With \"Apply to the account\", the account's open reports \
     close too, and those on its posts and chats, appeals included.";

/// Everything the action panels show; plain data.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActionPanel {
    /// The labeler the panel acts for: the session's
    /// selected one.
    pub labeler_name: String,
    /// It is a moderation labeler (a labels-only one has no case space).
    pub moderation: bool,
    /// [`NO_TWIN_PANEL`] on a kryphocron post of a labeler with no twin, else
    /// empty; then no label or takedown control is shown.
    pub no_twin: String,
    /// The labels the label panel offers: the labeler's active
    /// definitions, then the system values the role allows.
    pub label_choices: Vec<LabelChoice>,
    /// The labeler's labels in force on the subject (the negation list).
    pub negations: Vec<String>,
    /// The DID, the record at-URI or the synthetic chat URI.
    pub subject: String,
    /// A message's convo id (the form's `convo` field), or empty.
    pub convo: String,
    /// The version a record event names (its current version), or empty.
    pub cid: String,
    /// The CSRF token.
    pub csrf: String,
    /// A record subject.
    pub is_record: bool,
    /// An account subject (reporter mutes, suspensions and emails are the
    /// account's only).
    pub account: bool,
    /// Taken down now.
    pub takendown: bool,
    /// The member may label (`labels.apply`).
    pub can_label: bool,
    /// The member may mute and unmute, subjects and reporters (`mutes`).
    pub can_mute: bool,
    /// The member may take this subject down (`takedowns`; a feed
    /// generator also `takedowns.feedgen`).
    pub can_takedown: bool,
    /// The member may override the account's age-assurance state
    /// (`age_assurance.override`; an account on a public moderation
    /// labeler).
    pub can_age_override: bool,
    /// The member may purge the account's age-assurance details
    /// (`age_assurance.purge`; as the override).
    pub can_age_purge: bool,
    /// The record takedown's media line ([`COVERS_MEDIA`]), or empty.
    pub covers_media: String,
    /// The covered set's clear-field CIDs.
    pub covered: Vec<String>,
    /// The shared-blob line, or empty.
    pub shared: String,
    /// [`GATED_CIDS_WARNING`] on the takedown, or empty.
    pub gated_warning: String,
    /// The label and mute blob checkboxes.
    pub blob_choices: Vec<BlobChoice>,
    /// [`GATED_CIDS_WARNING`] beside gated checkboxes, or empty.
    pub choice_warning: String,
    /// The suspension-warning partial's URL (an account), or empty.
    pub suspension_url: String,
    /// The subject's shown re-index notes a moderator+ may resolve here
    /// (empty for triage).
    pub resolvable_notes: Vec<i64>,
    /// The manual re-read is offered (moderator+, a record whose E5
    /// re-read has stopped or one of whose reports' retry has ended).
    pub manual_reread: bool,
    /// The instance policy names, for the takedown's policy picker
    /// (required when non-empty).
    pub policies: Vec<String>,
    /// The instance severity levels, for the severity picker.
    pub severities: Vec<String>,
    /// The strike preview partial's URL, asked as the pickers change.
    pub strike_url: String,
    /// A reversal's strikes (and, for a record, its tier reduction), said
    /// before submit.
    pub reversal_preview: Vec<String>,
    /// The account's pending scheduled takedowns the reversal offers to
    /// cancel (shown to a member holding `scheduled`), else 0.
    pub scheduled_pending: i64,
    /// The automated strike email partial's URL, asked as
    /// the takedown's pickers change, or empty when the email is not
    /// offered.
    pub auto_email_url: String,
    /// [`super::automated::CANT_EMAIL`] when a template is
    /// configured but the account cannot be emailed, else empty.
    pub cant_email: String,
    /// The labeler is an Umbrae labeler: no takedown controls (except a
    /// community labeler's, on its community's posts), and the label form's
    /// audience field.
    pub umbrae: bool,
    /// The Umbrae labeler's layer: whether it is a twin, and the
    /// communities whose app names it.
    pub umbrae_layer: crate::model::labeler::umbrae_gate::Layer,
    /// The Umbrae labeler's live audiences, the label form's audience
    /// choices.
    pub audiences: Vec<AudienceChoice>,
    /// The flag form's targets: every active public moderation labeler, on
    /// an Umbrae moderation labeler's panel for a member holding
    /// `cases.triage` ([`super::flag`]); empty otherwise.
    pub flag_targets: Vec<super::flag::FlagTarget>,
    /// The member may also escalate the case on some flag target (holds
    /// `cases.triage` there).
    pub flag_escalate: bool,
    /// The subject's flags from the Umbrae labeler ("Flagged to …").
    pub flags: Vec<super::flag::FlagLine>,
    /// An Umbrae labeler this build cannot load: nothing is offered on it.
    pub umbrae_unloadable: bool,
    /// The [`PLAIN_EVENTS`] the server would take from the member on this
    /// subject ([`Self::may`]).
    pub plain_events: Vec<&'static str>,
    /// "Apply to the account" is offered on a report about something else:
    /// not on an Umbrae layer, which acts on Umbrae posts only.
    pub account_too: bool,
    /// A message or a conversation: a takedown or reversal of it is recorded
    /// and does nothing more, which the forms say.
    pub is_chat: bool,
    /// A conversation: a label on it labels the account's DID, which the
    /// label form says.
    pub labels_account: bool,
    /// A message's or a conversation's account screen, the panel's link to
    /// act on the account instead; empty for any other subject.
    pub account_link: String,
    /// That link's words.
    pub account_link_text: String,
    /// The divert service's origin, when the member may divert this record
    /// ([`Self::add_divert`]); empty otherwise.
    pub divert_service: String,
    /// The blobs a divert of the record sends (its covered set).
    pub divert_cids: Vec<String>,
    /// The divert confirmation's line: the service and the blob count.
    pub divert_confirm: String,
    /// The kryphocron-post line the confirmation adds ([`DIVERT_KRYPHOCRON`]),
    /// or empty.
    pub divert_kryphocron: String,
    /// The member may revoke the account's credentials at its PDS
    /// ([`Self::add_revoke`]).
    pub revoke_credentials: bool,
    /// The takedown form's "Push to: PDS / AppView" checkboxes (an AppView
    /// target is configured), both ticked.
    pub push_choice: bool,
    /// The takedown form's CDN line ([`cdn_note`]): a CDN sender is
    /// configured and the record has blobs; empty otherwise.
    pub cdn_note: String,
}

/// The takedown form's CDN line for `n` blobs.
pub fn cdn_note(n: usize) -> String {
    if n == 1 {
        "Also invalidates 1 blob at the CDN.".to_owned()
    } else {
        format!("Also invalidates {n} blobs at the CDN.")
    }
}

/// The credential revocation's confirmation line.
pub const REVOKE_CONFIRM: &str = "This ends every session of the account at its PDS, and the account must sign in again. It cannot be undone.";

/// The divert confirmation's line for a kryphocron post; `{origin}` is the
/// service's.
pub const DIVERT_KRYPHOCRON: &str =
    "This record is a kryphocron post; its media will be sent to {origin}.";

/// The divert confirmation's line: the blobs sent, where, and the
/// takedown that follows.
pub fn divert_confirm(origin: &str, blobs: usize) -> String {
    let what = if blobs == 1 {
        "1 blob".to_owned()
    } else {
        format!("{blobs} blobs")
    };
    format!(
        "{what} will be sent to {origin}, then the record is taken down. This cannot be undone."
    )
}

/// The panel's events that carry nothing but a comment, tags or a score:
/// each form shows only when the server would take its event
/// ([`ActionPanel::may`]).
pub const PLAIN_EVENTS: [EventType; 8] = [
    EventType::Acknowledge,
    EventType::Escalate,
    EventType::Comment,
    EventType::Tag,
    EventType::PriorityScore,
    EventType::ResolveAppeal,
    EventType::MuteReporter,
    EventType::UnmuteReporter,
];

/// The label form's note on a conversation.
pub const LABELS_ACCOUNT: &str = "A label on a conversation labels the account.";

/// What [`ActionPanel::flags`] reads of the selected labeler.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LabelerFacts {
    /// Its display name.
    pub name: String,
    /// It is a moderation labeler.
    pub moderation: bool,
    /// It has a kryphocron twin.
    pub twin: bool,
    /// Its Umbrae id, for an Umbrae labeler.
    pub umbrae_id: Option<String>,
    /// This build may load it ([`crate::model::labeler::umbrae_gate::loadable`]).
    pub loadable: bool,
    /// An Umbrae labeler's layer: a twin, and the communities whose app
    /// names it.
    pub layer: crate::model::labeler::umbrae_gate::Layer,
}

impl LabelerFacts {
    /// Labeler `labeler_id`'s facts; a missing row reads as a moderation
    /// labeler with a twin, as the panel always has.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn read(conn: &mut PgConnection, labeler_id: i64) -> Result<Self, sqlx::Error> {
        let row: Option<(String, String, bool, Option<String>)> = sqlx::query_as(
            "SELECT l.display_name, l.kind,
                    EXISTS (SELECT 1 FROM labeler_identity i
                            WHERE i.labeler_id = l.id AND i.side = 'kryphocron'),
                    l.umbrae_id
             FROM labeler l WHERE l.id = $1",
        )
        .bind(labeler_id)
        .fetch_optional(&mut *conn)
        .await?;
        let (name, kind, twin, umbrae_id) =
            row.unwrap_or_else(|| (String::new(), "moderation".into(), true, None));
        let layer = if umbrae_id.is_some() {
            crate::model::labeler::umbrae_gate::layer_of(&mut *conn, labeler_id).await?
        } else {
            crate::model::labeler::umbrae_gate::Layer::default()
        };
        Ok(Self {
            name,
            moderation: kind == "moderation",
            twin,
            loadable: crate::model::labeler::umbrae_gate::loadable(umbrae_id.as_deref()),
            umbrae_id,
            layer,
        })
    }
}

/// One audience the label form offers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AudienceChoice {
    /// Its id (the audience record's rkey).
    pub id: String,
    /// Its name.
    pub name: String,
}

impl ActionPanel {
    /// The words of the panel's `acknowledgeAccountSubjects` box.
    pub fn cascade_words(&self) -> &'static str {
        if self.account && !self.umbrae {
            CASCADE_CLOSES
        } else {
            CASCADE_ACKNOWLEDGES
        }
    }

    /// What the takedown form does, under its name.
    pub fn takedown_hint(&self) -> &'static str {
        if self.is_chat {
            "Record that this breaks the rules, with any strikes on the account. It stays where \
             it is, and nobody is told unless strikes change the account's standing."
        } else {
            "Take the subject down at its PDS and label it taken down, for a while or for good."
        }
    }

    /// What the reversal form does, under its name.
    pub fn reverse_hint(&self) -> &'static str {
        if self.is_chat {
            "Record that the takedown no longer stands, and take back its strikes."
        } else {
            "Lift the takedown and restore the subject."
        }
    }

    /// The permission part of the panel, from plain data: the subject's
    /// fields, the role's flags (`labels.apply`, `mutes`, the takedown
    /// check) and the selected labeler's gates: an Umbrae labeler takes
    /// nothing down and, when this build cannot load it, offers nothing; a
    /// labels-only labeler takes no moderation events; a kryphocron post of a
    /// labeler with no twin gets [`NO_TWIN_PANEL`] and no control. Label
    /// choices are added by [`Self::add_label_choices`].
    pub fn flags(role: Grants, csrf: &str, subject: &Subject, l: &LabelerFacts) -> Self {
        let mut p = Self {
            subject: subject.to_param(),
            convo: subject.convo_param().unwrap_or_default().to_owned(),
            csrf: csrf.to_owned(),
            is_record: matches!(subject.kind(), SubjectKind::Record(_)),
            account: matches!(subject.kind(), SubjectKind::Account),
            can_label: role.has(Permission::LabelsApply),
            can_mute: role.has(Permission::Mutes),
            can_takedown: roles::authorize_takedown(Some(role), subject).is_ok(),
            can_age_override: matches!(subject.kind(), SubjectKind::Account)
                && role.has(Permission::AgeAssuranceOverride),
            can_age_purge: matches!(subject.kind(), SubjectKind::Account)
                && role.has(Permission::AgeAssurancePurge),
            labeler_name: l.name.clone(),
            moderation: l.moderation,
            ..Self::default()
        };
        // A message takes no label; a conversation's label is the account's.
        // Both link to the account.
        let link = |text: &str, p: &mut Self| {
            if let Ok(a) = Subject::account(subject.did()) {
                p.account_link = super::nav::subject_link(&a);
                text.clone_into(&mut p.account_link_text);
            }
        };
        match subject.kind() {
            SubjectKind::Message { .. } => {
                p.can_label = false;
                p.is_chat = true;
                link("Act on the sender's account", &mut p);
            }
            SubjectKind::Convo { .. } => {
                p.labels_account = true;
                p.is_chat = true;
                link("Act on the account", &mut p);
            }
            SubjectKind::Account | SubjectKind::Record(_) | SubjectKind::Umbrae(_) => {}
        }
        // An Umbrae labeler takes nothing down; a build without Umbrae support
        // offers it nothing at all.
        if l.umbrae_id.is_some() {
            p.umbrae = true;
            // Only a community labeler takes anything down: a post in its
            // community's Umbrae, as its `!takedown` label there.
            p.umbrae_layer.clone_from(&l.layer);
            let community_post = crate::model::labeler::umbrae_gate::layer_takedown(
                &Event::new(EventType::Takedown, subject.clone(), ""),
                &l.layer,
            );
            p.can_takedown = p.can_takedown && community_post;
            // An Umbrae labeler holds no age assurance.
            p.can_age_override = false;
            p.can_age_purge = false;
            if !l.loadable {
                p.umbrae_unloadable = true;
                p.can_label = false;
                p.can_mute = false;
                return p;
            }
        }
        if !p.moderation {
            // A labels-only labeler takes no moderation events.
            p.can_label = false;
            p.can_mute = false;
            p.can_takedown = false;
            p.can_age_override = false;
            p.can_age_purge = false;
            return p;
        }
        let kryphocron = crate::model::labels::identity::kind_for_subject(subject)
            == crate::model::labels::LabelerKind::Kryphocron;
        if kryphocron && !l.twin {
            NO_TWIN_PANEL.clone_into(&mut p.no_twin);
            p.can_label = false;
            p.can_mute = false;
            p.can_takedown = false;
        }
        // An Umbrae post on a labeler that is not an Umbrae one: its Umbrae
        // layer is off (with it on, the session is seated there first).
        if subject.umbrae_uri().is_some() && l.umbrae_id.is_none() {
            crate::model::labeler::umbrae_gate::NO_UMBRAE_LAYER.clone_into(&mut p.no_twin);
            p.can_label = false;
            p.can_mute = false;
            p.can_takedown = false;
        }
        if p.open() {
            // Each plain form by the server's own two checks.
            p.plain_events = PLAIN_EVENTS
                .into_iter()
                .filter(|k| {
                    let ev = Event::new(*k, subject.clone(), "");
                    crate::xrpc::emit_event::authorize(Some(role), &ev).is_ok()
                        && Self::admits(l, *k, subject)
                })
                .map(EventType::action)
                .collect();
            p.can_label = p.can_label && Self::admits(l, EventType::Label, subject);
            p.can_mute = p.can_mute && Self::admits(l, EventType::Mute, subject);
            p.account_too = !(p.umbrae && p.umbrae_layer.twin);
        }
        p
    }

    /// Whether the panel shows the form of the plain event `action`
    /// ([`PLAIN_EVENTS`]).
    pub fn may(&self, action: &str) -> bool {
        self.plain_events.contains(&action)
    }

    /// Whether labeler `l`'s own rule takes an event of `kind` on `subject`:
    /// an Umbrae labeler's ([`umbrae_gate::admit_event_as`]); any other acts
    /// on no Umbrae post.
    ///
    /// [`umbrae_gate::admit_event_as`]: crate::model::labeler::umbrae_gate::admit_event_as
    fn admits(l: &LabelerFacts, kind: EventType, subject: &Subject) -> bool {
        if l.umbrae_id.is_none() {
            return subject.umbrae_uri().is_none();
        }
        let ev = Event::new(kind, subject.clone(), "");
        crate::model::labeler::umbrae_gate::admit_event_as(&ev, &l.layer).is_ok()
    }

    /// Whether the labeler's gates in [`Self::flags`] left the panel open: a
    /// loadable labeler, a moderation one, and not a kryphocron post of one
    /// with no twin.
    pub fn open(&self) -> bool {
        !self.umbrae_unloadable && self.moderation && self.no_twin.is_empty()
    }

    /// The divert's part: on a record with blobs, when a divert service is
    /// configured, on an open labeler that takes things down, to a member
    /// holding `divert` and the takedown's own gate (on a feed generator
    /// `takedowns.feedgen` too), the service, the record's covered blobs and
    /// the confirmation's lines. Otherwise nothing is offered.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn add_divert(
        &mut self,
        conn: &mut PgConnection,
        cfg: &PanelConfig,
        role: Grants,
        subject: &Subject,
    ) -> Result<(), sqlx::Error> {
        let Some(origin) = cfg.divert.as_deref() else {
            return Ok(());
        };
        let SubjectKind::Record(r) = subject.kind() else {
            return Ok(());
        };
        if !self.open() || self.umbrae || roles::authorize_divert(Some(role), subject).is_err() {
            return Ok(());
        }
        let uri = format!("at://{}/{}", subject.did(), r.path());
        let covered = crate::outbox::rows::covered_set(&mut *conn, &uri).await?;
        if covered.cids.is_empty() {
            return Ok(());
        }
        self.divert_cids = covered.list();
        origin.clone_into(&mut self.divert_service);
        self.divert_confirm = divert_confirm(origin, self.divert_cids.len());
        if subject.is_kryphocron_post() {
            self.divert_kryphocron = DIVERT_KRYPHOCRON.replace("{origin}", origin);
        }
        Ok(())
    }

    /// The CDN's part of the takedown form: on a record with blobs (its
    /// covered set, which a takedown invalidates), when a CDN sender is
    /// configured and the member may take it down, [`cdn_note`].
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn add_cdn(
        &mut self,
        conn: &mut PgConnection,
        cfg: &PanelConfig,
        subject: &Subject,
    ) -> Result<(), sqlx::Error> {
        let SubjectKind::Record(r) = subject.kind() else {
            return Ok(());
        };
        if !cfg.cdn.any_sender() || !self.can_takedown || !self.open() {
            return Ok(());
        }
        let uri = format!("at://{}/{}", subject.did(), r.path());
        let covered = crate::outbox::rows::covered_set(&mut *conn, &uri).await?;
        if !covered.cids.is_empty() {
            self.cdn_note = cdn_note(covered.cids.len());
        }
        Ok(())
    }

    /// The credential revocation's part: on an account, on an open labeler
    /// that takes things down, to a member holding `credentials.revoke`,
    /// when a PDS target is configured (the only PDS that takes the call;
    /// the server checks the account's PDS is one).
    pub fn add_revoke(&mut self, cfg: &PanelConfig, role: Grants, subject: &Subject) {
        self.revoke_credentials = matches!(subject.kind(), SubjectKind::Account)
            && self.open()
            && !self.umbrae
            && !cfg.targets.is_empty()
            && role.has(Permission::CredentialsRevoke);
        self.push_choice = cfg.appview && self.can_takedown && !self.umbrae && !self.is_chat;
    }

    /// The label choices: the labeler's active definitions `defs`, then the
    /// system values when `role` may apply them on `subject`.
    pub fn add_label_choices(&mut self, role: Grants, subject: &Subject, defs: Vec<LabelChoice>) {
        self.label_choices = defs;
        if roles::authorize_label_event(Some(role), subject, ["!hide"], []).is_ok() {
            self.label_choices
                .extend(SYSTEM_VALUES.iter().map(|(val, name)| LabelChoice {
                    val: (*val).to_owned(),
                    name: (*name).to_owned(),
                    severity: "system".into(),
                }));
        }
    }

    /// What the member of session `s` may do to `subject` on the selected
    /// labeler: [`Self::flags`], the label choices, the labels in force and
    /// whether it is taken down; none of the detail [`Self::gather`] adds
    /// (media, outbox, previews), so it is cheap for many subjects.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn offer(
        conn: &mut PgConnection,
        s: &Session,
        subject: &Subject,
    ) -> Result<Self, sqlx::Error> {
        // The panel acts for the session's selected labeler;
        // its status row, definitions and labels are that labeler's. Each
        // control shows by the member's role, and the server checks again.
        let facts = LabelerFacts::read(&mut *conn, s.labeler_id).await?;
        let mut p = Self::flags(s.role, &s.csrf, subject, &facts);
        if p.open() {
            labeler_parts(&mut *conn, s, subject, facts.umbrae_id.as_deref(), &mut p).await?;
        }
        let key = subject.status_key();
        let k = key.pred("");
        p.takendown = k
            .bind(
                sqlx::query_scalar(&format!(
                    "SELECT coalesce((SELECT takendown FROM moderation_subject_status
                                      WHERE labeler_id = $1 AND {}), false)",
                    k.render(2)
                ))
                .bind(s.labeler_id),
            )
            .fetch_one(&mut *conn)
            .await?;
        Ok(p)
    }

    /// Read what the panels show for `subject` to the member of session `s`:
    /// [`Self::offer`], then the detail.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn gather(
        pool: &PgPool,
        cfg: &PanelConfig,
        s: &Session,
        subject: &Subject,
    ) -> Result<Self, sqlx::Error> {
        let mut conn = pool.acquire().await?;
        let did = subject.did();
        let mut p = Self::offer(&mut conn, s, subject).await?;
        let reader = Reader::Member(&s.did);
        let open = opened::may_read(&mut conn, reader, subject).await?;
        if open {
            p.add_divert(&mut conn, cfg, s.role, subject).await?;
            p.add_cdn(&mut conn, cfg, subject).await?;
        }
        p.add_revoke(cfg, s.role, subject);
        if p.umbrae && p.open() {
            super::flag::panel_parts(&mut conn, s, subject, &mut p).await?;
        }
        let rows = may_write_rows(pool, &cfg.targets, did).await?;
        match subject.kind() {
            SubjectKind::Record(_) if !open => {
                COVERS_MEDIA.clone_into(&mut p.covers_media);
                if rows {
                    GATED_CIDS_WARNING.clone_into(&mut p.gated_warning);
                }
            }
            SubjectKind::Record(r) => {
                let uri = format!("at://{did}/{}", r.path());
                p.cid = sqlx::query_scalar::<_, Option<String>>(
                    "SELECT coalesce(
                         (SELECT current_cid FROM subject_record_state WHERE uri = $1),
                         (SELECT cid FROM subject_snapshot WHERE uri = $1
                          ORDER BY observed_at DESC, id DESC LIMIT 1))",
                )
                .bind(&uri)
                .fetch_one(&mut *conn)
                .await?
                .unwrap_or_default();
                record_media(&mut conn, reader, did, r.collection(), &uri, &mut p).await?;
                if subject.is_kryphocron_post() && rows {
                    GATED_CIDS_WARNING.clone_into(&mut p.gated_warning);
                }
                p.manual_reread =
                    s.role.has(Permission::Takedowns) && reread_offered(&mut conn, &uri).await?;
            }
            SubjectKind::Account => {
                let mut q = url::form_urlencoded::Serializer::new(String::new());
                q.append_pair("subject", did);
                p.suspension_url = format!("{SUSPENSION_PATH}?{}", q.finish());
            }
            // A chat subject has no record parts and no suspension; nor has
            // an Umbrae post (no media rows, no PDS to re-read).
            SubjectKind::Message { .. } | SubjectKind::Convo { .. } | SubjectKind::Umbrae(_) => {}
        }
        if s.role.has(Permission::ReindexResolve)
            && let Some(e) = subject.enforceable()
        {
            p.resolvable_notes = reindex::shown_notes(&mut conn, &e)
                .await?
                .iter()
                .map(|n| n.id)
                .collect();
        }
        if p.blob_choices.iter().any(|c| c.gated) {
            GATED_CIDS_WARNING.clone_into(&mut p.choice_warning);
        }
        // The pickers, from the instance settings. The
        // service DID owns them; they are read by key.
        let read = |key: &'static str| async move {
            let v: Option<serde_json::Value> = sqlx::query_scalar(
                "SELECT value FROM setting
                 WHERE scope = 'instance' AND key = $1 AND labeler_id = $2",
            )
            .bind(key)
            .bind(s.labeler_id)
            .fetch_optional(pool)
            .await?;
            Ok::<_, sqlx::Error>(v.and_then(|v| v.as_object().cloned()).unwrap_or_default())
        };
        p.policies = read(crate::model::settings::POLICY_LIST)
            .await?
            .values()
            .filter_map(|v| v.get("name").and_then(serde_json::Value::as_str))
            .map(str::to_owned)
            .collect();
        p.severities = read(crate::model::settings::SEVERITY_LEVELS)
            .await?
            .keys()
            .cloned()
            .collect();
        p.strike_url = {
            let mut q = url::form_urlencoded::Serializer::new(String::new());
            q.append_pair("subject", &subject.to_param());
            if let Some(c) = subject.convo_param() {
                q.append_pair("convo", c);
            }
            format!("{}?{}", super::strikes::PREVIEW_PATH, q.finish())
        };
        if p.takendown && p.can_takedown {
            p.reversal_preview =
                super::strikes::reversal_preview(pool, s.labeler_id, subject, &cfg.thresholds)
                    .await?;
        }
        // A reversal of an account may cancel its pending scheduled
        // takedowns too (scheduled actions are of accounts), shown to a
        // member who may cancel them.
        let account = matches!(subject.kind(), SubjectKind::Account);
        if p.takendown && p.can_takedown && account && s.role.has(Permission::Scheduled) {
            p.scheduled_pending =
                super::strikes::pending_scheduled(pool, s.labeler_id, did).await?;
        }
        // The automated strike email on the takedown form.
        if p.can_takedown && !p.takendown && account && super::compose::may_email(s.role) {
            match super::automated::offered(pool, cfg, did).await? {
                Some(true) => {
                    let mut q = url::form_urlencoded::Serializer::new(String::new());
                    q.append_pair("subject", &subject.to_param());
                    p.auto_email_url =
                        format!("{}?{}", super::automated::AUTOMATED_PATH, q.finish());
                }
                Some(false) => super::automated::CANT_EMAIL.clone_into(&mut p.cant_email),
                None => {}
            }
        }
        Ok(p)
    }
}

/// The selected labeler's parts past its gates ([`ActionPanel::flags`]):
/// its active definitions and the system values the role allows as the
/// label choices, and its labels in force on the subject as the negation
/// list (and an Umbrae labeler's audiences).
async fn labeler_parts(
    conn: &mut PgConnection,
    s: &Session,
    subject: &Subject,
    umbrae_id: Option<&str>,
    p: &mut ActionPanel,
) -> Result<(), sqlx::Error> {
    if p.can_label {
        // An Umbrae layer applies its labeler's definitions.
        let lists = crate::model::labeler::umbrae_gate::lists_of(&mut *conn, s.labeler_id).await?;
        let defs = crate::model::labeler::store::definitions(&mut *conn, lists).await?;
        let defs = defs
            .values
            .iter()
            .map(|d| LabelChoice {
                val: d.identifier.clone(),
                name: d
                    .locales
                    .iter()
                    .find(|l| l.lang == "en")
                    .or_else(|| d.locales.first())
                    .map_or_else(|| d.identifier.clone(), |l| l.name.clone()),
                severity: serde_json::to_value(d.severity)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default(),
            })
            .collect();
        p.add_label_choices(s.role, subject, defs);
    }
    // A message carries no labels.
    let Some(target) = subject.label_target() else {
        return Ok(());
    };
    // An Umbrae labeler's labels are its own records, read by Umbrae's
    // current-label rule; its label form also offers its audiences.
    if let Some(u) = umbrae_id {
        use crate::model::labeler::umbrae_gate;
        p.negations = umbrae_gate::values_in_force(&mut *conn, s.labeler_id, u, &target).await?;
        if p.can_label {
            p.audiences = umbrae_gate::audience_choices(&mut *conn, s.labeler_id)
                .await?
                .into_iter()
                .map(|(id, name)| AudienceChoice { id, name })
                .collect();
        }
        return Ok(());
    }
    let on = crate::model::labels::keys::uri_sql("l", &target);
    p.negations = on
        .bind(
            sqlx::query_scalar(&format!(
                "SELECT DISTINCT val FROM (
                     SELECT DISTINCT ON (l.src, l.cid, l.val) l.val, l.neg, l.exp
                     FROM label l JOIN labeler_identity i ON i.did = l.src
                     WHERE i.labeler_id = $1 AND {}
                     ORDER BY l.src, l.cid, l.val, l.id DESC
                 ) latest
                 WHERE NOT neg AND (exp IS NULL OR {} > clock_timestamp())
                   AND val NOT IN ('!takedown', '!suspend')
                 ORDER BY val",
                on.render(2),
                crate::model::labels::store::exp_time_sql("exp")
            ))
            .bind(s.labeler_id),
        )
        .fetch_all(&mut *conn)
        .await?;
    Ok(())
}

/// Whether the screen offers a manual re-read of `uri`: its E5 re-read has
/// stopped, or a report's row on it is
/// still `unavailable` or `not_found` with its retry ended.
async fn reread_offered(conn: &mut PgConnection, uri: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM subject_record_state
                        WHERE uri = $1 AND e5_reread_stopped_at IS NOT NULL)
             OR EXISTS (SELECT 1 FROM report_snapshot
                        WHERE uri = $1 AND status IN ('unavailable', 'not_found')
                          AND next_attempt_at = 'infinity')",
    )
    .bind(uri)
    .fetch_one(conn)
    .await
}

/// A record's covered set as the panels show it outside a reveal: its
/// clear-field CIDs, and the other records of the DID whose stored versions
/// name a covered blob in a clear field (or anywhere, in a public record),
/// those `reader` may read. The caller has asked whether `uri` is open.
async fn record_media(
    conn: &mut PgConnection,
    reader: Reader<'_>,
    did: &str,
    collection: &str,
    uri: &str,
    p: &mut ActionPanel,
) -> Result<(), sqlx::Error> {
    let collection = collection.to_owned();
    let covered = crate::outbox::rows::covered_set(&mut *conn, uri).await?;
    let blocks: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT value_cbor FROM subject_snapshot WHERE uri = $1")
            .bind(uri)
            .fetch_all(&mut *conn)
            .await?;
    let clear: BTreeSet<String> = blocks
        .iter()
        .flat_map(|b| clear_field_cids(&collection, b))
        .filter(|c| covered.cids.contains(c))
        .collect();
    p.covers_media = COVERS_MEDIA.to_owned();
    p.covered = clear.iter().cloned().collect();
    p.blob_choices = clear
        .iter()
        .map(|c| BlobChoice {
            cid: c.clone(),
            gated: false,
        })
        .collect();
    // A kryphocron post shows decoded on its screens, so its gated-field CIDs
    // of the covered set are offered too, marked gated, with the warning.
    if is_kryphocron_collection(&collection) {
        let gated: BTreeSet<String> = blocks
            .iter()
            .filter_map(|b| decode_block(b).ok())
            .flat_map(|v| {
                blob_cids(&v)
                    .iter()
                    .map(|c| c.canonical())
                    .collect::<Vec<_>>()
            })
            .filter(|c| covered.cids.contains(c) && !clear.contains(c))
            .collect();
        for cid in gated {
            p.blob_choices.push(BlobChoice { cid, gated: true });
        }
        if p.blob_choices.iter().any(|b| b.gated) {
            GATED_CIDS_WARNING.clone_into(&mut p.choice_warning);
        }
    }
    if covered.cids.is_empty() {
        return Ok(());
    }
    let others: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT uri, value_cbor FROM subject_snapshot WHERE did = $1 AND uri <> $2 ORDER BY uri, id",
    )
    .bind(did)
    .bind(uri)
    .fetch_all(&mut *conn)
    .await?;
    let mut shared = BTreeSet::new();
    for (other, block) in &others {
        let other_collection = split_uri(other).map(|(_, c, _)| c).unwrap_or_default();
        if clear_field_cids(other_collection, block)
            .iter()
            .any(|c| covered.cids.contains(c))
        {
            shared.insert(other.clone());
        }
    }
    let named: Vec<String> = shared.into_iter().collect();
    let open = opened::may_read_among(&mut *conn, reader, &named).await?;
    let list: Vec<String> = named.into_iter().filter(|u| open.has(u)).collect();
    if !list.is_empty() {
        p.shared = format!("{SHARED_LEAD}{}{SHARED_TAIL}", list.join(", "));
    }
    Ok(())
}

/// The action panels (included by the Subject screen, and by the report
/// detail with its report fields).
#[derive(Template)]
#[template(path = "action_panel.html")]
pub struct ActionPanelTemplate<'a> {
    /// The panels.
    pub panel: &'a ActionPanel,
    /// The report detail's fields and target, or `None` on the Subject
    /// screen.
    pub report: Option<&'a super::report_actions::ReportForm>,
}

/// A form's fields, in order (a key may repeat: `blob`).
#[derive(Debug, Clone, Default)]
pub(crate) struct Fields(Vec<(String, String)>);

impl Fields {
    /// The fields of a form body.
    pub(crate) fn parse(body: &[u8]) -> Self {
        Self(
            url::form_urlencoded::parse(body)
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect(),
        )
    }

    /// Every field, in order (the workspace carries them to its next
    /// chunk).
    pub(crate) fn pairs(&self) -> &[(String, String)] {
        &self.0
    }

    /// The first value of `name`, or empty.
    pub(crate) fn get(&self, name: &str) -> &str {
        self.0
            .iter()
            .find(|(k, _)| k == name)
            .map_or("", |(_, v)| v.as_str())
    }

    /// Every value of `name` taken out (the first returned), each zeroed
    /// when dropped: a secret the form carries.
    pub(crate) fn take_secret(&mut self, name: &str) -> zeroize::Zeroizing<String> {
        let mut first = None;
        self.0.retain_mut(|(k, v)| {
            if k != name {
                return true;
            }
            let taken = zeroize::Zeroizing::new(std::mem::take(v));
            if first.is_none() {
                first = Some(taken);
            }
            false
        });
        first.unwrap_or_else(|| zeroize::Zeroizing::new(String::new()))
    }

    /// The fields with `name` set to `value` alone.
    pub(crate) fn with(mut self, name: &str, value: &str) -> Self {
        self.0.retain(|(k, _)| k != name);
        self.0.push((name.to_owned(), value.to_owned()));
        self
    }

    /// The trimmed value of `name`, `None` when empty.
    pub(crate) fn text(&self, name: &str) -> Option<String> {
        let v = self.get(name).trim();
        (!v.is_empty()).then(|| v.to_owned())
    }

    /// Every non-empty value of `name`.
    pub(crate) fn all(&self, name: &str) -> Vec<String> {
        self.0
            .iter()
            .filter(|(k, v)| k == name && !v.is_empty())
            .map(|(_, v)| v.clone())
            .collect()
    }

    /// A checkbox.
    pub(crate) fn on(&self, name: &str) -> bool {
        matches!(self.get(name), "on" | "true" | "1")
    }

    /// The comma-separated values of every `name` field, in order, each
    /// once.
    pub(crate) fn list_all(&self, name: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (_, v) in self.0.iter().filter(|(k, _)| k == name) {
            for x in v.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                if !out.iter().any(|o| o == x) {
                    out.push(x.to_owned());
                }
            }
        }
        out
    }

    /// The comma-separated values of `name`.
    pub(crate) fn list(&self, name: &str) -> Vec<String> {
        self.get(name)
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .collect()
    }
}

/// The takedown, label and mute forms' "or hours" input beside the
/// duration select.
pub const DURATION_CUSTOM: &str = "duration_custom";

/// The duration a takedown, label or mute form posts, in hours: the "or
/// hours" input (`custom`) when filled, else the select's choice (`select`;
/// empty is permanent or no expiry). A form posting `duration` alone reads
/// as before.
pub(crate) fn pick_duration<'a>(select: &'a str, custom: &'a str) -> &'a str {
    if custom.trim().is_empty() {
        select
    } else {
        custom
    }
}

/// The panel's event, with the caller's raw blob CIDs; `Err` is a fixed
/// message for a `400`.
// The form's event types each read the fields of their own kind; every
// other type takes none, so those arms are a wildcard by intent.
#[allow(clippy::wildcard_enum_match_arm)]
pub(crate) fn build(f: &Fields, created_by: &str) -> Result<(Event, Vec<String>), &'static str> {
    // A report is filed through its own forms; the user flow's own
    // age-assurance event comes from outside, never from a member.
    let kind = EventType::from_action(f.get("action"))
        .filter(|k| !matches!(k, EventType::Report | EventType::AgeAssurance) && k.written_live())
        .ok_or("Unknown action.")?;
    let subject = parse_subject_in(f.get("subject"), Some(f.get("convo")))
        .ok_or("Not a DID or a record at-URI.")?;
    let is_record = matches!(subject.kind(), SubjectKind::Record(_));
    let mut ev = Event::new(kind, subject, created_by);
    if is_record && !f.get("cid").is_empty() {
        ev.subject_cid = Some(f.get("cid").to_owned());
    }
    let comment = f.get("comment").trim();
    if !comment.is_empty() {
        ev.comment = Some(comment.to_owned());
    }
    match kind {
        EventType::Comment => ev.sticky = f.on("sticky"),
        EventType::Takedown | EventType::Mute | EventType::Label => {
            let d = pick_duration(f.get("duration"), f.get(DURATION_CUSTOM)).trim();
            if !d.is_empty() {
                ev.duration_in_hours = Some(
                    d.parse::<i32>()
                        .ok()
                        .filter(|h| *h >= 0)
                        .ok_or("The duration must be a whole number of hours, 0 or more.")?,
                );
            }
        }
        // A tag's and a reporter mute's duration in hours (a
        // tag's 0 is none; a reporter mute's 0 is permanent); a
        // priority score 0–100.
        EventType::Tag | EventType::MuteReporter => {
            let d = f.get("duration").trim();
            if !d.is_empty() {
                let h = d
                    .parse::<i32>()
                    .map_err(|_| "The duration must be a whole number of hours.")?;
                ev.duration_in_hours =
                    Some(h).filter(|h| kind == EventType::MuteReporter || *h != 0);
            }
        }
        EventType::PriorityScore => {
            ev.priority_score = Some(
                f.get("score")
                    .trim()
                    .parse::<i32>()
                    .map_err(|_| "The score must be a whole number from 0 to 100.")?,
            );
        }
        _ => {}
    }
    match kind {
        EventType::Takedown | EventType::Acknowledge => {
            ev.acknowledge_account_subjects = !is_record && f.on("cascade");
            // "Push to": the ticked services, when the form asked.
            if kind == EventType::Takedown && f.on("push_shown") {
                ev.caller_services = f.all("push");
                if ev.caller_services.is_empty() {
                    return Err("Pick where to push the takedown: the PDS, the AppView or both.");
                }
            }
        }
        EventType::Label => {
            // Checkboxes, one value each; a comma-separated
            // value is still read as a list.
            ev.create_label_vals = f.list_all("create");
            ev.negate_label_vals = f.list_all("negate");
        }
        EventType::Tag => {
            ev.add_tags = f.list("add");
            ev.remove_tags = f.list("remove");
        }
        // The override's status (required) and access (optional).
        EventType::AgeAssuranceOverride => {
            let status = f.get("status").trim();
            if status.is_empty() {
                return Err("Pick the status to set.");
            }
            ev.age_override = Some(crate::model::age_assurance::Override {
                status: status.to_owned(),
                access: Some(f.get("access").trim().to_owned()).filter(|a| !a.is_empty()),
            });
        }
        _ => {}
    }
    // A divert's blobs are the ones it sends.
    let blobs = if matches!(
        kind,
        EventType::Label | EventType::Mute | EventType::Unmute | EventType::Divert
    ) {
        f.all("blob")
    } else {
        Vec::new()
    };
    Ok((ev, blobs))
}

/// What a divert's answer says when the divert itself was recorded and
/// only its follow-up takedown did not happen: the record already taken
/// down (no error), or the takedown failed (take it down separately).
fn diverted_anyway(ev: &Event, e: &XrpcError) -> Option<&'static str> {
    if ev.kind != EventType::Divert {
        return None;
    }
    if crate::model::events::is_already_taken_down(e) {
        return Some("Diverted; the record was already taken down.");
    }
    e.body()
        .message
        .as_deref()
        .filter(|m| m.starts_with("the divert was recorded as event"))
        .map(|_| "Diverted; take the record down separately.")
}

fn refusal(e: &XrpcError) -> Response {
    let b = e.body();
    let msg = b.message.as_deref().unwrap_or(b.error.as_ref());
    no_store(page(e.status(), "refused", &format!("{}: {msg}", b.error)))
}

/// `POST /ui/subject/action`.
pub async fn action(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let f = Fields::parse(&body);
    emit_panel(&st, &s, &f, None).await
}

/// The Subject screen's Resolve section's part in [`emit_panel`]
/// ([`super::resolve`]): the reports to close, linked to the event, and the
/// note to the reporter.
#[derive(Debug, Clone)]
pub(crate) struct Closing {
    /// The page subject.
    pub subject: Subject,
    /// The page subject's reports to close.
    pub ids: Vec<i64>,
    /// The note to the reporter.
    pub note: Option<String>,
    /// Where the answer goes back to (the page subject's screen).
    pub back: String,
}

/// A panel's event from fields `f`, written and followed up as `POST
/// /ui/subject/action` does; with `closing`, the reports it names are
/// closed with it, linked to it, by the event's `reportAction`.
pub(crate) async fn emit_panel(
    st: &UiState,
    s: &Session,
    f: &Fields,
    closing: Option<Closing>,
) -> Response {
    let (mut ev, blobs) = match build(f, &s.did) {
        Ok(x) => x,
        Err(m) => return no_store(page(StatusCode::BAD_REQUEST, "refused", m)),
    };
    // The event is the selected labeler's, signed and
    // recorded as it (the emit path routes it to that labeler's identity
    // and refuses a kryphocron post of a labeler with no twin). An Umbrae post
    // or repost is its Umbrae layer's: the event is written on that row,
    // never on the labeler's own. With no layer on, the refusal says what
    // to do.
    let seated = match super::layer::acting(&st.pool, s, &ev.subject).await {
        Ok(a) => a.id(s.labeler_id).map(|id| s.seated_on(id)),
        Err(e) => return Error::from(e).into_response(),
    };
    let Some(seated) = seated else {
        let e = crate::model::labeler::umbrae_gate::no_umbrae_layer();
        tracing::info!(
            event = "ui_event_refused",
            action = ev.kind.action(),
            by = %s.did,
            labeler = s.labeler_id,
            subject_kind = super::layer::subject_kind(&ev.subject),
            status = e.status().as_u16(),
            error = %e.body().error,
        );
        return refusal(&e);
    };
    let s = &seated;
    ev.labeler_id = s.labeler_id;
    let kind: Option<String> = match sqlx::query_scalar("SELECT kind FROM labeler WHERE id = $1")
        .bind(ev.labeler_id)
        .fetch_optional(&st.pool)
        .await
    {
        Ok(k) => k,
        Err(e) => return Error::from(e).into_response(),
    };
    if kind.as_deref() != Some("moderation") {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Select a moderation labeler to act on a subject.",
        ));
    }
    let Some(svc) = &st.service else {
        return no_store(page(
            StatusCode::SERVICE_UNAVAILABLE,
            "refused",
            "Events cannot be written here.",
        ));
    };
    // Back to the screen the form was on: its `return_to` (another of the
    // subject's views, such as Standing), else the subject's screen.
    let back = match (
        &closing,
        super::nav::return_to(f.get(super::nav::RETURN_TO)),
    ) {
        (Some(c), _) => c.back.clone(),
        (None, Some(to)) => to.to_owned(),
        // A form on the Manual labeling page goes back to it.
        (None, None) => super::nav::referer()
            .filter(|r| super::manual::is_manual(r))
            .unwrap_or_else(|| super::nav::subject_link(&ev.subject)),
    };
    let follow = match super::strikes::prepare(st, f, &mut ev).await {
        Ok(Ok(x)) => x,
        Ok(Err(m)) => return no_store(page(StatusCode::BAD_REQUEST, "refused", m)),
        Err(e) => return e.into_response(),
    };
    // The Resolve section: the page subject's reports, through the event's
    // `reportAction`, which names that subject when the event is the
    // account's.
    if let Some(c) = closing {
        ev.report_action = Some(crate::model::reports::action::ReportActionSpec {
            ids: c.ids,
            subjects: if ev.subject == c.subject {
                Vec::new()
            } else {
                vec![c.subject]
            },
            note: c.note,
            ..Default::default()
        });
    }
    let action = ev.kind.action();
    // The label form's audience field (an Umbrae labeler's only).
    let audience = f.text("audience").filter(|_| ev.kind == EventType::Label);
    let result = svc.emit_to(s.role, ev.clone(), blobs, audience).await;
    let umbrae = crate::model::labeler::umbrae_gate::is_umbrae_id(&st.pool, s.labeler_id).await;
    match result {
        Ok(id) => {
            crate::labeler_log!(umbrae, INFO, event = "ui_event_emitted", id, action, by = %s.did);
            let emitter = super::strikes::UiEmitter {
                svc: svc.as_ref(),
                role: s.role,
            };
            let automated = ev.kind == EventType::Takedown
                && f.on("auto_email")
                && !f.get("auto_content").trim().is_empty();
            let steps = match super::strikes::follow_up(st, &emitter, &ev, follow).await {
                Ok(mut steps) => {
                    super::strikes::cancel_scheduled_with(
                        &st.pool, s.role, &s.did, f, &ev, &mut steps,
                    )
                    .await;
                    steps
                }
                Err(e) => return Error::from(e).into_response(),
            };
            if automated {
                // The automated strike email follows, as its
                // own request from the page.
                super::automated::after_takedown(st, s, &ev, id, &steps, f, &back).await
            } else if steps.lines.is_empty() {
                // A case flow's form goes on to its next case, saying so.
                if super::registry::is_work(&back) {
                    super::registry::advance_to(&back)
                } else {
                    no_store(see_other(&back))
                }
            } else {
                super::strikes::steps_page(id, &steps, &s.csrf, &back)
            }
        }
        Err(e) => {
            crate::labeler_log!(umbrae, INFO, event = "ui_event_refused", action, by = %s.did, labeler = ev.labeler_id, subject_kind = super::layer::subject_kind(&ev.subject), status = e.status().as_u16(), error = %e.body().error);
            match diverted_anyway(&ev, &e) {
                Some(m) => no_store(page(StatusCode::OK, "Diverted", m)),
                None => refusal(&e),
            }
        }
    }
}

/// `POST /ui/subject/reread` (CSRF): a moderator's manual re-read of a
/// record subject, moderator+:
/// [`super::service::UiService::manual_reread`], past the refresh's
/// 5-minute pace; then back to the screen. A post the member may not read
/// is `403`, and nothing is read.
pub async fn manual_reread(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    if !s.role.has(Permission::Takedowns) {
        tracing::warn!(event = "ui_manual_reread_refused", did = %s.did, role = s.role.as_str());
        return no_store(page(
            StatusCode::FORBIDDEN,
            "refused",
            "Only a moderator or admin can start a manual re-read.",
        ));
    }
    let f = Fields::parse(&body);
    let subject = parse_subject(f.get("subject"));
    let Some((subject, uri)) = subject.and_then(|s| super::subject::record_uri(&s).map(|u| (s, u)))
    else {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "A manual re-read is of a record at-URI.",
        ));
    };
    let open = async {
        let mut c = st.pool.acquire().await?;
        opened::may_read(&mut c, Reader::Member(&s.did), &subject).await
    };
    match open.await {
        Ok(true) => {}
        Ok(false) => {
            return no_store(page(StatusCode::FORBIDDEN, "refused", opened::CLOSED_WORDS));
        }
        Err(e) => return Error::from(e).into_response(),
    }
    let Some(svc) = &st.service else {
        return no_store(page(
            StatusCode::SERVICE_UNAVAILABLE,
            "refused",
            "Records cannot be read here.",
        ));
    };
    match svc.manual_reread(&uri, subject.did()).await {
        Ok(()) => {
            tracing::info!(event = "ui_manual_reread", uri = %uri, by = %s.did);
            no_store(see_other(&super::nav::subject_link(&subject)))
        }
        Err(e) => {
            tracing::warn!(event = "ui_manual_reread_failed", uri = %uri, status = e.status().as_u16());
            refusal(&e)
        }
    }
}

/// The suspension-warning partial's query.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct SuspensionQuery {
    /// The account's DID.
    pub subject: String,
    /// The duration picked, in hours.
    pub duration: String,
    /// The "or hours" input, which wins when filled.
    pub duration_custom: String,
}

#[derive(Template)]
#[template(
    source = "{% if !text.is_empty() %}<p class=\"suspension-warning\">{{ text }}</p>{% endif %}",
    ext = "html"
)]
struct SuspensionTemplate<'a> {
    text: &'a str,
}

/// `GET /ui/subject/suspension-warning`: the account takedown's advisory
/// warning for the duration typed, from stored rows only; writes
/// nothing.
pub async fn suspension_warning(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<SuspensionQuery>,
) -> Response {
    if let Err(r) = signed_in(&st.pool, &headers).await {
        return r;
    }
    let Some(subject) =
        parse_subject(&q.subject).filter(|s| matches!(s.kind(), SubjectKind::Account))
    else {
        return no_store(page(StatusCode::BAD_REQUEST, "refused", "Not a DID."));
    };
    let hours = pick_duration(&q.duration, &q.duration_custom)
        .trim()
        .parse::<i64>()
        .unwrap_or(0);
    let warns = async {
        let rows = may_write_rows(&st.pool, &st.panel.targets, subject.did()).await?;
        let mut c = st.pool.acquire().await?;
        reindex::suspension_warns(&mut c, subject.did(), hours, rows, st.panel.restore_grace).await
    };
    match warns.await {
        Ok(w) => no_store(render(
            StatusCode::OK,
            &SuspensionTemplate {
                text: if w { reindex::SUSPENSION_WARNING } else { "" },
            },
        )),
        Err(e) => Error::from(e).into_response(),
    }
}
