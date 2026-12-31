//! The account screen's inbox preview tab and the appeal on the author's
//! behalf.
//!
//! `GET /ui/inbox?did=<did>`, every role: a tab beside the account's
//! subject screen (`/ui/subject?subject=<did>`; the subject screen of an
//! account subject is the account screen). It reads the account's
//! inbox through the same service layer as the `tools.ozone.inbox.*` reads,
//! with the `did` preview semantics: nothing here moves a watermark or
//! writes a row.
//!
//! - **Standing**: `getAccountStatus`, with `expiresAt`, whether the account
//!   is suspended or taken down now and whether it has active strikes.
//! - **Actioned subjects**: `listActionedSubjects` with its filter and sort;
//!   each row expands (`<details>`) to `getActionedSubject`'s enforcement,
//!   labels, action history with reversals, appeal state with
//!   `appealableUntil`, what was appealed, the outcome and what was done, and
//!   the reports summary. A kryphocron post
//!   shows its URI and the clear fields of its newest stored snapshot, read
//!   here from the snapshot (the inbox response carries none), never a
//!   gated field; the subject link opens the subject screen, where a
//!   kryphocron post shows decoded.
//! - **Reports filed**: `listReports`, each expanding to `getReport`'s
//!   resolution and what is true now of the reported account and post
//!   (`now_words`), linking to the report screen. As in the account's own
//!   inbox, a kryphocron post's own state isn't shown.
//! - **Notifications**: `listNotifications` with section, reason and unread
//!   filters, and the three unread counts.
//! - **Preferences**: read-only.
//!
//! The three lists are paged ("More" links, one section at a time).
//!
//! **Appeal on behalf** ([`appeal`], `POST /ui/inbox/appeal`, CSRF): on an
//! actioned subject the author could appeal now (`availableActions`), and on
//! the subject screen of a subject with an appealable action ([`form_for`]):
//! the action picked from the history, an optional reason, calling
//! `appealActionedSubject` as the member. A scope or membership refusal
//! (`400 SubjectOutOfScope`, `503 MembershipUnavailable`) is shown with the
//! note that the author can still appeal themselves.

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};

use super::actions::Fields;
use super::status::StatusView;
use super::subject::{FieldLine, version_fields};
use super::{UiState, csrf_field, csrf_refusal, no_store, page, render, see_other, signed_in};
use crate::error::{Error, XrpcError};
use crate::model::inbox::appeal::APPEALABLE_SQL;
use crate::model::inbox::inbox_appeal::NSID as APPEAL_NSID;
use crate::model::opened::{self, Reader};
use crate::model::subject::Subject;
use crate::xrpc::inbox::subjects::{Ctx, detail, list_page};
use crate::xrpc::inbox::{InboxLabeler, notifications, reports, status};
use crate::xrpc::moderation::Params;

/// The tab's path.
pub const INBOX_PATH: &str = "/ui/inbox";
/// The appeal form's target.
pub const APPEAL_PATH: &str = "/ui/inbox/appeal";
/// What the appeal form says (as the stock form), word for word.
pub const FILED_AS_AUTHOR: &str =
    "The appeal is filed in the author's name and goes to the moderation queue.";
/// The note under a scope or membership refusal, word for word.
pub const AUTHOR_CAN_STILL: &str = "The author can still appeal themselves.";
/// The notice after an appeal was filed.
pub const APPEAL_FILED: &str = "Appeal filed for the account.";

/// The tab's query: the account and each section's filters.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct InboxQuery {
    /// The account's DID.
    pub did: String,
    /// The actioned subjects' filter (`all`, `pending`, `resolved`,
    /// `unread`).
    pub filter: String,
    /// Their sort field (`updatedAt`, `createdAt`).
    pub sort: String,
    /// Their sort direction (`desc`, `asc`).
    pub direction: String,
    /// The notifications' section, or empty for all.
    pub section: String,
    /// The notifications' reason, or empty for all.
    pub reason: String,
    /// `true`: unread notifications only.
    pub unread: String,
    /// `appealed` after an appeal on behalf.
    pub notice: String,
    /// The actioned subjects' page cursor.
    pub subjects_cursor: String,
    /// The reports filed' page cursor.
    pub reports_cursor: String,
    /// The notifications' page cursor.
    pub notifications_cursor: String,
}

/// One action on an actioned subject's history.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActionLine {
    /// The public action type.
    pub kind: String,
    /// When.
    pub at: String,
    /// Its label values, comma-separated, or empty.
    pub labels: String,
    /// A takedown's scope, or empty.
    pub scope: String,
    /// A timed takedown's end, or empty.
    pub expires: String,
    /// When it was reversed, or empty.
    pub reversed: String,
}

/// An appealable event the appeal form offers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppealChoice {
    /// The event id (`actionRef`).
    pub id: i64,
    /// Its words.
    pub text: String,
}

/// The appeal-on-behalf form.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppealForm {
    /// The subject (DID or at-URI).
    pub subject: String,
    /// A record's CID, or empty.
    pub cid: String,
    /// The appealable events, newest first.
    pub choices: Vec<AppealChoice>,
    /// Where to go after filing.
    pub back: String,
}

/// One actioned subject.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubjectRow {
    /// The DID or at-URI.
    pub subject: String,
    /// Its subject screen.
    pub link: String,
    /// A kryphocron post.
    pub kryphocron: bool,
    /// A kryphocron post's clear fields from its newest stored snapshot.
    pub clear: Vec<FieldLine>,
    /// The latest action's type.
    pub latest: String,
    /// The enforcement state and scope.
    pub enforcement: String,
    /// The enforced labels, comma-separated, or empty.
    pub labels: String,
    /// The appeal state.
    pub appeal: String,
    /// `appealableUntil`, or empty.
    pub appealable_until: String,
    /// What was appealed, in words, or empty.
    pub appealed: String,
    /// The appeal outcome, or empty.
    pub outcome: String,
    /// What an approval did, in words, or empty.
    pub resolution_action: String,
    /// Read against the account's watermark.
    pub read: bool,
    /// The history, newest first.
    pub actions: Vec<ActionLine>,
    /// The reports summary, or empty.
    pub reports: String,
    /// The appeal form, while the author could appeal.
    pub form: Option<AppealForm>,
}

/// One report the account filed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FiledLine {
    /// The report id.
    pub id: i64,
    /// The subject.
    pub subject: String,
    /// The reason type.
    pub reason_type: String,
    /// `pending` or `resolved`.
    pub status: String,
    /// The resolution's words, or empty.
    pub resolution: String,
    /// What is true now of its subject (`now_words`).
    pub now: Vec<&'static str>,
    /// When filed.
    pub created: String,
}

/// One notification.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NotificationLine {
    /// The reason.
    pub reason: String,
    /// What it is about.
    pub target: String,
    /// Read against the section's watermark.
    pub read: bool,
    /// When.
    pub at: String,
}

/// Everything the tab shows; plain data.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InboxView {
    /// The account.
    pub did: String,
    /// The account's subject screen.
    pub subject_link: String,
    /// This tab.
    pub inbox_link: String,
    /// The standing.
    pub standing: String,
    /// The standing's `updatedAt`.
    pub standing_updated: String,
    /// The running suspension's end, or empty.
    pub standing_expires: String,
    /// What is in force on the account now, in words.
    pub in_force: String,
    /// Whether the account has active strikes.
    pub active_strikes: bool,
    /// The actioned subjects.
    pub subjects: Vec<SubjectRow>,
    /// Their filter.
    pub filter: String,
    /// Their sort field.
    pub sort: String,
    /// Their sort direction.
    pub direction: String,
    /// The next page of actioned subjects, or empty.
    pub subjects_next: String,
    /// The reports filed.
    pub filed: Vec<FiledLine>,
    /// The next page of reports filed, or empty.
    pub filed_next: String,
    /// The notifications.
    pub notifications: Vec<NotificationLine>,
    /// The next page of notifications, or empty.
    pub notifications_next: String,
    /// Their section filter.
    pub section: String,
    /// Their reason filter.
    pub reason: String,
    /// Unread only.
    pub unread: bool,
    /// The unread counts: reports.
    pub unread_reports: i64,
    /// Subjects.
    pub unread_subjects: i64,
    /// Account status.
    pub unread_account: i64,
    /// The preferences.
    pub pref_reports: bool,
    /// See [`Self::pref_reports`].
    pub pref_account: bool,
    /// See [`Self::pref_reports`].
    pub pref_labels: bool,
    /// The notice, or empty.
    pub notice: String,
    /// The CSRF token (the appeal forms).
    pub csrf: String,
}

/// What `getReport`'s `report` says is true now of the reported account and
/// record, in the stock UI's words. Moderation's own state on the account
/// comes before what its host says; empty when nothing is in force or known.
fn now_words(report: &Value) -> Vec<&'static str> {
    let mut out = Vec::new();
    let account = &report["accountStatus"];
    let hosting = account["hosting"].as_str();
    let state = match account["enforcement"].as_str() {
        None | Some("none") => hosting,
        in_force => in_force,
    };
    match state {
        Some("takendown") => out.push("Account taken down"),
        Some("suspended") => out.push("Account suspended"),
        _ => {}
    }
    match hosting {
        Some("deleted") => out.push("Account deleted"),
        Some("deactivated") => out.push("Account deactivated"),
        _ => {}
    }
    if report["subjectStatus"]["takendown"] == true {
        out.push("Content taken down by moderation");
    }
    if report["subjectStatus"]["deleted"] == true {
        out.push("Content deleted");
    }
    out
}

/// What is in force on the account, from `getAccountStatus`'s `enforcement`.
fn in_force_words(e: &Value) -> String {
    match (e["state"].as_str(), e["expiresAt"].as_str()) {
        (Some("takendown"), _) => "Account taken down".to_owned(),
        (Some("suspended"), Some(t)) => format!("Account suspended until {t}"),
        (Some("suspended"), None) => "Account suspended".to_owned(),
        _ => "Nothing in force on the account".to_owned(),
    }
}

/// An `appealedAction` or `resolutionAction` in words; empty for none.
fn appeal_words(v: &Value) -> String {
    match v.as_str() {
        Some("takedown") => "a takedown",
        Some("label") => "a label",
        Some("takedownReversed") => "takedown reversed",
        Some("labelRemoved") => "label removed",
        _ => "",
    }
    .to_owned()
}

fn text(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_owned()
}

fn subject_of(v: &Value) -> String {
    v["uri"]
        .as_str()
        .or(v["did"].as_str())
        .unwrap_or_default()
        .to_owned()
}

fn link_of(subject: &str) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    s.append_pair("subject", subject);
    format!("/ui/subject?{}", s.finish())
}

/// The tab's link for `did`.
pub fn inbox_link(did: &str) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    s.append_pair("did", did);
    format!("{INBOX_PATH}?{}", s.finish())
}

/// A time in a list of choices, where only plain text fits.
fn when(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M UTC").to_string()
}

fn action_line(a: &Value) -> ActionLine {
    ActionLine {
        kind: text(&a["type"]),
        at: text(&a["createdAt"]),
        labels: a["labels"]
            .as_array()
            .map(|l| l.iter().map(text).collect::<Vec<_>>().join(", "))
            .unwrap_or_default(),
        scope: text(&a["scope"]),
        expires: text(&a["expiresAt"]),
        reversed: text(&a["reversedAt"]),
    }
}

fn enforcement_words(e: &Value) -> (String, String) {
    let mut s = text(&e["state"]);
    if let Some(sc) = e["scope"].as_str() {
        s.push_str(&format!(" ({sc})"));
    }
    if let Some(x) = e["expiresAt"].as_str() {
        s.push_str(&format!(" until {x}"));
    }
    let labels = e["labels"]
        .as_array()
        .map(|l| l.iter().map(text).collect::<Vec<_>>().join(", "))
        .unwrap_or_default();
    (s, labels)
}

/// A kryphocron post's clear fields from its newest stored snapshot:
/// the compat serializer's, so the gated fields never reach the page. None
/// for a post `member` may not read.
async fn clear_fields(
    conn: &mut PgConnection,
    member: &str,
    uri: &str,
) -> Result<Vec<FieldLine>, sqlx::Error> {
    if !opened::may_read_among(&mut *conn, Reader::Member(member), &[uri])
        .await?
        .has(uri)
    {
        return Ok(Vec::new());
    }
    let block: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT value_cbor FROM subject_snapshot WHERE uri = $1
         ORDER BY observed_at DESC, id DESC LIMIT 1",
    )
    .bind(uri)
    .fetch_optional(conn)
    .await?;
    let collection = crate::model::subject::POST_PRIVATE;
    Ok(block
        .and_then(|b| version_fields(collection, &b))
        .map(|(f, _)| f)
        .unwrap_or_default())
}

/// The appeal form for `subject` and member `member` on labeler
/// `labeler_id` (the session's), when the subject has an appealable action
/// there; `back` the page to return to. The form files in the same labeler
/// ([`appeal`]).
///
/// # Errors
///
/// A database error.
pub async fn form_for(
    pool: &PgPool,
    labeler_id: i64,
    _member: &str,
    subject: &Subject,
    back: &str,
) -> Result<Option<AppealForm>, sqlx::Error> {
    // Appeals are of an account or a record only.
    if subject.enforceable().is_none() {
        return Ok(None);
    }
    let mut conn = pool.acquire().await?;
    // An Umbrae labeler's actions are not appealable (the server refuses
    // an appeal there), so no form is offered.
    if crate::model::labeler::umbrae_gate::umbrae_id_of(&mut conn, labeler_id)
        .await?
        .is_some()
    {
        return Ok(None);
    }
    type Row = (i64, String, Vec<String>, Option<String>, DateTime<Utc>);
    // The session labeler's events.
    let key = subject.event_key();
    let k = key.pred("");
    let rows: Vec<Row> = k
        .bind(
            sqlx::query_as(&format!(
                "SELECT id, action, create_label_vals, subject_cid, created_at
                 FROM moderation_event
                 WHERE labeler_id = $1 AND {} AND {APPEALABLE_SQL}
                 ORDER BY id DESC",
                k.render(2)
            ))
            .bind(labeler_id),
        )
        .fetch_all(&mut *conn)
        .await?;
    if rows.is_empty() {
        return Ok(None);
    }
    let cid = rows.iter().find_map(|r| r.3.clone()).unwrap_or_default();
    let choices = rows
        .into_iter()
        .map(|(id, action, vals, _, at)| AppealChoice {
            id,
            text: if action == "modEventTakedown" {
                format!("#{id} takedown at {}", when(at))
            } else {
                format!("#{id} label {} at {}", vals.join(", "), when(at))
            },
        })
        .collect();
    Ok(Some(AppealForm {
        subject: subject.to_param(),
        cid,
        choices,
        back: back.to_owned(),
    }))
}

fn or(v: &str, default: &str) -> String {
    if v.is_empty() { default } else { v }.to_owned()
}

fn params(pairs: &[(&str, &str)]) -> Params {
    Params::from_pairs(
        pairs
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    )
}

/// Labeler `labeler_id` as the inbox reads it: the primary's from the UI's
/// state, another's from its registry rows (the screens read the
/// selected labeler's case space).
async fn inbox_labeler(st: &UiState, labeler_id: i64) -> Result<InboxLabeler, sqlx::Error> {
    if labeler_id == crate::model::labeler::PRIMARY {
        return Ok(InboxLabeler {
            id: labeler_id,
            public: st.service_did.clone(),
            kryphocron: Some(st.kryphocron_labeler_did.clone()),
        });
    }
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT side, did FROM labeler_identity WHERE labeler_id = $1")
            .bind(labeler_id)
            .fetch_all(&st.pool)
            .await?;
    let did_of = |side: &str| rows.iter().find(|(s, _)| s == side).map(|(_, d)| d.clone());
    Ok(InboxLabeler {
        id: labeler_id,
        public: did_of("public").unwrap_or_default(),
        kryphocron: did_of("kryphocron"),
    })
}

impl InboxView {
    /// The link to the page after the listed `answer` (its `cursor`), as the
    /// query's `key`, with every section's filters, at the section `anchor`;
    /// empty when it is the last. The other sections start at their first
    /// page again.
    fn next_page(&self, key: &str, answer: &Value, anchor: &str) -> String {
        let Some(c) = answer["cursor"].as_str() else {
            return String::new();
        };
        let to = super::screens::href(
            INBOX_PATH,
            &[
                ("did", self.did.as_str()),
                ("filter", self.filter.as_str()),
                ("sort", self.sort.as_str()),
                ("direction", self.direction.as_str()),
                ("section", self.section.as_str()),
                ("reason", self.reason.as_str()),
                ("unread", if self.unread { "true" } else { "" }),
                (key, c),
            ],
        );
        format!("{to}#{anchor}")
    }

    /// Read the tab for `did` in labeler `labeler_id`'s case space as member
    /// `member` (read-only: no watermark, no row).
    ///
    /// # Errors
    ///
    /// A bad filter (`400`) or a database error.
    pub async fn gather(
        st: &UiState,
        labeler_id: i64,
        member: &str,
        q: &InboxQuery,
    ) -> Result<Self, Error> {
        let pool = &st.pool;
        let did = q.did.as_str();
        let now = crate::xrpc::compat::db_now(pool).await?;
        let labeler = inbox_labeler(st, labeler_id).await?;
        let scope = [labeler.clone()];
        let ctx = Ctx {
            labeler: labeler.clone(),
            service_did: &st.service_did,
            window_months: st.panel.appeal_window_months,
            now,
            policy_default_url: &st.panel.policy_default_url,
        };
        let back = inbox_link(did);
        let mut v = Self {
            did: did.to_owned(),
            subject_link: link_of(did),
            inbox_link: back.clone(),
            filter: or(&q.filter, "all"),
            sort: or(&q.sort, "updatedAt"),
            direction: or(&q.direction, "desc"),
            section: q.section.clone(),
            reason: q.reason.clone(),
            unread: q.unread == "true",
            notice: if q.notice == "appealed" {
                APPEAL_FILED
            } else {
                ""
            }
            .to_owned(),
            ..Self::default()
        };
        let s = status::account_status(pool, labeler.id, &labeler.public, did, now).await?;
        v.standing = text(&s["standing"]);
        v.standing_updated = text(&s["updatedAt"]);
        v.standing_expires = text(&s["expiresAt"]);
        v.in_force = in_force_words(&s["enforcement"]);
        v.active_strikes = s["hasActiveStrikes"] == true;

        let list = list_page(
            pool,
            &ctx,
            &scope,
            did,
            &params(&[
                ("filter", v.filter.as_str()),
                ("sortField", v.sort.as_str()),
                ("sortDirection", v.direction.as_str()),
                ("cursor", q.subjects_cursor.as_str()),
            ]),
        )
        .await?;
        v.subjects_next = v.next_page("subjects_cursor", &list, "inbox-subjects");
        let mut conn = pool.acquire().await?;
        for item in list["subjects"].as_array().into_iter().flatten() {
            let subject = subject_of(&item["subject"]);
            let d = detail(
                pool,
                &ctx,
                did,
                &params(&[("subject", subject.as_str()), ("limit", "100")]),
            )
            .await?;
            let (enforcement, labels) = enforcement_words(&d["enforcement"]);
            let parsed = super::subject::parse_subject(&subject);
            let kryphocron = parsed.as_ref().is_some_and(Subject::is_kryphocron_post);
            let clear = if kryphocron {
                clear_fields(&mut conn, member, &subject).await?
            } else {
                Vec::new()
            };
            let offered = item["availableActions"]
                .as_array()
                .is_some_and(|a| a.iter().any(|x| x == "appeal"));
            let form = match (&parsed, offered) {
                (Some(p), true) => form_for(pool, labeler_id, member, p, &back).await?,
                _ => None,
            };
            let r = &d["reports"];
            v.subjects.push(SubjectRow {
                link: link_of(&subject),
                kryphocron,
                clear,
                latest: text(&item["latestAction"]["type"]),
                enforcement,
                labels,
                appeal: text(&d["appeal"]["state"]),
                appealable_until: text(&d["appeal"]["appealableUntil"]),
                appealed: appeal_words(&d["appeal"]["appealedAction"]),
                outcome: text(&d["appeal"]["outcome"]),
                resolution_action: appeal_words(&d["appeal"]["resolutionAction"]),
                read: item["isRead"] == true,
                actions: d["actions"]
                    .as_array()
                    .map(|a| a.iter().map(action_line).collect())
                    .unwrap_or_default(),
                reports: if r.is_object() {
                    format!(
                        "reported for {} from {} to {}",
                        r["reasonTypes"]
                            .as_array()
                            .map(|t| t.iter().map(text).collect::<Vec<_>>().join(", "))
                            .unwrap_or_default(),
                        text(&r["firstReportedOn"]),
                        text(&r["lastReportedOn"])
                    )
                } else {
                    String::new()
                },
                form,
                subject,
            });
        }

        let filed = reports::list(
            pool,
            &scope,
            did,
            &params(&[("cursor", q.reports_cursor.as_str())]),
        )
        .await?;
        v.filed_next = v.next_page("reports_cursor", &filed, "inbox-reports");
        for item in filed["reports"].as_array().into_iter().flatten() {
            let id = item["id"].as_i64().unwrap_or_default();
            let id_text = id.to_string();
            let g = reports::get(
                pool,
                labeler.id,
                &labeler.public,
                did,
                &params(&[("id", id_text.as_str())]),
            )
            .await?;
            let res = &g["resolution"];
            let resolution = if res.is_object() {
                let mut w = format!("{} at {}", text(&res["outcome"]), text(&res["resolvedAt"]));
                if let Some(a) = res["actionTaken"].as_str() {
                    w.push_str(&format!(", {a}"));
                }
                if let Some(sc) = res["scope"].as_str() {
                    w.push_str(&format!(" ({sc})"));
                }
                w
            } else {
                String::new()
            };
            v.filed.push(FiledLine {
                id,
                subject: subject_of(&item["subject"]),
                reason_type: text(&item["reasonType"]),
                status: text(&item["status"]),
                resolution,
                now: now_words(&g["report"]),
                created: text(&item["createdAt"]),
            });
        }

        let unread = if v.unread { "true" } else { "" };
        let notes = notifications::list(
            pool,
            &[labeler.id],
            did,
            &params(&[
                ("section", v.section.as_str()),
                ("reasons", v.reason.as_str()),
                ("unreadOnly", unread),
                ("cursor", q.notifications_cursor.as_str()),
            ]),
        )
        .await?;
        v.notifications_next = v.next_page("notifications_cursor", &notes, "inbox-notifications");
        for n in notes["notifications"].as_array().into_iter().flatten() {
            let t = &n["target"];
            let mut target = subject_of(&t["subject"]);
            if let Some(id) = t["reportId"].as_i64() {
                target = format!("report {id} on {target}");
            }
            if let Some(o) = t["appealOutcome"].as_str() {
                target.push_str(&format!(" ({o})"));
            }
            v.notifications.push(NotificationLine {
                reason: text(&n["reason"]),
                target,
                read: n["isRead"] == true,
                at: text(&n["createdAt"]),
            });
        }
        let (r, s, a) = notifications::unread_counts(pool, &[labeler.id], did).await?;
        (v.unread_reports, v.unread_subjects, v.unread_account) = (r, s, a);
        let p = notifications::preferences(pool, did).await?;
        v.pref_reports = p["preferences"]["reports"] == true;
        v.pref_account = p["preferences"]["account"] == true;
        v.pref_labels = p["preferences"]["labels"] == true;
        Ok(v)
    }
}

/// The tab.
#[derive(Template)]
#[template(path = "inbox.html")]
pub struct InboxTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The tab.
    pub v: &'a InboxView,
}

/// The appeal form alone (the subject screen embeds it).
#[derive(Template)]
#[template(path = "appeal_form.html")]
pub struct AppealFormTemplate<'a> {
    /// The form.
    pub form: &'a AppealForm,
    /// The CSRF token.
    pub csrf: &'a str,
}

/// `GET /ui/inbox`.
pub async fn inbox(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<InboxQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if crate::config::Did::parse(&q.did).is_none() {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Not an account DID.",
        ));
    }
    let mut v = match InboxView::gather(&st, s.labeler_id, &s.did, &q).await {
        Ok(v) => v,
        Err(e) => return super::screens::failed(e),
    };
    v.csrf = s.csrf.clone();
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    no_store(render(
        StatusCode::OK,
        &InboxTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            v: &v,
        },
    ))
}

/// The `appealActionedSubject` body of the form `f`.
fn appeal_body(f: &Fields) -> Result<Value, XrpcError> {
    let subject = f
        .text("subject")
        .ok_or_else(|| XrpcError::invalid_request("subject is required"))?;
    let mut b = if subject.starts_with("did:") {
        json!({"subject": {"$type": "com.atproto.admin.defs#repoRef", "did": subject}})
    } else {
        json!({"subject": {"$type": "com.atproto.repo.strongRef", "uri": subject,
                           "cid": f.get("cid")}})
    };
    if let Some(a) = f.text("action") {
        let id: i64 = a
            .parse()
            .map_err(|_| XrpcError::invalid_request("Invalid action"))?;
        b["action"] = json!({"$type": format!("{APPEAL_NSID}#actionRef"), "id": id});
    }
    if let Some(r) = f.text("reason") {
        b["reason"] = r.into();
    }
    Ok(b)
}

/// The page to go back to: a tab or subject screen path, else the tab.
fn back_of(f: &Fields) -> String {
    match super::nav::return_to(f.get("back")) {
        Some(b) if b.starts_with("/ui/inbox?") || b.starts_with("/ui/subject?") => b.to_owned(),
        _ => INBOX_PATH.to_owned(),
    }
}

/// `POST /ui/inbox/appeal` (CSRF): the appeal on the author's behalf
/// (module docs).
pub async fn appeal(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let f = Fields::parse(&body);
    let r = async {
        let b = appeal_body(&f)?;
        let Some(svc) = &st.service else {
            return Err(XrpcError::internal());
        };
        svc.inbox_appeal(
            s.labeler_id,
            &s.did,
            serde_json::to_vec(&b).unwrap_or_default(),
        )
        .await
    }
    .await;
    match r {
        Ok(()) => {
            tracing::info!(event = "ui_inbox_appeal_filed", by = %s.did);
            let back = back_of(&f);
            let sep = if back.contains('?') { '&' } else { '?' };
            no_store(see_other(&format!("{back}{sep}notice=appealed")))
        }
        Err(e) => {
            let b = e.body();
            let mut message = format!("{}: {}", b.error, b.message.as_deref().unwrap_or_default());
            if matches!(&*b.error, "SubjectOutOfScope" | "MembershipUnavailable") {
                message.push(' ');
                message.push_str(AUTHOR_CAN_STILL);
            }
            no_store(page(e.status(), "refused", &message))
        }
    }
}
