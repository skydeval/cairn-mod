//! What the report screen's forms preselect about closing reports, by the
//! labeler's settings ([`crate::model::report_closure`]).
//!
//! The label, takedown and reversal forms and the Resolve card ask
//! [`fields`] as the member picks (htmx, no inline script): the rule that
//! matches the action as picked gives the reports to close with it, and
//! whether to close the others as no action after it. The answer carries
//! [`KEY`], which names the rule and how it applies. While that stays the
//! same the form is left alone, so what the member changed is kept.
//!
//! A submitted form carries the key back (`choice`). The rule is looked up
//! again from the action itself; when it is no longer the one the form
//! showed, nothing is sent. A form without a key (no rule matched, or no
//! script ran) closes what it always did.
//!
//! **What will close is said** beside the choices: where the reports are (the
//! post, the account, its other posts and chats), and for which reasons the
//! others close. Choices that contradict each other are refused with nothing
//! sent: the box that closes all of an account's reports
//! ([`super::actions::CASCADE_CLOSES`]) with one that keeps some open, and a
//! note to a reporter whose report stays open.
//!
//! The rules choose; the server's own checks on `reportAction` and
//! `closeReports` decide.

#![deny(clippy::wildcard_enum_match_arm)]

use askama::Template;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use sha2::Digest;
use sqlx::PgPool;

use super::actions::{DURATION_CUSTOM, Fields, pick_duration};
use super::report_actions::{default_report_types, queue_types};
use super::resolve::{Outcome, primary_of};
use super::session::Session;
use super::{UiState, no_store, page, render, signed_in};
use crate::auth::roles::Permission;
use crate::error::Error;
use crate::model::events::{APPEAL_REASONS, EventType};
use crate::model::report_closure::{self, Config, Rule, Target};
use crate::model::reports::action::ReportActionSpec;
use crate::model::reports::is_appeal;
use crate::model::settings;
use crate::model::subject::{Subject, SubjectKind, SubjectType};
use crate::xrpc::report::close::CloseRequest;
use crate::xrpc::report::views::ReportRow;

/// The form field that names the rule shown.
pub const KEY: &str = "closing_key";
/// The "close the others as no action" box.
pub const OTHERS: &str = "close_others";
/// The refusal when the rule a form showed no longer applies.
pub const CHANGED: &str = "What this closes changed while the form was open, so nothing was sent. \
     The choices below are filled in again: check the reports they close and submit again.";
/// What makes the forms ask for their fields again: an `HX-Trigger` event of
/// the [`CHANGED`] refusal, which `hx-trigger` of the fields waits for.
pub const ASK_AGAIN: &str = "closing-changed";
/// The refusal of the box that closes all of the account's reports beside a
/// choice that leaves some open or closes them as no action.
pub const CONTRADICTS: &str = "The box to also close the account's open reports closes them all \
     with the action, appeals included. Untick it, or pick \"this report\" or \"reports of these \
     types\" and leave the other reports' box unticked.";
/// The refusal of a note with no report to go with.
pub const NOTE_ALONE: &str = "Every report stays open, so the note to the reporter would not be \
     sent. Pick which reports close, or clear the note.";

/// An action on a report, as a rule reads it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Act<'a> {
    /// The event.
    pub kind: EventType,
    /// It is the account's, on a report about something of the account's.
    pub to_account: bool,
    /// A takedown's length (`None` and 0: permanent).
    pub hours: Option<i32>,
    /// The policy picked.
    pub policy: Option<&'a str>,
}

/// What the matching rule offers for one action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Offer {
    /// It, and how it applies.
    key: String,
    /// The event is the account's.
    on_account: bool,
    /// The report is about something else of the account's.
    to_account: bool,
    /// What the report is about, in words ("the post").
    what: &'static str,
    /// The report's own subject is reached by reason too, in an account's
    /// event.
    subject_too: bool,
    /// The rule picks the reasons to close with the action (a takedown's
    /// only); else they are the form's usual ones.
    configured: bool,
    /// The scope preselected.
    scope: &'static str,
    /// The reasons preselected.
    types: Vec<String>,
    /// The account's subjects reached, for its permanent takedown.
    kinds: Vec<SubjectType>,
    /// The others, when the rule closes them and the member may.
    others: Option<Others>,
}

/// The other reports a rule closes as no action.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Others {
    /// On everything the account owns.
    all_owned: bool,
    /// The reasons that may close.
    reasons: Vec<String>,
    /// The ones left open by the settings, appeals aside.
    never: Vec<String>,
}

/// `subject` as a rule names it.
fn rule_subject(subject: &Subject) -> &'static str {
    match subject.kind() {
        SubjectKind::Account => report_closure::ACCOUNT,
        SubjectKind::Record(_) | SubjectKind::Umbrae(_) => report_closure::RECORD,
        SubjectKind::Message { .. } => report_closure::MESSAGE,
        SubjectKind::Convo { .. } => report_closure::CONVERSATION,
    }
}

/// The event as a rule names it, for the ones the settings cover.
// Every other event is outside the settings.
#[allow(clippy::wildcard_enum_match_arm)]
fn rule_event(kind: EventType) -> Option<&'static str> {
    match kind {
        EventType::Takedown => Some(report_closure::TAKEDOWN),
        EventType::Label => Some(report_closure::LABEL),
        EventType::ReverseTakedown => Some(report_closure::REVERSE),
        _ => None,
    }
}

fn kind_of(name: &str) -> Option<SubjectType> {
    match name {
        "account" => Some(SubjectType::Account),
        "record" => Some(SubjectType::Record),
        "message" => Some(SubjectType::Message),
        "conversation" => Some(SubjectType::Convo),
        _ => None,
    }
}

/// The labeler's settings. A stored value cairn can't read is no settings;
/// Configure → Report closing says so.
pub(crate) async fn stored(
    pool: &PgPool,
    service_did: &str,
    labeler_id: i64,
) -> Result<Option<Config>, sqlx::Error> {
    let mut c = pool.acquire().await?;
    let v =
        settings::instance_value(&mut c, labeler_id, service_did, settings::REPORT_CLOSURE).await?;
    Ok(v.and_then(|v| Config::parse(&v).ok()))
}

/// Where report `r`'s forms ask for their fields, or empty: an appeal's
/// never do, nor a labeler's with no rule.
pub(crate) async fn url(st: &UiState, s: &Session, r: &ReportRow) -> Result<String, sqlx::Error> {
    if is_appeal(&r.report_type) {
        return Ok(String::new());
    }
    let any = stored(&st.pool, &st.service_did, s.labeler_id)
        .await?
        .is_some_and(|c| !c.defaults.is_empty());
    Ok(if any {
        format!("{}/{}/closing", super::reports::REPORTS_PATH, r.id)
    } else {
        String::new()
    })
}

/// `rule` applied to `act` on the subject `subject` of a report for
/// `reason`: `labeler` its reasons, `usual` the form's usual ones. `None`
/// when the rule changes nothing here.
fn offer_of(
    rule: &Rule,
    act: Act<'_>,
    subject: &Subject,
    reason: &str,
    labeler: &[String],
    usual: &[String],
    may_close: bool,
) -> Option<Offer> {
    let account_report = matches!(subject.kind(), SubjectKind::Account);
    let on_account = act.to_account || account_report;
    let takedown = act.kind == EventType::Takedown;
    let permanent = takedown && on_account && act.hours.unwrap_or(0) == 0;
    // The rule's own reasons: a takedown of something other than an account,
    // or an account's permanent one.
    let actioned = rule
        .actioned
        .as_ref()
        .filter(|_| takedown && (permanent || !on_account));
    let types = match actioned {
        Some(a) => a
            .types
            .clone()
            .unwrap_or_else(|| vec![reason.to_owned()])
            .into_iter()
            .filter(|t| labeler.contains(t))
            .collect(),
        None => usual.to_vec(),
    };
    let kinds = actioned
        .filter(|_| permanent)
        .and_then(|a| a.subject_types.as_ref())
        .into_iter()
        .flatten()
        .filter_map(|k| kind_of(k))
        .collect();
    let others = rule.no_actioned.as_ref().filter(|_| may_close).map(|n| {
        let never = n.excluded_report_types.clone().unwrap_or_default();
        Others {
            all_owned: permanent && n.include_all_owned == Some(true),
            reasons: labeler
                .iter()
                .filter(|r| {
                    !never.contains(r)
                        && n.report_types.as_ref().is_none_or(|only| only.contains(r))
                })
                .cloned()
                .collect(),
            never,
        }
    });
    if actioned.is_none() && others.is_none() {
        return None;
    }
    let how = format!(
        "{} {} {permanent} {}",
        act.kind.action(),
        act.to_account,
        serde_json::to_string(rule).unwrap_or_default()
    );
    Some(Offer {
        key: hex::encode(&sha2::Sha256::digest(how.as_bytes())[..8]),
        on_account,
        to_account: act.to_account,
        what: super::case::what(subject),
        // With the rule's own reasons, a record's report goes by its id
        // alone: the rule says which of the account's subjects are reached.
        subject_too: act.to_account
            && (actioned.is_none() || !matches!(subject.kind(), SubjectKind::Record(_))),
        configured: actioned.is_some(),
        scope: if act.kind == EventType::ReverseTakedown {
            "this"
        } else {
            "types"
        },
        types,
        kinds,
        others,
    })
}

/// What the settings offer for `act` on report `r`.
async fn offer(
    st: &UiState,
    s: &Session,
    r: &ReportRow,
    act: Act<'_>,
) -> Result<Option<Offer>, sqlx::Error> {
    let Some(event) = rule_event(act.kind).filter(|_| !is_appeal(&r.report_type)) else {
        return Ok(None);
    };
    let Some(config) = stored(&st.pool, &st.service_did, s.labeler_id).await? else {
        return Ok(None);
    };
    let subject = r.key.to_subject();
    let on = Target {
        subject: if act.to_account {
            report_closure::ACCOUNT
        } else {
            rule_subject(&subject)
        },
        hours: (act.kind == EventType::Takedown)
            .then(|| u32::try_from(act.hours.unwrap_or(0)).unwrap_or(0)),
    };
    // A label names no policy, whatever the form holds.
    let policy = act.policy.filter(|_| act.kind != EventType::Label);
    let Some(rule) = config.find(event, on, &r.report_type, policy) else {
        return Ok(None);
    };
    let labeler = {
        let mut c = st.pool.acquire().await?;
        let list = crate::model::labeler::store::reasons(&mut c, s.labeler_id).await?;
        report_closure::eligible(list.reasons.into_iter().map(|r| r.token))
    };
    // A queue may take appeals too; their reasons are never filled in.
    let mut usual = report_closure::eligible(default_report_types(
        &r.report_type,
        &queue_types(&st.pool, r).await?,
    ));
    if usual.is_empty() {
        usual.push(r.report_type.clone());
    }
    Ok(offer_of(
        &rule,
        act,
        &subject,
        &r.report_type,
        &labeler,
        &usual,
        s.role.has(Permission::CasesTriage),
    ))
}

impl Others {
    /// The `closeReports` for the reports left once those for `actioned`
    /// closed; `None` when no reason is left.
    fn request(
        &self,
        actioned: &[String],
        key: crate::model::subject::ReportKey,
    ) -> Option<CloseRequest> {
        let left: Vec<String> = self
            .reasons
            .iter()
            .filter(|r| !actioned.contains(r))
            .cloned()
            .collect();
        if left.is_empty() {
            return None;
        }
        let mut never: Vec<String> = APPEAL_REASONS.map(str::to_owned).to_vec();
        for r in actioned.iter().chain(&self.never) {
            if !never.contains(r) {
                never.push(r.clone());
            }
        }
        Some(CloseRequest {
            key,
            include_all_owned: self.all_owned,
            report_id: None,
            action_event_id: None,
            report_types: left,
            excluded_report_types: never,
            internal_note: None,
            is_automated: false,
            meta: None,
        })
    }
}

/// The closing a submitted form asks for.
#[derive(Debug, Clone, Default)]
pub(crate) struct Choice {
    /// The event's `reportAction`; none keeps every report open.
    pub action: Option<ReportActionSpec>,
    /// The others to close as no action once the event is written.
    pub others: Option<CloseRequest>,
}

impl Offer {
    /// The reports form `f` picks, on report `id` for `reason` about
    /// `subject`, with the note to the reporter.
    fn pick(
        &self,
        f: &Fields,
        id: i64,
        reason: &str,
        subject: &Subject,
        note: Option<String>,
    ) -> Result<Choice, &'static str> {
        let scope = f.get("scope");
        let types = if scope == "types" {
            f.list("types")
        } else {
            Vec::new()
        };
        if types.iter().any(|t| is_appeal(t)) {
            return Err(
                "An appeal is answered on its own report: take its reason out of the list.",
            );
        }
        if self.on_account && f.on("cascade") && (scope == "none" || f.on(OTHERS)) {
            return Err(CONTRADICTS);
        }
        let account_only = self.on_account && self.configured;
        let mut spec = ReportActionSpec {
            ids: vec![id],
            note,
            ..Default::default()
        };
        if self.to_account {
            spec.subjects = vec![subject.clone()];
        }
        match scope {
            "none" if self.to_account || account_only => {
                return if spec.note.is_some() {
                    Err(NOTE_ALONE)
                } else {
                    Ok(Choice::default())
                };
            }
            "this" => {}
            "all" if !self.to_account && !account_only => spec.all = true,
            "types" => {
                spec.types.clone_from(&types);
                spec.subject_types.clone_from(&self.kinds);
                // The report itself goes by its id; its subject is named only
                // where its other reports close too, or an id alone doesn't
                // reach it.
                if !self.subject_too {
                    spec.subjects = Vec::new();
                }
            }
            _ => return Err("Pick which reports close."),
        }
        let others = self
            .others
            .as_ref()
            .filter(|_| f.on(OTHERS) && scope != "all")
            .and_then(|o| {
                let mut actioned = types;
                actioned.push(reason.to_owned());
                let key = if self.on_account {
                    Subject::account(subject.did()).ok()?.report_key()
                } else {
                    subject.report_key()
                };
                o.request(&actioned, key)
            });
        Ok(Choice {
            action: Some(spec),
            others,
        })
    }
}

/// What form `f`, showing a rule ([`KEY`]), closes with `act` on report `r`
/// about `subject`; `Err` a refusal, with nothing sent.
pub(crate) async fn choice(
    st: &UiState,
    s: &Session,
    r: &ReportRow,
    subject: &Subject,
    act: Act<'_>,
    f: &Fields,
    note: Option<String>,
) -> Result<Result<Choice, &'static str>, sqlx::Error> {
    let offer = offer(st, s, r, act).await?;
    Ok(match offer.filter(|o| o.key == f.get(KEY)) {
        Some(o) => o.pick(f, r.id, &r.report_type, subject, note),
        None => Err(CHANGED),
    })
}

/// The fields, as the forms hold them.
#[derive(Template)]
#[template(path = "closing_fields.html")]
struct FieldsTemplate {
    /// [`KEY`]'s value, or empty: no rule applies.
    key: String,
    /// The form asking: its action, or `resolve`. The line that says the
    /// fields changed is its own.
    form: &'static str,
    /// The scopes offered: value, words, preselected.
    scopes: Vec<(&'static str, &'static str, bool)>,
    /// The reasons preselected.
    types: String,
    /// Where the reports of those reasons are, in words, or empty.
    reach: String,
    /// "The post" when only this report of its closes, or empty.
    only_this: &'static str,
    /// What the others are on, in words, or empty: their box is not shown.
    others_on: String,
    /// The reasons the others close for.
    reasons: Vec<String>,
    /// The report's own reason.
    own: String,
    /// The reasons left open by the settings.
    never: Vec<String>,
}

const NONE: (&str, &str) = ("none", "keep every report open");
const THIS: (&str, &str) = ("this", "this report");
const ALL: (&str, &str) = (
    "all",
    "all eligible reports on the subject, appeals included",
);
const TYPES: (&str, &str) = ("types", "reports of these types");

/// The reasons listed without a click, at most.
const LISTED_OPEN: usize = 12;

/// `v` as a list in a sentence.
fn joined(v: &[&str]) -> String {
    match v {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [first @ .., last] => format!("{} and {last}", first.join(", ")),
    }
}

impl Offer {
    /// Where the reports of the reasons picked close: what
    /// [`Offer::pick`] names, in words.
    fn reach(&self) -> String {
        if !self.on_account {
            return self.what.to_owned();
        }
        let mut on = vec!["the account"];
        if self.subject_too {
            on.insert(0, self.what);
        }
        on.extend(self.kinds.iter().filter_map(|k| match k {
            // An account's event always reaches the account's own.
            SubjectType::Account => None,
            SubjectType::Record => Some("its posts and other records"),
            SubjectType::Message => Some("its chat messages"),
            SubjectType::Convo => Some("its conversations"),
        }));
        joined(&on)
    }
}

impl FieldsTemplate {
    fn of(o: &Offer, reason: &str, form: &'static str) -> Self {
        let scopes: &[_] = if o.to_account || (o.on_account && o.configured) {
            &[NONE, THIS, TYPES]
        } else {
            &[THIS, ALL, TYPES]
        };
        // Shown only when it would close something as preselected.
        let left = o.others.as_ref().filter(|x| {
            x.reasons
                .iter()
                .any(|r| r != reason && !(o.scope == "types" && o.types.contains(r)))
        });
        Self {
            key: o.key.clone(),
            form,
            scopes: scopes
                .iter()
                .map(|(v, w)| (*v, *w, *v == o.scope))
                .collect(),
            types: o.types.join(", "),
            reach: o.reach(),
            only_this: if o.to_account && !o.subject_too && !o.kinds.contains(&SubjectType::Record)
            {
                o.what
            } else {
                ""
            },
            others_on: left
                .map(|x| {
                    if x.all_owned {
                        "the account and everything it owns"
                    } else if o.on_account {
                        "the account"
                    } else {
                        o.what
                    }
                    .to_owned()
                })
                .unwrap_or_default(),
            // What `Others::request` never closes is not in the list.
            reasons: left
                .iter()
                .flat_map(|x| &x.reasons)
                .filter(|r| *r != reason)
                .cloned()
                .collect(),
            own: reason.to_owned(),
            never: left.map(|x| x.never.clone()).unwrap_or_default(),
        }
    }

    /// The form's usual fields, once no rule applies any more.
    fn usual(kind: EventType, types: &[String]) -> Self {
        let scope = if kind == EventType::ReverseTakedown {
            "this"
        } else {
            "types"
        };
        Self {
            key: String::new(),
            form: kind.action(),
            scopes: [THIS, ALL, TYPES]
                .iter()
                .map(|(v, w)| (*v, *w, *v == scope))
                .collect(),
            types: types.join(", "),
            reach: String::new(),
            only_this: "",
            others_on: String::new(),
            reasons: Vec::new(),
            own: String::new(),
            never: Vec::new(),
        }
    }
}

/// The Resolve card's answer once no rule applies: nothing to pick, and its
/// line says so.
#[derive(Template)]
#[template(
    source = "<p id=\"closing-said-resolve\" hx-swap-oob=\"innerHTML\">Only this report closes.</p>",
    ext = "html"
)]
struct NoFields;

/// The refusal `m` of a submitted form; [`CHANGED`] has the form ask for its
/// fields again.
pub(crate) fn refusal(m: &'static str) -> Response {
    let mut r = no_store(page(StatusCode::BAD_REQUEST, "refused", m));
    if m == CHANGED {
        r.headers_mut().insert(
            "hx-trigger",
            axum::http::HeaderValue::from_static(ASK_AGAIN),
        );
    }
    r
}

/// The action the form's own fields name, and whether it is the Resolve
/// card's; `None` for one outside the settings.
fn asked<'a>(f: &'a Fields, subject: &Subject) -> (bool, Option<Act<'a>>) {
    let account = matches!(subject.kind(), SubjectKind::Account);
    let policy = Some(f.get("policy").trim()).filter(|p| !p.is_empty());
    let whole = |v: &str| match v.trim() {
        "" => Some(0),
        v => v.parse::<i32>().ok().filter(|h| *h >= 0),
    };
    if !f.get("action").is_empty() {
        let kind = EventType::from_action(f.get("action")).filter(|k| rule_event(*k).is_some());
        let hours = whole(pick_duration(f.get("duration"), f.get(DURATION_CUSTOM)));
        let act = kind.zip(hours).map(|(kind, hours)| Act {
            kind,
            to_account: !account && f.on("apply_account"),
            hours: Some(hours),
            policy,
        });
        return (false, act);
    }
    let act = primary_of(&f.all("outcome")).and_then(|o| {
        let (kind, hours) = match o {
            Outcome::NoAction => return None,
            Outcome::PostRemoved | Outcome::TakenDown => (EventType::Takedown, 0),
            Outcome::Suspended => (
                EventType::Takedown,
                whole(pick_duration(
                    f.get("suspend_duration"),
                    f.get("suspend_custom"),
                ))
                .filter(|h| *h > 0)?,
            ),
            Outcome::Labeled => (EventType::Label, 0),
        };
        Some(Act {
            kind,
            to_account: o.is_account() && !account,
            hours: Some(hours),
            policy,
        })
    });
    (true, act)
}

/// `GET /ui/reports/{id}/closing`: the closing fields for the action as
/// picked so far, or `204` when the ones shown still fit.
pub async fn fields(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    RawQuery(q): RawQuery,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let s = match super::layer::for_report(&st.pool, &s, id).await {
        Ok(s) => s,
        Err(e) => return Error::from(e).into_response(),
    };
    let r = match super::report::visible_report(&st.pool, &s, id).await {
        Ok(Some((r, _))) => r,
        Ok(None) => {
            return no_store(page(
                StatusCode::BAD_REQUEST,
                "refused",
                &format!("NotFound: Report not found: {id}"),
            ));
        }
        Err(e) => return e.into_response(),
    };
    let f = Fields::parse(q.unwrap_or_default().as_bytes());
    let (resolve, act) = asked(&f, &r.key.to_subject());
    let answer = async {
        let offer = match act {
            Some(a) => offer(&st, &s, &r, a).await?,
            None => None,
        };
        let shown = f.get(KEY);
        Ok::<_, sqlx::Error>(match offer {
            Some(o) if o.key == shown => None,
            None if shown.is_empty() => None,
            Some(o) => Some(render(
                StatusCode::OK,
                &FieldsTemplate::of(
                    &o,
                    &r.report_type,
                    if resolve {
                        "resolve"
                    } else {
                        act.map_or("", |a| a.kind.action())
                    },
                ),
            )),
            // The Resolve card closes its own report, with nothing to pick.
            None if resolve => Some(render(StatusCode::OK, &NoFields)),
            None => {
                let usual = default_report_types(&r.report_type, &queue_types(&st.pool, &r).await?);
                let kind = EventType::from_action(f.get("action")).unwrap_or(EventType::Label);
                Some(render(StatusCode::OK, &FieldsTemplate::usual(kind, &usual)))
            }
        })
    };
    match answer.await {
        Ok(Some(r)) => no_store(r),
        Ok(None) => no_store(StatusCode::NO_CONTENT.into_response()),
        Err(e) => Error::from(e).into_response(),
    }
}

#[cfg(test)]
mod tests;
