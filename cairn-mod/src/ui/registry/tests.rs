//! The action registry: permission parity with the Classic screens and the
//! server, `return_to`'s open-redirect checks, and the case-action
//! handlers going on to it.
//!
//! **Parity** is a pure matrix over every built-in role and two custom
//! ones, six labelers (moderation with and without a twin, labels-only,
//! Umbrae moderation and labels-only, an Umbrae labeler this build cannot
//! load), six subjects, taken down or not, and eight report states. For
//! each case the Classic report screen (its action panel, Resolve card,
//! claim and activity forms) and the reporter's account panel are rendered
//! from the same structs the registry reads, and every offer must be a form
//! Classic renders (same handler, same fixed fields, its values among the
//! form's choices) and an event the server's own checks admit
//! ([`crate::xrpc::emit_event::authorize`], the Umbrae rule, the message
//! and no-twin refusals, the report's status). The registry may offer fewer
//! than the panel, never more.

use askama::Template;
use sqlx::PgPool;

use super::*;
use crate::auth::roles::{Perms, Role};
use crate::intake::tests::AUTHOR as KNOWN;
use crate::model::labeler::registry::Kind;
use crate::model::labeler::umbrae_gate::SUPPORTED;
use crate::model::subject::SubjectKind;
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::testing::labelers::{assign, umbrae_labeler};
use crate::ui::actions::{ActionPanelTemplate, LabelChoice, LabelerFacts, PanelConfig};
use crate::ui::report::{Offers, ReportDetail, ReportTemplate};
use crate::ui::report_actions::ReportForm;
use crate::ui::reports_tests::{MODERATOR, TRIAGE, env, signed_in_as, unescape};
use crate::ui::resolve::ResolveTemplate;

const AUTHOR: &str = "did:plc:registryauthorzaaaaaaaaa";
const REPORTER: &str = "did:plc:registryreporterzaaaaaaa";
const ME: &str = "did:plc:registrymemberzaaaaaaaaa";
const OTHER: &str = "did:plc:registryotherzaaaaaaaaaa";
const CSRF: &str = "csrf-token";
const ID: i64 = 41;
const NEXT: &str = "/ui/work/focus?queue=1&after=40";
const UMBRAE_ID: &str = "did:web:mod.example:labeler:abcdefghijklmnopqrstuvwxyz";

fn roles() -> Vec<(&'static str, Grants)> {
    use Permission as P;
    vec![
        ("owner", Grants::owner()),
        ("admin", Grants::built_in(Role::Admin)),
        ("moderator", Grants::built_in(Role::Moderator)),
        ("triage", Grants::built_in(Role::Triage)),
        ("verifier", Grants::built_in(Role::Verifier)),
        (
            "custom without cases.triage",
            Grants {
                perms: Perms::of(&[P::CasesView, P::LabelsApply, P::Mutes, P::Takedowns]),
                token: Role::Moderator,
            },
        ),
        (
            "custom labels only",
            Grants {
                perms: Perms::of(&[P::CasesView, P::LabelsApply, P::LabelsSystem]),
                token: Role::Triage,
            },
        ),
    ]
}

fn labelers() -> Vec<(&'static str, LabelerFacts)> {
    let base = LabelerFacts {
        name: "L".into(),
        moderation: true,
        twin: true,
        umbrae_id: None,
        loadable: true,
        layer: Default::default(),
    };
    vec![
        ("moderation", base.clone()),
        (
            "moderation without a twin",
            LabelerFacts {
                twin: false,
                ..base.clone()
            },
        ),
        (
            "labels-only",
            LabelerFacts {
                moderation: false,
                ..base.clone()
            },
        ),
        (
            "Umbrae",
            LabelerFacts {
                twin: false,
                umbrae_id: Some(UMBRAE_ID.into()),
                loadable: SUPPORTED,
                ..base.clone()
            },
        ),
        (
            "Umbrae labels-only",
            LabelerFacts {
                moderation: false,
                twin: false,
                umbrae_id: Some(UMBRAE_ID.into()),
                loadable: SUPPORTED,
                ..base.clone()
            },
        ),
        (
            "Umbrae unloadable",
            LabelerFacts {
                twin: false,
                umbrae_id: Some(UMBRAE_ID.into()),
                loadable: false,
                ..base
            },
        ),
    ]
}

fn subjects() -> Vec<(&'static str, Subject)> {
    vec![
        ("account", Subject::account(AUTHOR).unwrap()),
        (
            "post",
            Subject::record(&format!("at://{AUTHOR}/app.bsky.feed.post/3kpost")).unwrap(),
        ),
        (
            "kryphocron post",
            Subject::record(&format!(
                "at://{AUTHOR}/tools.kryphocron.feed.postPrivate/3kpriv"
            ))
            .unwrap(),
        ),
        (
            "feed generator",
            Subject::record(&format!("at://{AUTHOR}/app.bsky.feed.generator/feed")).unwrap(),
        ),
        (
            "message",
            Subject::message(AUTHOR, "convo1", "msg1").unwrap(),
        ),
        ("convo", Subject::convo(AUTHOR, "convo1").unwrap()),
    ]
}

/// A report state: `(status, appeal, claimed by)`.
type Rep = (&'static str, bool, Option<&'static str>);

fn reports() -> Vec<Option<Rep>> {
    vec![
        None,
        Some(("open", false, None)),
        Some(("escalated", false, None)),
        Some(("closed", false, None)),
        Some(("open", false, Some(ME))),
        Some(("assigned", false, Some(OTHER))),
        Some(("open", true, None)),
        Some(("closed", true, None)),
    ]
}

const APPEAL: &str = "com.atproto.moderation.defs#reasonAppeal";

fn defs() -> Vec<LabelChoice> {
    ["spam", "rude"]
        .into_iter()
        .map(|v| LabelChoice {
            val: v.into(),
            name: v.into(),
            severity: "alert".into(),
        })
        .collect()
}

/// The panel exactly as [`ActionPanel::offer`] composes it, from plain
/// data.
fn panel_for(role: Grants, subject: &Subject, l: &LabelerFacts, takendown: bool) -> ActionPanel {
    let mut p = ActionPanel::flags(role, CSRF, subject, l);
    if p.open() && p.can_label {
        p.add_label_choices(role, subject, defs());
    }
    p.takendown = takendown;
    if p.is_record {
        "bafyreicidcidcid".clone_into(&mut p.cid);
    }
    p
}

/// One form of a Classic page.
#[derive(Debug, Default)]
struct ClassicForm {
    action: String,
    hidden: Vec<(String, String)>,
    choices: Vec<(String, String)>,
    names: Vec<String>,
}

impl ClassicForm {
    fn hidden(&self, k: &str) -> Option<&str> {
        self.hidden
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    }

    fn choice(&self, k: &str, v: &str) -> bool {
        self.choices.iter().any(|(n, x)| n == k && x == v)
    }
}

fn attr(tag: &str, name: &str) -> Option<String> {
    let pat = format!(" {name}=\"");
    let i = tag.find(&pat)? + pat.len();
    Some(tag[i..].split('"').next()?.to_owned())
}

/// Every form of `html`: its action, hidden fields, the values its
/// checkboxes and selects offer, and every input name.
fn forms(html: &str) -> Vec<ClassicForm> {
    html.split("<form")
        .skip(1)
        .map(|chunk| {
            let body = chunk.split("</form>").next().unwrap_or_default();
            let open = body.split('>').next().unwrap_or_default();
            let mut f = ClassicForm {
                action: attr(open, "action").unwrap_or_default(),
                ..ClassicForm::default()
            };
            for t in body.split("<input").skip(1) {
                let tag = t.split('>').next().unwrap_or_default();
                let Some(n) = attr(tag, "name") else {
                    continue;
                };
                let v = attr(tag, "value").unwrap_or_default();
                f.names.push(n.clone());
                match attr(tag, "type").as_deref() {
                    Some("hidden") => f.hidden.push((n, v)),
                    Some("checkbox") => f.choices.push((n, v)),
                    _ => {}
                }
            }
            for t in body.split("<select").skip(1) {
                let tag = t.split('>').next().unwrap_or_default();
                let Some(n) = attr(tag, "name") else {
                    continue;
                };
                f.names.push(n.clone());
                let inner = t.split("</select>").next().unwrap_or_default();
                for o in inner.split("<option").skip(1) {
                    let otag = o.split('>').next().unwrap_or_default();
                    if let Some(v) = attr(otag, "value") {
                        f.choices.push((n.clone(), v));
                    }
                }
            }
            f
        })
        .collect()
}

/// Whether Classic renders a form that posts `o`: the same handler, every
/// fixed field the form fixes equal, each value among the form's choices.
fn classic_has(forms: &[ClassicForm], o: &Offer) -> bool {
    if o.method == Method::Get {
        return true;
    }
    forms.iter().any(|f| {
        f.action == o.path
            && o.fields.iter().all(|(k, v)| match k.as_str() {
                "csrf" | "return_to" => true,
                "outcome" | "create" => f.choice(k, v),
                // A form without a scope picker acts on this report.
                "scope" => f.choice(k, v) || !f.names.iter().any(|n| n == k),
                "action" | "kind" => f.hidden(k) == Some(v.as_str()),
                _ => f.hidden(k).is_none_or(|h| h == v),
            })
            && o.choices.iter().all(|(k, v)| f.choice(k, v))
    })
}

/// One case of the matrix.
struct Case<'a> {
    what: String,
    role: Grants,
    facts: &'a LabelerFacts,
    subject: &'a Subject,
    takendown: bool,
    report: Option<Rep>,
}

/// The events the server would write for offer `o`, each with its subject
/// and label values.
fn events_of(c: &Case<'_>, o: &Offer) -> Vec<Event> {
    let field = |k: &str| {
        o.fields
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
    };
    let picks = |k: &str| -> Vec<String> {
        match field(k) {
            Some(v) => vec![v],
            None => o
                .choices
                .iter()
                .filter(|(n, _)| *n == k)
                .map(|(_, v)| v.clone())
                .collect(),
        }
    };
    let account = Subject::account(c.subject.did()).unwrap();
    let ev = |kind: EventType, subject: &Subject, create: Vec<String>| {
        let mut e = Event::new(kind, subject.clone(), ME);
        e.create_label_vals = create;
        e
    };
    let mut out = Vec::new();
    if o.path.ends_with("/resolve") {
        for outcome in picks("outcome") {
            match outcome.as_str() {
                "no_action" => out.push(ev(EventType::Acknowledge, c.subject, Vec::new())),
                "post_removed" => out.push(ev(EventType::Takedown, c.subject, Vec::new())),
                "account_suspended" | "account_takedown" => {
                    out.push(ev(EventType::Takedown, &account, Vec::new()));
                }
                "labeled" => {
                    for v in picks("create") {
                        out.push(ev(EventType::Label, c.subject, vec![v]));
                    }
                }
                other => panic!("{}: unknown outcome {other}", c.what),
            }
        }
    } else if o.path.ends_with("/action") {
        let kind = EventType::from_action(&field("action").unwrap()).unwrap();
        let subject = match field("subject") {
            Some(s) if s != c.subject.to_param() => Subject::account(&s).unwrap(),
            _ => c.subject.clone(),
        };
        if kind == EventType::Label {
            for v in picks("create") {
                out.push(ev(kind, &subject, vec![v]));
            }
        } else {
            out.push(ev(kind, &subject, Vec::new()));
        }
    } else if o.path.ends_with("/no-action") && c.report.is_some_and(|r| r.1) {
        out.push(ev(EventType::ResolveAppeal, c.subject, Vec::new()));
        out.push(ev(EventType::Acknowledge, c.subject, Vec::new()));
    }
    out
}

/// What the server would refuse of offer `o`, or `None`.
fn server_refusal(c: &Case<'_>, o: &Offer) -> Option<String> {
    if o.method == Method::Get {
        return None;
    }
    if !c.facts.moderation || !c.facts.loadable {
        return Some("a change on a labeler that takes none".into());
    }
    let field = |k: &str| {
        o.fields
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    };
    if o.path.starts_with("/ui/reports/") {
        let Some((status, appeal, claimed)) = c.report else {
            return Some("a report action with no report".into());
        };
        let offers = Offers::of_status(status);
        if o.path.ends_with("/resolve") && (!offers.actionable || appeal) {
            return Some("Resolve on a report it refuses".into());
        }
        if o.path.ends_with("/claim") && claimed.is_some() {
            return Some("a claim of a claimed report".into());
        }
        if o.path.ends_with("/unclaim") && claimed.is_none() {
            return Some("an unclaim of an unclaimed report".into());
        }
        if field("kind") == Some("escalate") && !offers.can_escalate {
            return Some("escalating a report that cannot be".into());
        }
        if field("kind") == Some("reopen") && !offers.can_reopen {
            return Some("re-opening an open report".into());
        }
    }
    for ev in events_of(c, o) {
        if let Err(e) = crate::xrpc::emit_event::authorize(Some(c.role), &ev) {
            return Some(format!("{}: {}", ev.kind.action(), e.body().error));
        }
        if c.facts.umbrae_id.is_some() && umbrae_gate::admit_event(&ev).is_err() {
            return Some(format!("{} refused by the Umbrae rule", ev.kind.action()));
        }
        let message = matches!(ev.subject.kind(), SubjectKind::Message { .. });
        if message && ev.kind == EventType::Label {
            return Some(format!("{} on a message", ev.kind.action()));
        }
        if c.facts.umbrae_id.is_none() && !c.facts.twin && ev.subject.is_kryphocron_post() {
            return Some("a kryphocron post of a labeler with no twin".into());
        }
        if ev.subject == *c.subject {
            if ev.kind == EventType::Takedown && c.takendown {
                return Some("a takedown of a taken-down subject".into());
            }
            if ev.kind == EventType::ReverseTakedown && !c.takendown {
                return Some("a reversal of a subject not taken down".into());
            }
        }
    }
    None
}

/// The registry's offers on one case.
fn case_offers(c: &Case<'_>) -> Vec<Offer> {
    let panel = panel_for(c.role, c.subject, c.facts, c.takendown);
    let reporter_subject = Subject::account(REPORTER).unwrap();
    let reporter = panel_for(c.role, &reporter_subject, c.facts, false);
    let suggested = vec!["rude".to_owned(), "nope".to_owned(), "!hide".to_owned()];
    let ctx = CaseCtx {
        subject: c.subject,
        me: ME,
        csrf: CSRF,
        report: c.report.map(|(status, appeal, claimed)| ReportCase {
            id: ID,
            offers: Offers::of_status(status),
            appeal,
            claimed_by: claimed,
        }),
        suggested: &suggested,
        reporter: c.report.map(|_| &reporter),
        return_to: Some(NEXT),
    };
    let card = resolve_card(&ctx, &panel, c.role);
    offers(&ctx, &panel, c.role, card.as_ref())
}

/// The registry's offers on every case of the matrix, each with what the
/// case is: what the case layouts' own tests render.
pub(crate) fn matrix_offers() -> Vec<(String, Vec<Offer>)> {
    let (roles, labelers, subjects) = (roles(), labelers(), subjects());
    let mut out = Vec::new();
    for (rn, role) in &roles {
        for (ln, facts) in &labelers {
            for (sn, subject) in &subjects {
                for takendown in [false, true] {
                    for report in reports() {
                        let c = Case {
                            what: format!(
                                "{rn} on {ln}, {sn}{}, report {report:?}",
                                if takendown { " (taken down)" } else { "" }
                            ),
                            role: *role,
                            facts,
                            subject,
                            takendown,
                            report,
                        };
                        let offers = case_offers(&c);
                        out.push((c.what, offers));
                    }
                }
            }
        }
    }
    out
}

/// The registry's offers and Classic's forms for one case.
fn run(c: &Case<'_>) -> (Vec<Offer>, Vec<ClassicForm>) {
    let offers = case_offers(c);
    let panel = panel_for(c.role, c.subject, c.facts, c.takendown);
    let reporter_subject = Subject::account(REPORTER).unwrap();
    let reporter = panel_for(c.role, &reporter_subject, c.facts, false);
    let mut html = String::new();
    match c.report {
        Some((status, appeal, claimed)) => {
            // The report screen as `report::report` renders it.
            let o = Offers::of_status(status);
            let mut actions = String::new();
            let mut resolve = String::new();
            if o.actionable {
                if !appeal
                    && let Some(card) =
                        super::super::resolve::report_card(c.role, CSRF, c.subject, &panel, ID, "")
                {
                    resolve = ResolveTemplate { card: &card }.html();
                }
                let form = ReportForm {
                    path: format!("/ui/reports/{ID}/action"),
                    not_account: !matches!(c.subject.kind(), SubjectKind::Account),
                    ..ReportForm::default()
                };
                actions = ActionPanelTemplate {
                    panel: &panel,
                    report: Some(&form),
                }
                .render()
                .unwrap();
            }
            let detail = ReportDetail {
                id: ID,
                status: status.into(),
                reason: if appeal { APPEAL.into() } else { String::new() },
                claimed_by: claimed.unwrap_or_default().into(),
                csrf: CSRF.into(),
                cid: panel.cid.clone(),
                actionable: o.actionable,
                can_triage: c.role.has(Permission::CasesTriage),
                can_escalate: o.can_escalate,
                can_reopen: o.can_reopen,
                can_move: o.can_move,
                no_action_scope: "this",
                ..ReportDetail::default()
            };
            html.push_str(
                &ReportTemplate {
                    status: &crate::ui::status::StatusView::default(),
                    did: ME,
                    role: c.role.as_str(),
                    csrf: CSRF,
                    r: &detail,
                    viewers: "",
                    panel: "",
                    reveal: "",
                    actions: &actions,
                    resolve: &resolve,
                    preview: "",
                    custom: "",
                    cards: crate::ui::layout::REPORT.cards,
                }
                .render()
                .unwrap(),
            );
            // The reporter's own account screen.
            html.push_str(
                &ActionPanelTemplate {
                    panel: &reporter,
                    report: None,
                }
                .render()
                .unwrap(),
            );
        }
        None => html.push_str(
            &ActionPanelTemplate {
                panel: &panel,
                report: None,
            }
            .render()
            .unwrap(),
        ),
    }
    (offers, forms(&unescape(&html)))
}

/// For every case: each offer is a form Classic renders and an event the
/// server admits; and the matrix is not vacuous.
#[test]
fn the_registry_offers_nothing_classic_or_the_server_would_refuse() {
    let (roles, labelers, subjects) = (roles(), labelers(), subjects());
    let mut checked = 0usize;
    let mut seen = std::collections::HashSet::new();
    for (rn, role) in &roles {
        for (ln, facts) in &labelers {
            for (sn, subject) in &subjects {
                for takendown in [false, true] {
                    for report in reports() {
                        let c = Case {
                            what: format!(
                                "{rn} on {ln}, {sn}{}, report {report:?}",
                                if takendown { " (taken down)" } else { "" }
                            ),
                            role: *role,
                            facts,
                            subject,
                            takendown,
                            report,
                        };
                        let (offers, classic) = run(&c);
                        for o in &offers {
                            assert!(
                                classic_has(&classic, o),
                                "{}: {:?} is not a form Classic renders: {o:?}",
                                c.what,
                                o.id
                            );
                            if let Some(why) = server_refusal(&c, o) {
                                panic!("{}: {:?} would be refused ({why}): {o:?}", c.what, o.id);
                            }
                            // Every post goes on to the checked return_to.
                            if o.method == Method::Post {
                                assert!(
                                    o.fields.iter().any(|(k, v)| k == "return_to" && v == NEXT),
                                    "{}: {o:?}",
                                    c.what
                                );
                            }
                            checked += 1;
                            seen.insert((*rn, *ln, *sn, takendown, report, o.id));
                        }
                    }
                }
            }
        }
    }
    assert!(checked > 1000, "{checked}");
    let has = |r: &'static str,
               l: &'static str,
               s: &'static str,
               t: bool,
               rep: Option<Rep>,
               id: ActionId| seen.contains(&(r, l, s, t, rep, id));
    let open = Some(("open", false, None));
    // A moderator on a moderation labeler gets the primary four and more.
    for id in [
        ActionId::Label(1),
        ActionId::LabelPick,
        ActionId::Dismiss,
        ActionId::Escalate,
        ActionId::Takedown,
        ActionId::Comment,
        ActionId::MuteReporter,
        ActionId::Mute,
        ActionId::Tag,
        ActionId::Assign,
        ActionId::Skip,
        ActionId::Open,
    ] {
        assert!(
            has("moderator", "moderation", "post", false, open, id),
            "{id:?}"
        );
    }
    assert!(has(
        "moderator",
        "moderation",
        "post",
        true,
        open,
        ActionId::ReverseTakedown
    ));
    assert!(has(
        "moderator",
        "moderation",
        "account",
        false,
        Some(("open", false, Some(ME))),
        ActionId::Unassign
    ));
    assert!(has(
        "moderator",
        "moderation",
        "account",
        false,
        Some(("closed", false, None)),
        ActionId::Reopen
    ));
    assert!(has(
        "moderator",
        "moderation",
        "account",
        true,
        Some(("open", true, None)),
        ActionId::AppealKeep
    ));
    assert!(has(
        "moderator",
        "moderation",
        "account",
        true,
        Some(("open", true, None)),
        ActionId::AppealReverse
    ));
    // An account alone: a moderator may override and purge its age
    // assurance; triage may not; an Umbrae labeler holds none.
    for id in [ActionId::AgeOverride, ActionId::AgePurge] {
        assert!(
            has("moderator", "moderation", "account", false, None, id),
            "{id:?}"
        );
        assert!(
            !has("triage", "moderation", "account", false, None, id),
            "{id:?}"
        );
        assert!(
            !has("moderator", "moderation", "post", false, None, id),
            "{id:?}"
        );
        assert!(
            !has("owner", "Umbrae", "account", false, None, id),
            "{id:?}"
        );
    }
    // Triage: the triage actions, no label or takedown.
    assert!(has(
        "triage",
        "moderation",
        "post",
        false,
        open,
        ActionId::Dismiss
    ));
    assert!(has(
        "triage",
        "moderation",
        "post",
        false,
        open,
        ActionId::Escalate
    ));
    assert!(!has(
        "triage",
        "moderation",
        "post",
        false,
        open,
        ActionId::Takedown
    ));
    assert!(!has(
        "triage",
        "moderation",
        "post",
        false,
        open,
        ActionId::LabelPick
    ));
    // Without cases.triage: labels and takedowns, no triage action, though
    // the Classic panel shows acknowledge, escalate and comment to anyone.
    let custom = "custom without cases.triage";
    assert!(has(
        custom,
        "moderation",
        "post",
        false,
        open,
        ActionId::Takedown
    ));
    assert!(has(
        custom,
        "moderation",
        "post",
        false,
        open,
        ActionId::Label(1)
    ));
    for id in [
        ActionId::Dismiss,
        ActionId::Escalate,
        ActionId::Comment,
        ActionId::Assign,
    ] {
        assert!(
            !has(custom, "moderation", "post", false, open, id),
            "{id:?}"
        );
    }
    assert!(has(
        "custom labels only",
        "moderation",
        "post",
        false,
        open,
        ActionId::Label(1)
    ));
    assert!(!has(
        "verifier",
        "moderation",
        "post",
        false,
        open,
        ActionId::Dismiss
    ));
    // A labels-only labeler and an unloadable Umbrae labeler: navigation only.
    for l in ["labels-only", "Umbrae unloadable", "Umbrae labels-only"] {
        assert!(
            !has("owner", l, "post", false, open, ActionId::Dismiss),
            "{l}"
        );
        assert!(has("owner", l, "post", false, open, ActionId::Open), "{l}");
    }
    // An Umbrae labeler takes nothing down, and acts on no message.
    assert!(!has(
        "owner",
        "Umbrae",
        "post",
        false,
        open,
        ActionId::Takedown
    ));
    assert!(!has(
        "owner",
        "Umbrae",
        "message",
        false,
        open,
        ActionId::Dismiss
    ));
    if SUPPORTED {
        assert!(has(
            "owner",
            "Umbrae",
            "post",
            false,
            open,
            ActionId::Dismiss
        ));
        assert!(has(
            "owner",
            "Umbrae",
            "post",
            false,
            open,
            ActionId::Label(1)
        ));
    }
    // A message takes a takedown and no label.
    assert!(has(
        "owner",
        "moderation",
        "message",
        false,
        open,
        ActionId::Takedown
    ));
    assert!(!has(
        "owner",
        "moderation",
        "message",
        false,
        open,
        ActionId::LabelPick
    ));
    assert!(has(
        "owner",
        "moderation",
        "message",
        false,
        open,
        ActionId::Dismiss
    ));
}

/// An Umbrae repost's case and subject screen offer Label on an Umbrae
/// moderation labeler, each offer a form Classic renders and an event the
/// server admits; a labels-only or public labeler offers no label on it.
#[cfg(feature = "umbrae")]
#[test]
fn an_umbrae_repost_case_offers_label_on_an_umbrae_labeler() {
    let repost = Subject::umbrae(&format!(
        "at:space/{AUTHOR}/tools.umbrae.space/3kgroupaaaaa2/{AUTHOR}/tools.umbrae.repost/3krepostaaaa2"
    ))
    .unwrap();
    let labelers = labelers();
    fn facts<'a>(ls: &'a [(&'static str, LabelerFacts)], name: &str) -> &'a LabelerFacts {
        &ls.iter().find(|(n, _)| *n == name).unwrap().1
    }
    for report in [None, Some(("open", false, None))] {
        for role in [Grants::owner(), Grants::built_in(Role::Moderator)] {
            let c = Case {
                what: format!("Umbrae repost, report {report:?}"),
                role,
                facts: facts(&labelers, "Umbrae"),
                subject: &repost,
                takendown: false,
                report,
            };
            let (offers, classic) = run(&c);
            for o in &offers {
                assert!(classic_has(&classic, o), "{}: {o:?}", c.what);
                assert_eq!(server_refusal(&c, o), None, "{}: {o:?}", c.what);
            }
            for id in [ActionId::Label(1), ActionId::LabelPick] {
                assert!(offers.iter().any(|o| o.id == id), "{}: {id:?}", c.what);
            }
            assert!(
                !offers.iter().any(|o| o.id == ActionId::Takedown),
                "{}",
                c.what
            );
            for other in ["Umbrae labels-only", "moderation"] {
                let c = Case {
                    what: format!("{other}, Umbrae repost, report {report:?}"),
                    role,
                    facts: facts(&labelers, other),
                    subject: &repost,
                    takendown: false,
                    report,
                };
                let offers = case_offers(&c);
                assert!(
                    !offers
                        .iter()
                        .any(|o| matches!(o.id, ActionId::Label(_) | ActionId::LabelPick)),
                    "{}: {offers:?}",
                    c.what
                );
            }
        }
    }
}

/// The primary four come first, in order, each with its key; a quick
/// dismissal waits through its undo window; a takedown is never one press.
#[test]
fn a_case_lists_its_primary_four_first() {
    let subject = Subject::record(&format!("at://{AUTHOR}/app.bsky.feed.post/3kpost")).unwrap();
    let l = &labelers()[0].1;
    let c = Case {
        what: String::new(),
        role: Grants::built_in(Role::Moderator),
        facts: l,
        subject: &subject,
        takendown: false,
        report: Some(("open", false, None)),
    };
    let (offers, _) = run(&c);
    let ids: Vec<ActionId> = offers.iter().take(4).map(|o| o.id).collect();
    assert_eq!(
        ids,
        [
            ActionId::Label(1),
            ActionId::Dismiss,
            ActionId::Escalate,
            ActionId::Takedown
        ]
    );
    assert!(offers[..4].iter().all(|o| o.tier == Tier::Primary));
    assert!(offers[4..].iter().all(|o| o.tier != Tier::Primary));
    assert_eq!(offers[0].label, "Label: rude");
    assert_eq!(offers[0].key, Some("1"));
    // "nope" is no definition; "!hide" is the second suggestion offered.
    assert!(
        offers
            .iter()
            .any(|o| o.id == ActionId::Label(2) && o.label == "Label: !hide")
    );
    assert!(!offers.iter().any(|o| o.id == ActionId::Label(3)));
    let dismiss = &offers[1];
    assert_eq!(dismiss.key, Some("d"));
    assert_eq!(
        dismiss.def.hold,
        Some(Hold {
            swipe: SWIPE_UNDO,
            alert: ALERT_UNDO
        })
    );
    assert!(dismiss.def.tells_reporter);
    assert_eq!(dismiss.def.reversible, Some(Undo::Reopen));
    let takedown = &offers[3];
    assert_eq!(takedown.def.form, Form::Fields);
    assert!(takedown.def.danger && takedown.def.reversible.is_none());
    // Every key means one action, but for assign and unassign (one toggle)
    // and keep (an appeal's dismiss).
    for d in DEFS {
        for e in DEFS {
            if d.id != e.id && d.key.is_some() && d.key == e.key {
                let pair = [d.id, e.id];
                let toggle = pair.contains(&ActionId::Assign) && pair.contains(&ActionId::Unassign);
                let keep =
                    pair.contains(&ActionId::Dismiss) && pair.contains(&ActionId::AppealKeep);
                assert!(toggle || keep, "{pair:?}");
            }
        }
    }
}

/// `return_to` is gone on to only when it is a path of cairn's own UI
/// under `/ui/`.
#[test]
fn advance_admits_only_ui_paths() {
    for good in [
        NEXT,
        "/ui/work/inbox/pane?case=1#pane",
        "/ui/reports?status=open",
    ] {
        assert_eq!(advance(good), Some(good), "{good}");
    }
    for bad in [
        "",
        "/ui",
        "/ui?x=1",
        "/uix/work",
        "https://evil.example/ui/work",
        "http:/ui/work",
        "//evil.example/ui/work",
        "/\\evil.example",
        "\\\\evil.example",
        "/ui//evil.example",
        "/ui/../evil",
        "/ui/work/../../evil",
        "/ui/%2e%2e/evil",
        "/ui/%2E%2E/evil",
        "/ui/work\n",
        " /ui/work",
        "/ui/w\u{f6}rk",
        "javascript:alert(1)",
        "/ui/work\t",
    ] {
        assert_eq!(advance(bad), None, "{bad:?}");
    }
    assert!(is_work(NEXT));
    assert!(is_work("/ui/work"));
    assert!(!is_work("/ui/workspace"));
    assert!(!is_work("/ui/reports/1"));
    assert!(!is_work("//evil.example/ui/work"));
}

/// The cheap panel is the full one's permission part, on a moderation
/// labeler, a labels-only one and (in a build that loads them) an Umbrae
/// one.
#[crate::testing::cairn_test]
async fn offer_matches_gather_on_every_labeler_kind(pool: PgPool) {
    let who = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let labels_only: i64 = sqlx::query_scalar(
        "INSERT INTO labeler (slug, display_name, kind, state, created_at, created_by,
                              activated_at)
         VALUES ('labelsonly', 'Labels only', 'labels_only', 'active', clock_timestamp(),
                 'operator', clock_timestamp())
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assign(&pool, MODERATOR, labels_only, "moderator").await;
    let mut ids = vec![crate::model::labeler::PRIMARY, labels_only];
    if SUPPORTED {
        let u = umbrae_labeler(&pool, Kind::Moderation, "hidden", UMBRAE_ID).await;
        assign(&pool, MODERATOR, u, "moderator").await;
        ids.push(u);
    }
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("cookie", who.cookie.parse().unwrap());
    let subjects = [
        Subject::account(AUTHOR).unwrap(),
        Subject::record(&format!("at://{AUTHOR}/app.bsky.feed.post/3kpost")).unwrap(),
    ];
    let flags = |p: &ActionPanel| {
        (
            p.moderation,
            p.umbrae,
            p.umbrae_unloadable,
            p.no_twin.clone(),
            p.can_label,
            p.can_mute,
            p.can_takedown,
            p.takendown,
            (
                p.label_choices.clone(),
                p.negations.clone(),
                p.labeler_name.clone(),
                p.subject.clone(),
                p.cid.clone(),
            ),
        )
    };
    for id in ids {
        sqlx::query("UPDATE ui_session SET labeler_id = $1 WHERE did = $2")
            .bind(id)
            .bind(MODERATOR)
            .execute(&pool)
            .await
            .unwrap();
        let s = crate::ui::session::current(&pool, &headers)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s.labeler_id, id);
        for subject in &subjects {
            let mut conn = pool.acquire().await.unwrap();
            let o = ActionPanel::offer(&mut conn, &s, subject).await.unwrap();
            let g = ActionPanel::gather(&pool, &PanelConfig::default(), &s, subject)
                .await
                .unwrap();
            assert_eq!(flags(&o), flags(&g), "labeler {id}, {subject:?}");
            assert_eq!(o.moderation, id != labels_only, "labeler {id}");
        }
    }
}

/// Each case-action handler goes on to a checked `return_to` with the
/// "done" word; a `return_to` that is not cairn's own UI path is ignored
/// and the answer is Classic's.
#[crate::testing::cairn_test]
async fn the_handlers_go_on_only_to_a_checked_return_to(pool: PgPool) {
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let (id, _) = ReportFixture::new(&TestSubject::account(KNOWN))
        .insert(&pool)
        .await;
    let done = format!("{NEXT}&outcome=done");
    let report = format!("/ui/reports/{id}");
    let post = |path: String, extra: Vec<(&'static str, String)>| {
        let e = &e;
        let m = &m;
        async move {
            let mut f: Vec<(&str, String)> = vec![("csrf", m.csrf.clone())];
            f.extend(extra);
            let f: Vec<(&str, &str)> = f.iter().map(|(k, v)| (*k, v.as_str())).collect();
            e.post(&path, m, &f).await
        }
    };
    let (s, loc, body) = post(
        format!("{report}/claim"),
        vec![("return_to", NEXT.to_owned())],
    )
    .await;
    assert_eq!((s, loc.as_str()), (303, done.as_str()), "{body}");
    let (s, loc, body) = post(
        format!("{report}/unclaim"),
        vec![("return_to", NEXT.to_owned())],
    )
    .await;
    assert_eq!((s, loc.as_str()), (303, done.as_str()), "{body}");
    for bad in [
        "https://evil.example/ui/work",
        "//evil.example/ui/work",
        "/\\evil.example",
        "/ui//evil.example",
        "/ui/../evil",
        "/ui/%2e%2e/evil",
        "/uix/work",
        "/ui",
        "javascript:alert(1)",
        "/ui/work\r\nLocation: https://evil.example",
    ] {
        let (s, loc, body) = post(
            format!("{report}/activity"),
            vec![
                ("kind", "note".to_owned()),
                ("internal_note", "n".to_owned()),
                ("return_to", bad.to_owned()),
            ],
        )
        .await;
        assert_eq!((s, loc.as_str()), (303, report.as_str()), "{bad:?}: {body}");
    }
    let (s, loc, _) = post(
        format!("{report}/activity"),
        vec![
            ("kind", "escalate".to_owned()),
            ("return_to", NEXT.to_owned()),
        ],
    )
    .await;
    assert_eq!((s, loc.as_str()), (303, done.as_str()));
    let status: String = sqlx::query_scalar("SELECT status FROM report WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "escalated");
}

/// A refused action answers the same with a `return_to` as without one,
/// and never goes on to it: one refusal per case-action handler.
#[crate::testing::cairn_test]
async fn a_refusal_through_return_to_is_classics(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let missing = 999_999;
    let cases: Vec<(String, Vec<(&str, &str)>)> = vec![
        (format!("/ui/reports/{missing}/claim"), vec![]),
        (format!("/ui/reports/{missing}/unclaim"), vec![]),
        (
            format!("/ui/reports/{missing}/activity"),
            vec![("kind", "escalate")],
        ),
        (
            format!("/ui/reports/{missing}/action"),
            vec![("action", "modEventAcknowledge"), ("subject", KNOWN)],
        ),
        (
            format!("/ui/reports/{missing}/no-action"),
            vec![("scope", "this")],
        ),
        (
            format!("/ui/reports/{missing}/resolve"),
            vec![("outcome", "no_action")],
        ),
        (
            "/ui/subject/resolve".to_owned(),
            vec![("subject", KNOWN), ("outcome", "no_action")],
        ),
        (
            "/ui/subject/action".to_owned(),
            vec![("subject", KNOWN), ("action", "modEventNothing")],
        ),
    ];
    for (path, extra) in cases {
        let mut plain = vec![("csrf", t.csrf.as_str())];
        plain.extend(extra.iter().copied());
        let mut onward = plain.clone();
        onward.push(("return_to", NEXT));
        let (s1, l1, b1) = e.post(&path, &t, &plain).await;
        let (s2, l2, b2) = e.post(&path, &t, &onward).await;
        assert!(s1 >= 400, "{path}: {s1} {b1}");
        assert_eq!(s1, s2, "{path}: {b1} / {b2}");
        assert_eq!(l1, l2, "{path}");
        assert!(!l2.contains("/ui/work"), "{path}: {l2}");
    }
}

/// Resolve, No-action and the Subject screen's Resolve, written, go on to
/// the next case.
#[crate::testing::cairn_test]
async fn written_decisions_go_on_to_the_next_case(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let done = format!("{NEXT}&outcome=done");
    let account = TestSubject::account(KNOWN);
    let status = |id: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>("SELECT status FROM report WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    let (a, _) = ReportFixture::new(&account).insert(&pool).await;
    let (s, loc, body) = e
        .post(
            &format!("/ui/reports/{a}/resolve"),
            &m,
            &[
                ("csrf", m.csrf.as_str()),
                ("outcome", "no_action"),
                ("return_to", NEXT),
            ],
        )
        .await;
    assert_eq!((s, loc.as_str()), (303, done.as_str()), "{body}");
    assert_eq!(status(a).await, "closed");

    let (b, _) = ReportFixture::new(&account).insert(&pool).await;
    let (s, loc, body) = e
        .post(
            &format!("/ui/reports/{b}/no-action"),
            &m,
            &[
                ("csrf", m.csrf.as_str()),
                ("scope", "this"),
                ("return_to", NEXT),
            ],
        )
        .await;
    assert_eq!((s, loc.as_str()), (303, done.as_str()), "{body}");
    assert_eq!(status(b).await, "closed");

    let (c, _) = ReportFixture::new(&account).insert(&pool).await;
    let (s, loc, body) = e
        .post(
            "/ui/subject/resolve",
            &m,
            &[
                ("csrf", m.csrf.as_str()),
                ("subject", KNOWN),
                ("report", &c.to_string()),
                ("outcome", "no_action"),
                ("return_to", NEXT),
            ],
        )
        .await;
    assert_eq!((s, loc.as_str()), (303, done.as_str()), "{body}");
    assert_eq!(status(c).await, "closed");

    // Closing by scope takes the report on screen even when it is claimed,
    // and leaves another claimed one.
    let (other, _) = ReportFixture::new(&account).insert(&pool).await;
    let (d, _) = ReportFixture::new(&account).insert(&pool).await;
    for id in [other, d] {
        let (s, _, body) = e
            .post(
                &format!("/ui/reports/{id}/claim"),
                &m,
                &[("csrf", m.csrf.as_str())],
            )
            .await;
        assert_eq!(s, 303, "{body}");
    }
    let (s, loc, body) = e
        .post(
            &format!("/ui/reports/{d}/no-action"),
            &m,
            &[
                ("csrf", m.csrf.as_str()),
                ("scope", "all"),
                ("return_to", NEXT),
            ],
        )
        .await;
    assert_eq!((s, loc.as_str()), (303, done.as_str()), "{body}");
    assert_eq!(status(d).await, "closed");
    assert_ne!(status(other).await, "closed");
}

/// The divert is offered on a record whose panel carries a divert service
/// and blobs (what `add_divert` fills for a member holding `divert` and the
/// takedown's gate), in every work layout from the same offer: it posts to
/// the subject's action form with the record's blobs, and its form says the
/// service, the blob count and, on a kryphocron post, the disclosure, behind a
/// required confirmation. Without the service nothing is offered.
#[test]
fn the_divert_is_offered_behind_its_confirmation() {
    use crate::ui::actions::{DIVERT_KRYPHOCRON, divert_confirm};
    let facts = labelers().remove(0).1;
    for (name, kryphocron) in [("post", false), ("kryphocron post", true)] {
        let subject = subjects().into_iter().find(|(n, _)| *n == name).unwrap().1;
        let role = Grants::built_in(Role::Moderator);
        let mut panel = ActionPanel::flags(role, CSRF, &subject, &facts);
        let ctx = CaseCtx {
            subject: &subject,
            me: ME,
            csrf: CSRF,
            report: None,
            suggested: &[],
            reporter: None,
            return_to: Some(NEXT),
        };
        assert!(
            !offers(&ctx, &panel, role, None)
                .iter()
                .any(|o| o.id == ActionId::Divert),
            "no service, no divert"
        );
        let origin = "https://divert.example";
        panel.divert_service = origin.to_owned();
        panel.divert_cids = vec!["bafkreia".into(), "bafkreib".into()];
        panel.divert_confirm = divert_confirm(origin, 2);
        if kryphocron {
            panel.divert_kryphocron = DIVERT_KRYPHOCRON.replace("{origin}", origin);
        }
        let got = offers(&ctx, &panel, role, None);
        let d = got
            .iter()
            .find(|o| o.id == ActionId::Divert)
            .unwrap_or_else(|| panic!("{name}: {got:?}"));
        assert_eq!(d.path, crate::ui::actions::ACTION_PATH);
        assert!(d.def.danger && d.def.form == Form::Fields);
        let blobs: Vec<&str> = d
            .fields
            .iter()
            .filter(|(k, _)| k == "blob")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(blobs, ["bafkreia", "bafkreib"]);
        assert!(
            d.fields
                .iter()
                .any(|(k, v)| k == "action" && v == "modEventDivert")
        );
        assert!(d.confirm[0].contains("2 blobs") && d.confirm[0].contains(origin));
        assert_eq!(d.confirm.len(), if kryphocron { 2 } else { 1 }, "{name}");
        let html = crate::ui::work::ActionsTemplate {
            actions: &crate::ui::work::Actions::of(&got),
        }
        .render()
        .unwrap();
        assert!(html.contains("name=\"confirmed\" required"), "{html}");
        assert!(html.contains("2 blobs will be sent to"), "{html}");
    }
}

/// The credential revocation is offered on an account to an admin when a
/// PDS target is configured (what `add_revoke` reads), behind its
/// confirmation and with a comment field; a moderator, a record and an
/// instance with no target get none.
#[test]
fn the_revocation_is_offered_to_an_admin_on_an_account() {
    use crate::ui::actions::{PanelConfig, REVOKE_CONFIRM};
    let facts = labelers().remove(0).1;
    let account = subjects().remove(0).1;
    let post = subjects().remove(1).1;
    let target = crate::config::PdsTarget {
        current: crate::config::PdsIdentity {
            url: crate::config::normalize_url("https://pds.example").unwrap(),
            did: crate::config::Did::parse("did:web:pds.example").unwrap(),
        },
        previous: Vec::new(),
    };
    let with_target = PanelConfig {
        targets: vec![target],
        ..PanelConfig::default()
    };
    let offered = |role: Role, subject: &Subject, cfg: &PanelConfig| {
        let role = Grants::built_in(role);
        let mut panel = ActionPanel::flags(role, CSRF, subject, &facts);
        panel.add_revoke(cfg, role, subject);
        let ctx = CaseCtx {
            subject,
            me: ME,
            csrf: CSRF,
            report: None,
            suggested: &[],
            reporter: None,
            return_to: Some(NEXT),
        };
        offers(&ctx, &panel, role, None)
            .into_iter()
            .find(|o| o.id == ActionId::RevokeCredentials)
    };
    let o = offered(Role::Admin, &account, &with_target).expect("an admin's");
    assert!(o.def.danger && o.def.form == Form::Fields);
    assert!(
        o.fields
            .iter()
            .any(|(k, v)| k == "action" && v == "revokeAccountCredentialsEvent")
    );
    assert_eq!(o.confirm, [REVOKE_CONFIRM]);
    let html = crate::ui::work::ActionsTemplate {
        actions: &crate::ui::work::Actions::of(&[o]),
    }
    .render()
    .unwrap();
    assert!(html.contains("name=\"comment\""), "{html}");
    assert!(html.contains("name=\"confirmed\" required"), "{html}");
    assert!(
        html.contains("Revoke them") && !html.contains("Send them"),
        "{html}"
    );
    assert!(offered(Role::Moderator, &account, &with_target).is_none());
    assert!(offered(Role::Admin, &post, &with_target).is_none());
    assert!(offered(Role::Admin, &account, &PanelConfig::default()).is_none());
}

/// The forms of one action panel the server would refuse, each with why.
fn refused_forms(what: &str, role: Grants, facts: &LabelerFacts, html: &str) -> Vec<String> {
    let mut out = Vec::new();
    for f in forms(&unescape(html)) {
        let Some(kind) = f.hidden("action").and_then(EventType::from_action) else {
            continue;
        };
        let subject = match f.hidden("convo") {
            Some(convo) => {
                super::super::subject::parse_subject_in(f.hidden("subject").unwrap(), Some(convo))
            }
            None => super::super::subject::parse_subject_in(f.hidden("subject").unwrap(), None),
        }
        .unwrap_or_else(|| panic!("{what}: {f:?}"));
        let mut ev = Event::new(kind, subject, ME);
        if kind == EventType::Label {
            ev.create_label_vals = f
                .choices
                .iter()
                .filter(|(k, _)| k == "create")
                .map(|(_, v)| v.clone())
                .collect();
        }
        let refused = crate::xrpc::emit_event::authorize(Some(role), &ev)
            .err()
            .map(|e| e.body().error.to_string())
            .or_else(|| {
                (facts.umbrae_id.is_some() && umbrae_gate::admit_event(&ev).is_err())
                    .then(|| "the Umbrae rule".to_owned())
            });
        if let Some(why) = refused {
            out.push(format!("{what}: {} ({why})", kind.action()));
        }
    }
    out
}

/// The action panel offers nothing the server would then refuse: for every
/// role, labeler, subject and takedown state, on the subject's screen and on
/// a report's.
#[test]
fn the_panel_offers_nothing_the_server_would_refuse() {
    let mut refused = Vec::new();
    for (rn, role) in &roles() {
        for (ln, facts) in &labelers() {
            for (sn, subject) in &subjects() {
                for takendown in [false, true] {
                    let panel = panel_for(*role, subject, facts, takendown);
                    let form = ReportForm {
                        path: format!("/ui/reports/{ID}/action"),
                        ..ReportForm::default()
                    };
                    for report in [None, Some(&form)] {
                        let what = format!("{rn} on {ln}, {sn}, report {}", report.is_some());
                        let html = ActionPanelTemplate {
                            panel: &panel,
                            report,
                        }
                        .render()
                        .unwrap();
                        refused.extend(refused_forms(&what, *role, facts, &html));
                    }
                }
            }
        }
    }
    assert!(refused.is_empty(), "{refused:#?}");
}

/// The box that closes the account's reports says so only where the server
/// closes them: on an account, on a public labeler.
#[test]
fn the_cascade_box_promises_only_what_happens() {
    use crate::ui::actions::{CASCADE_ACKNOWLEDGES, CASCADE_CLOSES};
    let all = Grants::owner();
    let mut boxes = 0;
    for (ln, facts) in &labelers() {
        for (sn, subject) in &subjects() {
            let panel = panel_for(all, subject, facts, false);
            let html = ActionPanelTemplate {
                panel: &panel,
                report: None,
            }
            .render()
            .unwrap()
            .replace("&#39;", "'")
            .replace("&#x27;", "'");
            let closes = *sn == "account" && facts.umbrae_id.is_none();
            let (right, wrong) = if closes {
                (CASCADE_CLOSES, CASCADE_ACKNOWLEDGES)
            } else {
                (CASCADE_ACKNOWLEDGES, CASCADE_CLOSES)
            };
            assert!(!html.contains(wrong), "{sn} on {ln}");
            assert_eq!(
                html.matches("name=\"cascade\"").count(),
                html.matches(right).count(),
                "{sn} on {ln}"
            );
            boxes += html.matches(right).count();
        }
    }
    assert!(boxes > 4, "{boxes}");
}
