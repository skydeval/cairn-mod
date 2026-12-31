//! The case layouts' scaffold: `actions.html` renders exactly the offers it
//! is given (over the registry's whole permission matrix), the shortcuts
//! script and its integrity hash, the frame and its partials, and
//! `/ui/work` per layout and per narrow or wide screen.

use askama::Template;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{Duration, Utc};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::ui::actions::ActionPanel;
use crate::ui::case::story::StoryLine;
use crate::ui::case::{Case, CaseKey, CaseKind, MediaRef};
use crate::ui::prefs::{Choices, Prefs, Section, save_member};
use crate::ui::preview::{Author, PostCard, Preview};
use crate::ui::registry::{ActionId, Offer};
use crate::ui::reports_tests::{ADMIN, TRIAGE, env, signed_in_as, unescape};
use crate::ui::status::StatusView;

/// `name="value"`'s value in `tag`.
fn attr(tag: &str, name: &str) -> Option<String> {
    let key = format!(" {name}=\"");
    let at = tag.find(&key)? + key.len();
    let len = tag[at..].find('"')?;
    Some(tag[at..at + len].to_owned())
}

/// Each tag of `html` that starts with `open` (`<form`, `<a `, …).
fn tags<'a>(html: &'a str, open: &str) -> Vec<&'a str> {
    html.match_indices(open)
        .map(|(i, _)| &html[i..i + html[i..].find('>').unwrap_or(0)])
        .collect()
}

/// One posted form `actions.html` rendered.
#[derive(Debug, Default)]
struct Posted {
    action: String,
    hidden: Vec<(String, String)>,
    /// `(name, value)` of each option and checkbox, the empty "pick one"
    /// options left out.
    choices: Vec<(String, String)>,
    /// The names of its text fields.
    texts: Vec<String>,
}

fn posted(html: &str) -> Vec<Posted> {
    let mut out = Vec::new();
    for (i, _) in html
        .match_indices("<form method=\"post\"")
        .chain(html.match_indices("<form class=\"action-direct\" method=\"post\""))
    {
        let end = html[i..].find("</form>").expect("a closed form") + i;
        let body = &html[i..end];
        let head = &body[..body.find('>').unwrap()];
        let mut f = Posted {
            action: attr(head, "action").unwrap(),
            ..Posted::default()
        };
        for t in tags(body, "<input") {
            let name = attr(t, "name").unwrap();
            match attr(t, "type").as_deref() {
                Some("hidden") => f.hidden.push((name, attr(t, "value").unwrap())),
                Some("checkbox") => f.choices.push((name, attr(t, "value").unwrap())),
                _ => f.texts.push(name),
            }
        }
        for t in tags(body, "<textarea") {
            f.texts.push(attr(t, "name").unwrap());
        }
        for (j, _) in body.match_indices("<select") {
            let sel = &body[j..j + body[j..].find("</select>").unwrap()];
            let name = attr(&sel[..sel.find('>').unwrap()], "name").unwrap();
            for o in tags(sel, "<option") {
                let v = attr(o, "value").unwrap();
                if !v.is_empty() {
                    f.choices.push((name.clone(), v));
                }
            }
        }
        out.push((i, f));
    }
    out.sort_by_key(|(i, _)| *i);
    out.into_iter().map(|(_, f)| f).collect()
}

/// `offers` in the order `actions.html` lists them: by tier, stable.
fn listed(offers: &[Offer]) -> Vec<&Offer> {
    let mut v: Vec<&Offer> = offers.iter().collect();
    v.sort_by_key(|o| tier_rank(o.tier));
    v
}

/// What `actions.html` renders for `offers`: every action once, in order,
/// each form exactly its offer's handler, fixed fields and choices, and
/// nothing else that acts.
fn check(what: &str, offers: &[Offer]) {
    let html = unescape(
        &ActionsTemplate {
            actions: &Actions::of(offers),
        }
        .render()
        .unwrap(),
    );
    let order = listed(offers);
    let names: Vec<String> = tags(&html, "data-action=\"")
        .iter()
        .map(|t| {
            t["data-action=\"".len()..]
                .split('"')
                .next()
                .unwrap()
                .to_owned()
        })
        .collect();
    let want: Vec<&str> = order.iter().map(|o| o.id.name()).collect();
    assert_eq!(names, want, "{what}: {html}");

    // The posts: one form each, in order, exactly as offered.
    let posts: Vec<&&Offer> = order.iter().filter(|o| o.method == Method::Post).collect();
    let forms = posted(&html);
    assert_eq!(forms.len(), posts.len(), "{what}: {html}");
    assert_eq!(
        html.matches("<form").count(),
        posts.len(),
        "{what}: no other form"
    );
    assert_eq!(
        html.matches("<button").count(),
        posts.len(),
        "{what}: one button per form"
    );
    for (f, o) in forms.iter().zip(&posts) {
        assert_eq!(f.action, o.path, "{what}: {:?}", o.id);
        assert_eq!(f.hidden, o.fields, "{what}: {:?}", o.id);
        let mut got = f.choices.clone();
        let mut offered: Vec<(String, String)> = o
            .choices
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect();
        got.sort();
        offered.sort();
        assert_eq!(got, offered, "{what}: {:?}", o.id);
        for t in &f.texts {
            assert!(
                ["comment", "internal_note", "add"].contains(&t.as_str()),
                "{what}: {:?} has a text field {t}",
                o.id
            );
        }
        // A one-press action has nothing to fill in.
        if o.def.form != Form::Fields {
            assert!(f.texts.is_empty() && f.choices.is_empty(), "{what}");
        }
    }

    // The links: one each, in order, to exactly the offer's path.
    let gets: Vec<&&Offer> = order.iter().filter(|o| o.method == Method::Get).collect();
    let links = tags(&html, "<a ");
    assert_eq!(links.len(), gets.len(), "{what}: {html}");
    for (a, o) in links.iter().zip(&gets) {
        assert_eq!(attr(a, "href").as_deref(), Some(o.path.as_str()), "{what}");
        if let Some(to) = attr(a, "hx-get") {
            assert_eq!(to, o.path, "{what}");
        }
    }

    // A key is on its own action only, and a key never sends a short form.
    for o in &order {
        let n = html
            .matches(&format!("data-action=\"{}\"", o.id.name()))
            .count();
        assert_eq!(
            n,
            order.iter().filter(|p| p.id == o.id).count(),
            "{what}: {:?}",
            o.id
        );
    }
    for t in tags(&html, "<details") {
        assert_eq!(attr(t, "data-form").as_deref(), Some("fields"), "{what}");
    }
}

/// `actions.html` renders exactly the offers it is given, on every case of
/// the registry's permission matrix: no template adds, drops or changes an
/// action.
#[test]
fn actions_render_exactly_the_offers_they_are_given() {
    let matrix = crate::ui::registry::tests::matrix_offers();
    assert!(matrix.len() > 1000, "{}", matrix.len());
    let mut seen = std::collections::HashSet::new();
    let mut tiers: Vec<Tier> = Vec::new();
    for (what, offers) in &matrix {
        check(what, offers);
        seen.extend(offers.iter().map(|o| o.id));
        for o in offers {
            if !tiers.contains(&o.tier) {
                tiers.push(o.tier);
            }
        }
    }
    // The matrix reaches every action and each tier.
    for id in [
        ActionId::Label(1),
        ActionId::LabelPick,
        ActionId::Dismiss,
        ActionId::Escalate,
        ActionId::Takedown,
        ActionId::ReverseTakedown,
        ActionId::Comment,
        ActionId::MuteReporter,
        ActionId::Mute,
        ActionId::Tag,
        ActionId::AgeOverride,
        ActionId::AgePurge,
        ActionId::Assign,
        ActionId::Unassign,
        ActionId::Reopen,
        ActionId::AppealKeep,
        ActionId::AppealReverse,
        ActionId::Skip,
        ActionId::Open,
    ] {
        assert!(seen.contains(&id), "{id:?} never offered");
    }
    for t in [Tier::Primary, Tier::More, Tier::Case] {
        assert!(tiers.contains(&t), "{t:?}");
    }

    // The reporter mute's length is picked, never sent by default, and its 0
    // reads as what it does.
    let mute: Vec<Offer> = matrix
        .iter()
        .flat_map(|(_, offers)| offers)
        .find(|o| o.id == ActionId::MuteReporter)
        .cloned()
        .into_iter()
        .collect();
    let html = ActionsTemplate {
        actions: &Actions::of(&mute),
    }
    .render()
    .unwrap();
    assert!(
        html.contains(
            "<select name=\"duration\" required><option value=\"\">pick one</option><option value=\"0\">Permanent</option>"
        ),
        "{html}"
    );

    // Nothing given, nothing rendered.
    let html = ActionsTemplate {
        actions: &Actions::of(&[]),
    }
    .render()
    .unwrap();
    assert!(!html.contains("data-action") && !html.contains("<form"));

    // A subset renders only the subset, even out of the registry's order.
    let (_, full) = matrix.iter().max_by_key(|(_, o)| o.len()).expect("a case");
    let mut some: Vec<Offer> = full.iter().skip(1).step_by(2).cloned().collect();
    some.reverse();
    check("a reversed subset", &some);
}

fn summary() -> CaseSummary {
    let now = Utc::now();
    CaseSummary {
        key: CaseKey {
            labeler_id: 1,
            kind: CaseKind::Reports,
            subject: "at://did:plc:scaffoldauthorzaaaaaaaa/app.bsky.feed.post/3k".into(),
            convo: None,
            appeal_report: None,
        },
        layer: "",
        anchor_report: 7,
        account_did: "did:plc:scaffoldauthorzaaaaaaaa".into(),
        author: Author {
            name: "Scaffold Author".into(),
            did: "did:plc:scaffoldauthorzaaaaaaaa".into(),
            ..Author::default()
        },
        excerpt: "an excerpt of the post".into(),
        top_reason: "spam".into(),
        reasons: vec![
            ("tools.ozone.report.defs#reasonMisleadingSpam".into(), 2),
            ("tools.ozone.report.defs#reasonRude".into(), 1),
        ],
        report_count: 3,
        reporter_count: 2,
        strikes_active: 1,
        strikes_total: 2,
        review_state: "open".into(),
        no_action: false,
        takendown: false,
        muted: false,
        priority_score: Some(40),
        overdue: true,
        claimed_by: None,
        viewers: Vec::new(),
        oldest_at: now - Duration::hours(5),
        media: vec![MediaRef {
            src: "/ui/media/public/did:plc:scaffoldauthorzaaaaaaaa/bafkimage".into(),
            alt: "a picture".into(),
            video: false,
            veiled: true,
        }],
        post: None,
        restricted: false,
    }
}

#[test]
fn the_head_says_who_and_why() {
    let s = summary();
    let now = s.oldest_at + Duration::hours(5);
    let chips: Vec<(&str, String)> = chips_at(&s, &["spam".to_owned()], now)
        .into_iter()
        .map(|c| (c.class, c.text))
        .collect();
    assert_eq!(
        chips,
        [
            ("overdue", "Overdue".to_owned()),
            ("reports", "3 reports from 2 accounts".to_owned()),
            ("reason", "misleading spam ×2".to_owned()),
            ("reason", "rude".to_owned()),
            ("strikes", "2 prior strikes (1 active)".to_owned()),
            ("label", "spam".to_owned()),
            ("age", "5 h".to_owned()),
        ]
    );
}

/// A page made of the frame and every partial, as a layout makes one.
#[derive(Template)]
#[template(
    source = r#"{% extends "work/frame.html" %}{% block title %}scaffold{% endblock %}{% block work %}<section class="case" data-key-scope aria-current="true">{% include "work/case_head.html" %}{% include "work/case_body.html" %}{% include "work/story.html" %}{% include "work/actions.html" %}</section>{% endblock %}"#,
    ext = "html"
)]
struct Scaffold<'a> {
    status: &'a StatusView,
    did: &'a str,
    role: &'a str,
    csrf: &'a str,
    frame: Frame,
    view: CaseView<'a>,
    actions: Actions,
}

fn scaffold(post: Option<Preview>, narrow: bool) -> String {
    let (_, offers) = crate::ui::registry::tests::matrix_offers()
        .into_iter()
        .max_by_key(|(_, o)| o.len())
        .unwrap();
    let case = Case {
        anchor_event: 0,
        summary: summary(),
        reports: Vec::new(),
        labels_in_force: vec!["spam".into()],
        post,
        story: vec![StoryLine {
            at: Utc::now(),
            text: "Reported 3 times for spam today".into(),
        }],
        thread: None,
        panel: ActionPanel::default(),
    };
    let page = Scaffold {
        status: &StatusView::default(),
        did: TRIAGE,
        role: "triage",
        csrf: "csrf-token",
        frame: Frame::new(
            "focus",
            narrow,
            Some(Progress {
                done: 3,
                remaining: 5,
            }),
            &[KeyHelp {
                key: "shift+a",
                what: "Select similar cases".into(),
            }],
        ),
        view: CaseView::of(&case),
        actions: Actions::of(&offers),
    };
    unescape(&page.render().unwrap())
}

#[test]
fn the_frame_and_its_partials_render_together() {
    let html = scaffold(None, true);
    // Who and why, the post's media veiled, the ids folded away.
    assert!(html.contains("did:plc:scaffoldauthorzaaaaaaaa"), "{html}");
    assert!(html.contains("<span class=\"chip overdue\">Overdue</span>"));
    assert!(html.contains("an excerpt of the post"));
    assert!(html.contains("<div class=\"veil\"><details class=\"veil-toggle\">"));
    assert!(html.contains(
        "Hide media</span></summary></details><img src=\"/ui/media/public/did:plc:scaffoldauthorzaaaaaaaa/bafkimage\""
    ));
    assert_eq!(html.matches("<img src=\"/ui/media/").count(), 1);
    assert!(html.contains("<details class=\"ids\">"));
    // The story, the actions, the progress, the help and the narrow foot.
    assert!(html.contains("Reported 3 times for spam today"));
    assert!(html.contains("data-action=\"dismiss\""));
    assert!(html.contains("3 done today · 5 left"));
    assert!(html.contains("<dialog id=\"keys-help\""));
    assert!(html.contains("<kbd>shift+a</kbd></dt><dd>Select similar cases"));
    assert!(html.contains("<kbd>d</kbd></dt><dd>Dismiss, no action / Keep the decision"));
    assert!(html.contains("href=\"/ui/work?force=wide\""));
    assert!(html.contains("<div class=\"work work-focus\" data-layout=\"focus\">"));
    // A record's card instead of the summary's excerpt; no narrow foot.
    let card = Preview {
        is_record: true,
        post: Some(PostCard::default()),
        ..Preview::default()
    };
    let html = scaffold(Some(card), false);
    assert!(html.contains("No text."), "{html}");
    assert!(!html.contains("an excerpt of the post"));
    assert!(!html.contains("force=wide"));
}

#[crate::testing::cairn_test]
async fn the_shortcuts_script_is_served_with_its_integrity_hash(pool: PgPool) {
    use sha2::Digest;
    let e = env(&pool, false).await;
    let digest = STANDARD.encode(sha2::Sha384::digest(keys::SCRIPT));
    assert_eq!(format!("sha384-{digest}"), keys::SCRIPT_INTEGRITY);
    let r = e.http.get(e.url(keys::SCRIPT_PATH)).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(
        r.headers()["content-type"],
        "text/javascript; charset=utf-8"
    );
    assert!(
        r.headers()["cache-control"]
            .to_str()
            .unwrap()
            .contains("immutable")
    );
    assert_eq!(r.bytes().await.unwrap().as_ref(), keys::SCRIPT);
    // The frame loads it from cairn, with the hash, beside the screens' own
    // scripts; and the layout's stylesheet.
    let html = scaffold(None, false);
    let tag = format!(
        "<script src=\"{}\" integrity=\"{}\"></script>",
        keys::SCRIPT_PATH,
        keys::SCRIPT_INTEGRITY
    );
    assert!(html.contains(&tag), "{html}");
    assert!(html.contains(crate::ui::screens::HTMX_INTEGRITY));
    assert_eq!(html.matches("<script").count(), 5, "{html}");
    let css = crate::ui::assets::work_css_href("focus").unwrap();
    assert!(html.contains(&format!("<link rel=\"stylesheet\" href=\"{css}\">")));
    // Each layout's stylesheet is served; nothing else under its prefix.
    for (name, body) in crate::ui::assets::WORK_CSS {
        let href = crate::ui::assets::work_css_href(name).unwrap();
        let r = e.http.get(e.url(href)).send().await.unwrap();
        assert_eq!(r.status(), 200, "{name}");
        assert_eq!(r.headers()["content-type"], "text/css; charset=utf-8");
        assert_eq!(r.text().await.unwrap(), *body);
    }
    for bad in [
        "focus.css",
        "nope-000000000000.css",
        "focus-000000000000.css",
    ] {
        let r = e
            .http
            .get(e.url(&format!("/ui/static/work/{bad}")))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 404, "{bad}");
    }
}

#[test]
fn work_picks_the_layout_per_screen_once_built() {
    let all = |_: Work| true;
    for &l in Layout::ALL {
        for &n in NarrowLayout::ALL {
            let p = Prefs {
                layout: l,
                narrow_layout: n,
                ..Prefs::default()
            };
            let wide = Work::Wide(l);
            assert_eq!(p.work_layout_in(Viewport::Wide, false, all), wide);
            assert_eq!(p.work_layout_in(Viewport::Wide, true, all), wide);
            assert_eq!(p.work_layout_in(Viewport::Narrow, true, all), wide);
            let narrow = if n == NarrowLayout::Same {
                wide
            } else {
                Work::Narrow(n)
            };
            assert_eq!(p.work_layout_in(Viewport::Narrow, false, all), narrow);
            // A pick that is not built opens the wide layout, else Classic.
            for v in [Viewport::Narrow, Viewport::Wide] {
                for force in [false, true] {
                    let w = p.work_layout(v, force);
                    let chosen = p.work_layout_in(v, force, all);
                    let want = if built(chosen) {
                        chosen
                    } else if built(Work::Wide(l)) {
                        Work::Wide(l)
                    } else {
                        Work::Wide(Layout::Classic)
                    };
                    assert_eq!(w, want, "{l:?} {n:?} {v:?}");
                    if w == Work::Wide(Layout::Classic) {
                        assert_eq!(target(w, &WorkQuery::default()), "/ui/reports");
                    }
                }
            }
        }
    }
    // The built-in on a narrow screen is the Card stack.
    let p = Prefs::default();
    let w = p.work_layout_in(Viewport::Narrow, false, all);
    assert_eq!(w, Work::Narrow(NarrowLayout::Stack));
    assert_eq!(target(w, &WorkQuery::default()), "/ui/work/stack");
    // A narrow layout not built gives the wide one; a hidden one, Classic.
    let p = Prefs {
        layout: Layout::Focus,
        ..Prefs::default()
    };
    let focus_only = |w: Work| matches!(w, Work::Wide(Layout::Focus | Layout::Classic));
    assert_eq!(
        p.work_layout_in(Viewport::Narrow, false, focus_only),
        Work::Wide(Layout::Focus)
    );
    let hidden = Prefs {
        layout: Layout::Wall,
        hidden: vec![Section::Wall],
        ..Prefs::default()
    };
    assert_eq!(
        hidden.work_layout_in(Viewport::Wide, false, all),
        Work::Wide(Layout::Classic)
    );
    // The queue and tab go on to a case layout, encoded; Classic takes none.
    let q = WorkQuery {
        force: "wide".into(),
        queue: Some("3".into()),
        tab: Some("mine&x=1".into()),
    };
    assert_eq!(
        target(Work::Wide(Layout::Inbox), &q),
        "/ui/work/inbox?queue=3&tab=mine%26x%3D1"
    );
    assert_eq!(target(Work::Wide(Layout::Classic), &q), "/ui/reports");
    assert_eq!(target(Work::Narrow(NarrowLayout::Same), &q), "/ui/reports");
    // The layouts are offered when one besides Classic is built; the
    // Inbox is.
    let any = Layout::ALL
        .iter()
        .any(|l| *l != Layout::Classic && l.built())
        || NarrowLayout::ALL
            .iter()
            .any(|n| *n != NarrowLayout::Same && n.built());
    assert_eq!(ANY_BUILT, any);
    assert_eq!(offered(), ANY_BUILT);
    assert!(Layout::Classic.built() && NarrowLayout::Same.built());
    assert!(Layout::Inbox.built() && built(Work::Wide(Layout::Inbox)));
    let p = Prefs {
        layout: Layout::Inbox,
        ..Prefs::default()
    };
    let w = p.work_layout(Viewport::Wide, false);
    assert_eq!(target(w, &WorkQuery::default()), inbox::PATH);
}

#[crate::testing::cairn_test]
async fn work_sends_each_member_to_their_layout_here(pool: PgPool) {
    let e = env(&pool, false).await;
    let go = |path: &'static str, cookie: String| {
        let r = e.http.get(e.url(path)).header("cookie", cookie);
        async move {
            let r = r.send().await.unwrap();
            let loc = r
                .headers()
                .get("location")
                .map(|v| v.to_str().unwrap().to_owned())
                .unwrap_or_default();
            let store = r
                .headers()
                .get("cache-control")
                .map(|v| v.to_str().unwrap().to_owned())
                .unwrap_or_default();
            (r.status().as_u16(), loc, store)
        }
    };
    // Signed out: to sign-in.
    let (s, loc, _) = go("/ui/work", String::new()).await;
    assert_eq!((s, loc.as_str()), (303, "/ui/login"));
    // A member who chose Focus and the Card stack: Classic on every screen
    // when neither is built, else Focus.
    let focus = if built(Work::Wide(Layout::Focus)) {
        "/ui/work/focus"
    } else {
        "/ui/reports"
    };
    let a = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    save_member(
        &pool,
        TRIAGE,
        &Choices {
            layout: Some(Layout::Focus),
            narrow_layout: Some(NarrowLayout::Stack),
            ..Choices::default()
        },
    )
    .await
    .unwrap();
    // On a narrow screen the Card stack, when it is built.
    let stack = if built(Work::Narrow(NarrowLayout::Stack)) {
        "/ui/work/stack"
    } else {
        focus
    };
    for (path, cookie, here) in [
        ("/ui/work", format!("{}; cairn_vw=narrow", a.cookie), stack),
        ("/ui/work", format!("{}; cairn_vw=wide", a.cookie), focus),
        (
            "/ui/work?force=wide",
            format!("{}; cairn_vw=narrow", a.cookie),
            focus,
        ),
        ("/ui/work?queue=2&tab=mine", a.cookie.clone(), focus),
    ] {
        let (s, loc, store) = go(path, cookie).await;
        let want = if here != "/ui/reports" && path.contains("queue=") {
            format!("{here}?queue=2&tab=mine")
        } else {
            here.to_owned()
        };
        assert_eq!(
            (s, loc.as_str(), store.as_str()),
            (303, want.as_str(), "no-store"),
            "{path}"
        );
    }
    // A member who chose the Inbox goes there, with the queue and tab.
    let b = signed_in_as(&pool, ADMIN, Role::Admin).await;
    save_member(
        &pool,
        ADMIN,
        &Choices {
            layout: Some(Layout::Inbox),
            ..Choices::default()
        },
    )
    .await
    .unwrap();
    let (s, loc, _) = go("/ui/work?queue=2&tab=mine", b.cookie.clone()).await;
    assert_eq!((s, loc.as_str()), (303, "/ui/work/inbox?queue=2&tab=mine"));
    // The menu has its Work item when a layout is built.
    let (s, html) = e.get("/ui/queue", &a).await;
    assert_eq!(s, 200);
    assert_eq!(html.contains("href=\"/ui/work\""), offered(), "{html}");
}
