//! Navigation: the return path check (an open redirect is the risk), the
//! outcome words, and the back link's labels.

use super::*;

/// How many other reports closed is said where the next case opens.
#[test]
fn the_others_closed_are_counted() {
    let words = |w: &str| others_words(w);
    assert_eq!(
        words(&others_closed(1)),
        "Done. 1 other report closed as no action."
    );
    assert_eq!(
        words(&others_closed(3)),
        "Done. 3 other reports closed as no action."
    );
    assert_eq!(words("others-closed-<b>"), "");
    assert_eq!(words("done"), "");
}

/// Only a path on cairn's own UI passes; everything that could leave the
/// site, or climb out of `/ui`, does not.
#[test]
fn return_to_admits_only_a_same_site_ui_path() {
    for ok in [
        "/ui",
        "/ui/queue",
        "/ui/queue?tag=a&cursor=2",
        "/ui/subject?subject=at%3A%2F%2Fdid%3Aplc%3Aa%2Fapp.bsky.feed.post%2F1",
        "/ui/subject?subject=at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1",
        "/ui/configure/policies#add-policy",
        "/ui?x=1",
    ] {
        assert_eq!(return_to(ok), Some(ok), "{ok}");
    }
    for bad in [
        "",
        "/",
        "/uix",
        "/ui-evil",
        "/xrpc/tools.ozone.moderation.emitEvent",
        "ui/queue",
        "//evil.example/ui/queue",
        "///evil.example",
        "/ui//evil.example",
        "https://evil.example/ui/queue",
        "http:/ui/queue",
        "javascript:alert(1)",
        "data:text/html,x",
        "/\\evil.example",
        "/ui/\\evil.example",
        "/ui\\/evil.example",
        "/ui/../xrpc",
        "/ui/./queue",
        "/ui/%2e%2e/xrpc",
        "/ui/%2E%2E/xrpc",
        "/ui/queue/..",
        "/ui/queue\r\nSet-Cookie: x=1",
        "/ui/queue\nx",
        "/ui/queue\tx",
        "/ui/queue x",
        "/ui/qu\u{e9}ue",
        "/ui/queue\u{0}",
        " /ui/queue",
    ] {
        assert_eq!(return_to(bad), None, "{bad:?}");
    }
    assert_eq!(return_to(&format!("/ui/{}", "a".repeat(MAX_RETURN))), None);
    assert_eq!(return_to_or("//evil.example", "/ui/queue"), "/ui/queue");
    assert_eq!(return_to_or("/ui/events", "/ui/queue"), "/ui/events");
}

#[test]
fn an_outcome_goes_before_the_anchor() {
    assert_eq!(
        with_outcome("/ui/queues", "deleted"),
        "/ui/queues?outcome=deleted"
    );
    assert_eq!(
        with_outcome("/ui/configure/sets?set=a#set-values", "removed"),
        "/ui/configure/sets?set=a&outcome=removed#set-values"
    );
}

#[test]
fn back_links_name_the_screen() {
    assert_eq!(label_of("/ui/queue?tag=a"), "Queue");
    assert_eq!(label_of("/ui/queues"), "Queues");
    assert_eq!(label_of("/ui/reports/12?status=open"), "Report");
    assert_eq!(label_of("/ui/reports"), "Reports");
    assert_eq!(label_of("/ui/configure/roles"), "Roles");
    assert_eq!(label_of("/ui/configure/sets"), "Configure");
    assert_eq!(label_of("/ui/teamx"), "Back");
    assert_eq!(
        label_of("/ui/subject/standing?did=did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
        "Standing"
    );
    assert_eq!(
        label_of("/ui/subject?subject=did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
        "Subject"
    );
    assert_eq!(
        account_of("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1"),
        "did:plc:azaaaaaaaaaaaaaaaaaaaaaa"
    );
    assert_eq!(
        account_of("did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
        "did:plc:azaaaaaaaaaaaaaaaaaaaaaa"
    );
    // Outside a request: no outcome, and the default way back.
    assert_eq!(outcome(), "");
    assert_eq!(
        came_from("/ui/queue", "Queue"),
        Back {
            href: "/ui/queue".into(),
            label: "Queue".into()
        }
    );
}
