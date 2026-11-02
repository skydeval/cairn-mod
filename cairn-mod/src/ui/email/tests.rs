use super::*;

#[test]
fn markdown_renders_as_commonmark() {
    assert_eq!(
        render_markdown("Hello **there**\n\n- one\n- two\n"),
        "<p>Hello <strong>there</strong></p>\n<ul>\n<li>one</li>\n<li>two</li>\n</ul>\n"
    );
    assert_eq!(
        render_markdown("[policy](https://example.com/p) and <https://a.example>"),
        "<p><a href=\"https://example.com/p\">policy</a> and \
         <a href=\"https://a.example\">https://a.example</a></p>\n"
    );
    assert!(render_markdown("[mail](mailto:a@example.com)").contains("href=\"mailto:"));
    assert!(render_markdown("[rel](/guidelines#x)").contains("href=\"/guidelines#x\""));
    assert!(
        render_markdown("![logo](https://example.com/l.png)")
            .contains("<img src=\"https://example.com/l.png\"")
    );
}

#[test]
fn raw_html_is_dropped_not_escaped() {
    for (md, gone) in [
        ("<script>alert(1)</script>", "<script"),
        ("before <img src=x onerror=alert(1)> after", "onerror"),
        ("line<br>break", "<br"),
        ("<div onclick=\"x()\">\nblock\n</div>\n", "onclick"),
        ("<!-- a comment -->", "<!--"),
    ] {
        let out = render_markdown(md);
        assert!(!out.contains(gone), "{md:?} -> {out:?}");
        assert!(!out.contains("&lt;"), "dropped, not escaped: {out:?}");
    }
    assert_eq!(render_markdown("line<br>break"), "<p>linebreak</p>\n");
    assert_eq!(
        render_markdown("before <img src=x onerror=alert(1)> after"),
        "<p>before  after</p>\n"
    );
    // Text that only looks like markup in a code span stays as escaped text.
    assert_eq!(render_markdown("`<b>`"), "<p><code>&lt;b&gt;</code></p>\n");
}

#[test]
fn unsafe_link_and_image_urls_are_dropped() {
    for md in [
        "[click](javascript:alert(1))",
        "[click](JavaScript:alert(1))",
        "[click](java\tscript:alert(1))",
        "[click](javascript&#58;alert(1))",
        "[click](data:text/html;base64,PHNjcmlwdD4=)",
        "[click](vbscript:msgbox(1))",
        "<javascript:alert(1)>",
        "[click][r]\n\n[r]: javascript:alert(1)",
    ] {
        // No link is made; the text of an autolink stays as inert text.
        let out = render_markdown(md);
        let lower = out.to_ascii_lowercase();
        assert!(!lower.contains("href"), "{md:?} -> {out:?}");
        assert!(!lower.contains("<a"), "{md:?} -> {out:?}");
    }
    // The link text survives.
    assert_eq!(
        render_markdown("[click](javascript:alert(1))"),
        "<p>click</p>\n"
    );
    for md in [
        "![x](javascript:alert(1))",
        "![x](data:image/svg+xml;base64,AAAA)",
        "![x](vbscript:x)",
        "![x](mailto:a@example.com)",
    ] {
        let out = render_markdown(md);
        assert!(!out.contains("<img"), "{md:?} -> {out:?}");
        assert!(out.contains('x'), "the alt text stays: {out:?}");
    }
}

#[test]
fn placeholders_are_replaced_case_insensitively() {
    let filled = fill_placeholders(
        "Hi {{HANDLE}}, {{handle}} and {{Handle}}; {{unknown}} stays; {handle} too.",
        [("handle", "alice.example")],
    );
    assert_eq!(
        filled,
        "Hi alice.example, alice.example and alice.example; {{unknown}} stays; {handle} too."
    );
    // Values are literal (no $-patterns), and a value is not re-read by its
    // own pass.
    assert_eq!(fill_placeholders("{{a}}", [("a", "$& {{a}}")]), "$& {{a}}");
    // Non-ASCII text around a placeholder keeps its bytes.
    assert_eq!(
        fill_placeholders("Ünïcødé {{handle}} ✓", [("handle", "bob")]),
        "Ünïcødé bob ✓"
    );
}

#[test]
fn the_automated_map_has_the_fixed_keys_and_empties_record_content() {
    assert_eq!(
        AUTOMATED_EMAIL_KEYS,
        [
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
        ]
    );
    let v = AutomatedEmailValues {
        handle: "alice.example".into(),
        strike_count: "2".into(),
        total_strikes: "5".into(),
        ..Default::default()
    };
    assert_eq!(
        v.fill("{{handle}} has {{STRIKECOUNT}} of {{totalStrikes}}. Post: \"{{recordContent}}\" {{policyConfig}}"),
        "alice.example has 2 of 5. Post: \"\" {{policyConfig}}"
    );
    assert_eq!(v.pairs().len(), 13);
    assert_eq!(v.pairs()[12], ("recordContent", ""));
}

#[test]
fn the_placeholder_guard_matches_the_stock_regex() {
    assert!(needs_confirmation("Dear ###NAME###,"));
    assert!(needs_confirmation("######"));
    assert!(needs_confirmation("first line\n### x ### y\nlast"));
    assert!(!needs_confirmation("### heading"));
    assert!(!needs_confirmation("###\n###"), "`.` does not cross lines");
    assert!(
        !needs_confirmation("##### "),
        "five hashes hold no second ###"
    );
    assert!(!needs_confirmation("plain text"));
}

#[test]
fn replace_then_render() {
    assert_eq!(
        fill_handle_and_render("Hello **{{HANDLE}}**", "a_b_.example"),
        "<p>Hello <strong>a_b_.example</strong></p>\n"
    );
}
