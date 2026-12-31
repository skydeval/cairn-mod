use std::path::{Path, PathBuf};

use proto_blue::lexicon::{LexUserType, Lexicons, validate_record};

use super::*;

const SPAM: &str = "tools.ozone.report.defs#reasonMisleadingSpam";

#[test]
fn the_default_list_is_bluesky_40_plus_cairn_21() {
    let d = ReasonList::default_list();
    assert_eq!(d.reasons.len(), 61);
    assert_eq!(
        d.reasons
            .iter()
            .filter(|r| r.token.starts_with(OZONE))
            .count(),
        40
    );
    assert_eq!(
        d.reasons
            .iter()
            .filter(|r| r.token.starts_with(CAIRN))
            .count(),
        21
    );
    assert!(d.problems().is_empty(), "{:?}", d.problems());
    assert_eq!(d.tokens().len(), 61);
    // The appeal token is in the default.
    assert!(d.accepts("tools.ozone.report.defs#reasonAppeal"));
    let antiblack = d
        .reasons
        .iter()
        .find(|r| r.token == "tools.cairn.report.defs#reasonAntiblackHarassment")
        .unwrap();
    assert_eq!(antiblack.group, "identity-hate");
    assert_eq!(antiblack.locales[0].name, "Antiblack harassment");
    let synthetic = d
        .reasons
        .iter()
        .find(|r| r.token.ends_with("#reasonSyntheticMedia"))
        .unwrap();
    assert_eq!(synthetic.group, "misleading");
}

#[test]
fn unlisted_reasons_are_invalid_reason_type() {
    let mut list = ReasonList::default_list();
    list.reasons.retain(|r| r.token != SPAM);
    for token in [
        SPAM,                                     // a removed Bluesky reason
        "com.atproto.moderation.defs#reasonSpam", // legacy, not listed
        "tools.cairn.report.defs#reasonNothing",
        "",
        "reasonSpam",
    ] {
        let e = list.check(token).unwrap_err();
        assert_eq!(e.status().as_u16(), 400, "{token}");
        assert_eq!(e.body().error, "InvalidReasonType", "{token}");
    }
    list.check("tools.ozone.report.defs#reasonMisleadingScam")
        .unwrap();
}

/// Both appeal tokens pass whatever the list, an empty one included; a token
/// that only looks like one does not.
#[test]
fn appeals_always_pass() {
    let empty = ReasonList::from_toml("").unwrap();
    for token in [
        "tools.ozone.report.defs#reasonAppeal",
        "com.atproto.moderation.defs#reasonAppeal",
    ] {
        empty.check(token).unwrap();
        assert!(!empty.accepts(token), "still not listed");
    }
    for token in [
        SPAM,
        "appeal",
        "org.example.defs#reasonAppeal",
        "tools.ozone.report.defs#reasonAppeals",
    ] {
        assert_eq!(
            empty.check(token).unwrap_err().body().error,
            "InvalidReasonType",
            "{token}"
        );
    }
}

#[test]
fn a_reasons_file_lists_custom_and_legacy_tokens() {
    let text = r#"
[[groups]]
id = "local"
locales = [{ lang = "en", name = "Local rules" }]

[[reasons]]
token = "org.example.mod.defs#reasonOffTopic"
group = "local"
locales = [{ lang = "en", name = "Off topic", description = "Not about the community" }]

[[reasons]]
token = "com.atproto.moderation.defs#reasonSpam"
group = "local"
locales = [{ lang = "en", name = "Spam" }]
"#;
    let list = ReasonList::from_toml(text).unwrap();
    assert!(list.problems().is_empty(), "{:?}", list.problems());
    // A custom token is accepted, verbatim (the check is exact).
    list.check("org.example.mod.defs#reasonOffTopic").unwrap();
    assert!(list.check("org.example.mod.defs#reasonofftopic").is_err());
    // Legacy tokens are accepted when listed.
    list.check("com.atproto.moderation.defs#reasonSpam")
        .unwrap();
    // Bluesky's are not, since the file replaces the default.
    assert!(list.check(SPAM).is_err());
    assert_eq!(
        list.tokens(),
        [
            "org.example.mod.defs#reasonOffTopic",
            "com.atproto.moderation.defs#reasonSpam"
        ]
    );
}

#[test]
fn malformed_and_duplicate_tokens_are_detected_and_never_accepted() {
    let text = r#"
[[groups]]
id = "g"
locales = [{ lang = "en", name = "G" }]

[[groups]]
id = "g"

[[reasons]]
token = "not a token"
group = "g"

[[reasons]]
token = "org.example.defs#reason-dash"
group = "g"

[[reasons]]
token = "org.example.defs#reasonOk"
group = "missing"

[[reasons]]
token = "org.example.defs#reasonOk"
group = "g"
"#;
    let list = ReasonList::from_toml(text).unwrap();
    let p = list.problems();
    for needle in [
        "duplicate group id \"g\"",
        "group \"g\" has no locales",
        "malformed reason token \"not a token\"",
        "malformed reason token \"org.example.defs#reason-dash\"",
        "names unknown group \"missing\"",
        "duplicate reason token \"org.example.defs#reasonOk\"",
    ] {
        assert!(p.iter().any(|x| x.contains(needle)), "{needle}: {p:?}");
    }
    assert!(!list.accepts("not a token"));
    assert!(!list.accepts("org.example.defs#reason-dash"));
    assert!(list.accepts("org.example.defs#reasonOk"));
    assert_eq!(list.tokens(), ["org.example.defs#reasonOk"]);
}

#[test]
fn token_form() {
    for ok in [
        SPAM,
        "com.atproto.moderation.defs#reasonAppeal",
        "tools.cairn.report.defs#reasonAntiblackHarassment",
        "org.example.defs#r1",
    ] {
        assert!(well_formed_token(ok), "{ok}");
    }
    for bad in [
        "",
        "#reasonX",
        "tools.ozone.report.defs",
        "tools.ozone.report.defs#",
        "tools.ozone.report.defs#1x",
        "tools.ozone.report.defs#a#b",
        "notansid#reasonX",
        "tools.ozone.report.defs#reason x",
    ] {
        assert!(!well_formed_token(bad), "{bad}");
    }
}

#[test]
fn unreadable_or_unparseable_files_are_errors() {
    assert!(matches!(
        ReasonList::load(Some(Path::new("/nonexistent/reasons.toml"))),
        Err(ReasonFileError::Io(_))
    ));
    for text in [
        "[[reasons]]\ntoken = \"a.b.c#d\"\n", // no group
        "[[reasons]]\ntoken = \"a.b.c#d\"\ngroup = \"g\"\nx = 1\n", // unknown key
        "reasons = 1\n",
    ] {
        assert!(matches!(
            ReasonList::from_toml(text),
            Err(ReasonFileError::Parse(_))
        ));
    }
    assert_eq!(ReasonList::load(None).unwrap(), ReasonList::default_list());
}

// ---------------------------------------------------------------------------
// Lexicons
// ---------------------------------------------------------------------------

fn lexicon_files() -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "json") {
                out.push(p);
            }
        }
    }
    let mut out = Vec::new();
    walk(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("lexicons"),
        &mut out,
    );
    out.sort();
    out
}

fn all_lexicons() -> Lexicons {
    let mut lex = Lexicons::new();
    for p in lexicon_files() {
        let text = std::fs::read_to_string(&p).unwrap();
        lex.add_from_json(&text)
            .unwrap_or_else(|e| panic!("{} does not parse: {e:?}", p.display()));
    }
    lex
}

#[test]
fn every_committed_lexicon_parses() {
    let lex = all_lexicons();
    for id in [
        "tools.cairn.report.defs",
        "tools.cairn.report.reasonSet",
        "tools.cairn.moderation.defs",
        "tools.cairn.appview.defs",
        "tools.cairn.appview.getMemberships",
        "tools.cairn.appview.getRecordVersions",
        "tools.cairn.appview.listKryphocronPosts",
    ] {
        assert!(lex.get(id).is_some(), "{id}");
    }
    assert!(matches!(
        lex.get_def("tools.cairn.moderation.defs#redacted"),
        Some(LexUserType::Object(_))
    ));
}

#[test]
fn the_cairn_tokens_are_the_lexicons() {
    let lex = all_lexicons();
    for (name, ..) in CAIRN_REASONS {
        let uri = format!("tools.cairn.report.defs#{name}");
        assert!(
            matches!(lex.get_def(&uri), Some(LexUserType::Token(_))),
            "{uri}"
        );
    }
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("lexicons/tools/cairn/report/defs.json");
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let known: Vec<String> =
        serde_json::from_value(doc["defs"]["reasonType"]["knownValues"].clone()).unwrap();
    let ours: Vec<String> = CAIRN_REASONS
        .iter()
        .map(|(n, ..)| format!("{CAIRN}{n}"))
        .collect();
    assert_eq!(known, ours);
    for (n, _, _, description) in CAIRN_REASONS {
        assert_eq!(doc["defs"][n]["description"], description, "{n}");
    }
}

fn reason_set_def(lex: &Lexicons) -> &proto_blue::lexicon::LexRecord {
    match lex.get_def("tools.cairn.report.reasonSet#main") {
        Some(LexUserType::Record(r)) => r,
        other => panic!("reasonSet#main is not a record: {other:?}"),
    }
}

#[test]
fn the_reason_set_record_validates_against_its_lexicon() {
    let lex = all_lexicons();
    let def = reason_set_def(&lex);
    let record = ReasonList::default_list().reason_set_record("2026-11-02T00:00:00.000Z");
    let value = proto_blue::lex_json::json_to_lex(&record);
    validate_record(&lex, def, &value).unwrap();

    // 61 reasons across the groups; every group has a name.
    let groups = record["groups"].as_array().unwrap();
    let n: usize = groups
        .iter()
        .map(|g| g["reasons"].as_array().unwrap().len())
        .sum();
    assert_eq!(n, 61);
    assert_eq!(groups[4]["id"], "identity-hate");
    assert_eq!(groups[4]["locales"][0]["name"], "Identity-based hate");

    // The validation is real: a group without its reasons is refused.
    let mut broken = record.clone();
    broken["groups"][0]
        .as_object_mut()
        .unwrap()
        .remove("reasons");
    assert!(validate_record(&lex, def, &proto_blue::lex_json::json_to_lex(&broken)).is_err());
}
