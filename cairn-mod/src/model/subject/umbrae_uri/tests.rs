use super::*;

const OWNER: &str = "did:plc:ownerzaaaaaaaaaaaaaaaaaa";
const AUTHOR: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
const GROUP: &str = "at:space/did:plc:ownerzaaaaaaaaaaaaaaaaaa/tools.umbrae.space/3kgroupaaaaa2";
const RECORD: &str = "at:space/did:plc:ownerzaaaaaaaaaaaaaaaaaa/tools.umbrae.space/3kgroupaaaaa2/did:plc:authorzaaaaaaaaaaaaaaaaa/tools.umbrae.post/3kpostaaaaaa2";
const OLD_GROUP: &str =
    "at://did:plc:ownerzaaaaaaaaaaaaaaaaaa/space/tools.umbrae.space/3kgroupaaaaa2";
const OLD_RECORD: &str = "at://did:plc:ownerzaaaaaaaaaaaaaaaaaa/space/tools.umbrae.space/3kgroupaaaaa2/did:plc:authorzaaaaaaaaaaaaaaaaa/tools.umbrae.post/3kpostaaaaaa2";

/// Inputs every parser and family test here is checked on (and, under the
/// feature, compared with Umbrae's on).
fn corpus() -> Vec<String> {
    let mut v: Vec<String> = [
        GROUP,
        RECORD,
        OLD_GROUP,
        OLD_RECORD,
        "at:space",
        "at:space/",
        "AT:space/did:plc:abc/tools.umbrae.space/k",
        "At:Space/x",
        "at:spacecraft/x",
        "at:space.example.thing",
        "at:space.",
        "at:space/did:plc:abc",
        "at:space/did:plc:abc/tools.umbrae.space",
        "at:space/did:plc:abc/tools.umbrae.space/k/",
        "at:space//did:plc:abc/tools.umbrae.space/k",
        "at:space/did:plc:abc/tools.umbrae.space//k",
        "at:space/did:plc:abc/tools.umbrae.space/k/did:plc:def",
        "at:space/did:plc:abc/tools.umbrae.space/k/did:plc:def/tools.umbrae.post",
        "at:space/did:plc:abc/tools.umbrae.space/k/did:plc:def/tools.umbrae.post/r/x",
        "at:space/did:plc:abc/tools.umbrae.space/k/did:plc:def/tools.umbrae.post/r",
        "at:space/did:plc:abc/tools.umbrae.space/k/did:plc:def/tools.umbrae.post/r?x=1",
        "at:space/did:plc:abc/tools.umbrae.space/k/did:plc:def/tools.umbrae.post/r#/a",
        "at:space/did:plc:abc/tools.umbrae.space/k/did:plc:def/tools.umbrae.post/r s",
        "at:space/did:plc:abc/tools.umbrae.space/k/did:plc:def/tools.umbrae.post/\u{e9}",
        "at:space/alice.example.com/tools.umbrae.space/k",
        "at:space/did:plc:abc/tools.umbrae.space/k/alice.example.com/tools.umbrae.post/r",
        "at:space/did:plc:abc/notansid/k",
        "at:space/did:plc:abc/tools.umbrae.space/..",
        "at:space/did:plc:abc/tools.umbrae.space/k/did:plc:def/post/r",
        "at:space/did:plc:abc/tools.umbrae.space/k/did:plc:def/tools.umbrae.post/a$b",
        "at://did:plc:abc/space",
        "at://did:plc:abc/space/x",
        "at://alice.example.com/space/tools.umbrae.space/k",
        "at://did:plc:abc/spaces.example.thing/3k",
        "at://did:plc:abc/app.bsky.feed.post/3k",
        "did:plc:abc",
        "",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    v.push(format!(
        "{GROUP}/{AUTHOR}/tools.umbrae.post/{}",
        "a".repeat(512)
    ));
    v.push(format!(
        "{GROUP}/{AUTHOR}/tools.umbrae.post/{}",
        "a".repeat(513)
    ));
    v
}

#[test]
fn parses_and_formats_the_new_form() {
    let g = UmbraeRef::parse(GROUP).unwrap();
    assert_eq!(
        (g.authority(), g.group_type(), g.key()),
        (OWNER, "tools.umbrae.space", "3kgroupaaaaa2")
    );
    assert_eq!(g.to_string(), GROUP);
    let r = UmbraeRecordUri::parse(RECORD).unwrap();
    assert_eq!(r.group(), &g);
    assert_eq!(
        (r.author(), r.collection(), r.rkey()),
        (AUTHOR, "tools.umbrae.post", "3kpostaaaaaa2")
    );
    assert_eq!(r.to_string(), RECORD);
    assert_eq!(r.legacy_spelling(), OLD_RECORD);
    assert_eq!(g.legacy_spelling(), OLD_GROUP);
}

#[test]
fn the_old_form_is_refused_but_upgraded_on_request() {
    assert_eq!(UmbraeRef::parse(OLD_GROUP), Err(UriError::LegacyForm));
    assert_eq!(
        UmbraeRecordUri::parse(OLD_RECORD),
        Err(UriError::LegacyForm)
    );
    assert_eq!(
        UmbraeRecordUri::parse_legacy(OLD_RECORD).unwrap(),
        UmbraeRecordUri::parse(RECORD).unwrap()
    );
    assert_eq!(
        UmbraeRecordUri::parse_legacy(RECORD),
        Err(UriError::NotUmbraeUri)
    );
    assert_eq!(upgrade_legacy(OLD_RECORD).as_deref(), Some(RECORD));
    assert_eq!(upgrade_legacy(OLD_GROUP).as_deref(), Some(GROUP));
    assert_eq!(upgrade_legacy(RECORD), None);
    assert_eq!(accept_legacy_input(OLD_RECORD), RECORD);
    assert_eq!(accept_legacy_input(RECORD), RECORD);
    assert_eq!(normalize_stored(OLD_RECORD), RECORD);
    // A malformed old one is not upgraded: it stays itself (closed).
    let bad = "at://alice.example.com/space/tools.umbrae.space/k";
    assert_eq!(upgrade_legacy(bad), None);
    assert_eq!(accept_legacy_input(bad), bad);
}

#[test]
fn refusals() {
    use UriError::*;
    let cases: [(&str, UriError); 14] = [
        ("AT:space/did:plc:abc/tools.umbrae.space/k", NotUmbraeUri),
        ("at:space/", BadShape),
        ("at:space/did:plc:abc/tools.umbrae.space", BadShape),
        ("at:space/did:plc:abc/tools.umbrae.space/k/", BadShape),
        ("at:space//did:plc:abc/tools.umbrae.space/k", BadShape),
        (
            "at:space/did:plc:abc/tools.umbrae.space/k/did:plc:def",
            BadShape,
        ),
        (
            "at:space/did:plc:abc/tools.umbrae.space/k?x=1",
            QueryOrFragment,
        ),
        (
            "at:space/did:plc:abc/tools.umbrae.space/k#/a",
            QueryOrFragment,
        ),
        ("at:space/did:plc:abc/tools.umbrae.space/k s", BadShape),
        (
            "at:space/alice.example.com/tools.umbrae.space/k",
            InvalidAuthority,
        ),
        ("at:space/did:plc:abc/notansid/k", InvalidGroupType),
        ("at:space/did:plc:abc/tools.umbrae.space/..", InvalidKey),
        ("at://did:plc:abc/app.bsky.feed.post/3k", NotUmbraeUri),
        (OLD_GROUP, LegacyForm),
    ];
    for (input, want) in cases {
        assert_eq!(UmbraeRef::parse(input).map(|_| ()), Err(want), "{input}");
    }
    let rec: [(&str, UriError); 5] = [
        (
            "at:space/did:plc:abc/tools.umbrae.space/k/alice.example.com/tools.umbrae.post/r",
            InvalidAuthor,
        ),
        (
            "at:space/did:plc:abc/tools.umbrae.space/k/did:plc:def/post/r",
            InvalidCollection,
        ),
        (
            "at:space/did:plc:abc/tools.umbrae.space/k/did:plc:def/tools.umbrae.post/a$b",
            InvalidRkey,
        ),
        (
            "at:space/did:plc:abc/tools.umbrae.space/k/did:plc:def/tools.umbrae.post",
            BadShape,
        ),
        (
            "at:space/did:plc:abc/tools.umbrae.space/k/did:plc:def/tools.umbrae.post/r/x",
            BadShape,
        ),
    ];
    for (input, want) in rec {
        assert_eq!(
            UmbraeRecordUri::parse(input).map(|_| ()),
            Err(want),
            "{input}"
        );
    }
    let long = format!("{GROUP}/{AUTHOR}/tools.umbrae.post/{}", "a".repeat(513));
    assert_eq!(UmbraeRecordUri::parse(&long).map(|_| ()), Err(InvalidRkey));
}

/// A safety rule: neither form, in any case, is ever taken for a public
/// subject or let into public text.
#[test]
fn the_family_test_catches_both_forms_in_any_case() {
    for yes in [
        GROUP,
        RECORD,
        OLD_GROUP,
        OLD_RECORD,
        "at:space",
        "AT:SPACE/did:plc:abc",
        "At:Space/x",
        "at:space.",
        "at://did:plc:abc/space",
        "at://alice.example.com/space/x",
    ] {
        assert!(is_umbrae_uri(yes), "{yes}");
        assert!(contains_umbrae_uri(yes), "{yes}");
        assert!(contains_umbrae_uri(&format!("see ({yes}).")), "{yes}");
    }
    for no in [
        "",
        "at:spacecraft/x",
        "at:space.example.thing",
        "at://did:plc:abc/app.bsky.feed.post/3k",
        "at://did:plc:abc/spaces.example.thing/3k",
        "did:plc:abc",
    ] {
        assert!(!is_umbrae_uri(no), "{no}");
        assert!(!contains_umbrae_uri(no), "{no}");
    }
}

/// Whatever parses, in either form, is in the family, and formats back to a
/// URI that parses to itself.
#[test]
fn every_parse_is_in_the_family() {
    for s in corpus() {
        if let Ok(r) = UmbraeRecordUri::parse(&s).or_else(|_| UmbraeRecordUri::parse_legacy(&s)) {
            assert!(is_umbrae_uri(&s), "{s}");
            assert_eq!(UmbraeRecordUri::parse(&r.to_string()), Ok(r), "{s}");
        }
        if let Ok(g) = UmbraeRef::parse(&s).or_else(|_| UmbraeRef::parse_legacy(&s)) {
            assert!(is_umbrae_uri(&s), "{s}");
            assert_eq!(UmbraeRef::parse(&g.to_string()), Ok(g), "{s}");
        }
    }
}

/// The same family test, and the same parse, as Umbrae's own.
#[cfg(feature = "umbrae")]
#[test]
fn agrees_with_umbrae() {
    use umbrae_core::uri as u;
    fn err(e: &u::UriError) -> Option<UriError> {
        Some(match e {
            u::UriError::NotSpaceUri => UriError::NotUmbraeUri,
            u::UriError::LegacyForm => UriError::LegacyForm,
            u::UriError::BadShape => UriError::BadShape,
            u::UriError::QueryOrFragment => UriError::QueryOrFragment,
            u::UriError::InvalidAuthority => UriError::InvalidAuthority,
            u::UriError::InvalidSpaceType => UriError::InvalidGroupType,
            u::UriError::InvalidSkey => UriError::InvalidKey,
            u::UriError::InvalidAuthor => UriError::InvalidAuthor,
            u::UriError::InvalidCollection => UriError::InvalidCollection,
            u::UriError::InvalidRkey => UriError::InvalidRkey,
            _ => return None,
        })
    }
    for input in corpus() {
        let s = input.as_str();
        assert_eq!(is_umbrae_uri(s), u::is_space_uri(s), "{s}");
        assert_eq!(is_legacy_umbrae_uri(s), u::is_legacy_space_uri(s), "{s}");
        assert_eq!(contains_umbrae_uri(s), u::contains_space_uri(s), "{s}");
        assert_eq!(upgrade_legacy(s), u::upgrade_legacy(s), "{s}");
        match (UmbraeRecordUri::parse(s), u::SpaceRecordUri::parse(s)) {
            (Ok(a), Ok(b)) => assert_eq!(a.to_string(), b.to_string(), "{s}"),
            (Err(a), Err(b)) => assert_eq!(Some(a), err(&b), "{s}"),
            (a, b) => panic!("{s}: cairn {a:?}, Umbrae {b:?}"),
        }
        match (UmbraeRef::parse(s), u::SpaceRef::parse(s)) {
            (Ok(a), Ok(b)) => assert_eq!(a.to_string(), b.to_string(), "{s}"),
            (Err(a), Err(b)) => assert_eq!(Some(a), err(&b), "{s}"),
            (a, b) => panic!("{s}: cairn {a:?}, Umbrae {b:?}"),
        }
        match (
            UmbraeRecordUri::parse_legacy(s),
            u::SpaceRecordUri::parse_legacy(s),
        ) {
            (Ok(a), Ok(b)) => assert_eq!(a.to_string(), b.to_string(), "{s}"),
            (Err(a), Err(b)) => assert_eq!(Some(a), err(&b), "{s}"),
            (a, b) => panic!("{s}: cairn {a:?}, Umbrae {b:?}"),
        }
    }
}

/// The community-key shape is Umbrae's own (`is_community_skey`), for keys
/// Umbrae makes and for lookalikes.
#[cfg(feature = "umbrae")]
#[test]
fn community_keys_agree_with_umbrae() {
    let app = "did:web:prism.example#umbrae_app";
    let made =
        umbrae_lexicons::community_skey(&umbrae_lexicons::CommunityRef::new(app, "art").unwrap());
    let upper = made.to_ascii_uppercase();
    let short = &made[..made.len() - 1];
    let one = format!("{short}1");
    for key in [
        made.as_str(),
        upper.as_str(),
        short,
        one.as_str(),
        "community",
        "c-",
        "3kgroupaaaaa2",
        "self",
    ] {
        assert_eq!(
            is_community_key(key),
            umbrae_lexicons::is_community_skey(key),
            "{key}"
        );
    }
    assert!(is_community_key(&made));
}
